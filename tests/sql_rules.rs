//! The SQL-level rules of 0.3: privilege, fetch, correctness, performance, ops and the LIKE
//! injection rule, plus the policy-driven rules (filter, column, version, boundary).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;

use querylint::policy::{Policy, RequiredFilter, TenantContext};
use querylint::{check_in, Context, Msg, Rule, Schema, ScopeSpec};

fn schema() -> Schema {
    let mut s = Schema::default();
    let mut w = Vec::new();
    s.apply_ddl(
        "CREATE TABLE users (id bigserial PRIMARY KEY, tenant_id text NOT NULL, email text,
                             password_hash text, created_at timestamptz, deleted_at timestamptz,
                             version int, note text, team_id bigint);
         CREATE INDEX users_email ON users (email);
         CREATE TABLE teams (id bigserial PRIMARY KEY, tenant_id text, name text, deleted_at timestamptz);
         CREATE TABLE events (id bigserial PRIMARY KEY, at timestamp, day date);
         CREATE TABLE audit_log (id bigserial PRIMARY KEY, msg text);
         CREATE TABLE jobs (id bigserial PRIMARY KEY, state text);",
        &mut w,
    );
    assert!(w.is_empty(), "{w:?}");
    s
}

fn scopes() -> Vec<ScopeSpec> {
    vec![ScopeSpec {
        name: "tenant".into(),
        columns: vec!["tenant_id".into()],
        anchor_functions: vec![],
        allow_marker: "tenant-sql".into(),
        exclude_tables: BTreeMap::new(),
    }]
}

fn policy() -> Policy {
    let mut p = Policy {
        large_tables: vec!["audit_*".into()],
        immutable_columns: vec!["id".into(), "created_at".into()],
        version_columns: vec!["version".into()],
        required_filters: vec![RequiredFilter {
            name: "soft-delete".into(),
            column: "deleted_at".into(),
            condition: "deleted_at IS NULL".into(),
            exclude_tables: BTreeMap::new(),
        }],
        tenant_context: Some(TenantContext {
            settings: vec!["app.tenant_id".into()],
            allowed: vec!["crates/db/src/tenant.rs".into()],
        }),
        ..Policy::default()
    };
    p.sensitive_columns
        .insert("users.password_hash".into(), vec!["crates/auth/**".into()]);
    p.table_owners
        .insert("audit_*".into(), vec!["crates/audit/**".into()]);
    p
}

/// Rules of a pack found in `sql`, checked as if it were in `path`.
fn rules_at(sql: &str, path: &str, packs: &[&str]) -> Vec<(Rule, Msg)> {
    let (schema, scopes, policy) = (schema(), scopes(), policy());
    let cx = Context {
        schema: &schema,
        scopes: &scopes,
        policy: &policy,
        path,
    };
    check_in(sql, &cx)
        .into_iter()
        .filter(|f| packs.contains(&f.rule.pack()) || packs.contains(&f.rule.id()))
        .map(|f| (f.rule, f.msg))
        .collect()
}

fn found(sql: &str, rule: Rule) -> Vec<Msg> {
    rules_at(sql, "crates/app/src/x.rs", &[rule.id()])
        .into_iter()
        .map(|(_, m)| m)
        .collect()
}

fn ng(sql: &str, rule: Rule) -> Msg {
    let got = found(sql, rule);
    assert!(!got.is_empty(), "should report {rule}: {sql}");
    got[0].clone()
}

fn ok(sql: &str, rule: Rule) {
    assert_eq!(found(sql, rule), vec![], "should accept for {rule}: {sql}");
}

#[test]
fn grant_all() {
    let m = ng("GRANT ALL ON users TO app", Rule::PrivilegeGrantAll);
    assert_eq!(
        m,
        Msg::GrantAll {
            what: "GRANT ALL".into()
        }
    );
    ng(
        "GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO app",
        Rule::PrivilegeGrantAll,
    );
    ng(
        "ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO app",
        Rule::PrivilegeGrantAll,
    );
    let m = ng("ALTER ROLE app WITH SUPERUSER", Rule::PrivilegeGrantAll);
    assert_eq!(
        m,
        Msg::GrantAll {
            what: "SUPERUSER".into()
        }
    );
    ng(
        "CREATE ROLE admin CREATEROLE LOGIN",
        Rule::PrivilegeGrantAll,
    );
    ok(
        "GRANT SELECT, INSERT ON users TO app",
        Rule::PrivilegeGrantAll,
    );
    ok("REVOKE ALL ON users FROM app", Rule::PrivilegeGrantAll);
    ok("ALTER ROLE app WITH NOSUPERUSER", Rule::PrivilegeGrantAll);
}

#[test]
fn rls_bypass() {
    for sql in [
        "SET row_security = off",
        "SELECT set_config('row_security', 'off', true)",
        "ALTER TABLE users DISABLE ROW LEVEL SECURITY",
        "ALTER TABLE users NO FORCE ROW LEVEL SECURITY",
        "CREATE ROLE svc BYPASSRLS",
        "CREATE POLICY p ON users USING (true)",
        "CREATE POLICY p ON users USING (tenant_id = current_setting('app.tenant_id')) WITH CHECK ('t'::boolean)",
    ] {
        ng(sql, Rule::PrivilegeRlsBypass);
    }
    for sql in [
        "SET row_security = on",
        "ALTER TABLE users ENABLE ROW LEVEL SECURITY",
        "ALTER TABLE users FORCE ROW LEVEL SECURITY",
        "CREATE POLICY p ON users USING (tenant_id = current_setting('app.tenant_id'))",
    ] {
        ok(sql, Rule::PrivilegeRlsBypass);
    }
}

#[test]
fn role_switch() {
    for sql in [
        "SET ROLE admin",
        "SET LOCAL ROLE admin",
        "SET SESSION AUTHORIZATION postgres",
        "SELECT set_config('role', $1, true)",
    ] {
        ng(sql, Rule::PrivilegeRoleSwitch);
    }
    ok("RESET ROLE", Rule::PrivilegeRoleSwitch);
    ok("SET search_path = public", Rule::PrivilegeRoleSwitch);
}

#[test]
fn security_definer() {
    let m = ng(
        "CREATE FUNCTION s.f() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'select 1'",
        Rule::PrivilegeSecurityDefiner,
    );
    assert_eq!(
        m,
        Msg::SecurityDefiner {
            function: "s.f".into()
        }
    );
    ng(
        "ALTER FUNCTION f() SECURITY DEFINER",
        Rule::PrivilegeSecurityDefiner,
    );
    ok(
        "CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'select 1'",
        Rule::PrivilegeSecurityDefiner,
    );
    ok(
        "CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY INVOKER AS 'select 1'",
        Rule::PrivilegeSecurityDefiner,
    );
}

#[test]
fn tenant_context_forge() {
    let r = Rule::PrivilegeTenantContextForge;
    let m = ng("SELECT set_config('app.tenant_id', $1, true)", r);
    assert_eq!(
        m,
        Msg::TenantContextForge {
            setting: "app.tenant_id".into()
        }
    );
    ng("SET LOCAL app.tenant_id = '42'", r);
    ok("SELECT set_config('app.request_id', $1, true)", r);
    // The file that owns the tenant context may set it.
    let allowed = rules_at(
        "SELECT set_config('app.tenant_id', $1, true)",
        "crates/db/src/tenant.rs",
        &["privilege"],
    );
    assert_eq!(allowed, vec![]);
    // Without the policy the rule is inactive.
    let (schema, scopes, none) = (schema(), scopes(), Policy::default());
    let cx = Context {
        schema: &schema,
        scopes: &scopes,
        policy: &none,
        path: "x.rs",
    };
    assert!(check_in("SET app.tenant_id = '1'", &cx)
        .iter()
        .all(|f| f.rule != r));
}

#[test]
fn select_star() {
    let r = Rule::FetchSelectStar;
    assert_eq!(
        ng("SELECT * FROM users WHERE id = $1", r),
        Msg::SelectStar { returning: false }
    );
    ng(
        "SELECT u.*, t.name FROM users u JOIN teams t ON t.id = u.team_id",
        r,
    );
    ng("SELECT * FROM users UNION ALL SELECT * FROM users", r);
    assert_eq!(
        ng("UPDATE users SET note = $1 WHERE id = $2 RETURNING *", r),
        Msg::SelectStar { returning: true }
    );
    ng("INSERT INTO users (tenant_id) VALUES ($1) RETURNING *", r);
    ok("SELECT count(*) FROM users", r);
    ok("WITH x AS (SELECT * FROM users) SELECT id FROM x", r);
    ok("WITH x AS (SELECT id FROM users) SELECT * FROM x", r);
    ok(
        "SELECT id FROM users WHERE EXISTS (SELECT * FROM teams WHERE teams.id = users.team_id)",
        r,
    );
    ok("SELECT s.* FROM (SELECT id FROM users) s", r);
    ok("SELECT * FROM unnest($1::int[])", r);
}

#[test]
fn unbounded() {
    let r = Rule::FetchUnbounded;
    assert_eq!(
        ng("SELECT id, msg FROM audit_log", r),
        Msg::Unbounded {
            table: "audit_log".into()
        }
    );
    ok("SELECT id FROM audit_log WHERE id > $1", r);
    ok("SELECT id FROM audit_log ORDER BY id DESC LIMIT 50", r);
    ok("SELECT count(*) FROM audit_log", r);
    ok("SELECT id FROM users", r);
}

#[test]
fn count_for_existence_in_sql() {
    let r = Rule::FetchCountForExistence;
    ng("SELECT count(*) > 0 FROM users WHERE email = $1", r);
    ng("SELECT 0 < count(*) FROM users WHERE email = $1", r);
    ng("SELECT count(id) >= 1 FROM users WHERE email = $1", r);
    ok("SELECT count(*) FROM users WHERE email = $1", r);
    ok("SELECT count(*) > 10 FROM users", r);
    ok("SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)", r);
}

#[test]
fn like_wildcard() {
    let r = Rule::InjectionLikeWildcard;
    ng("SELECT id FROM users WHERE email LIKE '%' || $1 || '%'", r);
    ng("SELECT id FROM users WHERE email ILIKE $1 || '%'", r);
    ng("SELECT id FROM users WHERE email ILIKE $1::text || '_'", r);
    ok(
        "SELECT id FROM users WHERE email LIKE '%' || $1 || '%' ESCAPE '\\'",
        r,
    );
    ok(
        "SELECT id FROM users WHERE email LIKE replace($1, '%', '\\%') || '%'",
        r,
    );
    ok("SELECT id FROM users WHERE email LIKE $1", r);
    ok("SELECT id FROM users WHERE email NOT LIKE '%' || $1", r);
}

#[test]
fn cartesian_join() {
    let r = Rule::CorrectnessCartesianJoin;
    let m = ng("SELECT u.id FROM users u, teams t WHERE u.email = $1", r);
    assert_eq!(
        m,
        Msg::CartesianJoin {
            tables: vec!["users".into(), "teams".into()]
        }
    );
    ng(
        "SELECT 1 FROM users, teams, events WHERE users.team_id = teams.id",
        r,
    );
    ok(
        "SELECT u.id FROM users u, teams t WHERE t.id = u.team_id AND u.email = $1",
        r,
    );
    ok("SELECT 1 FROM users, teams WHERE team_id = teams.id", r);
    ok("SELECT 1 FROM users u CROSS JOIN teams t", r);
    ok(
        "WITH p AS (SELECT $1::text AS e) SELECT u.id FROM users u, p WHERE u.email = p.e",
        r,
    );
    ok("SELECT 1 FROM users u, unnest(u.tags) tag", r);
    ok("SELECT 1 FROM users u, LATERAL (SELECT 1 FROM teams) x", r);
    ok("SELECT 1 FROM users u, teams t WHERE EXISTS (SELECT 1 FROM events e WHERE e.id = u.id AND e.id = t.id)", r);
    // An unqualified column we cannot place may be the link: not judged.
    ok("SELECT 1 FROM users, nope WHERE nope_id = users.id", r);
}

#[test]
fn between_timestamp() {
    let r = Rule::CorrectnessBetweenTimestamp;
    assert_eq!(
        ng("SELECT id FROM users WHERE created_at BETWEEN $1 AND $2", r),
        Msg::BetweenTimestamp {
            column: "created_at".into()
        }
    );
    ng("SELECT id FROM events WHERE at BETWEEN $1 AND $2", r);
    ng(
        "SELECT 1 FROM unknown_t WHERE ts BETWEEN $1::timestamptz AND $2::timestamptz",
        r,
    );
    ok("SELECT id FROM events WHERE day BETWEEN $1 AND $2", r);
    ok(
        "SELECT id FROM users WHERE created_at >= $1 AND created_at < $2",
        r,
    );
    ok("SELECT id FROM users WHERE id BETWEEN 1 AND 10", r);
}

#[test]
fn distinct_random_offset_queue() {
    ng(
        "SELECT DISTINCT u.id FROM users u JOIN teams t ON t.id = u.team_id",
        Rule::CorrectnessDistinctHidesJoin,
    );
    ng(
        "SELECT DISTINCT u.id FROM users u, teams t WHERE t.id = u.team_id",
        Rule::CorrectnessDistinctHidesJoin,
    );
    ok(
        "SELECT DISTINCT email FROM users",
        Rule::CorrectnessDistinctHidesJoin,
    );
    ok("SELECT DISTINCT ON (u.id) u.id FROM users u JOIN teams t ON t.id = u.team_id ORDER BY u.id", Rule::CorrectnessDistinctHidesJoin);

    ng(
        "SELECT id FROM users ORDER BY random() LIMIT 1",
        Rule::CorrectnessOrderByRandom,
    );
    ok(
        "SELECT id FROM users ORDER BY id",
        Rule::CorrectnessOrderByRandom,
    );

    ng(
        "SELECT id FROM users ORDER BY id LIMIT 20 OFFSET $1",
        Rule::PerformanceDeepOffset,
    );
    ng(
        "SELECT id FROM users ORDER BY id LIMIT 20 OFFSET $1::bigint",
        Rule::PerformanceDeepOffset,
    );
    ng(
        "SELECT id FROM users ORDER BY id LIMIT 20 OFFSET 5000",
        Rule::PerformanceDeepOffset,
    );
    ok(
        "SELECT id FROM users ORDER BY id LIMIT 20 OFFSET 40",
        Rule::PerformanceDeepOffset,
    );

    let q = Rule::OpsForUpdateQueue;
    ng(
        "SELECT id FROM jobs WHERE state = 'queued' ORDER BY id LIMIT 1 FOR UPDATE",
        q,
    );
    ng(
        "SELECT id FROM jobs ORDER BY id LIMIT 1 FOR NO KEY UPDATE",
        q,
    );
    ok(
        "SELECT id FROM jobs ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED",
        q,
    );
    ok(
        "SELECT id FROM jobs ORDER BY id LIMIT 1 FOR UPDATE NOWAIT",
        q,
    );
    ok("SELECT id FROM jobs WHERE id = $1 FOR UPDATE", q);
    ok("SELECT id FROM jobs ORDER BY id LIMIT 1 FOR SHARE", q);
}

#[test]
fn or_across_columns() {
    let r = Rule::PerformanceOrAcrossColumns;
    let m = ng("SELECT id FROM users WHERE email = $1 OR note = $1", r);
    assert_eq!(
        m,
        Msg::OrAcrossColumns {
            table: "users".into(),
            columns: vec!["email".into(), "note".into()]
        }
    );
    // Both columns indexed: a BitmapOr serves it.
    ok("SELECT id FROM users WHERE email = $1 OR id = $2", r);
    ok("SELECT id FROM users WHERE note = $1 OR note = $2", r);
    ok(
        "SELECT id FROM users WHERE $1::text IS NULL OR note = $1",
        r,
    );
    ok("SELECT u.id FROM users u JOIN teams t ON t.id = u.team_id WHERE u.note = $1 OR t.name = $1", r);
}

#[test]
fn required_predicate() {
    let r = Rule::FilterRequiredPredicate;
    let m = ng("SELECT id FROM users WHERE id = $1", r);
    assert_eq!(
        m,
        Msg::RequiredPredicate {
            table: "users".into(),
            filter: "soft-delete".into(),
            condition: "deleted_at IS NULL".into()
        }
    );
    ok(
        "SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL",
        r,
    );
    ok(
        "SELECT u.id FROM users u WHERE u.deleted_at IS NULL AND u.id = $1",
        r,
    );
    // The join's own condition, for the joined table.
    ok("SELECT u.id FROM users u LEFT JOIN teams t ON t.id = u.team_id AND t.deleted_at IS NULL WHERE u.deleted_at IS NULL", r);
    let got = found(
        "SELECT u.id FROM users u JOIN teams t ON t.id = u.team_id WHERE u.deleted_at IS NULL",
        r,
    );
    assert_eq!(got.len(), 1, "{got:?}");
    // Under OR, or on another alias, it does not count.
    ng(
        "SELECT id FROM users WHERE deleted_at IS NULL OR id = $1",
        r,
    );
    ng("SELECT u.id FROM users u JOIN teams t ON t.id = u.team_id WHERE t.deleted_at IS NULL AND u.id = $1 AND t.id = $2", r);
    ng("UPDATE users SET note = $1 WHERE id = $2", r);
    ok(
        "DELETE FROM users WHERE deleted_at < now() - interval '30 days'",
        r,
    );
    ok("SELECT id FROM events", r);
}

#[test]
fn sensitive_read() {
    let r = Rule::ColumnSensitiveRead;
    let m = ng("SELECT id, password_hash FROM users WHERE id = $1", r);
    assert_eq!(
        m,
        Msg::SensitiveRead {
            table: "users".into(),
            column: "password_hash".into()
        }
    );
    ng("SELECT * FROM users WHERE id = $1", r);
    ng("SELECT u.* FROM users u WHERE id = $1", r);
    ng(
        "SELECT jsonb_build_object('h', u.password_hash) FROM users u",
        r,
    );
    ng(
        "UPDATE users SET note = $1 WHERE id = $2 RETURNING password_hash",
        r,
    );
    ng("INSERT INTO users (tenant_id) VALUES ($1) RETURNING *", r);
    ok("SELECT id FROM users WHERE password_hash = $1", r);
    ok(
        "SELECT t.* FROM users u JOIN teams t ON t.id = u.team_id",
        r,
    );
    let allowed = rules_at(
        "SELECT password_hash FROM users WHERE email = $1",
        "crates/auth/src/login.rs",
        &["column"],
    );
    assert_eq!(allowed, vec![]);
}

#[test]
fn immutable_and_version() {
    let r = Rule::ColumnImmutableWrite;
    assert_eq!(
        ng("UPDATE users SET created_at = now(), version = version + 1 WHERE id = $1 AND version = $2", r),
        Msg::ImmutableWrite { table: "users".into(), column: "created_at".into() }
    );
    ng("INSERT INTO teams (id, name) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET id = EXCLUDED.id", r);
    ok("INSERT INTO teams (id, name) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name", r);
    ok("UPDATE users SET note = $1 WHERE id = $2", r);

    let v = Rule::ScopeWriteWithoutVersion;
    assert_eq!(
        ng("UPDATE users SET note = $1 WHERE id = $2", v),
        Msg::WriteWithoutVersion {
            table: "users".into(),
            column: "version".into()
        }
    );
    ok(
        "UPDATE users SET note = $1, version = version + 1 WHERE id = $2 AND version = $3",
        v,
    );
    ok(
        "UPDATE users SET note = $1 WHERE $3 = version AND id = $2",
        v,
    );
    ok("UPDATE teams SET name = $1 WHERE id = $2", v);
}

#[test]
fn table_owner() {
    let r = Rule::BoundaryTableOwner;
    assert_eq!(
        ng("SELECT id FROM audit_log WHERE id = $1", r),
        Msg::TableOwner {
            table: "audit_log".into()
        }
    );
    ng("INSERT INTO audit_log (msg) SELECT note FROM users", r);
    ok("SELECT id FROM users", r);
    let owner = rules_at(
        "SELECT id FROM audit_log WHERE id = $1",
        "crates/audit/src/repo.rs",
        &["boundary"],
    );
    assert_eq!(owner, vec![]);
}

/// Cases found in review: set operations, LEFT JOIN, CTEs, function calls, `LIMIT ALL`.
#[test]
fn set_operations_joins_and_ctes() {
    // Every arm of a UNION is a query level.
    let r = Rule::FilterRequiredPredicate;
    ng(
        "SELECT id FROM users WHERE tenant_id = $1 AND deleted_at IS NULL \
         UNION SELECT id FROM teams WHERE tenant_id = $1",
        r,
    );
    ng(
        "SELECT email FROM users WHERE tenant_id = $1 AND deleted_at IS NULL \
         UNION SELECT name FROM teams WHERE tenant_id = $1 AND email LIKE '%' || $2",
        Rule::InjectionLikeWildcard,
    );
    // A LEFT JOIN's ON does not filter the preserved side, only the nullable one.
    ng(
        "SELECT u.id FROM users u LEFT JOIN teams t ON t.id = u.team_id AND u.deleted_at IS NULL \
         WHERE u.tenant_id = $1 AND t.deleted_at IS NULL",
        r,
    );
    ok(
        "SELECT u.id FROM users u LEFT JOIN teams t ON t.id = u.team_id AND t.deleted_at IS NULL \
         WHERE u.tenant_id = $1 AND u.deleted_at IS NULL",
        r,
    );

    // Stars and bounds through CTEs and subqueries.
    let star = Rule::FetchSelectStar;
    ng("WITH x AS (SELECT * FROM users) SELECT * FROM x", star);
    ng("SELECT * FROM (SELECT * FROM users) s", star);
    ok("WITH x AS (SELECT * FROM users) SELECT id FROM x", star);
    ok("SELECT s.id FROM (SELECT * FROM users) s", star);
    let ub = Rule::FetchUnbounded;
    ng(
        "WITH x AS (SELECT msg FROM audit_log) SELECT msg FROM x",
        ub,
    );
    ng("SELECT msg FROM audit_log LIMIT ALL", ub);
    ok(
        "WITH x AS (SELECT msg FROM audit_log) SELECT msg FROM x LIMIT 5",
        ub,
    );
    ok("SELECT count(*) FROM (SELECT msg FROM audit_log) s", ub);
    ok(
        "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT n FROM r",
        ub,
    );

    // The pattern passes through concat / lower; only ESCAPE makes it safe.
    let lw = Rule::InjectionLikeWildcard;
    ng(
        "SELECT id FROM users WHERE email LIKE concat('%', $1, '%')",
        lw,
    );
    ng(
        "SELECT id FROM users WHERE email ILIKE lower('%' || $1 || '%')",
        lw,
    );
    ok(
        "SELECT id FROM users WHERE email LIKE '%' || $1 ESCAPE '!'",
        lw,
    );
    ok(
        "SELECT id FROM users WHERE email LIKE '%' || replace($1, '%', '\\%')",
        lw,
    );

    // A lock of one row by its key is not a queue; `LIMIT ALL` is no limit.
    let q = Rule::OpsForUpdateQueue;
    ok("SELECT id FROM jobs WHERE id = $1 LIMIT 1 FOR UPDATE", q);
    ok(
        "SELECT id FROM jobs WHERE state = 'x' LIMIT ALL FOR UPDATE",
        q,
    );
    ng("SELECT id FROM jobs WHERE state = $1 LIMIT 1 FOR UPDATE", q);
}

#[test]
fn row_security_integer_and_dynamic_set_config() {
    let msg = ng("SET row_security TO 0", Rule::PrivilegeRlsBypass);
    assert!(matches!(msg, Msg::RlsBypass { .. }));
    // A setting name chosen at run time may be the tenant context.
    ng(
        "SELECT set_config($1, $2, true)",
        Rule::PrivilegeTenantContextForge,
    );
    assert_eq!(
        rules_at(
            "SELECT set_config($1, $2, true)",
            "crates/db/src/tenant.rs",
            &["privilege"]
        ),
        vec![]
    );
}

#[test]
fn facts_of_writes_and_nested_locks() {
    use querylint::analyze::sql_facts;
    for sql in [
        "UPDATE users SET email = $2 WHERE tenant_id = $1",
        "DELETE FROM users WHERE tenant_id = $1",
        "INSERT INTO users (tenant_id) VALUES ($1)",
    ] {
        assert_eq!(sql_facts(sql).unwrap().tables, vec!["users"], "{sql}");
    }
    // The subquery takes its lock before the UPDATE around it.
    let f = sql_facts(
        "UPDATE users SET email = $1 WHERE id IN (SELECT id FROM teams WHERE id = $2 FOR UPDATE)",
    )
    .unwrap();
    assert_eq!(f.locks, vec!["teams", "users"]);
}

#[test]
fn drop_policy_leaves_rls_missing() {
    let mut s = Schema::default();
    let mut w = Vec::new();
    s.apply_ddl(
        "CREATE TABLE t (id int, tenant_id text);
         ALTER TABLE t ENABLE ROW LEVEL SECURITY;
         CREATE POLICY p ON t USING (tenant_id = current_setting('app.tenant_id'));
         CREATE POLICY q ON t USING (true);
         ALTER POLICY q ON t RENAME TO r;
         DROP POLICY p ON t;",
        &mut w,
    );
    assert!(s.has_policy("t"));
    s.apply_ddl("DROP POLICY IF EXISTS r ON public.t;", &mut w);
    assert!(!s.has_policy("t") && s.rls_enabled("t"));
}
