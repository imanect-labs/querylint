//! Behavior of the decision engine (`check`). Tables are users / orders (with tenant_id and org) and countries (global).

use std::collections::BTreeMap;

use querylint::{Finding, Msg, Rule, Schema, ScopeSpec};

/// [`querylint::check`] limited to the packs this file specifies (scope and syntax).
fn check(sql: &str, schema: &Schema, scopes: &[ScopeSpec]) -> Vec<Finding> {
    querylint::check(sql, schema, scopes)
        .into_iter()
        .filter(|f| matches!(f.rule.pack(), "scope" | "syntax"))
        .collect()
}

fn scope(name: &str, cols: &[&str]) -> ScopeSpec {
    ScopeSpec {
        name: name.into(),
        columns: cols.iter().map(|c| (*c).to_string()).collect(),
        anchor_functions: vec!["current_tenant".into()],
        allow_marker: format!("{name}-sql"),
        exclude_tables: BTreeMap::new(),
    }
}

fn schema() -> Schema {
    let mut s = Schema::default();
    s.add_table("users", ["id", "tenant_id", "org", "name"]);
    s.add_table("orders", ["id", "tenant_id", "org", "user_id", "amount"]);
    s.add_table("folder", ["id", "tenant_id", "parent_id"]);
    s.add_table("countries", ["code", "name"]);
    s
}

/// Checks with the tenant scope only and returns the list of (rule, table).
fn tenant(sql: &str) -> Vec<(Rule, String)> {
    let s = schema();
    check(sql, &s, &[scope("tenant", &["tenant_id"])])
        .into_iter()
        // This file specifies the scope pack; the safety and correctness packs are in tests/packs.rs.
        .filter(|f| matches!(f.rule.pack(), "scope" | "syntax"))
        .map(|f| (f.rule, f.table))
        .collect()
}

fn ok(sql: &str) {
    assert_eq!(tenant(sql), vec![], "should be allowed: {sql}");
}

fn ng(sql: &str, rule: Rule, table: &str) {
    let got = tenant(sql);
    assert!(
        got.iter().any(|(r, t)| *r == rule && t == table),
        "should report {rule:?} `{table}`: {sql}\ngot: {got:?}"
    );
}

#[test]
fn where_predicate_semantics() {
    ok("SELECT id, name FROM users WHERE tenant_id = $1");
    ok("SELECT id FROM users WHERE tenant_id = $1 AND id = $2");
    ok("SELECT id FROM users WHERE $1 = tenant_id");
    ok("SELECT id FROM users WHERE tenant_id = $1::text");
    ok("SELECT id FROM users WHERE tenant_id = current_tenant()");
    ok("SELECT id FROM users u WHERE (u.tenant_id, u.id) = ($1, $2)");
    ok("SELECT id FROM public.users WHERE tenant_id = $1");
    ng(
        "SELECT id FROM users WHERE id = $2",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id = $1 OR id = $2",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id != $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id IS NOT NULL",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id = $1 OR 1 = 1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id = ANY($1)",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id = 'acme'",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE NOT (tenant_id <> $1)",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng("SELECT id FROM users", Rule::ScopeMissingPredicate, "users");
}

#[test]
fn global_tables_need_nothing() {
    ok("SELECT code FROM countries");
    ok("SELECT 1");
    ok("SELECT relname FROM pg_catalog.pg_class");
}

#[test]
fn join_propagation() {
    ng(
        "SELECT u.name, o.amount FROM users u JOIN orders o ON u.id = o.user_id WHERE u.tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    ok("SELECT u.name, o.amount FROM users u JOIN orders o ON u.id = o.user_id AND u.tenant_id = o.tenant_id WHERE u.tenant_id = $1");
    ok("SELECT 1 FROM users u, orders o WHERE o.tenant_id = u.tenant_id AND u.tenant_id = $1");
    ok("SELECT 1 FROM users u JOIN orders o USING (tenant_id) WHERE u.tenant_id = $1");
    ok("SELECT 1 FROM users u JOIN orders o USING (tenant_id) WHERE tenant_id = $1");
    // Outer join: the ON condition applies only to the right side of a LEFT JOIN.
    ok("SELECT 1 FROM users u LEFT JOIN orders o ON o.user_id = u.id AND o.tenant_id = $1 WHERE u.tenant_id = $1");
    ng(
        "SELECT 1 FROM users u LEFT JOIN orders o ON o.user_id = u.id AND u.tenant_id = $1 AND o.tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT 1 FROM users u FULL JOIN orders o ON o.tenant_id = $1 AND u.tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    ng(
        "SELECT 1 FROM users NATURAL JOIN orders WHERE users.tenant_id = $1",
        Rule::ScopeUnsupported,
        "orders",
    );
}

#[test]
fn ambiguous_or_unknown_columns_fail_closed() {
    // An unqualified tenant_id present in two tables is ambiguous (PostgreSQL errors too), so it is not a condition.
    ng(
        "SELECT 1 FROM users, orders WHERE tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    // With a reference whose columns are unknown (a function), we cannot tell which table an unqualified column belongs to.
    ok("SELECT 1 FROM users u, unnest($2::text[]) AS x(id) WHERE u.tenant_id = $1 AND u.id = x.id");
}

#[test]
fn subqueries_are_judged_independently() {
    // Conditions outside do not protect tables inside a subquery.
    ng(
        "SELECT id FROM users WHERE tenant_id = $1 AND id IN (SELECT user_id FROM orders)",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    // Correlated: being equal to a bound outer column is enough.
    ok("SELECT id FROM users u WHERE u.tenant_id = $1 AND EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id AND o.tenant_id = u.tenant_id)");
    // Correlation does not help if the outer side is not bound.
    ng(
        "SELECT id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.tenant_id = u.tenant_id)",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    // Subquery in FROM. Being equal to a derived table that outputs only bound columns is enough.
    ok("SELECT 1 FROM (SELECT id, tenant_id FROM users WHERE tenant_id = $1) d JOIN orders o ON o.user_id = d.id AND o.tenant_id = d.tenant_id");
    ok("SELECT 1 FROM (SELECT * FROM users WHERE tenant_id = $1) d JOIN orders o ON o.tenant_id = d.tenant_id");
    ng(
        "SELECT 1 FROM (SELECT id FROM users) d",
        Rule::ScopeMissingPredicate,
        "users",
    );
    // Scalar subqueries, inside the target list.
    ng(
        "SELECT (SELECT count(*) FROM orders) FROM users WHERE tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "orders",
    );
}

#[test]
fn lateral_sees_same_level() {
    ok("SELECT e.id FROM users r CROSS JOIN LATERAL (SELECT id FROM orders WHERE tenant_id = r.tenant_id AND user_id = r.id) e WHERE r.tenant_id = $1");
    ng(
        "SELECT e.id FROM users r CROSS JOIN LATERAL (SELECT id FROM orders WHERE user_id = r.id) e WHERE r.tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    ng(
        "SELECT e.id FROM users r CROSS JOIN LATERAL (SELECT id FROM orders WHERE tenant_id = r.tenant_id) e",
        Rule::ScopeMissingPredicate,
        "orders",
    );
}

#[test]
fn any_scope_column_suffices() {
    let mut s = Schema::default();
    s.add_table("rec", ["tenant_id", "tenant_int", "id"]);
    let sc = [scope("tenant", &["tenant_id", "tenant_int"])];
    assert_eq!(
        check("SELECT id FROM rec WHERE tenant_int = $1", &s, &sc),
        [] as [querylint::Finding; 0]
    );
    assert_eq!(
        check("SELECT id FROM rec WHERE tenant_id = $1", &s, &sc),
        [] as [querylint::Finding; 0]
    );
    assert_eq!(
        check("INSERT INTO rec (tenant_int, id) VALUES ($1, $2)", &s, &sc),
        [] as [querylint::Finding; 0]
    );
    let f = check(
        "INSERT INTO rec (tenant_id, tenant_int, id) VALUES ($1, 3, $2)",
        &s,
        &sc,
    );
    assert_eq!(f.len(), 1);
    assert!(
        matches!(&f[0].msg, Msg::InsertUnbound { columns, .. } if columns == &["tenant_int"]),
        "{:?}",
        f[0].msg
    );
    let f = check(
        "UPDATE rec SET tenant_int = 1 WHERE tenant_id = $1",
        &s,
        &sc,
    );
    assert_eq!(
        f.iter().map(|x| x.rule).collect::<Vec<_>>(),
        vec![Rule::ScopeColumnWrite]
    );
}

#[test]
fn ctes() {
    ok("WITH x AS (SELECT id, tenant_id FROM users WHERE tenant_id = $1) SELECT o.id FROM x JOIN orders o ON o.tenant_id = x.tenant_id");
    ng(
        "WITH x AS (SELECT id FROM users) SELECT id FROM x",
        Rule::ScopeMissingPredicate,
        "users",
    );
    // Renaming columns.
    ok("WITH x(t) AS (SELECT tenant_id FROM users WHERE tenant_id = $1) SELECT 1 FROM orders o, x WHERE o.tenant_id = x.t");
    // A same-named reference inside a non-recursive CTE refers to the base table.
    ng(
        "WITH users AS (SELECT * FROM users) SELECT 1 FROM users",
        Rule::ScopeMissingPredicate,
        "users",
    );
}

#[test]
fn recursive_cte_fixpoint() {
    ok("WITH RECURSIVE t AS (
          SELECT id, tenant_id FROM folder WHERE id = $2 AND tenant_id = $1
          UNION ALL
          SELECT f.id, f.tenant_id FROM folder f JOIN t ON f.parent_id = t.id AND f.tenant_id = t.tenant_id
        ) SELECT id FROM t");
    ng(
        "WITH RECURSIVE t AS (
          SELECT id, tenant_id FROM folder WHERE id = $2 AND tenant_id = $1
          UNION ALL
          SELECT f.id, f.tenant_id FROM folder f JOIN t ON f.parent_id = t.id
        ) SELECT id FROM t",
        Rule::ScopeMissingPredicate,
        "folder",
    );
}

#[test]
fn set_operations_need_every_branch() {
    ok("SELECT id FROM users WHERE tenant_id = $1 UNION SELECT id FROM orders WHERE tenant_id = $1");
    ng(
        "SELECT id FROM users WHERE tenant_id = $1 UNION SELECT id FROM orders",
        Rule::ScopeMissingPredicate,
        "orders",
    );
}

#[test]
fn insert_rules() {
    ok("INSERT INTO users (id, tenant_id, name) VALUES ($1, $2, $3)");
    ok("INSERT INTO users (id, tenant_id) VALUES ($1, $2), ($3, $2)");
    ok("INSERT INTO countries VALUES ('jp', 'Japan')");
    ng(
        "INSERT INTO users (id, name) VALUES ($1, $2)",
        Rule::ScopeInsertUnbound,
        "users",
    );
    ng(
        "INSERT INTO users VALUES ($1, $2, $3, $4)",
        Rule::ScopeInsertUnbound,
        "users",
    );
    ng(
        "INSERT INTO users (id, tenant_id) VALUES ($1, 'acme')",
        Rule::ScopeInsertUnbound,
        "users",
    );
    ng(
        "INSERT INTO users DEFAULT VALUES",
        Rule::ScopeInsertUnbound,
        "users",
    );
    // INSERT ... SELECT: whether the inserted values are bound columns. References on the reading side are also checked.
    ok("INSERT INTO orders (id, tenant_id, user_id) SELECT $3, u.tenant_id, u.id FROM users u WHERE u.tenant_id = $1");
    ok("INSERT INTO orders (id, tenant_id) SELECT $3, $1 FROM countries");
    ng(
        "INSERT INTO orders (id, tenant_id) SELECT id, tenant_id FROM users",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "INSERT INTO orders (id, tenant_id) SELECT id, tenant_id FROM users",
        Rule::ScopeInsertUnbound,
        "orders",
    );
}

#[test]
fn on_conflict_rules() {
    ok("INSERT INTO users (id, tenant_id, name) VALUES ($1, $2, $3) ON CONFLICT (tenant_id, id) DO UPDATE SET name = excluded.name");
    ok("INSERT INTO users (id, tenant_id) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING");
    ng(
        "INSERT INTO users (id, tenant_id, name) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET name = excluded.name",
        Rule::ScopeConflictTarget,
        "users",
    );
    ng(
        "INSERT INTO users (id, tenant_id) VALUES ($1, $2) ON CONFLICT ON CONSTRAINT users_pkey DO UPDATE SET name = 'x'",
        Rule::ScopeConflictTarget,
        "users",
    );
    ng(
        "INSERT INTO users (id, tenant_id) VALUES ($1, $2) ON CONFLICT (tenant_id, id) DO UPDATE SET tenant_id = excluded.tenant_id",
        Rule::ScopeColumnWrite,
        "users",
    );
}

#[test]
fn update_and_delete_rules() {
    ok("UPDATE users SET name = $3 WHERE tenant_id = $1 AND id = $2");
    ng(
        "UPDATE users SET name = $3 WHERE id = $2",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "UPDATE users SET name = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "UPDATE users SET tenant_id = $3 WHERE tenant_id = $1",
        Rule::ScopeColumnWrite,
        "users",
    );
    ok("UPDATE orders o SET amount = 0 FROM users u WHERE u.id = o.user_id AND u.tenant_id = $1 AND o.tenant_id = u.tenant_id");
    ng(
        "UPDATE orders o SET amount = 0 FROM users u WHERE u.id = o.user_id AND o.tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ok("DELETE FROM users WHERE tenant_id = $1 AND id = $2");
    ng(
        "DELETE FROM users WHERE id = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng("DELETE FROM users", Rule::ScopeMissingPredicate, "users");
    ok("DELETE FROM orders o USING users u WHERE o.user_id = u.id AND u.tenant_id = $1 AND o.tenant_id = $1");
    // Subquery inside UPDATE's SET.
    ng(
        "UPDATE users SET name = (SELECT max(id) FROM orders) WHERE tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "orders",
    );
}

#[test]
fn returning_and_data_modifying_ctes() {
    ok("WITH d AS (DELETE FROM users WHERE tenant_id = $1 AND id = $2 RETURNING id, tenant_id) SELECT o.id FROM orders o JOIN d ON o.tenant_id = d.tenant_id");
    ng(
        "WITH d AS (DELETE FROM users WHERE id = $2 RETURNING id) SELECT id FROM d",
        Rule::ScopeMissingPredicate,
        "users",
    );
}

#[test]
fn unsupported_statements_fail_closed() {
    ng("TRUNCATE users", Rule::ScopeTruncate, "users");
    ng(
        "LOCK TABLE users IN SHARE MODE",
        Rule::ScopeUnsupported,
        "users",
    );
    ng(
        "MERGE INTO users u USING orders o ON u.id = o.user_id WHEN MATCHED THEN DELETE",
        Rule::ScopeUnsupported,
        "users",
    );
    ok("LOCK TABLE countries");
    ok("SELECT id FROM users WHERE tenant_id = $1 FOR UPDATE OF users");
    ok("EXPLAIN SELECT id FROM users WHERE tenant_id = $1");
    ng(
        "EXPLAIN SELECT id FROM users",
        Rule::ScopeMissingPredicate,
        "users",
    );
}

#[test]
fn parse_error_is_reported_once() {
    let s = schema();
    let f = check(
        "SELECT FROM WHERE (",
        &s,
        &[scope("tenant", &["tenant_id"]), scope("org", &["org"])],
    );
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, Rule::ParseError);
    assert_eq!(f[0].scope, "");
}

#[test]
fn scopes_are_independent() {
    let s = schema();
    let scopes = [scope("tenant", &["tenant_id"]), scope("org", &["org"])];
    let scope_findings = |sql: &str| -> Vec<querylint::Finding> {
        check(sql, &s, &scopes)
            .into_iter()
            .filter(|f| f.rule.pack() == "scope")
            .collect()
    };
    let f = scope_findings("SELECT id FROM users WHERE tenant_id = $1");
    assert_eq!(f.len(), 1);
    assert_eq!(
        (f[0].rule, f[0].scope.as_str()),
        (Rule::ScopeMissingPredicate, "org")
    );
    let f = check(
        "SELECT id FROM users WHERE tenant_id = $1 AND org = $2",
        &s,
        &scopes,
    );
    assert!(f.is_empty(), "{f:?}");
    assert!(f.iter().all(|x| x.location.is_some()));
}

#[test]
fn findings_carry_locations() {
    let s = schema();
    let sql = "SELECT 1 FROM countries c JOIN users u ON true";
    let f = check(sql, &s, &[scope("tenant", &["tenant_id"])]);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].location, sql.find("users"));
}

// ---- Misses found by independent review (regression tests) ----

#[test]
fn column_side_cast_is_not_a_condition() {
    // Lossy casts (first character, boolean) can match multiple tenants. Casts on the column side are not accepted.
    ng(
        "SELECT id FROM users WHERE tenant_id::varchar(1) = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT 1 FROM users u WHERE u.tenant_id = $1 AND EXISTS (SELECT 1 FROM orders o WHERE o.tenant_id = u.tenant_id::varchar(1))",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    // Casts on the parameter side are accepted as before.
    ok("SELECT id FROM users WHERE tenant_id = $1::text");
}

#[test]
fn do_blocks_fail_closed() {
    ng(
        "DO $$ BEGIN DELETE FROM users; END $$",
        Rule::ScopeUnsupported,
        "",
    );
}

#[test]
fn second_scope_column_is_not_implied() {
    // A reference filtered only by tenant_int does not have tenant_id bound (no constraint guarantees the two columns match).
    let mut s = Schema::default();
    s.add_table("dt", ["tenant_id", "tenant_int", "id"]);
    s.add_table("secrets", ["tenant_id", "body"]);
    let sc = [scope("tenant", &["tenant_id", "tenant_int"])];
    for sql in [
        "SELECT * FROM dt d WHERE d.tenant_int = $1 AND EXISTS (SELECT 1 FROM secrets s WHERE s.tenant_id = d.tenant_id)",
        "SELECT s.* FROM (SELECT tenant_id FROM dt WHERE tenant_int = $1) x JOIN secrets s ON s.tenant_id = x.tenant_id",
        "INSERT INTO secrets (tenant_id, body) SELECT tenant_id, 'x' FROM dt WHERE tenant_int = $1",
    ] {
        let f = check(sql, &s, &sc);
        assert!(f.iter().any(|x| x.table == "secrets"), "should report secrets: {sql}\n{f:?}");
    }
    // Propagating through the same column passes.
    assert_eq!(check(
        "SELECT * FROM dt d WHERE d.tenant_id = $1 AND EXISTS (SELECT 1 FROM secrets s WHERE s.tenant_id = d.tenant_id)",
        &s,
        &sc
    ), [] as [querylint::Finding; 0]);
}

#[test]
fn star_with_using_is_unknown() {
    // USING's merged columns come first in *, so ordering by table column order would misplace them (treated as unknown).
    ng(
        "INSERT INTO orders (id, tenant_id, org, user_id, amount) SELECT * FROM users u JOIN countries c USING (name) WHERE u.tenant_id = $1",
        Rule::ScopeInsertUnbound,
        "orders",
    );
}

#[test]
fn base_table_column_aliases_fail_closed() {
    // A column alias on a base table changes the column mapping (p.tenant_id may refer to a different column), so it is not analyzed.
    ng(
        "SELECT * FROM users AS p(a, b, tenant_id) WHERE p.tenant_id = $1",
        Rule::ScopeUnsupported,
        "users",
    );
}
