//! The safety pack (`safety/*`) and the correctness pack (`correctness/*`). These rules do not
//! depend on scopes. Tables: `users` (`id` primary key, `email` NOT NULL, `manager_id` nullable).

use querylint::{check, Rule, Schema};

fn schema() -> Schema {
    let mut s = Schema::default();
    let mut w = Vec::new();
    s.apply_ddl(
        "CREATE TABLE users (id uuid PRIMARY KEY, email text NOT NULL, manager_id uuid, name text);
         CREATE TABLE teams (id uuid PRIMARY KEY, lead_id uuid);",
        &mut w,
    );
    assert!(w.is_empty(), "{w:?}");
    s
}

/// Rules of the safety and correctness packs reported for `sql`.
fn rules(sql: &str) -> Vec<Rule> {
    check(sql, &schema(), &[])
        .into_iter()
        .map(|f| f.rule)
        .filter(|r| matches!(r.pack(), "safety" | "correctness"))
        .collect()
}

fn ok(sql: &str) {
    assert_eq!(rules(sql), vec![], "should be accepted: {sql}");
}

fn ng(sql: &str, rule: Rule) {
    let got = rules(sql);
    assert!(
        got.contains(&rule),
        "should report {rule}: {sql}\ngot: {got:?}"
    );
}

#[test]
fn delete_and_update_need_where() {
    ng("DELETE FROM users", Rule::SafetyDeleteWithoutWhere);
    ng("UPDATE users SET name = $1", Rule::SafetyUpdateWithoutWhere);
    ok("DELETE FROM users WHERE id = $1");
    ok("UPDATE users SET name = $1 WHERE id = $2");
    // Data-modifying CTEs and statements inside subqueries are checked too.
    ng(
        "WITH d AS (DELETE FROM users RETURNING id) SELECT count(*) FROM d",
        Rule::SafetyDeleteWithoutWhere,
    );
}

#[test]
fn truncate_and_drop_in_application_code() {
    ng("TRUNCATE users", Rule::SafetyTruncate);
    ng(
        "TRUNCATE users, teams RESTART IDENTITY",
        Rule::SafetyTruncate,
    );
    ng("DROP TABLE IF EXISTS users", Rule::SafetyDrop);
    ng("DROP INDEX users_email_idx", Rule::SafetyDrop);
    ok("SELECT 1");
}

#[test]
fn comparisons_with_null() {
    ng(
        "SELECT id FROM users WHERE manager_id = NULL",
        Rule::CorrectnessNullComparison,
    );
    ng(
        "SELECT id FROM users WHERE NULL <> manager_id",
        Rule::CorrectnessNullComparison,
    );
    ng(
        "SELECT id FROM users WHERE manager_id != NULL",
        Rule::CorrectnessNullComparison,
    );
    ng(
        "SELECT id FROM users WHERE id NOT IN ($1, NULL)",
        Rule::CorrectnessNullComparison,
    );
    ok("SELECT id FROM users WHERE manager_id IS NULL");
    ok("SELECT id FROM users WHERE manager_id IS NOT DISTINCT FROM $1");
    ok("SELECT id FROM users WHERE id IN ($1, NULL)");
    ok("UPDATE users SET manager_id = NULL WHERE id = $1");
}

#[test]
fn not_in_subquery_over_nullable_columns() {
    // `manager_id` is nullable: one NULL in it makes the NOT IN never true.
    ng(
        "SELECT id FROM users WHERE id NOT IN (SELECT manager_id FROM users)",
        Rule::CorrectnessNotInSubquery,
    );
    ng(
        "SELECT id FROM users u WHERE u.id NOT IN (SELECT t.lead_id FROM teams t)",
        Rule::CorrectnessNotInSubquery,
    );
    // Unknown column (expression, unknown table): reported, since it cannot be shown NOT NULL.
    ng(
        "SELECT id FROM users WHERE id NOT IN (SELECT coalesce(lead_id, id) FROM teams)",
        Rule::CorrectnessNotInSubquery,
    );
    // NOT NULL columns (primary key, NOT NULL) and explicit `IS NOT NULL` filters are fine.
    ok("SELECT id FROM teams WHERE lead_id NOT IN (SELECT id FROM users)");
    ok("SELECT id FROM teams WHERE lead_id NOT IN (SELECT u.email FROM users u)");
    ok("SELECT id FROM users WHERE id NOT IN (SELECT lead_id FROM teams WHERE lead_id IS NOT NULL)");
    ok("SELECT id FROM users WHERE id IN (SELECT manager_id FROM users)");
    ok("SELECT id FROM users WHERE NOT EXISTS (SELECT 1 FROM teams WHERE lead_id = users.id)");
}

#[test]
fn limit_without_order() {
    ng(
        "SELECT id FROM users LIMIT 10",
        Rule::CorrectnessLimitWithoutOrder,
    );
    ng(
        "SELECT id FROM users LIMIT $1 OFFSET $2",
        Rule::CorrectnessLimitWithoutOrder,
    );
    ng(
        "SELECT id FROM users OFFSET 5",
        Rule::CorrectnessLimitWithoutOrder,
    );
    ng(
        "SELECT id FROM users LIMIT 1 OFFSET $1",
        Rule::CorrectnessLimitWithoutOrder,
    );
    ok("SELECT id FROM users ORDER BY id LIMIT 10");
    // "Any one row" and work-queue picks are intentional.
    ok("SELECT id FROM users WHERE email = $1 LIMIT 1");
    ok("SELECT id FROM users LIMIT 10 FOR UPDATE SKIP LOCKED");
    // LIMIT inside a subquery (capped count, existence) is not the query's result order.
    ok("SELECT count(*) FROM (SELECT 1 FROM users LIMIT 100) s");
    ok("SELECT EXISTS (SELECT 1 FROM users LIMIT 5)");
}

#[test]
fn default_severities() {
    use querylint::Severity;
    assert_eq!(
        Rule::SafetyDeleteWithoutWhere.default_severity(),
        Severity::Error
    );
    assert_eq!(
        Rule::CorrectnessNullComparison.default_severity(),
        Severity::Error
    );
    assert_eq!(
        Rule::CorrectnessNotInSubquery.default_severity(),
        Severity::Warn
    );
    assert_eq!(
        Rule::CorrectnessLimitWithoutOrder.default_severity(),
        Severity::Warn
    );
}

#[test]
fn findings_have_locations_where_possible() {
    let sql = "SELECT id FROM users WHERE manager_id = NULL";
    let f = check(sql, &schema(), &[]);
    let null = f
        .iter()
        .find(|f| f.rule == Rule::CorrectnessNullComparison)
        .expect("reported");
    assert_eq!(null.location, sql.find("= NULL"));
    let sql = "DELETE FROM users";
    let f = check(sql, &schema(), &[]);
    assert_eq!(f[0].location, sql.find("users"));
    assert_eq!(f[0].table, "users");
}

// ---- Misses found by independent review (regression tests) ----

#[test]
fn every_drop_statement_is_reported() {
    for sql in [
        "DROP DATABASE prod",
        "DROP ROLE app",
        "DROP OWNED BY app",
        "DROP TABLESPACE ts",
        "DROP SUBSCRIPTION sub",
        "DROP USER MAPPING FOR app SERVER s",
    ] {
        ng(sql, Rule::SafetyDrop);
    }
}

#[test]
fn casted_nulls_and_negated_in_lists() {
    ng(
        "SELECT id FROM users WHERE manager_id = NULL::uuid",
        Rule::CorrectnessNullComparison,
    );
    ng(
        "SELECT id FROM users WHERE manager_id = CAST(NULL AS uuid)",
        Rule::CorrectnessNullComparison,
    );
    ng(
        "SELECT id FROM users WHERE NOT (id IN ($1, NULL))",
        Rule::CorrectnessNullComparison,
    );
}

#[test]
fn not_null_proof_must_be_about_the_selected_column() {
    // `b.manager_id IS NOT NULL` says nothing about `a.manager_id`.
    ng(
        "SELECT id FROM users WHERE id NOT IN (SELECT a.manager_id FROM users a, users b WHERE b.manager_id IS NOT NULL)",
        Rule::CorrectnessNotInSubquery,
    );
    ok("SELECT id FROM users WHERE id NOT IN (SELECT a.manager_id FROM users a WHERE a.manager_id IS NOT NULL)");
    ok("SELECT id FROM users WHERE id NOT IN (SELECT a.manager_id FROM users a WHERE manager_id IS NOT NULL)");
    // A CTE named like a table shadows it: the table's NOT NULL columns say nothing.
    ng(
        "WITH users AS (SELECT NULL::uuid AS id) SELECT 1 FROM teams WHERE lead_id NOT IN (SELECT id FROM users)",
        Rule::CorrectnessNotInSubquery,
    );
}
