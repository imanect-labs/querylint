//! The schema pack (`schema/*`): queries that do not match the schema learned from migrations.

#![allow(clippy::expect_used)]

use querylint::{check, Msg, Rule, Schema};

fn schema() -> Schema {
    let mut s = Schema::default();
    let mut w = Vec::new();
    s.apply_ddl(
        "CREATE TABLE users (id bigserial PRIMARY KEY, email text NOT NULL, name text NOT NULL DEFAULT '',
                             team_id bigint, created timestamptz NOT NULL DEFAULT now());
         CREATE TABLE teams (id bigserial PRIMARY KEY, title text NOT NULL);
         CREATE VIEW active_users AS SELECT id FROM users;",
        &mut w,
    );
    assert!(w.is_empty(), "{w:?}");
    s
}

fn findings(sql: &str) -> Vec<(Rule, Msg)> {
    check(sql, &schema(), &[])
        .into_iter()
        .filter(|f| f.rule.pack() == "schema")
        .map(|f| (f.rule, f.msg))
        .collect()
}

fn ok(sql: &str) {
    assert_eq!(findings(sql), vec![], "should be accepted: {sql}");
}

fn ng(sql: &str, rule: Rule) -> Msg {
    let got = findings(sql);
    let found = got.iter().find(|(r, _)| *r == rule);
    assert!(found.is_some(), "should report {rule}: {sql}\ngot: {got:?}");
    found.map(|(_, m)| m.clone()).expect("checked above")
}

#[test]
fn unknown_tables() {
    let m = ng(
        "SELECT id FROM userz WHERE id = $1",
        Rule::SchemaUnknownTable,
    );
    assert_eq!(
        m,
        Msg::UnknownTable {
            table: "userz".into()
        }
    );
    ng(
        "INSERT INTO teamz (id) VALUES ($1)",
        Rule::SchemaUnknownTable,
    );
    ng("DELETE FROM teamz WHERE id = $1", Rule::SchemaUnknownTable);
    ng(
        "SELECT 1 FROM users u JOIN teamz t ON t.id = u.team_id",
        Rule::SchemaUnknownTable,
    );
    ok("SELECT id FROM users");
    ok("SELECT id FROM public.users");
    ok("SELECT id FROM active_users");
    // CTEs, other schemas and catalogs are not tables of the schema.
    ok("WITH x AS (SELECT 1 AS id) SELECT id FROM x");
    ok("SELECT relname FROM pg_catalog.pg_class");
    ok("SELECT relname FROM pg_class");
    ok("SELECT * FROM information_schema.tables");
    // `FOR UPDATE OF u` names an alias, not a table.
    ok("SELECT u.id FROM users u WHERE u.id = $1 FOR UPDATE OF u");
}

#[test]
fn unknown_columns_where_the_table_is_certain() {
    let m = ng(
        "SELECT u.emial FROM users u WHERE u.id = $1",
        Rule::SchemaUnknownColumn,
    );
    assert_eq!(
        m,
        Msg::UnknownColumn {
            table: "users".into(),
            column: "emial".into()
        }
    );
    ng(
        "INSERT INTO users (email, nmae) VALUES ($1, $2)",
        Rule::SchemaUnknownColumn,
    );
    ng(
        "UPDATE users SET nmae = $1 WHERE id = $2",
        Rule::SchemaUnknownColumn,
    );
    ng(
        "INSERT INTO users (email) VALUES ($1) ON CONFLICT (email) DO UPDATE SET name = excluded.nmae",
        Rule::SchemaUnknownColumn,
    );
    ng(
        "SELECT nmae FROM users WHERE id = $1",
        Rule::SchemaUnknownColumn,
    );
    ng(
        "UPDATE users SET name = $1 WHERE idd = $2",
        Rule::SchemaUnknownColumn,
    );
    ng(
        "DELETE FROM users WHERE emial = $1",
        Rule::SchemaUnknownColumn,
    );
    ng(
        "SELECT u.id FROM users u JOIN teams t ON t.id = u.team_id WHERE t.titel = $1",
        Rule::SchemaUnknownColumn,
    );
    ok("SELECT u.email, t.title FROM users u JOIN teams t ON t.id = u.team_id");
    ok("SELECT users.email FROM users");
    ok("SELECT ctid, xmin FROM users");
    ok("INSERT INTO users (email) VALUES ($1) ON CONFLICT (email) DO UPDATE SET name = excluded.name");
}

#[test]
fn unqualified_columns_are_only_checked_when_certain() {
    // Output aliases may be referenced later; subqueries have their own tables.
    ok("SELECT count(*) AS n FROM users ORDER BY n");
    ok("SELECT email AS e FROM users WHERE id = $1");
    ok("SELECT id FROM users WHERE team_id IN (SELECT id FROM teams WHERE title = $1)");
    // Joins and several FROM items: unqualified names are not attributed to a table.
    ok("SELECT title FROM users u JOIN teams t ON t.id = u.team_id");
    // Views' columns are not tracked.
    ok("SELECT whatever FROM active_users");
    // An unknown table's columns are unknown (the table itself is reported).
    let got = findings("SELECT x FROM nope");
    assert_eq!(got.len(), 1, "{got:?}");
}

#[test]
fn insert_missing_not_null_columns() {
    let m = ng(
        "INSERT INTO users (name) VALUES ($1)",
        Rule::SchemaInsertMissingNotNull,
    );
    assert_eq!(
        m,
        Msg::InsertMissingNotNull {
            table: "users".into(),
            columns: vec!["email".into()]
        }
    );
    ng(
        "INSERT INTO teams (id) VALUES ($1)",
        Rule::SchemaInsertMissingNotNull,
    );
    // Serial / defaulted / nullable columns may be omitted.
    ok("INSERT INTO users (email) VALUES ($1)");
    ok("INSERT INTO teams (title) VALUES ($1)");
    // Without a column list, the positional values are not checked.
    ok("INSERT INTO teams VALUES ($1, $2)");
}

#[test]
fn nothing_is_reported_without_a_schema() {
    let f = check("SELECT x FROM anything", &Schema::default(), &[]);
    assert!(f.iter().all(|f| f.rule.pack() != "schema"), "{f:?}");
}
