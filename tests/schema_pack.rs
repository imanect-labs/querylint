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
    // Whole-row references and aliases with column lists.
    ok("SELECT to_jsonb(u) FROM users u WHERE u.id = $1");
    ok("SELECT row_to_json(users) FROM users WHERE id = $1");
    ok("SELECT u.a, u.b FROM users AS u(a, b)");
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

fn schema_of(ddl: &str) -> Schema {
    let mut s = Schema::default();
    let mut w = Vec::new();
    s.apply_ddl(ddl, &mut w);
    assert!(w.is_empty(), "{w:?}");
    s
}

fn rules_of(ddl: &str, sql: &str) -> Vec<Rule> {
    check(sql, &schema_of(ddl), &[])
        .into_iter()
        .map(|f| f.rule)
        .filter(|r| r.pack() == "schema")
        .collect()
}

#[test]
fn derived_relations_and_migration_history() {
    // An index (or constraint) on a materialized view / CREATE TABLE AS table does not make its
    // columns "known".
    let ddl = "CREATE TABLE users (id int PRIMARY KEY, email text);
               CREATE MATERIALIZED VIEW mv AS SELECT id, email FROM users;
               CREATE UNIQUE INDEX mv_id ON mv (id);
               CREATE TABLE t2 AS SELECT id FROM users;
               ALTER TABLE t2 ADD PRIMARY KEY (id);";
    assert_eq!(
        rules_of(ddl, "SELECT id, email FROM mv WHERE id = $1"),
        vec![]
    );
    assert_eq!(rules_of(ddl, "SELECT id FROM t2 WHERE id = $1"), vec![]);
    // Renaming a view with ALTER TABLE.
    let ddl = "CREATE TABLE users (id int); CREATE VIEW v AS SELECT id FROM users;
               ALTER TABLE v RENAME TO v2;";
    assert_eq!(rules_of(ddl, "SELECT id FROM v2"), vec![]);
    assert_eq!(
        rules_of(ddl, "SELECT id FROM v"),
        vec![Rule::SchemaUnknownTable]
    );
    // Columns added to a parent reach partitions and inheritance children (not with ONLY).
    let ddl = "CREATE TABLE p (k int NOT NULL) PARTITION BY LIST (k);
               CREATE TABLE p0 PARTITION OF p FOR VALUES IN (0);
               CREATE TABLE base (k int); CREATE TABLE kid () INHERITS (base);
               ALTER TABLE p ADD COLUMN w int; ALTER TABLE base ADD COLUMN w int;
               ALTER TABLE ONLY base ADD COLUMN z int;";
    assert_eq!(rules_of(ddl, "SELECT w FROM p0 WHERE k = $1"), vec![]);
    assert_eq!(rules_of(ddl, "SELECT w FROM kid"), vec![]);
    assert_eq!(
        rules_of(ddl, "SELECT z FROM kid"),
        vec![Rule::SchemaUnknownColumn]
    );
    // ADD GENERATED ... AS IDENTITY gives the column a value.
    let ddl = "CREATE TABLE a (id int NOT NULL, v text);
               ALTER TABLE a ALTER COLUMN id ADD GENERATED BY DEFAULT AS IDENTITY;";
    assert_eq!(rules_of(ddl, "INSERT INTO a (v) VALUES ($1)"), vec![]);
    // A BEFORE INSERT trigger may fill NOT NULL columns (also on partitions); AFTER cannot.
    let ddl = "CREATE TABLE o (id int, user_id int NOT NULL);
               CREATE TRIGGER o_fill BEFORE INSERT ON o FOR EACH ROW EXECUTE FUNCTION fill();
               CREATE TABLE q (id int, user_id int NOT NULL);
               CREATE TRIGGER q_log AFTER INSERT ON q FOR EACH ROW EXECUTE FUNCTION log();";
    assert_eq!(rules_of(ddl, "INSERT INTO o (id) VALUES ($1)"), vec![]);
    assert_eq!(
        rules_of(ddl, "INSERT INTO q (id) VALUES ($1)"),
        vec![Rule::SchemaInsertMissingNotNull]
    );
}

#[test]
fn nothing_is_reported_without_a_schema() {
    let f = check("SELECT x FROM anything", &Schema::default(), &[]);
    assert!(f.iter().all(|f| f.rule.pack() != "schema"), "{f:?}");
}
