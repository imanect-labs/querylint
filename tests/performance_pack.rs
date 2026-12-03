//! The performance pack (`performance/*`): predicates that cannot use an index.

#![allow(clippy::expect_used)]

use querylint::{check, Msg, Rule, Schema};

fn schema() -> Schema {
    let mut s = Schema::default();
    let mut w = Vec::new();
    s.apply_ddl(
        "CREATE TABLE users (id bigserial PRIMARY KEY, email text NOT NULL, name text,
                             team_id bigint, created timestamptz, note text);
         CREATE INDEX users_email ON users (email);
         CREATE INDEX users_team ON users (team_id, created);
         CREATE INDEX users_name_trgm ON users USING gin (name gin_trgm_ops);
         CREATE TABLE teams (id bigserial PRIMARY KEY, title text, slug text);
         CREATE INDEX teams_lower_slug ON teams (lower(slug));
         CREATE INDEX teams_title ON teams (title);
         CREATE TABLE logs (msg text, at timestamptz, state text);
         CREATE INDEX logs_pending ON logs (at) WHERE state = 'pending';",
        &mut w,
    );
    assert!(w.is_empty(), "{w:?}");
    s
}

fn findings(sql: &str) -> Vec<(Rule, Msg)> {
    check(sql, &schema(), &[])
        .into_iter()
        .filter(|f| f.rule.pack() == "performance")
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
fn leading_wildcard_like() {
    let m = ng(
        "SELECT id FROM users WHERE email LIKE '%@example.com'",
        Rule::PerformanceLeadingWildcardLike,
    );
    assert_eq!(
        m,
        Msg::LeadingWildcardLike {
            column: "email".into()
        }
    );
    ng(
        "SELECT id FROM users u WHERE u.email ILIKE '%' || $1 || '%'",
        Rule::PerformanceLeadingWildcardLike,
    );
    ng(
        "SELECT id FROM users WHERE lower(email) LIKE '_x%'",
        Rule::PerformanceLeadingWildcardLike,
    );
    // Without a schema, the pattern alone is enough.
    let f = check("SELECT 1 FROM t WHERE c LIKE '%x'", &Schema::default(), &[]);
    assert!(f
        .iter()
        .any(|f| f.rule == Rule::PerformanceLeadingWildcardLike));

    ok("SELECT id FROM users WHERE email LIKE 'abc%'");
    ok("SELECT id FROM users WHERE email LIKE $1");
    ok("SELECT id FROM users WHERE email NOT LIKE '%x'");
    // A trigram index serves the pattern.
    ok("SELECT id FROM users WHERE name ILIKE '%' || $1 || '%'");
    ok("SELECT u.id FROM users u JOIN teams t ON t.id = u.team_id WHERE name LIKE '%x'");
}

#[test]
fn function_on_indexed_column() {
    let m = ng(
        "SELECT id FROM users WHERE lower(email) = lower($1)",
        Rule::PerformanceFunctionOnIndexedColumn,
    );
    assert_eq!(
        m,
        Msg::FunctionOnIndexedColumn {
            table: "users".into(),
            column: "email".into(),
            function: "lower".into()
        }
    );
    ng(
        "SELECT id FROM users u WHERE $1 = upper(u.email)",
        Rule::PerformanceFunctionOnIndexedColumn,
    );
    ng(
        "SELECT id FROM teams WHERE title::varchar = $1",
        Rule::PerformanceFunctionOnIndexedColumn,
    );
    // An expression index on the same function.
    ok("SELECT id FROM teams WHERE lower(slug) = $1");
    // Not indexed at all (that is `unindexed-filter`'s business, not this rule's).
    let got = findings("SELECT msg FROM logs WHERE lower(msg) = $1");
    assert!(
        got.iter()
            .all(|(r, _)| *r != Rule::PerformanceFunctionOnIndexedColumn),
        "{got:?}"
    );
    // Only the leading column of an index counts.
    ok("SELECT id FROM users WHERE team_id = $1 AND date(created) = $2");
    // Functions on the value side are fine.
    ok("SELECT id FROM users WHERE email = lower($1)");
}

#[test]
fn unindexed_filter() {
    let m = ng(
        "SELECT id FROM users WHERE note = $1",
        Rule::PerformanceUnindexedFilter,
    );
    assert_eq!(
        m,
        Msg::UnindexedFilter {
            table: "users".into(),
            columns: vec!["note".into()]
        }
    );
    ng(
        "UPDATE users SET name = $1 WHERE note = $2",
        Rule::PerformanceUnindexedFilter,
    );
    ng(
        "DELETE FROM logs WHERE msg = $1",
        Rule::PerformanceUnindexedFilter,
    );
    ng(
        "SELECT u.id FROM users u WHERE u.id IN (SELECT 1 FROM logs l WHERE l.msg = $1)",
        Rule::PerformanceUnindexedFilter,
    );
    // Any filter column leading an index is enough.
    ok("SELECT id FROM users WHERE email = $1 AND note = $2");
    ok("SELECT id FROM users WHERE team_id = ANY($1)");
    ok("SELECT id FROM users WHERE id IN ($1, $2) AND note IS NULL");
    // A non-leading index column does not help.
    ng(
        "SELECT id FROM users WHERE created > $1",
        Rule::PerformanceUnindexedFilter,
    );
    // A join column counts for a filtered table; a table that is only joined is not judged.
    ok("SELECT u.id FROM users u JOIN logs l ON l.msg = u.note WHERE u.email = $1");
    ok("SELECT 1 FROM users a JOIN users b USING (email) WHERE a.note = $1");
    ok("SELECT 1 FROM users a LEFT JOIN teams t ON t.id = a.team_id WHERE t.title IS NULL AND a.email = $1");
    // Joined tables: the join column counts (the probe side is indexed).
    ok("SELECT u.id FROM users u JOIN teams t ON t.id = u.team_id WHERE t.title = $1");
    // OR / NOT are not filters an index alone can serve; not reported.
    ok("SELECT id FROM users WHERE note = $1 OR email = $2");
    // A partial index whose predicate reads a filter column.
    ok("SELECT msg FROM logs WHERE state = 'pending' ORDER BY at LIMIT 10");
    // No WHERE: not a filter.
    ok("SELECT id FROM logs");
    // Unknown tables and views are not judged.
    ok("SELECT 1 FROM elsewhere WHERE x = $1");
}
