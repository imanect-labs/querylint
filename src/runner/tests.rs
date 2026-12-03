//! Unit tests of the runner.
use std::collections::BTreeMap;

use super::*;

fn scopes() -> Vec<ScopeSpec> {
    vec![ScopeSpec {
        name: "tenant".into(),
        columns: vec!["tenant_id".into()],
        anchor_functions: vec![],
        allow_marker: "tenant-sql".into(),
        exclude_tables: BTreeMap::new(),
    }]
}

fn schema() -> Schema {
    let mut s = Schema::default();
    s.add_table("t", ["id", "tenant_id"]);
    s
}

fn scan(path: &str, src: &str, severities: &Severities) -> Report {
    let (schema, scopes) = (schema(), scopes());
    let checker = Checker {
        schema: &schema,
        scopes: &scopes,
        severities,
        policy: &Policy::default(),
    };
    let mut r = Report::default();
    scan_file(path, src, &checker, &mut r);
    r
}

/// These tests specify the scope pack and allow comments; the other packs are turned off so
/// that `DELETE FROM t` fixtures are not also reported by `safety/*`.
fn only_scope(mut m: BTreeMap<String, Severity>) -> Severities {
    m.entry("safety".into()).or_insert(Severity::Off);
    m.entry("correctness".into()).or_insert(Severity::Off);
    m.entry("performance".into()).or_insert(Severity::Off);
    m.entry("injection".into()).or_insert(Severity::Off);
    Severities::new(m).unwrap()
}

fn default_scan(path: &str, src: &str) -> Report {
    scan(path, src, &only_scope(BTreeMap::new()))
}

#[test]
fn config_parses_and_validates_rules() {
    assert!(Config::parse("migrations = \"m\"\nsources = []\nbogus = 1").is_err());
    assert!(
        Config::parse("migrations = \"m\"\nsources = []\n[rules]\n\"scope/typo\" = \"off\"")
            .is_err()
    );
    let c =
        Config::parse("migrations = \"m\"\nsources = []\nlang = \"ja\"\n[rules]\nscope = \"warn\"")
            .unwrap();
    assert_eq!(c.lang, Some(Lang::Ja));
    assert_eq!(
        c.severities().unwrap().of(Rule::ScopeTruncate),
        Severity::Warn
    );
    let c = Config::parse(
        "migrations = \"m\"\nsources = [\"a\"]\n[[scope]]\nname = \"tenant\"\ncolumns = [\"tenant_id\"]\nallow_marker = \"tenant-sql\"\n",
    )
    .unwrap();
    assert!(c.skip_test_files);
    assert!(c.baseline.is_none());
}

#[test]
fn scan_file_reports_and_honours_allow() {
    let src = "fn f() {\n    sqlx::query(\"SELECT id\\nFROM t WHERE id = $1\");\n    // tenant-sql: allow(cross-tenant maintenance)\n    sqlx::query(\"DELETE FROM t\");\n    sqlx::query(&x);\n}\n";
    let r = default_scan("crates/a/src/x.rs", src);
    assert_eq!(r.sites, 2);
    assert_eq!(r.allowed, 1);
    assert_eq!(r.dynamic, vec![("crates/a/src/x.rs".to_string(), 5)]);
    assert_eq!(r.violations.len(), 1);
    let v = &r.violations[0];
    assert_eq!(v.line, 3);
    assert_eq!(v.snippet, "FROM t WHERE id = $1");
}

#[test]
fn allow_does_not_bleed_into_neighbouring_calls() {
    // An annotation applies only to the call right after it, not to the next call or to calls using the const below.
    let src = "fn a() { sqlx::query(WIPE); }\nfn g() {\n    // tenant-sql: allow(GC)\n    sqlx::query(\"DELETE FROM t WHERE id = $1\");\n    sqlx::query(\"DELETE FROM t\");\n}\nconst WIPE: &str = \"DELETE FROM t\";\n";
    let r = default_scan("x.rs", src);
    assert_eq!(r.sites, 3);
    assert_eq!(r.allowed, 1, "{:?}", r.violations);
    let lines: Vec<usize> = r.violations.iter().map(|v| v.line).collect();
    // A finding on a const is reported on the definition line holding the SQL (7).
    assert_eq!(lines, vec![7, 5]);
    // An annotation on a const definition applies to calls that use that const.
    let src = "fn a() { sqlx::query(WIPE); }\n// tenant-sql: allow(cleanup across all tenants)\nconst WIPE: &str = \"DELETE FROM t\";\n";
    let r = default_scan("y.rs", src);
    assert_eq!((r.allowed, r.violations.len()), (1, 0));
}

#[test]
fn dynamic_sql_is_reported_by_kind_and_honours_allow() {
    let src = "fn f(t: &str, q: &str) {\n    sqlx::query(&format!(\"SELECT 1 FROM {t}\"));\n    sqlx::query(q);\n    // querylint: allow(injection/format-sql) table name from a fixed list\n    sqlx::query(&format!(\"SELECT 1 FROM {t}\"));\n}\n";
    let r = scan("d.rs", src, &Severities::default());
    let got: Vec<(usize, Rule, Severity)> = r
        .violations
        .iter()
        .map(|v| (v.line, v.finding.rule, v.severity))
        .collect();
    assert_eq!(
        got,
        vec![
            (2, Rule::InjectionFormatSql, Severity::Error),
            (3, Rule::InjectionDynamicSql, Severity::Warn),
        ]
    );
    assert_eq!(r.allowed, 1);
    assert_eq!(
        r.violations[0].snippet,
        "sqlx::query(&format!(\"SELECT 1 FROM {t}\"));"
    );
    // Editing the `let` a call reads changes its identity.
    let a = "fn f(t: &str) {\n    let sql = format!(\"SELECT {t}\");\n    sqlx::query(&sql);\n}\n";
    let b = "fn f(t: &str) {\n    let sql = format!(\"DELETE {t}\");\n    sqlx::query(&sql);\n}\n";
    let (ra, rb) = (
        scan("e.rs", a, &Severities::default()),
        scan("e.rs", b, &Severities::default()),
    );
    assert_ne!(ra.violations[0].entry, rb.violations[0].entry);
    // The fingerprint follows the source line, not the line number.
    let moved = scan("d.rs", &format!("\n\n{src}"), &Severities::default());
    assert_eq!(moved.violations[0].entry, r.violations[0].entry);
    assert_eq!(moved.violations[0].line, 4);
}

#[test]
fn allow_inside_a_string_does_not_count() {
    let src = "fn f() {\n    sqlx::query(\"SELECT tenant_id, '// tenant-sql: allow(example)' FROM t\");\n}\n";
    let r = default_scan("z.rs", src);
    assert_eq!((r.allowed, r.violations.len()), (0, 1));
}

#[test]
fn unreadable_source_is_a_warning() {
    let r = default_scan("x.rs", "fn (");
    assert_eq!(r.warnings.len(), 1);
}

#[test]
fn severities_and_generic_allow() {
    let src = "fn f() {\n    sqlx::query(\"DELETE FROM t\");\n    // querylint: allow(scope/missing-predicate) nightly purge\n    sqlx::query(\"DELETE FROM t WHERE id = $1\");\n    // querylint: allow(scope)\n    sqlx::query(\"SELECT id FROM t\");\n}\n";
    let r = default_scan("a.rs", src);
    // An annotation without a reason has no effect.
    assert_eq!(r.allowed, 1);
    assert_eq!(r.violations.len(), 2);
    assert!(r.violations.iter().all(|v| v.severity == Severity::Error));
    let mut m = BTreeMap::new();
    m.insert("scope/missing-predicate".to_string(), Severity::Warn);
    let r = scan("a.rs", src, &only_scope(m));
    assert!(r.violations.iter().all(|v| v.severity == Severity::Warn));
    let mut m = BTreeMap::new();
    m.insert("scope".to_string(), Severity::Off);
    let r = scan("a.rs", src, &only_scope(m));
    assert_eq!((r.violations.len(), r.allowed), (0, 0));
}

#[test]
fn sql_files_report_lines_and_honour_sql_comments() {
    let (schema, scopes) = (schema(), scopes());
    let severities = only_scope(BTreeMap::new());
    let checker = Checker {
        schema: &schema,
        scopes: &scopes,
        severities: &severities,
        policy: &Policy::default(),
    };
    let src = "-- name: ok :one\nSELECT id FROM t WHERE tenant_id = $1;\n\n-- name: leak :many\nSELECT id\nFROM t;\n-- querylint: allow(scope) nightly report\nSELECT count(*) FROM t;\nSELECT 1 FROM t; -- tenant-sql: allow(trailing comment of this statement)\nDELETE FROM t;\n";
    let mut r = Report::default();
    scan_sql_file("queries/users.sql", src, &checker, &mut r);
    assert_eq!((r.files, r.sites), (1, 5));
    // An allow comment covers the statement below it, or the statement on its own line
    // (trailing); it never carries over to the next statement (`DELETE FROM t`).
    let lines: Vec<usize> = r.violations.iter().map(|v| v.line).collect();
    assert_eq!(lines, vec![6, 10], "{:?}", r.violations);
    assert_eq!(r.allowed, 2);
    assert_eq!(r.violations[0].snippet, "FROM t");
    let mut r = Report::default();
    scan_sql_file("bad.sql", "SELECT 'unterminated", &checker, &mut r);
    assert_eq!(r.warnings.len() + r.violations.len(), 1, "{r:?}");
}

#[test]
fn sql_allow_comments_belong_to_one_statement() {
    let (schema, scopes) = (schema(), scopes());
    let mut m = BTreeMap::new();
    m.insert("performance".to_string(), Severity::Off);
    let severities = Severities::new(m).unwrap();
    let checker = Checker {
        schema: &schema,
        scopes: &scopes,
        severities: &severities,
        policy: &Policy::default(),
    };
    let run = |src: &str| {
        let mut r = Report::default();
        scan_sql_file("q.sql", src, &checker, &mut r);
        let rules: Vec<(usize, Rule)> = r
            .violations
            .iter()
            .map(|v| (v.line, v.finding.rule))
            .collect();
        (r.allowed, rules)
    };
    // A trailing comment belongs to the statement it ends, not to the first one on the line.
    let (allowed, v) =
        run("DELETE FROM t WHERE tenant_id = $1 AND id = $2; DELETE FROM t; -- querylint: allow(safety, scope) purge\n");
    assert_eq!((allowed, v), (2, vec![]));
    let (_, v) =
        run("DELETE FROM t; SELECT 1; -- querylint: allow(safety, scope) for the select\n");
    assert!(v.contains(&(1, Rule::SafetyDeleteWithoutWhere)), "{v:?}");
    // A block comment needs a reason too.
    let (allowed, v) = run("/* querylint: allow(safety) */\nDELETE FROM t;\n");
    assert_eq!(allowed, 0);
    assert!(v.contains(&(2, Rule::SafetyDeleteWithoutWhere)), "{v:?}");
    // Two comments on one line: neither hides the other.
    let (allowed, _) = run("/* querylint: allow(safety, scope) purge */ /* x */\nDELETE FROM t;\n");
    assert_eq!(allowed, 2);
}

#[test]
fn unsplittable_sql_files_fail_closed() {
    let (schema, scopes) = (schema(), scopes());
    let severities = Severities::default();
    let checker = Checker {
        schema: &schema,
        scopes: &scopes,
        severities: &severities,
        policy: &Policy::default(),
    };
    let mut r = Report::default();
    scan_sql_file(
        "a.sql",
        "DELETE FROM t;\nDROP TABLE t;\nSELECT $$oops\n",
        &checker,
        &mut r,
    );
    assert!(
        r.violations
            .iter()
            .any(|v| v.finding.rule == Rule::ParseError && v.severity == Severity::Error),
        "{r:?}"
    );
}

#[test]
fn test_paths() {
    assert!(is_test_path("crates/a/tests/x.rs"));
    assert!(is_test_path("crates/a/src/tests.rs"));
    assert!(is_test_path("crates/a/src/foo_tests.rs"));
    assert!(is_test_path("crates/a/src/tests_foo.rs"));
    assert!(!is_test_path("crates/a/src/contest.rs"));
}

#[test]
fn clip_long_lines() {
    assert_eq!(clip("abc"), "abc");
    assert_eq!(clip(&"あ".repeat(200)).chars().count(), 141);
}
