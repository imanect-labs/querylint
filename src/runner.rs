//! Reads the config, builds the schema from migrations, and checks all SQL in the sources.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use crate::analyze::{check, Finding};
use crate::baseline::{fingerprint, Entry};
use crate::extract::{allow_reason, extract, line_comments, querylint_allow, DynamicSite, SqlSite};
use crate::message::{Lang, Msg, Warning};
use crate::rules::{Rule, Severities, Severity};
use crate::schema::{Schema, ScopeSpec};
use crate::sqlfile;

/// Config file (TOML). Paths are relative to the repository root.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Directory of migrations (`*.sql`). Applied in file-name order.
    pub migrations: String,
    /// Rust sources to check (a `git ls-files` pathspec).
    pub sources: Vec<String>,
    /// Whether to skip test files (`tests/`, `tests.rs`, `*_tests.rs`, `tests_*`).
    #[serde(default = "yes")]
    pub skip_test_files: bool,
    /// Baseline file (if absent, every finding fails).
    pub baseline: Option<String>,
    /// Output language (`en` / `ja`). If absent, falls back to `--lang`, the environment variable, then English.
    pub lang: Option<Lang>,
    /// Rule ID or pack name → severity (`off` / `warn` / `error`).
    #[serde(default)]
    pub rules: BTreeMap<String, Severity>,
    #[serde(default, rename = "scope")]
    pub scopes: Vec<ScopeSpec>,
}

fn yes() -> bool {
    true
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Config =
            toml::from_str(text).map_err(|e| format!("cannot read the configuration: {e}"))?;
        c.severities()?;
        Ok(c)
    }

    /// Severities from `[rules]` (`Err` for unknown rule names).
    pub fn severities(&self) -> Result<Severities, String> {
        Severities::new(self.rules.clone())
    }
}

/// A single finding (with its location in the source).
#[derive(Debug, Clone)]
pub struct Violation {
    pub path: String,
    pub line: usize,
    pub severity: Severity,
    pub finding: Finding,
    pub entry: Entry,
    /// The line of SQL containing the finding's location.
    pub snippet: String,
}

/// Check results.
#[derive(Debug, Default)]
pub struct Report {
    pub tables: usize,
    /// Number of scoped tables per scope.
    pub scoped: Vec<(String, usize)>,
    pub files: usize,
    pub sites: usize,
    /// Dynamic SQL calls (file, line).
    pub dynamic: Vec<(String, usize)>,
    /// Number of findings suppressed by annotations.
    pub allowed: usize,
    pub violations: Vec<Violation>,
    pub warnings: Vec<Warning>,
}

/// What is needed to check one file.
pub struct Checker<'a> {
    pub schema: &'a Schema,
    pub scopes: &'a [ScopeSpec],
    pub severities: &'a Severities,
}

/// Builds the schema from migrations.
pub fn load_schema(
    root: &Path,
    cfg: &Config,
    warnings: &mut Vec<Warning>,
) -> Result<Schema, String> {
    let dir = root.join(&cfg.migrations);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "sql"))
        .collect();
    files.sort();
    let mut schema = Schema::default();
    for f in files {
        let sql = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        let mut w = Vec::new();
        schema.apply_ddl(&sql, &mut w);
        let name = f.display().to_string();
        warnings.extend(w.into_iter().map(|m| m.in_file(&name)));
    }
    Ok(schema)
}

/// Whether the path is a test file (`tests/`, `tests.rs`, `*_tests.rs`, `tests_*`).
pub fn is_test_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    path.contains("/tests/")
        || name == "tests.rs"
        || name.ends_with("_tests.rs")
        || name.starts_with("tests_")
}

/// Checks the whole repository.
pub fn scan(root: &Path, cfg: &Config) -> Result<Report, String> {
    let mut report = Report::default();
    let schema = load_schema(root, cfg, &mut report.warnings)?;
    let severities = cfg.severities()?;
    report.tables = schema.len();
    report.scoped = cfg
        .scopes
        .iter()
        .map(|s| (s.name.clone(), schema.scoped_tables(s).len()))
        .collect();
    let out = Command::new("git")
        .arg("ls-files")
        .arg("--")
        .args(&cfg.sources)
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run git ls-files: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let checker = Checker {
        schema: &schema,
        scopes: &cfg.scopes,
        severities: &severities,
    };
    let listing = String::from_utf8_lossy(&out.stdout);
    let migrations = normalize(&cfg.migrations);
    for path in listing.lines() {
        let ext = Path::new(path).extension().and_then(|e| e.to_str());
        match ext {
            Some("rs") if !(cfg.skip_test_files && is_test_path(path)) => {
                let src = read(root, path)?;
                scan_file(path, &src, &checker, &mut report);
            }
            // Migrations define the schema; they are not application queries.
            Some("sql") if !Path::new(path).starts_with(&migrations) => {
                let src = read(root, path)?;
                scan_sql_file(path, &src, &checker, &mut report);
            }
            _ => {}
        }
    }
    Ok(report)
}

/// A relative path without `.` components (`./migrations/` → `migrations`), comparable with the
/// paths `git ls-files` prints.
fn normalize(path: &str) -> std::path::PathBuf {
    Path::new(path)
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect()
}

fn read(root: &Path, path: &str) -> Result<String, String> {
    std::fs::read_to_string(root.join(path)).map_err(|e| format!("{path}: {e}"))
}

/// Checks one Rust file and appends the results to `report`.
pub fn scan_file(path: &str, src: &str, checker: &Checker<'_>, report: &mut Report) {
    report.files += 1;
    let x = match extract(src) {
        Ok(x) => x,
        Err(e) => {
            report.warnings.push(Warning::Rust {
                file: path.to_string(),
                error: e,
            });
            return;
        }
    };
    report
        .dynamic
        .extend(x.dynamic.iter().map(|d| (path.to_string(), d.line)));
    let comments = line_comments(src);
    let mut calls: Vec<usize> = x
        .sites
        .iter()
        .map(|s| s.call_line)
        .chain(x.dynamic.iter().map(|d| d.line))
        .collect();
    calls.sort_unstable();
    let lines: Vec<&str> = src.lines().collect();
    for d in &x.dynamic {
        let site = SqlSite {
            call_line: d.line,
            sql_line: d.line,
            via_const: false,
            sql: String::new(),
        };
        let near: Vec<&str> = rust_allow_ranges(&calls, &site)
            .iter()
            .flat_map(|&(a, b)| (a.max(1)..=b).filter_map(|n| comments.get(&n)))
            .map(String::as_str)
            .collect();
        // The call's argument, and the `let` it reads: editing either changes the identity.
        let span_text = |(a, b): (usize, usize)| {
            lines
                .get(a.saturating_sub(1)..b.min(lines.len()))
                .unwrap_or_default()
                .iter()
                .map(|l| l.trim())
                .collect::<Vec<_>>()
        };
        let mut text = span_text((d.line, d.end_line));
        if let Some(b) = d.binding {
            text.extend(span_text(b));
        }
        dynamic_site(path, d, &text, &near, checker, report);
    }
    for site in &x.sites {
        let near: Vec<&str> = rust_allow_ranges(&calls, site)
            .iter()
            .flat_map(|&(a, b)| (a.max(1)..=b).filter_map(|n| comments.get(&n)))
            .map(String::as_str)
            .collect();
        check_site(path, site, &near, checker, report);
    }
}

/// Checks one `.sql` file (one query per statement) and appends the results to `report`. A file
/// that cannot be split into statements is checked as one query, so it fails as a parse error
/// (fail closed) instead of being skipped.
pub fn scan_sql_file(path: &str, src: &str, checker: &Checker<'_>, report: &mut Report) {
    report.files += 1;
    let statements = sqlfile::split(src).unwrap_or_else(|_| {
        vec![sqlfile::Statement {
            sql: src.to_string(),
            start_line: 1,
            code_line: 1,
            comments: Vec::new(),
        }]
    });
    for st in &statements {
        let site = SqlSite {
            call_line: st.code_line,
            sql_line: st.start_line,
            via_const: false,
            sql: st.sql.clone(),
        };
        let comments: Vec<&str> = st.comments.iter().map(String::as_str).collect();
        check_site(path, &site, &comments, checker, report);
    }
}

/// Records the `injection/*` finding of a call whose SQL is built at runtime. Its baseline
/// fingerprint is the source text of the call (there is no SQL to fingerprint), so it survives
/// moving the code but not editing it.
fn dynamic_site(
    path: &str,
    d: &DynamicSite,
    text: &[&str],
    comments: &[&str],
    checker: &Checker<'_>,
    report: &mut Report,
) {
    let (rule, msg) = if d.formatted {
        (Rule::InjectionFormatSql, Msg::FormatSql)
    } else {
        (Rule::InjectionDynamicSql, Msg::DynamicSql)
    };
    let severity = checker.severities.of(rule);
    if severity == Severity::Off {
        return;
    }
    let f = Finding {
        rule,
        scope: String::new(),
        table: String::new(),
        location: None,
        msg,
    };
    if allowed(comments, &f, checker.scopes) {
        report.allowed += 1;
        return;
    }
    report.violations.push(Violation {
        path: path.to_string(),
        line: d.line,
        severity,
        entry: Entry {
            path: path.to_string(),
            scope: String::new(),
            rule,
            table: String::new(),
            fingerprint: format!("src:{:016x}", fnv1a(&text.join("\n"))),
        },
        finding: f,
        snippet: clip(text.first().copied().unwrap_or("")),
    });
}

/// 64-bit FNV-1a (stable across Rust versions, unlike `DefaultHasher`).
fn fnv1a(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Checks one query and records its findings.
fn check_site(
    path: &str,
    site: &SqlSite,
    comments: &[&str],
    checker: &Checker<'_>,
    report: &mut Report,
) {
    report.sites += 1;
    let fp = fingerprint(&site.sql);
    for f in check(&site.sql, checker.schema, checker.scopes) {
        let severity = checker.severities.of(f.rule);
        if severity == Severity::Off {
            continue;
        }
        if allowed(comments, &f, checker.scopes) {
            report.allowed += 1;
            continue;
        }
        let (line, snippet) = position(site, f.location);
        report.violations.push(Violation {
            path: path.to_string(),
            line,
            severity,
            entry: Entry {
                path: path.to_string(),
                scope: f.scope.clone(),
                rule: f.rule,
                table: f.table.clone(),
                fingerprint: fp.clone(),
            },
            finding: f,
            snippet,
        });
    }
}

/// Whether an annotation on the call suppresses the finding. There are two kinds of annotation:
///
/// - `// querylint: allow(<rule ID or pack name>, ...) <reason>` (usable for any rule)
/// - For scope rules, that scope's `// <allow_marker>: allow(<reason>)` (findings for unparsable SQL
///   can be suppressed by any scope's annotation)
///
/// Only the following ranges are searched (never above the previous call's line, so annotations on another call are not picked up):
///
/// - From 3 lines before the call to the call's line
/// - If the literal starts on a line after the call, from the call's line to the literal's starting line
/// - If it refers to a `const`, from 3 lines before its definition to the definition's line (annotations on that SQL itself)
fn allowed(comments: &[&str], finding: &Finding, scopes: &[ScopeSpec]) -> bool {
    let markers: Vec<&str> = scopes
        .iter()
        .filter(|s| {
            (finding.rule.pack() == "scope" && s.name == finding.scope)
                || finding.rule == Rule::ParseError
        })
        .map(|s| s.allow_marker.as_str())
        .collect();
    let allows = |comment: &str| {
        markers.iter().any(|m| allow_reason(comment, m).is_some())
            || querylint_allow(comment)
                .is_some_and(|rules| rules.iter().any(|r| finding.rule.matches(r)))
    };
    comments.iter().any(|c| allows(c))
}

/// The lines searched for allow comments on a Rust call (see [`allowed`]).
fn rust_allow_ranges(calls: &[usize], site: &SqlSite) -> Vec<(usize, usize)> {
    // The line after the nearest call above `line` (1 if none).
    let floor = |line: usize| {
        calls
            .iter()
            .rev()
            .find(|&&c| c < line)
            .map_or(1, |&c| c + 1)
    };
    let above = |line: usize| (line.saturating_sub(3).max(floor(line)), line);
    let mut ranges = vec![above(site.call_line)];
    if site.via_const {
        ranges.push(above(site.sql_line));
    } else if site.sql_line > site.call_line {
        ranges.push((site.call_line, site.sql_line));
    }
    ranges
}

/// The source line of a finding, and the line of SQL containing its location.
fn position(site: &SqlSite, loc: Option<usize>) -> (usize, String) {
    let Some(loc) = loc.filter(|&l| l <= site.sql.len() && site.sql.is_char_boundary(l)) else {
        let first = site
            .sql
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("");
        return (site.sql_line, clip(first.trim()));
    };
    let before = &site.sql[..loc];
    let line = site.sql_line + before.matches('\n').count();
    let start = before.rfind('\n').map_or(0, |i| i + 1);
    let end = site.sql[loc..]
        .find('\n')
        .map_or(site.sql.len(), |i| loc + i);
    (line, clip(site.sql[start..end].trim()))
}

fn clip(s: &str) -> String {
    const MAX: usize = 140;
    if s.chars().count() <= MAX {
        return s.to_string();
    }
    let mut out: String = s.chars().take(MAX).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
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
        assert!(Config::parse(
            "migrations = \"m\"\nsources = []\n[rules]\n\"scope/typo\" = \"off\""
        )
        .is_err());
        let c = Config::parse(
            "migrations = \"m\"\nsources = []\nlang = \"ja\"\n[rules]\nscope = \"warn\"",
        )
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
        let a =
            "fn f(t: &str) {\n    let sql = format!(\"SELECT {t}\");\n    sqlx::query(&sql);\n}\n";
        let b =
            "fn f(t: &str) {\n    let sql = format!(\"DELETE {t}\");\n    sqlx::query(&sql);\n}\n";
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
        let (allowed, _) =
            run("/* querylint: allow(safety, scope) purge */ /* x */\nDELETE FROM t;\n");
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
}
