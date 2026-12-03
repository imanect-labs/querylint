//! Reads the config, builds the schema from migrations, and checks all SQL in the sources.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

mod migrations;
mod rust_rules;

use crate::analyze::{check_in, Context, Finding};
use crate::baseline::{fingerprint, Entry};
use crate::calls::call_facts;
use crate::extract::{allow_reason, extract, line_comments, querylint_allow, DynamicSite, SqlSite};
use crate::message::{Lang, Msg, Warning};
use crate::policy::Policy;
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
    /// Project conventions the policy-driven rules check against.
    #[serde(default)]
    pub policy: Policy,
}

fn yes() -> bool {
    true
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Config =
            toml::from_str(text).map_err(|e| format!("cannot read the configuration: {e}"))?;
        c.severities()?;
        c.policy.validate()?;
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
    /// Row locks taken by each call (for `ops/lock-order`, judged across files).
    pub locks: Vec<rust_rules::LockUse>,
}

/// What is needed to check one file.
pub struct Checker<'a> {
    pub schema: &'a Schema,
    pub scopes: &'a [ScopeSpec],
    pub severities: &'a Severities,
    pub policy: &'a Policy,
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
    let severities = cfg.severities()?;
    let schema = migrations::load(root, cfg, &severities, &mut report)?;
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
        policy: &cfg.policy,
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
    rust_rules::report_lock_order(&checker, &mut report);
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
    let facts = call_facts(src).unwrap_or_default();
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
        let extra = rust_rules::site_findings(
            path,
            site,
            facts.get(&site.call_line),
            &near,
            checker,
            report,
        );
        check_site(path, site, &near, checker, report, extra);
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
        check_site(path, &site, &comments, checker, report, Vec::new());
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

/// Checks one query and records its findings, plus `extra` findings about the call.
fn check_site(
    path: &str,
    site: &SqlSite,
    comments: &[&str],
    checker: &Checker<'_>,
    report: &mut Report,
    extra: Vec<Finding>,
) {
    report.sites += 1;
    let cx = Context {
        schema: checker.schema,
        scopes: checker.scopes,
        policy: checker.policy,
        path,
    };
    let mut findings = check_in(&site.sql, &cx);
    findings.extend(extra);
    record(path, site, comments, checker, report, findings);
}

/// Records findings on one statement (severity, allow comments, baseline identity).
fn record(
    path: &str,
    site: &SqlSite,
    comments: &[&str],
    checker: &Checker<'_>,
    report: &mut Report,
    findings: Vec<Finding>,
) {
    let fp = fingerprint(&site.sql);
    for f in findings {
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
        // The first line with text (a statement may start with the newline after the previous one).
        let (skip, first) = site
            .sql
            .lines()
            .enumerate()
            .find(|(_, l)| !l.trim().is_empty())
            .unwrap_or((0, ""));
        return (site.sql_line + skip, clip(first.trim()));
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
mod tests;
