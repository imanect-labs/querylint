//! 設定を読み、migration からスキーマを作り、ソースの SQL を全部検査する。

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use crate::analyze::{check, Finding};
use crate::baseline::{fingerprint, Entry};
use crate::extract::{allow_reason, extract, line_comments, SqlSite};
use crate::schema::{Schema, ScopeSpec};

/// 設定ファイル（TOML）。パスはリポジトリのルートからの相対。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Config {
    /// migration（`*.sql`）のディレクトリ。ファイル名の順に適用する。
    pub migrations: String,
    /// 検査する Rust ソース（`git ls-files` の pathspec）。
    pub sources: Vec<String>,
    /// テスト用のファイル（`tests/`・`tests.rs`・`*_tests.rs`・`tests_*`）を飛ばすか。
    #[serde(default = "yes")]
    pub skip_test_files: bool,
    /// ベースラインのファイル（無ければ全指摘で落とす）。
    pub baseline: Option<String>,
    #[serde(rename = "scope")]
    pub scopes: Vec<ScopeSpec>,
}

fn yes() -> bool {
    true
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Config = toml::from_str(text).map_err(|e| format!("設定を読めない: {e}"))?;
        if c.scopes.is_empty() {
            return Err("設定に [[scope]] が 1 つも無い".into());
        }
        Ok(c)
    }
}

/// 指摘 1 件（ソース上の位置つき）。
#[derive(Debug, Clone)]
pub struct Violation {
    pub path: String,
    pub line: usize,
    pub finding: Finding,
    pub entry: Entry,
    /// 指摘位置を含む SQL の 1 行。
    pub snippet: String,
}

/// 検査結果。
#[derive(Debug, Default)]
pub struct Report {
    pub tables: usize,
    /// スコープごとのスコープ表の数。
    pub scoped: Vec<(String, usize)>,
    pub files: usize,
    pub sites: usize,
    /// 動的 SQL の呼び出し（ファイル, 行）。
    pub dynamic: Vec<(String, usize)>,
    /// 注記で外した指摘の数。
    pub allowed: usize,
    pub violations: Vec<Violation>,
    pub warnings: Vec<String>,
}

/// migration からスキーマを作る。
pub fn load_schema(
    root: &Path,
    cfg: &Config,
    warnings: &mut Vec<String>,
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
        warnings.extend(w.into_iter().map(|m| format!("{}: {m}", f.display())));
    }
    Ok(schema)
}

/// テスト用のファイルか（`tests/`・`tests.rs`・`*_tests.rs`・`tests_*`）。
pub fn is_test_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    path.contains("/tests/")
        || name == "tests.rs"
        || name.ends_with("_tests.rs")
        || name.starts_with("tests_")
}

/// リポジトリ全体を検査する。
pub fn scan(root: &Path, cfg: &Config) -> Result<Report, String> {
    let mut report = Report::default();
    let schema = load_schema(root, cfg, &mut report.warnings)?;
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
        .map_err(|e| format!("git ls-files を実行できない: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git ls-files が失敗した: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let listing = String::from_utf8_lossy(&out.stdout);
    for path in listing
        .lines()
        .filter(|p| Path::new(p).extension().is_some_and(|e| e == "rs"))
    {
        if cfg.skip_test_files && is_test_path(path) {
            continue;
        }
        let src = std::fs::read_to_string(root.join(path)).map_err(|e| format!("{path}: {e}"))?;
        scan_file(path, &src, &schema, &cfg.scopes, &mut report);
    }
    Ok(report)
}

/// 1 ファイルを検査して `report` に積む。
pub fn scan_file(
    path: &str,
    src: &str,
    schema: &Schema,
    scopes: &[ScopeSpec],
    report: &mut Report,
) {
    report.files += 1;
    let x = match extract(src) {
        Ok(x) => x,
        Err(e) => {
            report.warnings.push(format!("{path}: {e}"));
            return;
        }
    };
    report
        .dynamic
        .extend(x.dynamic.iter().map(|l| (path.to_string(), *l)));
    let comments = line_comments(src);
    let mut calls: Vec<usize> = x
        .sites
        .iter()
        .map(|s| s.call_line)
        .chain(x.dynamic.iter().copied())
        .collect();
    calls.sort_unstable();
    for site in &x.sites {
        report.sites += 1;
        let fp = fingerprint(&site.sql);
        for f in check(&site.sql, schema, scopes) {
            if allowed(&comments, &calls, site, &f.scope, scopes) {
                report.allowed += 1;
                continue;
            }
            let (line, snippet) = position(site, f.location);
            report.violations.push(Violation {
                path: path.to_string(),
                line,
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
}

/// その呼び出しの注記があるか。探すのは次の範囲だけ（別の呼び出しに付けた注記を拾わないよう、直前の
/// 呼び出しの行より上へは遡らない）:
///
/// - 呼び出しの直前 3 行から呼び出しの行まで
/// - リテラルが呼び出しより後の行から始まるなら、呼び出しの行からリテラルの開始行まで
/// - `const` を指すなら、その定義の直前 3 行から定義の行まで（その SQL 自体への注記）
///
/// SQL を読めない指摘（スコープ `*`）はどのスコープの注記でも外せる。
fn allowed(
    comments: &HashMap<usize, String>,
    calls: &[usize],
    site: &SqlSite,
    scope: &str,
    scopes: &[ScopeSpec],
) -> bool {
    let markers: Vec<&str> = scopes
        .iter()
        .filter(|s| scope == "*" || s.name == scope)
        .map(|s| s.allow_marker.as_str())
        .collect();
    // `line` より上で一番近い呼び出しの次の行（無ければ 1）。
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
    ranges.iter().any(|&(a, b)| {
        (a.max(1)..=b).any(|n| {
            comments
                .get(&n)
                .is_some_and(|l| markers.iter().any(|m| allow_reason(l, m).is_some()))
        })
    })
}

/// 指摘のソース上の行と、その位置を含む SQL の 1 行。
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

    #[test]
    fn config_requires_scope() {
        assert!(Config::parse("migrations = \"m\"\nsources = []").is_err());
        let c = Config::parse(
            "migrations = \"m\"\nsources = [\"a\"]\n[[scope]]\nname = \"tenant\"\ncolumns = [\"tenant_id\"]\nallow_marker = \"tenant-sql\"\n",
        )
        .unwrap();
        assert!(c.skip_test_files);
        assert!(c.baseline.is_none());
    }

    #[test]
    fn scan_file_reports_and_honours_allow() {
        let src = "fn f() {\n    sqlx::query(\"SELECT id\\nFROM t WHERE id = $1\");\n    // tenant-sql: allow(横断の保守)\n    sqlx::query(\"DELETE FROM t\");\n    sqlx::query(&x);\n}\n";
        let mut r = Report::default();
        scan_file("crates/a/src/x.rs", src, &schema(), &scopes(), &mut r);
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
        // 注記は直後の呼び出しだけに効く。次の呼び出し・下の const を使う呼び出しには効かない。
        let src = "fn a() { sqlx::query(WIPE); }\nfn g() {\n    // tenant-sql: allow(GC)\n    sqlx::query(\"DELETE FROM t WHERE id = $1\");\n    sqlx::query(\"DELETE FROM t\");\n}\nconst WIPE: &str = \"DELETE FROM t\";\n";
        let mut r = Report::default();
        scan_file("x.rs", src, &schema(), &scopes(), &mut r);
        assert_eq!(r.sites, 3);
        assert_eq!(r.allowed, 1, "{:?}", r.violations);
        let lines: Vec<usize> = r.violations.iter().map(|v| v.line).collect();
        // const の指摘は SQL がある定義の行（7）に出す。
        assert_eq!(lines, vec![7, 5]);
        // const の定義に付けた注記はその const を使う呼び出しに効く。
        let src = "fn a() { sqlx::query(WIPE); }\n// tenant-sql: allow(全テナントの掃除)\nconst WIPE: &str = \"DELETE FROM t\";\n";
        let mut r = Report::default();
        scan_file("y.rs", src, &schema(), &scopes(), &mut r);
        assert_eq!((r.allowed, r.violations.len()), (1, 0));
    }

    #[test]
    fn allow_inside_a_string_does_not_count() {
        let src = "fn f() {\n    sqlx::query(\"SELECT tenant_id, '// tenant-sql: allow(example)' FROM t\");\n}\n";
        let mut r = Report::default();
        scan_file("z.rs", src, &schema(), &scopes(), &mut r);
        assert_eq!((r.allowed, r.violations.len()), (0, 1));
    }

    #[test]
    fn unreadable_source_is_a_warning() {
        let mut r = Report::default();
        scan_file("x.rs", "fn (", &schema(), &scopes(), &mut r);
        assert_eq!(r.warnings.len(), 1);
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
