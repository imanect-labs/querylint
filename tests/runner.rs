//! Checks repository-wide scanning (`runner::scan`) against a git repository created in a temporary directory.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;

use querylint::runner::{scan, Config};

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("querylint-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ok = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&dir)
            .status()
            .unwrap()
            .success();
        assert!(ok);
        TempRepo(dir)
    }

    fn write(&self, path: &str, text: &str) {
        let p = self.0.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
        let ok = Command::new("git")
            .args(["add", path])
            .current_dir(&self.0)
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }

    fn root(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const CONFIG: &str = r#"
migrations = "migrations"
sources = ["crates/*/src/*.rs"]
[[scope]]
name = "tenant"
columns = ["tenant_id"]
allow_marker = "tenant-sql"
"#;

#[test]
fn scans_tracked_sources_against_migrations() {
    let repo = TempRepo::new("scan");
    repo.write(
        "migrations/0001_init.sql",
        "CREATE TABLE node (id uuid PRIMARY KEY, tenant_id text);",
    );
    repo.write(
        "migrations/0002_more.sql",
        "CREATE TABLE country (code text);",
    );
    repo.write(
        "crates/a/src/lib.rs",
        "fn f() {\n    sqlx::query(\"SELECT id FROM node WHERE id = $1\");\n    sqlx::query(\"SELECT code FROM country\");\n}\n",
    );
    // Test files are skipped.
    repo.write(
        "crates/a/src/tests.rs",
        "fn g() { sqlx::query(\"SELECT id FROM node\"); }\n",
    );
    // Unparsable Rust becomes a warning and scanning continues.
    repo.write("crates/b/src/lib.rs", "fn (");
    let cfg = Config::parse(CONFIG).unwrap();
    let r = scan(repo.root(), &cfg).unwrap();
    assert_eq!(r.tables, 2);
    assert_eq!(r.scoped, vec![("tenant".to_string(), 1)]);
    assert_eq!(r.files, 2);
    assert_eq!(r.sites, 2);
    assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
    assert_eq!(r.violations.len(), 1);
    let v = &r.violations[0];
    assert_eq!((v.path.as_str(), v.line), ("crates/a/src/lib.rs", 2));
    assert_eq!(v.entry.table, "node");
}

#[test]
fn sql_files_are_linted_and_migrations_are_not() {
    let repo = TempRepo::new("sqlfiles");
    repo.write(
        "db/migrations/0001_init.sql",
        "CREATE TABLE node (id uuid PRIMARY KEY, tenant_id text);\nDELETE FROM node;",
    );
    repo.write(
        "db/queries/node.sql",
        "-- name: Get :one\nSELECT id FROM node WHERE id = $1;\n",
    );
    let cfg = Config::parse(
        r#"
migrations = "db/migrations"
sources = ["db/*.sql"]
[[scope]]
name = "tenant"
columns = ["tenant_id"]
allow_marker = "tenant-sql"
"#,
    )
    .unwrap();
    let r = scan(repo.root(), &cfg).unwrap();
    // Only the query file is linted; the migration's DELETE is schema history, not a query.
    assert_eq!((r.files, r.sites), (1, 1));
    assert_eq!(r.violations.len(), 1);
    let v = &r.violations[0];
    assert_eq!((v.path.as_str(), v.line), ("db/queries/node.sql", 2));
}

#[test]
fn migrations_path_is_normalized() {
    let repo = TempRepo::new("dotmig");
    repo.write(
        "migrations/001.sql",
        "CREATE TABLE t (id int);\nDROP TABLE old;",
    );
    let cfg = Config::parse("migrations = \"./migrations/\"\nsources = [\"**/*.sql\"]\n").unwrap();
    let r = scan(repo.root(), &cfg).unwrap();
    assert_eq!(r.tables, 1);
    assert_eq!((r.files, r.violations.len()), (0, 0), "{:?}", r.violations);
}

#[test]
fn missing_migrations_dir_is_an_error() {
    let repo = TempRepo::new("nomig");
    let cfg = Config::parse(CONFIG).unwrap();
    let e = scan(repo.root(), &cfg).unwrap_err();
    assert!(e.contains("migrations"), "{e}");
}

#[test]
fn non_repository_root_is_an_error() {
    let dir = std::env::temp_dir().join(format!("querylint-nogit-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("migrations")).unwrap();
    let cfg = Config::parse(CONFIG).unwrap();
    // Outside git (or where ls-files fails), returns Err.
    let r = scan(&dir.join("does-not-exist-xyz"), &cfg);
    assert!(r.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
