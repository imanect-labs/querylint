//! Rules that need the repository: facts about the Rust calls (bind count, loops, how results
//! are used, executors, lock order) and the migrations (privilege and design packs).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use querylint::runner::{scan, Config, Report};
use querylint::{Msg, Rule};

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("querylint-r3-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(Command::new("git")
            .args(["init", "-q"])
            .current_dir(&dir)
            .status()
            .unwrap()
            .success());
        TempRepo(dir)
    }

    fn write(&self, path: &str, text: &str) {
        let p = self.0.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
        assert!(Command::new("git")
            .args(["add", path])
            .current_dir(&self.0)
            .status()
            .unwrap()
            .success());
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

const BASE: &str = r#"
migrations = "migrations"
sources = ["src/*.rs"]
[[scope]]
name = "tenant"
columns = ["tenant_id"]
allow_marker = "tenant-sql"
"#;

fn run(repo: &TempRepo, extra_config: &str) -> Report {
    let cfg = Config::parse(&format!("{BASE}{extra_config}")).unwrap();
    scan(repo.root(), &cfg).unwrap()
}

/// (path, line, rule) of the findings of the given rules.
fn hits(r: &Report, rules: &[Rule]) -> Vec<(String, usize, Rule)> {
    r.violations
        .iter()
        .filter(|v| rules.contains(&v.finding.rule))
        .map(|v| (v.path.clone(), v.line, v.finding.rule))
        .collect()
}

const TABLES: &str =
    "CREATE TABLE users (id bigint PRIMARY KEY, tenant_id text NOT NULL, email text);
CREATE INDEX users_email ON users (email);
CREATE TABLE orders (id bigint PRIMARY KEY, tenant_id text NOT NULL, state text);
";

#[test]
fn rules_on_rust_calls() {
    let repo = TempRepo::new("rust");
    repo.write("migrations/0001.sql", TABLES);
    repo.write(
        "src/lib.rs",
        r#"impl Repo {
    async fn a(&self, ids: &[i64], q: &str) {
        sqlx::query("SELECT id FROM users WHERE tenant_id = $1 AND id = $2")
            .bind(1)
            .fetch_one(&self.pool)
            .await?;
        for id in ids {
            sqlx::query("SELECT id FROM users WHERE tenant_id = $1 AND id = $2")
                .bind(t).bind(id)
                .fetch_one(&mut *self.tx)
                .await?;
        }
        let rows = sqlx::query_as::<_, U>("SELECT id, email FROM users WHERE tenant_id = $1")
            .bind(t)
            .fetch_all(&mut *self.tx)
            .await?;
        let mine: Vec<_> = rows.into_iter().filter(|u| u.email == q).collect();
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE tenant_id = $1 AND email = $2")
            .bind(t).bind(q)
            .fetch_one(&mut *self.tx)
            .await?;
        if n > 0 {}
        sqlx::query("SELECT id FROM users WHERE tenant_id = $1 AND email LIKE $2")
            .bind(t).bind(format!("%{q}%"))
            .fetch_all(&mut *self.tx)
            .await?;
        // querylint: allow(fetch/n-plus-one) at most three items
        for id in ids { sqlx::query("SELECT 1 FROM users WHERE tenant_id = $1").bind(t).execute(&mut *self.tx).await?; }
    }
}
"#,
    );
    let r = run(
        &repo,
        "[[policy.executor]]\nscope = \"tenant\"\nforbidden = [\"pool\"]\n",
    );
    let got = hits(
        &r,
        &[
            Rule::CorrectnessBindCount,
            Rule::FetchNPlusOne,
            Rule::FetchFilterInApp,
            Rule::FetchCountForExistence,
            Rule::InjectionLikeWildcard,
            Rule::BoundaryExecutor,
        ],
    );
    let p = || "src/lib.rs".to_string();
    assert_eq!(
        got,
        vec![
            (p(), 3, Rule::CorrectnessBindCount),
            (p(), 3, Rule::BoundaryExecutor),
            (p(), 8, Rule::FetchNPlusOne),
            (p(), 13, Rule::FetchFilterInApp),
            (p(), 18, Rule::FetchCountForExistence),
            (p(), 23, Rule::InjectionLikeWildcard),
        ],
        "{:#?}",
        r.violations
    );
    let bind = r
        .violations
        .iter()
        .find(|v| v.finding.rule == Rule::CorrectnessBindCount)
        .unwrap();
    assert_eq!(
        bind.finding.msg,
        Msg::BindCount {
            binds: 1,
            params: 2
        }
    );
    assert_eq!(r.allowed, 1);
}

#[test]
fn lock_order_across_functions() {
    let repo = TempRepo::new("locks");
    repo.write("migrations/0001.sql", TABLES);
    repo.write(
        "src/a.rs",
        r#"async fn pay(tx: &mut Tx) {
    sqlx::query("UPDATE users SET email = $2 WHERE tenant_id = $1").bind(1).bind(2).execute(&mut *tx).await;
    sqlx::query("SELECT id FROM orders WHERE tenant_id = $1 FOR UPDATE").bind(1).fetch_all(&mut *tx).await;
}
async fn fine(tx: &mut Tx) {
    sqlx::query("UPDATE users SET email = $2 WHERE tenant_id = $1").bind(1).bind(2).execute(&mut *tx).await;
}
"#,
    );
    repo.write(
        "src/b.rs",
        r#"async fn refund(tx: &mut Tx) {
    sqlx::query("DELETE FROM orders WHERE tenant_id = $1").bind(1).execute(&mut *tx).await;
    sqlx::query("UPDATE users SET email = $2 WHERE tenant_id = $1").bind(1).bind(2).execute(&mut *tx).await;
}
"#,
    );
    let r = run(&repo, "");
    let got = hits(&r, &[Rule::OpsLockOrder]);
    assert_eq!(
        got,
        vec![
            ("src/b.rs".to_string(), 3, Rule::OpsLockOrder),
            ("src/a.rs".to_string(), 3, Rule::OpsLockOrder),
        ],
        "{:#?}",
        r.violations
    );
    let m = &r
        .violations
        .iter()
        .find(|v| v.path == "src/a.rs" && v.finding.rule == Rule::OpsLockOrder)
        .unwrap()
        .finding
        .msg;
    assert_eq!(
        m,
        &Msg::LockOrder {
            first: "users".into(),
            second: "orders".into(),
            other: "refund".into()
        }
    );
}

#[test]
fn migrations_are_linted() {
    let repo = TempRepo::new("migrations");
    repo.write(
        "migrations/0001_init.sql",
        "CREATE TABLE users (id bigint PRIMARY KEY, tenant_id text NOT NULL, created timestamp);
CREATE TABLE countries (code text PRIMARY KEY);
CREATE TABLE orders (
    id bigint PRIMARY KEY,
    tenant_id text NOT NULL,
    user_id bigint REFERENCES users (id),
    total_price double precision,
    weight real
);
CREATE TABLE notes (id bigint PRIMARY KEY, body text);
-- querylint: allow(privilege/grant-all) the migration role owns everything
GRANT ALL ON users TO migrator;
GRANT ALL ON orders TO app;
",
    );
    repo.write(
        "migrations/0002_more.sql",
        "ALTER TABLE users ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON users USING (tenant_id = current_setting('app.tenant_id'));
ALTER TABLE notes ADD COLUMN tenant_id text;
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
CREATE TABLE lines (id bigint PRIMARY KEY, tenant_id text, order_id bigint, user_id bigint,
                    FOREIGN KEY (order_id) REFERENCES orders (id));
CREATE INDEX lines_order ON lines (order_id);
ALTER TABLE lines ADD CONSTRAINT lines_user FOREIGN KEY (user_id) REFERENCES users (id);
CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'select 1';
",
    );
    repo.write("src/lib.rs", "fn f() {}\n");
    let r = run(
        &repo,
        "[policy]\ntables_require_scope = [\"tenant\"]\nscopes_require_rls = [\"tenant\"]\n\n[scope.exclude_tables]\ncountries = \"reference data shared by every tenant\"\n",
    );
    let mut got: Vec<(String, usize, Rule)> = r
        .violations
        .iter()
        .map(|v| (v.path.clone(), v.line, v.finding.rule))
        .collect();
    got.sort();
    let m1 = || "migrations/0001_init.sql".to_string();
    let m2 = || "migrations/0002_more.sql".to_string();
    assert_eq!(
        got,
        vec![
            (m1(), 1, Rule::DesignTimestampWithoutTz),
            (m1(), 3, Rule::DesignRlsMissing),
            (m1(), 6, Rule::DesignFkWithoutIndex),
            (m1(), 7, Rule::DesignMoneyAsFloat),
            (m1(), 10, Rule::DesignRlsMissing),
            (m1(), 13, Rule::PrivilegeGrantAll),
            (m2(), 5, Rule::DesignRlsMissing),
            (m2(), 8, Rule::DesignFkWithoutIndex),
            (m2(), 9, Rule::PrivilegeSecurityDefiner),
        ],
    );
    let orders = r
        .violations
        .iter()
        .find(|v| v.line == 3 && v.finding.rule == Rule::DesignRlsMissing)
        .unwrap();
    assert_eq!(
        orders.finding.msg,
        Msg::RlsMissing {
            table: "orders".into(),
            scope: "tenant".into(),
            enabled: true
        }
    );
    assert_eq!(r.allowed, 1);
}

#[test]
fn table_without_scope() {
    let repo = TempRepo::new("scope");
    repo.write(
        "migrations/0001.sql",
        "CREATE TABLE a (id int PRIMARY KEY);\nCREATE TABLE b (id int PRIMARY KEY, tenant_id text);\nCREATE TABLE c (id int PRIMARY KEY);\nALTER TABLE c ADD COLUMN tenant_id text;\nCREATE TABLE p (tenant_id text, k int) PARTITION BY HASH (k);\nCREATE TABLE p0 PARTITION OF p FOR VALUES WITH (MODULUS 2, REMAINDER 0);\n",
    );
    repo.write("src/lib.rs", "fn f() {}\n");
    let r = run(&repo, "[policy]\ntables_require_scope = [\"tenant\"]\n");
    let got = hits(&r, &[Rule::DesignTableWithoutScope]);
    assert_eq!(
        got,
        vec![(
            "migrations/0001.sql".to_string(),
            1,
            Rule::DesignTableWithoutScope
        )]
    );
    // Without the policy, nothing.
    let r = run(&repo, "");
    assert!(r.violations.is_empty(), "{:#?}", r.violations);
}

#[test]
fn bad_policy_is_rejected() {
    let e = Config::parse(&format!(
        "{BASE}[[policy.required_filter]]\nname = \"x\"\ncolumn = \"d\"\ncondition = \"((\"\n"
    ))
    .unwrap_err();
    assert!(e.contains("required_filter"), "{e}");
    assert!(Config::parse(&format!("{BASE}[policy]\nbogus = 1\n")).is_err());
}
