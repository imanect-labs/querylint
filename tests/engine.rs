//! 判定エンジン（`check`）の振る舞い。表は users / orders（tenant_id・org あり）と countries（グローバル）。

use std::collections::BTreeMap;

use querylint::{check, Msg, Rule, Schema, ScopeSpec};

fn scope(name: &str, cols: &[&str]) -> ScopeSpec {
    ScopeSpec {
        name: name.into(),
        columns: cols.iter().map(|c| (*c).to_string()).collect(),
        anchor_functions: vec!["current_tenant".into()],
        allow_marker: format!("{name}-sql"),
        exclude_tables: BTreeMap::new(),
    }
}

fn schema() -> Schema {
    let mut s = Schema::default();
    s.add_table("users", ["id", "tenant_id", "org", "name"]);
    s.add_table("orders", ["id", "tenant_id", "org", "user_id", "amount"]);
    s.add_table("folder", ["id", "tenant_id", "parent_id"]);
    s.add_table("countries", ["code", "name"]);
    s
}

/// tenant スコープだけで検査し、（規則, 表）の一覧を返す。
fn tenant(sql: &str) -> Vec<(Rule, String)> {
    let s = schema();
    check(sql, &s, &[scope("tenant", &["tenant_id"])])
        .into_iter()
        .map(|f| (f.rule, f.table))
        .collect()
}

fn ok(sql: &str) {
    assert_eq!(tenant(sql), vec![], "許可されるべき: {sql}");
}

fn ng(sql: &str, rule: Rule, table: &str) {
    let got = tenant(sql);
    assert!(
        got.iter().any(|(r, t)| *r == rule && t == table),
        "{rule:?} `{table}` を指摘すべき: {sql}\n得たもの: {got:?}"
    );
}

#[test]
fn where_predicate_semantics() {
    ok("SELECT id, name FROM users WHERE tenant_id = $1");
    ok("SELECT id FROM users WHERE tenant_id = $1 AND id = $2");
    ok("SELECT id FROM users WHERE $1 = tenant_id");
    ok("SELECT id FROM users WHERE tenant_id = $1::text");
    ok("SELECT id FROM users WHERE tenant_id = current_tenant()");
    ok("SELECT id FROM users u WHERE (u.tenant_id, u.id) = ($1, $2)");
    ok("SELECT id FROM public.users WHERE tenant_id = $1");
    ng(
        "SELECT id FROM users WHERE id = $2",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id = $1 OR id = $2",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id != $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id IS NOT NULL",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id = $1 OR 1 = 1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id = ANY($1)",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE tenant_id = 'acme'",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT id FROM users WHERE NOT (tenant_id <> $1)",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng("SELECT id FROM users", Rule::ScopeMissingPredicate, "users");
}

#[test]
fn global_tables_need_nothing() {
    ok("SELECT code FROM countries");
    ok("SELECT 1");
    ok("SELECT relname FROM pg_catalog.pg_class");
}

#[test]
fn join_propagation() {
    ng(
        "SELECT u.name, o.amount FROM users u JOIN orders o ON u.id = o.user_id WHERE u.tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    ok("SELECT u.name, o.amount FROM users u JOIN orders o ON u.id = o.user_id AND u.tenant_id = o.tenant_id WHERE u.tenant_id = $1");
    ok("SELECT 1 FROM users u, orders o WHERE o.tenant_id = u.tenant_id AND u.tenant_id = $1");
    ok("SELECT 1 FROM users u JOIN orders o USING (tenant_id) WHERE u.tenant_id = $1");
    ok("SELECT 1 FROM users u JOIN orders o USING (tenant_id) WHERE tenant_id = $1");
    // 外部結合: ON の条件は LEFT JOIN の右側にだけ効く。
    ok("SELECT 1 FROM users u LEFT JOIN orders o ON o.user_id = u.id AND o.tenant_id = $1 WHERE u.tenant_id = $1");
    ng(
        "SELECT 1 FROM users u LEFT JOIN orders o ON o.user_id = u.id AND u.tenant_id = $1 AND o.tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT 1 FROM users u FULL JOIN orders o ON o.tenant_id = $1 AND u.tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    ng(
        "SELECT 1 FROM users NATURAL JOIN orders WHERE users.tenant_id = $1",
        Rule::ScopeUnsupported,
        "orders",
    );
}

#[test]
fn ambiguous_or_unknown_columns_fail_closed() {
    // 修飾なしの tenant_id が 2 表にあると曖昧（PostgreSQL もエラー）＝条件とみなさない。
    ng(
        "SELECT 1 FROM users, orders WHERE tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    // 列の分からない参照（関数）があると、修飾なしの列がどちらのものか言えない。
    ok("SELECT 1 FROM users u, unnest($2::text[]) AS x(id) WHERE u.tenant_id = $1 AND u.id = x.id");
}

#[test]
fn subqueries_are_judged_independently() {
    // 外側の条件はサブクエリの中の表を守らない。
    ng(
        "SELECT id FROM users WHERE tenant_id = $1 AND id IN (SELECT user_id FROM orders)",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    // 相関: 外側の束縛済みの列に等しければよい。
    ok("SELECT id FROM users u WHERE u.tenant_id = $1 AND EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id AND o.tenant_id = u.tenant_id)");
    // 外側が束縛されていなければ相関でも駄目。
    ng(
        "SELECT id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.tenant_id = u.tenant_id)",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    // FROM のサブクエリ。束縛済みの列だけを出す派生表に等しければよい。
    ok("SELECT 1 FROM (SELECT id, tenant_id FROM users WHERE tenant_id = $1) d JOIN orders o ON o.user_id = d.id AND o.tenant_id = d.tenant_id");
    ok("SELECT 1 FROM (SELECT * FROM users WHERE tenant_id = $1) d JOIN orders o ON o.tenant_id = d.tenant_id");
    ng(
        "SELECT 1 FROM (SELECT id FROM users) d",
        Rule::ScopeMissingPredicate,
        "users",
    );
    // スカラサブクエリ・ターゲットリストの中。
    ng(
        "SELECT (SELECT count(*) FROM orders) FROM users WHERE tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "orders",
    );
}

#[test]
fn lateral_sees_same_level() {
    ok("SELECT e.id FROM users r CROSS JOIN LATERAL (SELECT id FROM orders WHERE tenant_id = r.tenant_id AND user_id = r.id) e WHERE r.tenant_id = $1");
    ng(
        "SELECT e.id FROM users r CROSS JOIN LATERAL (SELECT id FROM orders WHERE user_id = r.id) e WHERE r.tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    ng(
        "SELECT e.id FROM users r CROSS JOIN LATERAL (SELECT id FROM orders WHERE tenant_id = r.tenant_id) e",
        Rule::ScopeMissingPredicate,
        "orders",
    );
}

#[test]
fn any_scope_column_suffices() {
    let mut s = Schema::default();
    s.add_table("rec", ["tenant_id", "tenant_int", "id"]);
    let sc = [scope("tenant", &["tenant_id", "tenant_int"])];
    assert_eq!(
        check("SELECT id FROM rec WHERE tenant_int = $1", &s, &sc),
        [] as [querylint::Finding; 0]
    );
    assert_eq!(
        check("SELECT id FROM rec WHERE tenant_id = $1", &s, &sc),
        [] as [querylint::Finding; 0]
    );
    assert_eq!(
        check("INSERT INTO rec (tenant_int, id) VALUES ($1, $2)", &s, &sc),
        [] as [querylint::Finding; 0]
    );
    let f = check(
        "INSERT INTO rec (tenant_id, tenant_int, id) VALUES ($1, 3, $2)",
        &s,
        &sc,
    );
    assert_eq!(f.len(), 1);
    assert!(
        matches!(&f[0].msg, Msg::InsertUnbound { columns, .. } if columns == &["tenant_int"]),
        "{:?}",
        f[0].msg
    );
    let f = check(
        "UPDATE rec SET tenant_int = 1 WHERE tenant_id = $1",
        &s,
        &sc,
    );
    assert_eq!(
        f.iter().map(|x| x.rule).collect::<Vec<_>>(),
        vec![Rule::ScopeColumnWrite]
    );
}

#[test]
fn ctes() {
    ok("WITH x AS (SELECT id, tenant_id FROM users WHERE tenant_id = $1) SELECT o.id FROM x JOIN orders o ON o.tenant_id = x.tenant_id");
    ng(
        "WITH x AS (SELECT id FROM users) SELECT id FROM x",
        Rule::ScopeMissingPredicate,
        "users",
    );
    // 列名の付け替え。
    ok("WITH x(t) AS (SELECT tenant_id FROM users WHERE tenant_id = $1) SELECT 1 FROM orders o, x WHERE o.tenant_id = x.t");
    // 非再帰 CTE の中の同名の参照は実表を指す。
    ng(
        "WITH users AS (SELECT * FROM users) SELECT 1 FROM users",
        Rule::ScopeMissingPredicate,
        "users",
    );
}

#[test]
fn recursive_cte_fixpoint() {
    ok("WITH RECURSIVE t AS (
          SELECT id, tenant_id FROM folder WHERE id = $2 AND tenant_id = $1
          UNION ALL
          SELECT f.id, f.tenant_id FROM folder f JOIN t ON f.parent_id = t.id AND f.tenant_id = t.tenant_id
        ) SELECT id FROM t");
    ng(
        "WITH RECURSIVE t AS (
          SELECT id, tenant_id FROM folder WHERE id = $2 AND tenant_id = $1
          UNION ALL
          SELECT f.id, f.tenant_id FROM folder f JOIN t ON f.parent_id = t.id
        ) SELECT id FROM t",
        Rule::ScopeMissingPredicate,
        "folder",
    );
}

#[test]
fn set_operations_need_every_branch() {
    ok("SELECT id FROM users WHERE tenant_id = $1 UNION SELECT id FROM orders WHERE tenant_id = $1");
    ng(
        "SELECT id FROM users WHERE tenant_id = $1 UNION SELECT id FROM orders",
        Rule::ScopeMissingPredicate,
        "orders",
    );
}

#[test]
fn insert_rules() {
    ok("INSERT INTO users (id, tenant_id, name) VALUES ($1, $2, $3)");
    ok("INSERT INTO users (id, tenant_id) VALUES ($1, $2), ($3, $2)");
    ok("INSERT INTO countries VALUES ('jp', 'Japan')");
    ng(
        "INSERT INTO users (id, name) VALUES ($1, $2)",
        Rule::ScopeInsertUnbound,
        "users",
    );
    ng(
        "INSERT INTO users VALUES ($1, $2, $3, $4)",
        Rule::ScopeInsertUnbound,
        "users",
    );
    ng(
        "INSERT INTO users (id, tenant_id) VALUES ($1, 'acme')",
        Rule::ScopeInsertUnbound,
        "users",
    );
    ng(
        "INSERT INTO users DEFAULT VALUES",
        Rule::ScopeInsertUnbound,
        "users",
    );
    // INSERT ... SELECT: 入れる値が束縛済みの列か。読む側の参照も判定する。
    ok("INSERT INTO orders (id, tenant_id, user_id) SELECT $3, u.tenant_id, u.id FROM users u WHERE u.tenant_id = $1");
    ok("INSERT INTO orders (id, tenant_id) SELECT $3, $1 FROM countries");
    ng(
        "INSERT INTO orders (id, tenant_id) SELECT id, tenant_id FROM users",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "INSERT INTO orders (id, tenant_id) SELECT id, tenant_id FROM users",
        Rule::ScopeInsertUnbound,
        "orders",
    );
}

#[test]
fn on_conflict_rules() {
    ok("INSERT INTO users (id, tenant_id, name) VALUES ($1, $2, $3) ON CONFLICT (tenant_id, id) DO UPDATE SET name = excluded.name");
    ok("INSERT INTO users (id, tenant_id) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING");
    ng(
        "INSERT INTO users (id, tenant_id, name) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET name = excluded.name",
        Rule::ScopeConflictTarget,
        "users",
    );
    ng(
        "INSERT INTO users (id, tenant_id) VALUES ($1, $2) ON CONFLICT ON CONSTRAINT users_pkey DO UPDATE SET name = 'x'",
        Rule::ScopeConflictTarget,
        "users",
    );
    ng(
        "INSERT INTO users (id, tenant_id) VALUES ($1, $2) ON CONFLICT (tenant_id, id) DO UPDATE SET tenant_id = excluded.tenant_id",
        Rule::ScopeColumnWrite,
        "users",
    );
}

#[test]
fn update_and_delete_rules() {
    ok("UPDATE users SET name = $3 WHERE tenant_id = $1 AND id = $2");
    ng(
        "UPDATE users SET name = $3 WHERE id = $2",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "UPDATE users SET name = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "UPDATE users SET tenant_id = $3 WHERE tenant_id = $1",
        Rule::ScopeColumnWrite,
        "users",
    );
    ok("UPDATE orders o SET amount = 0 FROM users u WHERE u.id = o.user_id AND u.tenant_id = $1 AND o.tenant_id = u.tenant_id");
    ng(
        "UPDATE orders o SET amount = 0 FROM users u WHERE u.id = o.user_id AND o.tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ok("DELETE FROM users WHERE tenant_id = $1 AND id = $2");
    ng(
        "DELETE FROM users WHERE id = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng("DELETE FROM users", Rule::ScopeMissingPredicate, "users");
    ok("DELETE FROM orders o USING users u WHERE o.user_id = u.id AND u.tenant_id = $1 AND o.tenant_id = $1");
    // UPDATE の SET の中のサブクエリ。
    ng(
        "UPDATE users SET name = (SELECT max(id) FROM orders) WHERE tenant_id = $1",
        Rule::ScopeMissingPredicate,
        "orders",
    );
}

#[test]
fn returning_and_data_modifying_ctes() {
    ok("WITH d AS (DELETE FROM users WHERE tenant_id = $1 AND id = $2 RETURNING id, tenant_id) SELECT o.id FROM orders o JOIN d ON o.tenant_id = d.tenant_id");
    ng(
        "WITH d AS (DELETE FROM users WHERE id = $2 RETURNING id) SELECT id FROM d",
        Rule::ScopeMissingPredicate,
        "users",
    );
}

#[test]
fn unsupported_statements_fail_closed() {
    ng("TRUNCATE users", Rule::ScopeTruncate, "users");
    ng(
        "LOCK TABLE users IN SHARE MODE",
        Rule::ScopeUnsupported,
        "users",
    );
    ng(
        "MERGE INTO users u USING orders o ON u.id = o.user_id WHEN MATCHED THEN DELETE",
        Rule::ScopeUnsupported,
        "users",
    );
    ok("LOCK TABLE countries");
    ok("SELECT id FROM users WHERE tenant_id = $1 FOR UPDATE OF users");
    ok("EXPLAIN SELECT id FROM users WHERE tenant_id = $1");
    ng(
        "EXPLAIN SELECT id FROM users",
        Rule::ScopeMissingPredicate,
        "users",
    );
}

#[test]
fn parse_error_is_reported_once() {
    let s = schema();
    let f = check(
        "SELECT FROM WHERE (",
        &s,
        &[scope("tenant", &["tenant_id"]), scope("org", &["org"])],
    );
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, Rule::ParseError);
    assert_eq!(f[0].scope, "");
}

#[test]
fn scopes_are_independent() {
    let s = schema();
    let scopes = [scope("tenant", &["tenant_id"]), scope("org", &["org"])];
    let f = check("SELECT id FROM users WHERE tenant_id = $1", &s, &scopes);
    assert_eq!(f.len(), 1);
    assert_eq!(
        (f[0].rule, f[0].scope.as_str()),
        (Rule::ScopeMissingPredicate, "org")
    );
    let f = check(
        "SELECT id FROM users WHERE tenant_id = $1 AND org = $2",
        &s,
        &scopes,
    );
    assert!(f.is_empty(), "{f:?}");
    assert!(f.iter().all(|x| x.location.is_some()));
}

#[test]
fn findings_carry_locations() {
    let s = schema();
    let sql = "SELECT 1 FROM countries c JOIN users u ON true";
    let f = check(sql, &s, &[scope("tenant", &["tenant_id"])]);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].location, sql.find("users"));
}

// ---- 独立レビューで見つかった見逃し（回帰テスト） ----

#[test]
fn column_side_cast_is_not_a_condition() {
    // 情報が落ちるキャスト（先頭 1 文字・真偽値）は複数テナントに一致し得る。列側のキャストは認めない。
    ng(
        "SELECT id FROM users WHERE tenant_id::varchar(1) = $1",
        Rule::ScopeMissingPredicate,
        "users",
    );
    ng(
        "SELECT 1 FROM users u WHERE u.tenant_id = $1 AND EXISTS (SELECT 1 FROM orders o WHERE o.tenant_id = u.tenant_id::varchar(1))",
        Rule::ScopeMissingPredicate,
        "orders",
    );
    // パラメータ側のキャストは従来どおり認める。
    ok("SELECT id FROM users WHERE tenant_id = $1::text");
}

#[test]
fn do_blocks_fail_closed() {
    ng(
        "DO $$ BEGIN DELETE FROM users; END $$",
        Rule::ScopeUnsupported,
        "",
    );
}

#[test]
fn second_scope_column_is_not_implied() {
    // tenant_int だけで絞った参照の tenant_id は束縛済みではない（2 列の一致を保証する制約が無い）。
    let mut s = Schema::default();
    s.add_table("dt", ["tenant_id", "tenant_int", "id"]);
    s.add_table("secrets", ["tenant_id", "body"]);
    let sc = [scope("tenant", &["tenant_id", "tenant_int"])];
    for sql in [
        "SELECT * FROM dt d WHERE d.tenant_int = $1 AND EXISTS (SELECT 1 FROM secrets s WHERE s.tenant_id = d.tenant_id)",
        "SELECT s.* FROM (SELECT tenant_id FROM dt WHERE tenant_int = $1) x JOIN secrets s ON s.tenant_id = x.tenant_id",
        "INSERT INTO secrets (tenant_id, body) SELECT tenant_id, 'x' FROM dt WHERE tenant_int = $1",
    ] {
        let f = check(sql, &s, &sc);
        assert!(f.iter().any(|x| x.table == "secrets"), "secrets を指摘すべき: {sql}\n{f:?}");
    }
    // 同じ列で伝播させれば通る。
    assert_eq!(check(
        "SELECT * FROM dt d WHERE d.tenant_id = $1 AND EXISTS (SELECT 1 FROM secrets s WHERE s.tenant_id = d.tenant_id)",
        &s,
        &sc
    ), [] as [querylint::Finding; 0]);
}

#[test]
fn star_with_using_is_unknown() {
    // USING の合流列は * の先頭に来るので、表の列順で並べると位置がずれる（分からない扱いにする）。
    ng(
        "INSERT INTO orders (id, tenant_id, org, user_id, amount) SELECT * FROM users u JOIN countries c USING (name) WHERE u.tenant_id = $1",
        Rule::ScopeInsertUnbound,
        "orders",
    );
}

#[test]
fn base_table_column_aliases_fail_closed() {
    // 実表の列エイリアスは列の対応を変える（p.tenant_id が別の列を指し得る）ので解析しない。
    ng(
        "SELECT * FROM users AS p(a, b, tenant_id) WHERE p.tenant_id = $1",
        Rule::ScopeUnsupported,
        "users",
    );
}
