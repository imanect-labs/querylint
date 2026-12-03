//! Rust ソースから、sqlx に渡した SQL を取り出す。
//!
//! 対象は `sqlx::query` 系の関数（[`SINKS`]）の第 1 引数。`sqlx::` で修飾した呼び出しと、
//! `use sqlx::{query, ...}` で取り込んだ名前の呼び出しを見る。第 1 引数が次のどれかなら SQL を復元する:
//!
//! - 文字列リテラル（`"..."`・`r#"..."#`）
//! - `concat!` に文字列リテラルだけを並べたもの
//! - 同じファイルの `const X: &str = <上のどれか>` を指す名前
//!
//! それ以外（`&format!(...)`・変数・`QueryBuilder`）は**動的**として位置だけ返す（静的には検査できない）。
//! `#[cfg(test)]` の中と `#[test]` 関数は飛ばす。マクロ呼び出しの引数の中（`tokio::join!(...)` 等）は
//! syn が式として読めないため見えない。

use std::collections::{HashMap, HashSet};

use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Attribute, Expr, Lit, Token};

/// SQL を受け取る sqlx の関数名。
pub const SINKS: &[&str] = &[
    "query",
    "query_as",
    "query_scalar",
    "query_with",
    "query_as_with",
    "query_scalar_with",
];

/// 取り出した SQL 1 本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlSite {
    /// 呼び出し（関数名）の行（1 始まり）。
    pub call_line: usize,
    /// SQL のリテラルが始まる行（1 始まり）。`const` を指すときは `const` の行。
    pub sql_line: usize,
    /// `const` を指しているか（`sql_line` は呼び出しから離れた定義の行）。
    pub via_const: bool,
    pub sql: String,
}

/// 1 ファイル分の結果。
#[derive(Debug, Default, Clone)]
pub struct Extracted {
    pub sites: Vec<SqlSite>,
    /// 動的に組み立てた SQL を渡している呼び出しの行。
    pub dynamic: Vec<usize>,
}

/// ソースから SQL を取り出す。
pub fn extract(src: &str) -> Result<Extracted, String> {
    let file = syn::parse_file(src).map_err(|e| format!("Rust ソースを読めない: {e}"))?;
    let mut pre = Prepass::default();
    pre.visit_file(&file);
    let mut v = Calls {
        scopes: Vec::new(),
        imported: pre.imported,
        out: Extracted::default(),
    };
    v.visit_file(&file);
    v.out.sites.sort_by_key(|s| s.call_line);
    v.out.dynamic.sort_unstable();
    Ok(v.out)
}

fn is_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        if a.path().is_ident("test") {
            return true;
        }
        a.path().is_ident("cfg")
            && a.meta
                .require_list()
                .is_ok_and(|l| l.tokens.to_string().trim() == "test")
    })
}

/// 1 周目: `use sqlx::...` で取り込んだ名前を集める。
#[derive(Default)]
struct Prepass {
    imported: HashSet<String>,
}

/// 名前 → （SQL, 定義の行）。SQL を復元できない定義も `None` で持つ（外側の同名の定義を隠すため）。
type Consts = HashMap<String, Option<(String, usize)>>;

/// 並んだ項目（ファイル・モジュール・ブロック）の中の `const` の SQL。テスト用のものは含めない。
fn consts_of<'a>(items: impl Iterator<Item = &'a syn::Item>) -> Consts {
    items
        .filter_map(|it| match it {
            syn::Item::Const(c) if !is_test_attr(&c.attrs) => {
                Some((c.ident.to_string(), literal_sql(&c.expr, &[])))
            }
            _ => None,
        })
        .collect()
}

impl<'ast> Visit<'ast> for Prepass {
    fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
        collect_use(&u.tree, false, &mut self.imported);
    }
}

fn collect_use(tree: &syn::UseTree, under_sqlx: bool, out: &mut HashSet<String>) {
    match tree {
        syn::UseTree::Path(p) => collect_use(&p.tree, under_sqlx || p.ident == "sqlx", out),
        syn::UseTree::Name(n) if under_sqlx && SINKS.contains(&n.ident.to_string().as_str()) => {
            out.insert(n.ident.to_string());
        }
        syn::UseTree::Rename(r) if under_sqlx && SINKS.contains(&r.ident.to_string().as_str()) => {
            out.insert(r.rename.to_string());
        }
        syn::UseTree::Group(g) => {
            for t in &g.items {
                collect_use(t, under_sqlx, out);
            }
        }
        _ => {}
    }
}

/// 式がリテラル（か、その `concat!`・見えている `const`）なら SQL と開始行。`scopes` は内側が後ろ。
fn literal_sql(e: &Expr, scopes: &[Consts]) -> Option<(String, usize)> {
    match e {
        Expr::Lit(l) => match &l.lit {
            Lit::Str(s) => Some((s.value(), s.span().start().line)),
            _ => None,
        },
        Expr::Reference(r) => literal_sql(&r.expr, scopes),
        Expr::Paren(p) => literal_sql(&p.expr, scopes),
        Expr::Group(g) => literal_sql(&g.expr, scopes),
        Expr::Macro(m) if m.mac.path.is_ident("concat") => {
            let parts = m
                .mac
                .parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
                .ok()?;
            let mut sql = String::new();
            for p in &parts {
                sql.push_str(&literal_sql(p, scopes)?.0);
            }
            Some((sql, m.span().start().line))
        }
        Expr::Path(p) => {
            // 同じ名前は内側の定義が優先（Rust の名前解決と同じ）。内側の定義を復元できなければ、
            // 外側の別の SQL に落ちずに「分からない」（動的）にする。
            let id = p.path.get_ident()?.to_string();
            scopes
                .iter()
                .rev()
                .find_map(|c| c.get(&id))
                .cloned()
                .flatten()
        }
        _ => None,
    }
}

/// 2 周目: sqlx の呼び出しを集める。
struct Calls {
    /// 見えている `const`（ファイル → モジュール → ブロックの順に積む）。
    scopes: Vec<Consts>,
    imported: HashSet<String>,
    out: Extracted,
}

impl Calls {
    fn is_sink(&self, path: &syn::Path) -> bool {
        let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        match segs.as_slice() {
            // `use sqlx::query as q` のような別名もここで拾う（imported は取り込んだ後の名前）。
            [only] => self.imported.contains(only),
            [.., last] => SINKS.contains(&last.as_str()) && segs.iter().any(|s| s == "sqlx"),
            [] => false,
        }
    }
}

impl<'ast> Visit<'ast> for Calls {
    fn visit_file(&mut self, f: &'ast syn::File) {
        self.scopes.push(consts_of(f.items.iter()));
        syn::visit::visit_file(self, f);
        self.scopes.pop();
    }

    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        if is_test_attr(&m.attrs) {
            return;
        }
        let items = m.content.as_ref().map_or(&[][..], |(_, i)| i.as_slice());
        self.scopes.push(consts_of(items.iter()));
        syn::visit::visit_item_mod(self, m);
        self.scopes.pop();
    }

    fn visit_block(&mut self, b: &'ast syn::Block) {
        self.scopes
            .push(consts_of(b.stmts.iter().filter_map(|st| match st {
                syn::Stmt::Item(it) => Some(it),
                _ => None,
            })));
        syn::visit::visit_block(self, b);
        self.scopes.pop();
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        if !is_test_attr(&f.attrs) {
            syn::visit::visit_item_fn(self, f);
        }
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        if !is_test_attr(&f.attrs) {
            syn::visit::visit_impl_item_fn(self, f);
        }
    }

    fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
        if let Expr::Path(p) = &*c.func {
            if self.is_sink(&p.path) {
                let call_line = p.span().start().line;
                let arg = c.args.first();
                let via_const = matches!(arg, Some(Expr::Path(_)));
                match arg.and_then(|a| literal_sql(a, &self.scopes)) {
                    Some((sql, sql_line)) => self.out.sites.push(SqlSite {
                        call_line,
                        sql_line,
                        via_const,
                        sql,
                    }),
                    None => self.out.dynamic.push(call_line),
                }
            }
        }
        syn::visit::visit_expr_call(self, c);
    }
}

/// ソースの行コメント（`//` から行末まで）を、行番号（1 始まり）ごとに返す。文字列リテラル・文字リテラル・
/// ブロックコメントの中の `//` は数えない（注記を文字列に書いて検査を外せないようにする）。
pub fn line_comments(src: &str) -> HashMap<usize, String> {
    let cs: Vec<char> = src.chars().collect();
    let n = cs.len();
    let mut out = HashMap::new();
    let (mut i, mut line) = (0, 1);
    let ident = |k: usize| k > 0 && (cs[k - 1].is_alphanumeric() || cs[k - 1] == '_');
    while i < n {
        let c = cs[i];
        let next = cs.get(i + 1).copied();
        if c == '\n' {
            line += 1;
            i += 1;
        } else if c == '/' && next == Some('/') {
            let start = i;
            while i < n && cs[i] != '\n' {
                i += 1;
            }
            out.insert(line, cs[start..i].iter().collect());
        } else if c == '/' && next == Some('*') {
            let mut depth = 0usize;
            while i < n {
                if cs[i] == '/' && cs.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if cs[i] == '*' && cs.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    line += usize::from(cs[i] == '\n');
                    i += 1;
                }
            }
        } else if c == 'r' && !ident(i) && matches!(next, Some('"' | '#')) {
            // 生文字列 r"..." / r#"..."#（br"..." の b は識別子文字なので、r の前が b でも通す）。
            let mut j = i + 1;
            let mut hashes = 0;
            while cs.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if cs.get(j) != Some(&'"') {
                i += 1;
                continue;
            }
            j += 1;
            while j < n {
                if cs[j] == '"' && (1..=hashes).all(|h| cs.get(j + h) == Some(&'#')) {
                    j += 1 + hashes;
                    break;
                }
                line += usize::from(cs[j] == '\n');
                j += 1;
            }
            i = j;
        } else if c == '"' {
            i += 1;
            while i < n && cs[i] != '"' {
                if cs[i] == '\\' {
                    i += 1;
                }
                if i < n && cs[i] == '\n' {
                    line += 1;
                }
                i += 1;
            }
            i += 1;
        } else if c == '\'' {
            // 文字リテラル（'x'・'\''）とライフタイム（'a）を分ける。
            if next == Some('\\') {
                i += 2;
                while i < n && cs[i] != '\'' {
                    i += 1;
                }
                i += 1;
            } else if cs.get(i + 2) == Some(&'\'') {
                i += 3;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// `// querylint: allow(<rule>[, <rule>...]) <reason>` なら、外す規則（規則 ID かパック名）の一覧。
/// 理由が空なら `None`（理由は必須）。
pub fn querylint_allow(comment: &str) -> Option<Vec<String>> {
    let comment = &comment[comment.find("//")?..];
    let rest = &comment[comment.find("querylint")? + "querylint".len()..];
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix("allow(")?;
    let close = rest.find(')')?;
    let rules: Vec<String> = rest[..close]
        .split(',')
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .collect();
    let reason = rest[close + 1..].trim();
    (!rules.is_empty() && !reason.is_empty()).then_some(rules)
}

/// 行に `// <marker>: allow(<理由>)` があれば理由（空でないもの）。
pub fn allow_reason<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let comment = &line[line.find("//")?..];
    let rest = &comment[comment.find(marker)? + marker.len()..];
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix("allow(")?;
    let reason = rest[..rest.find(')')?].trim();
    (!reason.is_empty()).then_some(reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_literals_consts_concat_and_dynamic() {
        let src = r##"
use sqlx::{query as q2, Row};
const SQL: &str = "SELECT 1 FROM c";
async fn f(pool: &sqlx::PgPool, t: &str) {
    sqlx::query("SELECT 1 FROM a").execute(pool).await;
    sqlx::query_as::<_, (i32,)>(r#"SELECT 1
        FROM b"#);
    sqlx::query(SQL);
    sqlx::query(concat!("SELECT 1 ", "FROM d"));
    sqlx::query(&format!("SELECT {t}"));
    q2("SELECT 1 FROM e");
    query("SELECT 1 FROM not_sqlx");
}
#[cfg(test)]
mod tests { fn g() { sqlx::query("SELECT 1 FROM test_only"); } }
#[test]
fn h() { sqlx::query("SELECT 1 FROM test_fn"); }
"##;
        let x = extract(src).unwrap();
        let sqls: Vec<&str> = x.sites.iter().map(|s| s.sql.as_str()).collect();
        assert_eq!(
            sqls,
            vec![
                "SELECT 1 FROM a",
                "SELECT 1\n        FROM b",
                "SELECT 1 FROM c",
                "SELECT 1 FROM d",
                "SELECT 1 FROM e",
            ]
        );
        assert_eq!(x.sites[0].call_line, 5);
        assert_eq!(x.sites[2].sql_line, 3);
        assert_eq!(x.dynamic, vec![10]);
    }

    #[test]
    fn consts_resolve_lexically_and_skip_tests() {
        let src = r#"
fn a() {
    const SQL: &str = "DELETE FROM a";
    sqlx::query(SQL);
}
fn b() {
    const SQL: &str = "DELETE FROM b";
    sqlx::query(SQL);
}
const TOP: &str = "DELETE FROM top";
fn c() { sqlx::query(TOP); }
#[cfg(test)]
mod tests { const TOP: &str = "DELETE FROM test"; }
"#;
        let x = extract(src).unwrap();
        let got: Vec<(&str, bool)> = x
            .sites
            .iter()
            .map(|s| (s.sql.as_str(), s.via_const))
            .collect();
        assert_eq!(
            got,
            vec![
                ("DELETE FROM a", true),
                ("DELETE FROM b", true),
                ("DELETE FROM top", true)
            ]
        );
    }

    #[test]
    fn unresolvable_inner_const_shadows_outer() {
        let src = r#"
const SQL: &str = "SELECT 1 FROM t WHERE tenant_id = $1";
fn f() {
    const SQL: &str = concat!("SELECT tenant_id FROM ", stringify!(t));
    sqlx::query(SQL);
}
"#;
        let x = extract(src).unwrap();
        assert!(x.sites.is_empty(), "{:?}", x.sites);
        assert_eq!(x.dynamic, vec![5]);
    }

    #[test]
    fn comments_ignore_string_contents() {
        let src = "let a = \"x // tenant-sql: allow(no)\"; // tenant-sql: allow(yes)\nlet b = r#\"// tenant-sql: allow(raw)\"#;\n/* // tenant-sql: allow(block) */\nlet c = '\\''; let d: &'static str = \"//\"; // ok\n";
        let c = line_comments(src);
        assert_eq!(
            c.get(&1).map(String::as_str),
            Some("// tenant-sql: allow(yes)")
        );
        assert!(!c.contains_key(&2));
        assert!(!c.contains_key(&3));
        assert_eq!(c.get(&4).map(String::as_str), Some("// ok"));
    }

    #[test]
    fn querylint_allow_needs_rules_and_reason() {
        assert_eq!(
            querylint_allow("// querylint: allow(safety/delete-without-where, scope) GC job"),
            Some(vec!["safety/delete-without-where".into(), "scope".into()])
        );
        assert_eq!(querylint_allow("// querylint: allow(scope)"), None);
        assert_eq!(querylint_allow("// querylint: allow() reason"), None);
        assert_eq!(querylint_allow("// tenant-sql: allow(x)"), None);
        assert_eq!(
            querylint_allow("x // querylint:allow(scope)  why "),
            Some(vec!["scope".into()])
        );
    }

    #[test]
    fn rejects_unparsable_source() {
        assert!(extract("fn (").is_err());
    }

    #[test]
    fn allow_reason_requires_comment_and_reason() {
        let m = "tenant-sql";
        assert_eq!(
            allow_reason("  // tenant-sql: allow(横断 GC)", m),
            Some("横断 GC")
        );
        assert_eq!(allow_reason("x // tenant-sql:allow( r )", m), Some("r"));
        assert_eq!(allow_reason("// tenant-sql: allow()", m), None);
        assert_eq!(allow_reason("\"tenant-sql: allow(x)\"", m), None);
        assert_eq!(allow_reason("// org-sql: allow(x)", m), None);
        assert_eq!(allow_reason("// tenant-sql allow(x)", m), None);
    }
}
