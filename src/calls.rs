//! Facts about each sqlx call in Rust source: what is chained onto it (`.bind()`, the executing
//! method and its executor), whether it runs inside a loop, which function it is in, and how its
//! result is used (filtered in Rust, compared with 0). Rules combine them with facts about the
//! SQL (see `analyze::sql_facts`).
//!
//! Only chains written in one expression are followed (`sqlx::query(..).bind(a).fetch_all(&pool)`)
//! plus a result bound with `let` and used later in the same block. A query stored in a variable
//! and executed elsewhere has no known bind count.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{BinOp, Expr, Lit};

use crate::extract::{imported_sinks, is_sink_path, is_test_attr};

/// Methods that run a query.
const TERMINALS: &[&str] = &[
    "execute",
    "fetch",
    "fetch_all",
    "fetch_one",
    "fetch_optional",
    "fetch_many",
];

/// Methods that filter or search the rows of a `Vec` / iterator (`filter_map` mostly converts
/// rows, so it is not one).
const FILTERS: &[&str] = &["filter", "find", "retain"];

/// Facts about one sqlx call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct CallFacts {
    /// Line of the called function name (matches `SqlSite::call_line`).
    pub line: usize,
    /// The sqlx function (`query`, `query_as_with`, ...).
    pub sink: String,
    /// Number of `.bind()` calls before the executing method; `None` when the chain does not
    /// reach one (the query is stored and bound elsewhere).
    pub binds: Option<usize>,
    /// The executing method (`fetch_all`, `execute`, ...).
    pub terminal: Option<String>,
    /// The last identifier of the executor argument (`pool` for `&self.pool`, `tx` for `&mut *tx`).
    pub executor: Option<String>,
    /// Whether the call is inside a `for` / `while` / `loop` body.
    pub in_loop: bool,
    /// The enclosing function (`Type::method` or `function`).
    pub function: String,
    /// Whether the rows are fetched with `fetch_all` and then filtered in Rust.
    pub filtered: bool,
    /// Whether the result is compared with 0 (or `>= 1`).
    pub compared_with_zero: bool,
    /// Whether a bound value is a `format!` containing `%` (a LIKE pattern built in Rust).
    pub percent_bind: bool,
}

/// Facts of every sqlx call in the source, by call line. Test code is skipped.
pub fn call_facts(src: &str) -> Result<BTreeMap<usize, CallFacts>, String> {
    let file = syn::parse_file(src).map_err(|e| e.to_string())?;
    let mut v = Visitor {
        imported: imported_sinks(&file),
        loops: 0,
        functions: Vec::new(),
        impls: Vec::new(),
        out: BTreeMap::new(),
        filtered: BTreeSet::new(),
        compared: BTreeSet::new(),
    };
    v.visit_file(&file);
    let mut out = v.out;
    for line in v.filtered {
        if let Some(f) = out.get_mut(&line) {
            f.filtered |= f.terminal.as_deref() == Some("fetch_all");
        }
    }
    for line in v.compared {
        if let Some(f) = out.get_mut(&line) {
            f.compared_with_zero = true;
        }
    }
    Ok(out)
}

struct Visitor {
    imported: HashSet<String>,
    loops: usize,
    functions: Vec<String>,
    impls: Vec<String>,
    out: BTreeMap<usize, CallFacts>,
    filtered: BTreeSet<usize>,
    compared: BTreeSet<usize>,
}

/// A sqlx call and the methods chained onto it (innermost first).
struct Chain<'a> {
    line: usize,
    sink: String,
    methods: Vec<&'a syn::ExprMethodCall>,
}

impl Visitor {
    fn chain<'a>(&self, mut e: &'a Expr) -> Option<Chain<'a>> {
        let mut methods = Vec::new();
        loop {
            match e {
                Expr::MethodCall(m) => {
                    methods.push(m);
                    e = &m.receiver;
                }
                Expr::Await(a) => e = &a.base,
                Expr::Try(t) => e = &t.expr,
                Expr::Paren(p) => e = &p.expr,
                Expr::Call(c) => {
                    let Expr::Path(p) = &*c.func else {
                        return None;
                    };
                    if !is_sink_path(&p.path, &self.imported) {
                        return None;
                    }
                    methods.reverse();
                    let sink = p
                        .path
                        .segments
                        .last()
                        .map_or_else(String::new, |s| s.ident.to_string());
                    return Some(Chain {
                        line: p.span().start().line,
                        sink,
                        methods,
                    });
                }
                _ => return None,
            }
        }
    }

    fn record(&mut self, c: &Chain<'_>) {
        if self.out.contains_key(&c.line) {
            return;
        }
        let terminal = c
            .methods
            .iter()
            .position(|m| TERMINALS.contains(&m.method.to_string().as_str()));
        let before = &c.methods[..terminal.unwrap_or(c.methods.len())];
        let binds = terminal.map(|_| before.iter().filter(|m| m.method == "bind").count());
        let term = terminal.map(|i| c.methods[i]);
        let after = terminal.map_or(&[][..], |i| &c.methods[i + 1..]);
        let function = match (self.impls.last(), self.functions.last()) {
            (Some(t), Some(f)) if !t.is_empty() => format!("{t}::{f}"),
            (_, Some(f)) => f.clone(),
            _ => String::new(),
        };
        let facts = CallFacts {
            line: c.line,
            sink: c.sink.clone(),
            binds,
            terminal: term.map(|m| m.method.to_string()),
            executor: term.and_then(|m| m.args.first()).and_then(last_ident),
            in_loop: self.loops > 0,
            function,
            filtered: term.is_some_and(|m| m.method == "fetch_all")
                && after
                    .iter()
                    .any(|m| FILTERS.contains(&m.method.to_string().as_str())),
            compared_with_zero: false,
            percent_bind: before
                .iter()
                .filter(|m| m.method == "bind")
                .filter_map(|m| m.args.first())
                .any(is_percent_format),
        };
        self.out.insert(c.line, facts);
    }

    fn in_function(&mut self, name: String, f: impl FnOnce(&mut Self)) {
        let saved = std::mem::take(&mut self.loops);
        self.functions.push(name);
        f(self);
        self.functions.pop();
        self.loops = saved;
    }

    fn in_loop(&mut self, f: impl FnOnce(&mut Self)) {
        self.loops += 1;
        f(self);
        self.loops -= 1;
    }
}

/// The last identifier of an executor expression.
fn last_ident(e: &Expr) -> Option<String> {
    match e {
        Expr::Reference(r) => last_ident(&r.expr),
        Expr::Unary(u) => last_ident(&u.expr),
        Expr::Paren(p) => last_ident(&p.expr),
        Expr::Field(f) => match &f.member {
            syn::Member::Named(id) => Some(id.to_string()),
            syn::Member::Unnamed(_) => last_ident(&f.base),
        },
        Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        Expr::MethodCall(m) => {
            let name = m.method.to_string();
            if matches!(
                name.as_str(),
                "as_mut" | "as_ref" | "borrow" | "borrow_mut" | "deref" | "deref_mut" | "clone"
            ) {
                last_ident(&m.receiver)
            } else {
                Some(name)
            }
        }
        _ => None,
    }
}

/// `format!("%{}%", q)` (also behind `&`).
fn is_percent_format(e: &Expr) -> bool {
    match e {
        Expr::Reference(r) => is_percent_format(&r.expr),
        Expr::Macro(m) => {
            m.mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "format")
                && m.mac
                    .parse_body_with(
                        syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated,
                    )
                    .ok()
                    .and_then(|args| match args.first() {
                        Some(Expr::Lit(l)) => match &l.lit {
                            Lit::Str(s) => Some(s.value()),
                            _ => None,
                        },
                        _ => None,
                    })
                    .is_some_and(|s| s.contains('%') && s.contains('{'))
        }
        _ => false,
    }
}

fn int_lit(e: &Expr) -> Option<u64> {
    match e {
        Expr::Lit(l) => match &l.lit {
            Lit::Int(i) => i.base10_parse().ok(),
            _ => None,
        },
        Expr::Paren(p) => int_lit(&p.expr),
        _ => None,
    }
}

/// Whether `a op b` tests a count against zero (`> 0`, `== 0`, `!= 0`, `>= 1`, `< 1`), with the
/// count on the left; the caller tries both orders.
fn zero_test(op: &BinOp, n: u64, count_on_left: bool) -> bool {
    use BinOp::{Eq, Ge, Gt, Le, Lt, Ne};
    match (n, count_on_left) {
        (0, true) => matches!(op, Gt(_) | Eq(_) | Ne(_) | Le(_)),
        (0, false) => matches!(op, Lt(_) | Eq(_) | Ne(_) | Ge(_)),
        (1, true) => matches!(op, Ge(_) | Lt(_)),
        (1, false) => matches!(op, Le(_) | Gt(_)),
        _ => false,
    }
}

fn ident_of(e: &Expr) -> Option<String> {
    match e {
        Expr::Path(p) => p.path.get_ident().map(ToString::to_string),
        Expr::Unary(u) => ident_of(&u.expr),
        Expr::Paren(p) => ident_of(&p.expr),
        _ => None,
    }
}

/// Uses of a `let`-bound result later in a block. Filtering counts only when it consumes the
/// rows (`rows.into_iter().filter(..)`, `rows.retain(..)`) outside loops and closures; a lookup
/// in a loop (`rows.iter().find(..)` per item) is a join done in memory, not a missing WHERE.
struct Uses<'n> {
    name: &'n str,
    nested: usize,
    filtered: bool,
    compared: bool,
}

impl<'ast> Visit<'ast> for Uses<'_> {
    fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
        let method = m.method.to_string();
        if self.nested == 0 && FILTERS.contains(&method.as_str()) {
            let consumed = match &*m.receiver {
                Expr::MethodCall(inner) if inner.method == "into_iter" => {
                    ident_of(&inner.receiver).as_deref() == Some(self.name)
                }
                r => method == "retain" && ident_of(r).as_deref() == Some(self.name),
            };
            self.filtered |= consumed;
        }
        syn::visit::visit_expr_method_call(self, m);
    }

    fn visit_expr_closure(&mut self, c: &'ast syn::ExprClosure) {
        self.nested += 1;
        syn::visit::visit_expr_closure(self, c);
        self.nested -= 1;
    }

    fn visit_expr_for_loop(&mut self, f: &'ast syn::ExprForLoop) {
        self.visit_expr(&f.expr);
        self.nested += 1;
        self.visit_block(&f.body);
        self.nested -= 1;
    }

    fn visit_expr_binary(&mut self, b: &'ast syn::ExprBinary) {
        let left = ident_of(&b.left).as_deref() == Some(self.name);
        let right = ident_of(&b.right).as_deref() == Some(self.name);
        if (left && int_lit(&b.right).is_some_and(|n| zero_test(&b.op, n, true)))
            || (right && int_lit(&b.left).is_some_and(|n| zero_test(&b.op, n, false)))
        {
            self.compared = true;
        }
        syn::visit::visit_expr_binary(self, b);
    }
}

fn let_name(p: &syn::Pat) -> Option<String> {
    match p {
        syn::Pat::Ident(i) => Some(i.ident.to_string()),
        syn::Pat::Type(t) => let_name(&t.pat),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for Visitor {
    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        if !is_test_attr(&m.attrs) {
            syn::visit::visit_item_mod(self, m);
        }
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        let name = match &*i.self_ty {
            syn::Type::Path(p) => p
                .path
                .segments
                .last()
                .map_or_else(String::new, |s| s.ident.to_string()),
            _ => String::new(),
        };
        self.impls.push(name);
        syn::visit::visit_item_impl(self, i);
        self.impls.pop();
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        if !is_test_attr(&f.attrs) {
            // A free function is not a method of an enclosing impl.
            let saved = std::mem::take(&mut self.impls);
            self.in_function(f.sig.ident.to_string(), |s| syn::visit::visit_item_fn(s, f));
            self.impls = saved;
        }
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        if !is_test_attr(&f.attrs) {
            self.in_function(f.sig.ident.to_string(), |s| {
                syn::visit::visit_impl_item_fn(s, f);
            });
        }
    }

    fn visit_expr_for_loop(&mut self, f: &'ast syn::ExprForLoop) {
        self.visit_expr(&f.expr);
        self.in_loop(|s| s.visit_block(&f.body));
    }

    fn visit_expr_while(&mut self, w: &'ast syn::ExprWhile) {
        self.in_loop(|s| syn::visit::visit_expr_while(s, w));
    }

    fn visit_expr_loop(&mut self, l: &'ast syn::ExprLoop) {
        self.in_loop(|s| syn::visit::visit_expr_loop(s, l));
    }

    fn visit_expr(&mut self, e: &'ast Expr) {
        if let Some(c) = self.chain(e) {
            self.record(&c);
        }
        syn::visit::visit_expr(self, e);
    }

    fn visit_expr_binary(&mut self, b: &'ast syn::ExprBinary) {
        for (side, other, left) in [(&b.left, &b.right, true), (&b.right, &b.left, false)] {
            if let (Some(c), Some(n)) = (self.chain(side), int_lit(other)) {
                if zero_test(&b.op, n, left) {
                    self.compared.insert(c.line);
                }
            }
        }
        syn::visit::visit_expr_binary(self, b);
    }

    fn visit_block(&mut self, b: &'ast syn::Block) {
        for (i, st) in b.stmts.iter().enumerate() {
            let syn::Stmt::Local(l) = st else {
                continue;
            };
            let (Some(name), Some(init)) = (let_name(&l.pat), l.init.as_ref()) else {
                continue;
            };
            let Some(c) = self.chain(&init.expr) else {
                continue;
            };
            let mut uses = Uses {
                name: &name,
                nested: 0,
                filtered: false,
                compared: false,
            };
            for later in &b.stmts[i + 1..] {
                uses.visit_stmt(later);
            }
            if uses.filtered {
                self.filtered.insert(c.line);
            }
            if uses.compared {
                self.compared.insert(c.line);
            }
        }
        syn::visit::visit_block(self, b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(src: &str) -> Vec<CallFacts> {
        call_facts(src).unwrap().into_values().collect()
    }

    #[test]
    fn chains_binds_executor_and_loops() {
        let f = facts(
            "impl Repo {\n async fn a(&self, ids: &[i64]) {\n  sqlx::query(\"SELECT 1\")\n   .bind(1).bind(2)\n   .fetch_all(&self.pool).await?;\n  for id in ids {\n   sqlx::query(\"x\").bind(id).execute(&mut *tx).await?;\n  }\n  let q = sqlx::query(\"y\");\n }\n}\nfn free() { sqlx::query_scalar(\"z\").fetch_one(state.db()).await; }\n",
        );
        assert_eq!(f.len(), 4);
        assert_eq!(
            (f[0].binds, f[0].terminal.as_deref()),
            (Some(2), Some("fetch_all"))
        );
        assert_eq!(f[0].executor.as_deref(), Some("pool"));
        assert_eq!(f[0].function, "Repo::a");
        assert!(!f[0].in_loop);
        assert!(f[1].in_loop);
        assert_eq!(f[1].executor.as_deref(), Some("tx"));
        assert_eq!(f[2].binds, None);
        assert_eq!(f[3].function, "free");
        assert_eq!(f[3].executor.as_deref(), Some("db"));
    }

    #[test]
    fn result_uses() {
        let f = facts(
            "fn a() {\n let rows = sqlx::query_as::<_, R>(\"S\").fetch_all(&p).await?;\n let v: Vec<_> = rows.into_iter().filter(|r| r.ok).collect();\n let n: i64 = sqlx::query_scalar(\"C\").fetch_one(&p).await?;\n if n > 0 {}\n let x = sqlx::query_scalar(\"D\").fetch_one(&p).await? == 0;\n sqlx::query(\"E\").fetch_all(&p).await?.into_iter().find(|r| r.a);\n let o = sqlx::query(\"F\").fetch_one(&p).await?;\n o.iter().filter(|x| true);\n let m = sqlx::query(\"G\").fetch_all(&p).await?;\n for i in xs { m.iter().find(|r| r.id == i); }\n}\n",
        );
        let by_line = |l: usize| f.iter().find(|x| x.line == l).unwrap();
        assert!(by_line(2).filtered);
        assert!(by_line(4).compared_with_zero);
        assert!(by_line(6).compared_with_zero);
        assert!(by_line(7).filtered);
        // Filtering what `fetch_one` returned is not filtering rows.
        assert!(!by_line(8).filtered);
        // A lookup per item is a join in memory, not a missing WHERE.
        assert!(!by_line(10).filtered);
    }

    #[test]
    fn percent_binds_and_tests_are_skipped() {
        let f = facts(
            "fn a(q: &str) {\n sqlx::query(\"S\").bind(format!(\"%{q}%\")).fetch_all(&p);\n sqlx::query(\"S\").bind(format!(\"{q}\")).fetch_all(&p);\n}\n#[cfg(test)]\nmod tests { fn t() { sqlx::query(\"T\").execute(&p); } }\n",
        );
        assert_eq!(f.len(), 2);
        assert!(f[0].percent_bind);
        assert!(!f[1].percent_bind);
        assert!(call_facts("fn (").is_err());
    }
}
