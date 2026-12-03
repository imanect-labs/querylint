//! Extracts the SQL passed to sqlx from Rust source.
//!
//! Targets the first argument of `sqlx::query`-family functions ([`SINKS`]). Looks at calls qualified with `sqlx::` and
//! calls to names imported with `use sqlx::{query, ...}`. The SQL is recovered if the first argument is one of:
//!
//! - A string literal (`"..."`, `r#"..."#`)
//! - `concat!` of string literals only
//! - `format!` of a single string literal without placeholders
//! - A name referring to `const X: &str = <one of the above>` in the same file
//!
//! Anything else (`&format!(...)`, variables, `QueryBuilder`) is returned as **dynamic**, with only its location (it cannot be checked statically).
//! A dynamic call is marked **formatted** when its SQL is a `format!` with placeholders, directly or through a
//! `let` binding in an enclosing block (`let sql = format!(...); sqlx::query(&sql)`).
//! Code inside `#[cfg(test)]` and `#[test]` functions is skipped. Calls inside macro arguments (`tokio::join!(...)`, etc.)
//! are not visible because syn cannot parse them as expressions.

use std::collections::{HashMap, HashSet};

use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Attribute, Expr, Lit, Token};

/// Names of sqlx functions that take SQL.
pub const SINKS: &[&str] = &[
    "query",
    "query_as",
    "query_scalar",
    "query_with",
    "query_as_with",
    "query_scalar_with",
];

/// A single extracted SQL statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlSite {
    /// Line of the call (function name), 1-based.
    pub call_line: usize,
    /// Line where the SQL literal starts, 1-based. When it refers to a `const`, the line of the `const`.
    pub sql_line: usize,
    /// Whether it refers to a `const` (`sql_line` is then a definition line away from the call).
    pub via_const: bool,
    pub sql: String,
}

/// A call whose SQL is built at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DynamicSite {
    /// Line of the call, 1-based.
    pub line: usize,
    /// Last line of the SQL argument (the argument spans `line..=end_line`).
    pub end_line: usize,
    /// Whether the SQL is a `format!` with placeholders (values interpolated into the text).
    pub formatted: bool,
    /// Lines of the `let` the argument reads, if any (part of the call's identity).
    pub binding: Option<(usize, usize)>,
}

/// Result for one file.
#[derive(Debug, Default, Clone)]
pub struct Extracted {
    pub sites: Vec<SqlSite>,
    /// Calls that pass dynamically built SQL.
    pub dynamic: Vec<DynamicSite>,
}

/// Extracts SQL from source.
pub fn extract(src: &str) -> Result<Extracted, String> {
    let file = syn::parse_file(src).map_err(|e| e.to_string())?;
    let mut v = Calls {
        scopes: Vec::new(),
        lets: Vec::new(),
        imported: imported_sinks(&file),
        out: Extracted::default(),
    };
    v.visit_file(&file);
    v.out.sites.sort_by_key(|s| s.call_line);
    v.out.dynamic.sort_unstable();
    Ok(v.out)
}

pub(crate) fn is_test_attr(attrs: &[Attribute]) -> bool {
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

/// Names imported with `use sqlx::{query, ...}` (aliases included).
pub(crate) fn imported_sinks(file: &syn::File) -> HashSet<String> {
    let mut pre = Prepass::default();
    pre.visit_file(file);
    pre.imported
}

/// Whether a called path is an sqlx function taking SQL.
pub(crate) fn is_sink_path(path: &syn::Path, imported: &HashSet<String>) -> bool {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    match segs.as_slice() {
        // Aliases like `use sqlx::query as q` are picked up here too (`imported` holds the names after import).
        [only] => imported.contains(only),
        [.., last] => SINKS.contains(&last.as_str()) && segs.iter().any(|s| s == "sqlx"),
        [] => false,
    }
}

/// First pass: collects names imported with `use sqlx::...`.
#[derive(Default)]
struct Prepass {
    imported: HashSet<String>,
}

/// Name → (SQL, definition line). Definitions whose SQL cannot be recovered are kept as `None` (to shadow outer definitions of the same name).
type Consts = HashMap<String, Option<(String, usize)>>;

/// SQL of the `const` items in a sequence of items (file, module, block). Test-only items are excluded.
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

/// If the expression is a literal (or a `concat!` of them, or a visible `const`), the SQL and its starting line. In `scopes`, inner scopes come last.
fn literal_sql(e: &Expr, scopes: &[Consts]) -> Option<(String, usize)> {
    match e {
        Expr::Lit(l) => match &l.lit {
            Lit::Str(s) => Some((s.value(), s.span().start().line)),
            _ => None,
        },
        Expr::Reference(r) => literal_sql(&r.expr, scopes),
        Expr::Paren(p) => literal_sql(&p.expr, scopes),
        Expr::Group(g) => literal_sql(&g.expr, scopes),
        Expr::Macro(m) if m.mac.path.is_ident("format") => format_sql(m, scopes),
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
            // For the same name, the inner definition wins (as in Rust name resolution). If the inner definition cannot be recovered,
            // treat it as unknown (dynamic) instead of falling back to a different outer SQL.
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

/// `format!` whose every placeholder is a recoverable literal or `const` (`{}`, `{0}`, `{NAME}`,
/// `{name}` with `name = <literal>`; no format specs): the SQL with the values substituted.
fn format_sql(m: &syn::ExprMacro, scopes: &[Consts]) -> Option<(String, usize)> {
    let parts = m
        .mac
        .parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
        .ok()?;
    let mut iter = parts.iter();
    let Some(Expr::Lit(l)) = iter.next() else {
        return None;
    };
    let Lit::Str(s) = &l.lit else {
        return None;
    };
    let (mut positional, mut named) = (Vec::new(), HashMap::new());
    for a in iter {
        match a {
            Expr::Assign(asg) => {
                let Expr::Path(p) = &*asg.left else {
                    return None;
                };
                named.insert(p.path.get_ident()?.to_string(), &*asg.right);
            }
            e => positional.push(e),
        }
    }
    let fmt = s.value();
    let mut out = String::new();
    let mut next = 0;
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                out.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                out.push('}');
            }
            '{' => {
                let spec: String = chars.by_ref().take_while(|&c| c != '}').collect();
                let value = if spec.is_empty() {
                    next += 1;
                    format_arg(positional.get(next - 1)?, scopes)?
                } else if let Ok(i) = spec.parse::<usize>() {
                    format_arg(positional.get(i)?, scopes)?
                } else if let Some(e) = named.get(spec.as_str()) {
                    format_arg(e, scopes)?
                } else if spec.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    // An implicitly captured name: a visible binding or `const`.
                    scopes
                        .iter()
                        .rev()
                        .find_map(|c| c.get(&spec))
                        .cloned()
                        .flatten()?
                        .0
                } else {
                    return None; // `{:?}`, `{x:>5}`, ...
                };
                out.push_str(&value);
            }
            c => out.push(c),
        }
    }
    Some((out, s.span().start().line))
}

/// The patterns of a function's parameters (`self` binds nothing that can hold SQL).
fn fn_params(sig: &syn::Signature) -> impl Iterator<Item = &syn::Pat> {
    sig.inputs.iter().filter_map(|a| match a {
        syn::FnArg::Typed(t) => Some(&*t.pat),
        syn::FnArg::Receiver(_) => None,
    })
}

/// A `format!` argument as text: a recoverable SQL string, or a number / bool literal.
fn format_arg(e: &Expr, scopes: &[Consts]) -> Option<String> {
    if let Expr::Lit(l) = e {
        match &l.lit {
            Lit::Int(i) => return Some(i.base10_digits().to_string()),
            Lit::Float(f) => return Some(f.base10_digits().to_string()),
            Lit::Bool(b) => return Some(b.value.to_string()),
            _ => {}
        }
    }
    literal_sql(e, scopes).map(|(s, _)| s)
}

/// Whether a format string has a placeholder (`{}`, `{x}`; not `{{`).
fn has_placeholder(s: &str) -> bool {
    s.replace("{{", "").contains('{')
}

/// Whether the expression is a `format!` with placeholders.
fn is_interpolating_format(e: &Expr) -> bool {
    let Expr::Macro(m) = e else {
        return false;
    };
    if !m.mac.path.is_ident("format") {
        return false;
    }
    let Ok(parts) = m
        .mac
        .parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
    else {
        return false;
    };
    match parts.first() {
        Some(Expr::Lit(l)) => match &l.lit {
            Lit::Str(s) => parts.len() > 1 || has_placeholder(&s.value()),
            _ => true,
        },
        _ => true,
    }
}

/// A `let` binding or a parameter, as seen by the calls after it.
#[derive(Debug, Clone)]
struct Local {
    name: String,
    /// The SQL it holds, when recoverable (immutable bindings only).
    sql: Option<(String, usize)>,
    /// Whether it holds an interpolating `format!`.
    formatted: bool,
    /// Lines of the `let` statement (`None` for parameters).
    span: Option<(usize, usize)>,
}

/// Names bound by a pattern, and whether it is a single immutable name.
fn pat_names(p: &syn::Pat, out: &mut Vec<String>) {
    match p {
        syn::Pat::Ident(i) => {
            out.push(i.ident.to_string());
            if let Some((_, sub)) = &i.subpat {
                pat_names(sub, out);
            }
        }
        syn::Pat::Type(t) => pat_names(&t.pat, out),
        syn::Pat::Reference(r) => pat_names(&r.pat, out),
        syn::Pat::Paren(pp) => pat_names(&pp.pat, out),
        syn::Pat::Tuple(t) => t.elems.iter().for_each(|e| pat_names(e, out)),
        syn::Pat::TupleStruct(t) => t.elems.iter().for_each(|e| pat_names(e, out)),
        syn::Pat::Slice(sl) => sl.elems.iter().for_each(|e| pat_names(e, out)),
        syn::Pat::Or(o) => o.cases.iter().for_each(|e| pat_names(e, out)),
        syn::Pat::Struct(st) => st.fields.iter().for_each(|f| pat_names(&f.pat, out)),
        _ => {}
    }
}

fn single_immutable(p: &syn::Pat) -> bool {
    match p {
        syn::Pat::Ident(i) => i.mutability.is_none() && i.subpat.is_none(),
        syn::Pat::Type(t) => single_immutable(&t.pat),
        _ => false,
    }
}

/// Second pass: collects sqlx calls.
struct Calls {
    /// Visible `const`s (stacked in file → module → block order).
    scopes: Vec<Consts>,
    /// `let` bindings and parameters of the enclosing blocks, functions and closures, in the
    /// order they were seen (so a call only sees the bindings before it).
    lets: Vec<Vec<Local>>,
    imported: HashSet<String>,
    out: Extracted,
}

impl Calls {
    /// The visible binding of a name (innermost, latest first).
    fn local(&self, name: &str) -> Option<&Local> {
        self.lets
            .iter()
            .rev()
            .find_map(|layer| layer.iter().rev().find(|l| l.name == name))
    }

    /// The binding an argument reads (`&sql`, `sql.as_str()`, ...).
    fn local_of(&self, e: &Expr) -> Option<&Local> {
        match e {
            Expr::Reference(r) => self.local_of(&r.expr),
            Expr::Paren(p) => self.local_of(&p.expr),
            Expr::Group(g) => self.local_of(&g.expr),
            Expr::Unary(u) => self.local_of(&u.expr),
            Expr::MethodCall(m) => self.local_of(&m.receiver),
            Expr::Path(p) => self.local(&p.path.get_ident()?.to_string()),
            _ => None,
        }
    }

    /// The SQL of an expression, with visible bindings shadowing `const`s of the same name.
    fn recover(&mut self, e: &Expr) -> Option<(String, usize)> {
        let mut layer = Consts::new();
        for l in self.lets.iter().flatten() {
            layer.insert(l.name.clone(), l.sql.clone());
        }
        self.scopes.push(layer);
        let sql = literal_sql(e, &self.scopes);
        self.scopes.pop();
        sql
    }

    fn with_params<'p>(
        &mut self,
        pats: impl Iterator<Item = &'p syn::Pat>,
        f: impl FnOnce(&mut Self),
    ) {
        let mut names = Vec::new();
        for p in pats {
            pat_names(p, &mut names);
        }
        self.lets.push(
            names
                .into_iter()
                .map(|name| Local {
                    name,
                    sql: None,
                    formatted: false,
                    span: None,
                })
                .collect(),
        );
        f(self);
        self.lets.pop();
    }

    /// Whether a dynamic SQL argument is (or names a local bound to) an interpolating `format!`.
    fn formatted(&self, e: &Expr) -> bool {
        match e {
            Expr::Reference(r) => self.formatted(&r.expr),
            Expr::Paren(p) => self.formatted(&p.expr),
            Expr::Group(g) => self.formatted(&g.expr),
            Expr::Unary(u) => self.formatted(&u.expr),
            Expr::MethodCall(m) => {
                matches!(
                    m.method.to_string().as_str(),
                    "as_str" | "as_ref" | "to_string" | "to_owned" | "clone" | "into"
                ) && self.formatted(&m.receiver)
            }
            Expr::Path(p) => p
                .path
                .get_ident()
                .and_then(|id| self.local(&id.to_string()))
                .is_some_and(|l| l.formatted),
            e => is_interpolating_format(e),
        }
    }

    fn is_sink(&self, path: &syn::Path) -> bool {
        is_sink_path(path, &self.imported)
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
        self.lets.push(Vec::new());
        syn::visit::visit_block(self, b);
        self.lets.pop();
        self.scopes.pop();
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        if !is_test_attr(&f.attrs) {
            self.with_params(fn_params(&f.sig), |s| syn::visit::visit_item_fn(s, f));
        }
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        if !is_test_attr(&f.attrs) {
            self.with_params(fn_params(&f.sig), |s| syn::visit::visit_impl_item_fn(s, f));
        }
    }

    fn visit_expr_closure(&mut self, c: &'ast syn::ExprClosure) {
        self.with_params(c.inputs.iter(), |s| syn::visit::visit_expr_closure(s, c));
    }

    // `for x in ...`, `if let` / `while let` and `match` arms bind names too: they shadow.
    fn visit_expr_for_loop(&mut self, f: &'ast syn::ExprForLoop) {
        self.visit_expr(&f.expr);
        self.with_params(std::iter::once(&*f.pat), |s| s.visit_block(&f.body));
    }

    fn visit_arm(&mut self, a: &'ast syn::Arm) {
        self.with_params(std::iter::once(&a.pat), |s| syn::visit::visit_arm(s, a));
    }

    fn visit_expr_let(&mut self, l: &'ast syn::ExprLet) {
        syn::visit::visit_expr_let(self, l);
        let mut names = Vec::new();
        pat_names(&l.pat, &mut names);
        if let Some(layer) = self.lets.last_mut() {
            layer.extend(names.into_iter().map(|name| Local {
                name,
                sql: None,
                formatted: false,
                span: None,
            }));
        }
    }

    fn visit_local(&mut self, l: &'ast syn::Local) {
        // The initializer runs before the binding exists.
        syn::visit::visit_local(self, l);
        let init = l.init.as_ref().map(|i| &*i.expr);
        let single = single_immutable(&l.pat);
        let sql = init.filter(|_| single).and_then(|e| self.recover(e));
        let formatted = single && sql.is_none() && init.is_some_and(|e| self.formatted(e));
        let span = Some((l.span().start().line, l.span().end().line));
        let mut names = Vec::new();
        pat_names(&l.pat, &mut names);
        if let Some(layer) = self.lets.last_mut() {
            layer.extend(names.into_iter().map(|name| Local {
                name,
                sql: sql.clone(),
                formatted,
                span,
            }));
        }
    }

    fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
        if let Expr::Path(p) = &*c.func {
            if self.is_sink(&p.path) {
                let call_line = p.span().start().line;
                let arg = c.args.first();
                let via_const =
                    arg.is_some_and(|a| matches!(a, Expr::Path(_)) || self.local_of(a).is_some());
                match arg.and_then(|a| self.recover(a)) {
                    Some((sql, sql_line)) => self.out.sites.push(SqlSite {
                        call_line,
                        sql_line,
                        via_const,
                        sql,
                    }),
                    None => self.out.dynamic.push(DynamicSite {
                        line: call_line,
                        end_line: arg.map_or(call_line, |a| a.span().end().line),
                        formatted: arg.is_some_and(|a| self.formatted(a)),
                        binding: arg.and_then(|a| self.local_of(a)).and_then(|l| l.span),
                    }),
                }
            }
        }
        syn::visit::visit_expr_call(self, c);
    }
}

/// Returns the source's line comments (from `//` to end of line), keyed by line number (1-based). `//` inside string literals, char literals,
/// and block comments is not counted (so a check cannot be disabled by writing an annotation inside a string).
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
            // Raw strings r"..." / r#"..."# (the b in br"..." is an identifier character, so r preceded by b is allowed).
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
            // Distinguish char literals ('x', '\'') from lifetimes ('a).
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

/// The comment on the line, from where it starts (`//` in Rust, `--` or `/*` in SQL), without a
/// closing `*/` (so that `*/` is never taken for a reason).
fn comment_body(line: &str) -> Option<&str> {
    let start = ["//", "--", "/*"]
        .iter()
        .filter_map(|p| line.find(p))
        .min()?;
    let c = &line[start..];
    Some(if c.starts_with("/*") {
        c.trim_end().strip_suffix("*/").unwrap_or(c)
    } else {
        c
    })
}

/// For `// querylint: allow(<rule>[, <rule>...]) <reason>`, the list of rules to suppress (rule IDs or pack names).
/// `None` if the reason is empty (a reason is required).
pub fn querylint_allow(comment: &str) -> Option<Vec<String>> {
    let comment = comment_body(comment)?;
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

/// If the line has `// <marker>: allow(<reason>)`, the reason (non-empty).
pub fn allow_reason<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let comment = comment_body(line)?;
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
        assert_eq!(
            x.dynamic,
            vec![DynamicSite {
                line: 10,
                end_line: 10,
                formatted: true,
                binding: None,
            }]
        );
    }

    #[test]
    fn format_of_consts_is_recovered() {
        let src = r#"
const COLS: &str = "id, name";
fn f(t: &str) {
    sqlx::query(&format!("SELECT {COLS} FROM a WHERE x = $1"));
    sqlx::query(&format!("SELECT {} FROM {}", COLS, "b"));
    sqlx::query(&format!("SELECT {c} FROM c", c = COLS));
    sqlx::query(&format!("SELECT {COLS} FROM {t}"));
    sqlx::query(&format!("SELECT {COLS:?} FROM d"));
}
"#;
        let x = extract(src).unwrap();
        let sqls: Vec<&str> = x.sites.iter().map(|s| s.sql.as_str()).collect();
        assert_eq!(
            sqls,
            vec![
                "SELECT id, name FROM a WHERE x = $1",
                "SELECT id, name FROM b",
                "SELECT id, name FROM c"
            ]
        );
        let got: Vec<(usize, bool)> = x.dynamic.iter().map(|d| (d.line, d.formatted)).collect();
        assert_eq!(got, vec![(7, true), (8, true)]);
    }

    /// (line, formatted) of the dynamic calls, and the recovered SQL.
    fn kinds(src: &str) -> (Vec<(usize, bool)>, Vec<String>) {
        let x = extract(src).unwrap();
        (
            x.dynamic.iter().map(|d| (d.line, d.formatted)).collect(),
            x.sites.into_iter().map(|s| s.sql).collect(),
        )
    }

    #[test]
    fn let_bindings_follow_source_order_and_shadowing() {
        // A `let` of consts and literals is recovered and checked like a literal.
        let (d, s) = kinds(
            "const COLS: &str = \"id\";\nfn f() {\n    let sql = format!(\"SELECT {COLS} FROM users LIMIT {}\", 10);\n    sqlx::query(&sql);\n}\n",
        );
        assert_eq!(
            (d, s),
            (vec![], vec!["SELECT id FROM users LIMIT 10".to_string()])
        );
        // Only the bindings before the call count.
        let (d, _) = kinds(
            "fn f(t: &str) {\n    let sql = format!(\"SELECT {t}\");\n    sqlx::query(&sql);\n    let sql = String::from(\"x\");\n    sqlx::query(&sql);\n}\n",
        );
        assert_eq!(d, vec![(3, true), (5, false)]);
        let (d, _) = kinds(
            "fn f(t: &str) {\n    let sql = build();\n    sqlx::query(&sql);\n    let sql = format!(\"{t}\");\n}\n",
        );
        assert_eq!(d, vec![(3, false)]);
        // Closure, function and loop parameters shadow outer bindings and consts.
        let (d, _) = kinds(
            "fn f(t: &str, items: &[String]) {\n    let sql = format!(\"SELECT {t}\");\n    items.iter().map(|sql| sqlx::query(sql));\n    for sql in items { sqlx::query(sql); }\n}\n",
        );
        assert_eq!(d, vec![(3, false), (4, false)]);
        let (d, s) = kinds(
            "const COLS: &str = \"id\";\nfn f(COLS: &str) {\n    sqlx::query(&format!(\"SELECT {COLS} FROM users\"));\n}\n",
        );
        assert_eq!((d, s), (vec![(3, true)], vec![]));
        // A mutable binding may be appended to later: not recovered.
        let (d, s) = kinds(
            "fn f() {\n    let mut sql = format!(\"SELECT 1\");\n    sql.push_str(\" FROM t\");\n    sqlx::query(&sql);\n}\n",
        );
        assert_eq!((d, s), (vec![(4, false)], vec![]));
    }

    #[test]
    fn format_without_placeholders_is_literal_and_interpolation_is_marked() {
        let src = r#"
fn f(t: &str, ids: &str, q: String) {
    sqlx::query(&format!("SELECT 1 FROM a WHERE x = '{{}}'"));
    sqlx::query(&format!("SELECT 1 FROM {}", t));
    let sql = format!("SELECT 1 FROM b WHERE id IN ({ids})");
    sqlx::query(sql.as_str());
    let other: String = build();
    sqlx::query(&other);
    sqlx::query(&q);
}
"#;
        let x = extract(src).unwrap();
        let sqls: Vec<&str> = x.sites.iter().map(|s| s.sql.as_str()).collect();
        assert_eq!(sqls, vec!["SELECT 1 FROM a WHERE x = '{}'"]);
        let got: Vec<(usize, bool)> = x.dynamic.iter().map(|d| (d.line, d.formatted)).collect();
        assert_eq!(got, vec![(4, true), (6, true), (8, false), (9, false)]);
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
        assert_eq!(
            x.dynamic.iter().map(|d| d.line).collect::<Vec<_>>(),
            vec![5]
        );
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
            querylint_allow("-- querylint: allow(safety) one-off fix"),
            Some(vec!["safety".into()])
        );
        assert_eq!(
            allow_reason("/* tenant-sql: allow(gc) */", "tenant-sql"),
            Some("gc")
        );
        assert_eq!(querylint_allow("/* querylint: allow(safety) */"), None);
        assert_eq!(
            querylint_allow("/* querylint: allow(safety) purge */"),
            Some(vec!["safety".into()])
        );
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
            allow_reason("  // tenant-sql: allow(cross-tenant GC)", m),
            Some("cross-tenant GC")
        );
        assert_eq!(allow_reason("x // tenant-sql:allow( r )", m), Some("r"));
        assert_eq!(allow_reason("// tenant-sql: allow()", m), None);
        assert_eq!(allow_reason("\"tenant-sql: allow(x)\"", m), None);
        assert_eq!(allow_reason("// org-sql: allow(x)", m), None);
        assert_eq!(allow_reason("// tenant-sql allow(x)", m), None);
    }
}
