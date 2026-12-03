//! References in one query level (one level of SELECT, UPDATE, or DELETE), and column reference resolution.
//!
//! Whether "this reference (table alias) returns only rows whose scope column equals a bound value" is decided by building
//! equivalence classes (union-find) from a conjunction of equalities. A bound value ([`Key::Anchor`]) is one of:
//!
//! - A parameter (`$1`, possibly cast)
//! - A configured function (`anchor_functions`, no arguments)
//! - A column determined to be bound in an outer level (correlated subquery)
//! - A column of a derived table (subquery, CTE) that outputs only bound columns

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use crate::ast::{self, field, int, list, node, node_of, svals};
use crate::schema::{Schema, ScopeSpec};

/// An output column of a derived table (subquery, CTE, RETURNING).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OutCol {
    pub(crate) name: String,
    /// Whether this column's value always equals a bound value.
    pub(crate) anchored: bool,
}

/// List of output columns. `None` means "unknown" (e.g. `*` cannot be expanded).
pub(crate) type OutCols = Option<Vec<OutCol>>;

/// Kind of reference.
#[derive(Debug, Clone)]
pub(crate) enum RelKind {
    /// A base table (in the `public` schema, or unqualified).
    Base { table: String },
    /// Subqueries, CTEs, functions, tables in other schemas, etc. Columns are not necessarily known.
    Derived { cols: OutCols },
}

/// A single reference appearing in FROM.
#[derive(Debug, Clone)]
pub(crate) struct Rel {
    /// Reference name (the alias, if any).
    pub(crate) name: String,
    pub(crate) kind: RelKind,
    pub(crate) location: Option<usize>,
}

/// Key of an equivalence class.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    Anchor,
    Col(usize, String),
}

/// Check context (schema and scope).
pub(crate) struct Ctx<'a> {
    pub(crate) schema: &'a Schema,
    pub(crate) scope: &'a ScopeSpec,
}

impl<'a> Ctx<'a> {
    /// Scope column of a base table.
    pub(crate) fn scope_col(&self, table: &str) -> Option<&'a str> {
        self.schema.scope_column(table, self.scope)
    }

    /// All scope columns of a base table.
    pub(crate) fn scope_cols(&self, table: &str) -> Vec<&'a str> {
        self.schema.scope_columns(table, self.scope)
    }
}

/// One query level.
pub(crate) struct Level<'p> {
    pub(crate) rels: Vec<Rel>,
    /// Bound scope columns per reference (meaningful only for scoped base tables). For a table with two scope columns
    /// (`tenant_id` and `tenant_int`), binding only one of them does not make the other bound
    /// (no constraint guarantees that the two columns match).
    pub(crate) anchored: Vec<Vec<String>>,
    pub(crate) parent: Option<&'p Level<'p>>,
    /// Columns merged by INNER JOIN USING (unqualified references to them are not ambiguous).
    pub(crate) using_cols: BTreeSet<String>,
    /// There is a JOIN ... USING (the column order of `*` differs from the table's, so `*` is not expanded).
    pub(crate) has_using: bool,
}

enum Found {
    Local(usize),
    Ambiguous,
    Missing,
}

impl<'p> Level<'p> {
    pub(crate) fn new(parent: Option<&'p Level<'p>>) -> Self {
        Level {
            rels: Vec::new(),
            anchored: Vec::new(),
            parent,
            using_cols: BTreeSet::new(),
            has_using: false,
        }
    }

    /// Whether reference `i` has column `col` (`None` if unknown).
    fn has_col(&self, i: usize, col: &str, ctx: &Ctx<'_>) -> Option<bool> {
        match &self.rels[i].kind {
            RelKind::Base { table } => ctx.schema.has_column(table, col),
            RelKind::Derived { cols } => cols.as_ref().map(|cs| cs.iter().any(|c| c.name == col)),
        }
    }

    fn find(&self, qual: Option<&str>, col: &str, ctx: &Ctx<'_>) -> Found {
        if let Some(q) = qual {
            let hits: Vec<usize> = (0..self.rels.len())
                .filter(|&i| self.rels[i].name == q)
                .collect();
            return match hits.as_slice() {
                [] => Found::Missing,
                [i] => Found::Local(*i),
                _ => Found::Ambiguous,
            };
        }
        let known: Vec<usize> = (0..self.rels.len())
            .filter(|&i| self.has_col(i, col, ctx) == Some(true))
            .collect();
        match known.as_slice() {
            [i] => Found::Local(*i),
            [i, ..] if self.using_cols.contains(col) => Found::Local(*i),
            [_, ..] => Found::Ambiguous,
            [] if (0..self.rels.len()).any(|i| self.has_col(i, col, ctx).is_none()) => {
                // There is a reference with unknown columns, and the column might belong to it (fail-closed).
                Found::Ambiguous
            }
            [] => Found::Missing,
        }
    }

    /// Whether column `col` of reference `i` is bound (uses `anchored`, already decided for this level).
    pub(crate) fn col_anchored(&self, i: usize, col: &str, ctx: &Ctx<'_>) -> bool {
        match &self.rels[i].kind {
            RelKind::Base { table } => {
                ctx.scope_cols(table).contains(&col)
                    && self
                        .anchored
                        .get(i)
                        .is_some_and(|a| a.iter().any(|c| c == col))
            }
            RelKind::Derived { cols } => cols
                .as_ref()
                .is_some_and(|cs| cs.iter().any(|c| c.name == col && c.anchored)),
        }
    }

    /// Resolves a column reference. Columns of this level become [`Key::Col`] (bound derived columns become `Anchor`); columns of outer levels
    /// become `Anchor` if bound. `None` if it cannot be resolved (not used as a condition, i.e. fail-closed).
    fn resolve(&self, qual: Option<&str>, col: &str, ctx: &Ctx<'_>) -> Option<Key> {
        match self.find(qual, col, ctx) {
            Found::Local(i) => Some(match &self.rels[i].kind {
                RelKind::Derived { .. } if self.col_anchored(i, col, ctx) => Key::Anchor,
                _ => Key::Col(i, col.to_string()),
            }),
            Found::Ambiguous => None,
            Found::Missing => {
                let mut up = self.parent;
                while let Some(l) = up {
                    match l.find(qual, col, ctx) {
                        Found::Local(i) => {
                            return l.col_anchored(i, col, ctx).then_some(Key::Anchor);
                        }
                        Found::Ambiguous => return None,
                        Found::Missing => up = l.parent,
                    }
                }
                None
            }
        }
    }

    /// Turns an expression into an equivalence-class key (parameters, anchor functions, and column references only).
    pub(crate) fn term(&self, expr: &Value, ctx: &Ctx<'_>) -> Option<Key> {
        let (kind, body) = node(expr)?;
        match kind {
            "ParamRef" => Some(Key::Anchor),
            // Casts are stripped only on the bound-value side (`$1::uuid`). A cast on the column side (`tenant_id::varchar(1)`)
            // can truncate the value and match multiple scopes, so it is not treated as a condition.
            "TypeCast" | "CollateClause" => {
                is_bound_value(field(body, "arg")?, ctx).then_some(Key::Anchor)
            }
            "FuncCall" => {
                let name = svals(list(body, "funcname"))?;
                let last = (*name.last()?).to_string();
                (list(body, "args").is_empty() && ctx.scope.anchor_functions.contains(&last))
                    .then_some(Key::Anchor)
            }
            "ColumnRef" => {
                let names = svals(list(body, "fields"))?;
                match names.as_slice() {
                    [col] => self.resolve(None, col, ctx),
                    [.., q, col] => self.resolve(Some(q), col, ctx),
                    [] => None,
                }
            }
            _ => None,
        }
    }

    /// Whether the key is bound.
    pub(crate) fn key_anchored(&self, key: &Key, ctx: &Ctx<'_>) -> bool {
        match key {
            Key::Anchor => true,
            Key::Col(i, col) => self.col_anchored(*i, col, ctx),
        }
    }

    /// Equalities produced by one conjunct (`a = b`, `a IS NOT DISTINCT FROM b`, row equality).
    pub(crate) fn equalities(&self, conj: &Value, ctx: &Ctx<'_>) -> Vec<(Key, Key)> {
        let Some(aexpr) = node_of(conj, "AExpr") else {
            return Vec::new();
        };
        let kind = int(aexpr, "kind");
        let is_eq = match kind {
            ast::AEXPR_OP => svals(list(aexpr, "name")).is_some_and(|n| n.last() == Some(&"=")),
            ast::AEXPR_NOT_DISTINCT => true,
            _ => false,
        };
        let (Some(lhs), Some(rhs)) = (field(aexpr, "lexpr"), field(aexpr, "rexpr")) else {
            return Vec::new();
        };
        if !is_eq {
            return Vec::new();
        }
        if let (Some(lr), Some(rr)) = (node_of(lhs, "RowExpr"), node_of(rhs, "RowExpr")) {
            let (la, ra) = (list(lr, "args"), list(rr, "args"));
            if la.len() != ra.len() {
                return Vec::new();
            }
            return la
                .iter()
                .zip(ra)
                .filter_map(|(x, y)| Some((self.term(x, ctx)?, self.term(y, ctx)?)))
                .collect();
        }
        match (self.term(lhs, ctx), self.term(rhs, ctx)) {
            (Some(x), Some(y)) => vec![(x, y)],
            _ => Vec::new(),
        }
    }

    /// Resolves the unqualified column `col` uniquely among the subset `among` of references (for USING).
    pub(crate) fn resolve_among(&self, among: &[usize], col: &str, ctx: &Ctx<'_>) -> Option<Key> {
        let hits: Vec<usize> = among
            .iter()
            .copied()
            .filter(|&i| self.has_col(i, col, ctx) == Some(true))
            .collect();
        match hits.as_slice() {
            [i] if self.col_anchored(*i, col, ctx)
                && matches!(self.rels[*i].kind, RelKind::Derived { .. }) =>
            {
                Some(Key::Anchor)
            }
            [i] => Some(Key::Col(*i, col.to_string())),
            _ => None,
        }
    }
}

/// Whether it is a parameter or an anchor function (or a cast of one). Columns (including those of outer levels) are excluded.
fn is_bound_value(expr: &Value, ctx: &Ctx<'_>) -> bool {
    match node(expr) {
        Some(("ParamRef", _)) => true,
        Some(("TypeCast" | "CollateClause", body)) => {
            field(body, "arg").is_some_and(|a| is_bound_value(a, ctx))
        }
        Some(("FuncCall", body)) => {
            list(body, "args").is_empty()
                && svals(list(body, "funcname"))
                    .and_then(|n| n.last().map(|l| (*l).to_string()))
                    .is_some_and(|l| ctx.scope.anchor_functions.contains(&l))
        }
        _ => false,
    }
}

/// Splits into terms joined by `AND` (anything under `OR` or `NOT` stays one term, i.e. is not used as an equality).
pub(crate) fn conjuncts(expr: Option<&Value>) -> Vec<&Value> {
    let mut out = Vec::new();
    let mut stack: Vec<&Value> = expr.into_iter().collect();
    while let Some(e) = stack.pop() {
        match node_of(e, "BoolExpr") {
            Some(b) if int(b, "boolop") == ast::BOOL_AND => {
                stack.extend(list(b, "args").iter().rev());
            }
            _ => out.push(e),
        }
    }
    out
}

/// A naive union-find.
#[derive(Default)]
pub(crate) struct UnionFind {
    parent: HashMap<Key, Key>,
}

impl UnionFind {
    fn root(&mut self, k: &Key) -> Key {
        let mut cur = k.clone();
        while let Some(p) = self.parent.get(&cur) {
            if *p == cur {
                break;
            }
            cur = p.clone();
        }
        cur
    }

    pub(crate) fn union(&mut self, a: &Key, b: &Key) {
        let (ra, rb) = (self.root(a), self.root(b));
        if ra != rb {
            self.parent.insert(ra, rb);
        }
    }

    pub(crate) fn connected(&mut self, a: &Key, b: &Key) -> bool {
        self.root(a) == self.root(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn union_find_connects_transitively() {
        let mut uf = UnionFind::default();
        let a = Key::Col(0, "t".into());
        let b = Key::Col(1, "t".into());
        uf.union(&a, &b);
        assert!(!uf.connected(&a, &Key::Anchor));
        uf.union(&b, &Key::Anchor);
        assert!(uf.connected(&a, &Key::Anchor));
        uf.union(&a, &Key::Anchor);
        assert!(uf.connected(&a, &b));
    }

    #[test]
    fn conjuncts_flattens_only_and() {
        assert_eq!(conjuncts(None).len(), 0);
        let tree = |sql: &str| {
            let r = pg_query::parse(sql).unwrap();
            serde_json::to_value(&r.protobuf).unwrap()
        };
        let t = tree("SELECT 1 FROM t WHERE a = 1 AND (b = 2 AND c = 3) AND (d = 4 OR e = 5)");
        let w = &t["stmts"][0]["stmt"]["node"]["SelectStmt"]["where_clause"];
        assert_eq!(conjuncts(Some(w)).len(), 4);
    }
}
