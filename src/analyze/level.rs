//! 1 つの問い合わせ階層（SELECT・UPDATE・DELETE の 1 段）の参照と、列参照の解決。
//!
//! 「この参照（表の別名）はスコープ列が束縛済みの値に等しい行だけを返すか」を、等式の連言から
//! 同値類（union-find）を作って判定する。束縛済みの値（[`Key::Anchor`]）は次のどれか:
//!
//! - パラメータ（`$1`。キャストしてもよい）
//! - 設定した関数（`anchor_functions`・引数なし）
//! - 外側の階層で束縛済みと判定した列（相関サブクエリ）
//! - 束縛済みの列だけを出力する派生表（サブクエリ・CTE）の列

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use crate::ast::{self, field, int, list, node, node_of, svals};
use crate::schema::{Schema, ScopeSpec};

/// 派生表（サブクエリ・CTE・RETURNING）の出力列。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OutCol {
    pub(crate) name: String,
    /// この列の値が常に束縛済みの値に等しいか。
    pub(crate) anchored: bool,
}

/// 出力列の一覧。`None` は「分からない」（`*` を展開できない等）。
pub(crate) type OutCols = Option<Vec<OutCol>>;

/// 参照の種類。
#[derive(Debug, Clone)]
pub(crate) enum RelKind {
    /// 実表（`public` スキーマか、スキーマ修飾なし）。
    Base { table: String },
    /// サブクエリ・CTE・関数・他スキーマの表など。列が分かるとは限らない。
    Derived { cols: OutCols },
}

/// FROM に現れた 1 つの参照。
#[derive(Debug, Clone)]
pub(crate) struct Rel {
    /// 参照名（別名があれば別名）。
    pub(crate) name: String,
    pub(crate) kind: RelKind,
    pub(crate) location: Option<usize>,
}

/// 同値類のキー。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    Anchor,
    Col(usize, String),
}

/// 検査の文脈（スキーマとスコープ）。
pub(crate) struct Ctx<'a> {
    pub(crate) schema: &'a Schema,
    pub(crate) scope: &'a ScopeSpec,
}

impl<'a> Ctx<'a> {
    /// 実表のスコープ列。
    pub(crate) fn scope_col(&self, table: &str) -> Option<&'a str> {
        self.schema.scope_column(table, self.scope)
    }

    /// 実表のスコープ列の全部。
    pub(crate) fn scope_cols(&self, table: &str) -> Vec<&'a str> {
        self.schema.scope_columns(table, self.scope)
    }
}

/// 1 つの問い合わせ階層。
pub(crate) struct Level<'p> {
    pub(crate) rels: Vec<Rel>,
    /// 参照ごとに、束縛済みのスコープ列（実表のスコープ表についてだけ意味を持つ）。スコープ列を 2 つ
    /// 持つ表（`tenant_id` と `tenant_int`）で片方だけ束縛したとき、もう片方は束縛済みとみなさない
    /// （2 列の一致を保証する制約が無いため）。
    pub(crate) anchored: Vec<Vec<String>>,
    pub(crate) parent: Option<&'p Level<'p>>,
    /// INNER JOIN の USING で合流した列（修飾なしの参照が曖昧にならない）。
    pub(crate) using_cols: BTreeSet<String>,
    /// JOIN ... USING がある（`*` の列順が表の列順と変わるので、`*` を展開しない）。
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

    /// 参照 `i` が列 `col` を持つか（分からなければ `None`）。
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
                // 列の分からない参照があり、そちらの列かもしれない（fail-closed）。
                Found::Ambiguous
            }
            [] => Found::Missing,
        }
    }

    /// 参照 `i` の列 `col` が束縛済みか（この階層で判定済みの `anchored` を使う）。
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

    /// 列参照を解決する。この階層の列は [`Key::Col`]（束縛済みの派生列は `Anchor`）、外側の階層の列は
    /// 束縛済みなら `Anchor`。解決できなければ `None`（条件として使わない＝fail-closed）。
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

    /// 式を同値類のキーにする（パラメータ・束縛関数・列参照だけ）。
    pub(crate) fn term(&self, expr: &Value, ctx: &Ctx<'_>) -> Option<Key> {
        let (kind, body) = node(expr)?;
        match kind {
            "ParamRef" => Some(Key::Anchor),
            // キャストは束縛済みの値（`$1::uuid`）の側だけ剥がす。列側のキャスト（`tenant_id::varchar(1)`）は
            // 値を丸めて複数スコープに一致し得るので、条件とみなさない。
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

    /// キーが束縛済みか。
    pub(crate) fn key_anchored(&self, key: &Key, ctx: &Ctx<'_>) -> bool {
        match key {
            Key::Anchor => true,
            Key::Col(i, col) => self.col_anchored(*i, col, ctx),
        }
    }

    /// 連言の 1 項が作る等式（`a = b`・`a IS NOT DISTINCT FROM b`・行の等式）。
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

    /// 修飾なしの列 `col` を、参照の部分集合 `among` の中で一意に解決する（USING 用）。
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

/// パラメータ・束縛関数（と、そのキャスト）か。列（外側の階層の列を含む）は含めない。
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

/// `AND` で結んだ項に分ける（`OR`・`NOT` の下は 1 項のまま＝等式として使わない）。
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

/// 素朴な union-find。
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
