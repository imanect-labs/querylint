//! The performance pack (`performance/*`): predicates that cannot use an index.
//!
//! Each `SELECT` / `UPDATE` / `DELETE` level (including subqueries) is checked against the tables
//! of its own FROM list. A column is attributed to a table only where that is certain: `alias.col`
//! with the alias naming one table, or an unqualified column that exactly one of the level's
//! tables has (when every FROM item is a known table). Indexes come from the migrations
//! (CREATE INDEX, PRIMARY KEY, UNIQUE).
//!
//! | Rule | Description |
//! |---|---|
//! | `performance/leading-wildcard-like` | `LIKE '%…'` / `ILIKE '_…'`: a B-tree cannot be used (unless a trigram index covers the column) |
//! | `performance/function-on-indexed-column` | `lower(col) = …` / `col::date = …` on an indexed column without a matching expression index |
//! | `performance/unindexed-filter` | Every column the WHERE clause filters a table on is not the leading column of any index |

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::Value;

use super::general::collect_cte_names;
use super::Finding;
use crate::ast::{self, field, int, list, location, node, node_of, sval, svals, text};
use crate::message::Msg;
use crate::rules::Rule;
use crate::schema::{relname, IndexKey, Schema};

const AEXPR_OP_ANY: i64 = 2;
const AEXPR_IN: i64 = 7;
const AEXPR_LIKE: i64 = 8;
const AEXPR_ILIKE: i64 = 9;
const AEXPR_BETWEEN: i64 = 11;
const AEXPR_NOT_BETWEEN_SYM: i64 = 14;

/// Operators a B-tree can serve.
const SARGABLE_OPS: &[&str] = &["=", "<", ">", "<=", ">="];

/// Runs the performance rules on a parsed tree.
pub(super) fn check_performance(tree: &Value, schema: &Schema) -> Vec<Finding> {
    let mut out = Vec::new();
    for raw in list(tree, "stmts") {
        let Some(stmt) = field(raw, "stmt") else {
            continue;
        };
        let mut cte = HashSet::new();
        collect_cte_names(stmt, &mut cte);
        levels(stmt, &mut |kind, body| {
            Level::new(schema, &cte, kind, body).check(&mut out);
        });
    }
    out
}

/// Calls `f` for every SELECT / UPDATE / DELETE in the tree.
fn levels(v: &Value, f: &mut impl FnMut(&str, &Value)) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                if matches!(k.as_str(), "SelectStmt" | "UpdateStmt" | "DeleteStmt") {
                    f(k, child);
                }
                levels(child, f);
            }
        }
        Value::Array(items) => {
            for child in items {
                levels(child, f);
            }
        }
        _ => {}
    }
}

/// One query level: its tables and the predicates that filter them.
struct Level<'a> {
    schema: &'a Schema,
    /// Reference name (alias or table name) → tables of the schema it names.
    aliases: BTreeMap<String, BTreeSet<String>>,
    /// Whether every FROM item is a table the schema knows the columns of.
    closed: bool,
    /// Whether every FROM item is a plain table reference (no CTE, subquery or function).
    only_tables: bool,
    /// WHERE and inner-join ON conditions.
    quals: Vec<&'a Value>,
    /// Outer-join ON conditions (used only for their join columns).
    outer_quals: Vec<&'a Value>,
    /// `JOIN ... USING (...)` columns.
    using: Vec<String>,
}

impl<'a> Level<'a> {
    fn new(schema: &'a Schema, cte: &HashSet<String>, kind: &str, body: &'a Value) -> Self {
        let mut l = Level {
            schema,
            aliases: BTreeMap::new(),
            closed: true,
            only_tables: true,
            quals: Vec::new(),
            outer_quals: Vec::new(),
            using: Vec::new(),
        };
        let mut items: Vec<&Value> = Vec::new();
        if kind != "SelectStmt" {
            if let Some(rv) = field(body, "relation") {
                l.add_table(rv, cte);
            }
        }
        let from = match kind {
            "DeleteStmt" => list(body, "using_clause"),
            _ => list(body, "from_clause"),
        };
        items.extend(from);
        while let Some(item) = items.pop() {
            match node(item) {
                Some(("RangeVar", rv)) => l.add_table(rv, cte),
                Some(("JoinExpr", j)) => {
                    // Only inner joins: an outer join's ON does not filter the preserved side.
                    if int(j, "jointype") == ast::JOIN_INNER {
                        l.quals.extend(field(j, "quals"));
                    } else {
                        l.outer_quals.extend(field(j, "quals"));
                    }
                    l.using.extend(
                        list(j, "using_clause")
                            .iter()
                            .filter_map(sval)
                            .map(str::to_lowercase),
                    );
                    items.extend(field(j, "larg"));
                    items.extend(field(j, "rarg"));
                }
                _ => {
                    l.closed = false;
                    l.only_tables = false;
                }
            }
        }
        l.quals.extend(field(body, "where_clause"));
        l
    }

    fn add_table(&mut self, rv: &Value, cte: &HashSet<String>) {
        let schema_name = text(rv, "schemaname");
        let table = relname(rv);
        let ours = (schema_name.is_empty() || schema_name == "public") && !cte.contains(&table);
        if cte.contains(&table) {
            self.only_tables = false;
        }
        // `users AS u(a, b)` renames the columns: they no longer match the schema.
        let renamed = field(rv, "alias").is_some_and(|a| !list(a, "colnames").is_empty());
        if renamed {
            self.only_tables = false;
        }
        if !ours || renamed || self.schema.columns(&table).is_none() || self.schema.is_view(&table)
        {
            self.closed = false;
            return;
        }
        let name = field(rv, "alias")
            .map(|a| text(a, "aliasname").to_lowercase())
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| table.clone());
        self.aliases.entry(name).or_default().insert(table);
    }

    fn tables(&self) -> BTreeSet<&String> {
        self.aliases.values().flatten().collect()
    }

    /// The table and column a `ColumnRef` certainly names.
    fn resolve(&self, colref: &Value) -> Option<(String, String)> {
        let fields = svals(list(colref, "fields"))?;
        match fields.as_slice() {
            [col] => {
                let col = col.to_lowercase();
                if !self.closed {
                    return None;
                }
                let mut holders = self
                    .tables()
                    .into_iter()
                    .filter(|t| self.schema.has_column(t, &col) == Some(true));
                let table = holders.next()?;
                holders.next().is_none().then(|| (table.clone(), col))
            }
            [.., q, col] => {
                let tables = self.aliases.get(&q.to_lowercase())?;
                let [table] = tables.iter().collect::<Vec<_>>()[..] else {
                    return None;
                };
                let col = col.to_lowercase();
                (self.schema.has_column(table, &col) == Some(true)).then(|| (table.clone(), col))
            }
            [] => None,
        }
    }

    fn check(&self, out: &mut Vec<Finding>) {
        for q in &self.quals {
            walk_expr(q, &mut |kind, body| {
                if kind == "AExpr" {
                    self.leading_wildcard(body, out);
                    self.function_on_column(body, out);
                }
            });
        }
        self.unindexed(out);
    }

    fn leading_wildcard(&self, e: &Value, out: &mut Vec<Finding>) {
        let op = op_name(e);
        let like = matches!(int(e, "kind"), AEXPR_LIKE | AEXPR_ILIKE)
            || (int(e, "kind") == ast::AEXPR_OP && matches!(op, "~~" | "~~*"));
        // NOT LIKE cannot use an index whatever the pattern.
        if !like || op.starts_with('!') {
            return;
        }
        let Some(rexpr) = field(e, "rexpr") else {
            return;
        };
        let Some(pattern) = leading_literal(rexpr) else {
            return;
        };
        // `LIKE '%'` alone matches every non-NULL value; nothing to look up.
        let whole = node_of(rexpr, "AConst").is_some();
        if !(pattern.starts_with('%') || pattern.starts_with('_'))
            || (whole && pattern.trim_matches('%').is_empty())
        {
            return;
        }
        let Some(colref) = field(e, "lexpr").and_then(column_of) else {
            return;
        };
        let col = svals(list(colref, "fields"))
            .and_then(|f| f.last().map(|c| c.to_lowercase()))
            .unwrap_or_default();
        let resolved = self.resolve(colref);
        // An unresolved column is judged only without a schema and over plain tables; otherwise
        // it may belong to a view, a CTE, a subquery or a function, whose indexes are unknown.
        if resolved.is_none() && !(self.schema.is_empty() && self.only_tables) {
            return;
        }
        // A trigram index serves `%…%`; when the table is uncertain, any of the level's tables.
        let candidates: Vec<String> = match &resolved {
            Some((t, _)) => vec![t.clone()],
            None => self.tables().into_iter().cloned().collect(),
        };
        if candidates.iter().any(|t| self.has_trigram(t, &col)) {
            return;
        }
        out.push(finding(
            Rule::PerformanceLeadingWildcardLike,
            resolved.map_or_else(String::new, |(t, _)| t),
            location(colref),
            Msg::LeadingWildcardLike { column: col },
        ));
    }

    fn has_trigram(&self, table: &str, col: &str) -> bool {
        self.schema.indexes(table).iter().any(|i| {
            matches!(i.method.as_str(), "gin" | "gist")
                && i.keys.iter().any(|k| {
                    matches!(k, IndexKey::Column { name, opclass: Some(o) } if name == col && o.contains("trgm"))
                })
        })
    }

    /// `f(col) op value` where `col` leads a plain index and no index on `f(col)` exists.
    fn function_on_column(&self, e: &Value, out: &mut Vec<Finding>) {
        let kind = int(e, "kind");
        let comparable = (kind == ast::AEXPR_OP && SARGABLE_OPS.contains(&op_name(e)))
            || matches!(kind, AEXPR_IN | AEXPR_LIKE | AEXPR_ILIKE | AEXPR_OP_ANY)
            || (AEXPR_BETWEEN..=AEXPR_NOT_BETWEEN_SYM).contains(&kind);
        if !comparable {
            return;
        }
        for (side, other) in [("lexpr", "rexpr"), ("rexpr", "lexpr")] {
            let Some((function, colref)) = field(e, side).and_then(wrapped_column) else {
                continue;
            };
            let Some((table, col)) = self.resolve(colref) else {
                continue;
            };
            // `lower(a.x) = lower(b.x)` joins; skip when the other side reads the same table.
            if field(e, other).is_some_and(|o| self.reads_table(o, &table)) {
                continue;
            }
            let indexes = self.schema.indexes(&table);
            let plain = indexes.iter().any(
                |i| matches!(i.leading(), Some(IndexKey::Column { name, .. }) if *name == col),
            );
            let matching = indexes.iter().any(|i| match i.leading() {
                Some(IndexKey::Function {
                    function: f,
                    column,
                }) => *f == function && *column == col,
                Some(IndexKey::Expression) => true,
                _ => false,
            });
            if plain && !matching {
                out.push(finding(
                    Rule::PerformanceFunctionOnIndexedColumn,
                    table.clone(),
                    location(colref),
                    Msg::FunctionOnIndexedColumn {
                        table,
                        column: col,
                        function,
                    },
                ));
            }
        }
    }

    /// Whether an expression reads a column of this level's tables.
    fn reads_level(&self, v: &Value) -> bool {
        let mut found = false;
        walk_expr(v, &mut |kind, body| {
            if kind == "ColumnRef" {
                found |= self.resolve(body).is_some();
            }
        });
        found
    }

    fn reads_table(&self, v: &Value, table: &str) -> bool {
        let mut found = false;
        walk_expr(v, &mut |kind, body| {
            if kind == "ColumnRef" {
                found |= self.resolve(body).is_some_and(|(t, _)| t == table);
            }
        });
        found
    }

    /// Tables filtered only on columns that lead no index.
    fn unindexed(&self, out: &mut Vec<Finding>) {
        let mut filtered: BTreeMap<String, (BTreeSet<String>, Option<usize>)> = BTreeMap::new();
        let mut conjuncts = Vec::new();
        for q in &self.quals {
            and_terms(q, &mut conjuncts);
        }
        let mut joins: Vec<(String, String)> = Vec::new();
        for term in conjuncts {
            for (table, col, loc, join) in self.sargable(term) {
                if join {
                    joins.push((table, col));
                } else {
                    let e = filtered.entry(table).or_default();
                    e.0.insert(col);
                    e.1 = e.1.or(loc);
                }
            }
        }
        let mut outer = Vec::new();
        for q in &self.outer_quals {
            and_terms(q, &mut outer);
        }
        for term in outer {
            joins.extend(self.sargable(term).into_iter().map(|(t, c, _, _)| (t, c)));
        }
        // A join column can be the access path too (a nested loop probing this table's index),
        // so it counts for tables that are filtered; a table that is only joined is not judged.
        for (table, cols) in &mut filtered {
            cols.0.extend(
                joins
                    .iter()
                    .filter(|(t, _)| t == table)
                    .map(|(_, c)| c.clone()),
            );
            cols.0.extend(
                self.using
                    .iter()
                    .filter(|c| self.schema.has_column(table, c) == Some(true))
                    .cloned(),
            );
        }
        for (table, (cols, loc)) in filtered {
            // A partial index whose predicate reads a filter column (`WHERE status = 'queued'`
            // with an index `... WHERE status = 'queued'`) serves the query too.
            let indexed = self.schema.indexes(&table).iter().any(|i| {
                matches!(i.leading(), Some(IndexKey::Column { name, .. }) if cols.contains(name))
                    || i.predicate.iter().any(|c| cols.contains(c))
            });
            if !indexed {
                out.push(finding(
                    Rule::PerformanceUnindexedFilter,
                    table.clone(),
                    loc,
                    Msg::UnindexedFilter {
                        table,
                        columns: cols.into_iter().collect(),
                    },
                ));
            }
        }
    }

    /// The (table, column) pairs a top-level conjunct can look up through a B-tree.
    /// The (table, column, location, is-a-join) tuples of a top-level conjunct a B-tree can
    /// look up; a join compares with a column of another table of this level.
    fn sargable(&self, term: &Value) -> Vec<(String, String, Option<usize>, bool)> {
        let mut out = Vec::new();
        if let Some(nt) = node_of(term, "NullTest") {
            if let Some(c) = field(nt, "arg").and_then(|a| node_of(a, "ColumnRef")) {
                if let Some((t, col)) = self.resolve(c) {
                    out.push((t, col, location(c), false));
                }
            }
            return out;
        }
        let Some(e) = node_of(term, "AExpr") else {
            return out;
        };
        let kind = int(e, "kind");
        let ok = (kind == ast::AEXPR_OP && SARGABLE_OPS.contains(&op_name(e)))
            || (kind == AEXPR_OP_ANY && op_name(e) == "=")
            || kind == AEXPR_IN && op_name(e) == "="
            || kind == AEXPR_BETWEEN;
        if !ok {
            return out;
        }
        for (side, other) in [("lexpr", "rexpr"), ("rexpr", "lexpr")] {
            let Some(c) = field(e, side).and_then(|s| node_of(s, "ColumnRef")) else {
                continue;
            };
            let Some((t, col)) = self.resolve(c) else {
                continue;
            };
            let Some(other) = field(e, other) else {
                continue;
            };
            if self.reads_table(other, &t) {
                continue;
            }
            out.push((t, col, location(c), self.reads_level(other)));
        }
        out
    }
}

fn finding(rule: Rule, table: String, location: Option<usize>, msg: Msg) -> Finding {
    Finding {
        rule,
        scope: String::new(),
        table,
        location,
        msg,
    }
}

fn op_name(e: &Value) -> &str {
    list(e, "name").last().and_then(sval).unwrap_or("")
}

/// The string literal a pattern starts with: `'%x'`, `'%' || $1`, `'%x'::text`.
fn leading_literal(v: &Value) -> Option<String> {
    match node(v)? {
        ("AConst", c) => field(c, "val")
            .and_then(|val| field(val, "Sval"))
            .map(|s| text(s, "sval").to_string()),
        ("TypeCast", c) => field(c, "arg").and_then(leading_literal),
        ("AExpr", e) if op_name(e) == "||" => field(e, "lexpr").and_then(leading_literal),
        _ => None,
    }
}

/// The column of `col`, `f(col)` or `col::type` (the LIKE subject).
fn column_of(v: &Value) -> Option<&Value> {
    match node(v)? {
        ("ColumnRef", c) => Some(c),
        ("TypeCast", c) => field(c, "arg").and_then(column_of),
        ("FuncCall", f) => match list(f, "args") {
            [arg] => column_of(arg),
            _ => None,
        },
        _ => None,
    }
}

/// `f(…, col, …)` (exactly one column argument) or `col::type`: the function name and the column.
fn wrapped_column(v: &Value) -> Option<(String, &Value)> {
    match node(v)? {
        ("FuncCall", f) => {
            let name = svals(list(f, "funcname"))?.last()?.to_lowercase();
            let mut cols = list(f, "args")
                .iter()
                .filter_map(|a| node_of(a, "ColumnRef"));
            let col = cols.next()?;
            cols.next().is_none().then_some((name, col))
        }
        // Only casts that change what is compared (to a date or time type) are certain to defeat
        // the index; `email::text` on a varchar column, for one, does not.
        ("TypeCast", c) => {
            let col = field(c, "arg").and_then(|a| node_of(a, "ColumnRef"))?;
            let ty = field(c, "type_name")
                .and_then(|t| svals(list(t, "names")))
                .and_then(|n| n.last().map(|s| s.to_lowercase()))?;
            matches!(
                ty.as_str(),
                "date" | "time" | "timetz" | "timestamp" | "timestamptz"
            )
            .then(|| (format!("::{ty}"), col))
        }
        _ => None,
    }
}

/// Top-level `AND` terms.
fn and_terms<'v>(v: &'v Value, out: &mut Vec<&'v Value>) {
    if let Some(b) = node_of(v, "BoolExpr") {
        if int(b, "boolop") == ast::BOOL_AND {
            for a in list(b, "args") {
                and_terms(a, out);
            }
            return;
        }
    }
    out.push(v);
}

/// Calls `f(kind, body)` for every node of an expression, not descending into subqueries.
fn walk_expr(v: &Value, f: &mut impl FnMut(&str, &Value)) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                if k == "SubLink" || k == "SelectStmt" {
                    continue;
                }
                if k.chars().next().is_some_and(char::is_uppercase) {
                    f(k, child);
                }
                walk_expr(child, f);
            }
        }
        Value::Array(items) => {
            for child in items {
                walk_expr(child, f);
            }
        }
        _ => {}
    }
}
