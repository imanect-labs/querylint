//! One query level (a SELECT / UPDATE / DELETE, subqueries included) and the tables of its own
//! FROM list, shared by the packs that attribute columns to tables. A column is attributed to a
//! table only where that is certain: `alias.col` with the alias naming one table, or an unqualified
//! column that exactly one of the level's tables has (when every FROM item is a known table).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::Value;

use super::Finding;
use crate::ast::{self, field, int, list, node, node_of, sval, svals, text};
use crate::message::Msg;
use crate::rules::Rule;
use crate::schema::{relname, Schema};

/// Calls `f` for every SELECT / UPDATE / DELETE in the tree, the arms of UNION / INTERSECT /
/// EXCEPT included.
pub(super) fn levels(v: &Value, f: &mut impl FnMut(&str, &Value)) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                if matches!(k.as_str(), "SelectStmt" | "UpdateStmt" | "DeleteStmt") {
                    f(k, child);
                }
                if k == "SelectStmt" {
                    set_operation_arms(child, f);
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

/// The arms of a set operation are SelectStmts in plain fields (`larg` / `rarg`), not nodes.
fn set_operation_arms(select: &Value, f: &mut impl FnMut(&str, &Value)) {
    for side in ["larg", "rarg"] {
        if let Some(arm) = field(select, side) {
            f("SelectStmt", arm);
            set_operation_arms(arm, f);
        }
    }
}

/// The reference names (alias or table name) of the tables of a FROM item.
fn reference_names(item: &Value, out: &mut Vec<String>) {
    match node(item) {
        Some(("RangeVar", rv)) => out.push(
            field(rv, "alias")
                .map(|a| text(a, "aliasname").to_lowercase())
                .filter(|a| !a.is_empty())
                .unwrap_or_else(|| relname(rv)),
        ),
        Some(("JoinExpr", j)) => {
            for side in ["larg", "rarg"] {
                if let Some(s) = field(j, side) {
                    reference_names(s, out);
                }
            }
        }
        _ => {}
    }
}

/// One query level: its tables and the predicates that filter them.
pub(super) struct Level<'a> {
    pub(super) schema: &'a Schema,
    /// Reference name (alias or table name) → tables of the schema it names.
    pub(super) aliases: BTreeMap<String, BTreeSet<String>>,
    /// Whether every FROM item is a table the schema knows the columns of.
    pub(super) closed: bool,
    /// Whether every FROM item is a plain table reference (no CTE, subquery or function).
    pub(super) only_tables: bool,
    /// WHERE and inner-join ON conditions.
    pub(super) quals: Vec<&'a Value>,
    /// Outer-join ON conditions (used only for their join columns).
    pub(super) outer_quals: Vec<&'a Value>,
    /// Outer-join ON conditions with the reference names of the side they filter: the
    /// nullable side of a LEFT / RIGHT join (a FULL join's ON filters neither side).
    pub(super) nullable_quals: Vec<(&'a Value, Vec<String>)>,
    /// `JOIN ... USING (...)` columns.
    pub(super) using: Vec<String>,
    /// Reference name → location of the table reference.
    pub(super) locations: BTreeMap<String, Option<usize>>,
}

impl<'a> Level<'a> {
    pub(super) fn new(
        schema: &'a Schema,
        cte: &HashSet<String>,
        kind: &str,
        body: &'a Value,
    ) -> Self {
        let mut l = Level {
            schema,
            aliases: BTreeMap::new(),
            closed: true,
            only_tables: true,
            quals: Vec::new(),
            outer_quals: Vec::new(),
            nullable_quals: Vec::new(),
            using: Vec::new(),
            locations: BTreeMap::new(),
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
                        let nullable = match int(j, "jointype") {
                            ast::JOIN_LEFT => field(j, "rarg"),
                            ast::JOIN_RIGHT => field(j, "larg"),
                            _ => None,
                        };
                        if let (Some(q), Some(side)) = (field(j, "quals"), nullable) {
                            let mut names = Vec::new();
                            reference_names(side, &mut names);
                            l.nullable_quals.push((q, names));
                        }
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
        self.locations
            .entry(name.clone())
            .or_insert_with(|| crate::ast::location(rv));
        self.aliases.entry(name).or_default().insert(table);
    }

    pub(super) fn tables(&self) -> BTreeSet<&String> {
        self.aliases.values().flatten().collect()
    }

    /// The table and column a `ColumnRef` certainly names.
    pub(super) fn resolve(&self, colref: &Value) -> Option<(String, String)> {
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

    /// Whether an expression reads a column of this level's tables.
    pub(super) fn reads_level(&self, v: &Value) -> bool {
        let mut found = false;
        walk_expr(v, &mut |kind, body| {
            if kind == "ColumnRef" {
                found |= self.resolve(body).is_some();
            }
        });
        found
    }

    pub(super) fn reads_table(&self, v: &Value, table: &str) -> bool {
        let mut found = false;
        walk_expr(v, &mut |kind, body| {
            if kind == "ColumnRef" {
                found |= self.resolve(body).is_some_and(|(t, _)| t == table);
            }
        });
        found
    }
}

pub(super) fn finding(rule: Rule, table: String, location: Option<usize>, msg: Msg) -> Finding {
    Finding {
        rule,
        scope: String::new(),
        table,
        location,
        msg,
    }
}

pub(super) fn op_name(e: &Value) -> &str {
    list(e, "name").last().and_then(sval).unwrap_or("")
}

/// Top-level `AND` terms.
pub(super) fn and_terms<'v>(v: &'v Value, out: &mut Vec<&'v Value>) {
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
pub(super) fn walk_expr(v: &Value, f: &mut impl FnMut(&str, &Value)) {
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
