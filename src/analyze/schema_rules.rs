//! The schema pack (`schema/*`): queries that do not match the schema learned from migrations,
//! which would only fail at runtime.
//!
//! Precision over recall: a column is only reported where its table is certain — INSERT column
//! lists, UPDATE SET targets, `alias.column` when the alias names exactly one table in the
//! statement, `excluded.column` in ON CONFLICT, and unqualified columns of a single-table top-level
//! statement. Views, CTEs, other schemas and `pg_*` catalogs are never reported as unknown.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::Value;

use super::general::collect_cte_names;
use super::Finding;
use crate::ast::{field, list, location, node, node_of, svals, text};
use crate::message::Msg;
use crate::rules::Rule;
use crate::schema::{relname, Schema};

/// System columns every table has.
const SYSTEM_COLUMNS: &[&str] = &["ctid", "xmin", "xmax", "cmin", "cmax", "tableoid", "oid"];

/// Runs the schema rules on a parsed tree. Does nothing when no schema was learned.
pub(super) fn check_schema(tree: &Value, schema: &Schema) -> Vec<Finding> {
    let mut out = Vec::new();
    if schema.is_empty() {
        return out;
    }
    for raw in list(tree, "stmts") {
        let Some(stmt) = field(raw, "stmt") else {
            continue;
        };
        let Some((kind, body)) = node(stmt) else {
            continue;
        };
        if !matches!(
            kind,
            "SelectStmt" | "InsertStmt" | "UpdateStmt" | "DeleteStmt"
        ) {
            continue;
        }
        let mut cte = HashSet::new();
        collect_cte_names(stmt, &mut cte);
        let mut c = Checker {
            schema,
            cte,
            aliases: BTreeMap::new(),
            other_names: BTreeSet::new(),
            out: &mut out,
        };
        c.collect_names(stmt);
        c.unknown_tables(stmt);
        c.qualified_columns(stmt);
        c.statement_columns(kind, body);
    }
    out
}

struct Checker<'a> {
    schema: &'a Schema,
    cte: HashSet<String>,
    /// Reference name (alias or table name) → tables it names in this statement.
    aliases: BTreeMap<String, BTreeSet<String>>,
    /// Names that are not tables (subquery / function aliases, CTEs).
    other_names: BTreeSet<String>,
    out: &'a mut Vec<Finding>,
}

impl Checker<'_> {
    fn report(&mut self, rule: Rule, table: &str, location: Option<usize>, msg: Msg) {
        self.out.push(Finding {
            rule,
            scope: String::new(),
            table: table.to_string(),
            location,
            msg,
        });
    }

    /// A table the schema can speak about: unqualified or `public`, not a CTE, not a catalog.
    fn base_table(&self, rv: &Value) -> Option<String> {
        let schema = text(rv, "schemaname");
        let table = relname(rv);
        let ours = schema.is_empty() || schema == "public";
        (ours && !self.cte.contains(&table) && !table.starts_with("pg_")).then_some(table)
    }

    /// Collects reference names: table aliases, and names that are not tables.
    fn collect_names(&mut self, v: &Value) {
        walk(v, &mut |kind, body| match kind {
            "RangeVar" => {
                // `users AS u(a, b)` renames the columns: `u.a` is not a column of `users`.
                let renamed = field(body, "alias").is_some_and(|a| !list(a, "colnames").is_empty());
                if renamed {
                    if let Some(a) = field(body, "alias") {
                        self.other_names.insert(text(a, "aliasname").to_lowercase());
                    }
                } else if let Some(table) = self.base_table(body) {
                    let name = field(body, "alias")
                        .map(|a| text(a, "aliasname").to_lowercase())
                        .filter(|a| !a.is_empty())
                        .unwrap_or_else(|| table.clone());
                    self.aliases.entry(name).or_default().insert(table);
                } else {
                    self.other_names.insert(relname(body));
                }
            }
            "RangeSubselect" | "RangeFunction" => {
                if let Some(a) = field(body, "alias") {
                    self.other_names.insert(text(a, "aliasname").to_lowercase());
                }
            }
            _ => {}
        });
        self.other_names.extend(self.cte.iter().cloned());
    }

    fn unknown_tables(&mut self, v: &Value) {
        let mut found = Vec::new();
        walk(v, &mut |kind, body| {
            if kind == "RangeVar" {
                if let Some(table) = self.base_table(body) {
                    if !self.schema.is_known_relation(&table) {
                        found.push((table, location(body)));
                    }
                }
            }
        });
        for (table, loc) in found {
            let msg = Msg::UnknownTable {
                table: table.clone(),
            };
            self.report(Rule::SchemaUnknownTable, &table, loc, msg);
        }
    }

    /// `alias.column` where the alias names exactly one known table.
    fn qualified_columns(&mut self, v: &Value) {
        let mut found = Vec::new();
        walk(v, &mut |kind, body| {
            if kind != "ColumnRef" {
                return;
            }
            let Some(fields) = svals(list(body, "fields")) else {
                return; // `x.*`
            };
            let [.., q, col] = fields.as_slice() else {
                return;
            };
            let (q, col) = (q.to_lowercase(), col.to_lowercase());
            if self.other_names.contains(&q) {
                return;
            }
            if let Some(table) = self.single_table(&q) {
                if self.missing(&table, &col) {
                    found.push((table, col, location(body)));
                }
            }
        });
        for (table, column, loc) in found {
            self.unknown_column(&table, &column, loc);
        }
    }

    fn single_table(&self, name: &str) -> Option<String> {
        match self.aliases.get(name).map(|s| s.iter().collect::<Vec<_>>()) {
            Some(v) if v.len() == 1 => Some(v[0].clone()),
            _ => None,
        }
    }

    /// Whether `table` is a known table (not a view) without `column`.
    fn missing(&self, table: &str, column: &str) -> bool {
        !self.schema.is_view(table)
            && self.schema.has_column(table, column) == Some(false)
            && !SYSTEM_COLUMNS.contains(&column)
    }

    fn unknown_column(&mut self, table: &str, column: &str, loc: Option<usize>) {
        let msg = Msg::UnknownColumn {
            table: table.to_string(),
            column: column.to_string(),
        };
        self.report(Rule::SchemaUnknownColumn, table, loc, msg);
    }

    /// INSERT / UPDATE column lists, `excluded.column`, NOT NULL columns an INSERT omits, and
    /// unqualified columns of a single-table statement.
    fn statement_columns(&mut self, kind: &str, body: &Value) {
        let target = field(body, "relation").and_then(|rv| self.base_table(rv));
        match (kind, &target) {
            ("InsertStmt", Some(table)) => self.insert(body, table),
            ("UpdateStmt", Some(table)) => {
                for t in list(body, "target_list") {
                    if let Some(rt) = node_of(t, "ResTarget") {
                        let col = text(rt, "name").to_lowercase();
                        if self.missing(table, &col) {
                            self.unknown_column(table, &col, location(rt));
                        }
                    }
                }
            }
            _ => {}
        }
        self.unqualified(kind, body, target.as_deref());
    }

    fn insert(&mut self, body: &Value, table: &str) {
        let cols: Vec<(String, Option<usize>)> = list(body, "cols")
            .iter()
            .filter_map(|c| node_of(c, "ResTarget"))
            .map(|r| (text(r, "name").to_lowercase(), location(r)))
            .collect();
        for (col, loc) in &cols {
            if self.missing(table, col) {
                self.unknown_column(table, col, *loc);
            }
        }
        // `excluded.col` in ON CONFLICT DO UPDATE names the target table.
        if let Some(oc) = field(body, "on_conflict_clause") {
            let mut found = Vec::new();
            walk(oc, &mut |kind, b| {
                if kind != "ColumnRef" {
                    return;
                }
                if let Some(f) = svals(list(b, "fields")) {
                    if let [q, col] = f.as_slice() {
                        let col = col.to_lowercase();
                        if q.eq_ignore_ascii_case("excluded") && self.missing(table, &col) {
                            found.push((col, location(b)));
                        }
                    }
                }
            });
            for (col, loc) in found {
                self.unknown_column(table, &col, loc);
            }
        }
        // Omitted NOT NULL columns without a default (only when the column list is explicit, and
        // no BEFORE INSERT trigger may fill them in).
        if cols.is_empty()
            || self.schema.is_view(table)
            || self.schema.has_before_insert_trigger(table)
        {
            return;
        }
        let given: BTreeSet<&str> = cols.iter().map(|(c, _)| c.as_str()).collect();
        let missing: Vec<String> = self
            .schema
            .columns(table)
            .unwrap_or_default()
            .iter()
            .filter(|c| !given.contains(c.as_str()))
            .filter(|c| {
                self.schema.is_not_null(table, c) == Some(true)
                    && self.schema.has_default(table, c) == Some(false)
            })
            .cloned()
            .collect();
        if !missing.is_empty() {
            let loc = field(body, "relation").and_then(location);
            let msg = Msg::InsertMissingNotNull {
                table: table.to_string(),
                columns: missing,
            };
            self.report(Rule::SchemaInsertMissingNotNull, table, loc, msg);
        }
    }

    /// Unqualified columns of a top-level statement over exactly one known table (no joins, no
    /// other FROM items). ORDER BY / GROUP BY may name output columns, so they are not checked;
    /// neither are subqueries (their columns may come from their own tables).
    fn unqualified(&mut self, kind: &str, body: &Value, target: Option<&str>) {
        let from = match kind {
            "SelectStmt" | "UpdateStmt" => list(body, "from_clause"),
            "DeleteStmt" => list(body, "using_clause"),
            _ => return,
        };
        let table = match (kind, target, from) {
            ("SelectStmt", _, [only]) => {
                node_of(only, "RangeVar").and_then(|rv| self.base_table(rv))
            }
            ("UpdateStmt" | "DeleteStmt", Some(t), []) => Some(t.to_string()),
            _ => None,
        };
        let Some(table) =
            table.filter(|t| self.schema.columns(t).is_some() && !self.schema.is_view(t))
        else {
            return;
        };
        let outputs: BTreeSet<String> = list(body, "target_list")
            .iter()
            .filter_map(|t| node_of(t, "ResTarget"))
            .map(|r| text(r, "name").to_lowercase())
            .filter(|n| !n.is_empty())
            .collect();
        let mut found = Vec::new();
        for key in [
            "target_list",
            "where_clause",
            "returning_list",
            "having_clause",
        ] {
            let Some(v) = field(body, key) else {
                continue;
            };
            walk_no_subquery(v, &mut |kind, b| {
                if kind != "ColumnRef" {
                    return;
                }
                if let Some(f) = svals(list(b, "fields")) {
                    if let [col] = f.as_slice() {
                        let col = col.to_lowercase();
                        // `to_jsonb(u)` names the whole row of `u`, not a column.
                        let row =
                            self.aliases.contains_key(&col) || self.other_names.contains(&col);
                        if !outputs.contains(&col) && !row && self.missing(&table, &col) {
                            found.push((col, location(b)));
                        }
                    }
                }
            });
        }
        for (col, loc) in found {
            self.unknown_column(&table, &col, loc);
        }
    }
}

/// Calls `f(kind, body)` for every `Node` in the tree (and for the bare `RangeVar`s of
/// INSERT / UPDATE / DELETE targets). Skips `FOR UPDATE OF` lists, which name aliases.
fn walk(v: &Value, f: &mut impl FnMut(&str, &Value)) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                if k == "locking_clause" {
                    continue;
                }
                if k == "relation" && child.get("relname").is_some() {
                    f("RangeVar", child);
                } else if k.chars().next().is_some_and(char::is_uppercase) {
                    f(k, child);
                }
                walk(child, f);
            }
        }
        Value::Array(items) => {
            for child in items {
                walk(child, f);
            }
        }
        _ => {}
    }
}

/// Like [`walk`], but does not descend into subqueries.
fn walk_no_subquery(v: &Value, f: &mut impl FnMut(&str, &Value)) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                if k == "SubLink" || k == "SelectStmt" {
                    continue;
                }
                if k.chars().next().is_some_and(char::is_uppercase) {
                    f(k, child);
                }
                walk_no_subquery(child, f);
            }
        }
        Value::Array(items) => {
            for child in items {
                walk_no_subquery(child, f);
            }
        }
        _ => {}
    }
}
