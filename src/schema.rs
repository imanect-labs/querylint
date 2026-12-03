//! The list of tables and columns (the schema), and scope definitions.
//!
//! The schema is derived by parsing migrations (DDL) with pg_query and applying them in order (`CREATE TABLE`, `ADD COLUMN`,
//! `DROP COLUMN`, column/table renames, `DROP TABLE`, `PARTITION OF`, `LIKE`). Tables are not listed by hand, so
//! new tables are checked automatically. Dynamic DDL inside `DO $$ … $$` cannot be read (supplement it via config if needed).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::ast::{self, field, int, list, node, node_of, sval, text};
use crate::message::Warning;

/// Definition of a scope (what a row belongs to). Examples: tenant (`tenant_id` or `tenant_int`), org (`org`).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ScopeSpec {
    /// Name shown in reports (`tenant`, etc.).
    pub name: String,
    /// Tables with any of these columns become scoped tables. If several apply, the first one the table has is its scope column.
    pub columns: Vec<String>,
    /// Functions that return the scope value when called with no arguments (e.g. `current_tenant`). Like parameters, they are treated
    /// as a "bound value".
    #[serde(default)]
    pub anchor_functions: Vec<String>,
    /// Name of the exception annotation. `// <marker>: allow(<reason>)` suppresses this scope's findings for that SQL.
    pub allow_marker: String,
    /// Tables excluded even if they have a scope column (table name → reason).
    #[serde(default)]
    pub exclude_tables: BTreeMap<String, String>,
}

/// Table name (lowercase) → column names (lowercase, in definition order).
#[derive(Debug, Clone, Default)]
pub struct Schema {
    tables: BTreeMap<String, Vec<String>>,
}

impl Schema {
    /// Adds a table (for supplementing in tests and config).
    pub fn add_table<I, S>(&mut self, table: &str, columns: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut cols = Vec::new();
        for c in columns {
            push_unique(&mut cols, c.into().to_lowercase());
        }
        self.tables.insert(table.to_lowercase(), cols);
    }

    /// If the table is known, whether it has the column. `None` for unknown tables.
    pub fn has_column(&self, table: &str, column: &str) -> Option<bool> {
        self.tables
            .get(table)
            .map(|cols| cols.iter().any(|c| c == column))
    }

    /// Columns of the table (known tables only, in definition order).
    pub fn columns(&self, table: &str) -> Option<&[String]> {
        self.tables.get(table).map(Vec::as_slice)
    }

    /// If the table is a scoped table, its primary scope column (the one listed first in the config).
    pub fn scope_column<'a>(&self, table: &str, scope: &'a ScopeSpec) -> Option<&'a str> {
        self.scope_columns(table, scope).into_iter().next()
    }

    /// All scope columns the table has (e.g. a table with both `tenant_id` and `tenant_int`). If any one of them
    /// is bound, the reference is confined to the scope.
    pub fn scope_columns<'a>(&self, table: &str, scope: &'a ScopeSpec) -> Vec<&'a str> {
        if scope.exclude_tables.contains_key(table) {
            return Vec::new();
        }
        let Some(cols) = self.tables.get(table) else {
            return Vec::new();
        };
        scope
            .columns
            .iter()
            .filter(|c| cols.contains(c))
            .map(String::as_str)
            .collect()
    }

    /// List of scoped tables.
    pub fn scoped_tables(&self, scope: &ScopeSpec) -> Vec<&str> {
        self.tables
            .keys()
            .filter(|t| self.scope_column(t, scope).is_some())
            .map(String::as_str)
            .collect()
    }

    /// Number of tables.
    pub fn len(&self) -> usize {
        self.tables.len()
    }

    /// Whether there are no tables.
    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }

    /// Applies DDL (one file). Unparsable statements are pushed to `warnings` and skipped.
    pub fn apply_ddl(&mut self, sql: &str, warnings: &mut Vec<Warning>) {
        let stmts = match pg_query::parse(sql) {
            Ok(r) => vec![r],
            // If the whole file cannot be parsed, split it into statements and apply only the parsable ones.
            Err(e) => pg_query::split_with_scanner(sql)
                .unwrap_or_else(|_| {
                    warnings.push(Warning::DdlUnsplittable {
                        file: String::new(),
                        error: e.to_string(),
                    });
                    Vec::new()
                })
                .into_iter()
                .filter_map(|s| match pg_query::parse(s) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        warnings.push(Warning::Ddl {
                            file: String::new(),
                            error: e.to_string(),
                        });
                        None
                    }
                })
                .collect(),
        };
        for parsed in stmts {
            let Ok(tree) = serde_json::to_value(&parsed.protobuf) else {
                continue;
            };
            for raw in list(&tree, "stmts") {
                if let Some(stmt) = field(raw, "stmt") {
                    self.apply_stmt(stmt);
                }
            }
        }
    }

    fn apply_stmt(&mut self, stmt: &Value) {
        let Some((kind, body)) = node(stmt) else {
            return;
        };
        match kind {
            "CreateStmt" => self.create(body),
            "AlterTableStmt" => self.alter(body),
            "RenameStmt" => self.rename(body),
            "DropStmt" if int(body, "remove_type") == ast::OBJECT_TABLE => {
                for obj in list(body, "objects") {
                    if let Some(name) = node_of(obj, "List")
                        .and_then(|l| list(l, "items").last())
                        .and_then(sval)
                    {
                        self.tables.remove(&name.to_lowercase());
                    }
                }
            }
            _ => {}
        }
    }

    fn create(&mut self, body: &Value) {
        let Some(name) = field(body, "relation").map(relname) else {
            return;
        };
        let mut cols: Vec<String> = Vec::new();
        // PARTITION OF / INHERITS inherit the parent's columns.
        for parent in list(body, "inh_relations") {
            if let Some(p) = node_of(parent, "RangeVar").map(relname) {
                for c in self.tables.get(&p).cloned().unwrap_or_default() {
                    push_unique(&mut cols, c);
                }
            }
        }
        for elt in list(body, "table_elts") {
            match node(elt) {
                Some(("ColumnDef", def)) => {
                    push_unique(&mut cols, text(def, "colname").to_lowercase());
                }
                Some(("TableLikeClause", like)) => {
                    if let Some(src) = field(like, "relation").map(relname) {
                        for c in self.tables.get(&src).cloned().unwrap_or_default() {
                            push_unique(&mut cols, c);
                        }
                    }
                }
                _ => {}
            }
        }
        let entry = self.tables.entry(name).or_default();
        for c in cols {
            push_unique(entry, c);
        }
    }

    fn alter(&mut self, body: &Value) {
        let Some(name) = field(body, "relation").map(relname) else {
            return;
        };
        for cmd in list(body, "cmds") {
            let Some(cmd) = node_of(cmd, "AlterTableCmd") else {
                continue;
            };
            match int(cmd, "subtype") {
                ast::AT_ADD_COLUMN => {
                    if let Some(def) = field(cmd, "def").and_then(|d| node_of(d, "ColumnDef")) {
                        let col = text(def, "colname").to_lowercase();
                        push_unique(self.tables.entry(name.clone()).or_default(), col);
                    }
                }
                ast::AT_DROP_COLUMN => {
                    if let Some(cols) = self.tables.get_mut(&name) {
                        let gone = text(cmd, "name").to_lowercase();
                        cols.retain(|c| *c != gone);
                    }
                }
                _ => {}
            }
        }
    }

    fn rename(&mut self, body: &Value) {
        let Some(name) = field(body, "relation").map(relname) else {
            return;
        };
        let new = text(body, "newname").to_lowercase();
        match int(body, "rename_type") {
            ast::OBJECT_TABLE => {
                if let Some(cols) = self.tables.remove(&name) {
                    self.tables.insert(new, cols);
                }
            }
            ast::OBJECT_COLUMN => {
                if let Some(cols) = self.tables.get_mut(&name) {
                    let old = text(body, "subname").to_lowercase();
                    if let Some(c) = cols.iter_mut().find(|c| **c == old) {
                        *c = new;
                    }
                }
            }
            _ => {}
        }
    }
}

fn push_unique(cols: &mut Vec<String>, col: String) {
    if !cols.contains(&col) {
        cols.push(col);
    }
}

/// Table name of a `RangeVar` (lowercase). The schema qualifier is dropped (`public.t` → `t`).
pub(crate) fn relname(rv: &Value) -> String {
    text(rv, "relname").to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(cols: &[&str]) -> ScopeSpec {
        ScopeSpec {
            name: "tenant".into(),
            columns: cols.iter().map(|c| (*c).to_string()).collect(),
            anchor_functions: vec![],
            allow_marker: "tenant-sql".into(),
            exclude_tables: BTreeMap::new(),
        }
    }

    fn schema(ddl: &str) -> Schema {
        let mut s = Schema::default();
        let mut w = vec![];
        s.apply_ddl(ddl, &mut w);
        assert!(w.is_empty(), "{w:?}");
        s
    }

    #[test]
    fn create_alter_rename_drop() {
        let s = schema(
            "CREATE TABLE a (id uuid, tenant_id text);
             CREATE TABLE b (id uuid);
             ALTER TABLE b ADD COLUMN tenant_id text, ADD COLUMN x int;
             ALTER TABLE b DROP COLUMN x;
             ALTER TABLE a RENAME COLUMN tenant_id TO tenant;
             ALTER TABLE b RENAME TO c;
             CREATE TABLE gone (tenant_id text);
             DROP TABLE gone;",
        );
        let sc = scope(&["tenant_id"]);
        assert_eq!(s.scoped_tables(&sc), vec!["c"]);
        assert_eq!(s.has_column("a", "tenant"), Some(true));
        assert_eq!(s.has_column("c", "x"), Some(false));
        assert_eq!(s.has_column("gone", "tenant_id"), None);
    }

    #[test]
    fn partition_and_like_inherit_columns() {
        let s = schema(
            "CREATE TABLE p (tenant_int int, v int) PARTITION BY HASH (tenant_int);
             CREATE TABLE p0 PARTITION OF p FOR VALUES WITH (MODULUS 2, REMAINDER 0);
             CREATE TABLE l (LIKE p INCLUDING ALL);",
        );
        let sc = scope(&["tenant_id", "tenant_int"]);
        assert_eq!(s.scoped_tables(&sc), vec!["l", "p", "p0"]);
        assert_eq!(s.scope_column("p0", &sc), Some("tenant_int"));
        let both = schema("CREATE TABLE b (tenant_id text, tenant_int int);");
        assert_eq!(
            both.scope_columns("b", &sc),
            vec!["tenant_id", "tenant_int"]
        );
    }

    #[test]
    fn unparsable_statement_is_skipped_with_warning() {
        let mut s = Schema::default();
        let mut w = vec![];
        s.apply_ddl(
            "CREATE TABLE ok (tenant_id text); CREATE TABLEX bad (x int);",
            &mut w,
        );
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(s.has_column("ok", "tenant_id"), Some(true));
    }

    #[test]
    fn excluded_table_is_not_scoped() {
        let s = schema("CREATE TABLE a (tenant_id text);");
        let mut sc = scope(&["tenant_id"]);
        sc.exclude_tables.insert("a".into(), "reason".into());
        assert_eq!(s.scoped_tables(&sc), Vec::<&str>::new());
        assert_eq!(s.len(), 1);
        assert!(!s.is_empty());
        assert!(s.columns("a").is_some());
    }
}
