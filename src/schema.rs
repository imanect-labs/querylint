//! The list of tables and columns (the schema), and scope definitions.
//!
//! The schema is derived by parsing migrations (DDL) with pg_query and applying them in order (`CREATE TABLE`, `ADD COLUMN`,
//! `DROP COLUMN`, column/table renames, `DROP TABLE`, `PARTITION OF`, `LIKE`). Tables are not listed by hand, so
//! new tables are checked automatically. Dynamic DDL inside `DO $$ … $$` cannot be read (supplement it via config if needed).

use std::collections::{BTreeMap, BTreeSet};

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
    /// Table name → columns known to be NOT NULL (NOT NULL, PRIMARY KEY, identity, serial).
    not_null: BTreeMap<String, BTreeSet<String>>,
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

    /// Marks a column NOT NULL (for tests and config).
    pub fn set_not_null(&mut self, table: &str, column: &str) {
        self.not_null
            .entry(table.to_lowercase())
            .or_default()
            .insert(column.to_lowercase());
    }

    /// Whether the column is NOT NULL. `None` when the table or column is unknown.
    pub fn is_not_null(&self, table: &str, column: &str) -> Option<bool> {
        if self.has_column(table, column) != Some(true) {
            return None;
        }
        Some(self.not_null.get(table).is_some_and(|c| c.contains(column)))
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
                        self.not_null.remove(&name.to_lowercase());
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
        // `CREATE TABLE IF NOT EXISTS` on an existing table is a no-op in PostgreSQL.
        if body.get("if_not_exists").and_then(Value::as_bool) == Some(true)
            && self.tables.contains_key(&name)
        {
            return;
        }
        let mut cols: Vec<String> = Vec::new();
        let mut not_null: BTreeSet<String> = BTreeSet::new();
        // PARTITION OF / INHERITS inherit the parent's columns (and their NOT NULL constraints).
        for parent in list(body, "inh_relations") {
            if let Some(p) = node_of(parent, "RangeVar").map(relname) {
                for c in self.tables.get(&p).cloned().unwrap_or_default() {
                    push_unique(&mut cols, c);
                }
                not_null.extend(self.not_null.get(&p).cloned().unwrap_or_default());
            }
        }
        for elt in list(body, "table_elts") {
            match node(elt) {
                Some(("ColumnDef", def)) => {
                    let col = text(def, "colname").to_lowercase();
                    if column_not_null(def) {
                        not_null.insert(col.clone());
                    }
                    push_unique(&mut cols, col);
                }
                // LIKE always copies NOT NULL constraints.
                Some(("TableLikeClause", like)) => {
                    if let Some(src) = field(like, "relation").map(relname) {
                        for c in self.tables.get(&src).cloned().unwrap_or_default() {
                            push_unique(&mut cols, c);
                        }
                        not_null.extend(self.not_null.get(&src).cloned().unwrap_or_default());
                    }
                }
                Some(("Constraint", c)) => not_null.extend(primary_key_columns(c)),
                _ => {}
            }
        }
        let entry = self.tables.entry(name.clone()).or_default();
        for c in cols {
            push_unique(entry, c);
        }
        self.not_null.entry(name).or_default().extend(not_null);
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
                        // `ADD COLUMN IF NOT EXISTS` on an existing column is a no-op.
                        let skip = cmd.get("missing_ok").and_then(Value::as_bool) == Some(true)
                            && self.has_column(&name, &col) == Some(true);
                        if skip {
                            continue;
                        }
                        if column_not_null(def) {
                            self.set_not_null(&name, &col);
                        }
                        push_unique(self.tables.entry(name.clone()).or_default(), col);
                    }
                }
                ast::AT_DROP_COLUMN => {
                    let gone = text(cmd, "name").to_lowercase();
                    if let Some(cols) = self.tables.get_mut(&name) {
                        cols.retain(|c| *c != gone);
                    }
                    if let Some(nn) = self.not_null.get_mut(&name) {
                        nn.remove(&gone);
                    }
                }
                ast::AT_SET_NOT_NULL => self.set_not_null(&name, &text(cmd, "name").to_lowercase()),
                ast::AT_DROP_NOT_NULL => {
                    if let Some(nn) = self.not_null.get_mut(&name) {
                        nn.remove(&text(cmd, "name").to_lowercase());
                    }
                }
                ast::AT_ADD_CONSTRAINT => {
                    if let Some(c) = field(cmd, "def").and_then(|d| node_of(d, "Constraint")) {
                        for col in primary_key_columns(c) {
                            self.set_not_null(&name, &col);
                        }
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
                    self.tables.insert(new.clone(), cols);
                }
                if let Some(nn) = self.not_null.remove(&name) {
                    self.not_null.insert(new, nn);
                }
            }
            ast::OBJECT_COLUMN => {
                let old = text(body, "subname").to_lowercase();
                if let Some(nn) = self.not_null.get_mut(&name) {
                    if nn.remove(&old) {
                        nn.insert(new.clone());
                    }
                }
                if let Some(cols) = self.tables.get_mut(&name) {
                    if let Some(c) = cols.iter_mut().find(|c| **c == old) {
                        *c = new;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Whether a column definition makes the column NOT NULL: a NOT NULL, PRIMARY KEY or identity
/// constraint, or a serial type.
fn column_not_null(def: &Value) -> bool {
    let constrained = list(def, "constraints").iter().any(|c| {
        node_of(c, "Constraint").is_some_and(|c| {
            matches!(
                int(c, "contype"),
                ast::CONSTR_NOTNULL | ast::CONSTR_IDENTITY | ast::CONSTR_PRIMARY
            )
        })
    });
    let serial = field(def, "type_name")
        .and_then(|t| list(t, "names").last())
        .and_then(sval)
        .is_some_and(|t| {
            matches!(
                t.to_lowercase().as_str(),
                "serial" | "bigserial" | "smallserial" | "serial2" | "serial4" | "serial8"
            )
        });
    def.get("is_not_null").and_then(Value::as_bool) == Some(true) || constrained || serial
}

/// The columns of a table-level PRIMARY KEY constraint (empty for other constraints).
fn primary_key_columns(c: &Value) -> Vec<String> {
    if int(c, "contype") != ast::CONSTR_PRIMARY {
        return Vec::new();
    }
    list(c, "keys")
        .iter()
        .filter_map(sval)
        .map(str::to_lowercase)
        .collect()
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
    fn not_null_tracking() {
        let s = schema(
            "CREATE TABLE a (id bigserial, k uuid PRIMARY KEY, n text NOT NULL, x text,
                             g int GENERATED ALWAYS AS IDENTITY);
             CREATE TABLE b (p int, q int, r int, PRIMARY KEY (p, q));
             ALTER TABLE b ALTER COLUMN r SET NOT NULL, ALTER COLUMN q DROP NOT NULL;
             ALTER TABLE a ADD COLUMN m text NOT NULL, ADD CONSTRAINT pk2 PRIMARY KEY (x);
             ALTER TABLE a RENAME COLUMN n TO nn;
             CREATE TABLE c (LIKE a);",
        );
        for (t, c, want) in [
            ("a", "id", Some(true)),
            ("a", "k", Some(true)),
            ("a", "nn", Some(true)),
            ("a", "x", Some(true)),
            ("a", "g", Some(true)),
            ("a", "m", Some(true)),
            ("b", "p", Some(true)),
            ("b", "q", Some(false)),
            ("b", "r", Some(true)),
            ("c", "nn", Some(true)),
            ("a", "missing", None),
            ("zz", "id", None),
        ] {
            assert_eq!(s.is_not_null(t, c), want, "{t}.{c}");
        }
        let s = schema("CREATE TABLE d (v text); ALTER TABLE d RENAME TO e;");
        assert_eq!(s.is_not_null("e", "v"), Some(false));
    }

    #[test]
    fn if_not_exists_ddl_is_skipped_when_the_object_exists() {
        let s = schema(
            "CREATE TABLE t (id int, x int);
             CREATE TABLE IF NOT EXISTS t (id int NOT NULL, y int);
             ALTER TABLE t ADD COLUMN IF NOT EXISTS x int NOT NULL;",
        );
        assert_eq!(s.is_not_null("t", "id"), Some(false));
        assert_eq!(s.is_not_null("t", "x"), Some(false));
        assert_eq!(s.has_column("t", "y"), Some(false));
        let s = schema("CREATE TABLE IF NOT EXISTS n (id int NOT NULL);");
        assert_eq!(s.is_not_null("n", "id"), Some(true));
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
