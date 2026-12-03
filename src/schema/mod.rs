//! The schema learned from migrations: tables (columns, NOT NULL, defaults, indexes) and views,
//! plus scope definitions.
//!
//! Migrations are parsed with pg_query and applied in order (see the `ddl` module). Tables are never listed
//! by hand, so new tables are checked automatically. Dynamic DDL inside `DO $$ … $$` cannot be read.

mod ddl;

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::ast::text;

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

/// One key of an index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexKey {
    /// A plain column, with its operator class if one is named (e.g. `gin_trgm_ops`).
    Column {
        name: String,
        opclass: Option<String>,
    },
    /// A one-argument function of a column (`lower(email)`).
    Function { function: String, column: String },
    /// Any other expression.
    Expression,
}

/// An index (from CREATE INDEX, PRIMARY KEY or UNIQUE).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    /// Index name (empty for unnamed constraint indexes).
    pub name: String,
    /// Access method (`btree`, `gin`, `gist`, ...).
    pub method: String,
    pub keys: Vec<IndexKey>,
    /// Columns the WHERE clause of a partial index reads (empty for a full index).
    pub predicate: Vec<String>,
    /// UNIQUE or PRIMARY KEY: an equality on every key finds at most one row.
    pub unique: bool,
}

impl Index {
    /// The leading key (the one a plain B-tree scan can start from).
    pub fn leading(&self) -> Option<&IndexKey> {
        self.keys.first()
    }
}

/// A table.
#[derive(Debug, Clone, Default)]
pub(crate) struct Table {
    /// Column names (lowercase, in definition order).
    columns: Vec<String>,
    /// Columns known to be NOT NULL (NOT NULL, PRIMARY KEY, identity, serial).
    not_null: BTreeSet<String>,
    /// Columns that get a value when an INSERT omits them (DEFAULT, identity, serial, generated).
    defaults: BTreeSet<String>,
    indexes: Vec<Index>,
    /// Whether the columns come from a column list (CREATE TABLE), so a missing column is really
    /// missing. False for relations only seen through ALTER / CREATE INDEX (e.g. an index on a
    /// materialized view or a `CREATE TABLE AS` table).
    columns_known: bool,
    /// Whether a BEFORE INSERT trigger may fill columns an INSERT omits.
    before_insert_trigger: bool,
    /// Column → last name of its type (`int4`, `timestamptz`, ...).
    types: BTreeMap<String, String>,
    /// ENABLE ROW LEVEL SECURITY.
    rls: bool,
    /// Names of the policies on the table (CREATE POLICY less DROP POLICY).
    pub(crate) policies: std::collections::BTreeSet<String>,
}

/// Tables and views by name (lowercase).
#[derive(Debug, Clone, Default)]
pub struct Schema {
    tables: BTreeMap<String, Table>,
    /// Views and materialized views (columns not tracked).
    views: BTreeSet<String>,
    /// Parent → children (`PARTITION OF`: `true`; `INHERITS`: `false`).
    children: BTreeMap<String, Vec<(String, bool)>>,
}

impl Schema {
    /// Adds a table (for supplementing in tests and config).
    pub fn add_table<I, S>(&mut self, table: &str, columns: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut t = Table {
            columns_known: true,
            ..Table::default()
        };
        for c in columns {
            push_unique(&mut t.columns, c.into().to_lowercase());
        }
        self.tables.insert(table.to_lowercase(), t);
    }

    /// Marks a column NOT NULL (for tests and config).
    pub fn set_not_null(&mut self, table: &str, column: &str) {
        self.table_mut(table).not_null.insert(column.to_lowercase());
    }

    /// Marks a column as having a default (for tests and config).
    pub fn set_default(&mut self, table: &str, column: &str) {
        self.table_mut(table).defaults.insert(column.to_lowercase());
    }

    /// Adds an index (for tests and config).
    pub fn add_index(&mut self, table: &str, index: Index) {
        self.table_mut(table).indexes.push(index);
    }

    fn table_mut(&mut self, table: &str) -> &mut Table {
        self.tables.entry(table.to_lowercase()).or_default()
    }

    /// Whether the name is a known table or view.
    pub fn is_known_relation(&self, name: &str) -> bool {
        self.tables.contains_key(name) || self.views.contains(name)
    }

    /// Whether the name is a known view (whose columns are not tracked).
    pub fn is_view(&self, name: &str) -> bool {
        self.views.contains(name) && !self.tables.get(name).is_some_and(|t| t.columns_known)
    }

    /// Whether a BEFORE INSERT trigger on the table may fill columns an INSERT omits.
    pub fn has_before_insert_trigger(&self, table: &str) -> bool {
        self.tables
            .get(table)
            .is_some_and(|t| t.before_insert_trigger)
    }

    /// The type of a column (last name: `int4`, `timestamptz`, `float8`, ...).
    pub fn column_type(&self, table: &str, column: &str) -> Option<&str> {
        self.tables
            .get(table)
            .and_then(|t| t.types.get(column))
            .map(String::as_str)
    }

    /// Whether row-level security is enabled on the table.
    pub fn rls_enabled(&self, table: &str) -> bool {
        self.tables.get(table).is_some_and(|t| t.rls)
    }

    /// Whether any policy is defined on the table.
    pub fn has_policy(&self, table: &str) -> bool {
        self.tables
            .get(table)
            .is_some_and(|t| !t.policies.is_empty())
    }

    /// Whether the column is NOT NULL. `None` when the table or column is unknown.
    pub fn is_not_null(&self, table: &str, column: &str) -> Option<bool> {
        if self.has_column(table, column) != Some(true) {
            return None;
        }
        Some(
            self.tables
                .get(table)
                .is_some_and(|t| t.not_null.contains(column)),
        )
    }

    /// Whether the column gets a value when an INSERT omits it. `None` when unknown.
    pub fn has_default(&self, table: &str, column: &str) -> Option<bool> {
        if self.has_column(table, column) != Some(true) {
            return None;
        }
        Some(
            self.tables
                .get(table)
                .is_some_and(|t| t.defaults.contains(column)),
        )
    }

    /// If the table is known, whether it has the column. `None` for unknown tables.
    pub fn has_column(&self, table: &str, column: &str) -> Option<bool> {
        self.tables
            .get(table)
            .filter(|t| t.columns_known)
            .map(|t| t.columns.iter().any(|c| c == column))
    }

    /// Columns of the table (tables whose columns are known only, in definition order).
    pub fn columns(&self, table: &str) -> Option<&[String]> {
        self.tables
            .get(table)
            .filter(|t| t.columns_known)
            .map(|t| t.columns.as_slice())
    }

    /// Indexes of the table (empty for unknown tables).
    pub fn indexes(&self, table: &str) -> &[Index] {
        self.tables.get(table).map_or(&[], |t| t.indexes.as_slice())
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
        let Some(t) = self.tables.get(table) else {
            return Vec::new();
        };
        scope
            .columns
            .iter()
            .filter(|c| t.columns.contains(c))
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
    fn defaults_views_and_indexes() {
        let s = schema(
            "CREATE TABLE u (id bigserial PRIMARY KEY, email text NOT NULL UNIQUE,
                             name text NOT NULL DEFAULT '', created timestamptz NOT NULL DEFAULT now(),
                             n int GENERATED ALWAYS AS (1) STORED, g int GENERATED BY DEFAULT AS IDENTITY,
                             bio text);
             ALTER TABLE u ALTER COLUMN bio SET DEFAULT '', ALTER COLUMN name DROP DEFAULT;
             CREATE INDEX u_lower ON u (lower(email));
             CREATE INDEX u_trgm ON u USING gin (bio gin_trgm_ops);
             CREATE INDEX u_multi ON u (created, name);
             ALTER INDEX u_multi RENAME TO u_multi2;
             DROP INDEX u_trgm;
             CREATE VIEW v AS SELECT id FROM u;
             CREATE MATERIALIZED VIEW mv AS SELECT id FROM u;
             CREATE TABLE p (k int, v int, PRIMARY KEY (k)) PARTITION BY HASH (k);
             CREATE TABLE p0 PARTITION OF p FOR VALUES WITH (MODULUS 2, REMAINDER 0);",
        );
        for (c, want) in [
            ("id", true),
            ("email", false),
            ("name", false),
            ("created", true),
            ("n", true),
            ("g", true),
            ("bio", true),
        ] {
            assert_eq!(s.has_default("u", c), Some(want), "{c}");
        }
        let names: Vec<&str> = s.indexes("u").iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["", "", "u_lower", "u_multi2"]);
        assert_eq!(
            s.indexes("u")[2].leading(),
            Some(&IndexKey::Function {
                function: "lower".into(),
                column: "email".into()
            })
        );
        assert!(s.is_known_relation("v") && s.is_view("v"));
        assert!(s.is_known_relation("mv") && !s.is_known_relation("nope"));
        assert_eq!(s.indexes("p0").len(), 1);
        assert_eq!(s.has_column("v", "id"), None);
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
