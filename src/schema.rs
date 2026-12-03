//! 表と列の一覧（スキーマ）と、スコープの定義。
//!
//! スキーマは migration（DDL）を pg_query で読み、順に適用して求める（`CREATE TABLE`・`ADD COLUMN`・
//! `DROP COLUMN`・列名/表名の変更・`DROP TABLE`・`PARTITION OF`・`LIKE`）。手で表を列挙しないので、
//! 新しい表は自動で検査対象に入る。`DO $$ … $$` の中の動的 DDL は読めない（必要なら設定で補う）。

use std::collections::BTreeMap;

use serde_json::Value;

use crate::ast::{self, field, int, list, node, node_of, sval, text};
use crate::message::Warning;

/// スコープ（行の帰属先）の定義。例: tenant（`tenant_id` か `tenant_int`）・org（`org`）。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ScopeSpec {
    /// 報告に出す名前（`tenant` 等）。
    pub name: String,
    /// この列を持つ表がスコープ表になる。複数あれば、表が持つ最初の列をその表のスコープ列とする。
    pub columns: Vec<String>,
    /// 引数なしで呼ぶとスコープの値を返す関数（例 `current_tenant`）。パラメータと同じく「束縛済みの値」と
    /// みなす。
    #[serde(default)]
    pub anchor_functions: Vec<String>,
    /// 例外注記の名前。`// <marker>: allow(<理由>)` で、その SQL のこのスコープの指摘を外す。
    pub allow_marker: String,
    /// スコープ列を持っていても対象外にする表（表名 → 理由）。
    #[serde(default)]
    pub exclude_tables: BTreeMap<String, String>,
}

/// 表名（小文字）→ 列名（小文字・定義順）。
#[derive(Debug, Clone, Default)]
pub struct Schema {
    tables: BTreeMap<String, Vec<String>>,
}

impl Schema {
    /// 表を足す（テスト・設定での補完用）。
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

    /// 表が既知なら、その列を持つか。未知の表は `None`。
    pub fn has_column(&self, table: &str, column: &str) -> Option<bool> {
        self.tables
            .get(table)
            .map(|cols| cols.iter().any(|c| c == column))
    }

    /// 表の列（既知の表のみ・定義順）。
    pub fn columns(&self, table: &str) -> Option<&[String]> {
        self.tables.get(table).map(Vec::as_slice)
    }

    /// 表がスコープ表なら、その代表のスコープ列（設定で先に書いた列）。
    pub fn scope_column<'a>(&self, table: &str, scope: &'a ScopeSpec) -> Option<&'a str> {
        self.scope_columns(table, scope).into_iter().next()
    }

    /// 表が持つスコープ列の全部（例: `tenant_id` と `tenant_int` の両方を持つ表）。どれか 1 つが
    /// 束縛済みならその参照はスコープに閉じる。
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

    /// スコープ表の一覧。
    pub fn scoped_tables(&self, scope: &ScopeSpec) -> Vec<&str> {
        self.tables
            .keys()
            .filter(|t| self.scope_column(t, scope).is_some())
            .map(String::as_str)
            .collect()
    }

    /// 表の数。
    pub fn len(&self) -> usize {
        self.tables.len()
    }

    /// 表が 1 つも無いか。
    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }

    /// DDL（1 ファイル分）を適用する。読めない文は `warnings` に積んで飛ばす。
    pub fn apply_ddl(&mut self, sql: &str, warnings: &mut Vec<Warning>) {
        let stmts = match pg_query::parse(sql) {
            Ok(r) => vec![r],
            // ファイル全体が読めなければ文ごとに分けて、読める文だけ適用する。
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
        // PARTITION OF / INHERITS は親の列を引き継ぐ。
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

/// `RangeVar` の表名（小文字）。スキーマ修飾は落とす（`public.t` → `t`）。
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
        sc.exclude_tables.insert("a".into(), "理由".into());
        assert_eq!(s.scoped_tables(&sc), Vec::<&str>::new());
        assert_eq!(s.len(), 1);
        assert!(!s.is_empty());
        assert!(s.columns("a").is_some());
    }
}
