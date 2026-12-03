//! Replaying migration DDL into a [`Schema`].
//!
//! Understood: `CREATE TABLE` (columns, NOT NULL, DEFAULT, identity, serial, generated columns,
//! PRIMARY KEY / UNIQUE, `PARTITION OF` / `INHERITS`, `LIKE`, `IF NOT EXISTS`), `CREATE FOREIGN
//! TABLE`, `CREATE [MATERIALIZED] VIEW`, `CREATE TABLE AS`, `CREATE INDEX`, `ALTER TABLE` (ADD /
//! DROP COLUMN, SET / DROP NOT NULL, SET / DROP DEFAULT, ADD CONSTRAINT), renames of tables and
//! columns, and `DROP TABLE` / `VIEW` / `MATERIALIZED VIEW` / `INDEX`.

use serde_json::Value;

use super::{push_unique, relname, Index, IndexKey, Schema, Table};
use crate::ast::{self, field, int, list, node, node_of, sval, svals, text};
use crate::message::Warning;

/// `AlterTableType::AT_AddIdentity`.
const AT_ADD_IDENTITY: i64 = 64;
/// `CREATE_TABLE_LIKE_INDEXES` (part of `INCLUDING ALL` too).
const LIKE_INCLUDING_INDEXES: i64 = 1 << 6;
/// `TRIGGER_TYPE_BEFORE` / `TRIGGER_TYPE_INSERT`.
const TRIGGER_BEFORE: i64 = 1 << 1;
const TRIGGER_INSERT: i64 = 1 << 2;
const AT_ALTER_COLUMN_TYPE: i64 = 26;
const AT_ENABLE_ROW_SECURITY: i64 = 56;
const AT_DISABLE_ROW_SECURITY: i64 = 57;

impl Schema {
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
            "CreateForeignTableStmt" => {
                if let Some(base) = field(body, "base") {
                    self.create(base);
                }
            }
            "ViewStmt" => {
                if let Some(v) = field(body, "view") {
                    self.views.insert(relname(v));
                }
            }
            // CREATE MATERIALIZED VIEW and CREATE TABLE AS: columns come from a query, not tracked.
            "CreateTableAsStmt" => {
                if let Some(rel) = field(body, "into").and_then(|i| field(i, "rel")) {
                    self.views.insert(relname(rel));
                }
            }
            "IndexStmt" => self.create_index(body),
            "CreateTrigStmt" => self.create_trigger(body),
            "CreatePolicyStmt" => {
                if let Some(t) = field(body, "table").map(relname) {
                    let name = text(body, "policy_name").to_lowercase();
                    self.table_mut(&t).policies.insert(name);
                }
            }
            "AlterTableStmt" => self.alter(body),
            "RenameStmt" => self.rename(body),
            "DropStmt" => self.drop(body),
            _ => {}
        }
    }

    fn drop(&mut self, body: &Value) {
        let kind = int(body, "remove_type");
        for obj in list(body, "objects") {
            // DROP POLICY p ON t: the items are [schema,] table, policy.
            if kind == ast::OBJECT_POLICY {
                let items: Vec<String> = node_of(obj, "List")
                    .and_then(|l| svals(list(l, "items")))
                    .unwrap_or_default()
                    .into_iter()
                    .map(str::to_lowercase)
                    .collect();
                if let [.., table, policy] = items.as_slice() {
                    if let Some(t) = self.tables.get_mut(table) {
                        t.policies.remove(policy);
                    }
                }
                continue;
            }
            let Some(name) = node_of(obj, "List")
                .and_then(|l| list(l, "items").last())
                .and_then(sval)
                .map(str::to_lowercase)
            else {
                continue;
            };
            match kind {
                ast::OBJECT_TABLE | ast::OBJECT_FOREIGN_TABLE => {
                    self.tables.remove(&name);
                }
                ast::OBJECT_VIEW | ast::OBJECT_MATVIEW => {
                    self.views.remove(&name);
                }
                ast::OBJECT_INDEX => {
                    for t in self.tables.values_mut() {
                        t.indexes.retain(|i| i.name != name);
                    }
                }
                _ => {}
            }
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
        let mut t = Table {
            columns_known: true,
            ..Table::default()
        };
        // PARTITION OF / INHERITS inherit the parent's columns, NOT NULL, defaults; a partition
        // also gets the parent's (partitioned) indexes and row triggers. Later changes to the
        // parent reach the child through `children`.
        let partition = field(body, "partbound").is_some();
        for parent in list(body, "inh_relations") {
            if let Some(p) = node_of(parent, "RangeVar").map(relname) {
                if let Some(pt) = self.tables.get(&p) {
                    copy_columns(&mut t, pt);
                    if partition {
                        t.indexes.extend(pt.indexes.iter().cloned());
                        t.before_insert_trigger |= pt.before_insert_trigger;
                    }
                }
                let kids = self.children.entry(p).or_default();
                if !kids.iter().any(|(c, _)| *c == name) {
                    kids.push((name.clone(), partition));
                }
            }
        }
        for elt in list(body, "table_elts") {
            match node(elt) {
                Some(("ColumnDef", def)) => {
                    let col = text(def, "colname").to_lowercase();
                    apply_column(&mut t, &col, def);
                    push_unique(&mut t.columns, col);
                }
                // LIKE copies columns and NOT NULL, and indexes with INCLUDING INDEXES / ALL.
                // Defaults are copied whatever INCLUDING says: that can only hide
                // `schema/insert-missing-not-null` findings, never invent them.
                Some(("TableLikeClause", like)) => {
                    if let Some(src) = field(like, "relation").map(relname) {
                        if let Some(st) = self.tables.get(&src) {
                            copy_columns(&mut t, st);
                            if int(like, "options") & LIKE_INCLUDING_INDEXES != 0 {
                                t.indexes.extend(st.indexes.iter().cloned());
                            }
                        }
                    }
                }
                Some(("Constraint", c)) => apply_table_constraint(&mut t, c),
                _ => {}
            }
        }
        let entry = self.tables.entry(name).or_default();
        entry.columns_known = true;
        entry.before_insert_trigger |= t.before_insert_trigger;
        for c in t.columns {
            push_unique(&mut entry.columns, c);
        }
        entry.not_null.extend(t.not_null);
        entry.defaults.extend(t.defaults);
        entry.indexes.extend(t.indexes);
        entry.types.extend(t.types);
    }

    fn create_index(&mut self, body: &Value) {
        let Some(table) = field(body, "relation").map(relname) else {
            return;
        };
        let keys = list(body, "index_params")
            .iter()
            .filter_map(|p| node_of(p, "IndexElem"))
            .map(index_key)
            .collect();
        let index = Index {
            name: text(body, "idxname").to_lowercase(),
            method: match text(body, "access_method") {
                "" => "btree".to_string(),
                m => m.to_lowercase(),
            },
            keys,
            predicate: field(body, "where_clause").map_or_else(Vec::new, columns_in),
            unique: body.get("unique").and_then(Value::as_bool) == Some(true),
        };
        let inh =
            field(body, "relation").is_some_and(|r| r.get("inh") != Some(&Value::Bool(false)));
        for t in self.targets(&table, inh, true) {
            self.table_mut(&t).indexes.push(index.clone());
        }
    }

    /// `CREATE TRIGGER ... BEFORE INSERT`: the trigger may fill columns an INSERT omits.
    fn create_trigger(&mut self, body: &Value) {
        let Some(table) = field(body, "relation").map(relname) else {
            return;
        };
        if int(body, "timing") & TRIGGER_BEFORE != 0 && int(body, "events") & TRIGGER_INSERT != 0 {
            for t in self.targets(&table, true, true) {
                self.table_mut(&t).before_insert_trigger = true;
            }
        }
    }

    /// The table and, unless `ONLY` was written (`inh` false), its descendants: partitions only,
    /// or partitions and inheritance children.
    fn targets(&self, table: &str, inh: bool, partitions_only: bool) -> Vec<String> {
        let mut out = vec![table.to_string()];
        let mut i = 0;
        while inh && i < out.len() {
            if let Some(kids) = self.children.get(&out[i]) {
                for (c, partition) in kids {
                    if (*partition || !partitions_only) && !out.contains(c) {
                        out.push(c.clone());
                    }
                }
            }
            i += 1;
        }
        out
    }

    fn alter(&mut self, body: &Value) {
        let Some(rel) = field(body, "relation") else {
            return;
        };
        let inh = rel.get("inh") != Some(&Value::Bool(false));
        // Column changes reach partitions and inheritance children unless ONLY was written.
        for name in self.targets(&relname(rel), inh, false) {
            self.alter_one(&name, body);
        }
    }

    fn alter_one(&mut self, name: &str, body: &Value) {
        let name = name.to_string();
        for cmd in list(body, "cmds") {
            let Some(cmd) = node_of(cmd, "AlterTableCmd") else {
                continue;
            };
            let col = text(cmd, "name").to_lowercase();
            match int(cmd, "subtype") {
                ast::AT_ADD_COLUMN => {
                    let Some(def) = field(cmd, "def").and_then(|d| node_of(d, "ColumnDef")) else {
                        continue;
                    };
                    let col = text(def, "colname").to_lowercase();
                    // `ADD COLUMN IF NOT EXISTS` on an existing column is a no-op.
                    if cmd.get("missing_ok").and_then(Value::as_bool) == Some(true)
                        && self.has_column(&name, &col) == Some(true)
                    {
                        continue;
                    }
                    let t = self.table_mut(&name);
                    apply_column(t, &col, def);
                    push_unique(&mut t.columns, col);
                }
                ast::AT_DROP_COLUMN => {
                    let t = self.table_mut(&name);
                    t.columns.retain(|c| *c != col);
                    t.not_null.remove(&col);
                    t.defaults.remove(&col);
                    t.types.remove(&col);
                    t.indexes.retain(|i| !index_uses(i, &col));
                }
                ast::AT_SET_NOT_NULL => {
                    self.table_mut(&name).not_null.insert(col);
                }
                ast::AT_DROP_NOT_NULL => {
                    self.table_mut(&name).not_null.remove(&col);
                }
                // SET DEFAULT has a `def`; DROP DEFAULT has none.
                ast::AT_COLUMN_DEFAULT => {
                    let t = self.table_mut(&name);
                    if field(cmd, "def").is_some() {
                        t.defaults.insert(col);
                    } else {
                        t.defaults.remove(&col);
                    }
                }
                AT_ALTER_COLUMN_TYPE => {
                    if let Some(ty) = field(cmd, "def")
                        .and_then(|d| node_of(d, "ColumnDef"))
                        .and_then(crate::analyze::design::type_of)
                    {
                        self.table_mut(&name).types.insert(col, ty);
                    }
                }
                AT_ENABLE_ROW_SECURITY => self.table_mut(&name).rls = true,
                AT_DISABLE_ROW_SECURITY => self.table_mut(&name).rls = false,
                // ALTER COLUMN ... ADD GENERATED ... AS IDENTITY
                AT_ADD_IDENTITY => {
                    let t = self.table_mut(&name);
                    t.defaults.insert(col.clone());
                    t.not_null.insert(col);
                }
                ast::AT_ADD_CONSTRAINT => {
                    if let Some(c) = field(cmd, "def").and_then(|d| node_of(d, "Constraint")) {
                        apply_table_constraint(self.table_mut(&name), c);
                    }
                }
                _ => {}
            }
        }
    }

    fn rename(&mut self, body: &Value) {
        let new = text(body, "newname").to_lowercase();
        match int(body, "rename_type") {
            ast::OBJECT_POLICY => {
                let Some(table) = field(body, "relation").map(relname) else {
                    return;
                };
                if let Some(t) = self.tables.get_mut(&table) {
                    if t.policies.remove(&text(body, "subname").to_lowercase()) {
                        t.policies.insert(new);
                    }
                }
            }
            ast::OBJECT_TABLE | ast::OBJECT_FOREIGN_TABLE => {
                let Some(name) = field(body, "relation").map(relname) else {
                    return;
                };
                // ALTER TABLE ... RENAME also renames views and materialized views.
                if let Some(t) = self.tables.remove(&name) {
                    self.tables.insert(new.clone(), t);
                }
                if self.views.remove(&name) {
                    self.views.insert(new.clone());
                }
                if let Some(kids) = self.children.remove(&name) {
                    self.children.insert(new.clone(), kids);
                }
                for kids in self.children.values_mut() {
                    for (c, _) in kids.iter_mut().filter(|(c, _)| *c == name) {
                        c.clone_from(&new);
                    }
                }
            }
            ast::OBJECT_VIEW | ast::OBJECT_MATVIEW => {
                let Some(name) = field(body, "relation").map(relname) else {
                    return;
                };
                if self.views.remove(&name) {
                    self.views.insert(new);
                }
            }
            ast::OBJECT_COLUMN => {
                let Some(name) = field(body, "relation").map(relname) else {
                    return;
                };
                let old = text(body, "subname").to_lowercase();
                let Some(t) = self.tables.get_mut(&name) else {
                    return;
                };
                if let Some(c) = t.columns.iter_mut().find(|c| **c == old) {
                    c.clone_from(&new);
                }
                for set in [&mut t.not_null, &mut t.defaults] {
                    if set.remove(&old) {
                        set.insert(new.clone());
                    }
                }
                if let Some(ty) = t.types.remove(&old) {
                    t.types.insert(new.clone(), ty);
                }
                for i in &mut t.indexes {
                    for k in &mut i.keys {
                        match k {
                            IndexKey::Column { name, .. }
                            | IndexKey::Function { column: name, .. }
                                if *name == old =>
                            {
                                name.clone_from(&new);
                            }
                            _ => {}
                        }
                    }
                }
            }
            ast::OBJECT_INDEX => {
                let old = field(body, "relation").map_or_else(String::new, relname);
                for t in self.tables.values_mut() {
                    for i in t.indexes.iter_mut().filter(|i| i.name == old) {
                        i.name.clone_from(&new);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Copies columns, NOT NULL and defaults from another table (inheritance, LIKE).
fn copy_columns(t: &mut Table, from: &Table) {
    for c in &from.columns {
        push_unique(&mut t.columns, c.clone());
    }
    t.not_null.extend(from.not_null.iter().cloned());
    t.defaults.extend(from.defaults.iter().cloned());
    t.types
        .extend(from.types.iter().map(|(k, v)| (k.clone(), v.clone())));
}

/// Applies a column definition's NOT NULL, default and column constraints.
fn apply_column(t: &mut Table, col: &str, def: &Value) {
    if let Some(ty) = crate::analyze::design::type_of(def) {
        t.types.insert(col.to_string(), ty);
    }
    let serial = field(def, "type_name")
        .and_then(|ty| list(ty, "names").last())
        .and_then(sval)
        .is_some_and(|ty| {
            matches!(
                ty.to_lowercase().as_str(),
                "serial" | "bigserial" | "smallserial" | "serial2" | "serial4" | "serial8"
            )
        });
    if serial || def.get("is_not_null").and_then(Value::as_bool) == Some(true) {
        t.not_null.insert(col.to_string());
    }
    if serial || field(def, "raw_default").is_some() {
        t.defaults.insert(col.to_string());
    }
    for c in list(def, "constraints")
        .iter()
        .filter_map(|c| node_of(c, "Constraint"))
    {
        match int(c, "contype") {
            ast::CONSTR_NOTNULL => {
                t.not_null.insert(col.to_string());
            }
            ast::CONSTR_DEFAULT | ast::CONSTR_GENERATED => {
                t.defaults.insert(col.to_string());
            }
            ast::CONSTR_IDENTITY => {
                t.not_null.insert(col.to_string());
                t.defaults.insert(col.to_string());
            }
            ast::CONSTR_PRIMARY | ast::CONSTR_UNIQUE => {
                if int(c, "contype") == ast::CONSTR_PRIMARY {
                    t.not_null.insert(col.to_string());
                }
                t.indexes.push(Index {
                    name: text(c, "conname").to_lowercase(),
                    method: "btree".into(),
                    keys: vec![IndexKey::Column {
                        name: col.to_string(),
                        opclass: None,
                    }],
                    predicate: Vec::new(),
                    unique: true,
                });
            }
            _ => {}
        }
    }
}

/// A table-level PRIMARY KEY / UNIQUE constraint: an index, and NOT NULL for primary keys.
fn apply_table_constraint(t: &mut Table, c: &Value) {
    let contype = int(c, "contype");
    if !matches!(contype, ast::CONSTR_PRIMARY | ast::CONSTR_UNIQUE) {
        return;
    }
    let keys: Vec<String> = svals(list(c, "keys"))
        .unwrap_or_default()
        .into_iter()
        .map(str::to_lowercase)
        .collect();
    if keys.is_empty() {
        return;
    }
    if contype == ast::CONSTR_PRIMARY {
        t.not_null.extend(keys.iter().cloned());
    }
    t.indexes.push(Index {
        name: text(c, "conname").to_lowercase(),
        method: "btree".into(),
        keys: keys
            .into_iter()
            .map(|name| IndexKey::Column {
                name,
                opclass: None,
            })
            .collect(),
        predicate: Vec::new(),
        unique: true,
    });
}

fn index_key(elem: &Value) -> IndexKey {
    let name = text(elem, "name").to_lowercase();
    if !name.is_empty() {
        let opclass = svals(list(elem, "opclass")).and_then(|o| o.last().map(|s| s.to_lowercase()));
        return IndexKey::Column { name, opclass };
    }
    // `lower(col)`: a function of exactly one column.
    let func = field(elem, "expr").and_then(|e| node_of(e, "FuncCall"));
    let parts = func.and_then(|f| {
        let fname = svals(list(f, "funcname"))?.last()?.to_lowercase();
        let [arg] = list(f, "args") else {
            return None;
        };
        let col = svals(list(node_of(arg, "ColumnRef")?, "fields"))?
            .last()?
            .to_lowercase();
        Some((fname, col))
    });
    match parts {
        Some((function, column)) => IndexKey::Function { function, column },
        None => IndexKey::Expression,
    }
}

fn index_uses(i: &Index, col: &str) -> bool {
    i.keys.iter().any(|k| match k {
        IndexKey::Column { name, .. } | IndexKey::Function { column: name, .. } => name == col,
        IndexKey::Expression => false,
    })
}

/// Columns an expression reads (the WHERE clause of a partial index).
fn columns_in(v: &Value) -> Vec<String> {
    fn go(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(c) = m.get("ColumnRef") {
                    if let Some(col) =
                        svals(list(c, "fields")).and_then(|f| f.last().map(|s| s.to_lowercase()))
                    {
                        if !out.contains(&col) {
                            out.push(col);
                        }
                    }
                }
                for child in m.values() {
                    go(child, out);
                }
            }
            Value::Array(items) => {
                for child in items {
                    go(child, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    go(v, &mut out);
    out
}
