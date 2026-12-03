//! Per-statement analysis (SELECT, INSERT, UPDATE, DELETE, TRUNCATE, WITH).

use serde_json::Value;

use super::level::{conjuncts, Key, Level, OutCol, OutCols, Rel, RelKind, UnionFind};
use super::Analyzer;
use crate::ast::{self, field, int, list, location, node, node_of, svals, text};
use crate::message::Msg;
use crate::rules::Rule;
use crate::schema::relname;

/// Visible CTEs (name and output columns).
#[derive(Debug, Clone)]
pub(crate) struct Cte {
    name: String,
    cols: OutCols,
}

/// One JOIN in FROM. `applies` lists the references this JOIN's condition (ON, USING) applies to.
struct JoinScope<'v> {
    quals: Option<&'v Value>,
    using: Vec<String>,
    left: Vec<usize>,
    right: Vec<usize>,
    applies: Vec<usize>,
}

/// The part of the level-building result to walk after references are decided (subqueries inside ON, etc.).
#[derive(Default)]
struct Built<'v> {
    joins: Vec<JoinScope<'v>>,
    deferred: Vec<&'v Value>,
    /// LATERAL subqueries (reference index, RangeSubselect). They see references in the same level as outer ones,
    /// so they are analyzed after the references are decided.
    lateral: Vec<(usize, &'v Value)>,
}

/// Iteration cap for the fixed-point computation of recursive CTEs (it decreases monotonically per column, so it normally converges quickly).
const MAX_FIXPOINT: usize = 16;

impl Analyzer<'_> {
    /// Analyzes a statement wrapped in `Node` and returns its output columns (RETURNING or SELECT columns).
    pub(super) fn statement(
        &mut self,
        stmt: &Value,
        parent: Option<&Level<'_>>,
        ctes: &[Cte],
    ) -> OutCols {
        let (kind, body) = node(stmt)?;
        self.statement_kind(kind, body, parent, ctes)
    }

    fn statement_kind(
        &mut self,
        kind: &str,
        body: &Value,
        parent: Option<&Level<'_>>,
        ctes: &[Cte],
    ) -> OutCols {
        match kind {
            "SelectStmt" => self.select(body, parent, ctes),
            "InsertStmt" => self.insert(body, parent, ctes),
            "UpdateStmt" => self.update(body, parent, ctes),
            "DeleteStmt" => self.delete(body, parent, ctes),
            "TruncateStmt" => {
                self.truncate(body);
                None
            }
            "ExplainStmt" => self.statement(field(body, "query")?, parent, ctes),
            // The body of PL/pgSQL is a string, so the SQL inside cannot be checked (fail-closed).
            "DoStmt" | "CreateFunctionStmt" => {
                self.report(Rule::ScopeUnsupported, "", None, Msg::PlpgsqlBody);
                None
            }
            // Other statements (DDL, LOCK, MERGE, etc.) are not analyzed. If they touch a scoped table, the completeness check reports S0.
            _ => None,
        }
    }

    fn with_clause(&mut self, body: &Value, parent: Option<&Level<'_>>, ctes: &[Cte]) -> Vec<Cte> {
        let mut all = ctes.to_vec();
        let Some(w) = field(body, "with_clause") else {
            return all;
        };
        let recursive = w.get("recursive").and_then(Value::as_bool).unwrap_or(false);
        for c in list(w, "ctes") {
            let Some(cte) = node_of(c, "CommonTableExpr") else {
                continue;
            };
            let name = text(cte, "ctename").to_lowercase();
            let alias: Vec<String> = svals(list(cte, "aliascolnames"))
                .unwrap_or_default()
                .into_iter()
                .map(str::to_lowercase)
                .collect();
            let cols = match field(cte, "ctequery") {
                Some(q) => self.cte_body(q, &name, &alias, recursive, parent, &all),
                None => None,
            };
            all.push(Cte { name, cols });
        }
        all
    }

    /// Body of a CTE. A recursive CTE is analyzed assuming "its own output columns are bound", weakening the assumption until it holds
    /// (greatest fixed point). If the non-recursive part is bound and the recursive part produces only bound rows from bound rows,
    /// then by induction every row is bound.
    fn cte_body(
        &mut self,
        q: &Value,
        name: &str,
        alias: &[String],
        recursive: bool,
        parent: Option<&Level<'_>>,
        visible: &[Cte],
    ) -> OutCols {
        let mut env = visible.to_vec();
        if !recursive {
            return rename(self.statement(q, parent, &env), alias);
        }
        env.push(Cte {
            name: name.to_string(),
            cols: None,
        });
        let mark = self.findings.len();
        let first = rename(self.statement(q, parent, &env), alias);
        let mut guess: OutCols = first.map(|cs| {
            cs.into_iter()
                .map(|c| OutCol {
                    anchored: true,
                    ..c
                })
                .collect()
        });
        for _ in 0..MAX_FIXPOINT {
            guess.as_ref()?;
            self.findings.truncate(mark);
            if let Some(last) = env.last_mut() {
                last.cols.clone_from(&guess);
            }
            let out = rename(self.statement(q, parent, &env), alias);
            if out == guess {
                return out;
            }
            guess = out;
        }
        None
    }

    fn select(&mut self, body: &Value, parent: Option<&Level<'_>>, ctes: &[Cte]) -> OutCols {
        let ctes = self.with_clause(body, parent, ctes);
        let op = int(body, "op");
        if op != ast::SETOP_NONE && op != 0 {
            // larg / rarg are SelectStmts not wrapped in Node.
            let l = field(body, "larg").and_then(|b| self.select(b, parent, &ctes));
            let r = field(body, "rarg").and_then(|b| self.select(b, parent, &ctes));
            return combine(l, r);
        }
        let (level, built) = self.build_level(
            list(body, "from_clause"),
            None,
            field(body, "where_clause"),
            parent,
            &ctes,
        );
        self.walk_deferred(&built, &level, &ctes);
        for key in [
            "target_list",
            "where_clause",
            "having_clause",
            "group_clause",
            "sort_clause",
            "window_clause",
            "distinct_clause",
            "limit_count",
            "limit_offset",
            "values_lists",
        ] {
            if let Some(v) = field(body, key) {
                self.walk(v, &level, &ctes);
            }
        }
        // The x in FOR UPDATE OF x just names a FROM reference (it is not a new reference).
        for lc in list(body, "locking_clause") {
            for r in node_of(lc, "LockingClause").map_or(&[][..], |l| list(l, "locked_rels")) {
                if let Some(rv) = node_of(r, "RangeVar") {
                    self.visit(rv);
                }
            }
        }
        let values = list(body, "values_lists");
        if !values.is_empty() {
            return self.values_outputs(values, &level);
        }
        self.outputs(list(body, "target_list"), &level)
    }

    fn insert(&mut self, body: &Value, parent: Option<&Level<'_>>, ctes: &[Cte]) -> OutCols {
        let ctes = self.with_clause(body, parent, ctes);
        let rv = field(body, "relation")?;
        self.visit(rv);
        let table = relname(rv);
        let scope_cols: Vec<String> = self
            .ctx
            .scope_cols(&table)
            .into_iter()
            .map(str::to_string)
            .collect();
        let cols: Vec<String> = list(body, "cols")
            .iter()
            .filter_map(|c| node_of(c, "ResTarget"))
            .map(|r| text(r, "name").to_lowercase())
            .collect();
        let select = field(body, "select_stmt");
        let rows = select
            .and_then(|s| node_of(s, "SelectStmt"))
            .map(|s| list(s, "values_lists"))
            .filter(|v| !v.is_empty());
        let outs = if let Some(rows) = rows {
            let empty = Level::new(parent);
            for r in rows {
                self.walk(r, &empty, &ctes);
            }
            self.values_outputs(rows, &empty)
        } else if let Some(s) = select {
            self.statement(s, parent, &ctes)
        } else {
            None
        };
        let mut anchored =
            self.insert_values(&table, &scope_cols, &cols, outs.as_ref(), location(rv));
        let mut target = Level::new(parent);
        target.rels.push(base_rel(rv, &table));
        target.rels.push(Rel {
            name: "excluded".into(),
            kind: RelKind::Base {
                table: table.clone(),
            },
            location: None,
        });
        if let Some(oc) = field(body, "on_conflict_clause") {
            if !self.on_conflict(oc, &table, &scope_cols, location(rv)) {
                anchored.clear();
            }
            target.anchored = vec![anchored.clone(), anchored.clone()];
            for key in ["target_list", "where_clause"] {
                if let Some(v) = field(oc, key) {
                    self.walk(v, &target, &ctes);
                }
            }
        }
        target.anchored = vec![anchored.clone(), anchored];
        self.returning(body, &target, &ctes)
    }

    /// Whether the INSERT puts a bound value in the scope column (S2). If the table has several scope columns, at least one must be in
    /// the column list, and every one in the column list must be bound. Returns the bound scope columns inserted
    /// (empty on violation, or when it is not a scoped table).
    fn insert_values(
        &mut self,
        table: &str,
        scope_cols: &[String],
        cols: &[String],
        outs: Option<&Vec<OutCol>>,
        loc: Option<usize>,
    ) -> Vec<String> {
        if scope_cols.is_empty() {
            return Vec::new();
        }
        let columns = scope_cols.to_vec();
        if cols.is_empty() {
            let msg = Msg::InsertColumnListOmitted {
                table: table.to_string(),
                columns,
            };
            self.report(Rule::ScopeInsertUnbound, table, loc, msg);
            return Vec::new();
        }
        let present: Vec<usize> = (0..cols.len())
            .filter(|&i| scope_cols.contains(&cols[i]))
            .collect();
        if present.is_empty() {
            let msg = Msg::InsertColumnMissing {
                table: table.to_string(),
                columns,
            };
            self.report(Rule::ScopeInsertUnbound, table, loc, msg);
            return Vec::new();
        }
        let bad: Vec<String> = present
            .iter()
            .filter(|&&i| !outs.and_then(|o| o.get(i)).is_some_and(|o| o.anchored))
            .map(|&i| cols[i].clone())
            .collect();
        if bad.is_empty() {
            return present.iter().map(|&i| cols[i].clone()).collect();
        }
        let msg = Msg::InsertUnbound {
            table: table.to_string(),
            columns: bad,
        };
        self.report(Rule::ScopeInsertUnbound, table, loc, msg);
        Vec::new()
    }

    /// S3 and S4 for ON CONFLICT DO UPDATE. `true` if a conflict never updates rows of another scope.
    fn on_conflict(
        &mut self,
        oc: &Value,
        table: &str,
        scope_cols: &[String],
        loc: Option<usize>,
    ) -> bool {
        if scope_cols.is_empty() || int(oc, "action") != ast::ONCONFLICT_UPDATE {
            return true;
        }
        self.set_scope_col(list(oc, "target_list"), table, scope_cols, loc);
        let infer = field(oc, "infer");
        let conname = infer.map_or("", |i| text(i, "conname"));
        let elems: Vec<String> = infer
            .map_or(&[][..], |i| list(i, "index_elems"))
            .iter()
            .filter_map(|e| node_of(e, "IndexElem"))
            .map(|e| text(e, "name").to_lowercase())
            .collect();
        if elems.iter().any(|e| scope_cols.contains(e)) {
            return true;
        }
        let msg = if conname.is_empty() {
            Msg::ConflictTarget {
                table: table.to_string(),
                target: elems,
                columns: scope_cols.to_vec(),
            }
        } else {
            Msg::ConflictConstraint {
                table: table.to_string(),
                constraint: conname.to_string(),
                columns: scope_cols.to_vec(),
            }
        };
        self.report(Rule::ScopeConflictTarget, table, loc, msg);
        false
    }

    fn set_scope_col(
        &mut self,
        targets: &[Value],
        table: &str,
        scope_cols: &[String],
        loc: Option<usize>,
    ) {
        for t in targets {
            let Some(r) = node_of(t, "ResTarget") else {
                continue;
            };
            let c = text(r, "name").to_lowercase();
            if scope_cols.contains(&c) {
                let msg = Msg::ScopeColumnWrite {
                    table: table.to_string(),
                    column: c,
                };
                self.report(Rule::ScopeColumnWrite, table, loc, msg);
            }
        }
    }

    fn update(&mut self, body: &Value, parent: Option<&Level<'_>>, ctes: &[Cte]) -> OutCols {
        let ctes = self.with_clause(body, parent, ctes);
        let rv = field(body, "relation")?;
        let (level, built) = self.build_level(
            list(body, "from_clause"),
            Some(rv),
            field(body, "where_clause"),
            parent,
            &ctes,
        );
        self.walk_deferred(&built, &level, &ctes);
        let table = relname(rv);
        let scope_cols: Vec<String> = self
            .ctx
            .scope_cols(&table)
            .into_iter()
            .map(str::to_string)
            .collect();
        self.set_scope_col(list(body, "target_list"), &table, &scope_cols, location(rv));
        for key in ["target_list", "where_clause"] {
            if let Some(v) = field(body, key) {
                self.walk(v, &level, &ctes);
            }
        }
        self.returning(body, &level, &ctes)
    }

    fn delete(&mut self, body: &Value, parent: Option<&Level<'_>>, ctes: &[Cte]) -> OutCols {
        let ctes = self.with_clause(body, parent, ctes);
        let rv = field(body, "relation")?;
        let (level, built) = self.build_level(
            list(body, "using_clause"),
            Some(rv),
            field(body, "where_clause"),
            parent,
            &ctes,
        );
        self.walk_deferred(&built, &level, &ctes);
        if let Some(v) = field(body, "where_clause") {
            self.walk(v, &level, &ctes);
        }
        self.returning(body, &level, &ctes)
    }

    fn returning(&mut self, body: &Value, level: &Level<'_>, ctes: &[Cte]) -> OutCols {
        let ret = list(body, "returning_list");
        for r in ret {
            self.walk(r, level, ctes);
        }
        if ret.is_empty() {
            None
        } else {
            self.outputs(ret, level)
        }
    }

    fn truncate(&mut self, body: &Value) {
        for r in list(body, "relations") {
            let Some(rv) = node_of(r, "RangeVar") else {
                continue;
            };
            self.visit(rv);
            let table = relname(rv);
            if !self.ctx.scope_cols(&table).is_empty() {
                let msg = Msg::Truncate {
                    table: table.clone(),
                };
                self.report(Rule::ScopeTruncate, &table, location(rv), msg);
            }
        }
    }

    /// Builds the level from FROM (and the UPDATE / DELETE target) and decides each scoped-table reference (S1).
    fn build_level<'v, 'p>(
        &mut self,
        from: &'v [Value],
        target: Option<&'v Value>,
        where_: Option<&'v Value>,
        parent: Option<&'p Level<'p>>,
        ctes: &[Cte],
    ) -> (Level<'p>, Built<'v>) {
        let mut level = Level::new(parent);
        let mut built = Built::default();
        if let Some(rv) = target {
            self.visit(rv);
            level.rels.push(base_rel(rv, &relname(rv)));
        }
        for item in from {
            self.add_from_item(item, &mut level, &mut built, parent, ctes);
        }
        let where_conj = conjuncts(where_);
        let mut anchored: Vec<Vec<String>> = vec![Vec::new(); level.rels.len()];
        for (i, slot) in anchored.iter_mut().enumerate() {
            let RelKind::Base { table } = &level.rels[i].kind else {
                continue;
            };
            let cols = self.ctx.scope_cols(table);
            if cols.is_empty() {
                continue;
            }
            let mut uf = UnionFind::default();
            let add = |uf: &mut UnionFind, conj: &Value| {
                for (a, b) in level.equalities(conj, &self.ctx) {
                    uf.union(&a, &b);
                }
            };
            for conj in &where_conj {
                add(&mut uf, conj);
            }
            for j in built.joins.iter().filter(|j| j.applies.contains(&i)) {
                for conj in conjuncts(j.quals) {
                    add(&mut uf, conj);
                }
                for u in &j.using {
                    let l = level.resolve_among(&j.left, u, &self.ctx);
                    let r = level.resolve_among(&j.right, u, &self.ctx);
                    if let (Some(a), Some(b)) = (l, r) {
                        uf.union(&a, &b);
                    }
                }
            }
            *slot = cols
                .iter()
                .filter(|c| uf.connected(&Key::Col(i, (**c).to_string()), &Key::Anchor))
                .map(|c| (*c).to_string())
                .collect();
        }
        level.anchored = anchored;
        // LATERAL is analyzed with the same level's (already decided) references as outer. Its output columns are not used for this level's decision
        // (they are known only after the decision, so conditions relying on them are not treated as conditions; fail-closed).
        for &(idx, rs) in &built.lateral {
            let cols = field(rs, "subquery").and_then(|q| self.statement(q, Some(&level), ctes));
            level.rels[idx].kind = RelKind::Derived {
                cols: rename_by_alias(cols, rs),
            };
        }
        for i in 0..level.rels.len() {
            if !level.anchored[i].is_empty() {
                continue;
            }
            let rel = &level.rels[i];
            let RelKind::Base { table } = &rel.kind else {
                continue;
            };
            let cols = self.ctx.scope_cols(table);
            if cols.is_empty() {
                continue;
            }
            let msg = Msg::MissingPredicate {
                table: table.clone(),
                alias: (rel.name != *table).then(|| rel.name.clone()),
                columns: cols.iter().map(|c| (*c).to_string()).collect(),
            };
            let (table, loc) = (table.clone(), rel.location);
            self.report(Rule::ScopeMissingPredicate, &table, loc, msg);
        }
        (level, built)
    }

    fn add_from_item<'v>(
        &mut self,
        item: &'v Value,
        level: &mut Level<'_>,
        built: &mut Built<'v>,
        parent: Option<&Level<'_>>,
        ctes: &[Cte],
    ) -> Vec<usize> {
        match node(item) {
            Some(("RangeVar", rv)) => {
                self.visit(rv);
                let table = relname(rv);
                let schema = text(rv, "schemaname");
                let rel = match ctes.iter().rev().find(|c| c.name == table) {
                    Some(cte) if schema.is_empty() => Rel {
                        name: alias_name(rv).unwrap_or(table),
                        kind: RelKind::Derived {
                            cols: rename_by_alias(cte.cols.clone(), rv),
                        },
                        location: location(rv),
                    },
                    _ if schema.is_empty() || schema == "public" => {
                        // A column alias on a base table (`AS p(a, b, tenant_id)`) changes the column mapping. p.tenant_id may refer to a different
                        // column, so a scoped table is not analyzed (fail-closed).
                        let renamed =
                            field(rv, "alias").is_some_and(|a| !list(a, "colnames").is_empty());
                        if renamed && !self.ctx.scope_cols(&table).is_empty() {
                            let msg = Msg::ColumnAlias {
                                table: table.clone(),
                            };
                            self.report(Rule::ScopeUnsupported, &table, location(rv), msg);
                        }
                        base_rel(rv, &table)
                    }
                    _ => Rel {
                        name: alias_name(rv).unwrap_or(table),
                        kind: RelKind::Derived { cols: None },
                        location: location(rv),
                    },
                };
                level.rels.push(rel);
                vec![level.rels.len() - 1]
            }
            Some(("RangeSubselect", rs))
                if rs.get("lateral").and_then(Value::as_bool) == Some(true) =>
            {
                level.rels.push(Rel {
                    name: alias_name(rs).unwrap_or_default(),
                    kind: RelKind::Derived { cols: None },
                    location: None,
                });
                built.lateral.push((level.rels.len() - 1, rs));
                vec![level.rels.len() - 1]
            }
            Some(("RangeSubselect", rs)) => {
                let cols = field(rs, "subquery").and_then(|q| self.statement(q, parent, ctes));
                level.rels.push(Rel {
                    name: alias_name(rs).unwrap_or_default(),
                    kind: RelKind::Derived {
                        cols: rename_by_alias(cols, rs),
                    },
                    location: None,
                });
                vec![level.rels.len() - 1]
            }
            Some(("JoinExpr", j)) => self.join(j, level, built, parent, ctes),
            Some(("RangeFunction", f)) => {
                built.deferred.push(item);
                let alias = field(f, "alias");
                let cols = alias
                    .map(|a| svals(list(a, "colnames")).unwrap_or_default())
                    .filter(|c| !c.is_empty())
                    .map(|c| {
                        c.into_iter()
                            .map(|n| OutCol {
                                name: n.to_lowercase(),
                                anchored: false,
                            })
                            .collect()
                    });
                level.rels.push(Rel {
                    name: alias_name(f).unwrap_or_default(),
                    kind: RelKind::Derived { cols },
                    location: None,
                });
                vec![level.rels.len() - 1]
            }
            _ => {
                built.deferred.push(item);
                Vec::new()
            }
        }
    }

    fn join<'v>(
        &mut self,
        j: &'v Value,
        level: &mut Level<'_>,
        built: &mut Built<'v>,
        parent: Option<&Level<'_>>,
        ctes: &[Cte],
    ) -> Vec<usize> {
        let l = field(j, "larg").map_or_else(Vec::new, |x| {
            self.add_from_item(x, level, built, parent, ctes)
        });
        let r = field(j, "rarg").map_or_else(Vec::new, |x| {
            self.add_from_item(x, level, built, parent, ctes)
        });
        let both: Vec<usize> = l.iter().chain(&r).copied().collect();
        let jt = int(j, "jointype");
        let applies = match jt {
            ast::JOIN_INNER => both.clone(),
            ast::JOIN_LEFT => r.clone(),
            ast::JOIN_RIGHT => l.clone(),
            _ => Vec::new(),
        };
        if j.get("is_natural")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            for &i in &both {
                if let RelKind::Base { table } = &level.rels[i].kind {
                    if !self.ctx.scope_cols(table).is_empty() {
                        let (table, loc) = (table.clone(), level.rels[i].location);
                        let msg = Msg::NaturalJoin {
                            table: table.clone(),
                        };
                        self.report(Rule::ScopeUnsupported, &table, loc, msg);
                    }
                }
            }
        }
        let using: Vec<String> = svals(list(j, "using_clause"))
            .unwrap_or_default()
            .into_iter()
            .map(str::to_lowercase)
            .collect();
        if jt == ast::JOIN_INNER {
            level.using_cols.extend(using.iter().cloned());
        }
        level.has_using |= !using.is_empty();
        let quals = field(j, "quals");
        if let Some(q) = quals {
            built.deferred.push(q);
        }
        built.joins.push(JoinScope {
            quals,
            using,
            left: l,
            right: r,
            applies,
        });
        both
    }

    fn walk_deferred(&mut self, built: &Built<'_>, level: &Level<'_>, ctes: &[Cte]) {
        for d in &built.deferred {
            self.walk(d, level, ctes);
        }
    }

    /// Finds subqueries (`SubLink`) in an expression and analyzes them with `level` as the outer level.
    fn walk(&mut self, v: &Value, level: &Level<'_>, ctes: &[Cte]) {
        match v {
            Value::Object(m) => {
                for (k, child) in m {
                    match k.as_str() {
                        "SubLink" => {
                            if let Some(q) = field(child, "subselect") {
                                self.statement(q, Some(level), ctes);
                            }
                            if let Some(t) = field(child, "testexpr") {
                                self.walk(t, level, ctes);
                            }
                        }
                        "SelectStmt" | "InsertStmt" | "UpdateStmt" | "DeleteStmt" => {
                            self.statement_kind(k, child, Some(level), ctes);
                        }
                        _ => self.walk(child, level, ctes),
                    }
                }
            }
            Value::Array(a) => {
                for c in a {
                    self.walk(c, level, ctes);
                }
            }
            _ => {}
        }
    }

    /// Output columns of a SELECT (`*` is expanded as far as is known).
    fn outputs(&self, targets: &[Value], level: &Level<'_>) -> OutCols {
        let mut out = Vec::new();
        for t in targets {
            let rt = node_of(t, "ResTarget")?;
            let val = field(rt, "val");
            if let Some(star) = val.and_then(star_of) {
                let idxs: Vec<usize> = match star {
                    // USING's merged columns come first in `*`, so ordering by table column order would misplace them.
                    Star::All if level.has_using => return None,
                    Star::All => (0..level.rels.len()).collect(),
                    Star::Of(q) => (0..level.rels.len())
                        .filter(|&i| level.rels[i].name == q)
                        .collect(),
                };
                for i in idxs {
                    out.extend(self.expand(level, i)?);
                }
                continue;
            }
            let name = match text(rt, "name") {
                "" => val.map_or_else(|| "?column?".to_string(), default_name),
                n => n.to_lowercase(),
            };
            let anchored = val
                .and_then(|v| level.term(v, &self.ctx))
                .is_some_and(|k| level.key_anchored(&k, &self.ctx));
            out.push(OutCol { name, anchored });
        }
        Some(out)
    }

    fn expand(&self, level: &Level<'_>, i: usize) -> Option<Vec<OutCol>> {
        match &level.rels[i].kind {
            RelKind::Base { table } => Some(
                self.ctx
                    .schema
                    .columns(table)?
                    .iter()
                    .map(|c| OutCol {
                        name: c.clone(),
                        anchored: level.col_anchored(i, c, &self.ctx),
                    })
                    .collect(),
            ),
            RelKind::Derived { cols } => cols.clone(),
        }
    }

    /// Output columns of `VALUES (...), (...)`. Bound if every row has a parameter.
    fn values_outputs(&self, rows: &[Value], level: &Level<'_>) -> OutCols {
        let rows: Vec<&[Value]> = rows
            .iter()
            .map(|r| node_of(r, "List").map(|l| list(l, "items")))
            .collect::<Option<_>>()?;
        let width = rows.first()?.len();
        Some(
            (0..width)
                .map(|k| OutCol {
                    name: format!("column{}", k + 1),
                    anchored: rows.iter().all(|r| {
                        r.get(k)
                            .and_then(|v| level.term(v, &self.ctx))
                            .is_some_and(|key| level.key_anchored(&key, &self.ctx))
                    }),
                })
                .collect(),
        )
    }
}

fn base_rel(rv: &Value, table: &str) -> Rel {
    Rel {
        name: alias_name(rv).unwrap_or_else(|| table.to_string()),
        kind: RelKind::Base {
            table: table.to_string(),
        },
        location: location(rv),
    }
}

fn alias_name(v: &Value) -> Option<String> {
    let a = field(v, "alias")?;
    let n = text(a, "aliasname");
    (!n.is_empty()).then(|| n.to_lowercase())
}

/// Renames output columns with the column names in `AS x(a, b)`.
fn rename_by_alias(cols: OutCols, v: &Value) -> OutCols {
    let names: Vec<String> = field(v, "alias")
        .and_then(|a| svals(list(a, "colnames")))
        .unwrap_or_default()
        .into_iter()
        .map(str::to_lowercase)
        .collect();
    rename(cols, &names)
}

fn rename(cols: OutCols, names: &[String]) -> OutCols {
    let mut cols = cols?;
    for (c, n) in cols.iter_mut().zip(names) {
        c.name.clone_from(n);
    }
    Some(cols)
}

/// Output columns of a set operation. Names come from the left; bound only when bound on both sides.
fn combine(l: OutCols, r: OutCols) -> OutCols {
    let (l, r) = (l?, r?);
    if l.len() != r.len() {
        return None;
    }
    Some(
        l.into_iter()
            .zip(r)
            .map(|(a, b)| OutCol {
                name: a.name,
                anchored: a.anchored && b.anchored,
            })
            .collect(),
    )
}

/// `*` and `x.*` in a target list.
enum Star {
    All,
    Of(String),
}

/// The expression, if it is `*` or `x.*`.
fn star_of(val: &Value) -> Option<Star> {
    let cr = node_of(val, "ColumnRef")?;
    let fields = list(cr, "fields");
    let (last, quals) = fields.split_last()?;
    if !matches!(node(last), Some(("AStar", _))) {
        return None;
    }
    let quals = svals(quals)?;
    Some(match quals.last() {
        None => Star::All,
        Some(q) => Star::Of(q.to_lowercase()),
    })
}

fn default_name(val: &Value) -> String {
    match node(val) {
        Some(("ColumnRef", cr)) => svals(list(cr, "fields"))
            .and_then(|f| f.last().map(|s| s.to_lowercase()))
            .unwrap_or_else(|| "?column?".into()),
        Some(("FuncCall", f)) => svals(list(f, "funcname"))
            .and_then(|f| f.last().map(|s| s.to_lowercase()))
            .unwrap_or_else(|| "?column?".into()),
        Some(("TypeCast", c)) => field(c, "arg").map_or_else(|| "?column?".into(), default_name),
        _ => "?column?".into(),
    }
}
