//! Rules that do not depend on scopes: the safety pack (`safety/*`) and the correctness pack
//! (`correctness/*`). They run once per SQL string, over the whole syntax tree.

use std::collections::HashSet;

use serde_json::Value;

use super::level::conjuncts;
use super::Finding;
use crate::ast::{self, field, int, list, location, node, node_of, svals, text};
use crate::message::Msg;
use crate::rules::Rule;
use crate::schema::{relname, Schema};

/// Runs the safety and correctness rules on a parsed tree.
pub(super) fn check_general(tree: &Value, schema: &Schema) -> Vec<Finding> {
    let mut g = General {
        schema,
        cte_names: HashSet::new(),
        out: Vec::new(),
    };
    for raw in list(tree, "stmts") {
        let Some(stmt) = field(raw, "stmt") else {
            continue;
        };
        g.cte_names.clear();
        collect_cte_names(stmt, &mut g.cte_names);
        // Only the statement's own result order matters to the application; LIMIT inside a
        // subquery (an existence check, a capped count) is usually intentional.
        if let Some(("SelectStmt", body)) = node(stmt) {
            g.top_level_select(body);
        }
        g.walk(stmt);
    }
    g.out
}

struct General<'a> {
    schema: &'a Schema,
    /// CTE names of the current statement: a CTE named like a table shadows it, so the table's
    /// schema says nothing about it.
    cte_names: HashSet<String>,
    out: Vec<Finding>,
}

impl General<'_> {
    fn report(&mut self, rule: Rule, table: &str, location: Option<usize>, msg: Msg) {
        self.out.push(Finding {
            rule,
            scope: String::new(),
            table: table.to_string(),
            location,
            msg,
        });
    }

    /// Visits every node of the tree.
    fn walk(&mut self, v: &Value) {
        match v {
            Value::Object(m) => {
                for (kind, child) in m {
                    self.visit(kind, child);
                    self.walk(child);
                }
            }
            Value::Array(items) => {
                for child in items {
                    self.walk(child);
                }
            }
            _ => {}
        }
    }

    fn visit(&mut self, kind: &str, body: &Value) {
        match kind {
            "DeleteStmt" | "UpdateStmt" if field(body, "where_clause").is_none() => {
                let Some(rv) = field(body, "relation") else {
                    return;
                };
                let table = relname(rv);
                let (rule, msg) = if kind == "DeleteStmt" {
                    let msg = Msg::DeleteWithoutWhere {
                        table: table.clone(),
                    };
                    (Rule::SafetyDeleteWithoutWhere, msg)
                } else {
                    let msg = Msg::UpdateWithoutWhere {
                        table: table.clone(),
                    };
                    (Rule::SafetyUpdateWithoutWhere, msg)
                };
                self.report(rule, &table, location(rv), msg);
            }
            "TruncateStmt" => {
                let rvs: Vec<&Value> = list(body, "relations")
                    .iter()
                    .filter_map(|r| node_of(r, "RangeVar"))
                    .collect();
                let tables: Vec<String> = rvs.iter().map(|rv| relname(rv)).collect();
                let first = tables.first().cloned().unwrap_or_default();
                let loc = rvs.first().and_then(|rv| location(rv));
                self.report(
                    Rule::SafetyTruncate,
                    &first,
                    loc,
                    Msg::TruncateAny { tables },
                );
            }
            "DropdbStmt"
            | "DropTableSpaceStmt"
            | "DropSubscriptionStmt"
            | "DropRoleStmt"
            | "DropOwnedStmt"
            | "DropUserMappingStmt" => {
                let names = drop_names(body);
                let first = names.first().cloned().unwrap_or_default();
                self.report(Rule::SafetyDrop, &first, None, Msg::Drop { names });
            }
            "DropStmt" => {
                let names: Vec<String> = list(body, "objects")
                    .iter()
                    .map(|o| {
                        node_of(o, "List")
                            .and_then(|l| svals(list(l, "items")))
                            .map_or_else(|| "?".to_string(), |parts| parts.join("."))
                    })
                    .collect();
                let first = names.first().cloned().unwrap_or_default();
                self.report(Rule::SafetyDrop, &first, None, Msg::Drop { names });
            }
            "AExpr" => self.null_comparison(body),
            "BoolExpr" if int(body, "boolop") == ast::BOOL_NOT => {
                self.not_in_subquery(body);
                self.negated_in_list(body);
            }
            _ => {}
        }
    }

    /// `x = NULL`, `x <> NULL`, `x NOT IN (..., NULL)`.
    fn null_comparison(&mut self, e: &Value) {
        let Some(name) = svals(list(e, "name")) else {
            return;
        };
        let op = name.last().copied().unwrap_or("");
        let (Some(l), Some(r)) = (field(e, "lexpr"), field(e, "rexpr")) else {
            return;
        };
        let hit = match int(e, "kind") {
            ast::AEXPR_OP if matches!(op, "=" | "<>" | "!=") => {
                is_null_const(l) || is_null_const(r)
            }
            // `NOT IN (list)` is `<> ALL (list)`; one NULL in the list makes it never true.
            AEXPR_IN if op == "<>" => {
                node_of(r, "List").is_some_and(|l| list(l, "items").iter().any(is_null_const))
            }
            _ => false,
        };
        if hit {
            let shown = if int(e, "kind") == AEXPR_IN {
                "NOT IN (..., NULL)".to_string()
            } else {
                op.to_string()
            };
            let msg = Msg::NullComparison { op: shown };
            self.report(Rule::CorrectnessNullComparison, "", location(e), msg);
        }
    }

    /// `NOT (x IN (..., NULL))`: the same trap as `x NOT IN (..., NULL)`, written differently.
    fn negated_in_list(&mut self, b: &Value) {
        let [arg] = list(b, "args") else {
            return;
        };
        let Some(e) = node_of(arg, "AExpr") else {
            return;
        };
        let is_in = int(e, "kind") == AEXPR_IN
            && svals(list(e, "name")).is_some_and(|n| n.last() == Some(&"="));
        let has_null = field(e, "rexpr")
            .and_then(|r| node_of(r, "List"))
            .is_some_and(|l| list(l, "items").iter().any(is_null_const));
        if is_in && has_null {
            let msg = Msg::NullComparison {
                op: "NOT (... IN (..., NULL))".into(),
            };
            self.report(Rule::CorrectnessNullComparison, "", location(e), msg);
        }
    }

    /// `x NOT IN (SELECT col ...)` unless `col` is known to be NOT NULL (from the schema, or an
    /// `col IS NOT NULL` condition in the subquery).
    fn not_in_subquery(&mut self, b: &Value) {
        let [arg] = list(b, "args") else {
            return;
        };
        let Some(link) = node_of(arg, "SubLink") else {
            return;
        };
        let oper = svals(list(link, "oper_name")).unwrap_or_default();
        if int(link, "sub_link_type") != ast::SUBLINK_ANY || !(oper.is_empty() || oper == ["="]) {
            return;
        }
        let Some(sub) = field(link, "subselect").and_then(|s| node_of(s, "SelectStmt")) else {
            return;
        };
        let column = selected_column(sub);
        if let Some(sel) = &column {
            let known = sel
                .table
                .as_deref()
                .filter(|t| !self.cte_names.contains(*t))
                .and_then(|t| self.schema.is_not_null(t, &sel.col));
            if known == Some(true) || filters_not_null(sub, sel) {
                return;
            }
        }
        let msg = Msg::NotInSubquery {
            column: column.map(|s| s.col),
        };
        self.report(Rule::CorrectnessNotInSubquery, "", location(link), msg);
    }

    /// A top-level SELECT with LIMIT / OFFSET but no ORDER BY. `LIMIT 1` alone ("any one row")
    /// and row-locking queries (`FOR UPDATE SKIP LOCKED` work queues) are not reported.
    fn top_level_select(&mut self, s: &Value) {
        let limit = field(s, "limit_count");
        let offset = field(s, "limit_offset");
        let limited = offset.is_some() || limit.is_some_and(|l| !is_int_const(l, 1));
        if limited && list(s, "sort_clause").is_empty() && list(s, "locking_clause").is_empty() {
            let loc = limit
                .or(offset)
                .and_then(|v| node(v).and_then(|(_, b)| location(b)));
            self.report(
                Rule::CorrectnessLimitWithoutOrder,
                "",
                loc,
                Msg::LimitWithoutOrder,
            );
        }
    }
}

/// `AEXPR_IN` (`IN` / `NOT IN` with a list).
const AEXPR_IN: i64 = 7;

/// `NULL`, also through casts (`NULL::int`, `CAST(NULL AS int)`).
fn is_null_const(v: &Value) -> bool {
    if let Some(cast) = node_of(v, "TypeCast") {
        return field(cast, "arg").is_some_and(is_null_const);
    }
    node_of(v, "AConst").is_some_and(|c| c.get("isnull").and_then(Value::as_bool) == Some(true))
}

fn is_int_const(v: &Value, n: i64) -> bool {
    node_of(v, "AConst")
        .and_then(|c| field(c, "val"))
        .and_then(|val| val.get("Ival"))
        .is_some_and(|i| int(i, "ival") == n)
}

/// The single column a subquery selects.
struct Selected {
    /// The qualifier as written (`a` in `a.x`).
    qual: Option<String>,
    col: String,
    /// The table, when it can be resolved.
    table: Option<String>,
    /// The alias of the only FROM item, when there is exactly one plain table.
    only_alias: Option<String>,
}

fn selected_column(sub: &Value) -> Option<Selected> {
    let [target] = list(sub, "target_list") else {
        return None;
    };
    let val = node_of(target, "ResTarget").and_then(|r| field(r, "val"))?;
    let fields = svals(list(node_of(val, "ColumnRef")?, "fields"))?;
    let (qual, col) = match fields.as_slice() {
        [col] => (None, (*col).to_lowercase()),
        [.., q, col] => (Some((*q).to_lowercase()), (*col).to_lowercase()),
        [] => return None,
    };
    // Only plain table references in FROM; anything else leaves the table unknown.
    let tables: Vec<(String, String)> = list(sub, "from_clause")
        .iter()
        .filter_map(|f| node_of(f, "RangeVar"))
        .map(|rv| {
            let table = relname(rv);
            let alias = field(rv, "alias")
                .map(|a| text(a, "aliasname").to_lowercase())
                .filter(|a| !a.is_empty())
                .unwrap_or_else(|| table.clone());
            (alias, table)
        })
        .collect();
    let single = list(sub, "from_clause").len() == 1;
    let table = match (&qual, tables.as_slice()) {
        (Some(q), ts) => ts.iter().find(|(a, _)| a == q).map(|(_, t)| t.clone()),
        (None, [(_, t)]) if single => Some(t.clone()),
        _ => None,
    };
    let only_alias = match tables.as_slice() {
        [(a, _)] if single => Some(a.clone()),
        _ => None,
    };
    Some(Selected {
        qual,
        col,
        table,
        only_alias,
    })
}

/// Whether the subquery's WHERE has `<the selected column> IS NOT NULL` as a top-level AND term.
/// The qualifiers must agree: `b.x IS NOT NULL` says nothing about `a.x`. A bare and a qualified
/// name only match when the FROM clause is a single table with that alias.
fn filters_not_null(sub: &Value, sel: &Selected) -> bool {
    conjuncts(field(sub, "where_clause")).iter().any(|c| {
        let Some(t) = node_of(c, "NullTest") else {
            return false;
        };
        if int(t, "nulltesttype") != ast::NULLTEST_IS_NOT_NULL {
            return false;
        }
        let Some(fields) = field(t, "arg")
            .and_then(|a| node_of(a, "ColumnRef"))
            .and_then(|r| svals(list(r, "fields")))
        else {
            return false;
        };
        let fields: Vec<String> = fields.iter().map(|f| f.to_lowercase()).collect();
        let (qual, col) = match fields.as_slice() {
            [col] => (None, col.as_str()),
            [.., q, col] => (Some(q.as_str()), col.as_str()),
            [] => return false,
        };
        if col != sel.col {
            return false;
        }
        match (qual, sel.qual.as_deref()) {
            (a, b) if a == b => true,
            (Some(q), None) | (None, Some(q)) => sel.only_alias.as_deref() == Some(q),
            _ => false,
        }
    })
}

/// The names a non-table DROP statement removes (database, role, tablespace, ...).
fn drop_names(body: &Value) -> Vec<String> {
    let mut names: Vec<String> = ["dbname", "tablespacename", "subname", "servername"]
        .iter()
        .map(|k| text(body, k))
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .collect();
    let roles = list(body, "roles")
        .iter()
        .filter_map(|r| node_of(r, "RoleSpec"))
        .chain(field(body, "user"));
    names.extend(
        roles
            .map(|r| text(r, "rolename"))
            .filter(|n| !n.is_empty())
            .map(str::to_string),
    );
    names
}

/// Collects every CTE name in the statement.
pub(super) fn collect_cte_names(v: &Value, out: &mut HashSet<String>) {
    match v {
        Value::Object(m) => {
            if let Some(cte) = m.get("CommonTableExpr") {
                out.insert(text(cte, "ctename").to_lowercase());
            }
            for child in m.values() {
                collect_cte_names(child, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_cte_names(child, out);
            }
        }
        _ => {}
    }
}
