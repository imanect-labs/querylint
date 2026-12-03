//! Rules that do not depend on scopes: the safety pack (`safety/*`) and the correctness pack
//! (`correctness/*`). They run once per SQL string, over the whole syntax tree.

use serde_json::Value;

use super::level::conjuncts;
use super::Finding;
use crate::ast::{self, field, int, list, location, node, node_of, sval, svals, text};
use crate::message::Msg;
use crate::rules::Rule;
use crate::schema::{relname, Schema};

/// Runs the safety and correctness rules on a parsed tree.
pub(super) fn check_general(tree: &Value, schema: &Schema) -> Vec<Finding> {
    let mut g = General {
        schema,
        out: Vec::new(),
    };
    for raw in list(tree, "stmts") {
        let Some(stmt) = field(raw, "stmt") else {
            continue;
        };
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
            "BoolExpr" if int(body, "boolop") == ast::BOOL_NOT => self.not_in_subquery(body),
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
        if let Some((table, col)) = &column {
            let known = table
                .as_deref()
                .and_then(|t| self.schema.is_not_null(t, col));
            if known == Some(true) || filters_not_null(sub, col) {
                return;
            }
        }
        let msg = Msg::NotInSubquery {
            column: column.map(|(_, c)| c),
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

fn is_null_const(v: &Value) -> bool {
    node_of(v, "AConst").is_some_and(|c| c.get("isnull").and_then(Value::as_bool) == Some(true))
}

fn is_int_const(v: &Value, n: i64) -> bool {
    node_of(v, "AConst")
        .and_then(|c| field(c, "val"))
        .and_then(|val| val.get("Ival"))
        .is_some_and(|i| int(i, "ival") == n)
}

/// The single column a subquery selects: (its table if resolvable, column name).
fn selected_column(sub: &Value) -> Option<(Option<String>, String)> {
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
    let table = match (&qual, tables.as_slice()) {
        (Some(q), ts) => ts.iter().find(|(a, _)| a == q).map(|(_, t)| t.clone()),
        (None, [(_, t)]) if list(sub, "from_clause").len() == 1 => Some(t.clone()),
        _ => None,
    };
    Some((table, col))
}

/// Whether the subquery's WHERE has `col IS NOT NULL` as a top-level AND term.
fn filters_not_null(sub: &Value, col: &str) -> bool {
    conjuncts(field(sub, "where_clause")).iter().any(|c| {
        node_of(c, "NullTest").is_some_and(|t| {
            int(t, "nulltesttype") == ast::NULLTEST_IS_NOT_NULL
                && field(t, "arg")
                    .and_then(|a| node_of(a, "ColumnRef"))
                    .and_then(|r| list(r, "fields").last())
                    .and_then(sval)
                    .is_some_and(|f| f.eq_ignore_ascii_case(col))
        })
    })
}
