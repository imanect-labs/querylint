//! Facts about a statement that rules on the Rust side combine with facts about the call
//! (`correctness/bind-count`, `fetch/count-for-existence`, `injection/like-wildcard`,
//! `boundary/executor`, `ops/lock-order`).

use std::collections::HashSet;

use serde_json::Value;

use super::general::collect_cte_names;
use super::parse;
use super::query::op_name;
use super::shape::{from_rangevars, set_arms};
use crate::ast::{self, field, int, list, node_of, svals};
use crate::schema::relname;

const AEXPR_LIKE: i64 = 8;
const AEXPR_ILIKE: i64 = 9;
const LCS_FORNOKEYUPDATE: i64 = 4;
const LCS_FORUPDATE: i64 = 5;

/// What the runner needs to know about one SQL text.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SqlFacts {
    /// The highest `$n` (0 without parameters).
    pub max_param: usize,
    /// A single `SELECT count(...) FROM ...` without GROUP BY.
    pub count_only: bool,
    /// Tables whose rows the statement locks (UPDATE / DELETE targets, `FOR UPDATE` tables).
    pub locks: Vec<String>,
    /// A `LIKE $n` whose pattern is a bare parameter (no ESCAPE).
    pub like_param: bool,
    /// Tables referenced (CTE names excluded).
    pub tables: Vec<String>,
}

/// Facts about the SQL, or `None` if it does not parse.
pub fn sql_facts(sql: &str) -> Option<SqlFacts> {
    let tree = parse(sql).ok()?;
    let mut f = SqlFacts::default();
    let mut cte = HashSet::new();
    walk(&tree, &mut |kind, body| match kind {
        "ParamRef" => {
            let n = usize::try_from(int(body, "number")).unwrap_or(0);
            f.max_param = f.max_param.max(n);
        }
        "AExpr" => {
            let like = matches!(int(body, "kind"), AEXPR_LIKE | AEXPR_ILIKE)
                || (int(body, "kind") == ast::AEXPR_OP && matches!(op_name(body), "~~" | "~~*"));
            if like
                && !op_name(body).starts_with('!')
                && field(body, "rexpr").is_some_and(|r| node_of(r, "ParamRef").is_some())
            {
                f.like_param = true;
            }
        }
        _ => {}
    });
    let stmts: Vec<&Value> = list(&tree, "stmts")
        .iter()
        .filter_map(|r| field(r, "stmt"))
        .collect();
    for stmt in &stmts {
        collect_cte_names(stmt, &mut cte);
    }
    for stmt in &stmts {
        // Every RangeVar, also the plain `relation` field of INSERT / UPDATE / DELETE.
        let mut rvs = Vec::new();
        super::collect_rangevars(stmt, &mut rvs);
        for rv in rvs {
            let t = relname(rv);
            if !cte.contains(&t) && !f.tables.contains(&t) {
                f.tables.push(t);
            }
        }
        locks(stmt, &cte, &mut f.locks);
    }
    if let [stmt] = stmts.as_slice() {
        if let Some(s) = node_of(stmt, "SelectStmt") {
            let targets = list(s, "target_list");
            f.count_only = set_arms(s).len() == 1
                && list(s, "group_clause").is_empty()
                && targets.len() == 1
                && targets[0]
                    .get("node")
                    .and_then(|n| n.get("ResTarget"))
                    .and_then(|r| field(r, "val"))
                    .and_then(|v| node_of(v, "FuncCall"))
                    .is_some_and(|fc| {
                        svals(list(fc, "funcname"))
                            .and_then(|n| n.last().map(|s| s.eq_ignore_ascii_case("count")))
                            == Some(true)
                            && field(fc, "over").is_none()
                    });
        }
    }
    Some(f)
}

/// Tables locked by the statement and its nested statements, in the order the locks are taken:
/// a nested statement (`WHERE id IN (SELECT ... FOR UPDATE)`) runs before the one around it.
fn locks(v: &Value, cte: &HashSet<String>, out: &mut Vec<String>) {
    let mut add = |t: String| {
        if !cte.contains(&t) && !out.contains(&t) {
            out.push(t);
        }
    };
    walk_post(v, &mut |kind, body| match kind {
        "UpdateStmt" | "DeleteStmt" => {
            if let Some(rv) = field(body, "relation") {
                add(relname(rv));
            }
        }
        "SelectStmt" => {
            for c in list(body, "locking_clause") {
                let Some(l) = node_of(c, "LockingClause") else {
                    continue;
                };
                if !matches!(int(l, "strength"), LCS_FORUPDATE | LCS_FORNOKEYUPDATE) {
                    continue;
                }
                let mut rvs = Vec::new();
                from_rangevars(list(body, "from_clause"), &mut rvs);
                let named: Vec<String> = list(l, "locked_rels")
                    .iter()
                    .filter_map(|r| node_of(r, "RangeVar"))
                    .map(|r| {
                        crate::ast::field(r, "relname")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_lowercase()
                    })
                    .collect();
                for rv in rvs {
                    let alias = field(rv, "alias")
                        .map(|a| crate::ast::text(a, "aliasname").to_lowercase())
                        .filter(|a| !a.is_empty())
                        .unwrap_or_else(|| relname(rv));
                    if named.is_empty() || named.contains(&alias) {
                        add(relname(rv));
                    }
                }
            }
        }
        _ => {}
    });
}

/// Calls `f(kind, body)` for every node.
fn walk(v: &Value, f: &mut impl FnMut(&str, &Value)) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                if k.chars().next().is_some_and(char::is_uppercase) {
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

/// Like [`walk`], but calls `f` on a node after its children.
fn walk_post(v: &Value, f: &mut impl FnMut(&str, &Value)) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                walk_post(child, f);
                if k.chars().next().is_some_and(char::is_uppercase) {
                    f(k, child);
                }
            }
        }
        Value::Array(items) => {
            for child in items {
                walk_post(child, f);
            }
        }
        _ => {}
    }
}
