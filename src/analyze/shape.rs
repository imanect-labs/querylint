//! Rules about the shape of a query, decided from the SQL alone (plus the schema):
//!
//! | Rule | Description |
//! |---|---|
//! | `fetch/select-star` | `SELECT *` / `t.*` over a table in the result of the statement, or `RETURNING *` |
//! | `fetch/unbounded` | A configured large table read by the statement with neither WHERE nor LIMIT |
//! | `fetch/count-for-existence` | `SELECT count(*) > 0` (and the like): `EXISTS` stops at the first row |
//! | `injection/like-wildcard` | `LIKE '%' \|\| $1 \|\| '%'`: `%` / `_` in the value are not escaped |
//! | `correctness/cartesian-join` | Comma-separated FROM tables with no condition linking them |
//! | `correctness/between-timestamp` | `BETWEEN` on a timestamp column |
//! | `correctness/distinct-hides-join` | `SELECT DISTINCT` over a join |
//! | `correctness/order-by-random` | `ORDER BY random()` |
//! | `performance/deep-offset` | `OFFSET $1` or `OFFSET` above 1000 |
//! | `performance/or-across-columns` | `a = $1 OR b = $2` over columns of one table that are not all indexed |
//! | `ops/for-update-queue` | `FOR UPDATE ... LIMIT` without `SKIP LOCKED` / `NOWAIT` |

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::Value;

use super::general::collect_cte_names;
use super::query::{and_terms, finding, levels, op_name, walk_expr, Level};
use super::{Context, Finding};
use crate::ast::{self, field, int, list, location, node, node_of, sval, svals, text};
use crate::message::Msg;
use crate::rules::Rule;
use crate::schema::{relname, IndexKey};

const AEXPR_LIKE: i64 = 8;
const AEXPR_ILIKE: i64 = 9;
const AEXPR_BETWEEN: i64 = 11;
const AEXPR_BETWEEN_SYM: i64 = 13;
const BOOL_OR: i64 = 2;
const AEXPR_OP_ANY: i64 = 2;
const AEXPR_IN: i64 = 7;
const LCS_FORNOKEYUPDATE: i64 = 4;
const LCS_FORUPDATE: i64 = 5;
const LOCK_WAIT_BLOCK: i64 = 1;
/// OFFSET literals above this are reported.
const DEEP_OFFSET: i64 = 1000;

pub(super) fn check_shape(tree: &Value, cx: &Context<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    for raw in list(tree, "stmts") {
        let Some(stmt) = field(raw, "stmt") else {
            continue;
        };
        let mut cte = HashSet::new();
        collect_cte_names(stmt, &mut cte);
        top_level(stmt, &cte, cx, &mut out);
        levels(stmt, &mut |kind, body| {
            let level = Level::new(cx.schema, &cte, kind, body);
            if kind == "SelectStmt" {
                select_level(body, &cte, &level, &mut out);
            }
            for q in &level.quals {
                walk_expr(q, &mut |k, e| {
                    if k == "AExpr" {
                        like_wildcard(e, &mut out);
                        between_timestamp(e, &level, &mut out);
                    }
                });
            }
            // Only an OR that is the access path: a top-level AND term, with no other term
            // filtering the same table on an indexed column (that index narrows the rows first
            // and the OR is a cheap residual filter).
            let mut terms = Vec::new();
            for q in &level.quals {
                and_terms(q, &mut terms);
            }
            for t in &terms {
                if let Some(b) = node_of(t, "BoolExpr").filter(|b| int(b, "boolop") == BOOL_OR) {
                    or_across_columns(b, &terms, &level, &mut out);
                }
            }
        });
    }
    out
}

/// Rules about what the statement returns: its own select list and RETURNING.
fn top_level(stmt: &Value, cte: &HashSet<String>, cx: &Context<'_>, out: &mut Vec<Finding>) {
    match node(stmt) {
        Some(("SelectStmt", s)) => {
            let mut seen = HashSet::new();
            output(s, &BTreeMap::new(), true, false, cte, cx, &mut seen, out);
        }
        Some(("InsertStmt" | "UpdateStmt" | "DeleteStmt", s)) => {
            for t in list(s, "returning_list") {
                let colref = node_of(t, "ResTarget")
                    .and_then(|r| field(r, "val"))
                    .and_then(|v| node_of(v, "ColumnRef"));
                if colref.is_some_and(is_star) {
                    out.push(finding(
                        Rule::FetchSelectStar,
                        String::new(),
                        colref.and_then(location),
                        Msg::SelectStar { returning: true },
                    ));
                }
            }
        }
        _ => {}
    }
}

/// A SELECT whose rows reach the result: its stars (when the outer query passes every column
/// through, `star_through`) and whether it reads a large table with no WHERE / LIMIT here or in
/// the queries around it (`bounded`). Follows CTE references and subqueries in FROM.
#[allow(clippy::too_many_arguments)]
fn output<'v>(
    select: &'v Value,
    outer_ctes: &BTreeMap<String, &'v Value>,
    star_through: bool,
    bounded: bool,
    cte: &HashSet<String>,
    cx: &Context<'_>,
    seen: &mut HashSet<String>,
    out: &mut Vec<Finding>,
) {
    let mut ctes = outer_ctes.clone();
    if let Some(w) = field(select, "with_clause") {
        for c in list(w, "ctes") {
            if let Some(c) = node_of(c, "CommonTableExpr") {
                if let Some(q) = field(c, "ctequery").and_then(|q| node_of(q, "SelectStmt")) {
                    ctes.insert(text(c, "ctename").to_lowercase(), q);
                }
            }
        }
    }
    let bounded = bounded || limited(select);
    for arm in set_arms(select) {
        let arm_bounded = bounded || field(arm, "where_clause").is_some() || limited(arm);
        let stars: Vec<(Option<String>, Option<usize>)> = list(arm, "target_list")
            .iter()
            .filter_map(star_of)
            .collect();
        if star_through && has_table(arm, cte) {
            for t in list(arm, "target_list") {
                if let Some(loc) = star(t, arm, cte) {
                    out.push(finding(
                        Rule::FetchSelectStar,
                        String::new(),
                        Some(loc),
                        Msg::SelectStar { returning: false },
                    ));
                }
            }
        }
        if !arm_bounded {
            unbounded(arm, cx, out);
        }
        let inner_bounded = arm_bounded || aggregate_only(arm);
        for item in list(arm, "from_clause") {
            let (name, inner) = match node(item) {
                Some(("RangeVar", rv)) => {
                    let table = relname(rv);
                    let Some(q) = ctes.get(&table).copied() else {
                        continue;
                    };
                    // A recursive CTE refers to itself.
                    if !seen.insert(table.clone()) {
                        continue;
                    }
                    (reference_name(rv), q)
                }
                Some(("RangeSubselect", r)) => {
                    let Some(q) = field(r, "subquery").and_then(|q| node_of(q, "SelectStmt"))
                    else {
                        continue;
                    };
                    let name = field(r, "alias")
                        .map_or_else(String::new, |a| text(a, "aliasname").to_lowercase());
                    (name, q)
                }
                _ => continue,
            };
            let passes_stars = star_through
                && stars
                    .iter()
                    .any(|(q, _)| q.as_ref().is_none_or(|q| *q == name));
            output(
                inner,
                &ctes,
                passes_stars,
                inner_bounded,
                cte,
                cx,
                seen,
                out,
            );
        }
    }
}

/// `(qualifier, location)` of a `*` / `q.*` select-list entry.
fn star_of(target: &Value) -> Option<(Option<String>, Option<usize>)> {
    let colref = node_of(target, "ResTarget")
        .and_then(|r| field(r, "val"))
        .and_then(|v| node_of(v, "ColumnRef"))?;
    if !is_star(colref) {
        return None;
    }
    let fields = list(colref, "fields");
    let q = (fields.len() > 1)
        .then(|| fields.get(fields.len() - 2).and_then(sval))
        .flatten()
        .map(str::to_lowercase);
    Some((q, location(colref)))
}

fn reference_name(rv: &Value) -> String {
    field(rv, "alias")
        .map(|a| text(a, "aliasname").to_lowercase())
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| relname(rv))
}

/// A LIMIT that limits (`LIMIT ALL` is a null constant).
fn limited(select: &Value) -> bool {
    field(select, "limit_count").is_some_and(|l| !is_null_const(l))
}

/// The arms of a set operation (`UNION` ...), or the SELECT itself.
pub(super) fn set_arms(s: &Value) -> Vec<&Value> {
    if int(s, "op") <= ast::SETOP_NONE {
        return vec![s];
    }
    let mut out = Vec::new();
    for side in ["larg", "rarg"] {
        if let Some(arm) = field(s, side) {
            out.extend(set_arms(arm));
        }
    }
    out
}

/// The RangeVars of a FROM list (through joins), CTE references included.
pub(super) fn from_rangevars<'v>(items: &'v [Value], out: &mut Vec<&'v Value>) {
    for item in items {
        match node(item) {
            Some(("RangeVar", rv)) => out.push(rv),
            Some(("JoinExpr", j)) => {
                for side in ["larg", "rarg"] {
                    if let Some(s) = field(j, side) {
                        from_rangevars(std::slice::from_ref(s), out);
                    }
                }
            }
            _ => {}
        }
    }
}

fn has_table(select: &Value, cte: &HashSet<String>) -> bool {
    let mut rvs = Vec::new();
    from_rangevars(list(select, "from_clause"), &mut rvs);
    rvs.iter().any(|rv| !cte.contains(&relname(rv)))
}

fn is_star(colref: &Value) -> bool {
    list(colref, "fields")
        .last()
        .is_some_and(|f| node_of(f, "AStar").is_some())
}

/// The location of `*` / `alias.*` over a table (not a CTE or subquery) in a select-list entry.
fn star(target: &Value, select: &Value, cte: &HashSet<String>) -> Option<usize> {
    let colref = node_of(target, "ResTarget")
        .and_then(|r| field(r, "val"))
        .and_then(|v| node_of(v, "ColumnRef"))?;
    if !is_star(colref) {
        return None;
    }
    let fields = list(colref, "fields");
    if fields.len() > 1 {
        let q = fields.get(fields.len() - 2).and_then(sval)?.to_lowercase();
        let mut rvs = Vec::new();
        from_rangevars(list(select, "from_clause"), &mut rvs);
        let names_table = rvs.iter().any(|rv| {
            let name = field(rv, "alias")
                .map(|a| text(a, "aliasname").to_lowercase())
                .filter(|a| !a.is_empty())
                .unwrap_or_else(|| relname(rv));
            name == q && !cte.contains(&relname(rv))
        });
        if !names_table {
            return None;
        }
    }
    location(colref)
}

/// A large table read with neither WHERE nor LIMIT, returning rows (not just aggregates).
fn unbounded(select: &Value, cx: &Context<'_>, out: &mut Vec<Finding>) {
    if field(select, "where_clause").is_some() || limited(select) || aggregate_only(select) {
        return;
    }
    let mut rvs = Vec::new();
    from_rangevars(list(select, "from_clause"), &mut rvs);
    for rv in rvs {
        let table = relname(rv);
        if cx.policy.is_large(&table) {
            out.push(finding(
                Rule::FetchUnbounded,
                table.clone(),
                location(rv),
                Msg::Unbounded { table },
            ));
        }
    }
}

/// Only aggregates in the select list, no GROUP BY: one row.
fn aggregate_only(select: &Value) -> bool {
    list(select, "group_clause").is_empty()
        && !list(select, "target_list").is_empty()
        && list(select, "target_list").iter().all(|t| {
            node_of(t, "ResTarget")
                .and_then(|r| field(r, "val"))
                .and_then(|v| node_of(v, "FuncCall"))
                .is_some_and(is_aggregate)
        })
}

fn func_name(f: &Value) -> String {
    svals(list(f, "funcname"))
        .and_then(|n| n.last().map(|s| s.to_lowercase()))
        .unwrap_or_default()
}

fn is_aggregate(f: &Value) -> bool {
    field(f, "over").is_none()
        && matches!(
            func_name(f).as_str(),
            "count" | "sum" | "avg" | "min" | "max" | "bool_and" | "bool_or" | "every"
        )
}

fn is_count(v: &Value) -> bool {
    node_of(v, "FuncCall").is_some_and(|f| func_name(f) == "count" && field(f, "over").is_none())
}

fn int_const(v: &Value) -> Option<i64> {
    match node(v)? {
        ("AConst", c) => field(c, "val")
            .and_then(|val| field(val, "Ival"))
            .map(|i| int(i, "ival")),
        ("TypeCast", c) => field(c, "arg").and_then(int_const),
        _ => None,
    }
}

/// Rules on one SELECT level.
fn select_level(select: &Value, cte: &HashSet<String>, level: &Level<'_>, out: &mut Vec<Finding>) {
    // fetch/count-for-existence: `count(*) > 0`, `count(*) = 0`, `count(*) >= 1`, ...
    for t in list(select, "target_list") {
        let Some(e) = node_of(t, "ResTarget")
            .and_then(|r| field(r, "val"))
            .and_then(|v| node_of(v, "AExpr"))
        else {
            continue;
        };
        let (Some(l), Some(r)) = (field(e, "lexpr"), field(e, "rexpr")) else {
            continue;
        };
        let op = op_name(e);
        // With the count on the right, read the operator mirrored (`0 < count(*)`).
        let mirrored = match op {
            "<" => ">",
            ">" => "<",
            "<=" => ">=",
            ">=" => "<=",
            o => o,
        };
        let zero_test = |count: &Value, n: &Value, op: &str| {
            is_count(count)
                && match int_const(n) {
                    Some(0) => matches!(op, ">" | "=" | "<>" | "!=" | "<="),
                    Some(1) => matches!(op, ">=" | "<"),
                    _ => false,
                }
        };
        if int(e, "kind") == ast::AEXPR_OP && (zero_test(l, r, op) || zero_test(r, l, mirrored)) {
            out.push(finding(
                Rule::FetchCountForExistence,
                String::new(),
                location(e),
                Msg::CountForExistence,
            ));
        }
    }
    // correctness/order-by-random
    for sort in list(select, "sort_clause") {
        let expr = node_of(sort, "SortBy").and_then(|b| field(b, "node"));
        if let Some(f) = expr.and_then(|e| node_of(e, "FuncCall")) {
            if func_name(f) == "random" && list(f, "args").is_empty() {
                out.push(finding(
                    Rule::CorrectnessOrderByRandom,
                    String::new(),
                    location(f),
                    Msg::OrderByRandom,
                ));
            }
        }
    }
    // performance/deep-offset
    if let Some(off) = field(select, "limit_offset") {
        let param = match node(off) {
            Some(("ParamRef", _)) => true,
            Some(("TypeCast", c)) => {
                field(c, "arg").is_some_and(|a| node_of(a, "ParamRef").is_some())
            }
            _ => false,
        };
        if param || int_const(off).is_some_and(|n| n > DEEP_OFFSET) {
            out.push(finding(
                Rule::PerformanceDeepOffset,
                String::new(),
                location_in(off),
                Msg::DeepOffset,
            ));
        }
    }
    // ops/for-update-queue
    // A limit (not `LIMIT ALL`, a null constant) over rows that are not one fixed row by key.
    let queue = limited(select)
        && !key_lookup(level)
        && list(select, "locking_clause").iter().any(|c| {
            node_of(c, "LockingClause").is_some_and(|l| {
                matches!(int(l, "strength"), LCS_FORUPDATE | LCS_FORNOKEYUPDATE)
                    && int(l, "wait_policy") == LOCK_WAIT_BLOCK
            })
        });
    if queue {
        out.push(finding(
            Rule::OpsForUpdateQueue,
            String::new(),
            field(select, "limit_count").and_then(location_in),
            Msg::ForUpdateQueue,
        ));
    }
    let from = list(select, "from_clause");
    // correctness/distinct-hides-join (plain DISTINCT; DISTINCT ON picks one row per key on purpose)
    let distinct = list(select, "distinct_clause");
    let plain = !distinct.is_empty() && distinct.iter().all(|d| node(d).is_none());
    // Joined tables, not functions (`unnest`, `jsonb_each`) or LATERAL subqueries.
    let mut rvs = Vec::new();
    from_rangevars(from, &mut rvs);
    let joined = rvs.iter().filter(|rv| !cte.contains(&relname(rv))).count() > 1;
    if plain && joined {
        out.push(finding(
            Rule::CorrectnessDistinctHidesJoin,
            String::new(),
            None,
            Msg::DistinctHidesJoin,
        ));
    }
    cartesian(select, cte, level, out);
}

/// The location of an expression node (`$1`, `1000`, `$1::int`).
fn location_in(v: &Value) -> Option<usize> {
    node(v).and_then(|(_, b)| location(b))
}

/// `correctness/cartesian-join`: comma-separated FROM units (tables, or joins of tables) that no
/// WHERE condition links. Units that are CTEs, subqueries or functions are not judged (a
/// one-row CTE of parameters is a common, harmless cross join).
fn cartesian(s: &Value, cte: &HashSet<String>, level: &Level<'_>, out: &mut Vec<Finding>) {
    let from = list(s, "from_clause");
    if from.len() < 2 {
        return;
    }
    // unit index → reference names; and the tables of each unit.
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    let mut tables: Vec<Vec<String>> = Vec::new();
    let mut judged: Vec<bool> = Vec::new();
    for (i, item) in from.iter().enumerate() {
        let mut rvs = Vec::new();
        from_rangevars(std::slice::from_ref(item), &mut rvs);
        let mut ts = Vec::new();
        for rv in &rvs {
            let name = field(rv, "alias")
                .map(|a| text(a, "aliasname").to_lowercase())
                .filter(|a| !a.is_empty())
                .unwrap_or_else(|| relname(rv));
            names.insert(name, i);
            if !cte.contains(&relname(rv)) {
                ts.push(relname(rv));
            }
        }
        if let Some((_, b)) = node(item) {
            if let Some(a) = field(b, "alias") {
                names.insert(text(a, "aliasname").to_lowercase(), i);
            }
            // A LATERAL item may read the others: do not judge this FROM list.
            if b.get("lateral").and_then(Value::as_bool) == Some(true) {
                return;
            }
        }
        judged.push(!ts.is_empty() && node_of(item, "RangeFunction").is_none());
        tables.push(ts);
    }
    if judged.iter().filter(|j| **j).count() < 2 {
        return;
    }
    let mut parent: Vec<usize> = (0..from.len()).collect();
    fn root(p: &mut [usize], i: usize) -> usize {
        let mut r = i;
        while p[r] != r {
            r = p[r];
        }
        p[i] = r;
        r
    }
    let mut terms = Vec::new();
    if let Some(w) = field(s, "where_clause") {
        and_terms(w, &mut terms);
    }
    for term in terms {
        let mut units = BTreeSet::new();
        let mut unknown = false;
        collect_refs(term, &mut |fields: &[&str]| match fields {
            [col] => {
                let col = col.to_lowercase();
                let holders: Vec<usize> = (0..tables.len())
                    .filter(|&i| {
                        tables[i]
                            .iter()
                            .any(|t| level.schema.has_column(t, &col) == Some(true))
                    })
                    .collect();
                match holders.as_slice() {
                    [u] => {
                        units.insert(*u);
                    }
                    _ => unknown = true,
                }
            }
            [.., q, _] => {
                if let Some(u) = names.get(&q.to_lowercase()) {
                    units.insert(*u);
                }
            }
            [] => {}
        });
        // A condition on a column we cannot place may be the link; do not judge.
        if unknown {
            return;
        }
        let units: Vec<usize> = units.into_iter().collect();
        for w in units.windows(2) {
            let (a, b) = (root(&mut parent, w[0]), root(&mut parent, w[1]));
            parent[a] = b;
        }
    }
    let mut groups: BTreeMap<usize, usize> = BTreeMap::new();
    for i in (0..from.len()).filter(|&i| judged[i]) {
        let r = root(&mut parent, i);
        groups.entry(r).or_insert(i);
    }
    if groups.len() > 1 {
        let shown: Vec<String> = groups
            .values()
            .filter_map(|&i| tables[i].first().cloned())
            .collect();
        out.push(finding(
            Rule::CorrectnessCartesianJoin,
            String::new(),
            None,
            Msg::CartesianJoin { tables: shown },
        ));
    }
}

fn is_null_const(v: &Value) -> bool {
    node_of(v, "AConst").is_some_and(|c| c.get("isnull").and_then(Value::as_bool) == Some(true))
}

/// Whether the level reads one table by equality on every key of one of its unique indexes
/// (`WHERE id = $1`): at most one row, not a queue.
fn key_lookup(level: &Level<'_>) -> bool {
    let tables: Vec<&String> = level.tables().into_iter().collect();
    let [table] = tables.as_slice() else {
        return false;
    };
    let mut terms = Vec::new();
    for q in &level.quals {
        and_terms(q, &mut terms);
    }
    let mut equal = BTreeSet::new();
    for t in terms {
        let Some(e) = node_of(t, "AExpr") else {
            continue;
        };
        if int(e, "kind") != ast::AEXPR_OP || op_name(e) != "=" {
            continue;
        }
        let (Some(l), Some(r)) = (field(e, "lexpr"), field(e, "rexpr")) else {
            continue;
        };
        for (a, b) in [(l, r), (r, l)] {
            if node_of(b, "ColumnRef").is_some() {
                continue;
            }
            if let Some((t, c)) = node_of(a, "ColumnRef").and_then(|c| level.resolve(c)) {
                if t == **table {
                    equal.insert(c);
                }
            }
        }
    }
    level.schema.indexes(table).iter().any(|i| {
        i.unique
            && i.predicate.is_empty()
            && !i.keys.is_empty()
            && i.keys.iter().all(|k| {
                matches!(k, crate::schema::IndexKey::Column { name, .. } if equal.contains(name))
            })
    })
}

/// Calls `f` with the fields of every column reference in an expression, subqueries included.
fn collect_refs(v: &Value, f: &mut impl FnMut(&[&str])) {
    match v {
        Value::Object(m) => {
            if let Some(c) = m.get("ColumnRef") {
                if let Some(fields) = svals(list(c, "fields")) {
                    f(&fields);
                }
            }
            for child in m.values() {
                collect_refs(child, f);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_refs(child, f);
            }
        }
        _ => {}
    }
}

/// `injection/like-wildcard`: a pattern concatenating a bare parameter with a `%` / `_`
/// literal, without ESCAPE.
fn like_wildcard(e: &Value, out: &mut Vec<Finding>) {
    let op = op_name(e);
    let like = matches!(int(e, "kind"), AEXPR_LIKE | AEXPR_ILIKE)
        || (int(e, "kind") == ast::AEXPR_OP && matches!(op, "~~" | "~~*"));
    if !like || op.starts_with('!') {
        return;
    }
    let Some(pattern) = field(e, "rexpr") else {
        return;
    };
    // `LIKE ... ESCAPE ...` is parsed as `like_escape(pattern, escape)`: the value is escaped.
    if node_of(pattern, "FuncCall").is_some_and(|f| func_name(f) == "like_escape") {
        return;
    }
    let mut parts = Vec::new();
    concat_parts(pattern, &mut parts);
    let param = parts.iter().any(|p| node_of(p, "ParamRef").is_some());
    let wildcard = parts.iter().any(|p| {
        node_of(p, "AConst")
            .and_then(|c| field(c, "val"))
            .and_then(|v| field(v, "Sval"))
            .is_some_and(|s| text(s, "sval").contains(['%', '_']))
    });
    if param && wildcard {
        out.push(finding(
            Rule::InjectionLikeWildcard,
            String::new(),
            location(e),
            Msg::LikeWildcard,
        ));
    }
}

/// The operands of a `||` chain (through casts).
fn concat_parts<'v>(v: &'v Value, out: &mut Vec<&'v Value>) {
    match node(v) {
        Some(("AExpr", e)) if op_name(e) == "||" => {
            for side in ["lexpr", "rexpr"] {
                if let Some(s) = field(e, side) {
                    concat_parts(s, out);
                }
            }
        }
        // `concat('%', $1, '%')`, `lower('%' || $1)`: the value passes through unchanged.
        Some(("FuncCall", f))
            if matches!(
                func_name(f).as_str(),
                "concat" | "lower" | "upper" | "btrim" | "trim"
            ) =>
        {
            for a in list(f, "args") {
                concat_parts(a, out);
            }
        }
        Some(("TypeCast", c)) => {
            if let Some(a) = field(c, "arg") {
                concat_parts(a, out);
            }
        }
        _ => out.push(v),
    }
}

fn is_timestamp(ty: &str) -> bool {
    matches!(ty, "timestamp" | "timestamptz")
}

/// `correctness/between-timestamp`.
fn between_timestamp(e: &Value, level: &Level<'_>, out: &mut Vec<Finding>) {
    if !matches!(int(e, "kind"), AEXPR_BETWEEN | AEXPR_BETWEEN_SYM) {
        return;
    }
    let Some(colref) = field(e, "lexpr").and_then(|l| node_of(l, "ColumnRef")) else {
        return;
    };
    let col = svals(list(colref, "fields"))
        .and_then(|f| f.last().map(|c| c.to_lowercase()))
        .unwrap_or_default();
    let typed = level
        .resolve(colref)
        .and_then(|(t, c)| level.schema.column_type(&t, &c).map(is_timestamp));
    let cast_bounds = field(e, "rexpr")
        .and_then(|r| node_of(r, "List"))
        .is_some_and(|l| {
            list(l, "items").iter().any(|b| {
                node_of(b, "TypeCast")
                    .and_then(|c| field(c, "type_name"))
                    .and_then(|t| svals(list(t, "names")))
                    .and_then(|n| n.last().map(|s| s.to_lowercase()))
                    .is_some_and(|ty| is_timestamp(&ty))
            })
        });
    if typed.unwrap_or(cast_bounds) {
        out.push(finding(
            Rule::CorrectnessBetweenTimestamp,
            String::new(),
            location(colref),
            Msg::BetweenTimestamp { column: col },
        ));
    }
}

/// `performance/or-across-columns`: every arm compares a column of the same table, at least two
/// columns are involved, and not all of them lead an index (a BitmapOr needs one per column).
fn or_across_columns(b: &Value, terms: &[&Value], level: &Level<'_>, out: &mut Vec<Finding>) {
    let mut table: Option<String> = None;
    let mut cols = BTreeSet::new();
    let mut loc = None;
    for arm in list(b, "args") {
        let Some(e) = node_of(arm, "AExpr") else {
            return;
        };
        // Only comparisons an index could serve (not LIKE patterns or `<>`).
        let kind = int(e, "kind");
        let sargable = (kind == ast::AEXPR_OP
            && matches!(op_name(e), "=" | "<" | ">" | "<=" | ">="))
            || (kind == AEXPR_OP_ANY && op_name(e) == "=")
            || (kind == AEXPR_IN && op_name(e) == "=");
        if !sargable {
            return;
        }
        let Some(colref) = field(e, "lexpr").and_then(|l| node_of(l, "ColumnRef")) else {
            return;
        };
        let Some((t, c)) = level.resolve(colref) else {
            return;
        };
        if field(e, "rexpr").is_some_and(|r| level.reads_level(r)) {
            return;
        }
        if table.get_or_insert_with(|| t.clone()) != &t {
            return;
        }
        loc = loc.or(location(colref));
        cols.insert(c);
    }
    let Some(table) = table else {
        return;
    };
    if cols.len() < 2 {
        return;
    }
    let indexes = level.schema.indexes(&table);
    let leads = |c: &str| {
        indexes
            .iter()
            .any(|i| matches!(i.leading(), Some(IndexKey::Column { name, .. }) if name == c))
    };
    let narrowed = terms.iter().any(|t| {
        node_of(t, "AExpr").is_some_and(|e| {
            int(e, "kind") == ast::AEXPR_OP
                && op_name(e) == "="
                && ["lexpr", "rexpr"].iter().any(|side| {
                    field(e, side)
                        .and_then(|x| node_of(x, "ColumnRef"))
                        .and_then(|c| level.resolve(c))
                        .is_some_and(|(t2, c)| t2 == table && leads(&c))
                })
        })
    });
    if narrowed {
        return;
    }
    let all_indexed = cols.iter().all(|c| {
        indexes
            .iter()
            .any(|i| matches!(i.leading(), Some(IndexKey::Column { name, .. }) if name == c))
    });
    if !all_indexed {
        out.push(finding(
            Rule::PerformanceOrAcrossColumns,
            table.clone(),
            loc,
            Msg::OrAcrossColumns {
                table,
                columns: cols.into_iter().collect(),
            },
        ));
    }
}
