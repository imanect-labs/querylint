//! Rules driven by the project policy (`[policy]`); each is inactive until its setting is given.
//!
//! | Rule | Description |
//! |---|---|
//! | `filter/required-predicate` | A SELECT / UPDATE of a table with the filter's column lacks the filter's condition among the top-level AND terms of WHERE / ON |
//! | `column/sensitive-read` | A sensitive column in a select list or RETURNING (`*` included) outside the allowed files |
//! | `column/immutable-write` | An immutable column in UPDATE SET or ON CONFLICT DO UPDATE SET |
//! | `scope/write-without-version` | An UPDATE of a table with a version column whose WHERE does not compare it |
//! | `boundary/table-owner` | A table referenced outside the files that own it |

use std::collections::{BTreeSet, HashSet};

use serde_json::Value;

use super::general::collect_cte_names;
use super::query::{and_terms, finding, levels, op_name, walk_expr, Level};
use super::{collect_rangevars, Context, Finding};
use crate::ast::{self, field, int, list, location, node_of, svals, text};
use crate::message::Msg;
use crate::policy::{condition_tree, normalize, path_allowed};
use crate::rules::Rule;
use crate::schema::relname;

pub(super) fn check_policy(tree: &Value, cx: &Context<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    let filters: Vec<(&crate::policy::RequiredFilter, Value)> = cx
        .policy
        .required_filters
        .iter()
        .filter_map(|f| condition_tree(&f.condition).map(|c| (f, c)))
        .collect();
    for raw in list(tree, "stmts") {
        let Some(stmt) = field(raw, "stmt") else {
            continue;
        };
        let mut cte = HashSet::new();
        collect_cte_names(stmt, &mut cte);
        levels(stmt, &mut |kind, body| {
            let level = Level::new(cx.schema, &cte, kind, body);
            if kind != "DeleteStmt" {
                required(&level, &filters, &mut out);
            }
            let outputs = if kind == "SelectStmt" {
                list(body, "target_list")
            } else {
                list(body, "returning_list")
            };
            sensitive(outputs, &level, cx, &mut out);
            if kind == "UpdateStmt" {
                update(body, cx, &mut out);
            }
        });
        insert(stmt, &cte, cx, &mut out);
        owners(stmt, &cte, cx, &mut out);
    }
    out
}

/// `filter/required-predicate` on one level.
fn required(
    level: &Level<'_>,
    filters: &[(&crate::policy::RequiredFilter, Value)],
    out: &mut Vec<Finding>,
) {
    if filters.is_empty() {
        return;
    }
    let mut where_terms = Vec::new();
    for q in &level.quals {
        and_terms(q, &mut where_terms);
    }
    for (name, tables) in &level.aliases {
        let [table] = tables.iter().collect::<Vec<_>>()[..] else {
            continue;
        };
        // An outer join's ON filters only its nullable side: the preserved side keeps every row.
        let mut terms = where_terms.clone();
        for (q, names) in &level.nullable_quals {
            if names.contains(name) {
                and_terms(q, &mut terms);
            }
        }
        for (f, cond) in filters {
            let col = f.column.to_lowercase();
            if f.exclude_tables.contains_key(table)
                || level.schema.has_column(table, &col) != Some(true)
            {
                continue;
            }
            let satisfied = terms.iter().any(|term| {
                let mut t = (*term).clone();
                normalize(&mut t);
                t == *cond && qualifiers_are(term, name)
            });
            if !satisfied {
                out.push(finding(
                    Rule::FilterRequiredPredicate,
                    table.clone(),
                    level.locations.get(name).copied().flatten(),
                    Msg::RequiredPredicate {
                        table: table.clone(),
                        filter: f.name.clone(),
                        condition: f.condition.clone(),
                    },
                ));
            }
        }
    }
}

/// Whether every qualified column of the term is qualified with `name`.
fn qualifiers_are(term: &Value, name: &str) -> bool {
    let mut ok = true;
    walk_expr(term, &mut |kind, body| {
        if kind == "ColumnRef" {
            if let Some(f) = svals(list(body, "fields")) {
                if f.len() > 1 && !f[f.len() - 2].eq_ignore_ascii_case(name) {
                    ok = false;
                }
            }
        }
    });
    ok
}

/// `column/sensitive-read` over the output entries of a level.
fn sensitive(outputs: &[Value], level: &Level<'_>, cx: &Context<'_>, out: &mut Vec<Finding>) {
    if cx.policy.sensitive_columns.is_empty() {
        return;
    }
    let mut seen = BTreeSet::new();
    let mut report = |table: &str, column: &str, loc: Option<usize>, out: &mut Vec<Finding>| {
        let Some(allowed) = cx.policy.sensitive(table, column) else {
            return;
        };
        if path_allowed(&allowed, cx.path) || !seen.insert((table.to_string(), column.to_string()))
        {
            return;
        }
        out.push(finding(
            Rule::ColumnSensitiveRead,
            table.to_string(),
            loc,
            Msg::SensitiveRead {
                table: table.to_string(),
                column: column.to_string(),
            },
        ));
    };
    for t in outputs {
        let Some(val) = node_of(t, "ResTarget").and_then(|r| field(r, "val")) else {
            continue;
        };
        let mut refs = Vec::new();
        column_refs(val, &mut refs);
        for c in refs {
            let fields = list(c, "fields");
            let star = fields.last().is_some_and(|f| node_of(f, "AStar").is_some());
            if star {
                let tables: Vec<String> = match svals(&fields[..fields.len() - 1]).as_deref() {
                    Some([.., q]) => level
                        .aliases
                        .get(&q.to_lowercase())
                        .map_or_else(Vec::new, |t| t.iter().cloned().collect()),
                    _ => level.tables().into_iter().cloned().collect(),
                };
                for table in tables {
                    for col in level.schema.columns(&table).unwrap_or_default() {
                        report(&table, col, location(c), out);
                    }
                }
            } else if let Some((table, col)) = level.resolve(c) {
                report(&table, &col, location(c), out);
            }
        }
    }
}

/// UPDATE: `column/immutable-write` and `scope/write-without-version`.
fn update(body: &Value, cx: &Context<'_>, out: &mut Vec<Finding>) {
    let Some(rv) = field(body, "relation") else {
        return;
    };
    let table = relname(rv);
    immutable(list(body, "target_list"), &table, cx, out);
    if cx.policy.version_columns.is_empty() {
        return;
    }
    let Some(where_clause) = field(body, "where_clause") else {
        return;
    };
    let Some(cols) = cx.schema.columns(&table) else {
        return;
    };
    let Some(version) = cx.policy.version_column(&table, cols) else {
        return;
    };
    let mut terms = Vec::new();
    and_terms(where_clause, &mut terms);
    let compared = terms.iter().any(|t| {
        node_of(t, "AExpr").is_some_and(|e| {
            int(e, "kind") == ast::AEXPR_OP
                && op_name(e) == "="
                && ["lexpr", "rexpr"].iter().any(|s| {
                    field(e, s)
                        .and_then(|x| node_of(x, "ColumnRef"))
                        .and_then(|c| svals(list(c, "fields")))
                        .and_then(|f| f.last().map(|c| c.eq_ignore_ascii_case(version)))
                        == Some(true)
                })
        })
    });
    if !compared {
        out.push(finding(
            Rule::ScopeWriteWithoutVersion,
            table.clone(),
            location(rv),
            Msg::WriteWithoutVersion {
                table,
                column: version.to_string(),
            },
        ));
    }
}

fn immutable(targets: &[Value], table: &str, cx: &Context<'_>, out: &mut Vec<Finding>) {
    if cx.policy.immutable_columns.is_empty() {
        return;
    }
    for t in targets {
        let Some(r) = node_of(t, "ResTarget") else {
            continue;
        };
        let col = text(r, "name").to_lowercase();
        if cx.policy.is_immutable(table, &col) {
            out.push(finding(
                Rule::ColumnImmutableWrite,
                table.to_string(),
                location(r),
                Msg::ImmutableWrite {
                    table: table.to_string(),
                    column: col,
                },
            ));
        }
    }
}

/// INSERT: RETURNING (`column/sensitive-read`) and ON CONFLICT DO UPDATE SET
/// (`column/immutable-write`). Nested INSERTs (in CTEs) included.
fn insert(stmt: &Value, cte: &HashSet<String>, cx: &Context<'_>, out: &mut Vec<Finding>) {
    fn inserts<'v>(v: &'v Value, out: &mut Vec<&'v Value>) {
        match v {
            Value::Object(m) => {
                if let Some(i) = m.get("InsertStmt") {
                    out.push(i);
                }
                for c in m.values() {
                    inserts(c, out);
                }
            }
            Value::Array(a) => {
                for c in a {
                    inserts(c, out);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    inserts(stmt, &mut found);
    for body in found {
        let Some(rv) = field(body, "relation") else {
            continue;
        };
        let table = relname(rv);
        if let Some(oc) = field(body, "on_conflict_clause") {
            if int(oc, "action") == ast::ONCONFLICT_UPDATE {
                immutable(list(oc, "target_list"), &table, cx, out);
            }
        }
        // RETURNING sees the target table only.
        let fake = serde_json::json!({ "relation": rv });
        let level = Level::new(cx.schema, cte, "InsertStmt", &fake);
        sensitive(list(body, "returning_list"), &level, cx, out);
    }
}

/// `boundary/table-owner`.
fn owners(stmt: &Value, cte: &HashSet<String>, cx: &Context<'_>, out: &mut Vec<Finding>) {
    if cx.policy.table_owners.is_empty() {
        return;
    }
    let mut rvs = Vec::new();
    collect_rangevars(stmt, &mut rvs);
    let mut seen = BTreeSet::new();
    for rv in rvs {
        let table = relname(rv);
        if cte.contains(&table) || !seen.insert(table.clone()) {
            continue;
        }
        if let Some(allowed) = cx.policy.owners(&table) {
            if !path_allowed(&allowed, cx.path) {
                out.push(finding(
                    Rule::BoundaryTableOwner,
                    table.clone(),
                    location(rv),
                    Msg::TableOwner { table },
                ));
            }
        }
    }
}

/// The column references of an expression, not descending into subqueries.
fn column_refs<'v>(v: &'v Value, out: &mut Vec<&'v Value>) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                match k.as_str() {
                    "SubLink" | "SelectStmt" => {}
                    "ColumnRef" => out.push(child),
                    _ => column_refs(child, out),
                }
            }
        }
        Value::Array(items) => {
            for child in items {
                column_refs(child, out);
            }
        }
        _ => {}
    }
}
