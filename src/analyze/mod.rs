//! Checks a single SQL statement. This module holds the scope pack (`scope/*`, below); the other
//! packs are in `general` (safety, correctness), `schema_rules` and `performance`. The injection
//! pack works on the source, in `runner`.
//!
//! | Rule | Description |
//! |---|---|
//! | `scope/unsupported` | References a scoped table at a position or with syntax that cannot be analyzed (fail-closed) / SQL cannot be parsed |
//! | `scope/missing-predicate` | A reference to a scoped table (FROM, JOIN, CTE, subquery; SELECT, UPDATE, DELETE) has no condition that its scope column equals a bound value |
//! | `scope/insert-unbound` | An INSERT into a scoped table does not put a bound value in the scope column |
//! | `scope/column-write` | Rewrites a scope column (SET of UPDATE, SET of ON CONFLICT DO UPDATE) |
//! | `scope/conflict-target` | The conflict target of ON CONFLICT DO UPDATE lacks the scope column (may update rows of another scope) |
//! | `scope/truncate` | TRUNCATE of a scoped table |
//!
//! A "condition" for `scope/missing-predicate` is only an equality among the top-level `AND` terms (anything under `OR` or `NOT`, `!=`, `IS NOT NULL`,
//! and `= ANY(...)` are not conditions). Propagation through JOIN equalities (`o.tenant_id = u.tenant_id AND
//! u.tenant_id = $1`) and outer columns in correlated subqueries (`EXISTS (... WHERE x.tenant_id = o.tenant_id)`) are
//! accepted. In outer joins, an ON condition is used only for the side it constrains (the right side of a LEFT JOIN). Subqueries and CTEs are
//! each checked independently.
//!
//! Statically we can only tell that "a condition exists"; what is bound to `$1` is not examined (that is the job of the runtime layer, i.e. RLS and
//! the tenant-context-aware executor).

pub mod design;
mod facts;
mod general;
mod level;
mod performance;
mod policy_rules;
mod privilege;
mod query;
mod schema_rules;
mod shape;
mod stmt;

pub use facts::{sql_facts, SqlFacts};

use std::collections::HashSet;

use serde_json::Value;

use crate::ast::{field, list};
use crate::message::{Lang, Msg};
use crate::policy::Policy;
use crate::rules::Rule;
use crate::schema::{relname, Schema, ScopeSpec};
use level::Ctx;

/// A single finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: Rule,
    /// Scope name (empty for rules not tied to a scope, or when the SQL cannot be parsed).
    pub scope: String,
    /// Target table (empty if unknown).
    pub table: String,
    /// Byte offset within the SQL.
    pub location: Option<usize>,
    pub msg: Msg,
}

impl Finding {
    /// Message text of the finding.
    pub fn message(&self, lang: Lang) -> String {
        self.msg.render(lang)
    }
}

/// What checking one statement needs besides the SQL.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub schema: &'a Schema,
    pub scopes: &'a [ScopeSpec],
    pub policy: &'a Policy,
    /// The file the SQL is in, relative to the repository root (empty when unknown), for the
    /// rules that allow some files only.
    pub path: &'a str,
}

/// Parses SQL into the JSON form of the pg_query syntax tree.
pub(crate) fn parse(sql: &str) -> Result<Value, String> {
    pg_query::parse(sql)
        .map_err(|e| e.to_string())
        .and_then(|r| serde_json::to_value(&r.protobuf).map_err(|e| e.to_string()))
}

/// Checks SQL with no project policy. Each of the `scopes` is checked independently.
pub fn check(sql: &str, schema: &Schema, scopes: &[ScopeSpec]) -> Vec<Finding> {
    let policy = Policy::default();
    check_in(
        sql,
        &Context {
            schema,
            scopes,
            policy: &policy,
            path: "",
        },
    )
}

/// Checks SQL found in application code (or a `.sql` query file).
pub fn check_in(sql: &str, cx: &Context<'_>) -> Vec<Finding> {
    let (schema, scopes) = (cx.schema, cx.scopes);
    let tree = match parse(sql) {
        Ok(t) => t,
        Err(e) => {
            return vec![Finding {
                rule: Rule::ParseError,
                scope: String::new(),
                table: String::new(),
                location: None,
                msg: Msg::ParseError { error: e },
            }];
        }
    };
    let mut out = general::check_general(&tree, schema);
    out.extend(schema_rules::check_schema(&tree, schema));
    out.extend(performance::check_performance(&tree, schema));
    out.extend(privilege::check_privilege(&tree, cx));
    out.extend(shape::check_shape(&tree, cx));
    out.extend(policy_rules::check_policy(&tree, cx));
    for scope in scopes {
        let mut a = Analyzer {
            ctx: Ctx { schema, scope },
            findings: Vec::new(),
            visited: HashSet::new(),
        };
        for raw in list(&tree, "stmts") {
            if let Some(stmt) = field(raw, "stmt") {
                a.statement(stmt, None, &[]);
            }
        }
        a.completeness(&tree);
        out.extend(a.findings);
    }
    out
}

pub(crate) struct Analyzer<'a> {
    ctx: Ctx<'a>,
    findings: Vec<Finding>,
    /// `RangeVar`s that were analyzed (identified by their location in the syntax tree).
    visited: HashSet<usize>,
}

impl Analyzer<'_> {
    fn report(&mut self, rule: Rule, table: &str, location: Option<usize>, msg: Msg) {
        self.findings.push(Finding {
            rule,
            scope: self.ctx.scope.name.clone(),
            table: table.to_string(),
            location,
            msg,
        });
    }

    fn visit(&mut self, rangevar: &Value) {
        self.visited.insert(std::ptr::from_ref(rangevar) as usize);
    }

    /// Reports as S0 any scoped-table references not touched during analysis (unsupported statements or positions).
    fn completeness(&mut self, tree: &Value) {
        let mut all = Vec::new();
        collect_rangevars(tree, &mut all);
        for rv in all {
            if self.visited.contains(&(std::ptr::from_ref(rv) as usize)) {
                continue;
            }
            let table = relname(rv);
            if self.ctx.scope_col(&table).is_some() {
                let msg = Msg::Unanalyzable {
                    table: table.clone(),
                };
                self.report(
                    Rule::ScopeUnsupported,
                    &table,
                    crate::ast::location(rv),
                    msg,
                );
            }
        }
    }
}

/// Collects every `RangeVar` (object with `relname`) in the syntax tree.
pub(super) fn collect_rangevars<'v>(v: &'v Value, out: &mut Vec<&'v Value>) {
    match v {
        Value::Object(m) => {
            if m.contains_key("relname") && m.contains_key("inh") {
                out.push(v);
            }
            for child in m.values() {
                collect_rangevars(child, out);
            }
        }
        Value::Array(a) => {
            for child in a {
                collect_rangevars(child, out);
            }
        }
        _ => {}
    }
}
