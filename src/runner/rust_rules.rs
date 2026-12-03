//! Rules that combine facts about a Rust call with facts about its SQL:
//! `correctness/bind-count`, `fetch/n-plus-one`, `fetch/filter-in-app`,
//! `fetch/count-for-existence`, `injection/like-wildcard` (a `%` pattern built with `format!`),
//! `boundary/executor`, and `ops/lock-order` (judged once every file is read).

use std::collections::BTreeMap;

use super::{record, Checker, Report};
use crate::analyze::{sql_facts, Finding};
use crate::calls::CallFacts;
use crate::extract::SqlSite;
use crate::message::Msg;
use crate::rules::Rule;

/// The row locks one call takes, for `ops/lock-order`.
#[derive(Debug, Clone)]
pub struct LockUse {
    pub path: String,
    pub function: String,
    pub site: SqlSite,
    pub tables: Vec<String>,
    pub comments: Vec<String>,
}

fn finding(rule: Rule, table: &str, msg: Msg) -> Finding {
    Finding {
        rule,
        scope: String::new(),
        table: table.to_string(),
        location: None,
        msg,
    }
}

/// Findings about the call of one statement; remembers its row locks in `report`.
pub(super) fn site_findings(
    path: &str,
    site: &SqlSite,
    facts: Option<&CallFacts>,
    comments: &[&str],
    checker: &Checker<'_>,
    report: &mut Report,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let (Some(f), Some(sf)) = (facts, sql_facts(&site.sql)) else {
        return out;
    };
    // `query_with` & co. take their arguments in one value, not `.bind()`.
    if let Some(binds) = f.binds.filter(|_| !f.sink.ends_with("_with")) {
        if binds != sf.max_param {
            out.push(finding(
                Rule::CorrectnessBindCount,
                "",
                Msg::BindCount {
                    binds,
                    params: sf.max_param,
                },
            ));
        }
    }
    if f.in_loop {
        out.push(finding(Rule::FetchNPlusOne, "", Msg::NPlusOne));
    }
    if f.filtered {
        out.push(finding(Rule::FetchFilterInApp, "", Msg::FilterInApp));
    }
    if f.compared_with_zero && sf.count_only {
        out.push(finding(
            Rule::FetchCountForExistence,
            "",
            Msg::CountForExistence,
        ));
    }
    if f.percent_bind && sf.like_param {
        out.push(finding(Rule::InjectionLikeWildcard, "", Msg::LikeWildcard));
    }
    if let Some(exec) = &f.executor {
        for rule in &checker.policy.executors {
            if !rule.forbidden.iter().any(|x| x == exec) {
                continue;
            }
            let Some(scope) = checker.scopes.iter().find(|s| s.name == rule.scope) else {
                continue;
            };
            if let Some(t) = sf
                .tables
                .iter()
                .find(|t| checker.schema.scope_column(t, scope).is_some())
            {
                out.push(finding(
                    Rule::BoundaryExecutor,
                    t,
                    Msg::Executor {
                        table: t.clone(),
                        executor: exec.clone(),
                    },
                ));
            }
        }
    }
    if !sf.locks.is_empty() && !f.function.is_empty() {
        report.locks.push(LockUse {
            path: path.to_string(),
            function: f.function.clone(),
            site: site.clone(),
            tables: sf.locks,
            comments: comments.iter().map(|c| (*c).to_string()).collect(),
        });
    }
    out
}

/// (path, function).
type FnKey = (String, String);

/// `ops/lock-order`: a function that locks table A before table B while another function locks
/// B before A. Reported at the call that takes the second lock.
pub(super) fn report_lock_order(checker: &Checker<'_>, report: &mut Report) {
    // (path, function) → uses in line order.
    let mut by_fn: BTreeMap<FnKey, Vec<usize>> = BTreeMap::new();
    for (i, u) in report.locks.iter().enumerate() {
        by_fn
            .entry((u.path.clone(), u.function.clone()))
            .or_default()
            .push(i);
    }
    // (first, second) → (function key, use index of the second lock).
    let mut pairs: BTreeMap<(String, String), Vec<(FnKey, usize)>> = BTreeMap::new();
    for (key, uses) in &mut by_fn {
        uses.sort_by_key(|&i| report.locks[i].site.call_line);
        let mut order: Vec<(String, usize)> = Vec::new();
        for &i in uses.iter() {
            for t in &report.locks[i].tables {
                if !order.iter().any(|(x, _)| x == t) {
                    order.push((t.clone(), i));
                }
            }
        }
        for a in 0..order.len() {
            for b in a + 1..order.len() {
                pairs
                    .entry((order[a].0.clone(), order[b].0.clone()))
                    .or_default()
                    .push((key.clone(), order[b].1));
            }
        }
    }
    let mut found = Vec::new();
    for ((first, second), holders) in &pairs {
        let Some(reverse) = pairs.get(&(second.clone(), first.clone())) else {
            continue;
        };
        for (key, at) in holders {
            let Some((other, _)) = reverse.iter().find(|(k, _)| k != key) else {
                continue;
            };
            found.push((
                *at,
                finding(
                    Rule::OpsLockOrder,
                    second,
                    Msg::LockOrder {
                        first: first.clone(),
                        second: second.clone(),
                        other: other.1.clone(),
                    },
                ),
            ));
        }
    }
    for (at, f) in found {
        let u = report.locks[at].clone();
        let comments: Vec<&str> = u.comments.iter().map(String::as_str).collect();
        record(&u.path, &u.site, &comments, checker, report, vec![f]);
    }
}
