//! SQL 1 本を検査する（スコープの規則・`scope/*`）。
//!
//! | 規則 | 内容 |
//! |---|---|
//! | `scope/unsupported` | 解析できない位置・構文でスコープ表を参照している（fail-closed）／SQL を読めない |
//! | `scope/missing-predicate` | スコープ表の参照（FROM・JOIN・CTE・サブクエリ、SELECT・UPDATE・DELETE）に、スコープ列が束縛済みの値に等しいという条件が無い |
//! | `scope/insert-unbound` | スコープ表への INSERT が、スコープ列に束縛済みの値を入れていない |
//! | `scope/column-write` | スコープ列を書き換えている（UPDATE の SET・ON CONFLICT DO UPDATE の SET） |
//! | `scope/conflict-target` | ON CONFLICT DO UPDATE の衝突対象にスコープ列が無い（別スコープの行を更新し得る） |
//! | `scope/truncate` | スコープ表の TRUNCATE |
//!
//! `scope/missing-predicate` の「条件」は、トップレベルの `AND` の項にある等式だけ（`OR`・`NOT` の下、`!=`・`IS NOT NULL`・
//! `= ANY(...)` は条件とみなさない）。JOIN の等式による伝播（`o.tenant_id = u.tenant_id AND
//! u.tenant_id = $1`）と、相関サブクエリの外側の列（`EXISTS (... WHERE x.tenant_id = o.tenant_id)`）は
//! 認める。外部結合では ON の条件が効く側（LEFT JOIN の右側）にだけその ON を使う。サブクエリ・CTE は
//! それぞれ独立に判定する。
//!
//! 静的に分かるのは「条件がある」までで、`$1` に何を束縛したかは見ない（それは実行時の層＝RLS・
//! テナント文脈付き実行器が担う）。

mod level;
mod stmt;

use std::collections::HashSet;

use serde_json::Value;

use crate::ast::{field, list};
use crate::message::{Lang, Msg};
use crate::rules::Rule;
use crate::schema::{relname, Schema, ScopeSpec};
use level::Ctx;

/// 指摘 1 件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: Rule,
    /// スコープ名（スコープに属さない規則・SQL を読めないときは空）。
    pub scope: String,
    /// 対象の表（分からなければ空）。
    pub table: String,
    /// SQL 中のバイト位置。
    pub location: Option<usize>,
    pub msg: Msg,
}

impl Finding {
    /// 指摘の文言。
    pub fn message(&self, lang: Lang) -> String {
        self.msg.render(lang)
    }
}

/// SQL を検査する。`scopes` のそれぞれについて独立に判定する。
pub fn check(sql: &str, schema: &Schema, scopes: &[ScopeSpec]) -> Vec<Finding> {
    let tree = match pg_query::parse(sql)
        .map_err(|e| e.to_string())
        .and_then(|r| serde_json::to_value(&r.protobuf).map_err(|e| e.to_string()))
    {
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
    let mut out = Vec::new();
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
    /// 解析した `RangeVar`（構文木の中の位置で識別する）。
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

    /// 解析の途中で触れなかったスコープ表の参照を S0 で報告する（未対応の文・位置）。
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

/// 構文木の中の `RangeVar`（`relname` を持つオブジェクト）を全部集める。
fn collect_rangevars<'v>(v: &'v Value, out: &mut Vec<&'v Value>) {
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
