//! Project policy: what the rules that depend on a project's own conventions need to know
//! (`[policy]` in the configuration). Each rule that reads a setting is inactive until the
//! setting is given.
//!
//! Patterns: table and column patterns use `*` (any run of characters); path patterns are
//! relative to the repository root and use `*` (within one path component), `**` (any number of
//! components) and `?`.

use std::collections::BTreeMap;

use serde_json::Value;

/// `[policy]` of the configuration.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Tables read only with a WHERE or a LIMIT (`fetch/unbounded`).
    #[serde(default)]
    pub large_tables: Vec<String>,
    /// `"table.column"` → files allowed to read it (`column/sensitive-read`).
    #[serde(default)]
    pub sensitive_columns: BTreeMap<String, Vec<String>>,
    /// `"column"` or `"table.column"` never rewritten by UPDATE (`column/immutable-write`).
    #[serde(default)]
    pub immutable_columns: Vec<String>,
    /// `"column"` or `"table.column"` of optimistic locks (`scope/write-without-version`).
    #[serde(default)]
    pub version_columns: Vec<String>,
    /// Table pattern → files allowed to query it (`boundary/table-owner`).
    #[serde(default)]
    pub table_owners: BTreeMap<String, Vec<String>>,
    /// Conditions every read of some tables must carry (`filter/required-predicate`).
    #[serde(default, rename = "required_filter")]
    pub required_filters: Vec<RequiredFilter>,
    /// Executors forbidden for the tables of a scope (`boundary/executor`).
    #[serde(default, rename = "executor")]
    pub executors: Vec<ExecutorRule>,
    /// Session settings row-level security trusts (`privilege/tenant-context-forge`).
    #[serde(default)]
    pub tenant_context: Option<TenantContext>,
    /// Scopes every table must have a column of (`design/table-without-scope`).
    #[serde(default)]
    pub tables_require_scope: Vec<String>,
    /// Scopes whose tables must enable row-level security (`design/rls-missing`).
    #[serde(default)]
    pub scopes_require_rls: Vec<String>,
    /// Column-name patterns that hold money (`design/money-as-float`); a built-in list if absent.
    #[serde(default)]
    pub money_columns: Option<Vec<String>>,
}

/// A condition every read of the tables with `column` must carry.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredFilter {
    /// Name shown in reports (`soft-delete`).
    pub name: String,
    /// Tables with this column are subject to the filter.
    pub column: String,
    /// The condition, written with the bare column (`deleted_at IS NULL`).
    pub condition: String,
    /// Tables exempt (table → reason).
    #[serde(default)]
    pub exclude_tables: BTreeMap<String, String>,
}

/// Executors forbidden for the tables of a scope.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorRule {
    /// Scope name (its scoped tables are subject to the rule).
    pub scope: String,
    /// Last identifier of the forbidden executor expressions (`pool` matches `&self.pool`).
    pub forbidden: Vec<String>,
}

/// Session settings row-level security trusts, and the files allowed to set them.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantContext {
    pub settings: Vec<String>,
    #[serde(default)]
    pub allowed: Vec<String>,
}

/// Built-in money-like column patterns.
const MONEY: &[&str] = &[
    "price",
    "*_price",
    "price_*",
    "amount",
    "*_amount",
    "amount_*",
    "cost",
    "*_cost",
    "cost_*",
    "fee",
    "*_fee",
    "fees",
    "total",
    "*_total",
    "subtotal",
    "balance",
    "*_balance",
    "salary",
    "budget",
    "*_budget",
    "revenue",
    "*_usd",
    "*_jpy",
    "*_eur",
];

impl Policy {
    /// Checks what can be checked before running (the required-filter conditions parse).
    pub fn validate(&self) -> Result<(), String> {
        for f in &self.required_filters {
            if condition_tree(&f.condition).is_none() {
                return Err(format!(
                    "[[policy.required_filter]] `{}`: cannot parse the condition `{}`",
                    f.name, f.condition
                ));
            }
        }
        Ok(())
    }

    /// Whether the table matches `large_tables`.
    pub fn is_large(&self, table: &str) -> bool {
        self.large_tables.iter().any(|p| matches_name(p, table))
    }

    /// The allowed paths of the sensitive column, if it is one: those of every matching pattern,
    /// so a specific entry adds to a wildcard one instead of being shadowed by it.
    pub fn sensitive(&self, table: &str, column: &str) -> Option<Vec<String>> {
        union(
            self.sensitive_columns
                .iter()
                .filter(|(k, _)| matches_column(k, table, column)),
        )
    }

    pub fn is_immutable(&self, table: &str, column: &str) -> bool {
        self.immutable_columns
            .iter()
            .any(|k| matches_column(k, table, column))
    }

    /// Version columns of the table among its columns.
    pub fn version_column<'c>(&self, table: &str, columns: &'c [String]) -> Option<&'c str> {
        columns
            .iter()
            .find(|c| {
                self.version_columns
                    .iter()
                    .any(|k| matches_column(k, table, c))
            })
            .map(String::as_str)
    }

    /// The owners of the table (`None` when no pattern names it), from every matching pattern.
    pub fn owners(&self, table: &str) -> Option<Vec<String>> {
        union(
            self.table_owners
                .iter()
                .filter(|(k, _)| matches_name(k, table)),
        )
    }

    pub fn is_money(&self, column: &str) -> bool {
        match &self.money_columns {
            Some(list) => list.iter().any(|p| matches_name(p, column)),
            None => MONEY.iter().any(|p| matches_name(p, column)),
        }
    }
}

/// The paths of all the entries, `None` when there are none.
fn union<'p>(entries: impl Iterator<Item = (&'p String, &'p Vec<String>)>) -> Option<Vec<String>> {
    let mut out: Option<Vec<String>> = None;
    for (_, paths) in entries {
        let all = out.get_or_insert_with(Vec::new);
        for p in paths {
            if !all.contains(p) {
                all.push(p.clone());
            }
        }
    }
    out
}

/// `column` (any table) or `table.column`, each part a name pattern.
fn matches_column(key: &str, table: &str, column: &str) -> bool {
    match key.rsplit_once('.') {
        Some((t, c)) => matches_name(t, table) && matches_name(c, column),
        None => matches_name(key, column),
    }
}

/// A name pattern (`*` matches any run of characters), case-insensitive.
pub fn matches_name(pattern: &str, name: &str) -> bool {
    fn go(p: &[u8], n: &[u8]) -> bool {
        match p.split_first() {
            None => n.is_empty(),
            Some((b'*', rest)) => (0..=n.len()).any(|i| go(rest, &n[i..])),
            Some((c, rest)) => n
                .split_first()
                .is_some_and(|(d, nrest)| c.eq_ignore_ascii_case(d) && go(rest, nrest)),
        }
    }
    go(pattern.as_bytes(), name.as_bytes())
}

/// A path pattern: `**` matches any number of components, `*` any run within one, `?` one
/// character.
pub fn matches_path(pattern: &str, path: &str) -> bool {
    fn go(p: &[u8], n: &[u8]) -> bool {
        if let Some(rest) = p.strip_prefix(b"**/") {
            return go(rest, n)
                || n.iter()
                    .position(|&c| c == b'/')
                    .is_some_and(|i| go(p, &n[i + 1..]));
        }
        if p == b"**" {
            return true;
        }
        match p.split_first() {
            None => n.is_empty(),
            Some((b'*', rest)) => (0..=n.len())
                .take_while(|&i| i == 0 || n[i - 1] != b'/')
                .any(|i| go(rest, &n[i..])),
            Some((b'?', rest)) => n
                .split_first()
                .is_some_and(|(&d, nrest)| d != b'/' && go(rest, nrest)),
            Some((c, rest)) => n
                .split_first()
                .is_some_and(|(d, nrest)| c == d && go(rest, nrest)),
        }
    }
    go(pattern.as_bytes(), path.as_bytes())
}

/// Whether any pattern matches the path.
pub fn path_allowed(patterns: &[String], path: &str) -> bool {
    patterns.iter().any(|p| matches_path(p, path))
}

/// The condition of a required filter as a normalized tree (see [`normalize`]).
pub(crate) fn condition_tree(condition: &str) -> Option<Value> {
    let parsed = pg_query::parse(&format!("SELECT 1 WHERE {condition}")).ok()?;
    let tree = serde_json::to_value(&parsed.protobuf).ok()?;
    let mut cond = tree
        .get("stmts")?
        .get(0)?
        .get("stmt")?
        .get("node")?
        .get("SelectStmt")?
        .get("where_clause")?
        .clone();
    if cond.is_null() {
        return None;
    }
    normalize(&mut cond);
    Some(cond)
}

/// Drops locations and column qualifiers, so `p.deleted_at IS NULL` written anywhere equals
/// `deleted_at IS NULL`.
pub(crate) fn normalize(v: &mut Value) {
    match v {
        Value::Object(m) => {
            m.remove("location");
            if let Some(Value::Array(fields)) = m.get_mut("fields") {
                if fields.len() > 1 {
                    let last = fields.pop();
                    fields.clear();
                    fields.extend(last);
                }
            }
            if let Some(Value::String(s)) = m.get_mut("sval") {
                *s = s.to_lowercase();
            }
            for child in m.values_mut() {
                normalize(child);
            }
        }
        Value::Array(items) => {
            for child in items {
                normalize(child);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_patterns() {
        assert!(matches_name("*_price", "unit_price"));
        assert!(matches_name("audit_*", "AUDIT_log"));
        assert!(!matches_name("price", "prices"));
        assert!(matches_column(
            "users.password_hash",
            "users",
            "password_hash"
        ));
        assert!(matches_column("created_at", "any", "created_at"));
        assert!(!matches_column("users.token", "sessions", "token"));
    }

    #[test]
    fn path_patterns() {
        assert!(matches_path("crates/auth/**", "crates/auth/src/lib.rs"));
        assert!(matches_path("**/db.rs", "a/b/db.rs"));
        assert!(matches_path("**/db.rs", "db.rs"));
        assert!(matches_path("crates/*/src/db.rs", "crates/x/src/db.rs"));
        assert!(!matches_path("crates/*/db.rs", "crates/x/src/db.rs"));
        assert!(matches_path("src/?.rs", "src/a.rs"));
        assert!(!matches_path("src/a.rs", "src/b.rs"));
    }

    #[test]
    fn conditions_normalize() {
        let a = condition_tree("deleted_at IS NULL");
        let b = condition_tree("p.Deleted_At IS NULL");
        assert!(a.is_some());
        assert_eq!(a, b);
        assert!(condition_tree("IS NULL").is_none());
        let p = Policy {
            required_filters: vec![RequiredFilter {
                name: "x".into(),
                column: "c".into(),
                condition: "((".into(),
                exclude_tables: BTreeMap::new(),
            }],
            ..Policy::default()
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn lookups() {
        let mut p = Policy {
            large_tables: vec!["audit_*".into()],
            immutable_columns: vec!["created_at".into(), "users.email".into()],
            version_columns: vec!["version".into()],
            ..Policy::default()
        };
        p.sensitive_columns
            .insert("users.password_hash".into(), vec!["auth/**".into()]);
        p.table_owners
            .insert("billing_*".into(), vec!["billing/**".into()]);
        assert!(p.is_large("audit_log") && !p.is_large("users"));
        assert!(p.sensitive("users", "password_hash").is_some());
        // A specific entry adds to the wildcard one, whichever sorts first.
        p.table_owners
            .insert("billing_reports".into(), vec!["reports/**".into()]);
        assert_eq!(
            p.owners("billing_reports").unwrap(),
            vec!["billing/**".to_string(), "reports/**".to_string()]
        );
        p.sensitive_columns
            .insert("users.*".into(), vec!["admin/**".into()]);
        assert_eq!(p.sensitive("users", "password_hash").unwrap().len(), 2);
        assert!(p.is_immutable("x", "created_at") && p.is_immutable("users", "email"));
        assert!(!p.is_immutable("orgs", "email"));
        let cols = vec!["id".to_string(), "version".to_string()];
        assert_eq!(p.version_column("t", &cols), Some("version"));
        assert!(p.owners("billing_invoices").is_some() && p.owners("users").is_none());
        assert!(p.is_money("unit_price") && !p.is_money("name"));
        p.money_columns = Some(vec!["yen".into()]);
        assert!(p.is_money("yen") && !p.is_money("price"));
        assert!(path_allowed(&["auth/**".to_string()], "auth/a.rs"));
    }
}
