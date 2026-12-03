//! Rule identifiers, packs and severities.
//!
//! Every rule has a stable, namespaced ID (`<pack>/<name>`) used in the configuration, in allow
//! comments, in the baseline and in output. IDs never change once released; a renamed rule gets a
//! new ID.

use std::collections::BTreeMap;
use std::fmt;

/// A rule. See [`Rule::id`] for the stable identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    /// The SQL could not be parsed.
    ParseError,
    /// A scoped table is referenced where querylint cannot analyze it (fail-closed).
    ScopeUnsupported,
    /// A reference to a scoped table without `scope_column = <bound value>`.
    ScopeMissingPredicate,
    /// An INSERT into a scoped table that does not store a bound value in the scope column.
    ScopeInsertUnbound,
    /// Writing to a scope column (UPDATE SET, ON CONFLICT DO UPDATE SET).
    ScopeColumnWrite,
    /// ON CONFLICT DO UPDATE whose conflict target lacks the scope column.
    ScopeConflictTarget,
    /// TRUNCATE of a scoped table.
    ScopeTruncate,
    /// DELETE without WHERE.
    SafetyDeleteWithoutWhere,
    /// UPDATE without WHERE.
    SafetyUpdateWithoutWhere,
    /// TRUNCATE in application code.
    SafetyTruncate,
    /// DROP in application code.
    SafetyDrop,
    /// `= NULL` / `<> NULL` (never true), `NOT IN (..., NULL)` (never true).
    CorrectnessNullComparison,
    /// `NOT IN (SELECT ...)` over a column that may be NULL (returns no rows once a NULL appears).
    CorrectnessNotInSubquery,
    /// LIMIT / OFFSET without ORDER BY (which rows come back is unspecified).
    CorrectnessLimitWithoutOrder,
    /// A table that no migration creates.
    SchemaUnknownTable,
    /// A column the table does not have.
    SchemaUnknownColumn,
    /// An INSERT that omits a NOT NULL column without a default.
    SchemaInsertMissingNotNull,
    /// `LIKE '%...'`: no B-tree can be used.
    PerformanceLeadingWildcardLike,
    /// A function or cast around an indexed column, without a matching expression index.
    PerformanceFunctionOnIndexedColumn,
    /// A table filtered only on columns that lead no index.
    PerformanceUnindexedFilter,
    /// SQL built by interpolating values with `format!`.
    InjectionFormatSql,
    /// SQL built at runtime in another way (cannot be checked statically).
    InjectionDynamicSql,
    /// `GRANT ALL`, or a role given SUPERUSER / CREATEROLE.
    PrivilegeGrantAll,
    /// Row-level security turned off or bypassed.
    PrivilegeRlsBypass,
    /// `SET ROLE` / `SET SESSION AUTHORIZATION` / `set_config('role', ...)`.
    PrivilegeRoleSwitch,
    /// A SECURITY DEFINER function that does not pin `search_path`.
    PrivilegeSecurityDefiner,
    /// A write to a session setting RLS trusts, outside the files allowed to.
    PrivilegeTenantContextForge,
    /// `SELECT *` / `t.*` in the result, or `RETURNING *`.
    FetchSelectStar,
    /// A read of a large table with neither WHERE nor LIMIT.
    FetchUnbounded,
    /// Rows fetched with `fetch_all` and then filtered in Rust.
    FetchFilterInApp,
    /// A query run inside a loop.
    FetchNPlusOne,
    /// `count(*)` used only to test whether a row exists.
    FetchCountForExistence,
    /// A table read without a configured required condition (e.g. `deleted_at IS NULL`).
    FilterRequiredPredicate,
    /// A sensitive column read outside the files allowed to.
    ColumnSensitiveRead,
    /// An UPDATE of a column configured as immutable.
    ColumnImmutableWrite,
    /// A LIKE pattern built from an unescaped value and `%`.
    InjectionLikeWildcard,
    /// An UPDATE that does not compare the optimistic-lock column.
    ScopeWriteWithoutVersion,
    /// SQL on a table outside the files that own it.
    BoundaryTableOwner,
    /// SQL on a scoped table run on a forbidden executor.
    BoundaryExecutor,
    /// A table without a required scope column.
    DesignTableWithoutScope,
    /// A scoped table without row-level security and a policy.
    DesignRlsMissing,
    /// A foreign key whose columns no index starts with.
    DesignFkWithoutIndex,
    /// A money-like column declared as a binary floating-point type.
    DesignMoneyAsFloat,
    /// A column declared as `timestamp` (without time zone).
    DesignTimestampWithoutTz,
    /// The number of `.bind()` calls differs from the parameters of the SQL.
    CorrectnessBindCount,
    /// FROM items with no condition linking them (a cartesian product).
    CorrectnessCartesianJoin,
    /// `BETWEEN` on a timestamp column (both ends inclusive).
    CorrectnessBetweenTimestamp,
    /// `SELECT DISTINCT` over a join.
    CorrectnessDistinctHidesJoin,
    /// `ORDER BY random()`.
    CorrectnessOrderByRandom,
    /// OFFSET pagination with a parameter or a large literal.
    PerformanceDeepOffset,
    /// `a = $1 OR b = $2` across columns of a table.
    PerformanceOrAcrossColumns,
    /// A queue-style `FOR UPDATE ... LIMIT` without `SKIP LOCKED` / `NOWAIT`.
    OpsForUpdateQueue,
    /// Two functions lock the same tables in opposite orders.
    OpsLockOrder,
}

impl Rule {
    /// Every rule, in documentation order.
    pub const ALL: &'static [Rule] = &[
        Rule::ParseError,
        Rule::ScopeUnsupported,
        Rule::ScopeMissingPredicate,
        Rule::ScopeInsertUnbound,
        Rule::ScopeColumnWrite,
        Rule::ScopeConflictTarget,
        Rule::ScopeTruncate,
        Rule::SafetyDeleteWithoutWhere,
        Rule::SafetyUpdateWithoutWhere,
        Rule::SafetyTruncate,
        Rule::SafetyDrop,
        Rule::CorrectnessNullComparison,
        Rule::CorrectnessNotInSubquery,
        Rule::CorrectnessLimitWithoutOrder,
        Rule::SchemaUnknownTable,
        Rule::SchemaUnknownColumn,
        Rule::SchemaInsertMissingNotNull,
        Rule::PerformanceLeadingWildcardLike,
        Rule::PerformanceFunctionOnIndexedColumn,
        Rule::PerformanceUnindexedFilter,
        Rule::InjectionFormatSql,
        Rule::InjectionDynamicSql,
        Rule::PrivilegeGrantAll,
        Rule::PrivilegeRlsBypass,
        Rule::PrivilegeRoleSwitch,
        Rule::PrivilegeSecurityDefiner,
        Rule::PrivilegeTenantContextForge,
        Rule::FetchSelectStar,
        Rule::FetchUnbounded,
        Rule::FetchFilterInApp,
        Rule::FetchNPlusOne,
        Rule::FetchCountForExistence,
        Rule::FilterRequiredPredicate,
        Rule::ColumnSensitiveRead,
        Rule::ColumnImmutableWrite,
        Rule::InjectionLikeWildcard,
        Rule::ScopeWriteWithoutVersion,
        Rule::BoundaryTableOwner,
        Rule::BoundaryExecutor,
        Rule::DesignTableWithoutScope,
        Rule::DesignRlsMissing,
        Rule::DesignFkWithoutIndex,
        Rule::DesignMoneyAsFloat,
        Rule::DesignTimestampWithoutTz,
        Rule::CorrectnessBindCount,
        Rule::CorrectnessCartesianJoin,
        Rule::CorrectnessBetweenTimestamp,
        Rule::CorrectnessDistinctHidesJoin,
        Rule::CorrectnessOrderByRandom,
        Rule::PerformanceDeepOffset,
        Rule::PerformanceOrAcrossColumns,
        Rule::OpsForUpdateQueue,
        Rule::OpsLockOrder,
    ];

    /// The stable identifier, e.g. `scope/missing-predicate`.
    pub fn id(self) -> &'static str {
        match self {
            Rule::ParseError => "syntax/parse-error",
            Rule::ScopeUnsupported => "scope/unsupported",
            Rule::ScopeMissingPredicate => "scope/missing-predicate",
            Rule::ScopeInsertUnbound => "scope/insert-unbound",
            Rule::ScopeColumnWrite => "scope/column-write",
            Rule::ScopeConflictTarget => "scope/conflict-target",
            Rule::ScopeTruncate => "scope/truncate",
            Rule::SafetyDeleteWithoutWhere => "safety/delete-without-where",
            Rule::SafetyUpdateWithoutWhere => "safety/update-without-where",
            Rule::SafetyTruncate => "safety/truncate",
            Rule::SafetyDrop => "safety/drop",
            Rule::CorrectnessNullComparison => "correctness/null-comparison",
            Rule::CorrectnessNotInSubquery => "correctness/not-in-subquery",
            Rule::CorrectnessLimitWithoutOrder => "correctness/limit-without-order",
            Rule::SchemaUnknownTable => "schema/unknown-table",
            Rule::SchemaUnknownColumn => "schema/unknown-column",
            Rule::SchemaInsertMissingNotNull => "schema/insert-missing-not-null",
            Rule::PerformanceLeadingWildcardLike => "performance/leading-wildcard-like",
            Rule::PerformanceFunctionOnIndexedColumn => "performance/function-on-indexed-column",
            Rule::PerformanceUnindexedFilter => "performance/unindexed-filter",
            Rule::InjectionFormatSql => "injection/format-sql",
            Rule::InjectionDynamicSql => "injection/dynamic-sql",
            Rule::PrivilegeGrantAll => "privilege/grant-all",
            Rule::PrivilegeRlsBypass => "privilege/rls-bypass",
            Rule::PrivilegeRoleSwitch => "privilege/role-switch",
            Rule::PrivilegeSecurityDefiner => "privilege/security-definer",
            Rule::PrivilegeTenantContextForge => "privilege/tenant-context-forge",
            Rule::FetchSelectStar => "fetch/select-star",
            Rule::FetchUnbounded => "fetch/unbounded",
            Rule::FetchFilterInApp => "fetch/filter-in-app",
            Rule::FetchNPlusOne => "fetch/n-plus-one",
            Rule::FetchCountForExistence => "fetch/count-for-existence",
            Rule::FilterRequiredPredicate => "filter/required-predicate",
            Rule::ColumnSensitiveRead => "column/sensitive-read",
            Rule::ColumnImmutableWrite => "column/immutable-write",
            Rule::InjectionLikeWildcard => "injection/like-wildcard",
            Rule::ScopeWriteWithoutVersion => "scope/write-without-version",
            Rule::BoundaryTableOwner => "boundary/table-owner",
            Rule::BoundaryExecutor => "boundary/executor",
            Rule::DesignTableWithoutScope => "design/table-without-scope",
            Rule::DesignRlsMissing => "design/rls-missing",
            Rule::DesignFkWithoutIndex => "design/fk-without-index",
            Rule::DesignMoneyAsFloat => "design/money-as-float",
            Rule::DesignTimestampWithoutTz => "design/timestamp-without-tz",
            Rule::CorrectnessBindCount => "correctness/bind-count",
            Rule::CorrectnessCartesianJoin => "correctness/cartesian-join",
            Rule::CorrectnessBetweenTimestamp => "correctness/between-timestamp",
            Rule::CorrectnessDistinctHidesJoin => "correctness/distinct-hides-join",
            Rule::CorrectnessOrderByRandom => "correctness/order-by-random",
            Rule::PerformanceDeepOffset => "performance/deep-offset",
            Rule::PerformanceOrAcrossColumns => "performance/or-across-columns",
            Rule::OpsForUpdateQueue => "ops/for-update-queue",
            Rule::OpsLockOrder => "ops/lock-order",
        }
    }

    /// The pack (the part of the ID before `/`).
    pub fn pack(self) -> &'static str {
        self.id().split('/').next().unwrap_or("")
    }

    /// Looks a rule up by its identifier.
    pub fn from_id(id: &str) -> Option<Rule> {
        Rule::ALL.iter().copied().find(|r| r.id() == id)
    }

    /// Whether `pattern` (a rule ID or a pack name) selects this rule.
    pub fn matches(self, pattern: &str) -> bool {
        pattern == self.id() || pattern == self.pack()
    }

    /// The severity when the configuration does not say otherwise.
    pub fn default_severity(self) -> Severity {
        match self {
            // Often intentional (`NOT IN` over a column that cannot be NULL in practice, a
            // deliberately arbitrary row), so reported without failing by default. Whether a
            // scan matters depends on table size, which a linter cannot see.
            Rule::CorrectnessNotInSubquery
            | Rule::CorrectnessLimitWithoutOrder
            | Rule::PerformanceLeadingWildcardLike
            | Rule::PerformanceFunctionOnIndexedColumn
            | Rule::PerformanceUnindexedFilter
            // Dynamic SQL is often legitimate (a query builder with bind parameters).
            | Rule::InjectionDynamicSql
            // Costs that depend on data sizes and access patterns a linter cannot see, and
            // designs that may be deliberate.
            | Rule::FetchUnbounded
            | Rule::FetchFilterInApp
            | Rule::FetchNPlusOne
            | Rule::FetchCountForExistence
            | Rule::DesignFkWithoutIndex
            | Rule::DesignTimestampWithoutTz
            | Rule::CorrectnessDistinctHidesJoin
            | Rule::CorrectnessOrderByRandom
            | Rule::PerformanceDeepOffset
            | Rule::PerformanceOrAcrossColumns
            | Rule::OpsForUpdateQueue
            | Rule::OpsLockOrder => Severity::Warn,
            _ => Severity::Error,
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl serde::Serialize for Rule {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.id())
    }
}

impl<'de> serde::Deserialize<'de> for Rule {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let id = String::deserialize(d)?;
        Rule::from_id(&id).ok_or_else(|| serde::de::Error::custom(format!("unknown rule `{id}`")))
    }
}

/// How a finding is treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Not reported.
    Off,
    /// Reported, but never fails the run and never enters the baseline.
    Warn,
    /// Reported; new findings fail the run (unless listed in the baseline).
    Error,
}

/// Severities from the `[rules]` table of the configuration: keys are rule IDs or pack names.
#[derive(Debug, Clone, Default)]
pub struct Severities {
    by_key: BTreeMap<String, Severity>,
}

impl Severities {
    /// Builds the table, rejecting keys that name no rule or pack.
    pub fn new(by_key: BTreeMap<String, Severity>) -> Result<Self, String> {
        for key in by_key.keys() {
            if !Rule::ALL.iter().any(|r| r.matches(key)) {
                return Err(format!("unknown rule or pack in [rules]: `{key}`"));
            }
        }
        Ok(Severities { by_key })
    }

    /// The effective severity: the rule's own entry, then its pack's, then the default.
    pub fn of(&self, rule: Rule) -> Severity {
        self.by_key
            .get(rule.id())
            .or_else(|| self.by_key.get(rule.pack()))
            .copied()
            .unwrap_or_else(|| rule.default_severity())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_round_trip() {
        for r in Rule::ALL {
            assert_eq!(Rule::from_id(r.id()), Some(*r));
            assert_eq!(Rule::ALL.iter().filter(|x| x.id() == r.id()).count(), 1);
            assert!(r.id().contains('/'), "{r}");
        }
        assert_eq!(Rule::from_id("scope/nope"), None);
        assert_eq!(Rule::ScopeTruncate.pack(), "scope");
        assert_eq!(Rule::ScopeTruncate.to_string(), "scope/truncate");
    }

    #[test]
    fn severities_prefer_rule_then_pack_then_default() {
        let mut m = BTreeMap::new();
        m.insert("scope".to_string(), Severity::Warn);
        m.insert("scope/truncate".to_string(), Severity::Off);
        let s = Severities::new(m).unwrap();
        assert_eq!(s.of(Rule::ScopeTruncate), Severity::Off);
        assert_eq!(s.of(Rule::ScopeMissingPredicate), Severity::Warn);
        assert_eq!(s.of(Rule::ParseError), Severity::Error);
        assert_eq!(s.of(Rule::CorrectnessLimitWithoutOrder), Severity::Warn);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let mut m = BTreeMap::new();
        m.insert("scope/typo".to_string(), Severity::Off);
        assert!(Severities::new(m).is_err());
    }

    #[test]
    fn serde_uses_ids() {
        let json = serde_json::to_string(&Rule::ScopeColumnWrite).unwrap();
        assert_eq!(json, "\"scope/column-write\"");
        let back: Rule = serde_json::from_str(&json).unwrap();
        assert_eq!(back, Rule::ScopeColumnWrite);
        assert!(serde_json::from_str::<Rule>("\"x/y\"").is_err());
    }
}
