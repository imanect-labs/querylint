//! Human-readable messages, in English (default) and Japanese.
//!
//! Findings carry a structured [`Msg`]; rendering happens at the edge, so the same finding can be
//! shown in either language and tests can match on data instead of prose.

use std::fmt::Write as _;

mod more;

/// Output language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    Ja,
}

impl Lang {
    /// Parses `en` / `ja` (also `ja_JP.UTF-8`-style locale names).
    pub fn parse(s: &str) -> Option<Lang> {
        let s = s.to_ascii_lowercase();
        if s.starts_with("ja") {
            Some(Lang::Ja)
        } else if s.starts_with("en") || s == "c" || s == "posix" {
            Some(Lang::En)
        } else {
            None
        }
    }

    /// Picks the language: the command-line flag, then the configuration, then `LC_ALL` / `LANG`,
    /// then English.
    pub fn resolve(flag: Option<Lang>, config: Option<Lang>, env: &[Option<String>]) -> Lang {
        flag.or(config)
            .or_else(|| env.iter().flatten().find_map(|v| Lang::parse(v)))
            .unwrap_or_default()
    }
}

/// The message of a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    /// The SQL could not be parsed.
    ParseError { error: String },
    /// A scoped table is referenced where the analyzer does not reach (MERGE, LOCK, ...).
    Unanalyzable { table: String },
    /// A PL/pgSQL body (DO, CREATE FUNCTION): the SQL inside is a string.
    PlpgsqlBody,
    /// A scoped table in a NATURAL JOIN.
    NaturalJoin { table: String },
    /// A column alias list on a scoped base table (`AS p(a, b, tenant_id)`).
    ColumnAlias { table: String },
    /// A scoped table reference without `column = <bound value>`.
    MissingPredicate {
        table: String,
        alias: Option<String>,
        columns: Vec<String>,
    },
    /// INSERT into a scoped table without a column list.
    InsertColumnListOmitted { table: String, columns: Vec<String> },
    /// INSERT into a scoped table whose column list has no scope column.
    InsertColumnMissing { table: String, columns: Vec<String> },
    /// INSERT storing an unbound value in a scope column.
    InsertUnbound { table: String, columns: Vec<String> },
    /// A scope column is written.
    ScopeColumnWrite { table: String, column: String },
    /// ON CONFLICT DO UPDATE whose conflict target lacks the scope column.
    ConflictTarget {
        table: String,
        target: Vec<String>,
        columns: Vec<String>,
    },
    /// ON CONFLICT ON CONSTRAINT: the conflict columns cannot be checked.
    ConflictConstraint {
        table: String,
        constraint: String,
        columns: Vec<String>,
    },
    /// TRUNCATE of a scoped table.
    Truncate { table: String },
    /// DELETE without WHERE.
    DeleteWithoutWhere { table: String },
    /// UPDATE without WHERE.
    UpdateWithoutWhere { table: String },
    /// TRUNCATE in application code.
    TruncateAny { tables: Vec<String> },
    /// DROP in application code.
    Drop { names: Vec<String> },
    /// A comparison with NULL that is never true.
    NullComparison { op: String },
    /// `NOT IN (SELECT column ...)` where the column may be NULL (`None`: could not tell which column).
    NotInSubquery { column: Option<String> },
    /// LIMIT / OFFSET without ORDER BY.
    LimitWithoutOrder,
    /// A table that no migration creates.
    UnknownTable { table: String },
    /// A column the table does not have.
    UnknownColumn { table: String, column: String },
    /// An INSERT that omits NOT NULL columns without defaults.
    InsertMissingNotNull { table: String, columns: Vec<String> },
    /// A LIKE pattern that starts with a wildcard.
    LeadingWildcardLike { column: String },
    /// A function or cast around an indexed column.
    FunctionOnIndexedColumn {
        table: String,
        column: String,
        function: String,
    },
    /// A table filtered only on columns that lead no index.
    UnindexedFilter { table: String, columns: Vec<String> },
    /// SQL built by interpolating values with `format!`.
    FormatSql,
    /// SQL built at runtime that cannot be checked.
    DynamicSql,
    /// `GRANT ALL`, SUPERUSER or CREATEROLE (`what` names which).
    GrantAll { what: String },
    /// Row-level security turned off or bypassed (`how` names the statement).
    RlsBypass { how: String },
    /// The database role is switched.
    RoleSwitch { setting: String },
    /// A SECURITY DEFINER function without a pinned `search_path`.
    SecurityDefiner { function: String },
    /// A session setting RLS trusts is written outside the allowed files.
    TenantContextForge { setting: String },
    /// `SELECT *` / `t.*` (or `RETURNING *` when `returning`).
    SelectStar { returning: bool },
    /// A large table read with neither WHERE nor LIMIT.
    Unbounded { table: String },
    /// `fetch_all` followed by filtering in Rust.
    FilterInApp,
    /// A query inside a loop.
    NPlusOne,
    /// `count(*)` used only to test existence.
    CountForExistence,
    /// A table read without a required condition.
    RequiredPredicate {
        table: String,
        filter: String,
        condition: String,
    },
    /// A sensitive column read outside the allowed files.
    SensitiveRead { table: String, column: String },
    /// An immutable column rewritten.
    ImmutableWrite { table: String, column: String },
    /// A LIKE pattern from an unescaped value.
    LikeWildcard,
    /// An UPDATE that does not compare the version column.
    WriteWithoutVersion { table: String, column: String },
    /// A table queried outside its owners.
    TableOwner { table: String },
    /// A scoped table queried on a forbidden executor.
    Executor { table: String, executor: String },
    /// A table without a required scope column.
    TableWithoutScope {
        table: String,
        scope: String,
        columns: Vec<String>,
    },
    /// A scoped table without RLS (`enabled`: RLS is on but no policy exists).
    RlsMissing {
        table: String,
        scope: String,
        enabled: bool,
    },
    /// A foreign key no index starts with.
    FkWithoutIndex {
        table: String,
        columns: Vec<String>,
        references: String,
    },
    /// A money-like column of a binary floating-point type.
    MoneyAsFloat {
        table: String,
        column: String,
        ty: String,
    },
    /// A `timestamp` column without time zone.
    TimestampWithoutTz { table: String, column: String },
    /// `.bind()` count differs from the SQL parameters.
    BindCount { binds: usize, params: usize },
    /// FROM items with no linking condition.
    CartesianJoin { tables: Vec<String> },
    /// BETWEEN on a timestamp column.
    BetweenTimestamp { column: String },
    /// SELECT DISTINCT over a join.
    DistinctHidesJoin,
    /// ORDER BY random().
    OrderByRandom,
    /// OFFSET with a parameter or a large literal.
    DeepOffset,
    /// OR across columns of a table.
    OrAcrossColumns { table: String, columns: Vec<String> },
    /// FOR UPDATE ... LIMIT without SKIP LOCKED / NOWAIT.
    ForUpdateQueue,
    /// Tables locked in the opposite order elsewhere.
    LockOrder {
        first: String,
        second: String,
        other: String,
    },
}

/// `lower(col)`, or `col::date` for a cast (`function` is then `::date`).
fn wrapped(column: &str, function: &str) -> String {
    if function.starts_with("::") {
        format!("{column}{function}")
    } else {
        format!("{function}({column})")
    }
}

fn either(cols: &[String]) -> String {
    cols.iter()
        .map(|c| format!("`{c}`"))
        .collect::<Vec<_>>()
        .join(" / ")
}

impl Msg {
    /// Renders the message.
    #[allow(clippy::too_many_lines)]
    pub fn render(&self, lang: Lang) -> String {
        use Lang::{En, Ja};
        match (self, lang) {
            (Msg::ParseError { error }, En) => format!("cannot parse the SQL: {error}"),
            (Msg::ParseError { error }, Ja) => format!("SQL を読めない: {error}"),
            (Msg::Unanalyzable { table }, En) => format!(
                "table `{table}` is referenced where it cannot be analyzed (MERGE, LOCK or other unsupported syntax)"
            ),
            (Msg::Unanalyzable { table }, Ja) => format!(
                "表 `{table}` を解析できない位置・構文で参照している（MERGE・LOCK・未対応の構文など）"
            ),
            (Msg::PlpgsqlBody, En) => {
                "the SQL inside a PL/pgSQL body (DO, CREATE FUNCTION) cannot be checked".into()
            }
            (Msg::PlpgsqlBody, Ja) => {
                "PL/pgSQL の本体（DO・CREATE FUNCTION）の中の SQL は検査できない".into()
            }
            (Msg::NaturalJoin { table }, En) => format!(
                "table `{table}` is joined with NATURAL JOIN (the join columns cannot be checked)"
            ),
            (Msg::NaturalJoin { table }, Ja) => {
                format!("表 `{table}` を NATURAL JOIN で結合している（結合列を確かめられない）")
            }
            (Msg::ColumnAlias { table }, En) => format!(
                "table `{table}` has a column alias list (which column is the scope column cannot be checked)"
            ),
            (Msg::ColumnAlias { table }, Ja) => format!(
                "表 `{table}` に列エイリアスを付けている（スコープ列の対応を確かめられない）"
            ),
            (
                Msg::MissingPredicate {
                    table,
                    alias,
                    columns,
                },
                lang,
            ) => {
                let mut s = String::new();
                let cols = either(columns);
                match (lang, alias) {
                    (En, Some(a)) => {
                        let _ = write!(s, "reference to table `{table}` (alias `{a}`)");
                    }
                    (En, None) => {
                        let _ = write!(s, "reference to table `{table}`");
                    }
                    (Ja, Some(a)) => {
                        let _ = write!(s, "表 `{table}`（別名 `{a}`）の参照");
                    }
                    (Ja, None) => {
                        let _ = write!(s, "表 `{table}` の参照");
                    }
                }
                match lang {
                    En => format!(
                        "{s} has no {cols} = <bound value> condition (only equalities that are top-level AND terms, and their propagation through joins, count)"
                    ),
                    Ja => format!(
                        "{s}に {cols} = <パラメータ> の条件が無い（AND の項にある等式と、その JOIN による伝播だけを条件とみなす）"
                    ),
                }
            }
            (Msg::InsertColumnListOmitted { table, columns }, En) => format!(
                "INSERT into `{table}` omits the column list (the value stored in {} cannot be checked)",
                either(columns)
            ),
            (Msg::InsertColumnListOmitted { table, columns }, Ja) => format!(
                "表 `{table}` への INSERT が列リストを省略している（{} に入れる値を確かめられない）",
                either(columns)
            ),
            (Msg::InsertColumnMissing { table, columns }, En) => format!(
                "INSERT into `{table}` does not set {} in its column list",
                either(columns)
            ),
            (Msg::InsertColumnMissing { table, columns }, Ja) => format!(
                "表 `{table}` への INSERT の列リストに {} が無い",
                either(columns)
            ),
            (Msg::InsertUnbound { table, columns }, En) => format!(
                "INSERT into `{table}` stores a value that is not a bound parameter in {}",
                either(columns)
            ),
            (Msg::InsertUnbound { table, columns }, Ja) => format!(
                "表 `{table}` への INSERT で {} に入れる値がパラメータ（束縛済みの値）でない",
                either(columns)
            ),
            (Msg::ScopeColumnWrite { table, column }, En) => {
                format!("scope column `{column}` of table `{table}` is overwritten")
            }
            (Msg::ScopeColumnWrite { table, column }, Ja) => {
                format!("表 `{table}` のスコープ列 `{column}` を書き換えている")
            }
            (
                Msg::ConflictTarget {
                    table,
                    target,
                    columns,
                },
                En,
            ) => format!(
                "the ON CONFLICT DO UPDATE target ({}) of table `{table}` lacks {} (it can overwrite a row of another scope)",
                target.join(", "),
                either(columns)
            ),
            (
                Msg::ConflictTarget {
                    table,
                    target,
                    columns,
                },
                Ja,
            ) => format!(
                "表 `{table}` の ON CONFLICT DO UPDATE の衝突対象（{}）に {} が無い（別スコープの行を更新し得る）",
                target.join(", "),
                either(columns)
            ),
            (
                Msg::ConflictConstraint {
                    table,
                    constraint,
                    columns,
                },
                En,
            ) => format!(
                "ON CONFLICT ON CONSTRAINT `{constraint}` of table `{table}` hides the conflict columns (name the columns so that {} can be checked)",
                either(columns)
            ),
            (
                Msg::ConflictConstraint {
                    table,
                    constraint,
                    columns,
                },
                Ja,
            ) => format!(
                "表 `{table}` の ON CONFLICT ON CONSTRAINT `{constraint}` は衝突対象の列を確かめられない（列で書けば {} を含むか判定できる）",
                either(columns)
            ),
            (Msg::Truncate { table }, En) => {
                format!("scoped table `{table}` is truncated (rows of every scope are deleted)")
            }
            (Msg::Truncate { table }, Ja) => {
                format!("スコープ表 `{table}` を TRUNCATE している（全スコープの行が消える）")
            }
            (Msg::DeleteWithoutWhere { table }, En) => {
                format!("DELETE from `{table}` has no WHERE (every row is deleted)")
            }
            (Msg::DeleteWithoutWhere { table }, Ja) => {
                format!("表 `{table}` の DELETE に WHERE が無い（全行が消える）")
            }
            (Msg::UpdateWithoutWhere { table }, En) => {
                format!("UPDATE of `{table}` has no WHERE (every row is changed)")
            }
            (Msg::UpdateWithoutWhere { table }, Ja) => {
                format!("表 `{table}` の UPDATE に WHERE が無い（全行が書き換わる）")
            }
            (Msg::TruncateAny { tables }, En) => format!(
                "TRUNCATE in application code ({}): every row is deleted",
                tables.join(", ")
            ),
            (Msg::TruncateAny { tables }, Ja) => format!(
                "アプリのコードで TRUNCATE している（{}）。全行が消える",
                tables.join(", ")
            ),
            (Msg::Drop { names }, En) => {
                format!("DROP in application code ({})", names.join(", "))
            }
            (Msg::Drop { names }, Ja) => {
                format!("アプリのコードで DROP している（{}）", names.join(", "))
            }
            (Msg::NullComparison { op }, En) => format!(
                "`{op} NULL` is never true; use `IS NULL` / `IS NOT NULL` (or IS [NOT] DISTINCT FROM)"
            ),
            (Msg::NullComparison { op }, Ja) => format!(
                "`{op} NULL` は決して真にならない。`IS NULL` / `IS NOT NULL`（か IS [NOT] DISTINCT FROM）を使う"
            ),
            (Msg::NotInSubquery { column }, En) => format!(
                "NOT IN (SELECT {}...) returns no rows as soon as the subquery yields a NULL; use NOT EXISTS, or select a NOT NULL column",
                column.as_deref().map_or(String::new(), |c| format!("{c} "))
            ),
            (Msg::NotInSubquery { column }, Ja) => format!(
                "NOT IN (SELECT {}...) はサブクエリが NULL を 1 つでも返すと 0 件になる。NOT EXISTS を使うか、NOT NULL の列を選ぶ",
                column.as_deref().map_or(String::new(), |c| format!("{c} "))
            ),
            (Msg::LimitWithoutOrder, En) => {
                "LIMIT / OFFSET without ORDER BY: which rows come back is unspecified".into()
            }
            (Msg::LimitWithoutOrder, Ja) => {
                "ORDER BY の無い LIMIT / OFFSET（どの行が返るかは決まらない）".into()
            }
            (Msg::LeadingWildcardLike { column }, En) => format!(
                "a LIKE pattern on `{column}` starts with a wildcard, so no B-tree index can be used (a pg_trgm GIN/GiST index can)"
            ),
            (Msg::LeadingWildcardLike { column }, Ja) => format!(
                "`{column}` の LIKE パターンがワイルドカードで始まるため B-tree 索引が使えない（pg_trgm の GIN/GiST 索引なら使える）"
            ),
            (Msg::FunctionOnIndexedColumn { table, column, function }, En) => format!(
                "`{}` prevents the index on `{table}.{column}` from being used; compare the bare column or add an index on the expression",
                wrapped(column, function)
            ),
            (Msg::FunctionOnIndexedColumn { table, column, function }, Ja) => format!(
                "`{}` と包んでいるため `{table}.{column}` の索引が使えない。列のまま比較するか、式に索引を張る",
                wrapped(column, function)
            ),
            (Msg::UnindexedFilter { table, columns }, En) => format!(
                "`{table}` is filtered on {} but no index starts with {}; this scans the whole table",
                either(columns).replace(" / ", ", "),
                if columns.len() == 1 { "it" } else { "any of them" }
            ),
            (Msg::UnindexedFilter { table, columns }, Ja) => format!(
                "`{table}` を {} で絞っているが、これらで始まる索引が無いため全件走査になる",
                either(columns).replace(" / ", "・")
            ),
            (Msg::FormatSql, En) => "SQL is built by interpolating values with `format!`; pass values as bind parameters ($1, ...). If only trusted identifiers are interpolated, allow this call with the reason".into(),
            (Msg::FormatSql, Ja) => "`format!` で値を埋め込んで SQL を組み立てている。値はバインド引数（$1, ...）で渡す。信頼できる識別子だけを埋め込んでいるなら、理由を書いて allow する".into(),
            (Msg::DynamicSql, En) => "SQL built at runtime cannot be checked; use a literal or a `const`, or allow this call with the reason".into(),
            (Msg::DynamicSql, Ja) => "実行時に組み立てた SQL は検査できない。リテラルか `const` にするか、理由を書いて allow する".into(),
            (Msg::UnknownTable { table }, En) => {
                format!("table `{table}` is not created by any migration")
            }
            (Msg::UnknownTable { table }, Ja) => {
                format!("表 `{table}` はどの migration でも作られていない")
            }
            (Msg::UnknownColumn { table, column }, En) => {
                format!("table `{table}` has no column `{column}`")
            }
            (Msg::UnknownColumn { table, column }, Ja) => {
                format!("表 `{table}` に列 `{column}` は無い")
            }
            (Msg::InsertMissingNotNull { table, columns }, En) => format!(
                "INSERT into `{table}` omits {}, which are NOT NULL without a default (the INSERT fails)",
                either(columns).replace(" / ", ", ")
            ),
            (Msg::InsertMissingNotNull { table, columns }, Ja) => format!(
                "表 `{table}` への INSERT が {} を入れていない（NOT NULL で既定値が無いので失敗する）",
                either(columns).replace(" / ", "・")
            ),
            (m, lang) => more::render(m, lang),
        }
    }
}

/// Text printed by the command-line tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Text<'a> {
    Summary {
        tables: usize,
        scoped: &'a [(String, usize)],
        files: usize,
        sites: usize,
        dynamic: usize,
        allowed: usize,
        findings: usize,
    },
    BaselineWritten {
        count: usize,
        path: &'a str,
    },
    Clean {
        baseline: usize,
    },
    Stale {
        path: &'a str,
        rule: &'a str,
        scope: &'a str,
        table: &'a str,
    },
    Failed {
        new: usize,
        stale: usize,
    },
}

/// A problem that does not stop the run (an input file could not be read).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// A DDL statement could not be parsed; it was skipped.
    Ddl { file: String, error: String },
    /// A DDL file could not be parsed nor split into statements; it was skipped.
    DdlUnsplittable { file: String, error: String },
    /// A Rust source could not be parsed; it was skipped.
    Rust { file: String, error: String },
}

impl Warning {
    /// Renders the warning (prefixed with the file).
    pub fn render(&self, lang: Lang) -> String {
        use Lang::{En, Ja};
        match (self, lang) {
            (Warning::Ddl { file, error }, En) => format!("{file}: cannot read DDL: {error}"),
            (Warning::Ddl { file, error }, Ja) => format!("{file}: DDL を読めない: {error}"),
            (Warning::DdlUnsplittable { file, error }, En) => {
                format!("{file}: cannot read DDL (nor split it into statements): {error}")
            }
            (Warning::DdlUnsplittable { file, error }, Ja) => {
                format!("{file}: DDL を読めない（文に分けることもできない）: {error}")
            }
            (Warning::Rust { file, error }, En) => {
                format!("{file}: cannot parse Rust source: {error}")
            }
            (Warning::Rust { file, error }, Ja) => {
                format!("{file}: Rust ソースを読めない: {error}")
            }
        }
    }

    /// Sets the file the warning is about.
    #[must_use]
    pub fn in_file(self, path: &str) -> Warning {
        let file = path.to_string();
        match self {
            Warning::Ddl { error, .. } => Warning::Ddl { file, error },
            Warning::DdlUnsplittable { error, .. } => Warning::DdlUnsplittable { file, error },
            Warning::Rust { error, .. } => Warning::Rust { file, error },
        }
    }
}

impl Text<'_> {
    /// Renders the text.
    pub fn render(&self, lang: Lang) -> String {
        use Lang::{En, Ja};
        match (self, lang) {
            (
                Text::Summary {
                    tables,
                    scoped,
                    files,
                    sites,
                    dynamic,
                    allowed,
                    findings,
                },
                lang,
            ) => {
                let scoped: Vec<String> = scoped.iter().map(|(n, c)| format!("{n} {c}")).collect();
                let scoped = scoped.join(" / ");
                match lang {
                    En => format!(
                        "{}, {}, {} ({dynamic} dynamic), {allowed} allowed, {}",
                        plural(*tables, "table") + &format!(" (scoped: {scoped})"),
                        plural(*files, "file"),
                        plural(*sites, "query"),
                        plural(*findings, "finding"),
                    ),
                    Ja => format!(
                        "表 {tables}（スコープ表: {scoped}）・ファイル {files}・SQL {sites}（動的 {dynamic}）・注記で除外 {allowed}・指摘 {findings}"
                    ),
                }
            }
            (Text::BaselineWritten { count, path }, En) => {
                format!("baseline rewritten: {count} findings -> {path}")
            }
            (Text::BaselineWritten { count, path }, Ja) => {
                format!("ベースラインを書き直した: {count} 件 → {path}")
            }
            (Text::Clean { baseline }, En) => {
                format!("✅ no new findings (baseline: {baseline})")
            }
            (Text::Clean { baseline }, Ja) => {
                format!("✅ 新しい指摘なし（ベースライン {baseline} 件）")
            }
            (
                Text::Stale {
                    path,
                    rule,
                    scope,
                    table,
                },
                En,
            ) => format!(
                "stale: {path} [{rule}{}] `{table}` is in the baseline but no longer reported (remove it with --update-baseline)",
                scope_suffix(scope)
            ),
            (
                Text::Stale {
                    path,
                    rule,
                    scope,
                    table,
                },
                Ja,
            ) => format!(
                "stale: {path} [{rule}{}] `{table}`（ベースラインにあるがもう出ない。--update-baseline で消す）",
                scope_suffix(scope)
            ),
            (Text::Failed { new, stale }, En) => format!(
                "❌ {} and {}. Add the missing condition, or, if the query is a legitimate exception, write `// querylint: allow(<rule>) <reason>` within the 3 lines above the call. Remove fixed findings with --update-baseline.",
                plural(*new, "new finding"),
                plural(*stale, "stale baseline entry"),
            ),
            (Text::Failed { new, stale }, Ja) => format!(
                "❌ 新しい指摘 {new} 件・消えた指摘 {stale} 件。条件を足すか、正当な例外なら呼び出しの直前 3 行以内に `// querylint: allow(<規則>) <理由>` を書く。直した指摘は --update-baseline でベースラインから消す。"
            ),
        }
    }
}

/// `1 file` / `2 files` / `1 query` / `2 queries`.
fn plural(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else if let Some(stem) = noun
        .strip_suffix('y')
        .filter(|s| !s.ends_with(['a', 'e', 'o', 'u']))
    {
        format!("{n} {stem}ies")
    } else {
        format!("{n} {noun}s")
    }
}

fn scope_suffix(scope: &str) -> String {
    if scope.is_empty() {
        String::new()
    } else {
        format!("/{scope}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_resolution_order() {
        let env = [None, Some("ja_JP.UTF-8".to_string())];
        assert_eq!(
            Lang::resolve(Some(Lang::En), Some(Lang::Ja), &env),
            Lang::En
        );
        assert_eq!(Lang::resolve(None, Some(Lang::En), &env), Lang::En);
        assert_eq!(Lang::resolve(None, None, &env), Lang::Ja);
        assert_eq!(Lang::resolve(None, None, &[Some("de_DE".into())]), Lang::En);
        assert_eq!(Lang::resolve(None, None, &[]), Lang::En);
        assert_eq!(Lang::parse("C"), Some(Lang::En));
        assert_eq!(Lang::parse("fr"), None);
    }

    fn all_messages() -> Vec<Msg> {
        let t = || "t".to_string();
        let c = || vec!["tenant_id".to_string()];
        vec![
            Msg::ParseError { error: "e".into() },
            Msg::Unanalyzable { table: t() },
            Msg::PlpgsqlBody,
            Msg::NaturalJoin { table: t() },
            Msg::ColumnAlias { table: t() },
            Msg::MissingPredicate {
                table: t(),
                alias: Some("a".into()),
                columns: c(),
            },
            Msg::MissingPredicate {
                table: t(),
                alias: None,
                columns: c(),
            },
            Msg::InsertColumnListOmitted {
                table: t(),
                columns: c(),
            },
            Msg::InsertColumnMissing {
                table: t(),
                columns: c(),
            },
            Msg::InsertUnbound {
                table: t(),
                columns: c(),
            },
            Msg::ScopeColumnWrite {
                table: t(),
                column: "tenant_id".into(),
            },
            Msg::ConflictTarget {
                table: t(),
                target: vec!["id".into()],
                columns: c(),
            },
            Msg::ConflictConstraint {
                table: t(),
                constraint: "k".into(),
                columns: c(),
            },
            Msg::Truncate { table: t() },
            Msg::DeleteWithoutWhere { table: t() },
            Msg::UpdateWithoutWhere { table: t() },
            Msg::TruncateAny { tables: vec![t()] },
            Msg::Drop { names: vec![t()] },
            Msg::NullComparison { op: "=".into() },
            Msg::NotInSubquery {
                column: Some("c".into()),
            },
            Msg::NotInSubquery { column: None },
            Msg::LimitWithoutOrder,
            Msg::UnknownTable { table: t() },
            Msg::UnknownColumn {
                table: t(),
                column: "c".into(),
            },
            Msg::InsertMissingNotNull {
                table: t(),
                columns: c(),
            },
            Msg::LeadingWildcardLike { column: "c".into() },
            Msg::FunctionOnIndexedColumn {
                table: t(),
                column: "c".into(),
                function: "lower".into(),
            },
            Msg::UnindexedFilter {
                table: t(),
                columns: c(),
            },
            Msg::FormatSql,
            Msg::DynamicSql,
        ]
        .into_iter()
        .chain(more::samples())
        .collect()
    }

    #[test]
    fn every_message_renders_in_both_languages() {
        for m in all_messages() {
            let en = m.render(Lang::En);
            let ja = m.render(Lang::Ja);
            assert!(en.is_ascii(), "English message has non-ASCII text: {en}");
            assert_ne!(en, ja);
            assert!(!ja.is_ascii(), "Japanese message looks untranslated: {ja}");
        }
    }

    #[test]
    fn no_doubled_backticks_and_proper_plurals() {
        for m in all_messages() {
            for lang in [Lang::En, Lang::Ja] {
                let r = m.render(lang);
                assert!(!r.contains("``"), "{r}");
            }
        }
        assert_eq!(plural(1, "file"), "1 file");
        assert_eq!(plural(2, "query"), "2 queries");
        assert_eq!(
            plural(0, "stale baseline entry"),
            "0 stale baseline entries"
        );
        assert_eq!(plural(3, "key"), "3 keys");
    }

    #[test]
    fn texts_render_in_both_languages() {
        let scoped = [("tenant".to_string(), 3)];
        let texts = [
            Text::Summary {
                tables: 1,
                scoped: &scoped,
                files: 2,
                sites: 3,
                dynamic: 0,
                allowed: 1,
                findings: 2,
            },
            Text::BaselineWritten {
                count: 1,
                path: "b.json",
            },
            Text::Clean { baseline: 0 },
            Text::Stale {
                path: "p",
                rule: "scope/truncate",
                scope: "tenant",
                table: "t",
            },
            Text::Stale {
                path: "p",
                rule: "syntax/parse-error",
                scope: "",
                table: "",
            },
            Text::Failed { new: 1, stale: 0 },
        ];
        for t in texts {
            assert_ne!(t.render(Lang::En), t.render(Lang::Ja));
        }
        let e = || "e".to_string();
        for w in [
            Warning::Ddl {
                file: String::new(),
                error: e(),
            },
            Warning::DdlUnsplittable {
                file: String::new(),
                error: e(),
            },
            Warning::Rust {
                file: String::new(),
                error: e(),
            },
        ] {
            let w = w.in_file("m.sql");
            assert!(w.render(Lang::En).starts_with("m.sql: "));
            assert_ne!(w.render(Lang::En), w.render(Lang::Ja));
        }
    }
}
