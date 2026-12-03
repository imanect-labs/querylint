//! Messages of the rule packs added in 0.3 (privilege, fetch, filter, column, boundary, design,
//! ops, and the later correctness / performance / scope / injection rules).

use super::{Lang, Msg};

fn list(cols: &[String], sep: &str) -> String {
    cols.iter()
        .map(|c| format!("`{c}`"))
        .collect::<Vec<_>>()
        .join(sep)
}

/// Renders the messages `Msg::render` delegates here.
#[allow(clippy::too_many_lines)]
pub(super) fn render(m: &Msg, lang: Lang) -> String {
    use Lang::{En, Ja};
    match (m, lang) {
        (Msg::GrantAll { what }, En) => format!(
            "`{what}` grants every privilege; grant only the privileges the role needs"
        ),
        (Msg::GrantAll { what }, Ja) => format!(
            "`{what}` は全権限を与える。ロールに要る権限だけを付ける"
        ),
        (Msg::RlsBypass { how }, En) => format!(
            "`{how}` turns row-level security off or lets it be bypassed, so policies no longer protect the rows"
        ),
        (Msg::RlsBypass { how }, Ja) => format!(
            "`{how}` は行レベルセキュリティを無効化・迂回するため、ポリシで行が守られなくなる"
        ),
        (Msg::RoleSwitch { setting }, En) => format!(
            "`{setting}` switches the database role mid-session; connect as the role you need instead"
        ),
        (Msg::RoleSwitch { setting }, Ja) => format!(
            "`{setting}` でセッション途中に DB ロールを切り替えている。必要なロールで接続する"
        ),
        (Msg::SecurityDefiner { function }, En) => format!(
            "SECURITY DEFINER function `{function}` does not pin `search_path` (add `SET search_path = ...`), so a caller can make it run their own objects with the owner's rights"
        ),
        (Msg::SecurityDefiner { function }, Ja) => format!(
            "SECURITY DEFINER 関数 `{function}` が `search_path` を固定していない（`SET search_path = ...` を付ける）。呼び出し側のオブジェクトが所有者権限で実行され得る"
        ),
        (Msg::TenantContextForge { setting }, En) => format!(
            "`{setting}` is trusted by row-level security; set it only in the files allowed to (policy.tenant_context.allowed)"
        ),
        (Msg::TenantContextForge { setting }, Ja) => format!(
            "`{setting}` は行レベルセキュリティが信頼する設定値。許可したファイル（policy.tenant_context.allowed）以外で書かない"
        ),
        (Msg::SelectStar { returning: false }, En) => {
            "`SELECT *` returns every column, including ones added later (secrets too); list the columns you need".into()
        }
        (Msg::SelectStar { returning: false }, Ja) => {
            "`SELECT *` は後から足された列（秘密情報も）まで返す。要る列を列挙する".into()
        }
        (Msg::SelectStar { returning: true }, En) => {
            "`RETURNING *` returns every column, including ones added later (secrets too); list the columns you need".into()
        }
        (Msg::SelectStar { returning: true }, Ja) => {
            "`RETURNING *` は後から足された列（秘密情報も）まで返す。要る列を列挙する".into()
        }
        (Msg::Unbounded { table }, En) => format!(
            "`{table}` is a large table read with neither WHERE nor LIMIT; it returns every row"
        ),
        (Msg::Unbounded { table }, Ja) => format!(
            "大きな表 `{table}` を WHERE も LIMIT も無しに読んでいる（全行が返る）"
        ),
        (Msg::FilterInApp, En) => {
            "every row is fetched (`fetch_all`) and then filtered in Rust; filter in the WHERE clause".into()
        }
        (Msg::FilterInApp, Ja) => {
            "全行を取得（`fetch_all`）してから Rust で絞っている。WHERE で絞る".into()
        }
        (Msg::NPlusOne, En) => {
            "a query runs once per loop iteration (N+1); fetch or write the rows in one query (`= ANY($1)`, `UNNEST`)".into()
        }
        (Msg::NPlusOne, Ja) => {
            "ループの 1 回ごとにクエリを発行している（N+1）。1 本のクエリにまとめる（`= ANY($1)`、`UNNEST`）".into()
        }
        (Msg::CountForExistence, En) => {
            "`count(*)` is only compared with 0; `SELECT EXISTS (...)` stops at the first row".into()
        }
        (Msg::CountForExistence, Ja) => {
            "`count(*)` を 0 と比べているだけ。`SELECT EXISTS (...)` なら最初の 1 行で止まる".into()
        }
        (Msg::RequiredPredicate { table, filter, condition }, En) => format!(
            "`{table}` is read without `{condition}` (required filter `{filter}`)"
        ),
        (Msg::RequiredPredicate { table, filter, condition }, Ja) => format!(
            "`{table}` を `{condition}` 無しで読んでいる（必須条件 `{filter}`）"
        ),
        (Msg::SensitiveRead { table, column }, En) => format!(
            "`{table}.{column}` is sensitive and may be read only by the files allowed to (policy.sensitive_columns)"
        ),
        (Msg::SensitiveRead { table, column }, Ja) => format!(
            "`{table}.{column}` は機微な列で、許可したファイル（policy.sensitive_columns）以外では読まない"
        ),
        (Msg::ImmutableWrite { table, column }, En) => {
            format!("`{table}.{column}` is immutable and must not be rewritten")
        }
        (Msg::ImmutableWrite { table, column }, Ja) => {
            format!("`{table}.{column}` は書き換えてはいけない列")
        }
        (Msg::LikeWildcard, En) => {
            "a LIKE pattern is built from a value and `%`; `%` and `_` in the value act as wildcards unless escaped (`replace` them and add `ESCAPE`)".into()
        }
        (Msg::LikeWildcard, Ja) => {
            "値と `%` から LIKE パターンを組み立てている。値の `%`・`_` もワイルドカードになるのでエスケープする（`replace` して `ESCAPE` を付ける）".into()
        }
        (Msg::WriteWithoutVersion { table, column }, En) => format!(
            "UPDATE of `{table}` does not compare `{column}` in WHERE, so a concurrent update is silently overwritten"
        ),
        (Msg::WriteWithoutVersion { table, column }, Ja) => format!(
            "`{table}` の UPDATE が WHERE で `{column}` を比べていない（同時更新を黙って上書きする）"
        ),
        (Msg::TableOwner { table }, En) => format!(
            "`{table}` belongs to another module (policy.table_owners); go through its owner"
        ),
        (Msg::TableOwner { table }, Ja) => format!(
            "`{table}` は別モジュールの持ち物（policy.table_owners）。所有モジュールを経由する"
        ),
        (Msg::Executor { table, executor }, En) => format!(
            "`{table}` is queried on `{executor}`, an executor forbidden for its scope (policy.executor)"
        ),
        (Msg::Executor { table, executor }, Ja) => format!(
            "`{table}` を、そのスコープで禁じた実行器 `{executor}` で実行している（policy.executor）"
        ),
        (Msg::TableWithoutScope { table, scope, columns }, En) => format!(
            "table `{table}` has no {scope} column ({}); add one or exclude the table with the reason",
            list(columns, " / ")
        ),
        (Msg::TableWithoutScope { table, scope, columns }, Ja) => format!(
            "表 `{table}` に {scope} の列（{}）が無い。列を足すか、理由を書いて除外する",
            list(columns, "・")
        ),
        (Msg::RlsMissing { table, scope, enabled: false }, En) => format!(
            "{scope}-scoped table `{table}` does not enable row-level security (and needs a policy)"
        ),
        (Msg::RlsMissing { table, scope, enabled: false }, Ja) => format!(
            "{scope} スコープの表 `{table}` が行レベルセキュリティを有効にしていない（ポリシも要る）"
        ),
        (Msg::RlsMissing { table, scope, enabled: true }, En) => format!(
            "{scope}-scoped table `{table}` enables row-level security but has no policy"
        ),
        (Msg::RlsMissing { table, scope, enabled: true }, Ja) => format!(
            "{scope} スコープの表 `{table}` は行レベルセキュリティを有効にしているがポリシが無い"
        ),
        (Msg::FkWithoutIndex { table, columns, references }, En) => format!(
            "foreign key `{table}` ({}) referencing `{references}` has no index starting with its columns; deletes and updates on `{references}` scan `{table}`",
            list(columns, ", ")
        ),
        (Msg::FkWithoutIndex { table, columns, references }, Ja) => format!(
            "外部キー `{table}`（{}）→ `{references}` の列で始まる索引が無い。`{references}` の削除・更新のたびに `{table}` を全件走査する",
            list(columns, "・")
        ),
        (Msg::MoneyAsFloat { table, column, ty }, En) => format!(
            "`{table}.{column}` looks like money but is `{ty}` (binary floating point rounds); use numeric or an integer of the smallest unit"
        ),
        (Msg::MoneyAsFloat { table, column, ty }, Ja) => format!(
            "`{table}.{column}` は金額らしいが `{ty}`（2 進浮動小数で丸め誤差が出る）。numeric か最小単位の整数にする"
        ),
        (Msg::TimestampWithoutTz { table, column }, En) => format!(
            "`{table}.{column}` is `timestamp` without time zone; use timestamptz"
        ),
        (Msg::TimestampWithoutTz { table, column }, Ja) => format!(
            "`{table}.{column}` がタイムゾーン無しの `timestamp`。timestamptz にする"
        ),
        (Msg::BindCount { binds, params }, En) => format!(
            "the SQL takes {params} parameter(s) but {binds} value(s) are bound with `.bind()`"
        ),
        (Msg::BindCount { binds, params }, Ja) => format!(
            "SQL の引数は {params} 個だが `.bind()` は {binds} 個"
        ),
        (Msg::CartesianJoin { tables }, En) => format!(
            "nothing links {} in FROM, so every row is paired with every row (a cartesian product); add the join condition or write CROSS JOIN",
            list(tables, " and ")
        ),
        (Msg::CartesianJoin { tables }, Ja) => format!(
            "FROM の {} を結ぶ条件が無く、全行の組み合わせ（直積）になる。結合条件を書くか CROSS JOIN と明示する",
            list(tables, " と ")
        ),
        (Msg::BetweenTimestamp { column }, En) => format!(
            "BETWEEN on timestamp `{column}` includes both ends, so a row on the boundary falls in two ranges; use `>= start AND < end`"
        ),
        (Msg::BetweenTimestamp { column }, Ja) => format!(
            "timestamp の `{column}` への BETWEEN は両端を含むため、境界の行が 2 つの区間に入る。`>= 開始 AND < 終了` にする"
        ),
        (Msg::DistinctHidesJoin, En) => {
            "SELECT DISTINCT over a join often hides a join that multiplies rows; check the join condition or use EXISTS".into()
        }
        (Msg::DistinctHidesJoin, Ja) => {
            "結合に SELECT DISTINCT を掛けると、行が増える誤った結合を隠しがち。結合条件を見直すか EXISTS にする".into()
        }
        (Msg::OrderByRandom, En) => {
            "`ORDER BY random()` sorts every row; use TABLESAMPLE or pick random keys".into()
        }
        (Msg::OrderByRandom, Ja) => {
            "`ORDER BY random()` は全行を並べ替える。TABLESAMPLE か、ランダムなキーで選ぶ".into()
        }
        (Msg::DeepOffset, En) => {
            "OFFSET reads and discards every skipped row, so deep pages get slower; paginate by key (`WHERE id > $1 ORDER BY id LIMIT n`)".into()
        }
        (Msg::DeepOffset, Ja) => {
            "OFFSET は読み飛ばす行を全部読んで捨てるため、深いページほど遅い。キーで続きを取る（`WHERE id > $1 ORDER BY id LIMIT n`）".into()
        }
        (Msg::OrAcrossColumns { table, columns }, En) => format!(
            "OR across {} of `{table}` is hard to serve with one index; split it into a UNION",
            list(columns, ", ")
        ),
        (Msg::OrAcrossColumns { table, columns }, Ja) => format!(
            "`{table}` の {} を OR でまたぐ条件は索引で引きにくい。UNION に分ける",
            list(columns, "・")
        ),
        (Msg::ForUpdateQueue, En) => {
            "a queue-style `FOR UPDATE ... LIMIT` without `SKIP LOCKED` makes every worker wait for the same row".into()
        }
        (Msg::ForUpdateQueue, Ja) => {
            "`SKIP LOCKED` の無いキュー型の `FOR UPDATE ... LIMIT` は、全ワーカーが同じ行を待つ".into()
        }
        (Msg::LockOrder { first, second, other }, En) => format!(
            "this locks `{first}` before `{second}`, but `{other}` locks them in the opposite order (deadlock risk)"
        ),
        (Msg::LockOrder { first, second, other }, Ja) => format!(
            "ここでは `{first}` → `{second}` の順にロックするが、`{other}` は逆順（デッドロックの恐れ）"
        ),
        _ => String::new(),
    }
}

/// One of each message, for the rendering tests.
#[cfg(test)]
pub(super) fn samples() -> Vec<Msg> {
    let t = || "t".to_string();
    let c = || "c".to_string();
    vec![
        Msg::GrantAll {
            what: "GRANT ALL".into(),
        },
        Msg::RlsBypass {
            how: "BYPASSRLS".into(),
        },
        Msg::RoleSwitch {
            setting: "SET ROLE".into(),
        },
        Msg::SecurityDefiner {
            function: "f".into(),
        },
        Msg::TenantContextForge {
            setting: "app.tenant_id".into(),
        },
        Msg::SelectStar { returning: false },
        Msg::SelectStar { returning: true },
        Msg::Unbounded { table: t() },
        Msg::FilterInApp,
        Msg::NPlusOne,
        Msg::CountForExistence,
        Msg::RequiredPredicate {
            table: t(),
            filter: "soft-delete".into(),
            condition: "deleted_at IS NULL".into(),
        },
        Msg::SensitiveRead {
            table: t(),
            column: c(),
        },
        Msg::ImmutableWrite {
            table: t(),
            column: c(),
        },
        Msg::LikeWildcard,
        Msg::WriteWithoutVersion {
            table: t(),
            column: c(),
        },
        Msg::TableOwner { table: t() },
        Msg::Executor {
            table: t(),
            executor: "pool".into(),
        },
        Msg::TableWithoutScope {
            table: t(),
            scope: "tenant".into(),
            columns: vec![c()],
        },
        Msg::RlsMissing {
            table: t(),
            scope: "tenant".into(),
            enabled: false,
        },
        Msg::RlsMissing {
            table: t(),
            scope: "tenant".into(),
            enabled: true,
        },
        Msg::FkWithoutIndex {
            table: t(),
            columns: vec![c()],
            references: "u".into(),
        },
        Msg::MoneyAsFloat {
            table: t(),
            column: c(),
            ty: "float8".into(),
        },
        Msg::TimestampWithoutTz {
            table: t(),
            column: c(),
        },
        Msg::BindCount {
            binds: 1,
            params: 2,
        },
        Msg::CartesianJoin {
            tables: vec![t(), "u".into()],
        },
        Msg::BetweenTimestamp { column: c() },
        Msg::DistinctHidesJoin,
        Msg::OrderByRandom,
        Msg::DeepOffset,
        Msg::OrAcrossColumns {
            table: t(),
            columns: vec![c(), "d".into()],
        },
        Msg::ForUpdateQueue,
        Msg::LockOrder {
            first: t(),
            second: "u".into(),
            other: "f".into(),
        },
    ]
}
