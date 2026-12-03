# querylint

[English](README.md)

**アプリケーションのコードに埋め込まれた PostgreSQL の SQL を、意味まで読んで検査するリンタ。**

querylint は、アプリが PostgreSQL に送る SQL を **PostgreSQL 本体のパーサ**
（[libpg_query](https://github.com/pganalyze/libpg_query)）で読みます。スキーマは **migration** から読み取り、
データベースに繋がずに「その SQL が何を意味するか」を検査します。型検査・テスト・コードレビューでは見落としやすい誤りを拾います。

```text
src/billing.rs:42: error[scope/missing-predicate] (tenant): 表 `invoices` の参照に `tenant_id` = <パラメータ> の条件が無い（…）
src/users.rs:17: error[schema/unknown-column]: 表 `users` に列 `emial` は無い
src/admin.rs:88: error[safety/delete-without-where]: 表 `sessions` の DELETE に WHERE が無い（全行が消える）
src/search.rs:31: warning[performance/leading-wildcard-like]: `name` の LIKE パターンがワイルドカードで始まるため B-tree 索引が使えない（…）
src/report.rs:55: error[injection/format-sql]: `format!` で値を埋め込んで SQL を組み立てている。値はバインド引数（$1, ...）で渡す（…）
```

> **状態: 0.2。** 検査は、実運用中のコードベース（migration 約 170 本、SQL 約 1,100 本）のために作り、そこで検証しています。
> 設定や出力は今後も変わり得ますが、検査 ID は変えません。

## 何を検出するか

検査は **パック** に分かれています。どのパックも既定で有効で、パックごとに重さを変えたり止めたりできます。

| パック | 検出するもの | 例 |
|---|---|---|
| [`scope`](#scope-認可スコープ) | 他のテナント（や組織、ユーザー）の行を読み書きできてしまう SQL | `SELECT * FROM documents WHERE id = $1` |
| [`schema`](#schema-スキーマとの食い違い) | 存在しない表・列、`NOT NULL` 違反になる INSERT | `SELECT emial FROM users` |
| [`safety`](#safety-破壊的な文) | アプリのコードにある破壊的な文 | `DELETE FROM sessions` |
| [`correctness`](#correctness-黙って誤った結果を返す) | 動くが黙って誤った結果を返す SQL | `WHERE deleted_at = NULL` |
| [`performance`](#performance-索引が使えない条件) | 索引が使えない条件 | `WHERE lower(email) = $1` |
| [`injection`](#injection-実行時に組み立てる-sql) | 値を文字列に埋め込んで組み立てる SQL | `query(&format!("… WHERE name = '{name}'"))` |

各検査には変わらない ID（`<パック>/<名前>`）があります。重さは検査ごと・パックごとに設定できます。
個々の SQL は、理由を必ず書く allow コメントで除外できます（[使い方](#使い方)）。
`syntax/parse-error` は、PostgreSQL のパーサが受け付けない SQL を報告します。

## 他の SQL ツールとの違い

| ツール | 見るもの |
|---|---|
| SQLFluff, sqruff | SQL の書き方（スタイル・整形） |
| squawk | migration を安全に流せるか（ロック・テーブル書き換え） |
| sqlx のコンパイル時検査 | 稼働中の DB に対して、SQL の型が合うか |
| **querylint** | SQL が **何を意味するか**（認可スコープ・スキーマ・事故・黙った誤り・索引・注入）を、DB 無しでアプリのコードから検査する |

## 検査

### `scope`: 認可スコープ

1 つのデータベースを複数のテナントで共有するアプリでは、すべての SQL が「誰の行か」を絞らなければなりません。

```sql
SELECT * FROM documents WHERE tenant_id = $1 AND id = $2   -- 正しい
SELECT * FROM documents WHERE id = $2                      -- 他社の文書も読める
SELECT * FROM documents WHERE tenant_id = $1 OR id = $2    -- これも読める
```

`tenant_id` の文字列検索では 3 つとも通ってしまいます。querylint は **すべての表参照**
（SELECT・UPDATE・DELETE の FROM・JOIN・CTE・サブクエリ・LATERAL）について、スコープ列が束縛された引数と等しいことを
構文木から証明し、証明できなければ報告します。

スコープは設定で決めるので、複数持てます。テナント（`tenant_id`）、テナント内の組織（`org`）など、
「誰の行か」を表す列なら何でも構いません。スキーマにその列を持つ表が、そのスコープの対象になります。
スコープを 1 つも設定しなければ、このパックは何もしません。

| 検査 | 報告するもの | 既定 |
|---|---|---|
| `scope/missing-predicate` | スコープ対象の表の参照に、トップレベルの `AND` の等式として `スコープ列 = <束縛値>` が無い | error |
| `scope/insert-unbound` | スコープ対象の表への INSERT で、スコープ列に束縛値を入れていない | error |
| `scope/column-write` | スコープ列を書き換えている（UPDATE の SET、ON CONFLICT DO UPDATE の SET） | error |
| `scope/conflict-target` | ON CONFLICT DO UPDATE の競合先にスコープ列が無い（他スコープの行を上書きし得る） | error |
| `scope/truncate` | スコープ対象の表の TRUNCATE | error |
| `scope/unsupported` | 解析できない位置・構文でスコープ対象の表を参照している（MERGE・LOCK・NATURAL JOIN・実表への列別名・PL/pgSQL の本体）。安全側に倒して報告する | error |

| SQL | 結果 |
|---|---|
| `... WHERE tenant_id = $1 AND id = $2` | 正しい |
| `... WHERE tenant_id = $1 OR id = $2` | 報告（`OR` の下の条件は数えない） |
| `... WHERE tenant_id != $1` / `IS NOT NULL` / `= ANY($1)` / `= 'acme'` | 報告 |
| `users u JOIN orders o ON u.id = o.user_id WHERE u.tenant_id = $1` | 報告（`orders` が絞られていない） |
| `... ON ... AND o.tenant_id = u.tenant_id WHERE u.tenant_id = $1` | 正しい（等式で伝わる） |
| `... WHERE tenant_id = $1 AND id IN (SELECT user_id FROM orders)` | 報告（サブクエリはそれぞれ独立に判定する） |

*束縛値* は次のいずれかです。

- 引数。引数側のキャストは構いませんが、`tenant_id::varchar(1)` のような列側のキャストは認めません。
- 設定したアンカー関数（`current_tenant()` など）。
- それ自体が束縛された、外側のクエリ階層の列（相関サブクエリ・LATERAL）。
- 束縛値だけを出力する導出表の列。

再帰 CTE は最大不動点で判定します。querylint が証明するのは **条件があること** までです。
アプリが `$1` に何を入れるかは分からないので、実行時にも強制してください（PostgreSQL の行レベルセキュリティなど）。

### `schema`: スキーマとの食い違い

コンパイルもレビューも通り、初めて実行したときに失敗する SQL です。

| 検査 | 報告するもの | 既定 |
|---|---|---|
| `schema/unknown-table` | どの migration でも作られていない表 | error |
| `schema/unknown-column` | 表に無い列 | error |
| `schema/insert-missing-not-null` | 列を並べた INSERT が、既定値の無い `NOT NULL` 列を省いている | error |

列は、どの表の列かが確実な場所でだけ報告します。

- INSERT の列リストと UPDATE の SET 先。
- 別名が 1 つの表だけを指す `別名.列`。
- ON CONFLICT の `excluded.列`。
- 単一表の文の、修飾の無い列。

ビュー・CTE・他スキーマ・`pg_*` カタログは、未知として報告しません。スキーマを読み取れなかったときは、このパックは何もしません。

### `safety`: 破壊的な文

| 検査 | 報告するもの | 既定 |
|---|---|---|
| `safety/delete-without-where` | `WHERE` の無い `DELETE`（全行が消える） | error |
| `safety/update-without-where` | `WHERE` の無い `UPDATE`（全行が変わる） | error |
| `safety/truncate` | アプリのコードにある `TRUNCATE` | error |
| `safety/drop` | アプリのコードにある `DROP` | error |

### `correctness`: 黙って誤った結果を返す

| 検査 | 報告するもの | 既定 |
|---|---|---|
| `correctness/null-comparison` | `x = NULL`・`x <> NULL`・`x NOT IN (..., NULL)`。決して真にならない | error |
| `correctness/not-in-subquery` | `NOT IN (SELECT col ...)` で、`col` が `NOT NULL` と分からない（スキーマか `IS NOT NULL` 条件で分かれば報告しない）。NULL が 1 つでも混じると 0 件になる | warn |
| `correctness/limit-without-order` | トップレベルの `LIMIT` / `OFFSET` に `ORDER BY` が無い。`LIMIT 1` 単独と `FOR UPDATE` のキューは除く | warn |

### `performance`: 索引が使えない条件

索引は migration から読み取ります（CREATE INDEX・PRIMARY KEY・UNIQUE。部分索引と式索引を含む）。
全件走査が問題になるかは表の大きさ次第で、リンタからは見えないため、既定では警告だけにしています。

| 検査 | 報告するもの | 既定 |
|---|---|---|
| `performance/leading-wildcard-like` | `LIKE '%…'` / `ILIKE '_…'`。`pg_trgm` の GIN/GiST 索引がその列にあれば報告しない | warn |
| `performance/function-on-indexed-column` | 索引のある `col` を `lower(col) = …` や日付・時刻型へのキャスト（`col::date = …`）で包んでおり、その式の索引が無い | warn |
| `performance/unindexed-filter` | 絞り込みに使う列のどれでも始まる索引が無い。条件にその列を読む部分索引や、結合列の索引は使えるものとして数える | warn |

### `injection`: 実行時に組み立てる SQL

| 検査 | 報告するもの | 既定 |
|---|---|---|
| `injection/format-sql` | 値を埋め込む `format!` で SQL を組み立てている（直接、または `let` で束縛した変数経由）。値はバインド引数で渡す | error |
| `injection/dynamic-sql` | その他の方法で実行時に組み立てた SQL（変数・関数の戻り値）。検査できない | warn |

`format!("SELECT {COLUMNS} FROM users WHERE id = $1")` のように、埋め込む値がすべてリテラルか `const` の `format!` は
報告しません（それを保持する不変の `let` も同じ）。SQL に復元し、リテラルの SQL と同じく他のパックで検査します。

## 使い方

```bash
cargo install querylint --locked
# 開発中の最新版:
# cargo install --git https://github.com/imanect-labs/querylint --locked
querylint --config querylint.toml
#   --lang en|ja       出力言語（既定: 設定の `lang`、次に LC_ALL / LANG、どちらも無ければ英語）
#   --all              ベースラインを無視してすべての検出を表示する（終了コード 0）
#   --update-baseline  現在の検出でベースラインを書き直す
#   --list-dynamic     実行時に組み立てるため検査できない SQL を一覧する
```

`querylint.toml`:

```toml
migrations = "migrations"                # *.sql をファイル名順に適用する
sources = ["src/*.rs", "queries/*.sql"]  # git の pathspec。Rust のソースと .sql のクエリファイル
baseline = "querylint-baseline.json"
# lang = "ja"                            # 出力言語（en / ja）

[rules]                                  # off / warn / error。検査 ID かパック名で指定する
"performance" = "off"
"safety/truncate" = "warn"

# 任意: scope パックを使うにはスコープを 1 つ以上設定する。
[[scope]]
name = "tenant"
columns = ["tenant_id"]            # この列を持つ表がこのスコープの対象になる
allow_marker = "tenant-sql"        # `// tenant-sql: allow(<理由>)` で個別に除外する
anchor_functions = ["current_tenant"]

[scope.exclude_tables]
tenants = "テナント台帳そのもの"
```

- **スキーマ** は migration から読み取ります。
  - 表: `CREATE TABLE`・`PARTITION OF`・`LIKE`・名前の変更・`DROP TABLE`。
  - 列: `ADD` / `DROP COLUMN`・`NOT NULL`・既定値・identity。PostgreSQL と同じくパーティションと継承先にも反映します。
  - ビューとマテリアライズドビュー。
  - 索引と、`BEFORE INSERT` トリガ（INSERT が省いた列を埋め得る）。
- **SQL** は次から読みます。
  - Rust: `sqlx::query*` 呼び出しの第 1 引数。文字列リテラル、リテラルだけの `concat!`、
    リテラルと `const` だけの `format!`、`const`（Rust と同じくレキシカルに解決する）が対象です。
    `#[cfg(test)]`・`#[test]`・テストファイルは読みません。
  - `.sql` ファイル（sqlc のクエリファイルなど）: すべての文を検査します。文の区切りは PostgreSQL 自身のスキャナで判定します。
    `migrations` 配下はクエリではなくスキーマなので検査しません。引数は `$1` 形式で書いてください。
    PostgreSQL が区切れないファイルは `syntax/parse-error` として報告します。
- **除外** は明示的に書き、理由を必ず添えます。
  - Rust では、呼び出しの 3 行上までに行コメントを書きます。どの検査にも使える
    `// querylint: allow(<検査 ID かパック名>[, ...]) <理由>` か、そのスコープの検査だけに効く
    `// <allow_marker>: allow(<理由>)` です。1 つ前の呼び出しより上のコメントは数えません。
  - `.sql` ファイルでは SQL のコメント（`-- ...` か `/* ... */`）を、文のすぐ上の行か、同じ行の `;` の後に書きます。
    1 つのコメントは 1 つの文にだけ効きます。
- **重さ**:
  - `error` はベースラインに無ければ実行を失敗させます。
  - `warn` は毎回表示しますが、失敗させず、ベースラインにも入りません。
  - `off` はその検査を止めます。
- **ベースライン**: 既存の `error` の検出を、ファイル・スコープ・検査・表・SQL の指紋で記録します。
  CI は **新しい** 検出と、直ったのにベースラインに残っている検出でだけ失敗します（ラチェット）。

## 制限

- `QueryBuilder` で組み立てる SQL と、その他のマクロの中の SQL は見えません。
  `--list-dynamic` で呼び出し箇所を一覧でき、`injection/dynamic-sql` が報告します。
- migration で作らない表（拡張機能の表、アプリが実行時に作る一時表）は `schema/unknown-table` で報告されます。
  その検査を止めるか、該当する SQL を allow してください。
- 外部キーを辿った伝播は、意図して認めていません。`AND m.tenant_id = t.tenant_id` と明示してください。
- 行番号は、デコード後の文字列の改行で数えます。`\` による行継続や `concat!` を使うと、リテラルの先頭行を指します。
- 入力は今のところ Rust（sqlx）のソースと `.sql` ファイルです。他の言語は今後対応します。
  クエリ生成ツールの名前付き引数（sqlc の `sqlc.arg(x)` / `@x`）は、まだ束縛値として認識しません。

## 変更履歴

[CHANGELOG.md](CHANGELOG.md) を参照してください。

## ライセンス

[Apache License, Version 2.0](LICENSE-APACHE) と [MIT license](LICENSE-MIT) のどちらかを選んで利用できます。

明示しない限り、querylint に取り込むことを意図して提出された貢献は、Apache-2.0 の定義に従い、追加の条件なしに上記の
デュアルライセンスで提供されるものとします。
