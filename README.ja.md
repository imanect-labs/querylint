# querylint

[English](README.md)

**アプリケーションのコードに埋め込まれた PostgreSQL の SQL を、意味まで読んで検査するリンタ。**

querylint は、アプリが PostgreSQL に送る SQL を **PostgreSQL 本体のパーサ**
（[libpg_query](https://github.com/pganalyze/libpg_query)）で読み、**migration** からスキーマを知り、
データベースに繋がずに「その SQL が何をするか」を検査します。

> **状態: 0.1（初期リリース）。** 検査は実運用中のマルチテナントのコードベース（SQL 約 950 本）のために作り、
> そこで検証しました。設定や出力は今後も変わり得ますが、検査 ID は変えません。

## なぜ必要か

マルチテナントのアプリは 1 つのデータベースを共有します。すべての SQL が「誰の行か」を絞らなければなりません。

```sql
SELECT * FROM documents WHERE tenant_id = $1 AND id = $2   -- 正しい
SELECT * FROM documents WHERE id = $2                      -- 他社の文書も読める
SELECT * FROM documents WHERE tenant_id = $1 OR id = $2    -- これも読める
```

`tenant_id` という文字列を探すだけの検査は 3 つとも通します。querylint は通しません。**表の参照ごとに**
（FROM・JOIN・CTE・サブクエリ・LATERAL、SELECT・UPDATE・DELETE）、スコープ列がパラメータに等しいことを
構文木から示せなければ報告します。

| SQL | 判定 |
|---|---|
| `... WHERE tenant_id = $1` / `... AND id = $2` | 許可 |
| `... WHERE id = $2` | 報告 |
| `... WHERE tenant_id = $1 OR id = $2` | 報告（`OR` の下は条件とみなさない） |
| `... WHERE tenant_id != $1` / `IS NOT NULL` / `= ANY($1)` / `= 'acme'` | 報告 |
| `users u JOIN orders o ON u.id = o.user_id WHERE u.tenant_id = $1` | 報告（`orders` に条件が無い） |
| `... ON ... AND o.tenant_id = u.tenant_id WHERE u.tenant_id = $1` | 許可（等式で伝播） |
| `... WHERE tenant_id = $1 AND id IN (SELECT user_id FROM orders)` | 報告（サブクエリは独立に判定） |

## 他の SQL ツールとの違い

| ツール | 見ているもの |
|---|---|
| SQLFluff・sqruff | SQL の書き方（スタイル・整形） |
| squawk | migration を安全に流せるか（ロック・書き換え） |
| sqlx（コンパイル時検査） | 型が合うか（本物のデータベースが要る） |
| **querylint** | アプリ内の SQL が**何をするか**（認可のスコープ・事故・黙って間違う結果）。データベース不要 |

## 検査

検査にはそれぞれ変わらない ID（`<パック>/<名前>`）があります。重さは検査ごと・パックごとに設定でき、
正当な例外は注記で外せます（[使い方](#使い方)）。

| 規則 | 内容 |
|---|---|
| `syntax/parse-error` | PostgreSQL のパーサが受け付けない SQL |

### スコープ（`scope/*`）

スコープは設定で決めます。テナント（`tenant_id`）、テナント内の組織（`org`）など、「行が誰のものか」を
表す列なら何でも扱えます。その列を持つ表がスコープ表になります。

| 規則 | 内容 |
|---|---|
| `scope/unsupported` | 解析できない位置・構文（MERGE・LOCK・NATURAL JOIN・実表の列エイリアス・PL/pgSQL の本体）でスコープ表を参照している（fail-closed） |
| `scope/missing-predicate` | スコープ表の参照に、トップレベルの `AND` の等式として `スコープ列 = <束縛済みの値>` が無い |
| `scope/insert-unbound` | スコープ表への INSERT が、スコープ列に束縛済みの値を入れていない |
| `scope/column-write` | スコープ列を書き換えている（UPDATE の SET・ON CONFLICT DO UPDATE の SET） |
| `scope/conflict-target` | ON CONFLICT DO UPDATE の衝突対象にスコープ列が無い（別スコープの行を上書きし得る） |
| `scope/truncate` | スコープ表の TRUNCATE |

**束縛済みの値**は、パラメータ（パラメータ側のキャストは可。`tenant_id::varchar(1)` のような列側のキャストは
不可）、設定した関数（例 `current_tenant()`）、外側の階層で束縛済みの列（相関サブクエリ・LATERAL）、
束縛済みの値だけを出す派生表の列のいずれかです。再帰 CTE は最大不動点で判定します。

querylint が示せるのは**条件があること**までです。`$1` に何を入れたかは見ないので、実行時の仕組み
（PostgreSQL の行レベルセキュリティなど）と組み合わせてください。

### 事故防止（`safety/*`）

テナントに関係なく起きる事故を防ぎます。

| 規則 | 内容 | 既定 |
|---|---|---|
| `safety/delete-without-where` | WHERE の無い `DELETE`（全行が消える） | error |
| `safety/update-without-where` | WHERE の無い `UPDATE`（全行が書き換わる） | error |
| `safety/truncate` | アプリのコードの `TRUNCATE` | error |
| `safety/drop` | アプリのコードの `DROP` | error |

### 正しさの罠（`correctness/*`）

動くが、黙って間違った結果を返す SQL です。

| 規則 | 内容 | 既定 |
|---|---|---|
| `correctness/null-comparison` | `x = NULL`・`x <> NULL`・`x NOT IN (..., NULL)`（決して真にならない） | error |
| `correctness/not-in-subquery` | `NOT IN (SELECT col ...)` で `col` が NOT NULL と分からない（スキーマか `IS NOT NULL` の条件で判定）。NULL が 1 つあると 0 件になる | warn |
| `correctness/limit-without-order` | 最上位の `LIMIT` / `OFFSET` に `ORDER BY` が無い（`LIMIT 1` だけのものと `FOR UPDATE` のキューは除く） | warn |

## 今後の検査（予定）

| 分類 | 例 | 何が起きるか |
|---|---|---|
| スキーマ照合 | 存在しない表・列、NOT NULL の列を入れ忘れた INSERT | 本番で初めてエラーになる |
| 性能 | インデックスの無い列での絞り込み、`LIKE '%x'`、インデックス列を関数で包む | 遅いクエリ |
| インジェクション | 値を埋め込んで組み立てた SQL | SQL インジェクション |

## 使い方

```bash
cargo install querylint --locked
# 開発中の最新版: cargo install --git https://github.com/imanect-labs/querylint --locked
querylint --config querylint.toml
#   --lang en|ja       出力の言語（既定: 設定の lang → 環境変数 LC_ALL / LANG → 英語）
#   --all              ベースラインを無視して全指摘を出す（0 で終わる）
#   --update-baseline  今の指摘でベースラインを書き直す
#   --list-dynamic     静的に検査できない動的 SQL（format!・QueryBuilder）の位置を出す
```

設定（`querylint.toml`）の例は [README.md](README.md#usage) を参照してください。

- **スキーマ**は migration から求めます（`CREATE TABLE`・`ADD` / `DROP COLUMN`・名前の変更・`DROP TABLE`・
  `PARTITION OF`・`LIKE`）。
- **SQL** の取り出し元:
  - Rust: `sqlx::query*` の第 1 引数（文字列リテラル・リテラルだけの `concat!`・`const`。`const` は Rust と
    同じく内側の定義を優先）。`#[cfg(test)]`・`#[test]`・テスト用ファイルは飛ばします。
  - `.sql` ファイル（sqlc のクエリファイルなど）: PostgreSQL のスキャナで文に分け、各文を検査します。
    `migrations` の下はスキーマなので検査しません。プレースホルダは `$1` 形式で書き、注記は SQL のコメント
    （`-- querylint: allow(<規則>) <理由>` か `/* ... */`）を文のすぐ上の行か、文の `;` の後ろ（同じ行）に書きます。
    1 つのコメントは 1 つの文にだけ効きます。PostgreSQL が文に分けられないファイルは `syntax/parse-error` になります。
  - `sources` には git の pathspec で `src/*.rs`・`queries/*.sql` のように並べます。
- **例外**は明示します。呼び出しの直前 3 行以内に、どの検査にも使える
  `// querylint: allow(<規則 ID かパック名>[, ...]) <理由>` か、スコープの検査ならそのスコープの
  `// <allow_marker>: allow(<理由>)` を書きます（理由必須。直前の別の呼び出しより上のコメントは数えない）。
- **重さ**（`[rules]` で設定）: `error` は CI を落とし（ベースラインにあれば除く）、`warn` は毎回表示するが
  落とさずベースラインにも入れない。`off` は検査しない。言語は設定の `lang = "ja"` か `--lang ja` で選べます。
- **ベースライン**: 既存の `error` の指摘（ファイル・スコープ・規則・表・SQL の指紋）を記録し、CI は**新しい指摘**と、
  直したのに一覧に残っている指摘でだけ落ちます（ラチェット）。

## 既知の限界

- 実行時に組み立てる SQL（`format!`・`QueryBuilder`）とマクロ呼び出しの中の SQL は見えません
  （`--list-dynamic` で位置を出せます）。
- 外部キーによる伝播は意図的に認めません。`AND m.tenant_id = t.tenant_id` を明示してください。
- 行番号は文字列中の改行から数えます。`\` で行を継いだ文字列や `concat!` ではリテラルの開始行を指します。
- 入力は今は Rust（sqlx）と `.sql` ファイルです。他の言語は予定しています。クエリ生成ツールの名前付き
  パラメータ（sqlc の `sqlc.arg(x)` / `@x`）は、まだ束縛済みの値として扱いません。

## ライセンス

[Apache License 2.0](LICENSE-APACHE) と [MIT License](LICENSE-MIT) のどちらかを選んで使えます。

明示的に別の意思表示をしない限り、querylint に取り込むために提出された貢献（Apache-2.0 の定義による）は、
追加の条件なしに上記のデュアルライセンスで提供されるものとします。
