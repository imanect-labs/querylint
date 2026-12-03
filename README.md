# querylint

[日本語](README.ja.md)

**A semantic linter for PostgreSQL queries embedded in application code.**

querylint reads the SQL your application sends to PostgreSQL and parses it with **the real
PostgreSQL parser** ([libpg_query](https://github.com/pganalyze/libpg_query)). It learns your schema
from your **migrations** and checks what each query *means*, without connecting to a database. It
catches bugs that type checks, tests and code review tend to miss.

```text
src/billing.rs:42: error[scope/missing-predicate] (tenant): reference to table `invoices` has no `tenant_id` = <bound value> condition (…)
src/users.rs:17: error[schema/unknown-column]: table `users` has no column `emial`
src/admin.rs:88: error[safety/delete-without-where]: DELETE from `sessions` has no WHERE (every row is deleted)
src/search.rs:31: warning[performance/leading-wildcard-like]: a LIKE pattern on `name` starts with a wildcard, so no B-tree index can be used (…)
src/report.rs:55: error[injection/format-sql]: SQL is built by interpolating values with `format!`; pass values as bind parameters (…)
```

> **Status: 0.3.** The rules were built for, and are tested against, a production codebase with
> about 170 migrations and 1,100 queries. Configuration and output may still change. Rule IDs are stable.

## What it catches

Rules are grouped into **packs**. Every pack is on by default, and each can be tuned or turned off.

| Pack | Catches | Example |
|---|---|---|
| [`scope`](#scope-authorization-scope) | Queries that can read or write another tenant's (or organization's, or user's) rows | `SELECT * FROM documents WHERE id = $1` |
| [`schema`](#schema-mismatches-with-the-schema) | Tables and columns that do not exist, and INSERTs that will violate `NOT NULL` | `SELECT emial FROM users` |
| [`safety`](#safety-destructive-statements) | Destructive statements in application code | `DELETE FROM sessions` |
| [`correctness`](#correctness-silently-wrong-results) | Queries that run but silently return wrong results | `WHERE deleted_at = NULL` |
| [`performance`](#performance-predicates-that-cannot-use-an-index) | Predicates that cannot use an index | `WHERE lower(email) = $1` |
| [`injection`](#injection-sql-built-at-runtime) | SQL built by formatting values into a string, LIKE patterns that do not escape `%` | `query(&format!("… WHERE name = '{name}'"))` |
| [`privilege`](#privilege-widening-what-the-database-allows) | Statements that widen what the database lets a session do | `GRANT ALL ON users TO app` |
| [`fetch`](#fetch-reading-more-than-needed) | Reading more rows or columns than needed, and one query per loop iteration | `SELECT * FROM users` |
| [`design`](#design-table-design-in-migrations) | Table designs in migrations that are hard to fix later | `price double precision` |
| [`ops`](#ops-locks) | Lock patterns that stall or deadlock | `… LIMIT 1 FOR UPDATE` |
| [`filter`, `column`, `boundary`](#project-policy-filter-column-boundary) | Your own conventions: required conditions, sensitive and immutable columns, module boundaries | `SELECT password_hash FROM users` |

Every rule has a stable ID, `<pack>/<name>`. You can set the severity of each rule or pack, and you
can exempt a single query with an allow comment that must give a reason (see [Usage](#usage)).
`syntax/parse-error` reports SQL that PostgreSQL's parser rejects.

## How it differs from other SQL tools

| Tool | Looks at |
|---|---|
| SQLFluff, sqruff | How SQL is written (style, formatting) |
| squawk | Whether migrations are safe to run (locks, rewrites) |
| sqlx compile-time checks | Whether queries type-check, against a live database |
| **querylint** | What queries **mean** (authorization scope, schema, accidents, silent wrong results, index use, injection, privileges, your own conventions), offline, from application code and migrations |

## Rules

### `scope`: authorization scope

Applications that share one database between tenants must say in every query *whose* rows it
touches:

```sql
SELECT * FROM documents WHERE tenant_id = $1 AND id = $2   -- ok
SELECT * FROM documents WHERE id = $2                      -- reads another tenant's document
SELECT * FROM documents WHERE tenant_id = $1 OR id = $2    -- so does this one
```

A text search for `tenant_id` passes all three. querylint checks **every table reference** (FROM,
JOIN, CTE, subquery and LATERAL, in SELECT, UPDATE and DELETE). From the syntax tree it proves that
the scope column equals a bound parameter, and it reports the query if it cannot.

Scopes are configured, so you can have several: a tenant (`tenant_id`), an organization inside a
tenant (`org`), or any other column that says whose a row is. A table is in a scope when its schema
has the column. The pack does nothing until you configure a scope.

| Rule | What it reports | Default |
|---|---|---|
| `scope/missing-predicate` | A reference to a scoped table that lacks `scope_column = <bound value>` as a top-level `AND` equality | error |
| `scope/insert-unbound` | An INSERT into a scoped table that does not put a bound value in the scope column | error |
| `scope/column-write` | Rewriting a scope column (UPDATE SET, ON CONFLICT DO UPDATE SET) | error |
| `scope/conflict-target` | ON CONFLICT DO UPDATE whose conflict target lacks the scope column (it can overwrite another scope's row) | error |
| `scope/truncate` | TRUNCATE of a scoped table | error |
| `scope/write-without-version` | An UPDATE of a table with an optimistic-lock column (`policy.version_columns`) whose WHERE does not compare it | error |
| `scope/unsupported` | A scoped table referenced where querylint cannot analyze it (MERGE, LOCK, NATURAL JOIN, column aliases on a base table, PL/pgSQL bodies). The rule fails closed. | error |

| SQL | Result |
|---|---|
| `... WHERE tenant_id = $1 AND id = $2` | ok |
| `... WHERE tenant_id = $1 OR id = $2` | reported (conditions under `OR` do not count) |
| `... WHERE tenant_id != $1` / `IS NOT NULL` / `= ANY($1)` / `= 'acme'` | reported |
| `users u JOIN orders o ON u.id = o.user_id WHERE u.tenant_id = $1` | reported (`orders` is unscoped) |
| `... ON ... AND o.tenant_id = u.tenant_id WHERE u.tenant_id = $1` | ok (propagated by equality) |
| `... WHERE tenant_id = $1 AND id IN (SELECT user_id FROM orders)` | reported (each subquery is judged on its own) |

A *bound value* is one of the following:

- a parameter. A cast on the parameter side is fine; a cast on the column side, such as
  `tenant_id::varchar(1)`, is not.
- a configured anchor function, such as `current_tenant()`.
- a column of an outer query level that is itself bound (correlated subqueries, LATERAL).
- a column of a derived table that only outputs bound values.

Recursive CTEs are judged by a greatest fixpoint. querylint proves only that **the condition
exists**. It does not know what your application binds to `$1`, so enforce that at runtime as well,
for example with PostgreSQL row-level security.

### `schema`: mismatches with the schema

These queries compile and pass review, then fail the first time they run.

| Rule | What it reports | Default |
|---|---|---|
| `schema/unknown-table` | A table that no migration creates | error |
| `schema/unknown-column` | A column the table does not have | error |
| `schema/insert-missing-not-null` | An INSERT with a column list that omits a `NOT NULL` column without a default | error |

A column is reported only where its table is certain:

- INSERT column lists and UPDATE SET targets.
- `alias.column`, when the alias names exactly one table.
- `excluded.column` in ON CONFLICT.
- unqualified columns of a single-table statement.

Views, CTEs, other schemas and `pg_*` catalogs are never reported as unknown. The pack does nothing
when no schema was learned.

### `safety`: destructive statements

| Rule | What it reports | Default |
|---|---|---|
| `safety/delete-without-where` | `DELETE` without `WHERE` (every row is deleted) | error |
| `safety/update-without-where` | `UPDATE` without `WHERE` (every row is changed) | error |
| `safety/truncate` | `TRUNCATE` in application code | error |
| `safety/drop` | `DROP` in application code | error |

### `correctness`: silently wrong results

| Rule | What it reports | Default |
|---|---|---|
| `correctness/null-comparison` | `x = NULL`, `x <> NULL`, `x NOT IN (..., NULL)`: never true | error |
| `correctness/not-in-subquery` | `NOT IN (SELECT col ...)` unless `col` is known to be `NOT NULL` (from the schema, or from an `IS NOT NULL` condition). One NULL makes it return no rows. | warn |
| `correctness/limit-without-order` | A top-level `LIMIT` / `OFFSET` without `ORDER BY`. `LIMIT 1` alone and `FOR UPDATE` queues are excepted. | warn |
| `correctness/bind-count` | The number of `.bind()` calls chained onto a sqlx call differs from the highest `$n` in its SQL | error |
| `correctness/cartesian-join` | Comma-separated FROM tables that no WHERE condition links (a cartesian product). CTEs, functions, subqueries and `CROSS JOIN` are not judged. | error |
| `correctness/between-timestamp` | `BETWEEN` on a timestamp column: both ends are inclusive, so a row on the boundary falls in two ranges | error |
| `correctness/distinct-hides-join` | `SELECT DISTINCT` over a join of tables, which often hides a join that multiplies rows | warn |
| `correctness/order-by-random` | `ORDER BY random()`, which sorts every row | warn |

### `performance`: predicates that cannot use an index

Indexes come from your migrations: CREATE INDEX, PRIMARY KEY and UNIQUE, including partial and
expression indexes. Whether a scan matters depends on table size, which a linter cannot see, so
these rules only warn by default.

| Rule | What it reports | Default |
|---|---|---|
| `performance/leading-wildcard-like` | `LIKE '%…'` / `ILIKE '_…'`, unless a `pg_trgm` GIN/GiST index covers the column | warn |
| `performance/function-on-indexed-column` | `lower(col) = …` or a cast to a date or time type (`col::date = …`) where `col` has an index but no index on that expression exists | warn |
| `performance/unindexed-filter` | A table filtered only on columns that no index starts with. A partial index whose predicate reads a filter column counts as usable, and so do join columns. | warn |
| `performance/deep-offset` | `OFFSET $1` or an `OFFSET` above 1000: every skipped row is read. Paginate by key. | warn |
| `performance/or-across-columns` | `a = $1 OR b = $2` over columns of one table that do not all lead an index, when no other condition narrows the table through an index | warn |

### `injection`: SQL built at runtime

| Rule | What it reports | Default |
|---|---|---|
| `injection/format-sql` | SQL built with a `format!` that interpolates values, directly or through a `let` binding. Pass values as bind parameters. | error |
| `injection/dynamic-sql` | SQL built at runtime in another way (a variable, a function result), which cannot be checked | warn |
| `injection/like-wildcard` | A LIKE pattern that concatenates a bare parameter with `%` / `_` (`'%' \|\| $1 \|\| '%'`), or a `%` pattern built with `format!` and bound to `LIKE $n`. `%` and `_` in the value act as wildcards. An `ESCAPE` clause counts as escaped. | error |

A `format!` whose placeholders are all literals or `const`s, such as
`format!("SELECT {COLUMNS} FROM users WHERE id = $1")`, is not reported, and neither is an immutable
`let` holding one. It is turned back into SQL and checked by the other packs like any literal query.

### `privilege`: widening what the database allows

Checked in application SQL and in migrations.

| Rule | What it reports | Default |
|---|---|---|
| `privilege/grant-all` | `GRANT ALL` (also in `ALTER DEFAULT PRIVILEGES`), or a role given `SUPERUSER` / `CREATEROLE` | error |
| `privilege/rls-bypass` | `SET row_security = off`, `ALTER TABLE ... DISABLE` / `NO FORCE ROW LEVEL SECURITY`, `BYPASSRLS`, a policy whose condition is `true` | error |
| `privilege/role-switch` | `SET ROLE`, `SET SESSION AUTHORIZATION`, `set_config('role', ...)` | error |
| `privilege/security-definer` | A `SECURITY DEFINER` function that does not pin `search_path` | error |
| `privilege/tenant-context-forge` | A write to a session setting that row-level security trusts (`policy.tenant_context`), (or `set_config` with a name chosen at run time) outside the files allowed to | error |

### `fetch`: reading more than needed

| Rule | What it reports | Default |
|---|---|---|
| `fetch/select-star` | `SELECT *` / `t.*` over a table in the statement's result, or `RETURNING *`: columns added later, secrets included, are returned without anyone noticing | error |
| `fetch/unbounded` | A table listed in `policy.large_tables` read with neither WHERE nor LIMIT (aggregates excepted) | warn |
| `fetch/filter-in-app` | Rows fetched with `fetch_all` and then filtered in Rust (`.into_iter().filter(..)`, `.retain(..)`) | warn |
| `fetch/n-plus-one` | A sqlx call inside a `for` / `while` / `loop` body | warn |
| `fetch/count-for-existence` | `count(*)` only compared with 0, in SQL (`SELECT count(*) > 0`) or in Rust; `EXISTS` stops at the first row | warn |

### `design`: table design in migrations

Migrations are linted statement by statement (and by the `privilege` pack). What depends on later
migrations is judged on the final schema and reported where the table or key was declared.

| Rule | What it reports | Default |
|---|---|---|
| `design/table-without-scope` | A table without a column of a scope listed in `policy.tables_require_scope` (exclude tables with the scope's `exclude_tables`) | error |
| `design/rls-missing` | A table of a scope listed in `policy.scopes_require_rls` that does not enable row-level security, or has no policy | error |
| `design/fk-without-index` | A foreign key whose columns no index starts with (deletes on the referenced table scan this one) | warn |
| `design/money-as-float` | A money-like column (`price`, `amount`, `*_usd`, ...; `policy.money_columns`) of type `real` / `double precision` | error |
| `design/timestamp-without-tz` | A column of type `timestamp` (without time zone) | warn |

### `ops`: locks

| Rule | What it reports | Default |
|---|---|---|
| `ops/for-update-queue` | A queue-style `FOR UPDATE ... LIMIT` (not a lookup by unique key) without `SKIP LOCKED` / `NOWAIT`: every worker waits for the same row | warn |
| `ops/lock-order` | Two functions that lock the same pair of tables (UPDATE, DELETE, `FOR UPDATE`) in opposite orders | warn |

### Project policy: `filter`, `column`, `boundary`

These rules check your own conventions, set in `[policy]` (see [Usage](#usage)). Each is inactive until
its setting is given.

| Rule | What it reports | Default |
|---|---|---|
| `filter/required-predicate` | A SELECT or UPDATE of a table with a required filter's column whose top-level `AND` conditions lack the filter's condition (for example soft delete: `deleted_at IS NULL`) | error |
| `column/sensitive-read` | A sensitive column (`policy.sensitive_columns`) in a select list or RETURNING, `*` included, outside the files allowed to read it | error |
| `column/immutable-write` | An immutable column (`policy.immutable_columns`) in UPDATE SET or ON CONFLICT DO UPDATE SET | error |
| `boundary/table-owner` | A table referenced outside the files that own it (`policy.table_owners`) | error |
| `boundary/executor` | SQL on a table of a scope run on an executor forbidden for it (`policy.executor`, e.g. a bare pool instead of a tenant transaction) | error |

## Usage

```bash
cargo install querylint --locked
# or the latest development version:
# cargo install --git https://github.com/imanect-labs/querylint --locked
querylint --config querylint.toml
#   --lang en|ja       output language (default: `lang` in the config, then LC_ALL / LANG, then English)
#   --all              report every finding, ignoring the baseline (exit 0)
#   --update-baseline  rewrite the baseline with the current findings
#   --list-dynamic     list SQL built at runtime that cannot be checked
```

`querylint.toml`:

```toml
migrations = "migrations"                # *.sql, applied in file-name order
sources = ["src/*.rs", "queries/*.sql"]  # git pathspecs: Rust sources and/or .sql query files
baseline = "querylint-baseline.json"
# lang = "ja"                            # output language (en / ja)

[rules]                                  # off / warn / error, by rule ID or pack
"performance" = "off"
"safety/truncate" = "warn"

# Optional: the scope pack needs at least one scope.
[[scope]]
name = "tenant"
columns = ["tenant_id"]            # a table is in this scope if it has one of these columns
allow_marker = "tenant-sql"        # exempt a query with `// tenant-sql: allow(<reason>)`
anchor_functions = ["current_tenant"]

[scope.exclude_tables]
tenants = "the tenant registry itself"

# Optional: your conventions. Each setting turns on the rules that need it.
[policy]
large_tables = ["audit_log", "events_*"]            # fetch/unbounded
immutable_columns = ["id", "created_at", "*.tenant_id"]
version_columns = ["version"]                      # scope/write-without-version
tables_require_scope = ["tenant"]                  # design/table-without-scope
scopes_require_rls = ["tenant"]                    # design/rls-missing

[policy.sensitive_columns]                          # "table.column" = files allowed to read it
"users.password_hash" = ["src/auth/**"]

[policy.table_owners]                               # table pattern = files allowed to query it
"billing_*" = ["src/billing/**"]

[policy.tenant_context]                             # settings RLS trusts, and who may set them
settings = ["app.tenant_id"]
allowed = ["src/db/tenant.rs"]

[[policy.required_filter]]
name = "soft-delete"
column = "deleted_at"                              # tables with this column ...
condition = "deleted_at IS NULL"                   # ... must be read with this condition

[[policy.executor]]
scope = "tenant"                                   # tenant tables ...
forbidden = ["pool"]                               # ... never run on `&self.pool` / `&pool`
```

Table and column patterns use `*`. Path patterns are relative to the repository root and use `*`,
`**` and `?`.

- **Schema** comes from your migrations:
  - tables: `CREATE TABLE`, `PARTITION OF`, `LIKE`, renames and `DROP TABLE`.
  - columns: `ADD` / `DROP COLUMN`, `NOT NULL`, defaults and identity, applied to partitions and
    inheritance children as PostgreSQL does.
  - views and materialized views.
  - indexes, and `BEFORE INSERT` triggers (which may fill columns an INSERT omits).
- **SQL** comes from
  - Rust: the first argument of `sqlx::query*` calls. That can be a string literal, a `concat!` of
    literals, a `format!` of literals and `const`s, or a `const` (resolved lexically, like Rust).
    `#[cfg(test)]`, `#[test]` and test files are skipped.
  - `.sql` files, such as sqlc query files. Every statement is checked; statements are split with
    PostgreSQL's own scanner. Files under `migrations` are schema: only the `privilege` and
    `design` packs check them.
    Use `$1`-style placeholders. A file PostgreSQL cannot split is reported as
    `syntax/parse-error`.
- **Exceptions** are explicit, and a reason is required:
  - In Rust, write a line comment within the three lines above the call. Use
    `// querylint: allow(<rule or pack>[, ...]) <reason>` for any rule, or a scope's own
    `// <allow_marker>: allow(<reason>)` for that scope's rules. Comments above the previous call
    do not count.
  - In `.sql` files, use SQL comments (`-- ...` or `/* ... */`), either on the lines just above the
    statement or after its `;` on the same line. A comment belongs to one statement only.
- **Severities**:
  - `error` findings fail the run unless they are in the baseline.
  - `warn` findings are printed on every run, but never fail it and never enter the baseline.
  - `off` disables the rule.
- **Baseline**: existing `error` findings are recorded by file, scope, rule, table and query
  fingerprint. CI then fails only on **new** findings, and on findings that were fixed but are still
  listed (a ratchet).

## Limitations

- SQL built with `QueryBuilder`, and SQL inside other macro invocations, is not visible.
  `--list-dynamic` lists the call sites, and `injection/dynamic-sql` reports them.
- Rules on Rust calls (`correctness/bind-count`, `fetch/*`, `boundary/executor`, `ops/lock-order`)
  follow a query written as one chain (`sqlx::query(..).bind(..).fetch_all(..)`) and a result bound
  with `let` in the same block. A query stored in a variable and bound elsewhere is not judged.
- Tables that migrations do not create (extension tables, temporary tables created by the
  application) are reported by `schema/unknown-table`. Turn the rule off, or allow those queries.
- Propagation through foreign keys is intentionally not accepted. Write
  `AND m.tenant_id = t.tenant_id` explicitly.
- Line numbers count newlines in the decoded string. With `\` line continuations or `concat!`, they
  point at the literal's first line.
- Inputs today are Rust (sqlx) sources and `.sql` files; other languages are planned. Named
  parameters of query generators (sqlc's `sqlc.arg(x)` / `@x`) are not yet recognized as bound
  values.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
querylint by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any
additional terms or conditions.
