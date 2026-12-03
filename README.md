# querylint

[日本語](README.ja.md)

**A semantic linter for PostgreSQL queries embedded in application code.**

querylint reads the SQL your application sends to PostgreSQL, parses it with **the real PostgreSQL
parser** ([libpg_query](https://github.com/pganalyze/libpg_query)), learns your schema from your
**migrations**, and checks what the query *means* — without connecting to a database.

> **Status: 0.1 — early release.** The rules were built for, and tested against, a production
> multi-tenant codebase (about 950 queries). Expect configuration and output to evolve; rule IDs are
> stable.

## Why

Multi-tenant applications share one database. Every query must say *whose* rows it touches:

```sql
SELECT * FROM documents WHERE tenant_id = $1 AND id = $2   -- ok
SELECT * FROM documents WHERE id = $2                      -- reads another tenant's document
SELECT * FROM documents WHERE tenant_id = $1 OR id = $2    -- so does this one
```

A text search for `tenant_id` passes all three. querylint does not: for **every table reference**
(FROM, JOIN, CTE, subquery, LATERAL; SELECT, UPDATE, DELETE) it proves from the syntax tree that the
scope column equals a bound parameter, or it reports the query.

| SQL | Result |
|---|---|
| `... WHERE tenant_id = $1` / `... AND id = $2` | ok |
| `... WHERE id = $2` | reported |
| `... WHERE tenant_id = $1 OR id = $2` | reported (conditions under `OR` do not count) |
| `... WHERE tenant_id != $1` / `IS NOT NULL` / `= ANY($1)` / `= 'acme'` | reported |
| `users u JOIN orders o ON u.id = o.user_id WHERE u.tenant_id = $1` | reported (`orders` is unscoped) |
| `... ON ... AND o.tenant_id = u.tenant_id WHERE u.tenant_id = $1` | ok (propagated by equality) |
| `... WHERE tenant_id = $1 AND id IN (SELECT user_id FROM orders)` | reported (each subquery is judged on its own) |

## How it differs from other SQL tools

| Tool | Looks at |
|---|---|
| SQLFluff, sqruff | How SQL is written (style, formatting) |
| squawk | Whether migrations are safe to run (locks, rewrites) |
| sqlx (compile-time checks) | Whether queries type-check, against a live database |
| **querylint** | What queries **mean** (authorization scope, accidents, silent wrong results), offline, from app code |

## Rules

Every rule has a stable ID, `<pack>/<name>`. Configure severities per rule or per pack, and exempt
a query with an allow comment (see [Usage](#usage)).

| Rule | What it reports |
|---|---|
| `syntax/parse-error` | SQL that PostgreSQL's parser rejects |

### Scope pack (`scope/*`)

Scopes are configurable: a tenant (`tenant_id`), an organization inside a tenant (`org`), or any
other column that says whose a row is. A table is in a scope if its schema has the column.

| Rule | What it reports |
|---|---|
| `scope/unsupported` | A scoped table referenced where querylint cannot analyze it (MERGE, LOCK, NATURAL JOIN, column aliases on a base table, PL/pgSQL bodies) — fail-closed |
| `scope/missing-predicate` | A reference to a scoped table without `scope_column = <bound value>` as a top-level `AND` equality |
| `scope/insert-unbound` | An INSERT into a scoped table that does not put a bound value into the scope column |
| `scope/column-write` | Rewriting a scope column (UPDATE SET, ON CONFLICT DO UPDATE SET) |
| `scope/conflict-target` | ON CONFLICT DO UPDATE whose conflict target lacks the scope column (can overwrite another scope's row) |
| `scope/truncate` | TRUNCATE of a scoped table |

A *bound value* is a parameter (a cast on the parameter side is fine; a cast on the column side such
as `tenant_id::varchar(1)` is not), a configured anchor function (e.g. `current_tenant()`), a column
of an outer query level that is itself bound (correlated subqueries, LATERAL), or a column of a
derived table that only outputs bound values. Recursive CTEs are judged by a greatest fixpoint.

What querylint proves is that **the condition exists**. It does not know what your application binds
to `$1`; enforce that at runtime (for example with PostgreSQL row-level security).

### Safety pack (`safety/*`)

Accidents that are independent of tenancy.

| Rule | What it reports | Default |
|---|---|---|
| `safety/delete-without-where` | `DELETE` without `WHERE` (every row is deleted) | error |
| `safety/update-without-where` | `UPDATE` without `WHERE` (every row is changed) | error |
| `safety/truncate` | `TRUNCATE` in application code | error |
| `safety/drop` | `DROP` in application code | error |

### Correctness pack (`correctness/*`)

Queries that run but silently return wrong results.

| Rule | What it reports | Default |
|---|---|---|
| `correctness/null-comparison` | `x = NULL`, `x <> NULL`, `x NOT IN (..., NULL)`: never true | error |
| `correctness/not-in-subquery` | `NOT IN (SELECT col ...)` unless `col` is known `NOT NULL` (from the schema, or an `IS NOT NULL` condition): one NULL makes it return no rows | warn |
| `correctness/limit-without-order` | A top-level `LIMIT` / `OFFSET` without `ORDER BY` (`LIMIT 1` alone and `FOR UPDATE` queues excepted) | warn |

## Planned rule packs

| Pack | Example | What goes wrong |
|---|---|---|
| schema | unknown tables / columns, INSERT missing a `NOT NULL` column | errors only in production |
| performance | filtering on unindexed columns, `LIKE '%x'`, wrapping an indexed column in a function | slow queries |
| injection | values formatted into SQL strings | SQL injection |

## Usage

```bash
cargo install querylint --locked
# or the latest development version:
# cargo install --git https://github.com/imanect-labs/querylint --locked
querylint --config querylint.toml
#   --lang en|ja       output language (default: `lang` in the config, then LC_ALL / LANG, then English)
#   --all              report every finding, ignoring the baseline (exit 0)
#   --update-baseline  rewrite the baseline with the current findings
#   --list-dynamic     list SQL built at runtime (format!, QueryBuilder) that cannot be checked
```

`querylint.toml`:

```toml
migrations = "migrations"          # *.sql, applied in file-name order
sources = ["src/*.rs", "queries/*.sql"]  # git pathspecs: Rust sources and/or .sql query files
baseline = "querylint-baseline.json"
# lang = "ja"                      # output language (en / ja)

[rules]                            # off / warn / error (default: error), by rule ID or pack
"scope/truncate" = "warn"

[[scope]]
name = "tenant"
columns = ["tenant_id"]            # a table is in this scope if it has one of these columns
allow_marker = "tenant-sql"        # exempt a query with `// tenant-sql: allow(<reason>)`
anchor_functions = ["current_tenant"]

[scope.exclude_tables]
tenants = "the tenant registry itself"
```

- **Schema** comes from your migrations: `CREATE TABLE`, `ADD` / `DROP COLUMN`, renames,
  `DROP TABLE`, `PARTITION OF`, `LIKE`.
- **SQL** comes from
  - Rust: the first argument of `sqlx::query*` calls: string literals, `concat!` of literals, and
    `const`s (resolved lexically, like Rust). `#[cfg(test)]`, `#[test]` and test files are skipped.
  - `.sql` files (for example sqlc query files): every statement, split with PostgreSQL's own
    scanner. Files under `migrations` are schema, not queries, and are not linted. Use `$1`-style
    placeholders; allow comments are SQL comments (`-- querylint: allow(<rule>) <reason>`, or
    `/* ... */`), on the lines just above the statement or after its `;` on the same line. A
    comment belongs to one statement only. A file PostgreSQL cannot split is reported as
    `syntax/parse-error`.
- **Exceptions** are explicit: a line comment within the three lines above the call, either
  `// querylint: allow(<rule or pack>[, ...]) <reason>` for any rule, or a scope's own
  `// <allow_marker>: allow(<reason>)` for that scope's rules. A reason is required, and comments
  above the previous call do not count.
- **Severities**: `error` findings fail the run (unless baselined); `warn` findings are printed on
  every run but never fail and never enter the baseline; `off` disables the rule.
- **Baseline**: existing `error` findings are recorded (by file, scope, rule, table and query fingerprint),
  so CI fails only on **new** findings — and on findings that were fixed but are still listed
  (a ratchet).

## Limitations

- SQL built at runtime (`format!`, `QueryBuilder`) and SQL inside macro invocations is not visible
  (`--list-dynamic` lists the call sites).
- Propagation through foreign keys is intentionally not accepted: write
  `AND m.tenant_id = t.tenant_id` explicitly.
- Line numbers count newlines in the decoded string; with `\` line continuations or `concat!` they
  point at the literal's first line.
- Inputs are Rust (sqlx) sources and `.sql` files today; other languages are planned. Named
  parameters of query generators (sqlc's `sqlc.arg(x)` / `@x`) are not recognized as bound values
  yet.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
querylint by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any
additional terms or conditions.
