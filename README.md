# querylint

[日本語](README.ja.md)

**A semantic linter for PostgreSQL queries embedded in application code.**

querylint reads the SQL your application sends to PostgreSQL, parses it with **the real PostgreSQL
parser** ([libpg_query](https://github.com/pganalyze/libpg_query)), learns your schema from your
**migrations**, and checks what the query *means* — without connecting to a database.

> **Status: pre-release (0.1 in progress).** The first rule pack (tenant / authorization scope) was
> built for, and tested against, a production multi-tenant codebase (about 950 queries). Rule IDs,
> configuration and messages will change
> before 0.1. Diagnostic messages are currently in Japanese; English becomes the default in 0.1
> (Japanese stays available).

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
| **querylint** | What queries **mean** (authorization scope, and more to come), offline, from app code |

## Rules (current: scope pack)

Scopes are configurable: a tenant (`tenant_id`), an organization inside a tenant (`org`), or any
other column that says whose a row is. A table is in a scope if its schema has the column.

| Rule | What it reports |
|---|---|
| S0 | A scoped table referenced where querylint cannot analyze it (MERGE, LOCK, NATURAL JOIN, column aliases on a base table, PL/pgSQL bodies) — fail-closed |
| S1 | A reference to a scoped table without `scope_column = <bound value>` as a top-level `AND` equality |
| S2 | An INSERT into a scoped table that does not put a bound value into the scope column |
| S3 | Rewriting a scope column (UPDATE SET, ON CONFLICT DO UPDATE SET) |
| S4 | ON CONFLICT DO UPDATE whose conflict target lacks the scope column (can overwrite another scope's row) |
| S5 | TRUNCATE of a scoped table |

A *bound value* is a parameter (a cast on the parameter side is fine; a cast on the column side such
as `tenant_id::varchar(1)` is not), a configured anchor function (e.g. `current_tenant()`), a column
of an outer query level that is itself bound (correlated subqueries, LATERAL), or a column of a
derived table that only outputs bound values. Recursive CTEs are judged by a greatest fixpoint.

What querylint proves is that **the condition exists**. It does not know what your application binds
to `$1`; enforce that at runtime (for example with PostgreSQL row-level security).

## Planned rule packs

| Pack | Example | What goes wrong |
|---|---|---|
| safety | `UPDATE` / `DELETE` without `WHERE`, `TRUNCATE` / `DROP` in app code | every row is changed or deleted |
| correctness | `x = NULL`, `NOT IN (SELECT ...)` over a nullable column, `LIMIT` without `ORDER BY` | silently wrong results |
| schema | unknown tables / columns, INSERT missing a `NOT NULL` column | errors only in production |
| performance | filtering on unindexed columns, `LIKE '%x'`, wrapping an indexed column in a function | slow queries |
| injection | values formatted into SQL strings | SQL injection |

## Usage

```bash
cargo install --git https://github.com/imanect-labs/querylint
querylint --config querylint.toml
#   --all              report every finding, ignoring the baseline (exit 0)
#   --update-baseline  rewrite the baseline with the current findings
#   --list-dynamic     list SQL built at runtime (format!, QueryBuilder) that cannot be checked
```

`querylint.toml`:

```toml
migrations = "migrations"          # *.sql, applied in file-name order
sources = ["src/*.rs"]             # git pathspecs of Rust sources
baseline = "querylint-baseline.json"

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
- **SQL** comes from the first argument of `sqlx::query*` calls: string literals, `concat!` of
  literals, and `const`s (resolved lexically, like Rust). `#[cfg(test)]`, `#[test]` and test files
  are skipped.
- **Exceptions** are explicit: a line comment `// <allow_marker>: allow(<reason>)` within the three
  lines above the call (a reason is required; comments above the previous call do not count).
- **Baseline**: existing findings are recorded (by file, scope, rule, table and query fingerprint),
  so CI fails only on **new** findings — and on findings that were fixed but are still listed
  (a ratchet).

## Limitations

- SQL built at runtime (`format!`, `QueryBuilder`) and SQL inside macro invocations is not visible
  (`--list-dynamic` lists the call sites).
- Propagation through foreign keys is intentionally not accepted: write
  `AND m.tenant_id = t.tenant_id` explicitly.
- Line numbers count newlines in the decoded string; with `\` line continuations or `concat!` they
  point at the literal's first line.
- Only Rust + sqlx sources today. Plain `.sql` files and other languages are planned.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
querylint by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any
additional terms or conditions.
