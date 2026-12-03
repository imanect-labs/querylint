# Changelog

All notable changes to querylint are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Rule IDs never change once released.

## [Unreleased]

## [0.3.0] - 2026-12-03

Thirty-one new rules: five new packs (privilege, fetch, design, ops, and the policy-driven
filter / column / boundary rules), more correctness, performance, scope and injection rules, and
lint for migrations.

### Added

- Privilege pack (`privilege/*`): `GRANT ALL` and SUPERUSER / CREATEROLE roles, turning
  row-level security off or bypassing it, role switches, SECURITY DEFINER functions without a
  pinned `search_path`, and writes to the session settings RLS trusts outside the allowed files.
- Fetch pack (`fetch/*`): `SELECT *` / `RETURNING *`, unbounded reads of large tables, rows
  filtered in Rust after `fetch_all`, queries inside loops (N+1), and `count(*)` used to test
  existence.
- Design pack (`design/*`): tables without a required scope column, scoped tables without
  row-level security, foreign keys without an index, money stored as floating point, and
  `timestamp` without time zone.
- Ops pack (`ops/*`): queue-style `FOR UPDATE ... LIMIT` without `SKIP LOCKED`, and functions that
  lock the same tables in opposite orders.
- Policy-driven rules, configured in the new `[policy]` table and inactive until configured:
  `filter/required-predicate` (e.g. soft delete), `column/sensitive-read`,
  `column/immutable-write`, `scope/write-without-version`, `boundary/table-owner` and
  `boundary/executor`.
- `correctness/bind-count`, `correctness/cartesian-join`, `correctness/between-timestamp`,
  `correctness/distinct-hides-join`, `correctness/order-by-random`, `performance/deep-offset`,
  `performance/or-across-columns` and `injection/like-wildcard`.
- Migrations are linted: the privilege and design packs check each statement against the schema
  as it is at that point, and the design checks that depend on later migrations run on the final
  schema. Findings support the same allow comments and baseline as queries.
- The schema model learns column types, row-level security and policies.
- `analyze::check_in` takes a `Context` (schema, scopes, policy, file path); `check` stays as a
  shortcut without a policy.

### Changed

- A finding without a position inside its statement is reported at the statement's first line
  with text, not at the line its text starts after the previous statement.

## [0.2.0] - 2026-12-03

querylint is now a general semantic linter: three new rule packs join scope, safety and
correctness.

### Added

- Schema pack (`schema/*`): unknown tables, unknown columns (reported only where the table is
  certain), and INSERTs that omit a NOT NULL column without a default. The schema model now also
  learns column defaults and identity, views, materialized views, indexes (method, operator
  class, expression keys, partial-index predicates) and BEFORE INSERT triggers, and applies
  column and index changes to partitions and inheritance children.
- Performance pack (`performance/*`, warn by default): LIKE patterns with a leading wildcard
  (unless a pg_trgm index covers the column), functions or casts around an indexed column without
  a matching expression index, and tables filtered only on columns no index starts with.
- Injection pack (`injection/*`): SQL built with a `format!` that interpolates values (error) and
  other SQL built at runtime (warn). Their baseline fingerprint is the call's source text.
- A `format!` whose placeholders are all literals or `const`s, directly or through an immutable
  `let`, is recovered as SQL and checked like a literal.

### Changed

- The README presents every rule pack, not only authorization scope.
- `extract::Extracted::dynamic` is now a list of `DynamicSite` (line, end line, whether it is an
  interpolating `format!`), and `schema::Index` has a `predicate` field.

## [0.1.0] - 2026-12-03

First public release.

### Added

- Reads SQL from Rust sources (first argument of `sqlx::query*`: literals, `concat!`, lexically
  resolved `const`s) and from `.sql` files (split with PostgreSQL's scanner); learns the schema
  (tables, columns, NOT NULL) from migrations.
- Scope pack (`scope/*`): every reference to a table that has a scope column (tenant, organization,
  ...) must be confined by `column = <bound value>`; JOIN propagation, correlated subqueries,
  LATERAL, CTEs and recursive CTEs are understood; unanalyzable references fail closed.
- Safety pack (`safety/*`): DELETE / UPDATE without WHERE, TRUNCATE and DROP in application code.
- Correctness pack (`correctness/*`): comparisons with NULL, `NOT IN (SELECT ...)` over nullable
  columns, LIMIT / OFFSET without ORDER BY.
- Per-rule and per-pack severities (`off` / `warn` / `error`), allow comments with a required
  reason (`querylint: allow(<rule>) <reason>`), and a ratchet baseline.
- English (default) and Japanese output.

[Unreleased]: https://github.com/imanect-labs/querylint/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/imanect-labs/querylint/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/imanect-labs/querylint/releases/tag/v0.1.0
