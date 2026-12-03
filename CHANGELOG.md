# Changelog

All notable changes to querylint are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Rule IDs never change once released.

## [Unreleased]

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
