# Changelog

All notable changes to querylint are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Rule IDs never change once released.

## [Unreleased]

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

[Unreleased]: https://github.com/imanect-labs/querylint/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/imanect-labs/querylint/releases/tag/v0.1.0
