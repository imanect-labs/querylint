# querylint — agent instructions

A semantic linter for PostgreSQL queries embedded in application code. Read `README.md` for what it
checks and `CONTRIBUTING.md` for the ground rules; this file only adds what an agent needs.

## Layout

| Path | Role |
|---|---|
| `src/schema.rs` | Schema (tables → ordered columns) replayed from migration DDL; scope definitions |
| `src/analyze/` | The language-independent core: one SQL string → findings. `level.rs` resolves columns and builds equality classes (union-find); `stmt.rs` walks statements |
| `src/extract.rs` | Pulls SQL out of Rust sources (sqlx calls), resolves `const`s lexically, reads line comments |
| `src/runner.rs` | Config, repository scan (`git ls-files`), allow comments |
| `src/baseline.rs` | Ratchet baseline (path, scope, rule, table, query fingerprint) |
| `tests/engine.rs` | Engine behaviour, one SQL per assertion — the specification |

## Rules for changes

- Verify before claiming done: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
  `cargo test --all-features`, and `cargo deny --all-features check` when dependencies change. Show the output.
- Fix a missed or wrong verdict by first adding the SQL to `tests/engine.rs` and confirming it fails.
- Fail closed: unknown syntax, unresolved columns and unreadable code must lead to a finding, never to a pass.
- The syntax tree is pg_query's protobuf serialized to JSON (`src/ast.rs`); enum values in `ast.rs`
  must match `pg_query::protobuf`.
- Work on a branch and open a pull request; do not push to `main` without being asked.
- Commit messages: English, imperative, concise.
