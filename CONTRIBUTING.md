# Contributing to querylint

Thanks for your interest! Issues and pull requests are welcome in English or Japanese.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo deny --all-features check   # licenses, advisories, sources
```

Building needs a C toolchain and `libclang` (pg_query builds libpg_query with bindgen).

## Ground rules

- **Fail closed.** When querylint cannot prove a query is safe, it reports it. A rule that silently
  passes what it does not understand is a bug.
- **Every rule change starts with a failing test.** Add the SQL that is wrongly accepted (or wrongly
  reported) to `tests/engine.rs`, watch it fail, then fix the engine.
- **No project-specific knowledge in the code.** Table names, column names and conventions come
  from the configuration file.
- `unwrap` / `expect` / `panic` are denied outside tests; propagate errors instead.
- Keep each source file under 1000 lines; split by responsibility when it grows.

## Reporting a false negative (a query that should have been reported)

Please include the SQL, the relevant `CREATE TABLE` statements and your configuration. These are
security-relevant: if the query is exploitable in a public project, report it privately to the
maintainers first.
