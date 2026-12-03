//! A semantic linter for PostgreSQL queries embedded in application code.
//!
//! SQL is parsed with PostgreSQL's own parser and checked against the schema learned from
//! migrations, by rule packs: authorization scope (`scope/*`: for each reference to a scoped table,
//! whether the syntax shows that only rows whose scope column equals a bound value are returned,
//! fail-closed), schema mismatches (`schema/*`), destructive statements (`safety/*`), silently
//! wrong results (`correctness/*`), predicates that cannot use an index (`performance/*`), SQL
//! built at runtime (`injection/*`), statements that widen privileges (`privilege/*`), reading
//! more than needed (`fetch/*`), lock patterns (`ops/*`), table design in migrations (`design/*`)
//! and the project's own conventions (`filter/*`, `column/*`, `boundary/*`, configured in
//! [`policy`]). Legitimate exceptions are suppressed with annotations; existing findings go in a
//! baseline so only new ones fail.
//!
//! Layout:
//! - [`schema`] — learns tables, columns, defaults, views and indexes from migrations
//! - [`analyze`] — checks a single SQL statement (the language-independent core)
//! - [`extract`] — extracts SQL from Rust (sqlx) source
//! - [`calls`] — facts about each sqlx call (binds, loops, executors, how results are used)
//! - [`policy`] — the project's conventions (`[policy]`)
//! - [`baseline`] — ratchet over existing findings
//! - [`runner`] — reads the config and checks the whole repository

pub mod analyze;
mod ast;
pub mod baseline;
pub mod calls;
pub mod extract;
pub mod message;
pub mod policy;
pub mod rules;
pub mod runner;
pub mod schema;
pub mod sqlfile;

pub use analyze::{check, check_in, Context, Finding};
pub use message::{Lang, Msg};
pub use rules::{Rule, Severity};
pub use schema::{Schema, ScopeSpec};
