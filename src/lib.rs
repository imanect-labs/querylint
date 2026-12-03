//! A linter that statically checks SQL scope conditions (tenant, org, etc.) on the PostgreSQL syntax tree.
//!
//! Rather than asking "does the string `tenant_id` appear", it decides **whether the syntax shows that each reference to a scoped table
//! returns only rows whose scope column equals a bound value** (rules in [`analyze`]). Anything that cannot be shown
//! is reported fail-closed. Legitimate exceptions are suppressed with annotations; existing findings go in a baseline so only new ones fail.
//!
//! Layout:
//! - [`schema`] — derives scoped tables from migrations
//! - [`analyze`] — checks a single SQL statement (the language-independent core)
//! - [`extract`] — extracts SQL from Rust (sqlx) source
//! - [`baseline`] — ratchet over existing findings
//! - [`runner`] — reads the config and checks the whole repository

pub mod analyze;
mod ast;
pub mod baseline;
pub mod extract;
pub mod message;
pub mod rules;
pub mod runner;
pub mod schema;
pub mod sqlfile;

pub use analyze::{check, Finding};
pub use message::{Lang, Msg};
pub use rules::{Rule, Severity};
pub use schema::{Schema, ScopeSpec};
