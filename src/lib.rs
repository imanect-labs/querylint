//! SQL のスコープ条件（tenant・org 等）を、PostgreSQL の構文木で静的に検査するリンタ。
//!
//! 「`tenant_id` という文字列があるか」ではなく、**スコープ表の参照ごとに、スコープ列が束縛済みの値に
//! 等しい行だけを返すことが構文から言えるか**を判定する（規則は [`analyze`]）。言えないものは
//! fail-closed で指摘する。正当な例外は注記で外し、既存の指摘はベースラインに載せて新規分だけで落とす。
//!
//! 構成:
//! - [`schema`] — migration からスコープ表を導出する
//! - [`analyze`] — SQL 1 本を判定する（言語に依存しない中核）
//! - [`extract`] — Rust（sqlx）のソースから SQL を取り出す
//! - [`baseline`] — 既存の指摘によるラチェット
//! - [`runner`] — 設定を読んでリポジトリ全体を検査する

pub mod analyze;
mod ast;
pub mod baseline;
pub mod extract;
pub mod message;
pub mod rules;
pub mod runner;
pub mod schema;

pub use analyze::{check, Finding};
pub use message::{Lang, Msg};
pub use rules::{Rule, Severity};
pub use schema::{Schema, ScopeSpec};
