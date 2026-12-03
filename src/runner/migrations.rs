//! Replays the migrations into the schema and lints them: the privilege and design packs, one
//! statement at a time (against the schema as it is at that point), then the design checks on
//! the final schema.

use std::path::Path;

use super::{normalize, record, Checker, Config, Report};
use crate::analyze::design::{check_migration, declared, post_checks, Declared};
use crate::analyze::Context;
use crate::extract::SqlSite;
use crate::rules::Severities;
use crate::schema::Schema;
use crate::sqlfile;

/// Builds the schema from the migrations, recording migration findings in `report`.
pub(super) fn load(
    root: &Path,
    cfg: &Config,
    severities: &Severities,
    report: &mut Report,
) -> Result<Schema, String> {
    let dir = root.join(&cfg.migrations);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "sql"))
        .collect();
    files.sort();
    let mut schema = Schema::default();
    // Every statement: where it is and what it declared (for the final checks).
    let mut sites: Vec<(String, SqlSite, Vec<String>)> = Vec::new();
    let mut decls: Vec<Declared> = Vec::new();
    let base = normalize(&cfg.migrations);
    for f in files {
        let sql = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        let name = f.display().to_string();
        let rel = f
            .file_name()
            .map_or_else(String::new, |n| base.join(n).display().to_string());
        let mut w = Vec::new();
        match sqlfile::split(&sql) {
            Ok(statements) => {
                for st in statements {
                    let site = SqlSite {
                        call_line: st.code_line,
                        sql_line: st.start_line,
                        via_const: false,
                        sql: st.sql,
                    };
                    let findings = {
                        let cx = Context {
                            schema: &schema,
                            scopes: &cfg.scopes,
                            policy: &cfg.policy,
                            path: &rel,
                        };
                        check_migration(&site.sql, &cx)
                    };
                    let checker = Checker {
                        schema: &schema,
                        scopes: &cfg.scopes,
                        severities,
                        policy: &cfg.policy,
                    };
                    let comments: Vec<&str> = st.comments.iter().map(String::as_str).collect();
                    record(&rel, &site, &comments, &checker, report, findings);
                    decls.push(declared(&site.sql));
                    schema.apply_ddl(&site.sql, &mut w);
                    sites.push((rel.clone(), site, st.comments));
                }
            }
            // Not splittable: apply it whole (its parsable statements) without linting.
            Err(_) => schema.apply_ddl(&sql, &mut w),
        }
        report
            .warnings
            .extend(w.into_iter().map(|m| m.in_file(&name)));
    }
    let checker = Checker {
        schema: &schema,
        scopes: &cfg.scopes,
        severities,
        policy: &cfg.policy,
    };
    for p in post_checks(&schema, &cfg.scopes, &cfg.policy, &decls) {
        let (path, site, comments) = &sites[p.at];
        let comments: Vec<&str> = comments.iter().map(String::as_str).collect();
        record(path, site, &comments, &checker, report, vec![p.finding]);
    }
    Ok(schema)
}
