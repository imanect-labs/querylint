//! The privilege pack (`privilege/*`): statements that widen what the database lets a session
//! do. Checked in application SQL and in migrations.
//!
//! | Rule | Description |
//! |---|---|
//! | `privilege/grant-all` | `GRANT ALL` (also in `ALTER DEFAULT PRIVILEGES`), a role given SUPERUSER or CREATEROLE |
//! | `privilege/rls-bypass` | `SET row_security = off`, `DISABLE` / `NO FORCE ROW LEVEL SECURITY`, BYPASSRLS, a policy whose condition is `true` |
//! | `privilege/role-switch` | `SET ROLE`, `SET SESSION AUTHORIZATION`, `set_config('role', ...)` |
//! | `privilege/security-definer` | A SECURITY DEFINER function without `SET search_path` |
//! | `privilege/tenant-context-forge` | A write to a configured session setting (or `set_config` with a name chosen at run time) outside the allowed files |

use serde_json::Value;

use super::query::finding;
use super::{Context, Finding};
use crate::ast::{field, int, list, location, node, node_of, sval, svals, text};
use crate::message::Msg;
use crate::policy::path_allowed;
use crate::rules::Rule;
use crate::schema::relname;

const AT_DISABLE_ROW_SECURITY: i64 = 57;
const AT_NO_FORCE_ROW_SECURITY: i64 = 59;
const VAR_SET_VALUE: i64 = 1;
const VAR_SET_DEFAULT: i64 = 2;

pub(super) fn check_privilege(tree: &Value, cx: &Context<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    walk(tree, &mut |kind, body| match kind {
        "GrantStmt" => grant(body, &mut out),
        // Its GrantStmt is a plain field, not a node the walk visits.
        "AlterDefaultPrivilegesStmt" => {
            if let Some(action) = field(body, "action") {
                grant(action, &mut out);
            }
        }
        "CreateRoleStmt" | "AlterRoleStmt" => role_options(body, &mut out),
        "VariableSetStmt" => set(body, cx, &mut out),
        "FuncCall" => set_config(body, cx, &mut out),
        "AlterTableStmt" => alter_table(body, &mut out),
        "CreatePolicyStmt" => policy(body, &mut out),
        "CreateFunctionStmt" | "AlterFunctionStmt" => security_definer(kind, body, &mut out),
        _ => {}
    });
    out
}

/// Calls `f(kind, body)` for every node of the tree.
fn walk(v: &Value, f: &mut impl FnMut(&str, &Value)) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                if k.chars().next().is_some_and(char::is_uppercase) {
                    f(k, child);
                }
                walk(child, f);
            }
        }
        Value::Array(items) => {
            for child in items {
                walk(child, f);
            }
        }
        _ => {}
    }
}

fn push(out: &mut Vec<Finding>, rule: Rule, table: String, loc: Option<usize>, msg: Msg) {
    out.push(finding(rule, table, loc, msg));
}

/// `GRANT ALL` (an empty privilege list is ALL). Revokes are not reported.
fn grant(body: &Value, out: &mut Vec<Finding>) {
    if body.get("is_grant").and_then(Value::as_bool) == Some(true)
        && list(body, "privileges").is_empty()
    {
        let loc = list(body, "objects")
            .first()
            .and_then(|o| node(o).and_then(|(_, b)| location(b)));
        push(
            out,
            Rule::PrivilegeGrantAll,
            String::new(),
            loc,
            Msg::GrantAll {
                what: "GRANT ALL".into(),
            },
        );
    }
}

fn role_options(body: &Value, out: &mut Vec<Finding>) {
    for opt in list(body, "options") {
        let Some(d) = node_of(opt, "DefElem") else {
            continue;
        };
        let on = field(d, "arg")
            .and_then(|a| node_of(a, "Boolean"))
            .is_some_and(|b| b.get("boolval").and_then(Value::as_bool) == Some(true));
        if !on {
            continue;
        }
        let name = text(d, "defname");
        let (rule, msg) = match name {
            "superuser" | "createrole" => (
                Rule::PrivilegeGrantAll,
                Msg::GrantAll {
                    what: name.to_uppercase(),
                },
            ),
            "bypassrls" => (
                Rule::PrivilegeRlsBypass,
                Msg::RlsBypass {
                    how: "BYPASSRLS".into(),
                },
            ),
            _ => continue,
        };
        push(out, rule, String::new(), location(d), msg);
    }
}

/// The value of a string or integer constant as text (`'off'`, `off`, `0`).
fn string_const(v: &Value) -> Option<String> {
    let val = node_of(v, "AConst").and_then(|c| field(c, "val"))?;
    if let Some(s) = field(val, "Sval") {
        return Some(text(s, "sval").to_lowercase());
    }
    field(val, "Ival").map(|i| int(i, "ival").to_string())
}

/// `SET name = value` (statements have no location).
fn set(body: &Value, cx: &Context<'_>, out: &mut Vec<Finding>) {
    if !matches!(int(body, "kind"), VAR_SET_VALUE | VAR_SET_DEFAULT) {
        return;
    }
    let name = text(body, "name").to_lowercase();
    let value = list(body, "args").first().and_then(string_const);
    setting(&name, value.as_deref(), None, cx, out);
}

/// `set_config('name', value, is_local)`.
fn set_config(body: &Value, cx: &Context<'_>, out: &mut Vec<Finding>) {
    let name = svals(list(body, "funcname")).and_then(|n| n.last().map(|s| s.to_lowercase()));
    if name.as_deref() != Some("set_config") {
        return;
    }
    let args = list(body, "args");
    let Some(setting_name) = args.first().and_then(string_const) else {
        // A name chosen at run time (`set_config($1, ...)`) can be the tenant context.
        dynamic_setting(location(body), cx, out);
        return;
    };
    let value = args.get(1).and_then(string_const);
    setting(&setting_name, value.as_deref(), location(body), cx, out);
}

/// `set_config` with a name that is not a constant, outside the files allowed to write the
/// tenant context (only when one is configured).
fn dynamic_setting(loc: Option<usize>, cx: &Context<'_>, out: &mut Vec<Finding>) {
    let Some(tc) = &cx.policy.tenant_context else {
        return;
    };
    if tc.settings.is_empty() || path_allowed(&tc.allowed, cx.path) {
        return;
    }
    push(
        out,
        Rule::PrivilegeTenantContextForge,
        String::new(),
        loc,
        Msg::TenantContextForge {
            setting: tc.settings.join(" / "),
        },
    );
}

fn setting(
    name: &str,
    value: Option<&str>,
    loc: Option<usize>,
    cx: &Context<'_>,
    out: &mut Vec<Finding>,
) {
    match name {
        "role" | "session_authorization" => push(
            out,
            Rule::PrivilegeRoleSwitch,
            String::new(),
            loc,
            Msg::RoleSwitch {
                setting: if name == "role" {
                    "SET ROLE".into()
                } else {
                    "SET SESSION AUTHORIZATION".into()
                },
            },
        ),
        "row_security" if matches!(value, Some("off" | "false" | "0")) => push(
            out,
            Rule::PrivilegeRlsBypass,
            String::new(),
            loc,
            Msg::RlsBypass {
                how: "SET row_security = off".into(),
            },
        ),
        _ => {
            let Some(tc) = &cx.policy.tenant_context else {
                return;
            };
            if tc.settings.iter().any(|s| s.eq_ignore_ascii_case(name))
                && !path_allowed(&tc.allowed, cx.path)
            {
                push(
                    out,
                    Rule::PrivilegeTenantContextForge,
                    String::new(),
                    loc,
                    Msg::TenantContextForge {
                        setting: name.to_string(),
                    },
                );
            }
        }
    }
}

fn alter_table(body: &Value, out: &mut Vec<Finding>) {
    let table = field(body, "relation").map_or_else(String::new, relname);
    for cmd in list(body, "cmds") {
        let how = match node_of(cmd, "AlterTableCmd").map(|c| int(c, "subtype")) {
            Some(AT_DISABLE_ROW_SECURITY) => "DISABLE ROW LEVEL SECURITY",
            Some(AT_NO_FORCE_ROW_SECURITY) => "NO FORCE ROW LEVEL SECURITY",
            _ => continue,
        };
        push(
            out,
            Rule::PrivilegeRlsBypass,
            table.clone(),
            field(body, "relation").and_then(location),
            Msg::RlsBypass { how: how.into() },
        );
    }
}

fn is_true(v: &Value) -> bool {
    match node(v) {
        Some(("AConst", c)) => field(c, "val")
            .and_then(|val| field(val, "Boolval"))
            .is_some_and(|b| b.get("boolval").and_then(Value::as_bool) == Some(true)),
        Some(("TypeCast", c)) => field(c, "arg").is_some_and(|a| {
            is_true(a) || string_const(a).is_some_and(|s| matches!(s.as_str(), "t" | "true" | "on"))
        }),
        _ => false,
    }
}

/// A policy whose USING / WITH CHECK is `true` lets every row through.
fn policy(body: &Value, out: &mut Vec<Finding>) {
    if ["qual", "with_check"]
        .iter()
        .filter_map(|k| field(body, k))
        .any(is_true)
    {
        let table = field(body, "table").map_or_else(String::new, relname);
        push(
            out,
            Rule::PrivilegeRlsBypass,
            table,
            field(body, "table").and_then(location),
            Msg::RlsBypass {
                how: "CREATE POLICY ... USING (true)".into(),
            },
        );
    }
}

fn security_definer(kind: &str, body: &Value, out: &mut Vec<Finding>) {
    let opts = if kind == "CreateFunctionStmt" {
        list(body, "options")
    } else {
        list(body, "actions")
    };
    let defs: Vec<&Value> = opts.iter().filter_map(|o| node_of(o, "DefElem")).collect();
    let definer = defs.iter().find(|d| {
        text(d, "defname") == "security"
            && field(d, "arg")
                .and_then(|a| node_of(a, "Boolean"))
                .is_some_and(|b| b.get("boolval").and_then(Value::as_bool) == Some(true))
    });
    let Some(definer) = definer else {
        return;
    };
    let pinned = defs.iter().any(|d| {
        text(d, "defname") == "set"
            && field(d, "arg")
                .and_then(|a| node_of(a, "VariableSetStmt"))
                .is_some_and(|v| text(v, "name").eq_ignore_ascii_case("search_path"))
    });
    if pinned {
        return;
    }
    let name = if kind == "CreateFunctionStmt" {
        list(body, "funcname")
    } else {
        field(body, "func").map_or(&[][..], |f| list(f, "objname"))
    };
    let function = name.iter().filter_map(sval).collect::<Vec<_>>().join(".");
    push(
        out,
        Rule::PrivilegeSecurityDefiner,
        String::new(),
        location(definer),
        Msg::SecurityDefiner { function },
    );
}
