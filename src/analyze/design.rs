//! The design pack (`design/*`): table design in migrations. Column types are judged statement by
//! statement ([`check_migration`]); what depends on the final schema (a scope column added later,
//! row-level security enabled later, an index created after the foreign key) is judged once
//! every migration is applied ([`post_checks`]).
//!
//! | Rule | Description |
//! |---|---|
//! | `design/money-as-float` | A money-like column (`price`, `amount`, `*_usd`, ...) of type real / double precision |
//! | `design/timestamp-without-tz` | A column of type `timestamp` (without time zone) |
//! | `design/table-without-scope` | A table without a column of a scope listed in `policy.tables_require_scope` |
//! | `design/rls-missing` | A table of a scope listed in `policy.scopes_require_rls` without ENABLE ROW LEVEL SECURITY and a policy |
//! | `design/fk-without-index` | A foreign key whose columns no index starts with |

use serde_json::Value;

use super::privilege::check_privilege;
use super::query::finding;
use super::{parse, Context, Finding};
use crate::ast::{self, field, int, list, location, node, node_of, sval, svals, text};
use crate::message::Msg;
use crate::policy::Policy;
use crate::rules::Rule;
use crate::schema::{relname, IndexKey, Schema, ScopeSpec};

const AT_ALTER_COLUMN_TYPE: i64 = 26;
const CONSTR_FOREIGN: i64 = 10;

/// Checks one migration statement: the privilege pack and the column-type rules. A statement
/// that does not parse is left to the schema loader's warning.
pub fn check_migration(sql: &str, cx: &Context<'_>) -> Vec<Finding> {
    let Ok(tree) = parse(sql) else {
        return Vec::new();
    };
    let mut out = check_privilege(&tree, cx);
    for (table, def, col) in column_defs(&tree) {
        let Some(ty) = type_of(def) else {
            continue;
        };
        let loc = location(def);
        if matches!(ty.as_str(), "float4" | "float8") && cx.policy.is_money(&col) {
            out.push(finding(
                Rule::DesignMoneyAsFloat,
                table.clone(),
                loc,
                Msg::MoneyAsFloat {
                    table: table.clone(),
                    column: col.clone(),
                    ty: if ty == "float4" {
                        "real"
                    } else {
                        "double precision"
                    }
                    .into(),
                },
            ));
        }
        if ty == "timestamp" {
            out.push(finding(
                Rule::DesignTimestampWithoutTz,
                table.clone(),
                loc,
                Msg::TimestampWithoutTz { table, column: col },
            ));
        }
    }
    out
}

/// The last name of a column's type (`float8`, `timestamp`, ...).
pub(crate) fn type_of(def: &Value) -> Option<String> {
    field(def, "type_name")
        .and_then(|t| list(t, "names").last())
        .and_then(sval)
        .map(str::to_lowercase)
}

/// (table, ColumnDef, column) of CREATE TABLE columns, ADD COLUMN and ALTER COLUMN TYPE.
fn column_defs(tree: &Value) -> Vec<(String, &Value, String)> {
    let mut out = Vec::new();
    for raw in list(tree, "stmts") {
        match field(raw, "stmt").and_then(node) {
            Some(("CreateStmt", body)) => {
                let table = field(body, "relation").map_or_else(String::new, relname);
                for elt in list(body, "table_elts") {
                    if let Some(def) = node_of(elt, "ColumnDef") {
                        out.push((table.clone(), def, text(def, "colname").to_lowercase()));
                    }
                }
            }
            Some(("AlterTableStmt", body)) => {
                let table = field(body, "relation").map_or_else(String::new, relname);
                for cmd in list(body, "cmds")
                    .iter()
                    .filter_map(|c| node_of(c, "AlterTableCmd"))
                {
                    let Some(def) = field(cmd, "def").and_then(|d| node_of(d, "ColumnDef")) else {
                        continue;
                    };
                    match int(cmd, "subtype") {
                        ast::AT_ADD_COLUMN => {
                            out.push((table.clone(), def, text(def, "colname").to_lowercase()));
                        }
                        AT_ALTER_COLUMN_TYPE => {
                            out.push((table.clone(), def, text(cmd, "name").to_lowercase()));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// A foreign key declared by a migration statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKey {
    pub table: String,
    pub columns: Vec<String>,
    pub references: String,
    pub location: Option<usize>,
}

/// What a migration statement declares that the final checks need.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Declared {
    /// Tables created (not partitions, whose design is the parent's), with the location of
    /// the name.
    pub tables: Vec<(String, Option<usize>)>,
    /// Foreign keys: table, columns, referenced table, and the location of the constraint.
    pub foreign_keys: Vec<ForeignKey>,
}

/// The tables and foreign keys a migration statement declares.
pub fn declared(sql: &str) -> Declared {
    let mut d = Declared::default();
    let Ok(tree) = parse(sql) else {
        return d;
    };
    for raw in list(&tree, "stmts") {
        match field(raw, "stmt").and_then(node) {
            Some(("CreateStmt", body)) => {
                let table = field(body, "relation").map_or_else(String::new, relname);
                if field(body, "partbound").is_none() {
                    d.tables
                        .push((table.clone(), field(body, "relation").and_then(location)));
                }
                for elt in list(body, "table_elts") {
                    match node(elt) {
                        Some(("ColumnDef", def)) => {
                            let col = text(def, "colname").to_lowercase();
                            for c in list(def, "constraints") {
                                if let Some(fk) = node_of(c, "Constraint").and_then(foreign) {
                                    d.foreign_keys.push(ForeignKey {
                                        columns: vec![col.clone()],
                                        ..fk.on(&table)
                                    });
                                }
                            }
                        }
                        Some(("Constraint", c)) => {
                            if let Some(fk) = foreign(c) {
                                d.foreign_keys.push(fk.on(&table));
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some(("AlterTableStmt", body)) => {
                let table = field(body, "relation").map_or_else(String::new, relname);
                for cmd in list(body, "cmds")
                    .iter()
                    .filter_map(|c| node_of(c, "AlterTableCmd"))
                {
                    let def = field(cmd, "def");
                    if let Some(fk) = def.and_then(|d| node_of(d, "Constraint")).and_then(foreign) {
                        d.foreign_keys.push(fk.on(&table));
                    }
                    if let Some(cd) = def.and_then(|d| node_of(d, "ColumnDef")) {
                        let col = text(cd, "colname").to_lowercase();
                        for c in list(cd, "constraints") {
                            if let Some(fk) = node_of(c, "Constraint").and_then(foreign) {
                                d.foreign_keys.push(ForeignKey {
                                    columns: vec![col.clone()],
                                    ..fk.on(&table)
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    d
}

/// A FOREIGN KEY constraint (its columns are empty for a column constraint).
fn foreign(c: &Value) -> Option<ForeignKey> {
    if int(c, "contype") != CONSTR_FOREIGN {
        return None;
    }
    let columns = svals(list(c, "fk_attrs"))?
        .into_iter()
        .map(str::to_lowercase)
        .collect();
    Some(ForeignKey {
        table: String::new(),
        columns,
        references: field(c, "pktable").map_or_else(String::new, relname),
        location: location(c),
    })
}

impl ForeignKey {
    fn on(self, table: &str) -> ForeignKey {
        ForeignKey {
            table: table.to_string(),
            ..self
        }
    }
}

/// A finding of the final checks, with the index of the declaration it is reported at.
pub struct PostFinding {
    /// Index into the declarations passed to [`post_checks`].
    pub at: usize,
    pub finding: Finding,
}

/// The checks on the final schema. `decls[i]` is what statement `i` declared; findings point at
/// the statement that created the table or the foreign key.
pub fn post_checks(
    schema: &Schema,
    scopes: &[ScopeSpec],
    policy: &Policy,
    decls: &[Declared],
) -> Vec<PostFinding> {
    let mut out = Vec::new();
    let created = |table: &str| {
        decls
            .iter()
            .rposition(|d| d.tables.iter().any(|(t, _)| t == table))
    };
    let tables: Vec<(usize, &String, Option<usize>)> = decls
        .iter()
        .enumerate()
        .flat_map(|(i, d)| d.tables.iter().map(move |(t, loc)| (i, t, *loc)))
        .collect();
    for (at, table, loc) in tables {
        // Only the last CREATE of a name counts (dropped and recreated tables).
        if created(table) != Some(at) || schema.columns(table).is_none() {
            continue;
        }
        for scope in scopes {
            if policy.tables_require_scope.contains(&scope.name)
                && !scope.exclude_tables.contains_key(table)
                && schema.scope_columns(table, scope).is_empty()
            {
                out.push(PostFinding {
                    at,
                    finding: finding(
                        Rule::DesignTableWithoutScope,
                        table.clone(),
                        loc,
                        Msg::TableWithoutScope {
                            table: table.clone(),
                            scope: scope.name.clone(),
                            columns: scope.columns.clone(),
                        },
                    ),
                });
            }
            if policy.scopes_require_rls.contains(&scope.name)
                && !schema.scope_columns(table, scope).is_empty()
                && !(schema.rls_enabled(table) && schema.has_policy(table))
            {
                out.push(PostFinding {
                    at,
                    finding: finding(
                        Rule::DesignRlsMissing,
                        table.clone(),
                        loc,
                        Msg::RlsMissing {
                            table: table.clone(),
                            scope: scope.name.clone(),
                            enabled: schema.rls_enabled(table),
                        },
                    ),
                });
            }
        }
    }
    for (at, d) in decls.iter().enumerate() {
        for fk in &d.foreign_keys {
            let (table, cols, to) = (&fk.table, &fk.columns, &fk.references);
            // A key dropped and declared again is reported once, where it is declared last.
            let redeclared = decls[at + 1..].iter().any(|later| {
                later
                    .foreign_keys
                    .iter()
                    .any(|l| l.table == *table && l.columns == *cols && l.references == *to)
            });
            if redeclared {
                continue;
            }
            // A column constraint has no column list of its own: it is the column defined.
            if cols.is_empty() || schema.columns(table).is_none() {
                continue;
            }
            if !cols
                .iter()
                .all(|c| schema.has_column(table, c) == Some(true))
            {
                continue;
            }
            let covered = schema.indexes(table).iter().any(|i| {
                i.keys.len() >= cols.len()
                    && i.keys
                        .iter()
                        .zip(cols)
                        .all(|(k, c)| matches!(k, IndexKey::Column { name, .. } if name == c))
            }) || schema.indexes(table).iter().any(|i| {
                // An index on the same columns in another order serves the lookups too.
                i.keys.len() == cols.len()
                    && cols.iter().all(|c| {
                        i.keys
                            .iter()
                            .any(|k| matches!(k, IndexKey::Column { name, .. } if name == c))
                    })
            });
            if !covered {
                out.push(PostFinding {
                    at,
                    finding: finding(
                        Rule::DesignFkWithoutIndex,
                        table.clone(),
                        fk.location,
                        Msg::FkWithoutIndex {
                            table: table.clone(),
                            columns: cols.clone(),
                            references: to.clone(),
                        },
                    ),
                });
            }
        }
    }
    out
}
