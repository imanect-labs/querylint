//! Small helpers for reading the pg_query syntax tree (protobuf serialized to JSON via serde).
//!
//! The tree is walked as JSON rather than as typed protobuf because that lets us **descend into unknown node types without missing anything**.
//! Completeness of the check (never overlooking a table reference hidden somewhere) is verified by generically walking every node
//! (the completeness check in [`crate::analyze`]).
//!
//! Nodes come in two shapes:
//! - Wrapped in `Node`: `{"node": {"SelectStmt": {...}}}`
//! - Fields with a fixed type: `{"relname": ..., "location": ...}` (`InsertStmt.relation`, etc.)

use serde_json::Value;

/// Unwraps a `Node` wrapper and returns (kind, contents). Returns `None` if it is not a wrapper.
pub(crate) fn node(v: &Value) -> Option<(&str, &Value)> {
    let inner = v.get("node")?.as_object()?;
    let (kind, body) = inner.iter().next()?;
    Some((kind.as_str(), body))
}

/// The contents of a `Node` wrapper, if its kind is `kind`.
pub(crate) fn node_of<'a>(v: &'a Value, kind: &str) -> Option<&'a Value> {
    match node(v) {
        Some((k, body)) if k == kind => Some(body),
        _ => None,
    }
}

/// A field whose value is not null.
pub(crate) fn field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key).filter(|x| !x.is_null())
}

/// An array field (empty if absent).
pub(crate) fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// An integer field (0 if absent).
pub(crate) fn int(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(Value::as_i64).unwrap_or(0)
}

/// A string field (empty if absent).
pub(crate) fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// The value of a `String` node.
pub(crate) fn sval(v: &Value) -> Option<&str> {
    node_of(v, "String")?.get("sval")?.as_str()
}

/// A sequence of `String` nodes (`ColumnRef.fields`, function names, operator names, etc.). `None` if anything other than `String` is mixed in.
pub(crate) fn svals(items: &[Value]) -> Option<Vec<&str>> {
    items.iter().map(sval).collect()
}

/// The location (byte offset within the SQL string). `None` if absent.
pub(crate) fn location(v: &Value) -> Option<usize> {
    let loc = v.get("location")?.as_i64()?;
    usize::try_from(loc).ok()
}

// Enum values of pg_query (PostgreSQL 17). Keep them in sync with the protobuf definitions (pg_query::protobuf).
pub(crate) const BOOL_AND: i64 = 1;
pub(crate) const AEXPR_OP: i64 = 1;
pub(crate) const AEXPR_NOT_DISTINCT: i64 = 5;
pub(crate) const JOIN_INNER: i64 = 1;
pub(crate) const JOIN_LEFT: i64 = 2;
pub(crate) const JOIN_RIGHT: i64 = 4;
pub(crate) const SETOP_NONE: i64 = 1;
pub(crate) const ONCONFLICT_UPDATE: i64 = 3;
pub(crate) const AT_ADD_COLUMN: i64 = 1;
pub(crate) const AT_DROP_COLUMN: i64 = 15;
pub(crate) const OBJECT_COLUMN: i64 = 7;
pub(crate) const OBJECT_FOREIGN_TABLE: i64 = 19;
pub(crate) const OBJECT_INDEX: i64 = 21;
pub(crate) const OBJECT_MATVIEW: i64 = 24;
pub(crate) const OBJECT_POLICY: i64 = 29;
pub(crate) const OBJECT_TABLE: i64 = 42;
pub(crate) const OBJECT_VIEW: i64 = 52;
pub(crate) const BOOL_NOT: i64 = 3;
pub(crate) const SUBLINK_ANY: i64 = 3;
pub(crate) const AT_COLUMN_DEFAULT: i64 = 3;
pub(crate) const AT_DROP_NOT_NULL: i64 = 5;
pub(crate) const AT_SET_NOT_NULL: i64 = 6;
pub(crate) const AT_ADD_CONSTRAINT: i64 = 18;
pub(crate) const CONSTR_NOTNULL: i64 = 2;
pub(crate) const CONSTR_DEFAULT: i64 = 3;
pub(crate) const CONSTR_IDENTITY: i64 = 4;
pub(crate) const CONSTR_GENERATED: i64 = 5;
pub(crate) const CONSTR_PRIMARY: i64 = 7;
pub(crate) const CONSTR_UNIQUE: i64 = 8;
pub(crate) const NULLTEST_IS_NOT_NULL: i64 = 2;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn node_unwraps_wrapper() {
        let v = json!({"node": {"ParamRef": {"number": 1}}});
        assert_eq!(node(&v).map(|(k, _)| k), Some("ParamRef"));
        assert!(node_of(&v, "ParamRef").is_some());
        assert!(node_of(&v, "ColumnRef").is_none());
        assert!(node(&json!({"relname": "t"})).is_none());
    }

    #[test]
    fn accessors_default_when_missing() {
        let v = json!({"a": null, "n": 3, "s": "x", "l": [1]});
        assert!(field(&v, "a").is_none());
        assert_eq!(int(&v, "n"), 3);
        assert_eq!(int(&v, "zz"), 0);
        assert_eq!(text(&v, "s"), "x");
        assert_eq!(text(&v, "zz"), "");
        assert_eq!(list(&v, "l").len(), 1);
        assert_eq!(list(&v, "zz").len(), 0);
        assert_eq!(location(&json!({"location": -1})), None);
        assert_eq!(location(&json!({"location": 4})), Some(4));
    }

    #[test]
    fn svals_rejects_non_string() {
        let ok = [json!({"node": {"String": {"sval": "a"}}})];
        assert_eq!(svals(&ok), Some(vec!["a"]));
        let bad = [json!({"node": {"A_Star": {}}})];
        assert_eq!(svals(&bad), None);
    }
}
