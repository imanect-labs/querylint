//! pg_query の構文木（protobuf を serde で JSON にしたもの）を読むための小さな道具。
//!
//! 構文木を型付きの protobuf ではなく JSON で辿るのは、**未知のノード型の中まで漏れなく降りられる**から。
//! 検査の完全性（どこかに隠れたテーブル参照を見落とさない）は、全ノードを汎用に走査して確かめる
//! （[`crate::analyze`] の完全性検査）。
//!
//! 形は 2 通りある:
//! - `Node` で包まれたもの: `{"node": {"SelectStmt": {...}}}`
//! - 型が決まっているフィールド: `{"relname": ..., "location": ...}`（`InsertStmt.relation` 等）

use serde_json::Value;

/// `Node` ラッパを剥がして（種類, 中身）を返す。ラッパでなければ `None`。
pub(crate) fn node(v: &Value) -> Option<(&str, &Value)> {
    let inner = v.get("node")?.as_object()?;
    let (kind, body) = inner.iter().next()?;
    Some((kind.as_str(), body))
}

/// `Node` ラッパの中身が `kind` ならその中身。
pub(crate) fn node_of<'a>(v: &'a Value, kind: &str) -> Option<&'a Value> {
    match node(v) {
        Some((k, body)) if k == kind => Some(body),
        _ => None,
    }
}

/// 値が null でないフィールド。
pub(crate) fn field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key).filter(|x| !x.is_null())
}

/// 配列フィールド（無ければ空）。
pub(crate) fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// 整数フィールド（無ければ 0）。
pub(crate) fn int(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(Value::as_i64).unwrap_or(0)
}

/// 文字列フィールド（無ければ空）。
pub(crate) fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// `String` ノードの値。
pub(crate) fn sval(v: &Value) -> Option<&str> {
    node_of(v, "String")?.get("sval")?.as_str()
}

/// `String` ノードの並び（`ColumnRef.fields`・関数名・演算子名など）。`String` 以外が混じれば `None`。
pub(crate) fn svals(items: &[Value]) -> Option<Vec<&str>> {
    items.iter().map(sval).collect()
}

/// 位置（SQL 文字列中のバイト位置）。無ければ `None`。
pub(crate) fn location(v: &Value) -> Option<usize> {
    let loc = v.get("location")?.as_i64()?;
    usize::try_from(loc).ok()
}

// pg_query（PostgreSQL 17）の列挙値。protobuf の定義（pg_query::protobuf）と一致させる。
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
pub(crate) const OBJECT_TABLE: i64 = 42;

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
