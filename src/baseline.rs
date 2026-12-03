//! The list of existing findings (the baseline). Fails only on new findings, and requires fixed findings to be removed from the list (a ratchet).
//!
//! A finding is identified by (file, scope, rule, table, SQL fingerprint). The fingerprint is pg_query's fingerprint
//! (which ignores differences in whitespace, literal values, and comments), so a finding is still the same when lines shift.

use std::collections::BTreeMap;

use crate::rules::Rule;

/// Identifier of a finding.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct Entry {
    pub path: String,
    pub scope: String,
    pub rule: Rule,
    pub table: String,
    pub fingerprint: String,
}

/// Version of the baseline format. Version 2 stores rules by ID (`scope/missing-predicate`, etc.).
const VERSION: u32 = 2;

#[derive(serde::Serialize, serde::Deserialize)]
struct File {
    version: u32,
    entries: Vec<Entry>,
}

/// Reads the baseline.
pub fn parse(text: &str) -> Result<Vec<Entry>, String> {
    let f: File =
        serde_json::from_str(text).map_err(|e| format!("cannot read the baseline: {e}"))?;
    if f.version != VERSION {
        return Err(format!(
            "unsupported baseline version {} (expected {VERSION}; regenerate it with --update-baseline)",
            f.version
        ));
    }
    Ok(f.entries)
}

/// Writes the baseline (sorted, one entry per line so diffs are readable).
pub fn render(entries: &[Entry]) -> Result<String, String> {
    let mut entries = entries.to_vec();
    entries.sort();
    let f = File {
        version: VERSION,
        entries,
    };
    let mut s = serde_json::to_string_pretty(&f).map_err(|e| e.to_string())?;
    s.push('\n');
    Ok(s)
}

/// (New findings, findings in the baseline that no longer occur). Duplicates are compared by count.
pub fn diff(current: &[Entry], baseline: &[Entry]) -> (Vec<Entry>, Vec<Entry>) {
    let mut left: BTreeMap<&Entry, usize> = BTreeMap::new();
    for e in baseline {
        *left.entry(e).or_default() += 1;
    }
    let mut new = Vec::new();
    for e in current {
        match left.get_mut(e) {
            Some(n) if *n > 0 => *n -= 1,
            _ => new.push(e.clone()),
        }
    }
    let stale = left
        .into_iter()
        .flat_map(|(e, n)| std::iter::repeat_n(e.clone(), n))
        .collect();
    (new, stale)
}

/// Fingerprint of the SQL. Unparsable SQL falls back to FNV-1a (stable across versions).
pub fn fingerprint(sql: &str) -> String {
    if let Ok(f) = pg_query::fingerprint(sql) {
        return f.hex;
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in sql.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("raw:{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(path: &str) -> Entry {
        Entry {
            path: path.into(),
            scope: "tenant".into(),
            rule: Rule::ScopeMissingPredicate,
            table: "t".into(),
            fingerprint: "f".into(),
        }
    }

    #[test]
    fn diff_counts_duplicates() {
        let (new, stale) = diff(&[e("a"), e("a"), e("b")], &[e("a"), e("c")]);
        assert_eq!(new, vec![e("a"), e("b")]);
        assert_eq!(stale, vec![e("c")]);
    }

    #[test]
    fn render_parse_roundtrip_and_version_check() {
        let text = render(&[e("b"), e("a")]).unwrap();
        assert_eq!(parse(&text).unwrap(), vec![e("a"), e("b")]);
        assert!(parse(r#"{"version":1,"entries":[]}"#).is_err());
        assert!(parse("{").is_err());
    }

    #[test]
    fn fingerprint_ignores_whitespace_and_falls_back() {
        assert_eq!(
            fingerprint("SELECT a FROM t WHERE x = $1"),
            fingerprint("select a\n  from t where x = $1")
        );
        assert!(fingerprint("SELECT (").starts_with("raw:"));
    }
}
