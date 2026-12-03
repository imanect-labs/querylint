//! Plain `.sql` files: one query per statement.
//!
//! The file is split with PostgreSQL's own scanner, so `;` inside strings, dollar quotes and
//! comments is handled exactly as the database would. Comments (`-- ...` and `/* ... */`) are
//! collected by line for allow comments such as `-- querylint: allow(<rule>) <reason>`.

use std::collections::HashMap;

use pg_query::protobuf::Token;

/// One statement of a `.sql` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// The statement text (a slice of the file, possibly starting with whitespace and comments).
    pub sql: String,
    /// Line where `sql` starts (1-based).
    pub start_line: usize,
    /// Line of the statement's first token that is not a comment (1-based).
    pub code_line: usize,
    /// Line of the previous statement's last token (0 for the first statement).
    pub previous_line: usize,
}

/// A split `.sql` file.
#[derive(Debug, Clone, Default)]
pub struct SqlFile {
    pub statements: Vec<Statement>,
    /// Comments by the line they start on.
    pub comments: HashMap<usize, String>,
}

/// Splits a `.sql` file into statements and comments.
pub fn split(src: &str) -> Result<SqlFile, String> {
    let pieces = pg_query::split_with_scanner(src).map_err(|e| e.to_string())?;
    let tokens = pg_query::scan(src).map_err(|e| e.to_string())?.tokens;
    let line_of = |offset: usize| 1 + src[..offset.min(src.len())].matches('\n').count();
    let is_comment = |t: i32| t == Token::SqlComment as i32 || t == Token::CComment as i32;
    let mut comments = HashMap::new();
    let mut code: Vec<(usize, usize)> = Vec::new(); // (start, end) of non-comment tokens
    for t in &tokens {
        let (start, end) = (to_usize(t.start), to_usize(t.end));
        if is_comment(t.token) {
            comments.insert(line_of(start), src[start..end.min(src.len())].to_string());
        } else {
            code.push((start, end));
        }
    }
    let mut statements = Vec::new();
    for piece in pieces {
        // `split_with_scanner` returns slices of `src`; their position gives the offset.
        let offset = piece.as_ptr() as usize - src.as_ptr() as usize;
        let first = code
            .iter()
            .find(|(s, _)| *s >= offset)
            .map_or(offset, |(s, _)| *s);
        let previous = code
            .iter()
            .rev()
            .find(|(_, e)| *e <= offset)
            .map_or(0, |(_, e)| line_of(e.saturating_sub(1)));
        statements.push(Statement {
            sql: piece.to_string(),
            start_line: line_of(offset),
            code_line: line_of(first),
            previous_line: previous,
        });
    }
    Ok(SqlFile {
        statements,
        comments,
    })
}

fn to_usize(n: i32) -> usize {
    usize::try_from(n).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_statements_with_lines_and_comments() {
        let src = "-- name: GetUser :one\nSELECT * FROM users\nWHERE id = $1;\n\n/* list */\n-- querylint: allow(scope) admin\nSELECT ';' AS s FROM users; SELECT 1;\n";
        let f = split(src).unwrap();
        assert_eq!(f.statements.len(), 3);
        let s = &f.statements;
        assert_eq!(
            (s[0].start_line, s[0].code_line, s[0].previous_line),
            (1, 2, 0)
        );
        assert!(s[0].sql.contains("WHERE id = $1"));
        assert_eq!((s[1].code_line, s[1].previous_line), (7, 3));
        assert!(s[1].sql.contains("';'"));
        assert_eq!((s[2].code_line, s[2].previous_line), (7, 7));
        assert_eq!(
            f.comments.get(&1).map(String::as_str),
            Some("-- name: GetUser :one")
        );
        assert_eq!(f.comments.get(&5).map(String::as_str), Some("/* list */"));
        assert!(f.comments.get(&6).is_some_and(|c| c.contains("querylint")));
        // `--` inside a string is not a comment.
        let f = split("SELECT '-- not a comment';").unwrap();
        assert!(f.comments.is_empty());
    }

    #[test]
    fn empty_input_has_no_statements() {
        let f = split("").unwrap();
        assert_eq!((f.statements.len(), f.comments.len()), (0, 0));
        let f = split("-- only a comment\n").unwrap();
        assert_eq!(f.statements.len(), 0);
    }
}
