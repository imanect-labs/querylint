//! Plain `.sql` files: one query per statement.
//!
//! The file is split with PostgreSQL's own scanner, so `;` inside strings, dollar quotes and
//! comments is handled exactly as the database would. Each statement gets the comments that belong
//! to it (for allow comments such as `-- querylint: allow(<rule>) <reason>`):
//!
//! - leading comments: after the previous statement, not on the previous statement's last line, and
//!   at most 3 lines above the statement's first token;
//! - trailing comments: after the statement, on the line of its last token (its `;`), before the
//!   next statement starts.
//!
//! A comment therefore belongs to at most one statement, whatever the layout.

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
    /// The comments that belong to this statement (leading and trailing), in file order.
    pub comments: Vec<String>,
}

/// Splits a `.sql` file into statements.
pub fn split(src: &str) -> Result<Vec<Statement>, String> {
    let pieces = pg_query::split_with_scanner(src).map_err(|e| e.to_string())?;
    let tokens = pg_query::scan(src).map_err(|e| e.to_string())?.tokens;
    let line_of = |offset: usize| 1 + src[..offset.min(src.len())].matches('\n').count();
    let is_comment = |t: i32| t == Token::SqlComment as i32 || t == Token::CComment as i32;
    let mut comments: Vec<(usize, usize, String)> = Vec::new(); // (start, line, text)
    let mut code: Vec<(usize, usize)> = Vec::new(); // (start, end) of non-comment tokens
    for t in &tokens {
        let (start, end) = (to_usize(t.start), to_usize(t.end).min(src.len()));
        if is_comment(t.token) {
            comments.push((start, line_of(start), src[start..end].to_string()));
        } else {
            code.push((start, end));
        }
    }
    // (offset of the statement text, start of its first code token)
    let starts: Vec<(usize, usize)> = pieces
        .iter()
        .map(|piece| {
            // `split_with_scanner` returns slices of `src`; their position gives the offset.
            let offset = piece.as_ptr() as usize - src.as_ptr() as usize;
            let first = code
                .iter()
                .find(|(s, _)| *s >= offset)
                .map_or(offset, |(s, _)| *s);
            (offset, first)
        })
        .collect();
    let mut out = Vec::new();
    for (i, (piece, &(offset, first))) in pieces.iter().zip(&starts).enumerate() {
        let next = starts.get(i + 1).map_or(src.len(), |(_, f)| *f);
        // The previous statement's last token (its `;`) and this statement's last token.
        let prev = code.iter().rev().find(|(s, _)| *s < first).copied();
        let last = code.iter().rev().find(|(s, _)| *s < next).copied();
        let prev_line = prev.map_or(0, |(_, e)| line_of(e.saturating_sub(1)));
        let prev_end = prev.map_or(0, |(_, e)| e);
        let code_line = line_of(first);
        let (last_end, last_line) = last.map_or((first, code_line), |(_, e)| {
            (e, line_of(e.saturating_sub(1)))
        });
        let own = comments
            .iter()
            .filter(|(start, line, _)| {
                let leading = *start >= prev_end
                    && *start < first
                    && *line > prev_line
                    && *line + 3 >= code_line;
                let trailing = *start >= last_end && *start < next && *line == last_line;
                leading || trailing
            })
            .map(|(_, _, text)| text.clone())
            .collect();
        out.push(Statement {
            sql: (*piece).to_string(),
            start_line: line_of(offset),
            code_line,
            comments: own,
        });
    }
    Ok(out)
}

fn to_usize(n: i32) -> usize {
    usize::try_from(n).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_statements_with_lines() {
        let src = "-- name: GetUser :one\nSELECT * FROM users\nWHERE id = $1;\n\n/* list */\n-- querylint: allow(scope) admin\nSELECT ';' AS s FROM users; SELECT 1;\n";
        let s = split(src).unwrap();
        assert_eq!(s.len(), 3);
        assert_eq!((s[0].start_line, s[0].code_line), (1, 2));
        assert!(s[0].sql.contains("WHERE id = $1"));
        assert_eq!(s[0].comments, vec!["-- name: GetUser :one"]);
        assert_eq!(s[1].code_line, 7);
        assert!(s[1].sql.contains("';'"));
        assert_eq!(
            s[1].comments,
            vec!["/* list */", "-- querylint: allow(scope) admin"]
        );
        assert_eq!(s[2].code_line, 7);
        assert_eq!(s[2].comments, Vec::<String>::new());
    }

    #[test]
    fn comments_belong_to_one_statement() {
        // A trailing comment belongs to the statement it ends.
        let s = split("SELECT 1; SELECT 2; -- two\nSELECT 3;").unwrap();
        let c: Vec<Vec<String>> = s.iter().map(|s| s.comments.clone()).collect();
        assert_eq!(c, vec![vec![], vec!["-- two".to_string()], vec![]]);
        // Two comments on one line are both kept.
        let s = split("/* a */ /* b */\nSELECT 1;").unwrap();
        assert_eq!(s[0].comments, vec!["/* a */", "/* b */"]);
        // Comments more than 3 lines above do not count.
        let s = split("-- far\n\n\n\n\nSELECT 1;").unwrap();
        assert_eq!(s[0].comments, Vec::<String>::new());
        // `--` inside a string is not a comment.
        let s = split("SELECT '-- not a comment';").unwrap();
        assert_eq!(s[0].comments, Vec::<String>::new());
    }

    #[test]
    fn empty_input_has_no_statements() {
        assert_eq!(split("").unwrap().len(), 0);
        assert_eq!(split("-- only a comment\n").unwrap().len(), 0);
    }
}
