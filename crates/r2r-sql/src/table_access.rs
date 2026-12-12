//! Shared SQL table-access extraction for the axum and MCP pack boundary
//! validators. The tokenizer is comment- and string-literal-aware so keywords
//! such as INSERT or FROM inside literals or comments are never treated as
//! table accesses, and CTE names are excluded from the reported tables.

use std::collections::BTreeSet;

/// Tables referenced by a single SQL statement, split by access kind.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SqlTableAccess {
    /// Tables read through FROM / JOIN, lower-cased with schema qualifiers stripped.
    pub reads: BTreeSet<String>,
    /// Tables written through INSERT / REPLACE / UPDATE / DELETE.
    pub writes: BTreeSet<String>,
}

impl SqlTableAccess {
    /// True when the statement references no concrete database table.
    pub fn is_empty(&self) -> bool {
        self.reads.is_empty() && self.writes.is_empty()
    }
}

/// SQL keywords that cannot be an unquoted table name.
const RESERVED: &[&str] = &[
    "action", "all", "alter", "and", "as", "asc", "abort", "begin", "by", "cascade", "case",
    "check", "commit", "conflict", "constraint", "create", "cross", "default", "delete", "desc",
    "distinct", "do", "drop", "else", "end", "excluded", "explain", "fail", "foreign", "from",
    "full", "group", "having", "ignore", "index", "inner", "insert", "into", "join", "key",
    "left", "limit", "natural", "no", "not", "nothing", "null", "offset", "on", "or", "order",
    "outer", "primary", "recursive", "references", "replace", "restrict", "returning", "right",
    "rollback", "select", "set", "table", "then", "transaction", "trigger", "union", "unique",
    "update", "using", "values", "view", "when", "where", "with",
];

/// Extract table reads and writes from a SQL statement.
///
/// Tokens inside single-quoted string literals and line or block comments are
/// ignored, and names introduced by a WITH clause are not reported as real
/// tables. Schema qualifiers are stripped (main.users -> users) and quoted
/// identifiers are unquoted ("users" -> users).
pub fn extract_sql_table_accesses(sql: &str) -> SqlTableAccess {
    let tokens = tokenize_sql(sql);
    let ctes = cte_names(&tokens);
    let mut access = SqlTableAccess::default();
    let mut i = 0usize;
    while i < tokens.len() {
        let up = tokens[i].to_ascii_uppercase();
        match up.as_str() {
            "INSERT" | "REPLACE" if is_statement_start(&tokens, i) => {
                let mut j = i + 1;
                while j < tokens.len()
                    && matches!(
                        tokens[j].to_ascii_uppercase().as_str(),
                        "OR" | "IGNORE" | "ABORT" | "FAIL" | "ROLLBACK" | "REPLACE" | "INTO"
                    )
                {
                    j += 1;
                }
                if let Some(tbl) = tokens.get(j).and_then(|t| clean_sql_table(t)) {
                    if !ctes.contains(&tbl) {
                        access.writes.insert(tbl);
                    }
                    i = j + 1;
                    continue;
                }
            }
            "UPDATE" if is_statement_start(&tokens, i) => {
                let mut j = i + 1;
                while j < tokens.len()
                    && matches!(
                        tokens[j].to_ascii_uppercase().as_str(),
                        "OR" | "IGNORE" | "ABORT" | "FAIL" | "ROLLBACK" | "REPLACE"
                    )
                {
                    j += 1;
                }
                if let Some(tbl) = tokens.get(j).and_then(|t| clean_sql_table(t)) {
                    if !ctes.contains(&tbl) {
                        access.writes.insert(tbl);
                    }
                    i = j + 1;
                    continue;
                }
            }
            "DELETE" if is_statement_start(&tokens, i) => {
                let mut j = i + 1;
                if tokens.get(j).is_some_and(|t| t.eq_ignore_ascii_case("FROM")) {
                    j += 1;
                }
                if let Some(tbl) = tokens.get(j).and_then(|t| clean_sql_table(t)) {
                    if !ctes.contains(&tbl) {
                        access.writes.insert(tbl);
                    }
                    i = j + 1;
                    continue;
                }
            }
            "FROM" | "JOIN" => {
                if let Some(tbl) = tokens.get(i + 1).and_then(|t| clean_sql_table(t)) {
                    if !ctes.contains(&tbl) {
                        access.reads.insert(tbl);
                    }
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    access
}

/// A write verb only starts a statement at the top level or after a separator,
/// which keeps ON DELETE CASCADE and DO UPDATE SET from being misread as
/// table writes.
fn is_statement_start(tokens: &[String], i: usize) -> bool {
    i == 0 || matches!(tokens[i - 1].as_str(), ";" | "(" | "BEGIN")
}

/// Tokenize SQL into words and the punctuation the extractor cares about.
/// String literals and comments are dropped; quoted identifiers keep their
/// quotes so keywords can be told apart from identifiers.
fn tokenize_sql(sql: &str) -> Vec<String> {
    let b = sql.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            b'-' if b.get(i + 1) == Some(&b'-') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
            }
            b'\'' => {
                i += 1;
                while i < b.len() {
                    if b[i] == b'\'' {
                        if b.get(i + 1) == Some(&b'\'') {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'(' | b')' | b',' | b';' => {
                out.push((b[i] as char).to_string());
                i += 1;
            }
            _ => {
                let mut tok = String::new();
                while i < b.len() {
                    let c = b[i];
                    if matches!(
                        c,
                        b' ' | b'\t' | b'\n' | b'\r' | b'(' | b')' | b',' | b';' | b'\''
                    ) {
                        break;
                    }
                    if c == b'-' && b.get(i + 1) == Some(&b'-') {
                        break;
                    }
                    if c == b'/' && b.get(i + 1) == Some(&b'*') {
                        break;
                    }
                    if c == b'"' || c == b'`' || c == b'[' {
                        let close = if c == b'[' { b']' } else { c };
                        let start = i + 1;
                        let mut j = start;
                        while j < b.len() && b[j] != close {
                            j += 1;
                        }
                        tok.push(c as char);
                        if let Some(seg) = sql.get(start..j.min(b.len())) {
                            tok.push_str(seg);
                        }
                        if j < b.len() {
                            tok.push(close as char);
                            i = j + 1;
                        } else {
                            i = b.len();
                        }
                        continue;
                    }
                    let start = i;
                    while i < b.len()
                        && !matches!(
                            b[i],
                            b' ' | b'\t' | b'\n' | b'\r' | b'(' | b')' | b',' | b';' | b'\''
                                | b'"' | b'`' | b'['
                        )
                        && !(b[i] == b'-' && b.get(i + 1) == Some(&b'-'))
                        && !(b[i] == b'/' && b.get(i + 1) == Some(&b'*'))
                    {
                        i += 1;
                    }
                    if let Some(seg) = sql.get(start..i) {
                        tok.push_str(seg);
                    }
                }
                if !tok.is_empty() {
                    out.push(tok);
                }
            }
        }
    }
    out
}

/// Collect names introduced by WITH clauses (including nested and recursive
/// ones) so references to them are not reported as real database tables.
fn cte_names(tokens: &[String]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for i in 0..tokens.len() {
        if !tokens[i].eq_ignore_ascii_case("WITH") {
            continue;
        }
        let mut j = i + 1;
        if tokens.get(j).is_some_and(|t| t.eq_ignore_ascii_case("RECURSIVE")) {
            j += 1;
        }
        loop {
            let Some(name) = tokens.get(j).and_then(|t| bare_ident(t)) else {
                break;
            };
            let mut k = j + 1;
            if tokens.get(k).map(String::as_str) == Some("(") {
                k = skip_parens(tokens, k);
            }
            if !tokens.get(k).is_some_and(|t| t.eq_ignore_ascii_case("AS")) {
                break;
            }
            k += 1;
            if tokens.get(k).is_some_and(|t| t.eq_ignore_ascii_case("NOT")) {
                k += 1;
            }
            if tokens.get(k).is_some_and(|t| t.eq_ignore_ascii_case("MATERIALIZED")) {
                k += 1;
            }
            if tokens.get(k).map(String::as_str) != Some("(") {
                break;
            }
            names.insert(name);
            k = skip_parens(tokens, k);
            if tokens.get(k).map(String::as_str) == Some(",") {
                j = k + 1;
                continue;
            }
            break;
        }
    }
    names
}

/// Return the index just past the balanced group starting at start.
fn skip_parens(tokens: &[String], start: usize) -> usize {
    let mut depth = 0usize;
    let mut i = start;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "(" => depth += 1,
            ")" => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    i
}

fn bare_ident(tok: &str) -> Option<String> {
    let last = tok.rsplit('.').next().unwrap_or(tok);
    let bare = last.trim_matches(|c| c == '"' || c == '`' || c == '[' || c == ']');
    if bare.is_empty()
        || !bare
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    {
        return None;
    }
    Some(bare.to_ascii_lowercase())
}

fn clean_sql_table(tok: &str) -> Option<String> {
    let last = tok.rsplit('.').next().unwrap_or(tok);
    let quoted = last.starts_with('"') || last.starts_with('`') || last.starts_with('[');
    let name = bare_ident(tok)?;
    if !quoted && RESERVED.contains(&name.as_str()) {
        return None;
    }
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn reads_from_and_join() {
        let a = extract_sql_table_accesses(
            "SELECT u.id FROM users u JOIN orders o ON o.user_id = u.id",
        );
        assert_eq!(a.reads, set(&["orders", "users"]));
        assert!(a.writes.is_empty());
    }

    #[test]
    fn insert_into_writes() {
        let a = extract_sql_table_accesses(
            "INSERT INTO accounts (name) VALUES ('x')",
        );
        assert_eq!(a.writes, set(&["accounts"]));
        assert!(a.reads.is_empty());
    }

    #[test]
    fn insert_or_replace_into_writes() {
        let a = extract_sql_table_accesses(
            "INSERT OR REPLACE INTO accounts (id, name) VALUES (1, 'a')",
        );
        assert_eq!(a.writes, set(&["accounts"]));
    }

    #[test]
    fn update_writes() {
        let a = extract_sql_table_accesses("UPDATE accounts SET name = 'x' WHERE id = 1");
        assert_eq!(a.writes, set(&["accounts"]));
    }

    #[test]
    fn delete_from_writes() {
        let a = extract_sql_table_accesses("DELETE FROM accounts WHERE id = 1");
        assert_eq!(a.writes, set(&["accounts"]));
    }

    #[test]
    fn insert_select_reads_source() {
        let a = extract_sql_table_accesses("INSERT INTO archive SELECT * FROM accounts");
        assert_eq!(a.writes, set(&["archive"]));
        assert_eq!(a.reads, set(&["accounts"]));
    }

    #[test]
    fn quoted_and_schema_qualified_tables() {
        let a = extract_sql_table_accesses(
            "SELECT * FROM main.\"users\" JOIN `orders` ON 1 = 1",
        );
        assert_eq!(a.reads, set(&["orders", "users"]));
    }

    #[test]
    fn keywords_inside_string_literals_ignored() {
        let a = extract_sql_table_accesses(
            "SELECT 'INSERT INTO secrets' AS note, 'DELETE FROM audit' AS d FROM notes",
        );
        assert_eq!(a.reads, set(&["notes"]));
        assert!(a.writes.is_empty());
    }

    #[test]
    fn keywords_inside_comments_ignored() {
        let a = extract_sql_table_accesses(
            "SELECT * FROM notes -- INSERT INTO secrets\n/* UPDATE audit SET x = 1 */",
        );
        assert_eq!(a.reads, set(&["notes"]));
        assert!(a.writes.is_empty());
    }

    #[test]
    fn cte_names_not_reported_as_tables() {
        let a = extract_sql_table_accesses("WITH tmp AS (SELECT * FROM accounts) SELECT * FROM tmp");
        assert_eq!(a.reads, set(&["accounts"]));
        assert!(a.writes.is_empty());
    }

    #[test]
    fn recursive_cte_with_column_list() {
        let a = extract_sql_table_accesses(
            "WITH RECURSIVE a(x) AS (SELECT 1), b AS (SELECT * FROM a) SELECT * FROM b JOIN users u ON 1 = 1",
        );
        assert_eq!(a.reads, set(&["users"]));
    }

    #[test]
    fn upsert_does_not_report_set_as_table() {
        let a = extract_sql_table_accesses(
            "INSERT INTO accounts (id) VALUES (1) ON CONFLICT(id) DO UPDATE SET id = 2",
        );
        assert_eq!(a.writes, set(&["accounts"]));
    }

    #[test]
    fn delete_cascade_is_not_a_table_write() {
        let a = extract_sql_table_accesses(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, parent INTEGER REFERENCES t(id) ON DELETE CASCADE)",
        );
        assert!(a.is_empty());
    }
}
