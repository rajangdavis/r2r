//! Shared identifier, string-literal, and SQL placeholder helpers for `r2r-record` and `r2r-sql`.

use r2r_core::reflect::Effect;
use std::collections::BTreeSet;

/// Convert `snake_case` to `PascalCase`.
pub fn to_pascal(s: &str) -> String {
    s.split('_')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                None => String::new(),
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
            }
        })
        .collect()
}

/// Convert `PascalCase` to `snake_case`.
pub fn to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Encode a Rust string literal using JSON string escaping.
pub fn rust_str_lit(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn skip_sql_quoted(bytes: &[u8], mut i: usize, quote: u8) -> usize {
    i += 1;
    while i < bytes.len() {
        if bytes[i] == quote {
            if i + 1 < bytes.len() && bytes[i + 1] == quote {
                i += 2;
            } else {
                return i + 1;
            }
        } else {
            i += 1;
        }
    }
    i
}

pub fn skip_sql_trivia(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    let b = bytes[i];
    if b == b'$' {
        if let Some(next) = skip_pg_dollar_quote(bytes, i) {
            return Some(next);
        }
    }
    if b == b'\'' || b == b'"' {
        return Some(skip_sql_quoted(bytes, i, b));
    }
    if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
        let mut j = i + 2;
        while j < len && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(j);
    }
    if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
        let mut j = i + 2;
        while j + 1 < len && !(bytes[j] == b'*' && bytes[j + 1] == b'/') {
            j += 1;
        }
        return Some((j + 2).min(len));
    }
    None
}

/// Rewrite every `:ident` placeholder outside quotes/comments/`::` to `?`
/// and return the ordered list of bound argument names (preserving repeats).
pub fn rewrite_placeholders_to_qmark(sql: &str) -> (String, Vec<String>) {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = String::with_capacity(len);
    let mut args = Vec::new();

    while i < len {
        if let Some(next) = skip_sql_trivia(bytes, i) {
            out.push_str(&sql[i..next]);
            i = next;
            continue;
        }
        if bytes[i] == b':' {
            if i + 1 < len && bytes[i + 1] == b':' {
                out.push_str("::");
                i += 2;
                continue;
            }
            let prev_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_' || bytes[i - 1] == b':');
            if !prev_ident && i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
                let start = i + 1;
                let mut end = start + 1;
                while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                args.push(sql[start..end].to_string());
                out.push('?');
                i = end;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, args)
}

/// Extract unique `:ident` SQL placeholders in order of first appearance.
///
/// Skips single-quoted literals, double-quoted identifiers, `--`/`/* */` comments, and `::` casts.
pub fn extract_sql_placeholders(sql: &str) -> Vec<String> {
    let (_, all) = rewrite_placeholders_to_qmark(sql);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for name in all {
        if seen.insert(name.clone()) {
            out.push(name);
        }
    }
    out
}

/// Infer `[Effect::DbWrite]` vs `[Effect::DbRead]` from SQL keywords outside literals/comments.
pub fn infer_query_effects(sql: &str) -> Vec<Effect> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if let Some(next) = skip_sql_trivia(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i].is_ascii_alphabetic() {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = sql[start..i].to_ascii_uppercase();
            if matches!(word.as_str(), "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "CREATE" | "DROP" | "ALTER") {
                return vec![Effect::DbWrite];
            }
            continue;
        }
        i += 1;
    }
    vec![Effect::DbRead]
}

/// Skip a PostgreSQL dollar-quoted string literal (`$$...$$` or `$tag$...$tag$`)
/// starting at `i`, returning the byte offset immediately after the closing tag
/// (or `bytes.len()` if unterminated). Positional parameters like `$1` return `None`.
pub fn skip_pg_dollar_quote(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    if i + 1 >= len || bytes[i] != b'$' {
        return None;
    }
    let tag_end = if bytes[i + 1] == b'$' {
        i + 1
    } else if bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_' {
        let mut j = i + 2;
        while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
            j += 1;
        }
        if j < len && bytes[j] == b'$' {
            j
        } else {
            return None;
        }
    } else {
        return None;
    };
    let tag = &bytes[i..=tag_end];
    let mut k = tag_end + 1;
    while k + tag.len() <= len {
        if &bytes[k..k + tag.len()] == tag {
            return Some(k + tag.len());
        }
        k += 1;
    }
    Some(len)
}
