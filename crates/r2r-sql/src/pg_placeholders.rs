//! Deduplicated PostgreSQL `$1..$k` placeholder rewriting.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Rewrite every `:ident` placeholder outside quotes/comments/`::` casts to a
/// deduplicated PostgreSQL positional placeholder (`$1`, `$2`, ...).
///
/// Each distinct parameter name is assigned the next `$k` in order of first
/// appearance; repeated occurrences of the same `:param` reuse the same `$k`.
/// The returned `Vec<String>` lists each unique parameter name exactly once in
/// `$1..$k` order.
pub fn rewrite_placeholders_to_pg_dollar(sql: &str) -> (String, Vec<String>) {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = String::with_capacity(len + 8);
    let mut order: Vec<String> = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();

    while i < len {
        if let Some(next) = crate::reader::skip_sql_trivia(bytes, i) {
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
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b':');
            if !prev_ident
                && i + 1 < len
                && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
            {
                let start = i + 1;
                let mut end = start + 1;
                while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                let name = &sql[start..end];
                let k = match index.get(name) {
                    Some(&k) => k,
                    None => {
                        order.push(name.to_string());
                        let k = order.len();
                        index.insert(name.to_string(), k);
                        k
                    }
                };
                out.push('$');
                let _ = write!(out, "{k}");
                i = end;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, order)
}

/// Skip a PostgreSQL dollar-quoted string literal (`$$...$$` or `$tag$...$tag$`)
/// starting at `i`, returning the byte offset immediately after the closing tag
/// (or `bytes.len()` if unterminated). Positional parameters like `$1` return `None`.
pub(crate) fn skip_pg_dollar_quote(bytes: &[u8], i: usize) -> Option<usize> {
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
