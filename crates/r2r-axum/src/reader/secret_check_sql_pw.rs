//! SQL DML password-digest write provenance analysis (`E-PASSWORD-UNHASHED-WRITE`).

use super::{expr_is_password_hash, PasswordGuardrailCtx, PwHashEnv};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::prism_util;
use std::collections::{BTreeMap, BTreeSet};

fn skip_quoted(b: &[u8], start: usize) -> usize {
    let (q, mut i) = (b[start], start + 1);
    while i < b.len() { if b[i] == q { if b.get(i + 1) == Some(&q) { i += 2; continue; } return i + 1; } i += 1; }
    b.len()
}
fn strip_sql_comments(sql: &str) -> String {
    let (b, mut out, mut i) = (sql.as_bytes(), String::with_capacity(sql.len()), 0usize);
    while i < b.len() {
        if matches!(b[i], b'\'' | b'"') { let e = skip_quoted(b, i); out.push_str(&sql[i..e]); i = e; }
        else if b[i] == b'-' && b.get(i + 1) == Some(&b'-') { out.push(' '); i += 2; while i < b.len() && b[i] != b'\n' { i += 1; } }
        else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') { out.push(' '); i += 2; while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; } i = (i + 2).min(b.len()); }
        else { out.push(b[i] as char); i += 1; }
    }
    out
}
fn split_top_level(s: &str, delim: u8) -> Vec<&str> {
    let (b, mut out, mut start, mut depth, mut i) = (s.as_bytes(), Vec::new(), 0usize, 0usize, 0usize);
    while i < b.len() {
        if matches!(b[i], b'\'' | b'"') { i = skip_quoted(b, i); continue; }
        match b[i] { b'(' => depth += 1, b')' => depth = depth.saturating_sub(1), x if x == delim && depth == 0 => { out.push(&s[start..i]); start = i + 1; } _ => {} }
        i += 1;
    }
    out.push(&s[start..]);
    out
}
fn clean_sql_ident(raw: &str) -> String { raw.trim().rsplit('.').next().unwrap_or("").trim().trim_matches(|c| matches!(c, '"' | '`' | '[' | ']')).to_ascii_lowercase() }
fn read_sql_word(s: &str, mut start: usize) -> Option<(&str, usize)> {
    let b = s.as_bytes();
    while start < b.len() && b[start].is_ascii_whitespace() { start += 1; }
    if start >= b.len() { return None; }
    if matches!(b[start], b'"' | b'`' | b'[') {
        let end_ch = if b[start] == b'[' { b']' } else { b[start] };
        let mut i = start + 1;
        while i < b.len() && b[i] != end_ch { i += 1; }
        return Some((&s[start..(i + 1).min(b.len())], (i + 1).min(b.len())));
    }
    let mut i = start;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'.')) { i += 1; }
    (i > start).then_some((&s[start..i], i))
}
fn read_paren_group(s: &str, mut start: usize) -> Option<(&str, usize)> {
    let b = s.as_bytes();
    while start < b.len() && b[start].is_ascii_whitespace() { start += 1; }
    if b.get(start) != Some(&b'(') { return None; }
    let (mut depth, mut i) = (0usize, start);
    while i < b.len() {
        if matches!(b[i], b'\'' | b'"') { i = skip_quoted(b, i); continue; }
        if b[i] == b'(' { depth += 1; } else if b[i] == b')' { depth -= 1; if depth == 0 { return Some((&s[start + 1..i], i + 1)); } }
        i += 1;
    }
    None
}
fn find_top_level_keyword(s: &str, mut pos: usize, kw: &str) -> Option<usize> {
    let (b, kw_len, mut depth) = (s.as_bytes(), kw.len(), 0usize);
    while pos < b.len() {
        if matches!(b[pos], b'\'' | b'"') { pos = skip_quoted(b, pos); continue; }
        if b[pos] == b'(' { depth += 1; } else if b[pos] == b')' { depth = depth.saturating_sub(1); }
        else if depth == 0 && pos + kw_len <= b.len() {
            let prev_ok = pos == 0 || !(b[pos - 1].is_ascii_alphanumeric() || b[pos - 1] == b'_');
            let next_ok = pos + kw_len == b.len() || !(b[pos + kw_len].is_ascii_alphanumeric() || b[pos + kw_len] == b'_');
            if prev_ok && next_ok && s[pos..pos + kw_len].eq_ignore_ascii_case(kw) { return Some(pos); }
        }
        pos += 1;
    }
    None
}
fn sql_unhashed_err(path: &str, line: usize, msg: String) -> CompileError {
    let l = line.max(1);
    CompileError::from_diagnostic(Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, "E-PASSWORD-UNHASHED-WRITE", msg))
}
fn is_sql_digest_col(table: &str, col: &str, tcols: &BTreeMap<String, BTreeSet<String>>) -> bool {
    !col.is_empty() && (r2r_record::is_password_digest_col_name(col) || tcols.get(table).is_some_and(|c| c.contains(col)))
}
fn validate_sql_digest_expr(
    path: &str, fn_name: &str, table: &str, col: &str, raw_val: &str, line: usize, allow_self_ref: bool,
    sql_digest_args: &mut BTreeMap<String, BTreeSet<String>>,
) -> Result<(), CompileError> {
    let mut val = raw_val.trim();
    while let Some((inner, end)) = read_paren_group(val, 0) { if val[end..].trim().is_empty() { val = inner.trim(); } else { break; } }
    if val.eq_ignore_ascii_case("NULL") || val == "''" { return Ok(()); }
    if allow_self_ref && !val.starts_with('\'') && !val.starts_with('"') && !val.starts_with(':') && !val.contains('(') && !val.contains(' ') && clean_sql_ident(val) == col {
        return Ok(());
    }
    if let Some(arg) = val.strip_prefix(':') {
        if arg.as_bytes().first().is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') && arg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            sql_digest_args.entry(fn_name.to_string()).or_default().insert(arg.to_string());
            return Ok(());
        }
    }
    Err(sql_unhashed_err(path, line, format!("SQL `{fn_name}` writes unhashed/non-bind expression `{val}` into password-digest column `{table}.{col}`: bind a `:param` populated by `hash_password(...)` or `password_hash(...)` (or use `NULL`/`''`)")))
}
fn parse_update_set_clause(
    path: &str, fn_name: &str, table: &str, set_body: &str, line: usize,
    tcols: &BTreeMap<String, BTreeSet<String>>, sql_digest_args: &mut BTreeMap<String, BTreeSet<String>>,
) -> Result<(), CompileError> {
    let end = ["WHERE", "RETURNING", "FROM", "ORDER", "LIMIT"].into_iter().filter_map(|kw| find_top_level_keyword(set_body, 0, kw)).min().unwrap_or(set_body.len());
    for assign in split_top_level(&set_body[..end], b',') {
        let parts = split_top_level(assign, b'=');
        if parts.len() < 2 { continue; }
        let col = clean_sql_ident(parts[0]);
        if is_sql_digest_col(table, &col, tcols) { validate_sql_digest_expr(path, fn_name, table, &col, &assign[parts[0].len() + 1..], line, true, sql_digest_args)?; }
    }
    Ok(())
}
fn read_dml_table(stmt: &str, mut pos: usize, allow_into: bool) -> Option<(String, usize)> {
    let (mut tok, next) = read_sql_word(stmt, pos)?;
    pos = next;
    if tok.eq_ignore_ascii_case("OR") { pos = read_sql_word(stmt, pos)?.1; (tok, pos) = read_sql_word(stmt, pos)?; }
    else if allow_into && tok.eq_ignore_ascii_case("IGNORE") { (tok, pos) = read_sql_word(stmt, pos)?; }
    if allow_into && tok.eq_ignore_ascii_case("INTO") { (tok, pos) = read_sql_word(stmt, pos)?; }
    let table = clean_sql_ident(tok);
    if let Some((w, p2)) = read_sql_word(stmt, pos) { if w.eq_ignore_ascii_case("AS") { if let Some((_, p3)) = read_sql_word(stmt, p2) { pos = p3; } } }
    Some((table, pos))
}
fn skip_with_cte(stmt: &str) -> &str {
    let Some((kw, mut pos)) = read_sql_word(stmt, 0) else { return stmt; };
    if !kw.eq_ignore_ascii_case("WITH") { return stmt; }
    if let Some((w, p)) = read_sql_word(stmt, pos) { if w.eq_ignore_ascii_case("RECURSIVE") { pos = p; } }
    loop {
        let Some((_, p1)) = read_sql_word(stmt, pos) else { return stmt; };
        pos = read_paren_group(stmt, p1).map_or(p1, |(_, p)| p);
        let Some((as_kw, p2)) = read_sql_word(stmt, pos) else { return stmt; };
        if !as_kw.eq_ignore_ascii_case("AS") { return stmt; }
        pos = p2;
        while let Some((m, pm)) = read_sql_word(stmt, pos) { if m.eq_ignore_ascii_case("NOT") || m.eq_ignore_ascii_case("MATERIALIZED") { pos = pm; } else { break; } }
        let Some((_, after)) = read_paren_group(stmt, pos) else { return stmt; };
        pos = after;
        while stmt.as_bytes().get(pos).is_some_and(u8::is_ascii_whitespace) { pos += 1; }
        if stmt.as_bytes().get(pos) == Some(&b',') { pos += 1; } else { return &stmt[pos..]; }
    }
}
pub(super) fn analyze_sql_password_writes(
    path: &str, fn_name: &str, sql: &str, line: usize,
    tcols: &BTreeMap<String, BTreeSet<String>>, sql_digest_args: &mut BTreeMap<String, BTreeSet<String>>,
) -> Result<(), CompileError> {
    let clean = strip_sql_comments(sql);
    for raw_stmt in split_top_level(&clean, b';') {
        let stmt = skip_with_cte(raw_stmt);
        let Some((kw, pos)) = read_sql_word(stmt, 0) else { continue; };
        if kw.eq_ignore_ascii_case("INSERT") || kw.eq_ignore_ascii_case("REPLACE") {
            let Some((table, after_tbl)) = read_dml_table(stmt, pos, true) else { continue; };
            let tbl_has_dig = tcols.get(&table).is_some_and(|c| !c.is_empty());
            let Some((cols_raw, after_cols)) = read_paren_group(stmt, after_tbl) else {
                if tbl_has_dig { return Err(sql_unhashed_err(path, line, format!("SQL `{fn_name}` inserts into `{table}` without an explicit column list"))); }
                continue;
            };
            let cols: Vec<String> = split_top_level(cols_raw, b',').into_iter().map(clean_sql_ident).collect();
            let writes_dig = cols.iter().any(|c| is_sql_digest_col(&table, c, tcols));
            let Some(vals_kw) = find_top_level_keyword(stmt, after_cols, "VALUES") else {
                if writes_dig { return Err(sql_unhashed_err(path, line, format!("SQL `{fn_name}` writes password-digest column on `{table}` without `VALUES (...)`"))); }
                continue;
            };
            let (mut cur, mut tuples) = (vals_kw + 6, 0usize);
            while let Some((tuple_raw, next_pos)) = read_paren_group(stmt, cur) {
                tuples += 1;
                for (col, val) in cols.iter().zip(split_top_level(tuple_raw, b',')) {
                    if is_sql_digest_col(&table, col, tcols) { validate_sql_digest_expr(path, fn_name, &table, col, val, line, false, sql_digest_args)?; }
                }
                let mut comma = next_pos;
                while stmt.as_bytes().get(comma).is_some_and(u8::is_ascii_whitespace) { comma += 1; }
                if stmt.as_bytes().get(comma) == Some(&b',') { cur = comma + 1; } else { cur = next_pos; break; }
            }
            if writes_dig && tuples == 0 { return Err(sql_unhashed_err(path, line, format!("SQL `{fn_name}` writes password-digest column on `{table}` with unparseable `VALUES`"))); }
            if let Some(upd_kw) = find_top_level_keyword(stmt, cur, "UPDATE") {
                let set_pos = find_top_level_keyword(stmt, upd_kw + 6, "SET").map_or(upd_kw + 6, |p| p + 3);
                parse_update_set_clause(path, fn_name, &table, &stmt[set_pos..], line, tcols, sql_digest_args)?;
            }
        } else if kw.eq_ignore_ascii_case("UPDATE") {
            let Some((table, after_tbl)) = read_dml_table(stmt, pos, false) else { continue; };
            if let Some(set_kw) = find_top_level_keyword(stmt, after_tbl, "SET") {
                parse_update_set_clause(path, fn_name, &table, &stmt[set_kw + 3..], line, tcols, sql_digest_args)?;
            }
        }
    }
    Ok(())
}

pub(super) fn check_sql_call_args<'pr>(
    call: &ruby_prism::CallNode<'pr>, cname: &str, args: &[ruby_prism::Node<'pr>],
    pw_ctx: &PasswordGuardrailCtx, pw_hash: &PwHashEnv, pw_hash_helpers: &BTreeSet<String>,
) -> Result<(), (&'static str, ruby_prism::Location<'pr>, String)> {
    let Some(req_args) = pw_ctx.sql_digest_args.get(cname) else { return Ok(()); };
    let (mut named, mut unverified) = (BTreeMap::<String, ruby_prism::Node<'pr>>::new(), args.is_empty());
    for arg in args {
        let els: Option<Vec<_>> = arg.as_keyword_hash_node().map(|kh| kh.elements().iter().collect())
            .or_else(|| arg.as_hash_node().map(|h| h.elements().iter().collect()));
        let Some(els) = els else { unverified = true; break; };
        for el in els {
            if let Some(a) = el.as_assoc_node() {
                if let Some(k) = prism_util::as_symbol_or_string(&a.key()) { named.insert(k, a.value()); } else { unverified = true; }
            } else { unverified = true; }
        }
    }
    if unverified {
        return Err(("E-PASSWORD-UNHASHED-WRITE", call.location(), format!("SQL call `{cname}` writes a password-digest column and requires explicit keyword arguments proven by `hash_password(...)`/`password_hash(...)`")));
    }
    for req in req_args {
        let Some(val) = named.get(req) else {
            return Err(("E-PASSWORD-UNHASHED-WRITE", call.location(), format!("SQL call `{cname}` is missing required password-digest argument `:{req}` proven by `hash_password(...)`/`password_hash(...)`")));
        };
        if !expr_is_password_hash(val, pw_hash, pw_hash_helpers) {
            return Err(("E-PASSWORD-UNHASHED-WRITE", val.location(), format!("cannot pass unhashed value to SQL password-digest parameter `:{req}` in `{cname}`: use `hash_password(...)`, `password_hash(...)`, `nil`, or `\"\"`")));
        }
    }
    Ok(())
}
