//! Static structural-invariant verifier for emitted GPUI 0.2.2 `src/views.rs`.

#[derive(Debug, PartialEq, Eq)]
enum Kind<'a> { Ident(&'a str), ColonColon, Punct(char) }
struct Tok<'a> { kind: Kind<'a>, line: usize }

/// Verify GPUI 0.2.2 invariants over generated `views.rs`:
/// 1. No syntactically nested `gpui::deferred(...)`.
/// 2. No dead click handlers (`let _ = &__act;`).
/// 3. Every `.overflow_*_scroll()` appears on an element chain with `.id(...)`.
pub fn verify_gpui_invariants(views_rs: &str) -> Result<(), Vec<String>> {
    let toks = tokenize(views_rs);
    let (mut errs, mut paren_depth, mut def_depths, mut i) = (Vec::new(), 0usize, Vec::new(), 0usize);
    while i < toks.len() {
        if i + 3 < toks.len() && matches!((&toks[i].kind, &toks[i + 1].kind, &toks[i + 2].kind, &toks[i + 3].kind),
            (Kind::Ident("gpui"), Kind::ColonColon, Kind::Ident("deferred"), Kind::Punct('(')))
        {
            if !def_depths.is_empty() {
                errs.push(format!("line {}: nested gpui::deferred(...) call inside outer gpui::deferred(...)", toks[i].line));
            }
            def_depths.push(paren_depth);
            paren_depth += 1;
            i += 4;
            continue;
        }
        if i + 5 < toks.len() && matches!((&toks[i].kind, &toks[i + 1].kind, &toks[i + 2].kind, &toks[i + 3].kind, &toks[i + 4].kind, &toks[i + 5].kind),
            (Kind::Ident("let"), Kind::Ident("_"), Kind::Punct('='), Kind::Punct('&'), Kind::Ident("__act"), Kind::Punct(';')))
        {
            errs.push(format!("line {}: dead click handler (`let _ = &__act;`) in emitted views", toks[i].line));
        }
        if i + 2 < toks.len() && toks[i].kind == Kind::Punct('.') && toks[i + 2].kind == Kind::Punct('(') {
            if let Kind::Ident(m @ ("overflow_y_scroll" | "overflow_x_scroll" | "overflow_scroll")) = toks[i + 1].kind {
                if !chain_has_id(&toks, i) {
                    errs.push(format!("line {}: .{m}() called on element chain without .id(...)", toks[i].line));
                }
            }
        }
        match toks[i].kind {
            Kind::Punct('(') => paren_depth += 1,
            Kind::Punct(')') => {
                paren_depth = paren_depth.saturating_sub(1);
                while def_depths.last() == Some(&paren_depth) { def_depths.pop(); }
            }
            _ => {}
        }
        i += 1;
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

fn is_dot_id(toks: &[Tok<'_>], p: usize) -> bool {
    p + 2 < toks.len() && matches!((&toks[p].kind, &toks[p + 1].kind, &toks[p + 2].kind), (Kind::Punct('.'), Kind::Ident("id"), Kind::Punct('(')))
}

fn chain_has_id(toks: &[Tok<'_>], dot_pos: usize) -> bool {
    let (mut depth, mut j) = (0i32, dot_pos);
    while j > 0 {
        j -= 1;
        match toks[j].kind {
            Kind::Punct(')' | ']' | '}') => depth += 1,
            Kind::Punct('(' | '[' | '{') => if depth == 0 { break; } else { depth -= 1; },
            Kind::Punct(';' | ',' | '=') if depth == 0 => break,
            _ if depth == 0 && is_dot_id(toks, j) => return true,
            _ => {}
        }
    }
    let (mut depth, mut k) = (0i32, dot_pos + 2);
    while k < toks.len() {
        match toks[k].kind {
            Kind::Punct('(' | '[' | '{') => depth += 1,
            Kind::Punct(')' | ']' | '}') => if depth == 0 { break; } else { depth -= 1; },
            Kind::Punct(';' | ',' | '=') if depth == 0 => break,
            _ if depth == 0 && is_dot_id(toks, k) => return true,
            _ => {}
        }
        k += 1;
    }
    false
}

fn tokenize(src: &str) -> Vec<Tok<'_>> {
    let (b, mut out, mut i, mut line) = (src.as_bytes(), Vec::new(), 0usize, 1usize);
    while i < b.len() {
        let c = b[i];
        if c == b'\n' { line += 1; i += 1; continue; }
        if c.is_ascii_whitespace() { i += 1; continue; }
        if c == b'/' && b.get(i + 1) == Some(&b'/') { while i < b.len() && b[i] != b'\n' { i += 1; } continue; }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let mut d = 1usize; i += 2;
            while i < b.len() && d > 0 {
                if b[i] == b'\n' { line += 1; i += 1; }
                else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') { d += 1; i += 2; }
                else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') { d -= 1; i += 2; }
                else { i += 1; }
            }
            continue;
        }
        if let Some((ni, dl)) = skip_raw_str(b, i) { i = ni; line += dl; continue; }
        if c == b'"' || (c == b'b' && b.get(i + 1) == Some(&b'"')) {
            i += if c == b'b' { 2 } else { 1 };
            while i < b.len() {
                if b[i] == b'\\' { i += 2; continue; }
                if b[i] == b'\n' { line += 1; }
                if b[i] == b'"' { i += 1; break; }
                i += 1;
            }
            continue;
        }
        if let Some(ni) = skip_char_lit(b, i) { i = ni; continue; }
        if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
            out.push(Tok { kind: Kind::Ident(&src[s..i]), line });
            continue;
        }
        if c == b':' && b.get(i + 1) == Some(&b':') { out.push(Tok { kind: Kind::ColonColon, line }); i += 2; continue; }
        out.push(Tok { kind: Kind::Punct(c as char), line });
        i += 1;
    }
    out
}

fn skip_raw_str(b: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut p = match (b[start], b.get(start + 1)) { (b'b', Some(&b'r')) => start + 2, (b'r', _) => start + 1, _ => return None };
    let mut h = 0usize;
    while p < b.len() && b[p] == b'#' { h += 1; p += 1; }
    if b.get(p) != Some(&b'"') { return None; }
    p += 1;
    let mut dl = 0usize;
    while p < b.len() {
        if b[p] == b'\n' { dl += 1; p += 1; continue; }
        if b[p] == b'"' && b[p + 1..].iter().take(h).filter(|&&x| x == b'#').count() == h { return Some((p + 1 + h, dl)); }
        p += 1;
    }
    Some((b.len(), dl))
}

fn skip_char_lit(b: &[u8], start: usize) -> Option<usize> {
    let p = match (b[start], b.get(start + 1)) { (b'b', Some(&b'\'')) => start + 2, (b'\'', _) => start + 1, _ => return None };
    if p >= b.len() { return None; }
    if b[p] == b'\\' { return (p + 2..(p + 13).min(b.len())).find(|&q| b[q] == b'\'' && !b[p..q].contains(&b'\n')).map(|q| q + 1); }
    let len = std::str::from_utf8(&b[p..]).ok()?.chars().next()?.len_utf8();
    (b.get(p + len) == Some(&b'\'') && b[p] != b'\'' && b[p] != b'\n').then_some(p + len + 1)
}

#[cfg(test)]
mod tests {
    use super::verify_gpui_invariants;

    #[test]
    fn valid_views_pass_and_violations_are_caught() {
        let ok = "// gpui::deferred(gpui::deferred(x))\n/* let _ = &__act; */\nlet s = \"gpui::deferred(gpui::deferred(x)) .overflow_y_scroll()\";\nlet a = gpui::deferred(gpui::div().id(\"d1\").overflow_y_scroll());\nlet b = gpui::deferred(gpui::div().id(\"d2\").overflow_x_scroll());";
        assert_eq!(verify_gpui_invariants(ok), Ok(()));
        assert!(verify_gpui_invariants("fn f() { gpui::deferred(gpui::div().child(gpui::deferred(gpui::div()))); }").unwrap_err().iter().any(|e| e.contains("nested gpui::deferred")));
        assert!(verify_gpui_invariants("fn f() { gpui::div().on_click(move |_, _, _| { let _ = &__act; }); }").unwrap_err().iter().any(|e| e.contains("dead click handler")));
        assert!(verify_gpui_invariants("fn f() { gpui::div().flex().overflow_y_scroll(); }").unwrap_err().iter().any(|e| e.contains("without .id(")));
        assert!(verify_gpui_invariants("fn f() { gpui::div().child(gpui::div().id(\"c\")).overflow_scroll(); }").unwrap_err().iter().any(|e| e.contains("without .id(")));
    }
}
