//! Zero-dependency runtime helpers for iterating JSON arrays and reading dotted fields in map views.

pub(crate) const JSON_LOOP_HELPERS: &str = r##"#[allow(dead_code)]
fn r2r_json_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000c}'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('u') => {
                    let hex: String = it.by_ref().take(4).collect();
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(code) { out.push(ch); }
                    }
                }
                Some(other) => { out.push('\\'); out.push(other); }
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[allow(dead_code)]
fn r2r_json_skip_val(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
    if i >= bytes.len() { return i; }
    match bytes[i] {
        b'"' => {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' { i += 2; continue; }
                if bytes[i] == b'"' { return i + 1; }
                i += 1;
            }
            i
        }
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut in_str = false;
            while i < bytes.len() {
                let b = bytes[i];
                if in_str {
                    if b == b'\\' { i += 2; continue; }
                    if b == b'"' { in_str = false; }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 { return i + 1; }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            i
        }
        _ => {
            while i < bytes.len() && !matches!(bytes[i], b',' | b']' | b'}' | b' ' | b'\n' | b'\r' | b'\t') {
                i += 1;
            }
            i
        }
    }
}

#[allow(dead_code)]
fn r2r_json_val_to_str(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t == "null" || t == "false" || t == "[]" || t == "{}" {
        String::new()
    } else if t == "true" {
        "1".to_string()
    } else if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        r2r_json_unescape(&t[1..t.len() - 1])
    } else {
        t.to_string()
    }
}

#[allow(dead_code)]
fn r2r_for_items(raw: &str) -> Vec<String> {
    let t = raw.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return raw.lines().filter(|l| !l.is_empty()).map(str::to_string).collect();
    }
    let bytes = t.as_bytes();
    let mut i = 1usize;
    let end = bytes.len() - 1;
    let mut out = Vec::new();
    while i < end {
        while i < end && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') { i += 1; }
        if i >= end { break; }
        let start = i;
        i = r2r_json_skip_val(bytes, i);
        let elem = t[start..i.min(end)].trim();
        if elem.starts_with('"') && elem.ends_with('"') && elem.len() >= 2 {
            out.push(r2r_json_unescape(&elem[1..elem.len() - 1]));
        } else if !elem.is_empty() {
            out.push(elem.to_string());
        }
    }
    out
}

#[allow(dead_code)]
fn r2r_item_field(item: &str, key: &str) -> String {
    let t = item.trim();
    if !t.starts_with('{') || !t.ends_with('}') {
        return String::new();
    }
    let bytes = t.as_bytes();
    let mut i = 1usize;
    let end = bytes.len() - 1;
    while i < end {
        while i < end && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') { i += 1; }
        if i >= end || bytes[i] != b'"' { break; }
        let ks = i + 1;
        let ke_quote = r2r_json_skip_val(bytes, i);
        if ke_quote <= ks || ke_quote > end { break; }
        let cur_key = r2r_json_unescape(&t[ks..ke_quote - 1]);
        i = ke_quote;
        while i < end && bytes[i].is_ascii_whitespace() { i += 1; }
        if i >= end || bytes[i] != b':' { break; }
        i += 1;
        while i < end && bytes[i].is_ascii_whitespace() { i += 1; }
        let vs = i;
        let ve = r2r_json_skip_val(bytes, i);
        if cur_key == key {
            return r2r_json_val_to_str(&t[vs..ve.min(end)]);
        }
        i = ve;
    }
    String::new()
}

#[allow(dead_code)]
fn r2r_item_fields(item: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let t = item.trim();
    if !t.starts_with('{') || !t.ends_with('}') {
        return out;
    }
    let bytes = t.as_bytes();
    let mut i = 1usize;
    let end = bytes.len() - 1;
    while i < end {
        while i < end && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') { i += 1; }
        if i >= end || bytes[i] != b'"' { break; }
        let ks = i + 1;
        let ke_quote = r2r_json_skip_val(bytes, i);
        if ke_quote <= ks || ke_quote > end { break; }
        let cur_key = r2r_json_unescape(&t[ks..ke_quote - 1]);
        i = ke_quote;
        while i < end && bytes[i].is_ascii_whitespace() { i += 1; }
        if i >= end || bytes[i] != b':' { break; }
        i += 1;
        while i < end && bytes[i].is_ascii_whitespace() { i += 1; }
        let vs = i;
        let ve = r2r_json_skip_val(bytes, i);
        out.insert(cur_key, r2r_json_val_to_str(&t[vs..ve.min(end)]));
        i = ve;
    }
    out
}
"##;

/// Zero-dependency locals lookup traits and stack-borrowed adapters for map/overlay rendering.
pub(crate) const HTML_LOCALS_HELPERS: &str = r##"#[allow(dead_code)]
pub trait HtmlLocals {
    fn get_local(&self, key: &str) -> Option<&str>;
}

impl HtmlLocals for std::collections::BTreeMap<&str, String> {
    #[inline]
    fn get_local(&self, key: &str) -> Option<&str> { self.get(key).map(String::as_str) }
}

impl HtmlLocals for &dyn HtmlLocals {
    #[inline]
    fn get_local(&self, key: &str) -> Option<&str> { (**self).get_local(key) }
}

#[allow(dead_code)]
pub struct SliceLocals<'a>(pub &'a [(&'a str, &'a str)]);

impl<'a> HtmlLocals for SliceLocals<'a> {
    #[inline]
    fn get_local(&self, key: &str) -> Option<&str> {
        for &(k, v) in self.0.iter().rev() { if k == key { return Some(v); } }
        None
    }
}

#[allow(dead_code)]
pub struct OverlayLocals<'a> {
    pub parent: &'a dyn HtmlLocals,
    pub overrides: &'a [(&'a str, &'a str)],
}

impl<'a> HtmlLocals for OverlayLocals<'a> {
    #[inline]
    fn get_local(&self, key: &str) -> Option<&str> {
        for &(k, v) in self.overrides.iter().rev() { if k == key { return Some(v); } }
        self.parent.get_local(key)
    }
}

#[allow(dead_code)]
pub struct ItoaBuf([u8; 24]);

#[allow(dead_code)]
impl ItoaBuf {
    #[inline]
    pub fn new() -> Self { Self([0u8; 24]) }
    #[inline]
    pub fn fmt_i64(&mut self, n: i64) -> &str {
        let neg = n < 0;
        let mut u = n.unsigned_abs();
        let mut i = 24usize;
        loop { i -= 1; self.0[i] = b'0' + (u % 10) as u8; u /= 10; if u == 0 { break; } }
        if neg { i -= 1; self.0[i] = b'-'; }
        std::str::from_utf8(&self.0[i..]).unwrap_or("")
    }
}
"##;
