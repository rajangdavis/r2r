//! Pure-std RFC 8259 JSON parser & query runtime emitted on demand for `JSON.parse` / `JSON.valid?`.

pub(super) const JSON_READ_RUNTIME: &str = r#"
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq)]
enum R2rJsonVal {
    Null, Bool(bool), Int(i64), Float(f64), Str(std::sync::Arc<str>),
    Array(std::sync::Arc<[R2rJsonVal]>), Object(std::sync::Arc<[(String, R2rJsonVal)]>),
}

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct R2rJson { value: R2rJsonVal, valid: bool }

#[allow(dead_code)]
const R2R_JSON_MAX_DEPTH: usize = 128;

#[allow(dead_code)]
#[inline]
fn r2r_json_bloom_bit(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes { h ^= b as u64; h = h.wrapping_mul(0x100000001b3); }
    1u64 << (h & 63)
}

#[allow(dead_code)]
fn r2r_json_parse_hex4(bytes: &[u8], pos: &mut usize) -> Result<u16, ()> {
    if *pos + 4 > bytes.len() { return Err(()); }
    let mut val: u16 = 0;
    for _ in 0..4 {
        let b = bytes[*pos];
        *pos += 1;
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u16,
            b'a'..=b'f' => (b - b'a' + 10) as u16,
            b'A'..=b'F' => (b - b'A' + 10) as u16,
            _ => return Err(()),
        };
        val = (val << 4) | d;
    }
    Ok(val)
}

#[allow(dead_code)]
fn r2r_json_decode_u_escape(bytes: &[u8], pos: &mut usize) -> Result<char, ()> {
    let u1 = r2r_json_parse_hex4(bytes, pos)?;
    if (0xD800..=0xDBFF).contains(&u1) {
        if *pos + 2 > bytes.len() || bytes[*pos] != b'\\' || bytes[*pos + 1] != b'u' { return Err(()); }
        *pos += 2;
        let u2 = r2r_json_parse_hex4(bytes, pos)?;
        if !(0xDC00..=0xDFFF).contains(&u2) { return Err(()); }
        let cp = 0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
        char::from_u32(cp).ok_or(())
    } else if (0xDC00..=0xDFFF).contains(&u1) {
        Err(())
    } else {
        char::from_u32(u1 as u32).ok_or(())
    }
}

#[allow(dead_code)]
struct R2rJsonParser<'a> { src: &'a str, bytes: &'a [u8], pos: usize }

#[allow(dead_code)]
impl<'a> R2rJsonParser<'a> {
    fn parse_root(src: &'a str) -> Result<R2rJsonVal, ()> {
        let mut p = Self { src, bytes: src.as_bytes(), pos: 0 };
        p.skip_ws();
        let val = p.parse_value(0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() { return Err(()); }
        Ok(val)
    }

    #[inline]
    fn peek(&self) -> Option<u8> { self.bytes.get(self.pos).copied() }

    #[inline]
    fn skip_ws(&mut self) {
        let len = self.bytes.len();
        while self.pos < len && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<R2rJsonVal, ()> {
        match self.peek().ok_or(())? {
            b'n' => if self.bytes[self.pos..].starts_with(b"null") { self.pos += 4; Ok(R2rJsonVal::Null) } else { Err(()) },
            b't' => if self.bytes[self.pos..].starts_with(b"true") { self.pos += 4; Ok(R2rJsonVal::Bool(true)) } else { Err(()) },
            b'f' => if self.bytes[self.pos..].starts_with(b"false") { self.pos += 5; Ok(R2rJsonVal::Bool(false)) } else { Err(()) },
            b'"' => self.parse_string_cow().map(|c| R2rJsonVal::Str(std::sync::Arc::from(c.as_ref()))),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(()),
        }
    }

    fn parse_string_cow(&mut self) -> Result<std::borrow::Cow<'a, str>, ()> {
        if self.peek() != Some(b'"') { return Err(()); }
        self.pos += 1;
        let start = self.pos;
        let rel = r2r_find_byte2(&self.bytes[start..], b'"', b'\\').ok_or(())?;
        let hit = start + rel;
        if r2r_has_ctrl_byte(&self.bytes[start..hit]) { return Err(()); }
        self.pos = hit + 1;
        if self.bytes[hit] == b'"' {
            return Ok(std::borrow::Cow::Borrowed(&self.src[start..hit]));
        }
        let mut out = String::with_capacity((hit - start) + 16);
        out.push_str(&self.src[start..hit]);
        loop {
            let esc = self.peek().ok_or(())?;
            self.pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => out.push(r2r_json_decode_u_escape(self.bytes, &mut self.pos)?),
                _ => return Err(()),
            }
            let seg = self.pos;
            let rel2 = r2r_find_byte2(&self.bytes[seg..], b'"', b'\\').ok_or(())?;
            let hit2 = seg + rel2;
            if r2r_has_ctrl_byte(&self.bytes[seg..hit2]) { return Err(()); }
            if hit2 > seg { out.push_str(&self.src[seg..hit2]); }
            self.pos = hit2 + 1;
            if self.bytes[hit2] == b'"' { return Ok(std::borrow::Cow::Owned(out)); }
        }
    }

    fn parse_number(&mut self) -> Result<R2rJsonVal, ()> {
        let start = self.pos;
        let neg = if self.peek() == Some(b'-') { self.pos += 1; true } else { false };
        let mut acc: i64 = 0;
        let mut overflow = false;
        match self.peek().ok_or(())? {
            b'0' => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) { return Err(()); }
            }
            b'1'..=b'9' => {
                let d = (self.bytes[self.pos] - b'0') as i64;
                acc = if neg { -d } else { d };
                self.pos += 1;
                while let Some(b @ b'0'..=b'9') = self.peek() {
                    if !overflow {
                        let d = (b - b'0') as i64;
                        match acc.checked_mul(10).and_then(|v| if neg { v.checked_sub(d) } else { v.checked_add(d) }) {
                            Some(v) => acc = v,
                            None => overflow = true,
                        }
                    }
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) { return Err(()); }
            while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) { self.pos += 1; }
            if !matches!(self.peek(), Some(b'0'..=b'9')) { return Err(()); }
            while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
        }
        if !is_float && !overflow { return Ok(R2rJsonVal::Int(acc)); }
        let f = self.src[start..self.pos].parse::<f64>().map_err(|_| ())?;
        if !f.is_finite() { return Err(()); }
        Ok(R2rJsonVal::Float(f))
    }

    fn parse_array(&mut self, depth: usize) -> Result<R2rJsonVal, ()> {
        if depth >= R2R_JSON_MAX_DEPTH { return Err(()); }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') { self.pos += 1; return Ok(R2rJsonVal::Array(std::sync::Arc::from(items))); }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => { self.pos += 1; self.skip_ws(); }
                Some(b']') => { self.pos += 1; return Ok(R2rJsonVal::Array(std::sync::Arc::from(items))); }
                _ => return Err(()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<R2rJsonVal, ()> {
        if depth >= R2R_JSON_MAX_DEPTH { return Err(()); }
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b'}') { self.pos += 1; return Ok(R2rJsonVal::Object(std::sync::Arc::from(Vec::new()))); }
        let mut pairs: Vec<(String, R2rJsonVal)> = Vec::with_capacity(8);
        let mut bloom: u64 = 0;
        loop {
            if self.peek() != Some(b'"') { return Err(()); }
            let k = self.parse_string_cow()?.into_owned();
            self.skip_ws();
            if self.peek() != Some(b':') { return Err(()); }
            self.pos += 1;
            self.skip_ws();
            let v = self.parse_value(depth + 1)?;
            let bit = r2r_json_bloom_bit(k.as_bytes());
            if (bloom & bit) == 0 {
                bloom |= bit;
                pairs.push((k, v));
            } else if let Some(slot) = pairs.iter_mut().find(|(ek, _)| ek == &k) {
                slot.1 = v;
            } else {
                pairs.push((k, v));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => { self.pos += 1; self.skip_ws(); }
                Some(b'}') => { self.pos += 1; return Ok(R2rJsonVal::Object(std::sync::Arc::from(pairs))); }
                _ => return Err(()),
            }
        }
    }
}

#[allow(dead_code)]
fn r2r_json_push_i64_bytes(n: i64, out: &mut Vec<u8>) {
    if n == 0 { out.push(b'0'); return; }
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let neg = n < 0;
    let mut u: u64 = if neg { n.wrapping_neg() as u64 } else { n as u64 };
    while u > 0 { i -= 1; buf[i] = b'0' + (u % 10) as u8; u /= 10; }
    if neg { i -= 1; buf[i] = b'-'; }
    out.extend_from_slice(&buf[i..]);
}

#[allow(dead_code)]
fn r2r_json_push_i64(n: i64, out: &mut String) {
    if n == 0 { out.push('0'); return; }
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let neg = n < 0;
    let mut u: u64 = if neg { n.wrapping_neg() as u64 } else { n as u64 };
    while u > 0 { i -= 1; buf[i] = b'0' + (u % 10) as u8; u /= 10; }
    if neg { i -= 1; buf[i] = b'-'; }
    if let Ok(s) = std::str::from_utf8(&buf[i..]) { out.push_str(s); }
}

#[allow(dead_code)]
fn r2r_json_push_f64_bytes(f: f64, out: &mut Vec<u8>) {
    if f.is_finite() {
        let s = f.to_string();
        out.extend_from_slice(s.as_bytes());
        if !s.contains('.') && !s.contains('e') && !s.contains('E') { out.extend_from_slice(b".0"); }
    } else {
        out.extend_from_slice(b"null");
    }
}

#[allow(dead_code)]
fn r2r_json_push_f64(f: f64, out: &mut String) {
    if f.is_finite() {
        let s = f.to_string();
        out.push_str(&s);
        if !s.contains('.') && !s.contains('e') && !s.contains('E') { out.push_str(".0"); }
    } else {
        out.push_str("null");
    }
}

#[allow(dead_code)]
fn r2r_json_push_escaped_char_bytes(ch: char, out: &mut Vec<u8>) {
    match ch {
        '"' => out.extend_from_slice(b"\\\""),
        '\\' => out.extend_from_slice(b"\\\\"),
        '\u{0008}' => out.extend_from_slice(b"\\b"),
        '\u{000C}' => out.extend_from_slice(b"\\f"),
        '\n' => out.extend_from_slice(b"\\n"),
        '\r' => out.extend_from_slice(b"\\r"),
        '\t' => out.extend_from_slice(b"\\t"),
        c if (c as u32) < 0x20 => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let v = c as usize;
            out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX[(v >> 4) & 0xf], HEX[v & 0xf]]);
        }
        c => { let mut tmp = [0u8; 4]; out.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes()); }
    }
}

#[allow(dead_code)]
fn r2r_json_write_escaped_bytes(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut seg = 0usize;
    while seg < bytes.len() {
        let rest = &bytes[seg..];
        let rel = r2r_find_byte2(rest, b'"', b'\\');
        let hit = seg + rel.unwrap_or(rest.len());
        let chunk = &bytes[seg..hit];
        if !r2r_has_ctrl_byte(chunk) {
            if !chunk.is_empty() { out.extend_from_slice(chunk); }
        } else {
            let mut cseg = seg;
            for i in seg..hit {
                if bytes[i] < 0x20 {
                    if i > cseg { out.extend_from_slice(&bytes[cseg..i]); }
                    r2r_json_push_escaped_char_bytes(bytes[i] as char, out);
                    cseg = i + 1;
                }
            }
            if cseg < hit { out.extend_from_slice(&bytes[cseg..hit]); }
        }
        if rel.is_none() { break; }
        r2r_json_push_escaped_char_bytes(bytes[hit] as char, out);
        seg = hit + 1;
    }
    out.push(b'"');
}

#[allow(dead_code)]
fn r2r_json_push_escaped_char(ch: char, out: &mut String) {
    match ch {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\u{0008}' => out.push_str("\\b"),
        '\u{000C}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
        c => out.push(c),
    }
}

#[allow(dead_code)]
fn r2r_json_read_escape_into(s: &str, out: &mut String) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut seg = 0usize;
    while seg < bytes.len() {
        let rest = &bytes[seg..];
        let rel = r2r_find_byte2(rest, b'"', b'\\');
        let hit = seg + rel.unwrap_or(rest.len());
        if !r2r_has_ctrl_byte(&bytes[seg..hit]) {
            if hit > seg { out.push_str(&s[seg..hit]); }
        } else {
            let mut cseg = seg;
            for i in seg..hit {
                if bytes[i] < 0x20 {
                    if i > cseg { out.push_str(&s[cseg..i]); }
                    r2r_json_push_escaped_char(bytes[i] as char, out);
                    cseg = i + 1;
                }
            }
            if cseg < hit { out.push_str(&s[cseg..hit]); }
        }
        if rel.is_none() { break; }
        r2r_json_push_escaped_char(bytes[hit] as char, out);
        seg = hit + 1;
    }
    out.push('"');
}

#[allow(dead_code)]
fn r2r_json_val_write(v: &R2rJsonVal, out: &mut String, sort_keys: bool) {
    match v {
        R2rJsonVal::Null => out.push_str("null"),
        R2rJsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        R2rJsonVal::Int(n) => r2r_json_push_i64(*n, out),
        R2rJsonVal::Float(f) => r2r_json_push_f64(*f, out),
        R2rJsonVal::Str(s) => r2r_json_read_escape_into(s, out),
        R2rJsonVal::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 { out.push(','); }
                r2r_json_val_write(item, out, sort_keys);
            }
            out.push(']');
        }
        R2rJsonVal::Object(pairs) => {
            out.push('{');
            if sort_keys {
                let mut idx: Vec<usize> = (0..pairs.len()).collect();
                idx.sort_by(|&a, &b| pairs[a].0.cmp(&pairs[b].0));
                for (i, k_idx) in idx.into_iter().enumerate() {
                    if i > 0 { out.push(','); }
                    r2r_json_read_escape_into(&pairs[k_idx].0, out);
                    out.push(':');
                    r2r_json_val_write(&pairs[k_idx].1, out, true);
                }
            } else {
                for (i, (k, val)) in pairs.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    r2r_json_read_escape_into(k, out);
                    out.push(':');
                    r2r_json_val_write(val, out, false);
                }
            }
            out.push('}');
        }
    }
}

#[allow(dead_code)]
fn r2r_json_push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth { out.push_str("  "); }
}

#[allow(dead_code)]
fn r2r_json_val_write_pretty(v: &R2rJsonVal, out: &mut String, depth: usize, sort_keys: bool) {
    match v {
        R2rJsonVal::Array(items) if !items.is_empty() => {
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                if i > 0 { out.push_str(",\n"); }
                r2r_json_push_indent(out, depth + 1);
                r2r_json_val_write_pretty(item, out, depth + 1, sort_keys);
            }
            out.push('\n');
            r2r_json_push_indent(out, depth);
            out.push(']');
        }
        R2rJsonVal::Object(pairs) if !pairs.is_empty() => {
            out.push_str("{\n");
            let mut idx: Vec<usize> = (0..pairs.len()).collect();
            if sort_keys { idx.sort_by(|&a, &b| pairs[a].0.cmp(&pairs[b].0)); }
            for (i, k_idx) in idx.into_iter().enumerate() {
                if i > 0 { out.push_str(",\n"); }
                r2r_json_push_indent(out, depth + 1);
                r2r_json_read_escape_into(&pairs[k_idx].0, out);
                out.push_str(": ");
                r2r_json_val_write_pretty(&pairs[k_idx].1, out, depth + 1, sort_keys);
            }
            out.push('\n');
            r2r_json_push_indent(out, depth);
            out.push('}');
        }
        other => r2r_json_val_write(other, out, sort_keys),
    }
}

#[allow(dead_code)]
fn r2r_json_valid(raw: &str) -> bool { R2rJsonParser::parse_root(raw).is_ok() }

#[allow(dead_code)]
impl R2rJson {
    pub(crate) fn parse(raw: &str) -> Self {
        match R2rJsonParser::parse_root(raw) {
            Ok(value) => Self { value, valid: true },
            Err(()) => Self { value: R2rJsonVal::Null, valid: false },
        }
    }
    fn from_val(value: R2rJsonVal) -> Self { Self { value, valid: true } }
    fn each_slice(&self) -> &[R2rJsonVal] {
        if !self.valid { return &[]; }
        match &self.value { R2rJsonVal::Array(items) => items, _ => &[] }
    }
    pub(crate) fn get(&self, key: &str) -> Self {
        if !self.valid { return Self { value: R2rJsonVal::Null, valid: false }; }
        if let R2rJsonVal::Object(pairs) = &self.value {
            if let Some((_, v)) = pairs.iter().find(|(k, _)| k == key) {
                return Self { value: v.clone(), valid: true };
            }
        }
        Self { value: R2rJsonVal::Null, valid: false }
    }
    pub(crate) fn at(&self, idx: i64) -> Self {
        if !self.valid || idx < 0 { return Self { value: R2rJsonVal::Null, valid: false }; }
        if let R2rJsonVal::Array(items) = &self.value {
            if let Some(v) = usize::try_from(idx).ok().and_then(|u| items.get(u)) {
                return Self { value: v.clone(), valid: true };
            }
        }
        Self { value: R2rJsonVal::Null, valid: false }
    }
    pub(crate) fn dig(&self, keys: &[String]) -> Self {
        if !self.valid { return Self { value: R2rJsonVal::Null, valid: false }; }
        let mut cur = &self.value;
        for key in keys {
            if let R2rJsonVal::Object(pairs) = cur {
                if let Some((_, v)) = pairs.iter().find(|(k, _)| k == key) { cur = v; continue; }
            }
            return Self { value: R2rJsonVal::Null, valid: false };
        }
        Self { value: cur.clone(), valid: true }
    }
    pub(crate) fn str_field(&self, key: &str) -> String {
        if !self.valid { return String::new(); }
        if let R2rJsonVal::Object(pairs) = &self.value {
            if let Some((_, R2rJsonVal::Str(s))) = pairs.iter().find(|(k, _)| k == key) { return s.to_string(); }
        }
        String::new()
    }
    pub(crate) fn as_str_val(&self) -> String {
        match &self.value { R2rJsonVal::Str(s) => s.to_string(), _ => String::new() }
    }
    pub(crate) fn int_field(&self, key: &str) -> i64 {
        if !self.valid { return 0; }
        if let R2rJsonVal::Object(pairs) = &self.value {
            if let Some((_, R2rJsonVal::Int(n))) = pairs.iter().find(|(k, _)| k == key) { return *n; }
        }
        0
    }
    pub(crate) fn as_i64_val(&self) -> i64 { match self.value { R2rJsonVal::Int(n) => n, _ => 0 } }
    pub(crate) fn as_f64_val(&self) -> f64 {
        match self.value { R2rJsonVal::Int(n) => n as f64, R2rJsonVal::Float(f) => f, _ => 0.0 }
    }
    pub(crate) fn bool_field(&self, key: &str) -> bool {
        if !self.valid { return false; }
        if let R2rJsonVal::Object(pairs) = &self.value {
            if let Some((_, R2rJsonVal::Bool(b))) = pairs.iter().find(|(k, _)| k == key) { return *b; }
        }
        false
    }
    pub(crate) fn as_bool_val(&self) -> bool { match self.value { R2rJsonVal::Bool(b) => b, _ => false } }
    pub(crate) fn array(&self) -> Vec<R2rJson> {
        if !self.valid { return Vec::new(); }
        match &self.value {
            R2rJsonVal::Array(items) => items.iter().cloned().map(|value| Self { value, valid: true }).collect(),
            _ => Vec::new(),
        }
    }
    pub(crate) fn keys(&self) -> Vec<String> {
        if !self.valid { return Vec::new(); }
        match &self.value {
            R2rJsonVal::Object(pairs) => pairs.iter().map(|(k, _)| k.clone()).collect(),
            _ => Vec::new(),
        }
    }
    pub(crate) fn len(&self) -> i64 {
        match &self.value {
            R2rJsonVal::Str(s) => s.chars().count() as i64,
            R2rJsonVal::Array(a) => a.len() as i64,
            R2rJsonVal::Object(o) => o.len() as i64,
            _ => 0,
        }
    }
    pub(crate) fn type_name(&self) -> String {
        match &self.value {
            R2rJsonVal::Null => "null", R2rJsonVal::Bool(_) => "boolean",
            R2rJsonVal::Int(_) | R2rJsonVal::Float(_) => "number",
            R2rJsonVal::Str(_) => "string", R2rJsonVal::Array(_) => "array", R2rJsonVal::Object(_) => "object",
        }.to_string()
    }
    pub(crate) fn is_string(&self) -> bool { self.valid && matches!(self.value, R2rJsonVal::Str(_)) }
    pub(crate) fn is_int(&self) -> bool { self.valid && matches!(self.value, R2rJsonVal::Int(_)) }
    pub(crate) fn is_float(&self) -> bool { self.valid && matches!(self.value, R2rJsonVal::Float(_)) }
    pub(crate) fn is_bool(&self) -> bool { self.valid && matches!(self.value, R2rJsonVal::Bool(_)) }
    pub(crate) fn is_null(&self) -> bool { matches!(self.value, R2rJsonVal::Null) }
    pub(crate) fn is_array(&self) -> bool { self.valid && matches!(self.value, R2rJsonVal::Array(_)) }
    pub(crate) fn is_object(&self) -> bool { self.valid && matches!(self.value, R2rJsonVal::Object(_)) }
    pub(crate) fn is_present(&self) -> bool { self.valid && !matches!(self.value, R2rJsonVal::Null) }
    pub(crate) fn is_valid(&self) -> bool { self.valid }
    pub(crate) fn is_empty(&self) -> bool {
        match &self.value {
            R2rJsonVal::Null => true, R2rJsonVal::Str(s) => s.is_empty(),
            R2rJsonVal::Array(a) => a.is_empty(), R2rJsonVal::Object(o) => o.is_empty(), _ => false,
        }
    }
    pub(crate) fn to_json_string(&self) -> String {
        match &self.value {
            R2rJsonVal::Str(s) => s.to_string(),
            other => { let mut out = String::new(); r2r_json_val_write(other, &mut out, false); out }
        }
    }
    pub(crate) fn to_json_literal(&self) -> String { let mut out = String::new(); r2r_json_val_write(&self.value, &mut out, false); out }
    pub(crate) fn to_json_sorted(&self) -> String { let mut out = String::new(); r2r_json_val_write(&self.value, &mut out, true); out }
    pub(crate) fn to_pretty_json(&self, sort_keys: bool) -> String { let mut out = String::new(); r2r_json_val_write_pretty(&self.value, &mut out, 0, sort_keys); out }
}
"#;
