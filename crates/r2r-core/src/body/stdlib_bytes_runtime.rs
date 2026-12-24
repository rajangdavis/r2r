//! Runtime helper strings for `Bytes`, `String` scanning/splitting, `StringMatcher`, and `Base64.decode`.

pub(super) const FIND_BYTE_EXTRA_MEMCHR_RUNTIME: &str = r#"
#[allow(dead_code)]
#[inline]
fn r2r_find_byte3(h: &[u8], a: u8, b: u8, c: u8) -> Option<usize> { memchr::memchr3(a, b, c, h) }

#[allow(dead_code)]
#[inline]
fn r2r_rfind_byte(h: &[u8], b: u8) -> Option<usize> { memchr::memrchr(b, h) }

#[allow(dead_code)]
#[inline]
fn r2r_count_byte(h: &[u8], b: u8) -> usize { memchr::memchr_iter(b, h).count() }

#[allow(dead_code)]
#[inline]
fn r2r_memmem(h: &[u8], needle: &[u8]) -> Option<usize> { memchr::memmem::find(h, needle) }
"#;

pub(super) const FIND_BYTE_EXTRA_SWAR_RUNTIME: &str = r#"
#[allow(dead_code)]
#[inline]
fn r2r_find_byte3(h: &[u8], a: u8, b: u8, c: u8) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let ma = LO * (a as u64);
    let mb = LO * (b as u64);
    let mc = LO * (c as u64);
    let mut chunks = h.chunks_exact(8);
    let mut i = 0usize;
    for ch in chunks.by_ref() {
        let w = u64::from_le_bytes([ch[0], ch[1], ch[2], ch[3], ch[4], ch[5], ch[6], ch[7]]);
        let xa = w ^ ma;
        let xb = w ^ mb;
        let xc = w ^ mc;
        let m = ((xa.wrapping_sub(LO) & !xa) | (xb.wrapping_sub(LO) & !xb) | (xc.wrapping_sub(LO) & !xc)) & HI;
        if m != 0 { return Some(i + ((m.trailing_zeros() >> 3) as usize)); }
        i += 8;
    }
    for (j, &x) in chunks.remainder().iter().enumerate() {
        if x == a || x == b || x == c { return Some(i + j); }
    }
    None
}

#[allow(dead_code)]
#[inline]
fn r2r_rfind_byte(h: &[u8], b: u8) -> Option<usize> {
    h.iter().rposition(|&x| x == b)
}

#[allow(dead_code)]
#[inline]
fn r2r_count_byte(h: &[u8], b: u8) -> usize {
    h.iter().filter(|&&x| x == b).count()
}

#[allow(dead_code)]
#[inline]
fn r2r_memmem(h: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() { return Some(0); }
    if needle.len() == 1 { return r2r_find_byte(h, needle[0]); }
    if needle.len() > h.len() { return None; }
    let first = needle[0];
    let last_idx = needle.len() - 1;
    let last = needle[last_idx];
    let mut pos = 0usize;
    let limit = h.len() - needle.len();
    while pos <= limit {
        let rel = r2r_find_byte(&h[pos..=limit], first)?;
        let cand = pos + rel;
        if h[cand + last_idx] == last && h[cand + 1..cand + last_idx] == needle[1..last_idx] {
            return Some(cand);
        }
        pos = cand + 1;
    }
    None
}
"#;

pub(super) const BYTES_HELPERS_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_bytes_getbyte(b: &[u8], i: i64) -> Option<i64> {
    let len = b.len();
    let idx = if i < 0 {
        let abs = usize::try_from(i.unsigned_abs()).ok()?;
        len.checked_sub(abs)?
    } else {
        usize::try_from(i).ok()?
    };
    b.get(idx).map(|&v| v as i64)
}

#[allow(dead_code)]
fn r2r_bytes_slice(b: &[u8], start: i64, len: i64) -> Vec<u8> {
    if len <= 0 { return Vec::new(); }
    let s = if start < 0 { 0 } else { usize::try_from(start).unwrap_or(b.len()).min(b.len()) };
    let l = usize::try_from(len).unwrap_or(usize::MAX);
    let e = s.saturating_add(l).min(b.len());
    b[s..e].to_vec()
}
"#;

pub(super) const BYTES_SCAN_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_bytes_contains_byte(h: &[u8], b: i64) -> bool {
    u8::try_from(b).ok().is_some_and(|byte| r2r_find_byte(h, byte).is_some())
}

#[allow(dead_code)]
fn r2r_bytes_count_byte(h: &[u8], b: i64) -> i64 {
    u8::try_from(b).ok().map_or(0, |byte| r2r_count_byte(h, byte) as i64)
}

#[allow(dead_code)]
fn r2r_bytes_find_byte(h: &[u8], b: i64, from: i64) -> Option<i64> {
    let byte = u8::try_from(b).ok()?;
    let start = if from < 0 { 0 } else { usize::try_from(from).ok()? };
    let slice = h.get(start..)?;
    r2r_find_byte(slice, byte).map(|idx| (start + idx) as i64)
}

#[allow(dead_code)]
fn r2r_bytes_find_byte2(h: &[u8], b1: i64, b2: i64, from: i64) -> Option<i64> {
    let start = if from < 0 { 0 } else { usize::try_from(from).ok()? };
    let slice = h.get(start..)?;
    let pos = match (u8::try_from(b1).ok(), u8::try_from(b2).ok()) {
        (Some(x), Some(y)) => r2r_find_byte2(slice, x, y),
        (Some(x), None) => r2r_find_byte(slice, x),
        (None, Some(y)) => r2r_find_byte(slice, y),
        (None, None) => None,
    };
    pos.map(|idx| (start + idx) as i64)
}

#[allow(dead_code)]
fn r2r_bytes_find_byte3(h: &[u8], b1: i64, b2: i64, b3: i64, from: i64) -> Option<i64> {
    let start = if from < 0 { 0 } else { usize::try_from(from).ok()? };
    let slice = h.get(start..)?;
    let pos = match (u8::try_from(b1).ok(), u8::try_from(b2).ok(), u8::try_from(b3).ok()) {
        (Some(x), Some(y), Some(z)) => r2r_find_byte3(slice, x, y, z),
        (Some(x), Some(y), None) => r2r_find_byte2(slice, x, y),
        (Some(x), None, Some(z)) => r2r_find_byte2(slice, x, z),
        (None, Some(y), Some(z)) => r2r_find_byte2(slice, y, z),
        (Some(x), None, None) => r2r_find_byte(slice, x),
        (None, Some(y), None) => r2r_find_byte(slice, y),
        (None, None, Some(z)) => r2r_find_byte(slice, z),
        (None, None, None) => None,
    };
    pos.map(|idx| (start + idx) as i64)
}

#[allow(dead_code)]
fn r2r_bytes_find(h: &[u8], needle: &[u8], from: i64) -> Option<i64> {
    let start = if from < 0 { 0 } else { usize::try_from(from).ok()? };
    let slice = h.get(start..)?;
    r2r_memmem(slice, needle).map(|idx| (start + idx) as i64)
}
"#;

pub(super) const STR_FIELDS_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_str_nth_field<'a>(s: &'a str, idx: i64, sep: Option<&str>) -> Option<&'a str> {
    if idx < 0 { return None; }
    let target = usize::try_from(idx).ok()?;
    let bytes = s.as_bytes();
    match sep {
        None => {
            let mut i = 0usize;
            let mut cur = 0usize;
            while i < bytes.len() {
                while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') { i += 1; }
                if i >= bytes.len() { break; }
                let end = r2r_find_byte2(&bytes[i..], b' ', b'\t').map_or(bytes.len(), |d| i + d);
                if cur == target { return Some(&s[i..end]); }
                cur += 1;
                i = end;
            }
            None
        }
        Some(sep_s) => {
            let sb = sep_s.as_bytes();
            if sb.is_empty() {
                return (target == 0).then_some(s);
            }
            let mut start = 0usize;
            let mut cur = 0usize;
            if sb.len() == 1 {
                let d = sb[0];
                while let Some(rel) = r2r_find_byte(&bytes[start..], d) {
                    if cur == target { return Some(&s[start..start + rel]); }
                    cur += 1;
                    start += rel + 1;
                }
            } else {
                while let Some(rel) = r2r_memmem(&bytes[start..], sb) {
                    if cur == target { return Some(&s[start..start + rel]); }
                    cur += 1;
                    start += rel + sb.len();
                }
            }
            if cur == target { Some(&s[start..]) } else { None }
        }
    }
}

#[allow(dead_code)]
fn r2r_str_split_upto(s: &str, max_fields: i64, sep: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    if max_fields <= 0 { return out; }
    let limit = usize::try_from(max_fields).unwrap_or(usize::MAX);
    let bytes = s.as_bytes();
    match sep {
        None => {
            let mut i = 0usize;
            while i < bytes.len() && out.len() < limit {
                while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') { i += 1; }
                if i >= bytes.len() { break; }
                let end = r2r_find_byte2(&bytes[i..], b' ', b'\t').map_or(bytes.len(), |d| i + d);
                out.push(s[i..end].to_string());
                i = end;
            }
        }
        Some(sep_s) => {
            let sb = sep_s.as_bytes();
            if sb.is_empty() {
                out.push(s.to_string());
                return out;
            }
            let mut start = 0usize;
            if sb.len() == 1 {
                let d = sb[0];
                while out.len() < limit {
                    if let Some(rel) = r2r_find_byte(&bytes[start..], d) {
                        out.push(s[start..start + rel].to_string());
                        start += rel + 1;
                    } else {
                        out.push(s[start..].to_string());
                        return out;
                    }
                }
            } else {
                while out.len() < limit {
                    if let Some(rel) = r2r_memmem(&bytes[start..], sb) {
                        out.push(s[start..start + rel].to_string());
                        start += rel + sb.len();
                    } else {
                        out.push(s[start..].to_string());
                        return out;
                    }
                }
            }
        }
    }
    out
}
"#;

pub(super) const STRING_MATCHER_RUNTIME: &str = r#"
#[allow(dead_code)]
type R2rStringMatcher = aho_corasick::AhoCorasick;

#[allow(dead_code)]
fn r2r_string_matcher_new(pats: &[String], ignore_case: bool) -> Result<R2rStringMatcher, String> {
    aho_corasick::AhoCorasick::builder()
        .ascii_case_insensitive(ignore_case)
        .build(pats)
        .map_err(|e| e.to_string())
}
"#;

pub(super) const BASE64_DECODE_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() { return Ok(Vec::new()); }
    let mut pad = 0usize;
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'=' && pad < 2 {
        pad += 1;
        end -= 1;
    }
    if pad > 0 && bytes.len() % 4 != 0 {
        return Err("invalid base64 padding length".to_string());
    }
    let payload = &bytes[..end];
    if payload.len() % 4 == 1 {
        return Err("invalid base64 length".to_string());
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((payload.len() / 4) * 3 + 3);
    let mut i = 0usize;
    while i + 4 <= payload.len() {
        let a = val(payload[i]).ok_or_else(|| format!("invalid base64 byte at index {i}"))?;
        let b = val(payload[i + 1]).ok_or_else(|| format!("invalid base64 byte at index {}", i + 1))?;
        let c = val(payload[i + 2]).ok_or_else(|| format!("invalid base64 byte at index {}", i + 2))?;
        let d = val(payload[i + 3]).ok_or_else(|| format!("invalid base64 byte at index {}", i + 3))?;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    let rem = payload.len() - i;
    if rem == 2 {
        let a = val(payload[i]).ok_or_else(|| format!("invalid base64 byte at index {i}"))?;
        let b = val(payload[i + 1]).ok_or_else(|| format!("invalid base64 byte at index {}", i + 1))?;
        let n = (a << 18) | (b << 12);
        out.push(((n >> 16) & 0xff) as u8);
    } else if rem == 3 {
        let a = val(payload[i]).ok_or_else(|| format!("invalid base64 byte at index {i}"))?;
        let b = val(payload[i + 1]).ok_or_else(|| format!("invalid base64 byte at index {}", i + 1))?;
        let c = val(payload[i + 2]).ok_or_else(|| format!("invalid base64 byte at index {}", i + 2))?;
        let n = (a << 18) | (b << 12) | (c << 6);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
    }
    Ok(out)
}
"#;
