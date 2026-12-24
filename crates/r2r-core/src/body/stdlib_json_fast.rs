//! Zero-DOM RFC 8259 raw-byte JSON scanners emitted on demand under tag "json_fast".
//! Uses `r2r_find_byte2` (SIMD `memchr2` or 64-bit SWAR) and thread-local scratch buffers.

pub(super) const JSON_FAST_RUNTIME: &str = r#"
thread_local! {
    #[allow(dead_code)]
    static R2R_JSON_SCRATCH: std::cell::RefCell<Vec<u8>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[allow(dead_code)]
#[inline]
fn r2r_json_hash64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes { h ^= b as u64; h = h.wrapping_mul(0x100000001b3); }
    h
}

#[allow(dead_code)]
struct R2rKeySeen<'a> {
    bloom: u64,
    keys: [&'a str; 24],
    len: usize,
    overflow: Vec<&'a str>,
}

#[allow(dead_code)]
impl<'a> R2rKeySeen<'a> {
    #[inline]
    fn new() -> Self { Self { bloom: 0, keys: [""; 24], len: 0, overflow: Vec::new() } }
    #[inline]
    fn insert(&mut self, k: &std::borrow::Cow<'a, str>) -> bool {
        let std::borrow::Cow::Borrowed(s) = *k else { return false; };
        let h = r2r_json_hash64(s.as_bytes());
        let mask = (1u64 << (h & 63)) | (1u64 << ((h >> 32) & 63));
        if (self.bloom & mask) == mask {
            if self.keys[..self.len].iter().any(|&p| p == s)
                || self.overflow.iter().any(|&p| p == s)
            {
                return false;
            }
        }
        if self.len < 24 { self.keys[self.len] = s; self.len += 1; } else { self.overflow.push(s); }
        self.bloom |= mask;
        true
    }
}

#[allow(dead_code)]
struct R2rJsonFastScanner<'a> { src: &'a str, bytes: &'a [u8], pos: usize }

#[allow(dead_code)]
#[inline]
fn r2r_json_path_seg(path: &str, depth: usize) -> Option<(&str, bool)> {
    if path.is_empty() { return None; }
    let mut cur = path;
    for _ in 0..depth {
        let idx = r2r_find_byte(cur.as_bytes(), b'.')?;
        cur = &cur[idx + 1..];
    }
    match r2r_find_byte(cur.as_bytes(), b'.') {
        Some(idx) => Some((&cur[..idx], false)),
        None => Some((cur, true)),
    }
}

#[allow(dead_code)]
impl<'a> R2rJsonFastScanner<'a> {
    fn new(src: &'a str) -> Self { Self { src, bytes: src.as_bytes(), pos: 0 } }
    #[inline]
    fn peek(&self) -> Option<u8> { self.bytes.get(self.pos).copied() }
    #[inline]
    fn skip_ws(&mut self) {
        let len = self.bytes.len();
        if self.pos < len && !matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') { return; }
        while self.pos < len && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') { self.pos += 1; }
    }

    #[inline]
    fn find_str_special(&self, start: usize) -> Result<usize, ()> {
        let rest = &self.bytes[start..];
        let limit = rest.len().min(16);
        for (i, &b) in rest[..limit].iter().enumerate() {
            if b < 0x20 { return Err(()); }
            if b == b'"' || b == b'\\' { return Ok(start + i); }
        }
        let rel = r2r_find_byte2(&rest[limit..], b'"', b'\\').ok_or(())?;
        let end = limit + rel;
        if r2r_has_ctrl_byte(&rest[limit..end]) { return Err(()); }
        Ok(start + end)
    }

    fn scan_str_into(&mut self, mut out: Option<&mut Vec<u8>>, unescape: bool) -> Result<(), ()> {
        if self.peek() != Some(b'"') { return Err(()); }
        let quote_start = self.pos;
        self.pos += 1;
        let start = self.pos;
        let hit = self.find_str_special(start)?;
        self.pos = hit + 1;
        if self.bytes[hit] == b'"' {
            if let Some(buf) = out.as_deref_mut() {
                buf.extend_from_slice(if unescape { &self.bytes[start..hit] } else { &self.bytes[quote_start..=hit] });
            }
            return Ok(());
        }
        if let Some(buf) = out.as_deref_mut() {
            buf.extend_from_slice(if unescape { &self.bytes[start..hit] } else { &self.bytes[quote_start..hit] });
        }
        loop {
            let esc = self.peek().ok_or(())?;
            self.pos += 1;
            match esc {
                b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't' => {
                    if let Some(buf) = out.as_deref_mut() {
                        if unescape {
                            buf.push(match esc {
                                b'"' => b'"', b'\\' => b'\\', b'b' => 0x08,
                                b'f' => 0x0C, b'n' => b'\n', b'r' => b'\r', _ => b'\t',
                            });
                        } else {
                            buf.push(b'\\');
                            buf.push(esc);
                        }
                    }
                }
                b'/' => if let Some(buf) = out.as_deref_mut() { buf.push(b'/'); },
                b'u' => {
                    let ch = r2r_json_decode_u_escape(self.bytes, &mut self.pos)?;
                    if let Some(buf) = out.as_deref_mut() {
                        if unescape {
                            let mut tmp = [0u8; 4];
                            buf.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                        } else {
                            r2r_json_push_escaped_char_bytes(ch, buf);
                        }
                    }
                }
                _ => return Err(()),
            }
            let seg = self.pos;
            let hit2 = self.find_str_special(seg)?;
            if hit2 > seg {
                if let Some(buf) = out.as_deref_mut() { buf.extend_from_slice(&self.bytes[seg..hit2]); }
            }
            self.pos = hit2 + 1;
            if self.bytes[hit2] == b'"' {
                if let Some(buf) = out.as_deref_mut() { if !unescape { buf.push(b'"'); } }
                return Ok(());
            }
        }
    }

    fn scan_key(&mut self) -> Result<std::borrow::Cow<'a, str>, ()> {
        if self.peek() != Some(b'"') { return Err(()); }
        let quote_pos = self.pos;
        self.pos += 1;
        let start = self.pos;
        let hit = self.find_str_special(start)?;
        if self.bytes[hit] == b'"' {
            self.pos = hit + 1;
            return Ok(std::borrow::Cow::Borrowed(&self.src[start..hit]));
        }
        self.pos = quote_pos;
        let mut owned = Vec::new();
        self.scan_str_into(Some(&mut owned), true)?;
        String::from_utf8(owned).map(std::borrow::Cow::Owned).map_err(|_| ())
    }

    fn scan_num_into(&mut self, out: Option<&mut Vec<u8>>) -> Result<(), ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') { self.pos += 1; }
        match self.peek().ok_or(())? {
            b'0' => { self.pos += 1; if matches!(self.peek(), Some(b'0'..=b'9')) { return Err(()); } }
            b'1'..=b'9' => { self.pos += 1; while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; } }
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
        let tok = &self.src[start..self.pos];
        if !is_float {
            if tok == "-0" { if let Some(buf) = out { buf.push(b'0'); } return Ok(()); }
            if tok.len() <= 18 { if let Some(buf) = out { buf.extend_from_slice(tok.as_bytes()); } return Ok(()); }
            if let Ok(n) = tok.parse::<i64>() {
                if let Some(buf) = out { r2r_json_push_i64_bytes(n, buf); }
                return Ok(());
            }
        }
        let f = tok.parse::<f64>().map_err(|_| ())?;
        if !f.is_finite() { return Err(()); }
        if let Some(buf) = out { r2r_json_push_f64_bytes(f, buf); }
        Ok(())
    }

    fn skip_str(&mut self) -> Result<(), ()> {
        if self.peek() != Some(b'"') { return Err(()); }
        self.pos += 1;
        loop {
            let hit = self.find_str_special(self.pos)?;
            self.pos = hit + 1;
            if self.bytes[hit] == b'"' { return Ok(()); }
            let esc = self.peek().ok_or(())?;
            self.pos += 1;
            match esc {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                b'u' => { let _ = r2r_json_decode_u_escape(self.bytes, &mut self.pos)?; }
                _ => return Err(()),
            }
        }
    }
    fn skip_num(&mut self) -> Result<(), ()> {
        let rest = &self.bytes[self.pos..];
        if let Some(end) = r2r_find_byte3(rest, b',', b']', b'}') {
            if end > 0 && end <= 18 {
                let (digs, ok) = if rest[0] == b'-' { (&rest[1..end], end >= 2 && (rest[1] != b'0' || end == 2) && rest[1].is_ascii_digit()) } else { (&rest[..end], (rest[0] != b'0' || end == 1) && rest[0].is_ascii_digit()) };
                if ok && digs.iter().all(|b| b.is_ascii_digit()) { self.pos += end; return Ok(()); }
            }
        }
        self.scan_num_into(None)
    }
    fn skip_value(&mut self, depth: usize) -> Result<(), ()> {
        match self.peek().ok_or(())? {
            b'n' => if self.bytes[self.pos..].starts_with(b"null") { self.pos += 4; Ok(()) } else { Err(()) },
            b't' => if self.bytes[self.pos..].starts_with(b"true") { self.pos += 4; Ok(()) } else { Err(()) },
            b'f' => if self.bytes[self.pos..].starts_with(b"false") { self.pos += 5; Ok(()) } else { Err(()) },
            b'"' => self.skip_str(),
            b'-' | b'0'..=b'9' => self.skip_num(),
            b'[' => {
                if depth >= R2R_JSON_MAX_DEPTH { return Err(()); }
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') { self.pos += 1; return Ok(()); }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => { self.pos += 1; self.skip_ws(); }
                        Some(b']') => { self.pos += 1; return Ok(()); }
                        _ => return Err(()),
                    }
                }
            }
            b'{' => {
                if depth >= R2R_JSON_MAX_DEPTH { return Err(()); }
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') { self.pos += 1; return Ok(()); }
                loop {
                    self.skip_str()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') { return Err(()); }
                    self.pos += 1;
                    self.skip_ws();
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => { self.pos += 1; self.skip_ws(); }
                        Some(b'}') => { self.pos += 1; return Ok(()); }
                        _ => return Err(()),
                    }
                }
            }
            _ => Err(()),
        }
    }

    fn scan_value_into(&mut self, depth: usize, out: &mut Vec<u8>, bloom_hit: &mut bool) -> Result<(), ()> {
        match self.peek().ok_or(())? {
            b'n' => if self.bytes[self.pos..].starts_with(b"null") { self.pos += 4; out.extend_from_slice(b"null"); Ok(()) } else { Err(()) },
            b't' => if self.bytes[self.pos..].starts_with(b"true") { self.pos += 4; out.extend_from_slice(b"true"); Ok(()) } else { Err(()) },
            b'f' => if self.bytes[self.pos..].starts_with(b"false") { self.pos += 5; out.extend_from_slice(b"false"); Ok(()) } else { Err(()) },
            b'"' => self.scan_str_into(Some(out), false),
            b'-' | b'0'..=b'9' => self.scan_num_into(Some(out)),
            b'[' => {
                if depth >= R2R_JSON_MAX_DEPTH { return Err(()); }
                self.pos += 1;
                self.skip_ws();
                out.push(b'[');
                if self.peek() == Some(b']') { self.pos += 1; out.push(b']'); return Ok(()); }
                let mut first = true;
                loop {
                    if !first { out.push(b','); }
                    first = false;
                    self.scan_value_into(depth + 1, out, bloom_hit)?;
                    if *bloom_hit { return Ok(()); }
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => { self.pos += 1; self.skip_ws(); }
                        Some(b']') => { self.pos += 1; out.push(b']'); return Ok(()); }
                        _ => return Err(()),
                    }
                }
            }
            b'{' => {
                if depth >= R2R_JSON_MAX_DEPTH { return Err(()); }
                self.pos += 1;
                self.skip_ws();
                out.push(b'{');
                if self.peek() == Some(b'}') { self.pos += 1; out.push(b'}'); return Ok(()); }
                let mut seen = R2rKeySeen::new();
                let mut first = true;
                loop {
                    if !first { out.push(b','); }
                    first = false;
                    let key_start = self.pos;
                    let k = self.scan_key()?;
                    if !seen.insert(&k) { *bloom_hit = true; return Ok(()); }
                    if matches!(k, std::borrow::Cow::Borrowed(_)) {
                        out.extend_from_slice(&self.bytes[key_start..self.pos]);
                    } else {
                        r2r_json_write_escaped_bytes(k.as_ref(), out);
                    }
                    self.skip_ws();
                    if self.peek() != Some(b':') { return Err(()); }
                    self.pos += 1;
                    out.push(b':');
                    self.skip_ws();
                    self.scan_value_into(depth + 1, out, bloom_hit)?;
                    if *bloom_hit { return Ok(()); }
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => { self.pos += 1; self.skip_ws(); }
                        Some(b'}') => { self.pos += 1; out.push(b'}'); return Ok(()); }
                        _ => return Err(()),
                    }
                }
            }
            _ => Err(()),
        }
    }

    fn scan_extract_path_into(
        &mut self,
        depth: usize,
        keys: &[String],
        raw_str: bool,
        compact: bool,
        sort_keys: bool,
        out: &mut Vec<u8>,
        out_base: usize,
        found: &mut bool,
        fallback: &mut bool,
    ) -> Result<(), ()> {
        if depth == keys.len() {
            let b = self.peek().ok_or(())?;
            if b == b'"' {
                self.scan_str_into(Some(out), raw_str)?;
            } else if (b == b'{' || b == b'[') && (!compact || sort_keys) {
                let start = self.pos;
                self.skip_value(depth)?;
                let leaf_j = R2rJson::parse(&self.src[start..self.pos]);
                if !leaf_j.is_valid() { return Err(()); }
                let fmt = if compact { leaf_j.to_json_sorted() } else { leaf_j.to_pretty_json(sort_keys) };
                out.extend_from_slice(fmt.as_bytes());
            } else {
                self.scan_value_into(depth, out, fallback)?;
                if *fallback { return Ok(()); }
            }
            *found = true;
            return Ok(());
        }
        if self.peek() != Some(b'{') { return self.skip_value(depth); }
        if depth >= R2R_JSON_MAX_DEPTH { return Err(()); }
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b'}') { self.pos += 1; return Ok(()); }
        let target = keys[depth].as_str();
        loop {
            let k = self.scan_key()?;
            self.skip_ws();
            if self.peek() != Some(b':') { return Err(()); }
            self.pos += 1;
            self.skip_ws();
            if k.as_ref() == target {
                out.truncate(out_base);
                *found = false;
                self.scan_extract_path_into(depth + 1, keys, raw_str, compact, sort_keys, out, out_base, found, fallback)?;
                if *fallback { return Ok(()); }
            } else {
                self.skip_value(depth + 1)?;
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => { self.pos += 1; self.skip_ws(); }
                Some(b'}') => { self.pos += 1; return Ok(()); }
                _ => return Err(()),
            }
        }
    }

    fn scan_extract_paths(
        &mut self,
        depth: usize,
        paths: &[String],
        active: u64,
        slots: &mut [Option<String>],
        fallback: &mut bool,
    ) -> Result<(), ()> {
        if active == 0 || self.peek() != Some(b'{') { return self.skip_value(depth); }
        if depth >= R2R_JSON_MAX_DEPTH { return Err(()); }
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b'}') { self.pos += 1; return Ok(()); }
        let mut seen = R2rKeySeen::new();
        loop {
            let k = self.scan_key()?;
            if !seen.insert(&k) { *fallback = true; return Ok(()); }
            self.skip_ws();
            if self.peek() != Some(b':') { return Err(()); }
            self.pos += 1;
            self.skip_ws();
            let (mut child_mask, mut leaf_mask) = (0u64, 0u64);
            let mut rem = active;
            while rem != 0 {
                let idx = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                if let Some((seg, is_last)) = r2r_json_path_seg(&paths[idx], depth) {
                    if seg == k.as_ref() {
                        if is_last { leaf_mask |= 1u64 << idx; } else { child_mask |= 1u64 << idx; }
                    }
                }
            }
            if leaf_mask != 0 && child_mask != 0 {
                *fallback = true;
                return Ok(());
            } else if leaf_mask != 0 {
                let mut buf = Vec::new();
                self.scan_value_into(depth + 1, &mut buf, fallback)?;
                if *fallback { return Ok(()); }
                let mut s_val = String::from_utf8(buf).map_err(|_| ())?;
                let mut m = leaf_mask;
                while m != 0 {
                    let idx = m.trailing_zeros() as usize;
                    m &= m - 1;
                    slots[idx] = Some(if m == 0 { std::mem::take(&mut s_val) } else { s_val.clone() });
                }
            } else if child_mask != 0 {
                self.scan_extract_paths(depth + 1, paths, child_mask, slots, fallback)?;
                if *fallback { return Ok(()); }
            } else {
                self.skip_value(depth + 1)?;
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => { self.pos += 1; self.skip_ws(); }
                Some(b'}') => { self.pos += 1; return Ok(()); }
                _ => return Err(()),
            }
        }
    }
}

#[allow(dead_code)]
fn r2r_json_compact_into(raw: &str, out: &mut Vec<u8>) -> Result<(), String> {
    let start_len = out.len();
    let mut s = R2rJsonFastScanner::new(raw);
    let mut bloom_hit = false;
    s.skip_ws();
    s.scan_value_into(0, out, &mut bloom_hit).map_err(|()| "invalid JSON".to_string())?;
    if bloom_hit {
        out.truncate(start_len);
        let j = R2rJson::parse(raw);
        if !j.is_valid() { return Err("invalid JSON".to_string()); }
        out.extend_from_slice(j.to_json_literal().as_bytes());
        return Ok(());
    }
    s.skip_ws();
    if s.pos != s.bytes.len() { out.truncate(start_len); return Err("invalid JSON".to_string()); }
    Ok(())
}

#[allow(dead_code)]
fn r2r_json_compact(raw: &str) -> Result<String, String> {
    let mut out = Vec::with_capacity(raw.len());
    r2r_json_compact_into(raw, &mut out)?;
    String::from_utf8(out).map_err(|_| "invalid JSON".to_string())
}

#[allow(dead_code)]
fn r2r_json_compact_writeln(raw: &str) -> Result<(), String> {
    R2R_JSON_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        r2r_json_compact_into(raw, &mut buf)?;
        buf.push(b'\n');
        r2r_io_with_out(|w| w.write_all(&buf));
        Ok(())
    })
}

#[allow(dead_code)]
fn r2r_json_extract_path_into(raw: &str, keys: &[String], raw_str: bool, compact: bool, sort_keys: bool, out: &mut Vec<u8>) -> Result<(), String> {
    let start_len = out.len();
    let mut s = R2rJsonFastScanner::new(raw);
    let mut found = false;
    let mut fallback = false;
    s.skip_ws();
    s.scan_extract_path_into(0, keys, raw_str, compact, sort_keys, out, start_len, &mut found, &mut fallback)
        .map_err(|()| "invalid JSON".to_string())?;
    if fallback {
        out.truncate(start_len);
        let j = R2rJson::parse(raw);
        if !j.is_valid() { return Err("invalid JSON".to_string()); }
        let leaf = j.dig(keys);
        if raw_str && leaf.is_string() {
            out.extend_from_slice(leaf.as_str_val().as_bytes());
        } else if compact && !sort_keys {
            out.extend_from_slice(leaf.to_json_literal().as_bytes());
        } else if compact {
            out.extend_from_slice(leaf.to_json_sorted().as_bytes());
        } else {
            out.extend_from_slice(leaf.to_pretty_json(sort_keys).as_bytes());
        }
        return Ok(());
    }
    s.skip_ws();
    if s.pos != s.bytes.len() { out.truncate(start_len); return Err("invalid JSON".to_string()); }
    if !found { out.extend_from_slice(b"null"); }
    Ok(())
}

#[allow(dead_code)]
fn r2r_json_extract_path_fmt(raw: &str, keys: &[String], raw_str: bool, compact: bool, sort_keys: bool) -> Result<String, String> {
    let mut out = Vec::new();
    r2r_json_extract_path_into(raw, keys, raw_str, compact, sort_keys, &mut out)?;
    String::from_utf8(out).map_err(|_| "invalid JSON".to_string())
}

#[allow(dead_code)]
fn r2r_json_extract_path(raw: &str, keys: &[String], raw_str: bool) -> Result<String, String> {
    r2r_json_extract_path_fmt(raw, keys, raw_str, true, false)
}

#[allow(dead_code)]
fn r2r_json_extract_path_writeln(raw: &str, keys: &[String], raw_str: bool, compact: bool, sort_keys: bool) -> Result<(), String> {
    R2R_JSON_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        r2r_json_extract_path_into(raw, keys, raw_str, compact, sort_keys, &mut buf)?;
        buf.push(b'\n');
        r2r_io_with_out(|w| w.write_all(&buf));
        Ok(())
    })
}

#[allow(dead_code)]
fn r2r_json_extract_paths(raw: &str, paths: &[String]) -> Result<Vec<String>, String> {
    let needs_dom = paths.len() > 64 || paths.iter().any(|p| p.is_empty());
    if !needs_dom {
        let mut s = R2rJsonFastScanner::new(raw);
        let mut slots: Vec<Option<String>> = vec![None; paths.len()];
        let mut fallback = false;
        let active: u64 = if paths.len() == 64 { u64::MAX } else { (1u64 << paths.len()) - 1 };
        s.skip_ws();
        s.scan_extract_paths(0, paths, active, &mut slots, &mut fallback)
            .map_err(|()| "invalid JSON".to_string())?;
        if !fallback {
            s.skip_ws();
            if s.pos != s.bytes.len() { return Err("invalid JSON".to_string()); }
            return Ok(slots.into_iter().map(|v| v.unwrap_or_else(|| "null".to_string())).collect());
        }
    }
    let j = R2rJson::parse(raw);
    if !j.is_valid() { return Err("invalid JSON".to_string()); }
    let mut res = Vec::with_capacity(paths.len());
    for p in paths {
        if p.is_empty() {
            res.push(j.to_json_literal());
        } else {
            let segs: Vec<String> = p.split('.').map(|x| x.to_string()).collect();
            res.push(j.dig(&segs).to_json_literal());
        }
    }
    Ok(res)
}
"#;
