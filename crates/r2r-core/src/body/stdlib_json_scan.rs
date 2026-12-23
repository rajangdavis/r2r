//! Zero-alloc SIMD/SWAR `JSON.scan_paths!` and `JSON.extract_length!` runtime & lowering.
//! Emitted under tag "json_scan"; requires "json_read", "json_fast", and "io_buffered".

use crate::body::calls::split_call_args;
use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{rust_local_ident, ScalarType, Type};
use r2r_zero::EffectMask;
use std::collections::BTreeMap;

const JSON_SLOTS_METHODS: &[&str] = &[
    "len", "null?", "bool?", "bool_val", "int?", "i64_val", "num?", "f64_val",
    "str?", "str_eq?", "str_cmp", "raw", "write_object!", "format_object",
];

pub(super) const JSON_SCAN_RUNTIME: &str = r#"
#[allow(dead_code)]
impl<'a> R2rJsonFastScanner<'a> {
    fn scan_str_char_len(&mut self) -> Result<i64, ()> {
        if self.peek() != Some(b'"') { return Err(()); }
        self.pos += 1;
        let mut count: i64 = 0;
        loop {
            let seg = self.pos;
            let hit = self.find_str_special(seg)?;
            count += self.src[seg..hit].chars().count() as i64;
            self.pos = hit + 1;
            if self.bytes[hit] == b'"' { return Ok(count); }
            let esc = self.peek().ok_or(())?;
            self.pos += 1;
            match esc {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => { count += 1; }
                b'u' => { let _ = r2r_json_decode_u_escape(self.bytes, &mut self.pos)?; count += 1; }
                _ => return Err(()),
            }
        }
    }

    fn scan_extract_length(
        &mut self,
        depth: usize,
        keys: &[String],
        found: &mut Option<Result<i64, &'static str>>,
        fallback: &mut bool,
    ) -> Result<(), ()> {
        if depth == keys.len() {
            match self.peek().ok_or(())? {
                b'n' => if self.bytes[self.pos..].starts_with(b"null") { self.pos += 4; *found = Some(Ok(0)); Ok(()) } else { Err(()) },
                b't' => if self.bytes[self.pos..].starts_with(b"true") { self.pos += 4; *found = Some(Err("cannot get length of boolean")); Ok(()) } else { Err(()) },
                b'f' => if self.bytes[self.pos..].starts_with(b"false") { self.pos += 5; *found = Some(Err("cannot get length of boolean")); Ok(()) } else { Err(()) },
                b'"' => { let n = self.scan_str_char_len()?; *found = Some(Ok(n)); Ok(()) }
                b'-' | b'0'..=b'9' => { self.scan_num_into(None)?; *found = Some(Err("cannot get length of number")); Ok(()) }
                b'[' => {
                    if depth >= R2R_JSON_MAX_DEPTH { return Err(()); }
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') { self.pos += 1; *found = Some(Ok(0)); return Ok(()); }
                    let mut count: i64 = 0;
                    loop {
                        self.skip_value(depth + 1)?;
                        count += 1;
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => { self.pos += 1; self.skip_ws(); }
                            Some(b']') => { self.pos += 1; *found = Some(Ok(count)); return Ok(()); }
                            _ => return Err(()),
                        }
                    }
                }
                b'{' => {
                    if depth >= R2R_JSON_MAX_DEPTH { return Err(()); }
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') { self.pos += 1; *found = Some(Ok(0)); return Ok(()); }
                    let mut seen = R2rKeySeen::new();
                    let mut count: i64 = 0;
                    loop {
                        let k = self.scan_key()?;
                        if !seen.insert(&k) { *fallback = true; return Ok(()); }
                        count += 1;
                        self.skip_ws();
                        if self.peek() != Some(b':') { return Err(()); }
                        self.pos += 1;
                        self.skip_ws();
                        self.skip_value(depth + 1)?;
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => { self.pos += 1; self.skip_ws(); }
                            Some(b'}') => { self.pos += 1; *found = Some(Ok(count)); return Ok(()); }
                            _ => return Err(()),
                        }
                    }
                }
                _ => Err(()),
            }
        } else {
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
                    *found = None;
                    self.scan_extract_length(depth + 1, keys, found, fallback)?;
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

    fn scan_slots_obj(
        &mut self,
        depth: usize,
        tails: &[&str; 16],
        active: u16,
        slots: &mut [Option<(usize, usize)>; 16],
    ) -> Result<(), ()> {
        if active == 0 || self.peek() != Some(b'{') { return self.skip_value(depth); }
        if depth >= R2R_JSON_MAX_DEPTH { return Err(()); }
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b'}') { self.pos += 1; return Ok(()); }
        let mut segs: [(&str, Option<&str>); 16] = [("", None); 16];
        let mut sm = active;
        while sm != 0 {
            let idx = sm.trailing_zeros() as usize;
            sm &= sm - 1;
            let p = tails[idx];
            segs[idx] = match r2r_find_byte(p.as_bytes(), b'.') {
                Some(dot) => (&p[..dot], Some(&p[dot + 1..])),
                None => (p, None),
            };
        }
        loop {
            let k = self.scan_key()?;
            self.skip_ws();
            if self.peek() != Some(b':') { return Err(()); }
            self.pos += 1;
            self.skip_ws();
            let (mut child_mask, mut leaf_mask) = (0u16, 0u16);
            let k_str = k.as_ref();
            let mut rem = active;
            while rem != 0 {
                let idx = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                let (seg, next) = segs[idx];
                if seg == k_str {
                    if next.is_none() { leaf_mask |= 1u16 << idx; } else { child_mask |= 1u16 << idx; }
                }
            }
            let mut clr = leaf_mask | child_mask;
            while clr != 0 {
                let idx = clr.trailing_zeros() as usize;
                clr &= clr - 1;
                slots[idx] = None;
            }
            if child_mask != 0 {
                let mut next_tails = [""; 16];
                let mut cm = child_mask;
                while cm != 0 {
                    let idx = cm.trailing_zeros() as usize;
                    cm &= cm - 1;
                    if let Some(rest) = segs[idx].1 { next_tails[idx] = rest; }
                }
                let start = self.pos;
                self.scan_slots_obj(depth + 1, &next_tails, child_mask, slots)?;
                if leaf_mask != 0 {
                    let end = self.pos;
                    let mut m = leaf_mask;
                    while m != 0 {
                        let idx = m.trailing_zeros() as usize;
                        m &= m - 1;
                        slots[idx] = Some((start, end));
                    }
                }
            } else if leaf_mask != 0 {
                let start = self.pos;
                self.skip_value(depth + 1)?;
                let end = self.pos;
                let mut m = leaf_mask;
                while m != 0 {
                    let idx = m.trailing_zeros() as usize;
                    m &= m - 1;
                    slots[idx] = Some((start, end));
                }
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
fn r2r_json_extract_length(raw: &str, keys: &[String]) -> Result<i64, String> {
    let mut s = R2rJsonFastScanner::new(raw);
    let mut found: Option<Result<i64, &'static str>> = None;
    let mut fallback = false;
    s.skip_ws();
    s.scan_extract_length(0, keys, &mut found, &mut fallback).map_err(|()| "invalid JSON".to_string())?;
    if fallback {
        let j = R2rJson::parse(raw);
        if !j.is_valid() { return Err("invalid JSON".to_string()); }
        let leaf = j.dig(keys);
        if leaf.is_bool() { return Err("cannot get length of boolean".to_string()); }
        if leaf.is_int() || leaf.is_float() { return Err("cannot get length of number".to_string()); }
        return Ok(leaf.len());
    }
    s.skip_ws();
    if s.pos != s.bytes.len() { return Err("invalid JSON".to_string()); }
    match found {
        None => Ok(0),
        Some(Ok(n)) => Ok(n),
        Some(Err(msg)) => Err(msg.to_string()),
    }
}

#[allow(dead_code)]
struct R2rJsonSlots<'a> {
    src: &'a str,
    len: usize,
    inline: [Option<(usize, usize)>; 16],
    dom: Option<Vec<String>>,
}

#[allow(dead_code)]
impl<'a> R2rJsonSlots<'a> {
    #[inline]
    fn slot_slice(&self, idx: i64) -> Option<&str> {
        let u = usize::try_from(idx).ok()?;
        if u >= self.len { return None; }
        if let Some(ref v) = self.dom { return v.get(u).map(String::as_str); }
        self.inline[u].map(|(s, e)| &self.src[s..e])
    }
    #[inline]
    fn len(&self) -> i64 { self.len as i64 }
    #[inline]
    fn is_null(&self, idx: i64) -> bool { self.slot_slice(idx).map_or(true, |s| s == "null") }
    #[inline]
    fn is_bool(&self, idx: i64) -> bool { self.slot_slice(idx).is_some_and(|s| s == "true" || s == "false") }
    #[inline]
    fn bool_val(&self, idx: i64) -> bool { self.slot_slice(idx) == Some("true") }
    #[inline]
    fn is_int(&self, idx: i64) -> bool {
        self.slot_slice(idx).is_some_and(|s| {
            let b = s.as_bytes();
            matches!(b.first(), Some(b'-' | b'0'..=b'9'))
                && !b.iter().any(|&c| matches!(c, b'.' | b'e' | b'E'))
                && s.parse::<i64>().is_ok()
        })
    }
    #[inline]
    fn i64_val(&self, idx: i64) -> i64 {
        self.slot_slice(idx).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0)
    }
    #[inline]
    fn is_num(&self, idx: i64) -> bool {
        self.slot_slice(idx).is_some_and(|s| matches!(s.as_bytes().first(), Some(b'-' | b'0'..=b'9')))
    }
    #[inline]
    fn f64_val(&self, idx: i64) -> f64 {
        self.slot_slice(idx).and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0)
    }
    #[inline]
    fn is_str(&self, idx: i64) -> bool {
        self.slot_slice(idx).is_some_and(|s| s.as_bytes().first() == Some(&b'"'))
    }
    fn str_eq(&self, idx: i64, target: &str) -> bool {
        let Some(raw) = self.slot_slice(idx) else { return false; };
        let bytes = raw.as_bytes();
        if bytes.len() < 2 || bytes[0] != b'"' { return false; }
        let inner = &raw[1..raw.len() - 1];
        if r2r_find_byte(inner.as_bytes(), b'\\').is_none() { return inner == target; }
        R2R_JSON_SCRATCH.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            let mut sc = R2rJsonFastScanner::new(raw);
            sc.scan_str_into(Some(&mut buf), true).is_ok() && buf.as_slice() == target.as_bytes()
        })
    }
    #[inline]
    fn ord_i64(o: std::cmp::Ordering) -> i64 {
        match o { std::cmp::Ordering::Less => -1, std::cmp::Ordering::Equal => 0, std::cmp::Ordering::Greater => 1 }
    }
    fn str_cmp(&self, idx: i64, target: &str) -> i64 {
        let Some(raw) = self.slot_slice(idx).filter(|r| r.len() >= 2 && r.as_bytes()[0] == b'"') else {
            return Self::ord_i64("".cmp(target));
        };
        let inner = &raw[1..raw.len() - 1];
        if r2r_find_byte(inner.as_bytes(), b'\\').is_none() { return Self::ord_i64(inner.cmp(target)); }
        R2R_JSON_SCRATCH.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            let _ = R2rJsonFastScanner::new(raw).scan_str_into(Some(&mut buf), true);
            Self::ord_i64(std::str::from_utf8(&buf).unwrap_or("").cmp(target))
        })
    }
    fn write_slot_compact(&self, idx: usize, out: &mut Vec<u8>) {
        if idx >= self.len { out.extend_from_slice(b"null"); return; }
        if let Some(ref v) = self.dom { out.extend_from_slice(v[idx].as_bytes()); return; }
        let Some((s, e)) = self.inline[idx] else { out.extend_from_slice(b"null"); return; };
        let slice = &self.src[s..e];
        let bytes = slice.as_bytes();
        match bytes.first().copied() {
            Some(b'n' | b't' | b'f') => out.extend_from_slice(bytes),
            Some(b'"') if bytes.len() >= 2 && r2r_find_byte(&bytes[1..bytes.len() - 1], b'\\').is_none() => out.extend_from_slice(bytes),
            Some(b'-' | b'0'..=b'9') if slice != "-0" && bytes.len() <= 18 && !bytes.iter().any(|&c| matches!(c, b'.' | b'e' | b'E')) => out.extend_from_slice(bytes),
            _ => { let _ = r2r_json_compact_into(slice, out); }
        }
    }
    fn raw(&self, idx: i64) -> String {
        let Ok(u) = usize::try_from(idx) else { return "null".to_string(); };
        let mut out = Vec::new();
        self.write_slot_compact(u, &mut out);
        String::from_utf8(out).unwrap_or_else(|_| "null".to_string())
    }
    fn write_object_into(&self, keys: &[String], off: usize, out: &mut Vec<u8>) {
        out.push(b'{');
        for (j, k) in keys.iter().enumerate() {
            if j > 0 { out.push(b','); }
            r2r_json_write_escaped_bytes(k, out);
            out.push(b':');
            self.write_slot_compact(off + j, out);
        }
        out.push(b'}');
    }
    fn write_object(&self, keys: &[String], offset: i64) {
        let off = usize::try_from(offset).unwrap_or(0);
        R2R_JSON_SCRATCH.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            self.write_object_into(keys, off, &mut buf);
            buf.push(b'\n');
            r2r_io_with_out(|w| w.write_all(&buf));
        });
    }
    fn format_object(&self, keys: &[String], offset: i64, compact: bool, sort_keys: bool) -> String {
        let off = usize::try_from(offset).unwrap_or(0);
        let mut buf = Vec::with_capacity(keys.len() * 24 + 8);
        self.write_object_into(keys, off, &mut buf);
        let raw_obj = String::from_utf8(buf).unwrap_or_else(|_| "{}".to_string());
        if compact && !sort_keys {
            return raw_obj;
        }
        let j = R2rJson::parse(&raw_obj);
        if compact { j.to_json_sorted() } else { j.to_pretty_json(sort_keys) }
    }
}

#[allow(dead_code)]
fn r2r_json_scan_paths<'a>(raw: &'a str, paths: &[String]) -> Result<R2rJsonSlots<'a>, String> {
    if paths.len() <= 16 && !paths.iter().any(|p| p.is_empty()) {
        let mut s = R2rJsonFastScanner::new(raw);
        let mut slots: [Option<(usize, usize)>; 16] = [None; 16];
        let mut tails: [&str; 16] = [""; 16];
        for (i, p) in paths.iter().enumerate() { tails[i] = p.as_str(); }
        let active: u16 = if paths.len() == 16 { u16::MAX } else { (1u16 << paths.len()) - 1 };
        s.skip_ws();
        s.scan_slots_obj(0, &tails, active, &mut slots).map_err(|()| "invalid JSON".to_string())?;
        s.skip_ws();
        if s.pos != s.bytes.len() { return Err("invalid JSON".to_string()); }
        return Ok(R2rJsonSlots { src: raw, len: paths.len(), inline: slots, dom: None });
    }
    let vals = r2r_json_extract_paths(raw, paths)?;
    Ok(R2rJsonSlots { src: raw, len: paths.len(), inline: [None; 16], dom: Some(vals) })
}
"#;

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn lower_json_scan_paths(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() { return Err(self.bad(&loc, "`JSON.scan_paths!` does not accept keyword arguments")); }
        if pos.len() != 2 { return Err(self.bad(&loc, format!("`JSON.scan_paths!` expects 2 argument(s), got {}", pos.len()))); }
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else { return Err(self.bad(&loc, "`JSON.scan_paths!` requires a block, e.g. `|slots|`")); };
        let param = self.extract_single_block_param(&blk, "JSON.scan_paths!")?;
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else { return Err(self.bad(&blk.location(), "empty `JSON.scan_paths!` block")); };
        let raw_expr = self.lower_expr(&pos[0], env, Some(&Type::string()))?;
        if raw_expr.ty != Type::string() && !matches!(raw_expr.ty, Type::Enum { scalar: ScalarType::String, .. }) {
            return Err(self.bad(&pos[0].location(), format!("`JSON.scan_paths!` expects a string argument, got `{}`", raw_expr.ty.rust_type())));
        }
        let raw_bind = if pos[0].as_local_variable_read_node().is_some() || raw_expr.str_lit.is_some() {
            format!("let __r2r_scan_raw: &str = {};", raw_expr.as_str_ref())
        } else {
            format!("let __r2r_scan_owner = {}; let __r2r_scan_raw: &str = &*__r2r_scan_owner;", raw_expr.wrap())
        };
        let paths_code = self.lower_str_list_arg(&pos[1], env, "JSON.scan_paths!")?;
        let mut inner_env = env.clone();
        if param != "_" {
            inner_env.insert(param.clone(), Type::Opaque("R2rJsonSlots".to_string()));
        }
        self.mark_effect(EffectMask::FALLIBLE);
        self.fallible = true;
        self.escape_count += 1;
        self.require_runtime("json_read");
        self.require_runtime("json_fast");
        self.require_runtime("json_scan");
        let body_code = self.lower_void_block_stmts(&stmts, &mut inner_env)?;
        let slot_bind = if param == "_" {
            "let _ = r2r_json_scan_paths(__r2r_scan_raw, ".to_string()
        } else {
            format!("let {} = r2r_json_scan_paths(__r2r_scan_raw, ", rust_local_ident(&param))
        };
        let code = format!("{{ {raw_bind} {slot_bind}{paths_code})?; {body_code} }}");
        Ok(LoweredExpr::new(code, Type::Unit, true))
    }

    pub(super) fn lower_json_slots_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        let r = recv.wrap();
        match name {
            "len" => { self.require_arity(&loc, name, args, 0)?; Ok(LoweredExpr::new(format!("{r}.len()"), Type::i64(), true)) }
            "null?" => { self.require_arity(&loc, name, args, 1)?; let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJsonSlots#null?")?; Ok(LoweredExpr::new(format!("{r}.is_null({i})"), Type::bool(), true)) }
            "bool?" => { self.require_arity(&loc, name, args, 1)?; let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJsonSlots#bool?")?; Ok(LoweredExpr::new(format!("{r}.is_bool({i})"), Type::bool(), true)) }
            "bool_val" => { self.require_arity(&loc, name, args, 1)?; let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJsonSlots#bool_val")?; Ok(LoweredExpr::new(format!("{r}.bool_val({i})"), Type::bool(), true)) }
            "int?" => { self.require_arity(&loc, name, args, 1)?; let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJsonSlots#int?")?; Ok(LoweredExpr::new(format!("{r}.is_int({i})"), Type::bool(), true)) }
            "i64_val" => { self.require_arity(&loc, name, args, 1)?; let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJsonSlots#i64_val")?; Ok(LoweredExpr::new(format!("{r}.i64_val({i})"), Type::i64(), true)) }
            "num?" => { self.require_arity(&loc, name, args, 1)?; let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJsonSlots#num?")?; Ok(LoweredExpr::new(format!("{r}.is_num({i})"), Type::bool(), true)) }
            "f64_val" => { self.require_arity(&loc, name, args, 1)?; let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJsonSlots#f64_val")?; Ok(LoweredExpr::new(format!("{r}.f64_val({i})"), Type::f64(), true)) }
            "str?" => { self.require_arity(&loc, name, args, 1)?; let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJsonSlots#str?")?; Ok(LoweredExpr::new(format!("{r}.is_str({i})"), Type::bool(), true)) }
            "str_eq?" => { self.require_arity(&loc, name, args, 2)?; let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJsonSlots#str_eq?")?; let s = self.lower_str_arg(&args[1], env, "R2rJsonSlots#str_eq?")?; Ok(LoweredExpr::new(format!("{r}.str_eq({i}, {s})"), Type::bool(), true)) }
            "str_cmp" => { self.require_arity(&loc, name, args, 2)?; let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJsonSlots#str_cmp")?; let s = self.lower_str_arg(&args[1], env, "R2rJsonSlots#str_cmp")?; Ok(LoweredExpr::new(format!("{r}.str_cmp({i}, {s})"), Type::i64(), true)) }
            "raw" => { self.require_arity(&loc, name, args, 1)?; let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJsonSlots#raw")?; Ok(LoweredExpr::new(format!("{r}.raw({i})"), Type::string(), true)) }
            "write_object!" => {
                self.require_arity(&loc, name, args, 2)?;
                let keys = self.lower_str_list_arg(&args[0], env, "R2rJsonSlots#write_object!")?;
                let off = self.lower_int_as_i64_arg(&args[1], env, "R2rJsonSlots#write_object!")?;
                self.mark_effect(EffectMask::IO); self.require_runtime("io_buffered");
                Ok(LoweredExpr::new(format!("{r}.write_object({keys}, {off})"), Type::Unit, true))
            }
            "format_object" => {
                self.require_arity(&loc, name, args, 4)?;
                let keys = self.lower_str_list_arg(&args[0], env, "R2rJsonSlots#format_object")?;
                let off = self.lower_int_as_i64_arg(&args[1], env, "R2rJsonSlots#format_object")?;
                let cmp = self.lower_expr(&args[2], env, Some(&Type::bool()))?;
                if cmp.ty != Type::bool() {
                    return Err(self.bad(&args[2].location(), format!("`R2rJsonSlots#format_object` expects `bool` for 3rd argument, got `{}`", cmp.ty.rust_type())));
                }
                let sk = self.lower_expr(&args[3], env, Some(&Type::bool()))?;
                if sk.ty != Type::bool() {
                    return Err(self.bad(&args[3].location(), format!("`R2rJsonSlots#format_object` expects `bool` for 4th argument, got `{}`", sk.ty.rust_type())));
                }
                Ok(LoweredExpr::new(format!("{r}.format_object({keys}, {off}, {}, {})", cmp.wrap(), sk.wrap()), Type::string(), true))
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `R2rJsonSlots`"),
                name,
                JSON_SLOTS_METHODS.iter().copied(),
            )),
        }
    }
}
