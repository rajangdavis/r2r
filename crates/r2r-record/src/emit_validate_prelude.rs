//! Pure-Rust validation runtime prelude (`ValidationContext`, `ValidationErrors`,
//! format matcher) and standalone SQL-free model codegen.

use crate::ir::SqlIr;
use crate::model::{model_table, table_to_record_fields};
use crate::model_ext::rust_field_ident;
use std::fmt::Write as _;

/// Minimal pure-std JSON string escaper used by `ValidationErrors::to_json()`.
pub const RECORD_JSON_ESCAPE_HELPER: &str = r##"#[allow(dead_code)]
fn r2r_record_write_json_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for b in s.bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0..=0x1f => {
                let hex = b"0123456789abcdef";
                out.extend_from_slice(&[b'\\', b'u', b'0', b'0', hex[(b >> 4) as usize], hex[(b & 0xf) as usize]]);
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

#[allow(dead_code)]
fn r2r_record_write_changes_json(
    map: &std::collections::BTreeMap<&'static str, (String, String)>,
) -> String {
    let mut buf: Vec<u8> = Vec::with_capacity(64);
    buf.push(b'{');
    for (i, (col, (old_v, new_v))) in map.iter().enumerate() {
        if i > 0 { buf.push(b','); }
        r2r_record_write_json_str(&mut buf, col);
        buf.extend_from_slice(b":[");
        r2r_record_write_json_str(&mut buf, old_v);
        buf.push(b',');
        r2r_record_write_json_str(&mut buf, new_v);
        buf.push(b']');
    }
    buf.push(b'}');
    String::from_utf8(buf).unwrap_or_else(|_| "{}".to_string())
}
"##;

pub const FORMAT_MATCH_HELPER: &str = r#"fn db_match_class(ch: u8, pat: &[u8]) -> Option<(bool, usize)> {
    if pat.is_empty() {
        return None;
    }
    if pat[0] == b'\\' && pat.len() >= 2 {
        let ok = match pat[1] {
            b'd' => ch.is_ascii_digit(),
            b'w' => ch.is_ascii_alphanumeric() || ch == b'_',
            b's' => ch.is_ascii_whitespace(),
            lit => ch == lit,
        };
        return Some((ok, 2));
    }
    if pat[0] == b'.' {
        return Some((ch != b'\n', 1));
    }
    if pat[0] == b'[' {
        let mut i = 1usize;
        let neg = i < pat.len() && pat[i] == b'^';
        if neg { i += 1; }
        let mut matched = false;
        while i < pat.len() && pat[i] != b']' {
            if pat[i] == b'\\' && i + 1 < pat.len() {
                let ok = match pat[i + 1] {
                    b'd' => ch.is_ascii_digit(),
                    b'w' => ch.is_ascii_alphanumeric() || ch == b'_',
                    b's' => ch.is_ascii_whitespace(),
                    lit => ch == lit,
                };
                if ok { matched = true; }
                i += 2;
            } else if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
                if ch >= pat[i] && ch <= pat[i + 2] { matched = true; }
                i += 3;
            } else {
                if ch == pat[i] { matched = true; }
                i += 1;
            }
        }
        if i < pat.len() && pat[i] == b']' {
            return Some((if neg { !matched } else { matched }, i + 1));
        }
    }
    Some((ch == pat[0], 1))
}

fn db_match_here(s: &[u8], pat: &[u8], anchored_end: bool) -> bool {
    if pat.is_empty() {
        return !anchored_end || s.is_empty();
    }
    let atom_len = if pat[0] == b'\\' && pat.len() >= 2 {
        2
    } else if pat[0] == b'[' {
        let mut i = 1usize;
        if i < pat.len() && pat[i] == b'^' { i += 1; }
        let mut end = None;
        while i < pat.len() {
            if pat[i] == b'\\' && i + 1 < pat.len() { i += 2; continue; }
            if pat[i] == b']' { end = Some(i + 1); break; }
            i += 1;
        }
        end.unwrap_or(1)
    } else {
        1
    };
    let quant = pat.get(atom_len).copied();
    let atom = &pat[..atom_len];
    match quant {
        Some(b'*') => {
            let rest = &pat[atom_len + 1..];
            if db_match_here(s, rest, anchored_end) { return true; }
            for i in 0..s.len() {
                if !matches!(db_match_class(s[i], atom), Some((true, _))) { break; }
                if db_match_here(&s[i + 1..], rest, anchored_end) { return true; }
            }
            false
        }
        Some(b'+') => {
            let rest = &pat[atom_len + 1..];
            for i in 0..s.len() {
                if !matches!(db_match_class(s[i], atom), Some((true, _))) { break; }
                if db_match_here(&s[i + 1..], rest, anchored_end) { return true; }
            }
            false
        }
        Some(b'?') => {
            let rest = &pat[atom_len + 1..];
            if db_match_here(s, rest, anchored_end) { return true; }
            if !s.is_empty() && matches!(db_match_class(s[0], atom), Some((true, _))) {
                return db_match_here(&s[1..], rest, anchored_end);
            }
            false
        }
        _ => {
            !s.is_empty()
                && matches!(db_match_class(s[0], atom), Some((true, _)))
                && db_match_here(&s[1..], &pat[atom_len..], anchored_end)
        }
    }
}

#[allow(dead_code)]
fn db_match_format(value: &str, pattern: &str) -> bool {
    let mut pat = pattern.as_bytes();
    let anchored_start = pat.first() == Some(&b'^');
    if anchored_start { pat = &pat[1..]; }
    let trailing_bs = pat.len().checked_sub(1).map(|mut k| { let mut n = 0usize; while k > 0 && pat[k - 1] == b'\\' { n += 1; k -= 1; } n }).unwrap_or(0);
    let anchored_end = pat.last() == Some(&b'$') && trailing_bs % 2 == 0;
    if anchored_end { pat = &pat[..pat.len() - 1]; }
    let bytes = value.as_bytes();
    if anchored_start {
        return db_match_here(bytes, pat, anchored_end);
    }
    for i in 0..=bytes.len() {
        if db_match_here(&bytes[i..], pat, anchored_end) {
            return true;
        }
    }
    false
}
"#;


pub const VALIDATION_PRELUDE: &str = r##"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ValidationContext {
    Any,
    Create,
    Update,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct ValidationErrors {
    pub entries: Vec<(String, String)>,
}

impl ValidationErrors {
    #[allow(dead_code)]
    pub fn new() -> Self { Self { entries: Vec::new() } }
    #[allow(dead_code)]
    pub fn add(&mut self, field: impl Into<String>, message: impl Into<String>) { self.entries.push((field.into(), message.into())); }
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }
    #[allow(dead_code)]
    pub fn len(&self) -> usize { self.entries.len() }
    #[allow(dead_code)]
    pub fn for_field(&self, field: &str) -> Vec<&str> {
        self.entries.iter().filter(|(k, _)| k == field).map(|(_, v)| v.as_str()).collect()
    }
    #[allow(dead_code)]
    pub fn full_messages(&self) -> Vec<String> {
        self.entries.iter().map(|(field, msg)| {
            if field == "base" { return msg.clone(); }
            let mut out = String::with_capacity(field.len() + msg.len() + 1);
            for (i, ch) in field.chars().enumerate() {
                if i == 0 { for up in ch.to_uppercase() { out.push(up); } }
                else if ch == '_' { out.push(' '); }
                else { out.push(ch); }
            }
            out.push(' ');
            out.push_str(msg);
            out
        }).collect()
    }
    #[allow(dead_code)]
    pub fn as_pairs(&self) -> &[(String, String)] { &self.entries }
    #[allow(dead_code)]
    pub fn into_pairs(self) -> Vec<(String, String)> { self.entries }
    #[allow(dead_code)]
    pub fn grouped(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        let mut map: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
        for (k, v) in &self.entries { map.entry(k.clone()).or_default().push(v.clone()); }
        map
    }
    #[allow(dead_code)]
    pub fn to_json(&self) -> String {
        let grouped = self.grouped();
        let mut buf: Vec<u8> = Vec::with_capacity(64);
        buf.extend_from_slice(b"{\"errors\":{");
        for (i, (field, msgs)) in grouped.iter().enumerate() {
            if i > 0 { buf.push(b','); }
            r2r_record_write_json_str(&mut buf, field);
            buf.extend_from_slice(b":[");
            for (j, msg) in msgs.iter().enumerate() {
                if j > 0 { buf.push(b','); }
                r2r_record_write_json_str(&mut buf, msg);
            }
            buf.push(b']');
        }
        buf.extend_from_slice(b"}}");
        String::from_utf8(buf).unwrap_or_else(|_| "{\"errors\":{}}".to_string())
    }
}

impl std::fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, msg) in self.full_messages().iter().enumerate() {
            if i > 0 { f.write_str("; ")?; }
            f.write_str(msg)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum LifecycleError {
    Invalid(ValidationErrors),
    Halted,
    StaleObject { model: &'static str, id: i64, expected_version: i64 },
    Failed(String),
}

impl LifecycleError {
    #[allow(dead_code)]
    pub fn is_halted(&self) -> bool { matches!(self, Self::Halted) }
    #[allow(dead_code)]
    pub fn is_invalid(&self) -> bool { matches!(self, Self::Invalid(_)) }
    #[allow(dead_code)]
    pub fn is_stale_object(&self) -> bool { matches!(self, Self::StaleObject { .. }) }
    #[allow(dead_code)]
    pub fn validation_errors(&self) -> Option<&ValidationErrors> {
        match self {
            Self::Invalid(e) => Some(e),
            _ => None,
        }
    }
}

impl std::fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "{e}"),
            Self::Halted => f.write_str("lifecycle halted"),
            Self::StaleObject { model, id, expected_version } => write!(f, "stale object: {model}#{id} (expected lock_version={expected_version})"),
            Self::Failed(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for LifecycleError {}
"##;


/// Emit validation prelude (`ValidationContext`, `ValidationErrors`, and optional format matcher).
pub fn emit_validation_prelude(ir: &SqlIr, out: &mut String) {
    if ir.models.is_empty() {
        return;
    }
    let _ = writeln!(out, "{RECORD_JSON_ESCAPE_HELPER}");
    let _ = writeln!(out, "{VALIDATION_PRELUDE}");
    let needs_format = ir.models.iter().any(|m| {
        m.validations.iter().any(|v| v.format.is_some())
            || ir.concerns.iter().filter(|c| m.includes.contains(&c.name)).any(|c| c.validations.iter().any(|v| v.format.is_some()))
    });
    if needs_format {
        let _ = writeln!(out, "{FORMAT_MATCH_HELPER}");
    }
}

/// Emit standalone pure-Rust POD model structs and `validate`/`validate_for`/`ValidationErrors`
/// impls with zero SQL (`rusqlite`/`sqlx`) or HTTP (`axum`) dependencies.
pub fn emit_standalone_models_rs(ir: &SqlIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "//! Generated standalone pure-Rust models and validations (`r2r-record`).");
    let _ = writeln!(out, "use serde::{{Deserialize, Serialize}};");
    let _ = writeln!(out);
    emit_validation_prelude(ir, &mut out);
    for m in &ir.models {
        let fields = model_table(m, ir.schema.as_ref())
            .map(table_to_record_fields)
            .unwrap_or_default();
        let has_f64 = fields.iter().any(|f| f.ty == r2r_core::types::ScalarType::F64);
        let derive = if has_f64 {
            "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]"
        } else {
            "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]"
        };
        let _ = writeln!(out, "{derive}");
        let _ = writeln!(out, "pub struct {} {{", m.rust_name());
        for f in &fields {
            let _ = writeln!(out, "    pub {}: {},", rust_field_ident(&f.name), f.rust_type());
        }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
        crate::emit_normalizes::emit_model_normalizes(m, &fields, &mut out);
        crate::emit_validate::emit_model_validate_pure(m, &fields, ir, &mut out);
        crate::emit_dirty::emit_model_dirty(m, &fields, &mut out);
        crate::emit_callbacks::emit_model_callbacks_pure(m, &fields, ir, &mut out);
        crate::emit_nested::emit_model_nested_attrs(m, ir, &mut out);
    }
    out
}
