use crate::ir::{QueryArgSpec, RecordFieldSpec};
use crate::reader::skip_sql_trivia;
use r2r_core::types::ScalarType;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Rewrite every `:ident` placeholder outside quotes/comments/`::` to SQLite positional
/// `?1, ?2, ...` and return the ordered list of bound argument names.
pub fn rewrite_placeholders_to_sqlite_positional(sql: &str) -> (String, Vec<String>) {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = String::with_capacity(len + 16);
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
                args.push(sql[start..end].to_string());
                let _ = write!(out, "?{}", args.len());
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

const BYTE_SINK_AND_JSON_HELPERS: &str = r#"/// Infallible byte sink for zero-allocation JSON serialization and streaming.
pub trait ByteSink {
    fn push_bytes(&mut self, bytes: &[u8]);
    fn push_byte(&mut self, byte: u8);
}

impl ByteSink for Vec<u8> {
    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    #[inline]
    fn push_byte(&mut self, byte: u8) {
        self.push(byte);
    }
}

/// Write a JSON-escaped string directly into `out` with zero heap allocation (SWAR fast-path).
#[inline]
pub fn write_json_str(out: &mut impl ByteSink, s: &str) {
    out.push_byte(b'"');
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut start = 0usize;
    let mut i = 0usize;
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    while i < len {
        while i + 8 <= len {
            let w = u64::from_ne_bytes([
                bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3],
                bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7],
            ]);
            let lt20 = w.wrapping_sub(0x2020_2020_2020_2020) & !w & HI;
            let q = w ^ 0x2222_2222_2222_2222;
            let has_q = q.wrapping_sub(LO) & !q & HI;
            let bs = w ^ 0x5c5c_5c5c_5c5c_5c5c;
            let has_bs = bs.wrapping_sub(LO) & !bs & HI;
            if (lt20 | has_q | has_bs) == 0 {
                i += 8;
                continue;
            }
            break;
        }
        if i >= len { break; }
        let b = bytes[i];
        let esc: &[u8] = match b {
            b'"' => b"\\\"",
            b'\\' => b"\\\\",
            b'\n' => b"\\n",
            b'\r' => b"\\r",
            b'\t' => b"\\t",
            0x08 => b"\\b",
            0x0c => b"\\f",
            0x00..=0x1f => {
                if start < i { out.push_bytes(&bytes[start..i]); }
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let u = [b'\\', b'u', b'0', b'0', HEX[(b >> 4) as usize], HEX[(b & 0x0f) as usize]];
                out.push_bytes(&u);
                i += 1;
                start = i;
                continue;
            }
            _ => { i += 1; continue; }
        };
        if start < i { out.push_bytes(&bytes[start..i]); }
        out.push_bytes(esc);
        i += 1;
        start = i;
    }
    if start < len { out.push_bytes(&bytes[start..]); }
    out.push_byte(b'"');
}

const DEC_DIGITS_LUT: &[u8; 200] = b"\
    0001020304050607080910111213141516171819\
    2021222324252627282930313233343536373839\
    4041424344454647484950515253545556575859\
    6061626364656667686970717273747576777879\
    8081828384858687888990919293949596979899";

/// Write an `i64` decimal representation into `out` using a 2-digit LUT stack buffer.
#[inline]
pub fn write_json_i64(out: &mut impl ByteSink, v: i64) {
    let mut buf = [0u8; 20];
    let mut n = v.unsigned_abs();
    let mut pos = buf.len();
    while n >= 100 {
        let d = ((n % 100) * 2) as usize;
        n /= 100;
        pos -= 2;
        buf[pos] = DEC_DIGITS_LUT[d];
        buf[pos + 1] = DEC_DIGITS_LUT[d + 1];
    }
    if n < 10 {
        pos -= 1;
        buf[pos] = b'0' + n as u8;
    } else {
        let d = (n * 2) as usize;
        pos -= 2;
        buf[pos] = DEC_DIGITS_LUT[d];
        buf[pos + 1] = DEC_DIGITS_LUT[d + 1];
    }
    if v < 0 {
        out.push_byte(b'-');
    }
    out.push_bytes(&buf[pos..]);
}

/// Write an `i32` decimal representation into `out` with zero allocation.
#[inline]
pub fn write_json_i32(out: &mut impl ByteSink, v: i32) {
    write_json_i64(out, v as i64);
}

struct JsonStackBuf {
    buf: [u8; 64],
    len: usize,
}

impl std::fmt::Write for JsonStackBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let take = bytes.len().min(avail);
        self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
        self.len += take;
        Ok(())
    }
}

/// Write an `f64` JSON number (or `null` for non-finite values) using a stack buffer.
#[inline]
pub fn write_json_f64(out: &mut impl ByteSink, v: f64) {
    if !v.is_finite() {
        out.push_bytes(b"null");
        return;
    }
    let mut sb = JsonStackBuf { buf: [0u8; 64], len: 0 };
    let _ = std::fmt::Write::write_fmt(&mut sb, format_args!("{v}"));
    out.push_bytes(&sb.buf[..sb.len]);
}

/// Write a JSON boolean (`true` or `false`) into `out`.
#[inline]
pub fn write_json_bool(out: &mut impl ByteSink, v: bool) {
    out.push_bytes(if v { b"true" } else { b"false" });
}

/// Write an optional JSON string (`"..."` or `null`) into `out`.
#[inline]
pub fn write_json_opt_str(out: &mut impl ByteSink, v: Option<&str>) {
    match v {
        Some(s) => write_json_str(out, s),
        None => out.push_bytes(b"null"),
    }
}

/// Write an optional `i64` (`123` or `null`) into `out`.
#[inline]
pub fn write_json_opt_i64(out: &mut impl ByteSink, v: Option<i64>) {
    match v {
        Some(n) => write_json_i64(out, n),
        None => out.push_bytes(b"null"),
    }
}

/// Write an optional `i32` (`123` or `null`) into `out`.
#[inline]
pub fn write_json_opt_i32(out: &mut impl ByteSink, v: Option<i32>) {
    match v {
        Some(n) => write_json_i32(out, n),
        None => out.push_bytes(b"null"),
    }
}

/// Write an optional `f64` (`1.5` or `null`) into `out`.
#[inline]
pub fn write_json_opt_f64(out: &mut impl ByteSink, v: Option<f64>) {
    match v {
        Some(n) => write_json_f64(out, n),
        None => out.push_bytes(b"null"),
    }
}

/// Write an optional `bool` (`true`, `false`, or `null`) into `out`.
#[inline]
pub fn write_json_opt_bool(out: &mut impl ByteSink, v: Option<bool>) {
    match v {
        Some(b) => write_json_bool(out, b),
        None => out.push_bytes(b"null"),
    }
}
"#;

/// Emit the zero-dependency `ByteSink` trait and stack-buffered JSON writers.
pub fn emit_byte_sink_and_json_helpers(out: &mut String) {
    let _ = writeln!(out, "{BYTE_SINK_AND_JSON_HELPERS}");
}

/// Rust borrowed-ref type string for a `RecordFieldSpec`.
pub(crate) fn ref_field_rust_type(f: &RecordFieldSpec) -> String {
    match (f.ty, f.optional) {
        (ScalarType::String, false) => "&'a str".to_string(),
        (ScalarType::String, true) => "Option<&'a str>".to_string(),
        (_, false) => f.ty.as_rust().to_string(),
        (_, true) => format!("Option<{}>", f.ty.as_rust()),
    }
}

/// Returns true if a list of fields contains at least one `String` column.
pub(crate) fn fields_have_string(fields: &[RecordFieldSpec]) -> bool {
    fields.iter().any(|f| f.ty == ScalarType::String)
}

/// Emit `pub struct <Name>Ref<'a>` for zero-copy borrowed row streaming.
pub(crate) fn emit_record_ref_struct(name: &str, fields: &[RecordFieldSpec], out: &mut String) {
    let has_f64 = fields.iter().any(|f| f.ty == ScalarType::F64);
    let redact = fields.iter().any(|f| r2r_record::is_any_password_col_name(&f.name));
    let derive = match (redact, has_f64) {
        (false, true) => "#[derive(Debug, Clone, Copy, PartialEq)]",
        (false, false) => "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        (true, true) => "#[derive(Clone, Copy, PartialEq)]",
        (true, false) => "#[derive(Clone, Copy, PartialEq, Eq)]",
    };
    let _ = writeln!(out, "{derive}");
    let _ = writeln!(out, "pub struct {name}Ref<'a> {{");
    for f in fields {
        let _ = writeln!(out, "    pub {}: {},", f.name, ref_field_rust_type(f));
    }
    if !fields_have_string(fields) {
        let _ = writeln!(out, "    pub _marker: std::marker::PhantomData<&'a ()>,");
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    if redact {
        let _ = writeln!(out, "impl std::fmt::Debug for {name}Ref<'_> {{");
        let _ = writeln!(out, "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{");
        let _ = writeln!(out, "        f.debug_struct(\"{name}Ref\")");
        for f in fields {
            if r2r_record::is_any_password_col_name(&f.name) {
                let _ = writeln!(out, "            .field(\"{}\", &\"[REDACTED]\")", f.name);
            } else {
                let _ = writeln!(out, "            .field(\"{}\", &self.{})", f.name, f.name);
            }
        }
        let _ = writeln!(out, "            .finish()\n    }}\n}}\n");
    }
}

/// Emit stack-tuple `let bound = ...;` for SQLite positional `?1, ?2, ...` binds.
/// Uses `()` for 0 args, 1..=16 tuples for zero-alloc binds, and a stack slice fallback for >16 args.
pub(crate) fn emit_sqlite_tuple_bind_exprs(exprs: &[String], indent: &str, out: &mut String) {
    match exprs.len() {
        0 => {
            let _ = writeln!(out, "{indent}let bound = ();");
        }
        1 => {
            let _ = writeln!(out, "{indent}let bound = ({},);", exprs[0]);
        }
        2..=16 => {
            let _ = writeln!(out, "{indent}let bound = ({});", exprs.join(", "));
        }
        _ => {
            for (i, expr) in exprs.iter().enumerate() {
                let _ = writeln!(out, "{indent}let _b{i} = {expr};");
            }
            let refs: Vec<String> = (0..exprs.len())
                .map(|i| format!("&_b{i} as &dyn ::rusqlite::ToSql"))
                .collect();
            let _ = writeln!(out, "{indent}let bound: &[&dyn ::rusqlite::ToSql] = &[{}];", refs.join(", "));
        }
    }
}

/// Emit SQLite stack-tuple bind for a standard `QuerySpec`/`ExecuteSpec` using `params`.
pub(crate) fn emit_sqlite_tuple_bind(args: &[QueryArgSpec], order: &[String], out: &mut String) {
    let ty_map: BTreeMap<&str, ScalarType> = args.iter().map(|a| (a.name.as_str(), a.ty)).collect();
    let exprs: Vec<String> = order
        .iter()
        .map(|name| match ty_map.get(name.as_str()) {
            Some(ScalarType::String) => format!("params.{name}.as_str()"),
            _ => format!("params.{name}"),
        })
        .collect();
    emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
}
