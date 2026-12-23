//! CP6b web runtime helper templates, unified SQLite transactions, and complex model-method inlining.

use crate::emit::body::{embedded_file_const, safe_local_ident};
use crate::emit::body_sql_expr::Expr;
use crate::emit::body_sql_web::lower_string_expr;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use crate::emit::body_sql_expr::{SqlLowerCtx, VarType};
use crate::emit::body_sql_ext::with_route_meta;
use crate::ir::AxumIr;
use std::collections::BTreeMap;
use std::fmt::Write as _;
/// Emit CP6b web runtime utility functions.
pub(crate) fn emit_cp6b_web_runtime_helpers(out: &mut String, ir: &AxumIr) {
    out.push_str(CP6B_WEB_UTILS);
    if ir.needs_web_crypto() { out.push_str(CP6B_FLASH_CRYPTO_UTILS); } else { out.push_str(CP6B_FLASH_MINIMAL_UTILS); }
    if crate::emit::web_runtime::web_runtime_needs_bytes(ir) {
        out.push_str(CP6B_IMAGE_DIM_UTILS);
        let has_as = crate::emit::active_storage::ir_uses_active_storage(ir);
        let key_expr = if has_as { "crate::active_storage::active_storage_key()" } else { "r2r_random_token()" };
        let csum_expr = if has_as { "crate::active_storage::upload_checksum(&self.bytes)" } else { "String::new()" };
        let _ = writeln!(out, "\n#[derive(Debug, Clone, Default)]\npub struct StoredUpload {{ pub key: String, pub filename: String, pub content_type: String, pub metadata: String, pub byte_size: i64, pub checksum: String }}\nimpl UploadedFile {{ pub fn store_file(&self, root: &str) -> StoredUpload {{ let key = {key_expr}; let checksum = {csum_expr}; let p1 = key.get(0..2).unwrap_or(\"00\"); let p2 = key.get(2..4).unwrap_or(\"00\"); let dir = std::path::Path::new(root).join(p1).join(p2); let _ = std::fs::create_dir_all(&dir); let _ = std::fs::write(dir.join(&key), &self.bytes); StoredUpload {{ key, filename: self.filename.clone(), content_type: self.content_type.clone(), metadata: r2r_stored_metadata(&self.bytes), byte_size: self.bytes.len() as i64, checksum }} }} }}");
    }
}

const CP6B_IMAGE_DIM_UTILS: &str = r##"
pub fn r2r_image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 24 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some((u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]), u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]])));
    }
    if bytes.len() >= 10 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        return Some((u16::from_le_bytes([bytes[6], bytes[7]]) as u32, u16::from_le_bytes([bytes[8], bytes[9]]) as u32));
    }
    if bytes.len() >= 25 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return match &bytes[12..16] {
            b"VP8 " if bytes.len() >= 30 && bytes[23] == 0x9D && bytes[24] == 0x01 && bytes[25] == 0x2A => Some(((u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF) as u32, (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF) as u32)),
            b"VP8L" if bytes[20] == 0x2F => { let b = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]); Some(((b & 0x3FFF) + 1, ((b >> 14) & 0x3FFF) + 1)) }
            b"VP8X" if bytes.len() >= 30 => Some((u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]) + 1, u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]) + 1)),
            _ => None,
        };
    }
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut i = 2usize;
        while i + 1 < bytes.len() {
            while i < bytes.len() && bytes[i] != 0xFF { i += 1; }
            while i < bytes.len() && bytes[i] == 0xFF { i += 1; }
            if i >= bytes.len() { break; }
            let m = bytes[i]; i += 1;
            if m == 0x00 || (0xD0..=0xD8).contains(&m) { continue; }
            if m == 0xD9 || m == 0xDA || i + 2 > bytes.len() { break; }
            let seg = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
            if seg < 2 || i + seg > bytes.len() { break; }
            if matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
                return if seg >= 7 { Some((u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32, u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32)) } else { None };
            }
            i += seg;
        }
    }
    None
}
fn r2r_stored_metadata(bytes: &[u8]) -> String {
    match r2r_image_dimensions(bytes) {
        Some((w, h)) if w > 0 && h > 0 => format!("{{\"identified\":true,\"width\":{w},\"height\":{h},\"analyzed\":true}}"),
        _ => "{}".to_string(),
    }
}
"##;

const CP6B_WEB_UTILS: &str = r##"
pub fn r2r_html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch { '&' => out.push_str("&amp;"), '<' => out.push_str("&lt;"), '>' => out.push_str("&gt;"), '"' => out.push_str("&quot;"), '\'' => out.push_str("&#39;"), o => out.push(o) }
    }
    out
}
pub fn r2r_url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') { out.push(b as char); }
        else if b == b' ' { out.push('+'); }
        else { out.push('%'); out.push(HEX[(b >> 4) as usize] as char); out.push(HEX[(b & 0x0f) as usize] as char); }
    }
    out
}
fn r2r_fill_random(buf: &mut [u8]) {
    if buf.is_empty() { return; }
    getrandom::fill(buf).expect("OS CSPRNG failure (getrandom)");
}
pub fn r2r_random_token() -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut buf = [0u8; 24]; r2r_fill_random(&mut buf);
    let mut out = String::with_capacity(32);
    for c in buf.chunks(3) { let t = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32); out.push(A[((t >> 18) & 0x3f) as usize] as char); out.push(A[((t >> 12) & 0x3f) as usize] as char); out.push(A[((t >> 6) & 0x3f) as usize] as char); out.push(A[(t & 0x3f) as usize] as char); }
    out
}
pub fn r2r_random_code(len: usize, group: usize) -> String {
    const A: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let n = len.clamp(1, 128);
    let mut buf = vec![0u8; n]; r2r_fill_random(&mut buf);
    let mut out = String::with_capacity(n + n / 4);
    for (i, b) in buf.into_iter().enumerate() {
        if group > 0 && i > 0 && i % group == 0 { out.push('-'); }
        out.push(A[(b as usize) % 62] as char);
    }
    out
}
pub fn r2r_random_uuid() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut b = [0u8; 16]; r2r_fill_random(&mut b); b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
    let mut out = [b'-'; 36];
    let mut p = 0;
    for (i, &byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) { p += 1; }
        out[p] = HEX[(byte >> 4) as usize];
        out[p + 1] = HEX[(byte & 0x0f) as usize];
        p += 2;
    }
    String::from_utf8(out.to_vec()).unwrap_or_default()
}
fn r2r_fmt_utc_ms(ms: i64, iso: bool) -> String {
    let secs = ms.div_euclid(1000); let millis = ms.rem_euclid(1000) as u32;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let (h, m, s) = ((rem / 3600) as u8, ((rem % 3600) / 60) as u8, (rem % 60) as u8);
    let z = days + 719_468; let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400; let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let mo = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8; let yr = if mo <= 2 { y + 1 } else { y };
    if !(0..=9999).contains(&yr) {
        return if iso { format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.{millis:03}Z") }
        else { format!("{yr:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}.{millis:03}") };
    }
    let yr = yr as u32;
    let mut buf = [0u8; 24];
    buf[0] = b'0' + (yr / 1000) as u8; buf[1] = b'0' + ((yr / 100) % 10) as u8;
    buf[2] = b'0' + ((yr / 10) % 10) as u8; buf[3] = b'0' + (yr % 10) as u8;
    buf[4] = b'-'; buf[5] = b'0' + (mo / 10); buf[6] = b'0' + (mo % 10);
    buf[7] = b'-'; buf[8] = b'0' + (d / 10); buf[9] = b'0' + (d % 10);
    buf[10] = if iso { b'T' } else { b' ' };
    buf[11] = b'0' + (h / 10); buf[12] = b'0' + (h % 10);
    buf[13] = b':'; buf[14] = b'0' + (m / 10); buf[15] = b'0' + (m % 10);
    buf[16] = b':'; buf[17] = b'0' + (s / 10); buf[18] = b'0' + (s % 10);
    buf[19] = b'.'; buf[20] = b'0' + (millis / 100) as u8; buf[21] = b'0' + ((millis / 10) % 10) as u8; buf[22] = b'0' + (millis % 10) as u8;
    let len = if iso { buf[23] = b'Z'; 24 } else { 23 };
    std::str::from_utf8(&buf[..len]).unwrap().to_owned()
}
#[derive(Debug, Clone, Copy)]
pub struct R2rUtcNow { pub ms: i64 }
impl R2rUtcNow {
    pub fn now() -> Self { Self { ms: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0) } }
    pub fn to_ms(&self) -> i64 { self.ms }
    pub fn to_s(&self) -> String { r2r_fmt_utc_ms(self.ms, false) }
    pub fn iso8601(&self) -> String { r2r_fmt_utc_ms(self.ms, true) }
}
pub fn r2r_utc_ago(secs: i64) -> String {
    let ms = R2rUtcNow::now().ms.saturating_sub(secs.saturating_mul(1000)).max(0);
    r2r_fmt_utc_ms(ms, false)
}
pub fn r2r_parse_form_multi(body: &[u8]) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut map: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
    for pair in body.split(|&b| b == b'&') {
        if pair.is_empty() { continue; }
        let (k, v) = match pair.iter().position(|&b| b == b'=') { Some(p) => (&pair[..p], &pair[p + 1..]), None => (pair, &[][..]) };
        map.entry(percent_decode(k)).or_default().push(percent_decode(v));
    }
    map
}
pub fn r2r_parse_query_multi(query: Option<&str>) -> std::collections::BTreeMap<String, Vec<String>> {
    match query { Some(q) if !q.is_empty() => r2r_parse_form_multi(q.as_bytes()), _ => std::collections::BTreeMap::new() }
}
#[derive(Debug, Clone, Default)]
pub struct R2rFlashMessage { pub on: bool, pub alert: bool, pub key: String, pub text: String }
impl R2rFlashMessage {
    pub fn empty() -> Self { Self::default() }
    pub fn now(alert: bool, text: String) -> Self { Self { on: true, alert, key: String::new(), text } }
}
"##;

const CP6B_FLASH_CRYPTO_UTILS: &str = r##"
pub fn r2r_flash_take(headers: &axum::http::HeaderMap, bag: &mut WebResponseBag, notices: &[(&str, &str)], alerts: &[(&str, &str)]) -> R2rFlashMessage {
    if let Some(raw) = read_raw_cookie(headers, FLASH_COOKIE_NAME) {
        if let Some((tok, key)) = raw.split_once('.') {
            if let Some((_, text)) = alerts.iter().find(|(k, _)| *k == key) {
                bag.set_cookie(FLASH_COOKIE_NAME, tok, false, false, &CookieOptions::default());
                return R2rFlashMessage { on: true, alert: true, key: key.to_string(), text: (*text).to_string() };
            }
            if let Some((_, text)) = notices.iter().find(|(k, _)| *k == key) {
                bag.set_cookie(FLASH_COOKIE_NAME, tok, false, false, &CookieOptions::default());
                return R2rFlashMessage { on: true, alert: false, key: key.to_string(), text: (*text).to_string() };
            }
        }
    }
    let mut store = FlashStore::from_headers(headers);
    let all = store.take_all();
    store.commit(bag);
    if let Some(t) = all.get("alert") { return R2rFlashMessage { on: true, alert: true, key: "alert".to_string(), text: t.clone() }; }
    if let Some(t) = all.get("notice") { return R2rFlashMessage { on: true, alert: false, key: "notice".to_string(), text: t.clone() }; }
    R2rFlashMessage::empty()
}
pub fn r2r_flash_set_key(headers: &axum::http::HeaderMap, bag: &mut WebResponseBag, key: &str) {
    let tok = read_raw_cookie(headers, FLASH_COOKIE_NAME).map(|r| r.split_once('.').map(|(t, _)| t).unwrap_or(r)).filter(|t| !t.is_empty()).unwrap_or("tok");
    bag.set_cookie(FLASH_COOKIE_NAME, &format!("{tok}.{key}"), false, false, &CookieOptions::default());
}
"##;

const CP6B_FLASH_MINIMAL_UTILS: &str = r##"
pub fn r2r_flash_take(_headers: &axum::http::HeaderMap, _bag: &mut WebResponseBag, _notices: &[(&str, &str)], _alerts: &[(&str, &str)]) -> R2rFlashMessage { R2rFlashMessage::empty() }
pub fn r2r_flash_set_key(_headers: &axum::http::HeaderMap, _bag: &mut WebResponseBag, _key: &str) {}
"##;

/// Lower `transaction do ... end` supporting bare SQL, attach, purge, if/unless, and `begin..rescue` error propagation.
pub(crate) fn try_lower_rails_tx_expr(ctx: &mut SqlLowerCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>) -> Option<crate::emit::body_sql_expr::Expr> {
    if call.receiver().is_some() || call.name().as_slice() != b"transaction" || call.arguments().is_some() || ctx.in_tx { return None; }
    let block = call.block()?.as_block_node()?;
    let stmts: Vec<_> = block.body()?.as_statements_node()?.body().iter().collect();
    if stmts.is_empty() { return None; }
    let adapter = ctx.ir.sql.database.as_ref()?.adapter;
    if adapter != r2r_sql::SqlAdapter::Sqlite { return None; }
    ctx.uses_db = true; ctx.in_tx = true;
    let mut tx_env = env.clone();
    let mut tx_def = BTreeMap::new();
    let mut body = String::new();
    let last = stmts.len() - 1;
    let mut ret_ty = VarType::Unit;
    let mut ok = true;
    for (i, st) in stmts.iter().enumerate() {
        if i == last && st.as_local_variable_write_node().is_none() && st.as_if_node().is_none() && st.as_unless_node().is_none() {
            if let Some(e) = crate::emit::body_sql_expr::lower_expr(ctx, st, &tx_env) {
                ret_ty = e.ty;
                let _ = writeln!(body, "        Ok({})", crate::emit::body_sql_expr::strip_outer_parens(&e.code));
                continue;
            }
        }
        match crate::emit::body_sql_stmts::lower_rails_non_final_stmt(ctx, st, &stmts[i + 1..], &mut tx_env, &mut tx_def, 8)
            .or_else(|| lower_tx_lvar_or_if(ctx, st, &stmts[i + 1..], &mut tx_env, &mut tx_def, 8))
        {
            Some(c) => body.push_str(&c),
            None => { ok = false; break; }
        }
        if i == last { body.push_str("        Ok(())\n"); }
    }
    ctx.in_tx = false;
    if !ok { return None; }
    let rty = if ret_ty == VarType::Unit { "Result<(), String>" } else { "Result<_, String>" };
    let err_arm = if with_route_meta(|m| m.in_rescue_unique || !m.in_route_handler) {
        "Err(e) => return Err(e)".to_string()
    } else {
        "Err(e) => return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({ \"error\": e }))).into_response()".to_string()
    };
    let has_ident = |hay: &str, needle: &str| -> bool {
        let bytes = hay.as_bytes();
        let n = needle.len();
        let is_id = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        hay.match_indices(needle).any(|(pos, _)| {
            let left_ok = pos == 0 || !is_id(bytes[pos - 1]);
            let right_ok = pos + n >= bytes.len() || !is_id(bytes[pos + n]);
            let is_field = bytes.get(pos + n) == Some(&b':') && bytes.get(pos + n + 1) != Some(&b':');
            left_ok && right_ok && !is_field
        })
    };
    let can_async = !body.contains("__web_bag") && !body.contains("__session") && !body.contains("__flash") && !body.contains("headers") && !body.contains("uri") && env.iter().all(|(k, v)| {
        let id = safe_local_ident(k);
        !has_ident(&body, &id) || !matches!(v, VarType::Flash)
    });
    let can_replay = can_async && !body.contains("form_params") && !body.contains("json_params") && !body.contains("query_params") && !body.contains("header_") && !body.contains("__ivar_") && !body.contains("__form_") && !body.contains("__raw_body") && !body.contains("__multipart");
    let code = if can_async {
        let mut clones = String::new();
        let mut inner_clones = String::new();
        for (k, v) in env {
            if k.starts_with('@') { continue; }
            let id = safe_local_ident(k);
            if has_ident(&body, &id) && !matches!(v, VarType::Scalar(ScalarType::I64 | ScalarType::I32 | ScalarType::F64 | ScalarType::Bool) | VarType::U64 | VarType::Unit | VarType::Nil | VarType::UtcNow) {
                if *v == VarType::Scalar(ScalarType::String) {
                    let _ = write!(clones, "let {id} = AsRef::<str>::as_ref(&{id}).to_owned(); ");
                } else {
                    let _ = write!(clones, "let {id} = {id}.clone(); ");
                }
                if can_replay { let _ = write!(inner_clones, "let {id} = {id}.clone(); "); }
            }
        }
        for p in &ctx.path_params {
            let pid = format!("path_{p}");
            let is_copy = ctx.pspec.and_then(|ps| ps.fields.iter().find(|f| f.name == *p && f.source == crate::ir::ParamSource::Path)).is_some_and(|f| !f.optional && f.ty != ScalarType::String);
            if can_replay && !is_copy && has_ident(&body, &pid) {
                let _ = write!(clones, "let {pid} = {pid}.clone(); ");
                let _ = write!(inner_clones, "let {pid} = {pid}.clone(); ");
            }
        }
        if can_replay {
            format!("{{ {clones}match crate::db::db_tx_async_replay(&db, move |__tx| -> {rty} {{\n{inner_clones}{body}    }}).await {{ Ok(__v) => __v, {err_arm} }} }}")
        } else {
            format!("{{ {clones}match crate::db::db_tx_async(&db, move |__tx| -> {rty} {{\n{body}    }}).await {{ Ok(__v) => __v, {err_arm} }} }}")
        }
    } else {
        format!("match crate::db::db_tx(&db, |__tx| -> {rty} {{\n{body}    }}).await {{ Ok(__v) => __v, {err_arm} }}")
    };
    Some(crate::emit::body_sql_expr::Expr { code, ty: ret_ty, is_str_lit: false })
}

fn lower_tx_lvar_or_if<'a>(ctx: &mut SqlLowerCtx<'_>, st: &ruby_prism::Node<'a>, rest: &[ruby_prism::Node<'a>], env: &mut BTreeMap<String, VarType>, def: &mut BTreeMap<String, crate::emit::body_sql::DeferredQuery<'a>>, indent: usize) -> Option<String> {
    let pad = " ".repeat(indent);
    if let Some(lv) = st.as_local_variable_write_node() {
        let name = std::str::from_utf8(lv.name().as_slice()).ok()?.to_string();
        let e = crate::emit::body_sql_expr::lower_expr(ctx, &lv.value(), env)?;
        let id = safe_local_ident(&name);
        let mk = if crate::emit::body_sql::has_write_in(rest, &name) { "mut " } else { "" };
        env.insert(name, e.ty);
        return Some(format!("{pad}let {mk}{id} = {};\n", crate::emit::body_sql_expr::strip_outer_parens(&e.code)));
    }
    if let Some(unless_n) = st.as_unless_node() {
        let cond = crate::emit::body_sql_web::lower_cond_expr(ctx, &unless_n.predicate(), env)?;
        let ts: Vec<_> = unless_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        let mut te = env.clone(); let mut td = BTreeMap::new(); let mut tc = String::new();
        for (i, s) in ts.iter().enumerate() {
            tc.push_str(&crate::emit::body_sql_stmts::lower_rails_non_final_stmt(ctx, s, &ts[i + 1..], &mut te, &mut td, indent + 4).or_else(|| lower_tx_lvar_or_if(ctx, s, &ts[i + 1..], &mut te, &mut td, indent + 4))?);
        }
        return Some(format!("{pad}if !({}) {{\n{tc}{pad}}}\n", crate::emit::body_sql_expr::strip_outer_parens(&cond.code)));
    }
    if let Some(if_n) = st.as_if_node() {
        let cond = crate::emit::body_sql_web::lower_cond_expr(ctx, &if_n.predicate(), env)?;
        let ts: Vec<_> = if_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        let mut te = env.clone(); let mut td = BTreeMap::new();
        let mut tc = String::new();
        for (i, s) in ts.iter().enumerate() {
            tc.push_str(&crate::emit::body_sql_stmts::lower_rails_non_final_stmt(ctx, s, &ts[i + 1..], &mut te, &mut td, indent + 4).or_else(|| lower_tx_lvar_or_if(ctx, s, &ts[i + 1..], &mut te, &mut td, indent + 4))?);
        }
        let mut out = format!("{pad}if {} {{\n{tc}{pad}}}", crate::emit::body_sql_expr::strip_outer_parens(&cond.code));
        if let Some(sub) = if_n.subsequent() {
            if let Some(el) = sub.as_else_node() {
                let es: Vec<_> = el.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
                let mut ee = env.clone(); let mut ed = BTreeMap::new(); let mut ec = String::new();
                for (i, s) in es.iter().enumerate() { ec.push_str(&crate::emit::body_sql_stmts::lower_rails_non_final_stmt(ctx, s, &es[i + 1..], &mut ee, &mut ed, indent + 4).or_else(|| lower_tx_lvar_or_if(ctx, s, &es[i + 1..], &mut ee, &mut ed, indent + 4))?); }
                let _ = writeln!(out, " else {{\n{ec}{pad}}}");
            } else if sub.as_if_node().is_some() {
                let mut ee = env.clone(); let mut ed = BTreeMap::new();
                let ec = lower_tx_lvar_or_if(ctx, &sub, rest, &mut ee, &mut ed, indent)?;
                let _ = write!(out, " else {}", ec.trim_start());
            } else { return None; }
        } else { out.push('\n'); }
        return Some(out);
    }
    let _ = (rest, def);
    None
}

/// Inline complex model `def` methods (transactions, attach, purge, broadcasts, uploads) directly into route bodies.
pub(crate) fn try_lower_inlined_model_method(ctx: &mut SqlLowerCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>) -> Option<crate::emit::body_sql_expr::Expr> {
    if call.receiver().is_some() || call.block().is_some() || ctx.ir.sql.database.is_none() || !with_route_meta(|m| m.in_route_handler) { return None; }
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let method = ctx.ir.sql.models.iter().flat_map(|m| m.methods.iter()).find(|m| !m.is_class && m.name == name)?;
    let b = &method.body_source;
    let needs_inline = b.contains("transaction") || b.contains("attach(") || b.contains("purge(") || b.contains("broadcast") || b.contains("store_file") || b.contains("close_remote_connections") || b.contains("if ") || b.contains("unless ") || b.contains("hash_password") || b.contains("image_variant");
    if !needs_inline { return None; }
    let (pos, kw) = crate::emit::body::split_call_args(call)?;
    let mut binds = String::new();
    let mut inner_env = BTreeMap::new();
    for (i, pname) in method.params.iter().enumerate() {
        let node = kw.get(pname).or_else(|| pos.get(i))?;
        let e = crate::emit::body_sql_expr::lower_expr(ctx, node, env)?;
        let id = safe_local_ident(pname);
        let raw = crate::emit::body_sql_expr::strip_outer_parens(&e.code);
        let val = if !e.is_str_lit && !matches!(e.ty, VarType::Scalar(ScalarType::I64 | ScalarType::I32 | ScalarType::F64 | ScalarType::Bool) | VarType::U64 | VarType::Unit | VarType::Nil) { format!("({raw}).clone()") } else { raw.to_string() };
        let _ = write!(binds, "let {id} = {val}; ");
        inner_env.insert(pname.clone(), e.ty);
    }
    let pre_nil: Vec<String> = method.params.iter().map(|p| format!("{p} = nil")).collect();
    let wrapped = format!("__r2r_mm do\n{}\n{}\nend", pre_nil.join("\n"), method.body_source);
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    let stmts: Vec<_> = parsed.node().as_program_node()?.statements().body().iter().next()?.as_call_node()?.block()?.as_block_node()?.body()?.as_statements_node()?.body().iter().skip(method.params.len()).collect();
    if stmts.is_empty() { return None; }
    let mut body = String::new();
    let mut def = BTreeMap::new();
    let last = stmts.len() - 1;
    for i in 0..last {
        let c = crate::emit::body_sql::lower_non_final_stmt(ctx, &stmts[i], &stmts[i + 1..], &mut inner_env, &mut def, 4)?;
        body.push_str(&c);
    }
    let (tail, ret_ty) = if let Some(e) = crate::emit::body_sql_expr::lower_expr(ctx, &stmts[last], &inner_env) {
        (e.code, e.ty)
    } else {
        let c = crate::emit::body_sql::lower_non_final_stmt(ctx, &stmts[last], &[], &mut inner_env, &mut def, 4)?;
        (format!("{c} ()"), VarType::Unit)
    };
    Some(crate::emit::body_sql_expr::Expr { code: format!("{{ {binds}{body}{tail} }}"), ty: ret_ty, is_str_lit: false })
}

pub(crate) fn lower_rails_crypto_and_as(ctx: &mut SqlLowerCtx<'_>, cname: &str, pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>, env: &BTreeMap<String, VarType>) -> Option<Expr> {
    match cname {
        "rails_signed_id_for" if pos.len() == 1 => {
            let id = crate::emit::body_sql_rails::lower_i64_val(ctx, &pos[0], env)?;
            let purpose = kw.get("purpose").and_then(|n| lower_string_expr(ctx, n, env)).unwrap_or_else(|| "String::new()".to_string());
            let sec = crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?;
            if let Some(exp_n) = kw.get("expires_in") {
                let exp = crate::emit::body_sql_rails::lower_i64_val(ctx, exp_n, env)?;
                return Some(Expr { code: format!("crate::rails_crypto::rails_signed_id_for_expiring(&({sec}), {id}, &({purpose}), {exp})"), ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
            }
            Some(Expr { code: format!("crate::rails_crypto::rails_signed_id_for(&({sec}), {id}, &({purpose}))"), ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
        }
        "find_signed" | "find_signed!" if pos.len() == 1 => {
            let tok = lower_string_expr(ctx, &pos[0], env)?;
            let purpose = kw.get("purpose").and_then(|n| lower_string_expr(ctx, n, env)).unwrap_or_else(|| "String::new()".to_string());
            let sec = crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?;
            let chk = kw.get("check_expiry").and_then(prism_util::as_bool).unwrap_or(false);
            if cname == "find_signed!" {
                Some(Expr { code: format!("match crate::rails_crypto::find_signed(&({sec}), &({tok}), &({purpose}), {chk}) {{ Some(__id) => __id, None => return axum::http::StatusCode::NOT_FOUND.into_response() }}"), ty: VarType::Scalar(ScalarType::I64), is_str_lit: false })
            } else {
                Some(Expr { code: format!("crate::rails_crypto::find_signed(&({sec}), &({tok}), &({purpose}), {chk})"), ty: VarType::OptScalar(ScalarType::I64), is_str_lit: false })
            }
        }
        "rails_signed_global_id" if pos.len() == 2 => {
            let (m, id) = (lower_string_expr(ctx, &pos[0], env)?, crate::emit::body_sql_rails::lower_i64_val(ctx, &pos[1], env)?);
            let app = lower_string_expr(ctx, kw.get("app")?, env)?;
            let purpose = kw.get("purpose").and_then(|n| lower_string_expr(ctx, n, env)).unwrap_or_else(|| "\"default\".to_string()".to_string());
            let sec = crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?;
            Some(Expr { code: format!("crate::rails_crypto::rails_signed_global_id(&({sec}), &({m}), {id}, &({app}), &({purpose}))"), ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
        }
        "find_rails_signed_global_id" if pos.len() == 1 => {
            let tok = lower_string_expr(ctx, &pos[0], env)?;
            let purpose = kw.get("purpose").and_then(|n| lower_string_expr(ctx, n, env)).unwrap_or_else(|| "\"default\".to_string()".to_string());
            let sec = crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?;
            Some(Expr { code: format!("crate::rails_crypto::find_rails_signed_global_id(&({sec}), &({tok}), &({purpose})).map(|(__a, __m, __id)| format!(\"gid://{{__a}}/{{__m}}/{{__id}}\" ))"), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false })
        }
        "turbo_signed_stream_name" if !pos.is_empty() => {
            let mut parts = Vec::new();
            for p in pos { parts.push(lower_string_expr(ctx, p, env)?); }
            let sec = crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?;
            Some(Expr { code: format!("crate::rails_crypto::turbo_signed_stream_name(&({sec}), &[{}])", parts.join(", ")), ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
        }
        "global_id_param" if pos.len() == 2 => {
            let (m, id, app) = (lower_string_expr(ctx, &pos[0], env)?, crate::emit::body_sql_rails::lower_i64_val(ctx, &pos[1], env)?, lower_string_expr(ctx, kw.get("app")?, env)?);
            Some(Expr { code: format!("crate::rails_crypto::global_id_param(&({m}), {id}, &({app}))"), ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
        }
        "bcrypt_hash" if pos.len() == 1 => Some(Expr { code: format!("crate::rails_crypto::bcrypt_hash(&({})).await.unwrap_or_default()", lower_string_expr(ctx, &pos[0], env)?), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "bcrypt_verify" if pos.len() == 2 => Some(Expr { code: format!("crate::rails_crypto::bcrypt_verify(&({}), &({})).await", lower_string_expr(ctx, &pos[0], env)?, lower_string_expr(ctx, &pos[1], env)?), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
        "cable_subscribers?" if pos.is_empty() && ctx.ir.has_cable() => Some(Expr { code: "crate::cable::cable_any_subscribers()".to_string(), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
        "cable_subscribers?" if pos.len() == 1 && ctx.ir.has_cable() => Some(Expr { code: format!("crate::cable::cable_subscribers(&({}))", lower_string_expr(ctx, &pos[0], env)?), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
        "active_storage_blob_id" if pos.len() == 1 => Some(Expr { code: format!("crate::active_storage::active_storage_blob_id(&({}), {})", crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?, crate::emit::body_sql_rails::lower_i64_val(ctx, &pos[0], env)?), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "active_storage_variation" if pos.len() == 1 || pos.len() == 3 => {
            let (fmt, sec) = (lower_string_expr(ctx, &pos[0], env)?, crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?);
            let (w, h) = if let Some(arr) = kw.get("resize_to_limit").and_then(|n| n.as_array_node()) {
                let e: Vec<_> = arr.elements().iter().collect(); if e.len() != 2 { return None; }
                (crate::emit::body_sql_rails::lower_i64_val(ctx, &e[0], env)?, crate::emit::body_sql_rails::lower_i64_val(ctx, &e[1], env)?)
            } else if pos.len() == 3 { (crate::emit::body_sql_rails::lower_i64_val(ctx, &pos[1], env)?, crate::emit::body_sql_rails::lower_i64_val(ctx, &pos[2], env)?) } else { return None; };
            Some(Expr { code: format!("crate::active_storage::active_storage_variation(&({sec}), &({fmt}), ({w}) as u32, ({h}) as u32)"), ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
        }
        "active_storage_verified_id" if pos.len() == 1 => Some(Expr { code: format!("crate::active_storage::active_storage_verified_id(&({}), &({}))", crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?, lower_string_expr(ctx, &pos[0], env)?), ty: VarType::OptScalar(ScalarType::I64), is_str_lit: false }),
        "active_storage_verified_key" if pos.len() == 1 => Some(Expr { code: format!("crate::active_storage::active_storage_verified_key(&({}), &({}))", crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?, lower_string_expr(ctx, &pos[0], env)?), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "active_storage_disk_path" if pos.len() == 3 => Some(Expr { code: format!("crate::active_storage::active_storage_disk_path(&({}), &({}), &({}), &({}))", crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?, lower_string_expr(ctx, &pos[0], env)?, lower_string_expr(ctx, &pos[1], env)?, lower_string_expr(ctx, &pos[2], env)?), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "active_storage_direct_upload_url" if pos.len() == 4 => Some(Expr { code: format!("crate::active_storage::active_storage_direct_upload_url(&({}), &({}), &({}), {}, &({}))", crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?, lower_string_expr(ctx, &pos[0], env)?, lower_string_expr(ctx, &pos[1], env)?, crate::emit::body_sql_rails::lower_i64_val(ctx, &pos[2], env)?, lower_string_expr(ctx, &pos[3], env)?), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "active_storage_disk_upload" if pos.len() == 2 => {
            let (tok, root, sec) = (lower_string_expr(ctx, &pos[0], env)?, lower_string_expr(ctx, &pos[1], env)?, crate::emit::body_sql_rails::lower_secret_bytes(ctx, kw.get("secret"), env)?);
            ctx.uses_headers = true;
            Some(Expr { code: format!("crate::active_storage::active_storage_disk_upload(&({sec}), &({tok}), &({root}), headers.get(\"content-type\").and_then(|v| v.to_str().ok()), headers.get(\"content-length\").and_then(|v| v.to_str().ok()), &__raw_body).await"), ty: VarType::Scalar(ScalarType::I64), is_str_lit: false })
        }
        "active_storage_key" if pos.is_empty() => Some(Expr { code: "crate::active_storage::active_storage_key()".to_string(), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "inline_disposition" if pos.len() == 1 => Some(Expr { code: format!("crate::active_storage::inline_disposition(&({}))", lower_string_expr(ctx, &pos[0], env)?), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "image_variant" if pos.len() == 4 => Some(Expr { code: format!("crate::image_variant::image_variant(&({}), &({}), {}, {}).await", lower_string_expr(ctx, &pos[0], env)?, lower_string_expr(ctx, &pos[1], env)?, crate::emit::body_sql_rails::lower_i64_val(ctx, &pos[2], env)?, crate::emit::body_sql_rails::lower_i64_val(ctx, &pos[3], env)?), ty: VarType::SokuryuUpload, is_str_lit: false }),
        "opengraph_unfurl" if pos.len() == 1 => Some(Expr { code: format!("crate::opengraph::opengraph_unfurl(&({})).await", lower_string_expr(ctx, &pos[0], env)?), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "file_path" if pos.len() == 1 => {
            let sym = prism_util::as_symbol_or_string(&pos[0])?;
            ctx.ir.embedded_files.iter().any(|ef| ef.as_name == sym).then(|| Expr { code: format!("{}_PATH.to_string()", embedded_file_const(&sym)), ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
        }
        _ => None,
    }
}

/// Lower methods on `VarType::StoredUpload` (`Option<StoredUpload>`).
pub(crate) fn lower_stored_upload_method(recv: &Expr, op: &str) -> Option<Expr> {
    match op {
        "nil?" => Some(Expr { code: format!("{}.is_none()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
        "present?" => Some(Expr { code: format!("{}.is_some()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
        "key" | "filename" | "content_type" | "metadata" | "checksum" => Some(Expr { code: format!("{}.as_ref().map(|s| s.{op}.clone())", recv.code), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "byte_size" | "size" => Some(Expr { code: format!("{}.as_ref().map(|s| s.byte_size)", recv.code), ty: VarType::OptScalar(ScalarType::I64), is_str_lit: false }),
        _ => None,
    }
}

/// Join Turbo Streams arguments, converting record streamables with `app:` via `global_id_param`.
pub(crate) fn lower_join_stream_with_app(ctx: &mut SqlLowerCtx<'_>, pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>, env: &BTreeMap<String, VarType>) -> Option<String> {
    if pos.is_empty() { return None; }
    let app_expr = kw.get("app").and_then(|n| lower_string_expr(ctx, n, env));
    let mut parts = Vec::with_capacity(pos.len());
    for p in pos {
        if let Some(s) = lower_string_expr(ctx, p, env) {
            parts.push(s);
            continue;
        }
        let e = crate::emit::body_sql_expr::lower_expr(ctx, p, env)?;
        let VarType::Record(ref rec_name) = e.ty else { return None; };
        let rec = ctx.ir.sql.records.iter().find(|r| r.name == *rec_name)?;
        let has_cn = rec.fields.iter().any(|f| f.name == "class_name");
        let has_id = rec.fields.iter().any(|f| f.name == "id");
        if has_cn && has_id {
            let app = app_expr.as_deref().unwrap_or("\"app\"");
            parts.push(format!("crate::rails_crypto::global_id_param(&({}).class_name, ({}).id, &({app}))", e.code, e.code));
        } else { return None; }
    }
    if parts.len() == 1 { return Some(parts.pop().unwrap()); }
    Some(format!("[{}].join(\":\")", parts.join(", ")))
}

fn resolve_attachment_target(ctx: &SqlLowerCtx<'_>, att_name: &str) -> Option<(String, Option<String>)> {
    for m in &ctx.ir.sql.models {
        if m.attachments.iter().any(|a| a.name == att_name) {
            let has_ua = ctx.ir.sql.schema.as_ref().is_none_or(|s| s.tables.iter().find(|t| t.name == m.table).is_some_and(|t| t.columns.iter().any(|c| c.name == "updated_at")));
            return Some((m.name.clone(), has_ua.then(|| m.table.clone())));
        }
    }
    None
}

fn emit_purge_tx_block(rec_lit: &str, att_lit: &str, id_var: &str) -> String {
    format!(
        "let __v_ids: String = __tx.query_row(\"SELECT COALESCE(group_concat(blob_id), '') FROM active_storage_attachments WHERE record_type = 'ActiveStorage::VariantRecord' AND record_id IN (SELECT id FROM active_storage_variant_records WHERE blob_id IN (SELECT blob_id FROM active_storage_attachments WHERE record_type = ?1 AND record_id = ?2 AND name = ?3))\", rusqlite::params![{rec_lit}, {id_var}, {att_lit}], |r| r.get(0)).map_err(|e| e.to_string())?; let __o_ids: String = __tx.query_row(\"SELECT COALESCE(group_concat(blob_id), '') FROM active_storage_attachments WHERE record_type = ?1 AND record_id = ?2 AND name = ?3\", rusqlite::params![{rec_lit}, {id_var}, {att_lit}], |r| r.get(0)).map_err(|e| e.to_string())?; __tx.execute(\"DELETE FROM active_storage_attachments WHERE record_type = 'ActiveStorage::VariantRecord' AND record_id IN (SELECT id FROM active_storage_variant_records WHERE blob_id IN (SELECT blob_id FROM active_storage_attachments WHERE record_type = ?1 AND record_id = ?2 AND name = ?3))\", rusqlite::params![{rec_lit}, {id_var}, {att_lit}]).map_err(|e| e.to_string())?; __tx.execute(\"DELETE FROM active_storage_variant_records WHERE blob_id IN (SELECT blob_id FROM active_storage_attachments WHERE record_type = ?1 AND record_id = ?2 AND name = ?3)\", rusqlite::params![{rec_lit}, {id_var}, {att_lit}]).map_err(|e| e.to_string())?; if !__v_ids.is_empty() {{ __tx.execute(\"DELETE FROM active_storage_blobs WHERE id IN (SELECT value FROM json_each('[' || ?1 || ']'))\", rusqlite::params![__v_ids]).map_err(|e| e.to_string())?; }} __tx.execute(\"DELETE FROM active_storage_attachments WHERE record_type = ?1 AND record_id = ?2 AND name = ?3\", rusqlite::params![{rec_lit}, {id_var}, {att_lit}]).map_err(|e| e.to_string())?; if !__o_ids.is_empty() {{ __tx.execute(\"DELETE FROM active_storage_blobs WHERE id IN (SELECT value FROM json_each('[' || ?1 || ']'))\", rusqlite::params![__o_ids]).map_err(|e| e.to_string())?; }}"
    )
}

/// Lower `attach(:name, owner_id, stored, fresh:, replace:)` inside a SQLite transaction.
pub(crate) fn lower_attach_sql(ctx: &mut SqlLowerCtx<'_>, pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>, env: &BTreeMap<String, VarType>, pad: &str) -> Option<String> {
    let att_name = prism_util::as_symbol_or_string(&pos[0])?;
    if !ctx.in_tx { return None; }
    let (rec_type, touch_tbl) = resolve_attachment_target(ctx, &att_name)?;
    let rec_id = crate::emit::body_sql_expr::coerce_to_scalar(&crate::emit::body_sql_expr::lower_expr(ctx, &pos[1], env)?, ScalarType::I64);
    let stored = crate::emit::body_sql_expr::lower_expr(ctx, &pos[2], env)?;
    let fresh = kw.get("fresh").and_then(prism_util::as_bool).unwrap_or(false);
    let replace_purge = kw.get("replace").and_then(prism_util::as_symbol_or_string).as_deref() == Some("purge");
    ctx.uses_db = true;
    let rec_lit = crate::emit::body::rust_str(&rec_type);
    let att_lit = crate::emit::body::rust_str(&att_name);
    let del_sql = if replace_purge {
        format!("{} ", emit_purge_tx_block(&rec_lit, &att_lit, "__att_id"))
    } else if fresh {
        String::new()
    } else {
        format!("__tx.execute(\"DELETE FROM active_storage_attachments WHERE record_type = ?1 AND record_id = ?2 AND name = ?3\", rusqlite::params![{rec_lit}, __att_id, {att_lit}]).map_err(|e| e.to_string())?; ")
    };
    let touch_sql = match touch_tbl.as_deref() {
        Some(tbl) if !fresh => format!(" __tx.execute(\"UPDATE {tbl} SET updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now') WHERE id = ?1\", rusqlite::params![__att_id]).map_err(|e| e.to_string())?;"),
        _ => String::new(),
    };
    let core = format!(
        "if let Some(ref __st) = ({}) {{ crate::db::db_note_table_write(u64::MAX); let __att_id: i64 = {rec_id}; {del_sql}__tx.execute(\"INSERT INTO active_storage_blobs (key, filename, content_type, metadata, service_name, byte_size, checksum, created_at) VALUES (?1, ?2, ?3, ?4, 'local', ?5, ?6, strftime('%Y-%m-%d %H:%M:%f', 'now'))\", rusqlite::params![__st.key, __st.filename, __st.content_type, __st.metadata, __st.byte_size, __st.checksum]).map_err(|e| e.to_string())?; __tx.execute(\"INSERT INTO active_storage_attachments (name, record_type, record_id, blob_id, created_at) VALUES (?1, ?2, ?3, (SELECT id FROM active_storage_blobs WHERE key = ?4 LIMIT 1), strftime('%Y-%m-%d %H:%M:%f', 'now'))\", rusqlite::params![{att_lit}, {rec_lit}, __att_id, __st.key]).map_err(|e| e.to_string())?;{touch_sql} }}",
        stored.code
    );
    Some(format!("{pad}{core}\n"))
}

/// Lower `purge(:name, owner_id)` inside a SQLite transaction (touches owner, purges variants + blob rows, keeps disk files).
pub(crate) fn lower_purge_sql(ctx: &mut SqlLowerCtx<'_>, pos: &[ruby_prism::Node<'_>], env: &BTreeMap<String, VarType>, pad: &str) -> Option<String> {
    let att_name = prism_util::as_symbol_or_string(&pos[0])?;
    if !ctx.in_tx { return None; }
    let (rec_type, touch_tbl) = resolve_attachment_target(ctx, &att_name)?;
    let rec_id = crate::emit::body_sql_expr::coerce_to_scalar(&crate::emit::body_sql_expr::lower_expr(ctx, &pos[1], env)?, ScalarType::I64);
    ctx.uses_db = true;
    let rec_lit = crate::emit::body::rust_str(&rec_type);
    let att_lit = crate::emit::body::rust_str(&att_name);
    let touch_sql = match touch_tbl.as_deref() {
        Some(tbl) => format!("__tx.execute(\"UPDATE {tbl} SET updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now') WHERE id = ?1\", rusqlite::params![__att_id]).map_err(|e| e.to_string())?; "),
        None => String::new(),
    };
    let purge_sql = emit_purge_tx_block(&rec_lit, &att_lit, "__att_id");
    Some(format!("{pad}{{ crate::db::db_note_table_write(u64::MAX); let __att_id: i64 = {rec_id}; {touch_sql}{purge_sql} }}\n"))
}
