//! Rails 7 cookie, signed ID, GlobalID, Turbo stream, bcrypt, and ActionCable body lowering helpers.

use crate::emit::body::{embedded_file_const, parse_status_code, rust_str, split_call_args};
use crate::emit::body_web::{
    lower_json_expr, lower_string_expr, lower_value_expr, WType, WebCtx,
};
use r2r_core::prism_util;
use std::collections::BTreeMap;

/// 20-year Rails permanent cookie duration (`20 * 31_556_952` seconds).
pub const RAILS_PERMANENT_MAX_AGE_SECS: u64 = 631_139_040;

/// Return `true` when `b` invokes any Rails crypto, bcrypt, or ActionCable helper.
pub(crate) fn body_uses_rails_or_cable(b: &str) -> bool {
    b.contains("rails_signed_id_for")
        || b.contains("find_signed")
        || b.contains("rails_signed_global_id")
        || b.contains("find_rails_signed_global_id")
        || b.contains("turbo_signed_stream_name")
        || b.contains("global_id_param")
        || b.contains("bcrypt_hash")
        || b.contains("bcrypt_verify")
        || b.contains("Bcrypt.")
        || b.contains("broadcast(")
        || b.contains("broadcast_")
        || b.contains("cable_subscribers?")
        || b.contains("close_remote_connections")
        || b.contains("json_object(")
        || b.contains("active_storage_")
        || b.contains("inline_disposition(")
        || b.contains("image_variant(")
        || b.contains("opengraph_unfurl(")
        || b.contains("file_path(")
        || crate::emit::cp5c_body::body_uses_cp5c(b)
        || crate::emit::i18n::body_uses_i18n(b)
}

fn normalize_cookie_format(raw: &str) -> &'static str {
    match raw.to_ascii_lowercase().as_str() {
        "rails7" | "rails" => "rails7",
        _ => "hmac",
    }
}

/// Lower `set_cookie(name, value, ...)` including `permanent: true` and per-call `format:`.
pub(crate) fn lower_set_cookie(
    ctx: &mut WebCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    indent: usize,
) -> Option<String> {
    if pos.len() != 2 {
        return None;
    }
    let name = prism_util::as_symbol_or_string(&pos[0])?;
    let val = lower_string_expr(ctx, &pos[1])?;
    let http_only = kw.get("http_only").and_then(prism_util::as_bool).unwrap_or(true);
    let secure = kw.get("secure").and_then(prism_util::as_bool).unwrap_or(false);
    let encrypted = kw.get("encrypted").and_then(prism_util::as_bool).unwrap_or(false);
    let signed = if encrypted {
        false
    } else {
        kw.get("signed").and_then(prism_util::as_bool).unwrap_or(true)
    };
    let permanent = kw.get("permanent").and_then(prism_util::as_bool).unwrap_or(false);
    let same_site = kw
        .get("same_site")
        .and_then(prism_util::as_symbol_or_string)
        .map(|s| match s.to_ascii_lowercase().as_str() {
            "strict" => "Strict",
            "none" => "None",
            _ => "Lax",
        })
        .unwrap_or("Lax");
    let ma_code = match kw
        .get("max_age")
        .and_then(|n| {
            prism_util::as_i64(n).or_else(|| {
                r2r_core::parse_duration_node(n)
                    .ok()
                    .flatten()
                    .and_then(|d| d.secs_exact())
            })
        })
        .map(|n| n.max(0) as u64)
        .or_else(|| permanent.then_some(RAILS_PERMANENT_MAX_AGE_SECS))
    {
        Some(v) => format!("Some({v})"),
        None => "None".to_string(),
    };
    ctx.f.bag = true;
    let pad = " ".repeat(indent);
    let opts = format!(
        "&crate::web_runtime::CookieOptions {{ http_only: {http_only}, same_site: {}, secure: {secure}, max_age: {ma_code}, path: \"/\" }}",
        rust_str(same_site)
    );
    if let Some(fmt) = kw.get("format").and_then(prism_util::as_symbol_or_string) {
        let fmt_norm = normalize_cookie_format(&fmt);
        return Some(format!(
            "{pad}__web_bag.set_cookie_with_format({}, &({val}), {signed}, {encrypted}, {}, {opts});",
            rust_str(&name),
            rust_str(fmt_norm),
        ));
    }
    Some(format!(
        "{pad}__web_bag.set_cookie({}, &({val}), {signed}, {encrypted}, {opts});",
        rust_str(&name),
    ))
}

/// Lower `cookie(name, signed:?, format:?)` with optional per-call format override.
pub(crate) fn lower_cookie_read(
    ctx: &mut WebCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
) -> Option<(String, WType)> {
    if pos.len() != 1 {
        return None;
    }
    ctx.f.headers = true;
    let name = prism_util::as_symbol_or_string(&pos[0])?;
    let signed = kw.get("signed").and_then(prism_util::as_bool).unwrap_or(true);
    if let Some(fmt) = kw.get("format").and_then(prism_util::as_symbol_or_string) {
        let fmt_norm = normalize_cookie_format(&fmt);
        return Some((
            format!(
                "crate::web_runtime::read_cookie_with_format(&headers, {}, {signed}, {})",
                rust_str(&name),
                rust_str(fmt_norm),
            ),
            WType::OptStr,
        ));
    }
    Some((
        format!("crate::web_runtime::read_cookie(&headers, {}, {signed})", rust_str(&name)),
        WType::OptStr,
    ))
}

pub(crate) fn lower_i64_expr(ctx: &mut WebCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(secs) = r2r_core::parse_duration_node(node)
        .ok()
        .flatten()
        .and_then(|d| d.secs_exact())
    {
        return Some(format!("{secs}_i64"));
    }
    let (expr, ty) = lower_value_expr(ctx, node)?;
    Some(match ty {
        WType::Int => expr,
        WType::OptInt => format!("({expr}).unwrap_or(0_i64)"),
        WType::Str => format!("({expr}).parse::<i64>().unwrap_or(0_i64)"),
        WType::OptStr => format!("({expr}).as_deref().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0_i64)"),
        _ => return None,
    })
}

fn lower_secret_bytes(ctx: &mut WebCtx<'_>, node: Option<&ruby_prism::Node<'_>>) -> Option<String> {
    if let Some(n) = node {
        if let Some(sym) = prism_util::as_symbol(n) {
            if let Some(s) = ctx.ir.settings.iter().find(|x| x.name == sym) {
                let def = match s.default.as_deref() {
                    Some(d) => format!("Some({})", rust_str(d)),
                    None => "None".to_string(),
                };
                return Some(format!(
                    "crate::rails_crypto::setting_secret_bytes({}, {def})",
                    rust_str(&s.env),
                ));
            }
        }
        let expr = lower_string_expr(ctx, n)?;
        return Some(format!("({expr}).into_bytes()"));
    }
    let (env, def) = ctx.ir.resolved_secret_env();
    let def_code = match def {
        Some(d) => format!("Some({})", rust_str(d)),
        None => "None".to_string(),
    };
    Some(format!(
        "crate::rails_crypto::setting_secret_bytes({}, {def_code})",
        rust_str(env),
    ))
}

fn lower_join_stream(ctx: &mut WebCtx<'_>, pos: &[ruby_prism::Node<'_>]) -> Option<String> {
    if pos.is_empty() {
        return None;
    }
    if pos.len() == 1 {
        return lower_string_expr(ctx, &pos[0]);
    }
    let mut parts = Vec::with_capacity(pos.len());
    for p in pos {
        parts.push(lower_string_expr(ctx, p)?);
    }
    Some(format!("[{}].join(\":\")", parts.join(", ")))
}

fn lower_json_payload_str(ctx: &mut WebCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    if node.as_hash_node().is_some() || node.as_keyword_hash_node().is_some() || node.as_array_node().is_some() {
        return Some(format!("({}).to_string()", lower_json_expr(ctx, node)?));
    }
    lower_string_expr(ctx, node)
}

/// Lower ActionCable broadcast/disconnect statements and `set_cookie` inside route bodies.
pub(crate) fn lower_rails_stmt(
    ctx: &mut WebCtx<'_>,
    cname: &str,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    indent: usize,
) -> Option<String> {
    if cname == "set_cookie" {
        return lower_set_cookie(ctx, pos, kw, indent);
    }
    if cname == "headers" {
        return crate::emit::cp5c_body::lower_web_headers_stmt(ctx, pos, kw, indent);
    }
    if !ctx.ir.has_cable() {
        return None;
    }
    let pad = " ".repeat(indent);
    match cname {
        "broadcast" if pos.len() == 2 => {
            let stream = lower_string_expr(ctx, &pos[0])?;
            let payload = lower_json_payload_str(ctx, &pos[1])?;
            Some(format!("{pad}crate::cable::broadcast(&({stream}), {payload});"))
        }
        "broadcast_turbo" if !pos.is_empty() => {
            let stream = lower_join_stream(ctx, pos)?;
            let action = kw.get("action").and_then(|n| lower_string_expr(ctx, n))?;
            let target = kw.get("target").and_then(|n| lower_string_expr(ctx, n))?;
            let html = kw
                .get("html")
                .and_then(|n| lower_string_expr(ctx, n))
                .unwrap_or_else(|| "String::new()".to_string());
            let ms = kw.get("maintain_scroll").and_then(prism_util::as_bool).unwrap_or(false);
            Some(format!(
                "{pad}crate::cable::broadcast_turbo(&({stream}), &({action}), &({target}), &({html}), {ms});"
            ))
        }
        "broadcast_append_to"
        | "broadcast_prepend_to"
        | "broadcast_replace_to"
        | "broadcast_update_to"
        | "broadcast_remove_to"
            if !pos.is_empty() =>
        {
            let act = cname.trim_start_matches("broadcast_").trim_end_matches("_to");
            let stream = lower_join_stream(ctx, pos)?;
            let target = kw.get("target").and_then(|n| lower_string_expr(ctx, n))?;
            let html = kw
                .get("html")
                .and_then(|n| lower_string_expr(ctx, n))
                .unwrap_or_else(|| "String::new()".to_string());
            let ms = kw.get("maintain_scroll").and_then(prism_util::as_bool).unwrap_or(false);
            Some(format!(
                "{pad}crate::cable::broadcast_turbo(&({stream}), {}, &({target}), &({html}), {ms});",
                rust_str(act),
            ))
        }
        "close_remote_connections" if pos.len() == 1 => {
            let ukey = lower_string_expr(ctx, &pos[0])?;
            let reconnect = kw.get("reconnect").and_then(prism_util::as_bool).unwrap_or(true);
            Some(format!("{pad}crate::cable::close_remote_connections(&({ukey}), {reconnect});"))
        }
        _ => None,
    }
}

/// Lower `Bcrypt.hash` and `Bcrypt.verify` module calls.
pub(crate) fn lower_bcrypt_receiver_call(
    ctx: &mut WebCtx<'_>,
    recv: &ruby_prism::Node<'_>,
    cname: &str,
    pos: &[ruby_prism::Node<'_>],
) -> Option<(String, WType)> {
    if let Some(req) = crate::emit::cp5c_body::lower_web_request_call(ctx, recv, cname, pos) {
        return Some(req);
    }
    let cnst = recv.as_constant_read_node()?;
    if cnst.name().as_slice() == b"I18n" && matches!(cname, "t" | "l") {
        return crate::emit::i18n::lower_web_i18n_call(ctx, cname, pos, &BTreeMap::new());
    }
    if cnst.name().as_slice() != b"Bcrypt" {
        return None;
    }
    match cname {
        "hash" if pos.len() == 1 => Some((
            format!(
                "crate::rails_crypto::bcrypt_hash(&({})).await.unwrap_or_default()",
                lower_string_expr(ctx, &pos[0])?,
            ),
            WType::Str,
        )),
        "verify" if pos.len() == 2 => Some((
            format!(
                "crate::rails_crypto::bcrypt_verify(&({}), &({})).await",
                lower_string_expr(ctx, &pos[0])?,
                lower_string_expr(ctx, &pos[1])?,
            ),
            WType::Bool,
        )),
        _ => None,
    }
}

/// Lower Rails signed IDs, GlobalIDs, Turbo streams, bcrypt, cable queries, and `json_object`.
pub(crate) fn lower_rails_call_value(
    ctx: &mut WebCtx<'_>,
    cname: &str,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
) -> Option<(String, WType)> {
    if let Some(value) = crate::emit::cp5c_body::lower_value(ctx, cname, pos, kw) {
        return Some(value);
    }
    if let Some(i18n_val) = crate::emit::i18n::lower_web_i18n_call(ctx, cname, pos, kw) {
        return Some(i18n_val);
    }
    match cname {
        "rails_signed_id_for" if pos.len() == 1 => {
            let id = lower_i64_expr(ctx, &pos[0])?;
            let purpose = kw
                .get("purpose")
                .and_then(|n| lower_string_expr(ctx, n))
                .unwrap_or_else(|| "String::new()".to_string());
            let secret = lower_secret_bytes(ctx, kw.get("secret"))?;
            if let Some(exp_node) = kw.get("expires_in") {
                let exp = lower_i64_expr(ctx, exp_node)?;
                return Some((
                    format!("crate::rails_crypto::rails_signed_id_for_expiring(&({secret}), {id}, &({purpose}), {exp})"),
                    WType::Str,
                ));
            }
            Some((
                format!("crate::rails_crypto::rails_signed_id_for(&({secret}), {id}, &({purpose}))"),
                WType::Str,
            ))
        }
        "find_signed" if pos.len() == 1 => {
            let tok = lower_string_expr(ctx, &pos[0])?;
            let purpose = kw
                .get("purpose")
                .and_then(|n| lower_string_expr(ctx, n))
                .unwrap_or_else(|| "String::new()".to_string());
            let secret = lower_secret_bytes(ctx, kw.get("secret"))?;
            let check_exp = kw.get("check_expiry").and_then(prism_util::as_bool).unwrap_or(false);
            Some((
                format!("crate::rails_crypto::find_signed(&({secret}), &({tok}), &({purpose}), {check_exp})"),
                WType::OptInt,
            ))
        }
        "find_signed!" if pos.len() == 1 => {
            let tok = lower_string_expr(ctx, &pos[0])?;
            let purpose = kw
                .get("purpose")
                .and_then(|n| lower_string_expr(ctx, n))
                .unwrap_or_else(|| "String::new()".to_string());
            let secret = lower_secret_bytes(ctx, kw.get("secret"))?;
            let check_exp = kw.get("check_expiry").and_then(prism_util::as_bool).unwrap_or(false);
            Some((
                format!(
                    "match crate::rails_crypto::find_signed(&({secret}), &({tok}), &({purpose}), {check_exp}) {{ Some(__id) => __id, None => return axum::http::StatusCode::NOT_FOUND.into_response() }}"
                ),
                WType::Int,
            ))
        }
        "rails_signed_global_id" if pos.len() == 2 => {
            let model = lower_string_expr(ctx, &pos[0])?;
            let id = lower_i64_expr(ctx, &pos[1])?;
            let app = lower_string_expr(ctx, kw.get("app")?)?;
            let purpose = kw
                .get("purpose")
                .and_then(|n| lower_string_expr(ctx, n))
                .unwrap_or_else(|| "\"default\".to_string()".to_string());
            let secret = lower_secret_bytes(ctx, kw.get("secret"))?;
            Some((
                format!(
                    "crate::rails_crypto::rails_signed_global_id(&({secret}), &({model}), {id}, &({app}), &({purpose}))"
                ),
                WType::Str,
            ))
        }
        "find_rails_signed_global_id" if pos.len() == 1 => {
            let tok = lower_string_expr(ctx, &pos[0])?;
            let purpose = kw
                .get("purpose")
                .and_then(|n| lower_string_expr(ctx, n))
                .unwrap_or_else(|| "\"default\".to_string()".to_string());
            let secret = lower_secret_bytes(ctx, kw.get("secret"))?;
            Some((
                format!(
                    "crate::rails_crypto::find_rails_signed_global_id(&({secret}), &({tok}), &({purpose})).map(|(__a, __m, __id)| format!(\"gid://{{__a}}/{{__m}}/{{__id}}\"))"
                ),
                WType::OptStr,
            ))
        }
        "turbo_signed_stream_name" if !pos.is_empty() => {
            let mut parts = Vec::with_capacity(pos.len());
            for p in pos {
                parts.push(lower_string_expr(ctx, p)?);
            }
            let secret = lower_secret_bytes(ctx, kw.get("secret"))?;
            Some((
                format!(
                    "crate::rails_crypto::turbo_signed_stream_name(&({secret}), &[{}])",
                    parts.join(", "),
                ),
                WType::Str,
            ))
        }
        "global_id_param" if pos.len() == 2 => {
            let model = lower_string_expr(ctx, &pos[0])?;
            let id = lower_i64_expr(ctx, &pos[1])?;
            let app = lower_string_expr(ctx, kw.get("app")?)?;
            Some((
                format!("crate::rails_crypto::global_id_param(&({model}), {id}, &({app}))"),
                WType::Str,
            ))
        }
        "bcrypt_hash" if pos.len() == 1 => Some((
            format!(
                "crate::rails_crypto::bcrypt_hash(&({})).await.unwrap_or_default()",
                lower_string_expr(ctx, &pos[0])?,
            ),
            WType::Str,
        )),
        "bcrypt_verify" if pos.len() == 2 => Some((
            format!(
                "crate::rails_crypto::bcrypt_verify(&({}), &({})).await",
                lower_string_expr(ctx, &pos[0])?,
                lower_string_expr(ctx, &pos[1])?,
            ),
            WType::Bool,
        )),
        "cable_subscribers?" if pos.len() == 1 && ctx.ir.has_cable() => Some((
            format!("crate::cable::cable_subscribers(&({}))", lower_string_expr(ctx, &pos[0])?),
            WType::Bool,
        )),
        "json_object" => {
            if let Some(p0) = pos.first() {
                return Some((format!("({}).to_string()", lower_json_expr(ctx, p0)?), WType::Str));
            }
            if !kw.is_empty() {
                let mut kvs = Vec::with_capacity(kw.len());
                for (k, v) in kw {
                    kvs.push(format!("{}: {}", rust_str(k), lower_json_expr(ctx, v)?));
                }
                return Some((
                    format!("serde_json::json!({{ {} }}).to_string()", kvs.join(", ")),
                    WType::Str,
                ));
            }
            Some(("\"{}\".to_string()".to_string(), WType::Str))
        }
        _ => lower_cp5a_call_value(ctx, cname, pos, kw),
    }
}

/// Lower `head(...)` supporting both literal/symbol status codes and dynamic `i64` expressions.
pub(crate) fn lower_head_status(ctx: &mut WebCtx<'_>, arg: Option<&ruby_prism::Node<'_>>) -> Option<String> {
    let code_expr = match arg {
        None => "204_u16".to_string(),
        Some(n) => match parse_status_code(n) {
            Some(c) => format!("{c}_u16"),
            None => format!("u16::try_from({}).unwrap_or(204)", lower_i64_expr(ctx, n)?),
        },
    };
    Some(format!("axum::http::StatusCode::from_u16({code_expr}).unwrap_or(axum::http::StatusCode::NO_CONTENT).into_response()"))
}

/// Lower `layout:` option for `render`, applying `set :turbo_frame_layout` unless `frame_layout: false`.
pub(crate) fn lower_render_layout_opt(ctx: &mut WebCtx<'_>, kw: &BTreeMap<String, ruby_prism::Node<'_>>) -> Option<String> {
    let frame_opt_out = kw.get("frame_layout").and_then(prism_util::as_bool) == Some(false);
    match kw.get("layout") {
        None => match ctx.ir.turbo_frame_layout.as_deref() {
            Some(fl) if !frame_opt_out => {
                ctx.f.headers = true;
                Some(format!("if headers.contains_key(\"turbo-frame\") {{ Some({}) }} else {{ None }}", rust_str(fl)))
            }
            _ => Some("None".to_string()),
        },
        Some(n) if prism_util::as_bool(n) == Some(false) => Some("Some(\"\")".to_string()),
        Some(n) => Some(format!("Some({})", rust_str(&prism_util::as_symbol_or_string(n)?))),
    }
}

/// Lower method calls (including safe-navigation `&.`) on a `WType::SokuryuUpload` local.
pub(crate) fn lower_sokuryu_upload_call(
    ctx: &mut WebCtx<'_>,
    ident: &str,
    cname: &str,
    pos: &[ruby_prism::Node<'_>],
) -> Option<(String, WType)> {
    match cname {
        "filename" if pos.is_empty() => Some((format!("{ident}.as_ref().map(|u| u.filename.clone())"), WType::OptStr)),
        "content_type" if pos.is_empty() => Some((format!("{ident}.as_ref().map(|u| u.content_type.clone())"), WType::OptStr)),
        "metadata" if pos.is_empty() => Some((format!("{ident}.as_ref().map(|u| u.metadata.clone())"), WType::OptStr)),
        "checksum" if pos.is_empty() => Some((format!("{ident}.as_ref().map(|u| u.checksum.clone())"), WType::OptStr)),
        "size" if pos.is_empty() => Some((format!("{ident}.as_ref().map(|u| u.size)"), WType::OptInt)),
        "store" if pos.len() == 1 => {
            let root = lower_string_expr(ctx, &pos[0])?;
            Some((format!("{ident}.as_ref().map(|u| u.store(&({root}))).unwrap_or_default()"), WType::Str))
        }
        "nil?" if pos.is_empty() => Some((format!("{ident}.is_none()"), WType::Bool)),
        "present?" if pos.is_empty() => Some((format!("{ident}.is_some()"), WType::Bool)),
        _ => None,
    }
}

fn lower_cp5a_call_value(
    ctx: &mut WebCtx<'_>,
    cname: &str,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
) -> Option<(String, WType)> {
    match cname {
        "active_storage_blob_id" if pos.len() == 1 => {
            let (id, sec) = (lower_i64_expr(ctx, &pos[0])?, lower_secret_bytes(ctx, kw.get("secret"))?);
            Some((format!("crate::active_storage::active_storage_blob_id(&({sec}), {id})"), WType::Str))
        }
        "active_storage_variation" if pos.len() == 1 || pos.len() == 3 => {
            let (fmt, sec) = (lower_string_expr(ctx, &pos[0])?, lower_secret_bytes(ctx, kw.get("secret"))?);
            let (w, h) = if let Some(arr) = kw.get("resize_to_limit").and_then(|n| n.as_array_node()) {
                let elems: Vec<_> = arr.elements().iter().collect();
                if elems.len() != 2 { return None; }
                (lower_i64_expr(ctx, &elems[0])?, lower_i64_expr(ctx, &elems[1])?)
            } else if pos.len() == 3 {
                (lower_i64_expr(ctx, &pos[1])?, lower_i64_expr(ctx, &pos[2])?)
            } else {
                return None;
            };
            Some((format!("crate::active_storage::active_storage_variation(&({sec}), &({fmt}), ({w}) as u32, ({h}) as u32)"), WType::Str))
        }
        "active_storage_verified_id" if pos.len() == 1 => {
            let (tok, sec) = (lower_string_expr(ctx, &pos[0])?, lower_secret_bytes(ctx, kw.get("secret"))?);
            Some((format!("crate::active_storage::active_storage_verified_id(&({sec}), &({tok}))"), WType::OptInt))
        }
        "active_storage_verified_key" if pos.len() == 1 => {
            let (tok, sec) = (lower_string_expr(ctx, &pos[0])?, lower_secret_bytes(ctx, kw.get("secret"))?);
            Some((format!("crate::active_storage::active_storage_verified_key(&({sec}), &({tok}))"), WType::OptStr))
        }
        "active_storage_disk_path" if pos.len() == 3 => {
            let (k, f, ct) = (lower_string_expr(ctx, &pos[0])?, lower_string_expr(ctx, &pos[1])?, lower_string_expr(ctx, &pos[2])?);
            let sec = lower_secret_bytes(ctx, kw.get("secret"))?;
            Some((format!("crate::active_storage::active_storage_disk_path(&({sec}), &({k}), &({f}), &({ct}))"), WType::Str))
        }
        "active_storage_direct_upload_url" if pos.len() == 4 => {
            let (k, ct, sz, cs) = (lower_string_expr(ctx, &pos[0])?, lower_string_expr(ctx, &pos[1])?, lower_i64_expr(ctx, &pos[2])?, lower_string_expr(ctx, &pos[3])?);
            let sec = lower_secret_bytes(ctx, kw.get("secret"))?;
            Some((format!("crate::active_storage::active_storage_direct_upload_url(&({sec}), &({k}), &({ct}), {sz}, &({cs}))"), WType::Str))
        }
        "active_storage_disk_upload" if pos.len() == 2 => {
            let (tok, root, sec) = (lower_string_expr(ctx, &pos[0])?, lower_string_expr(ctx, &pos[1])?, lower_secret_bytes(ctx, kw.get("secret"))?);
            ctx.f.headers = true; ctx.f.raw_body = true;
            Some((format!("crate::active_storage::active_storage_disk_upload(&({sec}), &({tok}), &({root}), headers.get(\"content-type\").and_then(|v| v.to_str().ok()), headers.get(\"content-length\").and_then(|v| v.to_str().ok()), &raw_body).await"), WType::Int))
        }
        "active_storage_key" if pos.is_empty() => Some(("crate::active_storage::active_storage_key()".to_string(), WType::Str)),
        "inline_disposition" if pos.len() == 1 => Some((format!("crate::active_storage::inline_disposition(&({}))", lower_string_expr(ctx, &pos[0])?), WType::Str)),
        "image_variant" if pos.len() == 4 => {
            let (p, f, w, h) = (lower_string_expr(ctx, &pos[0])?, lower_string_expr(ctx, &pos[1])?, lower_i64_expr(ctx, &pos[2])?, lower_i64_expr(ctx, &pos[3])?);
            Some((format!("crate::image_variant::image_variant(&({p}), &({f}), {w}, {h}).await"), WType::SokuryuUpload))
        }
        "opengraph_unfurl" if pos.len() == 1 => Some((format!("crate::opengraph::opengraph_unfurl(&({})).await", lower_string_expr(ctx, &pos[0])?), WType::OptStr)),
        "file_path" if pos.len() == 1 => {
            let sym = prism_util::as_symbol_or_string(&pos[0])?;
            ctx.ir.embedded_files.iter().any(|ef| ef.as_name == sym).then(|| (format!("{}_PATH.to_string()", embedded_file_const(&sym)), WType::Str))
        }
        _ => None,
    }
}

/// Helper used by `body_web` when parsing `call` arguments cleanly.
#[allow(dead_code)]
pub(crate) fn has_kw_args(call: &ruby_prism::CallNode<'_>) -> bool {
    split_call_args(call).is_some_and(|(_, kw)| !kw.is_empty())
}
