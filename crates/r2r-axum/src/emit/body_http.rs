//! Shared HTTP body lowering helpers for views, turbo streams, file/data responses, and request builtins.

use crate::emit::body::{parse_status_code, rust_str, split_call_args};
use crate::ir::AxumIr;
use r2r_core::prism_util;
use std::collections::BTreeMap;
use std::fmt::Write as _;

fn lower_str_or_sym(node: &ruby_prism::Node<'_>, lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>) -> Option<String> {
    if let Some(sym) = prism_util::as_symbol(node) {
        return Some(format!("{}.to_string()", rust_str(&sym)));
    }
    lower_str(node)
}

fn lower_opt_str_or_sym(node: &ruby_prism::Node<'_>, lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>) -> Option<Option<String>> {
    if node.as_nil_node().is_some() {
        return Some(None);
    }
    Some(Some(lower_str_or_sym(node, lower_str)?))
}

fn collect_locals_inserts(kw: &BTreeMap<String, ruby_prism::Node<'_>>, lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>) -> Option<Vec<String>> {
    let mut inserts = Vec::new();
    if let Some(lnode) = kw.get("locals") {
        let elems: Vec<_> = if let Some(h) = lnode.as_hash_node() {
            h.elements().iter().collect()
        } else if let Some(kh) = lnode.as_keyword_hash_node() {
            kh.elements().iter().collect()
        } else {
            return None;
        };
        for e in elems {
            let a = e.as_assoc_node()?;
            let key = prism_util::as_symbol_or_string(&a.key())?;
            let val = lower_str(&a.value())?;
            inserts.push(format!("locals.insert({}, {});", rust_str(&key), val));
        }
    }
    Some(inserts)
}

pub(crate) use crate::emit::body_locals::{
    build_locals_block, build_record_locals_block, build_slice_locals_block,
    push_itoa_slice_entry, push_record_dotted_slice_entries, push_record_slice_entries,
};

/// Lowers `render_to_string(...)` with optional pre-lowered `from:` JSON value expression and `locals:` overrides.
pub(crate) fn lower_render_to_string_with_from(
    ir: &AxumIr,
    call: &ruby_prism::CallNode<'_>,
    from_val: Option<String>,
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<String> {
    if call.receiver().is_some() || call.block().is_some() || !ir.has_views() {
        return None;
    }
    let (pos, kw) = split_call_args(call)?;
    let inserts = collect_locals_inserts(&kw, lower_str)?;
    if let Some(partial_node) = kw.get("partial") {
        let partial_name = prism_util::as_symbol_or_string(partial_node)?;
        let call_html = if ir.html.find_partial(&partial_name).is_some() {
            format!("crate::views::render_partial_map_{}(&locals)", r2r_html::sanitize_ident(&partial_name))
        } else {
            format!("crate::views::render_partial({}, &locals).unwrap_or_default()", rust_str(&partial_name))
        };
        return Some(build_locals_block(from_val.as_deref(), &inserts, &call_html));
    }
    let view_node = kw.get("view").or_else(|| kw.get("html")).or_else(|| pos.first())?;
    let view_name = prism_util::as_symbol_or_string(view_node)?;
    let layout_opt = match kw.get("layout") {
        None => "Some(\"\")".to_string(),
        Some(n) if prism_util::as_bool(n) == Some(false) => "Some(\"\")".to_string(),
        Some(n) => format!("Some({})", rust_str(&prism_util::as_symbol_or_string(n)?)),
    };
    let call_html = if ir.html.find_view(&view_name).is_some() {
        format!("crate::views::render_view_{}({layout_opt}, &locals)", r2r_html::sanitize_ident(&view_name))
    } else if ir.html.find_partial(&view_name).is_some() {
        format!("crate::views::render_partial_map_{}(&locals)", r2r_html::sanitize_ident(&view_name))
    } else {
        format!("crate::views::render_view({}, {layout_opt}, &locals).unwrap_or_default()", rust_str(&view_name))
    };
    Some(build_locals_block(from_val.as_deref(), &inserts, &call_html))
}

/// Lowers `render_to_string(...)` for a view or partial into a `String` Rust expression.
pub(crate) fn lower_render_to_string_call(
    ir: &AxumIr,
    call: &ruby_prism::CallNode<'_>,
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<String> {
    let (_, kw) = split_call_args(call)?;
    let from_val = match kw.get("from") {
        Some(fnode) => Some(format!("serde_json::Value::String({})", lower_str(fnode)?)),
        None => None,
    };
    lower_render_to_string_with_from(ir, call, from_val, lower_str)
}

/// Emits a Turbo Stream response expression with `text/vnd.turbo-stream.html; charset=utf-8`.
pub(crate) fn lower_turbo_stream_render(status: u16, body_expr: &str) -> String {
    format!(
        "(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, \"text/vnd.turbo-stream.html; charset=utf-8\")], {body_expr}).into_response()"
    )
}

fn bind_opt_str(bindings: &mut String, var: &str, expr: Option<String>) -> String {
    match expr {
        Some(e) => {
            let _ = write!(bindings, " let {var} = {e};");
            format!("Some(&*{var})")
        }
        None => "None".to_string(),
    }
}

/// Lowers `send_file(path, content_type:, disposition:, filename:, cache_control:, etag:)`.
pub(crate) fn lower_send_file_call(
    call: &ruby_prism::CallNode<'_>,
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<String> {
    if call.receiver().is_some() || call.block().is_some() {
        return None;
    }
    let (pos, kw) = split_call_args(call)?;
    if pos.len() != 1 {
        return None;
    }
    let path_expr = lower_str(&pos[0])?;
    let ct_expr = match kw.get("content_type") {
        Some(n) => lower_str(n)?,
        None => format!("{}.to_string()", rust_str("application/octet-stream")),
    };
    let disp_expr = match kw.get("disposition") { Some(n) => lower_opt_str_or_sym(n, lower_str)?, None => None };
    let fname_expr = match kw.get("filename") { Some(n) => lower_opt_str_or_sym(n, lower_str)?, None => None };
    let cc_expr = match kw.get("cache_control") { Some(n) => lower_opt_str_or_sym(n, lower_str)?, None => None };
    let etag_expr = match kw.get("etag") { Some(n) => lower_opt_str_or_sym(n, lower_str)?, None => None };
    let mut bindings = format!("let __sf_path = {path_expr}; let __sf_ct = {ct_expr};");
    let disp_arg = bind_opt_str(&mut bindings, "__sf_disp", disp_expr);
    let fname_arg = bind_opt_str(&mut bindings, "__sf_fname", fname_expr);
    let cc_arg = bind_opt_str(&mut bindings, "__sf_cc", cc_expr);
    let etag_arg = bind_opt_str(&mut bindings, "__sf_etag", etag_expr);
    Some(format!(
        "{{ {bindings} crate::web_runtime::r2r_send_file(&*__sf_path, &*__sf_ct, {disp_arg}, {fname_arg}, {cc_arg}, {etag_arg}).await }}"
    ))
}

/// Lowers `send_data(data, content_type:, disposition:, filename:, status:)`.
pub(crate) fn lower_send_data_call(
    call: &ruby_prism::CallNode<'_>,
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<String> {
    if call.receiver().is_some() || call.block().is_some() {
        return None;
    }
    let (pos, kw) = split_call_args(call)?;
    if pos.len() != 1 {
        return None;
    }
    let data_expr = lower_str(&pos[0])?;
    let ct_expr = match kw.get("content_type") {
        Some(n) => lower_str(n)?,
        None => format!("{}.to_string()", rust_str("application/octet-stream")),
    };
    let disp_expr = match kw.get("disposition") { Some(n) => lower_opt_str_or_sym(n, lower_str)?, None => None };
    let fname_expr = match kw.get("filename") { Some(n) => lower_opt_str_or_sym(n, lower_str)?, None => None };
    let status = match kw.get("status") {
        Some(n) => parse_status_code(n)?,
        None => 200,
    };
    let mut bindings = format!("let __sd_data = {data_expr}; let __sd_ct = {ct_expr};");
    let disp_arg = bind_opt_str(&mut bindings, "__sd_disp", disp_expr);
    let fname_arg = bind_opt_str(&mut bindings, "__sd_fname", fname_expr);
    Some(format!(
        "{{ {bindings} crate::web_runtime::r2r_send_data(__sd_data, &*__sd_ct, {disp_arg}, {fname_arg}, {status}) }}"
    ))
}

/// Wraps an `axum::response::Response` expression to insert all `headers: { ... }` entries.
pub(crate) fn lower_response_headers_wrap(
    resp_expr: &str,
    headers_node: &ruby_prism::Node<'_>,
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<String> {
    let elems: Vec<_> = if let Some(h) = headers_node.as_hash_node() {
        h.elements().iter().collect()
    } else if let Some(kh) = headers_node.as_keyword_hash_node() {
        kh.elements().iter().collect()
    } else {
        return None;
    };
    if elems.is_empty() {
        return Some(resp_expr.to_string());
    }
    let mut inserts = String::new();
    for e in elems {
        let a = e.as_assoc_node()?;
        let k_expr = if let Some(k) = prism_util::as_symbol_or_string(&a.key()) {
            format!("{}.to_string()", rust_str(&k))
        } else {
            lower_str(&a.key())?
        };
        let v_expr = lower_str(&a.value())?;
        let _ = write!(
            inserts,
            " let __hdr_k = {k_expr}; let __hdr_v = {v_expr}; if let (Ok(__hn), Ok(__hv)) = (axum::http::header::HeaderName::from_bytes(__hdr_k.as_bytes()), axum::http::header::HeaderValue::from_str(&*__hdr_v)) {{ __resp.headers_mut().insert(__hn, __hv); }}"
        );
    }
    Some(format!("{{ let mut __resp = {resp_expr};{inserts} __resp }}"))
}

/// Lowers numeric `crc32(x)` to an `i64` Rust expression.
pub(crate) fn lower_http_builtin_i64(
    call: &ruby_prism::CallNode<'_>,
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<String> {
    if call.receiver().is_some() || call.block().is_some() {
        return None;
    }
    if std::str::from_utf8(call.name().as_slice()).ok()? != "crc32" {
        return None;
    }
    let (pos, kw) = split_call_args(call)?;
    if pos.len() != 1 || !kw.is_empty() {
        return None;
    }
    let arg = lower_str(&pos[0])?;
    Some(format!("crate::web_runtime::r2r_crc32(&({arg}))"))
}

/// Lowers HTTP string builtins (`crc32`, `qr_code_svg`, `urlsafe_decode64`, `request_ip`, `user_agent`, `request_base_url`).
pub(crate) fn lower_http_builtin_str(
    call: &ruby_prism::CallNode<'_>,
    trust_forwarded_for: bool,
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<(String, bool)> {
    if call.receiver().is_some() || call.block().is_some() {
        return None;
    }
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    if !kw.is_empty() {
        return None;
    }
    match cname {
        "crc32" if pos.len() == 1 => Some((
            format!("crate::web_runtime::r2r_crc32(&({})).to_string()", lower_str(&pos[0])?),
            false,
        )),
        "qr_code_svg" if pos.len() == 1 => Some((
            format!("crate::web_runtime::r2r_qr_code_svg(&({})).unwrap_or_default()", lower_str(&pos[0])?),
            false,
        )),
        "urlsafe_decode64" if pos.len() == 1 => Some((
            format!("crate::web_runtime::r2r_urlsafe_decode64(&({})).unwrap_or_default()", lower_str(&pos[0])?),
            false,
        )),
        "request_ip" if pos.is_empty() => Some((request_ip_expr(trust_forwarded_for), true)),
        "user_agent" if pos.is_empty() => Some((
            "headers.get(axum::http::header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_string).unwrap_or_default()".to_string(),
            true,
        )),
        "browser_name" | "browser_os" => crate::emit::user_agent::lower_user_agent_str(cname, &pos, lower_str),
        "request_base_url" if pos.is_empty() => Some((
            "{ let __proto = headers.get(\"x-forwarded-proto\").and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()).unwrap_or(\"http\"); let __host = headers.get(axum::http::header::HOST).and_then(|v| v.to_str().ok()).map(str::trim).unwrap_or(\"\"); if __host.is_empty() { String::new() } else { format!(\"{__proto}://{__host}\") } }".to_string(),
            true,
        )),
        "action_text_html" if pos.len() == 1 => Some((
            format!("crate::sanitizer::action_text_html(&({}))", lower_str(&pos[0])?),
            false,
        )),
        "plain_text" if pos.len() == 1 => Some((
            format!("crate::sanitizer::plain_text(&({}))", lower_str(&pos[0])?),
            false,
        )),
        "sanitize_html" if pos.len() == 1 => Some((
            format!("crate::sanitizer::sanitize_default(&({}))", lower_str(&pos[0])?),
            false,
        )),
        "sanitize_html" if pos.len() == 2 => {
            let profile = prism_util::as_symbol_or_string(&pos[1])?;
            let pident = r2r_html::sanitize_ident(&profile);
            Some((
                format!("crate::sanitizer::sanitize_profile_{pident}(&({}), \"\", \"\")", lower_str(&pos[0])?),
                false,
            ))
        }
        _ => None,
    }
}

/// Lowers `recv.replace(old, new)` / `recv.gsub(old, new)` to `.replace(old.as_str(), new.as_str())`.
pub(crate) fn lower_string_replace_call(
    recv_expr: &str,
    call: &ruby_prism::CallNode<'_>,
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<String> {
    if call.block().is_some() {
        return None;
    }
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    if !matches!(cname, "replace" | "gsub") {
        return None;
    }
    let (pos, kw) = split_call_args(call)?;
    if pos.len() != 2 || !kw.is_empty() {
        return None;
    }
    let old_expr = lower_str(&pos[0])?;
    let new_expr = lower_str(&pos[1])?;
    Some(format!("({recv_expr}).replace(({old_expr}).as_str(), ({new_expr}).as_str())"))
}

/// Shared Rust expression extracting client IP from `headers` honoring `trust_forwarded_for`.
pub(crate) fn request_ip_expr(trust_forwarded_for: bool) -> String {
    if trust_forwarded_for {
        "{ let __xff = headers.get(\"x-forwarded-for\").and_then(|v| v.to_str().ok()).and_then(|s| s.split(',').next()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string); __xff.or_else(|| headers.get(\"x-real-ip\").and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)).unwrap_or_else(|| \"127.0.0.1\".to_string()) }".to_string()
    } else {
        "{ let __real = headers.get(\"x-real-ip\").and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string); __real.or_else(|| headers.get(\"x-forwarded-for\").and_then(|v| v.to_str().ok()).and_then(|s| s.split(',').next()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)).unwrap_or_else(|| \"127.0.0.1\".to_string()) }".to_string()
    }
}

/// Lowers request boolean predicate builtins returning `(cond_expr, needs_headers, needs_format)`.
pub(crate) fn lower_http_cond_builtin(name: &str) -> Option<(String, bool, bool)> {
    match name {
        "turbo_frame_request?" => Some(("headers.contains_key(\"turbo-frame\")".to_string(), true, false)),
        "turbo_stream_request?" => Some(("__req_format == \"turbo_stream\"".to_string(), true, true)),
        _ => None,
    }
}

/// Lowers browser boolean builtins (`browser_modern?`, `browser_ios?`, `browser_android?`) with 0 or 1 arg.
pub(crate) fn lower_http_builtin_bool(
    call: &ruby_prism::CallNode<'_>,
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<(String, bool)> {
    crate::emit::user_agent::lower_user_agent_bool(call, lower_str)
}
