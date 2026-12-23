use crate::emit_helpers::{as_str_ref, html_escape_static, rust_byte_slice_lit, scan_loop_meta_usage, LoopMetaUsage};
use crate::ir::{AttrSegment, BlockTagAttr, BlockTagKind, FormContext, HtmlIr, SignedHelperKind, TemplateNode};
use crate::template::unquote_literal;
use crate::template_block_tags::signed_helper_var;

/// Resolves a secret setting symbol name to `(ENV_VAR, default_value)` using `ir.options.secret_settings`.
pub(crate) fn resolve_secret_setting(ir: &HtmlIr, secret: &str) -> (String, Option<String>) {
    if let Some((env_name, def)) = ir.options.secret_settings.get(secret) {
        return (env_name.clone(), def.clone());
    }
    (secret.to_ascii_uppercase(), None)
}

pub(crate) fn push_lit_pub(target: &str, pad: &str, is_bytes: bool, s: &str, out: &mut Vec<String>) {
    push_lit(target, pad, is_bytes, s, out);
}

pub(crate) fn push_esc_pub(target: &str, pad: &str, is_bytes: bool, arg: &str, out: &mut Vec<String>) {
    push_esc(target, pad, is_bytes, arg, out);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_attr_list_pub<F>(ir: &HtmlIr, attrs: &[BlockTagAttr], target: &str, pad: &str, is_bytes: bool, static_buf: &mut String, out: &mut Vec<String>, resolve: &mut F) where F: FnMut(&str, bool) -> (String, bool) {
    emit_attr_list(ir, attrs, target, pad, is_bytes, static_buf, out, resolve);
}

fn push_lit(target: &str, pad: &str, is_bytes: bool, s: &str, out: &mut Vec<String>) {
    if s.is_empty() { return; }
    if is_bytes {
        out.push(format!("{pad}{target}.push_bytes({});", rust_byte_slice_lit(s)));
    } else {
        out.push(format!("{pad}{target}.push_str({s:?});"));
    }
}

fn push_esc(target: &str, pad: &str, is_bytes: bool, arg: &str, out: &mut Vec<String>) {
    if is_bytes {
        out.push(format!("{pad}write_escaped_html_bytes({target}, {arg});"));
    } else {
        out.push(format!("{pad}write_escaped_html(&mut {target}, {arg});"));
    }
}

/// Emits Rust code evaluating one of the four signed-token helpers and writing its escaped token.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_signed_helper<F>(
    ir: &HtmlIr,
    kind: &SignedHelperKind,
    target: &str,
    pad: &str,
    is_bytes: bool,
    out: &mut Vec<String>,
    mut resolve: F,
) where
    F: FnMut(&str, bool) -> (String, bool),
{
    let secret = match kind {
        SignedHelperKind::RailsSignedId { secret, .. }
        | SignedHelperKind::RailsSignedGlobalId { secret, .. }
        | SignedHelperKind::ActiveStorageBlobId { secret, .. }
        | SignedHelperKind::ActiveStorageVariation { secret, .. } => secret.as_str(),
    };
    let (env_name, def_val) = resolve_secret_setting(ir, secret);
    let def_expr = match def_val {
        Some(d) => format!("Some({d:?})"),
        None => "None".to_string(),
    };
    let call_expr = match kind {
        SignedHelperKind::RailsSignedId { var, purpose, .. } => {
            let (id_expr, _) = resolve(var, true);
            format!("crate::rails_crypto::rails_signed_id_for(&__sec, {id_expr}, {purpose:?})")
        }
        SignedHelperKind::RailsSignedGlobalId { model, var, app, purpose, .. } => {
            let (id_expr, _) = resolve(var, true);
            format!("crate::rails_crypto::rails_signed_global_id(&__sec, {model:?}, {id_expr}, {app:?}, {purpose:?})")
        }
        SignedHelperKind::ActiveStorageBlobId { var, .. } => {
            let (id_expr, _) = resolve(var, true);
            format!("crate::active_storage::active_storage_blob_id(&__sec, {id_expr})")
        }
        SignedHelperKind::ActiveStorageVariation { var, width, height, .. } => {
            let fmt_ref = if let Some(lit) = unquote_literal(var) {
                format!("{lit:?}")
            } else {
                let (expr, owned) = resolve(var, false);
                as_str_ref(expr, owned)
            };
            format!("crate::active_storage::active_storage_variation(&__sec, {fmt_ref}, {width}u32, {height}u32)")
        }
    };
    let inner_pad = format!("{pad}    ");
    out.push(format!("{pad}{{"));
    out.push(format!("{inner_pad}let __sec = crate::rails_crypto::setting_secret_bytes({env_name:?}, {def_expr});"));
    out.push(format!("{inner_pad}let __tok = {call_expr};"));
    push_esc(target, &inner_pad, is_bytes, "&__tok", out);
    out.push(format!("{pad}}}"));
}

#[allow(clippy::too_many_arguments)]
fn emit_segments<F>(
    ir: &HtmlIr,
    segments: &[AttrSegment],
    target: &str,
    pad: &str,
    is_bytes: bool,
    static_buf: &mut String,
    out: &mut Vec<String>,
    resolve: &mut F,
) where
    F: FnMut(&str, bool) -> (String, bool),
{
    for seg in segments {
        match seg {
            AttrSegment::Lit(text) => static_buf.push_str(&html_escape_static(text)),
            AttrSegment::Expr(node) => {
                push_lit(target, pad, is_bytes, static_buf, out);
                static_buf.clear();
                match node.as_ref() {
                    TemplateNode::EscapedVar { name, .. }
                    | TemplateNode::RawVar { name, .. }
                    | TemplateNode::SanitizedVar { name, .. } => {
                        let (expr, owned) = resolve(name, false);
                        push_esc(target, pad, is_bytes, &as_str_ref(expr, owned), out);
                    }
                    TemplateNode::SignedHelper { kind, .. } => {
                        emit_signed_helper(ir, kind, target, pad, is_bytes, out, &mut *resolve);
                    }
                    TemplateNode::AssetPath { logical, .. } => {
                        push_esc(target, pad, is_bytes, &format!("&*asset_path_cow({logical:?})"), out);
                    }
                    _ => {}
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_attr_list<F>(
    ir: &HtmlIr,
    attrs: &[BlockTagAttr],
    target: &str,
    pad: &str,
    is_bytes: bool,
    static_buf: &mut String,
    out: &mut Vec<String>,
    resolve: &mut F,
) where
    F: FnMut(&str, bool) -> (String, bool),
{
    for attr in attrs {
        match attr {
            BlockTagAttr::Static { name, segments } => {
                static_buf.push(' ');
                static_buf.push_str(name);
                static_buf.push_str("=\"");
                emit_segments(ir, segments, target, pad, is_bytes, static_buf, out, resolve);
                static_buf.push('"');
            }
            BlockTagAttr::Bool { name, value: true } => {
                static_buf.push(' ');
                static_buf.push_str(name);
                static_buf.push_str("=\"");
                static_buf.push_str(name);
                static_buf.push('"');
            }
            BlockTagAttr::Bool { value: false, .. } => {}
        }
    }
}

/// Emits the opening HTML markup for a `TemplateNode::BlockTag`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_block_tag_open<F>(
    ir: &HtmlIr,
    kind: BlockTagKind,
    path: &[AttrSegment],
    attrs: &[BlockTagAttr],
    method: Option<&str>,
    multipart: bool,
    accept_charset: Option<&str>,
    form_ctx: Option<&FormContext>,
    csrf_expr: Option<&str>,
    target: &str,
    pad: &str,
    is_bytes: bool,
    out: &mut Vec<String>,
    mut resolve: F,
) where
    F: FnMut(&str, bool) -> (String, bool),
{
    let mut buf = String::new();
    match kind {
        BlockTagKind::LinkTo => {
            buf.push_str("<a");
            emit_attr_list(ir, attrs, target, pad, is_bytes, &mut buf, out, &mut resolve);
            buf.push_str(" href=\"");
            emit_segments(ir, path, target, pad, is_bytes, &mut buf, out, &mut resolve);
            buf.push_str("\">");
        }
        BlockTagKind::ButtonTo => {
            let verb = method.unwrap_or("post");
            let form_method = if verb == "get" { "get" } else { "post" };
            buf.push_str("<form class=\"button_to\" method=\"");
            buf.push_str(form_method);
            buf.push_str("\" action=\"");
            emit_segments(ir, path, target, pad, is_bytes, &mut buf, out, &mut resolve);
            buf.push_str("\">");
            if verb != "get" && verb != "post" {
                buf.push_str("<input type=\"hidden\" name=\"_method\" value=\"");
                buf.push_str(verb);
                buf.push_str("\">");
            }
            buf.push_str("<button");
            emit_attr_list(ir, attrs, target, pad, is_bytes, &mut buf, out, &mut resolve);
            buf.push_str(" type=\"submit\">");
        }
        BlockTagKind::FormWith => {
            buf.push_str("<form");
            emit_attr_list(ir, attrs, target, pad, is_bytes, &mut buf, out, &mut resolve);
            let has_attr = |n: &str| attrs.iter().any(|a| matches!(a, BlockTagAttr::Static { name, .. } if name == n));
            if !path.is_empty() && !has_attr("action") {
                buf.push_str(" action=\"");
                emit_segments(ir, path, target, pad, is_bytes, &mut buf, out, &mut resolve);
                buf.push('"');
            }
            if let Some(ac) = accept_charset {
                if !has_attr("accept-charset") {
                    buf.push_str(" accept-charset=\"");
                    buf.push_str(&html_escape_static(ac));
                    buf.push('"');
                }
            }
            if multipart && !has_attr("enctype") {
                buf.push_str(" enctype=\"multipart/form-data\"");
            }
            if let Some(m) = method {
                if !has_attr("method") {
                    let html_m = if matches!(m, "patch" | "put" | "delete") { "post" } else { m };
                    buf.push_str(" method=\"");
                    buf.push_str(&html_escape_static(html_m));
                    buf.push('"');
                }
            } else if form_ctx.is_some() && !has_attr("method") {
                buf.push_str(" method=\"post\"");
            }
            buf.push('>');
            if let Some(m @ ("patch" | "put" | "delete")) = method {
                buf.push_str("<input type=\"hidden\" name=\"_method\" value=\"");
                buf.push_str(m);
                buf.push_str("\">");
            }
            push_lit(target, pad, is_bytes, &buf, out);
            buf.clear();
            if form_ctx.is_some() && !matches!(method, Some("get" | "dialog")) {
                if let Some(csrf) = csrf_expr {
                    let inner_pad = format!("{pad}    ");
                    out.push(format!("{pad}{{"));
                    out.push(format!("{inner_pad}let __form_csrf = {csrf};"));
                    out.push(format!("{inner_pad}if !__form_csrf.is_empty() {{"));
                    push_lit(target, &format!("{inner_pad}    "), is_bytes, "<input type=\"hidden\" name=\"authenticity_token\" value=\"", out);
                    push_esc(target, &format!("{inner_pad}    "), is_bytes, "__form_csrf", out);
                    push_lit(target, &format!("{inner_pad}    "), is_bytes, "\">", out);
                    out.push(format!("{inner_pad}}}"));
                    out.push(format!("{pad}}}"));
                }
            }
        }
    }
    push_lit(target, pad, is_bytes, &buf, out);
}

/// Emits the closing HTML tag(s) for a `TemplateNode::BlockTag`.
pub(crate) fn emit_block_tag_close(kind: BlockTagKind, target: &str, pad: &str, is_bytes: bool, out: &mut Vec<String>) {
    let close = match kind {
        BlockTagKind::LinkTo => "</a>",
        BlockTagKind::ButtonTo => "</button></form>",
        BlockTagKind::FormWith => "</form>",
    };
    push_lit(target, pad, is_bytes, close, out);
}

/// Estimates static HTML overhead for a `TemplateNode::BlockTag` (excluding body).
pub(crate) fn estimate_block_tag_bytes(kind: BlockTagKind, path: &[AttrSegment], attrs: &[BlockTagAttr]) -> usize {
    let base = match kind { BlockTagKind::LinkTo => 14, BlockTagKind::ButtonTo => 80, BlockTagKind::FormWith => 14 };
    let seg_len = |segs: &[AttrSegment]| segs.iter().map(|s| match s { AttrSegment::Lit(t) => t.len(), AttrSegment::Expr(_) => 16 }).sum::<usize>();
    let attrs_len: usize = attrs.iter().map(|a| match a {
        BlockTagAttr::Static { name, segments } => name.len() + 4 + seg_len(segments),
        BlockTagAttr::Bool { name, value: true } => name.len() * 2 + 4,
        BlockTagAttr::Bool { value: false, .. } => 0,
    }).sum();
    base + seg_len(path) + attrs_len
}

fn record_loop_meta(usage: &mut LoopMetaUsage, path: &str) {
    match path {
        "loop.index" | "loop.index0" | "loop.first" => usage.uses_idx = true,
        "loop.last" => { usage.uses_idx = true; usage.uses_len = true; }
        "loop.length" => usage.uses_len = true,
        _ => {}
    }
}

fn scan_tag_loop_meta(nodes: &[TemplateNode], usage: &mut LoopMetaUsage) {
    for node in nodes {
        match node {
            TemplateNode::SignedHelper { kind, .. } => {
                if let Some(v) = signed_helper_var(kind) { record_loop_meta(usage, v); }
            }
            TemplateNode::BlockTag { path, attrs, body, .. } => {
                let mut scan_seg = |n: &TemplateNode| { let m = scan_loop_meta_usage(std::slice::from_ref(n)); usage.uses_idx |= m.uses_idx; usage.uses_len |= m.uses_len; scan_tag_loop_meta(std::slice::from_ref(n), usage); };
                for seg in path { if let AttrSegment::Expr(n) = seg { scan_seg(n); } }
                for attr in attrs { if let BlockTagAttr::Static { segments, .. } = attr { for seg in segments { if let AttrSegment::Expr(n) = seg { scan_seg(n); } } } }
                let nested = scan_loop_meta_usage(body);
                usage.uses_idx |= nested.uses_idx;
                usage.uses_len |= nested.uses_len;
                scan_tag_loop_meta(body, usage);
            }
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfSound { then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                scan_tag_loop_meta(then_branch, usage);
                scan_tag_loop_meta(else_branch, usage);
            }
            TemplateNode::ContentFor { body, .. } | TemplateNode::CacheBlock { body, .. } => {
                crate::template_actionview::visit_actionview_vars(node, |v, _| record_loop_meta(usage, v));
                let nested = scan_loop_meta_usage(body);
                usage.uses_idx |= nested.uses_idx; usage.uses_len |= nested.uses_len;
                scan_tag_loop_meta(body, usage);
            }
            TemplateNode::TurboFrameTag { attrs, body, .. } => {
                crate::template_actionview::visit_actionview_vars(node, |v, _| record_loop_meta(usage, v));
                for attr in attrs { if let BlockTagAttr::Static { segments, .. } = attr { for seg in segments { if let AttrSegment::Expr(n) = seg { scan_tag_loop_meta(std::slice::from_ref(n), usage); } } } }
                let nested = scan_loop_meta_usage(body);
                usage.uses_idx |= nested.uses_idx; usage.uses_len |= nested.uses_len;
                scan_tag_loop_meta(body, usage);
            }
            TemplateNode::FormField { .. } | TemplateNode::ViewHelper { .. } | TemplateNode::Localize { .. } | TemplateNode::TurboStreamFrom { .. } => {
                crate::template_actionview::visit_actionview_vars(node, |v, _| record_loop_meta(usage, v));
            }
            _ => {}
        }
    }
}

/// Scans `{% for %}` loop bodies for `loop.*` metadata usage, including inside block tags and signed helpers.
pub(crate) fn scan_loop_meta_usage_full(nodes: &[TemplateNode]) -> LoopMetaUsage {
    let mut usage = scan_loop_meta_usage(nodes);
    scan_tag_loop_meta(nodes, &mut usage);
    usage
}
