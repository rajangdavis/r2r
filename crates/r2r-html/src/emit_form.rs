use crate::emit_helpers::{as_str_ref, html_escape_static, rust_byte_slice_lit};
use crate::emit_tags::{emit_attr_list_pub, push_esc_pub, push_lit_pub};
use crate::ir::{BlockTagAttr, FormFieldKind, HtmlIr};
use crate::template::{is_literal_arg, unquote_literal};
use crate::template_actionview::split_av_csv;

/// Zero-dependency runtime helpers for model-bound `form_with` builders.
pub(crate) const FORM_RUNTIME_HELPERS: &str = r##"
#[allow(dead_code)]
fn r2r_form_json_skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') { i += 1; }
    i
}

#[allow(dead_code)]
fn r2r_form_json_parse_str(s: &str, mut i: usize) -> Option<(String, usize)> {
    let b = s.as_bytes();
    if b.get(i) != Some(&b'"') { return None; }
    i += 1;
    let mut out = String::new();
    while i < b.len() {
        let ch = s[i..].chars().next()?;
        i += ch.len_utf8();
        if ch == '"' { return Some((out, i)); }
        if ch == '\\' {
            let esc = s[i..].chars().next()?;
            i += esc.len_utf8();
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000c}'),
                'u' => {
                    if i + 4 <= b.len() && b[i..i + 4].iter().all(|c| c.is_ascii_hexdigit()) {
                        if let Ok(code) = u32::from_str_radix(&s[i..i + 4], 16) {
                            if let Some(c) = char::from_u32(code) { out.push(c); }
                        }
                        i += 4;
                    }
                }
                other => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }
    None
}

#[allow(dead_code)]
fn r2r_form_json_skip_val(s: &str, i: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut p = r2r_form_json_skip_ws(b, i);
    let first = *b.get(p)?;
    match first {
        b'"' => r2r_form_json_parse_str(s, p).map(|(_, next)| next),
        b'{' | b'[' => {
            let (open, close) = if first == b'{' { (b'{', b'}') } else { (b'[', b']') };
            let mut depth = 0usize;
            while p < b.len() {
                if b[p] == b'"' { p = r2r_form_json_parse_str(s, p)?.1; continue; }
                if b[p] == open { depth += 1; }
                else if b[p] == close { depth -= 1; if depth == 0 { return Some(p + 1); } }
                p += 1;
            }
            None
        }
        _ => {
            while p < b.len() && !matches!(b[p], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r') { p += 1; }
            Some(p)
        }
    }
}

#[allow(dead_code)]
fn r2r_form_json_find_obj_key(s: &str, start: usize, target_key: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = r2r_form_json_skip_ws(b, start);
    if b.get(i) != Some(&b'{') { return None; }
    i += 1;
    loop {
        i = r2r_form_json_skip_ws(b, i);
        if b.get(i) == Some(&b'}') || i >= b.len() { return None; }
        let (k, next) = r2r_form_json_parse_str(s, i)?;
        i = r2r_form_json_skip_ws(b, next);
        if b.get(i) != Some(&b':') { return None; }
        i = r2r_form_json_skip_ws(b, i + 1);
        if k == target_key { return Some(i); }
        i = r2r_form_json_skip_val(s, i)?;
        i = r2r_form_json_skip_ws(b, i);
        if b.get(i) == Some(&b',') { i += 1; }
    }
}

#[allow(dead_code)]
pub fn r2r_form_field_errors(json: &str, field: &str) -> Vec<String> {
    let trimmed = json.trim();
    if !trimmed.starts_with('{') { return Vec::new(); }
    let map_pos = r2r_form_json_find_obj_key(trimmed, 0, "errors").unwrap_or(0);
    let Some(val_pos) = r2r_form_json_find_obj_key(trimmed, map_pos, field) else { return Vec::new(); };
    let b = trimmed.as_bytes();
    let mut i = r2r_form_json_skip_ws(b, val_pos);
    if b.get(i) == Some(&b'"') {
        return r2r_form_json_parse_str(trimmed, i).map(|(m, _)| vec![m]).unwrap_or_default();
    }
    if b.get(i) != Some(&b'[') { return Vec::new(); }
    i += 1;
    let mut out = Vec::new();
    loop {
        i = r2r_form_json_skip_ws(b, i);
        if b.get(i) == Some(&b']') || i >= b.len() { break; }
        if let Some((msg, next)) = r2r_form_json_parse_str(trimmed, i) {
            out.push(msg);
            i = r2r_form_json_skip_ws(b, next);
        } else {
            let Some(next) = r2r_form_json_skip_val(trimmed, i) else { break; };
            i = r2r_form_json_skip_ws(b, next);
        }
        if b.get(i) == Some(&b',') { i += 1; }
    }
    out
}

#[allow(dead_code)]
pub fn r2r_parse_select_choices(raw: &str) -> Vec<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() { return Vec::new(); }
    if !trimmed.starts_with('[') {
        return trimmed.lines().filter(|l| !l.is_empty()).map(|l| (l.to_string(), l.to_string())).collect();
    }
    let b = trimmed.as_bytes();
    let mut i = 1usize;
    let mut out = Vec::new();
    loop {
        i = r2r_form_json_skip_ws(b, i);
        if b.get(i) == Some(&b']') || i >= b.len() { break; }
        if b.get(i) == Some(&b'[') {
            i = r2r_form_json_skip_ws(b, i + 1);
            let Some((lbl, n1)) = r2r_form_json_parse_str(trimmed, i) else { break; };
            i = r2r_form_json_skip_ws(b, n1);
            let val = if b.get(i) == Some(&b',') {
                i = r2r_form_json_skip_ws(b, i + 1);
                if let Some((v, n2)) = r2r_form_json_parse_str(trimmed, i) { i = n2; v } else { lbl.clone() }
            } else { lbl.clone() };
            while i < b.len() && b[i] != b']' { i += 1; }
            if i < b.len() { i += 1; }
            out.push((lbl, val));
        } else if let Some((s, next)) = r2r_form_json_parse_str(trimmed, i) {
            out.push((s.clone(), s));
            i = next;
        } else {
            let Some(next) = r2r_form_json_skip_val(trimmed, i) else { break; };
            i = next;
        }
        i = r2r_form_json_skip_ws(b, i);
        if b.get(i) == Some(&b',') { i += 1; }
    }
    out
}

#[allow(dead_code)]
pub fn r2r_locals_errors_json<'a>(locals: &'a dyn HtmlLocals, explicit: Option<&str>) -> &'a str {
    if let Some(ev) = explicit {
        let key_json = format!("{ev}.__json");
        if let Some(s) = locals.get_local(&key_json) { if s.trim_start().starts_with('{') { return s; } }
        if let Some(s) = locals.get_local(ev) { if s.trim_start().starts_with('{') { return s; } }
    }
    if let Some(s) = locals.get_local("__errors_json") { if s.trim_start().starts_with('{') { return s; } }
    if let Some(s) = locals.get_local("errors.__json") { if s.trim_start().starts_with('{') { return s; } }
    if let Some(s) = locals.get_local("errors") { if s.trim_start().starts_with('{') { return s; } }
    ""
}

#[allow(dead_code)]
pub fn r2r_sanitize_dom_suffix(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() { out.push(ch.to_ascii_lowercase()); }
        else if !out.ends_with('_') { out.push('_'); }
    }
    out.trim_matches('_').to_string()
}
"##;

fn humanize_field(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    for (idx, ch) in field.chars().enumerate() {
        if ch == '_' { out.push(' '); }
        else if idx == 0 { out.push(ch.to_ascii_uppercase()); }
        else { out.push(ch); }
    }
    out
}

fn opt_val<'a>(options: &'a [(String, String)], key: &str) -> Option<&'a str> {
    options.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn parse_static_choices(raw: &str) -> Option<Vec<(String, String)>> {
    let inner = raw.trim().strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.is_empty() { return Some(Vec::new()); }
    let items = split_av_csv(inner).ok()?;
    let mut out = Vec::new();
    for item in items {
        let t = item.trim();
        if let Some(pair_inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let parts = split_av_csv(pair_inner.trim()).ok()?;
            if parts.len() != 2 { return None; }
            let lbl = unquote_literal(&parts[0])?;
            let val = unquote_literal(&parts[1]).unwrap_or_else(|| parts[1].trim().to_string());
            out.push((lbl, val));
        } else {
            let s = unquote_literal(t)?;
            out.push((s.clone(), s));
        }
    }
    Some(out)
}

fn expr_for_raw<F>(raw: &str, resolve: &mut F) -> String
where
    F: FnMut(&str, bool) -> (String, bool),
{
    if is_literal_arg(raw) {
        match unquote_literal(raw) {
            Some(u) => format!("{u:?}"),
            None => format!("{:?}", raw.trim()),
        }
    } else {
        let (e, owned) = resolve(raw, false);
        as_str_ref(e, owned)
    }
}

/// Emits a `TemplateNode::FormField` into `String` or `HtmlByteSink`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_form_field<F>(
    ir: &HtmlIr,
    kind: FormFieldKind,
    field: &str,
    scope: Option<&str>,
    model: Option<&str>,
    err_json: &str,
    arg: Option<&str>,
    options: &[(String, String)],
    attrs: &[BlockTagAttr],
    target: &str,
    pad: &str,
    is_bytes: bool,
    out: &mut Vec<String>,
    mut resolve: F,
) where
    F: FnMut(&str, bool) -> (String, bool),
{
    let field_name = match scope {
        Some(sc) => format!("{sc}[{field}]"),
        None => field.to_string(),
    };
    let field_id = match scope {
        Some(sc) => format!("{sc}_{field}"),
        None => field.to_string(),
    };
    let has_attr = |n: &str| attrs.iter().any(|a| matches!(a, BlockTagAttr::Static { name, .. } if name == n));
    let inner_pad = format!("{pad}    ");

    if kind == FormFieldKind::Errors {
        let cls = attrs.iter().find_map(|a| match a { BlockTagAttr::Static { name, segments } if name == "class" => segments.first().and_then(|s| match s { crate::ir::AttrSegment::Lit(t) => Some(t.as_str()), _ => None }), _ => None }).unwrap_or("field-error");
        let open_span = format!("<span class=\"{}\">", html_escape_static(cls));
        out.push(format!("{pad}{{"));
        out.push(format!("{inner_pad}for __emsg in r2r_form_field_errors({err_json}, {field:?}) {{"));
        push_lit_pub(target, &format!("{inner_pad}    "), is_bytes, &open_span, out);
        push_esc_pub(target, &format!("{inner_pad}    "), is_bytes, "__emsg.as_str()", out);
        push_lit_pub(target, &format!("{inner_pad}    "), is_bytes, "</span>", out);
        out.push(format!("{inner_pad}}}"));
        out.push(format!("{pad}}}"));
        return;
    }

    if kind == FormFieldKind::Submit {
        let mut buf = String::from("<input type=\"submit\" name=\"commit\" value=\"");
        if let Some(lbl_raw) = arg {
            if let Some(u) = unquote_literal(lbl_raw) {
                buf.push_str(&html_escape_static(&u));
            } else {
                push_lit_pub(target, pad, is_bytes, &buf, out);
                buf.clear();
                let expr = expr_for_raw(lbl_raw, &mut resolve);
                push_esc_pub(target, pad, is_bytes, &expr, out);
            }
        } else {
            buf.push_str("Save");
        }
        buf.push('"');
        emit_attr_list_pub(ir, attrs, target, pad, is_bytes, &mut buf, out, &mut resolve);
        buf.push('>');
        push_lit_pub(target, pad, is_bytes, &buf, out);
        return;
    }

    let mut val_expr = || -> String {
        if let Some(explicit) = opt_val(options, "value") {
            return expr_for_raw(explicit, &mut resolve);
        }
        if kind == FormFieldKind::PasswordField {
            return "\"\"".to_string();
        }
        if let Some(m) = model {
            let path = format!("{m}.{field}");
            let (e, owned) = resolve(&path, false);
            return as_str_ref(e, owned);
        }
        "\"\"".to_string()
    };

    if kind == FormFieldKind::HiddenField {
        let v = val_expr();
        let mut buf = format!("<input type=\"hidden\" name=\"{}\"", html_escape_static(&field_name));
        if !has_attr("id") { buf.push_str(&format!(" id=\"{}\"", html_escape_static(&field_id))); }
        buf.push_str(" value=\"");
        push_lit_pub(target, pad, is_bytes, &buf, out);
        buf.clear();
        push_esc_pub(target, pad, is_bytes, &v, out);
        buf.push('"');
        emit_attr_list_pub(ir, attrs, target, pad, is_bytes, &mut buf, out, &mut resolve);
        buf.push('>');
        push_lit_pub(target, pad, is_bytes, &buf, out);
        return;
    }

    out.push(format!("{pad}{{"));
    out.push(format!("{inner_pad}let __has_err = !r2r_form_field_errors({err_json}, {field:?}).is_empty();"));
    let open_err = if is_bytes {
        format!("{target}.push_bytes({});", rust_byte_slice_lit("<div class=\"field_with_errors\">"))
    } else {
        format!("{target}.push_str({:?});", "<div class=\"field_with_errors\">")
    };
    let close_err = if is_bytes {
        format!("{target}.push_bytes({});", rust_byte_slice_lit("</div>"))
    } else {
        format!("{target}.push_str({:?});", "</div>")
    };
    let aria_inv = if is_bytes {
        format!("{target}.push_bytes({});", rust_byte_slice_lit(" aria-invalid=\"true\""))
    } else {
        format!("{target}.push_str({:?});", " aria-invalid=\"true\"")
    };
    out.push(format!("{inner_pad}if __has_err {{ {open_err} }}"));

    match kind {
        FormFieldKind::Label => {
            let mut buf = format!("<label for=\"{}\"", html_escape_static(&field_id));
            emit_attr_list_pub(ir, attrs, target, &inner_pad, is_bytes, &mut buf, out, &mut resolve);
            buf.push('>');
            if let Some(txt_raw) = arg {
                if let Some(u) = unquote_literal(txt_raw) {
                    buf.push_str(&html_escape_static(&u));
                } else {
                    push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
                    buf.clear();
                    let expr = expr_for_raw(txt_raw, &mut resolve);
                    push_esc_pub(target, &inner_pad, is_bytes, &expr, out);
                }
            } else {
                buf.push_str(&html_escape_static(&humanize_field(field)));
            }
            buf.push_str("</label>");
            push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
        }
        FormFieldKind::TextField | FormFieldKind::EmailField | FormFieldKind::NumberField | FormFieldKind::DateField => {
            let itype = match kind {
                FormFieldKind::EmailField => "email",
                FormFieldKind::NumberField => "number",
                FormFieldKind::DateField => "date",
                _ => "text",
            };
            let v = val_expr();
            let mut buf = format!("<input type=\"{itype}\" name=\"{}\"", html_escape_static(&field_name));
            if !has_attr("id") { buf.push_str(&format!(" id=\"{}\"", html_escape_static(&field_id))); }
            buf.push_str(" value=\"");
            push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
            buf.clear();
            push_esc_pub(target, &inner_pad, is_bytes, &v, out);
            buf.push('"');
            emit_attr_list_pub(ir, attrs, target, &inner_pad, is_bytes, &mut buf, out, &mut resolve);
            push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
            out.push(format!("{inner_pad}if __has_err {{ {aria_inv} }}"));
            push_lit_pub(target, &inner_pad, is_bytes, ">", out);
        }
        FormFieldKind::PasswordField => {
            let mut buf = format!("<input type=\"password\" name=\"{}\"", html_escape_static(&field_name));
            if !has_attr("id") { buf.push_str(&format!(" id=\"{}\"", html_escape_static(&field_id))); }
            if let Some(explicit) = opt_val(options, "value") {
                buf.push_str(" value=\"");
                push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
                buf.clear();
                let expr = expr_for_raw(explicit, &mut resolve);
                push_esc_pub(target, &inner_pad, is_bytes, &expr, out);
                buf.push('"');
            }
            emit_attr_list_pub(ir, attrs, target, &inner_pad, is_bytes, &mut buf, out, &mut resolve);
            push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
            out.push(format!("{inner_pad}if __has_err {{ {aria_inv} }}"));
            push_lit_pub(target, &inner_pad, is_bytes, ">", out);
        }
        FormFieldKind::TextArea => {
            let v = val_expr();
            let mut buf = format!("<textarea name=\"{}\"", html_escape_static(&field_name));
            if !has_attr("id") { buf.push_str(&format!(" id=\"{}\"", html_escape_static(&field_id))); }
            emit_attr_list_pub(ir, attrs, target, &inner_pad, is_bytes, &mut buf, out, &mut resolve);
            push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
            out.push(format!("{inner_pad}if __has_err {{ {aria_inv} }}"));
            push_lit_pub(target, &inner_pad, is_bytes, ">", out);
            push_esc_pub(target, &inner_pad, is_bytes, &v, out);
            push_lit_pub(target, &inner_pad, is_bytes, "</textarea>", out);
        }
        FormFieldKind::Select => {
            let sel_expr = if let Some(s) = opt_val(options, "selected") {
                expr_for_raw(s, &mut resolve)
            } else {
                val_expr()
            };
            out.push(format!("{inner_pad}let __sel = {sel_expr};"));
            let mut buf = format!("<select name=\"{}\"", html_escape_static(&field_name));
            if !has_attr("id") { buf.push_str(&format!(" id=\"{}\"", html_escape_static(&field_id))); }
            emit_attr_list_pub(ir, attrs, target, &inner_pad, is_bytes, &mut buf, out, &mut resolve);
            push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
            out.push(format!("{inner_pad}if __has_err {{ {aria_inv} }}"));
            push_lit_pub(target, &inner_pad, is_bytes, ">", out);
            if let Some(prompt_raw) = opt_val(options, "prompt") {
                let pexpr = expr_for_raw(prompt_raw, &mut resolve);
                out.push(format!("{inner_pad}if __sel.is_empty() {{"));
                push_lit_pub(target, &format!("{inner_pad}    "), is_bytes, "<option value=\"\">", out);
                push_esc_pub(target, &format!("{inner_pad}    "), is_bytes, &pexpr, out);
                push_lit_pub(target, &format!("{inner_pad}    "), is_bytes, "</option>", out);
                out.push(format!("{inner_pad}}}"));
            }
            if let Some(blank_raw) = opt_val(options, "include_blank") {
                if blank_raw == "true" {
                    push_lit_pub(target, &inner_pad, is_bytes, "<option value=\"\"></option>", out);
                } else if blank_raw != "false" {
                    let bexpr = expr_for_raw(blank_raw, &mut resolve);
                    push_lit_pub(target, &inner_pad, is_bytes, "<option value=\"\">", out);
                    push_esc_pub(target, &inner_pad, is_bytes, &bexpr, out);
                    push_lit_pub(target, &inner_pad, is_bytes, "</option>", out);
                }
            }
            if let Some(ch_raw) = arg {
                if let Some(pairs) = parse_static_choices(ch_raw) {
                    for (lbl, val) in pairs {
                        let open_opt = format!("<option value=\"{}\"", html_escape_static(&val));
                        push_lit_pub(target, &inner_pad, is_bytes, &open_opt, out);
                        out.push(format!("{inner_pad}if __sel == {val:?} {{"));
                        push_lit_pub(target, &format!("{inner_pad}    "), is_bytes, " selected=\"selected\"", out);
                        out.push(format!("{inner_pad}}}"));
                        let tail = format!(">{}</option>", html_escape_static(&lbl));
                        push_lit_pub(target, &inner_pad, is_bytes, &tail, out);
                    }
                } else {
                    let ch_expr = expr_for_raw(ch_raw, &mut resolve);
                    out.push(format!("{inner_pad}for (__opt_lbl, __opt_val) in r2r_parse_select_choices({ch_expr}) {{"));
                    push_lit_pub(target, &format!("{inner_pad}    "), is_bytes, "<option value=\"", out);
                    push_esc_pub(target, &format!("{inner_pad}    "), is_bytes, "__opt_val.as_str()", out);
                    push_lit_pub(target, &format!("{inner_pad}    "), is_bytes, "\"", out);
                    out.push(format!("{inner_pad}    if __sel == __opt_val.as_str() {{"));
                    push_lit_pub(target, &format!("{inner_pad}        "), is_bytes, " selected=\"selected\"", out);
                    out.push(format!("{inner_pad}    }}"));
                    push_lit_pub(target, &format!("{inner_pad}    "), is_bytes, ">", out);
                    push_esc_pub(target, &format!("{inner_pad}    "), is_bytes, "__opt_lbl.as_str()", out);
                    push_lit_pub(target, &format!("{inner_pad}    "), is_bytes, "</option>", out);
                    out.push(format!("{inner_pad}}}"));
                }
            }
            push_lit_pub(target, &inner_pad, is_bytes, "</select>", out);
        }
        FormFieldKind::CheckBox => {
            let chk_val = opt_val(options, "value").map(|v| expr_for_raw(v, &mut resolve)).unwrap_or_else(|| "\"1\"".to_string());
            let unchk_val = opt_val(options, "unchecked_value").map(|v| expr_for_raw(v, &mut resolve)).unwrap_or_else(|| "\"0\"".to_string());
            let cur_val = if let Some(c) = opt_val(options, "checked") {
                expr_for_raw(c, &mut resolve)
            } else if let Some(m) = model {
                let path = format!("{m}.{field}");
                let (e, owned) = resolve(&path, false);
                as_str_ref(e, owned)
            } else {
                "\"\"".to_string()
            };
            out.push(format!("{inner_pad}let __cb_val = {chk_val};"));
            out.push(format!("{inner_pad}let __cb_cur = {cur_val};"));
            out.push(format!("{inner_pad}let __cb_on = !__cb_cur.is_empty() && __cb_cur != \"false\" && __cb_cur != \"0\" && (__cb_cur == \"true\" || __cb_cur == \"1\" || __cb_cur == __cb_val);"));
            let hidden_open = format!("<input type=\"hidden\" name=\"{}\" value=\"", html_escape_static(&field_name));
            push_lit_pub(target, &inner_pad, is_bytes, &hidden_open, out);
            push_esc_pub(target, &inner_pad, is_bytes, &unchk_val, out);
            let mut buf = format!("\" autocomplete=\"off\"><input type=\"checkbox\" name=\"{}\"", html_escape_static(&field_name));
            if !has_attr("id") { buf.push_str(&format!(" id=\"{}\"", html_escape_static(&field_id))); }
            buf.push_str(" value=\"");
            push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
            buf.clear();
            push_esc_pub(target, &inner_pad, is_bytes, "__cb_val", out);
            buf.push('"');
            emit_attr_list_pub(ir, attrs, target, &inner_pad, is_bytes, &mut buf, out, &mut resolve);
            push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
            out.push(format!("{inner_pad}if __cb_on {{"));
            push_lit_pub(target, &format!("{inner_pad}    "), is_bytes, " checked=\"checked\"", out);
            out.push(format!("{inner_pad}}}"));
            out.push(format!("{inner_pad}if __has_err {{ {aria_inv} }}"));
            push_lit_pub(target, &inner_pad, is_bytes, ">", out);
        }
        FormFieldKind::RadioButton => {
            let rval = arg.map(|a| expr_for_raw(a, &mut resolve)).unwrap_or_else(|| "\"\"".to_string());
            let cur_val = if let Some(m) = model {
                let path = format!("{m}.{field}");
                let (e, owned) = resolve(&path, false);
                as_str_ref(e, owned)
            } else {
                "\"\"".to_string()
            };
            out.push(format!("{inner_pad}let __rb_val = {rval};"));
            out.push(format!("{inner_pad}let __rb_cur = {cur_val};"));
            let mut buf = format!("<input type=\"radio\" name=\"{}\"", html_escape_static(&field_name));
            if !has_attr("id") {
                buf.push_str(&format!(" id=\"{}_", html_escape_static(&field_id)));
                push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
                buf.clear();
                push_esc_pub(target, &inner_pad, is_bytes, "&r2r_sanitize_dom_suffix(__rb_val)", out);
                buf.push('"');
            }
            buf.push_str(" value=\"");
            push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
            buf.clear();
            push_esc_pub(target, &inner_pad, is_bytes, "__rb_val", out);
            buf.push('"');
            emit_attr_list_pub(ir, attrs, target, &inner_pad, is_bytes, &mut buf, out, &mut resolve);
            push_lit_pub(target, &inner_pad, is_bytes, &buf, out);
            out.push(format!("{inner_pad}if __rb_cur == __rb_val {{"));
            push_lit_pub(target, &format!("{inner_pad}    "), is_bytes, " checked=\"checked\"", out);
            out.push(format!("{inner_pad}}}"));
            out.push(format!("{inner_pad}if __has_err {{ {aria_inv} }}"));
            push_lit_pub(target, &inner_pad, is_bytes, ">", out);
        }
        FormFieldKind::HiddenField | FormFieldKind::Submit | FormFieldKind::Errors => unreachable!(),
    }
    out.push(format!("{inner_pad}if __has_err {{ {close_err} }}"));
    out.push(format!("{pad}}}"));
}
