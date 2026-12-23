use crate::ir::{
    AttrSegment, BlockTagAttr, FormContext, FormFieldKind, TemplateNode, ViewHelperKind,
};
use crate::template::{
    is_literal_arg, is_valid_var_ident, is_valid_var_path, normalize_var_path, tpl_err,
    unquote_literal,
};
use crate::template_block_tags::{parse_attr_segments, scan_tag_string};
use r2r_core::diagnostic::CompileError;
use std::collections::BTreeSet;

/// Parsed opening metadata for `{% turbo_frame_tag ... %}`.
pub(crate) struct TurboFrameOpen {
    pub id_expr: String,
    pub id_is_dom_id: bool,
    pub dom_id_prefix: Option<String>,
    pub attrs: Vec<BlockTagAttr>,
    pub line: usize,
}

/// Parsed opening metadata for `{% cache ... %}`.
pub(crate) struct CacheOpen {
    pub key: String,
    pub expires_in: Option<u64>,
    pub skip_digest: bool,
    pub line: usize,
}

const FORM_FIELD_BOOL_ATTRS: &[&str] = &[
    "required", "disabled", "readonly", "autofocus", "multiple", "hidden",
];
const FORM_FIELD_HTML_ATTRS: &[&str] = &[
    "class", "id", "placeholder", "autocomplete", "rows", "cols", "min", "max", "step",
    "pattern", "maxlength", "minlength", "size", "title", "style", "role", "tabindex", "accept",
];
const FORM_FIELD_OPTIONS: &[&str] = &[
    "value", "selected", "include_blank", "prompt", "unchecked_value", "checked",
];
const TURBO_FRAME_ATTRS: &[&str] = &[
    "src", "loading", "target", "class", "style", "role", "title", "refresh",
];
const TURBO_FRAME_BOOL_ATTRS: &[&str] = &["disabled", "autoscroll"];

/// Splits comma-separated arguments respecting quotes, `[...]`, `{...}`, and `(...)`.
pub(crate) fn split_av_csv(s: &str) -> Result<Vec<String>, &'static str> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;
    let (mut sq, mut br, mut pa) = (0usize, 0usize, 0usize);
    for c in s.chars() {
        if escape {
            cur.push(c);
            escape = false;
            continue;
        }
        if let Some(q) = quote {
            cur.push(c);
            if c == '\\' { escape = true; } else if c == q { quote = None; }
            continue;
        }
        match c {
            '"' | '\'' => { quote = Some(c); cur.push(c); }
            '[' => { sq += 1; cur.push(c); }
            ']' => { if sq == 0 { return Err("unmatched `]`"); } sq -= 1; cur.push(c); }
            '{' => { br += 1; cur.push(c); }
            '}' => { if br == 0 { return Err("unmatched `}`"); } br -= 1; cur.push(c); }
            '(' => { pa += 1; cur.push(c); }
            ')' => { if pa == 0 { return Err("unmatched `)`"); } pa -= 1; cur.push(c); }
            ',' if sq == 0 && br == 0 && pa == 0 => {
                parts.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    if quote.is_some() { return Err("unterminated string literal"); }
    if sq != 0 || br != 0 || pa != 0 { return Err("unclosed delimiter"); }
    let tail = cur.trim();
    if !tail.is_empty() { parts.push(tail.to_string()); }
    Ok(parts)
}

fn split_kw_pair(item: &str) -> Option<(&str, &str)> {
    let bytes = item.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i].is_ascii_lowercase() || bytes[i] == b'_') { i += 1; }
    if i == 0 || bytes.get(i) != Some(&b':') || bytes.get(i + 1) == Some(&b':') {
        return None;
    }
    Some((&item[..i], item[i + 1..].trim()))
}

fn parse_arg_value(path: &str, tpl_name: &str, raw: &str, line: usize) -> Result<String, CompileError> {
    let trimmed = raw.trim();
    if is_literal_arg(trimmed) { return Ok(trimmed.to_string()); }
    let norm = normalize_var_path(trimmed);
    if norm.is_empty() || !is_valid_var_path(&norm) {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid expression `{trimmed}` in template `{tpl_name}`")));
    }
    Ok(norm)
}

fn parse_sym_or_str(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Some(sym) = t.strip_prefix(':') {
        if !sym.is_empty() && sym.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Some(sym.to_string());
        }
    }
    unquote_literal(t)
}

fn parse_prefixed_attr_map(
    path: &str, tpl_name: &str, prefix: &str, raw: &str, line: usize, attrs: &mut Vec<BlockTagAttr>,
) -> Result<(), CompileError> {
    let Some(inner) = raw.trim().strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`{prefix}:` requires `{{ key: \"val\" }}` in template `{tpl_name}`")));
    };
    let entries = split_av_csv(inner.trim())
        .map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in `{prefix}:` in template `{tpl_name}`")))?;
    let mut seen = BTreeSet::new();
    for entry in entries {
        let Some((k, v)) = split_kw_pair(&entry) else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `key: value` in `{prefix}:`, found `{entry}` in template `{tpl_name}`")));
        };
        if !seen.insert(k.to_string()) {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("duplicate `{prefix}` key `{k}` in template `{tpl_name}`")));
        }
        let segments = if v.starts_with('"') {
            let Some((raw_s, rest)) = scan_tag_string(v) else {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unclosed string in `{prefix}: {{ {k}: ... }}` in template `{tpl_name}`")));
            };
            if !rest.trim().is_empty() {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unexpected trailing text `{rest}` in `{prefix}:` in template `{tpl_name}`")));
            }
            parse_attr_segments(path, tpl_name, raw_s, line)?
        } else if matches!(v, "true" | "false") {
            vec![AttrSegment::Lit(v.to_string())]
        } else if let Some(u) = unquote_literal(v) {
            vec![AttrSegment::Lit(u)]
        } else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`{prefix}:` values must be strings or booleans in template `{tpl_name}`")));
        };
        attrs.push(BlockTagAttr::Static { name: format!("{prefix}-{}", k.replace('_', "-")), segments });
    }
    Ok(())
}

fn form_field_kind(method: &str) -> Option<FormFieldKind> {
    match method {
        "label" => Some(FormFieldKind::Label),
        "text_field" => Some(FormFieldKind::TextField),
        "email_field" => Some(FormFieldKind::EmailField),
        "password_field" => Some(FormFieldKind::PasswordField),
        "text_area" => Some(FormFieldKind::TextArea),
        "hidden_field" => Some(FormFieldKind::HiddenField),
        "number_field" => Some(FormFieldKind::NumberField),
        "date_field" => Some(FormFieldKind::DateField),
        "select" => Some(FormFieldKind::Select),
        "check_box" => Some(FormFieldKind::CheckBox),
        "radio_button" => Some(FormFieldKind::RadioButton),
        "submit" => Some(FormFieldKind::Submit),
        "errors" => Some(FormFieldKind::Errors),
        _ => None,
    }
}

fn view_helper_kind(name: &str) -> Option<ViewHelperKind> {
    match name {
        "number_to_currency" => Some(ViewHelperKind::NumberToCurrency),
        "number_to_delimited" => Some(ViewHelperKind::NumberToDelimited),
        "number_to_human_size" => Some(ViewHelperKind::NumberToHumanSize),
        "number_to_percentage" => Some(ViewHelperKind::NumberToPercentage),
        "time_ago_in_words" => Some(ViewHelperKind::TimeAgoInWords),
        "pluralize" => Some(ViewHelperKind::Pluralize),
        "truncate" => Some(ViewHelperKind::Truncate),
        "simple_format" => Some(ViewHelperKind::SimpleFormat),
        "dom_id" => Some(ViewHelperKind::DomId),
        _ => None,
    }
}

fn strip_call<'a>(inner: &'a str, name: &str) -> Option<&'a str> {
    let rest = inner.strip_prefix(name)?;
    if rest.starts_with('(') && rest.ends_with(')') {
        return Some(rest[1..rest.len() - 1].trim());
    }
    if rest.starts_with(char::is_whitespace) {
        let trimmed = rest.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('|') {
            return Some(trimmed);
        }
    }
    None
}

fn parse_view_helper(
    path: &str, tpl_name: &str, helper_name: &str, kind: ViewHelperKind, raw_args: &str, line: usize,
) -> Result<TemplateNode, CompileError> {
    let items = split_av_csv(raw_args)
        .map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in `{helper_name}` in template `{tpl_name}`")))?;
    let mut pos = Vec::new();
    let mut kwargs = Vec::new();
    let mut seen = BTreeSet::new();
    let allowed: &[&str] = match kind {
        ViewHelperKind::NumberToCurrency => &["unit", "precision", "delimiter", "separator", "format"],
        ViewHelperKind::NumberToDelimited => &["delimiter", "separator"],
        ViewHelperKind::NumberToHumanSize => &["precision"],
        ViewHelperKind::NumberToPercentage => &["precision", "delimiter", "separator"],
        ViewHelperKind::TimeAgoInWords => &["now"],
        ViewHelperKind::Pluralize => &[],
        ViewHelperKind::Truncate => &["length", "omission", "separator"],
        ViewHelperKind::SimpleFormat => &["class"],
        ViewHelperKind::DomId => &["prefix"],
    };
    for item in items {
        if let Some((k, v)) = split_kw_pair(&item) {
            if !allowed.contains(&k) {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unknown option `{k}:` in `{helper_name}` in template `{tpl_name}`")));
            }
            if !seen.insert(k.to_string()) {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("duplicate option `{k}:` in `{helper_name}` in template `{tpl_name}`")));
            }
            kwargs.push((k.to_string(), parse_arg_value(path, tpl_name, v, line)?));
        } else {
            if !kwargs.is_empty() {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("positional argument `{item}` after keyword argument in `{helper_name}` in template `{tpl_name}`")));
            }
            pos.push(parse_arg_value(path, tpl_name, &item, line)?);
        }
    }
    let (min_pos, max_pos) = match kind { ViewHelperKind::Pluralize => (2, 3), _ => (1, 1) };
    if pos.len() < min_pos || pos.len() > max_pos {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`{helper_name}` expects {min_pos}..={max_pos} positional argument(s), found {} in template `{tpl_name}`", pos.len())));
    }
    Ok(TemplateNode::ViewHelper { kind, args: pos, kwargs, line })
}

fn parse_form_field(
    path: &str, tpl_name: &str, kind: FormFieldKind, ctx: &FormContext, raw_args: &str, line: usize,
) -> Result<TemplateNode, CompileError> {
    let items = split_av_csv(raw_args)
        .map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in form builder call in template `{tpl_name}`")))?;
    let mut pos = Vec::new();
    let mut options = Vec::new();
    let mut attrs = Vec::new();
    let mut seen_kw = BTreeSet::new();
    for item in items {
        if let Some((k, v)) = split_kw_pair(&item) {
            if !seen_kw.insert(k.to_string()) {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("duplicate option `{k}:` in form field in template `{tpl_name}`")));
            }
            if matches!(k, "data" | "aria") {
                parse_prefixed_attr_map(path, tpl_name, k, v, line, &mut attrs)?;
            } else if FORM_FIELD_OPTIONS.contains(&k) {
                let val = if matches!(v, "true" | "false") { v.to_string() } else { parse_arg_value(path, tpl_name, v, line)? };
                options.push((k.to_string(), val));
            } else if FORM_FIELD_BOOL_ATTRS.contains(&k) && matches!(v, "true" | "false") {
                attrs.push(BlockTagAttr::Bool { name: k.to_string(), value: v == "true" });
            } else if FORM_FIELD_HTML_ATTRS.contains(&k) || FORM_FIELD_BOOL_ATTRS.contains(&k) {
                let segments = if v.starts_with('"') {
                    let Some((raw_s, rest)) = scan_tag_string(v) else {
                        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unclosed string in `{k}:` in template `{tpl_name}`")));
                    };
                    if !rest.trim().is_empty() {
                        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unexpected trailing text in `{k}:` in template `{tpl_name}`")));
                    }
                    parse_attr_segments(path, tpl_name, raw_s, line)?
                } else if let Some(u) = unquote_literal(v) {
                    vec![AttrSegment::Lit(u)]
                } else if v.parse::<f64>().is_ok() {
                    vec![AttrSegment::Lit(v.to_string())]
                } else {
                    return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid attribute value `{v}` for `{k}:` in form field in template `{tpl_name}`")));
                };
                attrs.push(BlockTagAttr::Static { name: k.to_string(), segments });
            } else {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unsupported form field option `{k}:` in template `{tpl_name}`")));
            }
        } else {
            pos.push(item);
        }
    }
    let (field, arg) = match kind {
        FormFieldKind::Submit => {
            if pos.len() > 1 {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`submit` accepts at most one label argument in template `{tpl_name}`")));
            }
            let lbl = match pos.first() {
                Some(raw) => Some(parse_arg_value(path, tpl_name, raw, line)?),
                None => None,
            };
            (String::new(), lbl)
        }
        FormFieldKind::Select => {
            if pos.len() != 2 {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`select` requires `:field, choices` in template `{tpl_name}`")));
            }
            let fld = parse_sym_or_str(&pos[0]).filter(|s| !s.is_empty()).ok_or_else(|| {
                tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `:field` symbol in `select` in template `{tpl_name}`"))
            })?;
            let ch = pos[1].trim().to_string();
            if !(ch.starts_with('[') && ch.ends_with(']')) {
                let norm = normalize_var_path(&ch);
                if norm.is_empty() || !is_valid_var_path(&norm) {
                    return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid `select` choices `{ch}` in template `{tpl_name}`")));
                }
                (fld, Some(norm))
            } else {
                (fld, Some(ch))
            }
        }
        FormFieldKind::RadioButton => {
            if pos.len() != 2 {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`radio_button` requires `:field, value` in template `{tpl_name}`")));
            }
            let fld = parse_sym_or_str(&pos[0]).filter(|s| !s.is_empty()).ok_or_else(|| {
                tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `:field` symbol in `radio_button` in template `{tpl_name}`"))
            })?;
            (fld, Some(parse_arg_value(path, tpl_name, &pos[1], line)?))
        }
        FormFieldKind::Label => {
            if pos.is_empty() || pos.len() > 2 {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`label` requires `:field[, text]` in template `{tpl_name}`")));
            }
            let fld = parse_sym_or_str(&pos[0]).filter(|s| !s.is_empty()).ok_or_else(|| {
                tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `:field` symbol in `label` in template `{tpl_name}`"))
            })?;
            let text = match pos.get(1) {
                Some(raw) => Some(parse_arg_value(path, tpl_name, raw, line)?),
                None => None,
            };
            (fld, text)
        }
        _ => {
            if pos.len() != 1 {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("form field helper requires `:field` argument in template `{tpl_name}`")));
            }
            let fld = parse_sym_or_str(&pos[0]).filter(|s| !s.is_empty()).ok_or_else(|| {
                tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `:field` symbol in form field helper in template `{tpl_name}`"))
            })?;
            (fld, None)
        }
    };
    Ok(TemplateNode::FormField {
        kind, field, scope: ctx.scope.clone(), model: ctx.model.clone(),
        errors_var: ctx.errors_var.clone(), arg, options, attrs, line,
    })
}

/// Attempts to parse ActionView expressions (`l`, `turbo_stream_from`, view helpers, `f.*`).
pub(crate) fn try_parse_actionview_expr(
    path: &str, tpl_name: &str, inner: &str, form_ctx: Option<&FormContext>, line: usize,
) -> Result<Option<TemplateNode>, CompileError> {
    if let Some(rest) = strip_call(inner, "l") {
        return crate::locales::parse_localize_expr(path, tpl_name, rest, line).map(Some);
    }
    if let Some(rest) = strip_call(inner, "turbo_stream_from") {
        if rest.is_empty() {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`turbo_stream_from` requires a channel expression in template `{tpl_name}`")));
        }
        let channel = parse_arg_value(path, tpl_name, rest, line)?;
        return Ok(Some(TemplateNode::TurboStreamFrom { channel, line }));
    }
    for name in [
        "number_to_currency", "number_to_delimited", "number_to_human_size", "number_to_percentage",
        "time_ago_in_words", "pluralize", "truncate", "simple_format", "dom_id",
    ] {
        if let Some(rest) = strip_call(inner, name) {
            let kind = view_helper_kind(name).unwrap();
            return parse_view_helper(path, tpl_name, name, kind, rest, line).map(Some);
        }
    }
    if let Some((recv, after_dot)) = inner.split_once('.') {
        if is_valid_var_ident(recv) {
            let method_end = after_dot
                .find(|c: char| c.is_ascii_whitespace() || c == '(')
                .unwrap_or(after_dot.len());
            let method = &after_dot[..method_end];
            let tail = &after_dot[method_end..];
            if let Some(kind) = form_field_kind(method) {
                let has_call_syntax = !tail.is_empty();
                let is_active = form_ctx.and_then(|c| c.builder_var.as_deref()) == Some(recv);
                if is_active {
                    let raw_args = if tail.starts_with('(') && tail.ends_with(')') {
                        tail[1..tail.len() - 1].trim()
                    } else {
                        tail.trim()
                    };
                    return parse_form_field(path, tpl_name, kind, form_ctx.unwrap(), raw_args, line).map(Some);
                } else if has_call_syntax || (matches!(kind, FormFieldKind::Submit) && recv == "f") {
                    return Err(tpl_err(
                        path, line, "E-HTML-TEMPLATE",
                        format!("form builder `{recv}.{method}` used outside a `{{% form_with ... do |{recv}| %}}` block in template `{tpl_name}`"),
                    ));
                }
            }
        }
    }
    Ok(None)
}

/// Parses `{% turbo_frame_tag id_expr[, src:, loading:, target:, class:, data:, aria:] %}`.
pub(crate) fn parse_turbo_frame_open(
    path: &str, tpl_name: &str, rest: &str, line: usize,
) -> Result<TurboFrameOpen, CompileError> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`turbo_frame_tag` requires an id expression in template `{tpl_name}`")));
    }
    let items = split_av_csv(trimmed)
        .map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in `turbo_frame_tag` in template `{tpl_name}`")))?;
    let first = items[0].trim();
    let (id_expr, id_is_dom_id, dom_id_prefix) = if let Some(dom_rest) = strip_call(first, "dom_id") {
        let dom_node = parse_view_helper(path, tpl_name, "dom_id", ViewHelperKind::DomId, dom_rest, line)?;
        if let TemplateNode::ViewHelper { args, kwargs, .. } = dom_node {
            let pref = kwargs.into_iter().find(|(k, _)| k == "prefix").map(|(_, v)| v);
            (args[0].clone(), true, pref)
        } else {
            unreachable!()
        }
    } else {
        (parse_arg_value(path, tpl_name, first, line)?, false, None)
    };
    let mut attrs = Vec::new();
    let mut seen = BTreeSet::new();
    for item in &items[1..] {
        let Some((k, v)) = split_kw_pair(item) else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `key: value` in `turbo_frame_tag`, found `{item}` in template `{tpl_name}`")));
        };
        if !seen.insert(k.to_string()) {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("duplicate option `{k}:` in `turbo_frame_tag` in template `{tpl_name}`")));
        }
        if matches!(k, "data" | "aria") {
            parse_prefixed_attr_map(path, tpl_name, k, v, line, &mut attrs)?;
        } else if TURBO_FRAME_BOOL_ATTRS.contains(&k) && matches!(v, "true" | "false") {
            attrs.push(BlockTagAttr::Bool { name: k.to_string(), value: v == "true" });
        } else if TURBO_FRAME_ATTRS.contains(&k) {
            let segments = if v.starts_with('"') {
                let Some((raw_s, tail)) = scan_tag_string(v) else {
                    return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unclosed string in `{k}:` in `turbo_frame_tag` in template `{tpl_name}`")));
                };
                if !tail.trim().is_empty() {
                    return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unexpected trailing text in `{k}:` in `turbo_frame_tag` in template `{tpl_name}`")));
                }
                parse_attr_segments(path, tpl_name, raw_s, line)?
            } else if let Some(u) = unquote_literal(v) {
                vec![AttrSegment::Lit(u)]
            } else {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`turbo_frame_tag` `{k}:` requires a quoted string in template `{tpl_name}`")));
            };
            attrs.push(BlockTagAttr::Static { name: k.to_string(), segments });
        } else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unsupported `turbo_frame_tag` option `{k}:` in template `{tpl_name}`")));
        }
    }
    Ok(TurboFrameOpen { id_expr, id_is_dom_id, dom_id_prefix, attrs, line })
}

/// Parses `{% cache key_expr[, expires_in: 300][, skip_digest: true] %}`.
pub(crate) fn parse_cache_open(
    path: &str, tpl_name: &str, rest: &str, line: usize,
) -> Result<CacheOpen, CompileError> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`cache` requires a cache key expression in template `{tpl_name}`")));
    }
    let items = split_av_csv(trimmed)
        .map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in `cache` in template `{tpl_name}`")))?;
    let key = parse_arg_value(path, tpl_name, &items[0], line)?;
    let (mut expires_in, mut skip_digest) = (None, false);
    let mut seen = BTreeSet::new();
    for item in &items[1..] {
        let Some((k, v)) = split_kw_pair(item) else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `key: value` in `cache`, found `{item}` in template `{tpl_name}`")));
        };
        if !seen.insert(k.to_string()) {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("duplicate option `{k}:` in `cache` in template `{tpl_name}`")));
        }
        match k {
            "expires_in" => {
                let secs = v.parse::<u64>().map_err(|_| {
                    tpl_err(path, line, "E-HTML-TEMPLATE", format!("`cache` `expires_in:` requires a non-negative integer, found `{v}` in template `{tpl_name}`"))
                })?;
                expires_in = Some(secs);
            }
            "skip_digest" => match v {
                "true" => skip_digest = true,
                "false" => skip_digest = false,
                _ => return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("`cache` `skip_digest:` requires `true` or `false`, found `{v}` in template `{tpl_name}`"))),
            },
            _ => return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unknown option `{k}:` in `cache` in template `{tpl_name}`"))),
        }
    }
    Ok(CacheOpen { key, expires_in, skip_digest, line })
}

/// Visits free variable paths referenced by ActionView AST nodes.
pub(crate) fn visit_actionview_vars(node: &TemplateNode, mut record: impl FnMut(&str, usize)) {
    match node {
        TemplateNode::Localize { expr, line, .. } => if !is_literal_arg(expr) { record(expr, *line); },
        TemplateNode::TurboStreamFrom { channel, line } => if !is_literal_arg(channel) { record(channel, *line); },
        TemplateNode::ViewHelper { args, kwargs, line, .. } => {
            for a in args { if !is_literal_arg(a) { record(a, *line); } }
            for (_, v) in kwargs { if !is_literal_arg(v) { record(v, *line); } }
        }
        TemplateNode::FormField { model, errors_var, arg, options, line, .. } => {
            if let Some(m) = model { record(m, *line); }
            if let Some(e) = errors_var { record(e, *line); }
            if let Some(a) = arg { if !a.starts_with('[') && !is_literal_arg(a) { record(a, *line); } }
            for (_, v) in options { if !is_literal_arg(v) { record(v, *line); } }
        }
        TemplateNode::TurboFrameTag { id_expr, dom_id_prefix, line, .. } => {
            if !is_literal_arg(id_expr) { record(id_expr, *line); }
            if let Some(p) = dom_id_prefix { if !is_literal_arg(p) { record(p, *line); } }
        }
        TemplateNode::CacheBlock { key, line, .. } => if !is_literal_arg(key) { record(key, *line); },
        _ => {}
    }
}

/// Visits variable paths for streaming analysis, including `.id` lookups for `dom_id`.
pub(crate) fn visit_actionview_stream_vars(node: &TemplateNode, mut record: impl FnMut(&str)) {
    visit_actionview_vars(node, |v, _| record(v));
    match node {
        TemplateNode::ViewHelper { kind: ViewHelperKind::DomId, args, .. } if !is_literal_arg(&args[0]) => {
            record(&format!("{}.id", args[0]));
        }
        TemplateNode::TurboFrameTag { id_expr, id_is_dom_id: true, .. } if !is_literal_arg(id_expr) => {
            record(&format!("{id_expr}.id"));
        }
        _ => {}
    }
}
