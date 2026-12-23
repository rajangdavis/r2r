use crate::ir::{sanitize_ident, HtmlOptions, TagAttr, TagAttrValue, TemplateNode};
use crate::template::is_literal_arg;

/// Zero-dependency runtime helpers emitted at the top of generated `src/views.rs`.
pub(crate) const RUNTIME_HELPERS: &str = r##"#![allow(dead_code)]

/// Byte sink abstraction for zero-allocation streaming HTML emission.
pub trait HtmlByteSink {
    fn push_bytes(&mut self, bytes: &[u8]);
    fn push_byte(&mut self, byte: u8);
}

impl HtmlByteSink for Vec<u8> {
    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) { self.extend_from_slice(bytes); }
    #[inline]
    fn push_byte(&mut self, byte: u8) { self.push(byte); }
}

#[inline(always)]
fn swar_has_html_special(w: u64) -> bool {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let z = |b: u8| { let x = w ^ LO.wrapping_mul(b as u64); x.wrapping_sub(LO) & !x & HI };
    (z(b'&') | z(b'<') | z(b'>') | z(b'"') | z(b'\'')) != 0
}

/// Escapes HTML special characters directly into `out` via SWAR + zero-alloc slice scanning.
#[inline]
pub fn write_escaped_html(out: &mut String, input: &str) {
    let bytes = input.as_bytes();
    let (mut i, mut last, len) = (0usize, 0usize, bytes.len());
    while i + 8 <= len {
        let w = u64::from_ne_bytes(bytes[i..i + 8].try_into().unwrap());
        if !swar_has_html_special(w) { i += 8; continue; }
        for j in i..i + 8 {
            let esc = match bytes[j] { b'&' => "&amp;", b'<' => "&lt;", b'>' => "&gt;", b'"' => "&quot;", b'\'' => "&#x27;", _ => continue };
            if last < j { out.push_str(&input[last..j]); }
            out.push_str(esc);
            last = j + 1;
        }
        i += 8;
    }
    while i < len {
        let esc = match bytes[i] { b'&' => "&amp;", b'<' => "&lt;", b'>' => "&gt;", b'"' => "&quot;", b'\'' => "&#x27;", _ => { i += 1; continue; } };
        if last < i { out.push_str(&input[last..i]); }
        out.push_str(esc);
        last = i + 1;
        i += 1;
    }
    if last < len { out.push_str(&input[last..]); }
}

/// Escapes HTML special characters directly into a byte sink via SWAR + zero-alloc slice scanning.
#[inline]
pub fn write_escaped_html_bytes(out: &mut impl HtmlByteSink, input: &str) {
    let bytes = input.as_bytes();
    let (mut i, mut last, len) = (0usize, 0usize, bytes.len());
    while i + 8 <= len {
        let w = u64::from_ne_bytes(bytes[i..i + 8].try_into().unwrap());
        if !swar_has_html_special(w) { i += 8; continue; }
        for j in i..i + 8 {
            let esc: &[u8] = match bytes[j] { b'&' => b"&amp;", b'<' => b"&lt;", b'>' => b"&gt;", b'"' => b"&quot;", b'\'' => b"&#x27;", _ => continue };
            if last < j { out.push_bytes(&bytes[last..j]); }
            out.push_bytes(esc);
            last = j + 1;
        }
        i += 8;
    }
    while i < len {
        let esc: &[u8] = match bytes[i] { b'&' => b"&amp;", b'<' => b"&lt;", b'>' => b"&gt;", b'"' => b"&quot;", b'\'' => b"&#x27;", _ => { i += 1; continue; } };
        if last < i { out.push_bytes(&bytes[last..i]); }
        out.push_bytes(esc);
        last = i + 1;
        i += 1;
    }
    if last < len { out.push_bytes(&bytes[last..]); }
}
/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`).
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    write_escaped_html(&mut out, input);
    out
}

fn is_safe_tag(tag: &str) -> bool {
    matches!(
        tag,
        "p" | "br" | "strong" | "b" | "em" | "i" | "u" | "s" | "code" | "pre" | "blockquote"
            | "ul" | "ol" | "li" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "a" | "span"
            | "div" | "hr" | "sub" | "sup" | "table" | "thead" | "tbody" | "tr" | "th" | "td"
    )
}

fn is_drop_content_tag(tag: &str) -> bool {
    matches!(tag, "script" | "style" | "iframe" | "object" | "embed" | "svg" | "math")
}

fn is_safe_href(val: &str) -> bool {
    let cleaned: String = val
        .chars()
        .filter(|c| !c.is_ascii_control() && !c.is_ascii_whitespace())
        .flat_map(char::to_lowercase)
        .collect();
    if cleaned.starts_with("javascript:") || cleaned.starts_with("vbscript:") || cleaned.starts_with("data:") {
        return false;
    }
    cleaned.starts_with("http://") || cleaned.starts_with("https://") || cleaned.starts_with("mailto:")
        || cleaned.starts_with('/') || cleaned.starts_with('#') || !cleaned.contains(':')
}

fn sanitize_open_tag(tag: &str, raw_attrs: &str, self_closing: bool) -> String {
    let mut out = String::new();
    out.push('<');
    out.push_str(tag);
    let bytes = raw_attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') { i += 1; }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'/' { i += 1; }
        if name_start == i { break; }
        let attr_name = raw_attrs[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
        let (mut attr_val, mut has_val) = (String::new(), false);
        if i < bytes.len() && bytes[i] == b'=' {
            has_val = true;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let vstart = i;
                while i < bytes.len() && bytes[i] != q { i += 1; }
                attr_val.push_str(&raw_attrs[vstart..i]);
                if i < bytes.len() { i += 1; }
            } else {
                let vstart = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() { i += 1; }
                attr_val.push_str(&raw_attrs[vstart..i]);
            }
        }
        let allowed = match attr_name.as_str() {
            "class" | "id" | "title" => true,
            "href" if tag == "a" => has_val && is_safe_href(&attr_val),
            _ => false,
        };
        if allowed && has_val {
            out.push(' ');
            out.push_str(&attr_name);
            out.push_str("=\"");
            write_escaped_html(&mut out, &attr_val);
            out.push('"');
        }
    }
    if self_closing { out.push_str(" /"); }
    out.push('>');
    out
}

/// Sanitizes HTML against a safe tag/attribute allowlist, dropping `<script>` content and `javascript:` URLs.
pub fn sanitize_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let mut drop_until: Option<String> = None;
    while pos < input.len() {
        let rem = &input[pos..];
        let Some(lt_rel) = rem.find('<') else {
            if drop_until.is_none() { out.push_str(rem); }
            break;
        };
        if lt_rel > 0 && drop_until.is_none() { out.push_str(&rem[..lt_rel]); }
        let tag_start = pos + lt_rel;
        let Some(gt_rel) = input[tag_start + 1..].find('>') else {
            if drop_until.is_none() { write_escaped_html(&mut out, &input[tag_start..]); }
            break;
        };
        let inner = input[tag_start + 1..tag_start + 1 + gt_rel].trim();
        pos = tag_start + 1 + gt_rel + 1;
        if inner.is_empty() { continue; }
        let is_close = inner.starts_with('/');
        let body = if is_close { inner[1..].trim_start() } else { inner };
        let name_end = body.find(|c: char| c.is_ascii_whitespace() || c == '/').unwrap_or(body.len());
        let tag_name = body[..name_end].to_ascii_lowercase();
        if let Some(ref target) = drop_until {
            if is_close && &tag_name == target { drop_until = None; }
            continue;
        }
        if is_drop_content_tag(&tag_name) && !is_close {
            if !inner.ends_with('/') { drop_until = Some(tag_name); }
            continue;
        }
        if !is_safe_tag(&tag_name) { continue; }
        if is_close {
            out.push_str("</");
            out.push_str(&tag_name);
            out.push('>');
        } else {
            let self_closing = inner.ends_with('/') || matches!(tag_name.as_str(), "br" | "hr");
            out.push_str(&sanitize_open_tag(&tag_name, &body[name_end..], self_closing));
        }
    }
    out
}

/// Returns `true` when `input` contains at least one emoji and only emoji/whitespace characters.
pub fn is_all_emoji_html(input: &str) -> bool {
    let mut saw_emoji = false;
    for ch in input.chars() {
        if ch.is_whitespace() || matches!(ch, '\u{200D}' | '\u{FE0E}' | '\u{FE0F}' | '\u{20E3}' | '\u{1F3FB}'..='\u{1F3FF}') {
            continue;
        }
        let is_emoji = matches!(
            ch,
            '\u{1F300}'..='\u{1FAFF}' | '\u{2600}'..='\u{27BF}' | '\u{2300}'..='\u{23FF}'
                | '\u{1F1E6}'..='\u{1F1FF}' | '\u{2B50}' | '\u{2B55}' | '\u{203C}'
                | '\u{2049}' | '\u{2139}' | '\u{2194}'..='\u{2199}' | '\u{21A9}'..='\u{21AA}'
                | '\u{3030}' | '\u{303D}' | '\u{3297}' | '\u{3299}'
        );
        if !is_emoji { return false; }
        saw_emoji = true;
    }
    saw_emoji
}

/// Resolves a logical asset path against sorted `ASSET_DIGESTS` without allocation on hits.
pub fn asset_path_cow(logical: &str) -> std::borrow::Cow<'static, str> {
    match ASSET_DIGESTS.binary_search_by_key(&logical, |&(k, _)| k) {
        Ok(idx) => std::borrow::Cow::Borrowed(ASSET_DIGESTS[idx].1),
        Err(_) => std::borrow::Cow::Owned(format!("/assets/{logical}")),
    }
}

/// Resolves a logical asset path against `ASSET_DIGESTS`, falling back to `/assets/{logical}`.
pub fn asset_path(logical: &str) -> String {
    asset_path_cow(logical).into_owned()
}
"##;

/// Tracks which `loop.*` runtime bindings are required by a single `{% for %}` loop body.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LoopMetaUsage {
    pub uses_idx: bool,
    pub uses_len: bool,
}

impl LoopMetaUsage {
    pub(crate) fn any(self) -> bool { self.uses_idx || self.uses_len }

    fn record_path(&mut self, path: &str) {
        match path {
            "loop.index" | "loop.index0" | "loop.first" => self.uses_idx = true,
            "loop.last" => { self.uses_idx = true; self.uses_len = true; }
            "loop.length" => self.uses_len = true,
            _ => {}
        }
    }
}

/// Scans a `{% for %}` body (without entering nested `For` bodies) for `loop.*` metadata usage.
pub(crate) fn scan_loop_meta_usage(nodes: &[TemplateNode]) -> LoopMetaUsage {
    fn walk(nodes: &[TemplateNode], usage: &mut LoopMetaUsage) {
        for node in nodes {
            match node {
                TemplateNode::EscapedVar { name, .. } | TemplateNode::RawVar { name, .. }
                | TemplateNode::SanitizedVar { name, .. } => usage.record_path(name),
                TemplateNode::SanitizedProfileVar { name, host_var, mentions_var, .. }
                | TemplateNode::EditableProfileVar { name, host_var, mentions_var, .. } => {
                    usage.record_path(name);
                    if let Some(h) = host_var { usage.record_path(h); }
                    if let Some(m) = mentions_var { usage.record_path(m); }
                }
                TemplateNode::ImageTag { attrs, .. } => {
                    for attr in attrs {
                        if let TagAttrValue::Var(v) = &attr.value { usage.record_path(v); }
                    }
                }
                TemplateNode::If { cond, then_branch, else_branch, .. } => {
                    usage.record_path(cond);
                    walk(then_branch, usage);
                    walk(else_branch, usage);
                }
                TemplateNode::IfEq { var, literal, rhs_is_var, then_branch, else_branch, .. } => {
                    usage.record_path(var);
                    if *rhs_is_var { usage.record_path(literal); }
                    walk(then_branch, usage);
                    walk(else_branch, usage);
                }
                TemplateNode::IfSound { var, then_branch, else_branch, .. }
                | TemplateNode::IfAllEmoji { var, then_branch, else_branch, .. } => {
                    usage.record_path(var);
                    walk(then_branch, usage);
                    walk(else_branch, usage);
                }
                TemplateNode::ContentFor { body, .. } => walk(body, usage),
                TemplateNode::For { list, .. } => usage.record_path(list),
                TemplateNode::PartialCall { args, .. } | TemplateNode::Translate { args, .. } => {
                    for (_, v) in args {
                        if !is_literal_arg(v) { usage.record_path(v); }
                    }
                }
                _ => {}
            }
        }
    }
    let mut usage = LoopMetaUsage::default();
    walk(nodes, &mut usage);
    usage
}

/// Evaluates a `loop.*` path as a Rust string expression `(expr, is_owned_string)`.
pub(crate) fn loop_meta_str_expr(path: &str, depth: usize) -> Option<(String, bool)> {
    match path {
        "loop.index" => Some((format!("(_loop_idx_{depth} + 1).to_string()"), true)),
        "loop.index0" => Some((format!("_loop_idx_{depth}.to_string()"), true)),
        "loop.first" => Some((format!("(if _loop_idx_{depth} == 0 {{ \"true\" }} else {{ \"false\" }})"), false)),
        "loop.last" => Some((format!("(if _loop_idx_{depth} + 1 == _loop_len_{depth} {{ \"true\" }} else {{ \"false\" }})"), false)),
        "loop.length" => Some((format!("_loop_len_{depth}.to_string()"), true)),
        _ => None,
    }
}

/// Evaluates a `loop.*` path as a Rust boolean condition for `{% if loop.* %}`.
pub(crate) fn loop_meta_bool_expr(path: &str, depth: usize) -> Option<String> {
    match path {
        "loop.first" => Some(format!("_loop_idx_{depth} == 0")),
        "loop.last" => Some(format!("_loop_idx_{depth} + 1 == _loop_len_{depth}")),
        "loop.index" => Some(format!("(_loop_idx_{depth} + 1) != 0")),
        "loop.index0" => Some(format!("_loop_idx_{depth} != 0")),
        "loop.length" => Some(format!("_loop_len_{depth} != 0")),
        _ => None,
    }
}

/// Converts `(expr, owned)` to a `&str`-compatible Rust argument expression.
pub(crate) fn as_str_ref(expr: String, owned: bool) -> String {
    if owned { format!("&{expr}") } else { expr }
}

/// Formats a `(expr, is_owned_string)` pair as a `&str` slice expression for comparisons.
pub(crate) fn as_str_slice(expr: String, owned: bool) -> String {
    if owned { format!("{expr}.as_str()") } else { expr }
}

/// Escapes static HTML attribute text at compile time.
pub(crate) fn html_escape_static(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Resolves a logical asset path against `options.asset_digests` at compile time.
pub(crate) fn resolve_asset_digest(options: &HtmlOptions, logical: &str) -> String {
    for (k, v) in &options.asset_digests {
        if k == logical { return v.clone(); }
    }
    format!("/assets/{logical}")
}

fn json_escape_for_script(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '/' if i > 0 && chars[i - 1] == '<' => out.push_str("\\/"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Renders `<script type="importmap" data-turbo-track="reload">{"imports":{...}}</script>`.
pub(crate) fn build_importmap_html(options: &HtmlOptions) -> String {
    let mut out = String::from("<script type=\"importmap\" data-turbo-track=\"reload\">{\"imports\":{");
    for (idx, (specifier, logical)) in options.importmap_pins.iter().enumerate() {
        if idx > 0 { out.push(','); }
        let resolved = resolve_asset_digest(options, logical);
        out.push_str(&json_escape_for_script(specifier));
        out.push(':');
        out.push_str(&json_escape_for_script(&resolved));
    }
    out.push_str("}}</script>");
    out
}

/// Formats a static string as a Rust byte-slice literal for `HtmlByteSink::push_bytes`.
pub(crate) fn rust_byte_slice_lit(s: &str) -> String {
    if s.bytes().all(|b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t')) {
        let mut out = String::with_capacity(s.len() + 3);
        out.push_str("b\"");
        for b in s.bytes() {
            match b {
                b'\\' => out.push_str("\\\\"),
                b'"' => out.push_str("\\\""),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                _ => out.push(b as char),
            }
        }
        out.push('"');
        out
    } else {
        format!("{s:?}.as_bytes()")
    }
}

/// Emits `for` loop header for `.lines()` iterables with optional index/length bindings.
pub(crate) fn emit_for_lines_header(
    pad: &str,
    list_expr: &str,
    loop_var: &str,
    depth: usize,
    usage: LoopMetaUsage,
    out: &mut Vec<String>,
) {
    if usage.uses_len {
        out.push(format!("{pad}let _loop_items_{depth}: Vec<&str> = {list_expr}.lines().collect();"));
        out.push(format!("{pad}let _loop_len_{depth} = _loop_items_{depth}.len();"));
        if usage.uses_idx {
            out.push(format!("{pad}for (_loop_idx_{depth}, {loop_var}) in _loop_items_{depth}.into_iter().enumerate() {{"));
        } else {
            out.push(format!("{pad}for {loop_var} in _loop_items_{depth} {{"));
        }
    } else if usage.uses_idx {
        out.push(format!("{pad}for (_loop_idx_{depth}, {loop_var}) in {list_expr}.lines().enumerate() {{"));
    } else {
        out.push(format!("{pad}for {loop_var} in {list_expr}.lines() {{"));
    }
}

/// Emits `for` loop header for O(1) `Type::List` slice iterables with optional index/length.
pub(crate) fn emit_for_slice_header(
    pad: &str,
    list_expr: &str,
    loop_var: &str,
    depth: usize,
    usage: LoopMetaUsage,
    out: &mut Vec<String>,
) {
    if usage.uses_len {
        out.push(format!("{pad}let _loop_len_{depth} = {list_expr}.len();"));
    }
    if usage.uses_idx {
        out.push(format!("{pad}for (_loop_idx_{depth}, {loop_var}) in {list_expr}.iter().enumerate() {{"));
    } else {
        out.push(format!("{pad}for {loop_var} in {list_expr} {{"));
    }
}

/// Emits `<img ... src="..." />` into either a `String` buffer (`is_bytes = false`) or an `HtmlByteSink` (`is_bytes = true`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_image_tag<F>(
    logical: &str,
    attrs: &[TagAttr],
    target: &str,
    pad: &str,
    is_bytes: bool,
    out: &mut Vec<String>,
    mut resolve_var: F,
) where
    F: FnMut(&str) -> (String, bool),
{
    let push_lit = |s: &str, out: &mut Vec<String>| {
        if is_bytes {
            out.push(format!("{pad}{target}.push_bytes({});", rust_byte_slice_lit(s)));
        } else {
            out.push(format!("{pad}{target}.push_str({s:?});"));
        }
    };
    let push_esc = |arg: &str, out: &mut Vec<String>| {
        if is_bytes {
            out.push(format!("{pad}write_escaped_html_bytes({target}, {arg});"));
        } else {
            out.push(format!("{pad}write_escaped_html(&mut {target}, {arg});"));
        }
    };
    let mut static_head = String::from("<img");
    for attr in attrs {
        match &attr.value {
            TagAttrValue::Static(val) => {
                static_head.push(' ');
                static_head.push_str(&attr.name);
                static_head.push_str("=\"");
                static_head.push_str(&html_escape_static(val));
                static_head.push('"');
            }
            TagAttrValue::Bool(true) => {
                static_head.push(' ');
                static_head.push_str(&attr.name);
                static_head.push_str("=\"");
                static_head.push_str(&attr.name);
                static_head.push('"');
            }
            TagAttrValue::Bool(false) => {}
            TagAttrValue::Var(var) => {
                static_head.push(' ');
                static_head.push_str(&attr.name);
                static_head.push_str("=\"");
                push_lit(&static_head, out);
                static_head.clear();
                let (expr, owned) = resolve_var(var);
                push_esc(&as_str_ref(expr, owned), out);
                static_head.push('"');
            }
        }
    }
    static_head.push_str(" src=\"");
    push_lit(&static_head, out);
    push_esc(&format!("&*asset_path_cow({logical:?})"), out);
    push_lit("\" />", out);
}

/// Emits a sanitizer or editable-profile expression into a `String` buffer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_sanitized_string(
    use_external: bool,
    profile: Option<&str>,
    editable: bool,
    expr_ref: &str,
    host_ref: &str,
    mentions_ref: &str,
    target: &str,
    pad: &str,
    out: &mut Vec<String>,
) {
    if use_external {
        match (profile, editable) {
            (None, _) => out.push(format!("{pad}crate::sanitizer::sanitize_default_into(&mut {target}, {expr_ref});")),
            (Some(p), false) => out.push(format!("{pad}crate::sanitizer::sanitize_profile_{}_into(&mut {target}, {expr_ref}, {host_ref}, {mentions_ref});", sanitize_ident(p))),
            (Some(p), true) => out.push(format!("{pad}crate::sanitizer::editable_profile_{}_into(&mut {target}, {expr_ref}, {host_ref}, {mentions_ref});", sanitize_ident(p))),
        }
    } else if editable {
        out.push(format!("{pad}{target}.push_str(\"value=\\\"\");"));
        out.push(format!("{pad}write_escaped_html(&mut {target}, {expr_ref});"));
        out.push(format!("{pad}{target}.push('\"');"));
    } else {
        out.push(format!("{pad}{target}.push_str(&sanitize_html({expr_ref}));"));
    }
}

/// Emits a sanitizer or editable-profile expression into an `HtmlByteSink`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_sanitized_bytes(
    use_external: bool,
    profile: Option<&str>,
    editable: bool,
    expr_ref: &str,
    host_ref: &str,
    mentions_ref: &str,
    target: &str,
    pad: &str,
    out: &mut Vec<String>,
) {
    if use_external {
        out.push(format!("{pad}{{"));
        out.push(format!("{pad}    let mut _san = String::new();"));
        emit_sanitized_string(true, profile, editable, expr_ref, host_ref, mentions_ref, "_san", &format!("{pad}    "), out);
        out.push(format!("{pad}    {target}.push_bytes(_san.as_bytes());"));
        out.push(format!("{pad}}}"));
    } else if editable {
        out.push(format!("{pad}{target}.push_bytes(b\"value=\\\"\");"));
        out.push(format!("{pad}write_escaped_html_bytes({target}, {expr_ref});"));
        out.push(format!("{pad}{target}.push_byte(b'\"');"));
    } else {
        out.push(format!("{pad}{target}.push_bytes(sanitize_html({expr_ref}).as_bytes());"));
    }
}
