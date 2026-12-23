//! DSL parsers and semantic validation for `sanitizer` and `importmap` declarations.

use crate::ir::AxumIr;
use crate::ir_sanitizer::{SanitizerSpec, SoundAsset};
use crate::reader::decl::bad_loc;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall};
use r2r_html::TemplateNode;
use std::collections::BTreeMap;
use std::path::{Component, Path};

const FORBIDDEN_TAGS: &[&str] = &[
    "script", "style", "iframe", "svg", "math", "object", "embed", "applet",
    "base", "form", "meta", "link", "template", "frame", "frameset", "noscript",
];

const FORBIDDEN_ATTRS: &[&str] = &["style", "srcdoc", "formaction", "xlink:href", "xmlns"];

const ALLOWED_SANITIZER_KWS: &[&str] = &[
    "tags", "attributes", "link_rel", "autolink_target", "attachments", "sound_partials", "sounds",
];

fn is_snake_ident(name: &str) -> bool {
    !name.is_empty()
        && name.as_bytes()[0].is_ascii_lowercase()
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_safe_rel_asset_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return false;
    }
    !p.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
}

fn parse_string_list(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    field: &str,
) -> Result<Vec<String>, CompileError> {
    let Some(arr) = node.as_array_node() else {
        return Err(bad_loc(
            path, source, &node.location(), "E-SANITIZER",
            format!("`{field}:` must be an array of strings or symbols"),
        ));
    };
    let mut out = Vec::new();
    for elem in arr.elements().iter() {
        let Some(s) = prism_util::as_symbol_or_string(&elem) else {
            return Err(bad_loc(
                path, source, &elem.location(), "E-SANITIZER",
                format!("each entry in `{field}:` must be a string or symbol"),
            ));
        };
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

fn hash_entries<'a>(node: &ruby_prism::Node<'a>) -> Option<Vec<ruby_prism::AssocNode<'a>>> {
    let elems: Vec<_> = if let Some(h) = node.as_hash_node() {
        h.elements().iter().collect()
    } else if let Some(kh) = node.as_keyword_hash_node() {
        kh.elements().iter().collect()
    } else {
        return None;
    };
    let mut out = Vec::with_capacity(elems.len());
    for elem in elems {
        out.push(elem.as_assoc_node()?);
    }
    Some(out)
}

fn validate_tag_name(path: &str, source: &str, loc: &ruby_prism::Location<'_>, tag: &str) -> Result<String, CompileError> {
    let lower = tag.trim().to_ascii_lowercase();
    if lower.is_empty() || !lower.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(bad_loc(
            path, source, loc, "E-SANITIZER",
            format!("invalid HTML tag `{tag}` in `sanitizer` allowlist"),
        ));
    }
    if FORBIDDEN_TAGS.contains(&lower.as_str()) {
        return Err(bad_loc(
            path, source, loc, "E-SANITIZER",
            format!("forbidden dangerous tag `{lower}` cannot be allowed in a `sanitizer`"),
        ));
    }
    Ok(lower)
}

fn validate_attr_name(path: &str, source: &str, loc: &ruby_prism::Location<'_>, attr: &str) -> Result<String, CompileError> {
    let lower = attr.trim().to_ascii_lowercase();
    if lower.is_empty() || !lower.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')) {
        return Err(bad_loc(
            path, source, loc, "E-SANITIZER",
            format!("invalid HTML attribute `{attr}` in `sanitizer` allowlist"),
        ));
    }
    if lower.starts_with("on") || FORBIDDEN_ATTRS.contains(&lower.as_str()) {
        return Err(bad_loc(
            path, source, loc, "E-SANITIZER",
            format!("forbidden dangerous attribute `{lower}` cannot be allowed in a `sanitizer`"),
        ));
    }
    Ok(lower)
}

/// Parse a `sanitizer :name, tags: [...], attributes: [...]` declaration.
pub fn parse_sanitizer_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-SANITIZER", "`sanitizer` requires a profile name symbol")
    })?;
    if !is_snake_ident(&name) {
        return Err(bad_loc(
            path, source, &call.loc, "E-SANITIZER",
            format!("sanitizer name `{name}` must be a snake_case identifier"),
        ));
    }
    if ir.sanitizers.iter().any(|s| s.name == name) {
        return Err(bad_loc(
            path, source, &call.loc, "E-SANITIZER",
            format!("duplicate sanitizer declaration `:{name}`"),
        ));
    }
    for (k, _, _) in &call.kw {
        if !ALLOWED_SANITIZER_KWS.contains(&k.as_str()) {
            return Err(bad_loc(
                path, source, &call.loc, "E-SANITIZER",
                format!("unknown option `{k}:` on `sanitizer :{name}`"),
            ));
        }
    }
    let tags_node = call.kw_get("tags").ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-SANITIZER", format!("`sanitizer :{name}` requires `tags:`"))
    })?;
    let raw_tags = parse_string_list(path, source, tags_node, "tags")?;
    let mut tags = Vec::with_capacity(raw_tags.len());
    for t in raw_tags {
        tags.push(validate_tag_name(path, source, &tags_node.location(), &t)?);
    }
    let mut attributes = Vec::new();
    if let Some(attr_node) = call.kw_get("attributes") {
        for a in parse_string_list(path, source, attr_node, "attributes")? {
            attributes.push(validate_attr_name(path, source, &attr_node.location(), &a)?);
        }
    }
    let link_rel = match call.kw_get("link_rel") {
        None => true,
        Some(n) => prism_util::as_bool(n).ok_or_else(|| {
            bad_loc(path, source, &n.location(), "E-SANITIZER", "`link_rel:` must be a boolean")
        })?,
    };
    let autolink_target = match call.kw_get("autolink_target") {
        None => None,
        Some(n) => {
            let t = prism_util::as_string(n).ok_or_else(|| {
                bad_loc(path, source, &n.location(), "E-SANITIZER", "`autolink_target:` must be a string")
            })?;
            if t.is_empty() || t.chars().any(|c| matches!(c, '<' | '>' | '"' | '\'' | '\r' | '\n' | '\0') || c.is_whitespace()) {
                return Err(bad_loc(
                    path, source, &n.location(), "E-SANITIZER",
                    format!("invalid `autolink_target:` value `{t}`"),
                ));
            }
            Some(t)
        }
    };
    let mut attachments = BTreeMap::new();
    if let Some(att_node) = call.kw_get("attachments") {
        let entries = hash_entries(att_node).ok_or_else(|| {
            bad_loc(path, source, &att_node.location(), "E-SANITIZER", "`attachments:` must be a Hash")
        })?;
        for assoc in entries {
            let mime = prism_util::as_string(&assoc.key()).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                bad_loc(path, source, &assoc.key().location(), "E-SANITIZER", "`attachments:` keys must be non-empty MIME strings")
            })?;
            let partial = prism_util::as_symbol_or_string(&assoc.value()).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                bad_loc(path, source, &assoc.value().location(), "E-SANITIZER", "`attachments:` values must be partial names")
            })?;
            attachments.insert(mime, partial);
        }
    }
    let mut sound_partials = BTreeMap::new();
    if let Some(sp_node) = call.kw_get("sound_partials") {
        let entries = hash_entries(sp_node).ok_or_else(|| {
            bad_loc(path, source, &sp_node.location(), "E-SANITIZER", "`sound_partials:` must be a Hash")
        })?;
        for assoc in entries {
            let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
                bad_loc(path, source, &assoc.key().location(), "E-SANITIZER", "`sound_partials:` keys must be `:text` or `:image`")
            })?;
            if k != "text" && k != "image" {
                return Err(bad_loc(
                    path, source, &assoc.key().location(), "E-SANITIZER",
                    format!("unknown `sound_partials:` key `{k}` (expected `:text` or `:image`)"),
                ));
            }
            let partial = prism_util::as_symbol_or_string(&assoc.value()).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                bad_loc(path, source, &assoc.value().location(), "E-SANITIZER", "`sound_partials:` values must be partial names")
            })?;
            sound_partials.insert(k, partial);
        }
    }
    let mut sounds = BTreeMap::new();
    if let Some(snd_node) = call.kw_get("sounds") {
        let entries = hash_entries(snd_node).ok_or_else(|| {
            bad_loc(path, source, &snd_node.location(), "E-SANITIZER", "`sounds:` must be a Hash")
        })?;
        for assoc in entries {
            let k = prism_util::as_symbol_or_string(&assoc.key()).filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')).ok_or_else(|| {
                bad_loc(path, source, &assoc.key().location(), "E-SANITIZER", "`sounds:` keys must be non-empty alphanumeric/underscore names")
            })?;
            let val = assoc.value();
            if let Some(txt) = prism_util::as_string(&val) {
                sounds.insert(k, SoundAsset::Text(txt));
            } else if let Some(arr) = val.as_array_node() {
                let elems: Vec<_> = arr.elements().iter().collect();
                if elems.len() != 3 {
                    return Err(bad_loc(
                        path, source, &val.location(), "E-SANITIZER",
                        "image sound entry must be `[path, width, height]`",
                    ));
                }
                let img_path = prism_util::as_string(&elems[0]).filter(|s| is_safe_rel_asset_path(s)).ok_or_else(|| {
                    bad_loc(path, source, &elems[0].location(), "E-SANITIZER", "image sound path must be a safe relative asset path")
                })?;
                let width = prism_util::as_i64(&elems[1]).filter(|&w| w > 0).and_then(|w| u32::try_from(w).ok()).ok_or_else(|| {
                    bad_loc(path, source, &elems[1].location(), "E-SANITIZER", "image sound width must be a positive integer")
                })?;
                let height = prism_util::as_i64(&elems[2]).filter(|&h| h > 0).and_then(|h| u32::try_from(h).ok()).ok_or_else(|| {
                    bad_loc(path, source, &elems[2].location(), "E-SANITIZER", "image sound height must be a positive integer")
                })?;
                sounds.insert(k, SoundAsset::Image { path: img_path, width, height });
            } else {
                return Err(bad_loc(
                    path, source, &val.location(), "E-SANITIZER",
                    "`sounds:` values must be a display string or `[path, width, height]`",
                ));
            }
        }
    }
    if sounds.is_empty() && !sound_partials.is_empty() {
        return Err(bad_loc(
            path, source, &call.loc, "E-SANITIZER",
            format!("`sanitizer :{name}` declares `sound_partials:` without `sounds:`"),
        ));
    }
    if sounds.values().any(|s| matches!(s, SoundAsset::Text(_))) && !sound_partials.contains_key("text") {
        return Err(bad_loc(
            path, source, &call.loc, "E-SANITIZER",
            format!("`sanitizer :{name}` has text sounds and requires `sound_partials: {{ text: ... }}`"),
        ));
    }
    if sounds.values().any(|s| matches!(s, SoundAsset::Image { .. })) && !sound_partials.contains_key("image") {
        return Err(bad_loc(
            path, source, &call.loc, "E-SANITIZER",
            format!("`sanitizer :{name}` has image sounds and requires `sound_partials: {{ image: ... }}`"),
        ));
    }
    let line = prism_util::node_span(index, source, &call.loc).line;
    ir.sanitizers.push(SanitizerSpec {
        name, tags, attributes, link_rel, autolink_target, attachments, sound_partials, sounds, line,
    });
    Ok(())
}

/// Parse an `importmap do pin "app", to: "application.js" end` declaration.
pub fn parse_importmap_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    let Some(ref block) = call.block else {
        return Err(bad_loc(
            path, source, &call.loc, "E-IMPORTMAP",
            "`importmap` requires a `do ... end` block of `pin` declarations",
        ));
    };
    let Some(body) = block.body() else { return Ok(()); };
    let Some(stmts) = body.as_statements_node() else { return Ok(()); };
    for stmt in stmts.body().iter() {
        let Some(raw) = stmt.as_call_node() else {
            return Err(bad_loc(
                path, source, &stmt.location(), "E-IMPORTMAP",
                "expected `pin` declaration inside `importmap` block",
            ));
        };
        let pin = DslCall::from_call(&raw, index, path, source)?;
        if pin.name != "pin" {
            return Err(bad_loc(
                path, source, &pin.loc, "E-IMPORTMAP",
                format!("unknown statement `{}` inside `importmap` (expected `pin`)", pin.name),
            ));
        }
        for (k, _, _) in &pin.kw {
            if k != "to" {
                return Err(bad_loc(
                    path, source, &pin.loc, "E-IMPORTMAP",
                    format!("unknown option `{k}:` on `importmap` `pin` (expected `to:`)"),
                ));
            }
        }
        let spec = pin.pos.first().and_then(prism_util::as_string).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
            bad_loc(path, source, &pin.loc, "E-IMPORTMAP", "`pin` requires a non-empty module specifier string")
        })?;
        let logical = match pin.kw_get("to") {
            Some(n) => prism_util::as_string(n).ok_or_else(|| {
                bad_loc(path, source, &n.location(), "E-IMPORTMAP", "`pin` `to:` option must be a string")
            })?,
            None => format!("{spec}.js"),
        };
        if !is_safe_rel_asset_path(&logical) {
            return Err(bad_loc(
                path, source, &pin.loc, "E-IMPORTMAP",
                format!("`pin` target `{logical}` must be a safe relative asset path"),
            ));
        }
        if let Some(slot) = ir.html.options.importmap_pins.iter_mut().find(|(k, _)| k == &spec) {
            slot.1 = logical;
        } else {
            ir.html.options.importmap_pins.push((spec, logical));
        }
    }
    Ok(())
}

fn validate_nodes_sanitizers(
    path: &str,
    sanitizers: &[SanitizerSpec],
    nodes: &[TemplateNode],
) -> Result<(), CompileError> {
    for node in nodes {
        match node {
            TemplateNode::SanitizedProfileVar { profile, line, .. }
            | TemplateNode::EditableProfileVar { profile, line, .. } => {
                if !sanitizers.iter().any(|s| s.name == *profile) {
                    return Err(CompileError::from_diagnostic(Diagnostic::at(
                        path,
                        Span { line: *line, col: 1, end_line: *line, end_col: 1 },
                        "E-SANITIZER",
                        format!("template references unknown sanitizer profile `:{profile}`"),
                    )));
                }
            }
            TemplateNode::IfSound { profile, then_branch, else_branch, line, .. } => {
                let Some(spec) = sanitizers.iter().find(|s| s.name == *profile) else {
                    return Err(CompileError::from_diagnostic(Diagnostic::at(
                        path,
                        Span { line: *line, col: 1, end_line: *line, end_col: 1 },
                        "E-SANITIZER",
                        format!("`| sound :{profile}` references unknown sanitizer profile `:{profile}`"),
                    )));
                };
                if spec.sounds.is_empty() {
                    return Err(CompileError::from_diagnostic(Diagnostic::at(
                        path,
                        Span { line: *line, col: 1, end_line: *line, end_col: 1 },
                        "E-SANITIZER",
                        format!("`| sound :{profile}` requires `sanitizer :{profile}` to declare `sounds:`"),
                    )));
                }
                validate_nodes_sanitizers(path, sanitizers, then_branch)?;
                validate_nodes_sanitizers(path, sanitizers, else_branch)?;
            }
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                validate_nodes_sanitizers(path, sanitizers, then_branch)?;
                validate_nodes_sanitizers(path, sanitizers, else_branch)?;
            }
            TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. } => {
                validate_nodes_sanitizers(path, sanitizers, body)?;
            }
            _ => {}
        }
    }
    Ok(())
}

struct RouteSanitizeValidator<'a> {
    path: &'a str,
    sanitizers: &'a [SanitizerSpec],
    line: usize,
    err: Option<CompileError>,
}

impl<'pr> ruby_prism::Visit<'pr> for RouteSanitizeValidator<'_> {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if self.err.is_some() {
            return;
        }
        if node.receiver().is_none() && node.name().as_slice() == b"sanitize_html" {
            let args: Vec<_> = node
                .arguments()
                .map(|a| a.arguments().iter().collect())
                .unwrap_or_default();
            if args.is_empty() || args.len() > 2 {
                self.err = Some(CompileError::from_diagnostic(Diagnostic::at(
                    self.path,
                    Span { line: self.line, col: 1, end_line: self.line, end_col: 1 },
                    "E-SANITIZER",
                    "`sanitize_html` expects 1 or 2 arguments: `sanitize_html(html)` or `sanitize_html(html, :profile)`",
                )));
                return;
            }
            if args.len() == 2 {
                let Some(profile) = prism_util::as_symbol_or_string(&args[1]) else {
                    self.err = Some(CompileError::from_diagnostic(Diagnostic::at(
                        self.path,
                        Span { line: self.line, col: 1, end_line: self.line, end_col: 1 },
                        "E-SANITIZER",
                        "`sanitize_html` profile argument must be a symbol or string literal",
                    )));
                    return;
                };
                if !self.sanitizers.iter().any(|s| s.name == profile) {
                    self.err = Some(CompileError::from_diagnostic(Diagnostic::at(
                        self.path,
                        Span { line: self.line, col: 1, end_line: self.line, end_col: 1 },
                        "E-SANITIZER",
                        format!("`sanitize_html` references unknown sanitizer profile `:{profile}`"),
                    )));
                    return;
                }
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

fn validate_route_sanitize_calls(
    path: &str,
    sanitizers: &[SanitizerSpec],
    body_source: &str,
    line: usize,
) -> Result<(), CompileError> {
    if !body_source.contains("sanitize_html") {
        return Ok(());
    }
    let trimmed = body_source.trim();
    let wrapped = if trimmed.starts_with("do") || trimmed.starts_with('{') {
        format!("__r2r_route {trimmed}")
    } else {
        trimmed.to_string()
    };
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    let mut visitor = RouteSanitizeValidator { path, sanitizers, line, err: None };
    ruby_prism::Visit::visit(&mut visitor, &parsed.node());
    match visitor.err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Post-hydration validation of sanitizer references, attachment/sound partials, and external flag.
pub fn validate_sanitizers(path: &str, ir: &mut AxumIr) -> Result<(), CompileError> {
    for layout in &ir.html.layouts {
        validate_nodes_sanitizers(path, &ir.sanitizers, &layout.nodes)?;
    }
    for partial in &ir.html.partials {
        validate_nodes_sanitizers(path, &ir.sanitizers, &partial.nodes)?;
    }
    for view in &ir.html.views {
        validate_nodes_sanitizers(path, &ir.sanitizers, &view.nodes)?;
    }
    for route in &ir.routes {
        validate_route_sanitize_calls(path, &ir.sanitizers, &route.body_source, route.line)?;
    }
    if let Some(ref nf) = ir.not_found {
        validate_route_sanitize_calls(path, &ir.sanitizers, &nf.body_source, nf.line)?;
    }
    for spec in &ir.sanitizers {
        for (mime, partial_name) in &spec.attachments {
            if ir.html.find_partial(partial_name).is_none() && ir.html.find_view(partial_name).is_none() {
                return Err(CompileError::from_diagnostic(Diagnostic::at(
                    path,
                    Span { line: spec.line, col: 1, end_line: spec.line, end_col: 1 },
                    "E-SANITIZER",
                    format!(
                        "sanitizer `:{}` attachment `{mime}` references unknown partial `{partial_name}`",
                        spec.name
                    ),
                )));
            }
        }
        for (kind, partial_name) in &spec.sound_partials {
            if ir.html.find_partial(partial_name).is_none() && ir.html.find_view(partial_name).is_none() {
                return Err(CompileError::from_diagnostic(Diagnostic::at(
                    path,
                    Span { line: spec.line, col: 1, end_line: spec.line, end_col: 1 },
                    "E-SANITIZER",
                    format!(
                        "sanitizer `:{}` sound partial `{kind}` references unknown partial `{partial_name}`",
                        spec.name
                    ),
                )));
            }
        }
    }
    ir.html.options.use_external_sanitizer = crate::ir_sanitizer::ir_needs_sanitizer(ir);
    Ok(())
}
