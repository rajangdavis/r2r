//! Compile-time `E-SECRET-LEAK` pass rejecting `Type::Secret` locals inside HTML templates.

use crate::ir::{AttrSegment, BlockTagAttr, HtmlIr, LocalSpec, TagAttrValue, TemplateNode};
use crate::template::{normalize_var_path, split_parent_prefix};
use crate::template_actionview::visit_actionview_vars;
use crate::template_block_tags::signed_helper_var;
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::types::Type;
use std::collections::BTreeSet;

fn is_secret_type(ty: &Type) -> bool {
    match ty {
        Type::Secret(_) => true,
        Type::Opt(inner) | Type::List(inner) | Type::Map(inner) | Type::Set(inner) => is_secret_type(inner),
        Type::Result(ok, err) => is_secret_type(ok) || is_secret_type(err),
        _ => false,
    }
}

fn secret_local_names(locals: &[LocalSpec]) -> BTreeSet<String> {
    locals
        .iter()
        .filter(|l| is_secret_type(&l.ty))
        .map(|l| l.name.clone())
        .collect()
}

fn is_literal_val(raw: &str) -> bool {
    let s = raw.trim();
    s.is_empty()
        || s.starts_with('"')
        || s.starts_with('\'')
        || matches!(s, "true" | "false" | "nil")
        || s.parse::<f64>().is_ok()
}

fn secret_err(path: &str, line: usize, kind: &str, owner: &str, root: &str, site: &str) -> CompileError {
    let l = line.max(1);
    CompileError::from_diagnostic(Diagnostic::at(
        path,
        Span { line: l, col: 1, end_line: l, end_col: 1 },
        "E-SECRET-LEAK",
        format!("cannot expose secret local `{root}` in {kind} `{owner}` ({site})"),
    ))
}

fn check_var_ref(
    path: &str,
    kind: &str,
    owner: &str,
    site: &str,
    raw: &str,
    line: usize,
    bound: &[String],
    secrets: &BTreeSet<String>,
) -> Result<(), CompileError> {
    if is_literal_val(raw) || raw.starts_with("loop.") {
        return Ok(());
    }
    let norm = normalize_var_path(raw);
    let (climb, rest) = split_parent_prefix(&norm);
    let root = rest.split('.').next().unwrap_or(rest);
    let root = root.split('[').next().unwrap_or(root);
    let visible = bound.len().saturating_sub(climb);
    if bound[..visible].iter().any(|b| b == root) {
        return Ok(());
    }
    if secrets.contains(root) {
        return Err(secret_err(path, line, kind, owner, root, site));
    }
    Ok(())
}

fn check_segments(
    path: &str,
    kind: &str,
    owner: &str,
    segments: &[AttrSegment],
    bound: &[String],
    secrets: &BTreeSet<String>,
) -> Result<(), CompileError> {
    for seg in segments {
        if let AttrSegment::Expr(node) = seg {
            check_nodes(path, kind, owner, std::slice::from_ref(node), bound, secrets)?;
        }
    }
    Ok(())
}

fn check_block_attrs(
    path: &str,
    kind: &str,
    owner: &str,
    attrs: &[BlockTagAttr],
    bound: &[String],
    secrets: &BTreeSet<String>,
) -> Result<(), CompileError> {
    for attr in attrs {
        if let BlockTagAttr::Static { segments, .. } = attr {
            check_segments(path, kind, owner, segments, bound, secrets)?;
        }
    }
    Ok(())
}

fn check_nodes(
    path: &str,
    kind: &str,
    owner: &str,
    nodes: &[TemplateNode],
    bound: &[String],
    secrets: &BTreeSet<String>,
) -> Result<(), CompileError> {
    for node in nodes {
        match node {
            TemplateNode::Literal(_)
            | TemplateNode::Yield { .. }
            | TemplateNode::YieldSlot { .. }
            | TemplateNode::AssetPath { .. }
            | TemplateNode::ImportmapTags { .. }
            | TemplateNode::CsrfToken { .. } => {}
            TemplateNode::Args { names, line } => {
                for n in names {
                    check_var_ref(path, kind, owner, "template args", n, *line, bound, secrets)?;
                }
            }
            TemplateNode::ContentFor { body, .. } => {
                check_nodes(path, kind, owner, body, bound, secrets)?;
            }
            TemplateNode::EscapedVar { name, line } => {
                check_var_ref(path, kind, owner, "template output", name, *line, bound, secrets)?;
            }
            TemplateNode::RawVar { name, line } => {
                check_var_ref(path, kind, owner, "raw template output", name, *line, bound, secrets)?;
            }
            TemplateNode::SanitizedVar { name, line } => {
                check_var_ref(path, kind, owner, "sanitized output", name, *line, bound, secrets)?;
            }
            TemplateNode::SanitizedProfileVar { name, host_var, mentions_var, line, .. }
            | TemplateNode::EditableProfileVar { name, host_var, mentions_var, line, .. } => {
                check_var_ref(path, kind, owner, "profile output", name, *line, bound, secrets)?;
                if let Some(h) = host_var {
                    check_var_ref(path, kind, owner, "profile host", h, *line, bound, secrets)?;
                }
                if let Some(m) = mentions_var {
                    check_var_ref(path, kind, owner, "profile mentions", m, *line, bound, secrets)?;
                }
            }
            TemplateNode::ImageTag { attrs, line, .. } => {
                for attr in attrs {
                    if let TagAttrValue::Var(v) = &attr.value {
                        check_var_ref(path, kind, owner, "HTML tag attribute", v, *line, bound, secrets)?;
                    }
                }
            }
            TemplateNode::If { cond, then_branch, else_branch, line, .. } => {
                check_var_ref(path, kind, owner, "`if` condition", cond, *line, bound, secrets)?;
                check_nodes(path, kind, owner, then_branch, bound, secrets)?;
                check_nodes(path, kind, owner, else_branch, bound, secrets)?;
            }
            TemplateNode::IfEq { var, literal, rhs_is_var, then_branch, else_branch, line, .. } => {
                check_var_ref(path, kind, owner, "`if` comparison", var, *line, bound, secrets)?;
                if *rhs_is_var {
                    check_var_ref(path, kind, owner, "`if` comparison", literal, *line, bound, secrets)?;
                }
                check_nodes(path, kind, owner, then_branch, bound, secrets)?;
                check_nodes(path, kind, owner, else_branch, bound, secrets)?;
            }
            TemplateNode::IfSound { var, then_branch, else_branch, line, .. }
            | TemplateNode::IfAllEmoji { var, then_branch, else_branch, line, .. } => {
                check_var_ref(path, kind, owner, "branch condition", var, *line, bound, secrets)?;
                check_nodes(path, kind, owner, then_branch, bound, secrets)?;
                check_nodes(path, kind, owner, else_branch, bound, secrets)?;
            }
            TemplateNode::For { item, list, body, line } => {
                check_var_ref(path, kind, owner, "`for` loop", list, *line, bound, secrets)?;
                let mut next = bound.to_vec();
                next.push(item.clone());
                check_nodes(path, kind, owner, body, &next, secrets)?;
            }
            TemplateNode::PartialCall { name, args, line } => {
                let site = format!("partial `{name}` argument");
                for (_, val) in args {
                    check_var_ref(path, kind, owner, &site, val, *line, bound, secrets)?;
                }
            }
            TemplateNode::Translate { args, line, .. } => {
                for (_, val) in args {
                    check_var_ref(path, kind, owner, "translation argument", val, *line, bound, secrets)?;
                }
            }
            TemplateNode::SignedHelper { kind: sk, line } => {
                if let Some(v) = signed_helper_var(sk) {
                    check_var_ref(path, kind, owner, "signed helper", v, *line, bound, secrets)?;
                }
            }
            TemplateNode::BlockTag { path: segs, attrs, form_ctx, body, line, .. } => {
                if let Some(fc) = form_ctx {
                    if let Some(m) = &fc.model {
                        check_var_ref(path, kind, owner, "form model", m, *line, bound, secrets)?;
                    }
                    if let Some(e) = &fc.errors_var {
                        check_var_ref(path, kind, owner, "form errors", e, *line, bound, secrets)?;
                    }
                }
                check_segments(path, kind, owner, segs, bound, secrets)?;
                check_block_attrs(path, kind, owner, attrs, bound, secrets)?;
                check_nodes(path, kind, owner, body, bound, secrets)?;
            }
            TemplateNode::TurboFrameTag { attrs, body, .. } => {
                let mut first_err = None;
                visit_actionview_vars(node, |v, l| {
                    if first_err.is_none() {
                        if let Err(e) = check_var_ref(path, kind, owner, "turbo frame", v, l, bound, secrets) {
                            first_err = Some(e);
                        }
                    }
                });
                if let Some(e) = first_err { return Err(e); }
                check_block_attrs(path, kind, owner, attrs, bound, secrets)?;
                check_nodes(path, kind, owner, body, bound, secrets)?;
            }
            TemplateNode::CacheBlock { body, .. } => {
                let mut first_err = None;
                visit_actionview_vars(node, |v, l| {
                    if first_err.is_none() {
                        if let Err(e) = check_var_ref(path, kind, owner, "cache key", v, l, bound, secrets) {
                            first_err = Some(e);
                        }
                    }
                });
                if let Some(e) = first_err { return Err(e); }
                check_nodes(path, kind, owner, body, bound, secrets)?;
            }
            TemplateNode::FormField { attrs, .. } => {
                let mut first_err = None;
                visit_actionview_vars(node, |v, l| {
                    if first_err.is_none() {
                        if let Err(e) = check_var_ref(path, kind, owner, "form field", v, l, bound, secrets) {
                            first_err = Some(e);
                        }
                    }
                });
                if let Some(e) = first_err { return Err(e); }
                check_block_attrs(path, kind, owner, attrs, bound, secrets)?;
            }
            TemplateNode::Localize { .. }
            | TemplateNode::ViewHelper { .. }
            | TemplateNode::TurboStreamFrom { .. } => {
                let mut first_err = None;
                visit_actionview_vars(node, |v, l| {
                    if first_err.is_none() {
                        if let Err(e) = check_var_ref(path, kind, owner, "view helper", v, l, bound, secrets) {
                            first_err = Some(e);
                        }
                    }
                });
                if let Some(e) = first_err { return Err(e); }
            }
        }
    }
    Ok(())
}

/// Validate that no view, partial, or active layout references a `Type::Secret` local or secret setting.
pub fn check_secrets(path: &str, ir: &HtmlIr) -> Result<(), CompileError> {
    let global_secrets: BTreeSet<String> = ir.options.secret_settings.keys().cloned().collect();
    for partial in &ir.partials {
        let mut secrets = secret_local_names(&partial.locals);
        secrets.extend(global_secrets.iter().cloned());
        if !secrets.is_empty() {
            check_nodes(path, "partial", &partial.name, &partial.nodes, &[], &secrets)?;
        }
    }
    if !global_secrets.is_empty() {
        for layout in &ir.layouts {
            check_nodes(path, "layout", &layout.name, &layout.nodes, &[], &global_secrets)?;
        }
    }
    for view in &ir.views {
        let mut secrets = secret_local_names(&view.locals);
        secrets.extend(global_secrets.iter().cloned());
        if !secrets.is_empty() {
            check_nodes(path, "view", &view.name, &view.nodes, &[], &secrets)?;
            if let Some(layout) = ir.resolved_layout(view) {
                check_nodes(path, "layout", &layout.name, &layout.nodes, &[], &secrets)?;
            }
            if let Some(tfl) = ir.options.turbo_frame_layout.as_deref().and_then(|n| ir.find_layout(n)) {
                check_nodes(path, "layout", &tfl.name, &tfl.nodes, &[], &secrets)?;
            }
        }
    }
    Ok(())
}
