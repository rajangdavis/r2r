use crate::ir::{HtmlIr, LayoutChoice, LayoutSpec, LocalSpec, PartialSpec, TemplateNode, ViewSpec};
use crate::template::{collect_referenced_vars, parse_template};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::types::Type;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn dir_err(path: &Path, msg: impl Into<String>) -> CompileError {
    let span = Span { line: 1, col: 1, end_line: 1, end_col: 1 };
    CompileError::from_diagnostic(Diagnostic::at(
        path.to_string_lossy().as_ref(),
        span,
        "E-HTML-VIEWS-DIR",
        msg,
    ))
}

fn inferred_locals(vars: &BTreeSet<String>) -> Vec<LocalSpec> {
    vars.iter()
        .map(|name| LocalSpec {
            name: name.clone(),
            ty: Type::string(),
            explicit_type: false,
            line: 1,
        })
        .collect()
}

fn posix_rel_no_ext(root: &Path, file: &Path) -> Option<String> {
    let rel = file.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        parts.push(comp.as_os_str().to_string_lossy().into_owned());
    }
    let joined = parts.join("/");
    joined.strip_suffix(".html").map(str::to_string)
}

fn walk_html_files(
    canonical_root: &Path,
    walk_root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), CompileError> {
    let rd = fs::read_dir(dir)
        .map_err(|e| dir_err(dir, format!("failed to read views directory: {e}")))?;
    let mut entries = Vec::new();
    for item in rd {
        let entry = item
            .map_err(|e| dir_err(dir, format!("failed to read views directory entry: {e}")))?;
        entries.push(entry);
    }
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| dir_err(&path, format!("failed to inspect view path: {e}")))?;

        if meta.file_type().is_symlink() {
            let target = fs::canonicalize(&path).map_err(|e| {
                dir_err(&path, format!("refusing unreadable symlink in views_dir: {e}"))
            })?;
            if !target.starts_with(canonical_root) {
                return Err(dir_err(
                    &path,
                    format!(
                        "refusing symlink `{}` pointing outside views_dir",
                        path.display()
                    ),
                ));
            }
            if target.is_dir() {
                continue;
            }
            if target.extension().and_then(|e| e.to_str()) == Some("html") {
                if let Some(rel) = posix_rel_no_ext(walk_root, &path) {
                    out.push((rel, path));
                }
            }
            continue;
        }

        if meta.is_dir() {
            walk_html_files(canonical_root, walk_root, &path, out)?;
        } else if meta.is_file() && path.extension().and_then(|e| e.to_str()) == Some("html") {
            if let Some(rel) = posix_rel_no_ext(walk_root, &path) {
                out.push((rel, path));
            }
        }
    }
    Ok(())
}

fn strip_underscore_partial(rel_no_ext: &str) -> Option<String> {
    match rel_no_ext.rsplit_once('/') {
        Some((dir, base)) if base.starts_with('_') && base.len() > 1 => {
            Some(format!("{dir}/{}", &base[1..]))
        }
        None if rel_no_ext.starts_with('_') && rel_no_ext.len() > 1 => {
            Some(rel_no_ext[1..].to_string())
        }
        _ => None,
    }
}

/// Deterministically loads `*.html` layouts, partials, and views from `views_dir` into `ir`.
///
/// Inline declarations already present in `ir` take precedence over disk files with the same name.
pub fn load_views_from_dir(views_dir: &Path, ir: &mut HtmlIr) -> Result<(), CompileError> {
    if !views_dir.exists() || !views_dir.is_dir() {
        return Err(dir_err(
            views_dir,
            format!("views directory `{}` does not exist", views_dir.display()),
        ));
    }
    let canonical_root = fs::canonicalize(views_dir)
        .map_err(|e| dir_err(views_dir, format!("failed to canonicalize views_dir: {e}")))?;

    let mut files = Vec::new();
    walk_html_files(&canonical_root, views_dir, views_dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    for (rel_no_ext, path) in files {
        let src = fs::read_to_string(&path)
            .map_err(|e| dir_err(&path, format!("failed to read HTML template as UTF-8: {e}")))?;
        let display_path = path.to_string_lossy().into_owned();
        let nodes = parse_template(&display_path, &rel_no_ext, &src)?;
        let referenced_vars = collect_referenced_vars(&nodes);

        if rel_no_ext.starts_with("layouts/") || (!rel_no_ext.contains('/') && nodes_have_yield(&nodes)) {
            if ir.find_layout(&rel_no_ext).is_some() {
                continue;
            }
            ir.layouts.push(LayoutSpec {
                name: rel_no_ext,
                template: src,
                nodes,
                referenced_vars,
                line: 1,
            });
        } else if let Some(pname) = rel_no_ext.strip_prefix("partials/") {
            if ir.find_partial(pname).is_some() {
                continue;
            }
            ir.partials.push(PartialSpec {
                name: pname.to_string(),
                locals: inferred_locals(&referenced_vars),
                template: src,
                nodes,
                line: 1,
            });
        } else if !rel_no_ext.contains('/') && rel_no_ext.starts_with("plate_") {
            if ir.find_partial(&rel_no_ext).is_some() {
                continue;
            }
            ir.partials.push(PartialSpec {
                name: rel_no_ext,
                locals: inferred_locals(&referenced_vars),
                template: src,
                nodes,
                line: 1,
            });
        } else if let Some(pname) = strip_underscore_partial(&rel_no_ext) {
            if ir.find_partial(&pname).is_some() {
                continue;
            }
            ir.partials.push(PartialSpec {
                name: pname,
                locals: inferred_locals(&referenced_vars),
                template: src,
                nodes,
                line: 1,
            });
        } else {
            if ir.find_view(&rel_no_ext).is_some() {
                continue;
            }
            ir.views.push(ViewSpec {
                name: rel_no_ext,
                layout: LayoutChoice::Inherit,
                locals: inferred_locals(&referenced_vars),
                template: src,
                nodes,
                line: 1,
            });
        }
    }
    let mut needed_partials = BTreeSet::new();
    for l in &ir.layouts { collect_partial_calls(&l.nodes, &mut needed_partials); }
    for p in &ir.partials { collect_partial_calls(&p.nodes, &mut needed_partials); }
    for v in &ir.views { collect_partial_calls(&v.nodes, &mut needed_partials); }
    let extra: Vec<PartialSpec> = ir.views.iter()
        .filter(|v| needed_partials.contains(&v.name) && ir.find_partial(&v.name).is_none())
        .map(|v| PartialSpec { name: v.name.clone(), locals: v.locals.clone(), template: v.template.clone(), nodes: v.nodes.clone(), line: v.line })
        .collect();
    ir.partials.extend(extra);
    Ok(())
}

fn nodes_have_yield(nodes: &[TemplateNode]) -> bool {
    nodes.iter().any(|n| match n {
        TemplateNode::Yield { .. } | TemplateNode::YieldSlot { .. } => true,
        TemplateNode::If { then_branch, else_branch, .. }
        | TemplateNode::IfEq { then_branch, else_branch, .. }
        | TemplateNode::IfSound { then_branch, else_branch, .. }
        | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
            nodes_have_yield(then_branch) || nodes_have_yield(else_branch)
        }
        TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. } => nodes_have_yield(body),
        _ => false,
    })
}

fn collect_partial_calls(nodes: &[TemplateNode], out: &mut BTreeSet<String>) {
    for n in nodes {
        match n {
            TemplateNode::PartialCall { name, .. } => { out.insert(name.clone()); }
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfSound { then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                collect_partial_calls(then_branch, out);
                collect_partial_calls(else_branch, out);
            }
            TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. } => collect_partial_calls(body, out),
            _ => {}
        }
    }
}
