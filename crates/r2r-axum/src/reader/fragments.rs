use crate::ir::{AxumIr, HttpMethod, RouteSpec};
use crate::reader::decl::{self, bad_loc, bad_suggest};
use crate::reader::html;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::type_def_reader::{parse_newtype_call, parse_tagged_enum_call};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

const FRAGMENT_DECLS: &[&str] = &[
    "params", "get", "post", "put", "patch", "delete", "head", "options",
    "not_found", "static", "serve_file", "file", "use_dsl",
    "layout", "partial", "view", "enum", "newtype",
];

fn diag_at_start(path: &str, code: &str, msg: impl Into<String>) -> Diagnostic {
    Diagnostic::at(
        path,
        Span { line: 1, col: 1, end_line: 1, end_col: 1 },
        code,
        msg,
    )
}

fn validate_rel_path(
    diag_path: &str,
    rel: &str,
    code: &str,
    kind: &str,
) -> Result<PathBuf, CompileError> {
    if rel.is_empty() {
        return Err(CompileError::from_diagnostic(diag_at_start(
            diag_path,
            code,
            format!("{kind} path cannot be empty"),
        )));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(CompileError::from_diagnostic(diag_at_start(
            diag_path,
            code,
            format!("{kind} path `{rel}` must be relative"),
        )));
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CompileError::from_diagnostic(diag_at_start(
                    diag_path,
                    code,
                    format!("{kind} path `{rel}` must not escape project root"),
                )));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(p.to_path_buf())
}

fn extract_render_view(body: &str) -> Option<String> {
    if let Some(idx) = body.find("render :") {
        let rest = &body[idx + "render :".len()..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }
    if let Some(idx) = body.find("render \"") {
        let rest = &body[idx + "render \"".len()..];
        let end = rest.find('"')?;
        let name = &rest[..end];
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

/// Parse a `not_found do ... end` fallback route declaration.
pub fn parse_not_found_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<RouteSpec, CompileError> {
    let Some(ref block) = call.block else {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-AXUM-ROUTE",
            "`not_found` requires a `do ... end` block",
        ));
    };
    let (s, e) = prism_util::loc_byte_range(source, &block.location());
    let body_source = source.get(s..e).unwrap_or("").trim().to_string();
    let renders_view = extract_render_view(&body_source);
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(RouteSpec {
        method: HttpMethod::Get,
        path: "/__not_found__".to_string(),
        params: None,
        description: Some("404 fallback".to_string()),
        body_source,
        declared_effects: None,
        inferred_effects: Vec::new(),
        renders_view,
        line,
    })
}

/// Resolve the project root directory from an on-disk application spec path.
/// Returns `None` when `path` does not exist on disk (e.g. in-memory unit tests).
pub fn resolve_app_root(path: &str) -> Option<PathBuf> {
    let p = Path::new(path);
    if !p.is_file() {
        return None;
    }
    let parent = p.parent()?;
    if parent.file_name().and_then(|s| s.to_str()) == Some("config") {
        let root = parent.parent()?;
        if root.as_os_str().is_empty() {
            Some(PathBuf::from("."))
        } else {
            Some(root.to_path_buf())
        }
    } else if parent.as_os_str().is_empty() {
        Some(PathBuf::from("."))
    } else {
        Some(parent.to_path_buf())
    }
}

fn collect_calls<'a>(
    stmts: impl Iterator<Item = ruby_prism::Node<'a>>,
    index: &LineIndex,
    path: &str,
    source: &str,
) -> Result<Vec<ruby_prism::CallNode<'a>>, CompileError> {
    let mut out = Vec::new();
    for stmt in stmts {
        let Some(call) = stmt.as_call_node() else {
            let span = prism_util::node_span(index, source, &stmt.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                path,
                span,
                "E-SYNTAX",
                "unexpected statement inside fragment",
            )));
        };
        out.push(call);
    }
    Ok(out)
}

fn load_one_fragment(
    app_root: &Path,
    rel: &str,
    ir: &mut AxumIr,
    seen_types: &mut BTreeSet<String>,
    visited: &mut BTreeSet<PathBuf>,
) -> Result<(), CompileError> {
    let rel_buf = validate_rel_path(&ir.source, rel, "E-AXUM-DSL", "`use_dsl`")?;
    let full = app_root.join(&rel_buf);
    if !full.is_file() {
        return Err(CompileError::from_diagnostic(diag_at_start(
            &ir.source,
            "E-AXUM-DSL",
            format!("missing `use_dsl` fragment `{rel}`"),
        )));
    }
    let canon_root = std::fs::canonicalize(app_root).unwrap_or_else(|_| app_root.to_path_buf());
    let canon = std::fs::canonicalize(&full).map_err(|e| {
        CompileError::from_diagnostic(diag_at_start(
            &ir.source,
            "E-AXUM-DSL",
            format!("failed to resolve `use_dsl` fragment `{rel}`: {e}"),
        ))
    })?;
    if !canon.starts_with(&canon_root) {
        return Err(CompileError::from_diagnostic(diag_at_start(
            &ir.source,
            "E-AXUM-DSL",
            format!("`use_dsl` fragment `{rel}` escapes application root via symlink"),
        )));
    }
    if !visited.insert(canon) {
        return Err(CompileError::from_diagnostic(diag_at_start(
            &ir.source,
            "E-AXUM-DSL",
            format!("cyclic `use_dsl` fragment include `{rel}`"),
        )));
    }
    let frag_src = std::fs::read_to_string(&full).map_err(|e| {
        CompileError::from_diagnostic(diag_at_start(
            &ir.source,
            "E-AXUM-DSL",
            format!("failed to read `use_dsl` fragment `{rel}`: {e}"),
        ))
    })?;
    let frag_path = full.to_string_lossy().into_owned();
    let parsed = ParsedFile::parse(&frag_path, &frag_src)?;
    let Some(program) = parsed.result().node().as_program_node() else {
        return Err(CompileError::from_diagnostic(diag_at_start(
            &frag_path,
            "E-AXUM-DSL",
            "fragment file has no program node",
        )));
    };
    let top_raw = collect_calls(
        program.statements().body().iter(),
        &parsed.index,
        &frag_path,
        &frag_src,
    )?;
    if top_raw.len() != 1 {
        return Err(CompileError::from_diagnostic(diag_at_start(
            &frag_path,
            "E-AXUM-DSL",
            "fragment file must contain a single top-level `fragment` block",
        )));
    }
    let root = DslCall::from_call(&top_raw[0], &parsed.index, &frag_path, &frag_src)?;
    if root.name != "fragment" {
        return Err(bad_loc(
            &frag_path,
            &frag_src,
            &root.loc,
            "E-AXUM-DSL",
            format!("expected top-level `fragment` declaration, found `{}`", root.name),
        ));
    }
    if let Some(dsl_node) = root.kw_get("dsl") {
        let dsl_val = prism_util::as_symbol_or_string(dsl_node).ok_or_else(|| {
            bad_loc(
                &frag_path,
                &frag_src,
                &dsl_node.location(),
                "E-AXUM-DSL",
                "`fragment dsl:` expects a symbol or string",
            )
        })?;
        if dsl_val != "web" && dsl_val != "axum" {
            return Err(bad_loc(
                &frag_path,
                &frag_src,
                &dsl_node.location(),
                "E-AXUM-DSL",
                format!("unsupported fragment `dsl: :{dsl_val}` (expected `:web`)"),
            ));
        }
    }
    let Some(ref block) = root.block else {
        return Err(bad_loc(
            &frag_path,
            &frag_src,
            &root.loc,
            "E-AXUM-DSL",
            "`fragment` requires a `do ... end` block",
        ));
    };
    let child_raw = match block.body().and_then(|b| b.as_statements_node()) {
        Some(stmts) => collect_calls(stmts.body().iter(), &parsed.index, &frag_path, &frag_src)?,
        None => Vec::new(),
    };

    for raw in &child_raw {
        let child = DslCall::from_call(raw, &parsed.index, &frag_path, &frag_src)?;
        match child.name.as_str() {
            "params" => {
                let p = decl::parse_params_call(&frag_path, &frag_src, &child, &parsed.index)?;
                if !seen_types.insert(p.name.clone()) {
                    return Err(bad_loc(
                        &frag_path,
                        &frag_src,
                        &child.loc,
                        "E-DUP-TYPE",
                        format!("duplicate type declaration `{}`", p.name),
                    ));
                }
                ir.params.push(p);
            }
            "get" | "post" | "put" | "patch" | "delete" | "head" | "options" => {
                let method = HttpMethod::from_dsl(&child.name).expect("matched method");
                ir.routes.push(decl::parse_route_call(
                    &frag_path,
                    &frag_src,
                    method,
                    &child,
                    &parsed.index,
                )?);
            }
            "not_found" => {
                if ir.not_found.is_some() {
                    return Err(bad_loc(
                        &frag_path,
                        &frag_src,
                        &child.loc,
                        "E-AXUM-DUP-ROUTE",
                        "duplicate `not_found` fallback declaration",
                    ));
                }
                ir.not_found = Some(parse_not_found_call(
                    &frag_path,
                    &frag_src,
                    &child,
                    &parsed.index,
                )?);
            }
            "static" => {
                ir.statics.push(decl::parse_static_call(
                    &frag_path,
                    &frag_src,
                    &child,
                    &parsed.index,
                )?);
            }
            "serve_file" => {
                ir.serve_files.push(decl::parse_serve_file_call(
                    &frag_path,
                    &frag_src,
                    &child,
                    &parsed.index,
                )?);
            }
            "file" => {
                ir.embedded_files.push(decl::parse_embedded_file_call(
                    &frag_path,
                    &frag_src,
                    &child,
                    &parsed.index,
                )?);
            }
            "use_dsl" => {
                let nested = decl::parse_use_dsl_call(&frag_path, &frag_src, &child)?;
                ir.use_dsls.push(nested.clone());
                load_one_fragment(app_root, &nested, ir, seen_types, visited)?;
            }
            "layout" => {
                ir.html.layouts.push(html::parse_html_layout_call(
                    &frag_path,
                    &frag_src,
                    &child,
                    &parsed.index,
                )?);
            }
            "partial" => {
                ir.html.partials.push(html::parse_html_partial_call(
                    &frag_path,
                    &frag_src,
                    &child,
                    &parsed.index,
                )?);
            }
            "view" => {
                ir.html.views.push(html::parse_html_view_call(
                    &frag_path,
                    &frag_src,
                    &child,
                    &parsed.index,
                )?);
            }
            "enum" => {
                let spec = parse_tagged_enum_call(&frag_path, &frag_src, raw)?;
                if !seen_types.insert(spec.name.clone()) {
                    return Err(bad_loc(
                        &frag_path,
                        &frag_src,
                        &child.loc,
                        "E-DUP-TYPE",
                        format!("duplicate type declaration `{}`", spec.name),
                    ));
                }
                ir.tagged_enums.push(spec);
            }
            "newtype" => {
                let spec = parse_newtype_call(&frag_path, &frag_src, raw)?;
                if !seen_types.insert(spec.name.clone()) {
                    return Err(bad_loc(
                        &frag_path,
                        &frag_src,
                        &child.loc,
                        "E-DUP-TYPE",
                        format!("duplicate type declaration `{}`", spec.name),
                    ));
                }
                ir.newtypes.push(spec);
            }
            other => {
                return Err(bad_suggest(
                    &frag_path,
                    &frag_src,
                    &child.loc,
                    "E-AXUM-DSL",
                    format!("unknown declaration `{other}` inside `fragment`"),
                    other,
                    FRAGMENT_DECLS.iter().copied(),
                ));
            }
        }
    }
    Ok(())
}

/// Recursively load all `use_dsl` fragment files declared in `ir.use_dsls`.
pub fn load_use_dsl_fragments(
    app_root: &Path,
    ir: &mut AxumIr,
    seen_types: &mut BTreeSet<String>,
) -> Result<(), CompileError> {
    let initial = ir.use_dsls.clone();
    let mut visited = BTreeSet::new();
    for rel in &initial {
        load_one_fragment(app_root, rel, ir, seen_types, &mut visited)?;
    }
    Ok(())
}

/// Hydrate on-disk HTML views and `file ..., as: :sym` embedded file contents.
pub fn hydrate_disk_resources(app_root: &Path, ir: &mut AxumIr) -> Result<(), CompileError> {
    let canon_root = std::fs::canonicalize(app_root).unwrap_or_else(|_| app_root.to_path_buf());
    let explicit_views = ir.html.options.views_dir.is_some() || ir.html.options.default_layout.is_some();
    let views_rel = ir.html.options.views_dir.as_deref().unwrap_or("app/views");
    let views_rel_buf = validate_rel_path(&ir.source, views_rel, "E-AXUM-STATIC", "views directory")?;
    let views_dir = app_root.join(views_rel_buf);
    if views_dir.is_dir() {
        let canon_views = std::fs::canonicalize(&views_dir).map_err(|e| {
            CompileError::from_diagnostic(diag_at_start(
                &ir.source,
                "E-AXUM-STATIC",
                format!("failed to resolve views directory `{views_rel}`: {e}"),
            ))
        })?;
        if !canon_views.starts_with(&canon_root) {
            return Err(CompileError::from_diagnostic(diag_at_start(
                &ir.source,
                "E-AXUM-STATIC",
                format!("views directory `{views_rel}` escapes application root via symlink"),
            )));
        }
        if explicit_views {
            r2r_html::load_views_from_dir(&views_dir, &mut ir.html)?;
        } else {
            let mut probe = ir.html.clone();
            if r2r_html::load_views_from_dir(&views_dir, &mut probe).is_ok() {
                ir.html = probe;
            }
        }
    }
    for ef in &mut ir.embedded_files {
        let ef_rel = validate_rel_path(&ir.source, &ef.path, "E-AXUM-STATIC", "embedded file")?;
        let full = app_root.join(ef_rel);
        if full.is_file() {
            let canon_ef = std::fs::canonicalize(&full).map_err(|e| {
                CompileError::from_diagnostic(diag_at_start(
                    &ir.source,
                    "E-AXUM-STATIC",
                    format!("failed to resolve embedded file `{}`: {e}", ef.path),
                ))
            })?;
            if !canon_ef.starts_with(&canon_root) {
                return Err(CompileError::from_diagnostic(diag_at_start(
                    &ir.source,
                    "E-AXUM-STATIC",
                    format!("embedded file `{}` escapes application root via symlink", ef.path),
                )));
            }
            let content = std::fs::read_to_string(&full).map_err(|e| {
                CompileError::from_diagnostic(diag_at_start(
                    &ir.source,
                    "E-AXUM-STATIC",
                    format!("failed to read embedded file `{}`: {e}", ef.path),
                ))
            })?;
            ef.content = Some(content);
        }
    }
    Ok(())
}
