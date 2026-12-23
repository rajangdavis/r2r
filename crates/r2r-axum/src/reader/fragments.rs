use crate::ir::{AxumIr, HttpMethod, RouteSpec};
use crate::reader::decl::{self, bad_loc, bad_suggest};
use crate::reader::html;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::type_def_reader::{parse_newtype_call, parse_tagged_enum_call};
use r2r_sql::{parse_execute_call, parse_query_call, parse_record_call, parse_table_call, parse_virtual_table_call, SchemaSpec};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

const FRAGMENT_DECLS: &[&str] = &[
    "setting", "env", "secret", "auth", "credentials", "cookies", "session", "legacy_session", "flash", "default_locale",
    "controller", "resources", "resource", "scope", "namespace", "constraints", "concerns", "shallow", "root",
    "params", "get", "post", "put", "patch", "delete", "head", "options",
    "not_found", "cable", "channel", "static", "serve_file", "file", "use_dsl", "proxy_fallback",
    "pack", "mount", "service", "interactor", "organizer",
    "schema", "table", "create_table", "create_virtual_table", "virtual_table", "record", "model", "serializer", "query", "execute",
    "layout", "partial", "view", "sanitizer", "importmap", "enum", "newtype", "concern", "expr", "helper",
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
pub fn parse_not_found_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<RouteSpec, CompileError> {
    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-ROUTE", "`not_found` requires a `do ... end` block"));
    };
    let mut skip_actions = Vec::new();
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "skip" => skip_actions = crate::reader::controllers::parse_sym_list(path, source, v, "skip")?,
            other => return Err(bad_loc(path, source, kloc, "E-AXUM-ROUTE", format!("unknown `not_found` option `{other}:`"))),
        }
    }
    let (s, e) = prism_util::loc_byte_range(source, &block.location());
    let body_source = source.get(s..e).unwrap_or("").trim().to_string();
    let renders_view = extract_render_view(&body_source);
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(RouteSpec {
        method: HttpMethod::Get, path: "/__not_found__".to_string(), params: None,
        description: Some("404 fallback".to_string()), body_source, declared_effects: None,
        inferred_effects: Vec::new(), renders_view, auth_guard: Default::default(),
        cache: Default::default(), skip_actions, controller: None, line,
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

/// Rebase a `use_dsl` path declared inside `packs/<pack>/pack.rbst`.
///
/// `use_dsl "app/models/room.rbst"` inside `packs/rooms/pack.rbst` resolves to
/// `packs/rooms/app/models/room.rbst` when that file exists; otherwise the
/// original app-root-relative path is kept (backward compatible).
pub fn rebase_pack_relative(path: &str, rel: &str) -> String {
    let norm = path.replace('\\', "/");
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let n = segs.len();
    if n < 3 || segs[n - 3] != "packs" || segs[n - 1] != "pack.rbst" { return rel.to_string(); }
    let prefix = format!("packs/{}/", segs[n - 2]);
    if Path::new(rel).is_absolute() || Path::new(rel).components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_))) {
        return rel.to_string();
    }
    let Some(pos) = norm.rfind(&prefix) else { return rel.to_string(); };
    let candidate_rel = format!("{prefix}{rel}");
    let candidate_full = format!("{}{}", &norm[..pos], candidate_rel);
    if Path::new(&candidate_full).is_file() { candidate_rel } else { rel.to_string() }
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
    let inferred_pack = r2r_core::packs::infer_pack_from_path(&frag_path)
        .or_else(|| r2r_core::packs::infer_pack_from_path(rel))
        .or_else(|| ir.packs_cfg.use_dsl_packs.get(rel).cloned());
    if crate::reader::helpers::try_load_bare_model_file(&frag_path, &frag_src, &top_raw, &parsed.index, ir)? {
        return Ok(());
    }
    let norm_frag = frag_path.replace('\\', "/");
    let bare_config_dir = norm_frag.contains("/config/initializers/") || norm_frag.starts_with("config/initializers/")
        || norm_frag.contains("/app/channels/") || norm_frag.starts_with("app/channels/");
    let is_bare_config = bare_config_dir && !top_raw.is_empty() && top_raw[0].name().as_slice() != b"fragment";
    let child_raw = if is_bare_config {
        top_raw
    } else {
        if top_raw.len() != 1 {
            return Err(CompileError::from_diagnostic(diag_at_start(
                &frag_path,
                "E-AXUM-DSL",
                "fragment file must contain a single top-level `fragment` block",
            )));
        }
        let root = DslCall::from_call(&top_raw[0], &parsed.index, &frag_path, &frag_src)?;
        if root.name == "pack" {
            return crate::reader::packs::parse_pack_call(&frag_path, &frag_src, &root, &parsed.index, ir, seen_types);
        }
        if root.name == "controller" {
            let pack_snap = crate::reader::packs::PackDeltaSnap::capture(ir);
            crate::reader::controllers::parse_controller_call(&frag_path, &frag_src, &root, &parsed.index, ir)?;
            if let Some(ref pname) = inferred_pack {
                pack_snap.attribute(ir, pname);
            }
            return Ok(());
        }
        if root.name != "fragment" {
            return Err(bad_loc(
                &frag_path,
                &frag_src,
                &root.loc,
                "E-AXUM-DSL",
                format!("expected top-level `fragment` declaration, found `{}`", root.name),
            ));
        }
        if crate::reader::controllers::is_rails_controller_path(&frag_path) {
            return Err(bad_loc(&frag_path, &frag_src, &root.loc, "E-AXUM-CTRL-FRAGMENT",
                "controller files under `app/controllers/` are already fragments; remove the `fragment` wrapper and start directly with `controller do`"));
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
            if dsl_val != "web" && dsl_val != "axum" && dsl_val != "auth" {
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
        match block.body().and_then(|b| b.as_statements_node()) {
            Some(stmts) => collect_calls(stmts.body().iter(), &parsed.index, &frag_path, &frag_src)?,
            None => Vec::new(),
        }
    };

    let pack_snap = crate::reader::packs::PackDeltaSnap::capture(ir);
    for raw in &child_raw {
        let child = DslCall::from_call(raw, &parsed.index, &frag_path, &frag_src)?;
        match child.name.as_str() {
            "pack" => crate::reader::packs::parse_pack_call(&frag_path, &frag_src, &child, &parsed.index, ir, seen_types)?,
            "mount" => ir.packs_cfg.mounts.push(crate::reader::packs::parse_mount_call(&frag_path, &frag_src, &child, &parsed.index)?),
            "service" => ir.packs_cfg.services.push(crate::reader::packs::parse_service_call(&frag_path, &frag_src, crate::ir_packs::ServiceKind::Service, &child, &parsed.index, inferred_pack.clone())?),
            "interactor" => ir.packs_cfg.services.push(crate::reader::packs::parse_service_call(&frag_path, &frag_src, crate::ir_packs::ServiceKind::Interactor, &child, &parsed.index, inferred_pack.clone())?),
            "organizer" => ir.packs_cfg.services.push(crate::reader::packs::parse_service_call(&frag_path, &frag_src, crate::ir_packs::ServiceKind::Organizer, &child, &parsed.index, inferred_pack.clone())?),
            "setting" => ir.settings.push(crate::reader::controllers::parse_setting_call(&frag_path, &frag_src, &child, &parsed.index)?),
            "env" => ir.settings.push(crate::reader::auth::parse_env_call(&frag_path, &frag_src, &child, &parsed.index)?),
            "secret" => ir.settings.push(crate::reader::auth::parse_secret_call(&frag_path, &frag_src, &child, &parsed.index)?),
            "auth" => {
                if ir.auth.is_some() { return Err(bad_loc(&frag_path, &frag_src, &child.loc, "E-AUTH-DUP", "duplicate `auth` declaration")); }
                ir.auth = Some(crate::reader::auth::parse_auth_call(&frag_path, &frag_src, &child, &parsed.index)?);
            }
            "credentials" => {
                if ir.credentials.is_some() { return Err(bad_loc(&frag_path, &frag_src, &child.loc, "E-CREDS-DUP", "duplicate `credentials` declaration")); }
                ir.credentials = Some(crate::reader::auth::parse_credentials_call(&frag_path, &frag_src, &child, &parsed.index)?);
            }
            "cookies" => ir.cookies = Some(crate::reader::controllers::parse_cookies_call(&frag_path, &frag_src, &child, &parsed.index)?),
            "session" => ir.session = Some(crate::reader::controllers::parse_session_call(&frag_path, &frag_src, &child, &parsed.index)?),
            "legacy_session" => crate::reader::port::apply_legacy_session(&frag_path, &frag_src, &child, &parsed.index, ir)?,
            "flash" => { let spec = crate::reader::controllers::parse_flash_call(&frag_path, &frag_src, &child, &parsed.index, ir)?; ir.flash = Some(spec); }
            "default_locale" => ir.html.options.default_locale = Some(crate::reader::controllers::parse_default_locale_call(&frag_path, &frag_src, &child)?),
            "controller" => crate::reader::controllers::parse_controller_call(&frag_path, &frag_src, &child, &parsed.index, ir)?,
            "resources" => crate::reader::controllers::parse_resources_call(&frag_path, &frag_src, &child, &parsed.index, ir, true, &crate::reader::controllers::ScopeCtx::default())?,
            "resource" => crate::reader::controllers::parse_resources_call(&frag_path, &frag_src, &child, &parsed.index, ir, false, &crate::reader::controllers::ScopeCtx::default())?,
            "scope" => crate::reader::controllers::parse_scope_call(&frag_path, &frag_src, &child, &parsed.index, ir, &crate::reader::controllers::ScopeCtx::default())?,
            "namespace" => crate::reader::controllers::parse_namespace_call(&frag_path, &frag_src, &child, &parsed.index, ir, &crate::reader::controllers::ScopeCtx::default())?,
            "constraints" => crate::reader::routes_rails::parse_constraints_call(&frag_path, &frag_src, &child, &parsed.index, ir, &crate::reader::controllers::ScopeCtx::default())?,
            "concerns" => crate::reader::routes_rails::parse_concerns_call(&frag_path, &frag_src, &child, ir, &crate::reader::controllers::ScopeCtx::default(), None)?,
            "shallow" => crate::reader::routes_rails::parse_shallow_call(&frag_path, &frag_src, &child, &parsed.index, ir, &crate::reader::controllers::ScopeCtx::default())?,
            "root" => crate::reader::routes_rails::parse_root_call(&frag_path, &frag_src, &child, &parsed.index, ir, &crate::reader::controllers::ScopeCtx::default())?,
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
                crate::reader::controllers::parse_route_decl(&frag_path, &frag_src, method, &child, &parsed.index, ir, &crate::reader::controllers::ScopeCtx::default())?;
            }
            "proxy_fallback" => crate::reader::port::apply_proxy_fallback(&frag_path, &frag_src, &child, &parsed.index, ir)?,
            "not_found" => {
                if ir.not_found.is_some() { return Err(bad_loc(&frag_path, &frag_src, &child.loc, "E-AXUM-DUP-ROUTE", "duplicate `not_found` fallback declaration")); }
                ir.not_found = Some(parse_not_found_call(&frag_path, &frag_src, &child, &parsed.index)?);
            }
            "static" => ir.statics.push(decl::parse_static_call(&frag_path, &frag_src, &child, &parsed.index)?),
            "serve_file" => ir.serve_files.push(decl::parse_serve_file_call(&frag_path, &frag_src, &child, &parsed.index)?),
            "file" => ir.embedded_files.push(decl::parse_embedded_file_call(&frag_path, &frag_src, &child, &parsed.index)?),
            "law" => crate::reader::cp5c::parse_law_call(&frag_path, &frag_src, &child, &parsed.index, ir)?,
            "helper" => crate::reader::helpers::parse_helper_call(&frag_path, &frag_src, &child, &parsed.index, ir)?,
            "application_controller" => crate::reader::cp5c::parse_application_controller_call(&frag_path, &frag_src, &child, &parsed.index, ir)?,
            "use_dsl" => {
                let raw = decl::parse_use_dsl_call(&frag_path, &frag_src, &child)?;
                let nested = rebase_pack_relative(&frag_path, &raw);
                if let Some(ref p) = inferred_pack {
                    ir.packs_cfg.use_dsl_packs.entry(raw.clone()).or_insert_with(|| p.clone());
                    ir.packs_cfg.use_dsl_packs.entry(nested.clone()).or_insert_with(|| p.clone());
                }
                ir.use_dsls.push(nested.clone());
                load_one_fragment(app_root, &nested, ir, seen_types, visited)?;
            }
            "schema" => {
                let sp = child.pos.first().and_then(prism_util::as_string).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                    bad_loc(&frag_path, &frag_src, &child.loc, "E-SQL-SCHEMA", "`schema` requires a non-empty file path string")
                })?;
                ir.sql.schema_path = Some(sp);
            }
            "table" | "create_table" => {
                let tbl = parse_table_call(&frag_path, &frag_src, &child, &parsed.index)?;
                ir.sql.schema.get_or_insert_with(|| SchemaSpec::empty(&frag_path)).tables.push(tbl);
            }
            "create_virtual_table" | "virtual_table" => {
                let vt = parse_virtual_table_call(&frag_path, &frag_src, &child, &parsed.index)?;
                ir.sql.schema.get_or_insert_with(|| SchemaSpec::empty(&frag_path)).virtual_tables.push(vt);
            }
            "record" => ir.sql.records.push(parse_record_call(&frag_path, &frag_src, &child, &parsed.index)?),
            "concern" if crate::reader::routes_rails::is_routing_concern_call(&frag_path, &child) => crate::reader::routes_rails::parse_routing_concern_call(&frag_path, &frag_src, &child, &parsed.index, ir)?,
            "model" | "serializer" | "concern" | "expr" => crate::reader::model_ext::parse_top_decl(&frag_path, &frag_src, &child, &parsed.index, &mut ir.sql)?,
            "query" => ir.sql.queries.push(parse_query_call(&frag_path, &frag_src, &child, &parsed.index)?),
            "execute" => ir.sql.executes.push(parse_execute_call(&frag_path, &frag_src, &child, &parsed.index)?),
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
            "use_layer" => ir.layers.push(r2r_tower::parse_layer_call(&frag_path, &frag_src, raw)?),
            "sanitizer" => crate::reader::sanitizer::parse_sanitizer_call(&frag_path, &frag_src, &child, &parsed.index, ir)?,
            "importmap" => crate::reader::sanitizer::parse_importmap_call(&frag_path, &frag_src, &child, &parsed.index, ir)?,
            "cable" => crate::reader::cable::parse_cable_call(&frag_path, &frag_src, &child, &parsed.index, ir)?,
            "channel" => crate::reader::cable::parse_standalone_channel_call(&frag_path, &frag_src, &child, &parsed.index, ir)?,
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
    if let Some(ref pname) = inferred_pack {
        pack_snap.attribute(ir, pname);
    }
    Ok(())
}

/// Recursively load all `use_dsl` fragment files declared in `ir.use_dsls`.
pub fn load_use_dsl_fragments(
    app_root: &Path,
    ir: &mut AxumIr,
    seen_types: &mut BTreeSet<String>,
) -> Result<(), CompileError> {
    let mut visited = BTreeSet::new();
    let mut queued: BTreeSet<String> = BTreeSet::new();
    let mut i = 0;
    while i < ir.use_dsls.len() {
        let rel = ir.use_dsls[i].clone();
        i += 1;
        if !queued.insert(rel.clone()) { continue; }
        load_one_fragment(app_root, &rel, ir, seen_types, &mut visited)?;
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
    if !ir.cp5c.routing.api_only && views_dir.is_dir() {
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
    if let Some(ref loc_rel) = ir.html.options.locales_dir {
        let _ = validate_rel_path(&ir.source, loc_rel, "E-HTML-LOCALE-DIR", "locales directory")?;
        ir.html.locales = r2r_i18n::load_locales_from_dir_with_prefix(app_root, loc_rel, ir.html.options.default_locale.as_deref(), "E-HTML-LOCALE")?;
    } else if app_root.join("config/locales").is_dir() {
        ir.html.locales = r2r_i18n::load_locales_from_dir_with_prefix(app_root, "config/locales", ir.html.options.default_locale.as_deref(), "E-HTML-LOCALE")?;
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
            let read_err = |e: std::io::Error| {
                CompileError::from_diagnostic(diag_at_start(&ir.source, "E-AXUM-STATIC", format!("failed to read embedded file `{}`: {e}", ef.path)))
            };
            if ef.binary {
                std::fs::read(&full).map_err(read_err)?;
                ef.content = None;
            } else {
                ef.content = Some(std::fs::read_to_string(&full).map_err(read_err)?);
            }
        }
    }
    if let Some(sym) = crate::ir_cable::binary_file_text_ref(ir) {
        return Err(CompileError::from_diagnostic(diag_at_start(&ir.source, "E-AXUM-STATIC", format!("`file_text(:{sym})` cannot read binary file `{sym}`; use `file_path(:{sym})`"))));
    }
    Ok(())
}
