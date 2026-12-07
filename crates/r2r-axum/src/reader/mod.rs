pub mod decl;
pub mod fragments;
pub mod html;

use crate::ir::{AxumIr, HttpMethod};
use decl::{bad_loc, bad_suggest};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::effects::normalize_effects;
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::reflect::Effect;
use r2r_core::type_def_reader::{
    parse_newtype_call, parse_resource_budget_call, parse_tagged_enum_call,
};
use r2r_html::{collect_referenced_vars, verify_render_locals, HtmlIr, HtmlOptions, LayoutChoice};
use r2r_hyper::HyperConfig;
use r2r_jobs::{parse_job_call, parse_mailer_call, validate_jobs_ir, JobsBackend, JobsIr};
use r2r_sql::{
    parse_database_call, parse_execute_call, parse_query_call, parse_record_call, validate_sql_ir,
    SqlIr,
};
use r2r_tower::{parse_layer_call, validate_layers};
use std::collections::{BTreeMap, BTreeSet};

const KNOWN_DECLS: &[&str] = &[
    "set", "tls", "use_layer",
    "database", "migrations", "record", "query", "execute",
    "layout", "partial", "view",
    "job", "mailer",
    "params", "get", "post", "put", "patch", "delete", "head", "options", "not_found",
    "static", "serve_file", "file", "use_dsl",
    "cmd_fn", "rust_crate", "rust_file",
    "enum", "newtype", "budget", "resource_budget",
];

fn collect_program_call_nodes<'a>(
    result: &'a ruby_prism::ParseResult<'a>,
    index: &LineIndex,
    path: &str,
    source: &str,
) -> Result<Vec<ruby_prism::CallNode<'a>>, CompileError> {
    let Some(program) = result.node().as_program_node() else {
        return Err(CompileError::new(format!("{path}: expected a program node")));
    };
    let mut out = Vec::new();
    for stmt in program.statements().body().iter() {
        let Some(call) = stmt.as_call_node() else {
            let span = prism_util::node_span(index, source, &stmt.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                path, span, "E-SYNTAX", "unexpected top-level statement; expected a DSL declaration",
            )));
        };
        out.push(call);
    }
    Ok(out)
}

fn collect_block_call_nodes<'a>(
    block: &ruby_prism::BlockNode<'a>,
    index: &LineIndex,
    path: &str,
    source: &str,
) -> Result<Vec<ruby_prism::CallNode<'a>>, CompileError> {
    let Some(body) = block.body() else {
        return Ok(Vec::new());
    };
    let Some(stmts) = body.as_statements_node() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for stmt in stmts.body().iter() {
        let Some(call) = stmt.as_call_node() else {
            let span = prism_util::node_span(index, source, &stmt.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                path, span, "E-SYNTAX", "unexpected statement inside application block",
            )));
        };
        out.push(call);
    }
    Ok(out)
}

fn line_diag(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    Diagnostic::at(path, Span { line, col: 1, end_line: line, end_col: 1 }, code, msg)
}

/// Parse and semantically validate an `application` or `server` DSL specification.
pub fn read(path: &str, source: &str) -> Result<AxumIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top_raw = collect_program_call_nodes(parsed.result(), &parsed.index, path, source)?;
    if top_raw.is_empty() {
        return Err(CompileError::new(format!(
            "{path}: expected a top-level `application \"name\" do ... end` or `server \"name\"` declaration"
        )));
    }
    let root = DslCall::from_call(&top_raw[0], &parsed.index, path, source)?;
    if root.name != "application" && root.name != "server" {
        return Err(bad_suggest(
            path, source, &root.loc, "E-ROOT",
            format!("expected root keyword `application` or `server`, found `{}`", root.name),
            &root.name, ["application", "server"],
        ));
    }
    let name = root.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &root.loc, "E-SYNTAX", format!("`{}` requires an application name string", root.name))
    })?;
    let version = root.kw_get("version").and_then(prism_util::as_string).unwrap_or_else(|| "0.1.0".to_string());

    let child_raw: Vec<ruby_prism::CallNode<'_>> = if let Some(ref block) = root.block {
        if top_raw.len() > 1 {
            return Err(bad_loc(
                path, source, &top_raw[1].location(), "E-SYNTAX",
                "block-form `application`/`server` cannot be followed by extra top-level statements",
            ));
        }
        collect_block_call_nodes(block, &parsed.index, path, source)?
    } else {
        top_raw.into_iter().skip(1).collect()
    };

    let mut ir = AxumIr {
        name: name.clone(),
        version: version.clone(),
        source: path.to_string(),
        root_keyword: root.name.clone(),
        pure_dsl: false,
        fips_strict: false,
        pqc_strict: false,
        force_ssl: false,
        hyper: HyperConfig::default(),
        layers: Vec::new(),
        sql: SqlIr {
            name: name.clone(),
            version: version.clone(),
            source: path.to_string(),
            pure_dsl: false,
            fips_strict: false,
            pqc_strict: false,
            database: None,
            migrations: None,
            records: Vec::new(),
            queries: Vec::new(),
            executes: Vec::new(),
            tagged_enums: Vec::new(),
            newtypes: Vec::new(),
            resource_budget: None,
        },
        html: HtmlIr {
            name: name.clone(),
            version: version.clone(),
            source: path.to_string(),
            options: HtmlOptions::default(),
            layouts: Vec::new(),
            partials: Vec::new(),
            views: Vec::new(),
            tagged_enums: Vec::new(),
            newtypes: Vec::new(),
            resource_budget: None,
        },
        jobs: JobsIr {
            name,
            version,
            source: path.to_string(),
            pure_dsl: false,
            fips_strict: false,
            pqc_strict: false,
            backend: JobsBackend::Memory,
            jobs: Vec::new(),
            mailers: Vec::new(),
            tagged_enums: Vec::new(),
            newtypes: Vec::new(),
            resource_budget: None,
        },
        params: Vec::new(),
        routes: Vec::new(),
        not_found: None,
        statics: Vec::new(),
        static_assets: Vec::new(),
        emitted_binaries: BTreeMap::new(),
        serve_files: Vec::new(),
        embedded_files: Vec::new(),
        use_dsls: Vec::new(),
        cmd_fns: Vec::new(),
        rust_crates: Vec::new(),
        rust_files: Vec::new(),
        tagged_enums: Vec::new(),
        newtypes: Vec::new(),
        resource_budget: None,
    };

    let mut seen_types = BTreeSet::new();
    for raw in &child_raw {
        let child = DslCall::from_call(raw, &parsed.index, path, source)?;
        match child.name.as_str() {
            "set" => decl::parse_set_call(path, source, &child, &mut ir)?,
            "tls" => ir.hyper.tls = decl::parse_tls_call(path, source, &child)?,
            "use_layer" => ir.layers.push(parse_layer_call(path, source, raw)?),
            "database" => {
                ir.sql.database = Some(parse_database_call(path, source, &child, &parsed.index)?);
            }
            "migrations" => {
                let dir = child.pos.first().and_then(prism_util::as_string).filter(|s| !s.is_empty()).ok_or_else(|| {
                    bad_loc(path, source, &child.loc, "E-SQL-MIGRATIONS", "`migrations` requires a non-empty directory string")
                })?;
                ir.sql.migrations = Some(dir);
            }
            "record" => ir.sql.records.push(parse_record_call(path, source, &child, &parsed.index)?),
            "query" => ir.sql.queries.push(parse_query_call(path, source, &child, &parsed.index)?),
            "execute" => ir.sql.executes.push(parse_execute_call(path, source, &child, &parsed.index)?),
            "layout" => ir.html.layouts.push(html::parse_html_layout_call(path, source, &child, &parsed.index)?),
            "partial" => ir.html.partials.push(html::parse_html_partial_call(path, source, &child, &parsed.index)?),
            "view" => ir.html.views.push(html::parse_html_view_call(path, source, &child, &parsed.index)?),
            "job" => ir.jobs.jobs.push(parse_job_call(path, source, &child, &parsed.index)?),
            "mailer" => ir.jobs.mailers.push(parse_mailer_call(path, source, &child, &parsed.index)?),
            "params" => {
                let p = decl::parse_params_call(path, source, &child, &parsed.index)?;
                if !seen_types.insert(p.name.clone()) {
                    return Err(bad_loc(path, source, &child.loc, "E-DUP-TYPE", format!("duplicate type declaration `{}`", p.name)));
                }
                ir.params.push(p);
            }
            "get" | "post" | "put" | "patch" | "delete" | "head" | "options" => {
                let method = HttpMethod::from_dsl(&child.name).expect("matched method");
                ir.routes.push(decl::parse_route_call(path, source, method, &child, &parsed.index)?);
            }
            "not_found" => {
                if ir.not_found.is_some() {
                    return Err(bad_loc(
                        path, source, &child.loc, "E-AXUM-DUP-ROUTE",
                        "duplicate `not_found` fallback declaration",
                    ));
                }
                ir.not_found = Some(fragments::parse_not_found_call(path, source, &child, &parsed.index)?);
            }
            "static" => ir.statics.push(decl::parse_static_call(path, source, &child, &parsed.index)?),
            "serve_file" => ir.serve_files.push(decl::parse_serve_file_call(path, source, &child, &parsed.index)?),
            "file" => ir.embedded_files.push(decl::parse_embedded_file_call(path, source, &child, &parsed.index)?),
            "use_dsl" => ir.use_dsls.push(decl::parse_use_dsl_call(path, source, &child)?),
            "cmd_fn" => ir.cmd_fns.push(decl::parse_cmd_fn_call(path, source, &child, &parsed.index)?),
            "rust_crate" => ir.rust_crates.push(decl::parse_rust_crate_call(path, source, &child, &parsed.index)?),
            "rust_file" => ir.rust_files.push(decl::parse_rust_file_call(path, source, &child, &parsed.index)?),
            "enum" => {
                let spec = parse_tagged_enum_call(path, source, raw)?;
                if !seen_types.insert(spec.name.clone()) {
                    return Err(bad_loc(path, source, &child.loc, "E-DUP-TYPE", format!("duplicate type declaration `{}`", spec.name)));
                }
                ir.tagged_enums.push(spec);
            }
            "newtype" => {
                let spec = parse_newtype_call(path, source, raw)?;
                if !seen_types.insert(spec.name.clone()) {
                    return Err(bad_loc(path, source, &child.loc, "E-DUP-TYPE", format!("duplicate type declaration `{}`", spec.name)));
                }
                ir.newtypes.push(spec);
            }
            "budget" | "resource_budget" => {
                ir.resource_budget = Some(parse_resource_budget_call(path, source, raw)?);
            }
            other => {
                return Err(bad_suggest(
                    path, source, &child.loc, "E-DECL",
                    format!("unknown declaration `{other}` inside `{}`", ir.root_keyword),
                    other, KNOWN_DECLS.iter().copied(),
                ));
            }
        }
    }

    let inline_view_count = if let Some(app_root) = fragments::resolve_app_root(path) {
        fragments::load_use_dsl_fragments(&app_root, &mut ir, &mut seen_types)?;
        let inline_count = ir.html.views.len();
        fragments::hydrate_disk_resources(&app_root, &mut ir)?;
        crate::propshaft::hydrate_assets(path, Some(&app_root), &mut ir)?;
        inline_count
    } else {
        ir.html.views.len()
    };

    validate_and_analyze(path, source, &mut ir, inline_view_count)?;
    Ok(ir)
}

fn validate_and_analyze(
    path: &str,
    source: &str,
    ir: &mut AxumIr,
    inline_view_count: usize,
) -> Result<(), CompileError> {
    if !ir.hyper.http1 && !ir.hyper.http2 {
        return Err(CompileError::from_diagnostic(line_diag(
            path, 1, "E-HTTP-PROTO", "at least one of `http1` or `http2` must be enabled",
        )));
    }

    if !ir.layers.is_empty() {
        validate_layers(path, source, &ir.layers)?;
    }
    if ir.has_sql() {
        validate_sql_ir(path, source, &ir.sql)?;
    }
    if ir.has_jobs() {
        validate_jobs_ir(path, source, &ir.jobs)?;
    }
    if inline_view_count > 0 {
        validate_inline_views(path, ir, inline_view_count)?;
    }

    if ir.pure_dsl {
        if let Some(cr) = ir.rust_crates.first() {
            return Err(CompileError::from_diagnostic(line_diag(
                path, cr.line, "E-PURE",
                format!("`set :rust, :none` forbids `rust_crate \"{}\"` escape", cr.name),
            )));
        }
        if let Some(rf) = ir.rust_files.first() {
            return Err(CompileError::from_diagnostic(line_diag(
                path, rf.line, "E-PURE",
                format!("`set :rust, :none` forbids `rust_file \"{}\"` escape", rf.path),
            )));
        }
        if let Some(cmd) = ir.cmd_fns.first() {
            return Err(CompileError::from_diagnostic(line_diag(
                path, cmd.line, "E-PURE",
                format!("`set :rust, :none` forbids `cmd_fn :{}` escape", cmd.name),
            )));
        }
        if let Some(ref listener) = ir.hyper.custom_listener {
            return Err(CompileError::from_diagnostic(line_diag(
                path, 1, "E-PURE",
                format!("`set :rust, :none` forbids custom `set :listener, \"{listener}\"` escape"),
            )));
        }
        if let Some(r) = ir.routes.iter().find(|r| route_has_rust_escape(&r.body_source)) {
            return Err(CompileError::from_diagnostic(line_diag(
                path, r.line, "E-PURE",
                format!("`set :rust, :none` forbids inline `rust(...)` escape in route `{} {}`", r.method.as_upper(), r.path),
            )));
        }
        if let Some(ref nf) = ir.not_found {
            if route_has_rust_escape(&nf.body_source) {
                return Err(CompileError::from_diagnostic(line_diag(
                    path, nf.line, "E-PURE",
                    "`set :rust, :none` forbids inline `rust(...)` escape in `not_found` fallback",
                )));
            }
        }
    }

    let mut seen_routes = BTreeSet::new();
    for route in &ir.routes {
        if !seen_routes.insert((route.method, route.path.clone())) {
            return Err(CompileError::from_diagnostic(line_diag(
                path, route.line, "E-AXUM-DUP-ROUTE",
                format!("duplicate route `{} {}`", route.method.as_upper(), route.path),
            )));
        }
        if let Some(ref pname) = route.params {
            let Some(pspec) = ir.find_params(pname) else {
                return Err(CompileError::from_diagnostic(line_diag(
                    path, route.line, "E-AXUM-PARAMS",
                    format!("route `{} {}` references unknown params `{pname}`", route.method.as_upper(), route.path),
                )));
            };
            let path_segs: BTreeSet<String> = route.path_params().into_iter().collect();
            let param_path_fields: BTreeSet<String> = pspec.path_field_names().into_iter().map(String::from).collect();
            for seg in &path_segs {
                if !param_path_fields.contains(seg) {
                    return Err(CompileError::from_diagnostic(line_diag(
                        path, route.line, "E-AXUM-PATH-PARAM",
                        format!(
                            "route `{} {}` path segment `:{seg}` is not declared with `in: :path` in params `{pname}`",
                            route.method.as_upper(), route.path
                        ),
                    )));
                }
            }
            for field in &param_path_fields {
                if !path_segs.contains(field) {
                    return Err(CompileError::from_diagnostic(line_diag(
                        path, route.line, "E-AXUM-PATH-PARAM",
                        format!(
                            "params `{pname}` declares path field `{field}`, but route `{} {}` has no `:{field}` segment",
                            route.method.as_upper(), route.path
                        ),
                    )));
                }
            }
        }
    }

    let tls_active = ir.has_tls();
    let queries = ir.sql.queries.clone();
    let executes = ir.sql.executes.clone();
    let cmd_names: Vec<String> = ir.cmd_fns.iter().map(|c| c.name.clone()).collect();
    for route in &mut ir.routes {
        let mut effs = vec![Effect::Async, Effect::Net];
        if tls_active {
            effs.push(Effect::Crypto);
        }
        for q in &queries {
            if route.body_source.contains(&q.name) {
                effs.extend(q.effects.iter().copied());
            }
        }
        for ex in &executes {
            if route.body_source.contains(&ex.name) {
                effs.extend(ex.effects.iter().copied());
            }
        }
        if route_has_rust_escape(&route.body_source) || cmd_names.iter().any(|c| route.body_source.contains(c)) {
            effs.push(Effect::Io);
            effs.push(Effect::Extern);
        }
        route.inferred_effects = normalize_effects(effs);
    }

    Ok(())
}

fn validate_inline_views(
    path: &str,
    ir: &AxumIr,
    inline_view_count: usize,
) -> Result<(), CompileError> {
    for view in &ir.html.views[..inline_view_count.min(ir.html.views.len())] {
        let mut required = collect_referenced_vars(&view.nodes);
        let layout_name = match &view.layout {
            LayoutChoice::None => None,
            LayoutChoice::Named(n) => Some(n.as_str()),
            LayoutChoice::Inherit => ir.html.options.default_layout.as_deref(),
        };
        if let Some(lname) = layout_name {
            let Some(layout) = ir.html.find_layout(lname) else {
                return Err(CompileError::from_diagnostic(line_diag(
                    path, view.line, "E-HTML-UNKNOWN-LAYOUT",
                    format!("view `{}` references unknown layout `{lname}`", view.name),
                )));
            };
            required.extend(layout.referenced_vars.iter().cloned());
        }
        let provided: BTreeSet<String> = view.locals.iter().map(|l| l.name.clone()).collect();
        if let Err(msg) = verify_render_locals(&view.name, &required, &provided) {
            return Err(CompileError::from_diagnostic(line_diag(path, view.line, "E-HTML-LOCALS", msg)));
        }
    }
    Ok(())
}

struct RustEscapeFinder {
    found: bool,
}

impl<'pr> ruby_prism::Visit<'pr> for RustEscapeFinder {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if node.receiver().is_none() && node.name().as_slice() == b"rust" {
            self.found = true;
            return;
        }
        ruby_prism::visit_call_node(self, node);
    }
}

/// Returns `true` when a route body contains a standalone `rust(...)` escape call (AST-aware,
/// ignoring occurrences inside string literals and comments; fails closed on Prism parse errors).
pub fn route_has_rust_escape(body_source: &str) -> bool {
    let trimmed = body_source.trim();
    if trimmed.is_empty() || !trimmed.contains("rust") {
        return false;
    }
    let wrapped = if trimmed.starts_with("do") || trimmed.starts_with('{') {
        format!("__r2r_route {trimmed}")
    } else {
        trimmed.to_string()
    };
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() {
        return true;
    }
    let mut finder = RustEscapeFinder { found: false };
    ruby_prism::Visit::visit(&mut finder, &parsed.node());
    finder.found
}
