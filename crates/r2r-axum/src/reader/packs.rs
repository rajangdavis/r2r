use crate::ir::{AxumIr, HttpMethod};
use crate::ir_packs::{PackMountSpec, ServiceFieldSpec, ServiceKind, ServiceSpec, ServiceType};
use crate::reader::decl::{self, bad_loc, bad_suggest};
use crate::reader::{controllers, html, t7c};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::packs::PackManifest;
use r2r_core::prism_util::{self, DslCall};
use r2r_core::type_def_reader::{parse_newtype_call, parse_tagged_enum_call};
use r2r_jobs::{parse_cron_call, parse_job_call, parse_mailer_call};
use r2r_sql::{
    parse_execute_call, parse_model_call, parse_query_call, parse_record_call,
    parse_serializer_call, parse_table_call, parse_virtual_table_call, SchemaSpec,
};
use std::collections::BTreeSet;

const PACK_DECLS: &[&str] = &[
    "owns_tables", "depends_on", "exports", "mount_prefix", "at",
    "service", "interactor", "organizer",
    "table", "create_table", "create_virtual_table", "virtual_table", "record", "model", "serializer", "query", "execute",
    "controller", "resources", "resource", "scope", "namespace",
    "params", "get", "post", "put", "patch", "delete", "head", "options",
    "layout", "partial", "view", "job", "cron", "mailer",
    "channel", "web_push", "webhook",
    "use_dsl", "enum", "newtype",
];

/// Snapshot of IR collection lengths used to attribute newly parsed items to a pack.
#[derive(Debug, Clone, Copy)]
pub struct PackDeltaSnap {
    routes: usize,
    pending_routes: usize,
    controllers: usize,
    models: usize,
    queries: usize,
    executes: usize,
}

impl PackDeltaSnap {
    pub fn capture(ir: &AxumIr) -> Self {
        Self {
            routes: ir.routes.len(),
            pending_routes: ir.pending_routes.len(),
            controllers: ir.controllers.len(),
            models: ir.sql.models.len(),
            queries: ir.sql.queries.len(),
            executes: ir.sql.executes.len(),
        }
    }

    pub fn attribute(self, ir: &mut AxumIr, pack: &str) {
        for idx in self.routes..ir.routes.len() {
            ir.packs_cfg.route_packs.entry(idx).or_insert_with(|| pack.to_string());
        }
        for idx in self.pending_routes..ir.pending_routes.len() {
            ir.packs_cfg.pending_route_packs.entry(idx).or_insert_with(|| pack.to_string());
        }
        for ctrl in &ir.controllers[self.controllers..] {
            ir.packs_cfg.controller_packs.entry(ctrl.name.clone()).or_insert_with(|| pack.to_string());
        }
        for m in &ir.sql.models[self.models..] {
            ir.packs_cfg.model_packs.entry(m.name.clone()).or_insert_with(|| pack.to_string());
        }
        for q in &ir.sql.queries[self.queries..] {
            ir.packs_cfg.query_packs.entry(q.name.clone()).or_insert_with(|| pack.to_string());
        }
        for ex in &ir.sql.executes[self.executes..] {
            ir.packs_cfg.execute_packs.entry(ex.name.clone()).or_insert_with(|| pack.to_string());
        }
    }
}

fn line_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(
        path,
        Span { line: line.max(1), col: 1, end_line: line.max(1), end_col: 1 },
        code,
        msg,
    ))
}

/// Extract a name from a symbol, string, `ConstantReadNode`, or `ConstantPathNode` (`A::B`).
pub(crate) fn extract_const_or_sym(node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = prism_util::as_symbol_or_string(node) {
        return (!s.trim().is_empty()).then_some(s);
    }
    if let Some(cr) = node.as_constant_read_node() {
        return std::str::from_utf8(cr.name().as_slice()).ok().map(String::from);
    }
    if let Some(cp) = node.as_constant_path_node() {
        let right = std::str::from_utf8(cp.name()?.as_slice()).ok()?;
        return match cp.parent() {
            Some(parent) => Some(format!("{}::{right}", extract_const_or_sym(&parent)?)),
            None => Some(right.to_string()),
        };
    }
    None
}

fn parse_name_list(
    path: &str,
    source: &str,
    nodes: &[ruby_prism::Node<'_>],
    label: &str,
) -> Result<Vec<String>, CompileError> {
    let mut out = Vec::new();
    for node in nodes {
        if let Some(arr) = node.as_array_node() {
            for elem in arr.elements().iter() {
                let s = extract_const_or_sym(&elem).ok_or_else(|| {
                    bad_loc(path, source, &elem.location(), "E-PACK", format!("`{label}` entries must be symbols, strings, or constants"))
                })?;
                out.push(s);
            }
        } else if let Some(s) = extract_const_or_sym(node) {
            out.push(s);
        } else {
            return Err(bad_loc(
                path, source, &node.location(), "E-PACK",
                format!("`{label}` expects a symbol, constant, or array"),
            ));
        }
    }
    Ok(out)
}

/// Parse `pack :name do ... end` and attribute all inline declarations to `name`.
pub fn parse_pack_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    ir: &mut AxumIr,
    seen_types: &mut BTreeSet<String>,
) -> Result<(), CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-PACK", "`pack` requires a pack name symbol or string")
    })?;
    let line = prism_util::node_span(index, source, &call.loc).line;
    let mut manifest = PackManifest { name: name.clone(), line, ..PackManifest::default() };

    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "owns_tables" => manifest.owns_tables.extend(parse_name_list(path, source, std::slice::from_ref(v), "owns_tables:")?),
            "depends_on" => manifest.depends_on.extend(parse_name_list(path, source, std::slice::from_ref(v), "depends_on:")?),
            "exports" => manifest.exports.extend(parse_name_list(path, source, std::slice::from_ref(v), "exports:")?),
            "mount_prefix" | "at" => {
                let p = prism_util::as_string(v).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-PACK", "`mount_prefix:` expects a non-empty path string")
                })?;
                manifest.mount_prefix = Some(p);
            }
            other => return Err(bad_suggest(
                path, source, kloc, "E-PACK", format!("unknown `pack` option `{other}:`"),
                other, ["owns_tables", "depends_on", "exports", "mount_prefix", "at"],
            )),
        }
    }

    if let Some(ref block) = call.block {
        let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) else {
            ir.packs_cfg.packs.push(manifest);
            return Ok(());
        };
        let snap = PackDeltaSnap::capture(ir);
        for stmt in stmts.body().iter() {
            let Some(raw) = stmt.as_call_node() else {
                let span = prism_util::node_span(index, source, &stmt.location());
                return Err(CompileError::from_diagnostic(Diagnostic::at(
                    path, span, "E-PACK", "unexpected statement inside `pack` block",
                )));
            };
            let child = DslCall::from_call(&raw, index, path, source)?;
            match child.name.as_str() {
                "owns_tables" => manifest.owns_tables.extend(parse_name_list(path, source, &child.pos, "owns_tables")?),
                "depends_on" => manifest.depends_on.extend(parse_name_list(path, source, &child.pos, "depends_on")?),
                "exports" => manifest.exports.extend(parse_name_list(path, source, &child.pos, "exports")?),
                "mount_prefix" | "at" => {
                    let p = child.pos.first().and_then(prism_util::as_string).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                        bad_loc(path, source, &child.loc, "E-PACK", format!("`{}` requires a non-empty path string", child.name))
                    })?;
                    manifest.mount_prefix = Some(p);
                }
                "service" => ir.packs_cfg.services.push(parse_service_call(path, source, ServiceKind::Service, &child, index, Some(name.clone()))?),
                "interactor" => ir.packs_cfg.services.push(parse_service_call(path, source, ServiceKind::Interactor, &child, index, Some(name.clone()))?),
                "organizer" => ir.packs_cfg.services.push(parse_service_call(path, source, ServiceKind::Organizer, &child, index, Some(name.clone()))?),
                "table" | "create_table" => {
                    let tbl = parse_table_call(path, source, &child, index)?;
                    ir.sql.schema.get_or_insert_with(|| SchemaSpec::empty(path)).tables.push(tbl);
                }
                "create_virtual_table" | "virtual_table" => {
                    let vt = parse_virtual_table_call(path, source, &child, index)?;
                    ir.sql.schema.get_or_insert_with(|| SchemaSpec::empty(path)).virtual_tables.push(vt);
                }
                "record" => ir.sql.records.push(parse_record_call(path, source, &child, index)?),
                "model" => ir.sql.models.push(parse_model_call(path, source, &child, index)?),
                "serializer" => ir.sql.serializers.push(parse_serializer_call(path, source, &child, index)?),
                "query" => ir.sql.queries.push(parse_query_call(path, source, &child, index)?),
                "execute" => ir.sql.executes.push(parse_execute_call(path, source, &child, index)?),
                "controller" => controllers::parse_controller_call(path, source, &child, index, ir)?,
                "resources" => controllers::parse_resources_call(path, source, &child, index, ir, true, &controllers::ScopeCtx::default())?,
                "resource" => controllers::parse_resources_call(path, source, &child, index, ir, false, &controllers::ScopeCtx::default())?,
                "scope" => controllers::parse_scope_call(path, source, &child, index, ir, &controllers::ScopeCtx::default())?,
                "namespace" => controllers::parse_namespace_call(path, source, &child, index, ir, &controllers::ScopeCtx::default())?,
                "params" => {
                    let p = decl::parse_params_call(path, source, &child, index)?;
                    if !seen_types.insert(p.name.clone()) {
                        return Err(bad_loc(path, source, &child.loc, "E-DUP-TYPE", format!("duplicate type declaration `{}`", p.name)));
                    }
                    ir.params.push(p);
                }
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options" => {
                    let method = HttpMethod::from_dsl(&child.name).expect("matched method");
                    ir.routes.push(decl::parse_route_call(path, source, method, &child, index)?);
                }
                "layout" => ir.html.layouts.push(html::parse_html_layout_call(path, source, &child, index)?),
                "partial" => ir.html.partials.push(html::parse_html_partial_call(path, source, &child, index)?),
                "view" => ir.html.views.push(html::parse_html_view_call(path, source, &child, index)?),
                "job" => ir.jobs.jobs.push(parse_job_call(path, source, &child, index)?),
                "cron" => ir.jobs.crons.push(parse_cron_call(path, source, &child, index)?),
                "mailer" => ir.jobs.mailers.push(parse_mailer_call(path, source, &child, index)?),
                "channel" => t7c::parse_channel_call(path, source, &child, ir, Some(name.clone()))?,
                "web_push" => t7c::parse_web_push_call(path, source, &child, ir)?,
                "webhook" => t7c::parse_webhook_call(path, source, &child, ir, Some(name.clone()))?,
                "use_dsl" => {
                    let raw = decl::parse_use_dsl_call(path, source, &child)?;
                    let rel = crate::reader::fragments::rebase_pack_relative(path, &raw);
                    ir.packs_cfg.use_dsl_packs.insert(raw, name.clone());
                    ir.packs_cfg.use_dsl_packs.insert(rel.clone(), name.clone());
                    ir.use_dsls.push(rel);
                }
                "enum" => {
                    let spec = parse_tagged_enum_call(path, source, &raw)?;
                    if !seen_types.insert(spec.name.clone()) {
                        return Err(bad_loc(path, source, &child.loc, "E-DUP-TYPE", format!("duplicate type declaration `{}`", spec.name)));
                    }
                    ir.tagged_enums.push(spec);
                }
                "newtype" => {
                    let spec = parse_newtype_call(path, source, &raw)?;
                    if !seen_types.insert(spec.name.clone()) {
                        return Err(bad_loc(path, source, &child.loc, "E-DUP-TYPE", format!("duplicate type declaration `{}`", spec.name)));
                    }
                    ir.newtypes.push(spec);
                }
                other => return Err(bad_suggest(
                    path, source, &child.loc, "E-PACK",
                    format!("unknown declaration `{other}` inside `pack :{name}`"),
                    other, PACK_DECLS.iter().copied(),
                )),
            }
        }
        snap.attribute(ir, &name);
    }

    ir.packs_cfg.packs.push(manifest);
    Ok(())
}

/// Parse `mount :pack_name, at: "/prefix"[, require_auth: true, scope: :s, role: :r]`.
pub fn parse_mount_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<PackMountSpec, CompileError> {
    let pack = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-PACK-MOUNT", "`mount` requires a pack name symbol")
    })?;
    let mut at: Option<String> = None;
    let mut require_auth = false;
    let mut scopes = Vec::new();
    let mut roles = Vec::new();
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "at" => {
                at = Some(prism_util::as_string(v).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-PACK-MOUNT", "`mount at:` requires a non-empty path prefix string")
                })?);
            }
            "require_auth" => {
                require_auth = prism_util::as_bool(v).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-PACK-MOUNT", "`mount require_auth:` expects a boolean")
                })?;
            }
            "scope" | "require_scope" => scopes.extend(parse_name_list(path, source, std::slice::from_ref(v), k)?),
            "role" | "require_role" => roles.extend(parse_name_list(path, source, std::slice::from_ref(v), k)?),
            other => return Err(bad_suggest(
                path, source, kloc, "E-PACK-MOUNT",
                format!("unknown `mount` option `{other}:`"),
                other, ["at", "require_auth", "scope", "require_scope", "role", "require_role"],
            )),
        }
    }
    let at = at.ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-PACK-MOUNT", format!("`mount :{pack}` requires `at: \"/prefix\"`"))
    })?;
    Ok(PackMountSpec {
        pack,
        at,
        require_auth,
        scopes,
        roles,
        line: prism_util::node_span(index, source, &call.loc).line,
    })
}

/// Parse a `service`, `interactor`, or `organizer` declaration.
pub fn parse_service_call(
    path: &str,
    source: &str,
    kind: ServiceKind,
    call: &DslCall<'_>,
    index: &LineIndex,
    pack: Option<String>,
) -> Result<ServiceSpec, CompileError> {
    let kw_name = kind.as_dsl();
    let name = call.pos.first().and_then(extract_const_or_sym).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-SVC", format!("`{kw_name}` requires a name symbol or constant"))
    })?;
    let line = prism_util::node_span(index, source, &call.loc).line;
    let mut output = ServiceType::Json;
    let mut transactional = false;
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "output" => {
                let raw = prism_util::as_symbol_or_string(v).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-SVC", "`output:` expects a type symbol")
                })?;
                output = ServiceType::from_dsl(&raw).ok_or_else(|| {
                    bad_suggest(path, source, &v.location(), "E-SVC", format!("unsupported service output type `{raw}`"), &raw, ["string", "i64", "f64", "bool", "json"])
                })?;
            }
            "transactional" => {
                transactional = prism_util::as_bool(v).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-SVC", "`transactional:` expects a boolean")
                })?;
            }
            other => return Err(bad_suggest(
                path, source, kloc, "E-SVC", format!("unknown `{kw_name}` option `{other}:`"),
                other, ["output", "transactional"],
            )),
        }
    }

    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-SVC", format!("`{kw_name} :{name}` requires a `do ... end` block")));
    };
    let mut inputs = Vec::new();
    let mut seen_inputs = BTreeSet::new();
    let mut steps = Vec::new();
    let mut call_body: Option<String> = None;
    let mut inline_stmts: Vec<String> = Vec::new();

    if let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) {
        for stmt in stmts.body().iter() {
            let handled = if let Some(raw) = stmt.as_call_node() {
                if raw.receiver().is_none() {
                    let cname = std::str::from_utf8(raw.name().as_slice()).unwrap_or("");
                    match cname {
                        "input" => {
                            let dc = DslCall::from_call(&raw, index, path, source)?;
                            let field = parse_service_input(path, source, &dc, index)?;
                            if !seen_inputs.insert(field.name.clone()) {
                                return Err(bad_loc(path, source, &dc.loc, "E-SVC-INPUT", format!("duplicate input `{}` in `{name}`", field.name)));
                            }
                            inputs.push(field);
                            true
                        }
                        "output" => {
                            let dc = DslCall::from_call(&raw, index, path, source)?;
                            let raw_ty = dc.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
                                bad_loc(path, source, &dc.loc, "E-SVC", "`output` requires a type symbol (:string, :i64, :f64, :bool, :json)")
                            })?;
                            output = ServiceType::from_dsl(&raw_ty).ok_or_else(|| {
                                bad_suggest(path, source, &dc.loc, "E-SVC", format!("unsupported service output type `{raw_ty}`"), &raw_ty, ["string", "i64", "f64", "bool", "json"])
                            })?;
                            true
                        }
                        "transactional" => {
                            let dc = DslCall::from_call(&raw, index, path, source)?;
                            transactional = match dc.pos.first() {
                                Some(v) => prism_util::as_bool(v).ok_or_else(|| {
                                    bad_loc(path, source, &v.location(), "E-SVC", "`transactional` expects a boolean")
                                })?,
                                None => true,
                            };
                            true
                        }
                        "step" => {
                            let dc = DslCall::from_call(&raw, index, path, source)?;
                            if kind != ServiceKind::Organizer {
                                return Err(bad_loc(path, source, &dc.loc, "E-SVC-STEP", format!("`step` is only allowed inside `organizer`, not `{kw_name}`")));
                            }
                            let target = dc.pos.first().and_then(extract_const_or_sym).ok_or_else(|| {
                                bad_loc(path, source, &dc.loc, "E-SVC-STEP", "`step` requires a service/interactor name")
                            })?;
                            steps.push(target);
                            true
                        }
                        "call" if raw.block().is_some() => {
                            if kind == ServiceKind::Organizer {
                                return Err(bad_loc(path, source, &raw.location(), "E-SVC", "`organizer` uses `step :Name` declarations instead of a `call` block"));
                            }
                            let blk = raw.block().unwrap();
                            let (s, e) = prism_util::loc_byte_range(source, &blk.location());
                            call_body = Some(source.get(s..e).unwrap_or("").trim().to_string());
                            true
                        }
                        _ => false,
                    }
                } else {
                    false
                }
            } else {
                false
            };
            if !handled {
                let (s, e) = prism_util::loc_byte_range(source, &stmt.location());
                let seg = source.get(s..e).unwrap_or("").trim();
                if !seg.is_empty() {
                    inline_stmts.push(seg.to_string());
                }
            }
        }
    }

    if kind == ServiceKind::Organizer && steps.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-SVC-EMPTY", format!("organizer `{name}` must declare at least one `step`")));
    }
    let body_source = match call_body {
        Some(b) => b,
        None if !inline_stmts.is_empty() => format!("do\n{}\nend", inline_stmts.join("\n")),
        None => String::new(),
    };

    Ok(ServiceSpec { name, kind, pack, inputs, output, transactional, steps, body_source, line })
}

fn parse_service_input(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<ServiceFieldSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-SVC-INPUT", "`input` requires a field name symbol")
    })?;
    let mut ty_raw = call.pos.get(1).and_then(prism_util::as_symbol_or_string);
    let mut optional = false;
    let mut default = None;
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "type" => ty_raw = Some(prism_util::as_symbol_or_string(v).ok_or_else(|| {
                bad_loc(path, source, &v.location(), "E-SVC-INPUT", "`input type:` expects a type symbol")
            })?),
            "optional" => optional = prism_util::as_bool(v).ok_or_else(|| {
                bad_loc(path, source, &v.location(), "E-SVC-INPUT", "`input optional:` expects a boolean")
            })?,
            "default" => {
                default = prism_util::as_string(v)
                    .or_else(|| prism_util::as_i64(v).map(|n| n.to_string()))
                    .or_else(|| prism_util::as_bool(v).map(|b| b.to_string()));
            }
            other => return Err(bad_suggest(
                path, source, kloc, "E-SVC-INPUT", format!("unknown `input` option `{other}:`"),
                other, ["type", "optional", "default"],
            )),
        }
    }
    let raw = ty_raw.ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-SVC-INPUT", format!("`input :{name}` requires a type (:string, :i64, :f64, :bool, :json)"))
    })?;
    let ty = ServiceType::from_dsl(&raw).ok_or_else(|| {
        bad_suggest(path, source, &call.loc, "E-SVC-INPUT", format!("unsupported input type `{raw}`"), &raw, ["string", "i64", "f64", "bool", "json"])
    })?;
    Ok(ServiceFieldSpec {
        name,
        ty,
        optional,
        default,
        line: prism_util::node_span(index, source, &call.loc).line,
    })
}

/// Propagate pack ownership from `pending_routes` and `controllers` to `route_packs`
/// immediately before `lower_controllers_and_resources` appends them to `ir.routes`.
pub fn propagate_pending_route_packs(ir: &mut AxumIr) {
    let base = ir.routes.len();
    for (i, pr) in ir.pending_routes.iter().enumerate() {
        let pack = ir.packs_cfg.pending_route_packs.get(&i).cloned()
            .or_else(|| ir.packs_cfg.controller_packs.get(&pr.controller).cloned());
        if let Some(p) = pack {
            ir.packs_cfg.route_packs.insert(base + i, p);
        }
    }
}

pub(crate) fn apply_mount_prefix(prefix: &str, route_path: &str) -> String {
    let p = prefix.trim().trim_end_matches('/');
    if p.is_empty() || p == "/" {
        return route_path.to_string();
    }
    let norm = if p.starts_with('/') { p.to_string() } else { format!("/{p}") };
    if route_path == norm || route_path.starts_with(&format!("{norm}/")) {
        return route_path.to_string();
    }
    if route_path == "/" {
        norm
    } else if route_path.starts_with('/') {
        format!("{norm}{route_path}")
    } else {
        format!("{norm}/{route_path}")
    }
}

/// Apply `mount :pack, at: "/prefix"` declarations to pack manifests and route paths/guards.
pub fn apply_pack_mounts(path: &str, ir: &mut AxumIr) -> Result<(), CompileError> {
    let mounts = ir.packs_cfg.mounts.clone();
    let mut mounted = BTreeSet::new();
    for m in &mounts {
        let Some(manifest) = ir.packs_cfg.packs.iter_mut().find(|p| p.name == m.pack) else {
            return Err(line_err(path, m.line, "E-PACK-MOUNT", format!("cannot mount unknown pack `{}`", m.pack)));
        };
        if !mounted.insert(m.pack.clone()) {
            return Err(line_err(path, m.line, "E-PACK-MOUNT", format!("pack `{}` is mounted more than once", m.pack)));
        }
        manifest.mount_prefix = Some(m.at.clone());
        let mount_protects = m.require_auth || !m.scopes.is_empty() || !m.roles.is_empty();
        for (idx, route) in ir.routes.iter_mut().enumerate() {
            if ir.packs_cfg.route_packs.get(&idx).map(String::as_str) != Some(m.pack.as_str()) {
                continue;
            }
            route.path = apply_mount_prefix(&m.at, &route.path);
            if route.auth_guard.is_protected() {
                if route.auth_guard.pack.is_none() {
                    route.auth_guard.pack = Some(m.pack.clone());
                }
            } else if mount_protects {
                route.auth_guard.require_auth = true;
                for s in &m.scopes {
                    if !route.auth_guard.required_scopes.contains(s) {
                        route.auth_guard.required_scopes.push(s.clone());
                    }
                }
                for r in &m.roles {
                    if !route.auth_guard.required_roles.contains(r) {
                        route.auth_guard.required_roles.push(r.clone());
                    }
                }
                route.auth_guard.pack = Some(m.pack.clone());
            }
        }
    }
    let inline_prefixes: Vec<(String, String)> = ir.packs_cfg.packs.iter()
        .filter(|p| !mounted.contains(&p.name))
        .filter_map(|p| p.mount_prefix.as_ref().map(|pfx| (p.name.clone(), pfx.clone())))
        .collect();
    for (pname, pfx) in inline_prefixes {
        for (idx, route) in ir.routes.iter_mut().enumerate() {
            if ir.packs_cfg.route_packs.get(&idx).map(String::as_str) == Some(pname.as_str()) {
                route.path = apply_mount_prefix(&pfx, &route.path);
                if route.auth_guard.is_protected() && route.auth_guard.pack.is_none() {
                    route.auth_guard.pack = Some(pname.clone());
                }
            }
        }
    }
    Ok(())
}

pub use crate::reader::packs_validate::validate_packs_and_services;
