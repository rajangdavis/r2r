//! CP5c reader: convention-tree auto-discovery, controller ergonomics, flash maps, and HTTP laws.

use crate::ir::AxumIr;
use crate::ir_controllers::LayoutLocalSpec;
use crate::ir_cp5c::{ConcernSpec, ControllerExtras, CurrentSpec, RescueSpec, ViewLocalSpec};
pub use crate::reader::cp5c_flash::apply_flash_maps;
pub use crate::reader::cp5c_law::parse_law_call;
use crate::reader::controllers;
use crate::reader::controllers::{is_snake_ident, strip_do_end};
use crate::reader::decl::bad_loc;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const CONTROLLER_EXTRAS: &[&str] = &["include", "decorate", "concern", "decorator", "rescue_from", "current", "page_locals", "view_local", "helper"];

fn line_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, Span { line, col: 1, end_line: line, end_col: 1 }, code, msg))
}

fn is_concern_name(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn normalize_rel(rel: &str) -> String {
    let mut segs: Vec<&str> = Vec::new();
    let normalized = rel.replace('\\', "/");
    for seg in normalized.split('/') {
        match seg {
            "" | "." => {}
            ".." => { segs.pop(); }
            other => segs.push(other),
        }
    }
    segs.join("/")
}

fn order_key(rel: &str) -> (u8, String) {
    let fname = rel.rsplit('/').next().unwrap_or(rel);
    let ranked = fname == "application_controller.rbst" || rel.contains("/concerns/") || fname.starts_with("concern");
    ((!ranked) as u8, rel.to_string())
}

fn walk_rbst(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), CompileError> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| CompileError::new(format!("failed to read convention directory {}: {e}", dir.display())))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            walk_rbst(root, &path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rbst") {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(normalize_rel(&rel.to_string_lossy()));
            }
        }
    }
    Ok(())
}

fn discover(root: &Path, dir: &str) -> Result<Vec<String>, CompileError> {
    let base = root.join(dir);
    let mut out = Vec::new();
    if base.is_dir() { walk_rbst(root, &base, &mut out)?; }
    out.sort_by_key(|p| order_key(p));
    Ok(out)
}

/// Load sibling `db/schema.rbst`, `app/models/**`, `app/controllers/**`, and `config/routes.rbst`
/// that are not already named by an explicit `use_dsl` or `schema` declaration.
pub fn autoload_convention_tree(app_root: &Path, ir: &mut AxumIr) -> Result<(), CompileError> {
    if app_root.join("db/schema.rbst").is_file() && ir.sql.schema_path.is_none() { ir.sql.schema_path = Some("db/schema.rbst".to_string()); }
    let mut queue: Vec<String> = discover(app_root, "config/initializers")?;
    queue.extend(discover(app_root, "app/channels")?);
    queue.extend(discover(app_root, "app/models")?);
    for rel in discover(app_root, "app/decorators")? {
        load_concern_file(app_root, &rel, ir)?;
    }
    for rel in discover(app_root, "app/controllers")? {
        if rel.contains("/concerns/") {
            load_concern_file(app_root, &rel, ir)?;
        } else {
            queue.push(rel);
        }
    }
    if app_root.join("config/routes.rbst").is_file() { queue.push("config/routes.rbst".to_string()); }
    let mut known: BTreeSet<String> = ir.use_dsls.iter().map(|p| normalize_rel(p)).collect();
    if let Some(ref schema) = ir.sql.schema_path {
        known.insert(normalize_rel(schema));
    }
    for rel in queue { if known.insert(rel.clone()) { ir.use_dsls.push(rel); } }
    Ok(())
}

fn read_fragment(app_root: &Path, rel: &str) -> Result<(String, String), CompileError> {
    let full = app_root.join(rel);
    let source = std::fs::read_to_string(&full)
        .map_err(|e| CompileError::new(format!("failed to read convention fragment {rel}: {e}")))?;
    Ok((full.to_string_lossy().into_owned(), source))
}

/// Parse every `concern :Name do ... end` block in an `app/controllers/concerns/*.rbst` file.
pub fn load_concern_file(app_root: &Path, rel: &str, ir: &mut AxumIr) -> Result<(), CompileError> {
    let (path, source) = read_fragment(app_root, rel)?;
    let parsed = ParsedFile::parse(&path, &source)?;
    let Some(program) = parsed.result().node().as_program_node() else {
        return Err(CompileError::new(format!("{path}: expected a program node")));
    };
    for stmt in program.statements().body().iter() {
        let stmt_call = stmt.as_call_node().ok_or_else(|| CompileError::new(format!("{path}: concern files may only declare `concern` blocks")))?;
        let call = DslCall::from_call(&stmt_call, &parsed.index, &path, &source)?;
        if call.name != "concern" && call.name != "decorator" {
            return Err(bad_loc(&path, &source, &call.loc, "E-CTRL-CONCERN", format!("concern/decorator file may only declare `concern` or `decorator` blocks, found `{}`", call.name)));
        }
        parse_concern(&path, &source, &call, &parsed.index, ir)?;
    }
    Ok(())
}

/// True when `name` is a CP5c controller/concern extra declaration.
pub fn is_controller_extra(name: &str) -> bool {
    CONTROLLER_EXTRAS.contains(&name)
}

/// Apply one CP5c controller/concern extra declaration (`include`, `rescue_from`, `current`, ...).
pub fn apply_controller_extra(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, extras: &mut ControllerExtras, ir: &mut AxumIr) -> Result<(), CompileError> {
    match call.name.as_str() {
        "include" | "decorate" => {
            if call.pos.is_empty() || !call.kw.is_empty() || call.block.is_some() {
                return Err(bad_loc(path, source, &call.loc, "E-CTRL-CONCERN", "`include` expects one or more concern names"));
            }
            for node in &call.pos {
                let name = prism_util::as_symbol_or_string(node).filter(|s| is_concern_name(s)).ok_or_else(|| {
                    bad_loc(path, source, &node.location(), "E-CTRL-CONCERN", "`include` expects concern names")
                })?;
                let key = name.to_ascii_lowercase();
                if !extras.includes.contains(&key) {
                    extras.includes.push(key);
                }
            }
            Ok(())
        }
        "concern" | "decorator" => parse_concern(path, source, call, index, ir),
        "rescue_from" => {
            extras.rescues.push(parse_rescue_from(path, source, call, index)?);
            Ok(())
        }
        "current" => {
            let spec = parse_current(path, source, call, index)?;
            if ir.cp5c.currents.iter().any(|c| c.name == spec.name) {
                return Err(bad_loc(path, source, &call.loc, "E-CTRL-CURRENT", format!("duplicate `current :{}` declaration", spec.name)));
            }
            ir.cp5c.currents.push(spec.clone());
            extras.currents.push(spec);
            Ok(())
        }
        "page_locals" => {
            extras.page_locals.extend(parse_locals_block(path, source, call, index, "page_locals")?);
            Ok(())
        }
        "view_local" => {
            extras.view_locals.push(parse_view_local(path, source, call, index)?);
            Ok(())
        }
        "helper" => crate::reader::helpers::parse_helper_call(path, source, call, index, ir),
        _ => Err(bad_loc(path, source, &call.loc, "E-CTRL-CONCERN", format!("unsupported controller extra `{}`", call.name))),
    }
}

fn parse_locals_block(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, label: &str) -> Result<Vec<LayoutLocalSpec>, CompileError> {
    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-CTRL-LOCALS", format!("`{label}` requires a `do ... end` block")));
    };
    let (s, e) = prism_util::loc_byte_range(source, &block.location());
    let raw = strip_do_end(source.get(s..e).unwrap_or(""));
    let line = prism_util::node_span(index, source, &call.loc).line;
    let mut out = Vec::new();
    for entry in raw.lines() {
        let entry = entry.trim();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        let Some((name, expr)) = entry.split_once('=') else {
            return Err(bad_loc(path, source, &call.loc, "E-CTRL-LOCALS", format!("`{label}` entry `{entry}` must be `name = expression`")));
        };
        let (name, expr) = (name.trim(), expr.trim());
        if !is_snake_ident(name) || expr.starts_with('=') {
            return Err(bad_loc(path, source, &call.loc, "E-CTRL-LOCALS", format!("`{label}` entry `{entry}` must bind a snake_case local")));
        }
        out.push(LayoutLocalSpec { name: name.to_string(), expr: expr.to_string(), line });
    }
    Ok(out)
}

fn parse_view_local(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<ViewLocalSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| is_snake_ident(s)).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-CTRL-VIEW-LOCAL", "`view_local` expects a snake_case local name")
    })?;
    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-CTRL-VIEW-LOCAL", format!("`view_local :{name}` requires a `do ... end` block")));
    };
    let (s, e) = prism_util::loc_byte_range(source, &block.location());
    let expr = strip_do_end(source.get(s..e).unwrap_or("")).trim().to_string();
    if expr.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-CTRL-VIEW-LOCAL", format!("`view_local :{name}` must bind an expression")));
    }
    Ok(ViewLocalSpec { name, expr, line: prism_util::node_span(index, source, &call.loc).line })
}

fn parse_rescue_from(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<RescueSpec, CompileError> {
    let Some(exception_node) = call.pos.first() else {
        return Err(bad_loc(path, source, &call.loc, "E-CTRL-RESCUE", "`rescue_from` expects an exception class path"));
    };
    let exception = prism_util::as_symbol_or_string(exception_node).unwrap_or_else(|| {
        let (s, e) = prism_util::loc_byte_range(source, &exception_node.location());
        source.get(s..e).unwrap_or("").trim().to_string()
    });
    if exception.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-CTRL-RESCUE", "`rescue_from` expects an exception class path"));
    }
    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-CTRL-RESCUE", format!("`rescue_from({exception})` requires a `do ... end` block")));
    };
    let (bs, be) = prism_util::loc_byte_range(source, &block.location());
    let body_source = source.get(bs..be).unwrap_or("").trim().to_string();
    Ok(RescueSpec { exception, body_source, line: prism_util::node_span(index, source, &call.loc).line })
}

fn parse_current(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<CurrentSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| is_snake_ident(s)).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-CTRL-CURRENT", "`current` expects a snake_case name symbol")
    })?;
    let mut returns = None;
    let mut required = None;
    let mut reader = format!("current_{name}");
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "returns" => returns = Some(prism_util::as_symbol_or_string(v).ok_or_else(|| bad_loc(path, source, &v.location(), "E-CTRL-CURRENT", "`returns:` expects a type symbol"))?),
            "required" => required = Some(prism_util::as_symbol_or_string(v).filter(|s| is_snake_ident(s)).ok_or_else(|| bad_loc(path, source, &v.location(), "E-CTRL-CURRENT", "`required:` expects a snake_case method symbol"))?),
            "reader" => reader = prism_util::as_symbol_or_string(v).filter(|s| is_snake_ident(s)).ok_or_else(|| bad_loc(path, source, &v.location(), "E-CTRL-CURRENT", "`reader:` expects a snake_case method name"))?,
            other => return Err(bad_loc(path, source, kloc, "E-CTRL-CURRENT", format!("unknown `current` option `{other}:`"))),
        }
    }
    let body_source = call.block.as_ref().map(|b| {
        let (s, e) = prism_util::loc_byte_range(source, &b.location());
        source.get(s..e).unwrap_or("").trim().to_string()
    }).unwrap_or_default();
    Ok(CurrentSpec { name, returns, required, reader, body_source, line: prism_util::node_span(index, source, &call.loc).line })
}

fn parse_concern(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr) -> Result<(), CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| is_concern_name(s)).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-CTRL-CONCERN", "`concern` expects a concern name symbol")
    })?;
    let key = name.to_ascii_lowercase();
    if ir.cp5c.concerns.contains_key(&key) {
        return Err(bad_loc(path, source, &call.loc, "E-CTRL-CONCERN", format!("duplicate concern `:{name}`")));
    }
    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-CTRL-CONCERN", format!("`concern :{name}` requires a `do ... end` block")));
    };
    let line = prism_util::node_span(index, source, &call.loc).line;
    let parsed = controllers::parse_controller_block(path, source, &name, block, index, ir)?;
    let extras = ControllerExtras {
        defs: parsed.defs,
        before_actions: parsed.before_actions,
        layout_locals: parsed.layout_locals,
        ..parsed.extras
    };
    ir.cp5c.concerns.insert(key, ConcernSpec { name, extras, line });
    Ok(())
}

/// Parse a top-level `application_controller do ... end` block.
pub fn parse_application_controller_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr) -> Result<(), CompileError> {
    if !call.pos.is_empty() || !call.kw.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-CTRL-APP", "`application_controller` accepts no arguments"));
    }
    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-CTRL-APP", "`application_controller` requires a `do ... end` block"));
    };
    let line = prism_util::node_span(index, source, &call.loc).line;
    let parsed = controllers::parse_controller_block(path, source, "ApplicationController", block, index, ir)?;
    let extras = ControllerExtras {
        defs: parsed.defs.clone(),
        before_actions: parsed.before_actions.clone(),
        layout_locals: parsed.layout_locals.clone(),
        ..parsed.extras.clone()
    };
    controllers::merge_controller_block(path, ir, "application", "ApplicationController", line, parsed)?;
    ir.cp5c.app_controller.merge(&extras);
    ir.cp5c.controller_extras.entry("application".to_string()).or_default().merge(&extras);
    Ok(())
}

fn resolve_extras(path: &str, own: &ControllerExtras, concerns: &BTreeMap<String, ConcernSpec>, seen: &mut BTreeSet<String>, line: usize) -> Result<ControllerExtras, CompileError> {
    let mut out = ControllerExtras::default();
    for inc in &own.includes {
        if !seen.insert(inc.clone()) {
            return Err(line_err(path, line, "E-CTRL-CONCERN", format!("cyclic concern include `:{inc}`")));
        }
        let concern = concerns.get(inc).ok_or_else(|| line_err(path, line, "E-CTRL-CONCERN", format!("unknown concern `:{inc}`")))?;
        let nested = resolve_extras(path, &concern.extras, concerns, seen, concern.line)?;
        out.merge(&nested);
    }
    out.merge(own);
    Ok(out)
}

/// Expand concern includes and merge `application_controller` extras into every controller.
pub fn expand_concerns_and_inherit(path: &str, ir: &mut AxumIr) -> Result<(), CompileError> {
    let concerns = ir.cp5c.concerns.clone();
    let mut app_seen = BTreeSet::new();
    let mut app = resolve_extras(path, &ir.cp5c.app_controller, &concerns, &mut app_seen, 1)?;
    let mut resolved: BTreeMap<String, ControllerExtras> = BTreeMap::new();
    for ctrl in &ir.controllers {
        let own = ir.cp5c.controller_extras.get(&ctrl.name).cloned().unwrap_or_default();
        let mut seen = BTreeSet::new();
        let extras = resolve_extras(path, &own, &concerns, &mut seen, ctrl.line)?;
        resolved.insert(ctrl.name.clone(), extras);
    }
    for ctrl in ir.controllers.iter_mut() {
        let Some(extras) = resolved.get(&ctrl.name).cloned() else { continue };
        for d in &extras.defs {
            if !ctrl.defs.iter().any(|x| x.name == d.name) {
                ctrl.defs.push(d.clone());
            }
        }
        let mut filters: Vec<_> = extras.before_actions.iter().filter(|ba| !ctrl.before_actions.iter().any(|x| x.method == ba.method)).cloned().collect();
        filters.extend(ctrl.before_actions.iter().cloned());
        ctrl.before_actions = filters;
        crate::reader::controllers_filters::merge_extras_filters(ctrl, &extras);
        let mut locals: Vec<LayoutLocalSpec> = extras.layout_locals.iter().chain(extras.page_locals.iter()).cloned().collect();
        for view in &extras.view_locals {
            locals.push(LayoutLocalSpec { name: view.name.clone(), expr: view.expr.clone(), line: view.line });
        }
        let mut merged_locals: Vec<LayoutLocalSpec> = locals.into_iter().filter(|l| !ctrl.layout_locals.iter().any(|x| x.name == l.name)).collect();
        merged_locals.extend(ctrl.layout_locals.iter().cloned());
        ctrl.layout_locals = merged_locals;
    }
    if let Some(app_ctrl) = resolved.get("application").cloned() {
        app.merge(&app_ctrl);
        resolved.insert("application".to_string(), app.clone());
    }
    for (name, extras) in resolved.iter_mut() {
        if name == "application" {
            continue;
        }
        let mut merged = app.clone();
        merged.merge(extras);
        *extras = merged;
    }
    ir.cp5c.app_controller = app;
    ir.cp5c.controller_extras = resolved;
    Ok(())
}

fn find_flash_symbol(body: &str) -> Option<(usize, &'static str)> {
    let n = body.find("notice:").map(|i| (i, "notice"));
    let a = body.find("alert:").map(|i| (i, "alert"));
    match (n, a) {
        (Some(x), Some(y)) => Some(if x.0 <= y.0 { x } else { y }),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn resolve_flash_symbols(path: &str, line: usize, body: &str, notice: &BTreeMap<String, String>, alert: &BTreeMap<String, String>) -> Result<String, CompileError> {
    let mut out = String::new();
    let mut rest = body;
    while let Some((idx, key)) = find_flash_symbol(rest) {
        let (before, after) = rest.split_at(idx);
        out.push_str(before);
        let tail = &after[key.len() + 1..];
        let trimmed = tail.trim_start();
        if let Some(sym) = trimmed.strip_prefix(':') {
            let ident_len = sym.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').count();
            let ident = &sym[..ident_len];
            let map = if key == "notice" { notice } else { alert };
            let Some(msg) = map.get(ident) else {
                return Err(line_err(path, line, "E-CP5C-FLASH", format!("`{key}: :{ident}` is not declared in the named flash message map")));
            };
            let quoted = serde_json::to_string(msg).unwrap_or_else(|_| "\"\"".to_string());
            out.push_str(key);
            out.push_str(": ");
            out.push_str(&quoted);
            rest = &sym[ident_len..];
        } else {
            out.push_str(key);
            out.push(':');
            rest = tail;
        }
    }
    out.push_str(rest);
    Ok(out)
}

fn extract_etag(path: &str, line: usize, body: &str) -> Result<(String, Option<String>), CompileError> {
    let mut kept: Vec<&str> = Vec::new();
    let mut found: Option<String> = None;
    for raw in body.split('\n') {
        let t = raw.trim();
        let arg = t.strip_prefix("etag(").and_then(|r| r.strip_suffix(')')).or_else(|| t.strip_prefix("etag "));
        match arg {
            Some(rest) => {
                if found.is_some() {
                    return Err(line_err(path, line, "E-CP5C-ETAG", "route declares more than one `etag(...)` value"));
                }
                let rest = rest.trim();
                if rest.starts_with('"') && rest.ends_with('"') && !rest.contains("#{") {
                    let value = serde_json::from_str::<String>(rest).map_err(|_| line_err(path, line, "E-CP5C-ETAG", format!("invalid `etag` string literal `{rest}`")))?;
                    found = Some(value);
                } else if let Some(sym) = rest.strip_prefix(':') {
                    if !is_snake_ident(sym) {
                        return Err(line_err(path, line, "E-CP5C-ETAG", format!("invalid `etag` symbol `:{sym}`")));
                    }
                    found = Some(sym.to_string());
                } else if !rest.is_empty() {
                    kept.push(raw);
                } else {
                    return Err(line_err(path, line, "E-CP5C-ETAG", "`etag` expects a non-empty value"));
                }
            }
            None => kept.push(raw),
        }
    }
    Ok((kept.join("\n").trim().to_string(), found))
}

fn decorate_route(path: &str, route: &mut crate::ir::RouteSpec, notice: &BTreeMap<String, String>, alert: &BTreeMap<String, String>, etags: &mut BTreeMap<String, String>, has_web_push: bool) -> Result<(), CompileError> {
    let mut body = route.body_source.clone();
    if !notice.is_empty() || !alert.is_empty() { body = resolve_flash_symbols(path, route.line, &body, notice, alert)?; }
    body = body.replace("params.expect(", "expect_params(").replace("params.expect ", "expect_params ");
    let (body, etag) = extract_etag(path, route.line, &body)?;
    if let Some(tag) = etag {
        etags.insert(crate::ir_cp5c::Cp5cConfig::route_key(route.method, &route.path), tag);
    }
    if !has_web_push && body.contains("web_push(") {
        return Err(line_err(path, route.line, "E-CP5C-WEBPUSH", "`web_push(...)` requires a top-level `web_push subject: ...` declaration"));
    }
    route.body_source = body;
    Ok(())
}

/// Normalize CP5c route-body macros (`etag`, named flash messages, `params.expect`).
pub fn decorate_routes(path: &str, ir: &mut AxumIr) -> Result<(), CompileError> {
    let notice = ir.cp5c.notice_map.clone();
    let alert = ir.cp5c.alert_map.clone();
    let has_web_push = ir.t7c.web_push.is_some();
    let mut etags = std::mem::take(&mut ir.cp5c.etags);
    for route in ir.routes.iter_mut() {
        decorate_route(path, route, &notice, &alert, &mut etags, has_web_push)?;
        let key = crate::ir_cp5c::Cp5cConfig::route_key(route.method, &route.path);
        if let Some(chain) = ir.cp5c.route_filters.get_mut(&key) {
            let mut dummy = BTreeMap::new();
            let mut deco = |s: &str| -> Result<String, CompileError> {
                let mut r = crate::ir::RouteSpec { method: route.method, path: route.path.clone(), params: None, description: None, body_source: s.to_string(), declared_effects: None, inferred_effects: vec![], renders_view: None, auth_guard: Default::default(), cache: Default::default(), skip_actions: vec![], controller: None, line: route.line };
                decorate_route(path, &mut r, &notice, &alert, &mut dummy, has_web_push)?;
                Ok(r.body_source)
            };
            chain.before_source = deco(&chain.before_source)?;
            for af in &mut chain.around_filters { af.pre_source = deco(&af.pre_source)?; af.post_source = deco(&af.post_source)?; }
            chain.action_source = deco(&chain.action_source)?;
            for after in &mut chain.after_sources { *after = deco(after)?; }
        }
    }
    if let Some(nf) = ir.not_found.as_mut() { decorate_route(path, nf, &notice, &alert, &mut etags, has_web_push)?; }
    ir.cp5c.etags = etags;
    Ok(())
}
