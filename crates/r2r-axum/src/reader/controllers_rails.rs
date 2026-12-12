use crate::ir::{AxumIr, HttpMethod, PendingControllerRoute, SkipBeforeActionSpec};
use crate::reader::decl::bad_loc;
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use std::collections::{BTreeMap, BTreeSet};

/// True when `s` is a non-empty lowercase snake_case identifier.
pub fn is_snake_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Bind the final expression of an inlined filter body to `var`, keeping guards intact.
pub fn bind_provided(inlined: &str, var: &str) -> String {
    let trimmed = inlined.trim_end();
    if trimmed.trim().is_empty() { return String::new(); }
    match trimmed.rfind('\n') {
        Some(idx) => {
            let head = &trimmed[..idx];
            let last = trimmed[idx + 1..].trim();
            format!("{head}\n{var} = {last}")
        }
        None => format!("{var} = {}", trimmed.trim()),
    }
}

/// Merge `name: name` defaults into every `locals: { ... }` hash that lacks them.
pub fn merge_locals(body: &str, names: &[String]) -> String {
    if names.is_empty() { return body.to_string(); }
    let mut out = String::with_capacity(body.len() + names.len() * 16);
    let mut rest = body;
    const MARK: &str = "locals:";
    while let Some(idx) = rest.find(MARK) {
        let after = &rest[idx + MARK.len()..];
        let ws = after.len() - after.trim_start().len();
        if !after.trim_start().starts_with('{') {
            out.push_str(&rest[..idx + MARK.len()]);
            rest = after;
            continue;
        }
        let brace_abs = idx + MARK.len() + ws;
        let Some(close_rel) = find_close(&rest[brace_abs..]) else {
            out.push_str(&rest[..idx + MARK.len()]);
            rest = after;
            continue;
        };
        let close_abs = brace_abs + close_rel;
        out.push_str(&rest[..brace_abs + 1]);
        let content = &rest[brace_abs + 1..close_abs];
        let mut entries: Vec<String> = content.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        for n in names {
            let present = entries.iter().any(|e| e.split(':').next().map(|k| k.trim()) == Some(n.as_str()));
            if !present { entries.push(format!("{n}: {n}")); }
        }
        if !entries.is_empty() {
            out.push(' ');
            out.push_str(&entries.join(", "));
            out.push(' ');
        }
        out.push('}');
        rest = &rest[close_abs + 1..];
    }
    out.push_str(rest);
    out
}

fn find_close(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let mut esc = false;
    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = quote {
            if esc { esc = false; }
            else if c == b'\\' { esc = true; }
            else if c == q { quote = None; }
        } else if c == b'"' || c == b'\'' {
            quote = Some(c);
        } else if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth -= 1;
            if depth == 0 { return Some(i); }
        }
        i += 1;
    }
    None
}

pub fn singularize(word: &str) -> String {
    if let Some(stem) = word.strip_suffix("ies") {
        if !stem.is_empty() { return format!("{stem}y"); }
    }
    for suf in ["ses", "xes", "zes", "ches", "shes"] {
        if let Some(stem) = word.strip_suffix(suf) {
            if !stem.is_empty() { return format!("{stem}{}", &suf[..suf.len() - 2]); }
        }
    }
    if let Some(stem) = word.strip_suffix('s') {
        if !stem.is_empty() && !stem.ends_with('s') { return stem.to_string(); }
    }
    word.to_string()
}

pub fn join_url(prefix: &str, seg: &str) -> String {
    let (p, s) = (prefix.trim_end_matches('/'), seg.trim_matches('/'));
    match (p.is_empty(), s.is_empty()) {
        (true, true) => "/".to_string(),
        (true, false) => format!("/{s}"),
        (false, true) => p.to_string(),
        (false, false) => format!("{p}/{s}"),
    }
}

pub fn join_sep(prefix: &str, seg: &str, sep: char) -> String {
    let (p, s) = (prefix.trim_matches(sep), seg.trim_matches(sep));
    match (p.is_empty(), s.is_empty()) {
        (true, _) => s.to_string(),
        (_, true) => p.to_string(),
        _ => format!("{p}{sep}{s}"),
    }
}

pub fn parse_sym_list(path: &str, source: &str, node: &ruby_prism::Node<'_>, opt: &str) -> Result<Vec<String>, CompileError> {
    if let Some(s) = prism_util::as_symbol_or_string(node) { return Ok(vec![s]); }
    if let Some(arr) = node.as_array_node() {
        let mut out = Vec::new();
        for elem in arr.elements().iter() {
            out.push(prism_util::as_symbol_or_string(&elem).ok_or_else(|| {
                bad_loc(path, source, &elem.location(), "E-AXUM-CTRL", format!("`{opt}:` elements must be symbols or strings"))
            })?);
        }
        return Ok(out);
    }
    Err(bad_loc(path, source, &node.location(), "E-AXUM-CTRL", format!("`{opt}:` expects a symbol or array of symbols")))
}

pub fn strip_do_end(raw: &str) -> String {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix("do").and_then(|s| s.strip_suffix("end")) { inner.trim().to_string() }
    else if let Some(inner) = t.strip_prefix('{').and_then(|s| s.strip_suffix('}')) { inner.trim().to_string() }
    else { t.to_string() }
}

pub struct BareCallFinder { pub calls: BTreeSet<String> }
impl<'pr> ruby_prism::Visit<'pr> for BareCallFinder {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if node.receiver().is_none() && node.arguments().is_none() && node.block().is_none() {
            if let Ok(s) = std::str::from_utf8(node.name().as_slice()) { self.calls.insert(s.to_string()); }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

pub fn detect_cycle(node: &str, graph: &BTreeMap<String, Vec<String>>, visiting: &mut BTreeSet<String>, visited: &mut BTreeSet<String>) -> Option<String> {
    if !visiting.insert(node.to_string()) { return Some(node.to_string()); }
    if let Some(deps) = graph.get(node) {
        for d in deps {
            if visiting.contains(d) { return Some(d.clone()); }
            if !visited.contains(d) {
                if let Some(cyc) = detect_cycle(d, graph, visiting, visited) { return Some(cyc); }
            }
        }
    }
    visiting.remove(node);
    visited.insert(node.to_string());
    None
}

pub fn inline_helper_calls(body: &str, defs: &BTreeMap<String, &str>, depth: usize) -> String {
    if depth > 16 || defs.is_empty() { return body.to_string(); }
    body.lines().map(|line| defs.get(line.trim()).map(|h| inline_helper_calls(h, defs, depth + 1)).unwrap_or_else(|| line.to_string())).collect::<Vec<_>>().join("\n")
}

/// True when an action body renders an HTML view/fragment or passes template `locals:`.
pub fn action_renders_html(body: &str) -> bool {
    extract_render_view(body).is_some() || body.contains("render html:") || body.contains("locals:")
}

pub fn extract_render_view(body: &str) -> Option<String> {
    if let Some(idx) = body.find("render :") {
        let name: String = body[idx + 8..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if !name.is_empty() { return Some(name); }
    }
    if let Some(idx) = body.find("render \"") {
        let rest = &body[idx + 8..];
        let name = &rest[..rest.find('"')?];
        if !name.is_empty() { return Some(name.to_string()); }
    }
    None
}
/// True when `path` is a Rails controller file under `app/controllers/`.
pub fn is_rails_controller_path(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    norm.contains("app/controllers/") && norm.ends_with("_controller.rbst")
}

/// Parse `skip_before_action :name, only: [...]` into one spec per filter name.
pub fn parse_skip_before_action(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<Vec<SkipBeforeActionSpec>, CompileError> {
    if call.pos.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL", "`skip_before_action` requires a method symbol"));
    }
    let (mut only, mut except) = (Vec::new(), Vec::new());
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "only" => only = parse_sym_list(path, source, v, "only")?,
            "except" => except = parse_sym_list(path, source, v, "except")?,
            other => return Err(crate::reader::decl::bad_suggest(path, source, kloc, "E-AXUM-CTRL", format!("unknown `skip_before_action` option `{other}:`"), other, ["only", "except"])),
        }
    }
    if !only.is_empty() && !except.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL", "`skip_before_action` cannot specify both `only:` and `except:`"));
    }
    let line = prism_util::node_span(index, source, &call.loc).line;
    call.pos.iter().map(|p| {
        let method = prism_util::as_symbol_or_string(p).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
            bad_loc(path, source, &p.location(), "E-AXUM-CTRL", "`skip_before_action` expects method symbols")
        })?;
        Ok(SkipBeforeActionSpec { method, only: only.clone(), except: except.clone(), line })
    }).collect()
}

/// Whether a `skip_before_action` spec suppresses `method` for `action`.
pub fn skip_applies(skips: &[SkipBeforeActionSpec], method: &str, action: &str) -> bool {
    skips.iter().any(|s| s.method == method
        && (s.only.is_empty() || s.only.iter().any(|a| a == action))
        && (s.except.is_empty() || !s.except.iter().any(|a| a == action)))
}

/// Build a deferred controller route when a route call targets `to:` or `controller:`+`action:`.
pub fn controller_targeted_route(path: &str, source: &str, method: HttpMethod, call: &DslCall<'_>, index: &LineIndex) -> Result<Option<PendingControllerRoute>, CompileError> {
    let Some((ctrl_raw, action)) = controller_target(path, source, call)? else { return Ok(None); };
    let rpath = call.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-ROUTE", format!("`{}` requires a route path string", method.as_upper()))
    })?;
    if !rpath.starts_with('/') {
        return Err(bad_loc(path, source, &call.pos[0].location(), "E-AXUM-ROUTE", format!("route path `{rpath}` must start with `/`")));
    }
    let controller = super::normalize_controller_name(&ctrl_raw);
    if controller.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL-ROUTE", format!("invalid controller name `{ctrl_raw}`")));
    }
    let auth_guard = crate::reader::auth::extract_route_guard_from_call(path, source, call)?;
    Ok(Some(PendingControllerRoute {
        method, path: rpath, controller, action, inline_body: None,
        params: call.kw_get("params").and_then(prism_util::as_symbol_or_string),
        description: call.kw_get("description").and_then(prism_util::as_string),
        auth_guard, line: prism_util::node_span(index, source, &call.loc).line, diag_path: path.to_string(),
    }))
}

fn controller_target(path: &str, source: &str, call: &DslCall<'_>) -> Result<Option<(String, String)>, CompileError> {
    if let Some(to) = call.kw_get("to") {
        let to = prism_util::as_string(to).ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-CTRL-ROUTE", "`to:` expects a \"controller#action\" string"))?;
        let (c, a) = to.split_once('#').ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-CTRL-ROUTE", "`to:` expects a \"controller#action\" string"))?;
        if c.trim().is_empty() || a.trim().is_empty() {
            return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL-ROUTE", "`to:` expects a \"controller#action\" string"));
        }
        return Ok(Some((c.trim().to_string(), a.trim().to_string())));
    }
    match (call.kw_get("controller").and_then(prism_util::as_symbol_or_string), call.kw_get("action").and_then(prism_util::as_symbol_or_string)) {
        (Some(c), Some(a)) => Ok(Some((c, a))),
        (Some(_), None) => Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL-ROUTE", "`controller:` routes require `action:`")),
        (None, Some(_)) => Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL-ROUTE", "`action:` routes require `controller:`")),
        (None, None) => Ok(None),
    }
}

/// Copy `ApplicationController` layout locals, filters and helper defs into children.
pub fn inherit_application_controller(ir: &mut AxumIr) {
    let Some(app) = ir.controllers.iter().find(|c| c.name == "application").cloned() else { return; };
    let mut referenced: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pr in &ir.pending_routes {
        if !pr.action.is_empty() { referenced.entry(pr.controller.clone()).or_default().insert(pr.action.clone()); }
    }
    for ctrl in ir.controllers.iter_mut().filter(|c| c.name != "application") {
        let mut known: BTreeSet<String> = ctrl.defs.iter().map(|d| d.name.clone()).collect();
        if let Some(acts) = referenced.get(&ctrl.name) { known.extend(acts.iter().cloned()); }
        let mut locals: Vec<_> = app.layout_locals.iter().filter(|l| !ctrl.layout_locals.iter().any(|x| x.name == l.name)).cloned().collect();
        locals.extend(ctrl.layout_locals.iter().cloned());
        ctrl.layout_locals = locals;
        for d in &app.defs {
            if !ctrl.defs.iter().any(|x| x.name == d.name) { ctrl.defs.push(d.clone()); }
        }
        let mut filters = Vec::new();
        for ba in &app.before_actions {
            let mut ba = ba.clone();
            if let Some(o) = ba.only.as_mut() {
                o.retain(|a| known.contains(a));
                if o.is_empty() { continue; }
            }
            if let Some(e) = ba.except.as_mut() { e.retain(|a| known.contains(a)); }
            filters.push(ba);
        }
        filters.extend(ctrl.before_actions.iter().cloned());
        ctrl.before_actions = filters;
    }
}
