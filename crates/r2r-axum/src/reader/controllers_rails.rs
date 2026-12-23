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
            let present = entries.iter().any(|e| e.split(':').next().map(|k| k.trim()) == Some(n.as_str()))
                || body.contains(&format!("@{n} ="));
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

pub fn pluralize(word: &str) -> String {
    let (prefix, leaf) = match word.rsplit_once('/') { Some((p, l)) => (format!("{p}/"), l), None => (String::new(), word) };
    let pl = if let Some(stem) = leaf.strip_suffix('y') {
        let prev_vowel = stem.chars().last().is_some_and(|c| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u'));
        if !stem.is_empty() && !prev_vowel { format!("{stem}ies") } else { format!("{leaf}s") }
    } else if leaf.ends_with('s') || leaf.ends_with('x') || leaf.ends_with('z') || leaf.ends_with("ch") || leaf.ends_with("sh") {
        format!("{leaf}es")
    } else {
        format!("{leaf}s")
    };
    format!("{prefix}{pl}")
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
pub fn controller_targeted_route(path: &str, source: &str, method: HttpMethod, call: &DslCall<'_>, index: &LineIndex, allow_relative: bool) -> Result<Option<PendingControllerRoute>, CompileError> {
    let Some((ctrl_raw, action)) = controller_target(path, source, call)? else { return Ok(None); };
    let rpath = call.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-ROUTE", format!("`{}` requires a route path string", method.as_upper()))
    })?;
    if !allow_relative && !rpath.starts_with('/') {
        return Err(bad_loc(path, source, &call.pos[0].location(), "E-AXUM-ROUTE", format!("route path `{rpath}` must start with `/`")));
    }
    let rpath = if rpath.starts_with('/') { rpath } else { format!("/{rpath}") };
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
        if !pr.action.is_empty() {
            let target = if ir.controllers.iter().any(|c| c.name == pr.controller) { pr.controller.clone() } else {
                let pl = pluralize(&pr.controller);
                if ir.controllers.iter().any(|c| c.name == pl) { pl } else { pr.controller.clone() }
            };
            referenced.entry(target).or_default().insert(pr.action.clone());
        }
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
            if ctrl.before_actions.iter().any(|x| x.method == ba.method) { continue; }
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

/// Parse a `cache:` route option value (`:private` only, else `E-CP5C-CACHE`).
pub fn parse_route_cache(path: &str, source: &str, node: &ruby_prism::Node<'_>) -> Result<crate::ir_cp5c::RouteCache, CompileError> {
    let raw = prism_util::as_symbol_or_string(node).ok_or_else(|| {
        bad_loc(path, source, &node.location(), "E-CP5C-CACHE", "`cache:` expects `:private`")
    })?;
    match raw.as_str() {
        "private" => Ok(crate::ir_cp5c::RouteCache::Private),
        other => Err(bad_loc(path, source, &node.location(), "E-CP5C-CACHE", format!("unsupported route cache `:{other}` (expected `:private`)"))),
    }
}

/// Parse an `also:` HTTP method list option into distinct `HttpMethod` values.
pub fn parse_also_methods(path: &str, source: &str, node: &ruby_prism::Node<'_>) -> Result<Vec<HttpMethod>, CompileError> {
    let syms = parse_sym_list(path, source, node, "also")?;
    let mut out = Vec::with_capacity(syms.len());
    for s in syms {
        let m = HttpMethod::from_dsl(&s).ok_or_else(|| {
            bad_loc(path, source, &node.location(), "E-AXUM-ROUTE", format!("unsupported HTTP method `:{s}` in `also:`"))
        })?;
        if !out.contains(&m) { out.push(m); }
    }
    Ok(out)
}

/// Push a controller-targeted route along with its `cache:`, `skip:`, and `also:` expansions.
pub fn push_controller_route_with_opts(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    ir: &mut AxumIr,
    pr: PendingControllerRoute,
) -> Result<(), CompileError> {
    let cache = match call.kw_get("cache") {
        Some(v) => Some(parse_route_cache(path, source, v)?),
        None => None,
    };
    let skips = match call.kw_get("skip") {
        Some(v) => parse_sym_list(path, source, v, "skip")?,
        None => Vec::new(),
    };
    let mut methods = vec![pr.method];
    if let Some(also_node) = call.kw_get("also") {
        for m in parse_also_methods(path, source, also_node)? {
            if !methods.contains(&m) { methods.push(m); }
        }
    }
    for m in methods {
        if let Some(c) = cache {
            ir.cp5c.pending_caches.insert(crate::ir_cp5c::Cp5cConfig::route_key(m, &pr.path), c);
        }
        if !skips.is_empty() {
            ir.cp5c.record_skip(m, &pr.path, &skips);
        }
        let mut entry = pr.clone();
        entry.method = m;
        ir.pending_routes.push(entry);
    }
    Ok(())
}

fn hash_elems<'a>(node: &ruby_prism::Node<'a>) -> Option<Vec<ruby_prism::Node<'a>>> {
    if let Some(h) = node.as_hash_node() { return Some(h.elements().iter().collect()); }
    if let Some(kh) = node.as_keyword_hash_node() { return Some(kh.elements().iter().collect()); }
    None
}

fn parse_params_map_opt(node: &ruby_prism::Node<'_>) -> Option<(Option<String>, BTreeMap<String, String>)> {
    if let Some(s) = prism_util::as_symbol_or_string(node) { return Some((Some(s), BTreeMap::new())); }
    let elems = hash_elems(node)?;
    let mut map = BTreeMap::new();
    for e in elems {
        let a = e.as_assoc_node()?;
        map.insert(prism_util::as_symbol_or_string(&a.key())?, prism_util::as_symbol_or_string(&a.value())?);
    }
    Some((None, map))
}

/// Parsed keyword options for a `resources` or `resource` declaration.
pub struct ResourceOpts {
    pub only: Option<Vec<String>>,
    pub except: Option<Vec<String>>,
    pub ctrl_ov: Option<String>,
    pub module_ov: Option<String>,
    pub param_name: Option<String>,
    pub path_seg: String,
    pub def_params: Option<String>,
    pub act_params: BTreeMap<String, String>,
    pub guard: crate::ir_auth::RouteAuthGuard,
    pub cache_all: Option<crate::ir_cp5c::RouteCache>,
    pub cache_map: BTreeMap<String, crate::ir_cp5c::RouteCache>,
    pub skip_all: Vec<String>,
    pub skip_map: BTreeMap<String, Vec<String>>,
    pub desc_all: Option<String>,
    pub desc_map: BTreeMap<String, String>,
    pub model: Option<String>,
    pub actions_map: BTreeMap<String, String>,
}

impl ResourceOpts {
    /// Resolve the target controller action name for REST action `act`.
    pub fn target_action<'a>(&'a self, act: &'a str) -> &'a str {
        self.actions_map.get(act).map(String::as_str).unwrap_or(act)
    }

    /// Resolve the optional route description for REST action `act`.
    pub fn desc_for(&self, act: &str) -> Option<String> {
        self.desc_map.get(act).cloned().or_else(|| self.desc_all.clone())
    }

    /// Record per-action `cache:` and `skip:` metadata on `ir.cp5c`.
    pub fn record_action_meta(&self, ir: &mut AxumIr, act: &str, method: HttpMethod, rpath: &str) {
        let cache = self.cache_map.get(act).copied().or_else(|| {
            if method == HttpMethod::Get { self.cache_all } else { None }
        });
        if let Some(c) = cache {
            ir.cp5c.pending_caches.insert(crate::ir_cp5c::Cp5cConfig::route_key(method, rpath), c);
        }
        let mut skips = self.skip_all.clone();
        if let Some(extra) = self.skip_map.get(act) {
            for s in extra { if !skips.contains(s) { skips.push(s.clone()); } }
        }
        if !skips.is_empty() {
            ir.cp5c.record_skip(method, rpath, &skips);
        }
    }
}

/// Parse and validate all keyword options on `resources` / `resource`.
pub fn parse_resource_opts(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    kw_name: &str,
    rname: &str,
    valid_actions: &[&str],
) -> Result<ResourceOpts, CompileError> {
    let mut o = ResourceOpts {
        only: None, except: None, ctrl_ov: None, module_ov: None, param_name: None, path_seg: rname.to_string(),
        def_params: None, act_params: BTreeMap::new(), guard: crate::ir_auth::RouteAuthGuard::default(),
        cache_all: None, cache_map: BTreeMap::new(), skip_all: Vec::new(), skip_map: BTreeMap::new(),
        desc_all: None, desc_map: BTreeMap::new(), model: None, actions_map: BTreeMap::new(),
    };
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "only" => o.only = Some(parse_sym_list(path, source, v, "only")?),
            "except" => o.except = Some(parse_sym_list(path, source, v, "except")?),
            "controller" => o.ctrl_ov = Some(prism_util::as_symbol_or_string(v).filter(|s| !s.trim().is_empty()).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`controller:` expects a non-empty name"))?),
            "module" => o.module_ov = Some(prism_util::as_symbol_or_string(v).filter(|s| !s.trim().is_empty()).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`module:` expects a non-empty name"))?),
            "param" => o.param_name = Some(prism_util::as_symbol_or_string(v).filter(|s| !s.trim().is_empty()).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`param:` expects a non-empty parameter name"))?),
            "path" => o.path_seg = prism_util::as_string(v).filter(|s| !s.trim().is_empty()).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`path:` expects a non-empty string"))?,
            "params" => {
                let (d, m) = parse_params_map_opt(v).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`params:` expects a params symbol or hash"))?;
                o.def_params = d; o.act_params = m;
            }
            "cache" => {
                if let Some(elems) = hash_elems(v) {
                    for e in elems {
                        let a = e.as_assoc_node().ok_or_else(|| bad_loc(path, source, &e.location(), "E-CP5C-CACHE", "`cache:` hash expects `action: :private` entries"))?;
                        let act = prism_util::as_symbol_or_string(&a.key()).ok_or_else(|| bad_loc(path, source, &a.key().location(), "E-CP5C-CACHE", "`cache:` hash key must be an action symbol"))?;
                        if !valid_actions.contains(&act.as_str()) { return Err(crate::reader::decl::bad_suggest(path, source, &a.key().location(), "E-CP5C-CACHE", format!("unknown action `:{act}` in `cache:`"), &act, valid_actions.iter().copied())); }
                        o.cache_map.insert(act, parse_route_cache(path, source, &a.value())?);
                    }
                } else {
                    o.cache_all = Some(parse_route_cache(path, source, v)?);
                }
            }
            "skip" => {
                if let Some(elems) = hash_elems(v) {
                    for e in elems {
                        let a = e.as_assoc_node().ok_or_else(|| bad_loc(path, source, &e.location(), "E-AXUM-CTRL", "`skip:` hash expects `action: [:filter]` entries"))?;
                        let act = prism_util::as_symbol_or_string(&a.key()).ok_or_else(|| bad_loc(path, source, &a.key().location(), "E-AXUM-CTRL", "`skip:` hash key must be an action symbol"))?;
                        if !valid_actions.contains(&act.as_str()) { return Err(crate::reader::decl::bad_suggest(path, source, &a.key().location(), "E-AXUM-CTRL", format!("unknown action `:{act}` in `skip:`"), &act, valid_actions.iter().copied())); }
                        o.skip_map.insert(act, parse_sym_list(path, source, &a.value(), "skip")?);
                    }
                } else {
                    o.skip_all = parse_sym_list(path, source, v, "skip")?;
                }
            }
            "description" => {
                if let Some(elems) = hash_elems(v) {
                    for e in elems {
                        let a = e.as_assoc_node().ok_or_else(|| bad_loc(path, source, &e.location(), "E-AXUM-CTRL", "`description:` hash expects `action: \"...\"` entries"))?;
                        let act = prism_util::as_symbol_or_string(&a.key()).ok_or_else(|| bad_loc(path, source, &a.key().location(), "E-AXUM-CTRL", "`description:` hash key must be an action symbol"))?;
                        let d = prism_util::as_string(&a.value()).ok_or_else(|| bad_loc(path, source, &a.value().location(), "E-AXUM-CTRL", "`description:` value expects a string"))?;
                        o.desc_map.insert(act, d);
                    }
                } else {
                    let d = prism_util::as_string(v).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`description:` expects a string or hash"))?;
                    o.desc_all = Some(d);
                }
            }
            "model" => {
                let m = prism_util::as_symbol_or_string(v).filter(|s| s.chars().next().is_some_and(|c| c.is_ascii_uppercase())).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`model:` expects a CamelCase model symbol"))?;
                o.model = Some(m);
            }
            "actions" => {
                let elems = hash_elems(v).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`actions:` expects a hash mapping REST actions to controller actions"))?;
                for e in elems {
                    let a = e.as_assoc_node().ok_or_else(|| bad_loc(path, source, &e.location(), "E-AXUM-CTRL", "`actions:` expects `rest_action: :controller_action` entries"))?;
                    let rest_act = prism_util::as_symbol_or_string(&a.key()).ok_or_else(|| bad_loc(path, source, &a.key().location(), "E-AXUM-CTRL", "`actions:` key must be a REST action symbol"))?;
                    if !valid_actions.contains(&rest_act.as_str()) { return Err(crate::reader::decl::bad_suggest(path, source, &a.key().location(), "E-AXUM-CTRL", format!("unknown REST action `:{rest_act}` in `actions:`"), &rest_act, valid_actions.iter().copied())); }
                    let target = prism_util::as_symbol_or_string(&a.value()).filter(|s| !s.trim().is_empty()).ok_or_else(|| bad_loc(path, source, &a.value().location(), "E-AXUM-CTRL", "`actions:` value must be a non-empty action symbol"))?;
                    o.actions_map.insert(rest_act, target);
                }
            }
            other if crate::reader::auth::apply_route_guard_kw(path, source, other, v, &mut o.guard)? => {}
            other => return Err(crate::reader::decl::bad_suggest(path, source, kloc, "E-AXUM-CTRL", format!("unknown `{kw_name}` option `{other}:`"), other, ["only", "except", "controller", "path", "params", "cache", "skip", "description", "model", "actions", "require_auth", "require_scope", "require_role", "pack"])),
        }
    }
    if o.only.is_some() && o.except.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL", format!("`{kw_name} :{rname}` cannot specify both `only:` and `except:`")));
    }
    for list in [&o.only, &o.except].into_iter().flatten() {
        for act in list {
            if !valid_actions.contains(&act.as_str()) {
                return Err(crate::reader::decl::bad_suggest(path, source, &call.loc, "E-AXUM-CTRL", format!("unknown action `:{act}` in `{kw_name} :{rname}`"), act, valid_actions.iter().copied()));
            }
        }
    }
    Ok(o)
}

/// Parse one `member` or `collection` route entry supporting `params:`, `description:`, `skip:`, `cache:`, `also:`.
#[allow(clippy::too_many_arguments)]
pub fn parse_member_collection_route(
    path: &str,
    source: &str,
    mc: &DslCall<'_>,
    index: &LineIndex,
    ir: &mut AxumIr,
    is_member: bool,
    plural: bool,
    base: &str,
    item_base: &str,
    controller: &str,
    singular: &str,
    rname: &str,
    res_guard: &crate::ir_auth::RouteAuthGuard,
    scope: &super::ScopeCtx,
) -> Result<(), CompileError> {
    let Some(method) = HttpMethod::from_dsl(&mc.name) else {
        let block_kind = if is_member { "member" } else { "collection" };
        return Err(bad_loc(path, source, &mc.loc, "E-AXUM-CTRL", format!("expected HTTP verb inside `{block_kind}`")));
    };
    let act = mc.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &mc.loc, "E-AXUM-CTRL", format!("`{}` requires an action symbol", mc.name))
    })?;
    let rpath = if is_member { format!("{item_base}/{act}") } else { format!("{base}/{act}") };
    let mut mguard = res_guard.clone();
    mguard.merge_override(&crate::reader::auth::extract_route_guard_from_call(path, source, mc)?);
    let description = match mc.kw_get("description") {
        Some(v) => Some(prism_util::as_string(v).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`description:` expects a string"))?),
        None => None,
    };
    for (k, kloc, _) in &mc.kw {
        if !matches!(k.as_str(), "params" | "description" | "skip" | "cache" | "also" | "require_auth" | "require_scope" | "require_role" | "pack") {
            return Err(crate::reader::decl::bad_suggest(path, source, kloc, "E-AXUM-CTRL", format!("unknown member/collection route option `{k}:`"), k, ["params", "description", "skip", "cache", "also"]));
        }
    }
    let pr = PendingControllerRoute {
        method, path: rpath.clone(), controller: controller.to_string(), action: act.clone(),
        inline_body: None, params: mc.kw_get("params").and_then(prism_util::as_symbol_or_string),
        description, auth_guard: mguard, line: prism_util::node_span(index, source, &mc.loc).line, diag_path: path.to_string(),
    };
    push_controller_route_with_opts(path, source, mc, ir, pr)?;
    let mut hparams = scope.parent_params.clone();
    if is_member && plural { hparams.push("id".to_string()); }
    ir.path_helpers.push(crate::ir::PathHelperSpec {
        fn_name: format!("{act}_{}_path", join_sep(&scope.as_prefix, if is_member { singular } else { rname }, '_')),
        pattern: rpath, params: hparams,
    });
    Ok(())
}
