//! Sokuryu Routing DSL reader: `constraints`, `concern`/`concerns`, `shallow`, `redirect`, `root`, and `api_only` validation.

use crate::ir::{AxumIr, HttpMethod, PathHelperSpec, PendingControllerRoute, RouteSpec};
use crate::ir_routing::{RedirectRouteSpec, RouteConstraintSpec, RoutingConcernSpec};
use crate::reader::controllers::{
    join_sep, join_url, normalize_controller_name, parse_namespace_call, parse_resources_call,
    parse_route_decl, parse_scope_call, parse_sym_list, ScopeCtx,
};
use crate::reader::decl::{bad_loc, bad_suggest};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use std::collections::BTreeSet;

const ROUTING_CONCERN_VERBS: &[&str] = &[
    "resources", "resource", "get", "post", "put", "patch", "delete", "head", "options",
    "scope", "namespace", "member", "collection", "constraints", "concerns", "shallow", "root",
];

/// Context passed into routing concern expansion when invoked inside a `resources`/`resource` block.
pub struct ResourceBlockCtx {
    pub plural: bool,
    pub base: String,
    pub item_base: String,
    pub controller: String,
    pub singular: String,
    pub rname: String,
    pub guard: crate::ir_auth::RouteAuthGuard,
    pub member_scope: ScopeCtx,
    pub col_scope: ScopeCtx,
}

/// Parsed routing-only options stripped before `controllers_rails::parse_resource_opts`.
#[derive(Default)]
pub struct ResourceRoutingExtras {
    pub shallow: Option<bool>,
    pub concerns: Vec<String>,
    pub constraints: RouteConstraintSpec,
}

fn line_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, Span { line, col: 1, end_line: line, end_col: 1 }, code, msg))
}

/// Reject HTML views/layouts/partials and `flash` when `set :api_only, true` is enabled.
pub fn validate_api_only(path: &str, ir: &AxumIr) -> Result<(), CompileError> {
    if !ir.cp5c.routing.api_only { return Ok(()); }
    if let Some(l) = ir.html.layouts.first() { return Err(line_err(path, l.line, "E-API-ONLY-VIEWS", "`set :api_only, true` forbids `layout` declarations")); }
    if let Some(p) = ir.html.partials.first() { return Err(line_err(path, p.line, "E-API-ONLY-VIEWS", "`set :api_only, true` forbids `partial` declarations")); }
    if let Some(v) = ir.html.views.first() { return Err(line_err(path, v.line, "E-API-ONLY-VIEWS", "`set :api_only, true` forbids `view` declarations")); }
    if ir.html.options.views_dir.is_some() || ir.html.options.default_layout.is_some() {
        return Err(line_err(path, 1, "E-API-ONLY-VIEWS", "`set :api_only, true` forbids `set :views` and `set :layout`"));
    }
    if let Some(ref fl) = ir.flash {
        return Err(line_err(path, fl.line, "E-API-ONLY-FLASH", "`set :api_only, true` forbids `flash` declarations"));
    }
    if let Some(r) = ir.routes.iter().find(|r| r.body_source.contains("flash[") || r.body_source.contains("take_flash") || r.body_source.contains("flash_now(")) {
        return Err(line_err(path, r.line, "E-API-ONLY-FLASH", "`set :api_only, true` forbids `flash` usage in routes"));
    }
    Ok(())
}

fn is_valid_segment_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_regex_pattern(path: &str, source: &str, loc: &ruby_prism::Location<'_>, pat: &str) -> Result<(), CompileError> {
    if pat.is_empty() {
        return Err(bad_loc(path, source, loc, "E-AXUM-ROUTE-CONSTRAINT", "route constraint regex cannot be empty"));
    }
    let bytes = pat.as_bytes();
    let (mut i, mut paren_depth, mut class_depth) = (0usize, 0i32, 0i32);
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 >= bytes.len() { return Err(bad_loc(path, source, loc, "E-AXUM-ROUTE-CONSTRAINT", "trailing escape in route constraint regex")); }
            let next = bytes[i + 1];
            if class_depth == 0 && (b'1'..=b'9').contains(&next) {
                return Err(bad_loc(path, source, loc, "E-AXUM-ROUTE-CONSTRAINT", format!("unsupported regex backreference `\\{}` in route constraint", next as char)));
            }
            i += 2;
            continue;
        }
        if class_depth > 0 {
            if b == b'[' && i + 1 < bytes.len() && bytes[i + 1] == b':' { class_depth += 1; i += 2; continue; }
            if b == b':' && class_depth > 1 && i + 1 < bytes.len() && bytes[i + 1] == b']' { class_depth -= 1; i += 2; continue; }
            if b == b']' { class_depth -= 1; }
            i += 1;
            continue;
        }
        match b {
            b'(' => paren_depth += 1,
            b')' => { paren_depth -= 1; if paren_depth < 0 { return Err(bad_loc(path, source, loc, "E-AXUM-ROUTE-CONSTRAINT", "unbalanced `)` in route constraint regex")); } }
            b'[' => {
                class_depth = 1;
                if i + 1 < bytes.len() && bytes[i + 1] == b'^' { i += 1; }
                if i + 1 < bytes.len() && bytes[i + 1] == b']' { i += 1; }
            }
            b'{' => {
                let mut j = i + 1;
                let mut closed = false;
                while j < bytes.len() {
                    if bytes[j] == b'}' { closed = true; break; }
                    if !bytes[j].is_ascii_digit() && bytes[j] != b',' { break; }
                    j += 1;
                }
                if !closed || j == i + 1 { return Err(bad_loc(path, source, loc, "E-AXUM-ROUTE-CONSTRAINT", "unbalanced or invalid `{...}` quantifier in route constraint regex")); }
                i = j;
            }
            _ => {}
        }
        i += 1;
    }
    if paren_depth != 0 || class_depth != 0 {
        return Err(bad_loc(path, source, loc, "E-AXUM-ROUTE-CONSTRAINT", "unbalanced brackets or parentheses in route constraint regex"));
    }
    Ok(())
}

fn extract_regex_pattern(path: &str, source: &str, node: &ruby_prism::Node<'_>) -> Result<String, CompileError> {
    if let Some(re) = node.as_regular_expression_node() {
        let raw = std::str::from_utf8(re.unescaped()).map_err(|_| bad_loc(path, source, &node.location(), "E-AXUM-ROUTE-CONSTRAINT", "route constraint regex must be valid UTF-8"))?;
        validate_regex_pattern(path, source, &node.location(), raw)?;
        return Ok(if re.is_ignore_case() { format!("(?i){raw}") } else { raw.to_string() });
    }
    if let Some(s) = prism_util::as_string(node) {
        validate_regex_pattern(path, source, &node.location(), &s)?;
        return Ok(s);
    }
    Err(bad_loc(path, source, &node.location(), "E-AXUM-ROUTE-CONSTRAINT", "segment constraint expects a regex `/.../` or pattern string"))
}

fn extract_req_matcher(path: &str, source: &str, node: &ruby_prism::Node<'_>, label: &str, allow_empty: bool) -> Result<String, CompileError> {
    if let Some(re) = node.as_regular_expression_node() {
        let raw = std::str::from_utf8(re.unescaped()).map_err(|_| bad_loc(path, source, &node.location(), "E-AXUM-ROUTE-CONSTRAINT", format!("`{label}` constraint regex must be valid UTF-8")))?;
        validate_regex_pattern(path, source, &node.location(), raw)?;
        let pat = if re.is_ignore_case() { format!("(?i){raw}") } else { raw.to_string() };
        return Ok(format!("/{pat}/"));
    }
    if let Some(s) = prism_util::as_string(node) {
        if !allow_empty && s.trim().is_empty() { return Err(bad_loc(path, source, &node.location(), "E-AXUM-ROUTE-CONSTRAINT", format!("`{label}` constraint cannot be empty"))); }
        if RouteConstraintSpec::is_regex_spec(&s) { validate_regex_pattern(path, source, &node.location(), &s[1..s.len() - 1])?; }
        return Ok(s);
    }
    Err(bad_loc(path, source, &node.location(), "E-AXUM-ROUTE-CONSTRAINT", format!("`{label}` constraint expects a string or regex `/.../`")))
}

fn hash_node_elems<'a>(node: &ruby_prism::Node<'a>) -> Option<Vec<ruby_prism::Node<'a>>> {
    if let Some(h) = node.as_hash_node() { Some(h.elements().iter().collect()) }
    else if let Some(kh) = node.as_keyword_hash_node() { Some(kh.elements().iter().collect()) }
    else { None }
}

fn apply_constraint_entry(path: &str, source: &str, key: &str, kloc: &ruby_prism::Location<'_>, val: &ruby_prism::Node<'_>, spec: &mut RouteConstraintSpec) -> Result<(), CompileError> {
    match key {
        "host" => spec.host = Some(extract_req_matcher(path, source, val, "host", false)?),
        "subdomain" => spec.subdomain = Some(extract_req_matcher(path, source, val, "subdomain", true)?),
        "header" | "headers" => {
            let elems = hash_node_elems(val).ok_or_else(|| bad_loc(path, source, &val.location(), "E-AXUM-ROUTE-CONSTRAINT", "`header:` constraint expects a hash of header matchers"))?;
            if elems.is_empty() { return Err(bad_loc(path, source, &val.location(), "E-AXUM-ROUTE-CONSTRAINT", "`header:` constraint hash cannot be empty")); }
            for e in elems {
                let a = e.as_assoc_node().ok_or_else(|| bad_loc(path, source, &e.location(), "E-AXUM-ROUTE-CONSTRAINT", "`header:` constraint expects `name => value` entries"))?;
                let hname = prism_util::as_symbol_or_string(&a.key()).filter(|s| !s.trim().is_empty()).ok_or_else(|| bad_loc(path, source, &a.key().location(), "E-AXUM-ROUTE-CONSTRAINT", "header constraint name must be a non-empty string or symbol"))?;
                let hval = extract_req_matcher(path, source, &a.value(), &hname, false)?;
                spec.headers.insert(hname.to_ascii_lowercase(), hval);
            }
        }
        seg if is_valid_segment_name(seg) => { spec.segments.insert(seg.to_string(), extract_regex_pattern(path, source, val)?); }
        other => return Err(bad_loc(path, source, kloc, "E-AXUM-ROUTE-CONSTRAINT", format!("invalid route constraint key `{other}`"))),
    }
    Ok(())
}

/// Parse an inline `constraints: { ... }` hash option.
pub fn parse_inline_constraints(path: &str, source: &str, node: &ruby_prism::Node<'_>) -> Result<RouteConstraintSpec, CompileError> {
    let elems = hash_node_elems(node).ok_or_else(|| bad_loc(path, source, &node.location(), "E-AXUM-ROUTE-CONSTRAINT", "`constraints:` expects a hash of route constraints"))?;
    let mut spec = RouteConstraintSpec::default();
    for e in elems {
        let a = e.as_assoc_node().ok_or_else(|| bad_loc(path, source, &e.location(), "E-AXUM-ROUTE-CONSTRAINT", "`constraints:` expects `key: pattern` entries"))?;
        let k = prism_util::as_symbol_or_string(&a.key()).ok_or_else(|| bad_loc(path, source, &a.key().location(), "E-AXUM-ROUTE-CONSTRAINT", "constraint key must be a symbol or string"))?;
        apply_constraint_entry(path, source, &k, &a.key().location(), &a.value(), &mut spec)?;
    }
    if spec.is_empty() { return Err(bad_loc(path, source, &node.location(), "E-AXUM-ROUTE-CONSTRAINT", "`constraints:` cannot be empty")); }
    Ok(spec)
}

/// Parse `constraints(...) do ... end` route scope.
pub fn parse_constraints_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr, scope: &ScopeCtx) -> Result<(), CompileError> {
    let Some(ref block) = call.block else { return Err(bad_loc(path, source, &call.loc, "E-AXUM-ROUTE-CONSTRAINT", "`constraints` requires a `do ... end` block")); };
    let mut spec = RouteConstraintSpec::default();
    for p in &call.pos {
        if p.as_hash_node().is_some() || p.as_keyword_hash_node().is_some() { spec.merge(&parse_inline_constraints(path, source, p)?); }
        else { return Err(bad_loc(path, source, &p.location(), "E-AXUM-ROUTE-CONSTRAINT", "`constraints` expects keyword or hash constraints")); }
    }
    for (k, kloc, v) in &call.kw { apply_constraint_entry(path, source, k, kloc, v, &mut spec)?; }
    if spec.is_empty() { return Err(bad_loc(path, source, &call.loc, "E-AXUM-ROUTE-CONSTRAINT", "`constraints` requires at least one constraint")); }
    let mut next = scope.clone();
    next.constraints.merge(&spec);
    super::controllers::parse_scoped_block(path, source, block, index, ir, &next)
}

/// Parse `shallow do ... end` route scope.
pub fn parse_shallow_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr, scope: &ScopeCtx) -> Result<(), CompileError> {
    if !call.pos.is_empty() || !call.kw.is_empty() { return Err(bad_loc(path, source, &call.loc, "E-AXUM-ROUTE", "`shallow` takes no arguments, only a `do ... end` block")); }
    let Some(ref block) = call.block else { return Err(bad_loc(path, source, &call.loc, "E-AXUM-ROUTE", "`shallow` requires a `do ... end` block")); };
    let mut next = scope.clone();
    next.shallow = true;
    if !next.in_resource { next.shallow_base = next.path_prefix.clone(); next.shallow_as = next.as_prefix.clone(); }
    super::controllers::parse_scoped_block(path, source, block, index, ir, &next)
}

/// Returns `true` when `concern` has a routing-only block (so model concerns pass through untouched).
pub fn is_routing_concern_call(path: &str, call: &DslCall<'_>) -> bool {
    let Some(ref block) = call.block else { return false; };
    let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) else {
        return path.replace('\\', "/").ends_with("config/routes.rbst");
    };
    let mut any = false;
    for stmt in stmts.body().iter() {
        let Some(c) = stmt.as_call_node() else { return false; };
        if c.receiver().is_some() { return false; }
        let Ok(name) = std::str::from_utf8(c.name().as_slice()) else { return false; };
        if !ROUTING_CONCERN_VERBS.contains(&name) { return false; }
        if name == "scope" && c.block().is_none() { return false; }
        any = true;
    }
    any
}

/// Parse `concern :commentable do ... end` routing concern.
pub fn parse_routing_concern_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr) -> Result<(), CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-ROUTE-CONCERN", "`concern` requires a concern name symbol"))?;
    let Some(ref block) = call.block else { return Err(bad_loc(path, source, &call.loc, "E-AXUM-ROUTE-CONCERN", format!("routing `concern :{name}` requires a `do ... end` block"))); };
    if ir.cp5c.routing.concerns.contains_key(&name) { return Err(bad_loc(path, source, &call.loc, "E-AXUM-ROUTE-CONCERN", format!("duplicate routing concern `:{name}`"))); }
    let body_source = block.body().map(|body| { let (s, e) = prism_util::loc_byte_range(source, &body.location()); source.get(s..e).unwrap_or("").trim().to_string() }).unwrap_or_default();
    let line = prism_util::node_span(index, source, &call.loc).line;
    ir.cp5c.routing.concerns.insert(name.clone(), RoutingConcernSpec { name, body_source, line });
    Ok(())
}

/// Parse `concerns :commentable, :taggable` inside any routing scope or resource block.
pub fn parse_concerns_call(path: &str, source: &str, call: &DslCall<'_>, ir: &mut AxumIr, scope: &ScopeCtx, res_ctx: Option<&ResourceBlockCtx>) -> Result<(), CompileError> {
    if call.block.is_some() || !call.kw.is_empty() || call.pos.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-ROUTE-CONCERN", "`concerns` expects one or more concern symbols"));
    }
    let mut names = Vec::new();
    for p in &call.pos { names.extend(parse_sym_list(path, source, p, "concerns")?); }
    expand_concern_names(path, source, &call.loc, &names, ir, scope, res_ctx)
}

/// Expand named routing concerns inside `scope` (and optional `res_ctx`).
pub fn expand_concern_names(path: &str, source: &str, loc: &ruby_prism::Location<'_>, names: &[String], ir: &mut AxumIr, scope: &ScopeCtx, res_ctx: Option<&ResourceBlockCtx>) -> Result<(), CompileError> {
    for name in names {
        if scope.concern_stack.contains(name) { return Err(bad_loc(path, source, loc, "E-AXUM-ROUTE-CONCERN", format!("cyclic routing concern expansion `{name}`"))); }
        let Some(spec) = ir.cp5c.routing.concerns.get(name).cloned() else { return Err(bad_loc(path, source, loc, "E-AXUM-ROUTE-CONCERN", format!("unknown routing concern `:{name}`"))); };
        if spec.body_source.trim().is_empty() { continue; }
        let parsed = ParsedFile::parse(path, &spec.body_source)?;
        let Some(prog) = parsed.result().node().as_program_node() else { continue; };
        let mut next = scope.clone();
        next.concern_stack.push(name.clone());
        for stmt in prog.statements().body().iter() {
            let raw = stmt.as_call_node().ok_or_else(|| bad_loc(path, source, loc, "E-AXUM-ROUTE-CONCERN", format!("unexpected statement inside routing concern `:{name}`")))?;
            let child = DslCall::from_call(&raw, &parsed.index, path, &spec.body_source)?;
            dispatch_routing_call(path, &spec.body_source, &child, &parsed.index, ir, &next, res_ctx)?;
        }
    }
    Ok(())
}

/// Dispatch a routing DSL call inside a `scope`, `namespace`, `constraints`, `shallow`, `resources`, or `concern`.
pub fn dispatch_routing_call(path: &str, source: &str, child: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr, scope: &ScopeCtx, res_ctx: Option<&ResourceBlockCtx>) -> Result<(), CompileError> {
    match child.name.as_str() {
        "resources" => parse_resources_call(path, source, child, index, ir, true, scope),
        "resource" => parse_resources_call(path, source, child, index, ir, false, scope),
        "scope" => parse_scope_call(path, source, child, index, ir, scope),
        "namespace" => parse_namespace_call(path, source, child, index, ir, scope),
        "constraints" => parse_constraints_call(path, source, child, index, ir, scope),
        "shallow" => parse_shallow_call(path, source, child, index, ir, scope),
        "concern" => parse_routing_concern_call(path, source, child, index, ir),
        "concerns" => parse_concerns_call(path, source, child, ir, scope, res_ctx),
        "root" => parse_root_call(path, source, child, index, ir, scope),
        "get" | "post" | "put" | "patch" | "delete" | "head" | "options" => {
            parse_route_decl(path, source, HttpMethod::from_dsl(&child.name).expect("method"), child, index, ir, scope)
        }
        "member" | "collection" if res_ctx.is_some() => {
            let rc = res_ctx.expect("checked");
            let is_member = child.name == "member";
            let Some(ref mblk) = child.block else { return Err(bad_loc(path, source, &child.loc, "E-AXUM-CTRL", format!("`{}` requires a `do ... end` block", child.name))); };
            let hscope = if is_member { &rc.member_scope } else { &rc.col_scope };
            for mc in &prism_util::block_children(mblk, index, path, source)? {
                parse_member_collection_with_routing(path, source, mc, index, ir, is_member, rc.plural, &rc.base, &rc.item_base, &rc.controller, &rc.singular, &rc.rname, &rc.guard, hscope)?;
            }
            Ok(())
        }
        other => Err(bad_suggest(path, source, &child.loc, "E-AXUM-CTRL", format!("unknown declaration `{other}` inside route scope"), other, ["resources", "resource", "scope", "namespace", "constraints", "concerns", "shallow", "root", "get", "post", "patch", "delete"])),
    }
}

/// Parse `get "/old/:id", to: redirect("/new/%{id}", status: 302)` if `to:` is a `redirect(...)` call.
pub fn try_parse_redirect_route(path: &str, source: &str, method: HttpMethod, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr, scope: &ScopeCtx) -> Result<bool, CompileError> {
    let Some(rcall) = call.kw_get("to").and_then(|n| n.as_call_node()) else { return Ok(false); };
    if rcall.receiver().is_some() || rcall.name().as_slice() != b"redirect" { return Ok(false); }
    if call.block.is_some() { return Err(bad_loc(path, source, &call.loc, "E-AXUM-ROUTE-REDIRECT", "`redirect` route cannot have a block")); }
    let raw_path = call.pos.first().and_then(prism_util::as_string).ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-ROUTE", format!("`{}` requires a route path string", method.as_axum_fn())))?;
    if scope.path_prefix.is_empty() && !raw_path.starts_with('/') { return Err(bad_loc(path, source, &call.pos[0].location(), "E-AXUM-ROUTE", format!("route path `{raw_path}` must start with `/`"))); }
    let full_path = if scope.path_prefix.is_empty() { raw_path } else { join_url(&scope.path_prefix, &raw_path) };
    let (mut auth_guard, mut description, mut inline_constraints, mut as_name) = (crate::ir_auth::RouteAuthGuard::default(), None, RouteConstraintSpec::default(), None);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "to" => {}
            "constraints" => inline_constraints = parse_inline_constraints(path, source, v)?,
            "description" => description = prism_util::as_string(v),
            "as" => as_name = prism_util::as_symbol_or_string(v).filter(|s| !s.trim().is_empty()),
            other if crate::reader::auth::apply_route_guard_kw(path, source, other, v, &mut auth_guard)? => {}
            other => return Err(bad_suggest(path, source, kloc, "E-AXUM-ROUTE-REDIRECT", format!("unknown `redirect` route option `{other}:`"), other, ["to", "constraints", "as", "description"])),
        }
    }
    let parsed_redir = DslCall::from_call(&rcall, index, path, source)?;
    let target = parsed_redir.pos.first().and_then(prism_util::as_string).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| bad_loc(path, source, &rcall.location(), "E-AXUM-ROUTE-REDIRECT", "`redirect` requires a non-empty target path string"))?;
    if parsed_redir.pos.len() > 1 { return Err(bad_loc(path, source, &rcall.location(), "E-AXUM-ROUTE-REDIRECT", "`redirect` expects a single target string")); }
    let mut status: u16 = 301;
    for (k, kloc, v) in &parsed_redir.kw {
        match k.as_str() {
            "status" => {
                let code = prism_util::as_i64(v).and_then(|n| u16::try_from(n).ok()).or_else(|| {
                    prism_util::as_symbol_or_string(v).and_then(|s| match s.as_str() { "moved_permanently" => Some(301), "found" => Some(302), "temporary_redirect" => Some(307), "permanent_redirect" => Some(308), _ => None })
                });
                status = code.filter(|c| matches!(c, 301 | 302 | 307 | 308)).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-ROUTE-REDIRECT", "invalid `redirect` status; expected 301, 302, 307, or 308"))?;
            }
            other => return Err(bad_loc(path, source, kloc, "E-AXUM-ROUTE-REDIRECT", format!("unknown `redirect` option `{other}:`"))),
        }
    }
    let path_params: BTreeSet<String> = crate::emit::routes::extract_route_path_params(&full_path).into_iter().collect();
    validate_redirect_placeholders(path, source, &rcall.location(), &target, &path_params)?;
    let line = prism_util::node_span(index, source, &call.loc).line;
    let mut eff = scope.constraints.clone();
    eff.merge(&inline_constraints);
    record_route_constraint(ir, method, &full_path, eff);
    ir.cp5c.routing.redirects.insert(crate::ir_cp5c::Cp5cConfig::route_key(method, &full_path), RedirectRouteSpec { target, status, line });
    ir.routes.push(RouteSpec { method, path: full_path.clone(), params: None, description, body_source: String::new(), declared_effects: None, inferred_effects: Vec::new(), renders_view: None, auth_guard, cache: Default::default(), skip_actions: Vec::new(), controller: None, line });
    if let Some(aname) = as_name {
        let fn_name = format!("{}_path", join_sep(&scope.as_prefix, &aname, '_'));
        ir.path_helpers.push(PathHelperSpec { fn_name, pattern: full_path.clone(), params: crate::emit::routes::extract_route_path_params(&full_path) });
    }
    Ok(true)
}

fn validate_redirect_placeholders(path: &str, source: &str, loc: &ruby_prism::Location<'_>, target: &str, route_params: &BTreeSet<String>) -> Result<(), CompileError> {
    let mut rest = target;
    while let Some(idx) = rest.find("%{") {
        let after = &rest[idx + 2..];
        let Some(end) = after.find('}') else { return Err(bad_loc(path, source, loc, "E-AXUM-ROUTE-REDIRECT", "unterminated `%{...}` placeholder in `redirect` target")); };
        let pname = &after[..end];
        if pname.is_empty() || !route_params.contains(pname) { return Err(bad_loc(path, source, loc, "E-AXUM-ROUTE-REDIRECT", format!("`redirect` placeholder `%{{{pname}}}` does not match any route path parameter"))); }
        rest = &after[end + 1..];
    }
    Ok(())
}

/// Parse `root "home#index"` or `root to: "home#index"`.
pub fn parse_root_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr, scope: &ScopeCtx) -> Result<(), CompileError> {
    if call.block.is_some() { return Err(bad_loc(path, source, &call.loc, "E-AXUM-ROUTE", "`root` cannot take a block")); }
    let target_node = call.kw_get("to").or_else(|| call.pos.first()).ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-ROUTE", "`root` requires a `\"controller#action\"` target"))?;
    let target = prism_util::as_string(target_node).ok_or_else(|| bad_loc(path, source, &target_node.location(), "E-AXUM-CTRL-ROUTE", "`root` target expects a `\"controller#action\"` string"))?;
    let (ctrl_raw, act_raw) = target.split_once('#').ok_or_else(|| bad_loc(path, source, &target_node.location(), "E-AXUM-CTRL-ROUTE", "`root` target expects a `\"controller#action\"` string"))?;
    let (ctrl_t, act_t) = (ctrl_raw.trim(), act_raw.trim());
    if ctrl_t.is_empty() || act_t.is_empty() { return Err(bad_loc(path, source, &target_node.location(), "E-AXUM-CTRL-ROUTE", "`root` target expects a `\"controller#action\"` string")); }
    let (mut auth_guard, mut description, mut inline_constraints, mut as_name) = (crate::ir_auth::RouteAuthGuard::default(), None, RouteConstraintSpec::default(), None);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "to" => {}
            "constraints" => inline_constraints = parse_inline_constraints(path, source, v)?,
            "description" => description = prism_util::as_string(v),
            "as" => as_name = prism_util::as_symbol_or_string(v).filter(|s| !s.trim().is_empty()),
            other if crate::reader::auth::apply_route_guard_kw(path, source, other, v, &mut auth_guard)? => {}
            other => return Err(bad_suggest(path, source, kloc, "E-AXUM-ROUTE", format!("unknown `root` option `{other}:`"), other, ["to", "constraints", "as", "description"])),
        }
    }
    let rpath = if scope.path_prefix.is_empty() { "/".to_string() } else { scope.path_prefix.clone() };
    let controller = if !scope.module_prefix.is_empty() && !ctrl_t.contains('/') && !ctrl_t.contains("::") { normalize_controller_name(&join_sep(&scope.module_prefix, ctrl_t, '/')) } else { normalize_controller_name(ctrl_t) };
    if controller.is_empty() { return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL-ROUTE", format!("invalid controller name `{ctrl_t}`"))); }
    let mut eff = scope.constraints.clone();
    eff.merge(&inline_constraints);
    record_route_constraint(ir, HttpMethod::Get, &rpath, eff);
    let line = prism_util::node_span(index, source, &call.loc).line;
    ir.pending_routes.push(PendingControllerRoute { method: HttpMethod::Get, path: rpath.clone(), controller, action: act_t.to_string(), inline_body: None, params: None, description, auth_guard, line, diag_path: path.to_string() });
    let helper_base = as_name.unwrap_or_else(|| "root".to_string());
    ir.path_helpers.push(PathHelperSpec { fn_name: format!("{}_path", join_sep(&scope.as_prefix, &helper_base, '_')), pattern: rpath, params: scope.parent_params.clone() });
    Ok(())
}

/// Record constraints for `(method, rpath)` filtering segment constraints to params actually in `rpath`.
pub fn record_route_constraint(ir: &mut AxumIr, method: HttpMethod, rpath: &str, mut spec: RouteConstraintSpec) {
    if spec.is_empty() { return; }
    let path_params: BTreeSet<String> = crate::emit::routes::extract_route_path_params(rpath).into_iter().collect();
    spec.segments.retain(|k, _| path_params.contains(k));
    ir.cp5c.routing.record_constraint(method, rpath, spec);
}

fn mask_outside_span(source: &str, start: usize, stop: usize) -> String {
    source.bytes().enumerate().map(|(i, b)| if (i >= start && i < stop) || b == b'\n' { b as char } else { ' ' }).collect()
}

fn parse_masked_stripped_call<'a>(masked: &'a str, parsed_box: &'a ruby_prism::ParseResult<'a>, index: &LineIndex, path: &str, strip_keys: &[&str]) -> Result<DslCall<'a>, CompileError> {
    let raw = parsed_box.node().as_program_node().expect("masked program").statements().body().iter().next().and_then(|s| s.as_call_node()).expect("masked call");
    let mut filtered = DslCall::from_call(&raw, index, path, masked)?;
    filtered.kw.retain(|(k, _, _)| !strip_keys.contains(&k.as_str()));
    Ok(filtered)
}

/// Parse `resources`/`resource` options including `shallow:`, `concerns:`, and `constraints:`.
pub fn parse_resource_opts_with_routing(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, kw_name: &str, rname: &str, valid_actions: &[&str]) -> Result<(crate::reader::controllers::ResourceOpts, ResourceRoutingExtras), CompileError> {
    let mut extras = ResourceRoutingExtras::default();
    let mut has_routing_kw = false;
    for (k, _, v) in &call.kw {
        match k.as_str() {
            "shallow" => { has_routing_kw = true; extras.shallow = Some(prism_util::as_bool(v).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`shallow:` expects a boolean"))?); }
            "concerns" => { has_routing_kw = true; extras.concerns = parse_sym_list(path, source, v, "concerns")?; }
            "constraints" => { has_routing_kw = true; extras.constraints = parse_inline_constraints(path, source, v)?; }
            _ => {}
        }
    }
    if !has_routing_kw {
        return Ok((crate::reader::controllers::parse_resource_opts(path, source, call, kw_name, rname, valid_actions)?, extras));
    }
    let (s, e) = prism_util::loc_byte_range(source, &call.loc);
    let masked = mask_outside_span(source, s, e);
    let parsed_box = ruby_prism::parse(masked.as_bytes());
    let filtered = parse_masked_stripped_call(&masked, &parsed_box, index, path, &["shallow", "concerns", "constraints"])?;
    Ok((crate::reader::controllers::parse_resource_opts(path, source, &filtered, kw_name, rname, valid_actions)?, extras))
}

/// Parse a `member`/`collection` route entry supporting `constraints:` alongside standard options.
#[allow(clippy::too_many_arguments)]
pub fn parse_member_collection_with_routing(path: &str, source: &str, mc: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr, is_member: bool, plural: bool, base: &str, item_base: &str, controller: &str, singular: &str, rname: &str, guard: &crate::ir_auth::RouteAuthGuard, scope: &ScopeCtx) -> Result<(), CompileError> {
    let mut inline_constraints = RouteConstraintSpec::default();
    let mut has_constraints = false;
    if let Some(cn) = mc.kw_get("constraints") { has_constraints = true; inline_constraints = parse_inline_constraints(path, source, cn)?; }
    let prev_len = ir.pending_routes.len();
    if !has_constraints {
        crate::reader::controllers::parse_member_collection_route(path, source, mc, index, ir, is_member, plural, base, item_base, controller, singular, rname, guard, scope)?;
    } else {
        let (s, e) = prism_util::loc_byte_range(source, &mc.loc);
        let masked = mask_outside_span(source, s, e);
        let parsed_box = ruby_prism::parse(masked.as_bytes());
        let filtered = parse_masked_stripped_call(&masked, &parsed_box, index, path, &["constraints"])?;
        crate::reader::controllers::parse_member_collection_route(path, source, &filtered, index, ir, is_member, plural, base, item_base, controller, singular, rname, guard, scope)?;
    }
    let mut eff = scope.constraints.clone();
    eff.merge(&inline_constraints);
    let added: Vec<_> = ir.pending_routes[prev_len..].iter().map(|pr| (pr.method, pr.path.clone())).collect();
    for (m, p) in added { record_route_constraint(ir, m, &p, eff.clone()); }
    Ok(())
}

/// Record constraints for `scope`/`route_decl` (including `also:` expansions on controller routes).
pub fn record_call_constraints(path: &str, source: &str, call: &DslCall<'_>, ir: &mut AxumIr, scope: &ScopeCtx, methods: &[HttpMethod], rpath: &str) -> Result<(), CompileError> {
    let mut eff = scope.constraints.clone();
    if let Some(cn) = call.kw_get("constraints") { eff.merge(&parse_inline_constraints(path, source, cn)?); }
    for &m in methods { record_route_constraint(ir, m, rpath, eff.clone()); }
    Ok(())
}
