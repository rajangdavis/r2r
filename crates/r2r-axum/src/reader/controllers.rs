use crate::ir::{
    AxumIr, BeforeActionSpec, ControllerDefSpec, ControllerSpec, CookieFormat, CookiesSpec, FlashSpec,
    HttpMethod, LayoutLocalSpec, PathHelperSpec, PendingControllerRoute, RouteSpec, SessionSpec,
    SettingSpec, SkipBeforeActionSpec,
};
use crate::reader::decl::{self, bad_loc, bad_suggest};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};

#[path = "controllers_inline.rs"]
pub(crate) mod controllers_inline;
#[path = "controllers_rails.rs"]
mod controllers_rails;
pub use controllers_rails::*;

const PLURAL_ACTIONS: &[&str] = &["index", "new", "create", "show", "edit", "update", "destroy"];
const SINGULAR_ACTIONS: &[&str] = &["new", "create", "show", "edit", "update", "destroy"];

#[derive(Debug, Clone, Default)]
pub struct ScopeCtx {
    pub path_prefix: String,
    pub module_prefix: String,
    pub as_prefix: String,
    pub parent_params: Vec<String>,
    pub constraints: crate::ir_routing::RouteConstraintSpec,
    pub shallow: bool,
    pub shallow_base: String,
    pub shallow_as: String,
    pub in_resource: bool,
    pub concern_stack: Vec<String>,
}

fn line_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(
        path, Span { line, col: 1, end_line: line, end_col: 1 }, code, msg,
    ))
}

fn req_bool(path: &str, src: &str, v: &ruby_prism::Node<'_>, code: &str, label: &str) -> Result<bool, CompileError> {
    prism_util::as_bool(v).ok_or_else(|| bad_loc(path, src, &v.location(), code, format!("`{label}` expects a boolean")))
}

fn req_nonempty_sym(path: &str, src: &str, v: &ruby_prism::Node<'_>, code: &str, label: &str) -> Result<String, CompileError> {
    prism_util::as_symbol_or_string(v).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| bad_loc(path, src, &v.location(), code, format!("`{label}` expects a non-empty name")))
}

/// Normalize a controller name (`"Admin::PostsController"` -> `"admin/posts"`).
pub fn normalize_controller_name(raw: &str) -> String {
    raw.split("::").flat_map(|s| s.split('/')).filter_map(|seg| {
        let trimmed = seg.trim();
        if trimmed.is_empty() { return None; }
        let stripped = trimmed.strip_suffix("Controller").or_else(|| trimmed.strip_suffix("_controller")).unwrap_or(trimmed);
        let mut snake = String::with_capacity(stripped.len() + 4);
        for (i, ch) in stripped.chars().enumerate() {
            if ch.is_ascii_uppercase() {
                if i > 0 && !snake.ends_with('_') { snake.push('_'); }
                snake.push(ch.to_ascii_lowercase());
            } else if ch.is_ascii_alphanumeric() || ch == '_' {
                snake.push(ch.to_ascii_lowercase());
            }
        }
        (!snake.is_empty()).then_some(snake)
    }).collect::<Vec<_>>().join("/")
}

fn infer_controller_name_from_path(path: &str) -> Option<String> {
    let norm = path.replace('\\', "/");
    let after = norm.split_once("app/controllers/").map(|(_, r)| r).or_else(|| norm.rsplit('/').next())?;
    let stem = after.strip_suffix(".rbst").or_else(|| after.strip_suffix(".rb")).unwrap_or(after);
    let name = normalize_controller_name(stem);
    (!name.is_empty()).then_some(name)
}

pub fn parse_setting_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<SettingSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-SETTING", "`setting` requires a setting name symbol")
    })?;
    let mut env = name.to_ascii_uppercase();
    let (mut secret, mut optional, mut default, mut ty) = (false, false, None, ScalarType::String);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "env" => env = prism_util::as_string(v).filter(|s| !s.trim().is_empty()).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-SETTING", "`env:` expects a non-empty string"))?,
            "secret" => secret = req_bool(path, source, v, "E-AXUM-SETTING", "secret:")?,
            "optional" => optional = req_bool(path, source, v, "E-AXUM-SETTING", "optional:")?,
            "default" => {
                default = prism_util::as_string(v).or_else(|| prism_util::as_i64(v).map(|n| n.to_string())).or_else(|| prism_util::as_bool(v).map(|b| b.to_string()));
                if default.is_none() { return Err(bad_loc(path, source, &v.location(), "E-AXUM-SETTING", "`default:` expects a literal value")); }
            }
            "type" => {
                let raw = req_nonempty_sym(path, source, v, "E-AXUM-SETTING", "type:")?;
                ty = ScalarType::from_dsl(&raw).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-SETTING", format!("unsupported setting type `:{raw}`")))?;
            }
            other => return Err(bad_suggest(path, source, kloc, "E-AXUM-SETTING", format!("unknown `setting` option `{other}:`"), other, ["env", "secret", "default", "optional", "type"])),
        }
    }
    Ok(SettingSpec { name, env, secret, default, optional, ty, line: prism_util::node_span(index, source, &call.loc).line })
}

pub fn parse_cookies_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<CookiesSpec, CompileError> {
    let (mut secret_setting, mut secret_env, mut format) = (None, None, CookieFormat::default());
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "secret" => secret_setting = Some(req_nonempty_sym(path, source, v, "E-AXUM-COOKIE", "cookies secret:")?),
            "secret_env" => secret_env = Some(prism_util::as_string(v).filter(|s| !s.trim().is_empty()).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-COOKIE", "`cookies secret_env:` expects a non-empty env var string"))?),
            "format" => {
                let raw = req_nonempty_sym(path, source, v, "E-AXUM-COOKIE", "cookies format:")?;
                format = match raw.as_str() {
                    "hmac" => CookieFormat::Hmac,
                    "rails" => CookieFormat::Rails,
                    "rails7" => CookieFormat::Rails7,
                    "encrypted" => CookieFormat::Encrypted,
                    _ => return Err(bad_suggest(path, source, &v.location(), "E-AXUM-COOKIE", format!("invalid `cookies format:` value `{raw}` (expected `:hmac`, `:rails`, `:rails7`, or `:encrypted`)"), &raw, ["hmac", "rails", "rails7", "encrypted"])),
                };
            }
            other => return Err(bad_suggest(path, source, kloc, "E-AXUM-COOKIE", format!("unknown `cookies` option `{other}:`"), other, ["secret", "secret_env", "format"])),
        }
    }
    Ok(CookiesSpec { secret_setting, secret_env, format, line: prism_util::node_span(index, source, &call.loc).line })
}

pub fn parse_session_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<SessionSpec, CompileError> {
    let mut spec = SessionSpec { line: prism_util::node_span(index, source, &call.loc).line, ..SessionSpec::default() };
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "cookie" => spec.cookie_name = req_nonempty_sym(path, source, v, "E-AXUM-COOKIE", "session cookie:")?,
            "encrypted" => spec.encrypted = req_bool(path, source, v, "E-AXUM-COOKIE", "session encrypted:")?,
            "http_only" => spec.http_only = req_bool(path, source, v, "E-AXUM-COOKIE", "session http_only:")?,
            "secure" => spec.secure = req_bool(path, source, v, "E-AXUM-COOKIE", "session secure:")?,
            "same_site" => {
                let raw = req_nonempty_sym(path, source, v, "E-AXUM-COOKIE", "session same_site:")?;
                spec.same_site = match raw.to_ascii_lowercase().as_str() {
                    "lax" => "Lax".to_string(), "strict" => "Strict".to_string(), "none" => "None".to_string(),
                    _ => return Err(bad_suggest(path, source, &v.location(), "E-AXUM-COOKIE", format!("invalid `same_site` value `{raw}`"), &raw, ["lax", "strict", "none"])),
                };
            }
            "max_age" => spec.max_age = Some(prism_util::as_i64(v).filter(|&n| n >= 0).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-COOKIE", "`session max_age:` expects a non-negative integer"))? as u64),
            other => return Err(bad_suggest(path, source, kloc, "E-AXUM-COOKIE", format!("unknown `session` option `{other}:`"), other, ["cookie", "encrypted", "http_only", "same_site", "secure", "max_age"])),
        }
    }
    Ok(spec)
}

pub fn parse_flash_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr) -> Result<FlashSpec, CompileError> {
    let mut cookie_name = "_sokuryu_flash".to_string();
    crate::reader::cp5c::apply_flash_maps(path, source, call, ir)?;
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "cookie" => cookie_name = req_nonempty_sym(path, source, v, "E-AXUM-COOKIE", "flash cookie:")?,
            "notice" | "alert" => {}
            other => return Err(bad_suggest(path, source, kloc, "E-AXUM-COOKIE", format!("unknown `flash` option `{other}:`"), other, ["cookie"])),
        }
    }
    Ok(FlashSpec { cookie_name, line: prism_util::node_span(index, source, &call.loc).line })
}

pub fn parse_default_locale_call(path: &str, source: &str, call: &DslCall<'_>) -> Result<String, CompileError> {
    let raw = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-HTML-LOCALE-DEFAULT", "`default_locale` requires a locale symbol or string")
    })?;
    if !r2r_html::locales::is_valid_locale_code(&raw) {
        return Err(bad_loc(path, source, &call.pos[0].location(), "E-HTML-LOCALE-DEFAULT", format!("invalid locale code `{raw}`")));
    }
    Ok(raw)
}

pub fn validate_web_config(path: &str, ir: &AxumIr) -> Result<(), CompileError> {
    if let Some(ref c) = ir.cookies {
        if let Some(ref sname) = c.secret_setting {
            let Some(setting) = ir.settings.iter().find(|s| &s.name == sname) else {
                return Err(line_err(path, c.line, "E-AXUM-COOKIE", format!("`cookies secret: :{sname}` references undeclared setting `{sname}`")));
            };
            if let Some(ref def) = setting.default {
                if def.len() < 32 {
                    return Err(line_err(path, setting.line, "E-AXUM-COOKIE", format!("cookie secret setting `{sname}` literal `default:` must be at least 32 bytes (got {})", def.len())));
                }
            }
        }
    }
    Ok(())
}

/// Parsed `controller`, `concern`, or `application_controller` block body.
pub struct ControllerBlock {
    pub before_actions: Vec<BeforeActionSpec>, pub skip_before_actions: Vec<SkipBeforeActionSpec>,
    pub auth_guards: Vec<crate::ir_auth::ControllerAuthGuard>, pub defs: Vec<ControllerDefSpec>,
    pub action_params: BTreeMap<String, String>, pub layout_locals: Vec<LayoutLocalSpec>,
    pub extras: crate::ir_cp5c::ControllerExtras,
}

pub fn parse_controller_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr) -> Result<(), CompileError> {
    let explicit = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|n| !n.trim().is_empty());
    let inferred = infer_controller_name_from_path(path);
    let raw_name = match &explicit {
        Some(n) => n.clone(),
        None => inferred.clone().ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-CTRL", "`controller` requires a controller name"))?,
    };
    let norm = normalize_controller_name(&raw_name);
    if norm.is_empty() { return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL", format!("invalid controller name `{raw_name}`"))); }
    if explicit.is_some() && path.replace('\\', "/").contains("app/controllers/") {
        if let Some(expected) = inferred.as_deref() {
            if norm != expected {
                return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL-NAMESPACE",
                    format!("controller `{raw_name}` in `{path}` must be declared as `{expected}` to match its path (expected controller `{expected}`)")));
            }
        }
    }
    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL", format!("`controller \"{raw_name}\"` requires a `do ... end` block")));
    };    let line = prism_util::node_span(index, source, &call.loc).line; let parsed = parse_controller_block(path, source, &raw_name, block, index, ir)?;
    merge_controller_block(path, ir, &norm, &raw_name, line, parsed)
}
/// Parse the body of a `controller`/`concern`/`application_controller` block.
pub fn parse_controller_block(path: &str, source: &str, raw_name: &str, block: &ruby_prism::BlockNode<'_>, index: &LineIndex, ir: &mut AxumIr) -> Result<ControllerBlock, CompileError> {
    let mut extras = crate::ir_cp5c::ControllerExtras::default();
    let (mut before_actions, mut skip_before_actions, mut auth_guards, mut defs, mut seen_defs) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), BTreeSet::new());
    let (mut action_params, mut layout_locals): (BTreeMap<String, String>, Vec<LayoutLocalSpec>) = (BTreeMap::new(), Vec::new());
    if let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) { for stmt in stmts.body().iter() {
            if let Some(def_node) = stmt.as_def_node() {
                let dname = std::str::from_utf8(def_node.name().as_slice()).unwrap_or("").to_string();
                let dline = prism_util::node_span(index, source, &def_node.location()).line;
                if !seen_defs.insert(dname.clone()) {
                    return Err(bad_loc(path, source, &def_node.location(), "E-AXUM-CTRL", format!("duplicate method `def {dname}` in controller `{raw_name}`")));
                }
                let params = controllers_inline::extract_def_params(path, source, &def_node)?;
                let body_source = def_node.body().map(|b| {
                    let (s, e) = prism_util::loc_byte_range(source, &b.location());
                    source.get(s..e).unwrap_or("").trim().to_string()
                }).unwrap_or_default();
                defs.push(ControllerDefSpec { name: dname, params, body_source, line: dline });
                continue;
            }
            let Some(raw_call) = stmt.as_call_node() else {
                return Err(bad_loc(path, source, &stmt.location(), "E-AXUM-CTRL", "unexpected statement inside `controller` block"));
            };
            let child = DslCall::from_call(&raw_call, index, path, source)?;
            match child.name.as_str() {
                "private" => {}
                "before_action" => {
                    let mname = child.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| bad_loc(path, source, &child.loc, "E-AXUM-CTRL", "`before_action` requires a method symbol"))?;
                    let (mut only, mut except, mut provides) = (None, None, None);
                    for (k, kloc, v) in &child.kw {
                        match k.as_str() {
                            "only" => only = Some(parse_sym_list(path, source, v, "only")?),
                            "except" => except = Some(parse_sym_list(path, source, v, "except")?),
                            "provides" => {
                                let provided = prism_util::as_symbol_or_string(v).filter(|s| !s.trim().is_empty()).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`provides:` expects a non-empty identifier"))?;
                                if !is_snake_ident(&provided) {
                                    return Err(bad_loc(path, source, &v.location(), "E-AXUM-CTRL", format!("`provides:` value `{provided}` must be a snake_case identifier")));
                                }
                                provides = Some(provided);
                            }
                            other => return Err(bad_suggest(path, source, kloc, "E-AXUM-CTRL", format!("unknown `before_action` option `{other}:`"), other, ["only", "except", "provides"])),
                        }
                    }
                    if only.is_some() && except.is_some() {
                        return Err(bad_loc(path, source, &child.loc, "E-AXUM-CTRL", "`before_action` cannot specify both `only:` and `except:`"));
                    }
                    before_actions.push(BeforeActionSpec { method: mname, only, except, provides, line: prism_util::node_span(index, source, &child.loc).line });
                }
                "skip_before_action" => skip_before_actions.extend(controllers_rails::parse_skip_before_action(path, source, &child, index)?),
                "after_action" => extras.after_actions.push(super::controllers_filters::parse_filter_action(path, source, &child, index, "after_action")?),
                "around_action" => extras.around_actions.push(super::controllers_filters::parse_filter_action(path, source, &child, index, "around_action")?),
                "skip_after_action" => extras.skip_after_actions.extend(super::controllers_filters::parse_skip_filter_action(path, source, &child, index, "skip_after_action")?),
                "skip_around_action" => extras.skip_around_actions.extend(super::controllers_filters::parse_skip_filter_action(path, source, &child, index, "skip_around_action")?),
                "layout_locals" => {
                    let Some(ref ll_block) = child.block else {
                        return Err(bad_loc(path, source, &child.loc, "E-AXUM-CTRL", "`layout_locals` requires a `do ... end` block"));
                    };
                    let (s, e) = prism_util::loc_byte_range(source, &ll_block.location());
                    let raw = strip_do_end(source.get(s..e).unwrap_or(""));
                    let lline = prism_util::node_span(index, source, &child.loc).line;
                    for entry in raw.lines() {
                        let entry = entry.trim();
                        if entry.is_empty() || entry.starts_with('#') { continue; }
                        let Some((lname, lexpr)) = entry.split_once('=') else {
                            return Err(bad_loc(path, source, &child.loc, "E-AXUM-CTRL", format!("`layout_locals` entry `{entry}` must be `name = expression`")));
                        };
                        let lname = lname.trim();
                        let lexpr = lexpr.trim();
                        if !is_snake_ident(lname) || lexpr.starts_with('=') {
                            return Err(bad_loc(path, source, &child.loc, "E-AXUM-CTRL", format!("`layout_locals` entry `{entry}` must bind a snake_case name to an expression")));
                        }
                        layout_locals.push(LayoutLocalSpec { name: lname.to_string(), expr: lexpr.to_string(), line: lline });
                    }
                }
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options" => {
                    return Err(bad_loc(path, source, &child.loc, "E-AXUM-CTRL-ROUTE",
                        "HTTP routes cannot be declared inside `controller`; declare routes in `config/routes.rbst` using `resources`, `resource`, `scope`, `namespace`, or top-level route calls"));
                }
                "params" => {
                    if child.block.is_some() {
                        let p = decl::parse_params_call(path, source, &child, index)?;
                        if ir.params.iter().any(|existing| existing.name == p.name) {
                            return Err(bad_loc(path, source, &child.loc, "E-DUP-TYPE", format!("duplicate type declaration `{}`", p.name)));
                        }
                        ir.params.push(p);
                    } else if child.pos.len() == 2 && child.kw.is_empty() {
                        let act = req_nonempty_sym(path, source, &child.pos[0], "E-AXUM-CTRL", "params action")?;
                        let pname = req_nonempty_sym(path, source, &child.pos[1], "E-AXUM-CTRL", "params")?;
                        action_params.insert(act, pname);
                    } else if child.pos.is_empty() && !child.kw.is_empty() {
                        for (k, _kloc, v) in &child.kw {
                            let pname = req_nonempty_sym(path, source, v, "E-AXUM-CTRL", "params")?;
                            action_params.insert(k.clone(), pname);
                        }
                    } else {
                        return Err(bad_loc(path, source, &child.loc, "E-AXUM-CTRL", "`params` inside `controller` expects `params :Name do ... end`, `params :action, :ParamsStruct`, or `params action: :ParamsStruct`"));
                    }
                }
                "require_auth" | "require_scope" | "require_role" | "pack" => auth_guards.push(crate::reader::auth::parse_controller_guard_call(path, source, &child, index)?),
                other if crate::reader::cp5c::is_controller_extra(other) => crate::reader::cp5c::apply_controller_extra(path, source, &child, index, &mut extras, ir)?,
                other => return Err(bad_suggest(path, source, &child.loc, "E-AXUM-CTRL", format!("unknown declaration `{other}` inside `controller`"), other, ["before_action", "skip_before_action", "layout_locals", "params", "require_auth", "require_scope", "require_role", "pack", "private"])),
            }
        }
    }
    Ok(ControllerBlock { before_actions, skip_before_actions, auth_guards, defs, action_params, layout_locals, extras })
}

/// Merge a parsed controller block into `ir.controllers` and stash its CP5c extras.
pub fn merge_controller_block(path: &str, ir: &mut AxumIr, norm: &str, raw_name: &str, line: usize, parsed: ControllerBlock) -> Result<(), CompileError> {
    let defs = parsed.defs; if let Some(existing) = ir.controllers.iter_mut().find(|c| c.name == norm) {
        for d in defs {
            if existing.defs.iter().any(|x| x.name == d.name) { return Err(line_err(path, d.line, "E-AXUM-CTRL", format!("duplicate method `def {}` in controller `{raw_name}`", d.name))); }
            existing.defs.push(d);
        }
        existing.before_actions.extend(parsed.before_actions); existing.skip_before_actions.extend(parsed.skip_before_actions); existing.auth_guards.extend(parsed.auth_guards); existing.layout_locals.extend(parsed.layout_locals);
        for (act, pname) in parsed.action_params { existing.action_params.entry(act).or_insert(pname); }
    } else {
        ir.controllers.push(ControllerSpec { name: norm.to_string(), raw_name: raw_name.to_string(), before_actions: parsed.before_actions, after_actions: vec![], around_actions: vec![], skip_before_actions: parsed.skip_before_actions, skip_after_actions: vec![], skip_around_actions: vec![], auth_guards: parsed.auth_guards, action_params: parsed.action_params, layout_locals: parsed.layout_locals, defs, line });
    }
    super::controllers_filters::sync_controller_filters(ir, norm, &parsed.extras);
    ir.cp5c.controller_extras.entry(norm.to_string()).or_default().merge(&parsed.extras);
    Ok(())
}

/// Lower a route declaration in any scope: controller-targeted (`to:`/`controller:`+`action:`) routes defer, while inline route bodies lower directly.
pub fn parse_route_decl(path: &str, source: &str, method: HttpMethod, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr, scope: &ScopeCtx) -> Result<(), CompileError> {
    if super::routes_rails::try_parse_redirect_route(path, source, method, call, index, ir, scope)? { return Ok(()); }
    if let Some(mut pr) = controller_targeted_route(path, source, method, call, index, !scope.path_prefix.is_empty())? {
        if !scope.path_prefix.is_empty() { pr.path = join_url(&scope.path_prefix, &pr.path); }
        if !scope.module_prefix.is_empty() && !pr.controller.contains('/') { pr.controller = normalize_controller_name(&join_sep(&scope.module_prefix, &pr.controller, '/')); }
        let prev = ir.pending_routes.len();
        controllers_rails::push_controller_route_with_opts(path, source, call, ir, pr)?;
        let ms: Vec<HttpMethod> = ir.pending_routes[prev..].iter().map(|r| r.method).collect();
        if let Some(rp) = ir.pending_routes.get(prev).map(|r| r.path.clone()) { super::routes_rails::record_call_constraints(path, source, call, ir, scope, &ms, &rp)?; }
    } else {
        let mut route = decl::parse_route_call(path, source, method, call, index)?;
        if !scope.path_prefix.is_empty() { route.path = join_url(&scope.path_prefix, &route.path); }
        super::routes_rails::record_call_constraints(path, source, call, ir, scope, &[route.method], &route.path)?;
        ir.routes.push(route);
    }
    Ok(())
}

pub fn parse_scope_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr, parent: &ScopeCtx) -> Result<(), CompileError> {
    let mut next = parent.clone();
    if let Some(p) = call.pos.first().and_then(prism_util::as_string) { next.path_prefix = join_url(&next.path_prefix, &p); }
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "path" => next.path_prefix = join_url(&next.path_prefix, &prism_util::as_string(v).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-CTRL", "`scope path:` expects a string"))?),
            "module" => next.module_prefix = join_sep(&next.module_prefix, &req_nonempty_sym(path, source, v, "E-AXUM-CTRL", "scope module:")?, '/'),
            "as" => next.as_prefix = join_sep(&next.as_prefix, &req_nonempty_sym(path, source, v, "E-AXUM-CTRL", "scope as:")?, '_'),
            "constraints" => next.constraints.merge(&super::routes_rails::parse_inline_constraints(path, source, v)?),
            "shallow" => next.shallow = req_bool(path, source, v, "E-AXUM-CTRL", "scope shallow:")?,
            other => return Err(bad_suggest(path, source, kloc, "E-AXUM-CTRL", format!("unknown `scope` option `{other}:`"), other, ["path", "module", "as", "constraints", "shallow"])),
        }
    }
    if !next.in_resource { next.shallow_base = next.path_prefix.clone(); next.shallow_as = next.as_prefix.clone(); }
    let Some(ref block) = call.block else { return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL", "`scope` requires a `do ... end` block")); };
    parse_scoped_block(path, source, block, index, ir, &next)
}

pub fn parse_namespace_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr, parent: &ScopeCtx) -> Result<(), CompileError> {
    let ns = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.is_empty()).ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-CTRL", "`namespace` requires a name symbol or string"))?;
    let seg = ns.trim_matches('/');
    let mut next = parent.clone();
    next.path_prefix = join_url(&next.path_prefix, seg);
    next.module_prefix = join_sep(&next.module_prefix, seg, '/');
    next.as_prefix = join_sep(&next.as_prefix, seg, '_');
    if !next.in_resource { next.shallow_base = next.path_prefix.clone(); next.shallow_as = next.as_prefix.clone(); }
    let Some(ref block) = call.block else { return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL", format!("`namespace :{ns}` requires a `do ... end` block"))); };
    parse_scoped_block(path, source, block, index, ir, &next)
}

pub(crate) fn parse_scoped_block(path: &str, source: &str, block: &ruby_prism::BlockNode<'_>, index: &LineIndex, ir: &mut AxumIr, scope: &ScopeCtx) -> Result<(), CompileError> {
    for child in &prism_util::block_children(block, index, path, source)? {
        super::routes_rails::dispatch_routing_call(path, source, child, index, ir, scope, None)?;
    }
    Ok(())
}

pub fn parse_resources_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr, plural: bool, scope: &ScopeCtx) -> Result<(), CompileError> {
    let kw_name = if plural { "resources" } else { "resource" };
    let rname = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.is_empty()).ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-CTRL", format!("`{kw_name}` requires a resource name symbol")))?;
    let valid_actions = if plural { PLURAL_ACTIONS } else { SINGULAR_ACTIONS };
    let (opts, rextras) = super::routes_rails::parse_resource_opts_with_routing(path, source, call, index, kw_name, &rname, valid_actions)?;
    let actions: Vec<&str> = valid_actions.iter().copied().filter(|a| match (&opts.only, &opts.except) {
        (Some(o), _) => o.iter().any(|x| x == a), (_, Some(e)) => !e.iter().any(|x| x == a), _ => true,
    }).collect();
    let eff_mod = opts.module_ov.as_deref().map(|m| join_sep(&scope.module_prefix, m, '/')).unwrap_or_else(|| scope.module_prefix.clone());
    let controller = match &opts.ctrl_ov {
        Some(c) => if !eff_mod.is_empty() && !c.contains('/') && !c.contains("::") { normalize_controller_name(&join_sep(&eff_mod, c, '/')) } else { normalize_controller_name(c) },
        None => normalize_controller_name(&join_sep(&eff_mod, &rname, '/')),
    };
    let is_shallow = scope.shallow && scope.in_resource;
    let base = join_url(&scope.path_prefix, &opts.path_seg);
    let member_base = if is_shallow { join_url(&scope.shallow_base, &opts.path_seg) } else { base.clone() };
    let m_as = if is_shallow { &scope.shallow_as } else { &scope.as_prefix };
    let singular = if plural { singularize(&rname) } else { rname.clone() };
    let line = prism_util::node_span(index, source, &call.loc).line;
    let param_for = |act: &str| opts.act_params.get(act).cloned().or_else(|| if matches!(act, "create" | "update") || actions.len() == 1 { opts.def_params.clone() } else { None });
    let p_name = opts.param_name.as_deref().unwrap_or("id");
    let item_base = if plural { format!("{member_base}/:{p_name}") } else { member_base.clone() };
    let item_param = plural.then_some(p_name);
    let mut eff_constraints = scope.constraints.clone();
    eff_constraints.merge(&rextras.constraints);
    for act in &actions {
        let target_act = opts.target_action(act).to_string();
        let push_rt = |ir: &mut AxumIr, method: HttpMethod, rpath: String| {
            opts.record_action_meta(ir, act, method, &rpath);
            super::routes_rails::record_route_constraint(ir, method, &rpath, eff_constraints.clone());
            ir.pending_routes.push(PendingControllerRoute { method, path: rpath, controller: controller.clone(), action: target_act.clone(), inline_body: None, params: param_for(act), description: opts.desc_for(act), auth_guard: opts.guard.clone(), line, diag_path: path.to_string() });
        };
        let push_h = |ir: &mut AxumIr, fn_name: String, pattern: String, base_params: &[String], ep: Option<&str>| {
            let mut params = base_params.to_vec();
            if let Some(p) = ep { params.push(p.to_string()); }
            ir.path_helpers.push(PathHelperSpec { fn_name, pattern, params });
        };
        let empty_params: &[String] = &[];
        let mp = if is_shallow { empty_params } else { &scope.parent_params };
        match *act {
            "index" => { push_rt(ir, HttpMethod::Get, base.clone()); push_h(ir, format!("{}_path", join_sep(&scope.as_prefix, &rname, '_')), base.clone(), &scope.parent_params, None); }
            "new" => { let p = format!("{base}/new"); push_rt(ir, HttpMethod::Get, p.clone()); push_h(ir, format!("new_{}_path", join_sep(&scope.as_prefix, &singular, '_')), p, &scope.parent_params, None); }
            "create" => push_rt(ir, HttpMethod::Post, base.clone()),
            "show" => { push_rt(ir, HttpMethod::Get, item_base.clone()); push_h(ir, format!("{}_path", join_sep(m_as, &singular, '_')), item_base.clone(), mp, item_param); }
            "edit" => { let p = format!("{item_base}/edit"); push_rt(ir, HttpMethod::Get, p.clone()); push_h(ir, format!("edit_{}_path", join_sep(m_as, &singular, '_')), p, mp, item_param); }
            "update" => { push_rt(ir, HttpMethod::Patch, item_base.clone()); push_rt(ir, HttpMethod::Put, item_base.clone()); }
            "destroy" => push_rt(ir, HttpMethod::Delete, item_base.clone()),
            _ => {}
        }
    }
    if call.block.is_some() || !rextras.concerns.is_empty() {
        let mut child_scope = scope.clone();
        child_scope.module_prefix = eff_mod;
        child_scope.in_resource = true;
        child_scope.constraints = eff_constraints;
        if let Some(sh) = rextras.shallow { child_scope.shallow = sh; if sh && !scope.in_resource { child_scope.shallow_base = scope.path_prefix.clone(); child_scope.shallow_as = scope.as_prefix.clone(); } }
        if plural {
            let pid = opts.param_name.clone().unwrap_or_else(|| format!("{singular}_id"));
            child_scope.path_prefix = format!("{member_base}/:{pid}");
            if is_shallow { child_scope.parent_params = vec![pid]; } else { child_scope.parent_params.push(pid); }
        } else { child_scope.path_prefix = member_base.clone(); if is_shallow { child_scope.parent_params.clear(); } }
        child_scope.as_prefix = join_sep(m_as, &singular, '_');
        let mut member_scope = scope.clone();
        if is_shallow { member_scope.as_prefix = scope.shallow_as.clone(); member_scope.parent_params.clear(); }
        let res_ctx = super::routes_rails::ResourceBlockCtx { plural, base, item_base, controller, singular, rname, guard: opts.guard, member_scope, col_scope: scope.clone() };
        if !rextras.concerns.is_empty() { super::routes_rails::expand_concern_names(path, source, &call.loc, &rextras.concerns, ir, &child_scope, Some(&res_ctx))?; }
        if let Some(ref block) = call.block {
            for child in &prism_util::block_children(block, index, path, source)? {
                super::routes_rails::dispatch_routing_call(path, source, child, index, ir, &child_scope, Some(&res_ctx))?;
            }
        }
    }
    Ok(())
}

pub(crate) fn scope_body_locals(ir: &AxumIr, body: String, locals: &[LayoutLocalSpec], defs: &BTreeMap<String, &ControllerDefSpec>, parts: &mut Vec<String>, bound: &mut BTreeSet<String>) -> String {
    if locals.is_empty() || !controllers_rails::action_renders_html(&body) { return body; }
    let (scoped, active) = controllers_inline::prune_and_scope_layout_locals(ir, &body, locals, defs);
    if active.is_empty() { return scoped; }
    let fresh: Vec<&LayoutLocalSpec> = active.iter().filter(|l| bound.insert(l.name.clone())).collect();
    let raw = fresh.iter().map(|l| format!("{} = {}", l.name, l.expr)).collect::<Vec<_>>().join("\n");
    let exp = controllers_inline::expand_controller_defs(&raw, defs, 0);
    if !exp.trim().is_empty() { parts.push(exp); }
    let names: Vec<String> = active.iter().map(|l| l.name.clone()).collect();
    controllers_rails::merge_locals(&scoped, &names)
}

/// Validate all controllers and lower deferred resource/controller routes into `ir.routes`.
pub fn lower_controllers_and_resources(path: &str, ir: &mut AxumIr) -> Result<(), CompileError> {
    crate::reader::cp5c::expand_concerns_and_inherit(path, ir)?;
    controllers_rails::inherit_application_controller(ir);
    super::controllers_filters::inherit_filters(ir);
    let pending_skips = ir.cp5c.pending_skips.clone();
    let resolve_ctrl = |name: &str, ctrls: &[ControllerSpec]| -> Option<String> {
        if ctrls.iter().any(|c| c.name == name) { return Some(name.to_string()); }
        let pl = controllers_rails::pluralize(name);
        ctrls.iter().any(|c| c.name == pl).then_some(pl)
    };
    let mut referenced_actions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pr in &ir.pending_routes {
        if !pr.action.is_empty() {
            let target = resolve_ctrl(&pr.controller, &ir.controllers).unwrap_or_else(|| pr.controller.clone());
            referenced_actions.entry(target).or_default().insert(pr.action.clone());
        }
    }
    for ctrl in &ir.controllers {
        let def_map: BTreeMap<String, &ControllerDefSpec> = ctrl.defs.iter().map(|d| (d.name.clone(), d)).collect();
        let mut known_actions: BTreeSet<String> = def_map.keys().cloned().collect();
        if let Some(refs) = referenced_actions.get(&ctrl.name) { known_actions.extend(refs.iter().cloned()); }
        for ba in &ctrl.before_actions {
            if !def_map.contains_key(&ba.method) {
                return Err(line_err(path, ba.line, "E-AXUM-CTRL", format!("`before_action :{}` in controller `{}` references missing `def {}`", ba.method, ctrl.raw_name, ba.method)));
            }
            for list in [&ba.only, &ba.except].into_iter().flatten() {
                for act in list {
                    if !known_actions.contains(act) {
                        return Err(line_err(path, ba.line, "E-AXUM-CTRL", format!("`before_action :{}` in controller `{}` references unknown action `:{act}`", ba.method, ctrl.raw_name)));
                    }
                }
            }
        }
        for (act, pname) in &ctrl.action_params {
            if ir.find_params(pname).is_none() {
                return Err(line_err(path, ctrl.line, "E-AXUM-PARAMS", format!("`params :{act}` in controller `{}` references unknown params `{pname}`", ctrl.raw_name)));
            }
        }
        let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for d in &ctrl.defs {
            graph.insert(d.name.clone(), controllers_inline::collect_def_calls(&d.body_source, &d.params, &def_map));
        }
        let (mut visiting, mut visited) = (BTreeSet::new(), BTreeSet::new());
        for d in &ctrl.defs {
            if !visited.contains(&d.name) {
                if let Some(cyc) = detect_cycle(&d.name, &graph, &mut visiting, &mut visited) {
                    return Err(line_err(path, d.line, "E-AXUM-CTRL", format!("cyclic controller method call involving `def {cyc}` in controller `{}`", ctrl.raw_name)));
                }
            }
        }
        super::controllers_filters::validate_controller_filters(path, ctrl, &def_map, &known_actions)?;
    }

    for pr in std::mem::take(&mut ir.pending_routes) {
        let resolved_name = resolve_ctrl(&pr.controller, &ir.controllers);
        let Some(ctrl) = resolved_name.as_deref().and_then(|n| ir.controllers.iter().find(|c| c.name == n)) else {
            return Err(line_err(&pr.diag_path, pr.line, "E-AXUM-CTRL", format!("route `{} {}` references missing controller `{}`", pr.method.as_upper(), pr.path, pr.controller)));
        };
        let def_map: BTreeMap<String, &ControllerDefSpec> = ctrl.defs.iter().map(|d| (d.name.clone(), d)).collect();
        let action_body = match pr.inline_body {
            Some(inline) => inline,
            None => def_map.get(&pr.action).ok_or_else(|| line_err(&pr.diag_path, pr.line, "E-AXUM-CTRL", format!("route `{} {}` references missing action `def {}` on controller `{}`", pr.method.as_upper(), pr.path, pr.action, ctrl.raw_name)))?.body_source.clone(),
        };
        let route_skips = pending_skips.get(&crate::ir_cp5c::Cp5cConfig::route_key(pr.method, &pr.path)).cloned().unwrap_or_default();
        let inlined_action = controllers_inline::expand_controller_defs(&action_body, &def_map, 0);
        let mut parts = Vec::new();
        let mut bound_locals = BTreeSet::new();
        for ba in &ctrl.before_actions {
            let applies = match (&ba.only, &ba.except) { (Some(o), _) => o.iter().any(|x| x == &pr.action), (_, Some(e)) => !e.iter().any(|x| x == &pr.action), _ => true };
            if applies && !route_skips.contains(&ba.method) && !controllers_rails::skip_applies(&ctrl.skip_before_actions, &ba.method, &pr.action) {
                let Some(b) = def_map.get(&ba.method) else {
                    return Err(line_err(&pr.diag_path, ba.line, "E-AXUM-CTRL", format!("`before_action :{}` in controller `{}` references missing `def {}`", ba.method, ctrl.raw_name, ba.method)));
                };
                let inlined = controllers_inline::expand_controller_defs(&b.body_source, &def_map, 0);
                let inlined = match &ba.provides {
                    Some(var) => {
                        if inlined.trim().is_empty() {
                            return Err(line_err(&pr.diag_path, ba.line, "E-AXUM-CTRL", format!("`before_action :{}` declares `provides: :{var}` but has an empty body", ba.method)));
                        }
                        controllers_rails::bind_provided(&inlined, var)
                    }
                    None => super::controllers_filters::desugar_filter_early_returns(&inlined),
                };
                let inlined = scope_body_locals(ir, inlined, &ctrl.layout_locals, &def_map, &mut parts, &mut bound_locals);
                if !inlined.trim().is_empty() { parts.push(inlined); }
            }
        }
        let (combined, filter_chain) = super::controllers_filters::resolve_route_combined_and_chain(ir, ctrl, &pr.action, &def_map, &route_skips, parts, inlined_action, &mut bound_locals);
        let mut auth_guard = crate::ir_auth::RouteAuthGuard::default();
        for cg in &ctrl.auth_guards { if cg.applies_to(&pr.action) { auth_guard.merge_override(&cg.guard); } }
        auth_guard.merge_override(&pr.auth_guard);
        let params = pr.params.clone().or_else(|| ctrl.action_params.get(&pr.action).cloned()); let route_key = crate::ir_cp5c::Cp5cConfig::route_key(pr.method, &pr.path);
        let cache = ir.cp5c.pending_caches.get(&route_key).copied().unwrap_or_default();
        ir.routes.push(RouteSpec {
            method: pr.method, path: pr.path, params, description: pr.description,
            renders_view: extract_render_view(&combined), body_source: combined,
            declared_effects: None, inferred_effects: Vec::new(), auth_guard, line: pr.line,
            cache, skip_actions: route_skips, controller: Some(ctrl.name.clone()),
        });
        if let Some(chain) = filter_chain { ir.cp5c.route_filters.insert(route_key, chain); }
    }
    let mut seen_helpers = BTreeSet::new();
    ir.path_helpers.retain(|h| seen_helpers.insert(h.fn_name.clone()));
    Ok(())
}