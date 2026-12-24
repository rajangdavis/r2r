use crate::ir::{
    AxumIr, CmdFnSpec, EmbeddedFileSpec, HttpMethod, ParamFieldSpec, ParamSource, ParamsSpec,
    RouteSpec, RustCrateSpec, RustFileSpec, ServeFileSpec, StaticSpec,
};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::type_def_reader::parse_effects_value;
use r2r_core::types::ScalarType;
use r2r_hyper::{parse_tls_profile, TlsConfig, TlsProfile};
use r2r_jobs::{JobsBackend, MailTransport};
use std::collections::BTreeSet;

pub fn bad_loc(path: &str, source: &str, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    let (s, e) = prism_util::loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, None, std::iter::empty::<&str>())
}

pub fn bad_suggest<'a, I>(path: &str, source: &str, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>, word: &str, candidates: I) -> CompileError
where I: IntoIterator<Item = &'a str> {
    let (s, e) = prism_util::loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, Some(word), candidates)
}

fn parse_strict_flag(
    path: &str,
    source: &str,
    val: &ruby_prism::Node<'_>,
    key_name: &str,
) -> Result<bool, CompileError> {
    if let Some(b) = prism_util::as_bool(val) {
        return Ok(b);
    }
    if let Some(mode) = prism_util::as_symbol_or_string(val) {
        return match mode.as_str() {
            "strict" | "on" | "true" => Ok(true),
            "off" | "false" => Ok(false),
            _ => Err(bad_suggest(
                path, source, &val.location(), "E-SET",
                format!("invalid `:{key_name}` setting `{mode}` (expected `:strict` or `:off`)"),
                &mode, ["strict", "off"],
            )),
        };
    }
    Err(bad_loc(
        path, source, &val.location(), "E-SET",
        format!("`set :{key_name}` expects `:strict`, `:off`, or a boolean"),
    ))
}

pub fn parse_set_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    let key = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-SET", "`set` requires a setting key symbol")
    })?;
    let val = call.pos.get(1).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-SET", format!("`set :{key}` requires a value"))
    })?;
    match key.as_str() {
        "bind" => {
            let s = prism_util::as_string(val).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :bind` expects a non-empty string")
            })?;
            ir.hyper.bind = s;
        }
        "port" => ir.hyper.port = parse_port_val(path, source, val, "port")?,
        "http_port" => ir.hyper.http_port = Some(parse_port_val(path, source, val, "http_port")?),
        "https_port" => ir.hyper.https_port = Some(parse_port_val(path, source, val, "https_port")?),
        "tls_domain" => {
            let raw = prism_util::as_string(val).map(|s| s.trim().to_string()).filter(|s| r2r_hyper::is_valid_tls_domain(s)).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :tls_domain` expects a valid hostname without scheme, port, or path")
            })?;
            ir.hyper.tls_domain = Some(raw);
        }
        "http_idle_timeout_secs" => {
            let n = prism_util::as_i64(val).filter(|&n| n >= 0).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :http_idle_timeout_secs` expects a non-negative integer")
            })?;
            ir.hyper.http_idle_timeout_secs = Some(n as u64);
        }
        "http1" => {
            ir.hyper.http1 = prism_util::as_bool(val).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :http1` expects a boolean")
            })?;
        }
        "http2" => {
            ir.hyper.http2 = prism_util::as_bool(val).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :http2` expects a boolean")
            })?;
        }
        "graceful_shutdown_secs" => {
            let n = prism_util::as_i64(val).filter(|&n| n >= 0).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :graceful_shutdown_secs` expects a non-negative integer")
            })?;
            ir.hyper.graceful_shutdown_secs = n as u64;
        }
        "max_header_bytes" => {
            let n = prism_util::as_i64(val).filter(|&n| n > 0).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :max_header_bytes` expects a positive integer")
            })?;
            ir.hyper.max_header_bytes = n as usize;
        }
        "keep_alive_secs" => {
            let n = prism_util::as_i64(val).filter(|&n| n >= 0).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :keep_alive_secs` expects a non-negative integer")
            })?;
            ir.hyper.keep_alive_secs = n as u64;
        }
        "listener" => {
            let s = prism_util::as_string(val).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :listener` expects a non-empty Rust type path")
            })?;
            ir.hyper.custom_listener = Some(s);
        }
        "rust" => {
            let mode = prism_util::as_symbol_or_string(val).ok_or_else(|| bad_loc(path, source, &val.location(), "E-SET", "`set :rust` expects `:none` or `:allowed`"))?;
            let pure = match mode.as_str() {
                "none" => true,
                "allowed" => false,
                _ => return Err(bad_suggest(path, source, &val.location(), "E-SET", format!("invalid `:rust` setting `{mode}` (expected `:none` or `:allowed`)"), &mode, ["none", "allowed"])),
            };
            ir.pure_dsl = pure; ir.sql.pure_dsl = pure; ir.html.options.pure_dsl = pure; ir.jobs.pure_dsl = pure;
        }
        "fips" | "fips_strict" => {
            let on = parse_strict_flag(path, source, val, "fips")?;
            ir.fips_strict = on; ir.hyper.fips_strict = on; ir.sql.fips_strict = on; ir.html.options.fips_strict = on; ir.jobs.fips_strict = on;
        }
        "pqc" | "pqc_strict" => {
            let on = parse_strict_flag(path, source, val, "pqc")?;
            ir.pqc_strict = on; ir.hyper.pqc_strict = on; ir.sql.pqc_strict = on; ir.html.options.pqc_strict = on; ir.jobs.pqc_strict = on;
        }
        "force_ssl" => {
            ir.force_ssl = prism_util::as_bool(val).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :force_ssl` expects a boolean")
            })?;
        }
        "views" => {
            let dir = prism_util::as_string(val).filter(|s| !s.is_empty()).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :views` expects a non-empty directory string")
            })?;
            ir.html.options.views_dir = Some(dir);
        }
        "layout" => {
            if prism_util::as_bool(val) == Some(false) {
                ir.html.options.default_layout = None;
            } else if let Some(name) = prism_util::as_symbol_or_string(val).filter(|s| !s.is_empty()) {
                ir.html.options.default_layout = Some(name);
            } else {
                return Err(bad_loc(path, source, &val.location(), "E-SET", "`set :layout` expects a layout name or `false`"));
            }
        }
        "turbo_frame_layout" => {
            if prism_util::as_bool(val) == Some(false) {
                ir.turbo_frame_layout = None;
            } else if let Some(name) = prism_util::as_symbol_or_string(val).filter(|s| !s.is_empty()) {
                ir.turbo_frame_layout = Some(name);
            } else {
                return Err(bad_loc(path, source, &val.location(), "E-SET", "`set :turbo_frame_layout` expects a layout name or `false`"));
            }
        }
        "locales" => {
            let dir = prism_util::as_string(val).filter(|s| !s.is_empty()).ok_or_else(|| bad_loc(path, source, &val.location(), "E-SET", "`set :locales` expects a non-empty directory string"))?;
            ir.html.options.locales_dir = Some(dir);
        }
        "default_locale" => {
            let loc = prism_util::as_symbol_or_string(val).filter(|s| r2r_html::locales::is_valid_locale_code(s)).ok_or_else(|| bad_loc(path, source, &val.location(), "E-HTML-LOCALE-DEFAULT", "`set :default_locale` expects a valid locale code"))?;
            ir.html.options.default_locale = Some(loc);
        }
        "format_extensions" => ir.format_extensions = prism_util::as_bool(val).ok_or_else(|| bad_loc(path, source, &val.location(), "E-SET", "`set :format_extensions` expects a boolean"))?,
        "max_upload_bytes" => ir.max_upload_bytes = Some(prism_util::as_i64(val).filter(|&n| n > 0).ok_or_else(|| bad_loc(path, source, &val.location(), "E-SET", "`set :max_upload_bytes` expects a positive integer"))? as usize),
        "jobs_backend" | "backend" => {
            let raw = prism_util::as_symbol_or_string(val).ok_or_else(|| bad_loc(path, source, &val.location(), "E-SET", "`set :jobs_backend` expects `:memory`, `:sqlite`, `:mysql`, or `:postgres`"))?;
            ir.jobs.backend = JobsBackend::from_dsl(&raw).ok_or_else(|| bad_suggest(path, source, &val.location(), "E-SET", format!("unknown jobs backend `{raw}`"), &raw, ["memory", "sqlite", "mysql", "postgres"]))?;
        }
        "mail_transport" => {
            let raw = prism_util::as_symbol_or_string(val).ok_or_else(|| bad_loc(path, source, &val.location(), "E-SET", "`set :mail_transport` expects `:dev`, `:smtp`, or `:lettre`"))?;
            ir.jobs.mail_transport = MailTransport::from_dsl(&raw).ok_or_else(|| bad_suggest(path, source, &val.location(), "E-SET", format!("unknown mail transport `{raw}`"), &raw, ["dev", "smtp", "lettre"]))?;
        }
        "trust_forwarded_for" => ir.cp5c.trust_forwarded_for = prism_util::as_bool(val).ok_or_else(|| bad_loc(path, source, &val.location(), "E-SET", "`set :trust_forwarded_for` expects a boolean"))?,
        "merge_query_params" => ir.cp5c.merge_query_params = prism_util::as_bool(val).ok_or_else(|| bad_loc(path, source, &val.location(), "E-SET", "`set :merge_query_params` expects a boolean"))?,
        "api_only" => ir.cp5c.routing.api_only = prism_util::as_bool(val).ok_or_else(|| bad_loc(path, source, &val.location(), "E-SET", "`set :api_only` expects a boolean"))?,
        other => return Err(bad_suggest(path, source, &call.pos[0].location(), "E-SET", format!("unknown `set` key `:{other}`"), other, ["bind", "port", "http_port", "https_port", "tls_domain", "http_idle_timeout_secs", "http1", "http2", "graceful_shutdown_secs", "max_header_bytes", "keep_alive_secs", "listener", "rust", "fips", "pqc", "force_ssl", "views", "layout", "turbo_frame_layout", "locales", "default_locale", "format_extensions", "max_upload_bytes", "jobs_backend", "mail_transport", "trust_forwarded_for", "merge_query_params", "api_only"])),
    }
    Ok(())
}

fn parse_port_val(path: &str, source: &str, val: &ruby_prism::Node<'_>, key: &str) -> Result<u16, CompileError> {
    let n = prism_util::as_i64(val).ok_or_else(|| {
        bad_loc(path, source, &val.location(), "E-PORT", format!("`set :{key}` expects an integer in 1..=65535"))
    })?;
    if !(1..=65_535).contains(&n) {
        return Err(bad_loc(path, source, &val.location(), "E-PORT", format!("invalid TCP port `{n}`: expected 1..=65535")));
    }
    Ok(n as u16)
}

pub fn parse_tls_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
) -> Result<TlsConfig, CompileError> {
    let raw = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-TLS", "`tls` requires a profile symbol")
    })?;
    let profile = parse_tls_profile(&raw).ok_or_else(|| {
        bad_suggest(
            path, source, &call.pos[0].location(), "E-TLS",
            format!("unknown TLS profile `{raw}`"),
            &raw, TlsProfile::ALL_NAMES.iter().copied(),
        )
    })?;
    let mut cfg = TlsConfig { profile, ..TlsConfig::default() };
    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "cert_env" => {
                cfg.cert_env = prism_util::as_string(val).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-TLS", "`cert_env:` expects a non-empty string")
                })?;
            }
            "key_env" => {
                cfg.key_env = prism_util::as_string(val).filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-TLS", "`key_env:` expects a non-empty string")
                })?;
            }
            other => {
                return Err(bad_suggest(
                    path, source, kloc, "E-TLS",
                    format!("unknown `tls` option `{other}:`"),
                    other, ["cert_env", "key_env"],
                ));
            }
        }
    }
    Ok(cfg)
}

fn literal_as_text(node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = prism_util::as_string(node) { return Some(s); }
    if let Some(i) = prism_util::as_i64(node) { return Some(i.to_string()); }
    if let Some(f) = prism_util::as_f64(node) { return Some(f.to_string()); }
    if let Some(b) = prism_util::as_bool(node) { return Some(b.to_string()); }
    prism_util::as_symbol(node)
}

pub fn parse_params_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<ParamsSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-PARAMS", "`params` requires a name symbol")
    })?;
    let line = prism_util::node_span(index, source, &call.loc).line;
    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-PARAMS", format!("`params :{name}` requires a `do ... end` block")));
    };
    let children = prism_util::block_children(block, index, path, source)?;
    let mut fields = Vec::new();
    let mut seen = BTreeSet::new();
    for child in &children {
        if child.name != "field" {
            return Err(bad_suggest(
                path, source, &child.loc, "E-AXUM-PARAMS",
                format!("unexpected `{}` inside `params :{name}`", child.name),
                &child.name, ["field"],
            ));
        }
        let fname = child.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
            bad_loc(path, source, &child.loc, "E-AXUM-PARAMS", "`field` requires a field name symbol")
        })?;
        if !seen.insert(fname.clone()) {
            return Err(bad_loc(path, source, &child.loc, "E-AXUM-PARAMS", format!("duplicate field `{fname}` in `params :{name}`")));
        }
        let list_elem = child.pos.get(1).and_then(|n| n.as_call_node()).and_then(|c| {
            if c.name().as_slice() != b"list" { return None; }
            c.arguments()?.arguments().iter().next().and_then(|n| prism_util::as_symbol_or_string(&n))
        });
        let ty_raw = child.pos.get(1).and_then(prism_util::as_symbol_or_string).or_else(|| list_elem.clone()).ok_or_else(|| {
            bad_loc(path, source, &child.loc, "E-AXUM-PARAMS", format!("`field :{fname}` requires a scalar or `list(:type)` type"))
        })?;
        let is_upload = ty_raw == "upload";
        let ty = if is_upload { ScalarType::String } else {
            ScalarType::from_dsl(&ty_raw).ok_or_else(|| bad_suggest(path, source, &child.pos[1].location(), "E-AXUM-PARAMS", format!("unsupported field type `:{ty_raw}`"), &ty_raw, ["i32", "i64", "f64", "bool", "string", "upload"]))?
        };
        let mut param_src = if is_upload { ParamSource::Multipart } else { ParamSource::Query };
        let mut optional = false;
        let mut min = None;
        let mut max = None;
        let mut min_length = None;
        let mut max_length = None;
        let mut pattern = None;
        let mut default = None;
        let mut wire_name = None;
        for (k, kloc, v) in &child.kw {
            match k.as_str() {
                "in" => {
                    let raw = prism_util::as_symbol_or_string(v).ok_or_else(|| {
                        bad_loc(path, source, &v.location(), "E-AXUM-PARAMS", "`in:` expects `:query`, `:path`, `:form`, `:json`, or `:header`")
                    })?;
                    param_src = ParamSource::from_dsl(&raw).ok_or_else(|| {
                        bad_suggest(path, source, &v.location(), "E-AXUM-PARAMS", format!("unknown parameter source `:{raw}`"), &raw, ["query", "path", "form", "multipart", "json", "header"])
                    })?;
                }
                "optional" => {
                    optional = prism_util::as_bool(v).ok_or_else(|| {
                        bad_loc(path, source, &v.location(), "E-AXUM-PARAMS", "`optional:` expects a boolean")
                    })?;
                }
                "min" => min = literal_as_text(v),
                "max" => max = literal_as_text(v),
                "min_length" => {
                    let n = prism_util::as_i64(v).filter(|&n| n >= 0).ok_or_else(|| {
                        bad_loc(path, source, &v.location(), "E-AXUM-PARAMS", "`min_length:` expects a non-negative integer")
                    })?;
                    min_length = Some(n as usize);
                }
                "max_length" => {
                    let n = prism_util::as_i64(v).filter(|&n| n >= 0).ok_or_else(|| {
                        bad_loc(path, source, &v.location(), "E-AXUM-PARAMS", "`max_length:` expects a non-negative integer")
                    })?;
                    max_length = Some(n as usize);
                }
                "pattern" => pattern = prism_util::as_string(v),
                "default" => default = literal_as_text(v).or_else(|| v.as_array_node().filter(|a| a.elements().is_empty()).map(|_| "[]".to_string())),
                "name" => wire_name = Some(prism_util::as_string(v).filter(|s| !s.is_empty()).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-PARAMS", "`name:` expects a non-empty wire name string"))?),
                other => {
                    return Err(bad_suggest(
                        path, source, kloc, "E-AXUM-PARAMS",
                        format!("unknown `field` option `{other}:`"),
                        other, ["in", "optional", "min", "max", "min_length", "max_length", "pattern", "default", "name"],
                    ));
                }
            }
        }
        let fline = prism_util::node_span(index, source, &child.loc).line;
        fields.push(ParamFieldSpec {
            name: fname, ty, source: param_src, optional, is_upload, min, max, min_length, max_length, pattern, default, list: list_elem.is_some(), wire_name, line: fline,
        });
    }
    Ok(ParamsSpec { name, fields, line })
}

pub fn parse_route_call(
    path: &str,
    source: &str,
    method: HttpMethod,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<RouteSpec, CompileError> {
    let route_path = call.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-ROUTE", format!("`{}` requires a route path string", method.as_axum_fn()))
    })?;
    if !route_path.starts_with('/') {
        return Err(bad_loc(
            path, source, &call.pos[0].location(), "E-AXUM-ROUTE",
            format!("route path `{route_path}` must start with `/`"),
        ));
    }
    let mut params = None;
    let mut description = None;
    let mut declared_effects = None;
    let mut auth_guard = crate::ir_auth::RouteAuthGuard::default();
    let mut cache = crate::ir_cp5c::RouteCache::None;
    let mut skip_actions: Vec<String> = Vec::new();
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "params" => {
                params = Some(prism_util::as_symbol_or_string(v).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-AXUM-PARAMS", "`params:` expects a params name symbol")
                })?);
            }
            "description" => description = prism_util::as_string(v),
            "effects" => declared_effects = Some(parse_effects_value(path, source, v)?),
            "cache" => {
                let raw = prism_util::as_symbol_or_string(v).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-ROUTE", "`cache:` expects `:private`"))?;
                cache = match raw.as_str() { "private" => crate::ir_cp5c::RouteCache::Private, other => return Err(bad_loc(path, source, &v.location(), "E-AXUM-ROUTE", format!("unsupported route cache `:{other}`"))) };
            }
            "skip" => skip_actions = crate::reader::controllers::parse_sym_list(path, source, v, "skip")?,
            "constraints" => {}
            other if crate::reader::auth::apply_route_guard_kw(path, source, other, v, &mut auth_guard)? => {}
            other => {
                return Err(bad_suggest(
                    path, source, kloc, "E-AXUM-ROUTE",
                    format!("unknown route option `{other}:`"),
                    other, ["params", "description", "effects", "cache", "skip", "constraints", "require_auth", "require_scope", "require_role", "pack"],
                ));
            }
        }
    }
    let body_source = match &call.block {
        Some(block) => {
            let (s, e) = prism_util::loc_byte_range(source, &block.location());
            source.get(s..e).unwrap_or("").trim().to_string()
        }
        None => String::new(),
    };
    let renders_view = extract_render_view(&body_source);
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(RouteSpec {
        method, path: route_path, params, description, body_source,
        declared_effects, inferred_effects: Vec::new(), renders_view, auth_guard, cache, skip_actions, controller: None, line,
    })
}

fn extract_render_view(body: &str) -> Option<String> {
    let idx = body.find("render :")?;
    let rest = &body[idx + "render :".len()..];
    let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    if name.is_empty() { None } else { Some(name) }
}

fn parse_max_age_opt(path: &str, source: &str, node: Option<&ruby_prism::Node<'_>>) -> Result<Option<u64>, CompileError> {
    let Some(v) = node else { return Ok(None); };
    if v.as_nil_node().is_some() { return Ok(None); }
    let secs = prism_util::as_i64(v).or_else(|| r2r_core::parse_duration_node(v).ok().flatten().and_then(|d| d.secs_exact()))
        .ok_or_else(|| bad_loc(path, source, &v.location(), "E-AXUM-STATIC", "`max_age:` expects a non-negative integer or duration literal"))?;
    if secs < 0 { return Err(bad_loc(path, source, &v.location(), "E-AXUM-STATIC", "`max_age:` cannot be negative")); }
    Ok(Some(secs as u64))
}
pub fn parse_static_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<StaticSpec, CompileError> {
    let mount = call.pos.first().and_then(prism_util::as_string).ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-STATIC", "`static` requires a mount path string"))?;
    let dir = call.kw_get("dir").and_then(prism_util::as_string).ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-STATIC", "`static` requires `dir:`"))?;
    let digest = call.kw_get("digest").and_then(prism_util::as_bool).unwrap_or(false);
    let max_age = parse_max_age_opt(path, source, call.kw_get("max_age"))?;
    let mut skip_actions = Vec::new();
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "dir" | "digest" | "max_age" => {}
            "skip" => skip_actions = crate::reader::controllers::parse_sym_list(path, source, v, "skip")?,
            other => return Err(bad_loc(path, source, kloc, "E-AXUM-STATIC", format!("unknown `static` option `{other}:`"))),
        }
    }
    Ok(StaticSpec { mount, dir, digest, max_age, skip_actions, line: prism_util::node_span(index, source, &call.loc).line })
}
pub fn parse_serve_file_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<ServeFileSpec, CompileError> {
    let route_path = call.pos.first().and_then(prism_util::as_string).ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-STATIC", "`serve_file` requires a route path string"))?;
    let from = call.kw_get("from").and_then(prism_util::as_string).ok_or_else(|| bad_loc(path, source, &call.loc, "E-AXUM-STATIC", "`serve_file` requires `from:`"))?;
    let max_age = parse_max_age_opt(path, source, call.kw_get("max_age"))?;
    for (k, kloc, _) in &call.kw {
        if !matches!(k.as_str(), "from" | "max_age" | "skip") {
            return Err(bad_loc(path, source, kloc, "E-AXUM-STATIC", format!("unknown `serve_file` option `{k}:`")));
        }
    }
    Ok(ServeFileSpec { path: route_path, from, max_age, line: prism_util::node_span(index, source, &call.loc).line })
}

pub fn parse_embedded_file_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<EmbeddedFileSpec, CompileError> {
    let file_path = call.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-STATIC", "`file` requires a file path string")
    })?;
    let as_name = call.kw_get("as").and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-STATIC", "`file` requires `as:`")
    })?;
    let binary = match call.kw_get("binary") {
        Some(v) => prism_util::as_bool(v).ok_or_else(|| {
            bad_loc(path, source, &v.location(), "E-AXUM-STATIC", "`file` `binary:` expects a boolean")
        })?,
        None => false,
    };
    if binary && call.kw_get("entries").is_some() {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-AXUM-STATIC",
            "`file` cannot combine `binary: true` with `entries:`",
        ));
    }
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(EmbeddedFileSpec { path: file_path, as_name, content: None, binary, line })
}

pub fn parse_use_dsl_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
) -> Result<String, CompileError> {
    call.pos.first().and_then(prism_util::as_string).filter(|s| !s.is_empty()).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-DSL", "`use_dsl` requires a fragment path string")
    })
}

pub fn parse_cmd_fn_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<CmdFnSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-CMD", "`cmd_fn` requires a function name symbol")
    })?;
    let program = call.kw_get("program").and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-CMD", format!("`cmd_fn :{name}` requires `program:`"))
    })?;
    let argv = call.kw_get("argv").and_then(prism_util::as_string_array).unwrap_or_default();
    let mut args = Vec::new();
    if let Some(args_node) = call.kw_get("args") {
        if let Some(hash) = args_node.as_hash_node() {
            for elem in hash.elements().iter() {
                if let Some(assoc) = elem.as_assoc_node() {
                    if let (Some(k), Some(v)) = (
                        prism_util::as_symbol_or_string(&assoc.key()),
                        prism_util::as_symbol_or_string(&assoc.value()).and_then(|s| ScalarType::from_dsl(&s)),
                    ) {
                        args.push((k, v));
                    }
                }
            }
        }
    }
    let returns = call.kw_get("returns")
        .and_then(prism_util::as_symbol_or_string)
        .and_then(|s| ScalarType::from_dsl(&s))
        .unwrap_or(ScalarType::String);
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(CmdFnSpec { name, program, argv, args, returns, line })
}

pub fn parse_rust_crate_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<RustCrateSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-CRATE", "`rust_crate` requires a crate name string")
    })?;
    let version = call.pos.get(1).and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-CRATE", "`rust_crate` requires a version string")
    })?;
    let default_features = call.kw_get("default_features").and_then(prism_util::as_bool);
    let features = call.kw_get("features").and_then(prism_util::as_string_array).unwrap_or_default();
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(RustCrateSpec { name, version, default_features, features, line })
}

pub fn parse_rust_file_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<RustFileSpec, CompileError> {
    let file_path = call.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-RUST", "`rust_file` requires a file path string")
    })?;
    let as_name = call.kw_get("as").and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-RUST", "`rust_file` requires `as:` module name")
    })?;
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(RustFileSpec { path: file_path, as_name, line })
}
