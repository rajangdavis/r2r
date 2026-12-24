use crate::ir::{parse_tls_profile, HyperConfig, HyperIr, TlsConfig, TlsProfile};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::type_def_reader::{
    parse_newtype_call, parse_resource_budget_call, parse_tagged_enum_call,
};
use std::collections::BTreeSet;

const KNOWN_HTTP_DECLS: &[&str] = &[
    "set",
    "tls",
    "enum",
    "newtype",
    "budget",
    "resource_budget",
];

const KNOWN_SET_KEYS: &[&str] = &[
    "bind",
    "port",
    "http_port",
    "https_port",
    "tls_domain",
    "http_idle_timeout_secs",
    "http1",
    "http2",
    "graceful_shutdown_secs",
    "max_header_bytes",
    "keep_alive_secs",
    "listener",
    "rust",
    "fips",
    "pqc",
];

const KNOWN_TLS_KWS: &[&str] = &["cert_env", "key_env"];

/// Parse and semantically validate an `http "name" do ... end` specification.
pub fn read(path: &str, source: &str) -> Result<HyperIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top_calls = parsed.top_level_calls()?;
    if top_calls.is_empty() {
        return Err(CompileError::new(format!(
            "{path}: expected a top-level `http \"name\" do ... end` declaration"
        )));
    }
    if top_calls.len() > 1 {
        return Err(bad_loc(
            path,
            source,
            &top_calls[1].loc,
            "E-SYNTAX",
            "expected a single top-level `http` declaration",
        ));
    }
    let root = &top_calls[0];
    if root.name != "http" {
        return Err(bad_suggest(
            path,
            source,
            &root.loc,
            "E-ROOT",
            format!("expected root keyword `http`, found `{}`", root.name),
            &root.name,
            ["http"],
        ));
    }
    let name = root
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &root.loc,
                "E-SYNTAX",
                "`http` requires a service name string",
            )
        })?;
    let version = root
        .kw_get("version")
        .and_then(prism_util::as_string)
        .unwrap_or_else(|| "0.1.0".to_string());

    let Some(ref root_block) = root.block else {
        return Err(bad_loc(
            path,
            source,
            &root.loc,
            "E-SYNTAX",
            format!("`http \"{name}\"` requires a `do ... end` block"),
        ));
    };

    let raw_calls = collect_block_call_nodes(root_block, &parsed.index, path, source)?;
    let mut children = Vec::with_capacity(raw_calls.len());
    for raw in &raw_calls {
        let dsl = DslCall::from_call(raw, &parsed.index, path, source)?;
        if !KNOWN_HTTP_DECLS.contains(&dsl.name.as_str()) {
            return Err(bad_suggest(
                path,
                source,
                &dsl.loc,
                "E-DECL",
                format!("unknown declaration `{}` inside `http`", dsl.name),
                &dsl.name,
                KNOWN_HTTP_DECLS.iter().copied(),
            ));
        }
        children.push(dsl);
    }

    let mut config = HyperConfig::default();
    let mut pure_dsl = false;
    let mut tagged_enums = Vec::new();
    let mut newtypes = Vec::new();
    let mut seen_types = BTreeSet::new();
    let mut resource_budget = None;

    for (raw, child) in raw_calls.iter().zip(children.iter()) {
        match child.name.as_str() {
            "set" => parse_set_call(path, source, child, &mut config, &mut pure_dsl)?,
            "tls" => {
                config.tls = parse_tls_call(path, source, child)?;
            }
            "enum" => {
                let spec = parse_tagged_enum_call(path, source, raw)?;
                if !seen_types.insert(spec.name.clone()) {
                    return Err(bad_loc(
                        path,
                        source,
                        &child.loc,
                        "E-DUP-TYPE",
                        format!("duplicate type declaration `{}`", spec.name),
                    ));
                }
                tagged_enums.push(spec);
            }
            "newtype" => {
                let spec = parse_newtype_call(path, source, raw)?;
                if !seen_types.insert(spec.name.clone()) {
                    return Err(bad_loc(
                        path,
                        source,
                        &child.loc,
                        "E-DUP-TYPE",
                        format!("duplicate type declaration `{}`", spec.name),
                    ));
                }
                newtypes.push(spec);
            }
            "budget" | "resource_budget" => {
                resource_budget = Some(parse_resource_budget_call(path, source, raw)?);
            }
            _ => {}
        }
    }

    if !config.http1 && !config.http2 {
        return Err(bad_loc(
            path,
            source,
            &root.loc,
            "E-HTTP-PROTO",
            "at least one of `http1` or `http2` must be enabled",
        ));
    }

    Ok(HyperIr {
        name,
        version,
        source: path.to_string(),
        pure_dsl,
        config,
        tagged_enums,
        newtypes,
        resource_budget,
    })
}

fn parse_set_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    config: &mut HyperConfig,
    pure_dsl: &mut bool,
) -> Result<(), CompileError> {
    let key = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(path, source, &call.loc, "E-SET", "`set` requires a setting key symbol")
        })?;
    let val = call.pos.get(1).ok_or_else(|| {
        bad_loc(
            path,
            source,
            &call.loc,
            "E-SET",
            format!("`set :{key}` requires a value argument"),
        )
    })?;
    match key.as_str() {
        "bind" => {
            let s = prism_util::as_string(val).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :bind` expects a string")
            })?;
            if s.trim().is_empty() {
                return Err(bad_loc(path, source, &val.location(), "E-SET", "`set :bind` cannot be empty"));
            }
            config.bind = s;
        }
        "port" => {
            config.port = parse_port_val(path, source, val, "port")?;
        }
        "http_port" => {
            config.http_port = Some(parse_port_val(path, source, val, "http_port")?);
        }
        "https_port" => {
            config.https_port = Some(parse_port_val(path, source, val, "https_port")?);
        }
        "tls_domain" => {
            let s = prism_util::as_string(val).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :tls_domain` expects a string")
            })?;
            let trimmed = s.trim();
            if !crate::ir::is_valid_tls_domain(trimmed) {
                return Err(bad_loc(
                    path,
                    source,
                    &val.location(),
                    "E-SET",
                    "`set :tls_domain` must be a valid hostname (ASCII alphanumeric, `-`, `.`; no scheme, port, path, or whitespace)",
                ));
            }
            config.tls_domain = Some(trimmed.to_string());
        }
        "http_idle_timeout_secs" => {
            config.http_idle_timeout_secs = Some(parse_nonneg_u64(path, source, val, "http_idle_timeout_secs")?);
        }
        "http1" => {
            config.http1 = prism_util::as_bool(val).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :http1` expects a boolean")
            })?;
        }
        "http2" => {
            config.http2 = prism_util::as_bool(val).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :http2` expects a boolean")
            })?;
        }
        "graceful_shutdown_secs" => {
            config.graceful_shutdown_secs = parse_nonneg_u64(path, source, val, "graceful_shutdown_secs")?;
        }
        "max_header_bytes" => {
            let n = prism_util::as_i64(val).ok_or_else(|| {
                bad_loc(
                    path,
                    source,
                    &val.location(),
                    "E-SET",
                    "`set :max_header_bytes` expects a positive integer",
                )
            })?;
            if n <= 0 {
                return Err(bad_loc(
                    path,
                    source,
                    &val.location(),
                    "E-SET",
                    "`set :max_header_bytes` must be > 0",
                ));
            }
            config.max_header_bytes = n as usize;
        }
        "keep_alive_secs" => {
            config.keep_alive_secs = parse_nonneg_u64(path, source, val, "keep_alive_secs")?;
        }
        "listener" => {
            let s = prism_util::as_string(val).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :listener` expects a string path")
            })?;
            if s.trim().is_empty() {
                return Err(bad_loc(path, source, &val.location(), "E-SET", "`set :listener` cannot be empty"));
            }
            config.custom_listener = Some(s);
        }
        "rust" => {
            let mode = prism_util::as_symbol_or_string(val).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :rust` expects `:none` or `:allowed`")
            })?;
            match mode.as_str() {
                "none" => *pure_dsl = true,
                "allowed" => *pure_dsl = false,
                _ => {
                    return Err(bad_suggest(
                        path,
                        source,
                        &val.location(),
                        "E-SET",
                        format!("invalid `:rust` setting `{mode}` (expected `:none` or `:allowed`)"),
                        &mode,
                        ["none", "allowed"],
                    ));
                }
            }
        }
        "fips" => {
            let mode = prism_util::as_symbol_or_string(val).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :fips` expects `:strict` or `:off`")
            })?;
            match mode.as_str() {
                "strict" => config.fips_strict = true,
                "off" => config.fips_strict = false,
                _ => {
                    return Err(bad_suggest(
                        path,
                        source,
                        &val.location(),
                        "E-SET",
                        format!("invalid `:fips` setting `{mode}` (expected `:strict` or `:off`)"),
                        &mode,
                        ["strict", "off"],
                    ));
                }
            }
        }
        "pqc" => {
            let mode = prism_util::as_symbol_or_string(val).ok_or_else(|| {
                bad_loc(path, source, &val.location(), "E-SET", "`set :pqc` expects `:strict` or `:off`")
            })?;
            match mode.as_str() {
                "strict" => config.pqc_strict = true,
                "off" => config.pqc_strict = false,
                _ => {
                    return Err(bad_suggest(
                        path,
                        source,
                        &val.location(),
                        "E-SET",
                        format!("invalid `:pqc` setting `{mode}` (expected `:strict` or `:off`)"),
                        &mode,
                        ["strict", "off"],
                    ));
                }
            }
        }
        _ => {
            return Err(bad_suggest(
                path,
                source,
                &call.pos[0].location(),
                "E-SET",
                format!("unknown `http` setting `:{key}`"),
                &key,
                KNOWN_SET_KEYS.iter().copied(),
            ));
        }
    }
    Ok(())
}

fn parse_port_val(
    path: &str,
    source: &str,
    val: &ruby_prism::Node<'_>,
    key: &str,
) -> Result<u16, CompileError> {
    let n = prism_util::as_i64(val).ok_or_else(|| {
        bad_loc(
            path,
            source,
            &val.location(),
            "E-PORT",
            format!("`set :{key}` expects an integer in 1..=65535"),
        )
    })?;
    if !(1..=65_535).contains(&n) {
        return Err(bad_loc(
            path,
            source,
            &val.location(),
            "E-PORT",
            format!("invalid TCP port `{n}`: expected 1..=65535"),
        ));
    }
    Ok(n as u16)
}

fn parse_nonneg_u64(
    path: &str,
    source: &str,
    val: &ruby_prism::Node<'_>,
    key: &str,
) -> Result<u64, CompileError> {
    let n = prism_util::as_i64(val).ok_or_else(|| {
        bad_loc(
            path,
            source,
            &val.location(),
            "E-SET",
            format!("`set :{key}` expects a non-negative integer"),
        )
    })?;
    if n < 0 {
        return Err(bad_loc(
            path,
            source,
            &val.location(),
            "E-SET",
            format!("`set :{key}` must be >= 0"),
        ));
    }
    Ok(n as u64)
}

fn parse_tls_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
) -> Result<TlsConfig, CompileError> {
    let raw_node = call.pos.first().ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-TLS", "`tls` requires a profile symbol (e.g. `:rustls_fips`)")
    })?;
    let raw_profile = prism_util::as_symbol_or_string(raw_node).ok_or_else(|| {
        bad_loc(path, source, &raw_node.location(), "E-TLS", "`tls` profile must be a symbol or string")
    })?;
    let profile = parse_tls_profile(&raw_profile).ok_or_else(|| {
        bad_suggest(
            path,
            source,
            &raw_node.location(),
            "E-TLS",
            format!("unknown TLS profile `:{raw_profile}`"),
            &raw_profile,
            TlsProfile::ALL_NAMES.iter().copied(),
        )
    })?;

    let mut cfg = TlsConfig {
        profile,
        ..TlsConfig::default()
    };
    for (k, kloc, vnode) in &call.kw {
        match k.as_str() {
            "cert_env" => {
                let s = prism_util::as_string(vnode).ok_or_else(|| {
                    bad_loc(path, source, &vnode.location(), "E-TLS", "`cert_env:` expects a string")
                })?;
                if s.trim().is_empty() {
                    return Err(bad_loc(path, source, &vnode.location(), "E-TLS", "`cert_env:` cannot be empty"));
                }
                cfg.cert_env = s;
            }
            "key_env" => {
                let s = prism_util::as_string(vnode).ok_or_else(|| {
                    bad_loc(path, source, &vnode.location(), "E-TLS", "`key_env:` expects a string")
                })?;
                if s.trim().is_empty() {
                    return Err(bad_loc(path, source, &vnode.location(), "E-TLS", "`key_env:` cannot be empty"));
                }
                cfg.key_env = s;
            }
            _ => {
                return Err(bad_suggest(
                    path,
                    source,
                    kloc,
                    "E-TLS",
                    format!("unknown `tls` option `{k}:`"),
                    k,
                    KNOWN_TLS_KWS.iter().copied(),
                ));
            }
        }
    }
    Ok(cfg)
}

fn collect_block_call_nodes<'a>(
    block: &ruby_prism::BlockNode<'a>,
    index: &LineIndex,
    path: &str,
    source: &'a str,
) -> Result<Vec<ruby_prism::CallNode<'a>>, CompileError> {
    let Some(body) = block.body() else {
        return Ok(Vec::new());
    };
    let Some(stmts) = body.as_statements_node() else {
        let span = prism_util::node_token_span(index, source, &body.location());
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            path,
            span,
            "E-SYNTAX",
            "expected a list of DSL calls inside `http` block",
        )));
    };
    let mut out = Vec::new();
    for node in stmts.body().iter() {
        let Some(call) = node.as_call_node() else {
            let span = prism_util::node_token_span(index, source, &node.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                path,
                span,
                "E-SYNTAX",
                "expected a DSL call statement",
            )));
        };
        out.push(call);
    }
    Ok(out)
}

fn bad_loc(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    let (s, e) = prism_util::loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, None, std::iter::empty::<&str>())
}

fn bad_suggest<'a, I>(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
    word: &str,
    candidates: I,
) -> CompileError
where
    I: IntoIterator<Item = &'a str>,
{
    let (s, e) = prism_util::loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, Some(word), candidates)
}
