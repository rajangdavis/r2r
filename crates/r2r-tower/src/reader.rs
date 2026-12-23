use crate::ir::{LayerKind, TowerIr, TowerLayerSpec};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::effects::normalize_effects;
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::reflect::Effect;
use r2r_core::type_def_reader::{parse_effects_value, parse_resource_budget_call};
use std::collections::{BTreeMap, BTreeSet};

const KNOWN_MIDDLEWARE_DECLS: &[&str] = &["set", "use_layer", "budget", "resource_budget", "effects"];
const KNOWN_SET_KEYS: &[&str] = &["rust", "fips", "pqc", "force_ssl"];
const KNOWN_LAYER_OPTIONS: &[&str] = &[
    "security_headers", "cache_mb", "enabled", "secs", "max", "per_sec",
    "origins", "csp", "hsts_secs", "header", "cookie", "effects",
    "host", "status", "skip_paths", "secret_env",
    "etag", "vary_accept", "preload", "refresh_cookies", "session_cookie", "except", "version", "revision", "gzip_level",
];

/// Parse a single layer declaration (`use_layer :kind, ...` or shorthand `kind ...`).
/// Reusable library entrypoint for composable web domains such as `r2r-axum`.
pub fn parse_layer_call(
    path: &str,
    source: &str,
    call: &ruby_prism::CallNode<'_>,
) -> Result<TowerLayerSpec, CompileError> {
    let index = LineIndex::new(source);
    let dsl = DslCall::from_call(call, &index, path, source)?;
    if dsl.block.is_some() {
        return Err(bad_loc(path, source, &dsl.loc, "E-LAYER", "middleware layer calls do not accept a `do ... end` block"));
    }

    let (raw_kind, kind_loc) = if dsl.name == "use_layer" {
        let first = dsl.pos.first().ok_or_else(|| {
            bad_loc(path, source, &dsl.loc, "E-LAYER", "`use_layer` requires a layer kind symbol (e.g. `:trace`)")
        })?;
        if dsl.pos.len() > 1 {
            return Err(bad_loc(path, source, &dsl.pos[1].location(), "E-LAYER", "`use_layer` accepts one layer kind symbol plus keyword options"));
        }
        let sym = prism_util::as_symbol_or_string(first).ok_or_else(|| {
            bad_loc(path, source, &first.location(), "E-LAYER", "`use_layer` layer kind must be a symbol or string")
        })?;
        (sym, first.location())
    } else {
        if !dsl.pos.is_empty() {
            return Err(bad_loc(path, source, &dsl.pos[0].location(), "E-LAYER", format!("layer `{}` expects keyword options only", dsl.name)));
        }
        (dsl.name.clone(), dsl.loc)
    };

    let (byte_start, _) = prism_util::loc_byte_range(source, &kind_loc);
    let line = index.line_col(source, byte_start).0;

    let kind = LayerKind::from_dsl(&raw_kind).ok_or_else(|| {
        bad_suggest(path, source, &kind_loc, "E-LAYER", format!("unknown middleware layer `:{raw_kind}`"), &raw_kind, LayerKind::ALL_NAMES.iter().copied())
    })?;

    let mut options = BTreeMap::new();
    for (key, kloc, vnode) in &dsl.kw {
        parse_layer_option(path, source, kind, key, kloc, vnode, &mut options)?;
    }
    Ok(TowerLayerSpec { kind, line, options })
}

/// Validate an ordered middleware layer pipeline (duplicate checks + option bounds).
pub fn validate_layers(
    path: &str,
    _source: &str,
    layers: &[TowerLayerSpec],
) -> Result<(), CompileError> {
    let mut seen = BTreeSet::new();
    for layer in layers {
        if !seen.insert(layer.kind) {
            let code = if layer.kind == LayerKind::CanonicalHost {
                "E-TOWER-CANONICAL-HOST"
            } else {
                "E-DUP-LAYER"
            };
            return Err(err_at_line(path, layer.line, code, format!("duplicate non-stackable middleware layer `:{}`", layer.kind.as_dsl())));
        }
        validate_layer_bounds(path, layer)?;
        if layer.kind == LayerKind::CanonicalHost {
            validate_canonical_host(path, layer)?;
        }
    }
    Ok(())
}

/// Parse and semantically validate a `middleware "name" do ... end` specification.
pub fn read(path: &str, source: &str) -> Result<TowerIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top_calls = parsed.top_level_calls()?;
    if top_calls.is_empty() {
        return Err(CompileError::new(format!("{path}: expected a top-level `middleware \"name\" do ... end` declaration")));
    }
    if top_calls.len() > 1 {
        return Err(bad_loc(path, source, &top_calls[1].loc, "E-SYNTAX", "expected a single top-level `middleware` declaration"));
    }
    let root = &top_calls[0];
    if root.name != "middleware" {
        return Err(bad_suggest(path, source, &root.loc, "E-ROOT", format!("expected root keyword `middleware`, found `{}`", root.name), &root.name, ["middleware"]));
    }
    let name = root
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| bad_loc(path, source, &root.loc, "E-SYNTAX", "`middleware` requires a pipeline name string"))?;
    let version = root
        .kw_get("version")
        .and_then(prism_util::as_string)
        .unwrap_or_else(|| "0.1.0".to_string());
    let mut declared_effects: Option<Vec<Effect>> = match root.kw_get("effects") {
        Some(node) => Some(normalize_effects(parse_effects_value(path, source, node)?)),
        None => None,
    };
    let Some(ref root_block) = root.block else {
        return Err(bad_loc(path, source, &root.loc, "E-SYNTAX", format!("`middleware \"{name}\"` requires a `do ... end` block")));
    };

    let raw_calls = collect_block_call_nodes(root_block, &parsed.index, path, source)?;
    let (mut pure_dsl, mut fips_strict, mut pqc_strict, mut force_ssl) = (false, false, false, false);
    let mut layers = Vec::new();
    let mut resource_budget = None;

    for raw in &raw_calls {
        let dsl = DslCall::from_call(raw, &parsed.index, path, source)?;
        match dsl.name.as_str() {
            "set" => parse_set_call(path, source, &dsl, &mut pure_dsl, &mut fips_strict, &mut pqc_strict, &mut force_ssl)?,
            "use_layer" => layers.push(parse_layer_call(path, source, raw)?),
            "budget" | "resource_budget" => resource_budget = Some(parse_resource_budget_call(path, source, raw)?),
            "effects" => {
                let node = dsl.pos.first().ok_or_else(|| bad_loc(path, source, &dsl.loc, "E-EFFECTS", "`effects` requires an effect symbol or array"))?;
                declared_effects = Some(normalize_effects(parse_effects_value(path, source, node)?));
            }
            other if LayerKind::from_dsl(other).is_some() => layers.push(parse_layer_call(path, source, raw)?),
            _ => {
                let cands = KNOWN_MIDDLEWARE_DECLS.iter().copied().chain(LayerKind::ALL_NAMES.iter().copied());
                return Err(bad_suggest(path, source, &dsl.loc, "E-DECL", format!("unknown declaration `{}` inside `middleware`", dsl.name), &dsl.name, cands));
            }
        }
    }

    validate_layers(path, source, &layers)?;
    Ok(TowerIr {
        name,
        version,
        source: path.to_string(),
        pure_dsl,
        fips_strict,
        pqc_strict,
        force_ssl,
        layers,
        declared_effects,
        resource_budget,
    })
}

fn parse_set_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    pure_dsl: &mut bool,
    fips_strict: &mut bool,
    pqc_strict: &mut bool,
    force_ssl: &mut bool,
) -> Result<(), CompileError> {
    let key = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| bad_loc(path, source, &call.loc, "E-SET", "`set` requires a setting key symbol"))?;
    let val = call.pos.get(1).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-SET", format!("`set :{key}` requires a value argument"))
    })?;
    match key.as_str() {
        "rust" => *pure_dsl = parse_mode_toggle(path, source, val, "rust", "none", "allowed")?,
        "fips" => *fips_strict = parse_mode_toggle(path, source, val, "fips", "strict", "off")?,
        "pqc" => *pqc_strict = parse_mode_toggle(path, source, val, "pqc", "strict", "off")?,
        "force_ssl" => {
            *force_ssl = prism_util::as_bool(val).ok_or_else(|| bad_loc(path, source, &val.location(), "E-SET", "`set :force_ssl` expects a boolean"))?;
        }
        _ => {
            return Err(bad_suggest(path, source, &call.pos[0].location(), "E-SET", format!("unknown `middleware` setting `:{key}`"), &key, KNOWN_SET_KEYS.iter().copied()));
        }
    }
    Ok(())
}

fn parse_mode_toggle(
    path: &str,
    source: &str,
    val: &ruby_prism::Node<'_>,
    setting: &str,
    on_val: &str,
    off_val: &str,
) -> Result<bool, CompileError> {
    let mode = prism_util::as_symbol_or_string(val).ok_or_else(|| {
        bad_loc(path, source, &val.location(), "E-SET", format!("`set :{setting}` expects `:{on_val}` or `:{off_val}`"))
    })?;
    if mode == on_val {
        Ok(true)
    } else if mode == off_val {
        Ok(false)
    } else {
        Err(bad_suggest(path, source, &val.location(), "E-SET", format!("invalid `:{setting}` setting `{mode}` (expected `:{on_val}` or `:{off_val}`)"), &mode, [on_val, off_val]))
    }
}

fn parse_layer_option(
    path: &str,
    source: &str,
    kind: LayerKind,
    key: &str,
    kloc: &ruby_prism::Location<'_>,
    vnode: &ruby_prism::Node<'_>,
    options: &mut BTreeMap<String, String>,
) -> Result<(), CompileError> {
    if kind == LayerKind::CanonicalHost {
        return parse_canonical_host_option(path, source, key, kloc, vnode, options);
    }
    match key {
        "security_headers" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::RackDefaults, LayerKind::SecurityHeaders])?;
            let b = prism_util::as_bool(vnode).ok_or_else(|| bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", "`security_headers:` expects a boolean"))?;
            options.insert(key.to_string(), b.to_string());
        }
        "cache_mb" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::Front])?;
            let n = parse_bounded_int(path, source, vnode, key, 0)?;
            options.insert(key.to_string(), n.to_string());
        }
        "gzip_level" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::Front, LayerKind::Compression])?;
            let n = prism_util::as_i64(vnode).filter(|&v| (0..=9).contains(&v)).ok_or_else(|| bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", "`gzip_level:` expects an integer between 0 and 9"))?;
            options.insert(key.to_string(), n.to_string());
        }
        "enabled" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::Front])?;
            let value = match prism_util::as_bool(vnode) {
                Some(flag) => flag.to_string(),
                None => {
                    let name = prism_util::as_symbol_or_string(vnode)
                        .filter(|raw| !raw.trim().is_empty())
                        .ok_or_else(|| bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", "`enabled:` expects a boolean or a setting symbol such as `:front`"))?;
                    format!("setting:{}", name.trim())
                }
            };
            options.insert(key.to_string(), value);
        }
        "secs" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::Timeout])?;
            let n = parse_bounded_int(path, source, vnode, key, 1)?;
            options.insert(key.to_string(), n.to_string());
        }
        "max" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::ConcurrencyLimit])?;
            let n = parse_bounded_int(path, source, vnode, key, 1)?;
            options.insert(key.to_string(), n.to_string());
        }
        "per_sec" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::RateLimit])?;
            let n = parse_bounded_int(path, source, vnode, key, 1)?;
            options.insert(key.to_string(), n.to_string());
        }
        "hsts_secs" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::SecurityHeaders, LayerKind::RackDefaults])?;
            let n = parse_bounded_int(path, source, vnode, key, 0)?;
            options.insert(key.to_string(), n.to_string());
        }
        "origins" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::Cors])?;
            let origins = prism_util::as_string_array(vnode)
                .or_else(|| prism_util::as_string(vnode).map(|s| vec![s]))
                .ok_or_else(|| bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", "`origins:` expects a string or array of origin strings"))?;
            if origins.is_empty() {
                return Err(bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", "`origins:` cannot be empty"));
            }
            options.insert(key.to_string(), origins.join(","));
        }
        "csp" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::SecurityHeaders, LayerKind::RackDefaults])?;
            let s = parse_non_empty_str(path, source, vnode, key)?;
            options.insert(key.to_string(), s);
        }
        "header" | "cookie" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::RequestId, LayerKind::Csrf])?;
            let s = parse_non_empty_str(path, source, vnode, key)?;
            options.insert(key.to_string(), s);
        }
        "secret_env" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::Csrf])?;
            let s = parse_non_empty_str(path, source, vnode, key)?;
            options.insert(key.to_string(), s);
        }
        "skip_paths" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::CanonicalHost, LayerKind::FetchMetadata, LayerKind::Csrf])?;
            let s = prism_util::as_string_array(vnode)
                .map(|v| v.join(","))
                .or_else(|| prism_util::as_string(vnode))
                .ok_or_else(|| bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", "`skip_paths:` expects a comma-separated path string"))?;
            options.insert(key.to_string(), s);
        }
        "effects" => {
            let effs = normalize_effects(parse_effects_value(path, source, vnode)?);
            let joined = effs.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
            options.insert(key.to_string(), joined);
        }
        "etag" | "vary_accept" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::RackDefaults])?;
            let b = prism_util::as_bool(vnode).ok_or_else(|| bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", format!("`{key}:` expects a boolean")))?;
            options.insert(key.to_string(), b.to_string());
        }
        "preload" | "refresh_cookies" | "except" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::RackDefaults])?;
            let items = parse_string_array_opt(path, source, vnode, key)?;
            options.insert(key.to_string(), items.join(","));
        }
        "session_cookie" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::RackDefaults])?;
            let s = parse_non_empty_str(path, source, vnode, key)?;
            options.insert(key.to_string(), s);
        }
        "version" | "revision" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::RackDefaults])?;
            let s = prism_util::as_symbol_or_string(vnode).ok_or_else(|| bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", format!("`{key}:` expects a symbol or string")))?;
            options.insert(key.to_string(), s);
        }
        "host" | "status" => {
            require_kind(path, source, kloc, key, kind, &[LayerKind::CanonicalHost])?;
        }
        _ => {
            return Err(bad_suggest(path, source, kloc, "E-LAYER-OPT", format!("unknown option `{key}:` on layer `:{}`", kind.as_dsl()), key, KNOWN_LAYER_OPTIONS.iter().copied()));
        }
    }
    Ok(())
}

fn require_kind(
    path: &str,
    source: &str,
    kloc: &ruby_prism::Location<'_>,
    key: &str,
    kind: LayerKind,
    allowed: &[LayerKind],
) -> Result<(), CompileError> {
    if allowed.contains(&kind) {
        Ok(())
    } else {
        Err(bad_loc(path, source, kloc, "E-LAYER-OPT", format!("`{key}:` is not valid on `:{}`", kind.as_dsl())))
    }
}

fn parse_bounded_int(
    path: &str,
    source: &str,
    vnode: &ruby_prism::Node<'_>,
    key: &str,
    min: i64,
) -> Result<i64, CompileError> {
    let n = prism_util::as_i64(vnode).ok_or_else(|| {
        bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", format!("`{key}:` expects an integer"))
    })?;
    if n < min {
        return Err(bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", format!("`{key}:` must be >= {min}")));
    }
    Ok(n)
}

fn parse_string_array_opt(
    path: &str,
    source: &str,
    vnode: &ruby_prism::Node<'_>,
    key: &str,
) -> Result<Vec<String>, CompileError> {
    let items = prism_util::as_string_array(vnode).ok_or_else(|| {
        bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", format!("`{key}:` expects an array of strings"))
    })?;
    if items.iter().any(|s| s.trim().is_empty()) {
        return Err(bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", format!("`{key}:` entries cannot be empty")));
    }
    Ok(items)
}

fn parse_non_empty_str(
    path: &str,
    source: &str,
    vnode: &ruby_prism::Node<'_>,
    key: &str,
) -> Result<String, CompileError> {
    let s = prism_util::as_string(vnode).ok_or_else(|| {
        bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", format!("`{key}:` expects a string"))
    })?;
    if s.trim().is_empty() {
        return Err(bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", format!("`{key}:` cannot be empty")));
    }
    Ok(s)
}

fn parse_canonical_host_option(
    path: &str,
    source: &str,
    key: &str,
    kloc: &ruby_prism::Location<'_>,
    vnode: &ruby_prism::Node<'_>,
    options: &mut BTreeMap<String, String>,
) -> Result<(), CompileError> {
    match key {
        "host" => {
            let s = prism_util::as_string(vnode).ok_or_else(|| {
                bad_loc(path, source, &vnode.location(), "E-TOWER-CANONICAL-HOST", "`canonical_host` `host:` expects a string")
            })?;
            options.insert(key.to_string(), s);
        }
        "status" => {
            let s = prism_util::as_i64(vnode)
                .map(|n| n.to_string())
                .or_else(|| prism_util::as_string(vnode))
                .ok_or_else(|| {
                    bad_loc(path, source, &vnode.location(), "E-TOWER-CANONICAL-HOST", "`canonical_host` `status:` expects 301 or 308")
                })?;
            options.insert(key.to_string(), s);
        }
        "skip_paths" => {
            let s = prism_util::as_string_array(vnode)
                .map(|v| v.join(","))
                .or_else(|| prism_util::as_string(vnode))
                .ok_or_else(|| {
                    bad_loc(path, source, &vnode.location(), "E-TOWER-CANONICAL-HOST", "`canonical_host` `skip_paths:` expects a comma-separated path string")
                })?;
            options.insert(key.to_string(), s);
        }
        _ => {
            return Err(bad_suggest(
                path,
                source,
                kloc,
                "E-TOWER-CANONICAL-HOST",
                format!("unknown option `{key}:` on layer `:canonical_host`"),
                key,
                ["host", "status", "skip_paths"],
            ));
        }
    }
    Ok(())
}

fn validate_canonical_host(path: &str, layer: &TowerLayerSpec) -> Result<(), CompileError> {
    const CODE: &str = "E-TOWER-CANONICAL-HOST";
    for key in layer.options.keys() {
        if !matches!(key.as_str(), "host" | "status" | "skip_paths") {
            return Err(err_at_line(path, layer.line, CODE, format!("unknown option `{key}:` on `:canonical_host` (only `host`, `status`, `skip_paths` are allowed)")));
        }
    }
    let raw_host = layer.options.get("host").ok_or_else(|| {
        err_at_line(path, layer.line, CODE, "`:canonical_host` requires a `host:` option")
    })?;
    let host = raw_host.trim();
    if host.is_empty() {
        return Err(err_at_line(path, layer.line, CODE, "`:canonical_host` `host:` cannot be empty"));
    }
    if host.contains("://") {
        return Err(err_at_line(path, layer.line, CODE, format!("`:canonical_host` `host:` must not include a URL scheme (`{host}`)")));
    }
    if host.contains('/') {
        return Err(err_at_line(path, layer.line, CODE, format!("`:canonical_host` `host:` must not include `/` (`{host}`)")));
    }
    if host.contains(':') {
        return Err(err_at_line(path, layer.line, CODE, format!("`:canonical_host` `host:` must not include a port `:` (`{host}`)")));
    }
    if host.chars().any(char::is_whitespace) {
        return Err(err_at_line(path, layer.line, CODE, format!("`:canonical_host` `host:` must not contain whitespace (`{host}`)")));
    }
    if host.starts_with('.') || host.ends_with('.') || host.starts_with('-') || host.ends_with('-') {
        return Err(err_at_line(path, layer.line, CODE, format!("`:canonical_host` `host:` must not start or end with `.` or `-` (`{host}`)")));
    }
    if host.contains("..") {
        return Err(err_at_line(path, layer.line, CODE, format!("`:canonical_host` `host:` must not contain empty labels `..` (`{host}`)")));
    }
    if !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        return Err(err_at_line(path, layer.line, CODE, format!("`:canonical_host` `host:` contains invalid characters; only `[A-Za-z0-9.-]` are allowed (`{host}`)")));
    }
    if host.split('.').any(|label| label.is_empty() || label.starts_with('-') || label.ends_with('-')) {
        return Err(err_at_line(path, layer.line, CODE, format!("`:canonical_host` `host:` labels must not start or end with `-` (`{host}`)")));
    }
    if let Some(status) = layer.options.get("status") {
        if !matches!(status.trim(), "301" | "308") {
            return Err(err_at_line(path, layer.line, CODE, format!("`:canonical_host` `status:` must be 301 or 308 (got `{status}`)")));
        }
    }
    if let Some(skip_raw) = layer.options.get("skip_paths") {
        validate_skip_paths(path, layer.line, CODE, layer.kind.as_dsl(), skip_raw)?;
    }
    Ok(())
}

fn validate_skip_paths(path: &str, line: usize, code: &str, kind: &str, skip_raw: &str) -> Result<(), CompileError> {
    let entries: Vec<&str> = skip_raw.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if entries.is_empty() {
        return Err(err_at_line(path, line, code, format!("`:{kind}` `skip_paths:` cannot be empty")));
    }
    for entry in entries {
        if !entry.starts_with('/') {
            return Err(err_at_line(path, line, code, format!("`:{kind}` `skip_paths:` entry `{entry}` must start with `/`")));
        }
    }
    Ok(())
}

fn validate_layer_bounds(path: &str, layer: &TowerLayerSpec) -> Result<(), CompileError> {
    for (key, min) in [("secs", 1_i64), ("max", 1), ("per_sec", 1), ("cache_mb", 0), ("hsts_secs", 0)] {
        if let Some(raw) = layer.options.get(key) {
            let n: i64 = raw.parse().map_err(|_| {
                err_at_line(path, layer.line, "E-LAYER-OPT", format!("`{key}:` must be an integer"))
            })?;
            if n < min {
                return Err(err_at_line(path, layer.line, "E-LAYER-OPT", format!("`{key}:` must be >= {min}")));
            }
        }
    }
    if layer.options.get("gzip_level").is_some_and(|raw| !matches!(raw.parse::<u32>(), Ok(0..=9))) {
        return Err(err_at_line(path, layer.line, "E-LAYER-OPT", "`gzip_level:` expects an integer between 0 and 9"));
    }
    if matches!(layer.kind, LayerKind::FetchMetadata | LayerKind::Csrf) {
        if let Some(skip_raw) = layer.options.get("skip_paths") {
            validate_skip_paths(path, layer.line, "E-LAYER-OPT", layer.kind.as_dsl(), skip_raw)?;
        }
    }
    if layer.kind == LayerKind::Csrf {
        if let Some(env_name) = layer.options.get("secret_env") {
            if env_name.trim().is_empty() {
                return Err(err_at_line(path, layer.line, "E-LAYER-OPT", "`secret_env:` cannot be empty"));
            }
        }
    }
    Ok(())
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
        return Err(CompileError::from_diagnostic(Diagnostic::at(path, span, "E-SYNTAX", "expected a list of DSL calls inside `middleware` block")));
    };
    let mut out = Vec::new();
    for node in stmts.body().iter() {
        let Some(call) = node.as_call_node() else {
            let span = prism_util::node_token_span(index, source, &node.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(path, span, "E-SYNTAX", "expected a DSL call statement")));
        };
        out.push(call);
    }
    Ok(out)
}

fn err_at_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    let l = line.max(1);
    CompileError::from_diagnostic(Diagnostic::at(
        path,
        Span { line: l, col: 1, end_line: l, end_col: 1 },
        code,
        msg,
    ))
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
