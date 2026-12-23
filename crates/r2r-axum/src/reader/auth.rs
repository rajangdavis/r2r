use crate::ir::{AxumIr, SettingSpec};
use crate::ir_auth::{
    AuthSpec, ControllerAuthGuard, CredentialsSpec, KeyEpochSpec, OAuth2Spec, PasskeySpec,
    PrincipalSpec, RateLimitSpec, RoleSpec, RouteAuthGuard, ScopeSpec,
};
use crate::reader::decl::{bad_loc, bad_suggest};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::ScalarType;
use std::collections::BTreeSet;
use std::path::{Component, Path};

const AUTH_DIRECTIVES: &[&str] = &[
    "kernel", "principal", "scope", "role", "key_epoch", "token_ttl", "rate_limit",
    "oauth2", "passkey", "stdio_auth", "audit",
];

fn line_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(
        path, Span { line, col: 1, end_line: line, end_col: 1 }, code, msg,
    ))
}

fn req_str(path: &str, src: &str, v: &ruby_prism::Node<'_>, code: &str, label: &str) -> Result<String, CompileError> {
    prism_util::as_string(v).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| bad_loc(path, src, &v.location(), code, format!("`{label}` expects a non-empty string")))
}

fn req_sym(path: &str, src: &str, v: &ruby_prism::Node<'_>, code: &str, label: &str) -> Result<String, CompileError> {
    prism_util::as_symbol_or_string(v).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| bad_loc(path, src, &v.location(), code, format!("`{label}` expects a non-empty symbol or string")))
}

fn req_bool(path: &str, src: &str, v: &ruby_prism::Node<'_>, code: &str, label: &str) -> Result<bool, CompileError> {
    prism_util::as_bool(v)
        .ok_or_else(|| bad_loc(path, src, &v.location(), code, format!("`{label}` expects a boolean")))
}

fn req_pos_u32(path: &str, src: &str, v: &ruby_prism::Node<'_>, code: &str, label: &str) -> Result<u32, CompileError> {
    let n = prism_util::as_i64(v).ok_or_else(|| bad_loc(path, src, &v.location(), code, format!("`{label}` expects a positive integer")))?;
    if n <= 0 || n > u32::MAX as i64 {
        return Err(bad_loc(path, src, &v.location(), code, format!("`{label}` must be > 0 (got `{n}`)")));
    }
    Ok(n as u32)
}

fn parse_sym_list(path: &str, src: &str, node: &ruby_prism::Node<'_>, code: &str, label: &str) -> Result<Vec<String>, CompileError> {
    if let Some(s) = prism_util::as_symbol_or_string(node) {
        if s.trim().is_empty() { return Err(bad_loc(path, src, &node.location(), code, format!("`{label}` cannot be empty"))); }
        return Ok(vec![s]);
    }
    if let Some(arr) = node.as_array_node() {
        let mut out = Vec::new();
        for elem in arr.elements().iter() {
            out.push(req_sym(path, src, &elem, code, label)?);
        }
        return Ok(out);
    }
    Err(bad_loc(path, src, &node.location(), code, format!("`{label}` expects a symbol, string, or array of symbols")))
}

fn parse_scalar_type(path: &str, src: &str, v: &ruby_prism::Node<'_>, code: &str) -> Result<ScalarType, CompileError> {
    let raw = req_sym(path, src, v, code, "type:")?;
    if raw == "int" { return Ok(ScalarType::I64); }
    ScalarType::from_dsl(&raw).ok_or_else(|| {
        bad_suggest(path, src, &v.location(), code, format!("unsupported type `:{raw}`"), &raw, ["string", "int", "i64", "i32", "f64", "bool"])
    })
}

fn validate_creds_rel_path(path: &str, src: &str, loc: &ruby_prism::Location<'_>, rel: &str, label: &str) -> Result<(), CompileError> {
    if rel.trim().is_empty() {
        return Err(bad_loc(path, src, loc, "E-CREDS-PATH", format!("`{label}` path cannot be empty")));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(bad_loc(path, src, loc, "E-CREDS-PATH", format!("`{label}` path `{rel}` must be relative (absolute paths are refused)")));
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return Err(bad_loc(path, src, loc, "E-CREDS-PATH", format!("`{label}` path `{rel}` must not escape project root")));
        }
    }
    Ok(())
}

/// Parse an `auth do ... end` block into `AuthSpec`.
pub fn parse_auth_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<AuthSpec, CompileError> {
    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-AUTH-SYNTAX", "`auth` requires a `do ... end` block"));
    };
    let mut spec = AuthSpec { line: prism_util::node_span(index, source, &call.loc).line, ..AuthSpec::default() };
    let mut pending_scopes: Vec<(String, Option<u8>, usize)> = Vec::new();
    let mut seen_scopes: BTreeSet<String> = BTreeSet::new();
    let mut used_bits: BTreeSet<u8> = BTreeSet::new();
    let mut pending_roles: Vec<(String, Vec<String>, usize)> = Vec::new();
    let mut seen_roles: BTreeSet<String> = BTreeSet::new();

    for child in &prism_util::block_children(block, index, path, source)? {
        let cline = prism_util::node_span(index, source, &child.loc).line;
        match child.name.as_str() {
            "kernel" => {
                let kname = child.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| bad_loc(path, source, &child.loc, "E-AUTH-KERNEL", "`kernel` requires a part name symbol"))?;
                for (k, kloc, v) in &child.kw {
                    match k.as_str() {
                        "over" => {
                            let t = req_sym(path, source, v, "E-AUTH-KERNEL-TRANSPORT", "over:")?;
                            if t != "direct" {
                                return Err(bad_loc(path, source, &v.location(), "E-AUTH-KERNEL-TRANSPORT", format!("auth `kernel` only supports `over: :direct` (got `:{t}`)")));
                            }
                        }
                        other => return Err(bad_suggest(path, source, kloc, "E-AUTH-KERNEL", format!("unknown `kernel` option `{other}:`"), other, ["over"])),
                    }
                }
                spec.kernel_part = Some(kname);
            }
            "principal" => {
                let pname = child.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| bad_loc(path, source, &child.loc, "E-AUTH-PRINCIPAL", "`principal` requires a name symbol"))?;
                let (mut id_type, mut claims) = ("i64".to_string(), Vec::new());
                for (k, kloc, v) in &child.kw {
                    match k.as_str() {
                        "id" => {
                            let raw = req_sym(path, source, v, "E-AUTH-PRINCIPAL", "id:")?;
                            id_type = match raw.as_str() {
                                "i64" | "int" => "i64".to_string(),
                                "string" => "string".to_string(),
                                _ => return Err(bad_suggest(path, source, &v.location(), "E-AUTH-PRINCIPAL", format!("unsupported principal `id: :{raw}` (expected `:i64` or `:string`)"), &raw, ["i64", "string"])),
                            };
                        }
                        "claims" => claims = parse_sym_list(path, source, v, "E-AUTH-PRINCIPAL", "claims:")?,
                        other => return Err(bad_suggest(path, source, kloc, "E-AUTH-PRINCIPAL", format!("unknown `principal` option `{other}:`"), other, ["id", "claims"])),
                    }
                }
                spec.principal = Some(PrincipalSpec { name: pname, id_type, claims, line: cline });
            }
            "scope" => {
                let sname = child.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| bad_loc(path, source, &child.loc, "E-AUTH-SCOPE", "`scope` requires a scope name symbol"))?;
                if !seen_scopes.insert(sname.clone()) {
                    return Err(bad_loc(path, source, &child.loc, "E-AUTH-DUP-SCOPE", format!("duplicate auth scope `:{sname}`")));
                }
                let mut opt_bit = None;
                for (k, kloc, v) in &child.kw {
                    match k.as_str() {
                        "bit" => {
                            let raw_bit = prism_util::as_i64(v).ok_or_else(|| bad_loc(path, source, &v.location(), "E-AUTH-SCOPE-BIT", "`scope bit:` expects an integer in 0..=63"))?;
                            if !(0..64).contains(&raw_bit) {
                                return Err(bad_loc(path, source, &v.location(), "E-AUTH-SCOPE-BIT", format!("scope `:{sname}` bit `{raw_bit}` out of range (must be 0..=63)")));
                            }
                            let b = raw_bit as u8;
                            if !used_bits.insert(b) {
                                return Err(bad_loc(path, source, &v.location(), "E-AUTH-DUP-SCOPE", format!("duplicate auth scope bit `{b}` on scope `:{sname}`")));
                            }
                            opt_bit = Some(b);
                        }
                        other => return Err(bad_suggest(path, source, kloc, "E-AUTH-SCOPE", format!("unknown `scope` option `{other}:`"), other, ["bit"])),
                    }
                }
                pending_scopes.push((sname, opt_bit, cline));
            }
            "role" => {
                let rname = child.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| bad_loc(path, source, &child.loc, "E-AUTH-ROLE", "`role` requires a role name symbol"))?;
                if !seen_roles.insert(rname.clone()) {
                    return Err(bad_loc(path, source, &child.loc, "E-AUTH-DUP-ROLE", format!("duplicate auth role `:{rname}`")));
                }
                let mut rscopes = Vec::new();
                for (k, kloc, v) in &child.kw {
                    match k.as_str() {
                        "scopes" => rscopes = parse_sym_list(path, source, v, "E-AUTH-ROLE", "scopes:")?,
                        other => return Err(bad_suggest(path, source, kloc, "E-AUTH-ROLE", format!("unknown `role` option `{other}:`"), other, ["scopes"])),
                    }
                }
                pending_roles.push((rname, rscopes, cline));
            }
            "key_epoch" => {
                let mut ke = KeyEpochSpec::default();
                for (k, kloc, v) in &child.kw {
                    match k.as_str() {
                        "current" => ke.current = req_pos_u32(path, source, v, "E-AUTH-KEY-EPOCH", "key_epoch current:")?,
                        "accept_previous" => ke.accept_previous = req_bool(path, source, v, "E-AUTH-KEY-EPOCH", "accept_previous:")?,
                        "secret_env" => ke.secret_env = req_str(path, source, v, "E-AUTH-KEY-EPOCH", "secret_env:")?,
                        other => return Err(bad_suggest(path, source, kloc, "E-AUTH-KEY-EPOCH", format!("unknown `key_epoch` option `{other}:`"), other, ["current", "accept_previous", "secret_env"])),
                    }
                }
                spec.key_epoch = ke;
            }
            "token_ttl" => {
                let secs = child.pos.first().and_then(|n| {
                    prism_util::as_i64(n).or_else(|| r2r_core::parse_duration_node(n).ok().flatten().and_then(|d| d.secs_exact()))
                }).ok_or_else(|| bad_loc(path, source, &child.loc, "E-AUTH-TOKEN-TTL", "`token_ttl` requires a positive integer number of seconds or duration literal"))?;
                if secs <= 0 {
                    return Err(bad_loc(path, source, &child.loc, "E-AUTH-TOKEN-TTL", format!("`token_ttl` must be > 0 (got `{secs}`)")));
                }
                spec.token_ttl_secs = secs as u64;
            }
            "rate_limit" => {
                let (mut burst, mut refill) = (None, None);
                for (k, kloc, v) in &child.kw {
                    match k.as_str() {
                        "burst" => burst = Some(req_pos_u32(path, source, v, "E-AUTH-RATE-LIMIT", "rate_limit burst:")?),
                        "refill_per_sec" => refill = Some(req_pos_u32(path, source, v, "E-AUTH-RATE-LIMIT", "rate_limit refill_per_sec:")?),
                        other => return Err(bad_suggest(path, source, kloc, "E-AUTH-RATE-LIMIT", format!("unknown `rate_limit` option `{other}:`"), other, ["burst", "refill_per_sec"])),
                    }
                }
                let b = burst.ok_or_else(|| bad_loc(path, source, &child.loc, "E-AUTH-RATE-LIMIT", "`rate_limit` requires `burst:`"))?;
                let r = refill.ok_or_else(|| bad_loc(path, source, &child.loc, "E-AUTH-RATE-LIMIT", "`rate_limit` requires `refill_per_sec:`"))?;
                spec.rate_limit = Some(RateLimitSpec { burst: b, refill_per_sec: r });
            }
            "oauth2" => spec.oauth2 = Some(parse_oauth2_call(path, source, child)?),
            "passkey" => spec.passkey = Some(parse_passkey_call(path, source, child)?),
            "stdio_auth" => {}
            "audit" => {
                let fmt = child.pos.first().and_then(prism_util::as_symbol_or_string)
                    .ok_or_else(|| bad_loc(path, source, &child.loc, "E-AUTH-AUDIT", "`audit` requires a format symbol (e.g. `:jsonl`)"))?;
                if fmt != "jsonl" {
                    return Err(bad_suggest(path, source, &child.loc, "E-AUTH-AUDIT", format!("unsupported `audit` format `:{fmt}` (only `:jsonl` is supported)"), &fmt, ["jsonl"]));
                }
                spec.audit_jsonl = true;
            }
            other => return Err(bad_suggest(path, source, &child.loc, "E-AUTH-DECL", format!("unknown directive `{other}` inside `auth` block"), other, AUTH_DIRECTIVES.iter().copied())),
        }
    }

    for (sname, opt_bit, sline) in pending_scopes {
        let bit = match opt_bit {
            Some(b) => b,
            None => {
                let next = (0u8..64).find(|b| !used_bits.contains(b))
                    .ok_or_else(|| line_err(path, sline, "E-AUTH-SCOPE-BIT", format!("auth scope `:{sname}` exceeds 64-bit scope capacity")))?;
                used_bits.insert(next);
                next
            }
        };
        spec.scopes.push(ScopeSpec { name: sname, bit, line: sline });
    }
    for (rname, rscopes, rline) in pending_roles {
        let mut mask = 0u64;
        for s in &rscopes {
            let Some(bit) = spec.scope_bit(s) else {
                return Err(line_err(path, rline, "E-AUTH-UNKNOWN-SCOPE", format!("role `:{rname}` references undeclared scope `:{s}`")));
            };
            mask |= 1u64 << bit;
        }
        spec.roles.push(RoleSpec { name: rname, scopes: rscopes, scope_mask: mask, line: rline });
    }
    Ok(spec)
}

fn parse_oauth2_call(path: &str, source: &str, call: &DslCall<'_>) -> Result<OAuth2Spec, CompileError> {
    let (mut resource, mut issuer) = (None, None);
    let (mut pkce_s256, mut authorize_path, mut token_path) = (true, "/oauth/authorize".to_string(), "/oauth/token".to_string());
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "resource" => resource = Some(req_str(path, source, v, "E-AUTH-OAUTH", "resource:")?),
            "issuer" => issuer = Some(req_str(path, source, v, "E-AUTH-OAUTH", "issuer:")?),
            "pkce" => {
                let val = prism_util::as_symbol_or_string(v)
                    .ok_or_else(|| bad_loc(path, source, &v.location(), "E-AUTH-OAUTH-PKCE", "OAuth 2.1 requires `pkce: :s256`"))?;
                if !val.eq_ignore_ascii_case("s256") {
                    return Err(bad_loc(path, source, &v.location(), "E-AUTH-OAUTH-PKCE", format!("OAuth 2.1 requires `pkce: :s256` (`:{val}` is refused)")));
                }
                pkce_s256 = true;
            }
            "authorize_path" => {
                let p = req_str(path, source, v, "E-AUTH-OAUTH", "authorize_path:")?;
                if !p.starts_with('/') { return Err(bad_loc(path, source, &v.location(), "E-AUTH-OAUTH", "`authorize_path:` must start with `/`")); }
                authorize_path = p;
            }
            "token_path" => {
                let p = req_str(path, source, v, "E-AUTH-OAUTH", "token_path:")?;
                if !p.starts_with('/') { return Err(bad_loc(path, source, &v.location(), "E-AUTH-OAUTH", "`token_path:` must start with `/`")); }
                token_path = p;
            }
            other => return Err(bad_suggest(path, source, kloc, "E-AUTH-OAUTH", format!("unknown `oauth2` option `{other}:`"), other, ["resource", "issuer", "pkce", "authorize_path", "token_path"])),
        }
    }
    Ok(OAuth2Spec {
        resource: resource.ok_or_else(|| bad_loc(path, source, &call.loc, "E-AUTH-OAUTH", "`oauth2` requires `resource:`"))?,
        issuer: issuer.ok_or_else(|| bad_loc(path, source, &call.loc, "E-AUTH-OAUTH", "`oauth2` requires `issuer:`"))?,
        pkce_s256, authorize_path, token_path,
    })
}

fn parse_passkey_call(path: &str, source: &str, call: &DslCall<'_>) -> Result<PasskeySpec, CompileError> {
    let (mut rp_id, mut origin) = (None, None);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "rp_id" => rp_id = Some(req_str(path, source, v, "E-AUTH-PASSKEY", "rp_id:")?),
            "origin" => origin = Some(req_str(path, source, v, "E-AUTH-PASSKEY", "origin:")?),
            other => return Err(bad_suggest(path, source, kloc, "E-AUTH-PASSKEY", format!("unknown `passkey` option `{other}:`"), other, ["rp_id", "origin"])),
        }
    }
    Ok(PasskeySpec {
        rp_id: rp_id.ok_or_else(|| bad_loc(path, source, &call.loc, "E-AUTH-PASSKEY", "`passkey` requires `rp_id:`"))?,
        origin: origin.ok_or_else(|| bad_loc(path, source, &call.loc, "E-AUTH-PASSKEY", "`passkey` requires `origin:`"))?,
    })
}

/// Parse a `credentials path: ..., key_env: ..., key_file: ...` declaration.
pub fn parse_credentials_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<CredentialsSpec, CompileError> {
    let mut spec = CredentialsSpec { line: prism_util::node_span(index, source, &call.loc).line, ..CredentialsSpec::default() };
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "path" => {
                let p = prism_util::as_string(v).ok_or_else(|| bad_loc(path, source, &v.location(), "E-CREDS-PATH", "`credentials path:` expects a string"))?;
                validate_creds_rel_path(path, source, &v.location(), &p, "credentials")?;
                spec.path = p;
            }
            "key_env" => spec.key_env = req_str(path, source, v, "E-CREDS", "key_env:")?,
            "key_file" => {
                if v.as_nil_node().is_some() || prism_util::as_bool(v) == Some(false) {
                    spec.key_file = None;
                } else {
                    let kf = prism_util::as_string(v).ok_or_else(|| bad_loc(path, source, &v.location(), "E-CREDS-PATH", "`credentials key_file:` expects a relative path string, `nil`, or `false`"))?;
                    validate_creds_rel_path(path, source, &v.location(), &kf, "credentials key_file")?;
                    spec.key_file = Some(kf);
                }
            }
            other => return Err(bad_suggest(path, source, kloc, "E-CREDS", format!("unknown `credentials` option `{other}:`"), other, ["path", "key_env", "key_file"])),
        }
    }
    Ok(spec)
}

/// Parse a top-level `env :name, ...` declaration into `SettingSpec`.
pub fn parse_env_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<SettingSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| bad_loc(path, source, &call.loc, "E-ENV", "`env` requires a setting name symbol"))?;
    let mut env = name.to_ascii_uppercase();
    let (mut optional, mut default, mut ty) = (false, None, ScalarType::String);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "env" => env = req_str(path, source, v, "E-ENV", "env:")?,
            "required" => optional = !req_bool(path, source, v, "E-ENV", "required:")?,
            "optional" => optional = req_bool(path, source, v, "E-ENV", "optional:")?,
            "default" => {
                default = prism_util::as_string(v).or_else(|| prism_util::as_i64(v).map(|n| n.to_string())).or_else(|| prism_util::as_bool(v).map(|b| b.to_string()));
                if default.is_none() { return Err(bad_loc(path, source, &v.location(), "E-ENV", "`default:` expects a literal value")); }
            }
            "type" => ty = parse_scalar_type(path, source, v, "E-ENV")?,
            other => return Err(bad_suggest(path, source, kloc, "E-ENV", format!("unknown `env` option `{other}:`"), other, ["env", "required", "optional", "default", "type"])),
        }
    }
    Ok(SettingSpec { name, env, secret: false, default, optional, ty, line: prism_util::node_span(index, source, &call.loc).line })
}

/// Parse a top-level fail-closed `secret :name, env: "VAR"` into `SettingSpec` (`secret: true, optional: false`).
pub fn parse_secret_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<SettingSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| bad_loc(path, source, &call.loc, "E-SECRET", "`secret` requires a setting name symbol"))?;
    let (mut env, mut ty) = (name.to_ascii_uppercase(), ScalarType::String);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "env" => env = req_str(path, source, v, "E-SECRET", "env:")?,
            "default" => return Err(bad_loc(path, source, kloc, "E-SECRET-NO-DEFAULT", format!("`secret :{name}` cannot specify a hardcoded `default:` (fail-closed)"))),
            "type" => ty = parse_scalar_type(path, source, v, "E-SECRET")?,
            other => return Err(bad_suggest(path, source, kloc, "E-SECRET", format!("unknown `secret` option `{other}:`"), other, ["env", "type"])),
        }
    }
    Ok(SettingSpec { name, env, secret: true, default: None, optional: false, ty, line: prism_util::node_span(index, source, &call.loc).line })
}

/// Apply a route auth keyword argument (`require_auth`, `require_scope`, `require_role`, `pack`).
pub fn apply_route_guard_kw(path: &str, source: &str, k: &str, v: &ruby_prism::Node<'_>, guard: &mut RouteAuthGuard) -> Result<bool, CompileError> {
    match k {
        "require_auth" => { guard.require_auth = req_bool(path, source, v, "E-AUTH-GUARD", "require_auth:")?; Ok(true) }
        "require_scope" => {
            for s in parse_sym_list(path, source, v, "E-AUTH-GUARD", "require_scope:")? {
                if !guard.required_scopes.contains(&s) { guard.required_scopes.push(s); }
            }
            Ok(true)
        }
        "require_role" => {
            for r in parse_sym_list(path, source, v, "E-AUTH-GUARD", "require_role:")? {
                if !guard.required_roles.contains(&r) { guard.required_roles.push(r); }
            }
            Ok(true)
        }
        "pack" => { guard.pack = Some(req_sym(path, source, v, "E-AUTH-GUARD", "pack:")?); Ok(true) }
        _ => Ok(false),
    }
}

/// Extract route auth kwargs from a `DslCall` (ignoring non-auth kwargs).
pub fn extract_route_guard_from_call(path: &str, source: &str, call: &DslCall<'_>) -> Result<RouteAuthGuard, CompileError> {
    let mut guard = RouteAuthGuard::default();
    for (k, _, v) in &call.kw {
        let _ = apply_route_guard_kw(path, source, k, v, &mut guard)?;
    }
    Ok(guard)
}

/// Parse a controller-level `require_auth`, `require_scope`, `require_role`, or `pack` directive.
pub fn parse_controller_guard_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<ControllerAuthGuard, CompileError> {
    let mut guard = RouteAuthGuard::default();
    match call.name.as_str() {
        "require_auth" => guard.require_auth = match call.pos.first() { Some(v) => req_bool(path, source, v, "E-AUTH-GUARD", "require_auth")?, None => true },
        "require_scope" => {
            let v = call.pos.first().ok_or_else(|| bad_loc(path, source, &call.loc, "E-AUTH-GUARD", "`require_scope` requires a scope symbol or array"))?;
            guard.required_scopes = parse_sym_list(path, source, v, "E-AUTH-GUARD", "require_scope")?;
        }
        "require_role" => {
            let v = call.pos.first().ok_or_else(|| bad_loc(path, source, &call.loc, "E-AUTH-GUARD", "`require_role` requires a role symbol or array"))?;
            guard.required_roles = parse_sym_list(path, source, v, "E-AUTH-GUARD", "require_role")?;
        }
        "pack" => {
            let v = call.pos.first().ok_or_else(|| bad_loc(path, source, &call.loc, "E-AUTH-GUARD", "`pack` requires a pack name symbol"))?;
            guard.pack = Some(req_sym(path, source, v, "E-AUTH-GUARD", "pack")?);
        }
        other => return Err(bad_loc(path, source, &call.loc, "E-AUTH-GUARD", format!("unexpected controller guard `{other}`"))),
    }
    let (mut only, mut except) = (None, None);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "only" => only = Some(parse_sym_list(path, source, v, "E-AUTH-GUARD", "only:")?),
            "except" => except = Some(parse_sym_list(path, source, v, "E-AUTH-GUARD", "except:")?),
            other => return Err(bad_suggest(path, source, kloc, "E-AUTH-GUARD", format!("unknown `{}` option `{other}:`", call.name), other, ["only", "except"])),
        }
    }
    if only.is_some() && except.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-AUTH-GUARD", format!("`{}` cannot specify both `only:` and `except:`", call.name)));
    }
    Ok(ControllerAuthGuard { guard, only, except, line: prism_util::node_span(index, source, &call.loc).line })
}

/// Post-parse semantic validation of auth specs and route authorization guards.
pub fn validate_auth_ir(path: &str, _source: &str, ir: &AxumIr) -> Result<(), CompileError> {
    for route in ir.routes.iter().chain(ir.not_found.iter()) {
        if !route.auth_guard.is_protected() { continue; }
        let Some(ref auth) = ir.auth else {
            return Err(line_err(path, route.line, "E-AUTH-REQUIRED", format!("route `{} {}` requires auth, but no `auth do ... end` block is declared", route.method.as_upper(), route.path)));
        };
        for scope in &route.auth_guard.required_scopes {
            if auth.scope_bit(scope).is_none() {
                return Err(line_err(path, route.line, "E-AUTH-UNKNOWN-SCOPE", format!("route `{} {}` requires undeclared scope `:{scope}`", route.method.as_upper(), route.path)));
            }
        }
        for role in &route.auth_guard.required_roles {
            if auth.find_role(role).is_none() {
                return Err(line_err(path, route.line, "E-AUTH-UNKNOWN-ROLE", format!("route `{} {}` requires undeclared role `:{role}`", route.method.as_upper(), route.path)));
            }
        }
    }
    Ok(())
}
