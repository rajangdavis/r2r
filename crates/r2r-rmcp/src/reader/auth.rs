use crate::ir_auth::{
    AuthKernelSpec, KeyEpochSpec, McpAuthSpec, OAuth2Spec, PrincipalIdType, PrincipalSpec,
    RateLimitSpec, RoleSpec, ScopeSpec, StdioAuthSpec, ToolAuthGuard,
};
use crate::reader::decl::{bad_loc, bad_suggest, line_of};
use crate::reader::fragments::collect_block_call_nodes;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use std::collections::{BTreeMap, BTreeSet};

const KNOWN_AUTH_DECLS: &[&str] = &[
    "kernel", "principal", "scope", "role", "key_epoch", "token_ttl",
    "rate_limit", "oauth2", "passkey", "stdio_auth", "audit",
];

struct RawScope {
    name: String,
    explicit_bit: Option<u8>,
    span: (usize, usize),
}

struct RawRole {
    name: String,
    scopes: Vec<(String, usize, usize)>,
}

/// Parse a declarative `auth do ... end` block shared across HTTP and MCP surfaces.
pub fn parse_auth_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    existing: Option<&McpAuthSpec>,
) -> Result<McpAuthSpec, CompileError> {
    if existing.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-AUTH-DUP", "duplicate `auth` block declaration"));
    }
    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-SYNTAX", "`auth` requires a `do ... end` block"));
    };
    let raw_calls = collect_block_call_nodes(block, index, path, source)?;
    let mut kernel = None;
    let mut principal = PrincipalSpec::default();
    let mut raw_scopes = Vec::new();
    let mut seen_scopes = BTreeSet::new();
    let mut raw_roles = Vec::new();
    let mut seen_roles = BTreeSet::new();
    let mut key_epoch = KeyEpochSpec::default();
    let mut token_ttl = 900u64;
    let mut rate_limit = None;
    let mut oauth2 = None;
    let mut stdio_auth = StdioAuthSpec::default();
    let mut raw_stdio_scopes = Vec::new();
    let mut audit_jsonl = false;

    for raw in raw_calls {
        let dsl = DslCall::from_call(&raw, index, path, source)?;
        match dsl.name.as_str() {
            "kernel" => kernel = Some(parse_kernel(path, source, &dsl)?),
            "principal" => principal = parse_principal(path, source, &dsl)?,
            "scope" => parse_scope(path, source, &dsl, &mut seen_scopes, &mut raw_scopes)?,
            "role" => parse_role(path, source, &dsl, &mut seen_roles, &mut raw_roles)?,
            "key_epoch" => key_epoch = parse_key_epoch(path, source, &dsl)?,
            "token_ttl" => token_ttl = parse_token_ttl(path, source, &dsl)?,
            "rate_limit" => rate_limit = Some(parse_rate_limit(path, source, &dsl)?),
            "oauth2" => oauth2 = Some(parse_oauth2(path, source, &dsl)?),
            "passkey" => {} // Accepted & ignored on MCP so shared `auth.rbst` works across HTTP and MCP.
            "stdio_auth" => {
                let (sa, s_scopes) = parse_stdio_auth(path, source, &dsl)?;
                stdio_auth = sa;
                raw_stdio_scopes = s_scopes;
            }
            "audit" => {
                let fmt = dsl.pos.first().or_else(|| dsl.kw_get("format")).and_then(prism_util::as_symbol_or_string)
                    .ok_or_else(|| bad_loc(path, source, &dsl.loc, "E-AUTH-SYNTAX", "`audit` expects `:jsonl`"))?;
                if fmt != "jsonl" {
                    return Err(bad_loc(path, source, &dsl.loc, "E-AUTH-SYNTAX", format!("unsupported audit format `:{fmt}` (expected `:jsonl`)")));
                }
                audit_jsonl = true;
            }
            other => {
                return Err(bad_suggest(path, source, &dsl.loc, "E-AUTH-DECL", format!("unknown directive `{other}` inside `auth`"), other, KNOWN_AUTH_DECLS.iter().copied()));
            }
        }
    }

    let (scopes, scope_bits) = finalize_scopes(path, source, raw_scopes)?;
    let roles = finalize_roles(path, source, raw_roles, &scope_bits)?;
    let mut stdio_mask = 0u64;
    for (sname, bs, be) in raw_stdio_scopes {
        let Some(&bit) = scope_bits.get(&sname) else {
            return Err(bad_span_suggest(path, source, bs, be, "E-AUTH-UNKNOWN-SCOPE", format!("`stdio_auth` references unknown scope `{sname}`"), &sname, scope_bits.keys().map(String::as_str)));
        };
        stdio_mask |= 1u64 << bit;
        stdio_auth.default_scopes.push(sname);
    }
    stdio_auth.default_scope_mask = stdio_mask;

    Ok(McpAuthSpec {
        kernel, principal, scopes, roles, key_epoch, token_ttl, rate_limit, oauth2, stdio_auth, audit_jsonl,
        line: line_of(index, source, &call.loc),
    })
}

fn finalize_scopes(
    path: &str,
    source: &str,
    raw_scopes: Vec<RawScope>,
) -> Result<(Vec<ScopeSpec>, BTreeMap<String, u8>), CompileError> {
    let mut used_bits = 0u64;
    for rs in &raw_scopes {
        if let Some(bit) = rs.explicit_bit {
            let mask = 1u64 << bit;
            if (used_bits & mask) != 0 {
                return Err(bad_span(path, source, rs.span.0, rs.span.1, "E-AUTH-SCOPE-BIT", format!("duplicate scope bit `{bit}` on scope `{}`", rs.name)));
            }
            used_bits |= mask;
        }
    }
    let mut scopes = Vec::with_capacity(raw_scopes.len());
    let mut scope_bits = BTreeMap::new();
    for rs in raw_scopes {
        let bit = match rs.explicit_bit {
            Some(b) => b,
            None => match (0u8..64).find(|b| (used_bits & (1u64 << b)) == 0) {
                Some(b) => { used_bits |= 1u64 << b; b }
                None => return Err(bad_span(path, source, rs.span.0, rs.span.1, "E-AUTH-SCOPE-BIT", format!("cannot allocate bit >= 64 for scope `{}`", rs.name))),
            },
        };
        scope_bits.insert(rs.name.clone(), bit);
        scopes.push(ScopeSpec { name: rs.name, bit });
    }
    Ok((scopes, scope_bits))
}

fn finalize_roles(
    path: &str,
    source: &str,
    raw_roles: Vec<RawRole>,
    scope_bits: &BTreeMap<String, u8>,
) -> Result<Vec<RoleSpec>, CompileError> {
    let mut roles = Vec::with_capacity(raw_roles.len());
    for rr in raw_roles {
        let mut mask = 0u64;
        let mut names = Vec::with_capacity(rr.scopes.len());
        for (sname, bs, be) in rr.scopes {
            let Some(&bit) = scope_bits.get(&sname) else {
                return Err(bad_span_suggest(path, source, bs, be, "E-AUTH-UNKNOWN-SCOPE", format!("role `{}` references unknown scope `{sname}`", rr.name), &sname, scope_bits.keys().map(String::as_str)));
            };
            mask |= 1u64 << bit;
            names.push(sname);
        }
        roles.push(RoleSpec { name: rr.name, scopes: names, scope_mask: mask });
    }
    Ok(roles)
}

/// Parse per-tool authorization kwargs (`require_auth:`, `require_scope:`, `require_role:`, `pack:`).
pub fn parse_tool_auth_guard(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    tool_name: &str,
    auth: Option<&McpAuthSpec>,
    default_pack: Option<&str>,
    has_packs: bool,
) -> Result<(Option<String>, ToolAuthGuard), CompileError> {
    let require_auth_kw = match call.kw_entry("require_auth") {
        None => None,
        Some((_, node)) => Some(prism_util::as_bool(node).ok_or_else(|| bad_loc(path, source, &node.location(), "E-AUTH-SYNTAX", "`require_auth:` must be true or false"))?),
    };
    let scope_items = match call.kw_entry("require_scope") {
        None => Vec::new(),
        Some((_, node)) => parse_sym_or_list(path, source, node, "require_scope")?,
    };
    let role_items = match call.kw_entry("require_role") {
        None => Vec::new(),
        Some((_, node)) => parse_sym_or_list(path, source, node, "require_role")?,
    };
    let explicit_pack = match call.kw_entry("pack") {
        None => None,
        Some((_, node)) => Some(prism_util::as_symbol_or_string(node).ok_or_else(|| bad_loc(path, source, &node.location(), "E-AUTH-SYNTAX", "`pack:` must be a symbol or string"))?),
    };
    let resolved_pack = explicit_pack.clone().or_else(|| default_pack.map(str::to_string));
    let auth_pack = if require_auth_kw == Some(false) && scope_items.is_empty() && role_items.is_empty() && explicit_pack.is_none() {
        None
    } else if auth.is_some() {
        resolved_pack.clone()
    } else if explicit_pack.is_some() && !has_packs {
        explicit_pack.clone()
    } else {
        None
    };
    if require_auth_kw != Some(true) && scope_items.is_empty() && role_items.is_empty() && auth_pack.is_none() {
        return Ok((resolved_pack, ToolAuthGuard::default()));
    }
    let Some(auth_spec) = auth else {
        return Err(bad_loc(path, source, &call.loc, "E-AUTH-REQUIRED", format!("tool `{tool_name}` declares an auth guard but no `auth do ... end` block is defined")));
    };
    let pack = auth_pack;
    let mut require_scopes = Vec::with_capacity(scope_items.len());
    let mut required_scope_mask = 0u64;
    for (sname, bs, be) in scope_items {
        let Some(bit) = auth_spec.scope_bit(&sname) else {
            return Err(bad_span_suggest(path, source, bs, be, "E-AUTH-UNKNOWN-SCOPE", format!("tool `{tool_name}` references unknown scope `{sname}`"), &sname, auth_spec.scopes.iter().map(|s| s.name.as_str())));
        };
        required_scope_mask |= 1u64 << bit;
        require_scopes.push(sname);
    }
    let mut require_roles = Vec::with_capacity(role_items.len());
    for (rname, bs, be) in role_items {
        if !auth_spec.has_role(&rname) {
            return Err(bad_span_suggest(path, source, bs, be, "E-AUTH-UNKNOWN-ROLE", format!("tool `{tool_name}` references unknown role `{rname}`"), &rname, auth_spec.roles.iter().map(|r| r.name.as_str())));
        }
        require_roles.push(rname);
    }
    Ok((resolved_pack, ToolAuthGuard { require_auth: true, require_scopes, required_scope_mask, require_roles, pack }))
}

fn parse_kernel(path: &str, source: &str, dsl: &DslCall<'_>) -> Result<AuthKernelSpec, CompileError> {
    let name = dsl.pos.first().and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| bad_loc(path, source, &dsl.loc, "E-AUTH-SYNTAX", "`kernel` requires a part name"))?;
    let over = dsl.kw_get("over").and_then(prism_util::as_symbol_or_string).unwrap_or_else(|| "direct".to_string());
    Ok(AuthKernelSpec { name, over })
}

fn parse_principal(path: &str, source: &str, dsl: &DslCall<'_>) -> Result<PrincipalSpec, CompileError> {
    let name = dsl.pos.first().and_then(prism_util::as_symbol_or_string).unwrap_or_else(|| "user".to_string());
    let id_type = match dsl.kw_entry("id") {
        None => PrincipalIdType::String,
        Some((_, node)) => match prism_util::as_symbol_or_string(node).as_deref() {
            Some("i64") => PrincipalIdType::I64,
            Some("string") => PrincipalIdType::String,
            _ => return Err(bad_loc(path, source, &node.location(), "E-AUTH-SYNTAX", "`principal id:` expects `:i64` or `:string`")),
        },
    };
    let claims = match dsl.kw_entry("claims") {
        None => Vec::new(),
        Some((_, node)) => parse_sym_or_list(path, source, node, "claims")?.into_iter().map(|(n, _, _)| n).collect(),
    };
    Ok(PrincipalSpec { name, id_type, claims })
}

fn parse_scope(path: &str, source: &str, dsl: &DslCall<'_>, seen: &mut BTreeSet<String>, out: &mut Vec<RawScope>) -> Result<(), CompileError> {
    let name = dsl.pos.first().and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| bad_loc(path, source, &dsl.loc, "E-AUTH-SYNTAX", "`scope` requires a name"))?;
    if !seen.insert(name.clone()) {
        return Err(bad_loc(path, source, &dsl.loc, "E-AUTH-DUP-SCOPE", format!("duplicate scope `{name}`")));
    }
    let explicit_bit = match dsl.kw_entry("bit") {
        None => None,
        Some((_, node)) => {
            let Some(v) = prism_util::as_i64(node) else {
                return Err(bad_loc(path, source, &node.location(), "E-AUTH-SCOPE-BIT", format!("scope `{name}` bit must be an integer in 0..63")));
            };
            if !(0..64).contains(&v) {
                return Err(bad_loc(path, source, &node.location(), "E-AUTH-SCOPE-BIT", format!("scope `{name}` bit `{v}` is out of range (must be 0..63)")));
            }
            Some(v as u8)
        }
    };
    out.push(RawScope { name, explicit_bit, span: prism_util::loc_byte_range(source, &dsl.loc) });
    Ok(())
}

fn parse_role(path: &str, source: &str, dsl: &DslCall<'_>, seen: &mut BTreeSet<String>, out: &mut Vec<RawRole>) -> Result<(), CompileError> {
    let name = dsl.pos.first().and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| bad_loc(path, source, &dsl.loc, "E-AUTH-SYNTAX", "`role` requires a name"))?;
    if !seen.insert(name.clone()) {
        return Err(bad_loc(path, source, &dsl.loc, "E-AUTH-DUP-ROLE", format!("duplicate role `{name}`")));
    }
    let scopes = match dsl.kw_entry("scopes").or_else(|| dsl.kw_entry("scope")) {
        None => Vec::new(),
        Some((_, node)) => parse_sym_or_list(path, source, node, "scopes")?,
    };
    out.push(RawRole { name, scopes });
    Ok(())
}

fn parse_key_epoch(path: &str, source: &str, dsl: &DslCall<'_>) -> Result<KeyEpochSpec, CompileError> {
    let current = match dsl.kw_get("current").or_else(|| dsl.pos.first()) {
        None => 1u32,
        Some(node) => {
            let Some(v) = prism_util::as_i64(node) else {
                return Err(bad_loc(path, source, &node.location(), "E-AUTH-KEY-EPOCH", "`key_epoch current:` must be a positive integer"));
            };
            if v <= 0 || v > u32::MAX as i64 {
                return Err(bad_loc(path, source, &node.location(), "E-AUTH-KEY-EPOCH", format!("`key_epoch current:` must be >= 1, got `{v}`")));
            }
            v as u32
        }
    };
    let accept_previous = dsl.kw_get("accept_previous").and_then(prism_util::as_bool).unwrap_or(true);
    let secret_env = dsl.kw_get("secret_env").and_then(prism_util::as_string).unwrap_or_else(|| "SOKURYU_AUTH_SECRET".to_string());
    Ok(KeyEpochSpec { current, accept_previous, secret_env })
}

fn parse_token_ttl(path: &str, source: &str, dsl: &DslCall<'_>) -> Result<u64, CompileError> {
    let node = dsl.pos.first().or_else(|| dsl.kw_get("seconds")).or_else(|| dsl.kw_get("ttl"))
        .ok_or_else(|| bad_loc(path, source, &dsl.loc, "E-AUTH-SYNTAX", "`token_ttl` requires positive seconds or a duration literal (e.g. `1.hour`)"))?;
    let secs = if let Some(v) = prism_util::as_i64(node) {
        v
    } else {
        match r2r_core::parse_duration_node(node) {
            Ok(Some(lit)) => lit.secs_exact().ok_or_else(|| {
                bad_loc(path, source, &node.location(), "E-AUTH-SYNTAX", "`token_ttl` requires whole seconds or a whole-second duration literal, not sub-second")
            })?,
            Ok(None) => {
                return Err(bad_loc(path, source, &node.location(), "E-AUTH-SYNTAX", "`token_ttl` requires positive seconds or a duration literal (e.g. `3600` or `1.hour`)"));
            }
            Err(r2r_core::DurationError::Negative) => {
                return Err(bad_loc(path, source, &node.location(), "E-AUTH-SYNTAX", "`token_ttl` must be > 0 seconds or a positive duration literal"));
            }
            Err(e) => {
                return Err(bad_loc(path, source, &node.location(), "E-AUTH-SYNTAX", format!("`token_ttl` invalid duration literal: {e}")));
            }
        }
    };
    if secs <= 0 {
        return Err(bad_loc(path, source, &node.location(), "E-AUTH-SYNTAX", format!("`token_ttl` must be > 0 seconds or a positive duration literal (got `{secs}`)")));
    }
    Ok(secs as u64)
}

fn parse_rate_limit(path: &str, source: &str, dsl: &DslCall<'_>) -> Result<RateLimitSpec, CompileError> {
    let burst = dsl.kw_get("burst").and_then(prism_util::as_i64).filter(|&v| v > 0 && v <= u32::MAX as i64)
        .ok_or_else(|| bad_loc(path, source, &dsl.loc, "E-AUTH-SYNTAX", "`rate_limit burst:` must be > 0"))? as u32;
    let refill_per_sec = dsl.kw_get("refill_per_sec").and_then(prism_util::as_i64).filter(|&v| v > 0 && v <= u32::MAX as i64)
        .ok_or_else(|| bad_loc(path, source, &dsl.loc, "E-AUTH-SYNTAX", "`rate_limit refill_per_sec:` must be > 0"))? as u32;
    Ok(RateLimitSpec { burst, refill_per_sec })
}

fn parse_oauth2(path: &str, source: &str, dsl: &DslCall<'_>) -> Result<OAuth2Spec, CompileError> {
    let scopes_supported = match dsl.kw_entry("scopes").or_else(|| dsl.kw_entry("scopes_supported")) {
        None => Vec::new(),
        Some((_, node)) => parse_sym_or_list(path, source, node, "scopes")?.into_iter().map(|(n, _, _)| n).collect(),
    };
    Ok(OAuth2Spec {
        resource: dsl.kw_get("resource").and_then(prism_util::as_string),
        issuer: dsl.kw_get("issuer").and_then(prism_util::as_string),
        pkce: dsl.kw_get("pkce").and_then(prism_util::as_symbol_or_string),
        authorization_endpoint: dsl.kw_get("authorization_endpoint").and_then(prism_util::as_string),
        token_endpoint: dsl.kw_get("token_endpoint").and_then(prism_util::as_string),
        scopes_supported,
    })
}

fn parse_stdio_auth(path: &str, source: &str, dsl: &DslCall<'_>) -> Result<(StdioAuthSpec, Vec<(String, usize, usize)>), CompileError> {
    let env = dsl.kw_get("env").and_then(prism_util::as_string).unwrap_or_else(|| "SOKURYU_MCP_TOKEN".to_string());
    let allow_unauthenticated = dsl.kw_get("allow_unauthenticated").and_then(prism_util::as_bool).unwrap_or(false);
    let scopes = match dsl.kw_entry("default_scopes") {
        None => Vec::new(),
        Some((_, node)) => parse_sym_or_list(path, source, node, "default_scopes")?,
    };
    Ok((StdioAuthSpec { env, default_scopes: Vec::new(), default_scope_mask: 0, allow_unauthenticated }, scopes))
}

fn parse_sym_or_list(path: &str, source: &str, node: &ruby_prism::Node<'_>, kw: &str) -> Result<Vec<(String, usize, usize)>, CompileError> {
    if let Some(single) = prism_util::as_symbol_or_string(node) {
        let (bs, be) = prism_util::loc_byte_range(source, &node.location());
        return Ok(vec![(single, bs, be)]);
    }
    let Some(arr) = node.as_array_node() else {
        return Err(bad_loc(path, source, &node.location(), "E-AUTH-SYNTAX", format!("`{kw}:` expects a symbol, string, or array of symbols/strings")));
    };
    let mut out = Vec::new();
    for elem in arr.elements().iter() {
        let Some(name) = prism_util::as_symbol_or_string(&elem) else {
            return Err(bad_loc(path, source, &elem.location(), "E-AUTH-SYNTAX", format!("`{kw}:` array entries must be symbols or strings")));
        };
        let (bs, be) = prism_util::loc_byte_range(source, &elem.location());
        out.push((name, bs, be));
    }
    Ok(out)
}

fn bad_span(path: &str, source: &str, start: usize, end: usize, code: &str, msg: impl Into<String>) -> CompileError {
    Diagnostic::bad(path, source, start, end, code, msg, None, std::iter::empty::<&str>())
}

fn bad_span_suggest<'a, I>(path: &str, source: &str, start: usize, end: usize, code: &str, msg: impl Into<String>, word: &str, candidates: I) -> CompileError
where
    I: IntoIterator<Item = &'a str>,
{
    Diagnostic::bad(path, source, start, end, code, msg, Some(word), candidates)
}
