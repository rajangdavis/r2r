//! Reader for Wave T7C declarations: SSE channels, Web Push, and signed webhooks.

use crate::ir::AxumIr;
use crate::ir_auth::RouteAuthGuard;
use crate::ir_t7c::{
    ChannelSpec, InboundWebhookSpec, OutboundWebhookSpec, WebPushSpec, DEFAULT_EVENT_HEADER,
    DEFAULT_SIGNATURE_HEADER, DEFAULT_TIMESTAMP_HEADER, DEFAULT_WEBHOOK_TIMEOUT_SECS,
    DEFAULT_WEBHOOK_TOLERANCE_SECS,
};
use crate::reader::auth::apply_route_guard_kw;
use crate::reader::decl::{bad_loc, bad_suggest};
use crate::reader::packs;
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::prism_util::{self, DslCall};
use std::collections::BTreeSet;

const CHANNEL_OPTS: &[&str] = &[
    "path", "topic", "topic_param", "keep_alive", "keep_alive_secs", "buffer", "auth", "roles",
    "scopes", "require_auth", "require_scope", "require_role",
];

const WEBHOOK_OPTS: &[&str] = &[
    "path", "url_env", "secret_env", "signature_header", "timestamp_header", "event_header",
    "tolerance", "tolerance_secs", "timeout", "timeout_secs", "allow_http_local",
];

const WEB_PUSH_OPTS: &[&str] = &[
    "subject", "public_key_env", "private_key_env", "ttl", "ttl_secs", "timeout", "timeout_secs",
    "allow_http_local",
];

fn line_err(path: &str, line: usize, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(
        path,
        Span { line: line.max(1), col: 1, end_line: line.max(1), end_col: 1 },
        "E-T7C",
        msg,
    ))
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn is_valid_env_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}

fn require_ident(path: &str, source: &str, node: &ruby_prism::Node<'_>, label: &str) -> Result<String, CompileError> {
    let raw = prism_util::as_symbol_or_string(node)
        .filter(|s| is_valid_ident(s))
        .ok_or_else(|| bad_loc(path, source, &node.location(), "E-T7C", format!("{label} must be a snake_case identifier")))?;
    Ok(raw)
}

fn require_env(path: &str, source: &str, node: &ruby_prism::Node<'_>, label: &str) -> Result<String, CompileError> {
    let raw = prism_util::as_string(node)
        .filter(|s| is_valid_env_name(s))
        .ok_or_else(|| bad_loc(path, source, &node.location(), "E-T7C", format!("{label} expects a valid environment variable name")))?;
    Ok(raw)
}

fn require_header(path: &str, source: &str, node: &ruby_prism::Node<'_>, label: &str) -> Result<String, CompileError> {
    let raw = prism_util::as_string(node)
        .filter(|s| !s.trim().is_empty() && !s.bytes().any(|b| b < 0x20 || b == 0x7f || b == b':'))
        .ok_or_else(|| bad_loc(path, source, &node.location(), "E-T7C", format!("{label} expects a non-empty header name")))?;
    Ok(raw)
}

fn require_path(path: &str, source: &str, node: &ruby_prism::Node<'_>) -> Result<String, CompileError> {
    let raw = prism_util::as_string(node).ok_or_else(|| {
        bad_loc(path, source, &node.location(), "E-T7C", "path: expects a string starting with a slash")
    })?;
    check_path(path, source, &node.location(), &raw)?;
    Ok(raw)
}

fn check_path(path: &str, source: &str, loc: &ruby_prism::Location<'_>, raw: &str) -> Result<(), CompileError> {
    if !raw.starts_with('/') {
        return Err(bad_loc(path, source, loc, "E-T7C", format!("path {raw} must start with a slash")));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x20 || b == 0x7f || b == b'?' || b == b'#') {
        return Err(bad_loc(path, source, loc, "E-T7C", format!("path {raw} must not contain whitespace, question marks, or hashes")));
    }
    Ok(())
}

fn req_positive_u64(path: &str, source: &str, node: &ruby_prism::Node<'_>, label: &str) -> Result<u64, CompileError> {
    prism_util::as_i64(node)
        .filter(|n| *n > 0)
        .map(|n| n as u64)
        .ok_or_else(|| bad_loc(path, source, &node.location(), "E-T7C", format!("{label} expects a positive integer")))
}

fn req_bool(path: &str, source: &str, node: &ruby_prism::Node<'_>, label: &str) -> Result<bool, CompileError> {
    prism_util::as_bool(node)
        .ok_or_else(|| bad_loc(path, source, &node.location(), "E-T7C", format!("{label} expects a boolean")))
}

fn name_list(path: &str, source: &str, node: &ruby_prism::Node<'_>, label: &str) -> Result<Vec<String>, CompileError> {
    if let Some(list) = prism_util::as_string_array(node) {
        return Ok(list);
    }
    let one = prism_util::as_symbol_or_string(node).ok_or_else(|| {
        bad_loc(path, source, &node.location(), "E-T7C", format!("{label} expects a symbol, string, or array"))
    })?;
    Ok(vec![one])
}

fn extend_unique(target: &mut Vec<String>, values: Vec<String>) {
    for v in values {
        if !target.contains(&v) {
            target.push(v);
        }
    }
}

/// Parse an auth: guard value (true, :authenticated, or a role symbol).
fn apply_auth_kw(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    guard: &mut RouteAuthGuard,
) -> Result<(), CompileError> {
    if let Some(b) = prism_util::as_bool(node) {
        guard.require_auth |= b;
        return Ok(());
    }
    let raw = prism_util::as_symbol_or_string(node).ok_or_else(|| {
        bad_loc(path, source, &node.location(), "E-T7C", "auth: expects true, :authenticated, or a role symbol")
    })?;
    match raw.as_str() {
        "authenticated" | "auth" | "required" | "true" | "on" => guard.require_auth = true,
        "public" | "none" | "false" | "off" => {}
        role => {
            if is_valid_ident(role) {
                extend_unique(&mut guard.required_roles, vec![role.to_string()]);
            } else {
                return Err(bad_loc(path, source, &node.location(), "E-T7C", format!("invalid auth role {role}")));
            }
        }
    }
    Ok(())
}

fn first_path_param(path: &str) -> Option<String> {
    path.split('/').find_map(|seg| {
        let raw = seg.strip_prefix(':').or_else(|| seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')));
        raw.filter(|s| !s.is_empty()).map(String::from)
    })
}

fn block_body_source(source: &str, block: &ruby_prism::BlockNode<'_>) -> String {
    let (s, e) = prism_util::loc_byte_range(source, &block.location());
    source.get(s..e).unwrap_or("").trim().to_string()
}

/// Parse channel :name, path: "/events/:room" with optional topic, keep_alive_secs, buffer, auth.
pub fn parse_channel_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    ir: &mut AxumIr,
    pack: Option<String>,
) -> Result<(), CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-T7C", "channel requires a name symbol or string")
    })?;
    if !is_valid_ident(&name) {
        return Err(bad_loc(path, source, &call.pos[0].location(), "E-T7C", format!("channel name {name} must be a snake_case identifier")));
    }
    if call.pos.len() > 1 {
        return Err(bad_loc(path, source, &call.pos[1].location(), "E-T7C", "channel accepts a single name argument"));
    }
    if call.block.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-T7C", "channel does not accept a do ... end block"));
    }
    let mut spec = ChannelSpec { name: name.clone(), pack, ..ChannelSpec::default() };
    let mut explicit_topic: Option<String> = None;
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "path" => spec.path = require_path(path, source, v)?,
            "topic" | "topic_param" => {
                explicit_topic = Some(require_ident(path, source, v, "channel topic")?);
            }
            "keep_alive" | "keep_alive_secs" => {
                spec.keep_alive_secs = req_positive_u64(path, source, v, "keep_alive_secs:")?;
            }
            "buffer" => {
                let n = prism_util::as_i64(v).filter(|n| (1..=65_536).contains(n)).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-T7C", "buffer: expects an integer in 1..=65536")
                })?;
                spec.buffer = n as usize;
            }
            "auth" => apply_auth_kw(path, source, v, &mut spec.auth_guard)?,
            "roles" | "role" => extend_unique(&mut spec.auth_guard.required_roles, name_list(path, source, v, "roles:")?),
            "scopes" | "scope" => extend_unique(&mut spec.auth_guard.required_scopes, name_list(path, source, v, "scopes:")?),
            other if apply_route_guard_kw(path, source, other, v, &mut spec.auth_guard)? => {}
            other => {
                return Err(bad_suggest(
                    path, source, kloc, "E-T7C",
                    format!("unknown channel option {other}:"),
                    other, CHANNEL_OPTS.iter().copied(),
                ));
            }
        }
    }
    if spec.path.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-T7C", "channel requires path: \"/...\""));
    }
    spec.topic_param = explicit_topic.or_else(|| first_path_param(&spec.path));
    if ir.t7c.channels.iter().any(|c| c.name == spec.name) {
        return Err(bad_loc(path, source, &call.loc, "E-T7C", format!("duplicate channel {}", spec.name)));
    }
    if ir.t7c.channels.iter().any(|c| c.path == spec.path) {
        return Err(bad_loc(path, source, &call.loc, "E-T7C", format!("duplicate channel path {}", spec.path)));
    }
    ir.t7c.channels.push(spec);
    Ok(())
}

/// Parse web_push subject: "mailto:...", with optional key envs, TTL, timeout, allow_http_local.
pub fn parse_web_push_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    if ir.t7c.web_push.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-T7C", "duplicate web_push declaration"));
    }
    if let Some(extra) = call.pos.first() {
        return Err(bad_loc(path, source, &extra.location(), "E-T7C", "web_push accepts only keyword options"));
    }
    if call.block.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-T7C", "web_push does not accept a do ... end block"));
    }
    let mut spec = WebPushSpec::default();
    let mut subject: Option<String> = None;
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "subject" => {
                let s = prism_util::as_string(v).filter(|s| s.starts_with("mailto:") || s.starts_with("https://")).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-T7C", "subject: must start with mailto: or https://")
                })?;
                subject = Some(s);
            }
            "public_key_env" => spec.public_key_env = require_env(path, source, v, "public_key_env:")?,
            "private_key_env" => spec.private_key_env = require_env(path, source, v, "private_key_env:")?,
            "ttl" | "ttl_secs" => {
                let n = prism_util::as_i64(v).filter(|n| (1..=2_419_200).contains(n)).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-T7C", "ttl_secs: expects an integer in 1..=2419200")
                })?;
                spec.ttl_secs = n as u32;
            }
            "timeout" | "timeout_secs" => {
                let n = prism_util::as_i64(v).filter(|n| (1..=120).contains(n)).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-T7C", "timeout_secs: expects an integer in 1..=120")
                })?;
                spec.timeout_secs = n as u64;
            }
            "allow_http_local" => spec.allow_http_local = req_bool(path, source, v, "allow_http_local:")?,
            other => {
                return Err(bad_suggest(
                    path, source, kloc, "E-T7C",
                    format!("unknown web_push option {other}:"),
                    other, WEB_PUSH_OPTS.iter().copied(),
                ));
            }
        }
    }
    spec.subject = subject.ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-T7C", "web_push requires subject: \"mailto:...\" or \"https://...\"")
    })?;
    ir.t7c.web_push = Some(spec);
    Ok(())
}

/// Parse unified webhook :name, path: ... | url_env: ..., secret_env: ... with optional body.
pub fn parse_webhook_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    ir: &mut AxumIr,
    pack: Option<String>,
) -> Result<(), CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-T7C", "webhook requires a name symbol or string")
    })?;
    if !is_valid_ident(&name) {
        return Err(bad_loc(path, source, &call.pos[0].location(), "E-T7C", format!("webhook name {name} must be a snake_case identifier")));
    }
    if call.pos.len() > 1 {
        return Err(bad_loc(path, source, &call.pos[1].location(), "E-T7C", "webhook accepts a single name argument"));
    }
    let mut inbound_path: Option<String> = None;
    let mut url_env: Option<String> = None;
    let mut secret_env: Option<String> = None;
    let mut signature_header = DEFAULT_SIGNATURE_HEADER.to_string();
    let mut timestamp_header = DEFAULT_TIMESTAMP_HEADER.to_string();
    let mut event_header = DEFAULT_EVENT_HEADER.to_string();
    let mut tolerance_secs = DEFAULT_WEBHOOK_TOLERANCE_SECS;
    let mut timeout_secs = DEFAULT_WEBHOOK_TIMEOUT_SECS;
    let mut allow_http_local = false;
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "path" => inbound_path = Some(require_path(path, source, v)?),
            "url_env" => url_env = Some(require_env(path, source, v, "url_env:")?),
            "secret_env" => secret_env = Some(require_env(path, source, v, "secret_env:")?),
            "signature_header" => signature_header = require_header(path, source, v, "signature_header:")?,
            "timestamp_header" => timestamp_header = require_header(path, source, v, "timestamp_header:")?,
            "event_header" => event_header = require_header(path, source, v, "event_header:")?,
            "tolerance" | "tolerance_secs" => tolerance_secs = req_positive_u64(path, source, v, "tolerance_secs:")?,
            "timeout" | "timeout_secs" => {
                let n = prism_util::as_i64(v).filter(|n| (1..=120).contains(n)).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-T7C", "timeout_secs: expects an integer in 1..=120")
                })?;
                timeout_secs = n as u64;
            }
            "allow_http_local" => allow_http_local = req_bool(path, source, v, "allow_http_local:")?,
            other => {
                return Err(bad_suggest(
                    path, source, kloc, "E-T7C",
                    format!("unknown webhook option {other}:"),
                    other, WEBHOOK_OPTS.iter().copied(),
                ));
            }
        }
    }
    let secret_env = secret_env.unwrap_or_default();
    if (inbound_path.is_some() || url_env.is_some()) && secret_env.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-T7C", "webhook requires secret_env:"));
    }
    match (inbound_path, url_env) {
        (Some(_), Some(_)) => Err(bad_loc(
            path, source, &call.loc, "E-T7C",
            "webhook cannot set both path: (inbound) and url_env: (outbound)",
        )),
        (None, None) => Err(bad_loc(
            path, source, &call.loc, "E-T7C",
            "webhook requires either path: (inbound) or url_env: (outbound)",
        )),
        (Some(wpath), None) => {
            if ir.t7c.inbound_webhooks.iter().any(|w| w.name == name) {
                return Err(bad_loc(path, source, &call.loc, "E-T7C", format!("duplicate inbound webhook {name}")));
            }
            if ir.t7c.inbound_webhooks.iter().any(|w| w.path == wpath) {
                return Err(bad_loc(path, source, &call.loc, "E-T7C", format!("duplicate inbound webhook path {wpath}")));
            }
            let body = call.block.as_ref().map(|b| block_body_source(source, b)).filter(|b| !b.is_empty());
            ir.t7c.inbound_webhooks.push(InboundWebhookSpec {
                name,
                path: wpath,
                secret_env,
                signature_header,
                timestamp_header,
                tolerance_secs,
                body,
                pack,
            });
            Ok(())
        }
        (None, Some(dest)) => {
            if call.block.is_some() {
                return Err(bad_loc(path, source, &call.loc, "E-T7C", "outbound webhook (url_env:) does not accept a do ... end block"));
            }
            if ir.t7c.outbound_webhooks.iter().any(|w| w.name == name) {
                return Err(bad_loc(path, source, &call.loc, "E-T7C", format!("duplicate outbound webhook {name}")));
            }
            ir.t7c.outbound_webhooks.push(OutboundWebhookSpec {
                name,
                url_env: dest,
                secret_env,
                signature_header,
                timestamp_header,
                event_header,
                timeout_secs,
                allow_http_local,
                pack,
            });
            Ok(())
        }
    }
}

/// Apply pack mount prefixes (and mounted auth guards) to channels and inbound webhooks.
pub fn apply_pack_mounts_t7c(path: &str, ir: &mut AxumIr) -> Result<(), CompileError> {
    let prefixes: Vec<(String, Option<String>)> =
        ir.packs_cfg.packs.iter().map(|p| (p.name.clone(), p.mount_prefix.clone())).collect();
    let mounts = ir.packs_cfg.mounts.clone();
    for ch in &mut ir.t7c.channels {
        let Some(pname) = ch.pack.clone() else { continue };
        let Some(prefix) = prefixes.iter().find(|(n, _)| *n == pname).and_then(|(_, p)| p.clone()) else { continue };
        ch.path = packs::apply_mount_prefix(&prefix, &ch.path);
        if let Some(m) = mounts.iter().find(|m| m.pack == pname) {
            let mount_protects = m.require_auth || !m.scopes.is_empty() || !m.roles.is_empty();
            if ch.auth_guard.is_protected() {
                if ch.auth_guard.pack.is_none() {
                    ch.auth_guard.pack = Some(pname);
                }
            } else if mount_protects {
                ch.auth_guard.require_auth = true;
                extend_unique(&mut ch.auth_guard.required_scopes, m.scopes.clone());
                extend_unique(&mut ch.auth_guard.required_roles, m.roles.clone());
                ch.auth_guard.pack = Some(pname);
            }
        } else if ch.auth_guard.is_protected() && ch.auth_guard.pack.is_none() {
            ch.auth_guard.pack = Some(pname);
        }
    }
    for w in &mut ir.t7c.inbound_webhooks {
        let Some(pname) = w.pack.clone() else { continue };
        let Some(prefix) = prefixes.iter().find(|(n, _)| *n == pname).and_then(|(_, p)| p.clone()) else { continue };
        w.path = packs::apply_mount_prefix(&prefix, &w.path);
    }
    let _ = path;
    Ok(())
}

fn broadcast_refs(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(idx) = rest.find("broadcast") {
        let before = rest[..idx].chars().next_back();
        let after = &rest[idx + "broadcast".len()..];
        let boundary = !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if boundary {
            let trimmed = after.trim_start().trim_start_matches('(').trim_start();
            match trimmed.chars().next() {
                Some(':') => {
                    let ident: String = trimmed[1..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                    if !ident.is_empty() {
                        out.push(ident);
                    }
                }
                Some('"') => {
                    if let Some(end) = trimmed[1..].find('"') {
                        let ident = &trimmed[1..1 + end];
                        if !ident.is_empty() {
                            out.push(ident.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        rest = after;
    }
    out
}

fn body_sources(ir: &AxumIr) -> Vec<&str> {
    let mut bodies: Vec<&str> = ir.routes.iter().map(|r| r.body_source.as_str()).collect();
    if let Some(ref nf) = ir.not_found {
        bodies.push(nf.body_source.as_str());
    }
    for c in &ir.controllers {
        bodies.extend(c.defs.iter().map(|d| d.body_source.as_str()));
    }
    bodies.extend(ir.t7c.inbound_webhooks.iter().filter_map(|w| w.body.as_deref()));
    bodies.extend(ir.packs_cfg.services.iter().map(|s| s.body_source.as_str()));
    bodies
}

/// Post-parse semantic validation of T7C declarations.
pub fn validate_t7c(path: &str, ir: &AxumIr) -> Result<(), CompileError> {
    let mut channel_names: BTreeSet<&str> = BTreeSet::new();
    let mut channel_paths: BTreeSet<&str> = BTreeSet::new();
    for c in &ir.t7c.channels {
        if !channel_names.insert(c.name.as_str()) {
            return Err(line_err(path, 1, format!("duplicate channel {}", c.name)));
        }
        if !channel_paths.insert(c.path.as_str()) {
            return Err(line_err(path, 1, format!("duplicate channel path {}", c.path)));
        }
    }
    let route_paths: BTreeSet<&str> = ir.routes.iter().map(|r| r.path.as_str()).collect();
    for c in &ir.t7c.channels {
        if route_paths.contains(c.path.as_str()) {
            return Err(line_err(path, 1, format!("channel {} path {} collides with a route", c.name, c.path)));
        }
        if !c.auth_guard.is_protected() {
            continue;
        }
        let Some(ref auth) = ir.auth else {
            return Err(line_err(path, 1, format!("channel {} requires auth, but no auth block is declared", c.name)));
        };
        for scope in &c.auth_guard.required_scopes {
            if !auth.has_scope(scope) {
                return Err(line_err(path, 1, format!("channel {} requires undeclared scope :{}", c.name, scope)));
            }
        }
        for role in &c.auth_guard.required_roles {
            if auth.find_role(role).is_none() {
                return Err(line_err(path, 1, format!("channel {} requires undeclared role :{}", c.name, role)));
            }
        }
    }

    let mut inbound_names: BTreeSet<&str> = BTreeSet::new();
    let mut inbound_paths: BTreeSet<&str> = BTreeSet::new();
    for w in &ir.t7c.inbound_webhooks {
        if !inbound_names.insert(w.name.as_str()) {
            return Err(line_err(path, 1, format!("duplicate inbound webhook {}", w.name)));
        }
        if !inbound_paths.insert(w.path.as_str()) {
            return Err(line_err(path, 1, format!("duplicate inbound webhook path {}", w.path)));
        }
    }
    let mut outbound_names: BTreeSet<&str> = BTreeSet::new();
    for w in &ir.t7c.outbound_webhooks {
        if !outbound_names.insert(w.name.as_str()) {
            return Err(line_err(path, 1, format!("duplicate outbound webhook {}", w.name)));
        }
    }

    if !ir.has_cable() {
        for body in body_sources(ir) {
            for channel in broadcast_refs(body) {
                if !channel_names.contains(channel.as_str()) {
                    return Err(line_err(
                        path, 1,
                        format!("broadcast references undeclared channel :{channel}"),
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{broadcast_refs, first_path_param};

    #[test]
    fn broadcast_refs_finds_symbols_strings_and_ignores_prefixes() {
        let body = "broadcast :room_events, \"hi\"\nbroadcast_to :other\nbroadcast \"chat_room\"";
        assert_eq!(broadcast_refs(body), vec!["room_events".to_string(), "chat_room".to_string()]);
    }

    #[test]
    fn first_path_param_handles_colon_and_braces() {
        assert_eq!(first_path_param("/events/:room"), Some("room".to_string()));
        assert_eq!(first_path_param("/events/{room}/chat"), Some("room".to_string()));
        assert_eq!(first_path_param("/events"), None);
    }

    #[test]
    fn parses_and_mounts_t7c_declarations() {
        let src = concat!(
            "application \"rt\" do\n",
            "  channel :room_events, path: \"/events/:room\", buffer: 128\n",
            "  web_push subject: \"mailto:ops@example.com\"\n",
            "  webhook :hook_in, path: \"/hooks/in\", secret_env: \"HOOK_SECRET\"\n",
            "  webhook :hook_out, url_env: \"HOOK_URL\", secret_env: \"HOOK_SECRET\"\n",
            "  pack :billing do\n",
            "    mount_prefix \"/billing\"\n",
            "    channel :invoice_events, path: \"/events\"\n",
            "  end\n",
            "end\n",
        );
        let ir = crate::reader::read("t.rbst", src).expect("t7c spec compiles");
        assert_eq!(ir.t7c.channels.len(), 2);
        assert_eq!(ir.t7c.channels[0].topic_param.as_deref(), Some("room"));
        assert_eq!(ir.t7c.channels[0].buffer, 128);
        assert_eq!(ir.t7c.channels[1].path, "/billing/events");
        assert_eq!(ir.t7c.inbound_webhooks[0].path, "/hooks/in");
        assert_eq!(ir.t7c.outbound_webhooks[0].url_env, "HOOK_URL");
        assert!(ir.has_t7c() && ir.needs_http_client());
        let refl = crate::reflect::build_reflection(&ir);
        assert!(refl.entrypoints.iter().any(|e| e.kind == "channel" && e.name == "GET /billing/events"));
        assert!(refl.entrypoints.iter().any(|e| e.kind == "webhook" && e.name == "POST /hooks/in"));
        assert!(refl.types.iter().any(|t| t.kind == "web_push"));
    }

    #[test]
    fn refuses_ambiguous_webhook_and_unknown_broadcast() {
        let both = "application \"rt\" do\n  webhook :x, path: \"/x\", url_env: \"X\", secret_env: \"S\"\nend\n";
        let err = crate::reader::read("t.rbst", both).unwrap_err().to_string();
        assert!(err.contains("E-T7C"), "{err}");
        let unknown = "application \"rt\" do\n  get \"/x\" do\n    broadcast :missing\n  end\nend\n";
        let err = crate::reader::read("t.rbst", unknown).unwrap_err().to_string();
        assert!(err.contains("E-T7C"), "{err}");
    }
}
