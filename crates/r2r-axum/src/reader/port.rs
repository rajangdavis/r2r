//! Parser for the top-level `proxy_fallback` declaration.
use crate::ir::AxumIr;
use crate::ir_port::{
    ProxyFallbackSpec, ProxyTarget, DEFAULT_PROXY_MAX_BODY_BYTES, DEFAULT_PROXY_TIMEOUT_SECS,
    MAX_PROXY_MAX_BODY_BYTES,
};
use crate::reader::decl::bad_loc;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, as_bool, as_i64, as_string, DslCall};

/// Validate and apply a `proxy_fallback` declaration onto the IR (detecting duplicates).
pub fn apply_proxy_fallback(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    if ir.proxy_fallback.is_some() {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-PROXY-DUP",
            "duplicate `proxy_fallback` declaration",
        ));
    }
    ir.proxy_fallback = Some(parse_proxy_fallback(path, source, call, index)?);
    Ok(())
}

fn parse_proxy_fallback(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<ProxyFallbackSpec, CompileError> {
    let env_kw = call.kw_get("env").and_then(as_string);
    let url_kw = call.kw_get("url").and_then(as_string);
    let mut positional_url: Option<String> = None;
    let mut env_call_name: Option<String> = None;
    for node in &call.pos {
        if let Some(env_call) = node.as_call_node() {
            if env_call.receiver().is_none() && env_call.name().as_slice() == b"env" {
                let name = env_call
                    .arguments()
                    .and_then(|a| a.arguments().iter().next())
                    .and_then(|n| as_string(&n));
                if let Some(name) = name {
                    if env_call_name.is_some() {
                        return Err(target_error(path, source, call));
                    }
                    env_call_name = Some(name);
                    continue;
                }
            }
        }
        if let Some(s) = as_string(node) {
            if positional_url.is_some() {
                return Err(target_error(path, source, call));
            }
            positional_url = Some(s);
        }
    }

    let target = match (env_kw, url_kw, positional_url, env_call_name) {
        (Some(env), None, None, None) => ProxyTarget::Env(env),
        (None, Some(url), None, None) => ProxyTarget::Url(scheme_checked(path, source, call, url)?),
        (None, None, Some(url), None) => ProxyTarget::Url(scheme_checked(path, source, call, url)?),
        (None, None, None, Some(env)) => ProxyTarget::Env(env),
        _ => return Err(target_error(path, source, call)),
    };
    build(path, source, call, index, target)
}

fn scheme_checked(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    url: String,
) -> Result<String, CompileError> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        Ok(url)
    } else {
        Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-PROXY-URL",
            "`proxy_fallback url:` must start with `http://` or `https://`",
        ))
    }
}

fn build(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    target: ProxyTarget,
) -> Result<ProxyFallbackSpec, CompileError> {
    let timeout_secs = match call.kw_get("timeout").and_then(as_i64) {
        Some(v) => {
            if !(1..=300).contains(&v) {
                return Err(config_error(
                    path, source, call,
                    "`timeout:` must be between 1 and 300 seconds",
                ));
            }
            v as u64
        }
        None => DEFAULT_PROXY_TIMEOUT_SECS,
    };
    let max_body_bytes = match call.kw_get("max_body_bytes").and_then(as_i64) {
        Some(v) => {
            if v < 1 || v as usize > MAX_PROXY_MAX_BODY_BYTES {
                return Err(config_error(
                    path, source, call,
                    "`max_body_bytes:` must be between 1 and 64 MiB",
                ));
            }
            v as usize
        }
        None => DEFAULT_PROXY_MAX_BODY_BYTES,
    };
    let preserve_host = call.kw_get("preserve_host").and_then(as_bool).unwrap_or(true);
    let allow_http_local = call
        .kw_get("allow_http_local")
        .and_then(as_bool)
        .unwrap_or(true);
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(ProxyFallbackSpec {
        target,
        timeout_secs,
        preserve_host,
        allow_http_local,
        max_body_bytes,
        line,
    })
}

fn target_error(path: &str, source: &str, call: &DslCall<'_>) -> CompileError {
    bad_loc(
        path,
        source,
        &call.loc,
        "E-PROXY-TARGET",
        "`proxy_fallback` requires exactly one of `env:` or `url:` (or `env(\"NAME\")`)",
    )
}

fn config_error(path: &str, source: &str, call: &DslCall<'_>, msg: &str) -> CompileError {
    bad_loc(path, source, &call.loc, "E-PROXY-CONFIG", msg.to_string())
}

/// Reject `proxy_fallback` combined with a `not_found` fallback.
pub fn validate_proxy_fallback(path: &str, ir: &AxumIr) -> Result<(), CompileError> {
    if ir.proxy_fallback.is_some() && ir.not_found.is_some() {
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            path,
            Span { line: 1, col: 1, end_line: 1, end_col: 1 },
            "E-PROXY-CONFLICT",
            "`proxy_fallback` cannot be combined with `not_found` fallback",
        )));
    }
    Ok(())
}

use crate::ir_port::{LegacyCipher, LegacyDigest, LegacySessionKind, LegacySessionSpec};

/// Validate and apply a legacy_session declaration onto the IR.
pub fn apply_legacy_session(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    if ir.legacy_session.is_some() {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-LEGACY-SESSION-DUP",
            "duplicate legacy_session declaration",
        ));
    }
    ir.legacy_session = Some(parse_legacy_session(path, source, call, index)?);
    Ok(())
}

fn parse_legacy_session(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<LegacySessionSpec, CompileError> {
    let kind = match call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .as_deref()
    {
        Some("rails8") => LegacySessionKind::Rails8,
        Some("rails_cookie") => LegacySessionKind::RailsCookie,
        Some("laravel_sanctum") => LegacySessionKind::LaravelSanctum,
        Some(other) => {
            return Err(kind_error(
                path,
                source,
                call,
                format!("unknown legacy_session kind {other}; expected :rails8, :rails_cookie, or :laravel_sanctum"),
            ))
        }
        None => {
            return Err(kind_error(
                path,
                source,
                call,
                "legacy_session requires a kind: :rails8, :rails_cookie, or :laravel_sanctum",
            ))
        }
    };
    let (default_cookie, default_salt) = match kind {
        LegacySessionKind::Rails8 => ("session_id", "signed cookie"),
        LegacySessionKind::RailsCookie => ("_app_session", "authenticated encrypted cookie"),
        LegacySessionKind::LaravelSanctum => ("", ""),
    };
    let cookie = call
        .kw_get("cookie")
        .and_then(as_string)
        .unwrap_or_else(|| default_cookie.to_string());
    let header = call
        .kw_get("header")
        .and_then(as_string)
        .unwrap_or_else(|| "Authorization".to_string());
    let secret_env = call
        .kw_get("secret_env")
        .and_then(as_string)
        .unwrap_or_else(|| "SECRET_KEY_BASE".to_string());
    let salt = call
        .kw_get("salt")
        .and_then(as_string)
        .unwrap_or_else(|| default_salt.to_string());
    let digest = match call.kw_get("digest").and_then(prism_util::as_symbol_or_string) {
        Some(name) => match name.as_str() {
            "sha256" => LegacyDigest::Sha256,
            "sha1" => LegacyDigest::Sha1,
            other => {
                return Err(legacy_config_error(
                    path,
                    source,
                    call,
                    &format!("unsupported digest {other}; expected :sha256 or :sha1"),
                ))
            }
        },
        None => LegacyDigest::Sha256,
    };
    let iterations = match call.kw_get("iterations").and_then(as_i64) {
        Some(value) => {
            if value < 1 || value > 1_000_000 {
                return Err(legacy_config_error(
                    path,
                    source,
                    call,
                    "iterations: must be between 1 and 1_000_000",
                ));
            }
            value as u32
        }
        None => 1000,
    };
    let cipher = match call.kw_get("cipher").and_then(prism_util::as_symbol_or_string) {
        Some(name) => match name.as_str() {
            "aes_256_gcm" => LegacyCipher::Aes256Gcm,
            other => {
                return Err(bad_loc(
                    path,
                    source,
                    &call.loc,
                    "E-LEGACY-SESSION-CIPHER",
                    format!("unsupported legacy_session cipher {other}; only :aes_256_gcm is vetted"),
                ))
            }
        },
        None => LegacyCipher::Aes256Gcm,
    };
    let purpose = call
        .kw_get("purpose")
        .and_then(as_string)
        .filter(|p| !p.is_empty());
    match kind {
        LegacySessionKind::Rails8 | LegacySessionKind::RailsCookie => {
            if cookie.is_empty() {
                return Err(legacy_config_error(path, source, call, "cookie: must be a non-empty cookie name"));
            }
            if secret_env.is_empty() {
                return Err(legacy_config_error(path, source, call, "secret_env: must be a non-empty env var name"));
            }
            if salt.is_empty() {
                return Err(legacy_config_error(path, source, call, "salt: must be a non-empty PBKDF2 salt"));
            }
        }
        LegacySessionKind::LaravelSanctum => {
            if header.is_empty() {
                return Err(legacy_config_error(path, source, call, "header: must be a non-empty header name"));
            }
        }
    }
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(LegacySessionSpec {
        kind,
        cookie,
        header,
        secret_env,
        salt,
        iterations,
        digest,
        cipher,
        purpose,
        line,
    })
}

fn kind_error(path: &str, source: &str, call: &DslCall<'_>, msg: impl Into<String>) -> CompileError {
    bad_loc(path, source, &call.loc, "E-LEGACY-SESSION-KIND", msg)
}


fn legacy_config_error(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    msg: impl Into<String>,
) -> CompileError {
    bad_loc(path, source, &call.loc, "E-LEGACY-SESSION-CONFIG", msg)
}
