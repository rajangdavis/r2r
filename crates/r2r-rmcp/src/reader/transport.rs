use crate::ir::{EnvSpec, TlsProfile, TransportSpec};
use crate::reader::decl::{bad_loc, bad_suggest, parse_string_array};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::Type;
use std::collections::BTreeMap;

pub fn parse_transport_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
) -> Result<TransportSpec, CompileError> {
    let kind = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-SYNTAX",
                "`transport` requires `:stdio` or `:http`",
            )
        })?;
    match kind.as_str() {
        "stdio" => {
            if call.kw_get("events_route").is_some() || call.kw_get("events_handler").is_some() {
                return Err(bad_loc(
                    path,
                    source,
                    &call.loc,
                    "E-RMCP-TRANSPORT-EVENTS",
                    "`events_route:` / `events_handler:` are only valid on `transport :http`",
                ));
            }
            if call.kw_get("compression").is_some() {
                return Err(bad_loc(
                    path,
                    source,
                    &call.loc,
                    "E-TRANSPORT",
                    "`compression:` is only valid on `transport :http`",
                ));
            }
            Ok(TransportSpec::Stdio)
        }
        "http" => {
            let bind = call.kw_get("bind").and_then(prism_util::as_string);
            let host = call
                .kw_get("host")
                .and_then(prism_util::as_string)
                .or_else(|| bind.clone())
                .unwrap_or_else(|| "127.0.0.1".to_string());
            let (port, port_setting) = match call.kw_get("port") {
                None => (8080u16, None),
                Some(n) => {
                    if let Some(p) = prism_util::as_i64(n) {
                        let p16 = u16::try_from(p).map_err(|_| {
                            bad_loc(
                                path,
                                source,
                                &n.location(),
                                "E-TRANSPORT",
                                "port must be in 0..=65535",
                            )
                        })?;
                        (p16, None)
                    } else if let Some(c) = n.as_call_node() {
                        let cname = String::from_utf8_lossy(c.name().as_slice());
                        if cname == "setting" {
                            let sname = c
                                .arguments()
                                .and_then(|a| a.arguments().iter().next())
                                .and_then(|arg| prism_util::as_symbol_or_string(&arg))
                                .ok_or_else(|| {
                                    bad_loc(
                                        path,
                                        source,
                                        &n.location(),
                                        "E-TRANSPORT",
                                        "`setting(...)` requires a symbol name",
                                    )
                                })?;
                            (8080u16, Some(sname))
                        } else {
                            return Err(bad_loc(
                                path,
                                source,
                                &n.location(),
                                "E-TRANSPORT",
                                "invalid `port:` expression",
                            ));
                        }
                    } else {
                        return Err(bad_loc(
                            path,
                            source,
                            &n.location(),
                            "E-TRANSPORT",
                            "`port:` must be an integer or `setting(:name)`",
                        ));
                    }
                }
            };
            let http_path = call
                .kw_get("path")
                .and_then(prism_util::as_string)
                .unwrap_or_else(|| "/mcp".to_string());
            let auth_setting = call
                .kw_get("auth_setting")
                .and_then(prism_util::as_symbol_or_string);
            let allowed_hosts = match call.kw_get("allowed_hosts") {
                Some(n) => parse_string_array(path, source, n)?,
                None => Vec::new(),
            };
            let explicit_tls = call
                .kw_get("tls")
                .and_then(prism_util::as_bool)
                .unwrap_or(false);
            let tls_profile = if explicit_tls {
                TlsProfile::RustlsStandard
            } else {
                TlsProfile::None
            };
            let route_node = call.kw_get("events_route");
            let handler_node = call.kw_get("events_handler");
            let events_route = route_node.and_then(prism_util::as_string);
            let events_handler = handler_node.and_then(prism_util::as_string);
            let events_loc = route_node.or(handler_node).map(|node| node.location());
            let events_loc = events_loc.as_ref().unwrap_or(&call.loc);
            let events_error = |msg: String| {
                bad_loc(path, source, events_loc, "E-RMCP-TRANSPORT-EVENTS", msg)
            };
            let (events_route, events_handler) = match (events_route, events_handler) {
                (None, None) => (None, None),
                (Some(_), None) | (None, Some(_)) => {
                    return Err(events_error(
                        "`events_route:` and `events_handler:` must be supplied together"
                            .to_string(),
                    ))
                }
                (Some(route), Some(handler)) => {
                    let normalized = normalize_transport_path(&http_path);
                    if !route.starts_with('/') {
                        return Err(events_error(format!(
                            "`events_route:` must start with `/` (got `{route}`)"
                        )));
                    }
                    if route.chars().any(char::is_whitespace) || route.contains('?') {
                        return Err(events_error(format!(
                            "`events_route:` must not contain whitespace or a query string (got `{route}`)"
                        )));
                    }
                    if route == normalized {
                        return Err(events_error(format!(
                            "`events_route:` must differ from the MCP path `{normalized}`"
                        )));
                    }
                    if !is_valid_rust_path(&handler) {
                        return Err(events_error(format!(
                            "`events_handler:` must be a Rust path such as `sse_mod::events` (got `{handler}`)"
                        )));
                    }
                    (Some(route), Some(handler))
                }
            };
            let compression = match call.kw_get("compression") {
                None => false,
                Some(n) => match prism_util::as_symbol_or_string(n).as_deref() {
                    Some("gzip") => true,
                    Some("none") => false,
                    Some(other) => {
                        return Err(bad_suggest(
                            path,
                            source,
                            &n.location(),
                            "E-TRANSPORT",
                            format!("unsupported `compression:` `{other}`; expected `:gzip` or `:none`"),
                            other,
                            ["gzip", "none"],
                        ));
                    }
                    None => {
                        return Err(bad_loc(
                            path,
                            source,
                            &n.location(),
                            "E-TRANSPORT",
                            "`compression:` must be `:gzip` or `:none`",
                        ));
                    }
                },
            };
            Ok(TransportSpec::Http {
                host,
                bind,
                port,
                port_setting,
                path: http_path,
                auth_setting,
                allowed_hosts,
                tls_profile,
                events_route,
                events_handler,
                compression,
            })
        }
        other => Err(bad_suggest(
            path,
            source,
            &call.pos[0].location(),
            "E-TRANSPORT",
            format!(
                "unsupported transport `{other}`; expected `:stdio` or `:http`"
            ),
            other,
            ["stdio", "http"],
        )),
    }
}

/// Validate `transport :http` references to `port: setting(:...)` and `auth_setting: :...`.
pub fn validate_transport_settings(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    transport: &TransportSpec,
    settings: &BTreeMap<String, EnvSpec>,
) -> Result<(), CompileError> {
    let TransportSpec::Http { port_setting, auth_setting, .. } = transport else {
        return Ok(());
    };
    if let Some(ref ps) = port_setting {
        let Some(spec) = settings.get(ps) else {
            return Err(bad_suggest(path, source, loc, "E-RMCP-UNKNOWN-SETTING",
                format!("`transport :http` references undeclared `port: setting(:{ps})`"),
                ps, settings.keys().map(String::as_str)));
        };
        if !matches!(spec.ty, Type::Scalar(r2r_core::types::ScalarType::I64 | r2r_core::types::ScalarType::I32)) {
            return Err(bad_loc(path, source, loc, "E-RMCP-INVALID-SETTING",
                format!("`transport :http` `port: setting(:{ps})` must have integer type `:i64` or `:i32`, found `{:?}`", spec.ty)));
        }
    }
    if let Some(ref auth) = auth_setting {
        let Some(spec) = settings.get(auth) else {
            return Err(bad_suggest(path, source, loc, "E-RMCP-UNKNOWN-SETTING",
                format!("`transport :http` references undeclared `auth_setting: :{auth}`"),
                auth, settings.keys().map(String::as_str)));
        };
        if (spec.ty != Type::string() && spec.ty != Type::secret_string()) || spec.optional {
            return Err(bad_loc(path, source, loc, "E-RMCP-INVALID-SETTING",
                format!("`transport :http` `auth_setting: :{auth}` must be a required `:string` setting")));
        }
    }
    Ok(())
}

/// Normalize an HTTP transport `path` for SSE route-collision checks.
fn normalize_transport_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        "/mcp".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

/// Accept only `ident` or `ident::ident...` Rust paths for SSE handlers.
fn is_valid_rust_path(path: &str) -> bool {
    !path.is_empty()
        && path.split("::").all(|segment| {
            let mut chars = segment.chars();
            matches!(chars.next(), Some(first) if first == '_' || first.is_ascii_alphabetic())
                && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
        })
}
