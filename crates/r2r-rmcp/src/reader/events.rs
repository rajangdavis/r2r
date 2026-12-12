//! Reader & validator for declarative `event_stream` declarations.

use crate::ir::{EventStreamSpec, TransportSpec};
use crate::reader::decl::{bad_loc, bad_suggest};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util;
use std::collections::BTreeSet;

const KNOWN_EVENT_STREAM_KWARGS: &[&str] = &["ring", "keepalive_secs"];

pub(super) fn parse_event_stream_call(
    path: &str,
    source: &str,
    call: &prism_util::DslCall<'_>,
) -> Result<EventStreamSpec, CompileError> {
    if call.block.is_some() {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-EVENT-STREAM",
            "`event_stream` does not accept a `do ... end` block",
        ));
    }
    if call.pos.len() != 1 {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-EVENT-STREAM",
            "`event_stream` requires a single route string argument (e.g. `event_stream \"/events\"`)",
        ));
    }
    let route = prism_util::as_string(&call.pos[0]).ok_or_else(|| {
        bad_loc(
            path,
            source,
            &call.pos[0].location(),
            "E-EVENT-STREAM",
            "`event_stream` route must be a string literal",
        )
    })?;
    if !route.starts_with('/') {
        return Err(bad_loc(
            path,
            source,
            &call.pos[0].location(),
            "E-EVENT-STREAM",
            format!("`event_stream` route must start with `/` (got `{route}`)"),
        ));
    }
    if route.chars().any(char::is_whitespace) || route.contains('?') {
        return Err(bad_loc(
            path,
            source,
            &call.pos[0].location(),
            "E-EVENT-STREAM",
            format!("`event_stream` route must not contain whitespace or `?` (got `{route}`)"),
        ));
    }
    let mut ring: usize = 1024;
    let mut keepalive_secs: u64 = 15;
    let mut seen_kw = BTreeSet::new();
    for (k, kloc, vnode) in &call.kw {
        if !seen_kw.insert(k.clone()) {
            return Err(bad_loc(
                path,
                source,
                kloc,
                "E-EVENT-STREAM",
                format!("duplicate keyword argument `{k}:` on `event_stream`"),
            ));
        }
        match k.as_str() {
            "ring" => {
                let n = prism_util::as_i64(vnode).ok_or_else(|| {
                    bad_loc(
                        path,
                        source,
                        &vnode.location(),
                        "E-EVENT-STREAM",
                        "`event_stream` `ring:` must be a positive integer",
                    )
                })?;
                if n <= 0 {
                    return Err(bad_loc(
                        path,
                        source,
                        &vnode.location(),
                        "E-EVENT-STREAM",
                        format!("`event_stream` `ring:` must be > 0, got {n}"),
                    ));
                }
                ring = n as usize;
            }
            "keepalive_secs" => {
                let n = prism_util::as_i64(vnode).ok_or_else(|| {
                    bad_loc(
                        path,
                        source,
                        &vnode.location(),
                        "E-EVENT-STREAM",
                        "`event_stream` `keepalive_secs:` must be a positive integer",
                    )
                })?;
                if n <= 0 {
                    return Err(bad_loc(
                        path,
                        source,
                        &vnode.location(),
                        "E-EVENT-STREAM",
                        format!("`event_stream` `keepalive_secs:` must be > 0, got {n}"),
                    ));
                }
                keepalive_secs = n as u64;
            }
            other => {
                return Err(bad_suggest(
                    path,
                    source,
                    kloc,
                    "E-EVENT-STREAM",
                    format!("unknown keyword argument `{other}:` on `event_stream`"),
                    other,
                    KNOWN_EVENT_STREAM_KWARGS.iter().copied(),
                ));
            }
        }
    }
    Ok(EventStreamSpec {
        route,
        ring,
        keepalive_secs,
    })
}

pub(super) fn validate_event_stream(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    es: &EventStreamSpec,
    transport: &TransportSpec,
) -> Result<(), CompileError> {
    let TransportSpec::Http {
        path: http_path,
        events_route,
        events_handler,
        ..
    } = transport
    else {
        return Err(bad_loc(
            path,
            source,
            loc,
            "E-EVENT-STREAM",
            "`event_stream` requires `transport :http` (not supported on `transport :stdio`)",
        ));
    };
    if events_route.is_some() || events_handler.is_some() {
        return Err(bad_loc(
            path,
            source,
            loc,
            "E-EVENT-STREAM",
            "`event_stream` cannot be combined with legacy `events_route:` / `events_handler:` on `transport :http`",
        ));
    }
    let trimmed = http_path.trim();
    let normalized = if trimmed.is_empty() {
        "/mcp".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    if es.route == normalized {
        return Err(bad_loc(
            path,
            source,
            loc,
            "E-EVENT-STREAM",
            format!("`event_stream` route must differ from the MCP path `{normalized}`"),
        ));
    }
    Ok(())
}

