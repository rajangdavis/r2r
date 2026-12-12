use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use serde::{Deserialize, Serialize};

/// Parsed `telemetry :otel, ...` configuration shared across `r2r-axum`,
/// `r2r-rmcp`, and `r2r-tower`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelConfig {
    pub otel: bool,
    pub request_id: bool,
    pub service_name: Option<String>,
    pub collector: bool,
    pub line: usize,
}

fn has_ctrl_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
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

/// Parse a `telemetry :otel, service: "...", request_id: true/false, collector: true/false`
/// declaration from a `DslCall`, preserving exact error codes (`E-TELEMETRY-DUP`,
/// `E-TELEMETRY`, `E-TELEMETRY-OPT`, `E-SYNTAX`).
pub fn parse_telemetry_dsl_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    already_defined: bool,
) -> Result<OtelConfig, CompileError> {
    if already_defined {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-TELEMETRY-DUP",
            "duplicate `telemetry` declaration",
        ));
    }
    if call.block.is_some() {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-SYNTAX",
            "`telemetry` does not accept a block",
        ));
    }
    let raw = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-TELEMETRY",
                "`telemetry` requires `:otel`",
            )
        })?;
    if !raw.eq_ignore_ascii_case("otel") {
        return Err(bad_suggest(
            path,
            source,
            &call.pos[0].location(),
            "E-TELEMETRY",
            format!("unknown telemetry backend `{raw}` (expected `:otel`)"),
            &raw,
            ["otel"],
        ));
    }
    if call.pos.len() > 1 {
        return Err(bad_loc(
            path,
            source,
            &call.pos[1].location(),
            "E-TELEMETRY",
            "`telemetry` accepts one backend symbol plus keyword options",
        ));
    }

    let line = prism_util::node_token_span(index, source, &call.loc).line;
    let mut cfg = OtelConfig {
        otel: true,
        request_id: true,
        service_name: None,
        collector: false,
        line,
    };

    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "service" | "service_name" => {
                let s = prism_util::as_string(val).ok_or_else(|| {
                    bad_loc(
                        path,
                        source,
                        &val.location(),
                        "E-TELEMETRY-OPT",
                        "`service:` expects a non-empty string",
                    )
                })?;
                if s.trim().is_empty() || has_ctrl_or_nul(&s) {
                    return Err(bad_loc(
                        path,
                        source,
                        &val.location(),
                        "E-TELEMETRY-OPT",
                        "`service:` must be a non-empty printable string",
                    ));
                }
                cfg.service_name = Some(s);
            }
            "request_id" => {
                cfg.request_id = prism_util::as_bool(val).ok_or_else(|| {
                    bad_loc(
                        path,
                        source,
                        &val.location(),
                        "E-TELEMETRY-OPT",
                        "`request_id:` expects a boolean",
                    )
                })?;
            }
            "collector" => {
                cfg.collector = prism_util::as_bool(val).ok_or_else(|| {
                    bad_loc(
                        path,
                        source,
                        &val.location(),
                        "E-TELEMETRY-OPT",
                        "`collector:` expects a boolean",
                    )
                })?;
            }
            other => {
                return Err(bad_suggest(
                    path,
                    source,
                    kloc,
                    "E-TELEMETRY-OPT",
                    format!("unknown `telemetry` option `{other}:`"),
                    other,
                    ["service", "request_id", "collector"],
                ));
            }
        }
    }

    Ok(cfg)
}

/// Parse a `telemetry :otel, ...` declaration directly from a Prism `CallNode`.
pub fn parse_telemetry_call(
    path: &str,
    source: &str,
    call: &ruby_prism::CallNode<'_>,
    already_defined: bool,
) -> Result<OtelConfig, CompileError> {
    let index = LineIndex::new(source);
    let dsl = DslCall::from_call(call, &index, path, source)?;
    parse_telemetry_dsl_call(path, source, &dsl, &index, already_defined)
}
