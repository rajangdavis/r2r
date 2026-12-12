use crate::emit::handlers::params_is_checked;
use crate::ir::{McpIr, ToolSpec, TransportSpec};
use r2r_core::body::rust_string_literal;
use std::fmt::Write as _;

/// Emit a self-contained `src/otel.rs` for an `r2r-rmcp` server with `telemetry :otel`.
pub fn emit_otel_rs(ir: &McpIr) -> String {
    let cfg = ir
        .telemetry
        .as_ref()
        .expect("emit_otel_rs called without telemetry config");
    let is_http = matches!(ir.transport, TransportSpec::Http { .. });
    let service_name = cfg
        .service_name
        .clone()
        .unwrap_or_else(|| ir.name.clone());
    r2r_otel::emit::emit_otel_rs(&r2r_otel::emit::OtelEmitOpts {
        service_name,
        emit_request_id: cfg.request_id,
        emit_axum_middleware: is_http,
        emit_collector_hook: false,
        use_ring_rng: true,
    })
}

/// Emit private helpers for extracting/propagating W3C `traceparent` across
/// HTTP task-local context, stdio `_meta.traceparent`, and background tasks.
pub fn emit_mcp_otel_helpers(out: &mut String, ir: &McpIr) {
    if !ir.has_telemetry() {
        return;
    }
    out.push_str(
        r#"#[allow(dead_code)]
fn __mcp_trace_context(ctx: &rmcp::service::RequestContext<rmcp::RoleServer>) -> crate::otel::TraceContext {
    if let Some(ctx) = crate::otel::current_trace_context() {
        return crate::otel::child_context(&ctx);
    }
    if let Some(tp) = ctx.meta.get("traceparent").and_then(|v| v.as_str()) {
        if let Some((trace_id, parent_span_id, trace_flags)) = crate::otel::parse_traceparent(tp) {
            return crate::otel::child_context(&crate::otel::TraceContext {
                trace_id,
                span_id: parent_span_id,
                parent_span_id: None,
                trace_flags,
            });
        }
    }
    crate::otel::new_root_context()
}

#[allow(dead_code)]
async fn __with_optional_trace<F: std::future::Future>(
    ctx: Option<crate::otel::TraceContext>,
    fut: F,
) -> F::Output {
    if let Some(c) = ctx {
        crate::otel::with_trace_context(c, fut).await
    } else {
        fut.await
    }
}

"#,
    );
}

/// Return Axum middleware layer attachments for HTTP transport when telemetry is enabled.
pub fn http_otel_layers(ir: &McpIr) -> String {
    let Some(cfg) = ir.telemetry.as_ref() else {
        return String::new();
    };
    let mut layers = String::from(
        ".layer(axum::middleware::from_fn(crate::otel::apply_trace))",
    );
    if cfg.request_id {
        layers.push_str(
            ".layer(axum::middleware::from_fn(crate::otel::apply_request_id))",
        );
    }
    layers
}

/// Open the OTel trace-context wrapper at the top of an MCP tool handler body.
pub fn emit_tool_otel_open(out: &mut String, ret_ty: &str) {
    let _ = writeln!(
        out,
        "        let __otel_start = crate::otel::unix_time_nanos();"
    );
    let _ = writeln!(
        out,
        "        let __tool_ctx = __mcp_trace_context(&__ctx);"
    );
    let _ = writeln!(
        out,
        "        let __otel_res: {ret_ty} = crate::otel::with_trace_context(__tool_ctx.clone(), (async || -> {ret_ty} {{"
    );
}

/// Close the OTel wrapper at the bottom of an MCP tool handler and emit the `mcp.tool.call` span.
pub fn emit_tool_otel_close(out: &mut String, tool: &ToolSpec, ir: &McpIr) {
    let spec = tool.params.as_deref().and_then(|n| ir.find_params(n));
    let checked = spec.is_some_and(|p| params_is_checked(p, ir));
    let elicit = tool.uses_elicit;
    let fallible = tool.body.fallible;
    let guarded = ir.auth.is_some() && !tool.auth_guard.is_empty();

    out.push_str("        })()).await;\n");
    out.push_str("        let __otel_end = crate::otel::unix_time_nanos();\n");

    let status_expr = if elicit {
        r#"match &__otel_res {
            Ok(rmcp::model::CallToolResponse::Complete(r)) if r.is_error == Some(true) => (false, Some("tool error".to_string())),
            Ok(_) => (true, None),
            Err(e) => (false, Some(format!("{e:?}"))),
        }"#
    } else if tool.output.is_some() {
        if fallible || checked {
            r#"match &__otel_res {
            Ok(_) => (true, None),
            Err(_) => (false, Some("tool error".to_string())),
        }"#
        } else if guarded {
            r#"match &__otel_res {
            Ok(_) => (true, None),
            Err(e) => (false, Some(format!("{e:?}"))),
        }"#
        } else {
            "(true, None)"
        }
    } else if fallible || checked || guarded {
        r#"match &__otel_res {
            Ok(r) if r.is_error == Some(true) => (false, Some("tool error".to_string())),
            Ok(_) => (true, None),
            Err(e) => (false, Some(format!("{e:?}"))),
        }"#
    } else {
        "(true, None)"
    };

    let _ = writeln!(
        out,
        "        let (__otel_ok, __otel_err): (bool, Option<String>) = {status_expr};"
    );
    let _ = writeln!(
        out,
        r#"        crate::otel::record_span_with_context(&__tool_ctx, "mcp.tool.call", 2, __otel_start, __otel_end, __otel_ok, __otel_err.as_deref(), &[("mcp.tool.name", {})]);"#,
        rust_string_literal(&tool.name)
    );
    out.push_str("        __otel_res\n");
}

/// Open the OTel wrapper at the top of `ServerHandler::read_resource`.
pub fn emit_resource_otel_open(out: &mut String) {
    out.push_str("        let __otel_start = crate::otel::unix_time_nanos();\n");
    out.push_str("        let __res_ctx = __mcp_trace_context(&context);\n");
    out.push_str("        let __res_uri = request.uri.clone();\n");
    out.push_str("        let __otel_res: Result<ReadResourceResponse, rmcp::ErrorData> = crate::otel::with_trace_context(__res_ctx.clone(), (async || -> Result<ReadResourceResponse, rmcp::ErrorData> {\n");
}

/// Close the OTel wrapper at the bottom of `ServerHandler::read_resource` and emit the `mcp.resource.read` span.
pub fn emit_resource_otel_close(out: &mut String) {
    out.push_str("        })()).await;\n");
    out.push_str("        let __otel_end = crate::otel::unix_time_nanos();\n");
    out.push_str("        let (__otel_ok, __otel_err): (bool, Option<String>) = match &__otel_res {\n");
    out.push_str("            Ok(_) => (true, None),\n");
    out.push_str(r#"            Err(e) => (false, Some(format!("{e:?}"))),"#);
    out.push_str("\n        };\n");
    out.push_str(r#"        crate::otel::record_span_with_context(&__res_ctx, "mcp.resource.read", 2, __otel_start, __otel_end, __otel_ok, __otel_err.as_deref(), &[("mcp.resource.uri", __res_uri.as_str())]);"#);
    out.push_str("\n        __otel_res\n");
}
