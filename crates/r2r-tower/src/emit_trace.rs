use crate::ir::{LayerKind, TowerLayerSpec};

/// Returns true when the middleware stack enables `:trace` or `:request_id`,
/// requiring `ring` for CSPRNG trace/span/request IDs.
pub fn otel_needs_ring_hex(layers: &[TowerLayerSpec]) -> bool {
    layers
        .iter()
        .any(|l| matches!(l.kind, LayerKind::Trace | LayerKind::RequestId))
}

/// Emit structured OpenTelemetry tracing (`apply_trace`) and request-ID (`apply_request_id`)
/// Axum middleware helpers. Emits nothing when both flags are false.
pub fn emit_trace_module(has_trace: bool, has_request_id: bool) -> String {
    emit_trace_module_with_service(has_trace, has_request_id, None)
}

/// Emit structured OpenTelemetry tracing and request-ID Axum middleware helpers
/// with an optional default `OTEL_SERVICE_NAME` fallback.
pub fn emit_trace_module_with_service(
    has_trace: bool,
    has_request_id: bool,
    service_name: Option<&str>,
) -> String {
    r2r_otel::emit::emit_trace_module_compat(has_trace, has_request_id, service_name)
}

/// Append Axum `.layer(axum::middleware::from_fn(...))` calls for tracing and request-ID.
/// When `use_crate_otel` is true, delegates to `crate::otel::apply_trace` (and
/// `crate::otel::apply_request_id` when enabled) so the application shares a single
/// `CURRENT_TRACE` task-local.
pub(crate) fn emit_trace_layer_attachments(
    out: &mut String,
    has_trace: bool,
    has_request_id: bool,
    use_crate_otel: bool,
) {
    if use_crate_otel {
        out.push_str("\n        .layer(axum::middleware::from_fn(crate::otel::apply_trace))");
        if has_request_id {
            out.push_str(
                "\n        .layer(axum::middleware::from_fn(crate::otel::apply_request_id))",
            );
        }
    } else {
        if has_trace {
            out.push_str("\n        .layer(axum::middleware::from_fn(apply_trace))");
        }
        if has_request_id {
            out.push_str("\n        .layer(axum::middleware::from_fn(apply_request_id))");
        }
    }
}
