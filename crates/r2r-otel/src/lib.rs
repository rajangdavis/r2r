#![forbid(unsafe_code)]

//! Standalone OpenTelemetry tracing, W3C Trace Context, OTLP/HTTP JSON codec,
//! and optional `r2r` DSL parser/code-emitters.
//!
//! With default features enabled (`default = []`), this crate depends strictly on
//! Rust `std` with zero external dependencies.

pub mod context;
pub mod grpc;
pub mod otlp;
mod otlp_json;
mod otlp_proto;
pub mod proto_schema;
pub mod span;

#[cfg(feature = "dsl")]
pub mod dsl;
#[cfg(feature = "dsl")]
pub mod emit;
#[cfg(feature = "dsl")]
mod emit_axum;
#[cfg(feature = "dsl")]
pub mod emit_collector;
#[cfg(feature = "dsl")]
mod emit_collector_ui;

pub use context::{
    current_context, current_traceparent, format_traceparent, parse_traceparent, random_hex_16,
    random_hex_32, sanitize_request_id, to_lower_hex, unix_time_nanos, with_context, TraceContext,
};
pub use grpc::{
    decode_ext_authz_check_request, decode_ext_authz_check_response, encode_ext_authz_check_request,
    encode_ext_authz_check_response, export_otlp_grpc_h2c, ExtAuthzAttributeContext,
    ExtAuthzCheckRequest, ExtAuthzCheckResponse, ExtAuthzDeniedResponse, ExtAuthzHttpRequest,
    ExtAuthzOkResponse, ExtAuthzRequest, ExtAuthzStatus, GrpcExportResult, OTLP_TRACE_EXPORT_PATH,
};
pub use otlp::{
    encode_otlp_http_json, export_otlp_http, export_otlp_http_protobuf, format_structured_log_line,
    json_escape, parse_otlp_http_endpoint, parse_otlp_http_json, OtlpEndpoint,
};
pub use otlp_proto::{
    decode_r2r1_span_spool, encode_otlp_export_response, encode_otlp_protobuf,
    encode_r2r1_span_spool, parse_otlp_protobuf, R2R1_FLAG_OTLP_TRACES_PROTO,
};
pub use proto_schema::{
    emit_envoy_ext_authz_proto, emit_otlp_trace_proto, emit_otlp_trace_service_proto,
};
pub use span::{RingSpanStore, SpanAttr, SpanAttrValue, SpanBuilder, SpanKind, SpanRecord, SpanStatus};
