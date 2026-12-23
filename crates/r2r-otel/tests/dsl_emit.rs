#![cfg(feature = "dsl")]

use r2r_otel::dsl::{parse_telemetry_call, OtelConfig};
use r2r_otel::emit::{emit_otel_rs, emit_trace_module_compat, OtelEmitOpts};
use r2r_otel::emit_collector::{emit_otel_collector_rs, CollectorEmitOpts, OTEL_SPANS_SQLITE_DDL};

fn parse_one_call(src: &str, already_defined: bool) -> Result<OtelConfig, r2r_core::CompileError> {
    let parsed = ruby_prism::parse(src.as_bytes());
    let prog = parsed.node().as_program_node().unwrap();
    let stmt = prog.statements().body().iter().next().unwrap();
    let call = stmt.as_call_node().unwrap();
    parse_telemetry_call("app.rbst", src, &call, already_defined)
}

#[test]
fn parse_telemetry_call_valid_and_error_codes() {
    let cfg = parse_one_call(
        r##"telemetry :otel, service: "billing", request_id: false, collector: true"##,
        false,
    )
    .expect("valid telemetry call");
    assert_eq!(
        cfg,
        OtelConfig {
            otel: true,
            request_id: false,
            service_name: Some("billing".to_string()),
            collector: true,
            line: 1,
        }
    );

    let defaults = parse_one_call("telemetry :otel", false).expect("default telemetry");
    assert!(defaults.otel);
    assert!(defaults.request_id);
    assert!(!defaults.collector);
    assert!(defaults.service_name.is_none());

    let dup = parse_one_call("telemetry :otel", true).unwrap_err();
    assert_eq!(dup.diagnostics[0].code.as_deref(), Some("E-TELEMETRY-DUP"));

    let missing = parse_one_call("telemetry", false).unwrap_err();
    assert_eq!(missing.diagnostics[0].code.as_deref(), Some("E-TELEMETRY"));

    let bad_backend = parse_one_call("telemetry :datadog", false).unwrap_err();
    assert_eq!(bad_backend.diagnostics[0].code.as_deref(), Some("E-TELEMETRY"));

    let bad_opt = parse_one_call("telemetry :otel, bogus: true", false).unwrap_err();
    assert_eq!(bad_opt.diagnostics[0].code.as_deref(), Some("E-TELEMETRY-OPT"));

    let empty_svc = parse_one_call(r##"telemetry :otel, service: "   ""##, false).unwrap_err();
    assert_eq!(empty_svc.diagnostics[0].code.as_deref(), Some("E-TELEMETRY-OPT"));

    let bad_collector = parse_one_call(r##"telemetry :otel, collector: "yes""##, false).unwrap_err();
    assert_eq!(bad_collector.diagnostics[0].code.as_deref(), Some("E-TELEMETRY-OPT"));
}

#[test]
fn emit_otel_rs_and_compat_invariants() {
    let full = emit_otel_rs(&OtelEmitOpts {
        service_name: "orders-api".to_string(),
        emit_request_id: true,
        emit_axum_middleware: true,
        emit_collector_hook: true,
        use_ring_rng: true,
    });
    assert!(full.contains(r##"pub const DEFAULT_SERVICE_NAME: &str = "orders-api";"##));
    assert!(full.contains("static CURRENT_TRACE: TraceContext;"));
    assert!(full.contains("fn to_lower_hex("));
    assert!(full.contains("pub fn register_span_sink("));
    assert!(full.contains("pub fn record_child_span("));
    assert!(full.contains("pub fn record_span_with_context("));
    assert!(full.contains("pub async fn apply_trace("));
    assert!(full.contains("pub async fn apply_request_id("));
    assert!(!full.contains("::hex::"));
    assert!(!full.contains("hex::encode"));
    assert!(!full.contains("unsafe {"));

    let rmcp_style = emit_otel_rs(&OtelEmitOpts {
        service_name: "mcp-srv".to_string(),
        emit_request_id: false,
        emit_axum_middleware: false,
        emit_collector_hook: false,
        use_ring_rng: false,
    });
    assert!(rmcp_style.contains("/dev/urandom"));
    assert!(!rmcp_style.contains("::ring::"));
    assert!(!rmcp_style.contains("apply_trace"));
    assert!(!rmcp_style.contains("pub struct RequestId"));

    assert!(emit_trace_module_compat(false, false, None).is_empty());
    let rid_only = emit_trace_module_compat(false, true, None);
    assert!(rid_only.contains("pub struct RequestId(pub String);"));
    assert!(rid_only.contains("apply_request_id"));
    assert!(!rid_only.contains("apply_trace"));
    assert!(!rid_only.contains("parse_traceparent"));
}

#[test]
fn emit_otel_collector_rs_invariants() {
    assert!(OTEL_SPANS_SQLITE_DDL.contains("CREATE TABLE IF NOT EXISTS otel_spans"));
    assert!(OTEL_SPANS_SQLITE_DDL.contains("idx_otel_spans_trace_id"));

    let prod_guarded = emit_otel_collector_rs(&CollectorEmitOpts {
        mount_prefix: "/sokuryu/traces".to_string(),
        fail_closed_in_prod: true,
    });
    assert!(prod_guarded.contains("otel_spans"));
    assert!(prod_guarded.contains("/v1/traces"));
    assert!(prod_guarded.contains("CACHE_CONTROL"));
    assert!(prod_guarded.contains(r##""no-store""##));
    assert!(prod_guarded.contains("COLLECTOR_FAIL_CLOSED_IN_PROD: bool = true;"));
    assert!(prod_guarded.contains("SOKURYU_TRACES_ALLOW_PROD"));
    assert!(prod_guarded.contains("pub fn ingest_otlp_protobuf("));
    assert!(prod_guarded.contains("pub fn ingest_r2r1_spool("));
    assert!(prod_guarded.contains("application/x-protobuf"));
    assert!(prod_guarded.contains("application/x-r2r1-spans"));
    assert!(prod_guarded.contains("#![forbid(unsafe_code)]"));
    assert!(!prod_guarded.contains("<script"));
    assert!(!prod_guarded.contains("unsafe {"));
    assert!(!prod_guarded.contains("unsafe fn"));

    let unguarded = emit_otel_collector_rs(&CollectorEmitOpts {
        mount_prefix: "custom/traces/".to_string(),
        fail_closed_in_prod: false,
    });
    assert!(unguarded.contains(r##"COLLECTOR_MOUNT_PREFIX: &str = "/custom/traces";"##));
    assert!(unguarded.contains("COLLECTOR_FAIL_CLOSED_IN_PROD: bool = false;"));
}
