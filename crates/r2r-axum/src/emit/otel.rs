use crate::ir::AxumIr;
use r2r_otel::emit::{emit_otel_rs as generate_otel_rs, OtelEmitOpts};
use r2r_otel::emit_collector::{emit_otel_collector_rs as generate_collector_rs, CollectorEmitOpts};
use r2r_sql::SqlAdapter;
use std::fmt::Write as _;

/// Resolve the effective OpenTelemetry `service.name`, falling back to `ir.name`.
pub fn resolve_service_name(ir: &AxumIr) -> String {
    ir.t6
        .telemetry
        .as_ref()
        .and_then(|t| t.service_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(ir.name.as_str())
        .to_string()
}

/// Resolve the OTel collector mount prefix:
/// explicit `mount:` / `collector: "/path"` -> `mount :traces, at: "..."` -> `"/sokuryu/traces"`.
pub fn resolve_collector_mount(ir: &AxumIr) -> String {
    if let Some(m) = ir
        .t6
        .telemetry
        .as_ref()
        .and_then(|t| t.collector_mount.as_deref())
    {
        return m.to_string();
    }
    if let Some(m) = ir.packs_cfg.mounts.iter().find(|m| m.pack == "traces") {
        return m.at.clone();
    }
    "/sokuryu/traces".to_string()
}

/// Emit the generated application's self-contained `src/otel.rs` runtime module.
pub fn emit_otel_rs(ir: &AxumIr) -> String {
    let request_id = ir.t6.telemetry.as_ref().map_or(true, |t| t.request_id);
    let opts = OtelEmitOpts {
        service_name: resolve_service_name(ir),
        emit_request_id: request_id,
        emit_axum_middleware: true,
        emit_collector_hook: ir.has_otel_collector(),
        use_ring_rng: true,
    };
    generate_otel_rs(&opts)
}

/// Emit the generated application's self-contained `src/otel_collector.rs` module.
pub fn emit_otel_collector_rs(ir: &AxumIr) -> String {
    let fail_closed = ir
        .t6
        .telemetry
        .as_ref()
        .map_or(true, |t| t.collector_fail_closed);
    let opts = CollectorEmitOpts {
        mount_prefix: resolve_collector_mount(ir),
        fail_closed_in_prod: fail_closed,
    };
    generate_collector_rs(&opts)
}

/// Emit `main()` initialization code for `OtelCollectorState` and the in-process span sink.
pub fn emit_main_collector_init(out: &mut String, ir: &AxumIr) {
    let fallback_path = ir
        .sql
        .database
        .as_ref()
        .filter(|d| d.adapter == SqlAdapter::Sqlite)
        .and_then(|d| d.path.as_deref())
        .unwrap_or(":memory:");
    out.push_str("    let __otel_db_path = std::env::var(\"OTEL_DB_PATH\")\n");
    out.push_str("        .ok()\n");
    out.push_str("        .filter(|s| !s.trim().is_empty())\n");
    out.push_str("        .or_else(|| std::env::var(\"DATABASE_PATH\").ok().filter(|s| !s.trim().is_empty()))\n");
    let _ = writeln!(out, "        .unwrap_or_else(|| {fallback_path:?}.to_string());");
    out.push_str("    let __otel_collector = match otel_collector::OtelCollectorState::open(&__otel_db_path) {\n");
    out.push_str("        Ok(state) => std::sync::Arc::new(state),\n");
    out.push_str("        Err(e) => {\n");
    out.push_str("            eprintln!(\"otel collector init failed ({__otel_db_path}): {e}\");\n");
    out.push_str("            std::process::exit(2);\n");
    out.push_str("        }\n");
    out.push_str("    };\n");
    out.push_str("    let __otel_sink_state = std::sync::Arc::clone(&__otel_collector);\n");
    out.push_str("    otel::register_span_sink(std::sync::Arc::new(move |span| {\n");
    out.push_str("        __otel_sink_state.record_emitted_span(span);\n");
    out.push_str("    }));\n");
    out.push_str("    otel_collector::spawn_grpc_server_from_env(std::sync::Arc::clone(&__otel_collector));\n");
}
#[cfg(test)]
mod grpc_runtime_tests {
    use r2r_otel::emit_collector::COLLECTOR_GRPC_RUNTIME;

    #[test]
    fn emitted_grpc_runtime_compiles() {
        let dir = std::env::temp_dir().join(format!("r2r_axum_otlp_grpc_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("runtime.rs");
        let stub = String::from(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\nuse std::sync::Arc;\n\
             pub struct OtelCollectorState;\n\
             impl OtelCollectorState {\n\
             pub fn ingest_otlp_protobuf(&self, _body: &[u8]) -> Result<usize, String> { Ok(0) }\n\
             }\n\n",
        ) + COLLECTOR_GRPC_RUNTIME;
        std::fs::write(&source, stub).unwrap();
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
        let output = std::process::Command::new(rustc)
            .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "r2r_axum_otlp_grpc_runtime_test", "-D", "warnings", "-o"])
            .arg(dir.join("libr2r_axum_otlp_grpc_runtime_test.rlib"))
            .arg(&source)
            .output()
            .expect("failed to run rustc");
        assert!(
            output.status.success(),
            "rustc rejected emitted runtime:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

