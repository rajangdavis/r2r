pub mod emit;
pub mod emit_format_ext;
pub mod emit_front;
mod emit_method_override;
pub mod emit_rack_defaults;
pub mod emit_response_cache;
mod emit_security;
pub mod emit_trace;
pub mod ir;
pub mod reader;
mod reader_front;
pub mod reflect;

pub use emit::{
    axum_layers_has_csrf, axum_layers_needs_base64, axum_layers_needs_bytes,
    axum_layers_needs_gzip, axum_layers_needs_outer_method_override, axum_layers_needs_ring,
    axum_layers_needs_tower, emit_axum_gzip_front_fn, emit_axum_layers_rs,
    emit_axum_layers_rs_with_otel, emit_layers_rs,
    files as emit_files,
};
pub use emit_format_ext::{axum_layers_has_format_extension, emit_axum_format_extension_fn};
pub use emit_front::{emit_axum_front_fn, emit_front_consts, front_config, FrontConfig, DEFAULT_FRONT_CACHE_MB};
pub use emit_rack_defaults::{emit_axum_rack_defaults_fn, rack_defaults_needs_full_middleware};
pub use emit_response_cache::{emit_response_cache_rs, emit_response_cache_rs_with_env};
pub use emit_trace::{emit_trace_module, emit_trace_module_with_service, otel_needs_ring_hex};
pub use ir::{LayerKind, TowerIr, TowerLayerSpec};
pub use reader::{parse_layer_call, read, validate_layers};
pub use reflect::build_reflection;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and semantically validate a middleware pipeline (`middleware "..." do ... end`).
pub fn compile(path: &str, source: &str) -> Result<TowerIr, CompileError> {
    reader::read(path, source)
}

/// Parse and validate a middleware pipeline while recording profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<TowerIr, CompileError> {
    profiler.time("parse_and_read", || reader::read(path, source))
}

/// Native Rust Tower HTTP middleware compiler domain (`middleware`).
#[derive(Debug, Default, Clone, Copy)]
pub struct TowerDomain;

impl Domain for TowerDomain {
    fn root_keyword(&self) -> &'static str {
        "middleware"
    }

    fn domain(&self) -> &'static str {
        "web"
    }

    fn name(&self) -> &'static str {
        "r2r-tower"
    }

    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        compile(path, source).map(|_| ())
    }

    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        let ir = compile(path, source)?;
        Ok(emit::files(&ir))
    }

    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        let ir = compile_profiled(path, source, profiler)?;
        let table = profiler.time("reflect", || reflect::build_reflection(&ir));
        Ok(table)
    }

    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let ir = compile_profiled(path, source, profiler)?;
        let table = profiler.time("reflect", || reflect::build_reflection(&ir));
        let files = profiler.time("emit_code", || emit::files(&ir));
        Ok((table, files))
    }
}
