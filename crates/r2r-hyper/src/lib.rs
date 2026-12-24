pub mod emit;
pub mod ir;
pub mod reader;
pub mod reflect;

pub use emit::{
    cargo_http_client_deps, cargo_http_client_deps_with_fips, cargo_tls_deps,
    cargo_tls_server_deps, emit_http_client_rs, emit_http_client_rs_with_fips,
    emit_listener_rs, emit_tls_rs, emit_tls_server_rs, files as emit_files,
};
pub use ir::{
    effective_tls_profile, is_valid_tls_domain, parse_tls_profile, HyperConfig, HyperIr,
    TlsConfig, TlsProfile,
};
pub use reader::read;
pub use reflect::build_reflection;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and semantically validate an HTTP transport specification (`http "..." do ... end`).
pub fn compile(path: &str, source: &str) -> Result<HyperIr, CompileError> {
    reader::read(path, source)
}

/// Parse and validate an HTTP transport specification while recording profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<HyperIr, CompileError> {
    profiler.time("parse_and_read", || reader::read(path, source))
}

/// Native Rust Hyper HTTP transport & TLS compiler domain (`http`).
#[derive(Debug, Default, Clone, Copy)]
pub struct HyperDomain;

impl Domain for HyperDomain {
    fn root_keyword(&self) -> &'static str {
        "http"
    }

    fn domain(&self) -> &'static str {
        "web"
    }

    fn name(&self) -> &'static str {
        "r2r-hyper"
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
