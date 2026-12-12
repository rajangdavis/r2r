pub mod analyzer;
pub mod bindings;
mod bindings_parse;
mod canvas;
mod charts;
pub mod connected;
pub mod emit;
pub mod emit_composed;
pub mod expr;
pub mod fragments;
pub mod ir;
pub mod reader;
pub mod responsive;
pub mod reflect;
pub mod view_compiler;

pub use connected::{ConnectedModule, ConnectedOp, ConnectedParam, ConnectedTy};
pub use emit::files as emit_files;
pub use emit_composed::{part_files, PartOutput};
pub use ir::TuiIr;
pub use reflect::build_reflection;

use fragments::ParsedSources;
use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;
use std::time::Instant;

/// Parse, validate, and lower a `.rbst` TUI source string into `TuiIr`.
pub fn compile(path: &str, source: &str) -> Result<TuiIr, CompileError> {
    compile_with_connected(path, source, &[])
}

/// Parse, validate, and lower a `.rbst` TUI source string with connected MCP modules.
pub fn compile_with_connected(
    path: &str,
    source: &str,
    connected: &[ConnectedModule],
) -> Result<TuiIr, CompileError> {
    let loaded = fragments::load(path, source)?;
    let parsed = ParsedSources::parse(&loaded)?;
    let app = reader::read_sources(&parsed, connected)?;
    analyzer::analyze_sources(&parsed, &app)
}

/// Parse, validate, and lower a `.rbst` TUI source string while recording profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<TuiIr, CompileError> {
    compile_with_connected_profiled(path, source, &[], profiler)
}

/// Parse, validate, and lower a `.rbst` TUI source string with connected MCP modules while profiling.
pub fn compile_with_connected_profiled(
    path: &str,
    source: &str,
    connected: &[ConnectedModule],
    profiler: &mut Profiler,
) -> Result<TuiIr, CompileError> {
    let t0 = Instant::now();
    let loaded = fragments::load(path, source)?;
    let parsed = ParsedSources::parse(&loaded)?;
    let app = reader::read_sources(&parsed, connected)?;
    let micros = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    profiler.record_phase("parse_and_read", micros, None);
    profiler.time("analyze", || analyzer::analyze_sources(&parsed, &app))
}

/// Ratatui TUI compiler domain (`tui "..." do ... end`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RatatuiDomain;

impl Domain for RatatuiDomain {
    fn root_keyword(&self) -> &'static str {
        "tui"
    }

    fn domain(&self) -> &'static str {
        "terminal"
    }

    fn name(&self) -> &'static str {
        "r2r-ratatui"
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
