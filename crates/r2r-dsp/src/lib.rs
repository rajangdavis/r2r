#![forbid(unsafe_code)]

pub mod analyzer;
pub mod anneal;
pub mod emit;
pub mod emit_graph;
pub mod emit_targets;
pub mod ir;
pub mod laws;
pub mod reader;
pub mod reflect;

pub use analyzer::analyze;
pub use emit::files as emit_files;
pub use ir::DspIr;
pub use reader::read;
pub use reflect::build_reflection;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and semantically validate a real-time DSP specification (`dsp "..." do ... end`).
pub fn compile(path: &str, source: &str) -> Result<DspIr, CompileError> {
    let mut ir = reader::read(path, source)?;
    analyzer::analyze(&mut ir)?;
    Ok(ir)
}

/// Parse and validate a DSP specification while recording compiler profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<DspIr, CompileError> {
    let mut ir = profiler.time("parse_and_read", || reader::read(path, source))?;
    profiler.time("analyze", || analyzer::analyze(&mut ir))?;
    Ok(ir)
}

/// Native Rust real-time audio DSP compiler domain (`dsp`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DspDomain;

impl Domain for DspDomain {
    fn root_keyword(&self) -> &'static str {
        "dsp"
    }

    fn domain(&self) -> &'static str {
        "audio"
    }

    fn name(&self) -> &'static str {
        "r2r-dsp"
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
