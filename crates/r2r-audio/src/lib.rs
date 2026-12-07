#![forbid(unsafe_code)]

pub mod analyzer;
pub mod emit;
pub mod emit_runtime;
pub mod emit_spectral;
pub mod ir;
pub mod reader;
pub mod reflect;

pub use analyzer::analyze;
pub use emit::files as emit_files;
pub use ir::AudioIr;
pub use reader::read;
pub use reflect::build_reflection;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and semantically validate an audio DSP specification (`audio "..." do ... end`).
pub fn compile(path: &str, source: &str) -> Result<AudioIr, CompileError> {
    let mut ir = reader::read(path, source)?;
    analyzer::analyze(&mut ir)?;
    Ok(ir)
}

/// Parse and validate an audio specification while recording compiler profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<AudioIr, CompileError> {
    let mut ir = profiler.time("parse_and_read", || reader::read(path, source))?;
    profiler.time("analyze", || analyzer::analyze(&mut ir))?;
    Ok(ir)
}

/// Native Rust audio DSP compiler domain (`audio`).
#[derive(Debug, Default, Clone, Copy)]
pub struct AudioDomain;

impl Domain for AudioDomain {
    fn root_keyword(&self) -> &'static str {
        "audio"
    }

    fn domain(&self) -> &'static str {
        "audio"
    }

    fn name(&self) -> &'static str {
        "r2r-audio"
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
