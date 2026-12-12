#![forbid(unsafe_code)]

pub mod anneal;
pub mod analyzer;
pub mod director_ir;
pub mod emit;
pub mod gpu_parity;
pub mod gpu_shaders;
pub mod inspect;
pub mod ir;
pub mod laws;
pub mod laws_director;
pub mod layout;
pub mod packer;
pub mod reader;
pub mod reader_blocks;
pub mod reader_director;
pub mod reflect;
pub mod safetensors;

pub use anneal::emit_slm_anneal_bundle;
pub use analyzer::analyze;
pub use emit::files as emit_files;
pub use ir::SlmIr;
pub use reader::read;
pub use reflect::build_reflection;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and semantically validate a small language model unit: slm "..." do ... end.
pub fn compile(path: &str, source: &str) -> Result<SlmIr, CompileError> {
    let mut ir = reader::read(path, source)?;
    analyzer::analyze(&mut ir)?;
    Ok(ir)
}

/// Parse and validate an SLM unit while recording compiler profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<SlmIr, CompileError> {
    let mut ir = profiler.time("parse_and_read", || reader::read(path, source))?;
    profiler.time("analyze", || analyzer::analyze(&mut ir))?;
    Ok(ir)
}

/// Native Rust small-language-model compiler domain (slm).
#[derive(Debug, Default, Clone, Copy)]
pub struct SlmDomain;

impl Domain for SlmDomain {
    fn root_keyword(&self) -> &'static str {
        "slm"
    }

    fn domain(&self) -> &'static str {
        "ai"
    }

    fn name(&self) -> &'static str {
        "r2r-slm"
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
        Ok(profiler.time("reflect", || reflect::build_reflection(&ir)))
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
