pub mod analyzer;
pub mod emit;
pub mod emit_shader;
pub mod emit_svg;
pub mod ir;
pub mod reader;
mod reader_svg;
pub mod reflect;

pub use analyzer::analyze;
pub use emit::files as emit_files;
pub use ir::VideoIr;
pub use reader::read;
pub use reflect::build_reflection;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and semantically validate a programmatic video specification (`video "..." do ... end`).
pub fn compile(path: &str, source: &str) -> Result<VideoIr, CompileError> {
    let ir = reader::read(path, source)?;
    analyzer::analyze(&ir)?;
    Ok(ir)
}

/// Parse and validate a video specification while recording profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<VideoIr, CompileError> {
    let ir = profiler.time("parse_and_read", || reader::read(path, source))?;
    profiler.time("analyze", || analyzer::analyze(&ir))?;
    Ok(ir)
}

/// Native Rust `fframes` programmatic video compiler domain (`video`).
#[derive(Debug, Default, Clone, Copy)]
pub struct FframesDomain;

impl Domain for FframesDomain {
    fn root_keyword(&self) -> &'static str {
        "video"
    }

    fn domain(&self) -> &'static str {
        "video"
    }

    fn name(&self) -> &'static str {
        "r2r-fframes"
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
