pub mod analyzer;
pub mod anneal;
pub mod anneal_v2;
pub mod body;
mod body_case;
mod body_expr;
mod body_ext;
pub mod emit;
mod emit_crypto;
mod emit_frame;
mod emit_math;
mod emit_verify;
pub mod ir;
pub mod lower_ir;
mod lower_ir_case;
mod lower_ir_expr;
pub mod reader;
mod reader_decls;
mod reader_frame;
pub mod reflect;

pub use analyzer::analyze;
pub use anneal::emit_zero_anneal_bundle;
pub use anneal_v2::{emit_zero_anneal_v2_bundle, has_v2_memory_constructs};
pub use emit::{emit_via_ir, emit_via_ir_parts, files as emit_files, is_pure_ir_compatible};
pub use ir::{ZeroCoreIr, ZeroFrame, ZeroFrameField};
pub use lower_ir::{lower_ir_from_parts, lower_to_ir};
pub use reader::read;
pub use reflect::build_reflection;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and semantically validate a Zero-Core (`core "..." do ... end`) specification.
pub fn compile(path: &str, source: &str) -> Result<ZeroCoreIr, CompileError> {
    let ir = reader::read(path, source)?;
    analyzer::analyze(&ir)?;
    Ok(ir)
}

/// Parse and validate a Zero-Core specification while recording compiler profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<ZeroCoreIr, CompileError> {
    let ir = profiler.time("parse_and_read", || reader::read(path, source))?;
    profiler.time("analyze", || analyzer::analyze(&ir))?;
    Ok(ir)
}

/// Zero-Core standalone `#![no_std]` / `#![forbid(unsafe_code)]` compiler domain (`core`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ZeroCoreDomain;

impl Domain for ZeroCoreDomain {
    fn root_keyword(&self) -> &'static str {
        "core"
    }

    fn domain(&self) -> &'static str {
        "core"
    }

    fn name(&self) -> &'static str {
        "r2r-zero-dsl"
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
