pub mod analyzer;
pub mod compute_eval;
pub mod emit_glsl;
pub mod emit_manifest;
pub mod emit_msl;
pub mod emit_sksl;
pub mod emit_webgl2;
pub mod emit_wgsl;
mod glsl_keywords;
pub mod ir;
pub mod reader;
mod reader_compute;
pub mod reflect;
pub mod types;

pub use analyzer::analyze;
pub use emit_manifest::emit_files;
pub use emit_sksl::emit_sksl;
pub use ir::{
    AssignOp, BinOp, CallKind, ComputeSpec, ConstSpec, Expr, ExprKind, FieldSpec, FnSpec,
    LiteralVal, ParamSpec, ShaderIr, Stmt, StorageAccess, StorageSpec, StructSpec, UnaryOp,
    UniformRange, UniformSpec, UniformValue, VarKind, VaryingSpec, WorkgroupSpec,
};
pub use reader::{read_raw, RawShader};
pub use reflect::build_reflection;
pub use types::{GlslType, Precision, Target, UniformLayout, UniformLayoutField};

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and analyze a `.rbst` shader unit into a typed [`ShaderIr`].
pub fn compile(path: &str, source: &str) -> Result<ShaderIr, CompileError> {
    let raw = reader::read_raw(path, source)?;
    analyzer::analyze(&raw)
}

/// Shader compiler domain (`shader "..." do ... end`).
#[derive(Debug, Default, Clone, Copy)]
pub struct GlslDomain;

impl Domain for GlslDomain {
    fn root_keyword(&self) -> &'static str {
        "shader"
    }

    fn domain(&self) -> &'static str {
        "gpu"
    }

    fn name(&self) -> &'static str {
        "r2r-glsl"
    }

    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        compile(path, source).map(|_| ())
    }

    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        let ir = compile(path, source)?;
        emit_manifest::emit_files(&ir)
    }

    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        let raw = profiler.time("parse_and_read", || reader::read_raw(path, source))?;
        let ir = profiler.time("analyze", || analyzer::analyze(&raw))?;
        let table = profiler.time("reflect", || reflect::build_reflection(&ir));
        Ok(table)
    }

    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let raw = profiler.time("parse_and_read", || reader::read_raw(path, source))?;
        let ir = profiler.time("analyze", || analyzer::analyze(&raw))?;
        let table = profiler.time("reflect", || reflect::build_reflection(&ir));
        let files = profiler.time("emit_code", || emit_manifest::emit_files(&ir))?;
        Ok((table, files))
    }
}
