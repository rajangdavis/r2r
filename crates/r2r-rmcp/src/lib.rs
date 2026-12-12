pub mod emit;
pub mod ir;
pub mod ir_auth;
pub mod lower_ir;
pub mod lockfile;
pub mod reader;
pub mod reflect;
pub mod schema;

pub use emit::files as emit_files;
pub use emit::part_files as emit_part_files;
pub use ir::McpIr;
pub use lower_ir::{lower_mcp_ir, lower_to_ir, LoweredToolMeta, McpLoweredIr};
pub use reader::read;
pub use reflect::build_reflection;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and semantically validate an MCP server specification (`mcp "..." do ... end`).
pub fn compile(path: &str, source: &str) -> Result<McpIr, CompileError> {
    reader::read(path, source)
}

/// Parse and validate an MCP server specification while recording profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<McpIr, CompileError> {
    profiler.time("parse_and_read", || reader::read(path, source))
}

/// Native Rust Model Context Protocol compiler domain (`mcp`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RmcpDomain;

impl Domain for RmcpDomain {
    fn root_keyword(&self) -> &'static str {
        "mcp"
    }

    fn domain(&self) -> &'static str {
        "ai"
    }

    fn name(&self) -> &'static str {
        "r2r-rmcp"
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
