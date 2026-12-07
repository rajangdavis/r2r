pub mod emit;
pub mod ir;
pub mod reader;
pub mod reflect;

pub use emit::{emit_db_rs, files as emit_files};
pub use ir::{
    DatabaseSpec, ExecuteSpec, QueryArgSpec, QueryReturn, QuerySpec, RecordFieldSpec, RecordSpec,
    SqlAdapter, SqlIr,
};
pub use reader::{
    extract_sql_placeholders, infer_query_effects, parse_database_call, parse_execute_call,
    parse_query_call, parse_record_call, read, validate_sql_ir,
};
pub use reflect::build_reflection;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and semantically validate a SQL specification (`sql "..." do ... end`).
pub fn compile(path: &str, source: &str) -> Result<SqlIr, CompileError> {
    reader::read(path, source)
}

/// Parse and validate a SQL specification while recording profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<SqlIr, CompileError> {
    profiler.time("parse_and_read", || reader::read(path, source))
}

/// Native Rust SQL schema and query compiler domain (`sql`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SqlDomain;

impl Domain for SqlDomain {
    fn root_keyword(&self) -> &'static str {
        "sql"
    }

    fn domain(&self) -> &'static str {
        "web"
    }

    fn name(&self) -> &'static str {
        "r2r-sql"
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
