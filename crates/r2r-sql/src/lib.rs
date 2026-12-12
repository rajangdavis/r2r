#![forbid(unsafe_code)]

pub mod emit;
pub mod emit_attachments;
pub mod emit_model;
pub mod emit_model_mysql;
pub mod emit_model_mysql_ext;
pub mod emit_model_pg_ext;
pub mod emit_model_postgres;
pub mod emit_model_sql;
pub mod emit_model_sqlite;
pub mod emit_model_sqlite_ext;
pub mod emit_model_writes_sql;
pub mod emit_mysql;
pub mod emit_mysql_helpers;
pub mod emit_postgres;
pub mod emit_postgres_helpers;
pub mod emit_sqlite;
pub mod emit_stream;
pub mod ir;
pub mod model;
pub mod model_reader;
pub mod model_validate;
pub mod pg_placeholders;
pub mod reader;
pub mod reflect;
pub mod schema;
pub mod schema_ddl;
pub mod table_access;

pub use emit::{cargo_sql_deps, emit_db_rs, emit_db_rs_with_otel, files as emit_files};
pub use emit_attachments::{emit_attachments_ddl, emit_model_attachments};
pub use emit_stream::rewrite_placeholders_to_sqlite_positional;
pub use pg_placeholders::rewrite_placeholders_to_pg_dollar;
pub use ir::{
    DatabaseSpec, ExecuteSpec, QueryArgSpec, QueryReturn, QuerySpec, RecordFieldSpec, RecordSpec,
    SqlAdapter, SqlIr,
};
pub use model::{
    model_primary_key, model_table, schema_col_to_scalar, table_to_record_fields, AggregateFn,
    AssocKind, AssociationSpec, AttachmentKind, AttachmentSpec, DependentAction, DestroyStep,
    FilterOp, InsertFromExpr, JoinClause, JoinKind, ModelQueryKind, ModelQuerySpec, ModelSpec,
    OrderClause, SerializerAssocSpec, SerializerSpec, ValidationRule, WhereFilter,
};
pub use model_reader::{parse_model_call, parse_serializer_call, validate_models_and_serializers};
pub use model_validate::build_destroy_plan;
pub use reader::{
    extract_sql_placeholders, infer_query_effects, parse_database_call, parse_execute_call,
    parse_query_call, parse_record_call, read, rewrite_placeholders_to_qmark, validate_sql_ir,
};
pub use reflect::build_reflection;
pub use table_access::{extract_sql_table_accesses, SqlTableAccess};
pub use schema::{
    emit_ddl, hydrate_sql_ir, is_sql_ident, parse_schema_file, parse_table_call,
    parse_virtual_table_call, validate_schema, ForeignKeySpec, MigrationFileSpec, SchemaColType,
    SchemaSpec, TableColumnSpec, TableIndexSpec, TableSpec, VirtualTableSpec,
};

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
