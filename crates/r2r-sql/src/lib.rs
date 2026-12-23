#![forbid(unsafe_code)]

pub mod emit;
pub mod emit_attachments;
pub mod emit_hydrate;
pub mod emit_model;
mod emit_model_encrypts;
pub mod emit_model_includes;
pub mod emit_model_partial_update;
pub mod emit_model_r2;
pub mod emit_model_ext;
pub mod emit_model_mysql;
pub mod emit_model_mysql_ext;
pub mod emit_model_pg_ext;
pub mod emit_model_postgres;
pub mod emit_model_sql;
pub mod emit_model_sqlite;
pub mod emit_model_sqlite_ext;
pub mod emit_model_uniqueness;
pub mod emit_model_writes_sql;
pub mod emit_mysql;
pub mod emit_mysql_helpers;
pub mod emit_postgres;
pub mod emit_postgres_helpers;
pub mod emit_sqlite;
pub mod emit_sqlite_cache;
pub mod emit_sqlite_rt;
pub mod emit_sqlite_udf;
pub mod emit_stream;
pub mod pg_placeholders;
pub mod reader;
pub mod reflect;
pub mod table_access;

pub use r2r_record::{
    emit_callbacks, emit_dirty, emit_nested, emit_normalizes, emit_r2b, ir, model, model_ext,
    model_r2, model_r2b, model_reader, model_reader_behavior, model_reader_ext, model_reader_r2,
    model_reader_r2b, model_validate,
    model_validate_ext, model_validation, record_ext, schema, schema_ddl, schema_diff, schema_types,
};

pub use emit::{cargo_sql_deps, emit_db_rs, emit_db_rs_with_otel, files as emit_files};
pub use emit_attachments::{emit_attachments_ddl, emit_model_attachments};
pub use emit_sqlite_udf::{sql_mentions_attachable_ids, uses_action_text_attachable_ids};
pub use emit_stream::rewrite_placeholders_to_sqlite_positional;
pub use pg_placeholders::rewrite_placeholders_to_pg_dollar;
pub use r2r_record::{
    build_destroy_plan, callback_matches_event, counter_cache_column, emit_ddl,
    emit_model_callbacks_pure, emit_model_dirty, emit_model_nested_attrs, emit_model_normalizes,
    emit_model_token_helpers, emit_record_r2b_runtime, encrypts_effective_downcase,
    expand_model_concerns, expand_expr_sql, extract_dirty_signal_column,
    extract_sql_placeholders, hydrate_sql_ir, hydrate_sti_tables, infer_query_effects,
    is_model_name, is_sql_ident, lower_normalize_expr, lower_tracked_callback_guard,
    diff_schemas, emit_migration_ddl, extract_schema_from_rbst, format_migration_sql,
    model_digests_for, model_encrypts_for, model_has_digests, model_has_encrypts, model_has_read_replica, model_locking_column,
    model_locking_column_from_fields, model_primary_key, model_rust_ident,
    model_table, model_token_generator, parse_concern_call, parse_connects_to_call, parse_encrypts_call,
    parse_execute_call, parse_generates_token_for_call, parse_locking_column_call,
    parse_nested_attributes_call, parse_normalizes_call, parse_strict_loading_call,
    parse_expr_call, parse_model_call, parse_query_call, parse_record_call, parse_schema_file,
    parse_serializer_call, parse_table_call, parse_virtual_table_call, record_method_return_type,
    resolve_model_expr, resolve_model_scope, rewrite_placeholders_to_qmark, rust_field_ident,
    schema_col_to_scalar, sql_has_digests, sql_has_read_replica, sti_and_suffix, sti_insert_literal, sti_sql_literal,
    table_to_record_fields, validate_model_digests_all, validate_model_r2, validate_models_and_serializers, validate_schema,
    AggregateFn, CallbackEvent,
    ArrayElemType, AssocKind, AssociationSpec, AttachmentKind, AttachmentSpec, CallbackKind,
    CallbackSpec, ColumnDiff, ComparisonOp, ComparisonSpec, ComparisonTarget, ConcernSpec, ConnectsToSpec,
    CustomValidationSpec, DatabaseSpec, DbRole, DependentAction, DestroyStep, DigestsSpec, EnumSpec, EnumValue,
    EnumVariant, ExecuteSpec, ExprSpec, FilterOp, ForeignKeySpec, IncludeNode, InsertFromExpr,
    JoinClause, JoinKind, MigrationFileSpec, MigrationPlan, ModelMethodSpec, ModelQueryKind, ModelQuerySpec,
    ModelSpec, NestedAttrsSpec, NormalizeSpec, OrderClause, PasswordSpec, QueryArgSpec,
    QueryReturn, QuerySpec, RecordFieldSpec, RejectIfSpec,
    RecordHydrationSpec, RecordMethodSpec, RecordSpec, SchemaColType, SchemaDiff, SchemaSpec, ScopeSpec,
    SerializerAssocSpec, SerializerSpec, SqlAdapter, SqlIr, StrictLoadingMode, TableColumnSpec, TableDiff,
    TableIndexSpec, TableSpec, TokenGeneratorSpec, UniquenessSpec, ValidationContext,
    ValidationRule,
    VirtualTableSpec, WhereFilter,
};
pub use reader::{parse_database_call, read, validate_sql_ir};
pub use reflect::build_reflection;
pub use table_access::{extract_sql_table_accesses, SqlTableAccess};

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
