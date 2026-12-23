#![forbid(unsafe_code)]
//! Domain-agnostic data records, typed schemas, models, concerns, and validations for `r2r` and `sokuryu`.
//!
//! Zero SQL driver (`rusqlite`/`sqlx`) and zero HTTP (`axum`) dependencies: usable across
//! web (`r2r-axum`), SQL (`r2r-sql`), MCP (`r2r-rmcp`), CLI (`r2r-clap`), GPUI (`r2r-gpui`),
//! and background jobs (`r2r-jobs`).

pub mod emit_callbacks;
pub mod emit_dirty;
pub mod emit_nested;
pub mod emit_normalizes;
pub mod emit_r2b;
pub mod emit_validate;
pub mod emit_validate_prelude;
pub mod ir;
pub mod model;
pub mod model_digests;
pub mod model_ext;
pub mod model_r2;
pub mod model_r2b;
pub mod model_reader;
pub mod model_reader_behavior;
pub mod model_reader_ext;
pub mod model_reader_r2;
pub mod model_reader_r2b;
pub mod model_validate;
pub mod model_validate_ext;
pub mod model_validation;
pub mod password_policy;
pub mod query_reader;
pub mod record_ext;
pub mod schema;
pub mod schema_ddl;
pub mod schema_diff;
pub mod schema_types;
pub mod util;

pub use emit_callbacks::{emit_model_callbacks_pure, lower_tracked_callback_guard};
pub use emit_dirty::emit_model_dirty;
pub use emit_nested::emit_model_nested_attrs;
pub use emit_normalizes::{emit_model_normalizes, lower_normalize_expr};
pub use emit_r2b::{emit_model_token_helpers, emit_record_r2b_runtime};
pub use emit_validate::{
    build_guard, emit_model_validate_pure, lower_custom_validator_body, lower_ruby_predicate_body,
    sanitize_fn_suffix,
};
pub use emit_validate_prelude::{
    emit_standalone_models_rs, emit_validation_prelude, FORMAT_MATCH_HELPER,
    RECORD_JSON_ESCAPE_HELPER, VALIDATION_PRELUDE,
};
pub use ir::{
    DatabaseSpec, ExecuteSpec, QueryArgSpec, QueryReturn, QuerySpec, RecordFieldSpec,
    RecordHydrationSpec, RecordMethodSpec, RecordSpec, SqlAdapter, SqlIr,
};
pub use model::{
    model_primary_key, model_table, schema_col_to_scalar, table_to_record_fields, AggregateFn,
    AssocKind, AssociationSpec, AttachmentKind, AttachmentSpec, DependentAction, DestroyStep,
    FilterOp, InsertFromExpr, JoinClause, JoinKind, ModelQueryKind, ModelQuerySpec, ModelSpec,
    OrderClause, SerializerAssocSpec, SerializerSpec, WhereFilter,
};
pub use model_ext::{
    apply_sti_filters, callback_matches_event, expand_expr_sql, extract_dirty_signal_column,
    is_model_name, model_rust_ident, parse_expr_param_spec, resolve_model_expr,
    resolve_model_scope, rust_field_ident, sti_and_suffix, sti_insert_literal, sti_sql_literal,
    CallbackEvent, CallbackKind, CallbackSpec, ConcernSpec, EnumSpec, EnumValue, EnumVariant,
    ExprSpec, ModelMethodSpec, PasswordSpec, ScopeSpec,
};
pub use model_r2::{
    counter_cache_column, model_locking_column, model_locking_column_from_fields, IncludeNode,
    NestedAttrsSpec, NormalizeSpec, RejectIfSpec, StrictLoadingMode,
};
pub use model_reader::{
    parse_concern_call, parse_expr_call, parse_model_call, parse_serializer_call,
    validate_models_and_serializers,
};
pub use model_digests::{
    model_digests_for, model_has_digests, parse_digests_call, sql_has_digests,
    validate_model_digests_all, DigestsSpec,
};
pub use model_r2b::{
    encrypts_effective_downcase, model_encrypts_for, model_has_encrypts, model_has_read_replica,
    model_token_generator, sql_has_encrypts, sql_has_read_replica, sql_has_token_generators,
    token_purpose_fn_suffix, ConnectsToSpec, DbRole, EncryptsSpec, TokenGeneratorSpec,
};
pub use model_reader_r2::{
    parse_locking_column_call, parse_nested_attributes_call, parse_normalizes_call,
    parse_strict_loading_call, validate_model_r2,
};
pub use model_reader_r2b::{
    parse_connects_to_call, parse_encrypts_call, parse_generates_token_for_call, validate_model_r2b,
};
pub use model_validate::build_destroy_plan;
pub use model_validate_ext::{expand_model_concerns, hydrate_sti_tables};
pub use model_validation::{
    collect_model_validation_items, ComparisonOp, ComparisonSpec, ComparisonTarget,
    CustomValidationSpec, UniquenessSpec, ValidationContext, ValidationRule,
};
pub use password_policy::{
    is_any_password_col_name, is_model_password_digest_col, is_password_digest_col_name,
    is_password_param_name, is_plaintext_password_col_name, model_has_redacted_password_col,
    model_password_digest_columns, validate_password_columns,
};
pub use query_reader::{parse_execute_call, parse_query_call, parse_record_call};
pub use record_ext::record_method_return_type;
pub use schema::{
    emit_ddl, hydrate_sql_ir, is_sql_ident, parse_schema_file, parse_table_call,
    parse_virtual_table_call, validate_schema, ArrayElemType, ForeignKeySpec, MigrationFileSpec,
    SchemaColType, SchemaSpec, TableColumnSpec, TableIndexSpec, TableSpec, VirtualTableSpec,
};
pub use schema_diff::{
    diff_schemas, emit_migration_ddl, extract_schema_from_rbst, format_migration_sql, ColumnDiff,
    MigrationPlan, SchemaDiff, TableDiff,
};
pub use util::{
    extract_sql_placeholders, infer_query_effects, rewrite_placeholders_to_qmark, rust_str_lit,
    skip_sql_trivia, to_pascal, to_snake,
};
