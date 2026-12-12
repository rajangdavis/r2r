use crate::emit::to_snake;
use crate::ir::RecordFieldSpec;
use crate::schema::{SchemaColType, SchemaSpec, TableSpec};
use r2r_core::types::ScalarType;
use serde::{Deserialize, Serialize};

/// Association cardinality declared inside a `model` or `serializer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssocKind {
    BelongsTo,
    HasMany,
    HasOne,
}

/// Referential action triggered when an owner model record is destroyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependentAction {
    Destroy,
    DeleteAll,
    Nullify,
    RestrictWithError,
    RestrictWithException,
}

impl DependentAction {
    /// Parse a DSL `dependent:` symbol name.
    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "destroy" => Some(Self::Destroy),
            "delete_all" => Some(Self::DeleteAll),
            "nullify" => Some(Self::Nullify),
            "restrict_with_error" => Some(Self::RestrictWithError),
            "restrict_with_exception" => Some(Self::RestrictWithException),
            _ => None,
        }
    }
}

/// A typed model association (`belongs_to`, `has_many`, or `has_one`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssociationSpec {
    pub kind: AssocKind,
    pub name: String,
    pub target_model: String,
    pub foreign_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub polymorphic_as: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependent: Option<DependentAction>,
    pub line: usize,
}

/// One transactional step in a model's cascade destroy plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestroyStep {
    RestrictCheck {
        table: String,
        fk_col: String,
        poly_type_col: Option<(String, String)>,
        assoc_name: String,
    },
    /// Descendant `dependent: :restrict_with_*` check ordered before any deletion.
    CascadeSubqueryRestrict {
        table: String,
        where_sql: String,
        assoc_name: String,
    },
    Nullify {
        table: String,
        fk_col: String,
        poly_type_col: Option<(String, String)>,
    },
    /// Descendant `dependent: :nullify` executed before deleting parent rows.
    CascadeSubqueryNullify {
        table: String,
        fk_col: String,
        where_sql: String,
    },
    DeleteChild {
        table: String,
        fk_col: String,
        poly_type_col: Option<(String, String)>,
    },
    /// Recursive `dependent: :destroy` on a child model (cycle-checked, ordered leaf-first).
    CascadeSubqueryDelete {
        table: String,
        where_sql: String,
    },
}

/// Declarative column validation rule declared via `validates :col, ...`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidationRule {
    pub column: String,
    pub presence: bool,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub min_i64: Option<i64>,
    pub max_i64: Option<i64>,
    pub min_f64: Option<f64>,
    pub max_f64: Option<f64>,
    pub inclusion: Option<Vec<String>>,
    pub format: Option<String>,
    pub line: usize,
}

/// Attachment cardinality declared inside a model (has_one_attached / has_many_attached).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentKind {
    HasOne,
    HasMany,
}

/// A typed storage attachment declared on a ModelSpec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentSpec {
    pub kind: AttachmentKind,
    pub name: String,
    pub content_types: Vec<String>,
    pub max_bytes: Option<usize>,
    pub line: usize,
}

/// A typed Trax ORM model bound to a schema table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelSpec {
    pub name: String,
    pub table: String,
    pub associations: Vec<AssociationSpec>,
    pub validations: Vec<ValidationRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentSpec>,
    pub line: usize,
}

impl ModelSpec {
    /// Infer the default pluralized snake_case table name for a CamelCase model name.
    pub fn infer_default_table(model_name: &str) -> String {
        let snake = to_snake(model_name);
        if snake.ends_with('s') {
            snake
        } else {
            format!("{snake}s")
        }
    }

    pub fn find_assoc(&self, name: &str) -> Option<&AssociationSpec> {
        self.associations.iter().find(|a| a.name == name)
    }

    pub fn has_attachments(&self) -> bool {
        !self.attachments.is_empty()
    }
}

impl crate::ir::SqlIr {
    /// Return true when any model in this specification declares an attachment.
    pub fn has_attachments(&self) -> bool {
        self.models.iter().any(ModelSpec::has_attachments)
    }
}

/// One nested association field inside a `serializer` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializerAssocSpec {
    pub kind: AssocKind,
    pub name: String,
    pub serializer: String,
    pub line: usize,
}

/// A zero-allocation JSON serializer bound to a `ModelSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializerSpec {
    pub name: String,
    pub model: String,
    pub attributes: Vec<String>,
    pub associations: Vec<SerializerAssocSpec>,
    pub line: usize,
}

/// SQL comparison operator used in typed model `where` and `having` clauses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterOp {
    Eq,
    Ne,
    Lt,
    Lte,
    Gt,
    Gte,
    Like,
    NotLike,
    InIds,
    IsNull,
    IsNotNull,
}

impl FilterOp {
    pub fn as_sql(self) -> &'static str {
        match self {
            FilterOp::Eq => "=",
            FilterOp::Ne => "!=",
            FilterOp::Lt => "<",
            FilterOp::Lte => "<=",
            FilterOp::Gt => ">",
            FilterOp::Gte => ">=",
            FilterOp::Like => "LIKE",
            FilterOp::NotLike => "NOT LIKE",
            FilterOp::InIds => "IN",
            FilterOp::IsNull => "IS NULL",
            FilterOp::IsNotNull => "IS NOT NULL",
        }
    }

    /// Return true for unary SQL predicates (`IS NULL` / `IS NOT NULL`) with no bind param.
    pub fn is_unary(self) -> bool {
        matches!(self, FilterOp::IsNull | FilterOp::IsNotNull)
    }

    /// Return the logical negation of this comparison operator.
    pub fn negated(self) -> Self {
        match self {
            FilterOp::Eq => FilterOp::Ne,
            FilterOp::Ne => FilterOp::Eq,
            FilterOp::Lt => FilterOp::Gte,
            FilterOp::Lte => FilterOp::Gt,
            FilterOp::Gt => FilterOp::Lte,
            FilterOp::Gte => FilterOp::Lt,
            FilterOp::Like => FilterOp::NotLike,
            FilterOp::NotLike => FilterOp::Like,
            FilterOp::InIds => FilterOp::InIds,
            FilterOp::IsNull => FilterOp::IsNotNull,
            FilterOp::IsNotNull => FilterOp::IsNull,
        }
    }
}

/// One typed `WHERE` predicate on a model query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhereFilter {
    pub column: String,
    pub op: FilterOp,
    pub param_name: String,
    pub ty: ScalarType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_alias: Option<String>,
    #[serde(default)]
    pub negated: bool,
}

/// SQL JOIN direction for association joins on model queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinKind {
    Inner,
    Left,
}

/// One association JOIN clause on a model query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinClause {
    pub kind: JoinKind,
    pub assoc: String,
}

/// Scalar aggregate function for `ModelQueryKind::Aggregate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateFn {
    Sum,
    Avg,
    Min,
    Max,
}

impl AggregateFn {
    pub fn as_sql(self) -> &'static str {
        match self {
            AggregateFn::Sum => "SUM",
            AggregateFn::Avg => "AVG",
            AggregateFn::Min => "MIN",
            AggregateFn::Max => "MAX",
        }
    }
}

/// Projection expression for `ModelQueryKind::InsertFrom`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InsertFromExpr {
    Column(String),
    Param { name: String, ty: ScalarType },
    Now,
}

/// One `ORDER BY` clause on a model query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderClause {
    pub column: String,
    pub desc: bool,
}

/// Compile-time relational query shape synthesized for a `ModelSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ModelQueryKind {
    Count {
        filters: Vec<WhereFilter>,
        #[serde(default)]
        joins: Vec<JoinClause>,
        #[serde(default)]
        distinct: bool,
    },
    Find {
        eager_load: Option<String>,
    },
    List {
        filters: Vec<WhereFilter>,
        #[serde(default)]
        joins: Vec<JoinClause>,
        #[serde(default)]
        distinct: bool,
        order: Vec<OrderClause>,
        has_limit: bool,
        has_offset: bool,
        #[serde(default)]
        reverse_rows: bool,
        eager_load: Option<String>,
    },
    Paginate {
        filters: Vec<WhereFilter>,
        order: Vec<OrderClause>,
        eager_load: Option<String>,
    },
    Includes {
        assoc: String,
        filters: Vec<WhereFilter>,
        order: Vec<OrderClause>,
        has_limit: bool,
        has_offset: bool,
    },
    GroupHaving {
        filters: Vec<WhereFilter>,
        group_by: Vec<String>,
        having_op: FilterOp,
        having_param: String,
        order: Vec<OrderClause>,
        has_limit: bool,
    },
    UpsertAll {
        columns: Vec<String>,
        conflict_cols: Vec<String>,
        update_cols: Vec<String>,
    },
    Exists {
        filters: Vec<WhereFilter>,
        #[serde(default)]
        joins: Vec<JoinClause>,
    },
    First {
        filters: Vec<WhereFilter>,
        #[serde(default)]
        joins: Vec<JoinClause>,
        order: Vec<OrderClause>,
        #[serde(default)]
        bang: bool,
    },
    Pick {
        column: String,
        filters: Vec<WhereFilter>,
        #[serde(default)]
        joins: Vec<JoinClause>,
        order: Vec<OrderClause>,
    },
    Pluck {
        column: String,
        #[serde(default)]
        distinct: bool,
        filters: Vec<WhereFilter>,
        #[serde(default)]
        joins: Vec<JoinClause>,
        order: Vec<OrderClause>,
        has_limit: bool,
    },
    Aggregate {
        func: AggregateFn,
        column: String,
        filters: Vec<WhereFilter>,
        #[serde(default)]
        joins: Vec<JoinClause>,
    },
    Insert {
        columns: Vec<String>,
        returning_col: Option<String>,
        #[serde(default)]
        on_duplicate_skip: bool,
    },
    InsertFrom {
        source_model: String,
        source_filters: Vec<WhereFilter>,
        #[serde(default)]
        source_joins: Vec<JoinClause>,
        dest_columns: Vec<String>,
        select_exprs: Vec<InsertFromExpr>,
        #[serde(default)]
        on_duplicate_skip: bool,
    },
    UpdateAll {
        set_columns: Vec<String>,
        #[serde(default)]
        touch_updated_at: bool,
        filters: Vec<WhereFilter>,
    },
    DeleteAll {
        filters: Vec<WhereFilter>,
    },
    Destroy,
}

/// One synthesized typed model query attached to `SqlIr::model_queries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelQuerySpec {
    pub fn_name: String,
    pub model: String,
    pub kind: ModelQueryKind,
    pub line: usize,
}

/// Map a schema column type to its Rust `ScalarType`.
pub fn schema_col_to_scalar(col: SchemaColType) -> ScalarType {
    match col {
        SchemaColType::BigInt => ScalarType::I64,
        SchemaColType::Int => ScalarType::I32,
        SchemaColType::String | SchemaColType::Text | SchemaColType::Timestamp | SchemaColType::Blob | SchemaColType::Json => ScalarType::String,
        SchemaColType::Float => ScalarType::F64,
        SchemaColType::Bool => ScalarType::Bool,
    }
}

/// Derive typed `RecordFieldSpec` entries from a schema `TableSpec`.
pub fn table_to_record_fields(table: &TableSpec) -> Vec<RecordFieldSpec> {
    table
        .columns
        .iter()
        .map(|c| RecordFieldSpec {
            name: c.name.clone(),
            ty: schema_col_to_scalar(c.col_type),
            optional: c.nullable,
            line: c.line,
        })
        .collect()
}

/// Look up the schema `TableSpec` for a `ModelSpec`.
pub fn model_table<'a>(model: &ModelSpec, schema: Option<&'a SchemaSpec>) -> Option<&'a TableSpec> {
    schema.and_then(|s| s.tables.iter().find(|t| t.name == model.table))
}

/// Return the primary key column name and scalar type for a table (defaulting to `id: i64`).
pub fn model_primary_key(table: &TableSpec) -> (&str, ScalarType) {
    if let Some(pk) = table.columns.iter().find(|c| c.primary_key) {
        (pk.name.as_str(), schema_col_to_scalar(pk.col_type))
    } else if let Some(id) = table.columns.iter().find(|c| c.name == "id") {
        (id.name.as_str(), schema_col_to_scalar(id.col_type))
    } else {
        ("id", ScalarType::I64)
    }
}
