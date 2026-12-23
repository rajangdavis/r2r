/// Declarative model SQL depth: expressions, enums, scopes, concerns, and STI helpers.
use crate::ir::{QueryArgSpec, SqlIr};
use crate::model::{FilterOp, ModelQueryKind, ModelSpec, WhereFilter};
use r2r_core::types::{ScalarType, RUST_KW};
use serde::{Deserialize, Serialize};

/// Rust keywords that cannot be spelled as raw identifiers.
pub const RAW_FORBIDDEN: &[&str] = &["self", "Self", "super", "crate"];

/// A declared SQL expression (`expr :name, type: :bool, args: {...}, sql: "..."`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExprSpec {
    pub name: String,
    pub ty: ScalarType,
    pub args: Vec<QueryArgSpec>,
    #[serde(default)]
    pub sql: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of_model: Option<String>,
    pub line: usize,
}

/// One stored value of an `enum` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnumValue {
    Int(i64),
    Str(String),
}

/// One named enum variant plus its persisted value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumVariant {
    pub name: String,
    pub value: EnumValue,
}

/// A Rails-compatible `enum` declaration bound to one model column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumSpec {
    pub name: String,
    pub column: String,
    pub variants: Vec<EnumVariant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
    pub line: usize,
}

impl EnumSpec {
    /// Rails-compatible derived scope name for a variant (`prefix_` / `_suffix` aware).
    pub fn scope_name(&self, variant: &str) -> String {
        if let Some(ref p) = self.prefix {
            format!("{p}_{variant}")
        } else if let Some(ref s) = self.suffix {
            format!("{variant}_{s}")
        } else {
            variant.to_string()
        }
    }

    /// Negated scope name for a variant (`not_involved_in_invisible`).
    pub fn negated_scope_name(&self, variant: &str) -> String {
        format!("not_{}", self.scope_name(variant))
    }

    /// Struct predicate helper name for a variant (`is_involved_in_invisible`).
    pub fn predicate_fn_name(&self, variant: &str) -> String {
        format!("is_{}", self.scope_name(variant))
    }

    /// Rust expression matching this variant's stored value.
    pub fn value_expr(&self, variant: &EnumVariant) -> String {
        match variant.value {
            EnumValue::Int(v) => format!("{v}"),
            EnumValue::Str(ref s) => format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")),
        }
    }
}

/// A Rails-style named scope declared via `scope :name, ->(...) { ... }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeSpec {
    pub name: String,
    pub params: Vec<String>,
    pub body_source: String,
    pub line: usize,
}

/// A reusable mixin declared via `concern :Timestamps do ... end`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConcernSpec {
    pub name: String,
    pub exprs: Vec<ExprSpec>,
    pub scopes: Vec<ScopeSpec>,
    #[serde(default)]
    pub associations: Vec<crate::model::AssociationSpec>,
    #[serde(default)]
    pub validations: Vec<crate::model::ValidationRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_validations: Vec<crate::model_validation::CustomValidationSpec>,
    #[serde(default)]
    pub attachments: Vec<crate::model::AttachmentSpec>,
    #[serde(default)]
    pub enums: Vec<EnumSpec>,
    #[serde(default)]
    pub methods: Vec<ModelMethodSpec>,
    #[serde(default)]
    pub callbacks: Vec<CallbackSpec>,
    #[serde(default)]
    pub queries: Vec<crate::ir::QuerySpec>,
    #[serde(default)]
    pub executes: Vec<crate::ir::ExecuteSpec>,
    #[serde(default)]
    pub records: Vec<crate::ir::RecordSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub encrypts: Vec<crate::model_r2b::EncryptsSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digests: Vec<crate::model_digests::DigestsSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_generators: Vec<crate::model_r2b::TokenGeneratorSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connects_to: Option<crate::model_r2b::ConnectsToSpec>,
    pub line: usize,
}

/// Collapse a possibly namespaced Rails model name into a Rust identifier.
pub fn model_rust_ident(name: &str) -> String {
    name.split("::").filter(|seg| !seg.is_empty()).collect::<String>()
}

/// Escape a column name that collides with a Rust keyword into a raw identifier.
pub fn rust_field_ident(col: &str) -> String {
    if RAW_FORBIDDEN.contains(&col) {
        return format!("{col}_field");
    }
    if RUST_KW.contains(&col) {
        return format!("r#{col}");
    }
    let mut out: String = col
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' { ch } else { '_' })
        .collect();
    if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

/// Return true when a symbol is a valid (optionally namespaced) CamelCase model name.
pub fn is_model_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.split("::").all(|seg| {
        let mut cs = seg.chars();
        cs.next().is_some_and(|c| c.is_ascii_uppercase())
            && cs.all(|c| c.is_ascii_alphanumeric())
            && !RUST_KW.contains(&seg)
    })
}

/// Resolve an `expr` name against model, included concerns, then top-level declarations.
pub fn resolve_model_expr<'a>(
    ir: &'a SqlIr,
    model: &'a ModelSpec,
    expr_name: &str,
) -> Option<&'a ExprSpec> {
    if let Some(expr) = model.exprs.iter().find(|e| e.name == expr_name) {
        return Some(expr);
    }
    for include in &model.includes {
        if let Some(concern) = ir.concerns.iter().find(|c| &c.name == include) {
            if let Some(expr) = concern.exprs.iter().find(|e| e.name == expr_name) {
                return Some(expr);
            }
        }
    }
    ir.exprs.iter().find(|e| {
        e.name == expr_name && e.of_model.as_deref().map_or(true, |owner| owner == model.name)
    })
}

/// Resolve a `scope` name against model, included concerns, then the STI parent model.
pub fn resolve_model_scope<'a>(
    ir: &'a SqlIr,
    model: &'a ModelSpec,
    scope_name: &str,
) -> Option<&'a ScopeSpec> {
    if let Some(scope) = model.scopes.iter().find(|s| s.name == scope_name) {
        return Some(scope);
    }
    for include in &model.includes {
        if let Some(concern) = ir.concerns.iter().find(|c| &c.name == include) {
            if let Some(scope) = concern.scopes.iter().find(|s| s.name == scope_name) {
                return Some(scope);
            }
        }
    }
    let parent = model.inherits_from.as_deref()?;
    let parent_model = ir.models.iter().find(|m| m.name == parent)?;
    parent_model
        .scopes
        .iter()
        .find(|s| s.name == scope_name)
        .or_else(|| {
            parent_model.includes.iter().find_map(|include| {
                ir.concerns
                    .iter()
                    .find(|c| &c.name == include)
                    .and_then(|c| c.scopes.iter().find(|s| s.name == scope_name))
            })
        })
}

/// Replace the `{t}` table placeholder of a declared expression's SQL.
pub fn expand_expr_sql(expr: &ExprSpec, table_alias: &str) -> String {
    expr.sql.replace("{t}", table_alias)
}

/// Encode expression arguments as the comma separated `name:type` filter param spec.
pub fn expr_param_spec(args: &[QueryArgSpec]) -> String {
    args.iter()
        .map(|a| format!("{}:{}", a.name, a.ty.as_dsl()))
        .collect::<Vec<_>>()
        .join(",")
}

/// Decode the comma separated `name:type` filter param spec back into argument specs.
pub fn parse_expr_param_spec(spec: &str) -> Vec<QueryArgSpec> {
    spec.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .filter_map(|part| {
            let (name, ty) = part.split_once(':')?;
            Some(QueryArgSpec { name: name.trim().to_string(), ty: ScalarType::from_dsl(ty.trim())? })
        })
        .collect()
}

/// Build the implicit STI `type` filter for a subclass model.
pub fn sti_filter(model: &ModelSpec) -> Option<WhereFilter> {
    model.inherits_from.as_ref()?;
    Some(WhereFilter {
        column: "type".to_string(),
        op: FilterOp::LiteralEq,
        param_name: model.sti_type_name(),
        ty: ScalarType::String,
        table_alias: None,
        negated: false,
    })
}

/// Prepend the implicit STI filter to every filter list carried by a query kind.
pub fn apply_sti_filters(kind: &mut ModelQueryKind, model: &ModelSpec) {
    let Some(filter) = sti_filter(model) else { return };
    match kind {
        ModelQueryKind::Count { filters, .. }
        | ModelQueryKind::List { filters, .. }
        | ModelQueryKind::Paginate { filters, .. }
        | ModelQueryKind::Includes { filters, .. }
        | ModelQueryKind::GroupHaving { filters, .. }
        | ModelQueryKind::Exists { filters, .. }
        | ModelQueryKind::First { filters, .. }
        | ModelQueryKind::Pick { filters, .. }
        | ModelQueryKind::Pluck { filters, .. }
        | ModelQueryKind::Aggregate { filters, .. }
        | ModelQueryKind::UpdateAll { filters, .. }
        | ModelQueryKind::DeleteAll { filters }
        | ModelQueryKind::Preload { filters, .. }
        | ModelQueryKind::FindBatch { filters, .. }
        | ModelQueryKind::Becomes { filters, .. } => filters.insert(0, filter),
        ModelQueryKind::Find { .. }
        | ModelQueryKind::Insert { .. }
        | ModelQueryKind::InsertFrom { .. }
        | ModelQueryKind::UpsertAll { .. }
        | ModelQueryKind::Destroy => {}
    }
}

/// SQL literal for the STI discriminator value, single-quote escaped.
pub fn sti_sql_literal(model: &ModelSpec) -> String {
    format!("'{}'", model.sti_type_name().replace('\'', "''"))
}

/// Append the implicit STI predicate to a hand-built WHERE clause.
pub fn sti_and_suffix(model: &ModelSpec, qual: Option<&str>) -> String {
    if model.inherits_from.is_none() {
        return String::new();
    }
    let column = match qual {
        Some(t) => format!("{t}.type"),
        None => "type".to_string(),
    };
    format!(" AND {column} = {}", sti_sql_literal(model))
}

/// Append the implicit STI literal `type` column to an `INSERT` column/value list.
pub fn sti_insert_literal(model: &ModelSpec, columns: &[String]) -> Option<(String, String)> {
    model.inherits_from.as_ref()?;
    if columns.iter().any(|c| c == "type") {
        return None;
    }
    Some(("type".to_string(), sti_sql_literal(model)))
}

/// A `has_secure_password` declaration on a model: the digest column, whether the
/// blank-password validation is on, and the `lookup:` query used by `authenticate_*_by`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordSpec {
    pub column: String,
    pub validations: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookup_query: Option<String>,
    pub line: usize,
}

/// One Ruby method (`def` or `def self.`) declared inside a `model` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelMethodSpec {
    pub name: String,
    pub is_class: bool,
    pub params: Vec<String>,
    pub body_source: String,
    pub line: usize,
}

impl ModelMethodSpec {
    /// Return true when this method answers a `?` predicate.
    pub fn is_predicate(&self) -> bool {
        self.name.ends_with('?')
    }
}

/// Persistence lifecycle event used by `on:` filters and callback dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallbackEvent {
    Create,
    Update,
    Destroy,
}

impl CallbackEvent {
    /// Parse a DSL callback event symbol (`:create`, `:update`, `:destroy`).
    pub fn from_dsl(name: &str) -> Option<Self> {
        match name {
            "create" => Some(Self::Create),
            "update" => Some(Self::Update),
            "destroy" => Some(Self::Destroy),
            _ => None,
        }
    }

    /// The DSL name of this callback event.
    pub fn as_dsl(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Destroy => "destroy",
        }
    }
}

/// All 20 Rails 8.1 lifecycle callbacks a model may declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallbackKind {
    BeforeValidation,
    AfterValidation,
    BeforeSave,
    AroundSave,
    AfterSave,
    BeforeCreate,
    AroundCreate,
    AfterCreate,
    BeforeUpdate,
    AroundUpdate,
    AfterUpdate,
    BeforeDestroy,
    AroundDestroy,
    AfterDestroy,
    AfterCommit,
    AfterCreateCommit,
    AfterUpdateCommit,
    AfterSaveCommit,
    AfterDestroyCommit,
    AfterRollback,
}

impl CallbackKind {
    /// Parse a Rails 8.1 DSL callback name.
    pub fn from_dsl(name: &str) -> Option<Self> {
        match name {
            "before_validation" => Some(Self::BeforeValidation),
            "after_validation" => Some(Self::AfterValidation),
            "before_save" => Some(Self::BeforeSave),
            "around_save" => Some(Self::AroundSave),
            "after_save" => Some(Self::AfterSave),
            "before_create" => Some(Self::BeforeCreate),
            "around_create" => Some(Self::AroundCreate),
            "after_create" => Some(Self::AfterCreate),
            "before_update" => Some(Self::BeforeUpdate),
            "around_update" => Some(Self::AroundUpdate),
            "after_update" => Some(Self::AfterUpdate),
            "before_destroy" => Some(Self::BeforeDestroy),
            "around_destroy" => Some(Self::AroundDestroy),
            "after_destroy" => Some(Self::AfterDestroy),
            "after_commit" => Some(Self::AfterCommit),
            "after_create_commit" => Some(Self::AfterCreateCommit),
            "after_update_commit" => Some(Self::AfterUpdateCommit),
            "after_save_commit" => Some(Self::AfterSaveCommit),
            "after_destroy_commit" => Some(Self::AfterDestroyCommit),
            "after_rollback" => Some(Self::AfterRollback),
            _ => None,
        }
    }

    /// The DSL name of this callback, as written inside a `model` block.
    pub fn as_dsl(self) -> &'static str {
        match self {
            Self::BeforeValidation => "before_validation",
            Self::AfterValidation => "after_validation",
            Self::BeforeSave => "before_save",
            Self::AroundSave => "around_save",
            Self::AfterSave => "after_save",
            Self::BeforeCreate => "before_create",
            Self::AroundCreate => "around_create",
            Self::AfterCreate => "after_create",
            Self::BeforeUpdate => "before_update",
            Self::AroundUpdate => "around_update",
            Self::AfterUpdate => "after_update",
            Self::BeforeDestroy => "before_destroy",
            Self::AroundDestroy => "around_destroy",
            Self::AfterDestroy => "after_destroy",
            Self::AfterCommit => "after_commit",
            Self::AfterCreateCommit => "after_create_commit",
            Self::AfterUpdateCommit => "after_update_commit",
            Self::AfterSaveCommit => "after_save_commit",
            Self::AfterDestroyCommit => "after_destroy_commit",
            Self::AfterRollback => "after_rollback",
        }
    }

    /// Return true only for callbacks that run after the write transaction commits.
    pub fn is_post_commit(self) -> bool {
        matches!(
            self,
            Self::AfterCommit
                | Self::AfterCreateCommit
                | Self::AfterUpdateCommit
                | Self::AfterSaveCommit
                | Self::AfterDestroyCommit
        )
    }

    /// Return true only for `after_rollback`.
    pub fn is_post_rollback(self) -> bool {
        matches!(self, Self::AfterRollback)
    }

    /// Return true for persistence callbacks executing inside the write transaction.
    pub fn is_in_tx(self) -> bool {
        matches!(
            self,
            Self::BeforeSave
                | Self::AroundSave
                | Self::AfterSave
                | Self::BeforeCreate
                | Self::AroundCreate
                | Self::AfterCreate
                | Self::BeforeUpdate
                | Self::AroundUpdate
                | Self::AfterUpdate
                | Self::BeforeDestroy
                | Self::AroundDestroy
                | Self::AfterDestroy
        )
    }

    /// Return true for `before_validation` and `after_validation`.
    pub fn is_validation(self) -> bool {
        matches!(self, Self::BeforeValidation | Self::AfterValidation)
    }

    /// Return true for `around_*` callbacks.
    pub fn is_around(self) -> bool {
        matches!(
            self,
            Self::AroundSave | Self::AroundCreate | Self::AroundUpdate | Self::AroundDestroy
        )
    }

    /// Return true when this callback accepts an `on:` lifecycle event filter.
    pub fn accepts_on(self) -> bool {
        matches!(
            self,
            Self::BeforeValidation | Self::AfterValidation | Self::AfterCommit | Self::AfterRollback
        )
    }
}

/// One lifecycle callback on a model: a statement symbol (`after_create :index_message`)
/// or an inline block (`before_create { self.token ||= expr(:token) }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackSpec {
    pub kind: CallbackKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_source: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on: Vec<CallbackEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_cond: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unless_cond: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signal_columns: Vec<String>,
    pub line: usize,
}

/// Extract the referenced column name from a dirty-tracking signal identifier.
pub fn extract_dirty_signal_column(ident: &str) -> Option<&str> {
    let col = ident
        .strip_prefix("saved_change_to_")
        .and_then(|s| s.strip_suffix('?'))
        .or_else(|| ident.strip_suffix("_changed?"))
        .or_else(|| ident.strip_suffix("_before_last_save"))
        .or_else(|| ident.strip_suffix("_was"))
        .or_else(|| ident.strip_suffix("_change"))?;
    (!col.is_empty()).then_some(col)
}

/// Return true when `cb` should run for persistence `event`.
pub fn callback_matches_event(cb: &CallbackSpec, event: CallbackEvent) -> bool {
    match cb.kind {
        CallbackKind::BeforeValidation | CallbackKind::AfterValidation => {
            if cb.on.is_empty() {
                matches!(event, CallbackEvent::Create | CallbackEvent::Update)
            } else {
                cb.on.contains(&event)
            }
        }
        CallbackKind::BeforeSave
        | CallbackKind::AroundSave
        | CallbackKind::AfterSave
        | CallbackKind::AfterSaveCommit => {
            matches!(event, CallbackEvent::Create | CallbackEvent::Update)
        }
        CallbackKind::BeforeCreate
        | CallbackKind::AroundCreate
        | CallbackKind::AfterCreate
        | CallbackKind::AfterCreateCommit => event == CallbackEvent::Create,
        CallbackKind::BeforeUpdate
        | CallbackKind::AroundUpdate
        | CallbackKind::AfterUpdate
        | CallbackKind::AfterUpdateCommit => event == CallbackEvent::Update,
        CallbackKind::BeforeDestroy
        | CallbackKind::AroundDestroy
        | CallbackKind::AfterDestroy
        | CallbackKind::AfterDestroyCommit => event == CallbackEvent::Destroy,
        CallbackKind::AfterCommit | CallbackKind::AfterRollback => {
            cb.on.is_empty() || cb.on.contains(&event)
        }
    }
}
