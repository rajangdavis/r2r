//! Wave R2a IR extensions for ActiveRecord parity: `normalizes`, nested attributes,
//! optimistic locking, counter caches, strict loading, and recursive preload trees.

use crate::ir::RecordFieldSpec;
use crate::model::{AssociationSpec, ModelSpec};
use crate::schema::{SchemaColType, TableSpec};
use r2r_core::types::ScalarType;
use serde::{Deserialize, Serialize};

/// A declarative `normalizes :col, ..., with: ->(v) { ... }` rule on a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizeSpec {
    pub columns: Vec<String>,
    pub param_name: String,
    pub expr_source: String,
    #[serde(default)]
    pub apply_to_nil: bool,
    pub line: usize,
}

/// Rejection predicate for `accepts_nested_attributes_for ..., reject_if:`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RejectIfSpec {
    AllBlank,
    Method(String),
}

/// A declarative `accepts_nested_attributes_for :assoc, ...` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NestedAttrsSpec {
    pub assoc_name: String,
    #[serde(default)]
    pub allow_destroy: bool,
    #[serde(default)]
    pub update_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_if: Option<RejectIfSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    pub line: usize,
}

/// Compile-time strict-loading enforcement mode on a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrictLoadingMode {
    #[default]
    None,
    All,
    NPlusOneOnly,
}

impl StrictLoadingMode {
    /// Return true when strict loading is enabled (`:all` or `:n_plus_one_only`).
    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Return true when strict loading is disabled (used for serde skip).
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

/// One node in a recursive `includes`/`preload` association tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncludeNode {
    pub assoc: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<IncludeNode>,
}

/// Resolve the active optimistic locking column for a model from its schema table.
pub fn model_locking_column<'a>(m: &'a ModelSpec, table: Option<&'a TableSpec>) -> Option<&'a str> {
    if let Some(ref col) = m.locking_column {
        return Some(col.as_str());
    }
    if m.locking_enabled == Some(false) {
        return None;
    }
    table.and_then(|t| {
        t.columns
            .iter()
            .find(|c| c.name == "lock_version" && matches!(c.col_type, SchemaColType::BigInt | SchemaColType::Int))
            .map(|c| c.name.as_str())
    })
}

/// Resolve the active optimistic locking column for a model from its typed record fields.
pub fn model_locking_column_from_fields<'a>(
    m: &'a ModelSpec,
    fields: &'a [RecordFieldSpec],
) -> Option<&'a str> {
    if let Some(ref col) = m.locking_column {
        return Some(col.as_str());
    }
    if m.locking_enabled == Some(false) {
        return None;
    }
    fields
        .iter()
        .find(|f| f.name == "lock_version" && matches!(f.ty, ScalarType::I64 | ScalarType::I32))
        .map(|f| f.name.as_str())
}

/// Resolve the parent counter-cache column name for a `belongs_to` association.
pub fn counter_cache_column(owner_model: &ModelSpec, assoc: &AssociationSpec) -> Option<String> {
    let raw = assoc.counter_cache.as_ref()?;
    if raw == "true" || raw.is_empty() {
        Some(format!("{}_count", owner_model.table))
    } else {
        Some(raw.clone())
    }
}
