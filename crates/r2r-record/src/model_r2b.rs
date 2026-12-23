//! Wave R2b IR extensions for ActiveRecord parity: `encrypts` and `generates_token_for`.

use crate::ir::SqlIr;
use crate::model::ModelSpec;
use serde::{Deserialize, Serialize};

/// A declarative `encrypts :col, ...` rule on a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptsSpec {
    pub columns: Vec<String>,
    #[serde(default)]
    pub deterministic: bool,
    #[serde(default)]
    pub downcase: bool,
    #[serde(default)]
    pub ignore_case: bool,
    #[serde(default)]
    pub support_unencrypted_data: bool,
    pub line: usize,
}

/// A declarative `generates_token_for :purpose, expires_in: ... do ... end` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenGeneratorSpec {
    pub purpose: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_expr: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_columns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_param: Option<String>,
    pub line: usize,
}

/// Database role target for multi-DB routing (`writing` or `reading`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbRole {
    Writing,
    Reading,
}

impl DbRole {
    /// Parse a DSL symbol/string (`"writing"` or `"reading"`) into a [`DbRole`].
    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "writing" => Some(Self::Writing),
            "reading" => Some(Self::Reading),
            _ => None,
        }
    }

    /// Return the canonical snake_case DSL role name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Writing => "writing",
            Self::Reading => "reading",
        }
    }
}

/// A declarative `connects_to` role-to-connection mapping on a model or concern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectsToSpec {
    pub writing: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reading: Option<String>,
    pub line: usize,
}

/// Return `true` when `model` declares a `connects_to` mapping with a `reading:` role.
pub fn model_has_read_replica(model: &ModelSpec) -> bool {
    model.connects_to.as_ref().is_some_and(|c| c.reading.is_some())
}

/// Return `true` when the unit configures a reading replica in `database` or any model's `connects_to`.
pub fn sql_has_read_replica(ir: &SqlIr) -> bool {
    ir.database
        .as_ref()
        .is_some_and(crate::ir::DatabaseSpec::has_reading_replica)
        || ir.models.iter().any(model_has_read_replica)
}

/// Return the matching `EncryptsSpec` when `col` is encrypted on `model`.
pub fn model_encrypts_for<'a>(model: &'a ModelSpec, col: &str) -> Option<&'a EncryptsSpec> {
    model
        .encrypts
        .iter()
        .find(|spec| spec.columns.iter().any(|c| c == col))
}

/// Return `true` when `model` declares at least one `encrypts` attribute.
pub fn model_has_encrypts(model: &ModelSpec) -> bool {
    !model.encrypts.is_empty()
}

/// Return `true` when any model in `ir` declares `encrypts`.
pub fn sql_has_encrypts(ir: &SqlIr) -> bool {
    ir.models.iter().any(model_has_encrypts)
}

/// Return `true` when any model in `ir` declares `generates_token_for`.
pub fn sql_has_token_generators(ir: &SqlIr) -> bool {
    ir.models.iter().any(|m| !m.token_generators.is_empty())
}

/// Look up a `TokenGeneratorSpec` on `model` by `purpose`.
pub fn model_token_generator<'a>(model: &'a ModelSpec, purpose: &str) -> Option<&'a TokenGeneratorSpec> {
    model.token_generators.iter().find(|t| t.purpose == purpose)
}

/// Return `true` when encrypted writes/queries must normalize plaintext to lowercase.
pub fn encrypts_effective_downcase(spec: &EncryptsSpec) -> bool {
    spec.downcase || spec.ignore_case
}

/// Sanitize a token `purpose` string into a valid snake_case Rust function suffix.
pub fn token_purpose_fn_suffix(purpose: &str) -> String {
    let mut out = String::with_capacity(purpose.len());
    let mut prev_us = false;
    for ch in purpose.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "token".to_string()
    } else {
        out
    }
}
