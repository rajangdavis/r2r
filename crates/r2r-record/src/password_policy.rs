//! Compile-time unconditional password-hashing guardrail classifiers and schema/model validation (`r2r-record`).

use crate::ir::SqlIr;
use crate::model::ModelSpec;
use crate::model_r2b::model_encrypts_for;
use crate::schema::{SchemaColType, TableSpec};
use r2r_core::diagnostic::{Diagnostic, Span};

const PASSWORD_STEMS: &[&str] = &["password", "passwd", "passphrase"];

const PLAINTEXT_MODIFIERS: &[&str] = &[
    "plain",
    "plaintext",
    "raw",
    "clear",
    "cleartext",
    "text",
    "str",
    "string",
    "val",
    "value",
    "secret",
    "confirmation",
    "confirm",
    "old",
    "new",
    "current",
    "temp",
    "tmp",
    "backup",
    "unhashed",
    "1",
    "2",
];

const BOOLEAN_FLAG_PREFIXES: &[&str] = &[
    "has",
    "is",
    "must",
    "should",
    "require",
    "requires",
    "need",
    "needs",
    "allow",
    "allows",
    "can",
    "skip",
    "force",
    "forgot",
];

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

fn is_plaintext_storage_type(ty: SchemaColType) -> bool {
    matches!(
        ty,
        SchemaColType::String
            | SchemaColType::Text
            | SchemaColType::Blob
            | SchemaColType::Citext
            | SchemaColType::Json
            | SchemaColType::Jsonb
            | SchemaColType::Array
    )
}

/// Return `true` when `name` names a hashed password digest column (e.g. `password_digest`, `user_password_hash`).
pub fn is_password_digest_col_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let segs: Vec<&str> = lower.split('_').filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 {
        return false;
    }
    let last = segs[segs.len() - 1];
    let prev = segs[segs.len() - 2];
    matches!(last, "digest" | "hash" | "hashed") && PASSWORD_STEMS.contains(&prev)
}

/// Return `true` when `name` names a plaintext password column (never a digest or metadata column).
pub fn is_plaintext_password_col_name(name: &str) -> bool {
    if is_password_digest_col_name(name) {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    let segs: Vec<&str> = lower.split('_').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return false;
    }
    let last = segs[segs.len() - 1];
    if PASSWORD_STEMS.contains(&last) {
        let earlier = &segs[..segs.len() - 1];
        return !earlier.iter().any(|s| BOOLEAN_FLAG_PREFIXES.contains(s));
    }
    segs.iter().enumerate().any(|(idx, seg)| {
        PASSWORD_STEMS.contains(seg)
            && !segs[..idx].iter().any(|s| BOOLEAN_FLAG_PREFIXES.contains(s))
            && segs[idx + 1..]
                .iter()
                .all(|after| PLAINTEXT_MODIFIERS.contains(after))
    })
}

/// Return `true` when an HTTP/handler/query parameter name carries a plaintext password.
pub fn is_password_param_name(name: &str) -> bool {
    is_plaintext_password_col_name(name)
}

/// Return `true` when `name` is either a plaintext password column or a password digest column.
pub fn is_any_password_col_name(name: &str) -> bool {
    is_plaintext_password_col_name(name) || is_password_digest_col_name(name)
}

/// Return `true` when `col` is a password digest column on `model`.
pub fn is_model_password_digest_col(model: &ModelSpec, col: &str) -> bool {
    model.password.as_ref().is_some_and(|p| p.column == col) || is_password_digest_col_name(col)
}

/// Return all password digest column names on `model` (checking `table` columns plus `has_secure_password`).
pub fn model_password_digest_columns<'a>(
    model: &'a ModelSpec,
    table: Option<&'a TableSpec>,
) -> Vec<&'a str> {
    match table {
        Some(tbl) => tbl
            .columns
            .iter()
            .filter(|c| is_model_password_digest_col(model, &c.name))
            .map(|c| c.name.as_str())
            .collect(),
        None => model
            .password
            .as_ref()
            .map(|p| p.column.as_str())
            .into_iter()
            .collect(),
    }
}

/// Return `true` when `model` has any password digest column requiring `Debug` redaction.
pub fn model_has_redacted_password_col(model: &ModelSpec, table: Option<&TableSpec>) -> bool {
    model.password.is_some()
        || table.is_some_and(|tbl| {
            tbl.columns
                .iter()
                .any(|c| is_model_password_digest_col(model, &c.name))
        })
}

/// Reject plaintext password columns across `ir.schema` unless every bound model declares `encrypts :<col>`.
pub fn validate_password_columns(path: &str, ir: &SqlIr, diags: &mut Vec<Diagnostic>) {
    let Some(schema) = ir.schema.as_ref() else {
        return;
    };
    for table in &schema.tables {
        let bound_models: Vec<&ModelSpec> = ir
            .models
            .iter()
            .filter(|m| m.table == table.name)
            .collect();
        for col in &table.columns {
            if !is_plaintext_storage_type(col.col_type) {
                continue;
            }
            if !is_plaintext_password_col_name(&col.name) {
                continue;
            }
            let all_encrypted = !bound_models.is_empty()
                && bound_models
                    .iter()
                    .all(|m| model_encrypts_for(m, &col.name).is_some());
            if all_encrypted {
                continue;
            }
            let msg = if bound_models.is_empty() {
                format!(
                    "table `{}` declares plaintext password column `{}` (`{}`): plaintext password storage is forbidden (zero escape hatch); use `password_digest` + `has_secure_password` + `hash_password`/`password_hash` for user passwords, or bind a model with `encrypts :{}` on every model for outbound credentials (e.g. `smtp_password`)",
                    table.name,
                    col.name,
                    col.col_type.as_str(),
                    col.name
                )
            } else {
                let missing: Vec<&str> = bound_models
                    .iter()
                    .filter(|m| model_encrypts_for(m, &col.name).is_none())
                    .map(|m| m.name.as_str())
                    .collect();
                format!(
                    "table `{}` declares plaintext password column `{}` (`{}`) without `encrypts :{}` on model(s) [{}]: plaintext password storage is forbidden (zero escape hatch); use `password_digest` + `has_secure_password` + `hash_password`/`password_hash` for user passwords, or declare `encrypts :{}` on every model bound to `{}` for outbound credentials",
                    table.name,
                    col.name,
                    col.col_type.as_str(),
                    col.name,
                    missing.join(", "),
                    col.name,
                    table.name
                )
            };
            diags.push(diag_line(path, col.line, "E-PASSWORD-PLAINTEXT-COL", msg));
        }
    }
}

