//! Compile-time IR, Prism parser, validator, and SHA-256 runtime for `digests :col` (`r2r-record`).

use crate::ir::SqlIr;
use crate::model::{model_primary_key, schema_col_to_scalar, FilterOp, ModelSpec};
use crate::model_r2b::model_encrypts_for;
use crate::model_reader::diag_loc;
use crate::model_reader_r2b::model_query_filter_sets;
use crate::schema::{is_sql_ident, TableSpec};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::{ScalarType, RUST_KW};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

/// A declarative `digests :col, ...` one-way SHA-256 digest rule on a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestsSpec {
    pub columns: Vec<String>,
    #[serde(default)]
    pub downcase: bool,
    pub line: usize,
}

/// Return the matching `DigestsSpec` when `col` is digested on `model`.
pub fn model_digests_for<'a>(model: &'a ModelSpec, col: &str) -> Option<&'a DigestsSpec> {
    model
        .digests
        .iter()
        .find(|spec| spec.columns.iter().any(|c| c == col))
}

/// Return `true` when `model` declares at least one `digests` attribute.
pub fn model_has_digests(model: &ModelSpec) -> bool {
    !model.digests.is_empty()
}

/// Return `true` when any model in `ir` declares `digests`.
pub fn sql_has_digests(ir: &SqlIr) -> bool {
    ir.models.iter().any(model_has_digests)
}

/// Parse `digests :token` or `digests :token, :api_key, downcase: true`.
pub fn parse_digests_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<DigestsSpec, CompileError> {
    if call.block.is_some() {
        return Err(diag_loc(
            path,
            source,
            index,
            &call.loc,
            "E-MODEL-DIGESTS-OPT",
            "`digests` does not accept a block",
        ));
    }
    if call.pos.is_empty() {
        return Err(diag_loc(
            path,
            source,
            index,
            &call.loc,
            "E-MODEL-DIGESTS-COL",
            "`digests` requires at least one column symbol",
        ));
    }
    let mut columns = Vec::with_capacity(call.pos.len());
    let mut seen = BTreeSet::new();
    for node in &call.pos {
        let col = prism_util::as_symbol_or_string(node).ok_or_else(|| {
            diag_loc(
                path,
                source,
                index,
                &node.location(),
                "E-MODEL-DIGESTS-COL",
                "`digests` columns must be symbols or strings",
            )
        })?;
        if !is_sql_ident(&col) || RUST_KW.contains(&col.as_str()) {
            return Err(diag_loc(
                path,
                source,
                index,
                &node.location(),
                "E-MODEL-DIGESTS-COL",
                format!("invalid column `{col}` in `digests`"),
            ));
        }
        if !seen.insert(col.clone()) {
            return Err(diag_loc(
                path,
                source,
                index,
                &node.location(),
                "E-MODEL-DIGESTS-DUP",
                format!("duplicate column `{col}` in `digests`"),
            ));
        }
        columns.push(col);
    }
    let mut downcase = false;
    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "downcase" => {
                downcase = prism_util::as_bool(val).ok_or_else(|| {
                    diag_loc(
                        path,
                        source,
                        index,
                        &val.location(),
                        "E-MODEL-DIGESTS-OPT",
                        "`downcase:` in `digests` must be true or false",
                    )
                })?;
            }
            other => {
                return Err(diag_loc(
                    path,
                    source,
                    index,
                    kloc,
                    "E-MODEL-DIGESTS-OPT",
                    format!("unknown `digests` option `{other}` (expected `downcase`)"),
                ));
            }
        }
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(DigestsSpec {
        columns,
        downcase,
        line,
    })
}

/// Validate `digests` declarations and query filters across all models.
pub fn validate_model_digests_all(
    path: &str,
    ir: &SqlIr,
    model_map: &BTreeMap<&str, &ModelSpec>,
    table_map: &BTreeMap<&str, &TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    for model in &ir.models {
        let table = table_map.get(model.table.as_str()).copied();
        validate_model_digests(path, model, table, diags);
    }
    validate_digested_queries(path, ir, model_map, diags);
}

fn validate_model_digests(
    path: &str,
    model: &ModelSpec,
    table: Option<&TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut seen_cols = BTreeSet::new();
    let pk_name = table.map(|t| model_primary_key(t).0);
    for spec in &model.digests {
        for col in &spec.columns {
            if !seen_cols.insert(col.as_str()) {
                diags.push(diag_line(
                    path,
                    spec.line,
                    "E-MODEL-DIGESTS-DUP",
                    format!("duplicate `digests :{col}` on model `{}`", model.name),
                ));
            }
            if crate::password_policy::is_any_password_col_name(col)
                || model.password.as_ref().is_some_and(|p| p.column == *col)
            {
                diags.push(diag_line(
                    path,
                    spec.line,
                    "E-PASSWORD-WEAK-HASH",
                    format!(
                        "`digests :{col}` on model `{}` is forbidden for password columns (`digests` uses fast SHA-256 for high-entropy tokens only); use `has_secure_password` + `hash_password`/`password_hash`",
                        model.name
                    ),
                ));
            }
            if model_encrypts_for(model, col).is_some() {
                diags.push(diag_line(
                    path,
                    spec.line,
                    "E-MODEL-DIGESTS-CONFLICT",
                    format!(
                        "cannot declare both `encrypts :{col}` and `digests :{col}` on model `{}`",
                        model.name
                    ),
                ));
            }
            let Some(tbl) = table else { continue };
            match tbl.columns.iter().find(|c| c.name == *col) {
                None => diags.push(diag_line(
                    path,
                    spec.line,
                    "E-MODEL-DIGESTS-COL",
                    format!(
                        "`digests :{col}` on model `{}` references unknown column on table `{}`",
                        model.name, tbl.name
                    ),
                )),
                Some(c) => {
                    if c.primary_key || pk_name == Some(col.as_str()) {
                        diags.push(diag_line(
                            path,
                            spec.line,
                            "E-MODEL-DIGESTS-PK",
                            format!("cannot digest primary key column `{col}` on model `{}`", model.name),
                        ));
                    } else if schema_col_to_scalar(c.col_type) != ScalarType::String {
                        diags.push(diag_line(
                            path,
                            spec.line,
                            "E-MODEL-DIGESTS-TYPE",
                            format!(
                                "`digests :{col}` on model `{}` requires a string/text column",
                                model.name
                            ),
                        ));
                    }
                }
            }
        }
    }
}

fn validate_digested_queries(
    path: &str,
    ir: &SqlIr,
    model_map: &BTreeMap<&str, &ModelSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    for mq in &ir.model_queries {
        for (target_name, filters) in model_query_filter_sets(mq) {
            let Some(model) = model_map.get(target_name).copied() else { continue };
            for filter in filters {
                let targets_model = filter.table_alias.is_none()
                    || filter.table_alias.as_deref() == Some(model.table.as_str());
                if !targets_model || model_digests_for(model, &filter.column).is_none() {
                    continue;
                }
                if !matches!(
                    filter.op,
                    FilterOp::Eq | FilterOp::Ne | FilterOp::IsNull | FilterOp::IsNotNull
                ) {
                    diags.push(diag_line(
                        path,
                        mq.line,
                        "E-MODEL-DIGESTS-QUERY",
                        format!(
                            "digested column `{}` only supports parameterized equality/NULL queries",
                            filter.column
                        ),
                    ));
                }
            }
        }
    }
}

pub(crate) const DIGESTS_RUNTIME_BODY: &str = r##"    pub fn digest_field(value: &str, downcase: bool) -> String {
        use ::sha2::Digest as _;
        let lowered;
        let input: &[u8] = if downcase {
            lowered = value.to_lowercase();
            lowered.as_bytes()
        } else {
            value.as_bytes()
        };
        let hash = ::sha2::Sha256::digest(input);
        let mut out = String::with_capacity(64);
        for b in hash {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{b:02x}"));
        }
        out
    }

    pub fn digest_field_opt(value: Option<&str>, downcase: bool) -> Option<String> {
        value.map(|v| digest_field(v, downcase))
    }
"##;
