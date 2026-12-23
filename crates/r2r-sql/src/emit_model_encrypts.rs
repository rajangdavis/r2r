//! Codegen helpers for Wave R2b `encrypts` and `digests` parameter pre-processing and row decryption.

use crate::emit::rust_str_lit;
use crate::emit_model_sql::{ModelParamSpec, ModelQueryPlan};
use crate::emit_stream::emit_sqlite_tuple_bind_exprs;
use crate::ir::RecordFieldSpec;
use crate::model::{FilterOp, ModelSpec, WhereFilter};
use crate::model_ext::rust_field_ident;
use r2r_core::types::ScalarType;
use r2r_record::{encrypts_effective_downcase, model_digests_for, model_encrypts_for, DigestsSpec, EncryptsSpec};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Crypto metadata attached to a `ModelParamSpec` when the parameter binds
/// an `encrypts` or `digests` column in a write or equality filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParamEncryptSpec {
    Encrypt { table: String, column: String, deterministic: bool, downcase: bool },
    Digest { downcase: bool },
}

/// Build `ParamEncryptSpec` when `col` is declared in `model.encrypts` or `model.digests`.
pub(crate) fn param_encrypt_for_col(model: &ModelSpec, col: &str) -> Option<ParamEncryptSpec> {
    if let Some(spec) = model_encrypts_for(model, col) {
        return Some(ParamEncryptSpec::Encrypt {
            table: model.table.clone(),
            column: col.to_string(),
            deterministic: spec.deterministic,
            downcase: encrypts_effective_downcase(spec),
        });
    }
    model_digests_for(model, col).map(|spec| ParamEncryptSpec::Digest { downcase: spec.downcase })
}

/// Return `true` when `col` requires pre-write encryption or SHA-256 digesting.
pub(crate) fn col_has_write_crypto(model: &ModelSpec, col: &str) -> bool {
    model_encrypts_for(model, col).is_some() || model_digests_for(model, col).is_some()
}

/// Attach `ParamEncryptSpec` to filter parameters targeting encrypted or digested columns on `model`.
pub(crate) fn attach_filter_encrypts(model: &ModelSpec, filters: &[WhereFilter], args: &mut [ModelParamSpec]) {
    for f in filters {
        if f.op.binds_no_param() || matches!(f.op, FilterOp::InIds | FilterOp::Expr) { continue; }
        let targets_model = f.table_alias.is_none() || f.table_alias.as_deref() == Some(model.table.as_str());
        if !targets_model { continue; }
        let Some(enc) = param_encrypt_for_col(model, &f.column) else { continue; };
        if let Some(arg) = args.iter_mut().find(|a| a.name == f.param_name) { arg.encrypt = Some(enc); }
    }
}

/// Look up an `EncryptsSpec` for `col` in a slice of specs.
pub(crate) fn encrypts_for_list<'a>(specs: &'a [EncryptsSpec], col: &str) -> Option<&'a EncryptsSpec> {
    specs.iter().find(|spec| spec.columns.iter().any(|c| c == col))
}

/// Look up an `EncryptsSpec` for `col` on a synthesized `ModelQueryPlan`.
pub(crate) fn plan_encrypts_for<'a>(plan: &'a ModelQueryPlan, col: &str) -> Option<&'a EncryptsSpec> {
    encrypts_for_list(&plan.model_encrypts, col)
}

/// Look up a `DigestsSpec` for `col` on a synthesized `ModelQueryPlan`.
pub(crate) fn plan_digests_for<'a>(plan: &'a ModelQueryPlan, col: &str) -> Option<&'a DigestsSpec> {
    plan.model_digests.iter().find(|spec| spec.columns.iter().any(|c| c == col))
}

fn emit_enc_local(out: &mut String, indent: &str, name: &str, tlit: &str, clit: &str, val: &str, opt: bool, det: bool, dc: bool) {
    if opt {
        let _ = writeln!(out, "{indent}let __enc_{name} = record_crypto::encrypt_field_opt({tlit}, {clit}, {val}.as_deref(), {det}, {dc})?;");
    } else {
        let _ = writeln!(out, "{indent}let __enc_{name} = record_crypto::encrypt_field({tlit}, {clit}, {val}.as_str(), {det}, {dc})?;");
    }
}

fn emit_digest_local(out: &mut String, indent: &str, name: &str, val: &str, opt: bool, dc: bool) {
    if opt {
        let _ = writeln!(out, "{indent}let __enc_{name} = record_crypto::digest_field_opt({val}.as_deref(), {dc});");
    } else {
        let _ = writeln!(out, "{indent}let __enc_{name} = record_crypto::digest_field({val}.as_str(), {dc});");
    }
}

/// Emit `let __enc_<name> = ...;` locals before binding.
pub(crate) fn emit_plan_pre_encrypt_locals(args: &[ModelParamSpec], order: &[String], extra: &[(&str, &str)], indent: &str, out: &mut String) {
    let mut seen = BTreeSet::new();
    for name in order {
        if extra.iter().any(|(k, _)| *k == name.as_str()) || !seen.insert(name.as_str()) { continue; }
        let Some(arg) = args.iter().find(|a| a.name == *name) else { continue; };
        let Some(ref enc) = arg.encrypt else { continue; };
        match enc {
            ParamEncryptSpec::Encrypt { table, column, deterministic, downcase } => {
                let (tlit, clit) = (rust_str_lit(table), rust_str_lit(column));
                emit_enc_local(out, indent, name, &tlit, &clit, &format!("params.{name}"), arg.optional, *deterministic, *downcase);
            }
            ParamEncryptSpec::Digest { downcase } => {
                emit_digest_local(out, indent, name, &format!("params.{name}"), arg.optional, *downcase);
            }
        }
    }
}

fn plan_bind_expr(name: &str, ty_map: &BTreeMap<&str, (ScalarType, bool, bool)>, extra: &[(&str, &str)]) -> String {
    if let Some((_, custom)) = extra.iter().find(|(k, _)| *k == name) { return (*custom).to_string(); }
    match ty_map.get(name) {
        Some((_, false, true)) => format!("__enc_{name}.as_str()"),
        Some((_, true, true)) => format!("__enc_{name}.as_deref()"),
        Some((ScalarType::String, false, false)) => format!("params.{name}.as_str()"),
        Some((ScalarType::String, true, false)) => format!("params.{name}.as_deref()"),
        _ => format!("params.{name}"),
    }
}

/// Emit pre-encryption locals (when needed) and SQLite tuple `let bound = ...;` bindings.
pub(crate) fn emit_sqlite_plan_bind(args: &[ModelParamSpec], order: &[String], extra: &[(&str, &str)], indent: &str, out: &mut String) {
    emit_plan_pre_encrypt_locals(args, order, extra, indent, out);
    let ty_map: BTreeMap<&str, (ScalarType, bool, bool)> = args.iter().map(|a| (a.name.as_str(), (a.ty, a.optional, a.encrypt.is_some()))).collect();
    let exprs: Vec<String> = order.iter().map(|name| plan_bind_expr(name, &ty_map, extra)).collect();
    emit_sqlite_tuple_bind_exprs(&exprs, indent, out);
}

/// Emit pre-encryption locals (when needed) and `let q = ::sqlx::query(...).bind(...);`.
pub(crate) fn emit_sqlx_plan_bind(const_name: &str, args: &[ModelParamSpec], order: &[String], extra: &[(&str, &str)], out: &mut String) {
    emit_plan_pre_encrypt_locals(args, order, extra, "    ", out);
    let ty_map: BTreeMap<&str, (ScalarType, bool, bool)> = args.iter().map(|a| (a.name.as_str(), (a.ty, a.optional, a.encrypt.is_some()))).collect();
    let _ = write!(out, "    let q = ::sqlx::query({const_name})");
    for name in order {
        let expr = plan_bind_expr(name, &ty_map, extra);
        let _ = write!(out, ".bind({expr})");
    }
    let _ = writeln!(out, ";");
}

/// Emit `let __enc_<col> = ...;` locals inside an `UpsertAll` row loop.
pub(crate) fn emit_upsert_pre_encrypts(plan: &ModelQueryPlan, columns: &[String], indent: &str, out: &mut String) {
    let mut seen = BTreeSet::new();
    for col in columns {
        if !seen.insert(col.as_str()) { continue; }
        let Some(f) = plan.fields.iter().find(|f| f.name == *col) else { continue; };
        let rf = rust_field_ident(&f.name);
        if let Some(spec) = plan_encrypts_for(plan, col) {
            let (tlit, clit) = (rust_str_lit(&plan.model_table), rust_str_lit(col));
            emit_enc_local(out, indent, col, &tlit, &clit, &format!("item.{rf}"), f.optional, spec.deterministic, encrypts_effective_downcase(spec));
        } else if let Some(spec) = plan_digests_for(plan, col) {
            emit_digest_local(out, indent, col, &format!("item.{rf}"), f.optional, spec.downcase);
        }
    }
}

/// Return the bind expression for one `UpsertAll` column.
pub(crate) fn upsert_bind_expr(plan: &ModelQueryPlan, col: &str, f_map: &BTreeMap<&str, &RecordFieldSpec>) -> String {
    let opt = f_map.get(col).is_some_and(|f| f.optional);
    if plan_encrypts_for(plan, col).is_some() || plan_digests_for(plan, col).is_some() {
        if opt { format!("__enc_{col}.as_deref()") } else { format!("__enc_{col}.as_str()") }
    } else {
        match f_map.get(col).map(|f| (f.ty, f.optional)) {
            Some((ScalarType::String, false)) => format!("item.{col}.as_str()"),
            Some((ScalarType::String, true)) => format!("item.{col}.as_deref()"),
            _ => format!("item.{col}"),
        }
    }
}

/// Build a SQLite `rusqlite::Result` decode expression for a field (decrypting if encrypted).
pub(crate) fn sqlite_decode_field_expr(table: &str, specs: &[EncryptsSpec], f: &RecordFieldSpec, col_arg: &str) -> String {
    let Some(spec) = encrypts_for_list(specs, &f.name) else {
        return format!("row.get::<_, {}>({col_arg})?", f.rust_type());
    };
    let (tlit, clit) = (rust_str_lit(table), rust_str_lit(&f.name));
    let (det, supp) = (spec.deterministic, spec.support_unencrypted_data);
    let map_err = "|e| ::rusqlite::Error::FromSqlConversionFailure(0, ::rusqlite::types::Type::Text, Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))";
    if f.optional {
        format!("record_crypto::decrypt_field_opt({tlit}, {clit}, row.get::<_, Option<String>>({col_arg})?.as_deref(), {det}, {supp}).map_err({map_err})?")
    } else {
        format!("record_crypto::decrypt_field({tlit}, {clit}, &row.get::<_, String>({col_arg})?, {det}, {supp}).map_err({map_err})?")
    }
}

/// Wrap a `sqlx` raw string decode expression in `record_crypto::decrypt_field[_opt]` when encrypted.
pub(crate) fn sqlx_decode_field_expr(table: &str, specs: &[EncryptsSpec], f: &RecordFieldSpec, raw_expr: String) -> String {
    let Some(spec) = encrypts_for_list(specs, &f.name) else {
        return raw_expr;
    };
    let (tlit, clit) = (rust_str_lit(table), rust_str_lit(&f.name));
    let (det, supp) = (spec.deterministic, spec.support_unencrypted_data);
    let map_err = format!("|e| ::sqlx::Error::ColumnDecode {{ index: {clit}.to_string(), source: Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)) }}");
    if f.optional {
        format!("record_crypto::decrypt_field_opt({tlit}, {clit}, {raw_expr}.as_deref(), {det}, {supp}).map_err({map_err})?")
    } else {
        format!("record_crypto::decrypt_field({tlit}, {clit}, &{raw_expr}, {det}, {supp}).map_err({map_err})?")
    }
}

/// Shadow borrowed SQLite `Ref` local variables with decrypted `&str` / `Option<&str>` slices.
pub(crate) fn emit_sqlite_decrypt_ref_locals(table: &str, specs: &[EncryptsSpec], fields: &[RecordFieldSpec], var_prefix: &str, qname: &str, indent: &str, out: &mut String) {
    for f in fields {
        let Some(spec) = encrypts_for_list(specs, &f.name) else { continue; };
        let (vname, tlit, clit) = (format!("{var_prefix}{}", f.name), rust_str_lit(table), rust_str_lit(&f.name));
        let (det, supp) = (spec.deterministic, spec.support_unencrypted_data);
        if f.optional {
            let _ = writeln!(out, "{indent}let __dec_{vname} = record_crypto::decrypt_field_opt({tlit}, {clit}, {vname}, {det}, {supp}).map_err(|e| format!(\"query `{qname}` col `{}`: {{e}}\"))?;", f.name);
            let _ = writeln!(out, "{indent}let {vname} = __dec_{vname}.as_deref();");
        } else {
            let _ = writeln!(out, "{indent}let __dec_{vname} = record_crypto::decrypt_field({tlit}, {clit}, {vname}, {det}, {supp}).map_err(|e| format!(\"query `{qname}` col `{}`: {{e}}\"))?;", f.name);
            let _ = writeln!(out, "{indent}let {vname} = __dec_{vname}.as_str();");
        }
    }
}

/// Shadow `sqlx` `BorrowedStr` local variables with decrypted owned `String` / `Option<String>`.
pub(crate) fn emit_sqlx_decrypt_ref_locals(table: &str, specs: &[EncryptsSpec], fields: &[RecordFieldSpec], var_prefix: &str, qname: &str, indent: &str, out: &mut String) {
    for f in fields {
        let Some(spec) = encrypts_for_list(specs, &f.name) else { continue; };
        let (vname, tlit, clit) = (format!("{var_prefix}{}", f.name), rust_str_lit(table), rust_str_lit(&f.name));
        let (det, supp) = (spec.deterministic, spec.support_unencrypted_data);
        if f.optional {
            let _ = writeln!(out, "{indent}let {vname} = record_crypto::decrypt_field_opt({tlit}, {clit}, {vname}.as_ref().map(|s| s.as_str()), {det}, {supp}).map_err(|e| format!(\"query `{qname}` col `{}`: {{e}}\"))?;", f.name);
        } else {
            let _ = writeln!(out, "{indent}let {vname} = record_crypto::decrypt_field({tlit}, {clit}, {vname}.as_str(), {det}, {supp}).map_err(|e| format!(\"query `{qname}` col `{}`: {{e}}\"))?;", f.name);
        }
    }
}

/// Return a `Result<..., String>` decrypt expression for scalar `Pick`/`Pluck`/`RETURNING` values.
pub(crate) fn scalar_decrypt_expr(table: &str, spec: &EncryptsSpec, col: &str, optional: bool, raw_expr: &str) -> String {
    let (tlit, clit, det, supp) = (rust_str_lit(table), rust_str_lit(col), spec.deterministic, spec.support_unencrypted_data);
    if optional {
        format!("record_crypto::decrypt_field_opt({tlit}, {clit}, {raw_expr}.as_deref(), {det}, {supp})")
    } else {
        format!("record_crypto::decrypt_field({tlit}, {clit}, &{raw_expr}, {det}, {supp})")
    }
}

/// Emit `let __enc_<rf> = ...;` locals at the start of `insert_record_*`.
pub(crate) fn emit_partial_insert_pre_encrypts(model: &ModelSpec, fields: &[RecordFieldSpec], indent: &str, out: &mut String) {
    for f in fields {
        let rf = rust_field_ident(&f.name);
        if let Some(spec) = model_encrypts_for(model, &f.name) {
            let (tlit, clit) = (rust_str_lit(&model.table), rust_str_lit(&f.name));
            emit_enc_local(out, indent, &rf, &tlit, &clit, &format!("rec.{rf}"), f.optional, spec.deterministic, encrypts_effective_downcase(spec));
        } else if let Some(spec) = model_digests_for(model, &f.name) {
            emit_digest_local(out, indent, &rf, &format!("rec.{rf}"), f.optional, spec.downcase);
        }
    }
}

fn dirty_const(col: &str) -> String {
    let upper: String = col.chars().map(|ch| if ch.is_ascii_alphanumeric() { ch.to_ascii_uppercase() } else { '_' }).collect();
    format!("DIRTY_{upper}")
}

/// Emit `let __enc_<rf>: Option<String> = if (dirty & ...) != 0 { ... } else { None };` before `update_dirty_*` binds.
pub(crate) fn emit_partial_dirty_pre_encrypts(model: &ModelSpec, dirty_cols: &[(usize, &RecordFieldSpec)], model_ident: &str, indent: &str, out: &mut String) {
    for (_, f) in dirty_cols {
        let (cname, rf) = (dirty_const(&f.name), rust_field_ident(&f.name));
        if let Some(spec) = model_encrypts_for(model, &f.name) {
            let (tlit, clit) = (rust_str_lit(&model.table), rust_str_lit(&f.name));
            let (det, dc) = (spec.deterministic, encrypts_effective_downcase(spec));
            if f.optional {
                let _ = writeln!(out, "{indent}let __enc_{rf}: Option<String> = if (dirty & {model_ident}::{cname}) != 0 {{ record_crypto::encrypt_field_opt({tlit}, {clit}, tracked.record.{rf}.as_deref(), {det}, {dc})? }} else {{ None }};");
            } else {
                let _ = writeln!(out, "{indent}let __enc_{rf}: Option<String> = if (dirty & {model_ident}::{cname}) != 0 {{ Some(record_crypto::encrypt_field({tlit}, {clit}, tracked.record.{rf}.as_str(), {det}, {dc})?) }} else {{ None }};");
            }
        } else if let Some(spec) = model_digests_for(model, &f.name) {
            let dc = spec.downcase;
            if f.optional {
                let _ = writeln!(out, "{indent}let __enc_{rf}: Option<String> = if (dirty & {model_ident}::{cname}) != 0 {{ record_crypto::digest_field_opt(tracked.record.{rf}.as_deref(), {dc}) }} else {{ None }};");
            } else {
                let _ = writeln!(out, "{indent}let __enc_{rf}: Option<String> = if (dirty & {model_ident}::{cname}) != 0 {{ Some(record_crypto::digest_field(tracked.record.{rf}.as_str(), {dc})) }} else {{ None }};");
            }
        }
    }
}
