//! SliceLocals and locals-map code generation helpers for view rendering.

use crate::emit::body::rust_str;
use r2r_core::types::ScalarType;
use std::collections::BTreeSet;

/// Build the Rust block initializing `locals` from optional `from:` JSON value plus explicit `locals:` inserts.
pub(crate) fn build_locals_block(from_val_expr: Option<&str>, inserts: &[String], tail_expr: &str) -> String {
    if let Some(fv) = from_val_expr {
        return format!(
            "{{ let __from_val = {fv}; let mut __from_pairs = crate::web_runtime::json_value_to_locals(&__from_val); let mut locals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new(); for (__k, __v) in &mut __from_pairs {{ locals.insert(__k.as_str(), std::mem::take(__v)); }} {} {tail_expr} }}",
            inserts.join(" ")
        );
    }
    let mut_kw = if inserts.is_empty() { "" } else { "mut " };
    format!(
        "{{ let {mut_kw}locals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new(); {} {tail_expr} }}",
        inserts.join(" ")
    )
}

/// Append a zero-allocation `ItoaBuf` binding and `SliceLocals` entry for an integer expression.
pub(crate) fn push_itoa_slice_entry(
    key: String,
    val_expr: &str,
    opt: bool,
    is_i32: bool,
    pre: &mut Vec<String>,
    entries: &mut Vec<(String, String)>,
) {
    let ib = format!("__ib_{}", pre.len());
    pre.push(format!("let mut {ib} = crate::views::ItoaBuf::new();"));
    let expr = match (opt, is_i32) {
        (false, false) => format!("{ib}.fmt_i64({val_expr})"),
        (false, true) => format!("{ib}.fmt_i64(i64::from({val_expr}))"),
        (true, false) => format!("match {val_expr} {{ Some(v) => {ib}.fmt_i64(v), None => \"\" }}"),
        (true, true) => format!("match {val_expr} {{ Some(v) => {ib}.fmt_i64(i64::from(v)), None => \"\" }}"),
    };
    entries.push((key, expr));
}

/// Append zero-`BTreeMap` `SliceLocals` entries and stack `ItoaBuf` bindings for a `RecordSpec`.
pub(crate) fn push_record_slice_entries(
    rec_var: &str,
    rec: &r2r_sql::ir::RecordSpec,
    skip_keys: &BTreeSet<String>,
    needed_vars: Option<&BTreeSet<String>>,
    pre: &mut Vec<String>,
    entries: &mut Vec<(String, String)>,
) -> bool {
    for f in &rec.fields {
        if skip_keys.contains(&f.name) || needed_vars.is_some_and(|nv| !nv.contains(&f.name)) {
            continue;
        }
        let fid = r2r_sql::rust_field_ident(&f.name);
        let fexpr = format!("{rec_var}.{fid}");
        match (f.optional, f.ty) {
            (false, ScalarType::String) => entries.push((f.name.clone(), format!("{fexpr}.as_str()"))),
            (true, ScalarType::String) => entries.push((f.name.clone(), format!("{fexpr}.as_deref().unwrap_or(\"\")"))),
            (false, ScalarType::Bool) => entries.push((f.name.clone(), format!("if {fexpr} {{ \"true\" }} else {{ \"false\" }}"))),
            (true, ScalarType::Bool) => entries.push((f.name.clone(), format!("match {fexpr} {{ Some(true) => \"true\", Some(false) => \"false\", None => \"\" }}"))),
            (opt, ScalarType::I64) => push_itoa_slice_entry(f.name.clone(), &fexpr, opt, false, pre, entries),
            (opt, ScalarType::I32) => push_itoa_slice_entry(f.name.clone(), &fexpr, opt, true, pre, entries),
            (false, ScalarType::F64) => {
                let lv = format!("__lv_{}", pre.len());
                pre.push(format!("let {lv} = {fexpr}.to_string();"));
                entries.push((f.name.clone(), format!("{lv}.as_str()")));
            }
            (true, ScalarType::F64) => {
                let lv = format!("__lv_{}", pre.len());
                pre.push(format!("let {lv} = {fexpr}.map(|v| v.to_string());"));
                entries.push((f.name.clone(), format!("{lv}.as_deref().unwrap_or(\"\")")));
            }
        }
    }
    for hf in &rec.hydrated_fields {
        if skip_keys.contains(&hf.name) || needed_vars.is_some_and(|nv| !nv.contains(&hf.name)) {
            continue;
        }
        let fid = r2r_sql::rust_field_ident(&hf.name);
        let lv = format!("__lv_{}", pre.len());
        pre.push(format!("let {lv} = if {rec_var}.{fid}.is_empty() {{ None }} else {{ Some(serde_json::to_string(&{rec_var}.{fid}).unwrap_or_default()) }};"));
        entries.push((hf.name.clone(), format!("{lv}.as_deref().unwrap_or(\"\")")));
    }
    for m in &rec.methods {
        if !m.params.is_empty()
            || skip_keys.contains(&m.name)
            || needed_vars.is_some_and(|nv| !nv.contains(&m.name))
            || rec.fields.iter().any(|f| f.name == m.name)
            || rec.hydrated_fields.iter().any(|hf| hf.name == m.name)
        {
            continue;
        }
        let Some(ret) = r2r_sql::record_method_return_type(rec, &m.name) else {
            return false;
        };
        let rident = r2r_core::type_defs::methods::method_rust_ident(&m.name);
        let mexpr = format!("{rec_var}.{rident}()");
        match ret {
            r2r_core::types::Type::Scalar(ScalarType::Bool) => {
                entries.push((m.name.clone(), format!("if {mexpr} {{ \"true\" }} else {{ \"false\" }}")));
            }
            r2r_core::types::Type::Scalar(ScalarType::I64) => {
                push_itoa_slice_entry(m.name.clone(), &mexpr, false, false, pre, entries);
            }
            r2r_core::types::Type::Scalar(ScalarType::I32) => {
                push_itoa_slice_entry(m.name.clone(), &mexpr, false, true, pre, entries);
            }
            r2r_core::types::Type::Scalar(ScalarType::String) => {
                let lv = format!("__lv_{}", pre.len());
                pre.push(format!("let {lv} = {mexpr};"));
                entries.push((m.name.clone(), format!("AsRef::<str>::as_ref(&{lv})")));
            }
            r2r_core::types::Type::Scalar(ScalarType::F64) => {
                let lv = format!("__lv_{}", pre.len());
                pre.push(format!("let {lv} = {mexpr}.to_string();"));
                entries.push((m.name.clone(), format!("{lv}.as_str()")));
            }
            _ => return false,
        }
    }
    true
}

/// Append dotted `<k>.<field>` / `<k>.<method>` `SliceLocals` entries for a borrowed `RecordSpec` local.
pub(crate) fn push_record_dotted_slice_entries(
    k: &str,
    rec_expr: &str,
    rec: &r2r_sql::ir::RecordSpec,
    pre: &mut Vec<String>,
    entries: &mut Vec<(String, String)>,
) {
    let v = format!("__rec_{}", pre.len());
    pre.push(format!("let {v} = &({rec_expr});"));
    for f in &rec.fields {
        let fid = r2r_sql::rust_field_ident(&f.name);
        let fexpr = format!("{v}.{fid}");
        let dk = format!("{k}.{}", f.name);
        match (f.optional, f.ty) {
            (false, ScalarType::Bool) => entries.push((dk, format!("if {fexpr} {{ \"true\" }} else {{ \"false\" }}"))),
            (true, ScalarType::Bool) => entries.push((dk, format!("match {fexpr} {{ Some(true) => \"true\", Some(false) => \"false\", None => \"\" }}"))),
            (false, ScalarType::String) => entries.push((dk, format!("{fexpr}.as_str()"))),
            (true, ScalarType::String) => entries.push((dk, format!("{fexpr}.as_deref().unwrap_or(\"\")"))),
            (opt, ScalarType::I64) => push_itoa_slice_entry(dk, &fexpr, opt, false, pre, entries),
            (opt, ScalarType::I32) => push_itoa_slice_entry(dk, &fexpr, opt, true, pre, entries),
            (false, ScalarType::F64) => {
                let lv = format!("__lv_{}", pre.len());
                pre.push(format!("let {lv} = {fexpr}.to_string();"));
                entries.push((dk, format!("{lv}.as_str()")));
            }
            (true, ScalarType::F64) => {
                let lv = format!("__lv_{}", pre.len());
                pre.push(format!("let {lv} = {fexpr}.as_ref().map(|x| x.to_string());"));
                entries.push((dk, format!("{lv}.as_deref().unwrap_or(\"\")")));
            }
        }
    }
    for m in &rec.methods {
        if !m.params.is_empty() { continue; }
        let Some(ret) = r2r_sql::record_method_return_type(rec, &m.name) else { continue; };
        let rident = r2r_core::type_defs::methods::method_rust_ident(&m.name);
        let mexpr = format!("{v}.{rident}()");
        let dk = format!("{k}.{}", m.name);
        match ret {
            r2r_core::types::Type::Scalar(ScalarType::Bool) => entries.push((dk, format!("if {mexpr} {{ \"true\" }} else {{ \"false\" }}"))),
            r2r_core::types::Type::Scalar(ScalarType::I64) => push_itoa_slice_entry(dk, &mexpr, false, false, pre, entries),
            r2r_core::types::Type::Scalar(ScalarType::I32) => push_itoa_slice_entry(dk, &mexpr, false, true, pre, entries),
            r2r_core::types::Type::Scalar(ScalarType::String) => {
                let lv = format!("__lv_{}", pre.len());
                pre.push(format!("let {lv} = {mexpr};"));
                entries.push((dk, format!("AsRef::<str>::as_ref(&{lv})")));
            }
            r2r_core::types::Type::Scalar(ScalarType::F64) => {
                let lv = format!("__lv_{}", pre.len());
                pre.push(format!("let {lv} = {mexpr}.to_string();"));
                entries.push((dk, format!("{lv}.as_str()")));
            }
            _ => continue,
        }
    }
}

/// Build a Rust block binding `locals: crate::views::SliceLocals` without `BTreeMap` heap allocations.
pub(crate) fn build_slice_locals_block(pre: &[String], entries: &[(String, String)], tail_expr: &str) -> String {
    let mut pairs = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        pairs.push(format!("({}, {v})", rust_str(k)));
    }
    let pre_s = if pre.is_empty() { String::new() } else { format!("{} ", pre.join(" ")) };
    format!("{{ {pre_s}let locals = crate::views::SliceLocals(&[{}]); {tail_expr} }}", pairs.join(", "))
}

/// Build the Rust block initializing `SliceLocals` directly from a SQL `RecordSpec` plus explicit `locals:` pairs.
pub(crate) fn build_record_locals_block(
    rec_expr: &str,
    rec: &r2r_sql::ir::RecordSpec,
    explicit_pairs: &[(String, String)],
    tail_expr: &str,
) -> Option<String> {
    let mut pre = vec![format!("let __from_rec = &({rec_expr});")];
    let mut entries = Vec::with_capacity(rec.fields.len() + rec.hydrated_fields.len() + rec.methods.len() + explicit_pairs.len());
    let skip_keys: BTreeSet<String> = explicit_pairs.iter().map(|(k, _)| k.clone()).collect();
    if !push_record_slice_entries("__from_rec", rec, &skip_keys, None, &mut pre, &mut entries) {
        return None;
    }
    for (k, v) in explicit_pairs {
        let lv = format!("__lv_{}", pre.len());
        pre.push(format!("let {lv} = {v};"));
        entries.push((k.clone(), format!("AsRef::<str>::as_ref(&{lv})")));
    }
    Some(build_slice_locals_block(&pre, &entries, tail_expr))
}

#[cfg(test)]
mod tests {
    use super::{build_locals_block, build_record_locals_block};
    use r2r_core::types::ScalarType;
    use r2r_sql::ir::{RecordFieldSpec, RecordHydrationSpec, RecordMethodSpec, RecordSpec};

    #[test]
    fn record_locals_block_emits_direct_fields_and_skips_methods() {
        let rec = RecordSpec {
            name: "ItemRow".to_string(),
            fields: vec![
                RecordFieldSpec { name: "id".to_string(), ty: ScalarType::I64, optional: false, line: 1 },
                RecordFieldSpec { name: "title".to_string(), ty: ScalarType::String, optional: false, line: 2 },
                RecordFieldSpec { name: "active".to_string(), ty: ScalarType::Bool, optional: false, line: 3 },
                RecordFieldSpec { name: "sub".to_string(), ty: ScalarType::String, optional: true, line: 4 },
                RecordFieldSpec { name: "flag".to_string(), ty: ScalarType::Bool, optional: true, line: 5 },
                RecordFieldSpec { name: "rank".to_string(), ty: ScalarType::I32, optional: true, line: 6 },
            ],
            hydrated_fields: vec![RecordHydrationSpec {
                name: "tags".to_string(),
                item_record: "TagRow".to_string(),
                from_query: "item_tags".to_string(),
                only_if: None,
                line: 7,
            }],
            methods: vec![],
            line: 1,
        };
        let pairs = vec![("extra".to_string(), "\"hi\"".to_string())];
        let blk = build_record_locals_block("row", &rec, &pairs, "render(&locals)")
            .expect("record without methods should emit direct block");
        assert!(blk.contains("let __from_rec = &(row);"));
        assert!(blk.contains("crate::views::SliceLocals(&["));
        assert!(blk.contains("crate::views::ItoaBuf::new()"));
        assert!(!blk.contains("BTreeMap"));
        assert!(!blk.contains("serde_json::to_value"));
        assert!(!blk.contains("json_value_to_locals"));
        assert!(blk.contains("if __from_rec.tags.is_empty() { None }"));
        assert!(blk.contains("AsRef::<str>::as_ref(&__lv_"));
        assert!(blk.ends_with("render(&locals) }"));

        let mut with_methods = rec.clone();
        with_methods.methods.push(RecordMethodSpec {
            name: "label".to_string(),
            params: vec![],
            body_source: "\"x\"".to_string(),
            line: 8,
        });
        with_methods.methods.push(RecordMethodSpec {
            name: "title".to_string(),
            params: vec![],
            body_source: "\"dup\"".to_string(),
            line: 9,
        });
        with_methods.methods.push(RecordMethodSpec {
            name: "fmt_with_arg".to_string(),
            params: vec!["arg".to_string()],
            body_source: "arg".to_string(),
            line: 10,
        });
        let mblk = build_record_locals_block("row", &with_methods, &[], "render(&locals)")
            .expect("record with 0-arg methods should emit SliceLocals block");
        assert!(mblk.contains("crate::views::SliceLocals(&["));
        assert!(mblk.contains("__from_rec.label()"));
        assert!(mblk.contains("(\"label\", AsRef::<str>::as_ref(&__lv_"));
        assert!(!mblk.contains("__from_rec.title()"));
        assert!(!mblk.contains("fmt_with_arg"));
        assert!(!mblk.contains("BTreeMap"));
        assert!(!mblk.contains("serde_json::to_value"));
        assert!(!mblk.contains("json_value_to_locals"));

        let fallback = build_locals_block(Some("v"), &[], "render(&locals)");
        assert!(fallback.contains("std::mem::take(__v)"));

        let mut dpre = Vec::new();
        let mut dentries = Vec::new();
        let mut with_bool_method = rec.clone();
        with_bool_method.methods.push(RecordMethodSpec {
            name: "is_active?".to_string(),
            params: vec![],
            body_source: "active".to_string(),
            line: 9,
        });
        super::push_record_dotted_slice_entries("item", "row", &with_bool_method, &mut dpre, &mut dentries);
        assert!(dentries.iter().any(|(k, v)| k == "item.active" && v.contains("\"true\"") && v.contains("\"false\"")));
        assert!(dentries.iter().any(|(k, v)| k == "item.is_active?" && v.contains("\"true\"") && v.contains("\"false\"")));
    }
}
