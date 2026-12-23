use crate::emit::{to_pascal, to_snake};
use crate::emit_stream::{fields_have_string, ref_field_rust_type};
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{
    model_table, table_to_record_fields, AssocKind, ModelSpec, SerializerSpec,
};
use r2r_core::types::ScalarType;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Emit `PageMeta`, `Page<T>`, typed model structs, borrowed `Ref<'a>` structs,
/// `validate()` impls, association composite structs, and zero-alloc JSON serializers.
pub fn emit_models_and_serializers(ir: &SqlIr, out: &mut String) {
    if ir.models.is_empty() && ir.serializers.is_empty() {
        return;
    }

    let _ = writeln!(out, "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]");
    let _ = writeln!(out, "pub struct PageMeta {{");
    let _ = writeln!(out, "    pub current_page: i64,");
    let _ = writeln!(out, "    pub per_page: i64,");
    let _ = writeln!(out, "    pub total_count: i64,");
    let _ = writeln!(out, "    pub total_pages: i64,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]");
    let _ = writeln!(out, "pub struct Page<T> {{");
    let _ = writeln!(out, "    pub items: Vec<T>,");
    let _ = writeln!(out, "    pub meta: PageMeta,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    r2r_record::emit_validation_prelude(ir, out);
    crate::emit_model_r2::emit_map_persist_err_helper(ir, out);
    r2r_record::emit_record_r2b_runtime(ir, out);

    let mut model_fields_map: BTreeMap<&str, Vec<RecordFieldSpec>> = BTreeMap::new();
    let model_map: BTreeMap<&str, &ModelSpec> =
        ir.models.iter().map(|m| (m.name.as_str(), m)).collect();

    for m in &ir.models {
        let fields = model_table(m, ir.schema.as_ref())
            .map(table_to_record_fields)
            .unwrap_or_default();
        emit_model_struct(m, &fields, out);
        crate::emit_model_ext::emit_model_ref_struct(m, &fields, out);
        r2r_record::emit_model_normalizes(m, &fields, out);
        r2r_record::emit_model_validate_pure(m, &fields, ir, out);
        r2r_record::emit_model_dirty(m, &fields, out);
        r2r_record::emit_model_callbacks_pure(m, &fields, ir, out);
        r2r_record::emit_model_nested_attrs(m, ir, out);
        r2r_record::emit_model_token_helpers(m, &fields, out);
        crate::emit_model_uniqueness::emit_model_uniqueness(m, &fields, ir, out);
        let has_children = ir.models.iter().any(|c| c.inherits_from.as_deref() == Some(m.name.as_str()));
        crate::emit_model_ext::emit_model_extras(m, &fields, has_children, out);
        model_fields_map.insert(m.name.as_str(), fields);
    }

    for m in &ir.models {
        let Some(fields) = model_fields_map.get(m.name.as_str()) else {
            continue;
        };
        for a in &m.associations {
            if a.target_model.is_empty() {
                continue;
            }
            let assoc_pascal = to_pascal(&a.name);
            let target_fields = model_fields_map
                .get(a.target_model.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let has_f64 = fields.iter().any(|f| f.ty == ScalarType::F64)
                || target_fields.iter().any(|f| f.ty == ScalarType::F64);
            let redact = model_fields_need_redaction(m, fields);
            let derive = match (redact, has_f64) {
                (false, true) => "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]",
                (false, false) => "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]",
                (true, true) => "#[derive(Clone, PartialEq, Serialize, Deserialize)]",
                (true, false) => "#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]",
            };
            let with_name = format!("{}With{assoc_pascal}", m.rust_name());
            let _ = writeln!(out, "{derive}");
            let _ = writeln!(out, "pub struct {with_name} {{");
            for f in fields {
                let _ = writeln!(out, "    pub {}: {},", crate::model_ext::rust_field_ident(&f.name), f.rust_type());
            }
            match a.kind {
                AssocKind::BelongsTo => {
                    let _ = writeln!(out, "    pub {}: {},", a.name, a.target_model);
                }
                AssocKind::HasMany => {
                    let _ = writeln!(out, "    pub {}: Vec<{}>,", a.name, a.target_model);
                }
                AssocKind::HasOne => {
                    let _ = writeln!(out, "    pub {}: Option<{}>,", a.name, a.target_model);
                }
            }
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            if redact {
                emit_model_debug_impl(&with_name, "", m, fields, Some(&a.name), out);
            }

            if a.kind == AssocKind::BelongsTo {
                let ref_derive = match (redact, has_f64) {
                    (false, true) => "#[derive(Debug, Clone, Copy, PartialEq)]",
                    (false, false) => "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
                    (true, true) => "#[derive(Clone, Copy, PartialEq)]",
                    (true, false) => "#[derive(Clone, Copy, PartialEq, Eq)]",
                };
                let with_ref_name = format!("{with_name}Ref");
                let _ = writeln!(out, "{ref_derive}");
                let _ = writeln!(out, "pub struct {with_ref_name}<'a> {{");
                for f in fields {
                    let _ = writeln!(out, "    pub {}: {},", crate::model_ext::rust_field_ident(&f.name), ref_field_rust_type(f));
                }
                let _ = writeln!(out, "    pub {}: {}Ref<'a>,", a.name, a.target_model);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                if redact {
                    emit_model_debug_impl(&with_ref_name, "<'_>", m, fields, Some(&a.name), out);
                }
            }
        }
    }

    crate::emit_model_includes::emit_preload_structs(ir, out);

    for ser in &ir.serializers {
        let Some(m) = model_map.get(ser.model.as_str()) else {
            continue;
        };
        let fields = model_fields_map
            .get(ser.model.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        emit_serializer_fns(ser, m, fields, out);
    }
}

pub(crate) fn field_is_redacted(m: Option<&ModelSpec>, field_name: &str) -> bool {
    m.is_some_and(|model| {
        crate::model_encrypts_for(model, field_name).is_some()
            || crate::model_digests_for(model, field_name).is_some()
            || r2r_record::is_model_password_digest_col(model, field_name)
    }) || r2r_record::is_password_digest_col_name(field_name)
}

pub(crate) fn model_fields_need_redaction(m: &ModelSpec, fields: &[RecordFieldSpec]) -> bool {
    crate::model_has_encrypts(m)
        || crate::model_has_digests(m)
        || fields.iter().any(|f| field_is_redacted(Some(m), &f.name))
}

fn emit_model_debug_impl(
    struct_name: &str,
    generics: &str,
    m: &ModelSpec,
    fields: &[RecordFieldSpec],
    extra_assoc: Option<&str>,
    out: &mut String,
) {
    let _ = writeln!(out, "impl std::fmt::Debug for {struct_name}{generics} {{");
    let _ = writeln!(out, "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{");
    let _ = writeln!(out, "        f.debug_struct(\"{struct_name}\")");
    for f in fields {
        let ident = crate::model_ext::rust_field_ident(&f.name);
        if field_is_redacted(Some(m), &f.name) {
            let _ = writeln!(out, "            .field(\"{}\", &\"[REDACTED]\")", f.name);
        } else {
            let _ = writeln!(out, "            .field(\"{}\", &self.{ident})", f.name);
        }
    }
    if let Some(assoc_name) = extra_assoc {
        let _ = writeln!(out, "            .field(\"{assoc_name}\", &self.{assoc_name})");
    }
    let _ = writeln!(out, "            .finish()");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn emit_model_struct(m: &ModelSpec, fields: &[RecordFieldSpec], out: &mut String) {
    let has_f64 = fields.iter().any(|f| f.ty == ScalarType::F64);
    let redact = model_fields_need_redaction(m, fields);
    let derive = match (redact, has_f64) {
        (false, true) => "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]",
        (false, false) => "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]",
        (true, true) => "#[derive(Clone, PartialEq, Serialize, Deserialize)]",
        (true, false) => "#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]",
    };
    let _ = writeln!(out, "{derive}");
    let _ = writeln!(out, "pub struct {} {{", m.rust_name());
    for f in fields {
        let _ = writeln!(out, "    pub {}: {},", crate::model_ext::rust_field_ident(&f.name), f.rust_type());
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    if redact {
        emit_model_debug_impl(&m.rust_name(), "", m, fields, None, out);
    }
}

fn emit_serializer_fns(
    ser: &SerializerSpec,
    model: &ModelSpec,
    fields: &[RecordFieldSpec],
    out: &mut String,
) {
    let fn_base = format!("write_{}", to_snake(&ser.name));
    let field_map: BTreeMap<&str, &RecordFieldSpec> =
        fields.iter().map(|f| (f.name.as_str(), f)).collect();

    // Base ref serializer
    let row_arg = if ser.attributes.is_empty() { "_row" } else { "row" };
    let _ = writeln!(out, "#[inline]");
    let _ = writeln!(
        out,
        "pub fn {fn_base}_ref(out: &mut impl ByteSink, {row_arg}: &{}Ref<'_>) {{",
        model.name
    );
    emit_serializer_attrs_body(&ser.attributes, &field_map, true, None, out);
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    // Base owned serializer
    let _ = writeln!(out, "#[inline]");
    let _ = writeln!(
        out,
        "pub fn {fn_base}(out: &mut impl ByteSink, {row_arg}: &{}) {{",
        model.name
    );
    emit_serializer_attrs_body(&ser.attributes, &field_map, false, None, out);
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    // Association composite serializers
    for sa in &ser.associations {
        let assoc_pascal = to_pascal(&sa.name);
        let target_fn = format!("write_{}", to_snake(&sa.serializer));
        match sa.kind {
            AssocKind::BelongsTo => {
                let _ = writeln!(out, "#[inline]");
                let _ = writeln!(
                    out,
                    "pub fn {fn_base}_with_{}_ref(out: &mut impl ByteSink, row: &{}With{assoc_pascal}Ref<'_>) {{",
                    sa.name, model.name
                );
                emit_serializer_attrs_body(
                    &ser.attributes,
                    &field_map,
                    true,
                    Some((sa.name.as_str(), AssocKind::BelongsTo, &format!("{target_fn}_ref"))),
                    out,
                );
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);

                let _ = writeln!(out, "#[inline]");
                let _ = writeln!(
                    out,
                    "pub fn {fn_base}_with_{}(out: &mut impl ByteSink, row: &{}With{assoc_pascal}) {{",
                    sa.name, model.name
                );
                emit_serializer_attrs_body(
                    &ser.attributes,
                    &field_map,
                    false,
                    Some((sa.name.as_str(), AssocKind::BelongsTo, &target_fn)),
                    out,
                );
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            AssocKind::HasMany | AssocKind::HasOne => {
                let _ = writeln!(out, "#[inline]");
                let _ = writeln!(
                    out,
                    "pub fn {fn_base}_with_{}(out: &mut impl ByteSink, row: &{}With{assoc_pascal}) {{",
                    sa.name, model.name
                );
                emit_serializer_attrs_body(
                    &ser.attributes,
                    &field_map,
                    false,
                    Some((sa.name.as_str(), sa.kind, &target_fn)),
                    out,
                );
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
        }
    }
}

fn emit_serializer_attrs_body(
    attrs: &[String],
    field_map: &BTreeMap<&str, &RecordFieldSpec>,
    is_ref: bool,
    assoc: Option<(&str, AssocKind, &str)>,
    out: &mut String,
) {
    if attrs.is_empty() && assoc.is_none() {
        let _ = writeln!(out, "    out.push_bytes(b\"{{}}\");");
        return;
    }
    let mut first = true;
    for attr in attrs {
        let Some(f) = field_map.get(attr.as_str()) else {
            continue;
        };
        let prefix = if first { "{" } else { "," };
        first = false;
        let key_bytes = format!("{prefix}\\\"{attr}\\\":");
        let _ = writeln!(out, "    out.push_bytes(b\"{key_bytes}\");");
        let write_call = match (f.ty, f.optional, is_ref) {
            (ScalarType::String, false, true) => format!("write_json_str(out, row.{attr})"),
            (ScalarType::String, false, false) => format!("write_json_str(out, &row.{attr})"),
            (ScalarType::String, true, true) => format!("write_json_opt_str(out, row.{attr})"),
            (ScalarType::String, true, false) => format!("write_json_opt_str(out, row.{attr}.as_deref())"),
            (ScalarType::I64, false, _) => format!("write_json_i64(out, row.{attr})"),
            (ScalarType::I64, true, _) => format!("write_json_opt_i64(out, row.{attr})"),
            (ScalarType::I32, false, _) => format!("write_json_i32(out, row.{attr})"),
            (ScalarType::I32, true, _) => format!("write_json_opt_i32(out, row.{attr})"),
            (ScalarType::F64, false, _) => format!("write_json_f64(out, row.{attr})"),
            (ScalarType::F64, true, _) => format!("write_json_opt_f64(out, row.{attr})"),
            (ScalarType::Bool, false, _) => format!("write_json_bool(out, row.{attr})"),
            (ScalarType::Bool, true, _) => format!("write_json_opt_bool(out, row.{attr})"),
        };
        let _ = writeln!(out, "    {write_call};");
    }
    if let Some((assoc_name, kind, target_fn)) = assoc {
        let prefix = if first { "{" } else { "," };
        match kind {
            AssocKind::BelongsTo => {
                let key_bytes = format!("{prefix}\\\"{assoc_name}\\\":");
                let _ = writeln!(out, "    out.push_bytes(b\"{key_bytes}\");");
                let _ = writeln!(out, "    {target_fn}(out, &row.{assoc_name});");
            }
            AssocKind::HasMany => {
                let key_bytes = format!("{prefix}\\\"{assoc_name}\\\":[");
                let _ = writeln!(out, "    out.push_bytes(b\"{key_bytes}\");");
                let _ = writeln!(out, "    for (i, item) in row.{assoc_name}.iter().enumerate() {{");
                let _ = writeln!(out, "        if i > 0 {{ out.push_byte(b','); }}");
                let _ = writeln!(out, "        {target_fn}(out, item);");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    out.push_byte(b']');");
            }
            AssocKind::HasOne => {
                let key_bytes = format!("{prefix}\\\"{assoc_name}\\\":");
                let _ = writeln!(out, "    out.push_bytes(b\"{key_bytes}\");");
                let _ = writeln!(out, "    match &row.{assoc_name} {{");
                let _ = writeln!(out, "        Some(item) => {target_fn}(out, item),");
                let _ = writeln!(out, "        None => out.push_bytes(b\"null\"),");
                let _ = writeln!(out, "    }}");
            }
        }
    }
    let _ = writeln!(out, "    out.push_byte(b'}}');");
}

#[allow(dead_code)]
pub(crate) fn model_ref_has_marker(fields: &[RecordFieldSpec]) -> bool {
    !fields_have_string(fields)
}
