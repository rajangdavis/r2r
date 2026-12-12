use crate::emit::{rust_str_lit, to_pascal, to_snake};
use crate::emit_stream::{emit_record_ref_struct, fields_have_string, ref_field_rust_type};
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{
    model_table, table_to_record_fields, AssocKind, ModelSpec, SerializerSpec, ValidationRule,
};
use r2r_core::types::ScalarType;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const FORMAT_MATCH_HELPER: &str = r#"fn db_match_class(ch: u8, pat: &[u8]) -> Option<(bool, usize)> {
    if pat.is_empty() {
        return None;
    }
    if pat[0] == b'\\' && pat.len() >= 2 {
        let ok = match pat[1] {
            b'd' => ch.is_ascii_digit(),
            b'w' => ch.is_ascii_alphanumeric() || ch == b'_',
            b's' => ch.is_ascii_whitespace(),
            lit => ch == lit,
        };
        return Some((ok, 2));
    }
    if pat[0] == b'.' {
        return Some((ch != b'\n', 1));
    }
    if pat[0] == b'[' {
        let mut i = 1usize;
        let neg = i < pat.len() && pat[i] == b'^';
        if neg { i += 1; }
        let mut matched = false;
        while i < pat.len() && pat[i] != b']' {
            if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
                if ch >= pat[i] && ch <= pat[i + 2] { matched = true; }
                i += 3;
            } else {
                if ch == pat[i] { matched = true; }
                i += 1;
            }
        }
        if i < pat.len() && pat[i] == b']' {
            return Some((if neg { !matched } else { matched }, i + 1));
        }
    }
    Some((ch == pat[0], 1))
}

fn db_match_here(s: &[u8], pat: &[u8], anchored_end: bool) -> bool {
    if pat.is_empty() {
        return !anchored_end || s.is_empty();
    }
    let atom_len = if pat[0] == b'\\' && pat.len() >= 2 {
        2
    } else if pat[0] == b'[' {
        pat.iter().position(|&b| b == b']').map(|p| p + 1).unwrap_or(1)
    } else {
        1
    };
    let quant = pat.get(atom_len).copied();
    let atom = &pat[..atom_len];
    match quant {
        Some(b'*') => {
            let rest = &pat[atom_len + 1..];
            if db_match_here(s, rest, anchored_end) { return true; }
            for i in 0..s.len() {
                if !matches!(db_match_class(s[i], atom), Some((true, _))) { break; }
                if db_match_here(&s[i + 1..], rest, anchored_end) { return true; }
            }
            false
        }
        Some(b'+') => {
            let rest = &pat[atom_len + 1..];
            for i in 0..s.len() {
                if !matches!(db_match_class(s[i], atom), Some((true, _))) { break; }
                if db_match_here(&s[i + 1..], rest, anchored_end) { return true; }
            }
            false
        }
        Some(b'?') => {
            let rest = &pat[atom_len + 1..];
            if db_match_here(s, rest, anchored_end) { return true; }
            if !s.is_empty() && matches!(db_match_class(s[0], atom), Some((true, _))) {
                return db_match_here(&s[1..], rest, anchored_end);
            }
            false
        }
        _ => {
            !s.is_empty()
                && matches!(db_match_class(s[0], atom), Some((true, _)))
                && db_match_here(&s[1..], &pat[atom_len..], anchored_end)
        }
    }
}

#[allow(dead_code)]
fn db_match_format(value: &str, pattern: &str) -> bool {
    let mut pat = pattern.as_bytes();
    let anchored_start = pat.first() == Some(&b'^');
    if anchored_start { pat = &pat[1..]; }
    let anchored_end = pat.last() == Some(&b'$');
    if anchored_end { pat = &pat[..pat.len() - 1]; }
    let bytes = value.as_bytes();
    if anchored_start {
        return db_match_here(bytes, pat, anchored_end);
    }
    for i in 0..=bytes.len() {
        if db_match_here(&bytes[i..], pat, anchored_end) {
            return true;
        }
    }
    false
}
"#;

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

    let needs_format = ir
        .models
        .iter()
        .any(|m| m.validations.iter().any(|v| v.format.is_some()));
    if needs_format {
        let _ = writeln!(out, "{FORMAT_MATCH_HELPER}");
    }

    let mut model_fields_map: BTreeMap<&str, Vec<RecordFieldSpec>> = BTreeMap::new();
    let model_map: BTreeMap<&str, &ModelSpec> =
        ir.models.iter().map(|m| (m.name.as_str(), m)).collect();

    for m in &ir.models {
        let fields = model_table(m, ir.schema.as_ref())
            .map(table_to_record_fields)
            .unwrap_or_default();
        emit_model_struct(m, &fields, out);
        emit_record_ref_struct(&m.name, &fields, out);
        emit_model_validate(m, &fields, out);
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
            let derive = if has_f64 {
                "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]"
            } else {
                "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]"
            };
            let _ = writeln!(out, "{derive}");
            let _ = writeln!(out, "pub struct {}With{assoc_pascal} {{", m.name);
            for f in fields {
                let _ = writeln!(out, "    pub {}: {},", f.name, f.rust_type());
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

            if a.kind == AssocKind::BelongsTo {
                let ref_derive = if has_f64 {
                    "#[derive(Debug, Clone, Copy, PartialEq)]"
                } else {
                    "#[derive(Debug, Clone, Copy, PartialEq, Eq)]"
                };
                let _ = writeln!(out, "{ref_derive}");
                let _ = writeln!(out, "pub struct {}With{assoc_pascal}Ref<'a> {{", m.name);
                for f in fields {
                    let _ = writeln!(out, "    pub {}: {},", f.name, ref_field_rust_type(f));
                }
                let _ = writeln!(out, "    pub {}: {}Ref<'a>,", a.name, a.target_model);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
        }
    }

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

fn emit_model_struct(m: &ModelSpec, fields: &[RecordFieldSpec], out: &mut String) {
    let has_f64 = fields.iter().any(|f| f.ty == ScalarType::F64);
    let derive = if has_f64 {
        "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]"
    } else {
        "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]"
    };
    let _ = writeln!(out, "{derive}");
    let _ = writeln!(out, "pub struct {} {{", m.name);
    for f in fields {
        let _ = writeln!(out, "    pub {}: {},", f.name, f.rust_type());
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn emit_model_validate(m: &ModelSpec, fields: &[RecordFieldSpec], out: &mut String) {
    let field_map: BTreeMap<&str, &RecordFieldSpec> =
        fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let _ = writeln!(out, "impl {} {{", m.name);
    let _ = writeln!(
        out,
        "    pub fn validate(&self) -> Result<(), Vec<(String, String)>> {{"
    );
    if m.validations.is_empty() {
        let _ = writeln!(out, "        Ok(())");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
        return;
    }
    let _ = writeln!(out, "        let mut errors: Vec<(String, String)> = Vec::new();");
    for rule in &m.validations {
        if let Some(f) = field_map.get(rule.column.as_str()) {
            emit_validation_rule(rule, f, out);
        }
    }
    let _ = writeln!(out, "        if errors.is_empty() {{ Ok(()) }} else {{ Err(errors) }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn emit_validation_rule(rule: &ValidationRule, f: &RecordFieldSpec, out: &mut String) {
    let col = &f.name;
    let col_lit = rust_str_lit(col);
    match (f.ty, f.optional) {
        (ScalarType::String, false) => {
            if rule.presence {
                let _ = writeln!(out, "        if self.{col}.trim().is_empty() {{");
                let _ = writeln!(out, "            errors.push(({col_lit}.to_string(), \"can't be blank\".to_string()));");
                let _ = writeln!(out, "        }}");
            }
            emit_str_checks(rule, &format!("self.{col}.as_str()"), &col_lit, "        ", out);
        }
        (ScalarType::String, true) => {
            if rule.presence {
                let _ = writeln!(out, "        if self.{col}.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true) {{");
                let _ = writeln!(out, "            errors.push(({col_lit}.to_string(), \"can't be blank\".to_string()));");
                let _ = writeln!(out, "        }}");
            }
            if rule.min_length.is_some()
                || rule.max_length.is_some()
                || rule.inclusion.is_some()
                || rule.format.is_some()
            {
                let _ = writeln!(out, "        if let Some(ref _v) = self.{col} {{");
                emit_str_checks(rule, "_v.as_str()", &col_lit, "            ", out);
                let _ = writeln!(out, "        }}");
            }
        }
        (ScalarType::I64 | ScalarType::I32, false) => {
            emit_int_checks(rule, &format!("(self.{col} as i64)"), &col_lit, "        ", out);
        }
        (ScalarType::I64 | ScalarType::I32, true) => {
            if rule.presence {
                let _ = writeln!(out, "        if self.{col}.is_none() {{");
                let _ = writeln!(out, "            errors.push(({col_lit}.to_string(), \"can't be blank\".to_string()));");
                let _ = writeln!(out, "        }}");
            }
            if rule.min_i64.is_some() || rule.max_i64.is_some() {
                let _ = writeln!(out, "        if let Some(_v) = self.{col} {{");
                emit_int_checks(rule, "(_v as i64)", &col_lit, "            ", out);
                let _ = writeln!(out, "        }}");
            }
        }
        (ScalarType::F64, false) => {
            emit_f64_checks(rule, &format!("self.{col}"), &col_lit, "        ", out);
        }
        (ScalarType::F64, true) => {
            if rule.presence {
                let _ = writeln!(out, "        if self.{col}.is_none() {{");
                let _ = writeln!(out, "            errors.push(({col_lit}.to_string(), \"can't be blank\".to_string()));");
                let _ = writeln!(out, "        }}");
            }
            if rule.min_f64.is_some() || rule.max_f64.is_some() {
                let _ = writeln!(out, "        if let Some(_v) = self.{col} {{");
                emit_f64_checks(rule, "_v", &col_lit, "            ", out);
                let _ = writeln!(out, "        }}");
            }
        }
        (ScalarType::Bool, true) => {
            if rule.presence {
                let _ = writeln!(out, "        if self.{col}.is_none() {{");
                let _ = writeln!(out, "            errors.push(({col_lit}.to_string(), \"can't be blank\".to_string()));");
                let _ = writeln!(out, "        }}");
            }
        }
        (ScalarType::Bool, false) => {}
    }
}

fn emit_str_checks(rule: &ValidationRule, expr: &str, col_lit: &str, ind: &str, out: &mut String) {
    if let Some(min_len) = rule.min_length {
        let _ = writeln!(out, "{ind}if {expr}.chars().count() < {min_len} {{");
        let _ = writeln!(out, "{ind}    errors.push(({col_lit}.to_string(), \"is too short (minimum is {min_len} characters)\".to_string()));");
        let _ = writeln!(out, "{ind}}}");
    }
    if let Some(max_len) = rule.max_length {
        let _ = writeln!(out, "{ind}if {expr}.chars().count() > {max_len} {{");
        let _ = writeln!(out, "{ind}    errors.push(({col_lit}.to_string(), \"is too long (maximum is {max_len} characters)\".to_string()));");
        let _ = writeln!(out, "{ind}}}");
    }
    if let Some(ref allowed) = rule.inclusion {
        let lits: Vec<String> = allowed.iter().map(|s| rust_str_lit(s)).collect();
        let _ = writeln!(out, "{ind}if ![{}].contains(&{expr}) {{", lits.join(", "));
        let _ = writeln!(out, "{ind}    errors.push(({col_lit}.to_string(), \"is not included in the list\".to_string()));");
        let _ = writeln!(out, "{ind}}}");
    }
    if let Some(ref pat) = rule.format {
        let _ = writeln!(out, "{ind}if !db_match_format({expr}, {}) {{", rust_str_lit(pat));
        let _ = writeln!(out, "{ind}    errors.push(({col_lit}.to_string(), \"is invalid\".to_string()));");
        let _ = writeln!(out, "{ind}}}");
    }
}

fn emit_int_checks(rule: &ValidationRule, expr: &str, col_lit: &str, ind: &str, out: &mut String) {
    if let Some(min_v) = rule.min_i64 {
        let _ = writeln!(out, "{ind}if {expr} < {min_v} {{");
        let _ = writeln!(out, "{ind}    errors.push(({col_lit}.to_string(), \"must be >= {min_v}\".to_string()));");
        let _ = writeln!(out, "{ind}}}");
    }
    if let Some(max_v) = rule.max_i64 {
        let _ = writeln!(out, "{ind}if {expr} > {max_v} {{");
        let _ = writeln!(out, "{ind}    errors.push(({col_lit}.to_string(), \"must be <= {max_v}\".to_string()));");
        let _ = writeln!(out, "{ind}}}");
    }
}

fn emit_f64_checks(rule: &ValidationRule, expr: &str, col_lit: &str, ind: &str, out: &mut String) {
    if let Some(min_v) = rule.min_f64 {
        let _ = writeln!(out, "{ind}if {expr} < {min_v:?}_f64 {{");
        let _ = writeln!(out, "{ind}    errors.push(({col_lit}.to_string(), \"must be >= {min_v}\".to_string()));");
        let _ = writeln!(out, "{ind}}}");
    }
    if let Some(max_v) = rule.max_f64 {
        let _ = writeln!(out, "{ind}if {expr} > {max_v:?}_f64 {{");
        let _ = writeln!(out, "{ind}    errors.push(({col_lit}.to_string(), \"must be <= {max_v}\".to_string()));");
        let _ = writeln!(out, "{ind}}}");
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
