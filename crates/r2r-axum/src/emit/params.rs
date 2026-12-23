use super::rust_str;
use crate::ir::{ParamFieldSpec, ParamSource, ParamsSpec};
use r2r_core::types::ScalarType;
use std::fmt::Write as _;

fn emit_field_check(out: &mut String, f: &ParamFieldSpec) {
    if f.is_upload {
        return;
    }
    let name = &f.name;
    let check_inner = |out: &mut String, binding: &str, indent: &str| {
        if f.ty == ScalarType::String {
            if let Some(min_len) = f.min_length {
                let _ = writeln!(out, "{indent}if {binding}.chars().count() < {min_len} {{");
                let _ = writeln!(out, "{indent}    errors.push(({}.to_string(), format!(\"{name} must be at least {min_len} characters\")));", rust_str(name));
                let _ = writeln!(out, "{indent}}}");
            }
            if let Some(max_len) = f.max_length {
                let _ = writeln!(out, "{indent}if {binding}.chars().count() > {max_len} {{");
                let _ = writeln!(out, "{indent}    errors.push(({}.to_string(), format!(\"{name} must be at most {max_len} characters\")));", rust_str(name));
                let _ = writeln!(out, "{indent}}}");
            }
        }
        if matches!(f.ty, ScalarType::I32 | ScalarType::I64 | ScalarType::F64) {
            if let Some(ref min) = f.min {
                let _ = writeln!(out, "{indent}if *{binding} < {min} {{");
                let _ = writeln!(out, "{indent}    errors.push(({}.to_string(), \"{name} must be >= {min}\".to_string()));", rust_str(name));
                let _ = writeln!(out, "{indent}}}");
            }
            if let Some(ref max) = f.max {
                let _ = writeln!(out, "{indent}if *{binding} > {max} {{");
                let _ = writeln!(out, "{indent}    errors.push(({}.to_string(), \"{name} must be <= {max}\".to_string()));", rust_str(name));
                let _ = writeln!(out, "{indent}}}");
            }
        }
    };

    if f.min_length.is_none() && f.max_length.is_none() && f.min.is_none() && f.max.is_none() {
        return;
    }
    if f.optional {
        let _ = writeln!(out, "        if let Some(ref val) = self.{name} {{");
        check_inner(out, "val", "            ");
        let _ = writeln!(out, "        }}");
    } else {
        let _ = writeln!(out, "        let val = &self.{name};");
        check_inner(out, "val", "        ");
    }
}

fn emit_params_struct_def(
    out: &mut String,
    name: &str,
    fields: &[&ParamFieldSpec],
    has_upload: bool,
    contains_f64: bool,
) {
    let has_password_field = fields
        .iter()
        .any(|f| r2r_record::is_any_password_col_name(&f.name));
    let derive = match (has_password_field, has_upload, contains_f64) {
        (false, true, true) => "#[derive(Debug, Clone, PartialEq)]",
        (false, true, false) => "#[derive(Debug, Clone, PartialEq, Eq)]",
        (false, false, true) => "#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]",
        (false, false, false) => "#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]",
        (true, true, true) => "#[derive(Clone, PartialEq)]",
        (true, true, false) => "#[derive(Clone, PartialEq, Eq)]",
        (true, false, true) => "#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]",
        (true, false, false) => "#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]",
    };
    let _ = writeln!(out, "{derive}");
    let _ = writeln!(out, "pub struct {name} {{");
    for f in fields {
        if let Some(ref wire) = f.wire_name {
            if !has_upload {
                let _ = writeln!(out, "    #[serde(rename = {})]", rust_str(wire));
            }
        }
        if (f.optional || f.default.is_some()) && !has_upload {
            let _ = writeln!(out, "    #[serde(default)]");
        }
        let _ = writeln!(out, "    pub {}: {},", f.name, f.rust_type());
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    if has_password_field {
        let _ = writeln!(out, "impl std::fmt::Debug for {name} {{");
        let _ = writeln!(out, "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{");
        let _ = writeln!(out, "        f.debug_struct({})", rust_str(name));
        for f in fields {
            if r2r_record::is_any_password_col_name(&f.name) {
                let _ = writeln!(out, "            .field({}, &\"[REDACTED]\")", rust_str(&f.name));
            } else {
                let _ = writeln!(out, "            .field({}, &self.{})", rust_str(&f.name), f.name);
            }
        }
        let _ = writeln!(out, "            .finish()");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }
    let _ = writeln!(out, "impl {name} {{");
    let _ = writeln!(out, "    pub fn check(&self) -> Vec<(String, String)> {{");
    let has_checks = fields.iter().any(|f| {
        !f.is_upload
            && ((f.ty == ScalarType::String && (f.min_length.is_some() || f.max_length.is_some()))
                || (matches!(f.ty, ScalarType::I32 | ScalarType::I64 | ScalarType::F64)
                    && (f.min.is_some() || f.max.is_some())))
    });
    let mut_kw = if has_checks { "mut " } else { "" };
    let _ = writeln!(out, "        let {mut_kw}errors = Vec::new();");
    for f in fields {
        emit_field_check(out, f);
    }
    let _ = writeln!(out, "        errors");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

pub(super) fn emit_params_struct(out: &mut String, p: &ParamsSpec) {
    let has_upload = p.fields.iter().any(|f| f.is_upload);
    let fields: Vec<&ParamFieldSpec> = p.fields.iter().collect();
    emit_params_struct_def(out, &p.name, &fields, has_upload, p.contains_f64());
}

pub(super) fn emit_split_params_structs(out: &mut String, p: &ParamsSpec) {
    if !crate::emit::body_sql_web::params_have_split(p) {
        return;
    }
    for source in [ParamSource::Query, ParamSource::Form, ParamSource::Json] {
        let fields = crate::emit::body_sql_web::split_params_fields(p, source);
        if fields.is_empty() {
            continue;
        }
        let Some(name) = crate::emit::body_sql_web::split_params_type(&p.name, source) else {
            continue;
        };
        let has_upload = fields.iter().any(|f| f.is_upload);
        let contains_f64 = fields.iter().any(|f| f.ty == ScalarType::F64);
        emit_params_struct_def(out, &name, &fields, has_upload, contains_f64);
    }
}
