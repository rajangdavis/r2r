//! Pure-Rust nested-attributes DTOs, rejection helpers, and validation codegen
//! (`accepts_nested_attributes_for`).

use crate::emit_dirty::method_slug;
use crate::emit_validate::lower_ruby_predicate_body;
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{model_primary_key, model_table, table_to_record_fields, AssocKind, ModelSpec};
use crate::model_ext::{rust_field_ident, ModelMethodSpec};
use crate::model_r2::RejectIfSpec;
use crate::util::{rust_str_lit, to_pascal, to_snake};
use r2r_core::types::ScalarType;
use std::fmt::Write as _;

fn rewrite_reject_method_body(method: &ModelMethodSpec) -> String {
    let mut src = method.body_source.clone();
    if let Some(param) = method.params.first() {
        let dot = format!("{param}.");
        src = src.replace(&dot, "");
        let hash_sym = format!("{param}[:");
        while let Some(pos) = src.find(&hash_sym) {
            let rest = &src[pos + hash_sym.len()..];
            if let Some(end) = rest.find(']') {
                let col = rest[..end].trim().to_string();
                src.replace_range(pos..pos + hash_sym.len() + end + 1, &col);
            } else {
                break;
            }
        }
    }
    src
}

fn default_for_scalar(ty: ScalarType) -> &'static str {
    match ty {
        ScalarType::String => "String::new()",
        ScalarType::I64 => "0i64",
        ScalarType::I32 => "0i32",
        ScalarType::F64 => "0.0f64",
        ScalarType::Bool => "false",
    }
}

fn emit_all_blank_expr(editable: &[&RecordFieldSpec]) -> String {
    if editable.is_empty() {
        return "true".to_string();
    }
    editable
        .iter()
        .map(|f| {
            let rf = rust_field_ident(&f.name);
            if f.ty == ScalarType::String {
                format!("self.{rf}.as_deref().map(|_s| _s.trim().is_empty()).unwrap_or(true)")
            } else {
                format!("self.{rf}.is_none()")
            }
        })
        .collect::<Vec<_>>()
        .join(" && ")
}

/// Emit `<Parent><AssocPascal>NestedAttr` structs and `validate_nested_<assoc>` helpers.
pub fn emit_model_nested_attrs(m: &ModelSpec, ir: &SqlIr, out: &mut String) {
    if m.nested_attributes.is_empty() {
        return;
    }
    let parent_rust = m.rust_name();
    let parent_snake = to_snake(&parent_rust);
    let mut parent_validators = String::new();

    for na in &m.nested_attributes {
        let Some(assoc) = m.find_assoc(&na.assoc_name) else { continue };
        if !matches!(assoc.kind, AssocKind::HasMany | AssocKind::HasOne) {
            continue;
        }
        let Some(child_model) = ir.models.iter().find(|cm| cm.name == assoc.target_model) else { continue };
        let Some(child_table) = model_table(child_model, ir.schema.as_ref()) else { continue };
        let child_fields = table_to_record_fields(child_table);
        let (child_pk_name, child_pk_ty) = model_primary_key(child_table);
        let child_rust = child_model.rust_name();
        let fk_field = child_fields.iter().find(|f| f.name == assoc.foreign_key);
        let fk_ty = fk_field.map(|f| f.ty).unwrap_or(ScalarType::I64);
        let fk_optional = fk_field.is_some_and(|f| f.optional);
        let editable: Vec<&RecordFieldSpec> = child_fields
            .iter()
            .filter(|f| f.name != child_pk_name && f.name != assoc.foreign_key)
            .collect();

        let assoc_pascal = to_pascal(&na.assoc_name);
        let struct_name = format!("{parent_rust}{assoc_pascal}NestedAttr");
        let assoc_slug = method_slug(&na.assoc_name);
        let pk_rust_ty = child_pk_ty.as_rust();
        let fk_rust_ty = fk_ty.as_rust();

        let _ = writeln!(out, "#[allow(dead_code)]\n#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]\npub struct {struct_name} {{");
        let _ = writeln!(out, "    pub id: Option<{pk_rust_ty}>,");
        let _ = writeln!(out, "    #[serde(default, rename = \"_destroy\")]\n    pub _destroy: bool,");
        for f in &editable {
            let rf = rust_field_ident(&f.name);
            let inner = f.ty.as_rust();
            let _ = writeln!(out, "    pub {rf}: Option<{inner}>,");
        }
        let _ = writeln!(out, "}}\n");

        let reject_helper = if let Some(RejectIfSpec::Method(ref mname)) = na.reject_if {
            let found = child_model
                .methods
                .iter()
                .find(|mm| !mm.is_class && mm.name == *mname)
                .or_else(|| m.methods.iter().find(|mm| !mm.is_class && mm.name == *mname));
            if let Some(meth) = found {
                let rewritten = rewrite_reject_method_body(meth);
                if let Ok(body_expr) = lower_ruby_predicate_body(&rewritten, &child_fields) {
                    let helper_fn = format!("__r2r_nested_reject_{parent_snake}_{assoc_slug}");
                    let _ = writeln!(out, "#[allow(dead_code)]\nimpl {child_rust} {{");
                    let _ = writeln!(out, "    pub(crate) fn {helper_fn}(&self) -> bool {{ {body_expr} }}");
                    let _ = writeln!(out, "}}\n");
                    Some(helper_fn)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let _ = writeln!(out, "#[allow(dead_code)]\nimpl {struct_name} {{");
        if na.allow_destroy {
            let _ = writeln!(out, "    pub fn is_destroyed(&self) -> bool {{ self._destroy }}");
        } else {
            let _ = writeln!(out, "    pub fn is_destroyed(&self) -> bool {{ false }}");
        }
        match (&na.reject_if, &reject_helper) {
            (None, _) => {
                let _ = writeln!(out, "    pub fn should_reject(&self) -> bool {{ false }}");
            }
            (Some(RejectIfSpec::AllBlank), _) => {
                let expr = emit_all_blank_expr(&editable);
                let _ = writeln!(out, "    pub fn should_reject(&self) -> bool {{ {expr} }}");
            }
            (Some(RejectIfSpec::Method(_)), Some(helper_fn)) => {
                let fk_def = default_for_scalar(fk_ty);
                let _ = writeln!(out, "    pub fn should_reject(&self) -> bool {{ self.to_child_record({fk_def}).{helper_fn}() }}");
            }
            (Some(RejectIfSpec::Method(_)), None) => {
                let _ = writeln!(out, "    pub fn should_reject(&self) -> bool {{ false }}");
            }
        }

        let parent_id_arg = if fk_field.is_some() { "parent_id" } else { "_parent_id" };
        let _ = writeln!(out, "    pub fn to_child_record(&self, {parent_id_arg}: {fk_rust_ty}) -> {child_rust} {{");
        let binding = if child_model.normalizes.is_empty() { "let _rec =" } else { "let mut _rec =" };
        let _ = writeln!(out, "        {binding} {child_rust} {{");
        for f in &child_fields {
            let rf = rust_field_ident(&f.name);
            if f.name == child_pk_name {
                let pk_def = if f.optional { "None".to_string() } else { default_for_scalar(f.ty).to_string() };
                let _ = writeln!(out, "            {rf}: {pk_def},");
            } else if f.name == assoc.foreign_key {
                if fk_optional {
                    let _ = writeln!(out, "            {rf}: Some(parent_id),");
                } else {
                    let _ = writeln!(out, "            {rf}: parent_id,");
                }
            } else if f.optional {
                let _ = writeln!(out, "            {rf}: self.{rf}.clone(),");
            } else {
                let _ = writeln!(out, "            {rf}: self.{rf}.clone().unwrap_or_default(),");
            }
        }
        let _ = writeln!(out, "        }};");
        if !child_model.normalizes.is_empty() {
            let _ = writeln!(out, "        _rec.normalize_all();");
        }
        let _ = writeln!(out, "        _rec\n    }}");

        let tracked_arg = if editable.is_empty() { "_tracked" } else { "tracked" };
        let _ = writeln!(out, "    pub fn apply_to_tracked(&self, {tracked_arg}: &mut {child_rust}Tracked) {{");
        for f in &editable {
            let rf = rust_field_ident(&f.name);
            let slug = method_slug(&f.name);
            if f.optional {
                let _ = writeln!(out, "        if let Some(ref _v) = self.{rf} {{ tracked.set_{slug}(Some(_v.clone())); }}");
            } else {
                let _ = writeln!(out, "        if let Some(ref _v) = self.{rf} {{ tracked.set_{slug}(_v.clone()); }}");
            }
        }
        let _ = writeln!(out, "    }}\n}}\n");

        let fk_def = default_for_scalar(fk_ty);
        let assoc_lit = rust_str_lit(&na.assoc_name);
        let _ = writeln!(parent_validators, "    pub fn validate_nested_{assoc_slug}(items: &[{struct_name}], ctx: ValidationContext) -> Result<(), ValidationErrors> {{");
        let _ = writeln!(parent_validators, "        let mut errors = ValidationErrors::new();");
        if na.limit.is_some() {
            let _ = writeln!(parent_validators, "        let mut active_count: usize = 0;");
        }
        let _ = writeln!(parent_validators, "        for (idx, item) in items.iter().enumerate() {{");
        let _ = writeln!(parent_validators, "            if item.is_destroyed() || item.should_reject() {{ continue; }}");
        if na.limit.is_some() {
            let _ = writeln!(parent_validators, "            active_count += 1;");
        }
        let _ = writeln!(parent_validators, "            if let Err(child_errs) = item.to_child_record({fk_def}).validate_for(ctx) {{");
        let _ = writeln!(parent_validators, "                for (field, msg) in child_errs.into_pairs() {{");
        let _ = writeln!(parent_validators, "                    errors.add(format!(\"{0}[{{idx}}].{{field}}\"), msg);", na.assoc_name);
        let _ = writeln!(parent_validators, "                }}");
        let _ = writeln!(parent_validators, "            }}");
        let _ = writeln!(parent_validators, "        }}");
        if let Some(lim) = na.limit {
            let msg_lit = rust_str_lit(&format!("is too long (maximum is {lim})"));
            let _ = writeln!(parent_validators, "        if active_count > {lim} {{ errors.add({assoc_lit}, {msg_lit}); }}");
        }
        let _ = writeln!(parent_validators, "        if errors.is_empty() {{ Ok(()) }} else {{ Err(errors) }}\n    }}");
    }

    if !parent_validators.is_empty() {
        let _ = writeln!(out, "#[allow(dead_code)]\nimpl {parent_rust} {{\n{parent_validators}}}\n");
    }
}
