//! Compile-time static-signal dirty tracking (`<Model>Prior`, `<Model>Tracked`, `DIRTY_*` masks).
use crate::ir::RecordFieldSpec;
use crate::model::ModelSpec;
use crate::model_ext::rust_field_ident;
use crate::model_r2::model_locking_column_from_fields;
use crate::util::rust_str_lit;
use r2r_core::types::ScalarType;
use std::fmt::Write as _;

/// Sanitize a column name into an uppercase constant suffix (`DIRTY_<UPPER>`).
pub(crate) fn dirty_const_name(col: &str) -> String {
    let upper: String = col
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch.to_ascii_uppercase() } else { '_' })
        .collect();
    format!("DIRTY_{upper}")
}

/// Sanitize a column name into a safe method slug (prefixed/suffixed methods avoid Rust keywords).
pub(crate) fn method_slug(col: &str) -> String {
    col.chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' { ch } else { '_' })
        .collect()
}

fn format_val_to_string(expr: &str, f: &RecordFieldSpec) -> String {
    if !f.optional {
        match f.ty {
            ScalarType::String => format!("{expr}.clone()"),
            _ => format!("{expr}.to_string()"),
        }
    } else {
        match f.ty {
            ScalarType::String => format!("{expr}.as_deref().unwrap_or(\"null\").to_string()"),
            _ => format!("{expr}.as_ref().map(|_v| _v.to_string()).unwrap_or_else(|| \"null\".to_string())"),
        }
    }
}

/// Emit `DIRTY_*` bitmask constants on `<Model>`, lazy CoW `<Model>Prior`, and `<Model>Tracked`.
pub fn emit_model_dirty(m: &ModelSpec, fields: &[RecordFieldSpec], out: &mut String) {
    let model = m.rust_name();
    let tracked = format!("{model}Tracked");
    let prior = format!("{model}Prior");
    let has_f64 = fields.iter().any(|f| f.ty == ScalarType::F64);
    let derive_prior = if has_f64 {
        "#[derive(Debug, Clone, Default, PartialEq)]"
    } else {
        "#[derive(Debug, Clone, Default, PartialEq, Eq)]"
    };
    let derive_tracked = if has_f64 {
        "#[derive(Debug, Clone, PartialEq)]"
    } else {
        "#[derive(Debug, Clone, PartialEq, Eq)]"
    };
    let all_mask = match fields.len() {
        0 => "0u64".to_string(),
        n if n >= 64 => "u64::MAX".to_string(),
        n => format!("(1u64 << {n}) - 1"),
    };

    let _ = writeln!(out, "#[allow(dead_code)]\nimpl {model} {{");
    for (idx, f) in fields.iter().enumerate() {
        if idx < 64 {
            let cname = dirty_const_name(&f.name);
            let _ = writeln!(out, "    pub const {cname}: u64 = 1u64 << {idx};");
        }
    }
    let lock_col = model_locking_column_from_fields(m, fields);
    match lock_col {
        Some(col) => { let _ = writeln!(out, "    pub const LOCKING_COLUMN: Option<&'static str> = Some({});", rust_str_lit(col)); }
        None => { let _ = writeln!(out, "    pub const LOCKING_COLUMN: Option<&'static str> = None;"); }
    }
    let _ = writeln!(out, "    pub const DIRTY_ALL: u64 = {all_mask};");
    let _ = writeln!(out, "    pub fn track(self) -> {tracked} {{ {tracked}::new(self) }}");
    let _ = writeln!(out, "    pub fn track_new(self) -> {tracked} {{ {tracked}::new_unpersisted(self) }}");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "#[allow(dead_code)]\n{derive_prior}\npub struct {prior} {{");
    for f in fields {
        let rf = rust_field_ident(&f.name);
        let _ = writeln!(out, "    pub {rf}: Option<{}>,", f.rust_type());
    }
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "#[allow(dead_code)]\n{derive_tracked}\npub struct {tracked} {{");
    let _ = writeln!(out, "    pub record: {model},");
    let _ = writeln!(out, "    dirty_bits: u64,");
    let _ = writeln!(out, "    saved_bits: u64,");
    let _ = writeln!(out, "    prior: {prior},");
    let _ = writeln!(out, "    saved_prior: {prior},");
    let _ = writeln!(out, "    persisted: bool,");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "impl std::ops::Deref for {tracked} {{");
    let _ = writeln!(out, "    type Target = {model};");
    let _ = writeln!(out, "    fn deref(&self) -> &Self::Target {{ &self.record }}");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "#[allow(dead_code)]\nimpl {tracked} {{");
    let _ = writeln!(out, "    pub fn new(record: {model}) -> Self {{");
    let _ = writeln!(out, "        Self {{ record, dirty_bits: 0, saved_bits: 0, prior: {prior}::default(), saved_prior: {prior}::default(), persisted: true }}");
    let _ = writeln!(out, "    }}");
    if !m.normalizes.is_empty() {
        let _ = writeln!(out, "    pub fn new_unpersisted(mut record: {model}) -> Self {{");
        let _ = writeln!(out, "        record.normalize_all();");
    } else {
        let _ = writeln!(out, "    pub fn new_unpersisted(record: {model}) -> Self {{");
    }
    let _ = writeln!(out, "        Self {{ record, dirty_bits: {model}::DIRTY_ALL, saved_bits: 0, prior: {prior}::default(), saved_prior: {prior}::default(), persisted: false }}");
    let _ = writeln!(out, "    }}");
    if let Some(lcol) = lock_col.and_then(|c| fields.iter().find(|f| f.name == c)) {
        let lrf = rust_field_ident(&lcol.name);
        if lcol.optional {
            let _ = writeln!(out, "    pub fn bump_lock_version(&mut self) {{ let _next = self.record.{lrf}.unwrap_or(0) + 1; self.record.{lrf} = Some(_next); }}");
            let _ = writeln!(out, "    pub fn lock_version_value(&self) -> Option<i64> {{ self.record.{lrf}.map(|_v| _v as i64) }}");
        } else {
            let _ = writeln!(out, "    pub fn bump_lock_version(&mut self) {{ self.record.{lrf} += 1; }}");
            let _ = writeln!(out, "    pub fn lock_version_value(&self) -> Option<i64> {{ Some(self.record.{lrf} as i64) }}");
        }
    } else {
        let _ = writeln!(out, "    pub fn bump_lock_version(&mut self) {{}}");
        let _ = writeln!(out, "    pub fn lock_version_value(&self) -> Option<i64> {{ None }}");
    }
    let _ = writeln!(out, "    pub fn is_persisted(&self) -> bool {{ self.persisted }}");
    let _ = writeln!(out, "    pub fn mark_persisted(&mut self) {{ self.persisted = true; }}");
    let _ = writeln!(out, "    pub fn into_record(self) -> {model} {{ self.record }}");
    let _ = writeln!(out, "    pub fn dirty_bits(&self) -> u64 {{ self.dirty_bits }}");
    let _ = writeln!(out, "    pub fn saved_bits(&self) -> u64 {{ self.saved_bits }}");
    let _ = writeln!(out, "    pub fn is_changed(&self) -> bool {{ self.dirty_bits != 0 }}");
    let _ = writeln!(out, "    pub fn any_changed(&self, mask: u64) -> bool {{ (self.dirty_bits & mask) != 0 }}");
    let _ = writeln!(out, "    pub fn any_saved_change(&self, mask: u64) -> bool {{ (self.saved_bits & mask) != 0 }}");

    for (idx, f) in fields.iter().enumerate() {
        let rf = rust_field_ident(&f.name);
        let slug = method_slug(&f.name);
        let rty = f.rust_type();
        let is_normalized = m.normalizes.iter().any(|n| n.columns.iter().any(|c| c == &f.name));
        if idx < 64 {
            let bit = format!("{model}::{}", dirty_const_name(&f.name));
            let _ = writeln!(out, "    pub fn set_{slug}(&mut self, value: {rty}) {{");
            if is_normalized {
                let _ = writeln!(out, "        let value = {model}::normalize_{slug}(value);");
            }
            let _ = writeln!(out, "        if self.record.{rf} == value {{ return; }}");
            let _ = writeln!(out, "        if (self.dirty_bits & {bit}) == 0 {{ self.prior.{rf} = Some(self.record.{rf}.clone()); }}");
            let _ = writeln!(out, "        self.record.{rf} = value;");
            let _ = writeln!(out, "        if self.prior.{rf}.as_ref() == Some(&self.record.{rf}) {{ self.prior.{rf} = None; self.dirty_bits &= !{bit}; }} else {{ self.dirty_bits |= {bit}; }}");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "    pub fn {slug}_changed(&self) -> bool {{ (self.dirty_bits & {bit}) != 0 }}");
            let _ = writeln!(out, "    pub fn {slug}_was(&self) -> &{rty} {{ self.prior.{rf}.as_ref().unwrap_or(&self.record.{rf}) }}");
            let _ = writeln!(out, "    pub fn {slug}_change(&self) -> Option<(&{rty}, &{rty})> {{ if (self.dirty_bits & {bit}) != 0 {{ Some((self.{slug}_was(), &self.record.{rf})) }} else {{ None }} }}");
            let _ = writeln!(out, "    pub fn saved_change_to_{slug}(&self) -> bool {{ (self.saved_bits & {bit}) != 0 }}");
            let _ = writeln!(out, "    pub fn {slug}_before_last_save(&self) -> Option<&{rty}> {{ if (self.saved_bits & {bit}) != 0 {{ self.saved_prior.{rf}.as_ref() }} else {{ None }} }}");
            let _ = writeln!(out, "    pub fn saved_change_to_{slug}_pair(&self) -> Option<(&{rty}, &{rty})> {{ if (self.saved_bits & {bit}) != 0 {{ self.saved_prior.{rf}.as_ref().map(|_old| (_old, &self.record.{rf})) }} else {{ None }} }}");
            let _ = writeln!(out, "    pub fn restore_{slug}(&mut self) {{ if let Some(old) = self.prior.{rf}.take() {{ self.record.{rf} = old; }} self.dirty_bits &= !{bit}; }}");
        } else {
            if is_normalized {
                let _ = writeln!(out, "    pub fn set_{slug}(&mut self, value: {rty}) {{ self.record.{rf} = {model}::normalize_{slug}(value); }}");
            } else {
                let _ = writeln!(out, "    pub fn set_{slug}(&mut self, value: {rty}) {{ self.record.{rf} = value; }}");
            }
            let _ = writeln!(out, "    pub fn {slug}_was(&self) -> &{rty} {{ self.prior.{rf}.as_ref().unwrap_or(&self.record.{rf}) }}");
            let _ = writeln!(out, "    pub fn restore_{slug}(&mut self) {{ if let Some(old) = self.prior.{rf}.take() {{ self.record.{rf} = old; }} }}");
        }
    }

    emit_aggregate_dirty_methods(&model, &prior, fields, out);
    let _ = writeln!(out, "    pub fn validate_for(&self, ctx: ValidationContext) -> Result<(), ValidationErrors> {{ self.record.validate_for(ctx) }}");
    let _ = writeln!(out, "    pub fn validate(&self) -> Result<(), Vec<(String, String)>> {{ self.record.validate() }}");
    let _ = writeln!(out, "    pub fn validate_errors(&self) -> ValidationErrors {{ self.record.validate_errors() }}");
    let _ = writeln!(out, "    pub fn is_valid(&self) -> bool {{ self.record.is_valid() }}");
    let _ = writeln!(out, "    pub fn is_invalid(&self) -> bool {{ self.record.is_invalid() }}");
    let _ = writeln!(out, "}}\n");
}

fn emit_aggregate_dirty_methods(model: &str, prior: &str, fields: &[RecordFieldSpec], out: &mut String) {
    let tracked_fields: Vec<(usize, &RecordFieldSpec)> = fields.iter().enumerate().take(64).collect();
    if tracked_fields.is_empty() {
        let _ = writeln!(out, "    pub fn changed_columns(&self) -> Vec<&'static str> {{ Vec::new() }}");
        let _ = writeln!(out, "    pub fn changes(&self) -> std::collections::BTreeMap<&'static str, (String, String)> {{ std::collections::BTreeMap::new() }}");
        let _ = writeln!(out, "    pub fn previous_changes(&self) -> std::collections::BTreeMap<&'static str, (String, String)> {{ std::collections::BTreeMap::new() }}");
    } else {
        let _ = writeln!(out, "    pub fn changed_columns(&self) -> Vec<&'static str> {{");
        let _ = writeln!(out, "        let mut cols = Vec::new();");
        for (_, f) in &tracked_fields {
            let bit = format!("{model}::{}", dirty_const_name(&f.name));
            let _ = writeln!(out, "        if (self.dirty_bits & {bit}) != 0 {{ cols.push({}); }}", rust_str_lit(&f.name));
        }
        let _ = writeln!(out, "        cols\n    }}");

        let _ = writeln!(out, "    pub fn changes(&self) -> std::collections::BTreeMap<&'static str, (String, String)> {{");
        let _ = writeln!(out, "        let mut map = std::collections::BTreeMap::new();");
        for (_, f) in &tracked_fields {
            let rf = rust_field_ident(&f.name);
            let bit = format!("{model}::{}", dirty_const_name(&f.name));
            let old_fmt = format_val_to_string("_old", f);
            let new_fmt = format_val_to_string(&format!("self.record.{rf}"), f);
            let _ = writeln!(
                out,
                "        if (self.dirty_bits & {bit}) != 0 {{ let _old_s = self.prior.{rf}.as_ref().map(|_old| {old_fmt}).unwrap_or_else(|| \"null\".to_string()); map.insert({}, (_old_s, {new_fmt})); }}",
                rust_str_lit(&f.name)
            );
        }
        let _ = writeln!(out, "        map\n    }}");

        let _ = writeln!(out, "    pub fn previous_changes(&self) -> std::collections::BTreeMap<&'static str, (String, String)> {{");
        let _ = writeln!(out, "        let mut map = std::collections::BTreeMap::new();");
        for (_, f) in &tracked_fields {
            let rf = rust_field_ident(&f.name);
            let bit = format!("{model}::{}", dirty_const_name(&f.name));
            let old_fmt = format_val_to_string("_old", f);
            let new_fmt = format_val_to_string(&format!("self.record.{rf}"), f);
            let _ = writeln!(
                out,
                "        if (self.saved_bits & {bit}) != 0 {{ let _old_s = self.saved_prior.{rf}.as_ref().map(|_old| {old_fmt}).unwrap_or_else(|| \"null\".to_string()); map.insert({}, (_old_s, {new_fmt})); }}",
                rust_str_lit(&f.name)
            );
        }
        let _ = writeln!(out, "        map\n    }}");
    }
    let _ = writeln!(out, "    pub fn saved_changes(&self) -> std::collections::BTreeMap<&'static str, (String, String)> {{ self.previous_changes() }}");
    let _ = writeln!(out, "    pub fn changes_json(&self) -> String {{ r2r_record_write_changes_json(&self.changes()) }}");
    let _ = writeln!(out, "    pub fn previous_changes_json(&self) -> String {{ r2r_record_write_changes_json(&self.previous_changes()) }}");
    let _ = writeln!(out, "    pub fn restore_attributes(&mut self) {{");
    for f in fields {
        let rf = rust_field_ident(&f.name);
        let _ = writeln!(out, "        if let Some(old) = self.prior.{rf}.take() {{ self.record.{rf} = old; }}");
    }
    let _ = writeln!(out, "        self.dirty_bits = 0;\n    }}");
    let _ = writeln!(out, "    pub fn commit_changes(&mut self) {{");
    let _ = writeln!(out, "        self.saved_bits = self.dirty_bits;");
    let _ = writeln!(out, "        self.saved_prior = std::mem::take(&mut self.prior);");
    let _ = writeln!(out, "        self.dirty_bits = 0;");
    let _ = writeln!(out, "        self.persisted = true;");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    pub fn clear_changes_information(&mut self) {{");
    let _ = writeln!(out, "        self.dirty_bits = 0;");
    let _ = writeln!(out, "        self.saved_bits = 0;");
    let _ = writeln!(out, "        self.prior = {prior}::default();");
    let _ = writeln!(out, "        self.saved_prior = {prior}::default();");
    let _ = writeln!(out, "    }}");
}
