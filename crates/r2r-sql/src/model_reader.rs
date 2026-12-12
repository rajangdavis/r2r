use crate::emit::{to_pascal, to_snake};
use crate::model::{
    AssocKind, AssociationSpec, AttachmentKind, AttachmentSpec, DependentAction, ModelSpec,
    SerializerAssocSpec, SerializerSpec, ValidationRule,
};
pub use crate::model_validate::validate_models_and_serializers;
use crate::schema::is_sql_ident;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::RUST_KW;
use std::collections::BTreeSet;

fn diag_loc(
    path: &str,
    src: &str,
    idx: &LineIndex,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(
        path,
        prism_util::node_token_span(idx, src, loc),
        code,
        msg,
    ))
}

fn is_camel_ident(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_uppercase()) && cs.all(|c| c.is_ascii_alphanumeric())
}

fn is_snake_ident(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_lowercase())
        && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn parse_nonneg_usize(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    index: &LineIndex,
    label: &str,
) -> Result<usize, CompileError> {
    let v = prism_util::as_i64(node).ok_or_else(|| {
        diag_loc(path, source, index, &node.location(), "E-MODEL-VALIDATE", format!("`{label}` must be a non-negative integer"))
    })?;
    if v < 0 {
        return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-VALIDATE", format!("`{label}` must be >= 0")));
    }
    Ok(v as usize)
}

fn parse_num_bound(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    index: &LineIndex,
    label: &str,
) -> Result<(Option<i64>, Option<f64>), CompileError> {
    if let Some(iv) = prism_util::as_i64(node) {
        return Ok((Some(iv), Some(iv as f64)));
    }
    if let Some(fv) = prism_util::as_f64(node) {
        return Ok((None, Some(fv)));
    }
    Err(diag_loc(
        path,
        source,
        index,
        &node.location(),
        "E-MODEL-VALIDATE",
        format!("`{label}` must be an integer or float"),
    ))
}

fn parse_string_or_symbol_array(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    index: &LineIndex,
) -> Result<Vec<String>, CompileError> {
    let Some(arr) = node.as_array_node() else {
        return Err(diag_loc(
            path,
            source,
            index,
            &node.location(),
            "E-MODEL-VALIDATE",
            "`inclusion:` must be an array of strings or symbols",
        ));
    };
    let mut out = Vec::new();
    for elem in arr.elements().iter() {
        let item = prism_util::as_symbol_or_string(&elem).ok_or_else(|| {
            diag_loc(
                path,
                source,
                index,
                &elem.location(),
                "E-MODEL-VALIDATE",
                "`inclusion:` elements must be static strings or symbols",
            )
        })?;
        out.push(item);
    }
    Ok(out)
}

fn parse_length_hash(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    index: &LineIndex,
    rule: &mut ValidationRule,
) -> Result<(), CompileError> {
    let Some(hash) = node.as_hash_node() else {
        return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-VALIDATE", "`length:` must be a hash like `{ min: 1, max: 255 }`"));
    };
    for elem in hash.elements().iter() {
        let Some(assoc) = elem.as_assoc_node() else {
            return Err(diag_loc(path, source, index, &elem.location(), "E-MODEL-VALIDATE", "splat not allowed in `length:`"));
        };
        let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
            diag_loc(path, source, index, &assoc.key().location(), "E-MODEL-VALIDATE", "`length:` keys must be symbols")
        })?;
        match k.as_str() {
            "min" | "minimum" => rule.min_length = Some(parse_nonneg_usize(path, source, &assoc.value(), index, "length.min")?),
            "max" | "maximum" => rule.max_length = Some(parse_nonneg_usize(path, source, &assoc.value(), index, "length.max")?),
            _ => {
                return Err(diag_loc(path, source, index, &assoc.key().location(), "E-MODEL-VALIDATE", format!("unknown `length:` option `{k}`")));
            }
        }
    }
    Ok(())
}

fn parse_numericality_hash(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    index: &LineIndex,
    rule: &mut ValidationRule,
) -> Result<(), CompileError> {
    let Some(hash) = node.as_hash_node() else {
        return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-VALIDATE", "`numericality:` must be a hash like `{ min: 1, max: 100 }`"));
    };
    for elem in hash.elements().iter() {
        let Some(assoc) = elem.as_assoc_node() else {
            return Err(diag_loc(path, source, index, &elem.location(), "E-MODEL-VALIDATE", "splat not allowed in `numericality:`"));
        };
        let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
            diag_loc(path, source, index, &assoc.key().location(), "E-MODEL-VALIDATE", "`numericality:` keys must be symbols")
        })?;
        match k.as_str() {
            "min" | "greater_than_or_equal_to" => {
                let (iv, fv) = parse_num_bound(path, source, &assoc.value(), index, "numericality.min")?;
                rule.min_i64 = iv;
                rule.min_f64 = fv;
            }
            "max" | "less_than_or_equal_to" => {
                let (iv, fv) = parse_num_bound(path, source, &assoc.value(), index, "numericality.max")?;
                rule.max_i64 = iv;
                rule.max_f64 = fv;
            }
            _ => {
                return Err(diag_loc(path, source, index, &assoc.key().location(), "E-MODEL-VALIDATE", format!("unknown `numericality:` option `{k}`")));
            }
        }
    }
    Ok(())
}

fn parse_validates_call(
    path: &str,
    source: &str,
    child: &DslCall<'_>,
    index: &LineIndex,
) -> Result<ValidationRule, CompileError> {
    let column = child.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &child.loc, "E-MODEL-VALIDATE", "`validates` requires a column name symbol")
    })?;
    if !is_sql_ident(&column) || RUST_KW.contains(&column.as_str()) {
        return Err(diag_loc(path, source, index, &child.loc, "E-MODEL-VALIDATE", format!("invalid column name `{column}` in `validates`")));
    }
    let line = prism_util::node_token_span(index, source, &child.loc).line;
    let mut rule = ValidationRule {
        column,
        presence: false,
        min_length: None,
        max_length: None,
        min_i64: None,
        max_i64: None,
        min_f64: None,
        max_f64: None,
        inclusion: None,
        format: None,
        line,
    };
    for (k, kloc, val) in &child.kw {
        match k.as_str() {
            "presence" => {
                rule.presence = prism_util::as_bool(val).ok_or_else(|| {
                    diag_loc(path, source, index, &val.location(), "E-MODEL-VALIDATE", "`presence:` must be true or false")
                })?;
            }
            "min_length" => rule.min_length = Some(parse_nonneg_usize(path, source, val, index, "min_length")?),
            "max_length" => rule.max_length = Some(parse_nonneg_usize(path, source, val, index, "max_length")?),
            "length" => parse_length_hash(path, source, val, index, &mut rule)?,
            "min" => {
                let (iv, fv) = parse_num_bound(path, source, val, index, "min")?;
                rule.min_i64 = iv;
                rule.min_f64 = fv;
            }
            "max" => {
                let (iv, fv) = parse_num_bound(path, source, val, index, "max")?;
                rule.max_i64 = iv;
                rule.max_f64 = fv;
            }
            "numericality" => parse_numericality_hash(path, source, val, index, &mut rule)?,
            "inclusion" => rule.inclusion = Some(parse_string_or_symbol_array(path, source, val, index)?),
            "format" => {
                rule.format = Some(prism_util::as_string(val).ok_or_else(|| {
                    diag_loc(path, source, index, &val.location(), "E-MODEL-VALIDATE", "`format:` must be a static string pattern")
                })?);
            }
            _ => {
                return Err(diag_loc(path, source, index, kloc, "E-MODEL-VALIDATE", format!("unknown `validates` option `{k}`")));
            }
        }
    }
    Ok(rule)
}

fn parse_assoc_call(
    path: &str,
    source: &str,
    child: &DslCall<'_>,
    index: &LineIndex,
    owner_model: &str,
    kind: AssocKind,
) -> Result<AssociationSpec, CompileError> {
    let name = child.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &child.loc, "E-MODEL-ASSOC", format!("`{}` requires an association name", child.name))
    })?;
    if !is_snake_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(path, source, index, &child.loc, "E-MODEL-ASSOC", format!("invalid association name `{name}`")));
    }
    for (k, kloc, _) in &child.kw {
        if !matches!(k.as_str(), "model" | "foreign_key" | "table" | "as" | "dependent") {
            return Err(diag_loc(path, source, index, kloc, "E-MODEL-ASSOC", format!("unknown keyword `{k}` on `{}` (expected `model`, `foreign_key`, `table`, `as`, or `dependent`)", child.name)));
        }
    }
    let table_override = match child.kw_get("table") {
        Some(n) => {
            let t = prism_util::as_symbol_or_string(n).ok_or_else(|| diag_loc(path, source, index, &n.location(), "E-MODEL-ASSOC", "`table:` must be a snake_case symbol or string"))?;
            if !is_sql_ident(&t) {
                return Err(diag_loc(path, source, index, &n.location(), "E-MODEL-ASSOC", format!("invalid `table:` name `{t}`")));
            }
            Some(t)
        }
        None => None,
    };
    let polymorphic_as = match child.kw_get("as") {
        Some(n) => {
            let p = prism_util::as_symbol_or_string(n).ok_or_else(|| diag_loc(path, source, index, &n.location(), "E-MODEL-ASSOC", "`as:` must be a snake_case symbol or string"))?;
            if !is_sql_ident(&p) || RUST_KW.contains(&p.as_str()) {
                return Err(diag_loc(path, source, index, &n.location(), "E-MODEL-ASSOC", format!("invalid `as:` name `{p}`")));
            }
            Some(p)
        }
        None => None,
    };
    let dependent = match child.kw_get("dependent") {
        Some(n) => {
            let d = prism_util::as_symbol_or_string(n).ok_or_else(|| diag_loc(path, source, index, &n.location(), "E-MODEL-ASSOC", "`dependent:` must be a symbol"))?;
            let act = DependentAction::from_dsl(&d).ok_or_else(|| diag_loc(path, source, index, &n.location(), "E-MODEL-ASSOC", format!("unsupported `dependent: :{d}`")))?;
            Some(act)
        }
        None => None,
    };
    let target_model = match child.kw_get("model") {
        Some(n) => {
            let m = prism_util::as_symbol_or_string(n).ok_or_else(|| diag_loc(path, source, index, &n.location(), "E-MODEL-ASSOC", "`model:` must be a CamelCase symbol"))?;
            if !is_camel_ident(&m) || RUST_KW.contains(&m.as_str()) {
                return Err(diag_loc(path, source, index, &n.location(), "E-MODEL-ASSOC", format!("invalid target model `{m}`")));
            }
            m
        }
        None if table_override.is_some() => String::new(),
        None => {
            let base = if kind == AssocKind::HasMany { name.strip_suffix('s').unwrap_or(&name) } else { name.as_str() };
            to_pascal(base)
        }
    };
    let foreign_key = match child.kw_get("foreign_key") {
        Some(n) => {
            let fk = prism_util::as_symbol_or_string(n).ok_or_else(|| diag_loc(path, source, index, &n.location(), "E-MODEL-ASSOC", "`foreign_key:` must be a column symbol"))?;
            if !is_sql_ident(&fk) || RUST_KW.contains(&fk.as_str()) {
                return Err(diag_loc(path, source, index, &n.location(), "E-MODEL-ASSOC", format!("invalid foreign key column `{fk}`")));
            }
            fk
        }
        None => match polymorphic_as {
            Some(ref p) => format!("{p}_id"),
            None => match kind {
                AssocKind::BelongsTo => format!("{name}_id"),
                AssocKind::HasMany | AssocKind::HasOne => format!("{}_id", to_snake(owner_model)),
            },
        },
    };
    let line = prism_util::node_token_span(index, source, &child.loc).line;
    Ok(AssociationSpec { kind, name, target_model, foreign_key, table_override, polymorphic_as, dependent, line })
}

/// Parse a `model :Chirp, table: :chirps do ... end` declaration.
pub fn parse_model_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<ModelSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-MODEL-NAME", "`model` requires a CamelCase model name")
    })?;
    if !is_camel_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-NAME", format!("invalid model name `{name}`: expected CamelCase non-keyword identifier")));
    }
    for (k, kloc, _) in &call.kw {
        if k != "table" {
            return Err(diag_loc(path, source, index, kloc, "E-MODEL-DECL", format!("unknown keyword `{k}` on `model :{name}` (expected `table`)")));
        }
    }
    let table = match call.kw_get("table") {
        Some(n) => {
            let t = prism_util::as_symbol_or_string(n).ok_or_else(|| {
                diag_loc(path, source, index, &n.location(), "E-MODEL-TABLE", "`table:` must be a snake_case symbol or string")
            })?;
            if !is_sql_ident(&t) {
                return Err(diag_loc(path, source, index, &n.location(), "E-MODEL-TABLE", format!("invalid table name `{t}` on `model :{name}`")));
            }
            t
        }
        None => ModelSpec::infer_default_table(&name),
    };
    let mut associations = Vec::new();
    let mut validations = Vec::new();
    let mut attachments = Vec::new();
    let mut seen_attachments = BTreeSet::new();
    if let Some(ref blk) = call.block {
        let children = prism_util::block_children(blk, index, path, source)?;
        for child in &children {
            match child.name.as_str() {
                "belongs_to" => associations.push(parse_assoc_call(path, source, child, index, &name, AssocKind::BelongsTo)?),
                "has_many" => associations.push(parse_assoc_call(path, source, child, index, &name, AssocKind::HasMany)?),
                "has_one" => associations.push(parse_assoc_call(path, source, child, index, &name, AssocKind::HasOne)?),
                "validates" => validations.push(parse_validates_call(path, source, child, index)?),
                "has_one_attached" | "has_many_attached" => {
                    let kind = if child.name == "has_one_attached" {
                        AttachmentKind::HasOne
                    } else {
                        AttachmentKind::HasMany
                    };
                    let att = parse_attachment_call(path, source, child, index, kind)?;
                    if !seen_attachments.insert(att.name.clone()) {
                        return Err(diag_loc(
                            path,
                            source,
                            index,
                            &child.loc,
                            "E-MODEL-ATTACH",
                            format!("duplicate attachment `{}` on `model :{name}`", att.name),
                        ));
                    }
                    attachments.push(att);
                }
                other => {
                    return Err(diag_loc(path, source, index, &child.loc, "E-MODEL-DECL", format!("unexpected `{other}` inside `model :{name}` (expected `belongs_to`, `has_many`, `has_one`, `validates`, `has_one_attached`, or `has_many_attached`)")));
                }
            }
        }
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(ModelSpec { name, table, associations, validations, attachments, line })
}

fn parse_attachment_call(
    path: &str,
    source: &str,
    child: &DslCall<'_>,
    index: &LineIndex,
    kind: AttachmentKind,
) -> Result<AttachmentSpec, CompileError> {
    let name = child.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &child.loc, "E-MODEL-ATTACH", format!("`{}` requires an attachment name symbol", child.name))
    })?;
    if child.pos.len() > 1 {
        return Err(diag_loc(path, source, index, &child.loc, "E-MODEL-ATTACH", format!("`{}` accepts a single positional attachment name", child.name)));
    }
    if !is_snake_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(path, source, index, &child.loc, "E-MODEL-ATTACH", format!("invalid attachment name `{name}`: expected snake_case non-keyword identifier")));
    }
    for (k, kloc, _) in &child.kw {
        if !matches!(k.as_str(), "content_types" | "max_bytes") {
            return Err(diag_loc(path, source, index, kloc, "E-MODEL-ATTACH", format!("unknown keyword `{k}` on `{}` (expected `content_types` or `max_bytes`)", child.name)));
        }
    }
    let content_types = match child.kw_get("content_types") {
        None => Vec::new(),
        Some(node) => {
            let Some(arr) = node.as_array_node() else {
                return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-ATTACH", "`content_types:` must be an array of MIME type strings"));
            };
            let mut out = Vec::new();
            for elem in arr.elements().iter() {
                let item = prism_util::as_symbol_or_string(&elem).ok_or_else(|| {
                    diag_loc(path, source, index, &elem.location(), "E-MODEL-ATTACH", "`content_types:` elements must be static strings")
                })?;
                if item.trim().is_empty() {
                    return Err(diag_loc(path, source, index, &elem.location(), "E-MODEL-ATTACH", "`content_types:` elements must be non-empty strings"));
                }
                out.push(item);
            }
            if out.is_empty() {
                return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-ATTACH", "`content_types:` cannot be empty"));
            }
            out
        }
    };
    let max_bytes = match child.kw_get("max_bytes") {
        None => None,
        Some(node) => {
            let v = prism_util::as_i64(node).ok_or_else(|| {
                diag_loc(path, source, index, &node.location(), "E-MODEL-ATTACH", "`max_bytes:` must be a positive integer")
            })?;
            if v <= 0 {
                return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-ATTACH", "`max_bytes:` must be > 0"));
            }
            Some(v as usize)
        }
    };
    let line = prism_util::node_token_span(index, source, &child.loc).line;
    Ok(AttachmentSpec { kind, name, content_types, max_bytes, line })
}

/// Parse a `serializer :ChirpSerializer, model: :Chirp do ... end` declaration.
pub fn parse_serializer_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<SerializerSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SERIALIZER-NAME", "`serializer` requires a CamelCase serializer name")
    })?;
    if !is_camel_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SERIALIZER-NAME", format!("invalid serializer name `{name}`: expected CamelCase non-keyword identifier")));
    }
    for (k, kloc, _) in &call.kw {
        if k != "model" {
            return Err(diag_loc(path, source, index, kloc, "E-SERIALIZER-DECL", format!("unknown keyword `{k}` on `serializer :{name}` (expected `model`)")));
        }
    }
    let model = call.kw_get("model").and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SERIALIZER-MODEL", format!("`serializer :{name}` requires `model: :ModelName`"))
    })?;
    if !is_camel_ident(&model) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SERIALIZER-MODEL", format!("invalid target model `{model}` on `serializer :{name}`")));
    }
    let Some(ref blk) = call.block else {
        return Err(diag_loc(path, source, index, &call.loc, "E-SYNTAX", format!("`serializer :{name}` requires a `do ... end` block")));
    };
    let children = prism_util::block_children(blk, index, path, source)?;
    let mut attributes = Vec::new();
    let mut seen_attrs = BTreeSet::new();
    let mut associations = Vec::new();
    let mut seen_assocs = BTreeSet::new();
    for child in &children {
        match child.name.as_str() {
            "attributes" => {
                if child.pos.is_empty() {
                    return Err(diag_loc(path, source, index, &child.loc, "E-SERIALIZER-ATTR", "`attributes` requires at least one column symbol"));
                }
                for node in &child.pos {
                    let attr = prism_util::as_symbol_or_string(node).ok_or_else(|| {
                        diag_loc(path, source, index, &node.location(), "E-SERIALIZER-ATTR", "`attributes` entries must be symbols or strings")
                    })?;
                    if !is_sql_ident(&attr) {
                        return Err(diag_loc(path, source, index, &node.location(), "E-SERIALIZER-ATTR", format!("invalid attribute `{attr}` in `serializer :{name}`")));
                    }
                    if !seen_attrs.insert(attr.clone()) {
                        return Err(diag_loc(path, source, index, &node.location(), "E-SERIALIZER-ATTR", format!("duplicate attribute `{attr}` in `serializer :{name}`")));
                    }
                    attributes.push(attr);
                }
            }
            "belongs_to" | "has_many" | "has_one" => {
                let kind = match child.name.as_str() {
                    "belongs_to" => AssocKind::BelongsTo,
                    "has_many" => AssocKind::HasMany,
                    _ => AssocKind::HasOne,
                };
                let assoc_name = child.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
                    diag_loc(path, source, index, &child.loc, "E-SERIALIZER-ASSOC", format!("`{}` requires an association name", child.name))
                })?;
                if !is_snake_ident(&assoc_name) {
                    return Err(diag_loc(path, source, index, &child.loc, "E-SERIALIZER-ASSOC", format!("invalid association name `{assoc_name}`")));
                }
                if !seen_assocs.insert(assoc_name.clone()) {
                    return Err(diag_loc(path, source, index, &child.loc, "E-SERIALIZER-ASSOC", format!("duplicate association `{assoc_name}` in `serializer :{name}`")));
                }
                let target_ser = child.kw_get("serializer").and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
                    diag_loc(path, source, index, &child.loc, "E-SERIALIZER-ASSOC", format!("`{} :{assoc_name}` requires `serializer: :TargetSerializer`", child.name))
                })?;
                if !is_camel_ident(&target_ser) {
                    return Err(diag_loc(path, source, index, &child.loc, "E-SERIALIZER-ASSOC", format!("invalid target serializer `{target_ser}`")));
                }
                let aline = prism_util::node_token_span(index, source, &child.loc).line;
                associations.push(SerializerAssocSpec { kind, name: assoc_name, serializer: target_ser, line: aline });
            }
            other => {
                return Err(diag_loc(path, source, index, &child.loc, "E-SERIALIZER-DECL", format!("unexpected `{other}` inside `serializer :{name}` (expected `attributes`, `belongs_to`, or `has_many`)")));
            }
        }
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(SerializerSpec { name, model, attributes, associations, line })
}

