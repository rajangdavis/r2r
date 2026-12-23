use crate::util::{to_pascal, to_snake};
use crate::model::{
    AssocKind, AssociationSpec, AttachmentKind, AttachmentSpec, DependentAction, ModelSpec,
    SerializerAssocSpec, SerializerSpec,
};
use crate::model_reader_behavior::parse_model_body;
pub use crate::model_reader_ext::{parse_concern_call, parse_expr_call};
pub use crate::model_validate::validate_models_and_serializers;
use crate::schema::is_sql_ident;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::RUST_KW;
use std::collections::BTreeSet;

pub(crate) fn diag_loc(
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

pub(crate) fn is_snake_ident(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_lowercase())
        && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

pub(crate) fn parse_assoc_call(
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
        if !matches!(k.as_str(), "model" | "foreign_key" | "table" | "as" | "dependent" | "through" | "counter_cache") {
            return Err(diag_loc(path, source, index, kloc, "E-MODEL-ASSOC", format!("unknown keyword `{k}` on `{}` (expected `model`, `foreign_key`, `table`, `as`, `dependent`, `through`, or `counter_cache`)", child.name)));
        }
    }
    let through = match child.kw_get("through") {
        Some(n) => {
            if kind == AssocKind::BelongsTo {
                return Err(diag_loc(path, source, index, &n.location(), "E-SQL-THROUGH", format!("belongs_to `{name}` does not support `through:`")));
            }
            let mid = prism_util::as_symbol_or_string(n).ok_or_else(|| {
                diag_loc(path, source, index, &n.location(), "E-SQL-THROUGH", "`through:` must be a snake_case association name")
            })?;
            if !is_snake_ident(&mid) || RUST_KW.contains(&mid.as_str()) {
                return Err(diag_loc(path, source, index, &n.location(), "E-SQL-THROUGH", format!("invalid `through:` association `{mid}`")));
            }
            Some(mid)
        }
        None => None,
    };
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
            if !crate::model_ext::is_model_name(&m) || RUST_KW.contains(&m.as_str()) {
                return Err(diag_loc(path, source, index, &n.location(), "E-MODEL-ASSOC", format!("invalid target model `{m}`")));
            }
            crate::model_ext::model_rust_ident(&m)
        }
        None if table_override.is_some() => String::new(),
        None => {
            let sing = if kind == AssocKind::HasMany {
                if let Some(stem) = name.strip_suffix("ies") {
                    if !stem.is_empty() { format!("{stem}y") } else { name.clone() }
                } else if ["ches", "shes", "ses", "xes", "zes"].iter().any(|s| name.ends_with(s)) && name.len() > 3 {
                    name[..name.len() - 2].to_string()
                } else {
                    name.strip_suffix('s').unwrap_or(&name).to_string()
                }
            } else {
                name.clone()
            };
            to_pascal(&sing)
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
    let counter_cache = match child.kw_get("counter_cache") {
        None => None,
        Some(n) => {
            if let Some(b) = prism_util::as_bool(n) {
                if b { Some("true".to_string()) } else { None }
            } else if let Some(col) = prism_util::as_symbol_or_string(n) {
                if !is_sql_ident(&col) || RUST_KW.contains(&col.as_str()) {
                    return Err(diag_loc(path, source, index, &n.location(), "E-MODEL-COUNTER-CACHE", format!("invalid `counter_cache:` column `{col}`")));
                }
                Some(col)
            } else {
                return Err(diag_loc(path, source, index, &n.location(), "E-MODEL-COUNTER-CACHE", "`counter_cache:` must be true, false, or a column symbol"));
            }
        }
    };
    let line = prism_util::node_token_span(index, source, &child.loc).line;
    Ok(AssociationSpec { kind, name, target_model, foreign_key, table_override, polymorphic_as, dependent, through, counter_cache, line })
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
    if !crate::model_ext::is_model_name(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-NAME", format!("invalid model name `{name}`: expected CamelCase non-keyword identifier")));
    }
    for (k, kloc, _) in &call.kw {
        if !matches!(k.as_str(), "table" | "inherits_from") {
            return Err(diag_loc(path, source, index, kloc, "E-MODEL-DECL", format!("unknown keyword `{k}` on `model :{name}` (expected `table` or `inherits_from`)")));
        }
    }
    if call.kw_get("table").is_some() && call.kw_get("inherits_from").is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-STI", format!("`model :{name}` cannot declare both `table:` and `inherits_from:`")));
    }
    let class_name = name.contains("::").then(|| name.clone());
    let name = crate::model_ext::model_rust_ident(&name);
    let inherits_from = match call.kw_get("inherits_from") {
        Some(n) => {
            let parent = prism_util::as_symbol_or_string(n).ok_or_else(|| {
                diag_loc(path, source, index, &n.location(), "E-SQL-STI", "`inherits_from:` must be a CamelCase model name")
            })?;
            if !crate::model_ext::is_model_name(&parent) {
                return Err(diag_loc(path, source, index, &n.location(), "E-SQL-STI", format!("invalid `inherits_from:` model `{parent}`")));
            }
            Some(crate::model_ext::model_rust_ident(&parent))
        }
        None => None,
    };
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
    let body = parse_model_body(path, source, call, index, &name)?;
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(ModelSpec {
        name,
        table,
        associations: body.associations,
        validations: body.validations,
        custom_validations: body.custom_validations,
        attachments: body.attachments,
        inherits_from,
        class_name,
        includes: body.includes,
        exprs: body.exprs,
        enums: body.enums,
        scopes: body.scopes,
        normalizes: body.normalizes,
        nested_attributes: body.nested_attributes,
        locking_column: body.locking_column,
        locking_enabled: body.locking_enabled,
        strict_loading: body.strict_loading,
        encrypts: body.encrypts,
        digests: body.digests,
        token_generators: body.token_generators,
        connects_to: body.connects_to,
        password: body.password,
        methods: body.methods,
        callbacks: body.callbacks,
        queries: body.queries,
        executes: body.executes,
        records: body.records,
        line,
    })
}

pub(crate) fn parse_attachment_call(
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