use crate::ir::{FieldConstraints, FieldSpec, ParamsSpec};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex};
use r2r_core::effects::normalize_effects;
use r2r_core::prism_util::{self, DslCall};
use r2r_core::reflect::{Effect, ResourceBudget};
use r2r_core::type_def_reader;
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};

/// Context of already-known named types used when resolving field and function signatures.
pub struct TypeLookup<'a> {
    pub params: &'a BTreeSet<String>,
    pub structs: &'a BTreeSet<String>,
    pub tagged_enums: &'a BTreeSet<String>,
    pub newtypes: &'a BTreeMap<String, ScalarType>,
}

pub fn bad_loc(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    let (s, e) = prism_util::loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, None, std::iter::empty::<&str>())
}

pub fn bad_suggest<'a, I>(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
    word: &str,
    candidates: I,
) -> CompileError
where
    I: IntoIterator<Item = &'a str>,
{
    let (s, e) = prism_util::loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, Some(word), candidates)
}

pub fn line_of(index: &LineIndex, source: &str, loc: &ruby_prism::Location<'_>) -> usize {
    let (s, _) = prism_util::loc_byte_range(source, loc);
    index.line_col(source, s).0
}

pub fn parse_type_node(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    lookup: &TypeLookup<'_>,
) -> Result<(String, Type), CompileError> {
    if let Some(raw) = prism_util::as_symbol_or_string(node) {
        if let Some(ty) = resolve_type_name(&raw, lookup) {
            return Ok((raw, ty));
        }
        return Err(bad_loc(
            path,
            source,
            &node.location(),
            "E-TYPE",
            format!("unknown DSL type `{raw}`"),
        ));
    }
    if let Some(cp) = node.as_constant_path_node() {
        let raw = String::from_utf8_lossy(cp.location().as_slice()).into_owned();
        return Ok((raw.clone(), Type::Opaque(raw)));
    }
    if let Some(cr) = node.as_constant_read_node() {
        let raw = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
        let ty = resolve_type_name(&raw, lookup).unwrap_or_else(|| Type::Opaque(raw.clone()));
        return Ok((raw, ty));
    }
    Err(bad_loc(
        path,
        source,
        &node.location(),
        "E-TYPE",
        "expected a type symbol, string, or constant path",
    ))
}

pub fn resolve_type_name(raw: &str, lookup: &TypeLookup<'_>) -> Option<Type> {
    if let Some(base) = raw.strip_suffix('?') {
        let inner = resolve_type_name(base, lookup)?;
        if inner.is_opt() {
            return None;
        }
        return Some(Type::opt(inner));
    }
    match raw {
        "string_list" => return Some(Type::list(Type::string())),
        "i64_list" => return Some(Type::list(Type::i64())),
        "i32_list" => return Some(Type::list(Type::i32())),
        "f64_list" => return Some(Type::list(Type::f64())),
        "bool_list" => return Some(Type::list(Type::bool())),
        _ => {}
    }
    if let Some(ty) = Type::from_dsl(raw) {
        return Some(ty);
    }
    if lookup.tagged_enums.contains(raw) {
        return Some(Type::tagged_enum(raw));
    }
    if let Some(&inner) = lookup.newtypes.get(raw) {
        return Some(Type::newtype(raw, inner));
    }
    if lookup.params.contains(raw) {
        return Some(Type::Struct(raw.to_string()));
    }
    if lookup.structs.contains(raw) {
        return Some(Type::Struct(raw.to_string()));
    }
    None
}

pub fn parse_type_list_node(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    lookup: &TypeLookup<'_>,
) -> Result<Vec<Type>, CompileError> {
    let Some(arr) = node.as_array_node() else {
        return Err(bad_loc(
            path,
            source,
            &node.location(),
            "E-SYNTAX",
            "expected an array of types (e.g. `%i[string i64]` or `[:string]`)",
        ));
    };
    let mut out = Vec::new();
    for elem in arr.elements().iter() {
        let (_, ty) = parse_type_node(path, source, &elem, lookup)?;
        out.push(ty);
    }
    Ok(out)
}

pub fn parse_string_array(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
) -> Result<Vec<String>, CompileError> {
    let Some(arr) = node.as_array_node() else {
        return Err(bad_loc(
            path,
            source,
            &node.location(),
            "E-SYNTAX",
            "expected an array of strings or symbols",
        ));
    };
    let mut out = Vec::new();
    for elem in arr.elements().iter() {
        if let Some(s) = prism_util::as_symbol_or_string(&elem) {
            out.push(s);
        } else if let Some(i) = prism_util::as_i64(&elem) {
            out.push(i.to_string());
        } else {
            return Err(bad_loc(
                path,
                source,
                &elem.location(),
                "E-SYNTAX",
                "expected string, symbol, or integer array element",
            ));
        }
    }
    Ok(out)
}

pub fn node_literal_to_string(node: &ruby_prism::Node<'_>) -> String {
    if let Some(s) = prism_util::as_symbol_or_string(node) {
        return s;
    }
    if let Some(i) = prism_util::as_i64(node) {
        return i.to_string();
    }
    if let Some(f) = prism_util::as_f64(node) {
        return f.to_string();
    }
    if let Some(b) = prism_util::as_bool(node) {
        return b.to_string();
    }
    if let Some(arr) = node.as_array_node() {
        let items: Vec<String> = arr
            .elements()
            .iter()
            .map(|e| {
                if let Some(s) = prism_util::as_string(&e) {
                    serde_json::to_string(&s).unwrap_or_else(|_| "\"\"".to_string())
                } else {
                    node_literal_to_string(&e)
                }
            })
            .collect();
        return format!("[{}]", items.join(","));
    }
    String::from_utf8_lossy(node.location().as_slice()).into_owned()
}

pub fn parse_params_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    lookup: &TypeLookup<'_>,
) -> Result<ParamsSpec, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-SYNTAX",
                format!("`{}` requires a name symbol or string", call.name),
            )
        })?;
    let Some(ref block) = call.block else {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-SYNTAX",
            format!("`{} :{name}` requires a `do ... end` block", call.name),
        ));
    };
    let children = prism_util::block_children(block, index, path, source)?;
    let mut fields = Vec::new();
    let mut seen = BTreeSet::new();
    for child in &children {
        if child.name != "field" {
            return Err(bad_loc(
                path,
                source,
                &child.loc,
                "E-SYNTAX",
                format!(
                    "unexpected `{}` inside `{} :{name}`; expected `field`",
                    child.name, call.name
                ),
            ));
        }
        let field = parse_field_call(path, source, index, child, lookup)?;
        if !seen.insert(field.name.clone()) {
            return Err(bad_loc(
                path,
                source,
                &child.loc,
                "E-DUP-FIELD",
                format!("duplicate field `{}` in `{name}`", field.name),
            ));
        }
        fields.push(field);
    }
    Ok(ParamsSpec {
        name,
        kind: call.name.clone(),
        fields,
        line: line_of(index, source, &call.loc),
    })
}

fn parse_field_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    lookup: &TypeLookup<'_>,
) -> Result<FieldSpec, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| bad_loc(path, source, &call.loc, "E-SYNTAX", "`field` requires a name"))?;
    let ty_node = call.pos.get(1).ok_or_else(|| {
        bad_loc(
            path,
            source,
            &call.loc,
            "E-SYNTAX",
            format!("`field :{name}` requires a type argument"),
        )
    })?;
    let (dsl_type, ty) = parse_type_node(path, source, ty_node, lookup)?;
    let description = call.kw_get("description").and_then(prism_util::as_string);
    let optional = call
        .kw_get("optional")
        .and_then(prism_util::as_bool)
        .unwrap_or(false)
        || ty.is_opt();
    let default = call.kw_get("default").map(node_literal_to_string);

    let mut constraints = FieldConstraints::default();
    if let Some(n) = call.kw_get("min") {
        constraints.min = Some(node_literal_to_string(n));
    }
    if let Some(n) = call.kw_get("max") {
        constraints.max = Some(node_literal_to_string(n));
    }
    if let Some(n) = call.kw_get("min_length") {
        constraints.min_length = prism_util::as_i64(n).and_then(|v| usize::try_from(v).ok());
    }
    if let Some(n) = call.kw_get("max_length") {
        constraints.max_length = prism_util::as_i64(n).and_then(|v| usize::try_from(v).ok());
    }
    if let Some(n) = call.kw_get("pattern") {
        constraints.pattern = prism_util::as_string(n);
    }
    if let Some(n) = call.kw_get("enum") {
        constraints.enum_values = Some(parse_string_array(path, source, n)?);
    }
    if let Some(n) = call.kw_get("min_items") {
        constraints.min_items = prism_util::as_i64(n).and_then(|v| usize::try_from(v).ok());
    }
    if let Some(n) = call.kw_get("max_items") {
        constraints.max_items = prism_util::as_i64(n).and_then(|v| usize::try_from(v).ok());
    }

    Ok(FieldSpec {
        name,
        dsl_type,
        ty,
        description,
        optional,
        default,
        constraints,
        line: line_of(index, source, &call.loc),
    })
}

pub fn parse_enum_call(
    path: &str,
    source: &str,
    call: &ruby_prism::CallNode<'_>,
) -> Result<TaggedEnumSpec, CompileError> {
    type_def_reader::parse_tagged_enum_call(path, source, call)
}

pub fn parse_newtype_call(
    path: &str,
    source: &str,
    call: &ruby_prism::CallNode<'_>,
) -> Result<NewtypeSpec, CompileError> {
    type_def_reader::parse_newtype_call(path, source, call)
}

pub fn parse_budget_call(
    path: &str,
    source: &str,
    call: &ruby_prism::CallNode<'_>,
) -> Result<ResourceBudget, CompileError> {
    type_def_reader::parse_resource_budget_call(path, source, call)
}

pub fn parse_effects_kw(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
) -> Result<Option<Vec<Effect>>, CompileError> {
    let Some(node) = call.kw_get("effects") else {
        return Ok(None);
    };
    let effs = type_def_reader::parse_effects_value(path, source, node)?;
    Ok(Some(normalize_effects(effs)))
}

fn is_rust_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Validate `rust_fn`'s `from:` keyword argument: either a single Rust module identifier symbol
/// (e.g. `:midi_io`) or a `::`-separated Rust module path string rooted at `crate::` or `super::`.
pub fn parse_rust_fn_from(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
) -> Result<String, CompileError> {
    if let Some(sym) = prism_util::as_symbol(node) {
        if is_rust_ident(&sym) {
            return Ok(sym);
        }
        return Err(bad_loc(
            path,
            source,
            &node.location(),
            "E-EXTERN",
            format!("invalid `rust_fn` `from:` module symbol `{sym}`"),
        ));
    }
    if let Some(s) = prism_util::as_string(node) {
        let rest = s.strip_prefix("crate::").or_else(|| s.strip_prefix("super::"));
        if let Some(tail) = rest {
            if !tail.is_empty() && tail.split("::").all(is_rust_ident) {
                return Ok(s);
            }
        }
        return Err(bad_loc(
            path,
            source,
            &node.location(),
            "E-EXTERN",
            format!(
                "invalid `rust_fn` `from:` module path `{s}` (must be a symbol or a `crate::...` / `super::...` Rust module path)"
            ),
        ));
    }
    Err(bad_loc(
        path,
        source,
        &node.location(),
        "E-EXTERN",
        "`rust_fn` `from:` must be a module symbol or a `crate::...` / `super::...` string path",
    ))
}
