use crate::diagnostic::{CompileError, Diagnostic, LineIndex};
use crate::prism_util::{
    as_bool, as_f64, as_i64, as_string, as_symbol_or_string, block_children, loc_byte_range,
    DslCall,
};
use crate::reflect::{Effect, ResourceBudget};
use crate::type_defs::{EnumVariantSpec, NewtypeSpec, StructSpec, TaggedEnumSpec};
use crate::types::{is_camel, is_rust_kw, is_snake, ScalarType, Type};
use std::collections::HashSet;

pub mod module_def;
pub use module_def::{
    extract_leading_doc_and_rbs, parse_module_node, parse_rbs_inline_sig, parse_sorbet_sig_call,
    parse_sorbet_type, parse_struct_call_with_methods,
};

const VALID_EFFECTS: &[&str] = &[
    "pure", "fallible", "async", "extern", "io", "db_read", "db_write", "net", "clock", "elicit",
    "crypto",
    "proc",
];
const VALID_SCALARS: &[&str] = &["i32", "i64", "f64", "bool", "string"];
const NEWTYPE_KW_OPTS: &[&str] = &[
    "min", "max", "min_length", "max_length", "pattern", "non_empty", "non_zero",
];
const BUDGET_KW_OPTS: &[&str] = &["max_binary_kb", "max_rss_mb", "max_p99_ms"];

pub(crate) fn err_loc(path: &str, source: &str, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    let (s, e) = loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, None, std::iter::empty::<&str>())
}

fn err_suggest(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
    word: &str,
    candidates: &[&str],
) -> CompileError {
    let (s, e) = loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, Some(word), candidates.iter().copied())
}

pub(crate) fn split_top_comma(s: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b'<' | b'(' => depth += 1,
            b'>' | b')' => depth = depth.checked_sub(1)?,
            b',' if depth == 0 => return Some((s[..idx].trim(), s[idx + 1..].trim())),
            _ => {}
        }
    }
    None
}

fn parse_type_str(raw: &str) -> Option<Type> {
    let s = raw.trim();
    if let Some(ty) = Type::from_dsl(s) { return Some(ty); }
    if s == "String" { return Some(Type::string()); }
    if s == "()" { return Some(Type::Unit); }
    if let Some(inner) = s.strip_suffix('?') {
        let parsed = parse_type_str(inner)?;
        return (!matches!(parsed, Type::Opt(_))).then(|| Type::opt(parsed));
    }
    if let Some(inner) = s.strip_prefix("Option<").or_else(|| s.strip_prefix("opt<")).and_then(|r| r.strip_suffix('>')) {
        let parsed = parse_type_str(inner)?;
        return (!matches!(parsed, Type::Opt(_))).then(|| Type::opt(parsed));
    }
    if let Some(inner) = s.strip_prefix("Vec<").or_else(|| s.strip_prefix("list<")).and_then(|r| r.strip_suffix('>')) {
        return Some(Type::list(parse_type_str(inner)?));
    }
    if let Some(inner) = s.strip_prefix("map<").and_then(|r| r.strip_suffix('>')) {
        return Some(Type::map(parse_type_str(inner)?));
    }
    if let Some(inner) = s.strip_prefix("Result<").or_else(|| s.strip_prefix("result<")).and_then(|r| r.strip_suffix('>')) {
        let (ok_s, err_s) = split_top_comma(inner)?;
        return Some(Type::result(parse_type_str(ok_s)?, parse_type_str(err_s)?));
    }
    if let Some(inner) = s.strip_prefix("BTreeMap<").or_else(|| s.strip_prefix("HashMap<")).and_then(|r| r.strip_suffix('>')) {
        let (k_s, v_s) = split_top_comma(inner)?;
        return (k_s == "String" || k_s == "string").then(|| parse_type_str(v_s).map(Type::map)).flatten();
    }
    (is_camel(s) && !is_rust_kw(s)).then(|| Type::Struct(s.to_string()))
}

fn parse_type_node(path: &str, source: &str, node: &ruby_prism::Node<'_>) -> Result<Type, CompileError> {
    if let Some(arr) = node.as_array_node() {
        let elems: Vec<ruby_prism::Node<'_>> = arr.elements().iter().collect();
        if elems.len() != 1 {
            return Err(err_loc(path, source, &node.location(), "E-TYPEDEF", "array type shorthand must have exactly one element type, e.g. `[:string]`"));
        }
        return Ok(Type::list(parse_type_node(path, source, &elems[0])?));
    }
    let Some(raw) = as_symbol_or_string(node) else {
        return Err(err_loc(path, source, &node.location(), "E-TYPEDEF", "expected a type symbol, string, or single-element array such as `:i64` or `[:string]`"));
    };
    parse_type_str(&raw).ok_or_else(|| {
        err_suggest(path, source, &node.location(), "E-TYPEDEF", format!("unknown or unsupported type `{raw}`"), &raw, VALID_SCALARS)
    })
}

fn parse_fields_hash(path: &str, source: &str, hash: &ruby_prism::HashNode<'_>, vname: &str) -> Result<Vec<(String, Type)>, CompileError> {
    let mut fields = Vec::new();
    let mut seen = HashSet::new();
    for elem in hash.elements().iter() {
        let Some(assoc) = elem.as_assoc_node() else {
            return Err(err_loc(path, source, &elem.location(), "E-TYPEDEF", format!("variant `{vname}` fields hash cannot contain splats")));
        };
        let key_node = assoc.key();
        let Some(fname) = as_symbol_or_string(&key_node) else {
            return Err(err_loc(path, source, &key_node.location(), "E-TYPEDEF", format!("variant `{vname}` field name must be a symbol or string")));
        };
        if !is_snake(&fname) || is_rust_kw(&fname) {
            return Err(err_loc(path, source, &key_node.location(), "E-TYPEDEF", format!("variant `{vname}` field `{fname}` must be a valid snake_case identifier")));
        }
        if !seen.insert(fname.clone()) {
            return Err(err_loc(path, source, &key_node.location(), "E-TYPEDEF", format!("duplicate field `{fname}` in variant `{vname}`")));
        }
        fields.push((fname, parse_type_node(path, source, &assoc.value())?));
    }
    Ok(fields)
}


fn resolve_field_type_str<F: Fn(&str) -> Option<Type>>(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    raw: &str,
    resolve: &F,
    sname: &str,
) -> Result<Type, CompileError> {
    if let Some(ty) = Type::from_dsl(raw).or_else(|| resolve(raw)) {
        return Ok(ty);
    }
    if let Some(inner) = raw.strip_suffix('?').or_else(|| raw.strip_prefix("opt<").and_then(|r| r.strip_suffix('>'))) {
        let ity = resolve_field_type_str(path, source, loc, inner, resolve, sname)?;
        if matches!(ity, Type::Opt(_)) {
            return Err(err_loc(path, source, loc, "E-TYPEDEF", format!("nested optional type `{raw}` is not supported in struct `{sname}`")));
        }
        return Ok(Type::opt(ity));
    }
    if let Some(inner) = raw.strip_prefix("list<").and_then(|r| r.strip_suffix('>')).or_else(|| raw.strip_prefix("list(").and_then(|r| r.strip_suffix(')'))) {
        let ity = if let Some(ty) = Type::from_dsl(inner).or_else(|| resolve(inner)) {
            ty
        } else if is_camel(inner) && !is_rust_kw(inner) {
            Type::Struct(inner.to_string())
        } else {
            return Err(err_suggest(path, source, loc, "E-TYPEDEF", format!("unknown list element type `{inner}`"), inner, VALID_SCALARS));
        };
        return Ok(Type::list(ity));
    }
    if let Some(inner) = raw.strip_prefix("set<").and_then(|r| r.strip_suffix('>')).or_else(|| raw.strip_prefix("set(").and_then(|r| r.strip_suffix(')'))) {
        let ity = if let Some(ty) = Type::from_dsl(inner).or_else(|| resolve(inner)) { ty } else if is_camel(inner) && !is_rust_kw(inner) { Type::Struct(inner.to_string()) } else {
            return Err(err_suggest(path, source, loc, "E-TYPEDEF", format!("unknown set element type `{inner}`"), inner, VALID_SCALARS));
        };
        return Ok(Type::set(ity));
    }
    if is_camel(raw) && !is_rust_kw(raw) {
        return Ok(Type::Struct(raw.to_string()));
    }
    Err(err_suggest(path, source, loc, "E-TYPEDEF", format!("unknown or unsupported type `{raw}`"), raw, VALID_SCALARS))
}

pub(crate) fn resolve_field_type<F>(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    resolve: &F,
    sname: &str,
) -> Result<Type, CompileError>
where
    F: Fn(&str) -> Option<Type>,
{
    if let Some(arr) = node.as_array_node() {
        let elems: Vec<ruby_prism::Node<'_>> = arr.elements().iter().collect();
        if elems.len() != 1 {
            return Err(err_loc(path, source, &node.location(), "E-TYPEDEF", "array type shorthand must have exactly one element type, e.g. `[:string]`"));
        }
        return Ok(Type::list(resolve_field_type(path, source, &elems[0], resolve, sname)?));
    }
    let Some(raw) = as_symbol_or_string(node) else {
        return Err(err_loc(path, source, &node.location(), "E-TYPEDEF", format!("struct `{sname}` field type must be a symbol or string such as `:string`")));
    };
    resolve_field_type_str(path, source, &node.location(), &raw, resolve, sname)
}

/// Recursively resolves `Type::Struct(name)` nodes across composite types using `resolve`.
pub fn normalize_type_with<F: Fn(&str) -> Option<Type>>(ty: Type, resolve: &F) -> Type {
    match ty {
        Type::Struct(ref n) => resolve(n).unwrap_or(ty),
        Type::List(i) => Type::list(normalize_type_with(*i, resolve)),
        Type::Opt(i) => Type::opt(normalize_type_with(*i, resolve)),
        Type::Map(i) => Type::map(normalize_type_with(*i, resolve)),
        Type::Set(i) => Type::set(normalize_type_with(*i, resolve)),
        Type::Result(o, e) => Type::result(normalize_type_with(*o, resolve), normalize_type_with(*e, resolve)),
        other => other,
    }
}

/// Normalizes all payload field types of a [`TaggedEnumSpec`] using `resolve`.
pub fn normalize_tagged_enum_spec<F: Fn(&str) -> Option<Type>>(spec: &mut TaggedEnumSpec, resolve: &F) {
    for variant in &mut spec.variants {
        match &mut variant.payload {
            crate::type_defs::EnumPayload::Unit => {}
            crate::type_defs::EnumPayload::Tuple(fields) => {
                for ty in fields.iter_mut() {
                    let prev = std::mem::replace(ty, Type::Unit);
                    *ty = normalize_type_with(prev, resolve);
                }
            }
            crate::type_defs::EnumPayload::Struct(fields) => {
                for (_, ty) in fields.iter_mut() {
                    let prev = std::mem::replace(ty, Type::Unit);
                    *ty = normalize_type_with(prev, resolve);
                }
            }
        }
    }
}

/// Parses `struct :Name do field :name, :type ... end` into a [`StructSpec`].
pub fn parse_struct_call<F>(
    path: &str,
    source: &str,
    call: &ruby_prism::CallNode<'_>,
    resolve: F,
) -> Result<StructSpec, CompileError>
where
    F: Fn(&str) -> Option<Type>,
{
    let (spec, _methods) = parse_struct_call_with_methods(path, source, 0, call, resolve)?;
    Ok(spec)
}

/// Parses `enum :Msg do variant :Quit; variant :Tick, :i64; variant :Resize, w: :i64, h: :i64; end`.
pub fn parse_tagged_enum_call(path: &str, source: &str, call: &ruby_prism::CallNode<'_>) -> Result<TaggedEnumSpec, CompileError> {
    let index = LineIndex::new(source);
    let dsl = DslCall::from_call(call, &index, path, source)?;
    if dsl.name != "enum" || dsl.pos.len() != 1 || !dsl.kw.is_empty() {
        return Err(err_loc(path, source, &dsl.loc, "E-TYPEDEF", "`enum` expects one PascalCase name and a `do ... end` block of `variant` calls"));
    }
    let Some(enum_name) = as_symbol_or_string(&dsl.pos[0]) else {
        return Err(err_loc(path, source, &dsl.pos[0].location(), "E-TYPEDEF", "enum name must be a symbol or string"));
    };
    if !is_camel(&enum_name) || is_rust_kw(&enum_name) {
        return Err(err_loc(path, source, &dsl.pos[0].location(), "E-TYPEDEF", format!("enum name `{enum_name}` must be PascalCase and not a Rust keyword")));
    }
    let Some(block) = dsl.block.as_ref() else {
        return Err(err_loc(path, source, &dsl.loc, "E-TYPEDEF", format!("enum `{enum_name}` requires a `do ... end` block with at least one `variant`")));
    };
    let children = block_children(block, &index, path, source)?;
    if children.is_empty() {
        return Err(err_loc(path, source, &dsl.loc, "E-TYPEDEF", format!("enum `{enum_name}` must declare at least one `variant`")));
    }
    let mut variants = Vec::with_capacity(children.len());
    let mut seen = HashSet::new();
    for child in children {
        if child.name != "variant" || child.block.is_some() || child.pos.is_empty() {
            return Err(err_loc(path, source, &child.loc, "E-TYPEDEF", format!("expected `variant :Name, ...` inside enum `{enum_name}`")));
        }
        let Some(vname) = as_symbol_or_string(&child.pos[0]) else {
            return Err(err_loc(path, source, &child.pos[0].location(), "E-TYPEDEF", "variant name must be a symbol or string"));
        };
        if !is_camel(&vname) || is_rust_kw(&vname) {
            return Err(err_loc(path, source, &child.pos[0].location(), "E-TYPEDEF", format!("variant name `{vname}` in enum `{enum_name}` must be PascalCase")));
        }
        if !seen.insert(vname.clone()) {
            return Err(err_loc(path, source, &child.pos[0].location(), "E-TYPEDEF", format!("duplicate variant `{vname}` in enum `{enum_name}`")));
        }
        let has_tuple = child.pos.len() > 1;
        let has_kw = !child.kw.is_empty();
        if has_tuple && has_kw {
            return Err(err_loc(path, source, &child.loc, "E-TYPEDEF", format!("variant `{vname}` cannot mix positional tuple types and named struct fields")));
        }
        let spec = if has_tuple {
            let mut tys = Vec::with_capacity(child.pos.len() - 1);
            for arg in &child.pos[1..] { tys.push(parse_type_node(path, source, arg)?); }
            EnumVariantSpec::tuple(vname, tys)
        } else if has_kw {
            if child.kw.len() == 1 && child.kw[0].0 == "fields" {
                if let Some(hash) = child.kw[0].2.as_hash_node() {
                    EnumVariantSpec::struct_variant(vname.clone(), parse_fields_hash(path, source, &hash, &vname)?)
                } else {
                    EnumVariantSpec::struct_variant(vname, vec![("fields".to_string(), parse_type_node(path, source, &child.kw[0].2)?)])
                }
            } else {
                let mut fields = Vec::with_capacity(child.kw.len());
                for (fname, floc, fval) in &child.kw {
                    if fname == "fields" && fval.as_hash_node().is_some() {
                        return Err(err_loc(path, source, floc, "E-TYPEDEF", format!("variant `{vname}` cannot mix `fields: {{...}}` with inline fields")));
                    }
                    if !is_snake(fname) || is_rust_kw(fname) {
                        return Err(err_loc(path, source, floc, "E-TYPEDEF", format!("variant `{vname}` field `{fname}` must be a valid snake_case identifier")));
                    }
                    fields.push((fname.clone(), parse_type_node(path, source, fval)?));
                }
                EnumVariantSpec::struct_variant(vname, fields)
            }
        } else {
            EnumVariantSpec::unit(vname)
        };
        variants.push(spec);
    }
    Ok(TaggedEnumSpec::new(enum_name, variants))
}

/// Parses `newtype :Port, :i64, min: 1, max: 65535` into a [`NewtypeSpec`].
pub fn parse_newtype_call(path: &str, source: &str, call: &ruby_prism::CallNode<'_>) -> Result<NewtypeSpec, CompileError> {
    let index = LineIndex::new(source);
    let dsl = DslCall::from_call(call, &index, path, source)?;
    if dsl.name != "newtype" || dsl.block.is_some() || dsl.pos.len() != 2 {
        return Err(err_loc(path, source, &dsl.loc, "E-TYPEDEF", "`newtype` expects `newtype :Name, :scalar, ...options` without a block"));
    }
    let Some(name) = as_symbol_or_string(&dsl.pos[0]) else {
        return Err(err_loc(path, source, &dsl.pos[0].location(), "E-TYPEDEF", "newtype name must be a symbol or string"));
    };
    if !is_camel(&name) || is_rust_kw(&name) {
        return Err(err_loc(path, source, &dsl.pos[0].location(), "E-TYPEDEF", format!("newtype name `{name}` must be PascalCase and not a Rust keyword")));
    }
    let Some(raw_scalar) = as_symbol_or_string(&dsl.pos[1]) else {
        return Err(err_loc(path, source, &dsl.pos[1].location(), "E-TYPEDEF", "newtype inner type must be a scalar symbol such as `:i64` or `:string`"));
    };
    let Some(inner) = ScalarType::from_dsl(&raw_scalar) else {
        return Err(err_suggest(path, source, &dsl.pos[1].location(), "E-TYPEDEF", format!("unsupported newtype scalar `{raw_scalar}`; expected one of: {}", VALID_SCALARS.join(", ")), &raw_scalar, VALID_SCALARS));
    };
    let mut spec = NewtypeSpec::new(name, inner);
    for (k, kloc, val) in &dsl.kw {
        match k.as_str() {
            "min" | "max" => match inner {
                ScalarType::I32 | ScalarType::I64 => {
                    let Some(v) = as_i64(val) else {
                        return Err(err_loc(path, source, &val.location(), "E-TYPEDEF", format!("`{k}:` requires an integer for `:{inner}`")));
                    };
                    if inner == ScalarType::I32 && i32::try_from(v).is_err() {
                        return Err(err_loc(path, source, &val.location(), "E-TYPEDEF", format!("`{k}:` value {v} is out of i32 range")));
                    }
                    if k == "min" { spec.min_i64 = Some(v); } else { spec.max_i64 = Some(v); }
                }
                ScalarType::F64 => {
                    let Some(v) = as_f64(val).or_else(|| as_i64(val).map(|i| i as f64)) else {
                        return Err(err_loc(path, source, &val.location(), "E-TYPEDEF", format!("`{k}:` requires a numeric literal for `:f64`")));
                    };
                    if v.is_nan() {
                        return Err(err_loc(path, source, &val.location(), "E-TYPEDEF", format!("`{k}:` must not be NaN")));
                    }
                    if k == "min" { spec.min_f64 = Some(v); } else { spec.max_f64 = Some(v); }
                }
                _ => return Err(err_loc(path, source, kloc, "E-TYPEDEF", format!("`{k}:` is only valid on numeric newtypes, not `:{inner}`"))),
            },
            "min_length" | "max_length" => {
                if inner != ScalarType::String {
                    return Err(err_loc(path, source, kloc, "E-TYPEDEF", format!("`{k}:` is only valid on `:string` newtypes")));
                }
                let Some(v) = as_i64(val).and_then(|n| usize::try_from(n).ok()) else {
                    return Err(err_loc(path, source, &val.location(), "E-TYPEDEF", format!("`{k}:` requires a non-negative integer")));
                };
                if k == "min_length" { spec.min_length = Some(v); } else { spec.max_length = Some(v); }
            }
            "non_empty" => {
                if inner != ScalarType::String {
                    return Err(err_loc(path, source, kloc, "E-TYPEDEF", "`non_empty:` is only valid on `:string` newtypes"));
                }
                let Some(b) = as_bool(val) else {
                    return Err(err_loc(path, source, &val.location(), "E-TYPEDEF", "`non_empty:` requires a boolean"));
                };
                spec.non_empty = b;
            }
            "non_zero" => {
                if !matches!(inner, ScalarType::I32 | ScalarType::I64 | ScalarType::F64) {
                    return Err(err_loc(path, source, kloc, "E-TYPEDEF", "`non_zero:` is only valid on numeric newtypes"));
                }
                let Some(b) = as_bool(val) else {
                    return Err(err_loc(path, source, &val.location(), "E-TYPEDEF", "`non_zero:` requires a boolean"));
                };
                spec.non_zero = b;
            }
            "pattern" => {
                if inner != ScalarType::String {
                    return Err(err_loc(path, source, kloc, "E-TYPEDEF", "`pattern:` is only valid on `:string` newtypes"));
                }
                let Some(pat) = as_string(val).filter(|s| !s.is_empty()) else {
                    return Err(err_loc(path, source, &val.location(), "E-TYPEDEF", "`pattern:` requires a non-empty string"));
                };
                spec.pattern = Some(pat);
            }
            _ => return Err(err_suggest(path, source, kloc, "E-TYPEDEF", format!("unknown newtype option `{k}:`"), k, NEWTYPE_KW_OPTS)),
        }
    }
    if let (Some(lo), Some(hi)) = (spec.min_i64, spec.max_i64) {
        if lo > hi { return Err(err_loc(path, source, &dsl.loc, "E-TYPEDEF", format!("newtype `min` ({lo}) must be <= `max` ({hi})"))); }
    }
    if let (Some(lo), Some(hi)) = (spec.min_f64, spec.max_f64) {
        if lo > hi { return Err(err_loc(path, source, &dsl.loc, "E-TYPEDEF", format!("newtype `min` ({lo}) must be <= `max` ({hi})"))); }
    }
    if let (Some(lo), Some(hi)) = (spec.min_length, spec.max_length) {
        if lo > hi { return Err(err_loc(path, source, &dsl.loc, "E-TYPEDEF", format!("newtype `min_length` ({lo}) must be <= `max_length` ({hi})"))); }
    }
    Ok(spec)
}

/// Parses an `effects:` value (`%i[pure io net crypto]`, `[:pure, :io]`, or `:pure`).
pub fn parse_effects_value(path: &str, source: &str, node: &ruby_prism::Node<'_>) -> Result<Vec<Effect>, CompileError> {
    let parse_one = |elem: &ruby_prism::Node<'_>| -> Result<Effect, CompileError> {
        let Some(raw) = as_symbol_or_string(elem) else {
            return Err(err_loc(path, source, &elem.location(), "E-EFFECT", format!("effect entry must be a symbol or string; valid effects: {}", VALID_EFFECTS.join(", "))));
        };
        Effect::from_dsl(&raw).ok_or_else(|| {
            err_suggest(path, source, &elem.location(), "E-EFFECT", format!("unknown effect `{raw}`; valid effects: {}", VALID_EFFECTS.join(", ")), &raw, VALID_EFFECTS)
        })
    };
    if let Some(arr) = node.as_array_node() {
        let mut out = Vec::new();
        for elem in arr.elements().iter() {
            let eff = parse_one(&elem)?;
            if !out.contains(&eff) { out.push(eff); }
        }
        if out.is_empty() {
            return Err(err_loc(path, source, &node.location(), "E-EFFECT", format!("effects list must not be empty; valid effects: {}", VALID_EFFECTS.join(", "))));
        }
        return Ok(out);
    }
    if as_symbol_or_string(node).is_some() {
        return Ok(vec![parse_one(node)?]);
    }
    Err(err_loc(path, source, &node.location(), "E-EFFECT", format!("expected an effect symbol or array (e.g. `:pure` or `%i[io net]`); valid effects: {}", VALID_EFFECTS.join(", "))))
}

/// Parses `budget max_binary_kb: 4096, max_rss_mb: 32, max_p99_ms: 10` (or `resource_budget ...`).
pub fn parse_resource_budget_call(path: &str, source: &str, call: &ruby_prism::CallNode<'_>) -> Result<ResourceBudget, CompileError> {
    let index = LineIndex::new(source);
    let dsl = DslCall::from_call(call, &index, path, source)?;
    if (dsl.name != "budget" && dsl.name != "resource_budget") || dsl.block.is_some() || !dsl.pos.is_empty() || dsl.kw.is_empty() {
        return Err(err_loc(path, source, &dsl.loc, "E-BUDGET", "`budget` requires one or more keyword limits: `max_binary_kb:`, `max_rss_mb:`, `max_p99_ms:`"));
    }
    let mut budget = ResourceBudget::default();
    for (k, kloc, val) in &dsl.kw {
        let pos_u64 = || match as_i64(val) {
            Some(v) if v > 0 => Ok(v as u64),
            _ => Err(err_loc(path, source, &val.location(), "E-BUDGET", format!("`{k}:` must be a positive integer (> 0)"))),
        };
        match k.as_str() {
            "max_binary_kb" => budget.max_binary_kb = Some(pos_u64()?),
            "max_rss_mb" => budget.max_rss_mb = Some(pos_u64()?),
            "max_p99_ms" => budget.max_p99_ms = Some(pos_u64()?),
            _ => return Err(err_suggest(path, source, kloc, "E-BUDGET", format!("unknown budget key `{k}:`; expected one of: {}", BUDGET_KW_OPTS.join(", ")), k, BUDGET_KW_OPTS)),
        }
    }
    Ok(budget)
}
