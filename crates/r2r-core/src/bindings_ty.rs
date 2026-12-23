use crate::bindings_parse::{bad_at, node_slice, BindingParseConfig};
use crate::diagnostic::CompileError;
use crate::prism_util::ParsedFile;
use crate::types::{ScalarType, Type};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Typed value supported in DSL binding signatures.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum BindingTy {
    String,
    I64,
    F64,
    Bool,
    Bytes,
    StringList,
    List(Box<BindingTy>),
    Opt(Box<BindingTy>),
    Map(Box<BindingTy>),
    Result(Box<BindingTy>),
    Record(String),
    Opaque(String),
}

impl BindingTy {
    /// Owned Rust type emitted for return values, struct fields, and locals.
    pub fn rust_type(&self) -> String {
        match self {
            Self::String => "String".to_string(),
            Self::I64 => "i64".to_string(),
            Self::F64 => "f64".to_string(),
            Self::Bool => "bool".to_string(),
            Self::Bytes => "Vec<u8>".to_string(),
            Self::StringList => "Vec<String>".to_string(),
            Self::List(inner) => format!("Vec<{}>", inner.rust_type()),
            Self::Opt(inner) => format!("Option<{}>", inner.rust_type()),
            Self::Map(inner) => format!("::std::collections::BTreeMap<String, {}>", inner.rust_type()),
            Self::Result(inner) => format!("Result<{}, String>", inner.rust_type()),
            Self::Record(name) | Self::Opaque(name) => name.clone(),
        }
    }

    /// Borrow-friendly Rust parameter type emitted for binding wrapper signatures.
    pub fn rust_param_type(&self) -> String {
        match self {
            Self::String => "&str".to_string(),
            Self::I64 => "i64".to_string(),
            Self::F64 => "f64".to_string(),
            Self::Bool => "bool".to_string(),
            Self::Bytes => "&[u8]".to_string(),
            Self::StringList => "&[String]".to_string(),
            Self::List(inner) => format!("&[{}]", inner.rust_type()),
            Self::Opt(inner) => match inner.as_ref() {
                Self::String => "Option<&str>".to_string(),
                _ => format!("Option<{}>", inner.rust_type()),
            },
            Self::Map(inner) => format!("&::std::collections::BTreeMap<String, {}>", inner.rust_type()),
            Self::Result(inner) => format!("Result<{}, String>", inner.rust_type()),
            Self::Record(name) | Self::Opaque(name) => format!("&{name}"),
        }
    }

    /// Human-readable DSL type name used in diagnostics and reflection.
    pub fn dsl_name(&self) -> String {
        match self {
            Self::String => "string".to_string(),
            Self::I64 => "i64".to_string(),
            Self::F64 => "f64".to_string(),
            Self::Bool => "bool".to_string(),
            Self::Bytes => "bytes".to_string(),
            Self::StringList => "string_list".to_string(),
            Self::List(inner) => format!("list<{}>", inner.dsl_name()),
            Self::Opt(inner) => format!("option<{}>", inner.dsl_name()),
            Self::Map(inner) => format!("map<string, {}>", inner.dsl_name()),
            Self::Result(inner) => format!("result<{}, string>", inner.dsl_name()),
            Self::Record(name) | Self::Opaque(name) => name.clone(),
        }
    }

    /// Lower into the shared `r2r_core::types::Type` representation.
    pub fn to_core_type(&self) -> Type {
        match self {
            Self::String => Type::Scalar(ScalarType::String),
            Self::I64 => Type::Scalar(ScalarType::I64),
            Self::F64 => Type::Scalar(ScalarType::F64),
            Self::Bool => Type::Scalar(ScalarType::Bool),
            Self::Bytes => Type::Opaque("Vec<u8>".to_string()),
            Self::StringList => Type::List(Box::new(Type::Scalar(ScalarType::String))),
            Self::List(inner) => Type::List(Box::new(inner.to_core_type())),
            Self::Opt(inner) => Type::Opt(Box::new(inner.to_core_type())),
            Self::Map(inner) => Type::Map(Box::new(inner.to_core_type())),
            Self::Result(inner) => Type::Result(
                Box::new(inner.to_core_type()),
                Box::new(Type::Scalar(ScalarType::String)),
            ),
            Self::Record(name) => Type::Struct(name.clone()),
            Self::Opaque(name) => Type::Opaque(name.clone()),
        }
    }
}

impl fmt::Display for BindingTy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.dsl_name())
    }
}

/// Literal argument or expected output in a binding `example`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum BindingLiteral {
    String(String),
    I64(i64),
    F64(String),
    Bool(bool),
    Nil,
}

/// Return true if `val` is assignable to a binding parameter or return of type `ty`.
pub fn literal_fits(val: &BindingLiteral, ty: &BindingTy) -> bool {
    match (val, ty) {
        (BindingLiteral::String(_), BindingTy::String)
        | (BindingLiteral::I64(_), BindingTy::I64)
        | (BindingLiteral::I64(_) | BindingLiteral::F64(_), BindingTy::F64)
        | (BindingLiteral::Bool(_), BindingTy::Bool)
        | (BindingLiteral::String(_), BindingTy::Bytes)
        | (BindingLiteral::Nil, BindingTy::Opt(_)) => true,
        (other, BindingTy::Opt(inner)) => literal_fits(other, inner),
        _ => false,
    }
}

/// Parse a Prism type expression inside a binding `sig` or `record` field.
pub fn parse_sig_type(
    parsed: &ParsedFile<'_>,
    node: &ruby_prism::Node<'_>,
    cfg: &BindingParseConfig,
    known_records: &BTreeSet<String>,
    known_opaques: &BTreeSet<String>,
) -> Result<BindingTy, CompileError> {
    let raw = node_slice(parsed.source, &node.location());
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    match compact.as_str() {
        "String" => return Ok(BindingTy::String),
        "I64" => return Ok(BindingTy::I64),
        "Float" => return Ok(BindingTy::F64),
        "T::Boolean" => return Ok(BindingTy::Bool),
        "Bytes" if cfg.allow_rich_types => return Ok(BindingTy::Bytes),
        "T::Array[String]" if cfg.allow_effects || cfg.allow_rich_types => return Ok(BindingTy::StringList),
        _ => {}
    }
    if cfg.allow_rich_types {
        if let Some(call) = node.as_call_node() {
            let cname = call.name().as_slice();
            let args: Vec<ruby_prism::Node<'_>> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
            if cname == b"nilable" && call.receiver().is_some_and(|r| node_slice(parsed.source, &r.location()).trim() == "T") {
                if args.len() != 1 {
                    return Err(bad_at(parsed, &call.location(), cfg.err_code, "T.nilable(...) expects exactly one inner type"));
                }
                let inner = parse_sig_type(parsed, &args[0], cfg, known_records, known_opaques)?;
                return Ok(BindingTy::Opt(Box::new(inner)));
            }
            if cname == b"[]" {
                let recv_str = call.receiver().map(|r| node_slice(parsed.source, &r.location()).chars().filter(|c| !c.is_whitespace()).collect::<String>()).unwrap_or_default();
                match recv_str.as_str() {
                    "T::Array" => {
                        if args.len() != 1 {
                            return Err(bad_at(parsed, &call.location(), cfg.err_code, "T::Array[...] expects exactly one element type"));
                        }
                        let inner = parse_sig_type(parsed, &args[0], cfg, known_records, known_opaques)?;
                        return Ok(if inner == BindingTy::String { BindingTy::StringList } else { BindingTy::List(Box::new(inner)) });
                    }
                    "T::Hash" => {
                        if args.len() != 2 {
                            return Err(bad_at(parsed, &call.location(), cfg.err_code, "T::Hash[String, ValueType] expects key and value types"));
                        }
                        let key_ty = parse_sig_type(parsed, &args[0], cfg, known_records, known_opaques)?;
                        if key_ty != BindingTy::String {
                            return Err(bad_at(parsed, &args[0].location(), cfg.err_code, "T::Hash keys in bindings must be String"));
                        }
                        let val_ty = parse_sig_type(parsed, &args[1], cfg, known_records, known_opaques)?;
                        return Ok(BindingTy::Map(Box::new(val_ty)));
                    }
                    "T::Result" => {
                        if args.len() != 1 {
                            return Err(bad_at(parsed, &call.location(), cfg.err_code, "T::Result[OkType] expects one success type"));
                        }
                        let inner = parse_sig_type(parsed, &args[0], cfg, known_records, known_opaques)?;
                        return Ok(BindingTy::Result(Box::new(inner)));
                    }
                    _ => {}
                }
            }
        }
        if let Some(cr) = node.as_constant_read_node() {
            let cname = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
            if known_records.contains(&cname) {
                return Ok(BindingTy::Record(cname));
            }
            if known_opaques.contains(&cname) {
                return Ok(BindingTy::Opaque(cname));
            }
        }
    }
    let hint = if compact == "Integer" {
        "; use I64 (the compiler must know the width)"
    } else if compact.starts_with("T.nilable") && !cfg.allow_rich_types {
        cfg.nilable_hint
    } else {
        ""
    };
    let supported = if cfg.allow_rich_types {
        "String, Float, I64, T::Boolean, Bytes, T::Array[T], T.nilable(T), T::Hash[String, T], T::Result[T], or declared record/opaque types"
    } else if cfg.allow_effects {
        "String, Float, I64, T::Boolean, T::Array[String]"
    } else {
        "String, Float, I64, T::Boolean"
    };
    Err(bad_at(parsed, &node.location(), cfg.err_code, format!("unsupported type '{raw}' (supported: {supported}){hint}")))
}
