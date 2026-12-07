//! Closed, finite narrow-waist type system and nominal type declarations.

use serde::{Deserialize, Serialize};

/// Closed, finite type universe for narrow-waist `r2r-ir` modules.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IrType {
    Unit,
    Bool,
    I32,
    I64,
    U32,
    U64,
    F64,
    Str,
    Bytes,
    FixedArray(Box<IrType>, usize),
    Vec(Box<IrType>),
    Map(Box<IrType>, Box<IrType>),
    Option(Box<IrType>),
    Result {
        ok: Box<IrType>,
        err: Box<IrType>,
    },
    Named(String),
}

impl IrType {
    /// Renders this IR type as a concrete Rust type expression.
    pub fn rust_type(&self) -> String {
        self.rust_type_for(false)
    }

    /// Renders this IR type as a Rust type expression, optionally using `alloc::`
    /// paths for heap-allocated collections under `#![no_std]`.
    pub fn rust_type_for(&self, no_std: bool) -> String {
        match self {
            Self::Unit => "()".to_string(),
            Self::Bool => "bool".to_string(),
            Self::I32 => "i32".to_string(),
            Self::I64 => "i64".to_string(),
            Self::U32 => "u32".to_string(),
            Self::U64 => "u64".to_string(),
            Self::F64 => "f64".to_string(),
            Self::Str => {
                if no_std {
                    "alloc::string::String".to_string()
                } else {
                    "String".to_string()
                }
            }
            Self::Bytes => {
                if no_std {
                    "alloc::vec::Vec<u8>".to_string()
                } else {
                    "Vec<u8>".to_string()
                }
            }
            Self::FixedArray(inner, len) => format!("[{}; {}]", inner.rust_type_for(no_std), len),
            Self::Vec(inner) => {
                let prefix = if no_std { "alloc::vec::Vec" } else { "Vec" };
                format!("{}<{}>", prefix, inner.rust_type_for(no_std))
            }
            Self::Map(k, v) => {
                let prefix = if no_std {
                    "alloc::collections::BTreeMap"
                } else {
                    "std::collections::BTreeMap"
                };
                format!(
                    "{}<{}, {}>",
                    prefix,
                    k.rust_type_for(no_std),
                    v.rust_type_for(no_std)
                )
            }
            Self::Option(inner) => format!("Option<{}>", inner.rust_type_for(no_std)),
            Self::Result { ok, err } => format!(
                "Result<{}, {}>",
                ok.rust_type_for(no_std),
                err.rust_type_for(no_std)
            ),
            Self::Named(name) => name.clone(),
        }
    }

    /// Renders the `const`-compatible Rust type for module constants.
    pub fn rust_const_type(&self, no_std: bool) -> String {
        match self {
            Self::Str => "&'static str".to_string(),
            Self::Bytes => "&'static [u8]".to_string(),
            other => other.rust_type_for(no_std),
        }
    }

    /// Returns a deterministic canonical type tag used for hashing and diagnostics.
    pub fn canonical_tag(&self) -> String {
        match self {
            Self::Unit => "unit".to_string(),
            Self::Bool => "bool".to_string(),
            Self::I32 => "i32".to_string(),
            Self::I64 => "i64".to_string(),
            Self::U32 => "u32".to_string(),
            Self::U64 => "u64".to_string(),
            Self::F64 => "f64".to_string(),
            Self::Str => "str".to_string(),
            Self::Bytes => "bytes".to_string(),
            Self::FixedArray(inner, len) => format!("array[{};{}]", inner.canonical_tag(), len),
            Self::Vec(inner) => format!("vec[{}]", inner.canonical_tag()),
            Self::Map(k, v) => format!("map[{},{}]", k.canonical_tag(), v.canonical_tag()),
            Self::Option(inner) => format!("option[{}]", inner.canonical_tag()),
            Self::Result { ok, err } => {
                format!("result[{},{}]", ok.canonical_tag(), err.canonical_tag())
            }
            Self::Named(name) => format!("named[{}]", name),
        }
    }

    /// Returns `true` if this type is a built-in `Copy` scalar.
    pub fn is_copy_scalar(&self) -> bool {
        matches!(
            self,
            Self::Unit | Self::Bool | Self::I32 | Self::I64 | Self::U32 | Self::U64 | Self::F64
        )
    }

    /// Returns `true` if this type is an integer scalar supporting `Eq`/`Ord`/`Hash`
    /// and checked numeric bounds.
    pub fn is_integer(&self) -> bool {
        matches!(self, Self::I32 | Self::I64 | Self::U32 | Self::U64)
    }

    /// Returns `true` if a newtype wrapping this inner type can derive
    /// `Copy + Eq + PartialOrd + Ord + Hash`.
    pub fn supports_total_ord_copy(&self) -> bool {
        matches!(
            self,
            Self::Unit | Self::Bool | Self::I32 | Self::I64 | Self::U32 | Self::U64
        )
    }
}

/// Arithmetic overflow semantics attached to every arithmetic operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ArithMode {
    #[default]
    Checked,
    Saturating,
    Wrapping,
}

/// A single named, typed field in a struct, enum struct-variant, or state record.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IrField {
    pub name: String,
    pub ty: IrType,
}

/// Nominal newtype wrapper with optional inclusive integer range bounds.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IrNewtype {
    pub name: String,
    pub inner: IrType,
    pub min: Option<i64>,
    pub max: Option<i64>,
}

/// Nominal product type declaration, optionally `#[repr(C)]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IrStruct {
    pub name: String,
    pub repr_c: bool,
    pub fields: Vec<IrField>,
}

/// Payload shape of an [`IrVariant`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VariantPayload {
    Unit,
    Tuple(Vec<IrType>),
    Struct(Vec<IrField>),
}

/// A single variant of a tagged [`IrEnum`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IrVariant {
    pub name: String,
    pub payload: VariantPayload,
}

/// Nominal tagged sum type declaration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IrEnum {
    pub name: String,
    pub variants: Vec<IrVariant>,
}
