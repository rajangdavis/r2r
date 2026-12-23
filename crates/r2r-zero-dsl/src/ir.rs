use r2r_core::Span;
use serde::{Deserialize, Serialize};

/// Strict zero-allocation type supported in Zero-Core (`.rbst`) specifications.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ZeroType {
    Bool,
    U8,
    U16,
    U32,
    U64,
    I32,
    I64,
    Usize,
    F32,
    F64,
    Bytes(usize),
    SecretBytes(usize),
    Array(Box<ZeroType>, usize),
    Named(String),
}

impl ZeroType {
    /// Returns the canonical DSL type label.
    pub fn as_dsl(&self) -> String {
        match self {
            ZeroType::Bool => "bool".to_string(),
            ZeroType::U8 => "u8".to_string(),
            ZeroType::U16 => "u16".to_string(),
            ZeroType::U32 => "u32".to_string(),
            ZeroType::U64 => "u64".to_string(),
            ZeroType::I32 => "i32".to_string(),
            ZeroType::I64 => "i64".to_string(),
            ZeroType::Usize => "usize".to_string(),
            ZeroType::F32 => "f32".to_string(),
            ZeroType::F64 => "f64".to_string(),
            ZeroType::Bytes(n) => format!("bytes{n}"),
            ZeroType::SecretBytes(n) => format!("secret_bytes{n}"),
            ZeroType::Array(elem, n) => format!("[{}; {n}]", elem.as_dsl()),
            ZeroType::Named(name) => name.clone(),
        }
    }

    /// Returns the emitted `#![no_std]` Rust type string.
    pub fn rust_type(&self) -> String {
        match self {
            ZeroType::Bool => "bool".to_string(),
            ZeroType::U8 => "u8".to_string(),
            ZeroType::U16 => "u16".to_string(),
            ZeroType::U32 => "u32".to_string(),
            ZeroType::U64 => "u64".to_string(),
            ZeroType::I32 => "i32".to_string(),
            ZeroType::I64 => "i64".to_string(),
            ZeroType::Usize => "usize".to_string(),
            ZeroType::F32 => "f32".to_string(),
            ZeroType::F64 => "f64".to_string(),
            ZeroType::Bytes(n) => format!("[u8; {n}]"),
            ZeroType::SecretBytes(n) => format!("R2rZeroSecretBytes<{n}>"),
            ZeroType::Array(elem, n) => format!("[{}; {n}]", elem.rust_type()),
            ZeroType::Named(name) => name.clone(),
        }
    }

    /// Returns `true` for IEEE-754 floating-point types.
    pub fn is_float(&self) -> bool {
        matches!(self, ZeroType::F32 | ZeroType::F64)
    }

    /// Returns `true` for constant-time scrubbed secret byte buffers.
    pub fn is_secret(&self) -> bool {
        matches!(self, ZeroType::SecretBytes(_))
    }

    /// Returns `true` if this type contains secret byte buffers.
    pub fn contains_secret(&self) -> bool {
        matches!(self, ZeroType::SecretBytes(_))
    }

    /// Returns `true` if this type is a float or a fixed array of floats.
    pub fn contains_float(&self) -> bool {
        match self {
            ZeroType::F32 | ZeroType::F64 => true,
            ZeroType::Array(elem, _) => elem.contains_float(),
            _ => false,
        }
    }

    /// Returns `true` if this type is a scalar primitive permitted as a fixed-array element.
    pub fn is_array_scalar(&self) -> bool {
        matches!(
            self,
            ZeroType::Bool
                | ZeroType::U8
                | ZeroType::U16
                | ZeroType::U32
                | ZeroType::U64
                | ZeroType::I32
                | ZeroType::I64
                | ZeroType::Usize
                | ZeroType::F32
                | ZeroType::F64
        )
    }

    /// Returns `true` for fixed-width integer types.
    pub fn is_int(&self) -> bool {
        matches!(
            self,
            ZeroType::U8
                | ZeroType::U16
                | ZeroType::U32
                | ZeroType::U64
                | ZeroType::I32
                | ZeroType::I64
                | ZeroType::Usize
        )
    }

    /// Returns `true` for unsigned integer types.
    pub fn is_unsigned(&self) -> bool {
        matches!(
            self,
            ZeroType::U8 | ZeroType::U16 | ZeroType::U32 | ZeroType::U64 | ZeroType::Usize
        )
    }

    /// Minimum representable value for integer types (using 32-bit portable lower bound for `usize`).
    pub fn min_i128(&self) -> Option<i128> {
        match self {
            ZeroType::U8 | ZeroType::U16 | ZeroType::U32 | ZeroType::U64 | ZeroType::Usize => {
                Some(0)
            }
            ZeroType::I32 => Some(i128::from(i32::MIN)),
            ZeroType::I64 => Some(i128::from(i64::MIN)),
            _ => None,
        }
    }

    /// Maximum representable value for integer types (using `u64::MAX` for `usize`).
    pub fn max_i128(&self) -> Option<i128> {
        match self {
            ZeroType::U8 => Some(i128::from(u8::MAX)),
            ZeroType::U16 => Some(i128::from(u16::MAX)),
            ZeroType::U32 => Some(i128::from(u32::MAX)),
            ZeroType::U64 | ZeroType::Usize => Some(i128::from(u64::MAX)),
            ZeroType::I32 => Some(i128::from(i32::MAX)),
            ZeroType::I64 => Some(i128::from(i64::MAX)),
            _ => None,
        }
    }

    /// Rust literal suffix for integer types (e.g. `"u64"`, `"i32"`).
    pub fn int_suffix(&self) -> Option<&'static str> {
        match self {
            ZeroType::U8 => Some("u8"),
            ZeroType::U16 => Some("u16"),
            ZeroType::U32 => Some("u32"),
            ZeroType::U64 => Some("u64"),
            ZeroType::I32 => Some("i32"),
            ZeroType::I64 => Some("i64"),
            ZeroType::Usize => Some("usize"),
            _ => None,
        }
    }

    /// Const default Rust expression when a field omits `default:`.
    pub fn default_rust_expr(&self, enums: &[ZeroEnum]) -> String {
        self.default_rust_expr_with(enums, &[])
    }

    /// Const default Rust expression when a field omits `default:`, including `bitflags` types.
    pub fn default_rust_expr_with(&self, enums: &[ZeroEnum], bitflags: &[ZeroBitflags]) -> String {
        match self {
            ZeroType::Bool => "false".to_string(),
            ZeroType::U8 => "0u8".to_string(),
            ZeroType::U16 => "0u16".to_string(),
            ZeroType::U32 => "0u32".to_string(),
            ZeroType::U64 => "0u64".to_string(),
            ZeroType::I32 => "0i32".to_string(),
            ZeroType::I64 => "0i64".to_string(),
            ZeroType::Usize => "0usize".to_string(),
            ZeroType::F32 => "0.0f32".to_string(),
            ZeroType::F64 => "0.0f64".to_string(),
            ZeroType::Bytes(n) => format!("[0u8; {n}]"),
            ZeroType::SecretBytes(n) => format!("R2rZeroSecretBytes::new([0u8; {n}])"),
            ZeroType::Array(elem, n) => format!("[{}; {n}]", elem.default_rust_expr_with(enums, bitflags)),
            ZeroType::Named(name) => {
                if let Some(en) = enums.iter().find(|e| e.name == *name) {
                    if let Some(first) = en.variants.first() {
                        return format!("{name}::{}", to_pascal_case(first));
                    }
                }
                if bitflags.iter().any(|b| b.name == *name) {
                    return format!("{name}::EMPTY");
                }
                format!("{name}::new()")
            }
        }
    }
}

/// Compile-time constant or default value in Zero-Core IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZeroValue {
    Bool(bool),
    Int(i128),
    FloatBits(u64),
    ZeroBytes(usize),
    Array(Vec<ZeroValue>),
    EnumVariant { enum_name: String, variant: String },
}

impl ZeroValue {
    /// Format this value as a typed Rust constant expression.
    pub fn to_rust(&self, ty: &ZeroType) -> String {
        match self {
            ZeroValue::Bool(b) => b.to_string(),
            ZeroValue::Int(v) => format_typed_int(*v, ty),
            ZeroValue::FloatBits(bits) => format_typed_float(f64::from_bits(*bits), ty),
            ZeroValue::ZeroBytes(n) => match ty {
                ZeroType::SecretBytes(_) => format!("R2rZeroSecretBytes::new([0u8; {n}])"),
                _ => format!("[0u8; {n}]"),
            },
            ZeroValue::Array(items) => {
                let elem_ty = match ty {
                    ZeroType::Array(et, _) => et.as_ref(),
                    ZeroType::Bytes(_) | ZeroType::SecretBytes(_) => &ZeroType::U8,
                    _ => ty,
                };
                let elems: Vec<String> = items.iter().map(|v| v.to_rust(elem_ty)).collect();
                if matches!(ty, ZeroType::SecretBytes(_)) {
                    format!("R2rZeroSecretBytes::new([{}])", elems.join(", "))
                } else {
                    format!("[{}]", elems.join(", "))
                }
            }
            ZeroValue::EnumVariant { enum_name, variant } => {
                format!("{enum_name}::{}", to_pascal_case(variant))
            }
        }
    }
}

/// Format a finite floating-point literal with an explicit Rust type suffix (`f32` or `f64`).
pub fn format_typed_float(v: f64, ty: &ZeroType) -> String {
    let (mut s, suf) = match ty {
        ZeroType::F32 => (format!("{}", v as f32), "f32"),
        _ => (format!("{v}"), "f64"),
    };
    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
        s.push_str(".0");
    }
    format!("{s}{suf}")
}

/// Format an integer literal with an explicit Rust type suffix (handling `i64::MIN` / `i32::MIN`).
pub fn format_typed_int(v: i128, ty: &ZeroType) -> String {
    match ty {
        ZeroType::I32 if v == i128::from(i32::MIN) => "i32::MIN".to_string(),
        ZeroType::I64 if v == i128::from(i64::MIN) => "i64::MIN".to_string(),
        _ => match ty.int_suffix() {
            Some(suf) => format!("{v}{suf}"),
            None => v.to_string(),
        },
    }
}

/// Top-level `const` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroConst {
    pub name: String,
    pub ty: ZeroType,
    pub value: ZeroValue,
    pub span: Span,
}

/// C-like zero-alloc `enum` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroEnum {
    pub name: String,
    pub variants: Vec<String>,
    pub span: Span,
}

/// Single flag entry inside a declarative `bitflags` type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroBitflag {
    pub name: String,
    pub bit: u8,
    pub span: Span,
}

/// Declarative 64-bit `bitflags` declaration (`bitflags :Scope do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroBitflags {
    pub name: String,
    pub flags: Vec<ZeroBitflag>,
    pub span: Span,
}

/// Typed field on a `state` struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroField {
    pub name: String,
    pub ty: ZeroType,
    pub default: Option<ZeroValue>,
    pub min: Option<i128>,
    pub max: Option<i128>,
    pub span: Span,
}

/// Pure boolean invariant predicate attached to a `state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroInvariant {
    pub name: String,
    pub param_name: String,
    pub body_rust: String,
    pub span: Span,
}

/// Zero-alloc state machine struct declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroState {
    pub name: String,
    pub fields: Vec<ZeroField>,
    pub invariants: Vec<ZeroInvariant>,
    pub span: Span,
}

/// Typed parameter with optional inclusive bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroParam {
    pub name: String,
    pub ty: ZeroType,
    pub min: Option<i128>,
    pub max: Option<i128>,
    pub span: Span,
}

/// Deterministic state transition `step` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroStep {
    pub name: String,
    pub state: String,
    pub returns: Option<ZeroType>,
    pub params: Vec<ZeroParam>,
    pub state_param_name: String,
    pub body_rust: String,
    pub has_body: bool,
    #[serde(default)]
    pub effect_mask: u16,
    #[serde(default)]
    pub callees: Vec<String>,
    pub span: Span,
}

/// Pure helper function `fn` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroFn {
    pub name: String,
    pub returns: Option<ZeroType>,
    pub params: Vec<ZeroParam>,
    pub body_rust: String,
    pub has_body: bool,
    #[serde(default)]
    pub effect_mask: u16,
    #[serde(default)]
    pub callees: Vec<String>,
    pub span: Span,
}

/// Quantified parameter on a `law` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroForall {
    pub name: String,
    pub ty: ZeroType,
    pub min: Option<i128>,
    pub max: Option<i128>,
    pub span: Span,
}

/// Verification `law` declaration (emits Kani harness + deterministic property test).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroLaw {
    pub name: String,
    pub cases: u32,
    pub forall: Vec<ZeroForall>,
    pub body_rust: String,
    pub has_body: bool,
    #[serde(default)]
    pub effect_mask: u16,
    #[serde(default)]
    pub callees: Vec<String>,
    pub span: Span,
}

/// Wire-protocol frame field declaration (`field :name, :type, min: ..., max: ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroFrameField {
    pub name: String,
    pub ty: ZeroType,
    pub min: Option<i128>,
    pub max: Option<i128>,
    pub span: Span,
}

impl ZeroFrameField {
    /// Fixed wire size in bytes for deterministic framing layout.
    pub fn wire_size(&self) -> Option<usize> {
        match &self.ty {
            ZeroType::Bool | ZeroType::U8 => Some(1),
            ZeroType::U16 => Some(2),
            ZeroType::U32 | ZeroType::I32 => Some(4),
            ZeroType::U64 | ZeroType::I64 | ZeroType::Usize => Some(8),
            ZeroType::Bytes(n) => Some(*n),
            _ => None,
        }
    }
}

/// Declarative binary wire-frame header (`frame :Name, magic: ..., version: ..., max_payload: ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroFrame {
    pub name: String,
    pub magic: Option<[u8; 4]>,
    pub version: Option<u8>,
    pub max_payload: u32,
    pub fields: Vec<ZeroFrameField>,
    pub span: Span,
}

impl ZeroFrame {
    /// Checked total byte length of the serialized frame header (magic + version + fields).
    pub fn header_size(&self) -> Option<usize> {
        let mut total: usize = if self.magic.is_some() { 4 } else { 0 };
        if self.version.is_some() {
            total = total.checked_add(1)?;
        }
        for f in &self.fields {
            total = total.checked_add(f.wire_size()?)?;
        }
        Some(total)
    }
}

/// Complete analyzed IR for one Zero-Core (`.rbst`) compilation unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroCoreIr {
    pub name: String,
    pub version: String,
    pub source: String,
    pub profile: String,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub allow_float: bool,
    pub uses_math: bool,
    #[serde(default)]
    pub uses_crypto: bool,
    #[serde(default)]
    pub uses_secret: bool,
    pub consts: Vec<ZeroConst>,
    pub enums: Vec<ZeroEnum>,
    #[serde(default)]
    pub bitflags: Vec<ZeroBitflags>,
    pub states: Vec<ZeroState>,
    pub steps: Vec<ZeroStep>,
    pub fns: Vec<ZeroFn>,
    pub laws: Vec<ZeroLaw>,
    #[serde(default)]
    pub frames: Vec<ZeroFrame>,
    pub span: Span,
}

/// Convert a snake_case or mixed identifier into PascalCase (e.g. `idle` -> `Idle`).
pub fn to_pascal_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for part in s.split('_').filter(|p| !p.is_empty()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.extend(first.to_uppercase());
            out.push_str(chars.as_str());
        }
    }
    if out.is_empty() {
        "Unknown".to_string()
    } else {
        out
    }
}

/// Convert a PascalCase or mixed identifier into snake_case (e.g. `Account` -> `account`).
pub fn to_snake_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (idx, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "core".to_string()
    } else {
        out
    }
}

const RUST_RESERVED_WORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
    "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true",
    "type", "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final",
    "macro", "override", "priv", "try", "typeof", "unsized", "virtual", "yield", "gen",
    "core", "__result", "__holds", "__case", "__zero_body", "__r2r_math", "__r2r_crypto",
];

/// Convert a snake_case or mixed identifier into SCREAMING_SNAKE_CASE (e.g. `read_posts` -> `READ_POSTS`).
pub fn to_screaming_snake_case(s: &str) -> String {
    if s.chars().all(|c| !c.is_ascii_lowercase()) {
        s.to_string()
    } else {
        to_snake_case(s).to_ascii_uppercase()
    }
}

/// Returns true iff `s` is a safe ASCII Rust identifier and not a keyword or reserved internal name.
pub fn is_valid_rust_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
        return false;
    }
    !RUST_RESERVED_WORDS.contains(&s)
}

/// Returns true iff `s` is a safe semver-like Cargo version string (no quotes, newlines, or TOML chars).
pub fn is_valid_semver_str(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return false;
    }
    bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'-' | b'+'))
}

/// Sanitize a core unit name into a valid Rust crate/identifier name.
pub fn crate_ident(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() || RUST_RESERVED_WORDS.contains(&out.as_str()) {
        out.insert_str(0, "zero_");
    }
    out
}
