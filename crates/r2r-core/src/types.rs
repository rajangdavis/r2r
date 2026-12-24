use serde::{Deserialize, Serialize};
use std::fmt;

/// Rust keywords a DSL identifier may not take (mirrors `R2rCore::Types::RUST_KW`).
pub const RUST_KW: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
    "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true",
    "type", "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final",
    "macro", "override", "priv", "try", "typeof", "unsized", "virtual", "yield",
];

/// Scalar types shared by every r2r domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScalarType {
    I32,
    I64,
    F64,
    Bool,
    String,
}

impl ScalarType {
    pub fn as_dsl(self) -> &'static str {
        match self {
            ScalarType::I32 => "i32",
            ScalarType::I64 => "i64",
            ScalarType::F64 => "f64",
            ScalarType::Bool => "bool",
            ScalarType::String => "string",
        }
    }

    pub fn as_rust(self) -> &'static str {
        match self {
            ScalarType::I32 => "i32",
            ScalarType::I64 => "i64",
            ScalarType::F64 => "f64",
            ScalarType::Bool => "bool",
            ScalarType::String => "String",
        }
    }

    pub fn rust_param_type(self) -> &'static str {
        match self {
            ScalarType::I32 => "i32",
            ScalarType::I64 => "i64",
            ScalarType::F64 => "f64",
            ScalarType::Bool => "bool",
            ScalarType::String => "&str",
        }
    }

    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "i32" => Some(ScalarType::I32),
            "i64" => Some(ScalarType::I64),
            "f64" => Some(ScalarType::F64),
            "bool" => Some(ScalarType::Bool),
            "string" => Some(ScalarType::String),
            _ => None,
        }
    }
}

impl fmt::Display for ScalarType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_dsl())
    }
}

/// Kind of zeroizing secret value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecretKind { String, Bytes }

impl SecretKind {
    pub fn as_dsl(self) -> &'static str {
        match self { SecretKind::String => "secret_string", SecretKind::Bytes => "secret_bytes" }
    }
    pub fn rust_type(self) -> &'static str {
        match self { SecretKind::String => "R2rSecretString", SecretKind::Bytes => "R2rSecretBytes" }
    }
}

/// Full type algebra used by r2r domains and the shared body lowerer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Type {
    Scalar(ScalarType),
    List(Box<Type>),
    Opt(Box<Type>),
    Map(Box<Type>),
    Set(Box<Type>),
    Struct(String),
    Enum {
        scalar: ScalarType,
        name: String,
        values: Vec<String>,
    },
    Result(Box<Type>, Box<Type>),
    TaggedEnum(String),
    Newtype {
        name: String,
        inner: ScalarType,
    },
    Opaque(String),
    Secret(SecretKind),
    Nil,
    Unit,
    /// Untyped integer literal before coercion to `i32`/`i64`/`f64` (mirrors Ruby `:int`).
    IntLit,
}

impl Type {
    pub fn i32() -> Self {
        Type::Scalar(ScalarType::I32)
    }

    pub fn i64() -> Self {
        Type::Scalar(ScalarType::I64)
    }

    pub fn f64() -> Self {
        Type::Scalar(ScalarType::F64)
    }

    pub fn bool() -> Self {
        Type::Scalar(ScalarType::Bool)
    }

    pub fn string() -> Self {
        Type::Scalar(ScalarType::String)
    }
    pub fn secret_string() -> Self { Type::Secret(SecretKind::String) }
    pub fn secret_bytes() -> Self { Type::Secret(SecretKind::Bytes) }
    pub fn is_secret(&self) -> bool { matches!(self, Type::Secret(_)) }

    pub fn list(elem: Type) -> Self {
        Type::List(Box::new(elem))
    }

    pub fn opt(inner: Type) -> Self {
        Type::Opt(Box::new(inner))
    }

    pub fn map(val: Type) -> Self { Type::Map(Box::new(val)) }
    pub fn set(elem: Type) -> Self { Type::Set(Box::new(elem)) }
    pub fn result(ok: Type, err: Type) -> Self { Type::Result(Box::new(ok), Box::new(err)) }
    pub fn tagged_enum(name: impl Into<String>) -> Self { Type::TaggedEnum(name.into()) }
    pub fn newtype(name: impl Into<String>, inner: ScalarType) -> Self {
        Type::Newtype { name: name.into(), inner }
    }

    pub fn is_result(&self) -> bool { matches!(self, Type::Result(_, _)) }
    pub fn unwrap_result(&self) -> Option<(&Type, &Type)> {
        match self { Type::Result(ok, err) => Some((ok, err)), _ => None }
    }
    pub fn is_copy_value(&self) -> bool {
        matches!(
            self,
            Type::Scalar(ScalarType::I32 | ScalarType::I64 | ScalarType::F64 | ScalarType::Bool)
                | Type::IntLit
                | Type::Enum { scalar: ScalarType::I32 | ScalarType::I64 | ScalarType::F64 | ScalarType::Bool, .. }
                | Type::Newtype { inner: ScalarType::I32 | ScalarType::I64 | ScalarType::F64 | ScalarType::Bool, .. }
        )
    }

    pub fn is_int(&self) -> bool {
        matches!(
            self,
            Type::Scalar(ScalarType::I32 | ScalarType::I64) | Type::IntLit
        )
    }

    pub fn is_numeric(&self) -> bool {
        matches!(
            self,
            Type::Scalar(ScalarType::I32 | ScalarType::I64 | ScalarType::F64) | Type::IntLit
        )
    }

    pub fn is_opt(&self) -> bool {
        matches!(self, Type::Opt(_))
    }

    pub fn unwrap_opt(&self) -> Option<&Type> {
        match self {
            Type::Opt(inner) => Some(inner),
            _ => None,
        }
    }

    pub fn elem_type(&self) -> Option<&Type> {
        match self {
            Type::List(inner) => Some(inner),
            _ => None,
        }
    }

    pub fn scalar_of(&self) -> Option<ScalarType> {
        match self {
            Type::Scalar(s) => Some(*s),
            Type::Enum { scalar, .. } => Some(*scalar),
            _ => None,
        }
    }

    /// Parse a DSL or internal type spelling into a `Type`.
    ///
    /// Supports scalars (`string`, `i32`, `i64`, `f64`, `bool`), shorthand lists
    /// (`string_list`, `i64_list`, `f64_list`), trailing `?` optional forms,
    /// `opt<...>`, `list<...>`, `list(...)`, `map<...>`, `map(...)`,
    /// `struct:Name`, `ext<Name>`, and qualified opaque names (`Mod::Type`).
    pub fn from_dsl(s: &str) -> Option<Type> {
        if let Some(ty) = HelperType::from_dsl(s) {
            return Some(ty);
        }
        if let Some(inner) = s.strip_prefix("opt<").and_then(|r| r.strip_suffix('>')) {
            let parsed = Type::from_dsl(inner)?;
            if matches!(parsed, Type::Opt(_)) {
                return None;
            }
            return Some(Type::opt(parsed));
        }
        if let Some(inner) = s.strip_prefix("list<").and_then(|r| r.strip_suffix('>')) {
            return Some(Type::list(Type::from_dsl(inner)?));
        }
        if let Some(inner) = s.strip_prefix("list(").and_then(|r| r.strip_suffix(')')) {
            let elem = if is_camel(inner) {
                Type::Struct(inner.to_string())
            } else {
                Type::from_dsl(inner)?
            };
            return Some(Type::list(elem));
        }
        if let Some(inner) = s.strip_prefix("map<").and_then(|r| r.strip_suffix('>')) {
            return Some(Type::map(Type::from_dsl(inner)?));
        }
        if let Some(inner) = s.strip_prefix("map(").and_then(|r| r.strip_suffix(')')) {
            let val = if is_camel(inner) { Type::Struct(inner.to_string()) } else { Type::from_dsl(inner)? };
            return Some(Type::map(val));
        }
        if let Some(inner) = s.strip_prefix("set<").and_then(|r| r.strip_suffix('>')) { return Some(Type::set(Type::from_dsl(inner)?)); }
        if let Some(inner) = s.strip_prefix("set(").and_then(|r| r.strip_suffix(')')) {
            let elem = if is_camel(inner) { Type::Struct(inner.to_string()) } else { Type::from_dsl(inner)? };
            return Some(Type::set(elem));
        }
        if let Some(inner) = s.strip_prefix("result<").and_then(|r| r.strip_suffix('>')) {
            let (ok_s, err_s) = split_top_level_comma(inner)?;
            return Some(Type::result(Type::from_dsl(ok_s)?, Type::from_dsl(err_s)?));
        }
        if let Some(name) = s.strip_prefix("struct:") {
            return is_camel(name).then(|| Type::Struct(name.to_string()));
        }
        if let Some(name) = s.strip_prefix("enum:") {
            return is_camel(name).then(|| Type::TaggedEnum(name.to_string()));
        }
        if let Some(rest) = s.strip_prefix("newtype:") {
            let (name, sc) = rest.strip_suffix(')')?.split_once('(')?;
            return is_camel(name)
                .then(|| ScalarType::from_dsl(sc.trim()).map(|inner| Type::newtype(name, inner)))
                .flatten();
        }
        if let Some(name) = s.strip_prefix("ext<").and_then(|r| r.strip_suffix('>')) {
            return (!name.is_empty()).then(|| Type::Opaque(name.to_string()));
        }
        is_qualified_opaque(s).then(|| Type::Opaque(s.to_string()))
    }

    /// Owned Rust type for struct fields, locals, and return values.
    pub fn rust_type(&self) -> String {
        match self {
            Type::Scalar(s) => s.as_rust().to_string(),
            Type::List(inner) => format!("Vec<{}>", inner.rust_type()),
            Type::Opt(inner) => format!("Option<{}>", inner.rust_type()),
            Type::Map(val) => format!("std::collections::BTreeMap<String, {}>", val.rust_type()),
            Type::Set(elem) => format!("std::collections::BTreeSet<{}>", elem.rust_type()),
            Type::Result(ok, err) => format!("Result<{}, {}>", ok.rust_type(), err.rust_type()),
            Type::Struct(name) | Type::Opaque(name) | Type::TaggedEnum(name) | Type::Newtype { name, .. } => name.clone(),
            Type::Secret(k) => k.rust_type().to_string(),
            Type::Enum { scalar, .. } => scalar.as_rust().to_string(),
            Type::Nil | Type::Unit => "()".to_string(),
            Type::IntLit => "i64".to_string(),
        }
    }

    /// Borrowed/pass-by-value Rust parameter type for generated helper functions.
    pub fn rust_param_type(&self) -> String {
        match self {
            Type::Scalar(s) => s.rust_param_type().to_string(),
            Type::List(inner) => format!("&[{}]", inner.rust_type()),
            Type::Opt(inner) => match inner.as_ref() {
                Type::Scalar(ScalarType::String) => "Option<&str>".to_string(),
                Type::List(el) => format!("Option<&[{}]>", el.rust_type()),
                Type::Map(v) => format!("Option<&std::collections::BTreeMap<String, {}>>", v.rust_type()),
                Type::Set(e) => format!("Option<&std::collections::BTreeSet<{}>>", e.rust_type()),
                Type::Result(ok, err) => format!("Option<&Result<{}, {}>>", ok.rust_type(), err.rust_type()),
                Type::Opaque(n) if n == "Vec<u8>" => "Option<&[u8]>".to_string(),
                Type::Struct(name) | Type::Opaque(name) | Type::TaggedEnum(name) => format!("Option<&{name}>"),
                Type::Newtype { name, inner: ScalarType::String } => format!("Option<&{name}>"),
                Type::Secret(k) => format!("Option<&{}>", k.rust_type()),
                other => format!("Option<{}>", other.rust_type()),
            },
            Type::Map(val) => format!("&std::collections::BTreeMap<String, {}>", val.rust_type()),
            Type::Set(elem) => format!("&std::collections::BTreeSet<{}>", elem.rust_type()),
            Type::Result(ok, err) => format!("&Result<{}, {}>", ok.rust_type(), err.rust_type()),
            Type::Opaque(n) if n == "Vec<u8>" => "&[u8]".to_string(),
            Type::Struct(name) | Type::Opaque(name) | Type::TaggedEnum(name) => format!("&{name}"),
            Type::Newtype { name, inner } => if *inner == ScalarType::String { format!("&{name}") } else { name.clone() },
            Type::Secret(k) => format!("&{}", k.rust_type()),
            Type::Enum { scalar, .. } => scalar.rust_param_type().to_string(),
            Type::Nil | Type::Unit => "()".to_string(),
            Type::IntLit => "i64".to_string(),
        }
    }
}

/// Parser for helper parameter/return types (mirrors `R2rCore::Types::HELPER_TYPES`).
pub struct HelperType;

impl HelperType {
    pub fn from_dsl(s: &str) -> Option<Type> {
        if let Some(base) = s.strip_suffix('?') {
            let inner = Self::parse_non_opt(base)?;
            return Some(Type::opt(inner));
        }
        Self::parse_non_opt(s)
    }

    fn parse_non_opt(s: &str) -> Option<Type> {
        if let Some(scalar) = ScalarType::from_dsl(s) { return Some(Type::Scalar(scalar)); }
        match s {
            "string_list" => Some(Type::list(Type::string())),
            "i64_list" => Some(Type::list(Type::i64())),
            "f64_list" => Some(Type::list(Type::f64())),
            "json" => Some(Type::Opaque("R2rJson".to_string())),
            "json_list" => Some(Type::list(Type::Opaque("R2rJson".to_string()))),
            "regexp" | "Regexp" => Some(Type::Opaque("R2rRegex".to_string())),
            "Bytes" | "bytes" => Some(Type::Opaque("Vec<u8>".to_string())),
            "StringMatcher" | "string_matcher" => Some(Type::Opaque("R2rStringMatcher".to_string())),
            "fs_stat" | "FsStat" => Some(Type::Opaque("R2rFsStat".to_string())),
            "fs_entry" | "FsEntry" => Some(Type::Opaque("R2rFsEntry".to_string())),
            "secret_string" | "SecretString" => Some(Type::secret_string()),
            "secret_bytes" | "SecretBytes" => Some(Type::secret_bytes()),
            _ => None,
        }
    }
}

fn split_top_level_comma(s: &str) -> Option<(&str, &str)> {
    let (mut angle, mut paren) = (0usize, 0usize);
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b'<' => angle += 1,
            b'>' => angle = angle.checked_sub(1)?,
            b'(' => paren += 1,
            b')' => paren = paren.checked_sub(1)?,
            b',' if angle == 0 && paren == 0 => return Some((s[..idx].trim(), s[idx + 1..].trim())),
            _ => {}
        }
    }
    None
}

fn is_qualified_opaque(s: &str) -> bool {
    let mut parts = s.split("::");
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    is_camel_ident(first) && is_camel_ident(second)
}

fn is_camel_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_uppercase() && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Matches `/\A[a-z][a-z0-9_]*\z/`.
pub fn is_snake(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Matches [`is_snake`] with at most one trailing `?` (helper names like `skip_dir?`).
pub fn is_helper_name(s: &str) -> bool {
    match s.strip_suffix('?') {
        Some(base) => !base.contains('?') && is_snake(base),
        None => is_snake(s),
    }
}

/// Map a helper name to its emitted Rust identifier (`skip_dir?` -> `skip_dir_q`).
pub fn helper_rust_ident(name: &str) -> String {
    match name.strip_suffix('?') {
        Some(base) => format!("{base}_q"),
        None => name.to_string(),
    }
}

/// Map a Ruby local name to a safe Rust identifier (Rust keywords get a `r#`/`_rb_` prefix).
pub fn rust_local_ident(name: &str) -> String {
    if !is_rust_kw(name) {
        return name.to_string();
    }
    match name {
        "self" | "Self" | "super" | "crate" => format!("_rb_{name}"),
        _ => format!("r#{name}"),
    }
}

/// Matches `/\A[A-Z][A-Za-z0-9]*\z/`.
pub fn is_camel(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_uppercase() && bytes.all(|b| b.is_ascii_alphanumeric())
}

/// Matches `/\A\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\z/`.
pub fn is_semver(s: &str) -> bool {
    let (core, suffix) = match s.find(['-', '+']) {
        Some(idx) => (&s[..idx], Some(&s[idx + 1..])),
        None => (s, None),
    };
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let valid_num = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if !(valid_num(major) && valid_num(minor) && valid_num(patch)) {
        return false;
    }
    if let Some(suf) = suffix {
        if suf.is_empty()
            || !suf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return false;
        }
    }
    true
}

/// Returns true if `s` is a reserved Rust keyword.
pub fn is_rust_kw(s: &str) -> bool {
    RUST_KW.contains(&s)
}

/// Converts `snake_case` to `CamelCase`.
pub fn snake_to_camel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for part in s.split('_').filter(|p| !p.is_empty()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.extend(first.to_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out
}

/// Converts `CamelCase` (including acronyms like `HTTPServer`) to `snake_case`.
pub fn camel_to_snake(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len() + 4);
    for (i, &c) in chars.iter().enumerate() {
        if c.is_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
                if prev.is_lowercase() || prev.is_ascii_digit() || (prev.is_uppercase() && next_is_lower) {
                    out.push('_');
                }
            }
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_roundtrip() {
        let cases = [
            ("i32", ScalarType::I32, "i32", "i32"),
            ("i64", ScalarType::I64, "i64", "i64"),
            ("f64", ScalarType::F64, "f64", "f64"),
            ("bool", ScalarType::Bool, "bool", "bool"),
            ("string", ScalarType::String, "String", "&str"),
        ];
        for (dsl, sc, rust, param) in cases {
            assert_eq!(ScalarType::from_dsl(dsl), Some(sc));
            assert_eq!(sc.as_dsl(), dsl);
            assert_eq!(sc.as_rust(), rust);
            assert_eq!(sc.rust_param_type(), param);
        }
        assert_eq!(ScalarType::from_dsl("unknown"), None);
    }

    #[test]
    fn helper_types_parse() {
        assert_eq!(HelperType::from_dsl("string"), Some(Type::string()));
        assert_eq!(HelperType::from_dsl("i32"), Some(Type::i32()));
        assert_eq!(HelperType::from_dsl("i64"), Some(Type::i64()));
        assert_eq!(HelperType::from_dsl("f64"), Some(Type::f64()));
        assert_eq!(HelperType::from_dsl("bool"), Some(Type::bool()));
        assert_eq!(HelperType::from_dsl("string_list"), Some(Type::list(Type::string())));
        assert_eq!(HelperType::from_dsl("i64_list"), Some(Type::list(Type::i64())));
        assert_eq!(HelperType::from_dsl("f64_list"), Some(Type::list(Type::f64())));
        assert_eq!(HelperType::from_dsl("string?"), Some(Type::opt(Type::string())));
        assert_eq!(HelperType::from_dsl("i64_list?"), Some(Type::opt(Type::list(Type::i64()))));
        assert_eq!(HelperType::from_dsl("json"), Some(Type::Opaque("R2rJson".to_string())));
        assert_eq!(HelperType::from_dsl("json_list"), Some(Type::list(Type::Opaque("R2rJson".to_string()))));
        assert_eq!(HelperType::from_dsl("json?"), Some(Type::opt(Type::Opaque("R2rJson".to_string()))));
        assert_eq!(HelperType::from_dsl("string??"), None);
        assert_eq!(HelperType::from_dsl("map<i64>"), None);
    }

    #[test]
    fn composite_types_parse_and_render() {
        let t_map = Type::from_dsl("map<i64>").unwrap();
        assert_eq!(t_map, Type::map(Type::i64()));
        assert_eq!(t_map.rust_type(), "std::collections::BTreeMap<String, i64>");
        assert_eq!(t_map.rust_param_type(), "&std::collections::BTreeMap<String, i64>");

        let t_struct_list = Type::from_dsl("list<struct:Address>").unwrap();
        assert_eq!(t_struct_list, Type::list(Type::Struct("Address".to_string())));
        assert_eq!(t_struct_list.rust_type(), "Vec<Address>");
        assert_eq!(t_struct_list.rust_param_type(), "&[Address]");

        let t_ext_list = Type::from_dsl("list<ext<Html::Row>>").unwrap();
        assert_eq!(t_ext_list, Type::list(Type::Opaque("Html::Row".to_string())));
        assert_eq!(t_ext_list.rust_type(), "Vec<Html::Row>");

        let t_map_list = Type::from_dsl("list<map<string>>").unwrap();
        assert_eq!(t_map_list.rust_type(), "Vec<std::collections::BTreeMap<String, String>>");

        let t_opt_map = Type::from_dsl("opt<map<struct:Address>>").unwrap();
        assert_eq!(t_opt_map.rust_type(), "Option<std::collections::BTreeMap<String, Address>>");
        assert_eq!(t_opt_map.rust_param_type(), "Option<&std::collections::BTreeMap<String, Address>>");

        assert_eq!(Type::from_dsl("map(Address)"), Some(Type::map(Type::Struct("Address".to_string()))));
        assert_eq!(Type::from_dsl("list(Address)"), Some(Type::list(Type::Struct("Address".to_string()))));
        assert_eq!(Type::from_dsl("opt<opt<string>>"), None);

        let t_enum = Type::Enum {
            scalar: ScalarType::I32,
            name: "role".to_string(),
            values: vec!["admin".to_string(), "bot".to_string()],
        };
        assert_eq!(t_enum.rust_type(), "i32");
        assert_eq!(t_enum.scalar_of(), Some(ScalarType::I32));
        assert_eq!(Type::Unit.rust_type(), "()");
        assert_eq!(Type::IntLit.rust_type(), "i64");
    }

    #[test]
    fn validators_and_case_converters() {
        assert!(is_snake("foo_bar2") && is_snake("a"));
        assert!(!is_snake("Foo") && !is_snake("2foo") && !is_snake("_foo") && !is_snake("foo-bar"));
        assert!(is_camel("Address") && is_camel("HTTP2Server"));
        assert!(!is_camel("address") && !is_camel("Foo_Bar"));
        assert!(is_semver("0.1.0") && is_semver("1.2.3-rc.1") && is_semver("2.0.0+build.42"));
        assert!(!is_semver("1.2") && !is_semver("1.2.3-") && !is_semver("v1.2.3"));
        assert!(is_rust_kw("match") && is_rust_kw("Self") && is_rust_kw("yield") && !is_rust_kw("matches"));
        assert_eq!((snake_to_camel("foo_bar"), snake_to_camel("my_cli_2")), ("FooBar".into(), "MyCli2".into()));
        assert_eq!((camel_to_snake("FooBar"), camel_to_snake("HTTPServer"), camel_to_snake("Address")), ("foo_bar".into(), "http_server".into(), "address".into()));
        assert_eq!((helper_rust_ident("skip_dir?"), helper_rust_ident("plain")), ("skip_dir_q".into(), "plain".into()));
        assert!(is_helper_name("skip_dir?") && is_helper_name("plain") && !is_helper_name("two??") && !is_helper_name("Bad?"));
        assert_eq!((rust_local_ident("type"), rust_local_ident("match"), rust_local_ident("self"), rust_local_ident("plain")), ("r#type".into(), "r#match".into(), "_rb_self".into(), "plain".into()));
    }
}
