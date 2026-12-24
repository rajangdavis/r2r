use crate::types::{ScalarType, Type};
use serde::{Deserialize, Serialize};

pub mod methods;
pub use methods::*;

/// Payload shape for a variant of a tagged-union enum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnumPayload {
    Unit,
    Tuple(Vec<Type>),
    Struct(Vec<(String, Type)>),
}

/// Specification of a single variant in a [`TaggedEnumSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumVariantSpec {
    pub name: String,
    pub payload: EnumPayload,
}

impl EnumVariantSpec {
    pub fn unit(name: impl Into<String>) -> Self {
        Self { name: name.into(), payload: EnumPayload::Unit }
    }

    pub fn tuple(name: impl Into<String>, fields: Vec<Type>) -> Self {
        Self { name: name.into(), payload: EnumPayload::Tuple(fields) }
    }

    pub fn struct_variant(name: impl Into<String>, fields: Vec<(String, Type)>) -> Self {
        Self { name: name.into(), payload: EnumPayload::Struct(fields) }
    }
}

/// Specification of a Rust tagged-union enum (sum type with optional payloads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaggedEnumSpec {
    pub name: String,
    pub variants: Vec<EnumVariantSpec>,
}

impl TaggedEnumSpec {
    pub fn new(name: impl Into<String>, variants: Vec<EnumVariantSpec>) -> Self {
        Self { name: name.into(), variants }
    }

    pub fn find_variant(&self, name: &str) -> Option<&EnumVariantSpec> {
        self.variants.iter().find(|v| v.name == name)
    }

    pub fn variant_names(&self) -> Vec<&str> {
        self.variants.iter().map(|v| v.name.as_str()).collect()
    }

    pub fn contains_f64(&self) -> bool {
        self.variants.iter().any(|v| match &v.payload {
            EnumPayload::Unit => false,
            EnumPayload::Tuple(fields) => fields.iter().any(type_contains_f64),
            EnumPayload::Struct(fields) => fields.iter().any(|(_, ty)| type_contains_f64(ty)),
        })
    }
}

fn type_contains_f64(ty: &Type) -> bool {
    match ty {
        Type::Scalar(ScalarType::F64)
        | Type::Enum { scalar: ScalarType::F64, .. }
        | Type::Newtype { inner: ScalarType::F64, .. } => true,
        Type::List(inner) | Type::Opt(inner) | Type::Map(inner) | Type::Set(inner) => type_contains_f64(inner),
        Type::Result(ok, err) => type_contains_f64(ok) || type_contains_f64(err),
        _ => false,
    }
}

/// Emit a deterministic, warning-free Rust `pub enum` for `spec`.
pub fn emit_tagged_enum_rust(spec: &TaggedEnumSpec) -> String {
    let derive = if spec.contains_f64() {
        "#[derive(Debug, Clone, PartialEq)]"
    } else {
        "#[derive(Debug, Clone, PartialEq, Eq)]"
    };
    let mut lines = vec![derive.to_string(), format!("pub enum {} {{", spec.name)];
    for v in &spec.variants {
        match &v.payload {
            EnumPayload::Unit => lines.push(format!("    {},", v.name)),
            EnumPayload::Tuple(fields) => {
                let tys: Vec<String> = fields.iter().map(Type::rust_type).collect();
                lines.push(format!("    {}({}),", v.name, tys.join(", ")));
            }
            EnumPayload::Struct(fields) => {
                if fields.is_empty() {
                    lines.push(format!("    {} {{}},", v.name));
                } else {
                    let parts: Vec<String> = fields
                        .iter()
                        .map(|(n, ty)| format!("{n}: {}", ty.rust_type()))
                        .collect();
                    lines.push(format!("    {} {{ {} }},", v.name, parts.join(", ")));
                }
            }
        }
    }
    lines.push("}".to_string());
    lines.join("\n")
}

/// Specification of a refined scalar newtype with optional `NonZero*` niche packing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewtypeSpec {
    pub name: String,
    pub inner: ScalarType,
    pub min_i64: Option<i64>,
    pub max_i64: Option<i64>,
    pub min_f64: Option<f64>,
    pub max_f64: Option<f64>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub non_empty: bool,
    pub non_zero: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
}

impl NewtypeSpec {
    pub fn new(name: impl Into<String>, inner: ScalarType) -> Self {
        Self {
            name: name.into(),
            inner,
            min_i64: None,
            max_i64: None,
            min_f64: None,
            max_f64: None,
            min_length: None,
            max_length: None,
            non_empty: false,
            non_zero: false,
            pattern: None,
        }
    }

    pub fn with_min_i64(mut self, v: i64) -> Self { self.min_i64 = Some(v); self }
    pub fn with_max_i64(mut self, v: i64) -> Self { self.max_i64 = Some(v); self }
    pub fn with_min_f64(mut self, v: f64) -> Self { self.min_f64 = Some(v); self }
    pub fn with_max_f64(mut self, v: f64) -> Self { self.max_f64 = Some(v); self }
    pub fn with_min_length(mut self, v: usize) -> Self { self.min_length = Some(v); self }
    pub fn with_max_length(mut self, v: usize) -> Self { self.max_length = Some(v); self }
    pub fn with_non_empty(mut self, v: bool) -> Self { self.non_empty = v; self }
    pub fn with_non_zero(mut self, v: bool) -> Self { self.non_zero = v; self }
    pub fn with_pattern(mut self, p: impl Into<String>) -> Self { self.pattern = Some(p.into()); self }

    /// Returns `true` when the newtype representation can be niche-packed with `NonZero*`.
    pub fn uses_nonzero_niche(&self) -> bool {
        matches!(self.inner, ScalarType::I64 | ScalarType::I32)
            && (self.non_zero
                || self.min_i64.is_some_and(|m| m >= 1)
                || self.max_i64.is_some_and(|m| m <= -1))
    }

    /// Underlying Rust field type (uses `std::num::NonZero*` when niche-packed).
    pub fn rust_repr_type(&self) -> &'static str {
        if self.uses_nonzero_niche() {
            match self.inner {
                ScalarType::I64 => "std::num::NonZeroI64",
                ScalarType::I32 => "std::num::NonZeroI32",
                _ => unreachable!(),
            }
        } else {
            self.inner.as_rust()
        }
    }

    pub fn ty(&self) -> Type {
        Type::newtype(&self.name, self.inner)
    }
}

fn int_cmp_expr(inner: ScalarType, op: &str, bound: i64) -> String {
    match inner {
        ScalarType::I32 => match i32::try_from(bound) {
            Ok(b32) => format!("value {op} {b32}i32"),
            Err(_) => format!("(value as i64) {op} {bound}i64"),
        },
        _ => format!("value {op} {bound}i64"),
    }
}

/// Emit a deterministic, warning-free `#[repr(transparent)]` Rust newtype for `spec`.
pub fn emit_newtype_rust(spec: &NewtypeSpec) -> String {
    let name = &spec.name;
    let inner = spec.inner.as_rust();
    let repr = spec.rust_repr_type();
    let niche = spec.uses_nonzero_niche();
    let derive = match spec.inner {
        ScalarType::I32 | ScalarType::I64 | ScalarType::Bool => {
            "#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]"
        }
        ScalarType::F64 => "#[derive(Copy, Clone, Debug, PartialEq, PartialOrd)]",
        ScalarType::String => "#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]",
    };

    let mut lines = vec![
        "#[repr(transparent)]".to_string(),
        derive.to_string(),
        format!("pub struct {name}({repr});"),
        String::new(),
        format!("impl {name} {{"),
        format!("    pub fn new(value: {inner}) -> Result<Self, String> {{"),
    ];

    match spec.inner {
        ScalarType::I32 | ScalarType::I64 => {
            if let Some(min) = spec.min_i64 {
                lines.push(format!("        if {} {{", int_cmp_expr(spec.inner, "<", min)));
                lines.push(format!("            return Err(format!(\"{name}: value {{value}} must be >= {min}\"));"));
                lines.push("        }".to_string());
            }
            if let Some(max) = spec.max_i64 {
                lines.push(format!("        if {} {{", int_cmp_expr(spec.inner, ">", max)));
                lines.push(format!("            return Err(format!(\"{name}: value {{value}} must be <= {max}\"));"));
                lines.push("        }".to_string());
            }
            if niche {
                lines.push(format!("        let nz = {repr}::new(value)"));
                lines.push(format!("            .ok_or_else(|| \"{name}: value must be non-zero\".to_string())?;"));
                lines.push("        Ok(Self(nz))".to_string());
            } else {
                lines.push("        Ok(Self(value))".to_string());
            }
        }
        ScalarType::F64 => {
            if spec.min_f64.is_some() || spec.max_f64.is_some() || spec.non_zero {
                lines.push("        if value.is_nan() {".to_string());
                lines.push(format!("            return Err(\"{name}: value must not be NaN\".to_string());"));
                lines.push("        }".to_string());
            }
            if spec.non_zero {
                lines.push("        if value == 0.0f64 {".to_string());
                lines.push(format!("            return Err(\"{name}: value must be non-zero\".to_string());"));
                lines.push("        }".to_string());
            }
            if let Some(min) = spec.min_f64 {
                lines.push(format!(
                    "        if value < {} {{",
                    crate::emit_util::format_f64_lit(min)
                ));
                lines.push(format!("            return Err(format!(\"{name}: value {{value}} must be >= {min}\"));"));
                lines.push("        }".to_string());
            }
            if let Some(max) = spec.max_f64 {
                lines.push(format!(
                    "        if value > {} {{",
                    crate::emit_util::format_f64_lit(max)
                ));
                lines.push(format!("            return Err(format!(\"{name}: value {{value}} must be <= {max}\"));"));
                lines.push("        }".to_string());
            }
            lines.push("        Ok(Self(value))".to_string());
        }
        ScalarType::Bool => {
            lines.push("        Ok(Self(value))".to_string());
        }
        ScalarType::String => {
            if spec.non_empty {
                lines.push("        if value.is_empty() {".to_string());
                lines.push(format!("            return Err(\"{name}: value must not be empty\".to_string());"));
                lines.push("        }".to_string());
            }
            if spec.min_length.is_some() || spec.max_length.is_some() {
                lines.push("        let len = value.chars().count();".to_string());
            }
            if let Some(min_len) = spec.min_length {
                lines.push(format!("        if len < {min_len} {{"));
                lines.push(format!("            return Err(format!(\"{name}: length {{len}} must be >= {min_len}\"));"));
                lines.push("        }".to_string());
            }
            if let Some(max_len) = spec.max_length {
                lines.push(format!("        if len > {max_len} {{"));
                lines.push(format!("            return Err(format!(\"{name}: length {{len}} must be <= {max_len}\"));"));
                lines.push("        }".to_string());
            }
            lines.push("        Ok(Self(value))".to_string());
        }
    }
    lines.push("    }".to_string());
    lines.push(String::new());

    if spec.inner == ScalarType::String {
        if let Some(ref pat) = spec.pattern {
            lines.push(format!("    pub const PATTERN: &'static str = {pat:?};"));
            lines.push(String::new());
        }
        lines.push("    pub fn get(&self) -> String {".to_string());
        lines.push("        self.0.clone()".to_string());
        lines.push("    }".to_string());
        lines.push(String::new());
        lines.push("    pub fn as_str(&self) -> &str {".to_string());
        lines.push("        &self.0".to_string());
        lines.push("    }".to_string());
        lines.push(String::new());
        lines.push("    pub fn into_inner(self) -> String {".to_string());
        lines.push("        self.0".to_string());
        lines.push("    }".to_string());
    } else {
        let body = if niche { "self.0.get()" } else { "self.0" };
        lines.push(format!("    pub fn get(self) -> {inner} {{"));
        lines.push(format!("        {body}"));
        lines.push("    }".to_string());
        lines.push(String::new());
        lines.push(format!("    pub fn into_inner(self) -> {inner} {{"));
        lines.push(format!("        {body}"));
        lines.push("    }".to_string());
    }
    lines.push("}".to_string());
    lines.push(String::new());

    lines.push(format!("impl std::fmt::Display for {name} {{"));
    lines.push("    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {".to_string());
    lines.push("        std::fmt::Display::fmt(&self.0, f)".to_string());
    lines.push("    }".to_string());
    lines.push("}".to_string());
    lines.push(String::new());

    lines.push(format!("impl std::convert::TryFrom<{inner}> for {name} {{"));
    lines.push("    type Error = String;".to_string());
    lines.push(format!("    fn try_from(value: {inner}) -> Result<Self, String> {{"));
    lines.push("        Self::new(value)".to_string());
    lines.push("    }".to_string());
    lines.push("}".to_string());

    lines.join("\n")
}

/// Specification of a plain Rust struct lowered from `struct :Name do field ... end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructSpec {
    pub name: String,
    pub fields: Vec<(String, Type)>,
    pub line: usize,
}

impl StructSpec {
    pub fn field(&self, name: &str) -> Option<&Type> {
        self.fields.iter().find(|(f, _)| f == name).map(|(_, ty)| ty)
    }
}

/// Returns `true` when the Rust representation of `ty` implements `Default`.
pub fn type_supports_default(ty: &Type) -> bool {
    if matches!(ty, Type::Opaque(n) if n == "Vec<u8>") { return true; }
    !matches!(
        ty,
        Type::TaggedEnum(_) | Type::Result(_, _) | Type::Opaque(_) | Type::Secret(_)
    )
}

/// Emit a deterministic Rust `pub struct` for `spec`, conditionally deriving `Default`.
pub fn emit_struct_rust_with_default(spec: &StructSpec, derive_default: bool) -> String {
    let derive = if derive_default {
        "#[derive(Clone, Debug, Default, PartialEq)]"
    } else {
        "#[derive(Clone, Debug, PartialEq)]"
    };
    let mut lines = vec![derive.to_string(), format!("pub struct {} {{", spec.name)];
    for (name, ty) in &spec.fields {
        lines.push(format!("    pub {name}: {},", ty.rust_type()));
    }
    lines.push("}".to_string());
    lines.join("\n")
}

/// Emit a deterministic, `Default`-able Rust `pub struct` for `spec` when all fields support `Default`.
pub fn emit_struct_rust(spec: &StructSpec) -> String {
    let derive_default = spec.fields.iter().all(|(_, ty)| type_supports_default(ty));
    emit_struct_rust_with_default(spec, derive_default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_result_tagged_enum_newtype_parse_and_render() {
        let res = Type::from_dsl("result<i64, string>").unwrap();
        assert_eq!(res, Type::result(Type::i64(), Type::string()));
        assert!(res.is_result());
        assert_eq!(res.unwrap_result(), Some((&Type::i64(), &Type::string())));
        assert!(!res.is_copy_value());
        assert_eq!(res.rust_type(), "Result<i64, String>");
        assert_eq!(res.rust_param_type(), "&Result<i64, String>");
        assert_eq!(Type::opt(res.clone()).rust_param_type(), "Option<&Result<i64, String>>");

        let nested = Type::from_dsl("result<opt<list<i64>>, result<string, i32>>").unwrap();
        assert_eq!(nested.rust_type(), "Result<Option<Vec<i64>>, Result<String, i32>>");
        assert_eq!(Type::from_dsl("result<i64>"), None);
        assert_eq!(Type::from_dsl("result<i64, string, bool>"), None);

        let te = Type::from_dsl("enum:Event").unwrap();
        assert_eq!(te, Type::tagged_enum("Event"));
        assert!(!te.is_copy_value());
        assert_eq!(te.rust_type(), "Event");
        assert_eq!(te.rust_param_type(), "&Event");
        assert_eq!(Type::opt(te).rust_param_type(), "Option<&Event>");
        assert_eq!(Type::from_dsl("enum:bad_name"), None);

        let port = Type::from_dsl("newtype:Port(i32)").unwrap();
        assert_eq!(port, Type::newtype("Port", ScalarType::I32));
        assert!(port.is_copy_value());
        assert_eq!(port.scalar_of(), None);
        assert_eq!(port.rust_type(), "Port");
        assert_eq!(port.rust_param_type(), "Port");
        assert_eq!(Type::opt(port).rust_param_type(), "Option<Port>");

        let uname = Type::from_dsl("newtype:Username(string)").unwrap();
        assert!(!uname.is_copy_value());
        assert_eq!(uname.scalar_of(), None);
        assert_eq!(uname.rust_type(), "Username");
        assert_eq!(uname.rust_param_type(), "&Username");
        assert_eq!(Type::opt(uname).rust_param_type(), "Option<&Username>");
        assert_eq!(Type::from_dsl("newtype:port(i32)"), None);
        assert_eq!(Type::from_dsl("newtype:Port(bad)"), None);
    }

    #[test]
    fn nonzero_niche_detection() {
        let port = NewtypeSpec::new("Port", ScalarType::I32).with_min_i64(1).with_max_i64(65535);
        assert!(port.uses_nonzero_niche());
        assert_eq!(port.rust_repr_type(), "std::num::NonZeroI32");
        assert_eq!(port.ty(), Type::newtype("Port", ScalarType::I32));

        let uid = NewtypeSpec::new("UserId", ScalarType::I64).with_non_zero(true);
        assert!(uid.uses_nonzero_niche());
        assert_eq!(uid.rust_repr_type(), "std::num::NonZeroI64");

        let neg = NewtypeSpec::new("NegIdx", ScalarType::I64).with_max_i64(-1);
        assert!(neg.uses_nonzero_niche());
        assert_eq!(neg.rust_repr_type(), "std::num::NonZeroI64");

        let zero_ok = NewtypeSpec::new("Count", ScalarType::I64).with_min_i64(0);
        assert!(!zero_ok.uses_nonzero_niche());
        assert_eq!(zero_ok.rust_repr_type(), "i64");

        let flt = NewtypeSpec::new("Ratio", ScalarType::F64).with_non_zero(true);
        assert!(!flt.uses_nonzero_niche());
        assert_eq!(flt.rust_repr_type(), "f64");
    }

    #[test]
    fn emit_newtypes_niche_f64_and_string() {
        let port = NewtypeSpec::new("Port", ScalarType::I32).with_min_i64(1).with_max_i64(65535);
        let port_rs = emit_newtype_rust(&port);
        assert!(port_rs.contains("#[repr(transparent)]"));
        assert!(port_rs.contains("pub struct Port(std::num::NonZeroI32);"));
        assert!(port_rs.contains("if value < 1i32"));
        assert!(port_rs.contains("if value > 65535i32"));
        assert!(port_rs.contains("std::num::NonZeroI32::new(value)"));
        assert!(port_rs.contains("pub fn get(self) -> i32"));
        assert!(port_rs.contains("self.0.get()"));
        assert!(port_rs.contains("impl std::fmt::Display for Port"));
        assert!(port_rs.contains("impl std::convert::TryFrom<i32> for Port"));

        let uid = NewtypeSpec::new("UserId", ScalarType::I64).with_non_zero(true);
        let uid_rs = emit_newtype_rust(&uid);
        assert!(uid_rs.contains("pub struct UserId(std::num::NonZeroI64);"));
        assert!(uid_rs.contains("std::num::NonZeroI64::new(value)"));

        let ratio = NewtypeSpec::new("Ratio", ScalarType::F64).with_min_f64(0.0).with_max_f64(1.0);
        let ratio_rs = emit_newtype_rust(&ratio);
        assert!(ratio_rs.contains("#[derive(Copy, Clone, Debug, PartialEq, PartialOrd)]"));
        assert!(ratio_rs.contains("if value.is_nan()"));
        assert!(ratio_rs.contains("if value < 0.0f64"));
        assert!(ratio_rs.contains("if value > 1.0f64"));
        assert!(ratio_rs.contains("pub fn into_inner(self) -> f64"));

        let nan_bound = NewtypeSpec::new("EdgeF64", ScalarType::F64)
            .with_min_f64(f64::NAN)
            .with_max_f64(f64::INFINITY);
        let nan_rs = emit_newtype_rust(&nan_bound);
        assert!(nan_rs.contains("if value < f64::NAN"));
        assert!(nan_rs.contains("if value > f64::INFINITY"));
        assert!(!nan_rs.contains("NaN.0f64"));

        let uname = NewtypeSpec::new("Username", ScalarType::String)
            .with_non_empty(true)
            .with_min_length(3)
            .with_max_length(32)
            .with_pattern("^[a-z0-9_]+$");
        let uname_rs = emit_newtype_rust(&uname);
        assert_eq!(uname.pattern.as_deref(), Some("^[a-z0-9_]+$"));
        assert!(uname_rs.contains("pub const PATTERN: &'static str = \"^[a-z0-9_]+$\";"));
        assert!(uname_rs.contains("#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]"));
        assert!(uname_rs.contains("pub struct Username(String);"));
        assert!(uname_rs.contains("if value.is_empty()"));
        assert!(uname_rs.contains("if len < 3"));
        assert!(uname_rs.contains("if len > 32"));
        assert!(uname_rs.contains("pub fn get(&self) -> String"));
        assert!(uname_rs.contains("pub fn as_str(&self) -> &str"));
        assert!(uname_rs.contains("pub fn into_inner(self) -> String"));
    }

    #[test]
    fn emit_tagged_enum_with_and_without_f64() {
        let ev = TaggedEnumSpec::new(
            "Event",
            vec![
                EnumVariantSpec::unit("Quit"),
                EnumVariantSpec::tuple("Tick", vec![Type::i64()]),
                EnumVariantSpec::struct_variant(
                    "Resize",
                    vec![("w".into(), Type::i64()), ("h".into(), Type::i64())],
                ),
            ],
        );
        assert_eq!(ev.variant_names(), vec!["Quit", "Tick", "Resize"]);
        assert!(ev.find_variant("Tick").is_some());
        assert!(ev.find_variant("Missing").is_none());
        assert!(!ev.contains_f64());
        let rs = emit_tagged_enum_rust(&ev);
        assert_eq!(
            rs,
            "#[derive(Debug, Clone, PartialEq, Eq)]\npub enum Event {\n    Quit,\n    Tick(i64),\n    Resize { w: i64, h: i64 },\n}"
        );

        let metric = TaggedEnumSpec::new(
            "Metric",
            vec![
                EnumVariantSpec::tuple("Gauge", vec![Type::opt(Type::f64())]),
                EnumVariantSpec::unit("Empty"),
            ],
        );
        assert!(metric.contains_f64());
        let m_rs = emit_tagged_enum_rust(&metric);
        assert!(m_rs.starts_with("#[derive(Debug, Clone, PartialEq)]\npub enum Metric {"));
        assert!(m_rs.contains("    Gauge(Option<f64>),"));
    }

    #[test]
    fn struct_conditional_default_derive() {
        assert!(!type_supports_default(&Type::tagged_enum("Op")));
        assert!(type_supports_default(&Type::opt(Type::tagged_enum("Op"))));
        assert!(type_supports_default(&Type::list(Type::tagged_enum("Op"))));
        assert!(!type_supports_default(&Type::result(Type::i64(), Type::string())));
        assert!(!type_supports_default(&Type::Opaque("Conn".into())));
        assert!(!type_supports_default(&Type::secret_string()));

        let opt_spec = StructSpec {
            name: "OptHolder".into(),
            fields: vec![("op".into(), Type::opt(Type::tagged_enum("Op")))],
            line: 1,
        };
        assert!(emit_struct_rust(&opt_spec).starts_with("#[derive(Clone, Debug, Default, PartialEq)]"));

        let bare_spec = StructSpec {
            name: "BareHolder".into(),
            fields: vec![("op".into(), Type::tagged_enum("Op"))],
            line: 1,
        };
        assert!(emit_struct_rust(&bare_spec).starts_with("#[derive(Clone, Debug, PartialEq)]\npub struct BareHolder"));
    }
}
