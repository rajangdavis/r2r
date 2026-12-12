//! Intermediate representation for `laws "unit" do ... end` verification units.

use crate::emit_util::to_snake_case;
use crate::type_defs::{NewtypeSpec, StructSpec, TaggedEnumSpec};
use crate::types::{helper_rust_ident, is_rust_kw, ScalarType, Type};
use r2r_laws::FieldBounds;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Honest Lean 4 / `cargo-anneal` verification classification for a `def`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tier", content = "reason", rename_all = "snake_case")]
pub enum AnnealEligibility {
    /// Pure, non-fallible scalar function (`i32 | i64 | bool`), zero heap/float/refs.
    V1Scalar,
    /// Non-fallible `#![no_std]` function over scalar-only structs or fixed layouts.
    V2Memory,
    /// Verified by Proptest + Kani only; never falsely claimed for Lean 4.
    ProptestKaniOnly(String),
}

impl AnnealEligibility {
    pub fn is_v1(&self) -> bool { matches!(self, Self::V1Scalar) }
    pub fn is_v2(&self) -> bool { matches!(self, Self::V2Memory) }
    pub fn is_lean_eligible(&self) -> bool { matches!(self, Self::V1Scalar | Self::V2Memory) }
    pub fn label(&self) -> &'static str {
        match self {
            Self::V1Scalar => "v1_scalar",
            Self::V2Memory => "v2_memory",
            Self::ProptestKaniOnly(_) => "proptest_kani_only",
        }
    }
    pub fn reason(&self) -> Option<&str> {
        match self { Self::ProptestKaniOnly(r) => Some(r.as_str()), _ => None }
    }
}

/// One typed Ruby `def` lowered through `r2r_core::BodyCompiler`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawsFnIr {
    pub name: String,
    pub rust_name: String,
    pub params: Vec<(String, Type)>,
    pub returns: Type,
    pub doc: Vec<String>,
    pub line: usize,
    pub body_code: String,
    pub fallible: bool,
    pub checked_ops: BTreeSet<String>,
    pub regexes: Vec<(String, String)>,
    pub used_helpers: BTreeSet<String>,
    pub stdlib_runtime: BTreeSet<String>,
    pub eligibility: AnnealEligibility,
}

impl LawsFnIr {
    /// Returns `true` when this function can be exported as a zero-`unsafe` C-ABI shim.
    pub fn is_c_abi_scalar(&self) -> bool {
        !self.fallible
            && self.params.iter().all(|(_, ty)| is_c_abi_scalar_type(ty))
            && is_c_abi_scalar_type(&self.returns)
    }

    /// Rust return type string (wrapping in `Result<_, String>` when fallible).
    pub fn return_rust_type(&self) -> String {
        let base = self.returns.rust_type();
        if self.fallible && !matches!(self.returns, Type::Result(_, _)) {
            format!("Result<{base}, String>")
        } else {
            base
        }
    }
}

/// Quantified parameter of a property `law`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LawParamIr {
    pub name: String,
    pub ty: Type,
    pub bounds: FieldBounds,
}

/// One property or example `law` lowered through `r2r_core::BodyCompiler`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LawsLawIr {
    pub name: String,
    pub line: usize,
    pub params: Vec<LawParamIr>,
    /// Set when declared as `law :name, forall: :StructName do |p| ... end`.
    pub forall_struct: Option<(String, String)>,
    pub cases: u32,
    pub is_property: bool,
    pub body_code: String,
    pub fallible: bool,
    pub checked_ops: BTreeSet<String>,
    pub regexes: Vec<(String, String)>,
    pub used_helpers: BTreeSet<String>,
    pub stdlib_runtime: BTreeSet<String>,
}

/// Complete lowered IR for a `laws "unit" do ... end` compilation unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LawsUnitIr {
    pub name: String,
    pub crate_name: String,
    pub version: String,
    pub source_path: String,
    pub structs: Vec<StructSpec>,
    pub tagged_enums: Vec<TaggedEnumSpec>,
    pub newtypes: Vec<NewtypeSpec>,
    pub fns: Vec<LawsFnIr>,
    pub laws: Vec<LawsLawIr>,
}

impl LawsUnitIr {
    pub fn fn_checked_ops(&self) -> BTreeSet<String> {
        self.fns.iter().flat_map(|f| f.checked_ops.iter().cloned()).collect()
    }
    pub fn law_only_checked_ops(&self) -> BTreeSet<String> {
        let fn_ops = self.fn_checked_ops();
        self.laws.iter().flat_map(|l| l.checked_ops.iter()).filter(|op| !fn_ops.contains(*op)).cloned().collect()
    }
    pub fn all_stdlib_runtime(&self) -> BTreeSet<String> {
        self.fns.iter().flat_map(|f| f.stdlib_runtime.iter().cloned())
            .chain(self.laws.iter().flat_map(|l| l.stdlib_runtime.iter().cloned()))
            .collect()
    }
    pub fn all_regexes(&self) -> Vec<(String, String)> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for (k, pat) in self.fns.iter().flat_map(|f| f.regexes.iter()).chain(self.laws.iter().flat_map(|l| l.regexes.iter())) {
            if seen.insert(k.clone()) { out.push((k.clone(), pat.clone())); }
        }
        out
    }
    pub fn all_used_helpers(&self) -> BTreeSet<String> {
        self.fns.iter().flat_map(|f| f.used_helpers.iter().cloned())
            .chain(self.laws.iter().flat_map(|l| l.used_helpers.iter().cloned()))
            .collect()
    }
    pub fn has_c_abi_exports(&self) -> bool { self.fns.iter().any(LawsFnIr::is_c_abi_scalar) }
    pub fn has_property_laws(&self) -> bool { self.laws.iter().any(|l| l.is_property) }
    pub fn find_struct(&self, name: &str) -> Option<&StructSpec> { self.structs.iter().find(|s| s.name == name) }
}

/// Returns `true` when `ty` is a C-ABI safe scalar (`i32 | i64 | f64 | bool`).
pub fn is_c_abi_scalar_type(ty: &Type) -> bool {
    matches!(ty, Type::Scalar(ScalarType::I32 | ScalarType::I64 | ScalarType::F64 | ScalarType::Bool))
}

/// Returns `true` when `spec` has >=1 field and every field is a non-float Lean scalar.
pub fn is_scalar_only_struct(spec: &StructSpec) -> bool {
    !spec.fields.is_empty()
        && spec.fields.iter().all(|(_, ty)| matches!(ty, Type::Scalar(ScalarType::I32 | ScalarType::I64 | ScalarType::Bool)))
}

/// Sanitize a unit name into a valid Rust crate identifier.
pub fn crate_ident(name: &str) -> String {
    let mut s = to_snake_case(name);
    if s.is_empty() || s.as_bytes()[0].is_ascii_digit() || is_rust_kw(&s) {
        s = format!("laws_{s}");
    }
    s
}

/// Convert a snake/kebab identifier into UpperCamelCase.
pub fn to_camel_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for part in s.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| !p.is_empty()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for c in chars { out.push(c.to_ascii_lowercase()); }
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() { format!("Laws{out}") } else { out }
}

/// Map a Ruby `def` name to its Rust `fn` identifier.
pub fn fn_rust_ident(name: &str) -> String {
    let base = helper_rust_ident(name);
    if is_rust_kw(&base) { format!("r#{base}") } else { base }
}
