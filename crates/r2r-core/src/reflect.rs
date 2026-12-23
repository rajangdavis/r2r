use serde::{Deserialize, Serialize};
use std::fmt::{self, Write as _};

/// Schema version stamped into every emitted [`ReflectionTable`].
pub const REFLECTION_SCHEMA_VERSION: u32 = 1;

/// Static effect capability summary for an entrypoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Pure,
    Fallible,
    Async,
    Extern,
    Io,
    DbRead,
    DbWrite,
    Net,
    Clock,
    Elicit,
    Crypto,
    Proc,
    Secret,
    ConstantTime,
}

impl Effect {
    /// Parses a DSL effect identifier (e.g. `"pure"`, `"io"`, `"crypto"`, `"proc"`).
    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "pure" => Some(Effect::Pure),
            "fallible" => Some(Effect::Fallible),
            "async" => Some(Effect::Async),
            "extern" => Some(Effect::Extern),
            "io" => Some(Effect::Io),
            "db_read" => Some(Effect::DbRead),
            "db_write" => Some(Effect::DbWrite),
            "net" => Some(Effect::Net),
            "clock" => Some(Effect::Clock),
            "elicit" => Some(Effect::Elicit),
            "crypto" => Some(Effect::Crypto),
            "proc" => Some(Effect::Proc),
            "secret" => Some(Effect::Secret),
            "constant_time" => Some(Effect::ConstantTime),
            _ => None,
        }
    }

    /// Returns `true` for external/capability side effects.
    pub fn is_side_effect(self) -> bool {
        matches!(
            self,
            Effect::Io
                | Effect::DbRead
                | Effect::DbWrite
                | Effect::Net
                | Effect::Clock
                | Effect::Elicit
                | Effect::Crypto
                | Effect::Proc
                | Effect::Extern
        )
    }

    /// Converts this effect into its compact `r2r-zero` bitmask representation
    /// (`Effect::Pure` maps to `EffectMask::EMPTY`).
    pub const fn to_mask(self) -> r2r_zero::EffectMask {
        match self {
            Effect::Pure => r2r_zero::EffectMask::EMPTY,
            Effect::Fallible => r2r_zero::EffectMask::FALLIBLE,
            Effect::Async => r2r_zero::EffectMask::ASYNC,
            Effect::Extern => r2r_zero::EffectMask::EXTERN,
            Effect::Io => r2r_zero::EffectMask::IO,
            Effect::DbRead => r2r_zero::EffectMask::DB_READ,
            Effect::DbWrite => r2r_zero::EffectMask::DB_WRITE,
            Effect::Net => r2r_zero::EffectMask::NET,
            Effect::Clock => r2r_zero::EffectMask::CLOCK,
            Effect::Elicit => r2r_zero::EffectMask::ELICIT,
            Effect::Crypto => r2r_zero::EffectMask::CRYPTO,
            Effect::Proc => r2r_zero::EffectMask::PROC,
            Effect::Secret => r2r_zero::EffectMask::SECRET,
            Effect::ConstantTime => r2r_zero::EffectMask::CONSTANT_TIME,
        }
    }

    /// Returns `true` for non-deterministic/external side effects forbidden inside
    /// deterministic `r2r-laws` property verification.
    pub fn is_impure_for_law(self) -> bool {
        self.to_mask().is_impure_for_law()
    }
}

impl fmt::Display for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Effect::Pure => "pure",
            Effect::Fallible => "fallible",
            Effect::Async => "async",
            Effect::Extern => "extern",
            Effect::Io => "io",
            Effect::DbRead => "db_read",
            Effect::DbWrite => "db_write",
            Effect::Net => "net",
            Effect::Clock => "clock",
            Effect::Elicit => "elicit",
            Effect::Crypto => "crypto",
            Effect::Proc => "proc",
            Effect::Secret => "secret",
            Effect::ConstantTime => "constant_time",
        };
        f.write_str(s)
    }
}

/// Summary of validation constraints attached to a reflected field.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ConstraintSummary {
    pub min: Option<String>,
    pub max: Option<String>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub pattern: Option<String>,
    pub enum_values: Option<Vec<String>>,
    pub min_items: Option<usize>,
    pub max_items: Option<usize>,
}

/// Reflected field belonging to a [`ReflectType`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReflectField {
    pub name: String,
    pub kind: String,
    pub dsl_type: String,
    pub rust_type: String,
    pub optional: bool,
    pub constraints: ConstraintSummary,
}

/// Reflected data type declared in a DSL compilation unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReflectType {
    pub name: String,
    pub kind: String,
    pub line: usize,
    pub fields: Vec<ReflectField>,
}

/// Reflected callable entrypoint (command, tool, route, etc.).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReflectEntrypoint {
    pub name: String,
    pub kind: String,
    pub line: usize,
    pub input_type: Option<String>,
    pub return_type: String,
    pub effects: Vec<Effect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_effects: Option<Vec<Effect>>,
    pub fallible: bool,
    pub uses_async: bool,
}

/// Reflected helper function declared in the DSL unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReflectHelper {
    pub name: String,
    pub line: usize,
    pub params: Vec<String>,
    pub return_type: String,
    pub fallible: bool,
    pub used_in_runtime: bool,
    pub used_in_laws: bool,
    #[serde(default)]
    pub effects: Vec<Effect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_effects: Option<Vec<Effect>>,
}

/// Reflected external Rust function binding (`rust_fn`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReflectExtern {
    pub name: String,
    pub line: usize,
    pub params: Vec<String>,
    pub return_type: String,
    pub fallible: bool,
    #[serde(default)]
    pub effects: Vec<Effect>,
}

/// Reflected external crate dependency (`rust_crate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflectCrate {
    pub name: String,
    pub version: String,
}

/// Reflected verification law or property test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReflectLaw {
    pub name: String,
    pub line: usize,
    pub forall: Option<String>,
    pub cases: u32,
    pub is_property: bool,
    #[serde(default)]
    pub target_effects: Vec<Effect>,
}

/// Optional compile-time resource budget targets declared by a compilation unit.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResourceBudget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_binary_kb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rss_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_p99_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sram_budget_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dram_budget_bytes: Option<u64>,
}

impl ResourceBudget {
    /// Renders a deterministic, comma-separated summary of configured limits.
    pub fn format_summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(kb) = self.max_binary_kb {
            parts.push(format!("max_binary_kb={kb}"));
        }
        if let Some(mb) = self.max_rss_mb {
            parts.push(format!("max_rss_mb={mb}"));
        }
        if let Some(ms) = self.max_p99_ms {
            parts.push(format!("max_p99_ms={ms}"));
        }
        if let Some(bytes) = self.sram_budget_bytes {
            parts.push(format!("sram_budget_bytes={bytes}"));
        }
        if let Some(bytes) = self.dram_budget_bytes {
            parts.push(format!("dram_budget_bytes={bytes}"));
        }
        if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join(", ")
        }
    }
}

/// Compiler-wide domain-neutral reflection table for a single compilation unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReflectionTable {
    pub schema_version: u32,
    #[serde(alias = "dialect")]
    pub compiler: String,
    pub domain: String,
    pub root_keyword: String,
    pub unit_name: String,
    pub version: String,
    pub source: String,
    pub pure_dsl: bool,
    #[serde(default)]
    pub fips_strict: bool,
    #[serde(default)]
    pub pqc_strict: bool,
    pub rust_items_count: usize,
    pub types: Vec<ReflectType>,
    pub entrypoints: Vec<ReflectEntrypoint>,
    pub helpers: Vec<ReflectHelper>,
    pub externs: Vec<ReflectExtern>,
    pub crates: Vec<ReflectCrate>,
    pub laws: Vec<ReflectLaw>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_budget: Option<ResourceBudget>,
    pub schema_fp: String,
}

fn format_effect_list(effects: &[Effect]) -> String {
    if effects.is_empty() {
        "none".to_string()
    } else {
        effects
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl ReflectionTable {
    /// Computes a deterministic 128-bit dual-FNV-1a fingerprint over the canonical
    /// JSON representation (excluding `schema_fp` itself).
    pub fn compute_schema_fp(&self) -> String {
        let mut canonical = self.clone();
        canonical.schema_fp.clear();
        let json = serde_json::to_string(&canonical).unwrap_or_default();
        let bytes = json.as_bytes();
        let h1 = r2r_zero::wire::fnv1a_64(0xcbf2_9ce4_8422_2325, bytes);
        let len_bytes = (bytes.len() as u64).to_le_bytes();
        let mut h2_hasher = r2r_zero::wire::Fnv1a64::new(0x8422_2325_cbf2_9ce4);
        h2_hasher.update(b"r2r1:");
        h2_hasher.update(&len_bytes);
        h2_hasher.update_rev(bytes);
        let h2 = h2_hasher.finish();
        format!("r2r1:{h1:016x}{h2:016x}")
    }

    /// Computes and populates `self.schema_fp`, returning the updated table.
    pub fn with_computed_fp(mut self) -> Self {
        self.schema_fp = self.compute_schema_fp();
        self
    }

    /// Renders a clean human-readable summary of the reflection table.
    pub fn format_text(&self) -> String {
        let mut out = String::new();
        let unit = if self.unit_name.is_empty() {
            "<unnamed>"
        } else {
            &self.unit_name
        };
        let ver = if self.version.is_empty() {
            "-"
        } else {
            &self.version
        };
        let _ = writeln!(
            out,
            "unit: {unit} (version: {ver}) [compiler: {}, domain: {}, root: {}]",
            self.compiler, self.domain, self.root_keyword
        );
        let _ = writeln!(out, "source: {}", self.source);
        let _ = writeln!(
            out,
            "schema_fp: {} (v{}, pure_dsl={}, fips_strict={}, pqc_strict={}, rust_items={})",
            self.schema_fp,
            self.schema_version,
            self.pure_dsl,
            self.fips_strict,
            self.pqc_strict,
            self.rust_items_count
        );
        let _ = writeln!(
            out,
            "counts: {} types, {} entrypoints, {} helpers, {} externs, {} crates, {} laws",
            self.types.len(),
            self.entrypoints.len(),
            self.helpers.len(),
            self.externs.len(),
            self.crates.len(),
            self.laws.len()
        );
        if let Some(budget) = &self.resource_budget {
            let _ = writeln!(out, "budget: {}", budget.format_summary());
        }

        if !self.types.is_empty() {
            let _ = writeln!(out, "types:");
            for ty in &self.types {
                let _ = writeln!(
                    out,
                    "  - {} ({}, line {}, {} fields)",
                    ty.name,
                    ty.kind,
                    ty.line,
                    ty.fields.len()
                );
            }
        }
        if !self.entrypoints.is_empty() {
            let _ = writeln!(out, "entrypoints:");
            for ep in &self.entrypoints {
                let effects = format_effect_list(&ep.effects);
                let input = ep.input_type.as_deref().unwrap_or("()");
                let declared = match &ep.declared_effects {
                    Some(decl) => format!(" [declared: {}]", format_effect_list(decl)),
                    None => String::new(),
                };
                let _ = writeln!(
                    out,
                    "  - {} ({}, line {}): {} -> {} [effects: {}]{declared}",
                    ep.name, ep.kind, ep.line, input, ep.return_type, effects
                );
            }
        }
        if !self.helpers.is_empty() {
            let _ = writeln!(out, "helpers:");
            for h in &self.helpers {
                let effects = if h.effects.is_empty() {
                    String::new()
                } else {
                    format!(" [effects: {}]", format_effect_list(&h.effects))
                };
                let declared = match &h.declared_effects {
                    Some(decl) => format!(" [declared: {}]", format_effect_list(decl)),
                    None => String::new(),
                };
                let _ = writeln!(
                    out,
                    "  - {}({}) -> {} (line {}, fallible={}){effects}{declared}",
                    h.name,
                    h.params.join(", "),
                    h.return_type,
                    h.line,
                    h.fallible
                );
            }
        }
        if !self.externs.is_empty() {
            let _ = writeln!(out, "externs:");
            for ex in &self.externs {
                let _ = writeln!(
                    out,
                    "  - {}({}) -> {} (line {}, fallible={})",
                    ex.name,
                    ex.params.join(", "),
                    ex.return_type,
                    ex.line,
                    ex.fallible
                );
            }
        }
        if !self.crates.is_empty() {
            let _ = writeln!(out, "crates:");
            for cr in &self.crates {
                let _ = writeln!(out, "  - {} {}", cr.name, cr.version);
            }
        }
        if !self.laws.is_empty() {
            let _ = writeln!(out, "laws:");
            for law in &self.laws {
                let target = law.forall.as_deref().unwrap_or("-");
                let kind = if law.is_property { "property" } else { "unit" };
                let _ = writeln!(
                    out,
                    "  - {} ({kind}, line {}, forall={target}, cases={})",
                    law.name, law.line, law.cases
                );
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_table() -> ReflectionTable {
        ReflectionTable {
            schema_version: REFLECTION_SCHEMA_VERSION,
            compiler: "r2r-clap".to_string(),
            domain: "terminal".to_string(),
            root_keyword: "cli".to_string(),
            unit_name: "calc".to_string(),
            version: "0.1.0".to_string(),
            source: "calc.rbst".to_string(),
            pure_dsl: true,
            fips_strict: false,
            pqc_strict: false,
            rust_items_count: 0,
            types: vec![ReflectType {
                name: "AddInput".to_string(),
                kind: "command_args".to_string(),
                line: 3,
                fields: vec![ReflectField {
                    name: "lhs".to_string(),
                    kind: "arg".to_string(),
                    dsl_type: "i64".to_string(),
                    rust_type: "i64".to_string(),
                    optional: false,
                    constraints: ConstraintSummary {
                        min: Some("0".to_string()),
                        ..ConstraintSummary::default()
                    },
                }],
            }],
            entrypoints: vec![ReflectEntrypoint {
                name: "add".to_string(),
                kind: "command".to_string(),
                line: 2,
                input_type: Some("AddInput".to_string()),
                return_type: "i64".to_string(),
                effects: vec![Effect::Pure],
                declared_effects: None,
                fallible: false,
                uses_async: false,
            }],
            helpers: vec![ReflectHelper {
                name: "sum2".to_string(),
                line: 10,
                params: vec!["a: i64".to_string(), "b: i64".to_string()],
                return_type: "i64".to_string(),
                fallible: false,
                used_in_runtime: true,
                used_in_laws: true,
                effects: vec![Effect::Pure],
                declared_effects: None,
            }],
            externs: Vec::new(),
            crates: Vec::new(),
            laws: vec![ReflectLaw {
                name: "add_commutes".to_string(),
                line: 15,
                forall: Some("AddInput".to_string()),
                cases: 64,
                is_property: true,
                target_effects: Vec::new(),
            }],
            resource_budget: None,
            schema_fp: String::new(),
        }
        .with_computed_fp()
    }

    #[test]
    fn schema_fp_is_deterministic_and_sensitive_to_changes() {
        let t1 = sample_table();
        let t2 = sample_table();
        assert!(t1.schema_fp.starts_with("r2r1:"));
        assert_eq!(t1.schema_fp.len(), 5 + 32);
        assert_eq!(t1.schema_fp, t2.schema_fp);
        // Recomputing with an already-populated schema_fp yields the exact same value.
        assert_eq!(t1.compute_schema_fp(), t1.schema_fp);

        let mut field_changed = sample_table();
        field_changed.types[0].fields[0].optional = true;
        assert_ne!(field_changed.compute_schema_fp(), t1.schema_fp);

        let mut ep_changed = sample_table();
        ep_changed.entrypoints[0].effects.push(Effect::Io);
        assert_ne!(ep_changed.compute_schema_fp(), t1.schema_fp);
    }

    #[test]
    fn json_roundtrip_and_format_text() {
        let table = sample_table();
        let json = serde_json::to_string(&table).unwrap();
        let decoded: ReflectionTable = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, table);

        let text = table.format_text();
        assert!(text.contains("unit: calc (version: 0.1.0)"));
        assert!(text.contains(&table.schema_fp));
        assert!(text.contains("AddInput"));
        assert!(text.contains("add (command, line 2): AddInput -> i64 [effects: pure]"));
        assert!(text.contains("sum2(a: i64, b: i64) -> i64"));
        assert!(text.contains("fips_strict=false"));
        assert!(text.contains("pqc_strict=false"));
        assert!(text.contains("add_commutes (property, line 15, forall=AddInput, cases=64)"));
    }

    #[test]
    fn fips_strict_changes_schema_fp_and_serde_defaults_false() {
        let base = sample_table();
        let mut strict = sample_table();
        strict.fips_strict = true;
        strict = strict.with_computed_fp();
        assert_ne!(strict.schema_fp, base.schema_fp);
        assert!(strict.format_text().contains("fips_strict=true"));

        // Verify #[serde(default)] accepts legacy JSON lacking fips_strict.
        let mut val: serde_json::Value = serde_json::to_value(&base).unwrap();
        val.as_object_mut().unwrap().remove("fips_strict");
        let decoded: ReflectionTable = serde_json::from_value(val).unwrap();
        assert!(!decoded.fips_strict);
    }

    #[test]
    fn pqc_strict_changes_schema_fp_and_serde_defaults_false() {
        let base = sample_table();
        let mut strict = sample_table();
        strict.pqc_strict = true;
        strict = strict.with_computed_fp();
        assert_ne!(strict.schema_fp, base.schema_fp);
        assert!(strict.format_text().contains("pqc_strict=true"));

        // Verify #[serde(default)] accepts legacy JSON lacking pqc_strict.
        let mut val: serde_json::Value = serde_json::to_value(&base).unwrap();
        val.as_object_mut().unwrap().remove("pqc_strict");
        let decoded: ReflectionTable = serde_json::from_value(val).unwrap();
        assert!(!decoded.pqc_strict);
    }
}
