#![forbid(unsafe_code)]

//! Causal provenance chain linking canonical narrow-waist IR digests,
//! Tier-0 / law evaluation witnesses, schema evolution checks, and static IR
//! performance notices without introducing a circular dependency on `r2r-ir`.

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Severity level for static narrow-waist IR performance and hygiene notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IrNoticeSeverity {
    Info,
    Warning,
}

impl IrNoticeSeverity {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Info => "info", Self::Warning => "warning" }
    }
}

impl std::fmt::Display for IrNoticeSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic static performance or hygiene notice produced over narrow-waist IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrPerfNotice {
    pub code: String,
    pub severity: IrNoticeSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    pub message: String,
    pub suggestion: String,
}

/// Causal provenance witness connecting canonical IR digests, evaluation results,
/// schema evolution severity, and static IR performance notices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalProvenance {
    pub spec_ir_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ir_sha384: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval_suite_digest: Option<String>,
    #[serde(default)]
    pub laws_declared_count: u64,
    pub laws_executed_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_diff_severity: Option<String>,
    pub stale_eval: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub perf_notices: Vec<IrPerfNotice>,
}

/// Returns `true` (fail-closed) when evaluation results are stale, missing, or vacuous:
/// empty `spec_ir_digest`, `laws_executed_count == 0`, absent/empty `eval_suite_digest`,
/// or digest mismatch against `spec_ir_digest`.
pub fn check_stale_eval(spec_ir_digest: &str, eval_suite_digest: Option<&str>, laws_executed_count: u64) -> bool {
    if spec_ir_digest.is_empty() || laws_executed_count == 0 {
        return true;
    }
    match eval_suite_digest {
        Some(eval_digest) if !eval_digest.is_empty() => eval_digest != spec_ir_digest,
        _ => true,
    }
}

impl CausalProvenance {
    /// Constructs a [`CausalProvenance`] and derives `stale_eval` via [`check_stale_eval`].
    pub fn new(
        spec_ir_digest: impl Into<String>,
        ir_sha384: Option<String>,
        eval_suite_digest: Option<String>,
        laws_executed_count: u64,
        schema_diff_severity: Option<String>,
        perf_notices: Vec<IrPerfNotice>,
    ) -> Self {
        let spec_ir_digest = spec_ir_digest.into();
        let stale_eval = check_stale_eval(&spec_ir_digest, eval_suite_digest.as_deref(), laws_executed_count);
        Self {
            spec_ir_digest,
            ir_sha384,
            eval_suite_digest,
            laws_declared_count: laws_executed_count,
            laws_executed_count,
            schema_diff_severity,
            stale_eval,
            perf_notices,
        }
    }

    /// Sets the number of laws declared by the compiled unit.
    pub fn with_laws_declared(mut self, laws_declared_count: u64) -> Self {
        self.laws_declared_count = laws_declared_count;
        self
    }

    /// Recomputes whether this provenance record is stale or vacuous.
    pub fn is_stale_eval(&self) -> bool {
        check_stale_eval(&self.spec_ir_digest, self.eval_suite_digest.as_deref(), self.laws_executed_count)
    }

    /// Appends a deterministic plain-text provenance summary to `out`.
    pub fn format_text(&self, out: &mut String) {
        let _ = write!(out, "provenance: spec_ir_digest={}, laws_executed={}, stale_eval={}", self.spec_ir_digest, self.laws_executed_count, self.stale_eval);
        if self.laws_declared_count > 0 && self.laws_declared_count != self.laws_executed_count {
            let _ = write!(out, ", laws_declared={}", self.laws_declared_count);
        }
        if let Some(sha384) = &self.ir_sha384 { let _ = write!(out, ", ir_sha384={sha384}"); }
        if let Some(eval_digest) = &self.eval_suite_digest { let _ = write!(out, ", eval_suite_digest={eval_digest}"); }
        if let Some(diff) = &self.schema_diff_severity { let _ = write!(out, ", schema_diff_severity={diff}"); }
        out.push('\n');
        if !self.perf_notices.is_empty() {
            let _ = writeln!(out, "perf_notices ({}):", self.perf_notices.len());
            for n in &self.perf_notices {
                match &n.function {
                    Some(f) => { let _ = writeln!(out, "  - [{}] {} (fn {f}): {} -> {}", n.severity, n.code, n.message, n.suggestion); }
                    None => { let _ = writeln!(out, "  - [{}] {}: {} -> {}", n.severity, n.code, n.message, n.suggestion); }
                }
            }
        }
    }

    /// Appends a deterministic capability-receipt provenance section to `out`.
    pub fn format_receipt(&self, out: &mut String) {
        let _ = write!(out, "Provenance: spec_ir={} | eval_laws={} | stale_eval={}", self.spec_ir_digest, self.laws_executed_count, self.stale_eval);
        if self.laws_declared_count > 0 && self.laws_declared_count != self.laws_executed_count {
            let _ = write!(out, " | laws_declared={}", self.laws_declared_count);
        }
        if let Some(diff) = &self.schema_diff_severity { let _ = write!(out, " | schema_diff={diff}"); }
        out.push('\n');
        if !self.perf_notices.is_empty() {
            let _ = writeln!(out, "IR perf notices ({}):", self.perf_notices.len());
            for n in &self.perf_notices {
                match &n.function {
                    Some(f) => { let _ = writeln!(out, "  - [{}] {} ({f}): {}", n.severity, n.code, n.message); }
                    None => { let _ = writeln!(out, "  - [{}] {}: {}", n.severity, n.code, n.message); }
                }
            }
        }
    }
}

/// Formats optional manifest IR digests and provenance for `BuildManifest::format_text`.
pub fn format_manifest_provenance_text(
    ir_sha256: Option<&str>,
    ir_sha384: Option<&str>,
    provenance: Option<&CausalProvenance>,
    out: &mut String,
) {
    if let Some(sha256) = ir_sha256 { let _ = writeln!(out, "ir_sha256: {sha256}"); }
    if let Some(sha384) = ir_sha384 { let _ = writeln!(out, "ir_sha384: {sha384}"); }
    if let Some(prov) = provenance { prov.format_text(out); }
}

/// Formats optional manifest IR digests and provenance for `BuildManifest::format_receipt`.
pub fn format_manifest_provenance_receipt(
    ir_sha256: Option<&str>,
    ir_sha384: Option<&str>,
    provenance: Option<&CausalProvenance>,
    out: &mut String,
) {
    if ir_sha256.is_some() || ir_sha384.is_some() {
        let _ = writeln!(out, "IR digests: sha256:{} | sha384:{}", ir_sha256.unwrap_or("-"), ir_sha384.unwrap_or("-"));
    }
    if let Some(prov) = provenance { prov.format_receipt(out); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::CompiledUnit;
    use crate::invariants::CompilePolicy;
    use crate::manifest::BuildManifest;
    use crate::profile::Profiler;
    use crate::reflect::{ReflectionTable, REFLECTION_SCHEMA_VERSION};
    use std::collections::BTreeMap;

    fn minimal_unit() -> CompiledUnit {
        let mut files = BTreeMap::new();
        files.insert("src/main.rs".to_string(), "fn main() {}\n".to_string());
        let reflection = ReflectionTable {
            schema_version: REFLECTION_SCHEMA_VERSION, compiler: "r2r-clap".into(), domain: "terminal".into(),
            root_keyword: "cli".into(), unit_name: "prov_demo".into(), version: "0.1.0".into(), source: "demo.rbst".into(),
            pure_dsl: true, fips_strict: false, pqc_strict: false, rust_items_count: 0, types: Vec::new(),
            entrypoints: Vec::new(), helpers: Vec::new(), externs: Vec::new(), crates: Vec::new(), laws: Vec::new(),
            resource_budget: None, schema_fp: String::new(),
        }.with_computed_fp();
        let profile = Profiler::new("demo.rbst", 32).finish("r2r-clap", 1, 1);
        CompiledUnit { reflection, files, binary_files: BTreeMap::new(), profile, ir_sha256: None, ir_sha384: None, provenance: None }
    }

    #[test]
    fn check_stale_eval_detects_vacuous_missing_and_mismatched_digests() {
        assert!(!check_stale_eval("sha256:abc", Some("sha256:abc"), 3));
        assert!(check_stale_eval("sha256:abc", Some("sha256:def"), 3));
        assert!(check_stale_eval("sha256:abc", None, 3));
        assert!(check_stale_eval("sha256:abc", Some(""), 3));
        assert!(check_stale_eval("sha256:abc", Some("sha256:abc"), 0));
        assert!(check_stale_eval("", Some(""), 3));
    }

    #[test]
    fn manifest_omits_provenance_when_none_and_roundtrips_when_present() {
        let m_plain = BuildManifest::from_unit(&minimal_unit(), &CompilePolicy::default(), &[]);
        let json_plain = m_plain.to_json_pretty().unwrap();
        assert!(!json_plain.contains("ir_sha256") && !json_plain.contains("ir_sha384") && !json_plain.contains("provenance"));
        assert_eq!(serde_json::from_str::<BuildManifest>(&json_plain).unwrap(), m_plain);

        let prov = CausalProvenance::new(
            "deadbeef", Some("384digest".into()), Some("deadbeef".into()), 4, Some("additive".into()),
            vec![IrPerfNotice {
                code: "P-IR-UNUSED-CAP".into(), severity: IrNoticeSeverity::Warning,
                function: Some("handle".into()), message: "unused capability clock::now".into(),
                suggestion: "remove unused capability".into(),
            }],
        );
        assert!(!prov.stale_eval && !prov.is_stale_eval());
        let with_prov = minimal_unit().with_ir_provenance(Some("deadbeef".into()), Some("384digest".into()), Some(prov.clone()));
        let m_prov = BuildManifest::from_unit(&with_prov, &CompilePolicy::default(), &[]);
        let decoded: BuildManifest = serde_json::from_str(&m_prov.to_json_pretty().unwrap()).unwrap();
        assert_eq!(decoded, m_prov);
        assert_eq!(decoded.provenance.as_ref(), Some(&prov));

        let text = m_prov.format_text();
        assert!(text.contains("ir_sha256: deadbeef") && text.contains("ir_sha384: 384digest"));
        assert!(text.contains("provenance: spec_ir_digest=deadbeef, laws_executed=4, stale_eval=false") && text.contains("P-IR-UNUSED-CAP"));
        let receipt = m_prov.format_receipt();
        assert!(receipt.contains("IR digests: sha256:deadbeef | sha384:384digest"));
        assert!(receipt.contains("Provenance: spec_ir=deadbeef | eval_laws=4 | stale_eval=false") && receipt.contains("P-IR-UNUSED-CAP"));
    }

    #[test]
    fn laws_declared_count_preserves_stale_eval_and_legacy_json_compat() {
        let prov = CausalProvenance::new(
            "sha256:ir",
            None,
            Some("sha256:ir".into()),
            0,
            None,
            Vec::new(),
        )
        .with_laws_declared(3);
        assert_eq!(prov.laws_declared_count, 3);
        assert_eq!(prov.laws_executed_count, 0);
        assert!(prov.stale_eval && prov.is_stale_eval());

        let json = serde_json::to_string(&prov).unwrap();
        let decoded: CausalProvenance = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, prov);

        let mut text = String::new();
        prov.format_text(&mut text);
        assert!(text.contains("laws_declared=3"));
        let mut receipt = String::new();
        prov.format_receipt(&mut receipt);
        assert!(receipt.contains("laws_declared=3"));

        let legacy_json = r#"{"spec_ir_digest":"abc","laws_executed_count":2,"stale_eval":false}"#;
        let legacy: CausalProvenance = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.laws_declared_count, 0);
        assert_eq!(legacy.laws_executed_count, 2);
    }
}
