use crate::domain::CompiledUnit;
use crate::effects::{crypto_capability_symbols, summarize_unit_effects};
use crate::fips::cargo_audit::audit_fips_packages;
use crate::fips::{sha256_hex, CargoLockGraph, FipsCryptoAudit};
use crate::invariants::CompilePolicy;
use crate::pqc::cargo_audit::audit_pqc_packages;
use crate::pqc::{sha384_hex, PqcCryptoAudit};
use crate::provenance::{format_manifest_provenance_receipt, format_manifest_provenance_text, CausalProvenance};
use crate::reflect::{Effect, ReflectCrate, ResourceBudget};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Schema version stamped into every emitted [`BuildManifest`].
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Effective compilation policy snapshot captured in a [`BuildManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestPolicy {
    pub pure_dsl: bool,
    pub fips_strict: bool,
    #[serde(default)]
    pub pqc_strict: bool,
    pub forbid_vacuous_laws: bool,
}

pub use r2r_laws::{AnnealLedger, KaniLedger, LawsWitness, PccLedger, Tier0Ledger};

/// Integrity digest for a single emitted build artifact (v1 `sha256` plus
/// algorithm-tagged multi-digests for long-term crypto-agility).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDigest {
    pub path: String,
    pub bytes: usize,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub digests: BTreeMap<String, String>,
}

/// Deterministic, timestamp-free proof-carrying build manifest for a compiled unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildManifest {
    pub manifest_version: u32,
    pub r2r_version: String,
    #[serde(alias = "dialect")]
    pub compiler: String,
    pub domain: String,
    pub root_keyword: String,
    pub unit_name: String,
    pub unit_version: String,
    pub source: String,
    pub schema_fp: String,
    pub policy: ManifestPolicy,
    pub invariants_passed: Vec<String>,
    pub laws_witness: LawsWitness,
    pub crates: Vec<ReflectCrate>,
    pub lockfile_present: bool,
    pub lockfile_audit: Option<FipsCryptoAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_lockfile_audit: Option<PqcCryptoAudit>,
    #[serde(default)]
    pub unit_effects: Vec<Effect>,
    #[serde(default)]
    pub crypto_symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_budget: Option<ResourceBudget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ir_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ir_sha384: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<CausalProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcc_ledger: Option<PccLedger>,
    pub artifacts: Vec<ArtifactDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
}

impl BuildManifest {
    /// Builds a deterministic [`BuildManifest`] from a [`CompiledUnit`], the effective
    /// [`CompilePolicy`], and the names of the invariant passes that succeeded.
    pub fn from_unit(unit: &CompiledUnit, policy: &CompilePolicy, passes: &[&str]) -> Self {
        let refl = &unit.reflection;
        let total_laws = refl.laws.len();
        let property_laws = refl.laws.iter().filter(|l| l.is_property).count();
        let total_cases: u64 = refl.laws.iter().map(|l| u64::from(l.cases)).sum();
        let non_vacuous = property_laws > 0
            && refl.laws.iter().filter(|l| l.is_property).all(|l| l.cases > 0);

        let pqc_strict = policy.pqc_strict || refl.pqc_strict;
        let lock_packages = unit.files.get("Cargo.lock").map(|lock| {
            let graph = CargoLockGraph::parse(lock);
            let toml = unit.files.get("Cargo.toml").map(String::as_str);
            match toml {
                Some(t) => graph.runtime_closure(&[t]),
                None => graph.all_packages(),
            }
        });
        let lockfile_audit = lock_packages.as_deref().map(audit_fips_packages);
        let pqc_lockfile_audit = if pqc_strict {
            lock_packages.as_deref().map(audit_pqc_packages)
        } else {
            None
        };
        let lockfile_present = lockfile_audit.is_some();

        let mut all_artifacts: BTreeMap<&str, &[u8]> = BTreeMap::new();
        for (path, bytes) in &unit.binary_files {
            all_artifacts.insert(path.as_str(), bytes.as_slice());
        }
        for (path, content) in &unit.files {
            all_artifacts.insert(path.as_str(), content.as_bytes());
        }
        let artifacts = all_artifacts
            .into_iter()
            .map(|(path, bytes)| {
                let sha256 = sha256_hex(bytes);
                let sha384 = sha384_hex(bytes);
                let mut digests = BTreeMap::new();
                digests.insert("sha256".to_string(), sha256.clone());
                digests.insert("sha384".to_string(), sha384);
                ArtifactDigest {
                    path: path.to_string(),
                    bytes: bytes.len(),
                    sha256,
                    digests,
                }
            })
            .collect();

        Self {
            manifest_version: MANIFEST_SCHEMA_VERSION,
            r2r_version: env!("CARGO_PKG_VERSION").to_string(),
            compiler: refl.compiler.clone(),
            domain: refl.domain.clone(),
            root_keyword: refl.root_keyword.clone(),
            unit_name: refl.unit_name.clone(),
            unit_version: refl.version.clone(),
            source: refl.source.clone(),
            schema_fp: refl.schema_fp.clone(),
            policy: ManifestPolicy {
                pure_dsl: policy.forbid_rust_escape || refl.pure_dsl,
                fips_strict: policy.fips_strict || refl.fips_strict,
                pqc_strict,
                forbid_vacuous_laws: policy.forbid_vacuous_laws,
            },
            invariants_passed: passes.iter().map(|p| (*p).to_string()).collect(),
            laws_witness: LawsWitness {
                total_laws,
                property_laws,
                total_cases,
                non_vacuous,
            },
            crates: refl.crates.clone(),
            lockfile_present,
            lockfile_audit,
            pqc_lockfile_audit,
            unit_effects: summarize_unit_effects(refl),
            crypto_symbols: crypto_capability_symbols(refl),
            resource_budget: refl.resource_budget.clone(),
            ir_sha256: unit.ir_sha256.clone(),
            ir_sha384: unit.ir_sha384.clone(),
            provenance: unit.provenance.clone(),
            pcc_ledger: None,
            artifacts,
            manifest_sha256: None,
        }
        .seal_digest()
    }

    /// Attaches a Proof-Carrying Code ledger, rendering it in text and HTML receipts.
    pub fn with_pcc_ledger(mut self, ledger: PccLedger) -> Self {
        self.pcc_ledger = Some(ledger);
        self.seal_digest()
    }

    /// Computes canonical SHA-256 over the manifest with `manifest_sha256` cleared.
    pub fn compute_self_digest(&self) -> String {
        let mut c = self.clone();
        c.manifest_sha256 = None;
        sha256_hex(&serde_json::to_vec(&c).unwrap_or_default())
    }

    /// Seals `manifest_sha256` with the canonical self-digest.
    pub fn seal_digest(mut self) -> Self {
        self.manifest_sha256 = Some(self.compute_self_digest());
        self
    }

    /// Fails closed if `manifest_sha256` is absent or mismatches the canonical self-digest.
    pub fn verify_self_digest(&self) -> Result<(), String> {
        let Some(got) = self.manifest_sha256.as_deref() else {
            return Err("manifest_sha256 is missing".to_string());
        };
        let expected = self.compute_self_digest();
        if got != expected {
            return Err(format!("manifest_sha256 mismatch: expected {expected}, got {got}"));
        }
        Ok(())
    }

    /// Serializes the manifest as deterministic pretty-printed JSON with a trailing newline.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        let mut json = serde_json::to_string_pretty(self)?;
        json.push('\n');
        Ok(json)
    }

    /// Renders a concise human-readable summary of the proof-carrying build manifest.
    pub fn format_text(&self) -> String {
        let mut out = String::new();
        let unit = if self.unit_name.is_empty() { "<unnamed>" } else { &self.unit_name };
        let ver = if self.unit_version.is_empty() { "-" } else { &self.unit_version };
        let _ = writeln!(out, "unit: {unit} (version: {ver}) [compiler: {}, domain: {}, root: {}]", self.compiler, self.domain, self.root_keyword);
        let _ = writeln!(out, "source: {}", self.source);
        let _ = writeln!(out, "manifest: v{} (r2r {})", self.manifest_version, self.r2r_version);
        let _ = writeln!(out, "schema_fp: {}", self.schema_fp);
        let _ = writeln!(out, "policy: pure_dsl={}, fips_strict={}, pqc_strict={}, forbid_vacuous_laws={}", self.policy.pure_dsl, self.policy.fips_strict, self.policy.pqc_strict, self.policy.forbid_vacuous_laws);
        let inv = if self.invariants_passed.is_empty() { "none".to_string() } else { self.invariants_passed.join(", ") };
        let _ = writeln!(out, "invariants_passed: {inv}");
        let _ = writeln!(out, "laws_witness: {} total, {} property, {} cases, non_vacuous={}", self.laws_witness.total_laws, self.laws_witness.property_laws, self.laws_witness.total_cases, self.laws_witness.non_vacuous);
        if let Some(audit) = &self.lockfile_audit {
            let providers = if audit.approved_providers.is_empty() { "none".to_string() } else { audit.approved_providers.join(", ") };
            let _ = writeln!(out, "lockfile_audit: passed={}, packages_scanned={}, approved_providers=[{providers}], violations={}", audit.passed, audit.packages_scanned, audit.violations.len());
        } else {
            let _ = writeln!(out, "lockfile_audit: none (lockfile_present=false)");
        }
        if let Some(pqc_audit) = &self.pqc_lockfile_audit {
            let providers = if pqc_audit.approved_providers.is_empty() { "none".to_string() } else { pqc_audit.approved_providers.join(", ") };
            let _ = writeln!(out, "pqc_lockfile_audit: passed={}, packages_scanned={}, approved_providers=[{providers}], violations={}", pqc_audit.passed, pqc_audit.packages_scanned, pqc_audit.violations.len());
        }
        if let Some(budget) = &self.resource_budget {
            let _ = writeln!(out, "budget: {}", budget.format_summary());
        }
        format_manifest_provenance_text(self.ir_sha256.as_deref(), self.ir_sha384.as_deref(), self.provenance.as_ref(), &mut out);
        let _ = writeln!(out, "artifacts ({}):", self.artifacts.len());
        for art in &self.artifacts {
            let _ = writeln!(out, "  - {} ({} bytes, sha256={})", art.path, art.bytes, art.sha256);
        }
        out
    }

    /// Renders a 1-page, plain-language verifiable capability receipt directly from this manifest.
    pub fn format_receipt(&self) -> String {
        let mut out = String::new();
        let unit = if self.unit_name.is_empty() { "<unnamed>" } else { &self.unit_name };
        let ver = if self.unit_version.is_empty() { "-" } else { &self.unit_version };
        let effs: Vec<Effect> = if self.unit_effects.is_empty() {
            vec![Effect::Pure]
        } else {
            self.unit_effects.clone()
        };
        let is_pure = effs.len() == 1 && effs[0] == Effect::Pure;
        let unverified = !self.policy.pure_dsl || effs.contains(&Effect::Extern);
        let flag = |present: bool| if present { "YES" } else if unverified { "UNVERIFIED" } else { "NO" };

        let _ = writeln!(out, "=== r2r Verifiable Capability Receipt ===");
        let _ = writeln!(
            out,
            "Unit: {unit} v{ver} [compiler: {}, domain: {}, root: {}]",
            self.compiler, self.domain, self.root_keyword
        );
        let _ = writeln!(
            out,
            "Source: {} | Schema FP: {} | Compiler: r2r {}",
            self.source, self.schema_fp, self.r2r_version
        );
        if is_pure && self.policy.pure_dsl {
            let _ = writeln!(
                out,
                "Capabilities: pure (no network, no filesystem I/O, no DB writes, no external Rust escapes)"
            );
        } else if is_pure {
            let _ = writeln!(
                out,
                "Capabilities: pure (DSL effects only; unvetted Rust escapes unrestricted)"
            );
        } else {
            let list = effs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
            let _ = writeln!(out, "Capabilities: {list}");
        }
        let escapes = if self.policy.pure_dsl { "0" } else { "unrestricted" };
        let _ = writeln!(
            out,
            "Guarantees: network: {}, filesystem_io: {}, db_write: {}, crypto: {}, proc: {}, unvetted_rust_escapes: {escapes}",
            flag(effs.contains(&Effect::Net)),
            flag(effs.contains(&Effect::Io)),
            flag(effs.contains(&Effect::DbWrite)),
            flag(effs.contains(&Effect::Crypto)),
            flag(effs.contains(&Effect::Proc))
        );
        let passes = if self.invariants_passed.is_empty() {
            "none".to_string()
        } else {
            self.invariants_passed.join(", ")
        };
        let _ = writeln!(
            out,
            "Verification: {} law(s) ({} property, {} cases, non_vacuous={}) | passes: [{passes}]",
            self.laws_witness.total_laws,
            self.laws_witness.property_laws,
            self.laws_witness.total_cases,
            self.laws_witness.non_vacuous
        );
        let fips_s = if self.policy.fips_strict { "strict" } else { "off" };
        let pqc_s = if self.policy.pqc_strict { "strict" } else { "off" };
        let _ = writeln!(out, "Compliance: FIPS 140-3: {fips_s} | CNSA 2.0 PQC: {pqc_s}");
        if !self.crypto_symbols.is_empty() {
            let _ = writeln!(out, "Crypto symbols: {}", self.crypto_symbols.join(", "));
        }
        if let Some(audit) = &self.lockfile_audit {
            let _ = writeln!(
                out,
                "Lockfile audit: passed={} (packages={}, violations={})",
                audit.passed, audit.packages_scanned, audit.violations.len()
            );
        } else {
            let _ = writeln!(out, "Lockfile audit: absent");
        }
        if let Some(pqc_audit) = &self.pqc_lockfile_audit {
            let _ = writeln!(
                out,
                "PQC lockfile audit: passed={} (packages={}, violations={})",
                pqc_audit.passed, pqc_audit.packages_scanned, pqc_audit.violations.len()
            );
        }
        if let Some(budget) = &self.resource_budget {
            let _ = writeln!(out, "Budget: {}", budget.format_summary());
        }
        format_manifest_provenance_receipt(self.ir_sha256.as_deref(), self.ir_sha384.as_deref(), self.provenance.as_ref(), &mut out);
        if let Some(ledger) = &self.pcc_ledger {
            out.push_str(&ledger.format_text());
        }
        let _ = writeln!(out, "Artifacts ({}):", self.artifacts.len());
        for art in &self.artifacts {
            let _ = writeln!(out, "  - {} ({} B) sha256:{}", art.path, art.bytes, art.sha256);
        }
        out
    }

    /// Renders a deterministic, zero-JS, print-ready HTML5 verifiable capability receipt.
    pub fn format_receipt_html(&self) -> String {
        crate::receipt_html::render(self)
    }

    /// Verifies that `actual_files` matches every emitted artifact recorded in this manifest
    /// (no missing files, no size/SHA-256 mismatches, and no unexpected extra files).
    pub fn verify_artifacts(&self, actual_files: &BTreeMap<String, String>) -> Result<(), Vec<String>> {
        let mut mismatches = Vec::new();
        let mut expected_paths = BTreeSet::new();
        for art in &self.artifacts {
            expected_paths.insert(art.path.as_str());
            match actual_files.get(&art.path) {
                None => mismatches.push(format!(
                    "missing artifact `{}` (expected {} bytes, sha256={})",
                    art.path, art.bytes, art.sha256
                )),
                Some(content) => {
                    if content.len() != art.bytes {
                        mismatches.push(format!(
                            "size mismatch for `{}`: expected {} bytes, got {} bytes",
                            art.path, art.bytes, content.len()
                        ));
                    }
                    let actual_sha = sha256_hex(content.as_bytes());
                    if actual_sha != art.sha256 {
                        mismatches.push(format!(
                            "sha256 mismatch for `{}`: expected {}, got {}",
                            art.path, art.sha256, actual_sha
                        ));
                    }
                    for (alg, expected) in &art.digests {
                        match alg.as_str() {
                            "sha256" => {
                                if actual_sha != *expected {
                                    mismatches.push(format!(
                                        "digests.sha256 mismatch for `{}`: expected {expected}, got {actual_sha}",
                                        art.path
                                    ));
                                }
                            }
                            "sha384" => {
                                let actual_384 = sha384_hex(content.as_bytes());
                                if actual_384 != *expected {
                                    mismatches.push(format!(
                                        "digests.sha384 mismatch for `{}`: expected {expected}, got {actual_384}",
                                        art.path
                                    ));
                                }
                            }
                            other => mismatches.push(format!(
                                "unsupported digest algorithm `{other}` for `{}`",
                                art.path
                            )),
                        }
                    }
                }
            }
        }
        for path in actual_files.keys() {
            if !expected_paths.contains(path.as_str()) {
                mismatches.push(format!("unexpected artifact `{path}` not recorded in manifest"));
            }
        }
        if mismatches.is_empty() {
            Ok(())
        } else {
            Err(mismatches)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Profiler;
    use crate::reflect::{ReflectLaw, ReflectionTable, REFLECTION_SCHEMA_VERSION};

    fn sample_unit(with_lockfile: bool, vacuous_prop: bool) -> CompiledUnit {
        let mut files = BTreeMap::new();
        files.insert(
            "Cargo.toml".to_string(),
            "[package]\nname = \"demo\"\n".to_string(),
        );
        files.insert("src/main.rs".to_string(), "fn main() {}\n".to_string());
        if with_lockfile {
            files.insert(
                "Cargo.lock".to_string(),
                "[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.12.0\"\n".to_string(),
            );
        }

        let reflection = ReflectionTable {
            schema_version: REFLECTION_SCHEMA_VERSION,
            compiler: "r2r-clap".to_string(),
            domain: "terminal".to_string(),
            root_keyword: "cli".to_string(),
            unit_name: "demo".to_string(),
            version: "0.2.0".to_string(),
            source: "demo.rbst".to_string(),
            pure_dsl: false,
            fips_strict: false,
            pqc_strict: false,
            rust_items_count: 0,
            types: Vec::new(),
            entrypoints: Vec::new(),
            helpers: Vec::new(),
            externs: Vec::new(),
            crates: vec![ReflectCrate {
                name: "aws-lc-rs".to_string(),
                version: "1".to_string(),
            }],
            laws: vec![
                ReflectLaw {
                    name: "unit_check".to_string(),
                    line: 10,
                    forall: None,
                    cases: 1,
                    is_property: false,
                    target_effects: Vec::new(),
                },
                ReflectLaw {
                    name: "prop_check".to_string(),
                    line: 15,
                    forall: Some("Input".to_string()),
                    cases: if vacuous_prop { 0 } else { 64 },
                    is_property: true,
                    target_effects: Vec::new(),
                },
            ],
            resource_budget: None,
            schema_fp: String::new(),
        }
        .with_computed_fp();

        let profile = Profiler::new("demo.rbst", 128).finish("r2r-clap", files.len(), 4);

        CompiledUnit { reflection, files, binary_files: BTreeMap::new(), profile, ir_sha256: None, ir_sha384: None, provenance: None }
    }

    #[test]
    fn manifest_is_deterministic_audits_lockfile_and_hashes_artifacts() {
        let unit = sample_unit(true, false);
        let policy = CompilePolicy { forbid_rust_escape: true, forbid_vacuous_laws: true, forbid_impure_laws: true, fips_strict: true, pqc_strict: false, release: false };
        let passes = &["duplicate_symbols", "vacuous_laws", "rust_escape_policy", "emitted_artifact_safety", "fips_strict"];

        let m1 = BuildManifest::from_unit(&unit, &policy, passes);
        let m2 = BuildManifest::from_unit(&unit, &policy, passes);
        assert_eq!(m1, m2);
        assert_eq!(m1.to_json_pretty().unwrap(), m2.to_json_pretty().unwrap());

        assert_eq!(m1.manifest_version, MANIFEST_SCHEMA_VERSION);
        assert!(m1.policy.pure_dsl);
        assert!(m1.policy.fips_strict);
        assert!(m1.policy.forbid_vacuous_laws);
        assert_eq!(m1.laws_witness.total_laws, 2);
        assert_eq!(m1.laws_witness.property_laws, 1);
        assert_eq!(m1.laws_witness.total_cases, 65);
        assert!(m1.laws_witness.non_vacuous);

        assert!(m1.lockfile_present);
        let audit = m1.lockfile_audit.as_ref().unwrap();
        assert!(audit.passed);
        assert_eq!(audit.approved_providers, vec!["aws-lc-rs".to_string()]);

        assert_eq!(m1.artifacts.len(), 3);
        assert_eq!(m1.artifacts[0].path, "Cargo.lock");
        assert_eq!(m1.artifacts[1].path, "Cargo.toml");
        assert_eq!(m1.artifacts[2].path, "src/main.rs");
        assert_eq!(
            m1.artifacts[2].sha256,
            sha256_hex(b"fn main() {}\n")
        );

        let json = m1.to_json_pretty().unwrap();
        assert!(json.ends_with('\n'));
        let decoded: BuildManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, m1);

        let text = m1.format_text();
        assert!(text.contains("unit: demo (version: 0.2.0)"));
        assert!(text.contains("fips_strict=true"));
        assert!(text.contains("lockfile_audit: passed=true"));
        assert!(text.contains("src/main.rs"));
    }

    #[test]
    fn manifest_tracks_vacuous_property_and_absent_lockfile() {
        let unit = sample_unit(false, true);
        let manifest = BuildManifest::from_unit(&unit, &CompilePolicy::default(), &[]);
        assert!(!manifest.lockfile_present);
        assert!(manifest.lockfile_audit.is_none());
        assert!(!manifest.laws_witness.non_vacuous);
        assert!(manifest.format_text().contains("lockfile_present=false"));
    }

    #[test]
    fn manifest_populates_pqc_lockfile_audit_only_when_pqc_strict_and_preserves_v1_compat() {
        let unit = sample_unit(true, false);

        // When pqc_strict is false, pqc_lockfile_audit is None and omitted from JSON.
        let m_off = BuildManifest::from_unit(&unit, &CompilePolicy::default(), &["pqc_strict"]);
        assert_eq!(m_off.manifest_version, 1);
        assert!(!m_off.policy.pqc_strict);
        assert!(m_off.pqc_lockfile_audit.is_none());
        let json_off = m_off.to_json_pretty().unwrap();
        assert!(!json_off.contains("pqc_lockfile_audit"));

        // Verify v1 backward-compat JSON lacking policy.pqc_strict and pqc_lockfile_audit deserializes.
        let mut val: serde_json::Value = serde_json::from_str(&json_off).unwrap();
        val["policy"].as_object_mut().unwrap().remove("pqc_strict");
        let decoded: BuildManifest = serde_json::from_value(val).unwrap();
        assert!(!decoded.policy.pqc_strict);
        assert!(decoded.pqc_lockfile_audit.is_none());

        // When pqc_strict is true and Cargo.lock is present, pqc_lockfile_audit is populated.
        let pqc_policy = CompilePolicy {
            pqc_strict: true,
            ..CompilePolicy::default()
        };
        let m_on = BuildManifest::from_unit(&unit, &pqc_policy, &["pqc_strict"]);
        assert_eq!(m_on.manifest_version, 1);
        assert!(m_on.policy.pqc_strict);
        let pqc_audit = m_on
            .pqc_lockfile_audit
            .as_ref()
            .expect("pqc_lockfile_audit must be populated when pqc_strict=true and Cargo.lock present");
        assert!(pqc_audit.passed);
        assert_eq!(pqc_audit.approved_providers, vec!["aws-lc-rs".to_string()]);
        let text = m_on.format_text();
        assert!(text.contains("pqc_strict=true"));
        assert!(text.contains("pqc_lockfile_audit: passed=true"));
    }

    #[test]
    fn manifest_hashes_binary_files_deterministically() {
        let mut unit = sample_unit(false, false);
        let blob = vec![0x00, 0x89, b'P', b'N', b'G', 0xff];
        unit.binary_files.insert("assets/hero.png".to_string(), blob.clone());
        let manifest = BuildManifest::from_unit(&unit, &CompilePolicy::default(), &[]);
        let entry = manifest.artifacts.iter().find(|a| a.path == "assets/hero.png").unwrap();
        assert_eq!(entry.bytes, blob.len());
        assert_eq!(entry.sha256, sha256_hex(&blob));
        assert_eq!(entry.digests.get("sha384").map(String::as_str), Some(sha384_hex(&blob).as_str()));
    }
}
