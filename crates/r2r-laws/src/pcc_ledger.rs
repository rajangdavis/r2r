//! Proof-Carrying Code (PCC) ledgers unifying Tier-0 witnesses, Kani harnesses,
//! and fail-closed `google/anneal` Receipt Schema v3 audit records.

use crate::anneal::{AnnealBundle, AnnealProfile, AnnealRunResult, AnnealRunStatus};
use crate::kani::extract_kani_harness_names;
use crate::witness::LawsWitness;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Compute lowercase 64-char SHA-256 hex digest using `r2r-zero`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let hex = r2r_zero::sha256_hex_bytes(bytes);
    std::str::from_utf8(&hex).unwrap_or_default().to_string()
}

pub(crate) fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Tier-0 deterministic law-suite ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier0Ledger {
    pub total_laws: usize,
    pub property_laws: usize,
    pub total_cases: u64,
    pub non_vacuous: bool,
    pub invariants_passed: Vec<String>,
}

impl Tier0Ledger {
    pub fn from_witness(w: &LawsWitness, invariants: &[String]) -> Self {
        Self {
            total_laws: w.total_laws,
            property_laws: w.property_laws,
            total_cases: w.total_cases,
            non_vacuous: w.non_vacuous,
            invariants_passed: invariants.to_vec(),
        }
    }
}

/// Execution status for bounded Kani verification harnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KaniRunStatus {
    Empty,
    EmittedUnproved,
    Proved,
    Failed,
    ToolchainMissing,
}

impl KaniRunStatus {
    /// Return the canonical lowercase status string stored in `KaniLedger`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::EmittedUnproved => "emitted_unproved",
            Self::Proved => "proved",
            Self::Failed => "failed",
            Self::ToolchainMissing => "toolchain_missing",
        }
    }
}

/// Bounded Kani harness emission ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KaniLedger {
    pub harness_count: usize,
    pub harness_names: Vec<String>,
    pub harness_sha256: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<String>,
}

impl KaniLedger {
    /// Build a `KaniLedger` from emitted harness source without claiming proof.
    pub fn from_source(source: &str) -> Self {
        Self::from_run(source, KaniRunStatus::EmittedUnproved)
    }

    /// Build a `KaniLedger` from harness source and an observed Kani run outcome.
    pub fn from_run(source: &str, run_status: KaniRunStatus) -> Self {
        let harness_names = extract_kani_harness_names(source);
        let harness_count = harness_names.len();
        let harness_sha256 = sha256_hex(source.as_bytes());
        let assumptions = crate::kani::extract_kani_assumptions_from_source(source);
        let status = if harness_count == 0 {
            KaniRunStatus::Empty.as_str().to_string()
        } else {
            run_status.as_str().to_string()
        };
        Self {
            harness_count,
            harness_names,
            harness_sha256,
            status,
            assumptions,
        }
    }
}

/// Fail-closed `google/anneal` Receipt Schema v3 ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnealLedger {
    pub schema_version: u32,
    pub profile: String,
    pub roots: Vec<String>,
    pub status: String,
    pub untainted: bool,
    pub elaboration_sandbox: Option<String>,
    pub taint_reasons: Vec<String>,
    pub assumptions: Vec<String>,
    pub spec_closure_sha256: Option<String>,
    pub bundle_sha256: String,
    pub tool_version: Option<String>,
    #[serde(default)]
    pub universal_proof: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emitted_source_sha256: Option<String>,
}

impl AnnealLedger {
    /// Construct a fail-closed `AnnealLedger` from a bundle and live run result.
    ///
    /// `untainted` is ONLY `true` when `run.status == AnnealRunStatus::Verified`,
    /// `run.audit` is `valid && untainted`, `schema_version == 3`,
    /// `taint_reasons.is_empty()`, and `elaboration_sandbox` is non-empty and `!= "none"`.
    pub fn from_bundle_and_run(bundle: &AnnealBundle, run: &AnnealRunResult) -> Self {
        let profile = match bundle.profile {
            AnnealProfile::V1Scalar => "v1_scalar",
            AnnealProfile::V2Memory => "v2_memory",
        }
        .to_string();
        let bundle_sha256 = hash_bundle(bundle);
        let schema_version = run.receipt.as_ref().map(|r| r.schema_version).unwrap_or(0);
        let elaboration_sandbox = run
            .receipt
            .as_ref()
            .and_then(|r| r.elaboration_sandbox.clone());
        let taint_reasons = run
            .receipt
            .as_ref()
            .map(|r| r.taint_reasons.clone())
            .unwrap_or_default();
        let assumptions = run
            .receipt
            .as_ref()
            .map(|r| r.assumptions.clone())
            .unwrap_or_default();
        let spec_closure_sha256 = run
            .receipt
            .as_ref()
            .and_then(|r| r.spec_closure_sha256.clone());
        let audit_ok = run
            .audit
            .as_ref()
            .map(|a| a.valid && a.untainted)
            .unwrap_or(false);
        let untainted = run.status == AnnealRunStatus::Verified
            && audit_ok
            && schema_version == 3
            && taint_reasons.is_empty()
            && sandbox_is_valid(elaboration_sandbox.as_deref())
            && v2_assumptions_valid(&profile, &assumptions);
        let status = match run.status {
            AnnealRunStatus::Verified => "verified",
            AnnealRunStatus::Failed => "failed",
            AnnealRunStatus::ToolchainMissing => "toolchain_missing",
            AnnealRunStatus::SetupRequired => "setup_required",
        }
        .to_string();
        Self {
            schema_version,
            profile,
            roots: bundle.roots.clone(),
            status,
            untainted,
            elaboration_sandbox,
            taint_reasons,
            assumptions,
            spec_closure_sha256,
            bundle_sha256,
            tool_version: run.tool_version.clone(),
            universal_proof: false,
            emitted_source_sha256: None,
        }
    }
}

/// Unified Proof-Carrying Code (PCC) verification ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PccLedger {
    pub tier0: Tier0Ledger,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kani: Option<KaniLedger>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anneal: Option<AnnealLedger>,
}

impl PccLedger {
    /// True iff a Kani ledger entry exists with non-zero harnesses and `status == "proved"`.
    pub fn is_kani_proved(&self) -> bool {
        self.kani
            .as_ref()
            .is_some_and(|k| k.status == "proved" && k.harness_count > 0)
    }

    /// True iff an Anneal Receipt v3 entry exists and passed every fail-closed check.
    pub fn is_anneal_verified(&self) -> bool {
        self.anneal.as_ref().is_some_and(|a| {
            a.status == "verified"
                && a.untainted
                && a.universal_proof
                && a.emitted_source_sha256.as_deref().is_some_and(is_valid_sha256_hex)
                && a.schema_version == 3
                && (a.profile == "v1_scalar" || a.profile == "v2_memory")
                && a.taint_reasons.is_empty()
                && sandbox_is_valid(a.elaboration_sandbox.as_deref())
                && v2_assumptions_valid(&a.profile, &a.assumptions)
        })
    }

    /// True if Anneal reported failure, claimed verified without untainted sandboxed
    /// Receipt v3 evidence, or carries any taint reasons.
    pub fn has_unverified_anneal_failure(&self) -> bool {
        self.anneal.as_ref().is_some_and(|a| {
            a.status == "failed"
                || (a.status == "verified" && !self.is_anneal_verified())
                || !a.taint_reasons.is_empty()
        })
    }

    /// Render a deterministic, human-readable plain-text ledger summary.
    pub fn format_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "=== Proof-Carrying Code Ledger ===");
        let _ = writeln!(
            out,
            "Tier-0 Laws: total={} property={} cases={} non_vacuous={}",
            self.tier0.total_laws,
            self.tier0.property_laws,
            self.tier0.total_cases,
            self.tier0.non_vacuous
        );
        if !self.tier0.invariants_passed.is_empty() {
            let _ = writeln!(out, "  Invariants: {}", self.tier0.invariants_passed.join(", "));
        }
        if let Some(k) = &self.kani {
            let _ = writeln!(
                out,
                "Kani Harnesses: count={} status={} sha256={}",
                k.harness_count, k.status, k.harness_sha256
            );
            if !k.harness_names.is_empty() {
                let _ = writeln!(out, "  Names: {}", k.harness_names.join(", "));
            }
        }
        if let Some(a) = &self.anneal {
            let (verdict, _) = self.anneal_badge(a);
            let _ = writeln!(
                out,
                "Anneal Receipt v{}: verdict={} status={} profile={} untainted={}",
                a.schema_version, verdict, a.status, a.profile, a.untainted
            );
            let _ = writeln!(out, "  Roots: {}", display_list(&a.roots));
            let _ = writeln!(
                out,
                "  Sandbox: {}",
                a.elaboration_sandbox.as_deref().unwrap_or("none")
            );
            let _ = writeln!(out, "  Taint Reasons: {}", display_list(&a.taint_reasons));
            let _ = writeln!(out, "  Assumptions: {}", display_list(&a.assumptions));
            let _ = writeln!(
                out,
                "  Spec Closure SHA-256: {}",
                a.spec_closure_sha256.as_deref().unwrap_or("none")
            );
            let _ = writeln!(out, "  Bundle SHA-256: {}", a.bundle_sha256);
            if let Some(v) = &a.tool_version {
                let _ = writeln!(out, "  Tool Version: {v}");
            }
        }
        out
    }

    /// Render a self-contained, zero-JS, XSS-escaped HTML section with WCAG-AA badges.
    pub fn render_html_section(&self) -> String {
        let mut out = String::new();
        let (t0_label, t0_color) = if self.tier0.non_vacuous {
            ("NON-VACUOUS", "#065f46")
        } else {
            ("VACUOUS", "#991b1b")
        };
        let _ = writeln!(out, "<section class=\"pcc-ledger\">");
        let _ = writeln!(out, "  <h2>Proof-Carrying Code Ledger</h2>");
        let _ = writeln!(
            out,
            "  <div class=\"pcc-block\"><h3>Tier-0 Laws {}</h3>",
            badge(t0_label, t0_color)
        );
        let _ = writeln!(out, "    <dl>");
        kv_row(&mut out, "Total Laws", &self.tier0.total_laws.to_string());
        kv_row(&mut out, "Property Laws", &self.tier0.property_laws.to_string());
        kv_row(&mut out, "Total Cases", &self.tier0.total_cases.to_string());
        kv_row(&mut out, "Non-Vacuous", &self.tier0.non_vacuous.to_string());
        kv_row(&mut out, "Invariants Passed", &display_list(&self.tier0.invariants_passed));
        let _ = writeln!(out, "    </dl></div>");

        if let Some(k) = &self.kani {
            let (k_label, k_color) = match k.status.as_str() {
                "proved" => ("PROVED", "#065f46"),
                "failed" => ("FAILED", "#991b1b"),
                "emitted_unproved" => ("EMITTED (UNPROVED)", "#92400e"),
                "toolchain_missing" => ("UNPROVED (NO KANI)", "#92400e"),
                _ => ("EMPTY", "#92400e"),
            };
            let _ = writeln!(
                out,
                "  <div class=\"pcc-block\"><h3>Kani Bounded Harnesses {}</h3><dl>",
                badge(k_label, k_color)
            );
            kv_row(&mut out, "Status", &k.status);
            kv_row(&mut out, "Harness Count", &k.harness_count.to_string());
            kv_row(&mut out, "Harnesses", &display_list(&k.harness_names));
            kv_row(&mut out, "Harness SHA-256", &k.harness_sha256);
            let _ = writeln!(out, "    </dl></div>");
        }

        if let Some(a) = &self.anneal {
            let (a_label, a_color) = self.anneal_badge(a);
            let _ = writeln!(
                out,
                "  <div class=\"pcc-block\"><h3>Anneal Formal Proof (Receipt v{}) {}</h3><dl>",
                a.schema_version,
                badge(a_label, a_color)
            );
            kv_row(&mut out, "Profile", &a.profile);
            kv_row(&mut out, "Roots", &display_list(&a.roots));
            kv_row(&mut out, "Status", &a.status);
            kv_row(&mut out, "Untainted", &a.untainted.to_string());
            kv_row(
                &mut out,
                "Elaboration Sandbox",
                a.elaboration_sandbox.as_deref().unwrap_or("none"),
            );
            kv_row(&mut out, "Taint Reasons", &display_list(&a.taint_reasons));
            kv_row(&mut out, "Assumptions", &display_list(&a.assumptions));
            kv_row(
                &mut out,
                "Spec Closure SHA-256",
                a.spec_closure_sha256.as_deref().unwrap_or("none"),
            );
            kv_row(&mut out, "Bundle SHA-256", &a.bundle_sha256);
            if let Some(v) = &a.tool_version {
                kv_row(&mut out, "Tool Version", v);
            }
            let _ = writeln!(out, "    </dl></div>");
        }
        let _ = writeln!(out, "</section>");
        out
    }

    /// Render a complete, print-ready, zero-JS standalone HTML5 document.
    pub fn render_standalone_html(&self, title: &str) -> String {
        let esc_title = escape_html(title);
        let section = self.render_html_section();
        format!(
            concat!(
                "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n",
                "  <meta charset=\"utf-8\">\n",
                "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n",
                "  <title>{}</title>\n",
                "  <style>\n",
                "    body {{ font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; color: #111827; background: #ffffff; margin: 2rem auto; max-width: 56rem; padding: 0 1.25rem; line-height: 1.5; }}\n",
                "    h1 {{ font-size: 1.5rem; border-bottom: 2px solid #e5e7eb; padding-bottom: 0.5rem; }}\n",
                "    .pcc-block {{ border: 1px solid #d1d5db; border-radius: 6px; padding: 1rem; margin: 1rem 0; background: #f9fafb; break-inside: avoid; }}\n",
                "    .pcc-block h3 {{ margin: 0 0 0.75rem 0; font-size: 1.05rem; display: flex; align-items: center; gap: 0.5rem; }}\n",
                "    .pcc-badge {{ display: inline-block; padding: 0.15rem 0.55rem; border-radius: 4px; color: #ffffff; font-size: 0.75rem; font-weight: 700; letter-spacing: 0.04em; }}\n",
                "    dl {{ display: grid; grid-template-columns: 14rem 1fr; gap: 0.35rem 0.75rem; margin: 0; }}\n",
                "    dt {{ font-weight: 600; color: #374151; }}\n",
                "    dd {{ margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.875rem; overflow-wrap: anywhere; }}\n",
                "    @media print {{ body {{ margin: 0.5rem; max-width: none; }} }}\n",
                "  </style>\n</head>\n<body>\n  <h1>{}</h1>\n{}\n</body>\n</html>\n"
            ),
            esc_title, esc_title, section
        )
    }

    fn anneal_badge(&self, a: &AnnealLedger) -> (&'static str, &'static str) {
        if self.is_anneal_verified() {
            return ("VERIFIED", "#065f46");
        }
        if self.has_unverified_anneal_failure() {
            let label = if a.status == "failed" { "FAILED" } else { "UNVERIFIED" };
            return (label, "#991b1b");
        }
        match a.status.as_str() {
            "toolchain_missing" => ("TOOLCHAIN MISSING", "#92400e"),
            "setup_required" => ("SETUP REQUIRED", "#92400e"),
            _ => ("UNVERIFIED", "#991b1b"),
        }
    }
}

fn sandbox_is_valid(sandbox: Option<&str>) -> bool {
    sandbox
        .map(|s| {
            let norm = s.trim().to_ascii_lowercase();
            !norm.is_empty() && norm != "none"
        })
        .unwrap_or(false)
}

fn v2_assumptions_valid(profile: &str, assumptions: &[String]) -> bool {
    profile != "v2_memory"
        || assumptions
            .iter()
            .any(|s| s.to_ascii_lowercase().contains("profile v2"))
}

fn hash_bundle(bundle: &AnnealBundle) -> String {
    let mut payload = Vec::new();
    for part in [
        bundle.rust_source.as_bytes(),
        bundle.request_json.as_bytes(),
        bundle.spec_lean.as_bytes(),
        bundle.proof_lean.as_bytes(),
    ] {
        payload.extend_from_slice(&(part.len() as u64).to_le_bytes());
        payload.extend_from_slice(part);
    }
    sha256_hex(&payload)
}

fn display_list(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_string()
    } else {
        items.join(", ")
    }
}

fn badge(label: &str, bg_hex: &str) -> String {
    format!(
        "<span class=\"pcc-badge\" style=\"background:{bg_hex};color:#ffffff;\">{}</span>",
        escape_html(label)
    )
}

fn kv_row(out: &mut String, key: &str, val: &str) {
    let _ = writeln!(
        out,
        "      <dt>{}</dt><dd>{}</dd>",
        escape_html(key),
        escape_html(val)
    );
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anneal::{ReceiptAudit, ReceiptV3};

    fn sample_tier0() -> Tier0Ledger {
        Tier0Ledger {
            total_laws: 1,
            property_laws: 1,
            total_cases: 16,
            non_vacuous: true,
            invariants_passed: vec!["no_panics".to_string()],
        }
    }

    #[test]
    fn deserialized_v2_ledger_without_profile_v2_assumption_fails_closed() {
        let tampered_json = serde_json::json!({
            "tier0": sample_tier0(),
            "anneal": {
                "schema_version": 3,
                "profile": "v2_memory",
                "roots": ["frame_header_valid"],
                "status": "verified",
                "untainted": true,
                "elaboration_sandbox": "linux_landlock_seccomp",
                "taint_reasons": [],
                "assumptions": ["experimental pointer-free MIR semantics"],
                "spec_closure_sha256": "11".repeat(32),
                "bundle_sha256": "22".repeat(32),
                "tool_version": "0.4.1",
                "universal_proof": true,
                "emitted_source_sha256": "33".repeat(32)
            }
        })
        .to_string();
        let ledger: PccLedger = serde_json::from_str(&tampered_json).expect("parse tampered json");
        assert!(!ledger.is_anneal_verified());
        assert!(ledger.has_unverified_anneal_failure());
        let html = ledger.render_html_section();
        assert!(html.contains(">UNVERIFIED<") && !html.contains(">VERIFIED<"));

        // Unknown profile string also fails closed.
        let bogus_json = tampered_json.replace("v2_memory", "custom_profile");
        let bogus: PccLedger = serde_json::from_str(&bogus_json).expect("parse bogus json");
        assert!(!bogus.is_anneal_verified());
        assert!(bogus.has_unverified_anneal_failure());

        // Restoring the Profile v2 assumption (case-insensitive) verifies cleanly.
        let valid_json = tampered_json.replace(
            "experimental pointer-free MIR semantics",
            "Experimental Profile V2 MIR semantics",
        );
        let mut valid: PccLedger = serde_json::from_str(&valid_json).expect("parse valid json");
        assert!(valid.is_anneal_verified());
        assert!(!valid.has_unverified_anneal_failure());
        valid.anneal.as_mut().unwrap().universal_proof = false;
        assert!(!valid.is_anneal_verified());
        valid.anneal.as_mut().unwrap().universal_proof = true;
        valid.anneal.as_mut().unwrap().emitted_source_sha256 = Some("bad".into());
        assert!(!valid.is_anneal_verified());
    }

    #[test]
    fn from_bundle_and_run_rejects_v2_without_assumption_disclosure() {
        let bundle = AnnealBundle::from_rust_source(
            "u",
            "c",
            AnnealProfile::V2Memory,
            vec!["root".to_string()],
            "rootValid",
            64,
            "#![no_std]\n#![forbid(unsafe_code)]\npub fn root() -> u64 { 1 }\n",
        );
        let run = AnnealRunResult {
            status: AnnealRunStatus::Verified,
            tool_version: Some("0.4.1".to_string()),
            receipt: Some(ReceiptV3 {
                schema_version: 3,
                status: "selected_unit_verified".to_string(),
                taint_reasons: vec![],
                elaboration_sandbox: Some("linux_landlock_seccomp".to_string()),
                spec_closure_sha256: Some("aa".repeat(32)),
                assumptions: vec![],
            }),
            audit: Some(ReceiptAudit {
                valid: true,
                untainted: true,
                status: "selected_unit_verified".to_string(),
                errors: vec![],
            }),
            detail: "synthetic".to_string(),
        };
        let entry = AnnealLedger::from_bundle_and_run(&bundle, &run);
        assert!(!entry.untainted, "v2_memory without Profile v2 assumption must not be untainted");
        let ledger = PccLedger { tier0: sample_tier0(), kani: None, anneal: Some(entry) };
        assert!(!ledger.is_anneal_verified());
        assert!(ledger.has_unverified_anneal_failure());
    }
}
