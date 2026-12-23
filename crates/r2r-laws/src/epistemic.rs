//! Fail-closed epistemic trust grading, digest-checked constant-time receipts, and
//! tamper-evident trust reports.

use crate::ct_verify::{CtDisasmReport, DseDisasmReport};
use crate::pcc_ledger::{is_valid_sha256_hex, sha256_hex, KaniRunStatus, PccLedger};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

pub const CT_RECEIPT_SCHEMA_VERSION: u32 = 1;
pub const EPISTEMIC_REPORT_SCHEMA_VERSION: u32 = 1;

/// Canonical digest-protected constant-time and anti-DSE verification receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtReceipt {
    pub schema_version: u32,
    pub target: String,
    pub arch: String,
    pub binary_sha256: String,
    pub target_triple: String,
    #[serde(default)]
    pub exclusions: Vec<String>,
    pub ct_reports: Vec<CtDisasmReport>,
    pub dse_reports: Vec<DseDisasmReport>,
    pub vetted_ct_primitives: BTreeMap<String, String>,
    pub all_ct_passed: bool,
    pub all_dse_passed: bool,
    pub receipt_sha256: String,
}

#[derive(Serialize)]
struct CtReceiptDigestPayload<'a> {
    schema_version: u32,
    target: &'a str,
    arch: &'a str,
    binary_sha256: &'a str,
    target_triple: &'a str,
    exclusions: &'a [String],
    ct_reports: &'a [CtDisasmReport],
    dse_reports: &'a [DseDisasmReport],
    vetted_ct_primitives: &'a BTreeMap<String, String>,
    all_ct_passed: bool,
    all_dse_passed: bool,
}

impl CtReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        target: impl Into<String>,
        arch: impl Into<String>,
        binary_sha256: impl Into<String>,
        target_triple: impl Into<String>,
        exclusions: Vec<String>,
        ct_reports: Vec<CtDisasmReport>,
        dse_reports: Vec<DseDisasmReport>,
        vetted_ct_primitives: BTreeMap<String, String>,
        all_ct_passed: bool,
        all_dse_passed: bool,
    ) -> Self {
        let mut r = Self {
            schema_version: CT_RECEIPT_SCHEMA_VERSION,
            target: target.into(),
            arch: arch.into(),
            binary_sha256: binary_sha256.into(),
            target_triple: target_triple.into(),
            exclusions,
            ct_reports,
            dse_reports,
            vetted_ct_primitives,
            all_ct_passed,
            all_dse_passed,
            receipt_sha256: String::new(),
        };
        r.receipt_sha256 = r.compute_canonical_digest();
        r
    }

    fn compute_canonical_digest(&self) -> String {
        let payload = CtReceiptDigestPayload {
            schema_version: self.schema_version,
            target: &self.target,
            arch: &self.arch,
            binary_sha256: &self.binary_sha256,
            target_triple: &self.target_triple,
            exclusions: &self.exclusions,
            ct_reports: &self.ct_reports,
            dse_reports: &self.dse_reports,
            vetted_ct_primitives: &self.vetted_ct_primitives,
            all_ct_passed: self.all_ct_passed,
            all_dse_passed: self.all_dse_passed,
        };
        sha256_hex(&serde_json::to_vec(&payload).unwrap_or_default())
    }

    pub fn verify_self_digest(&self) -> Result<(), String> {
        if self.schema_version != CT_RECEIPT_SCHEMA_VERSION {
            return Err(format!("unsupported CT receipt schema_version {} (expected {CT_RECEIPT_SCHEMA_VERSION})", self.schema_version));
        }
        if !is_valid_sha256_hex(&self.binary_sha256) {
            return Err(format!("CT receipt invalid binary_sha256: {:?}", self.binary_sha256));
        }
        if self.target_triple.trim().is_empty() {
            return Err("CT receipt target_triple must not be empty".to_string());
        }
        let expected = self.compute_canonical_digest();
        if self.receipt_sha256 != expected {
            return Err(format!("CT receipt self-digest mismatch: expected {expected}, got {}", self.receipt_sha256));
        }
        if self.ct_reports.is_empty() && self.dse_reports.is_empty() {
            return Err("CT receipt is vacuous: ct_reports and dse_reports cannot both be empty".to_string());
        }
        if self.all_ct_passed && (self.ct_reports.is_empty() || !self.ct_reports.iter().all(ct_report_passed)) {
            return Err("CT receipt claims all_ct_passed=true without passing non-empty ct_reports".to_string());
        }
        if self.all_dse_passed && (self.dse_reports.is_empty() || !self.dse_reports.iter().all(dse_report_passed)) {
            return Err("CT receipt claims all_dse_passed=true without passing non-empty dse_reports".to_string());
        }
        Ok(())
    }

    pub fn to_json_pretty(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| format!("failed to serialize CT receipt: {e}"))
    }

    pub fn from_json(json: &str) -> Result<Self, String> {
        let receipt: Self = serde_json::from_str(json).map_err(|e| format!("failed to parse CT receipt JSON: {e}"))?;
        receipt.verify_self_digest()?;
        Ok(receipt)
    }
}

/// Strictly ordered epistemic trust grade (lowest to highest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustGrade {
    Failed,
    Unverified,
    Tier0Checked,
    BoundedProved,
    FormallyVerified,
}

impl TrustGrade {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Unverified => "unverified",
            Self::Tier0Checked => "tier0_checked",
            Self::BoundedProved => "bounded_proved",
            Self::FormallyVerified => "formally_verified",
        }
    }
}

impl fmt::Display for TrustGrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
}

/// Non-vacuous law execution accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawsAccounting {
    pub declared: u64,
    pub executed: u64,
    pub passed: u64,
    pub failed: u64,
    pub unexecuted: u64,
    #[serde(default)]
    pub property_laws_executed: u64,
    #[serde(default)]
    pub example_tests_executed: u64,
    pub non_vacuous: bool,
    pub stale_eval: bool,
}

impl LawsAccounting {
    pub fn new(
        declared: u64, executed: u64, passed: u64, failed: u64,
        property_laws_executed: u64, example_tests_executed: u64, stale_eval: bool,
    ) -> Self {
        let unexecuted = declared.saturating_sub(executed);
        let non_vacuous = property_laws_executed > 0 && executed > 0 && failed == 0 && !stale_eval;
        Self {
            declared, executed, passed, failed, unexecuted,
            property_laws_executed, example_tests_executed, non_vacuous, stale_eval,
        }
    }
}

/// Accounting of Rust escape hatches / trusted axioms in a DSL unit.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EscapeHatchAxioms {
    pub pure_dsl: bool,
    pub rust_files: Vec<String>,
    pub rust_items_count: usize,
    pub rust_fns: Vec<String>,
    pub rust_crates: Vec<String>,
    pub use_bindings: Vec<String>,
    pub total_axioms: usize,
}

impl EscapeHatchAxioms {
    pub fn new(
        pure_dsl: bool,
        mut rust_files: Vec<String>,
        rust_items_count: usize,
        mut rust_fns: Vec<String>,
        mut rust_crates: Vec<String>,
        mut use_bindings: Vec<String>,
    ) -> Self {
        for list in [&mut rust_files, &mut rust_fns, &mut rust_crates, &mut use_bindings] {
            list.sort();
            list.dedup();
        }
        let total_axioms = rust_files.len() + rust_items_count + rust_fns.len() + rust_crates.len() + use_bindings.len();
        Self { pure_dsl, rust_files, rust_items_count, rust_fns, rust_crates, use_bindings, total_axioms }
    }

    pub fn is_axiom_free(&self) -> bool { self.total_axioms == 0 }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CtVerificationSummary {
    pub receipt_present: bool,
    pub receipt_valid: bool,
    pub receipt_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_triple: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<String>,
    pub binary_ct_verified: bool,
    pub anti_dse_verified: bool,
    pub vetted_ct_primitives: BTreeMap<String, String>,
}

impl CtVerificationSummary {
    pub fn is_unconditionally_verified(&self) -> bool {
        self.receipt_present && self.receipt_valid && self.binary_ct_verified && self.anti_dse_verified && self.exclusions.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BoundaryLockSummary {
    pub present: bool,
    pub schema_version: Option<u32>,
    pub self_digest_valid: bool,
    pub drifted: bool,
    pub compose_fp: Option<String>,
    pub ct_receipt_sha256: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpistemicTrustReport {
    pub report_schema_version: u32,
    pub target_path: String,
    pub compiler: String,
    pub domain: String,
    pub unit_name: String,
    pub cache_bypassed: bool,
    pub grade: TrustGrade,
    pub grade_reasons: Vec<String>,
    pub laws: LawsAccounting,
    pub axioms: EscapeHatchAxioms,
    pub pcc_ledger: PccLedger,
    pub ct: CtVerificationSummary,
    pub boundary_lock: Option<BoundaryLockSummary>,
    pub ir_sha256: Option<String>,
    pub report_sha256: String,
}

#[derive(Serialize)]
struct EpistemicReportDigestPayload<'a> {
    report_schema_version: u32,
    target_path: &'a str,
    compiler: &'a str,
    domain: &'a str,
    unit_name: &'a str,
    cache_bypassed: bool,
    grade: TrustGrade,
    grade_reasons: &'a [String],
    laws: &'a LawsAccounting,
    axioms: &'a EscapeHatchAxioms,
    pcc_ledger: &'a PccLedger,
    ct: &'a CtVerificationSummary,
    boundary_lock: &'a Option<BoundaryLockSummary>,
    ir_sha256: &'a Option<String>,
}

/// Fail-closed epistemic grading over laws, axioms, PCC, CT, and boundary.lock.
pub fn grade_epistemic_report(
    laws: &LawsAccounting,
    axioms: &EscapeHatchAxioms,
    pcc: &PccLedger,
    ct: &CtVerificationSummary,
    boundary_lock: Option<&BoundaryLockSummary>,
) -> (TrustGrade, Vec<String>) {
    let mut failure_reasons = Vec::new();
    if laws.failed > 0 {
        failure_reasons.push(format!("{} law(s) failed", laws.failed));
    }
    if pcc.kani.as_ref().is_some_and(|k| k.status == KaniRunStatus::Failed.as_str()) {
        failure_reasons.push("Kani bounded verification failed".to_string());
    }
    if pcc.anneal.as_ref().is_some_and(|a| a.status == "failed") {
        failure_reasons.push("Anneal formal verification failed".to_string());
    }
    if ct.receipt_present {
        if !ct.receipt_valid {
            failure_reasons.push("CT receipt present but invalid or failed self-digest".to_string());
        } else {
            if !ct.binary_ct_verified {
                failure_reasons.push("CT receipt present but binary constant-time verification failed (all_ct_passed=false)".to_string());
            }
            if !ct.anti_dse_verified {
                failure_reasons.push("CT receipt present but anti-DSE zeroization verification failed (all_dse_passed=false)".to_string());
            }
        }
    }
    if let Some(bl) = boundary_lock {
        if bl.drifted {
            failure_reasons.push("boundary.lock drifted from current build/composition".to_string());
        }
        if bl.present && !bl.self_digest_valid {
            failure_reasons.push("boundary.lock present but failed self-digest verification".to_string());
        }
        if let Some(err) = &bl.error {
            failure_reasons.push(format!("boundary.lock error: {err}"));
        }
    }
    if !failure_reasons.is_empty() {
        return (TrustGrade::Failed, failure_reasons);
    }

    let mut reasons = Vec::new();
    if !laws.non_vacuous || laws.executed == 0 || laws.property_laws_executed == 0 || laws.stale_eval {
        if laws.declared > 0 && laws.executed == 0 {
            reasons.push("declared laws were not executed (laws_declared > 0, laws_executed == 0)".to_string());
        } else if laws.executed == 0 {
            reasons.push("no laws were executed (laws_executed == 0)".to_string());
        }
        if laws.stale_eval {
            reasons.push("law evaluation is stale (stale_eval == true)".to_string());
        }
        if laws.executed > 0 && laws.property_laws_executed == 0 && !laws.stale_eval {
            reasons.push("only 0-param example tests executed (property_laws_executed == 0); >= 1 forall property law required for tier0_checked".to_string());
        } else if !laws.non_vacuous && laws.executed > 0 && !laws.stale_eval {
            reasons.push("law accounting is vacuous (non_vacuous == false)".to_string());
        }
        push_informative_reasons(&mut reasons, laws, axioms, ct, false);
        return (TrustGrade::Unverified, reasons);
    }

    let mut grade = TrustGrade::Tier0Checked;
    reasons.push(format!("Tier-0 laws passed non-vacuously ({} executed, {} passed)", laws.executed, laws.passed));

    match &pcc.kani {
        Some(k) if k.harness_count > 0 && k.status == KaniRunStatus::Proved.as_str() => {
            grade = TrustGrade::BoundedProved;
            reasons.push(format!("Kani bounded proof passed ({} harness(es))", k.harness_count));
        }
        Some(k) if k.status == KaniRunStatus::EmittedUnproved.as_str() => {
            reasons.push("Kani harnesses emitted but not proved (emitted_unproved)".to_string());
        }
        Some(k) if k.status == KaniRunStatus::ToolchainMissing.as_str() => {
            reasons.push("Kani toolchain missing; bounded harnesses not proved (toolchain_missing)".to_string());
        }
        Some(k) => {
            reasons.push(format!("Kani did not prove harnesses (status={}, harness_count={})", k.status, k.harness_count));
        }
        None => reasons.push("no Kani bounded verification ledger present".to_string()),
    }

    let mut axiom_reason_recorded = false;
    if grade == TrustGrade::BoundedProved {
        if let Some(a) = &pcc.anneal {
            if pcc.is_anneal_verified() {
                if axioms.is_axiom_free() {
                    grade = TrustGrade::FormallyVerified;
                    reasons.push(format!("Anneal formal verification passed untainted (profile={}) with 0 Rust escape-hatch axioms", a.profile));
                } else {
                    axiom_reason_recorded = true;
                    reasons.push(format!(
                        "capped at bounded_proved: Anneal verified+untainted, but {} Rust escape-hatch axiom(s) present (rust_files={}, rust_items_count={}, rust_fns={}, rust_crates={}, use_bindings={})",
                        axioms.total_axioms, axioms.rust_files.len(), axioms.rust_items_count,
                        axioms.rust_fns.len(), axioms.rust_crates.len(), axioms.use_bindings.len()
                    ));
                }
            } else if a.status == "verified" && a.untainted {
                if !a.universal_proof || a.emitted_source_sha256.is_none() {
                    reasons.push("capped at bounded_proved: Anneal receipt is not a universal proof bound to emitted_source_sha256".to_string());
                } else {
                    reasons.push("capped at bounded_proved: Anneal receipt failed fail-closed verification".to_string());
                }
            } else {
                reasons.push(format!("Anneal not verified+untainted (status={}, untainted={})", a.status, a.untainted));
            }
        }
    } else if let Some(a) = &pcc.anneal {
        if a.untainted && a.status == "verified" {
            reasons.push("Anneal verified+untainted, but BoundedProved (Kani proved) is required before FormallyVerified".to_string());
        }
    }

    push_informative_reasons(&mut reasons, laws, axioms, ct, axiom_reason_recorded);
    (grade, reasons)
}

fn push_informative_reasons(
    reasons: &mut Vec<String>,
    laws: &LawsAccounting,
    axioms: &EscapeHatchAxioms,
    ct: &CtVerificationSummary,
    axiom_reason_recorded: bool,
) {
    if laws.unexecuted > 0 {
        reasons.push(format!("{} declared law(s) remain unexecuted", laws.unexecuted));
    }
    if !axiom_reason_recorded && !axioms.is_axiom_free() {
        reasons.push(format!("{} Rust escape-hatch axiom(s) present", axioms.total_axioms));
    }
    if ct.binary_ct_verified && ct.anti_dse_verified {
        if ct.exclusions.is_empty() {
            reasons.push("binary constant-time and anti-DSE zeroization checks verified".to_string());
        } else {
            reasons.push(format!("binary constant-time and anti-DSE zeroization checks verified with exclusions (not unconditional): {}", ct.exclusions.join(", ")));
        }
    } else if !ct.exclusions.is_empty() {
        reasons.push(format!("CT exclusions declared: {}", ct.exclusions.join(", ")));
    }
}

fn ct_report_passed(r: &CtDisasmReport) -> bool {
    !r.symbol.trim().is_empty() && r.instruction_count > 0 && r.in_loop_cond_branches == 0 && r.var_time_div_insns == 0
}
fn dse_report_passed(r: &DseDisasmReport) -> bool {
    !r.symbol.trim().is_empty() && r.instruction_count > 0 && r.zero_store_evidence > 0
}

impl EpistemicTrustReport {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        target_path: impl Into<String>,
        compiler: impl Into<String>,
        domain: impl Into<String>,
        unit_name: impl Into<String>,
        cache_bypassed: bool,
        laws: LawsAccounting,
        axioms: EscapeHatchAxioms,
        pcc_ledger: PccLedger,
        ct: CtVerificationSummary,
        boundary_lock: Option<BoundaryLockSummary>,
        ir_sha256: Option<String>,
    ) -> Self {
        let (grade, grade_reasons) = grade_epistemic_report(&laws, &axioms, &pcc_ledger, &ct, boundary_lock.as_ref());
        let mut report = Self {
            report_schema_version: EPISTEMIC_REPORT_SCHEMA_VERSION,
            target_path: target_path.into(),
            compiler: compiler.into(),
            domain: domain.into(),
            unit_name: unit_name.into(),
            cache_bypassed,
            grade,
            grade_reasons,
            laws,
            axioms,
            pcc_ledger,
            ct,
            boundary_lock,
            ir_sha256,
            report_sha256: String::new(),
        };
        report.report_sha256 = report.compute_canonical_digest();
        report
    }

    fn compute_canonical_digest(&self) -> String {
        let payload = EpistemicReportDigestPayload {
            report_schema_version: self.report_schema_version,
            target_path: &self.target_path,
            compiler: &self.compiler,
            domain: &self.domain,
            unit_name: &self.unit_name,
            cache_bypassed: self.cache_bypassed,
            grade: self.grade,
            grade_reasons: &self.grade_reasons,
            laws: &self.laws,
            axioms: &self.axioms,
            pcc_ledger: &self.pcc_ledger,
            ct: &self.ct,
            boundary_lock: &self.boundary_lock,
            ir_sha256: &self.ir_sha256,
        };
        sha256_hex(&serde_json::to_vec(&payload).unwrap_or_default())
    }

    pub fn verify_self_digest(&self) -> Result<(), String> {
        if self.report_schema_version != EPISTEMIC_REPORT_SCHEMA_VERSION {
            return Err(format!("unsupported epistemic report schema_version {} (expected {EPISTEMIC_REPORT_SCHEMA_VERSION})", self.report_schema_version));
        }
        let expected = self.compute_canonical_digest();
        if self.report_sha256 != expected {
            return Err(format!("epistemic report self-digest mismatch: expected {expected}, got {}", self.report_sha256));
        }
        Ok(())
    }

    pub fn format_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "=== Epistemic Trust Report (v{}) ===", self.report_schema_version);
        let _ = writeln!(out, "Grade: {}", self.grade);
        let _ = writeln!(out, "Target: {} (unit={}, domain={}, compiler={})", self.target_path, self.unit_name, self.domain, self.compiler);
        let _ = writeln!(out, "Cache Bypassed: {}", self.cache_bypassed);
        let _ = writeln!(out, "Grade Reasons:");
        for r in &self.grade_reasons {
            let _ = writeln!(out, "  - {r}");
        }
        let _ = writeln!(
            out,
            "Laws: declared={} executed={} passed={} failed={} property_laws={} examples={} unexecuted={} non_vacuous={} stale_eval={}",
            self.laws.declared, self.laws.executed, self.laws.passed, self.laws.failed,
            self.laws.property_laws_executed, self.laws.example_tests_executed,
            self.laws.unexecuted, self.laws.non_vacuous, self.laws.stale_eval
        );
        let _ = writeln!(
            out,
            "Axioms: total={} pure_dsl={} rust_files={} rust_items_count={} rust_fns={} rust_crates={} use_bindings={}",
            self.axioms.total_axioms, self.axioms.pure_dsl, self.axioms.rust_files.len(),
            self.axioms.rust_items_count, self.axioms.rust_fns.len(),
            self.axioms.rust_crates.len(), self.axioms.use_bindings.len()
        );
        let _ = writeln!(
            out,
            "PCC Tier-0: total={} property={} cases={} non_vacuous={}",
            self.pcc_ledger.tier0.total_laws, self.pcc_ledger.tier0.property_laws,
            self.pcc_ledger.tier0.total_cases, self.pcc_ledger.tier0.non_vacuous
        );
        match &self.pcc_ledger.kani {
            Some(k) => {
                let _ = writeln!(out, "PCC Kani: status={} harness_count={} assumptions={}", k.status, k.harness_count, k.assumptions.len());
                for a in &k.assumptions { let _ = writeln!(out, "  - assumption: {a}"); }
            }
            None => { let _ = writeln!(out, "PCC Kani: none"); }
        }
        match &self.pcc_ledger.anneal {
            Some(a) => { let _ = writeln!(out, "PCC Anneal: status={} profile={} untainted={} schema_version={}", a.status, a.profile, a.untainted, a.schema_version); }
            None => { let _ = writeln!(out, "PCC Anneal: none"); }
        }
        let _ = writeln!(
            out,
            "CT Receipt: present={} valid={} binary_ct_verified={} anti_dse_verified={} sha256={} binary_sha256={} target_triple={}",
            self.ct.receipt_present, self.ct.receipt_valid, self.ct.binary_ct_verified,
            self.ct.anti_dse_verified, self.ct.receipt_sha256.as_deref().unwrap_or("none"),
            self.ct.binary_sha256.as_deref().unwrap_or("none"),
            self.ct.target_triple.as_deref().unwrap_or("none")
        );
        if !self.ct.exclusions.is_empty() {
            let _ = writeln!(out, "  CT Exclusions: {}", self.ct.exclusions.join(", "));
        }
        match &self.boundary_lock {
            Some(bl) => {
                let _ = writeln!(
                    out,
                    "Boundary Lock: present={} schema_version={} self_digest_valid={} drifted={} compose_fp={} ct_receipt_sha256={} error={}",
                    bl.present,
                    bl.schema_version.map_or_else(|| "none".to_string(), |v| v.to_string()),
                    bl.self_digest_valid, bl.drifted,
                    bl.compose_fp.as_deref().unwrap_or("none"),
                    bl.ct_receipt_sha256.as_deref().unwrap_or("none"),
                    bl.error.as_deref().unwrap_or("none")
                );
            }
            None => { let _ = writeln!(out, "Boundary Lock: none"); }
        }
        let _ = writeln!(out, "IR SHA-256: {}", self.ir_sha256.as_deref().unwrap_or("none"));
        let _ = writeln!(out, "Report SHA-256: {}", self.report_sha256);
        out
    }

    pub fn to_json_pretty(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| format!("failed to serialize epistemic trust report: {e}"))
    }

    pub fn from_json(json: &str) -> Result<Self, String> {
        let report: Self = serde_json::from_str(json).map_err(|e| format!("failed to parse epistemic trust report JSON: {e}"))?;
        report.verify_self_digest()?;
        Ok(report)
    }
}
