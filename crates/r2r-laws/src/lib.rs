//! Standalone, dialect-neutral verification primitives:
//! - Deterministic FNV-1a seeded property-law execution (`witness`)
//! - Deterministic `proptest` module emission (`proptest_emit`)
//! - Bounded `#[cfg(kani)]` harness emission and extraction (`kani`)
//! - Profile v1 and Profile v2 `google/anneal` bundle emission, preflight, and
//!   Receipt Schema v3 auditing (`anneal`, `anneal_v2`)
//! - Proof-Carrying Code (PCC) ledgers with JSON, text, and standalone HTML
//!   renderers (`pcc_ledger`)
//! - Post-LLVM constant-time disassembly, anti-DSE, Valgrind, Binsec, and
//!   planted-fault mutation verification (`ct_verify`)
//! - Epistemic trust grading and digest-checked CT/trust receipts (`epistemic`)

#![forbid(unsafe_code)]

pub mod anneal;
pub mod alive2;
pub mod anneal_v2;
pub mod ct_verify;
pub mod epistemic;
pub mod kani;
pub mod pcc_ledger;
pub mod proptest_emit;
pub mod witness;

pub use anneal::{
    audit_receipt_v3_for_profile, emit_request_json, emit_scalar_proof_lean,
    emit_scalar_spec_lean, emit_v2_proof_lean, emit_v2_spec_lean, estimate_mir_branch_budget,
    parse_and_audit_receipt_v3, preflight_bundle, preflight_v2_lean, preflight_v2_rust,
    skip_live_anneal_requested, verify_bundle_with_cargo_anneal, AnnealBundle, AnnealProfile,
    AnnealRunResult, AnnealRunStatus, ReceiptAudit, ReceiptV3, MAX_LEAN_REC_BRANCHES,
};
pub use epistemic::{
    grade_epistemic_report, BoundaryLockSummary, CtReceipt, CtVerificationSummary,
    EpistemicTrustReport, EscapeHatchAxioms, LawsAccounting, TrustGrade,
    CT_RECEIPT_SCHEMA_VERSION, EPISTEMIC_REPORT_SCHEMA_VERSION,
};
pub use kani::{
    collect_kani_assumptions_from_specs, emit_kani_harnesses_from_specs,
    extract_kani_assumptions_from_source, extract_kani_harness_names,
};
pub use pcc_ledger::{
    sha256_hex, AnnealLedger, KaniLedger, KaniRunStatus, PccLedger, Tier0Ledger,
};
pub use proptest_emit::emit_proptest_suite;
pub use witness::{
    fnv1a64_seed, FieldBounds, LawFailure, LawParam, LawSpec, LawSuite, LawType, LawsWitness,
    SeededRng,
};
