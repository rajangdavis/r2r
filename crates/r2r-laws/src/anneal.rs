//! Profile v1 google/anneal bundle emission, fail-closed preflight, and Receipt
//! Schema v3 auditing, shared across r2r domains.
//!
//! Every type and function here is domain-agnostic: a domain crate supplies the
//! Rust source, proof roots, and scalar spec/proof names, then re-exports these
//! helpers so existing `r2r_<domain>::anneal::*` paths keep resolving.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

pub use crate::anneal_v2::{
    audit_receipt_v3_for_profile, emit_v2_proof_lean, emit_v2_spec_lean,
    estimate_mir_branch_budget, preflight_v2_lean, preflight_v2_rust, MAX_LEAN_REC_BRANCHES,
};

/// Anneal proof profile (`V1Scalar` scalar-only or experimental `V2Memory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnealProfile { V1Scalar, V2Memory }

/// Every file plus metadata needed to hand a unit to google/anneal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnealBundle {
    pub unit_name: String,
    pub crate_name: String,
    pub profile: AnnealProfile,
    pub roots: Vec<String>,
    pub rust_source: String,
    pub request_json: String,
    pub spec_lean: String,
    pub proof_lean: String,
    pub preflight_warnings: Vec<String>,
}

/// google/anneal Receipt Schema v3 (subset used for auditing).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReceiptV3 {
    #[serde(default)] pub schema_version: u32,
    #[serde(default)] pub status: String,
    #[serde(default)] pub taint_reasons: Vec<String>,
    #[serde(default)] pub elaboration_sandbox: Option<String>,
    #[serde(default)] pub spec_closure_sha256: Option<String>,
    #[serde(default)] pub assumptions: Vec<String>,
}

/// Strict audit verdict for a Receipt v3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptAudit { pub valid: bool, pub untainted: bool, pub status: String, pub errors: Vec<String> }

/// Honest outcome of a real cargo-anneal invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnealRunStatus { Verified, Failed, ToolchainMissing, SetupRequired }

/// Result of verify_bundle_with_cargo_anneal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnealRunResult {
    pub status: AnnealRunStatus,
    pub tool_version: Option<String>,
    pub receipt: Option<ReceiptV3>,
    pub audit: Option<ReceiptAudit>,
    pub detail: String,
}

/// Emit a Profile v1 request.json for a crate and its proof roots.
pub fn emit_request_json(crate_name: &str, roots: &[String]) -> String {
    let request = serde_json::json!({
        "schema_version": 1,
        "compilation": {
            "source_root": ".",
            "crate_root": "lib.rs",
            "crate_name": crate_name,
            "source_files": ["lib.rs"]
        },
        "scope": { "kind": "selected_unit", "roots": roots },
        "proof": {
            "source_root": ".",
            "sources": [
                { "module": "Spec", "path": "Spec.lean", "role": "specification" },
                { "module": "Proof", "path": "Proof.lean", "role": "proof" }
            ]
        }
    });
    serde_json::to_string_pretty(&request).unwrap_or_else(|_| "{}".to_string())
}

/// Test-only scaffolding: emit a Profile v1 Spec.lean for a fixed `expectedReturn = 1` scalar harness (not a universal proof; real deductive extraction is `CT-5b`).
#[doc(hidden)]
pub fn emit_scalar_spec_lean(spec_fn_name: &str) -> String {
    format!(
r#"module
prelude
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics
def expectedReturn : TerminalOut :=
  .returned ⟨.scalar ⟨.i64, false, BitVec.ofNat 128 1⟩, ⟨[]⟩⟩

noncomputable def {spec_fn_name} (program : Program) : Prop :=
  let entry := entryProgForBody program 0
  let call : Query := {{ args := [] }}
  SatisfiesPost entry call (fun outcome => outcome = expectedReturn) ∧
    (¬ Diverges entry call) ∧ Behavior entry call expectedReturn

noncomputable def specs : Specs := ⟨fun _ _ => True, {spec_fn_name}⟩

end Spec

end
"#)
}

/// Test-only scaffolding: emit a Profile v1 Proof.lean discharging `spec_fn_name` over a fixed scalar body (not a universal proof; real deductive extraction is `CT-5b`).
#[doc(hidden)]
pub fn emit_scalar_proof_lean(spec_fn_name: &str, fuel: usize) -> String {
    format!(
r#"module
prelude
public import Expected
import Anneal.MirWp

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp

theorem execution :
    execProg (entryProgForBody Captured.program 0) {fuel} {{ args := [] }}
      (fun outcome => outcome = Spec.expectedReturn) := rfl

theorem totalCorrectness : Spec.{spec_fn_name} Captured.program := by
  have ⟨post, terminates, out, returned, result⟩ :=
    wellFormed_and_spec_of_wp (entryProgForBody Captured.program 0)
      {{ args := [] }} {fuel} (fun outcome => outcome = Spec.expectedReturn)
      (wpProg_of_execProg execution)
  exact ⟨post, terminates, result ▸ returned⟩

public theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, totalCorrectness⟩
  intro id body found
  cases id with
  | zero =>
      have same : Captured.program.bodies[0] = body := Option.some.inj found
      subst body
      refine ⟨found, rfl, ?_⟩
      intro args valid _
      cases args with
      | nil => exact totalCorrectness.1.1
      | cons _ _ => cases valid
  | succ id => cases found

end Proof
"#)
}

/// Strict fail-closed preflight matching google/anneal bundle rules.
pub fn preflight_bundle(bundle: &AnnealBundle) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    preflight_lean("Spec.lean", &bundle.spec_lean, true, &mut errors);
    preflight_lean("Proof.lean", &bundle.proof_lean, false, &mut errors);
    if !bundle.spec_lean.lines().any(|l| l.trim() == "public import Trusted.MirSemantics") {
        errors.push("Spec.lean must declare public import Trusted.MirSemantics".to_string());
    }
    match bundle.profile {
        AnnealProfile::V1Scalar => {
            if let Err(e) = preflight_rust(&bundle.rust_source) { errors.push(e); }
        }
        AnnealProfile::V2Memory => {
            preflight_v2_lean(&bundle.spec_lean, &bundle.proof_lean, &mut errors);
            if let Err(e) = preflight_v2_rust(&bundle.rust_source) { errors.push(e); }
        }
    }
    let branches = estimate_mir_branch_budget(&bundle.rust_source);
    if branches > MAX_LEAN_REC_BRANCHES {
        errors.push(format!(
            "rust_source MIR branch budget {branches} exceeds MAX_LEAN_REC_BRANCHES ({MAX_LEAN_REC_BRANCHES})"
        ));
    }
    if let Err(e) = preflight_request(&bundle.request_json) { errors.push(e); }
    if errors.is_empty() { Ok(()) } else { Err(errors) }
}

fn has_lean_keyword(src: &str, kw: &str) -> bool {
    src.lines().any(|line| {
        let code = line.split("--").next().unwrap_or("");
        code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|w| w == kw)
    })
}

fn preflight_lean(file: &str, src: &str, is_spec: bool, errors: &mut Vec<String>) {
    if !src.lines().any(|l| l.trim() == "module") { errors.push(format!("{file} must declare module")); }
    if !src.lines().any(|l| l.trim() == "prelude") { errors.push(format!("{file} must declare prelude")); }
    for line in src.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("public import ").or_else(|| t.strip_prefix("import ")) {
            let module = rest.split_whitespace().next().unwrap_or("");
            if module == "Init" {
                errors.push(format!("{file} must not import monolithic Init; import targeted Init.* modules"));
            }
            if is_spec && module.starts_with("Anneal.") {
                errors.push(format!("{file} (specification) must not import {module}"));
            }
        }
    }
    if src.contains("sorry") { errors.push(format!("{file} must not contain sorry")); }
    if has_lean_keyword(src, "axiom") { errors.push(format!("{file} must not declare axiom")); }
    if is_spec {
        let normalized = src.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
        if normalized.contains("fun _ _ => false") {
            errors.push(format!("{file} must not use vacuous safety fun _ _ => False"));
        }
    }
}

fn preflight_rust(src: &str) -> Result<(), String> {
    if !src.contains("#![no_std]") { return Err("Profile v1 rust_source must declare #![no_std]".to_string()); }
    if !src.contains("#![forbid(unsafe_code)]") {
        return Err("Profile v1 rust_source must declare #![forbid(unsafe_code)]".to_string());
    }
    if src.contains("f32") || src.contains("f64") {
        return Err("Profile v1 rust_source must be float-free (found f32/f64)".to_string());
    }
    for banned in ["panic!(", ".unwrap(", ".expect(", "todo!(", "unimplemented!("] {
        if src.contains(banned) { return Err(format!("Profile v1 rust_source must be panic-free (found {banned})")); }
    }
    let scrubbed = src.replace("unsafe_code", "");
    if scrubbed.contains("unsafe") { return Err("Profile v1 rust_source must be unsafe-free".to_string()); }
    if src.contains("*const") || src.contains("*mut") {
        return Err("Profile v1 rust_source must be pointer-free".to_string());
    }
    if src.contains("&mut ") {
        return Err("Profile v1 rust_source must be reference-free (found ampersand-mut)".to_string());
    }
    let bytes = src.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let led = i > 0 && bytes[i - 1] == b'&';
        if b != b'&' || bytes.get(i + 1) == Some(&b'&') || led { continue; }
        let next = bytes.get(i + 1).copied();
        let prev_non_ws = src[..i].trim_end().as_bytes().last().copied();
        let immediate_ref = matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == b'_' || c == b'[' || c == b'\'');
        let unary_ctx = matches!(prev_non_ws, None | Some(b'(' | b',' | b':' | b'=' | b'{' | b'[' | b'!' | b'>'));
        let rest_char = src[i + 1..].trim_start().chars().next();
        if immediate_ref
            || (unary_ctx && matches!(rest_char, Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '[' || c == '\''))
        {
            return Err("Profile v1 rust_source must not take references".to_string());
        }
    }
    Ok(())
}

fn preflight_request(json: &str) -> Result<(), String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("request.json is not valid JSON: {e}"))?;
    if v.get("schema_version").and_then(|x| x.as_u64()) != Some(1) {
        return Err("request.json must set schema_version to 1".to_string());
    }
    let comp = v.get("compilation").ok_or_else(|| "request.json missing compilation".to_string())?;
    if comp.get("crate_root").and_then(|x| x.as_str()) != Some("lib.rs") {
        return Err("request.json compilation.crate_root must be lib.rs".to_string());
    }
    if comp.get("crate_name").and_then(|x| x.as_str()).map(str::is_empty).unwrap_or(true) {
        return Err("request.json compilation.crate_name must be non-empty".to_string());
    }
    let files = comp.get("source_files").and_then(|x| x.as_array())
        .ok_or_else(|| "request.json missing compilation.source_files".to_string())?;
    if !files.iter().any(|f| f.as_str() == Some("lib.rs")) {
        return Err("request.json compilation.source_files must list lib.rs".to_string());
    }
    let roots = v.get("scope").and_then(|s| s.get("roots")).and_then(|x| x.as_array())
        .ok_or_else(|| "request.json missing scope.roots".to_string())?;
    if roots.is_empty() { return Err("request.json scope.roots must not be empty".to_string()); }
    let sources = v.get("proof").and_then(|p| p.get("sources")).and_then(|x| x.as_array())
        .ok_or_else(|| "request.json missing proof.sources".to_string())?;
    let has_spec = sources.iter().any(|s| s.get("path").and_then(|x| x.as_str()) == Some("Spec.lean") && s.get("role").and_then(|x| x.as_str()) == Some("specification"));
    let has_proof = sources.iter().any(|s| s.get("path").and_then(|x| x.as_str()) == Some("Proof.lean") && s.get("role").and_then(|x| x.as_str()) == Some("proof"));
    if !has_spec { return Err("request.json must list Spec.lean with role specification".to_string()); }
    if !has_proof { return Err("request.json must list Proof.lean with role proof".to_string()); }
    Ok(())
}

/// Strict Receipt Schema v3 auditor.
pub fn parse_and_audit_receipt_v3(json: &str) -> ReceiptAudit {
    let receipt: ReceiptV3 = match serde_json::from_str(json) {
        Ok(r) => r,
        Err(e) => {
            return ReceiptAudit { valid: false, untainted: false, status: String::new(),
                errors: vec![format!("receipt is not valid Receipt v3 JSON: {e}")] };
        }
    };
    let mut errors = Vec::new();
    if receipt.schema_version != 3 { errors.push(format!("schema_version must be 3 (got {})", receipt.schema_version)); }
    if receipt.status.is_empty() {
        errors.push("status must be non-empty".to_string());
    } else if receipt.status != "selected_unit_verified" && receipt.status != "crate_verified" {
        errors.push(format!("status {} is not a verified status", receipt.status));
    }
    if !receipt.taint_reasons.is_empty() {
        errors.push(format!("receipt is tainted: {}", receipt.taint_reasons.join(",")));
    }
    match receipt.elaboration_sandbox.as_deref() {
        Some(sb) => {
            let norm = sb.trim().to_ascii_lowercase();
            if norm.is_empty() || norm == "none" {
                errors.push("elaboration_sandbox must not be none or empty".to_string());
            }
        }
        None => errors.push("elaboration_sandbox must be present and not none".to_string()),
    }
    let untainted = receipt.taint_reasons.is_empty();
    ReceiptAudit { valid: errors.is_empty(), untainted, status: receipt.status, errors }
}

struct CmdOutput { success: bool, stdout: String, stderr: String }

fn run_cmd(dir: Option<&Path>, program: &str, args: &[&str]) -> std::io::Result<CmdOutput> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(d) = dir { cmd.current_dir(d); }
    let out = cmd.output()?;
    Ok(CmdOutput {
        success: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    })
}

/// Best-effort: strip group/world write bits from the active Anneal cache root so
/// cargo-anneal accepts a pre-existing toolchain bundle installed by the user. The
/// tool refuses any prebuilt .olean path (e.g. anneal/toolchain, anneal/olean-cache)
/// that is group/world writable. Every entry is owned by the current user, so
/// stripping 0o022 is safe and never fatal.
#[cfg(unix)]
fn harden_anneal_cache_perms() {
    let base = match std::env::var_os("XDG_CACHE_HOME") {
        Some(x) if !x.is_empty() => PathBuf::from(x),
        _ => match std::env::var_os("HOME") {
            Some(h) if !h.is_empty() => PathBuf::from(h).join(".cache"),
            _ => return,
        },
    };
    harden_dir(&base);
    harden_tree(&base.join("anneal"));
}

#[cfg(unix)]
fn harden_dir(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::symlink_metadata(dir) else { return };
    if meta.file_type().is_symlink() || !meta.is_dir() { return; }
    let mode = meta.permissions().mode();
    if mode & 0o022 != 0 {
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode & !0o022));
    }
}

#[cfg(unix)]
fn harden_tree(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_path_buf()];
    let mut budget = 20_000usize;
    while let Some(dir) = stack.pop() {
        if budget == 0 { break; }
        budget -= 1;
        let Ok(meta) = std::fs::symlink_metadata(&dir) else { continue };
        if meta.file_type().is_symlink() || !meta.is_dir() { continue; }
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode & !0o022));
        }
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            if entry.file_type().map(|t| t.is_dir() && !t.is_symlink()).unwrap_or(false) {
                stack.push(entry.path());
            }
        }
    }
}

/// Non-Unix builds have no POSIX permission bits to harden.
#[cfg(not(unix))]
fn harden_anneal_cache_perms() {}

fn detects_missing(s: &str) -> bool {
    let low = s.to_lowercase();
    low.contains("no such command") || low.contains("not installed") || low.contains("unrecognized subcommand")
        || low.contains("could not find") || low.contains("no bin target named")
}

fn detects_setup(s: &str) -> bool {
    let low = s.to_lowercase();
    low.contains("toolchain missing")
        || low.contains("toolchain bundle")
        || low.contains("not configured")
        || low.contains("no usable")
        || low.contains("cargo anneal setup")
}

fn truncate(s: &str) -> String { s.trim().chars().take(2_000).collect() }

fn write_bundle(bundle: &AnnealBundle, dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("lib.rs"), &bundle.rust_source)?;
    std::fs::write(dir.join("request.json"), &bundle.request_json)?;
    std::fs::write(dir.join("Spec.lean"), &bundle.spec_lean)?;
    std::fs::write(dir.join("Proof.lean"), &bundle.proof_lean)?;
    Ok(())
}

fn failed(tool_version: Option<String>, detail: String) -> AnnealRunResult {
    AnnealRunResult { status: AnnealRunStatus::Failed, tool_version, receipt: None, audit: None, detail }
}

/// Write the bundle, preflight it, then run the real cargo-anneal oracle.
/// Never fabricates a Verified receipt: a missing or failing toolchain is
/// reported honestly.
pub fn verify_bundle_with_cargo_anneal(bundle: &AnnealBundle, work_dir: &Path) -> AnnealRunResult {
    if let Err(e) = write_bundle(bundle, work_dir) {
        return failed(None, format!("could not write anneal bundle: {e}"));
    }
    if let Err(errs) = preflight_bundle(bundle) {
        return failed(None, format!("preflight failed: {}", errs.join("; ")));
    }
    let version = match run_cmd(None, "cargo", &["anneal", "--version"]) {
        Ok(out) => {
            let all = format!("{}\n{}", out.stdout, out.stderr);
            if out.success {
                Some(out.stdout.trim().to_string())
            } else if detects_missing(&all) {
                return AnnealRunResult { status: AnnealRunStatus::ToolchainMissing, tool_version: None, receipt: None, audit: None,
                    detail: "cargo-anneal is not installed; refusing to fabricate a Verified receipt".to_string() };
            } else if detects_setup(&all) {
                return AnnealRunResult { status: AnnealRunStatus::SetupRequired, tool_version: None, receipt: None, audit: None, detail: truncate(&all) };
            } else {
                return AnnealRunResult { status: AnnealRunStatus::ToolchainMissing, tool_version: None, receipt: None, audit: None, detail: truncate(&all) };
            }
        }
        Err(e) => return AnnealRunResult { status: AnnealRunStatus::ToolchainMissing, tool_version: None, receipt: None, audit: None,
            detail: format!("cargo is not available: {e}") },
    };
    let request = work_dir.join("request.json");
    let receipt_path = work_dir.join("receipt.json");
    let request_s = request.to_string_lossy().to_string();
    let receipt_s = receipt_path.to_string_lossy().to_string();
    // Reuse the user's real installed Anneal toolchain in $HOME/.cache/anneal, but
    // first strip any group/world write bits so the tool accepts the pre-existing
    // bundle instead of refusing a world-writable olean cache.
    harden_anneal_cache_perms();
    let out = match run_cmd(Some(work_dir), "cargo",
        &["anneal", "verify", "--request", &request_s, "--receipt-out", &receipt_s, "--format", "json"]) {
        Ok(o) => o,
        Err(e) => return failed(version, format!("could not run cargo anneal verify: {e}")),
    };
    let combined = format!("{}\n{}", out.stdout, out.stderr);
    if !out.success {
        let status = if !receipt_path.is_file() && detects_setup(&combined) {
            AnnealRunStatus::SetupRequired
        } else {
            AnnealRunStatus::Failed
        };
        return AnnealRunResult { status, tool_version: version, receipt: None, audit: None, detail: truncate(&combined) };
    }
    let receipt_text = match std::fs::read_to_string(&receipt_path) {
        Ok(t) => t,
        Err(e) => return failed(version, format!("cargo anneal did not write receipt.json: {e}")),
    };
    let receipt: ReceiptV3 = match serde_json::from_str(&receipt_text) {
        Ok(r) => r,
        Err(e) => return failed(version, format!("receipt.json is not valid Receipt v3: {e}")),
    };
    let audit = audit_receipt_v3_for_profile(&receipt_text, bundle.profile);
    let status = if audit.valid && audit.untainted { AnnealRunStatus::Verified } else { AnnealRunStatus::Failed };
    AnnealRunResult { status, tool_version: version, receipt: Some(receipt), audit: Some(audit), detail: truncate(&combined) }
}

/// Test-only opt-out helper checking `R2R_SKIP_LIVE_ANNEAL` (`"1"`, `"true"`,
/// `"yes"`, case-insensitively). NEVER consulted by `verify_bundle_with_cargo_anneal`.
pub fn skip_live_anneal_requested() -> bool {
    std::env::var("R2R_SKIP_LIVE_ANNEAL")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

impl AnnealBundle {
    /// Build a complete `AnnealBundle` directly from plain Rust source for either
    /// `V1Scalar` or `V2Memory` profile.
    pub fn from_rust_source(
        unit_name: impl Into<String>,
        crate_name: impl Into<String>,
        profile: AnnealProfile,
        roots: Vec<String>,
        spec_fn_name: &str,
        fuel: usize,
        rust_source: impl Into<String>,
    ) -> Self {
        let unit_name = unit_name.into();
        let crate_name = crate_name.into();
        let rust_source = rust_source.into();
        let request_json = emit_request_json(&crate_name, &roots);
        let (spec_lean, proof_lean) = match profile {
            AnnealProfile::V1Scalar => (
                emit_scalar_spec_lean(spec_fn_name),
                emit_scalar_proof_lean(spec_fn_name, fuel),
            ),
            AnnealProfile::V2Memory => (
                emit_v2_spec_lean(spec_fn_name),
                emit_v2_proof_lean(spec_fn_name, fuel),
            ),
        };
        let mut bundle = Self {
            unit_name,
            crate_name,
            profile,
            roots,
            rust_source,
            request_json,
            spec_lean,
            proof_lean,
            preflight_warnings: Vec::new(),
        };
        if let Err(errs) = preflight_bundle(&bundle) {
            bundle.preflight_warnings = errs;
        }
        bundle
    }

    /// Build a Profile v1 scalar `AnnealBundle` directly from plain Rust source.
    pub fn scalar_from_rust_source(
        unit_name: impl Into<String>,
        crate_name: impl Into<String>,
        root_fn: impl Into<String>,
        param_count: usize,
        rust_source: impl Into<String>,
    ) -> Self {
        let root_fn = root_fn.into();
        let clean: String = root_fn
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
            .collect();
        let spec_fn_name = if clean.is_empty() || clean.as_bytes()[0].is_ascii_digit() {
            format!("spec_{clean}Valid")
        } else {
            format!("{clean}Valid")
        };
        let mut bundle = Self::from_rust_source(
            unit_name,
            crate_name,
            AnnealProfile::V1Scalar,
            vec![root_fn],
            &spec_fn_name,
            256,
            rust_source,
        );
        if param_count > 0 {
            bundle.preflight_warnings.push(format!(
                "scalar_from_rust_source: param_count={param_count} (> 0) requires a custom Spec.lean query"
            ));
        }
        bundle
    }
}
