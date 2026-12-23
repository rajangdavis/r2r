#![forbid(unsafe_code)]

//! Graded whole-program epistemic trust ledger (`r2r report`).
//!
//! Evaluates live Tier-0 IR laws, scans Prism ASTs for Rust escape-hatch
//! axioms across units and composed parts, verifies digest-checked `ct-receipt.json`
//! and v2 `boundary.lock` conservation, and optionally bypasses cached build
//! manifests (`--no-cache`).

#[path = "report_helpers.rs"]
mod report_helpers;

use crate::doctor_provenance::lower_spec_to_ir;
use crate::runtime::{default_registry, default_suite, read_source_file};
use r2r_compose::{
    analyze_with_policy, build_boundary_lock_with_context, build_reflection,
    extract_vetted_ct_primitives, lower_direct_capabilities, read as read_compose,
    verify_against_lock, verify_self_digest, BoundaryLock, BoundaryLockContext, ComposeIr,
};
use r2r_core::r2r_laws::{
    BoundaryLockSummary, CtReceipt, EpistemicTrustReport, KaniLedger, KaniRunStatus,
    LawsAccounting, PccLedger, Tier0Ledger,
};
use r2r_core::{
    emit_kani_from_reflection, CompileError, CompilePolicy, DomainRegistry, ReflectionTable,
};
use r2r_ir::{
    eval_module_laws, ir_digest, optimize_and_analyze, EvalConfig, IrModule, DEFAULT_LAW_SEED,
};
use report_helpers::{
    collect_escape_hatch_axioms, load_cached_pcc, scan_ct_verification,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const REPORT_LAW_FUEL: u64 = 50_000;

struct PreparedUnit {
    reflection: ReflectionTable,
    invariants_ok: bool,
    compose_ir: Option<ComposeIr>,
    expected_boundary_lock: Option<BoundaryLock>,
    fallback_ir: Option<IrModule>,
    emitted_files: Option<BTreeMap<String, String>>,
}

fn resolve_report_target(raw_path: &str) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    let p = Path::new(if trimmed.is_empty() { "." } else { trimmed });
    if p.is_file() {
        return Ok(p.to_path_buf());
    }
    if !p.is_dir() {
        return Err(format!("report target `{}` does not exist", p.display()));
    }
    for candidate in ["compose.rbst", "app.rbst", "config/routes.rbst"] {
        let c = p.join(candidate);
        if c.is_file() {
            return Ok(c);
        }
    }
    let mut found: Vec<PathBuf> = fs::read_dir(p)
        .map_err(|e| format!("cannot read directory `{}`: {e}", p.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|path| path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("rbst"))
        .collect();
    found.sort();
    match found.len() {
        0 => Err(format!("no .rbst file found in directory `{}`", p.display())),
        1 => Ok(found.remove(0)),
        _ => {
            let names: Vec<String> = found
                .iter()
                .filter_map(|f| f.file_name().and_then(|n| n.to_str()).map(str::to_string))
                .collect();
            Err(format!(
                "multiple .rbst files found in `{}` ({}); pass an explicit file path",
                p.display(),
                names.join(", ")
            ))
        }
    }
}

fn is_boundary_lock_error(err: &CompileError) -> bool {
    err.diagnostics.iter().any(|d| {
        d.code
            .as_deref()
            .is_some_and(|c| c.starts_with("E-COMPOSE-BOUNDARY"))
    })
}

fn safe_lock_context(lock_dir: &Path) -> BoundaryLockContext {
    let mut ctx = BoundaryLockContext::default();
    let cargo_lock = lock_dir.join("Cargo.lock");
    if let Ok(raw) = fs::read_to_string(&cargo_lock) {
        ctx.vetted_ct_primitives = extract_vetted_ct_primitives(&raw);
    }
    let ct_receipt = lock_dir.join("ct-receipt.json");
    if let Ok(raw) = fs::read_to_string(&ct_receipt) {
        if let Ok(receipt) = CtReceipt::from_json(&raw) {
            if receipt.all_ct_passed && receipt.all_dse_passed {
                let has_conflict = receipt.vetted_ct_primitives.iter().any(|(pkg, sum)| {
                    ctx.vetted_ct_primitives.get(pkg).is_some_and(|existing| existing != sum)
                });
                if !has_conflict {
                    ctx.ct_receipt_sha256 = Some(receipt.receipt_sha256);
                    for (pkg, sum) in receipt.vetted_ct_primitives {
                        ctx.vetted_ct_primitives.entry(pkg).or_insert(sum);
                    }
                }
            }
        }
    }
    ctx
}

fn prepare_unit(target_path: &str, src: &str, root_kw: &str, spec_dir: &Path) -> Result<PreparedUnit, String> {
    let registry = default_registry();
    let suite = default_suite();
    let policy = CompilePolicy::default();
    match registry.emit_unit(target_path, src, &policy, &suite) {
        Ok(unit) => {
            let (compose_ir, expected_boundary_lock) = if root_kw == "compose" {
                let (ir, analyzed) = r2r_compose::compile_with_policy(target_path, src, &policy)
                    .map_err(|e| e.to_string())?;
                (Some(ir), Some(analyzed.boundary_lock))
            } else {
                (None, None)
            };
            Ok(PreparedUnit {
                reflection: unit.reflection,
                invariants_ok: true,
                compose_ir,
                expected_boundary_lock,
                fallback_ir: None,
                emitted_files: Some(unit.files),
            })
        }
        Err(err) if root_kw == "compose" && is_boundary_lock_error(&err) => {
            let ir_with_path = read_compose(target_path, src).map_err(|e| e.to_string())?;
            let mut ir_no_lock = ir_with_path.clone();
            ir_no_lock.path.clear();
            let analyzed = analyze_with_policy(&ir_no_lock, &policy).map_err(|e| e.to_string())?;
            let reflection = build_reflection(&ir_with_path, &analyzed);
            let invariants_ok = suite.run(&reflection, &BTreeMap::new(), &policy).is_ok();
            let ctx = safe_lock_context(spec_dir);
            let expected = build_boundary_lock_with_context(&ir_with_path, &analyzed.links, &ctx);
            let fallback_ir = lower_direct_capabilities(&ir_with_path, &analyzed).ok();
            Ok(PreparedUnit {
                reflection,
                invariants_ok,
                compose_ir: Some(ir_with_path),
                expected_boundary_lock: Some(expected),
                fallback_ir,
                emitted_files: None,
            })
        }
        Err(err) => Err(err.to_string()),
    }
}

fn scan_boundary_lock(spec_dir: &Path, expected: Option<&BoundaryLock>) -> BoundaryLockSummary {
    let lock_path = spec_dir.join("boundary.lock");
    if !lock_path.is_file() {
        return BoundaryLockSummary::default();
    }
    let raw = match fs::read_to_string(&lock_path) {
        Ok(s) => s,
        Err(e) => {
            return BoundaryLockSummary {
                present: true,
                error: Some(format!("failed to read `{}`: {e}", lock_path.display())),
                ..BoundaryLockSummary::default()
            };
        }
    };
    let pinned: BoundaryLock = match serde_json::from_str(&raw) {
        Ok(l) => l,
        Err(e) => {
            return BoundaryLockSummary {
                present: true,
                error: Some(format!("invalid boundary.lock JSON: {e}")),
                ..BoundaryLockSummary::default()
            };
        }
    };
    let schema_version = Some(pinned.schema_version);
    let compose_fp = (!pinned.compose_fp.is_empty()).then(|| pinned.compose_fp.clone());
    let ct_receipt_sha256 = pinned.ct_receipt_sha256.clone();
    if let Err(e) = verify_self_digest(&pinned) {
        return BoundaryLockSummary {
            present: true,
            schema_version,
            self_digest_valid: false,
            drifted: false,
            compose_fp,
            ct_receipt_sha256,
            error: Some(e.to_string()),
        };
    }
    let (drifted, error) = match expected {
        Some(exp) => match verify_against_lock(exp, &raw) {
            Ok(()) => (false, None),
            Err(e) => {
                let is_drift = e
                    .diagnostics
                    .iter()
                    .any(|d| d.code.as_deref() == Some("E-COMPOSE-BOUNDARY-DRIFT"));
                (is_drift, Some(e.to_string()))
            }
        },
        None => (false, None),
    };
    BoundaryLockSummary {
        present: true,
        schema_version,
        self_digest_valid: true,
        drifted,
        compose_fp,
        ct_receipt_sha256,
        error,
    }
}

pub fn run_report(path: &str, format: &str, no_cache: bool) -> Result<String, String> {
    let resolved = resolve_report_target(path)?;
    let target_path = resolved.to_string_lossy().into_owned();
    let src = read_source_file(&target_path)?;
    let spec_dir = resolved
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let root_kw = DomainRegistry::detect_root(&src)
        .map_err(|e| e.to_string())?
        .unwrap_or_default();

    let prepared = prepare_unit(&target_path, &src, &root_kw, spec_dir)?;
    let axioms = collect_escape_hatch_axioms(
        &target_path,
        &src,
        &prepared.reflection,
        prepared.compose_ir.as_ref(),
    )?;

    let mut ir_mod_opt = lower_spec_to_ir(&target_path, &src).or(prepared.fallback_ir);
    let ir_sha256 = ir_mod_opt.as_mut().map(|ir_mod| {
        let _ = optimize_and_analyze(ir_mod);
        ir_digest(ir_mod).sha256
    });

    let declared = ir_mod_opt
        .as_ref()
        .map_or(0, |m| m.laws.len())
        .max(prepared.reflection.laws.len()) as u64;
    let (executed, passed, failed, total_cases, prop_exec, ex_exec) = match ir_mod_opt.as_ref() {
        Some(ir_mod) if !ir_mod.laws.is_empty() => {
            let cfg = EvalConfig {
                fuel: REPORT_LAW_FUEL,
                ..EvalConfig::default()
            };
            let report = eval_module_laws(ir_mod, DEFAULT_LAW_SEED, None, &cfg);
            let exec = report.laws.len() as u64;
            let pass = report.laws.iter().filter(|l| l.passed).count() as u64;
            let fail = report.laws.iter().filter(|l| !l.passed).count() as u64;
            let prop_exec = report
                .laws
                .iter()
                .filter(|res| {
                    ir_mod
                        .laws
                        .iter()
                        .find(|l| l.name == res.name)
                        .is_some_and(|l| !l.params.is_empty())
                })
                .count() as u64;
            (exec, pass, fail, report.total_cases, prop_exec, exec.saturating_sub(prop_exec))
        }
        _ => (0, 0, 0, 0, 0, 0),
    };
    let laws = LawsAccounting::new(declared, executed, passed, failed, prop_exec, ex_exec, false);
    let property_laws = prepared
        .reflection
        .laws
        .iter()
        .filter(|l| l.is_property)
        .count()
        .max(
            ir_mod_opt
                .as_ref()
                .map_or(0, |m| m.laws.iter().filter(|l| !l.params.is_empty()).count()),
        );
    let invariants_passed = if prepared.invariants_ok {
        default_suite()
            .pass_names()
            .into_iter()
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    let tier0 = Tier0Ledger {
        total_laws: declared as usize,
        property_laws,
        total_cases,
        non_vacuous: laws.non_vacuous,
        invariants_passed,
    };

    let (cached_kani, cached_anneal) = load_cached_pcc(
        spec_dir,
        &prepared.reflection.unit_name,
        ir_sha256.as_deref(),
        &prepared.reflection,
        prepared.emitted_files.as_ref(),
        no_cache,
    );
    let kani = match cached_kani {
        Some(k) => Some(k),
        None => {
            let kani_src = emit_kani_from_reflection(&prepared.reflection);
            let ledger = KaniLedger::from_run(&kani_src, KaniRunStatus::EmittedUnproved);
            (ledger.harness_count > 0).then_some(ledger)
        }
    };
    let pcc_ledger = PccLedger {
        tier0,
        kani,
        anneal: cached_anneal,
    };

    let (ct, ct_note) = scan_ct_verification(spec_dir, &prepared.reflection.unit_name);
    let boundary_lock = if root_kw == "compose" {
        Some(scan_boundary_lock(
            spec_dir,
            prepared.expected_boundary_lock.as_ref(),
        ))
    } else {
        None
    };

    let report = EpistemicTrustReport::build(
        target_path,
        prepared.reflection.compiler,
        prepared.reflection.domain,
        prepared.reflection.unit_name,
        no_cache,
        laws,
        axioms,
        pcc_ledger,
        ct,
        boundary_lock,
        ir_sha256,
    );

    if format == "json" {
        report.to_json_pretty()
    } else {
        let mut text = report.format_text().trim_end().to_string();
        if let Some(note) = ct_note {
            text.push_str("\nCT Note: ");
            text.push_str(&note);
        }
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::report_helpers::{scan_file_escape_hatches, EscapeHatchScan};

    #[test]
    fn scan_escape_hatches_collects_multi_arg_use_bindings_and_kw_paths() {
        let src = r#"application "demo", version: "0.1.0" do
  use_bindings :alpha, :beta
  use_bindings file: "bindings/gamma.rbst"
  rust_file path: "rust/custom.rs"
  rust_file "rust/direct.rs", file: "rust/extra.rs"
end
"#;
        let mut acc = EscapeHatchScan::default();
        scan_file_escape_hatches("demo.rbst", src, &mut acc).expect("scan");
        assert_eq!(acc.use_bindings, vec!["alpha", "beta", "bindings/gamma.rbst"]);
        assert_eq!(acc.rust_files, vec!["rust/custom.rs", "rust/direct.rs", "rust/extra.rs"]);
    }

    #[test]
    fn scan_escape_hatches_scans_inside_body_run_law_and_fragment_blocks() {
        let src = r#"application "demo", version: "0.1.0" do
  fragment :card do
    rust_item "fn hidden_frag() {}"
  end
  get "/ping" do
    body do
      rust_fn :hidden_body
    end
  end
  law :always_ok do
    rust_crate "evil", "0.1"
  end
end
"#;
        let mut acc = EscapeHatchScan::default();
        scan_file_escape_hatches("demo.rbst", src, &mut acc).expect("scan");
        assert_eq!(acc.rust_items_count, 1);
        assert_eq!(acc.rust_fns, vec!["hidden_body"]);
        assert_eq!(acc.rust_crates, vec!["evil"]);
    }
}
