use crate::runtime::read_source_file;
use r2r_core::{
    AnnealBundle, AnnealLedger, AnnealProfile, AnnealRunResult, AnnealRunStatus, BuildManifest,
    DomainRegistry, KaniLedger, PccLedger, ReflectionTable, Tier0Ledger,
};
use std::fs;
use std::path::{Path, PathBuf};

pub(super) struct AnnealOutcome {
    pub(super) profile: &'static str,
    pub(super) status: &'static str,
    pub(super) roots: Vec<String>,
    pub(super) note: String,
    pub(super) receipt: Option<r2r_core::anneal_emit::ReceiptV3>,
    pub(super) bundle: AnnealBundle,
    pub(super) run: AnnealRunResult,
}

struct AnnealWorkDir(PathBuf, bool);

impl Drop for AnnealWorkDir {
    fn drop(&mut self) {
        if self.1 {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AnnealProfileChoice {
    V1,
    V2,
    Auto,
}

fn anneal_profile_label(profile: AnnealProfile) -> &'static str {
    match profile {
        AnnealProfile::V1Scalar => "profile_v1_scalar",
        AnnealProfile::V2Memory => "profile_v2_memory",
    }
}

fn resolve_anneal_source(
    target: &str,
    manifest: &BuildManifest,
    out_dir: Option<&Path>,
) -> Result<String, String> {
    if Path::new(target).extension().and_then(|s| s.to_str()) == Some("rbst") {
        return Ok(target.to_string());
    }
    let candidate = Path::new(&manifest.source);
    let found = if candidate.is_file() {
        Some(candidate.to_path_buf())
    } else {
        out_dir
            .map(|d| d.join(&manifest.source))
            .filter(|p| p.is_file())
    };
    found
        .map(|p| p.to_string_lossy().into_owned())
        .ok_or_else(|| {
            format!(
                "--anneal requires a .rbst source file or an emitted directory whose manifest source resolves (source '{}' not found)",
                manifest.source
            )
        })
}

fn resolve_anneal_work_dir(out_dir: Option<&Path>) -> Result<AnnealWorkDir, String> {
    if let Some(dir) = out_dir {
        let wd = dir.join("anneal");
        let _ = fs::remove_dir_all(&wd);
        fs::create_dir_all(&wd)
            .map_err(|e| format!("failed to create anneal bundle dir '{}': {e}", wd.display()))?;
        return Ok(AnnealWorkDir(wd, false));
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let wd = std::env::temp_dir().join(format!("r2r_anneal_cli_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&wd);
    fs::create_dir_all(&wd)
        .map_err(|e| format!("failed to create anneal temp dir '{}': {e}", wd.display()))?;
    Ok(AnnealWorkDir(wd, true))
}

pub(super) fn parse_anneal_profile(raw: &str) -> Result<AnnealProfileChoice, String> {
    match raw {
        "" | "v1" => Ok(AnnealProfileChoice::V1),
        "v2" => Ok(AnnealProfileChoice::V2),
        "auto" => Ok(AnnealProfileChoice::Auto),
        other => Err(format!(
            "--anneal-profile invalid value '{other}'; expected one of: v1, v2, auto (fail-closed)"
        )),
    }
}

pub(super) fn resolve_anneal_result(
    target: &str,
    manifest: &BuildManifest,
    out_dir: Option<&Path>,
    strict: bool,
    profile_choice: AnnealProfileChoice,
) -> Result<AnnealOutcome, String> {
    let src_path = resolve_anneal_source(target, manifest, out_dir)?;
    let src = read_source_file(&src_path)?;
    let root = DomainRegistry::detect_root(&src).map_err(|e| e.to_string())?;
    let bundle = match root.as_deref() {
        Some("dsp") => {
            if profile_choice == AnnealProfileChoice::V2 {
                return Err(
                    "--anneal-profile v2 is not supported for dsp domain yet; use v1 or auto"
                        .to_string(),
                );
            }
            let ir = r2r_dsp::compile(&src_path, &src)
                .map_err(|e| format!("--anneal failed to compile dsp unit '{src_path}': {e}"))?;
            r2r_dsp::anneal::emit_dsp_anneal_bundle(&ir)
        }
        Some("core") => {
            let ir = r2r_zero_dsl::compile(&src_path, &src)
                .map_err(|e| format!("--anneal failed to compile core unit '{src_path}': {e}"))?;
            match profile_choice {
                AnnealProfileChoice::V1 => r2r_zero_dsl::anneal::emit_zero_anneal_bundle(&ir),
                AnnealProfileChoice::V2 => {
                    if !r2r_zero_dsl::anneal::has_v2_memory_constructs(&ir) {
                        return Err(
                            "--anneal-profile v2 requires a core unit declaring frame or fixed-array/bytes state fields"
                                .to_string(),
                        );
                    }
                    r2r_zero_dsl::anneal::emit_zero_anneal_v2_bundle(&ir)
                }
                AnnealProfileChoice::Auto => {
                    if r2r_zero_dsl::anneal::has_v2_memory_constructs(&ir) {
                        r2r_zero_dsl::anneal::emit_zero_anneal_v2_bundle(&ir)
                    } else {
                        r2r_zero_dsl::anneal::emit_zero_anneal_bundle(&ir)
                    }
                }
            }
        }
        Some("slm") => {
            if profile_choice == AnnealProfileChoice::V2 {
                return Err(
                    "--anneal-profile v2 is not supported for slm domain yet; use v1 or auto"
                        .to_string(),
                );
            }
            let ir = r2r_slm::compile(&src_path, &src)
                .map_err(|e| format!("--anneal failed to compile slm unit '{src_path}': {e}"))?;
            r2r_slm::anneal::emit_slm_anneal_bundle(&ir)
        }
        Some("laws") => {
            let ir = r2r_core::laws_domain::compile(&src_path, &src)
                .map_err(|e| format!("--anneal failed to compile laws unit '{src_path}': {e}"))?;
            match profile_choice {
                AnnealProfileChoice::V1 => {
                    r2r_core::laws_domain::emit_laws_anneal_bundle(&ir, AnnealProfile::V1Scalar)
                        .map_err(|e| format!("--anneal {e}"))?
                }
                AnnealProfileChoice::V2 => {
                    r2r_core::laws_domain::emit_laws_anneal_bundle(&ir, AnnealProfile::V2Memory)
                        .map_err(|e| format!("--anneal {e}"))?
                }
                AnnealProfileChoice::Auto => {
                    let prof = if r2r_core::laws_domain::has_v2_memory_constructs(&ir) {
                        AnnealProfile::V2Memory
                    } else {
                        AnnealProfile::V1Scalar
                    };
                    r2r_core::laws_domain::emit_laws_anneal_bundle(&ir, prof)
                        .map_err(|e| format!("--anneal {e}"))?
                }
            }
        }
        _ => {
            let detected = root.as_deref().unwrap_or("unknown");
            return Err(format!(
                "--anneal targets supported domains (dsp, core, slm, laws); detected unsupported domain '{detected}' in '{src_path}'"
            ));
        }
    };
    r2r_core::anneal_emit::preflight_bundle(&bundle)
        .map_err(|errs| format!("--anneal preflight failed (fail-closed): {}", errs.join("; ")))?;
    let work = resolve_anneal_work_dir(out_dir)?;
    let run = r2r_core::anneal_emit::verify_bundle_with_cargo_anneal(&bundle, &work.0);
    let profile = anneal_profile_label(bundle.profile);
    let profile_name = match bundle.profile {
        AnnealProfile::V1Scalar => "Profile v1",
        AnnealProfile::V2Memory => "Profile v2",
    };
    let roots = bundle.roots.clone();
    let receipt = run.receipt.clone();
    let (status, note) = match run.status {
        AnnealRunStatus::Failed => {
            return Err(format!(
                "--anneal cargo-anneal verification FAILED (fail-closed): {}",
                run.detail
            ));
        }
        AnnealRunStatus::Verified => {
            let tool = run.tool_version.as_deref().unwrap_or("unknown");
            let mut msg = format!(
                "[anneal] cargo-anneal verified {profile_name} bundle for '{}' (roots: {}; tool: {tool}; receipt schema v3)",
                bundle.unit_name,
                roots.join(", ")
            );
            if let Some(rcpt) = &receipt {
                if !rcpt.assumptions.is_empty() {
                    msg.push_str(&format!("; assumptions: {}", rcpt.assumptions.join("; ")));
                }
            }
            ("verified", msg)
        }
        AnnealRunStatus::ToolchainMissing => {
            if strict {
                return Err(format!(
                    "--anneal --strict FAILED (fail-closed): {}",
                    run.detail
                ));
            }
            (
                "toolchain_missing",
                format!(
                    "[anneal] cargo-anneal not installed; emitted preflighted {profile_name} Lean 4 bundle (roots: {}) - install cargo-anneal@0.2.0-alpha.17 and run cargo anneal setup to verify live",
                    roots.join(", ")
                ),
            )
        }
        AnnealRunStatus::SetupRequired => {
            if strict {
                return Err(format!(
                    "--anneal --strict FAILED (fail-closed): {}",
                    run.detail
                ));
            }
            (
                "setup_required",
                format!(
                    "[anneal] cargo-anneal present but setup required; emitted preflighted {profile_name} Lean 4 bundle (roots: {}) - run cargo anneal setup to verify live",
                    roots.join(", ")
                ),
            )
        }
    };
    Ok(AnnealOutcome {
        profile,
        status,
        roots,
        note,
        receipt,
        bundle,
        run,
    })
}

pub(super) fn build_pcc_ledger(
    reflection: Option<&ReflectionTable>,
    kani_source: Option<&str>,
    anneal: Option<&AnnealOutcome>,
) -> PccLedger {
    // r2r verify reflects declared laws but does not execute Tier-0 (run `r2r law` / `--diff`);
    // never fabricate executed case counts or invariants_passed without a real Tier-0 witness.
    let tier0 = match reflection {
        Some(r) => Tier0Ledger {
            total_laws: r.laws.len(),
            property_laws: r.laws.iter().filter(|l| l.is_property).count(),
            total_cases: 0,
            non_vacuous: false,
            invariants_passed: Vec::new(),
        },
        None => Tier0Ledger {
            total_laws: 0,
            property_laws: 0,
            total_cases: 0,
            non_vacuous: false,
            invariants_passed: Vec::new(),
        },
    };
    let kani = kani_source.map(KaniLedger::from_source);
    let anneal = anneal.map(|a| AnnealLedger::from_bundle_and_run(&a.bundle, &a.run));
    PccLedger {
        tier0,
        kani,
        anneal,
    }
}
