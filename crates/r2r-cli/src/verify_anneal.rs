use r2r_core::r2r_laws::KaniRunStatus;
use r2r_core::{
    AnnealBundle, AnnealLedger, AnnealRunResult, BuildManifest, KaniLedger, PccLedger,
    ReflectionTable, Tier0Ledger,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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
    _target: &str,
    _manifest: &BuildManifest,
    _out_dir: Option<&Path>,
    _strict: bool,
    _profile_choice: AnnealProfileChoice,
) -> Result<AnnealOutcome, String> {
    Err("--anneal synthetic rfl/concrete-vector emitters were removed in Wave 2A-0 (anti-theater); universal emitted-crate Lean 4 extraction is planned for CT-5b".to_string())
}
fn kani_command(subargs: &[&str]) -> Option<Command> {
    if std::env::var("R2R_SIMULATE_NO_KANI").ok().as_deref() == Some("1") {
        return None;
    }
    if let Ok(bin) = std::env::var("R2R_KANI_BIN") {
        let trimmed = bin.trim();
        if !trimmed.is_empty() {
            let mut cmd = Command::new(trimmed);
            if Path::new(trimmed).file_name().and_then(|s| s.to_str()) == Some("cargo") {
                cmd.arg("kani");
            }
            cmd.args(subargs);
            return Some(cmd);
        }
    }
    let mut cmd = Command::new("cargo");
    cmd.arg("kani").args(subargs);
    Some(cmd)
}

fn probe_kani_version() -> Option<String> {
    let out = kani_command(&["--version"])?.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let base = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if base.is_empty() {
        return None;
    }
    if let Ok(bin) = std::env::var("R2R_KANI_BIN") {
        let trimmed = bin.trim();
        if !trimmed.is_empty() {
            return Some(format!("{base} [bin={trimmed}]"));
        }
    }
    Some(base)
}

pub(super) fn probe_kani_available() -> bool {
    probe_kani_version().is_some()
}

fn create_kani_temp_crate(kani_src: &str) -> Result<AnnealWorkDir, String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let wd = std::env::temp_dir().join(format!("r2r_kani_cli_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&wd);
    let src_dir = wd.join("src");
    fs::create_dir_all(&src_dir)
        .map_err(|e| format!("failed to create kani temp dir '{}': {e}", wd.display()))?;
    let guard = AnnealWorkDir(wd, true);
    fs::write(
        guard.0.join("Cargo.toml"),
        r#"[package]
name = "r2r_kani_verify"
version = "0.1.0"
edition = "2021"

[workspace]
"#,
    )
    .map_err(|e| format!("failed to write kani Cargo.toml: {e}"))?;
    fs::write(src_dir.join("lib.rs"), kani_src)
        .map_err(|e| format!("failed to write kani src/lib.rs: {e}"))?;
    Ok(guard)
}

fn run_single_kani_cmd(work_dir: &Path, subargs: &[&str]) -> (KaniRunStatus, String) {
    let Some(mut cmd) = kani_command(subargs) else {
        return (
            KaniRunStatus::ToolchainMissing,
            "--kani --strict FAILED (fail-closed): cargo-kani is not installed".to_string(),
        );
    };
    match cmd.current_dir(work_dir).output() {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            match parse_kani_output_vacuity(&stdout, &stderr) {
                Ok(()) => (KaniRunStatus::Proved, "proved".to_string()),
                Err(reason) => (
                    KaniRunStatus::Failed,
                    format!("--kani --strict FAILED (fail-closed): {reason}"),
                ),
            }
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = stderr.trim();
            let detail = if detail.is_empty() { stdout.trim() } else { detail };
            (
                KaniRunStatus::Failed,
                format!("--kani --strict FAILED (fail-closed): cargo-kani exited {}: {}", out.status, detail),
            )
        }
        Err(e) => (
            KaniRunStatus::Failed,
            format!("--kani --strict FAILED (fail-closed): failed to execute cargo-kani: {e}"),
        ),
    }
}

pub(super) fn read_emitted_crate_kani_src(dir: &Path) -> Result<Option<String>, String> {
    if !dir.join("Cargo.toml").is_file() {
        return Ok(None);
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let root_kani = dir.join("kani_proofs.rs");
    if root_kani.is_file() {
        files.push(("kani_proofs.rs".to_string(), root_kani));
    }
    if dir.join("src").is_dir() {
        collect_rs_files(dir, &dir.join("src"), &mut files);
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files.dedup_by(|a, b| a.0 == b.0);
    let mut matched = Vec::new();
    for (_rel, path) in files {
        let s = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
        if !r2r_core::r2r_laws::extract_kani_harness_names(&s).is_empty() {
            matched.push(s);
        }
    }
    Ok((!matched.is_empty()).then(|| matched.join("\n")))
}

fn crate_has_kani_harnesses(dir: &Path) -> bool {
    read_emitted_crate_kani_src(dir)
        .ok()
        .flatten()
        .is_some()
}

fn collect_rs_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else { return; };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(root, &p, out);
        } else if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("rs") {
            if let Ok(rel) = p.strip_prefix(root) {
                out.push((rel.to_string_lossy().replace('\\', "/"), p));
            }
        }
    }
}

fn compute_emitted_crate_sha256(dir: &Path) -> String {
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let toml = dir.join("Cargo.toml");
    if toml.is_file() { files.push(("Cargo.toml".to_string(), toml)); }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("rs") {
                if let Some(n) = p.file_name().and_then(|s| s.to_str()) { files.push((n.to_string(), p)); }
            }
        }
    }
    if dir.join("src").is_dir() { collect_rs_files(dir, &dir.join("src"), &mut files); }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files.dedup_by(|a, b| a.0 == b.0);
    let mut buf = Vec::new();
    for (rel, path) in files {
        let bytes = fs::read(&path).unwrap_or_default();
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(bytes.len().to_string().as_bytes());
        buf.push(0);
        buf.extend_from_slice(&bytes);
        buf.push(b'\n');
    }
    r2r_core::r2r_laws::sha256_hex(&buf)
}

pub(super) fn execute_kani_harness(
    kani_src: &str,
    harness_count: usize,
    out_dir: Option<&Path>,
    cache_root: &Path,
    no_cache: bool,
) -> (KaniRunStatus, String) {
    if harness_count == 0 {
        return (
            KaniRunStatus::Empty,
            "[kani] status=empty; 0 #[kani::proof] harnesses emitted".to_string(),
        );
    }
    let Some(kani_ver) = probe_kani_version() else {
        return (
            KaniRunStatus::ToolchainMissing,
            "--kani --strict FAILED (fail-closed): cargo-kani is not installed".to_string(),
        );
    };
    let existing_crate = out_dir.filter(|d| crate_has_kani_harnesses(d));
    let harness_names = r2r_core::r2r_laws::extract_kani_harness_names(kani_src);
    let src_sha = existing_crate
        .map(compute_emitted_crate_sha256)
        .unwrap_or_else(|| r2r_core::r2r_laws::sha256_hex(kani_src.as_bytes()));
    let mut cached_hits = 0usize;
    let mut uncached: Vec<(String, String)> = Vec::new();
    for name in &harness_names {
        let key = crate::proof_cache::kani_harness_cache_key(&src_sha, name, &kani_ver);
        if !no_cache
            && crate::proof_cache::load_kani_cache_entry(cache_root, &key, &src_sha, name, &kani_ver).is_some()
        {
            cached_hits += 1;
        } else {
            uncached.push((name.clone(), key));
        }
    }
    if uncached.is_empty() && !harness_names.is_empty() {
        return (
            KaniRunStatus::Proved,
            format!("[kani] status=proved; cargo-kani proved {harness_count} harness(es) ({cached_hits} cached)"),
        );
    }
    let _temp_guard: Option<AnnealWorkDir>;
    let work_dir = if let Some(d) = existing_crate {
        _temp_guard = None;
        d.to_path_buf()
    } else {
        let dir = match create_kani_temp_crate(kani_src) {
            Ok(dir) => dir,
            Err(e) => return (KaniRunStatus::Failed, e),
        };
        let p = dir.0.clone();
        _temp_guard = Some(dir);
        p
    };
    if harness_names.len() <= 1 {
        let (status, msg) = run_single_kani_cmd(&work_dir, &["--default-unwind", "40"]);
        if status != KaniRunStatus::Proved {
            return (status, msg);
        }
        let note = format!("[kani] status=proved; cargo-kani proved {harness_count} harness(es)");
        if !no_cache {
            for (name, key) in &uncached {
                crate::proof_cache::store_kani_cache_entry(
                    cache_root, key, &src_sha, name, &kani_ver, KaniRunStatus::Proved, &note,
                );
            }
        }
        return (KaniRunStatus::Proved, note);
    }
    // Run Kani harnesses sequentially within a shared work_dir to avoid Cargo
    // target-dir lock contention and multi-process CBMC OOMs on CI runners.
    let workers = 1usize;
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let failure: std::sync::Mutex<Option<(KaniRunStatus, String)>> = std::sync::Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if failure.lock().is_ok_and(|g| g.is_some()) {
                    break;
                }
                let pos = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if pos >= uncached.len() {
                    break;
                }
                let (ref name, ref key) = uncached[pos];
                let (status, msg) = run_single_kani_cmd(&work_dir, &["--default-unwind", "40", "--harness", name]);
                if status == KaniRunStatus::Proved {
                    if !no_cache {
                        let note = format!("[kani] status=proved; harness={name}");
                        crate::proof_cache::store_kani_cache_entry(
                            cache_root, key, &src_sha, name, &kani_ver, KaniRunStatus::Proved, &note,
                        );
                    }
                } else if let Ok(mut guard) = failure.lock() {
                    if guard.is_none() {
                        *guard = Some((status, msg));
                    }
                }
            });
        }
    });
    if let Ok(Some(err)) = failure.into_inner() {
        return err;
    }
    (
        KaniRunStatus::Proved,
        format!(
            "[kani] status=proved; cargo-kani proved {harness_count} harness(es) ({cached_hits} cached, {} executed)",
            uncached.len()
        ),
    )
}

pub(super) fn build_pcc_ledger(
    reflection: Option<&ReflectionTable>,
    kani_outcome: Option<(&str, KaniRunStatus)>,
    anneal: Option<&AnnealOutcome>,
) -> PccLedger {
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
    let kani = kani_outcome.map(|(src, status)| KaniLedger::from_run(src, status));
    let anneal = anneal.map(|a| AnnealLedger::from_bundle_and_run(&a.bundle, &a.run));
    PccLedger {
        tier0,
        kani,
        anneal,
    }
}

fn has_unsatisfiable_cover_property(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.contains("UNSATISFIABLE") && !trimmed.starts_with("SAT checker:")
    })
}

pub(super) fn parse_kani_output_vacuity(stdout: &str, stderr: &str) -> Result<(), String> {
    let combined = format!("{stdout}\n{stderr}");
    if has_unsatisfiable_cover_property(&combined) {
        return Err("cargo-kani reported UNSATISFIABLE cover property (vacuous proof)".to_string());
    }
    if has_zero_cover_properties(&combined) {
        return Err("cargo-kani reported 0 cover properties satisfied (vacuous proof)".to_string());
    }
    if combined.contains("VERIFICATION:- FAILED") {
        return Err("cargo-kani reported VERIFICATION:- FAILED".to_string());
    }
    let successful_markers = combined.matches("VERIFICATION:- SUCCESSFUL").count();
    let summary_verified = parse_complete_verified_count(&combined);
    let executed_ok = successful_markers > 0 || summary_verified.is_some_and(|n| n > 0);
    if !executed_ok || summary_verified == Some(0) {
        return Err(
            "cargo-kani exited 0 without verifying >= 1 proof harness (0 harnesses executed)"
                .to_string(),
        );
    }
    Ok(())
}

fn has_zero_cover_properties(text: &str) -> bool {
    let needle = "0 of ";
    let mut rest = text;
    while let Some(idx) = rest.find(needle) {
        let after = &rest[idx + needle.len()..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() && after[digits.len()..].starts_with(" cover propert") {
            return true;
        }
        rest = &rest[idx + needle.len()..];
    }
    false
}

fn parse_complete_verified_count(text: &str) -> Option<usize> {
    for line in text.lines() {
        if let Some(idx) = line.find("Complete - ") {
            let after = line[idx + "Complete - ".len()..].trim_start();
            let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() && after[digits.len()..].contains("successfully verified") {
                if let Ok(n) = digits.parse::<usize>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{crate_has_kani_harnesses, compute_emitted_crate_sha256, parse_kani_output_vacuity};
    use std::fs;

    #[test]
    fn kani_output_accepts_non_vacuous_verified_harness() {
        let out = "Checking harness kani_ok...\nStatus: SATISFIED\n1 of 1 cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n";
        assert!(parse_kani_output_vacuity(out, "").is_ok());

        let multi = "Complete - 2 successfully verified harnesses, 0 failures, 2 total.\n";
        assert!(parse_kani_output_vacuity(multi, "").is_ok());
    }

    #[test]
    fn kani_output_rejects_unsatisfiable_zero_cover_and_zero_harnesses() {
        let cbmc_sat_ok = "Running CBMC...\nSAT checker: instance is UNSATISFIABLE\n ** 1 of 1 cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n";
        assert!(parse_kani_output_vacuity(cbmc_sat_ok, "").is_ok());
        let unsat = "Checking harness kani_vac...\nStatus: UNSATISFIABLE\nVERIFICATION:- SUCCESSFUL\n";
        assert!(parse_kani_output_vacuity(unsat, "").is_err());

        let zero_cover = "Checking harness kani_vac...\n0 of 2 cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n";
        assert!(parse_kani_output_vacuity(zero_cover, "").is_err());

        assert!(parse_kani_output_vacuity("", "").is_err());
        assert!(parse_kani_output_vacuity("Complete - 0 successfully verified harnesses, 0 failures, 0 total.", "").is_err());
    }
    #[test]
    fn external_kani_proofs_crate_discovered_and_sha_covers_all_rs_files() {
        let td = std::env::temp_dir().join(format!("r2r_va_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(td.join("src")).unwrap();
        fs::write(td.join("Cargo.toml"), "[package]\nname=\"x\"\nversion=\"0.1.0\"\nedition=\"2021\"\n").unwrap();
        fs::write(td.join("src/lib.rs"), "pub fn f() -> u8 { 1 }\n").unwrap();
        assert!(!crate_has_kani_harnesses(&td));
        fs::write(td.join("src/kani_proofs.rs"), "#[kani::proof] fn k_ok() {}\n").unwrap();
        assert!(super::crate_has_kani_harnesses(&td));
        let h1 = compute_emitted_crate_sha256(&td);
        fs::write(td.join("src/lib.rs"), "pub fn f() -> u8 { 2 }\n").unwrap();
        let h2 = super::compute_emitted_crate_sha256(&td);
        assert_ne!(h1, h2);
        fs::remove_file(td.join("src/kani_proofs.rs")).unwrap();
        fs::create_dir_all(td.join("src/nested")).unwrap();
        fs::write(td.join("src/nested/proofs.rs"), "#[kani::proof] fn k_nested() {}\n").unwrap();
        assert!(super::crate_has_kani_harnesses(&td));
        let nested_src = super::read_emitted_crate_kani_src(&td).unwrap().expect("nested kani src");
        assert!(nested_src.contains("k_nested"));
        let _ = fs::remove_dir_all(&td);
    }
}
