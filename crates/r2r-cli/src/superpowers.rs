#[path = "verify_anneal.rs"]
mod verify_anneal;

use crate::runtime::{default_registry, default_suite, read_source_file};
use r2r_core::r2r_laws::KaniRunStatus;
use r2r_core::{BuildManifest, CompilePolicy, EvolutionReport, ReflectionTable};
use verify_anneal::{
    build_pcc_ledger, execute_kani_harness, parse_anneal_profile, probe_kani_available,
    resolve_anneal_result,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
struct VerifyJson {
    verified: bool,
    schema_fp: String,
    compiler: String,
    domain: String,
    unit_name: String,
    artifacts_verified: usize,
    mismatches: Vec<String>,
    receipt_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pcc_ledger: Option<r2r_core::PccLedger>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kani_harnesses: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kani_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kani_note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kani_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anneal_profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anneal_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anneal_roots: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anneal_note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anneal_receipt: Option<r2r_core::anneal_emit::ReceiptV3>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anneal_bundle: Option<r2r_core::anneal_emit::AnnealBundle>,
}

#[derive(Serialize)]
struct SchemaDiffJson<'a> {
    #[serde(flatten)]
    report: &'a EvolutionReport,
    breaking: bool,
}

#[derive(Serialize)]
struct SchemaDdlDiffJson<'a> {
    adapter: &'a str,
    empty: bool,
    destructive: bool,
    requires_table_rebuild: bool,
    warnings: &'a [String],
    statements: &'a [String],
    sql: &'a str,
    diff: &'a r2r_sql::SchemaDiff,
}

fn is_excluded_verify_path(rel: &str) -> bool {
    matches!(rel, "r2r-manifest.json" | "receipt.html" | "kani_proofs.rs")
        || rel == "target"
        || rel.starts_with("target/")
        || rel == "sandbox"
        || rel.starts_with("sandbox/")
        || rel == "anneal"
        || rel.starts_with("anneal/")
        || rel == ".r2r-cache"
        || rel.starts_with(".r2r-cache/")
}

fn collect_emitted_files(
    base: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory `{}`: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("directory read error in `{}`: {e}", dir.display()))?;
        let path = entry.path();
        let rel = path
            .strip_prefix(base)
            .map_err(|e| format!("failed to relativize `{}`: {e}", path.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        if is_excluded_verify_path(&rel) {
            continue;
        }
        let ft = entry
            .file_type()
            .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
        if ft.is_dir() {
            collect_emitted_files(base, &path, out)?;
        } else if ft.is_file() {
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read artifact `{}`: {e}", path.display()))?;
            out.insert(rel, content);
        }
    }
    Ok(())
}

fn load_verify_target(
    target: &str,
) -> Result<(BuildManifest, Option<ReflectionTable>, BTreeMap<String, String>, Option<PathBuf>), String> {
    let path = Path::new(target);
    if path.is_dir() {
        let manifest_path = path.join("r2r-manifest.json");
        let raw = fs::read_to_string(&manifest_path).map_err(|e| {
            format!(
                "cannot read manifest `{}`: {e}",
                manifest_path.display()
            )
        })?;
        let manifest: BuildManifest = serde_json::from_str(&raw).map_err(|e| {
            format!(
                "invalid manifest JSON in `{}`: {e}",
                manifest_path.display()
            )
        })?;
        let mut actual = BTreeMap::new();
        collect_emitted_files(path, path, &mut actual)?;
        if !manifest.artifacts.iter().any(|a| a.path == "Cargo.lock") {
            actual.remove("Cargo.lock");
        }
        return Ok((manifest, None, actual, Some(path.to_path_buf())));
    }

    if path.extension().and_then(|s| s.to_str()) == Some("rbst") {
        let src = read_source_file(target)?;
        let registry = default_registry();
        let policy = CompilePolicy::default();
        let suite = default_suite();
        let unit = registry
            .emit_unit(target, &src, &policy, &suite)
            .map_err(|e| e.to_string())?;
        let pass_names = suite.pass_names();
        let manifest = BuildManifest::from_unit(&unit, &policy, &pass_names);
        return Ok((manifest, Some(unit.reflection), unit.files, None));
    }

    let raw = read_source_file(target)?;
    let manifest: BuildManifest = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid manifest JSON in `{target}`: {e}"))?;
    let out_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let mut actual = BTreeMap::new();
    collect_emitted_files(&out_dir, &out_dir, &mut actual)?;
    if !manifest.artifacts.iter().any(|a| a.path == "Cargo.lock") {
        actual.remove("Cargo.lock");
    }
    Ok((manifest, None, actual, Some(out_dir)))
}

fn resolve_kani_result(
    manifest: &BuildManifest,
    reflection: Option<&ReflectionTable>,
    out_dir: Option<&Path>,
    strict: bool,
    cache_root: &Path,
    no_cache: bool,
) -> Result<(String, usize, KaniRunStatus, String), String> {
    let emitted_crate_kani = out_dir
        .map(verify_anneal::read_emitted_crate_kani_src)
        .transpose()?
        .flatten();
    let kani_src = if let Some(crate_kani) = emitted_crate_kani {
        crate_kani
    } else if let Some(existing) = out_dir.map(|d| d.join("kani_proofs.rs")).filter(|p| p.is_file()) {
        fs::read_to_string(&existing)
            .map_err(|e| format!("failed to read `{}`: {e}", existing.display()))?
    } else if let Some(refl) = reflection {
        r2r_core::emit_kani_from_reflection(refl)
    } else {
        let candidate = Path::new(&manifest.source);
        let source_path = if candidate.is_file() {
            Some(candidate.to_path_buf())
        } else {
            out_dir
                .map(|d| d.join(&manifest.source))
                .filter(|p| p.is_file())
        };
        let Some(src_path) = source_path else {
            return Err(format!(
                "--kani requires a .rbst source file or existing kani_proofs.rs (source `{}` not found)",
                manifest.source
            ));
        };
        let src_str = src_path.to_string_lossy().into_owned();
        let src = read_source_file(&src_str)?;
        let unit = default_registry()
            .check_unit(&src_str, &src, &CompilePolicy::default(), &default_suite())
            .map_err(|e| e.to_string())?;
        r2r_core::emit_kani_from_reflection(&unit.reflection)
    };

    let harness_count = r2r_core::r2r_laws::extract_kani_harness_names(&kani_src).len();
    if harness_count == 0 {
        return Ok((
            kani_src,
            0,
            KaniRunStatus::Empty,
            "[kani] status=empty; 0 #[kani::proof] harnesses emitted".to_string(),
        ));
    }
    if !strict {
        let note = if probe_kani_available() {
            format!(
                "[kani] status=emitted_unproved; cargo-kani available; emitted bounded #[cfg(kani)] harnesses ({harness_count} harness(es)); pass --strict to execute cargo kani"
            )
        } else {
            format!(
                "[kani] status=emitted_unproved; emitted bounded #[cfg(kani)] harnesses ({harness_count} harness(es)); pass --strict to execute cargo kani"
            )
        };
        return Ok((kani_src, harness_count, KaniRunStatus::EmittedUnproved, note));
    }

    let (status, note) = execute_kani_harness(&kani_src, harness_count, out_dir, cache_root, no_cache);
    Ok((kani_src, harness_count, status, note))
}

#[allow(clippy::too_many_arguments)]
pub fn run_verify(
    target: &str,
    receipt: bool,
    html: bool,
    kani: bool,
    anneal: bool,
    strict: bool,
    anneal_profile: &str,
    diff: bool,
    seed: &str,
    cases: &str,
    format: &str,
    no_cache: bool,
) -> Result<String, String> {
    if strict && !anneal && !kani {
        return Err("--strict requires --anneal or --kani (fail-closed)".to_string());
    }
    if !anneal_profile.is_empty() && !anneal {
        return Err("--anneal-profile requires --anneal (fail-closed)".to_string());
    }
    let profile_choice = parse_anneal_profile(anneal_profile)?;
    if diff {
        return crate::tier0::run_verify_diff(target, seed, cases, format);
    }
    let (manifest, reflection, actual_files, out_dir) = load_verify_target(target)?;
    let mismatches = match manifest.verify_artifacts(&actual_files) {
        Ok(()) => Vec::new(),
        Err(m) => m,
    };
    let verified = mismatches.is_empty();
    let receipt_mode = if html {
        "html"
    } else if receipt {
        "text"
    } else {
        "none"
    };

    if !verified {
        if format == "json" {
            let payload = VerifyJson {
                verified: false,
                schema_fp: manifest.schema_fp.clone(),
                compiler: manifest.compiler.clone(),
                domain: manifest.domain.clone(),
                unit_name: manifest.unit_name.clone(),
                artifacts_verified: 0,
                mismatches,
                receipt_mode,
                receipt: None,
                pcc_ledger: None,
                kani_harnesses: None,
                kani_source: None,
                kani_note: None,
                kani_status: None,
                anneal_profile: None,
                anneal_status: None,
                anneal_roots: None,
                anneal_note: None,
                anneal_receipt: None,
                anneal_bundle: None,
            };
            let json = serde_json::to_string_pretty(&payload)
                .map_err(|e| format!("failed to serialize verify JSON: {e}"))?;
            return Err(json);
        }
        return Err(format!(
            "verification FAILED for `{target}` ({} mismatch(es)):\n  - {}",
            mismatches.len(),
            mismatches.join("\n  - ")
        ));
    }

    let cache_root = out_dir.as_deref().map(|d| d.join(".r2r-cache")).unwrap_or_else(|| crate::proof_cache::cache_root_for_file(Path::new(target)));
    let (kani_source, kani_harnesses, kani_run_status, kani_note) = if kani {
        let (src, count, status, note) =
            resolve_kani_result(&manifest, reflection.as_ref(), out_dir.as_deref(), strict, &cache_root, no_cache)?;
        (Some(src), Some(count), Some(status), Some(note))
    } else {
        (None, None, None, None)
    };

    let anneal_outcome = if anneal {
        Some(resolve_anneal_result(target, &manifest, out_dir.as_deref(), strict, profile_choice)?)
    } else {
        None
    };
    let pcc_ledger = (kani || anneal).then(|| {
        let kani_outcome = kani_source.as_deref().zip(kani_run_status);
        build_pcc_ledger(reflection.as_ref(), kani_outcome, anneal_outcome.as_ref())
    });
    if strict {
        if let Some(ledger) = &pcc_ledger {
            if anneal && (ledger.has_unverified_anneal_failure() || !ledger.is_anneal_verified()) {
                return Err(
                    "--anneal --strict FAILED (fail-closed): PCC ledger reports unverified or tainted Anneal proof"
                        .to_string(),
                );
            }
            if kani && !ledger.is_kani_proved() {
                let err_msg = match kani_run_status {
                    Some(KaniRunStatus::Empty) => {
                        "--kani --strict FAILED (fail-closed): 0 #[kani::proof] harnesses emitted"
                            .to_string()
                    }
                    Some(KaniRunStatus::ToolchainMissing) => {
                        "--kani --strict FAILED (fail-closed): cargo-kani is not installed"
                            .to_string()
                    }
                    Some(KaniRunStatus::Failed) => kani_note.clone().unwrap_or_else(|| {
                        "--kani --strict FAILED (fail-closed): cargo kani proof failed".to_string()
                    }),
                    _ => {
                        "--kani --strict FAILED (fail-closed): PCC ledger reports unproved Kani harnesses"
                            .to_string()
                    }
                };
                if format == "json" {
                    let payload = VerifyJson {
                        verified: false,
                        schema_fp: manifest.schema_fp.clone(),
                        compiler: manifest.compiler.clone(),
                        domain: manifest.domain.clone(),
                        unit_name: manifest.unit_name.clone(),
                        artifacts_verified: manifest.artifacts.len(),
                        mismatches: vec![err_msg],
                        receipt_mode,
                        receipt: None,
                        pcc_ledger,
                        kani_harnesses,
                        kani_source,
                        kani_note,
                        kani_status: kani_run_status.map(|s| s.as_str().to_string()),
                        anneal_profile: anneal_outcome.as_ref().map(|a| a.profile.to_string()),
                        anneal_status: anneal_outcome.as_ref().map(|a| a.status.to_string()),
                        anneal_roots: anneal_outcome.as_ref().map(|a| a.roots.clone()),
                        anneal_note: anneal_outcome.as_ref().map(|a| a.note.clone()),
                        anneal_receipt: anneal_outcome.as_ref().and_then(|a| a.receipt.clone()),
                        anneal_bundle: anneal_outcome.as_ref().map(|a| a.bundle.clone()),
                    };
                    let json = serde_json::to_string_pretty(&payload)
                        .map_err(|e| format!("failed to serialize verify JSON: {e}"))?;
                    return Err(json);
                }
                return Err(err_msg);
            }
        }
    }
    let manifest = match &pcc_ledger {
        Some(ledger) => manifest.with_pcc_ledger(ledger.clone()),
        None => manifest,
    };

    let receipt_text = match receipt_mode {
        "html" => Some(manifest.format_receipt_html()),
        "text" => Some(manifest.format_receipt()),
        _ => None,
    };

    if format == "json" {
        let payload = VerifyJson {
            verified: !kani || kani_run_status == Some(KaniRunStatus::Proved),
            schema_fp: manifest.schema_fp.clone(),
            compiler: manifest.compiler.clone(),
            domain: manifest.domain.clone(),
            unit_name: manifest.unit_name.clone(),
            artifacts_verified: manifest.artifacts.len(),
            mismatches: Vec::new(),
            receipt_mode,
            receipt: receipt_text,
            pcc_ledger,
            kani_harnesses,
            kani_source,
            kani_note,
            kani_status: kani_run_status.map(|s| s.as_str().to_string()),
            anneal_profile: anneal_outcome.as_ref().map(|a| a.profile.to_string()),
            anneal_status: anneal_outcome.as_ref().map(|a| a.status.to_string()),
            anneal_roots: anneal_outcome.as_ref().map(|a| a.roots.clone()),
            anneal_note: anneal_outcome.as_ref().map(|a| a.note.clone()),
            anneal_receipt: anneal_outcome.as_ref().and_then(|a| a.receipt.clone()),
            anneal_bundle: anneal_outcome.as_ref().map(|a| a.bundle.clone()),
        };
        return serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize verify JSON: {e}"));
    }

    if html || receipt {
        return Ok(receipt_text.unwrap_or_default().trim_end().to_string());
    }

    let mut out = String::new();
    if let (Some(note), Some(src)) = (kani_note, kani_source) {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        let _ = writeln!(out, "{note}");
        out.push_str(src.trim_end());
    }
    if let Some(outcome) = &anneal_outcome {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        let _ = writeln!(out, "{}", outcome.note);
    }
    if out.is_empty() {
        let _ = writeln!(out, "verified: {} ({})", manifest.unit_name, manifest.compiler);
        let _ = writeln!(out, "schema_fp: {}", manifest.schema_fp);
        let digest_label = if manifest
            .artifacts
            .iter()
            .any(|a| a.digests.contains_key("sha384"))
        {
            "sha256 + sha384"
        } else {
            "sha256"
        };
        let _ = write!(
            out,
            "artifacts: {} verified ({digest_label})",
            manifest.artifacts.len()
        );
    }
    Ok(out)
}

pub fn run_grammar(file: &str, _gbnf: bool, root: &str) -> Result<String, String> {
    let grammar = if file.is_empty() {
        let root_opt = if root.is_empty() { None } else { Some(root) };
        r2r_core::emit_core_gbnf(root_opt)
    } else {
        let src = read_source_file(file)?;
        let unit = default_registry()
            .check_unit(file, &src, &CompilePolicy::default(), &default_suite())
            .map_err(|e| e.to_string())?;
        r2r_core::emit_reflection_gbnf(&unit.reflection)
    };
    r2r_core::validate_gbnf_syntax(&grammar)
        .map_err(|e| format!("generated GBNF failed syntax validation: {e}"))?;
    Ok(grammar.trim_end().to_string())
}

fn load_reflection_table(path: &str) -> Result<ReflectionTable, String> {
    let raw = read_source_file(path)?;
    let is_rbst = Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        == Some("rbst");
    if is_rbst || !raw.trim_start().starts_with('{') {
        let unit = default_registry()
            .check_unit(path, &raw, &CompilePolicy::default(), &default_suite())
            .map_err(|e| e.to_string())?;
        return Ok(unit.reflection);
    }
    serde_json::from_str::<ReflectionTable>(&raw)
        .map_err(|e| format!("failed to parse ReflectionTable JSON from `{path}`: {e}"))
}

pub fn run_schema_diff(old_path: &str, new_path: &str, format: &str, ddl: &str) -> Result<String, String> {
    if !ddl.is_empty() {
        let adapter = r2r_sql::SqlAdapter::from_dsl(ddl).ok_or_else(|| {
            format!("unsupported --ddl adapter `{ddl}` (expected sqlite, mysql, or postgres)")
        })?;
        let old_schema = if old_path == "-" || old_path == "/dev/null" {
            r2r_sql::SchemaSpec::empty(old_path)
        } else {
            let raw = read_source_file(old_path)?;
            if raw.trim().is_empty() {
                r2r_sql::SchemaSpec::empty(old_path)
            } else {
                r2r_sql::extract_schema_from_rbst(old_path, &raw).map_err(|e| e.to_string())?
            }
        };
        let new_raw = read_source_file(new_path)?;
        let new_schema =
            r2r_sql::extract_schema_from_rbst(new_path, &new_raw).map_err(|e| e.to_string())?;
        let diff = r2r_sql::diff_schemas(&old_schema, &new_schema);
        let plan = r2r_sql::emit_migration_ddl(&diff, adapter);
        let sql = r2r_sql::format_migration_sql(&plan);
        if format == "json" {
            let payload = SchemaDdlDiffJson {
                adapter: ddl,
                empty: diff.is_empty(),
                destructive: plan.destructive,
                requires_table_rebuild: plan.requires_table_rebuild,
                warnings: &plan.warnings,
                statements: &plan.statements,
                sql: &sql,
                diff: &diff,
            };
            return serde_json::to_string_pretty(&payload)
                .map_err(|e| format!("failed to serialize schema-diff DDL JSON: {e}"));
        }
        return if sql.trim().is_empty() {
            Ok("-- schema is up to date (no changes)".to_string())
        } else {
            Ok(sql.trim_end().to_string())
        };
    }

    let old_table = load_reflection_table(old_path)?;
    let new_table = load_reflection_table(new_path)?;
    let report = r2r_core::check_evolution(&old_table, &new_table);

    if format == "json" {
        let payload = SchemaDiffJson {
            report: &report,
            breaking: !report.compatible,
        };
        serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize schema-diff JSON: {e}"))
    } else {
        Ok(report.format_text().trim_end().to_string())
    }
}

pub fn write_sandbox_artifacts(
    out_dir: &Path,
    manifest: &BuildManifest,
) -> Result<Vec<String>, String> {
    let sandbox = r2r_core::generate_sandbox_for_manifest(manifest);
    let sandbox_dir = out_dir.join("sandbox");
    fs::create_dir_all(&sandbox_dir).map_err(|e| {
        format!(
            "failed to create sandbox directory `{}`: {e}",
            sandbox_dir.display()
        )
    })?;

    let unit = r2r_core::sandbox::sanitize_unit_name(&manifest.unit_name);
    let service_rel = format!("sandbox/{unit}.service");
    let seccomp_rel = "sandbox/seccomp.json".to_string();
    let wasi_rel = "sandbox/wasi-capabilities.json".to_string();

    let files = [
        (&service_rel, &sandbox.systemd_unit),
        (&seccomp_rel, &sandbox.seccomp_json),
        (&wasi_rel, &sandbox.wasi_capabilities_json),
    ];
    for (rel, content) in files {
        let target = out_dir.join(rel);
        fs::write(&target, content)
            .map_err(|e| format!("failed to write sandbox artifact `{}`: {e}", target.display()))?;
    }

    Ok(vec![service_rel, seccomp_rel, wasi_rel])
}
