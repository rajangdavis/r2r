#![forbid(unsafe_code)]

use crate::runtime::{default_registry, default_suite};
use r2r_compose::{extract_vetted_ct_primitives, ComposeIr, PartKind};
use r2r_core::prism_util::{
    self, as_symbol_or_string, looks_like_nsh_source, normalize_nsh_when, DslCall, ParsedFile,
};
use r2r_core::r2r_laws::{
    sha256_hex, AnnealLedger, CtReceipt, CtVerificationSummary, EscapeHatchAxioms, KaniLedger,
};
use r2r_core::{emit_kani_from_reflection, BuildManifest, CompilePolicy, ReflectionTable};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub(super) struct EscapeHatchScan {
    pub(super) rust_files: Vec<String>,
    pub(super) rust_items_count: usize,
    pub(super) rust_fns: Vec<String>,
    pub(super) rust_crates: Vec<String>,
    pub(super) use_bindings: Vec<String>,
}

fn collect_call_targets(call: &DslCall<'_>, dest: &mut Vec<String>) {
    let before = dest.len();
    for node in &call.pos {
        if let Some(val) = as_symbol_or_string(node) {
            dest.push(val);
        }
    }
    for (k, _, v) in &call.kw {
        if matches!(k.as_str(), "file" | "path") {
            if let Some(val) = as_symbol_or_string(v) {
                dest.push(val);
            }
        }
    }
    if dest.len() == before {
        dest.push("<unknown>".to_string());
    }
}

pub(super) fn scan_dsl_call(call: &DslCall<'_>, parsed: &ParsedFile<'_>, acc: &mut EscapeHatchScan) {
    match call.name.as_str() {
        "rust_file" => collect_call_targets(call, &mut acc.rust_files),
        "rust_item" => acc.rust_items_count += 1,
        "rust_fn" => {
            let arg = call
                .pos
                .first()
                .and_then(|n| as_symbol_or_string(n))
                .unwrap_or_else(|| "<unknown>".to_string());
            acc.rust_fns.push(arg);
        }
        "rust_crate" => {
            let arg = call
                .pos
                .first()
                .and_then(|n| as_symbol_or_string(n))
                .unwrap_or_else(|| "<unknown>".to_string());
            acc.rust_crates.push(arg);
        }
        "use_bindings" => collect_call_targets(call, &mut acc.use_bindings),
        _ => {}
    }
    if let Some(ref block) = call.block {
        if let Ok(children) =
            prism_util::block_children(block, &parsed.index, &parsed.path, parsed.source)
        {
            for child in &children {
                scan_dsl_call(child, parsed, acc);
            }
        } else if let Some(body) = block.body() {
            if let Some(stmts) = body.as_statements_node() {
                for node in stmts.body().iter() {
                    if let Some(c) = node.as_call_node() {
                        if c.receiver().is_none() {
                            if let Ok(child) =
                                DslCall::from_call(&c, &parsed.index, &parsed.path, parsed.source)
                            {
                                scan_dsl_call(&child, parsed, acc);
                            }
                        } else if let Some(nested) = c.block().and_then(|b| b.as_block_node()) {
                            if let Ok(children) = prism_util::block_children(
                                &nested,
                                &parsed.index,
                                &parsed.path,
                                parsed.source,
                            ) {
                                for child in &children {
                                    scan_dsl_call(child, parsed, acc);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn scan_file_escape_hatches(
    path: &str,
    src: &str,
    acc: &mut EscapeHatchScan,
) -> Result<(), String> {
    let parse_src: Cow<'_, str> = if looks_like_nsh_source(src) {
        Cow::Owned(normalize_nsh_when(src))
    } else {
        Cow::Borrowed(src)
    };
    let parsed = ParsedFile::parse(path, &parse_src).map_err(|e| e.to_string())?;
    let top = parsed.top_level_calls().map_err(|e| e.to_string())?;
    for call in &top {
        scan_dsl_call(call, &parsed, acc);
    }
    Ok(())
}

pub(super) fn collect_escape_hatch_axioms(
    target_path: &str,
    src: &str,
    reflection: &ReflectionTable,
    compose_ir: Option<&ComposeIr>,
) -> Result<EscapeHatchAxioms, String> {
    let mut scan = EscapeHatchScan::default();
    scan_file_escape_hatches(target_path, src, &mut scan)?;

    let mut refl_rust_items_sum = reflection.rust_items_count;
    let mut pure_dsl_parts = reflection.pure_dsl;
    let mut extra_rust_fns = Vec::new();
    for ext in &reflection.externs {
        extra_rust_fns.push(ext.name.clone());
    }
    let mut extra_rust_crates = Vec::new();
    for cr in &reflection.crates {
        extra_rust_crates.push(cr.name.clone());
    }

    if let Some(ir) = compose_ir {
        let registry = default_registry();
        let suite = default_suite();
        let policy = CompilePolicy::default();
        for part in &ir.parts {
            let PartKind::DomainFile { resolved_path, .. } = &part.kind else {
                continue;
            };
            let part_src = fs::read_to_string(resolved_path).map_err(|e| {
                format!("failed to read compose part `{resolved_path}` for escape-hatch audit: {e}")
            })?;
            scan_file_escape_hatches(resolved_path, &part_src, &mut scan)?;
            if let Ok(unit) = registry.check_unit(resolved_path, &part_src, &policy, &suite) {
                refl_rust_items_sum += unit.reflection.rust_items_count;
                pure_dsl_parts &= unit.reflection.pure_dsl;
                for ext in &unit.reflection.externs {
                    extra_rust_fns.push(ext.name.clone());
                }
                for cr in &unit.reflection.crates {
                    extra_rust_crates.push(cr.name.clone());
                }
            }
        }
    }

    let mut rust_fns = scan.rust_fns;
    rust_fns.extend(extra_rust_fns);
    let mut rust_crates = scan.rust_crates;
    rust_crates.extend(extra_rust_crates);

    let rust_items_count = scan.rust_items_count.max(refl_rust_items_sum);
    let pure_dsl = pure_dsl_parts
        && scan.rust_files.is_empty()
        && rust_items_count == 0
        && rust_fns.is_empty()
        && rust_crates.is_empty()
        && scan.use_bindings.is_empty();
    Ok(EscapeHatchAxioms::new(
        pure_dsl,
        scan.rust_files,
        rust_items_count,
        rust_fns,
        rust_crates,
        scan.use_bindings,
    ))
}

fn manifest_matches_emitted_sources(
    manifest: &BuildManifest,
    manifest_dir: &Path,
    fresh_files: Option<&BTreeMap<String, String>>,
) -> bool {
    let artifact_map: BTreeMap<&str, &str> = manifest
        .artifacts
        .iter()
        .map(|a| (a.path.as_str(), a.sha256.as_str()))
        .collect();

    if let Some(files) = fresh_files {
        for (rel, content) in files {
            if rel == "Cargo.lock" {
                continue;
            }
            let Some(&recorded) = artifact_map.get(rel.as_str()) else {
                return false;
            };
            if sha256_hex(content.as_bytes()) != recorded {
                return false;
            }
        }
    }
    for key in ["src/lib.rs", "src/main.rs", "kani_proofs.rs"] {
        let on_disk = manifest_dir.join(key);
        if on_disk.is_file() {
            let Ok(bytes) = fs::read(&on_disk) else {
                return false;
            };
            let Some(&recorded) = artifact_map.get(key) else {
                return false;
            };
            if sha256_hex(&bytes) != recorded {
                return false;
            }
        }
    }
    true
}

fn expected_kani_source_sha256(
    reflection: &ReflectionTable,
    fresh_files: Option<&BTreeMap<String, String>>,
) -> String {
    if let Some(files) = fresh_files {
        if let Some(lib_rs) = files
            .get("src/lib.rs")
            .filter(|s| !r2r_core::r2r_laws::extract_kani_harness_names(s).is_empty())
        {
            return sha256_hex(lib_rs.as_bytes());
        }
        if let Some(kp) = files.get("kani_proofs.rs") {
            return sha256_hex(kp.as_bytes());
        }
    }
    sha256_hex(emit_kani_from_reflection(reflection).as_bytes())
}

fn expected_emitted_rust_hashes(
    manifest: &BuildManifest,
    fresh_files: Option<&BTreeMap<String, String>>,
) -> Vec<String> {
    let mut hashes = Vec::new();
    for key in ["src/lib.rs", "src/main.rs"] {
        if let Some(src) = fresh_files.and_then(|f| f.get(key)) {
            hashes.push(sha256_hex(src.as_bytes()));
        } else if let Some(art) = manifest.artifacts.iter().find(|a| a.path == key) {
            hashes.push(art.sha256.clone());
        }
    }
    hashes
}

pub(super) fn load_cached_pcc(
    spec_dir: &Path,
    unit_name: &str,
    ir_sha256: Option<&str>,
    reflection: &ReflectionTable,
    fresh_files: Option<&BTreeMap<String, String>>,
    no_cache: bool,
) -> (Option<KaniLedger>, Option<AnnealLedger>) {
    if no_cache {
        return (None, None);
    }
    let Some(expected_ir) = ir_sha256.filter(|s| !s.is_empty()) else {
        return (None, None);
    };
    let name = if unit_name.is_empty() { "app" } else { unit_name };
    let candidates = [
        spec_dir.join("build").join(name).join("r2r-manifest.json"),
        spec_dir.join("r2r-manifest.json"),
    ];
    for cand in candidates {
        let Ok(raw) = fs::read_to_string(&cand) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<BuildManifest>(&raw) else {
            continue;
        };
        if manifest.verify_self_digest().is_err() {
            continue;
        }
        if manifest.ir_sha256.as_deref() != Some(expected_ir) {
            continue;
        }
        let manifest_dir = cand.parent().unwrap_or(spec_dir);
        if !manifest_matches_emitted_sources(&manifest, manifest_dir, fresh_files) {
            continue;
        }
        let Some(pcc) = manifest.pcc_ledger.clone() else {
            continue;
        };
        let expected_kani_sha = expected_kani_source_sha256(reflection, fresh_files);
        let valid_kani = pcc.kani.filter(|k| k.harness_sha256 == expected_kani_sha);
        let rust_hashes = expected_emitted_rust_hashes(&manifest, fresh_files);
        let valid_anneal = pcc.anneal.filter(|a| {
            a.emitted_source_sha256
                .as_deref()
                .is_some_and(|s| rust_hashes.iter().any(|h| h == s))
        });
        return (valid_kani, valid_anneal);
    }
    (None, None)
}

fn find_built_binary_for_ct(spec_dir: &Path, unit_name: &str, receipt_target: &str) -> Option<PathBuf> {
    let mut names: Vec<&str> = Vec::new();
    if !unit_name.is_empty() {
        names.push(unit_name);
    }
    if !receipt_target.is_empty() && !names.contains(&receipt_target) {
        names.push(receipt_target);
    }
    for name in names {
        let candidates = [
            spec_dir.join("build").join(name).join("target").join("release").join(name),
            spec_dir.join("build").join(name).join(name),
            spec_dir.join("target").join("release").join(name),
            spec_dir.join(name),
        ];
        for cand in candidates {
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub(super) fn scan_ct_verification(
    spec_dir: &Path,
    unit_name: &str,
) -> (CtVerificationSummary, Option<String>) {
    let mut summary = CtVerificationSummary::default();
    let mut note: Option<String> = None;
    let receipt_path = spec_dir.join("ct-receipt.json");
    if receipt_path.is_file() {
        summary.receipt_present = true;
        if let Ok(raw) = fs::read_to_string(&receipt_path) {
            if let Ok(receipt) = CtReceipt::from_json(&raw) {
                summary.receipt_valid = true;
                summary.receipt_sha256 = Some(receipt.receipt_sha256);
                summary.binary_sha256 = Some(receipt.binary_sha256.clone());
                summary.target_triple = Some(receipt.target_triple);
                summary.exclusions = receipt.exclusions;
                summary.binary_ct_verified = receipt.all_ct_passed;
                summary.anti_dse_verified = receipt.all_dse_passed;
                summary.vetted_ct_primitives = receipt.vetted_ct_primitives;

                if let Some(bin_path) = find_built_binary_for_ct(spec_dir, unit_name, &receipt.target) {
                    match fs::read(&bin_path) {
                        Ok(bytes) => {
                            let actual_sha = sha256_hex(&bytes);
                            if actual_sha != receipt.binary_sha256 {
                                summary.receipt_valid = false;
                                note = Some(format!(
                                    "CT binary mismatch: on-disk `{}` sha256={} != receipt binary_sha256={}",
                                    bin_path.display(),
                                    actual_sha,
                                    receipt.binary_sha256
                                ));
                            } else {
                                note = Some(format!(
                                    "CT binary cross-check passed: `{}` matches binary_sha256={}",
                                    bin_path.display(),
                                    actual_sha
                                ));
                            }
                        }
                        Err(e) => {
                            summary.receipt_valid = false;
                            note = Some(format!(
                                "CT binary cross-check failed reading `{}`: {e}",
                                bin_path.display()
                            ));
                        }
                    }
                } else {
                    note = Some(
                        "binary_sha256 was digest-checked in ct-receipt.json without local binary cross-check (no built binary found on disk)".to_string(),
                    );
                }
            }
        }
    }
    let root_lock = spec_dir.join("Cargo.lock");
    let vetted_lock = spec_dir.join("vetted").join("Cargo.lock");
    let cargo_lock_path = if root_lock.exists() {
        Some(root_lock)
    } else if vetted_lock.exists() {
        Some(vetted_lock)
    } else {
        None
    };
    if let Some(raw) = cargo_lock_path.and_then(|p| fs::read_to_string(p).ok()) {
        let lock_prims = extract_vetted_ct_primitives(&raw);
        if summary.receipt_valid {
            let conflict = summary.vetted_ct_primitives.iter().any(|(pkg, sum)| {
                lock_prims.get(pkg).is_some_and(|existing| existing != sum)
            });
            if conflict {
                summary.receipt_valid = false;
                note = Some("CT receipt vetted primitive checksum conflicts with Cargo.lock".to_string());
            }
        }
        if summary.vetted_ct_primitives.is_empty() {
            summary.vetted_ct_primitives = lock_prims;
        }
    }
    (summary, note)
}
