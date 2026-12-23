use crate::boundary::{
    compute_canonical_digests, compute_op_fp, BoundaryEntry, BoundaryLock, BoundaryLockContext,
    BoundaryOp, BoundaryPack, BOUNDARY_LOCK_SCHEMA_VERSION,
};
use crate::ir::ComposeIr;
use crate::reader_shapes::diag_at_line;
use r2r_core::r2r_laws::CtReceipt;
use r2r_core::r2r_zero::EffectMask;
use r2r_core::{CompileError, CompilePolicy, Diagnostic, Severity};
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) const UNVERIFIED_CT_SOURCE_MARKER: &str = "UNVERIFIED_SOURCE_NO_CHECKSUM";

const CT_CRITICAL_CRATES: &[&str] = &[
    "subtle",
    "zeroize",
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "aws-lc-fips-sys",
    "argon2",
];

fn lock_err(code: &str, message: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic {
        path: Some("boundary.lock".to_string()),
        span: None,
        severity: Severity::Error,
        code: Some(code.to_string()),
        message: message.into(),
        fixes: Vec::new(),
        related: Vec::new(),
    })
}

pub(crate) fn lock_dir_for_path(path: &str) -> &Path {
    Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn unquote_toml_str(raw: &str) -> Option<String> {
    let s = raw.trim();
    s.strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|rest| rest.strip_suffix('\'')))
        .map(str::to_string)
}

fn flush_pkg(
    out: &mut BTreeMap<String, String>,
    name: Option<String>,
    version: Option<String>,
    checksum: Option<String>,
) {
    if let (Some(n), Some(v)) = (name, version) {
        if !n.is_empty() && !v.is_empty() && CT_CRITICAL_CRATES.contains(&n.as_str()) {
            let c = checksum
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| UNVERIFIED_CT_SOURCE_MARKER.to_string());
            out.insert(format!("{n}@{v}"), c);
        }
    }
}

/// Deterministically parse `[[package]]` blocks from `Cargo.lock` and extract
/// `"<crate>@<version>" -> "<sha256_checksum>"` for CT-critical crypto crates.
pub fn extract_vetted_ct_primitives(cargo_lock: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut in_pkg = false;
    let mut in_array = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut checksum: Option<String> = None;

    for line in cargo_lock.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "[[package]]" {
            flush_pkg(&mut out, name.take(), version.take(), checksum.take());
            in_pkg = true;
            in_array = false;
            continue;
        }
        if trimmed.starts_with('[') && !in_array {
            flush_pkg(&mut out, name.take(), version.take(), checksum.take());
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if in_array {
            if trimmed.ends_with(']') {
                in_array = false;
            }
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if v.starts_with('[') && !v.ends_with(']') {
            in_array = true;
            continue;
        }
        match k {
            "name" => name = unquote_toml_str(v),
            "version" => version = unquote_toml_str(v),
            "checksum" => checksum = unquote_toml_str(v),
            _ => {}
        }
    }
    flush_pkg(&mut out, name, version, checksum);
    out
}

/// Discover sibling `Cargo.lock` (or `vetted/Cargo.lock`) CT primitives and verified `ct-receipt.json` provenance.
pub fn discover_lock_context(lock_dir: &Path) -> Result<BoundaryLockContext, CompileError> {
    let mut ctx = BoundaryLockContext::default();
    let mut cargo_lock_path = lock_dir
        .ancestors()
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(|dir| dir.join("Cargo.lock"))
        .find(|p| p.is_file());
    if cargo_lock_path.is_none() && lock_dir.is_relative() {
        let rel_root = Path::new("Cargo.lock");
        if rel_root.is_file() {
            cargo_lock_path = Some(rel_root.to_path_buf());
        }
    }
    if cargo_lock_path.is_none() {
        let vetted_lock = lock_dir.join("vetted").join("Cargo.lock");
        if vetted_lock.is_file() {
            cargo_lock_path = Some(vetted_lock);
        }
    }
    if let Some(cargo_lock_path) = cargo_lock_path {
        let raw = std::fs::read_to_string(&cargo_lock_path).map_err(|e| {
            lock_err(
                "E-COMPOSE-BOUNDARY-LOCK",
                format!("failed to read '{}': {e}", cargo_lock_path.display()),
            )
        })?;
        ctx.vetted_ct_primitives = extract_vetted_ct_primitives(&raw);
    }
    let receipt_path = lock_dir.join("ct-receipt.json");
    if receipt_path.exists() {
        let raw = std::fs::read_to_string(&receipt_path).map_err(|e| {
            lock_err(
                "E-COMPOSE-BOUNDARY-LOCK",
                format!("failed to read '{}': {e}", receipt_path.display()),
            )
        })?;
        let receipt = CtReceipt::from_json(&raw).map_err(|e| {
            lock_err(
                "E-COMPOSE-BOUNDARY-LOCK",
                format!("invalid ct-receipt.json at '{}': {e}", receipt_path.display()),
            )
        })?;
        if !receipt.all_ct_passed || !receipt.all_dse_passed {
            return Err(lock_err(
                "E-COMPOSE-BOUNDARY-LOCK",
                format!(
                    "refusing to pin failing ct-receipt.json at '{}' (all_ct_passed={}, all_dse_passed={})",
                    receipt_path.display(),
                    receipt.all_ct_passed,
                    receipt.all_dse_passed
                ),
            ));
        }
        ctx.ct_receipt_sha256 = Some(receipt.receipt_sha256);
        for (pkg, sum) in receipt.vetted_ct_primitives {
            if let Some(existing) = ctx.vetted_ct_primitives.get(&pkg) {
                if existing != &sum {
                    return Err(lock_err(
                        "E-COMPOSE-BOUNDARY-LOCK",
                        format!(
                            "vetted CT primitive '{pkg}' checksum conflict between Cargo.lock ('{existing}') and ct-receipt.json ('{sum}')"
                        ),
                    ));
                }
            } else {
                ctx.vetted_ct_primitives.insert(pkg, sum);
            }
        }
    }
    Ok(ctx)
}

/// Recompute canonical digests and per-operation fingerprints to detect boundary.lock tampering.
pub fn verify_self_digest(lock: &BoundaryLock) -> Result<(), CompileError> {
    if lock.schema_version != BOUNDARY_LOCK_SCHEMA_VERSION {
        return Err(lock_err(
            "E-COMPOSE-BOUNDARY-LOCK",
            format!(
                "unsupported boundary.lock schema_version {} (expected {})",
                lock.schema_version, BOUNDARY_LOCK_SCHEMA_VERSION
            ),
        ));
    }
    let (expected_sha256, expected_sha384) = compute_canonical_digests(
        lock.schema_version,
        &lock.compose_name,
        &lock.shapes,
        &lock.boundaries,
        &lock.packs,
        &lock.vetted_ct_primitives,
        &lock.ct_receipt_sha256,
    );
    if lock.digests.sha256 != expected_sha256 || lock.digests.sha384 != expected_sha384 {
        return Err(lock_err(
            "E-COMPOSE-BOUNDARY-TAMPERED",
            format!(
                "boundary.lock self-digest mismatch (expected sha256={}, got {})",
                expected_sha256, lock.digests.sha256
            ),
        ));
    }
    let expected_fp = format!("r2r1:{expected_sha256}");
    if lock.compose_fp != expected_fp {
        return Err(lock_err(
            "E-COMPOSE-BOUNDARY-TAMPERED",
            format!(
                "boundary.lock compose_fp mismatch (expected {expected_fp}, got {})",
                lock.compose_fp
            ),
        ));
    }
    for boundary in &lock.boundaries {
        for op in &boundary.operations {
            let expected_op_fp = compute_op_fp(op);
            if op.op_fp != expected_op_fp {
                return Err(lock_err(
                    "E-COMPOSE-BOUNDARY-TAMPERED",
                    format!(
                        "boundary.lock operation '{}' op_fp mismatch (expected {expected_op_fp}, got {})",
                        op.name, op.op_fp
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Verify an expected BoundaryLock against an existing committed boundary.lock JSON string.
pub fn verify_against_lock(
    expected: &BoundaryLock,
    existing_json: &str,
) -> Result<(), CompileError> {
    let pinned: BoundaryLock = serde_json::from_str(existing_json)
        .map_err(|e| lock_err("E-COMPOSE-BOUNDARY-LOCK", format!("invalid boundary.lock JSON: {e}")))?;

    verify_self_digest(&pinned)?;
    if pinned.schema_version != expected.schema_version {
        return Err(lock_err(
            "E-COMPOSE-BOUNDARY-LOCK",
            format!(
                "unsupported boundary.lock schema_version {} (expected {})",
                pinned.schema_version, expected.schema_version
            ),
        ));
    }

    let mut drifts: Vec<String> = Vec::new();
    if pinned.compose_name != expected.compose_name {
        drifts.push(format!(
            "compose_name changed from '{}' to '{}'",
            pinned.compose_name, expected.compose_name
        ));
    }

    for (pkg, sum) in pinned.vetted_ct_primitives.iter().chain(expected.vetted_ct_primitives.iter()) {
        if sum == UNVERIFIED_CT_SOURCE_MARKER {
            return Err(lock_err(
                "E-COMPOSE-BOUNDARY-LOCK",
                format!("unchecksummed CT-critical primitive '{pkg}' ({UNVERIFIED_CT_SOURCE_MARKER}) cannot be verified"),
            ));
        }
    }

    for (shape_name, pinned_fields) in &pinned.shapes {
        match expected.shapes.get(shape_name) {
            None => drifts.push(format!("shape '{shape_name}' was removed")),
            Some(cur_fields) if cur_fields != pinned_fields => {
                drifts.push(format!("shape '{shape_name}' fields changed"));
            }
            Some(_) => {}
        }
    }
    for shape_name in expected.shapes.keys() {
        if !pinned.shapes.contains_key(shape_name) {
            drifts.push(format!("shape '{shape_name}' was added"));
        }
    }

    let expected_map: BTreeMap<(&str, &str, &str), &BoundaryEntry> = expected
        .boundaries
        .iter()
        .map(|b| ((b.consumer.as_str(), b.provider.as_str(), b.over.as_str()), b))
        .collect();
    let pinned_map: BTreeMap<(&str, &str, &str), &BoundaryEntry> = pinned
        .boundaries
        .iter()
        .map(|b| ((b.consumer.as_str(), b.provider.as_str(), b.over.as_str()), b))
        .collect();

    for pb in &pinned.boundaries {
        let key = (pb.consumer.as_str(), pb.provider.as_str(), pb.over.as_str());
        let label = format!("{} -> {} (over: {})", pb.consumer, pb.provider, pb.over);
        let Some(eb) = expected_map.get(&key) else {
            drifts.push(format!("boundary '{label}' was removed"));
            continue;
        };
        let exp_ops: BTreeMap<&str, &BoundaryOp> =
            eb.operations.iter().map(|o| (o.name.as_str(), o)).collect();
        let pin_ops: BTreeMap<&str, &BoundaryOp> =
            pb.operations.iter().map(|o| (o.name.as_str(), o)).collect();
        for pop in &pb.operations {
            let Some(eop) = exp_ops.get(pop.name.as_str()) else {
                drifts.push(format!("boundary '{label}' removed or renamed operation '{}'", pop.name));
                continue;
            };
            let widened = eop.effect_mask_bits & !pop.effect_mask_bits;
            if widened != 0 {
                let widened_effects: Vec<String> =
                    r2r_core::mask_to_effects(EffectMask::from_bits_truncate(widened))
                        .into_iter()
                        .map(|e| e.to_string())
                        .collect();
                drifts.push(format!(
                    "boundary '{label}' operation '{}' widened effects with [{}]",
                    pop.name,
                    widened_effects.join(", ")
                ));
            }
            if eop.takes != pop.takes || eop.takes_fields != pop.takes_fields {
                drifts.push(format!("boundary '{label}' operation '{}' changed takes signature", pop.name));
            }
            if eop.gives != pop.gives || eop.gives_fields != pop.gives_fields {
                drifts.push(format!("boundary '{label}' operation '{}' changed gives signature", pop.name));
            }
            if eop.op_fp != pop.op_fp
                && widened == 0
                && eop.takes == pop.takes
                && eop.takes_fields == pop.takes_fields
                && eop.gives == pop.gives
                && eop.gives_fields == pop.gives_fields
            {
                drifts.push(format!(
                    "boundary '{label}' operation '{}' fingerprint drifted ({} -> {})",
                    pop.name, pop.op_fp, eop.op_fp
                ));
            }
        }
        for eop in &eb.operations {
            if !pin_ops.contains_key(eop.name.as_str()) {
                drifts.push(format!("boundary '{label}' added operation '{}'", eop.name));
            }
        }
    }
    for eb in &expected.boundaries {
        let key = (eb.consumer.as_str(), eb.provider.as_str(), eb.over.as_str());
        if !pinned_map.contains_key(&key) {
            drifts.push(format!(
                "boundary '{} -> {} (over: {})' was added",
                eb.consumer, eb.provider, eb.over
            ));
        }
    }

    let expected_packs: BTreeMap<&str, &BoundaryPack> =
        expected.packs.iter().map(|p| (p.name.as_str(), p)).collect();
    let pinned_packs: BTreeMap<&str, &BoundaryPack> =
        pinned.packs.iter().map(|p| (p.name.as_str(), p)).collect();
    for pp in &pinned.packs {
        match expected_packs.get(pp.name.as_str()) {
            None => drifts.push(format!("pack '{}' was removed", pp.name)),
            Some(ep) if *ep != pp => drifts.push(format!("pack '{}' boundary manifest changed", pp.name)),
            Some(_) => {}
        }
    }
    for ep in &expected.packs {
        if !pinned_packs.contains_key(ep.name.as_str()) {
            drifts.push(format!("pack '{}' was added", ep.name));
        }
    }

    for (pkg, pinned_sum) in &pinned.vetted_ct_primitives {
        match expected.vetted_ct_primitives.get(pkg) {
            None => drifts.push(format!("vetted CT primitive '{pkg}' was removed")),
            Some(cur_sum) if cur_sum != pinned_sum => {
                drifts.push(format!("vetted CT primitive '{pkg}' checksum changed ({pinned_sum} -> {cur_sum})"));
            }
            Some(_) => {}
        }
    }
    for pkg in expected.vetted_ct_primitives.keys() {
        if !pinned.vetted_ct_primitives.contains_key(pkg) {
            drifts.push(format!("vetted CT primitive '{pkg}' was added"));
        }
    }

    if pinned.ct_receipt_sha256 != expected.ct_receipt_sha256 {
        drifts.push(format!(
            "ct_receipt_sha256 drifted (pinned '{}', current '{}')",
            pinned.ct_receipt_sha256.as_deref().unwrap_or("<none>"),
            expected.ct_receipt_sha256.as_deref().unwrap_or("<none>")
        ));
    }

    if drifts.is_empty() {
        Ok(())
    } else {
        Err(lock_err(
            "E-COMPOSE-BOUNDARY-DRIFT",
            format!("boundary.lock drift detected ({} change(s)): {}", drifts.len(), drifts.join("; ")),
        ))
    }
}

fn requires_ct_receipt(lock: &BoundaryLock) -> bool {
    let ct_secret_mask = EffectMask::SECRET.union(EffectMask::CONSTANT_TIME).bits();
    let has_ct_op = lock.boundaries.iter().any(|b| {
        b.operations.iter().any(|op| (op.effect_mask_bits & ct_secret_mask) != 0)
    });
    has_ct_op || !lock.vetted_ct_primitives.is_empty()
}

/// Verify sibling `boundary.lock` (if present) and fail closed when absent under `--release` or `--fips`.
pub fn check_sibling_boundary_lock(
    ir: &ComposeIr,
    expected: &BoundaryLock,
    policy: &CompilePolicy,
) -> Result<(), CompileError> {
    let strict_lock_required = policy.release || policy.fips_strict;
    if ir.path.is_empty() {
        if strict_lock_required {
            return Err(diag_at_line(
                &ir.path,
                ir.line,
                "E-COMPOSE-BOUNDARY-LOCK-MISSING",
                "--release / --fips compose builds require a committed boundary.lock v2 beside the compose spec",
            ));
        }
        return Ok(());
    }
    let lock_path = lock_dir_for_path(&ir.path).join("boundary.lock");
    if lock_path.exists() {
        let existing = std::fs::read_to_string(&lock_path).map_err(|e| {
            diag_at_line(
                &ir.path,
                ir.line,
                "E-COMPOSE-BOUNDARY-LOCK",
                format!("failed to read '{}': {e}", lock_path.display()),
            )
        })?;
        verify_against_lock(expected, &existing)?;
        if strict_lock_required && requires_ct_receipt(expected) && expected.ct_receipt_sha256.is_none() {
            return Err(diag_at_line(
                &ir.path,
                ir.line,
                "E-COMPOSE-BOUNDARY-LOCK",
                format!(
                    "--release / --fips compose builds with constant-time/secret ops or CT primitives require a verified ct-receipt.json pinned in '{}'",
                    lock_path.display()
                ),
            ));
        }
        Ok(())
    } else if strict_lock_required {
        Err(diag_at_line(
            &ir.path,
            ir.line,
            "E-COMPOSE-BOUNDARY-LOCK-MISSING",
            format!(
                "--release / --fips compose builds require a committed boundary.lock v2 beside '{}' (missing '{}')",
                ir.path,
                lock_path.display()
            ),
        ))
    } else {
        Ok(())
    }
}
