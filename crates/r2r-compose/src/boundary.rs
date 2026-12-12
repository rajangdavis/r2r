use crate::analyzer::AnalyzedLink;
use crate::ir::{ComposeIr, ShapeField};
use r2r_core::r2r_zero::EffectMask;
use r2r_core::{sha256_hex, sha384_hex, CompileError, Diagnostic, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema version stamped into every emitted boundary.lock.
pub const BOUNDARY_LOCK_SCHEMA_VERSION: u32 = 1;

/// Cryptographic digests over the canonical boundary lock payload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryDigests {
    pub sha256: String,
    pub sha384: String,
}

/// Pinned field descriptor inside a boundary.lock shape or operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryField {
    pub name: String,
    pub ty: String,
    pub optional: bool,
}

impl From<&ShapeField> for BoundaryField {
    fn from(f: &ShapeField) -> Self {
        Self {
            name: f.name.clone(),
            ty: f.ty.as_dsl().to_string(),
            optional: f.optional,
        }
    }
}

/// One pinned operation across a composition boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryOp {
    pub name: String,
    pub provider_op: String,
    pub takes: Option<String>,
    #[serde(default)]
    pub takes_fields: Vec<BoundaryField>,
    pub gives: Option<String>,
    #[serde(default)]
    pub gives_fields: Vec<BoundaryField>,
    pub effects: Vec<String>,
    pub effect_mask_bits: u16,
    pub op_fp: String,
}

/// Pinned capability boundary between a consumer and a provider over a transport.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryEntry {
    pub consumer: String,
    pub provider: String,
    pub over: String,
    pub operations: Vec<BoundaryOp>,
}

/// Pinned pack boundary manifest inside boundary.lock.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryPack {
    pub name: String,
    #[serde(default)]
    pub owns_tables: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub exports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_prefix: Option<String>,
}

/// Deterministic, timestamp-free boundary.lock conservation manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryLock {
    pub schema_version: u32,
    pub compose_name: String,
    pub compose_fp: String,
    pub digests: BoundaryDigests,
    pub shapes: BTreeMap<String, Vec<BoundaryField>>,
    pub boundaries: Vec<BoundaryEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packs: Vec<BoundaryPack>,
}

#[derive(Serialize)]
struct CanonicalOp<'a> {
    name: &'a str,
    provider_op: &'a str,
    takes: &'a Option<String>,
    takes_fields: &'a [BoundaryField],
    gives: &'a Option<String>,
    gives_fields: &'a [BoundaryField],
    effects: &'a [String],
    effect_mask_bits: u16,
}

#[derive(Serialize)]
struct CanonicalLock<'a> {
    schema_version: u32,
    compose_name: &'a str,
    shapes: &'a BTreeMap<String, Vec<BoundaryField>>,
    boundaries: &'a [BoundaryEntry],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    packs: &'a Vec<BoundaryPack>,
}

fn compute_op_fp(op: &BoundaryOp) -> String {
    let payload = CanonicalOp {
        name: &op.name,
        provider_op: &op.provider_op,
        takes: &op.takes,
        takes_fields: &op.takes_fields,
        gives: &op.gives,
        gives_fields: &op.gives_fields,
        effects: &op.effects,
        effect_mask_bits: op.effect_mask_bits,
    };
    let json = serde_json::to_string(&payload).unwrap_or_default();
    format!("r2r1:{}", sha256_hex(json.as_bytes()))
}

/// Build a deterministic, timestamp-free BoundaryLock from the IR and analyzed links.
pub fn build_boundary_lock(ir: &ComposeIr, links: &[AnalyzedLink]) -> BoundaryLock {
    let mut shapes = BTreeMap::new();
    for (name, spec) in &ir.shapes {
        let fields = spec.fields.iter().map(BoundaryField::from).collect();
        shapes.insert(name.clone(), fields);
    }

    let mut boundaries: Vec<BoundaryEntry> = links
        .iter()
        .map(|link| {
            let mut ops: Vec<BoundaryOp> = link
                .operations
                .iter()
                .map(|op| {
                    let takes_fields = op
                        .takes
                        .as_deref()
                        .and_then(|s| shapes.get(s))
                        .cloned()
                        .unwrap_or_else(|| op.input.iter().map(BoundaryField::from).collect());
                    let gives_fields = op
                        .gives
                        .as_deref()
                        .and_then(|s| shapes.get(s))
                        .cloned()
                        .unwrap_or_default();
                    let effects: Vec<String> = op.effects.iter().map(ToString::to_string).collect();
                    let mut bop = BoundaryOp {
                        name: op.effective_name.clone(),
                        provider_op: op.provider_op.clone(),
                        takes: op.takes.clone(),
                        takes_fields,
                        gives: op.gives.clone(),
                        gives_fields,
                        effects,
                        effect_mask_bits: op.effect_mask.bits(),
                        op_fp: String::new(),
                    };
                    bop.op_fp = compute_op_fp(&bop);
                    bop
                })
                .collect();
            ops.sort_by(|a, b| a.name.cmp(&b.name).then(a.provider_op.cmp(&b.provider_op)));
            BoundaryEntry {
                consumer: link.consumer.clone(),
                provider: link.provider.clone(),
                over: link.over.as_dsl().to_string(),
                operations: ops,
            }
        })
        .collect();

    boundaries.sort_by(|a, b| {
        a.consumer
            .cmp(&b.consumer)
            .then(a.provider.cmp(&b.provider))
            .then(a.over.cmp(&b.over))
    });

    let sort_dedup = |xs: &[String]| -> Vec<String> {
        let mut out = xs.to_vec();
        out.sort();
        out.dedup();
        out
    };
    let mut packs: Vec<BoundaryPack> = ir
        .packs
        .iter()
        .map(|p| BoundaryPack {
            name: p.manifest.name.clone(),
            owns_tables: sort_dedup(&p.manifest.owns_tables),
            depends_on: sort_dedup(&p.manifest.depends_on),
            exports: sort_dedup(&p.manifest.exports),
            mount_prefix: p.manifest.mount_prefix.clone(),
        })
        .collect();
    packs.sort_by(|a, b| a.name.cmp(&b.name));

    let canonical = CanonicalLock {
        schema_version: BOUNDARY_LOCK_SCHEMA_VERSION,
        compose_name: &ir.name,
        shapes: &shapes,
        boundaries: &boundaries,
        packs: &packs,
    };
    let canonical_json = serde_json::to_string(&canonical).unwrap_or_default();
    let sha256 = sha256_hex(canonical_json.as_bytes());
    let sha384 = sha384_hex(canonical_json.as_bytes());

    BoundaryLock {
        schema_version: BOUNDARY_LOCK_SCHEMA_VERSION,
        compose_name: ir.name.clone(),
        compose_fp: format!("r2r1:{sha256}"),
        digests: BoundaryDigests { sha256, sha384 },
        shapes,
        boundaries,
        packs,
    }
}

/// Render a BoundaryLock as deterministic pretty JSON with a trailing newline.
pub fn render_boundary_lock(lock: &BoundaryLock) -> String {
    let mut s = serde_json::to_string_pretty(lock).unwrap_or_else(|_| "{}".to_string());
    s.push('\n');
    s
}

/// Verify an expected BoundaryLock against an existing committed boundary.lock JSON string.
///
/// Fails closed with E-COMPOSE-BOUNDARY-LOCK on invalid JSON or E-COMPOSE-BOUNDARY-DRIFT
/// when any pinned boundary/operation is removed, renamed, changes takes/gives/fields,
/// or widens its EffectMask.
pub fn verify_against_lock(
    expected: &BoundaryLock,
    existing_json: &str,
) -> Result<(), CompileError> {
    let pinned: BoundaryLock = serde_json::from_str(existing_json).map_err(|e| {
        CompileError::from_diagnostic(Diagnostic {
            path: Some("boundary.lock".to_string()),
            span: None,
            severity: Severity::Error,
            code: Some("E-COMPOSE-BOUNDARY-LOCK".to_string()),
            message: format!("invalid boundary.lock JSON: {e}"),
            fixes: Vec::new(),
            related: Vec::new(),
        })
    })?;

    if pinned.schema_version != expected.schema_version {
        return Err(CompileError::from_diagnostic(Diagnostic {
            path: Some("boundary.lock".to_string()),
            span: None,
            severity: Severity::Error,
            code: Some("E-COMPOSE-BOUNDARY-LOCK".to_string()),
            message: format!(
                "unsupported boundary.lock schema_version {} (expected {})",
                pinned.schema_version, expected.schema_version
            ),
            fixes: Vec::new(),
            related: Vec::new(),
        }));
    }

    let mut drifts: Vec<String> = Vec::new();

    if pinned.compose_name != expected.compose_name {
        drifts.push(format!(
            "compose_name changed from '{}' to '{}'",
            pinned.compose_name, expected.compose_name
        ));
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

    let expected_map: BTreeMap<(&str, &str, &str), &BoundaryEntry> = expected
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
        for pop in &pb.operations {
            let Some(eop) = exp_ops.get(pop.name.as_str()) else {
                drifts.push(format!(
                    "boundary '{label}' removed or renamed operation '{}'",
                    pop.name
                ));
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
                drifts.push(format!(
                    "boundary '{label}' operation '{}' changed takes signature",
                    pop.name
                ));
            }
            if eop.gives != pop.gives || eop.gives_fields != pop.gives_fields {
                drifts.push(format!(
                    "boundary '{label}' operation '{}' changed gives signature",
                    pop.name
                ));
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
    }

    let expected_packs: BTreeMap<&str, &BoundaryPack> = expected
        .packs
        .iter()
        .map(|p| (p.name.as_str(), p))
        .collect();
    for pp in &pinned.packs {
        match expected_packs.get(pp.name.as_str()) {
            None => drifts.push(format!("pack '{}' was removed", pp.name)),
            Some(ep) if *ep != pp => {
                drifts.push(format!("pack '{}' boundary manifest changed", pp.name));
            }
            Some(_) => {}
        }
    }

    if drifts.is_empty() {
        Ok(())
    } else {
        Err(CompileError::from_diagnostic(Diagnostic {
            path: Some("boundary.lock".to_string()),
            span: None,
            severity: Severity::Error,
            code: Some("E-COMPOSE-BOUNDARY-DRIFT".to_string()),
            message: format!(
                "boundary.lock drift detected ({} change(s)): {}",
                drifts.len(),
                drifts.join("; ")
            ),
            fixes: Vec::new(),
            related: Vec::new(),
        }))
    }
}
