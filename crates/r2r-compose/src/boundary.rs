use crate::analyzer::AnalyzedLink;
use crate::ir::{ComposeIr, ShapeField};
use r2r_core::{sha256_hex, sha384_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use crate::boundary_verify::{
    check_sibling_boundary_lock, discover_lock_context, extract_vetted_ct_primitives,
    verify_against_lock, verify_self_digest,
};

/// Schema version stamped into every emitted boundary.lock.
pub const BOUNDARY_LOCK_SCHEMA_VERSION: u32 = 2;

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

/// Supplemental cryptographic provenance context embedded into a v2 boundary.lock.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BoundaryLockContext {
    pub vetted_ct_primitives: BTreeMap<String, String>,
    pub ct_receipt_sha256: Option<String>,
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vetted_ct_primitives: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_receipt_sha256: Option<String>,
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
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    vetted_ct_primitives: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ct_receipt_sha256: &'a Option<String>,
}

pub(crate) fn compute_op_fp(op: &BoundaryOp) -> String {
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

pub(crate) fn compute_canonical_digests(
    schema_version: u32,
    compose_name: &str,
    shapes: &BTreeMap<String, Vec<BoundaryField>>,
    boundaries: &[BoundaryEntry],
    packs: &Vec<BoundaryPack>,
    vetted_ct_primitives: &BTreeMap<String, String>,
    ct_receipt_sha256: &Option<String>,
) -> (String, String) {
    let canonical = CanonicalLock {
        schema_version,
        compose_name,
        shapes,
        boundaries,
        packs,
        vetted_ct_primitives,
        ct_receipt_sha256,
    };
    let canonical_json = serde_json::to_string(&canonical).unwrap_or_default();
    let bytes = canonical_json.as_bytes();
    (sha256_hex(bytes), sha384_hex(bytes))
}

/// Build a deterministic, timestamp-free BoundaryLock from the IR and analyzed links.
pub fn build_boundary_lock(ir: &ComposeIr, links: &[AnalyzedLink]) -> BoundaryLock {
    build_boundary_lock_with_context(ir, links, &BoundaryLockContext::default())
}

/// Build a deterministic v2 BoundaryLock incorporating vetted CT primitives and receipt digests.
pub fn build_boundary_lock_with_context(
    ir: &ComposeIr,
    links: &[AnalyzedLink],
    ctx: &BoundaryLockContext,
) -> BoundaryLock {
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

    let (sha256, sha384) = compute_canonical_digests(
        BOUNDARY_LOCK_SCHEMA_VERSION,
        &ir.name,
        &shapes,
        &boundaries,
        &packs,
        &ctx.vetted_ct_primitives,
        &ctx.ct_receipt_sha256,
    );

    BoundaryLock {
        schema_version: BOUNDARY_LOCK_SCHEMA_VERSION,
        compose_name: ir.name.clone(),
        compose_fp: format!("r2r1:{sha256}"),
        digests: BoundaryDigests { sha256, sha384 },
        shapes,
        boundaries,
        packs,
        vetted_ct_primitives: ctx.vetted_ct_primitives.clone(),
        ct_receipt_sha256: ctx.ct_receipt_sha256.clone(),
    }
}

/// Render a BoundaryLock as deterministic pretty JSON with a trailing newline.
pub fn render_boundary_lock(lock: &BoundaryLock) -> String {
    let mut s = serde_json::to_string_pretty(lock).unwrap_or_else(|_| "{}".to_string());
    s.push('\n');
    s
}
