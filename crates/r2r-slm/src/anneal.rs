#![forbid(unsafe_code)]
//! SLM-specific Profile v1 anneal bundle emission.
//!
//! Domain-agnostic bundle/receipt/oracle types plus the cargo-anneal oracle live
//! in `r2r_core::anneal_emit` and are re-exported here unchanged, so every
//! existing `r2r_slm::anneal::*` path resolves.

pub use r2r_core::anneal_emit::*;

use crate::ir::{FfnSpec, LayerKind, SlmIr};
use std::fmt::Write as _;

/// Build a Rust-identifier-safe crate name from a unit name.
fn crate_ident(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

/// Emit the complete Profile v1 scalar bundle for an SLM unit.
pub fn emit_slm_anneal_bundle(ir: &SlmIr) -> AnnealBundle {
    let unit_name = ir.name.clone();
    let crate_name = crate_ident(&ir.name);
    let roots = vec!["slm_shape_valid".to_string()];
    let mut check_count = 6usize;
    check_count = check_count.saturating_add(ir.resolve_schedule().len());
    if ir.engram.is_some() {
        check_count = check_count.saturating_add(1);
    }
    if matches!(ir.ffn, FfnSpec::Moe { .. }) {
        check_count = check_count.saturating_add(1);
    }
    let fuel = 512usize.saturating_add(check_count.saturating_mul(64));
    let rust_source = emit_lib_rs(ir);
    let request_json = emit_request_json(&crate_name, &roots);
    let spec_lean = emit_scalar_spec_lean("slmShapeValid");
    let proof_lean = emit_scalar_proof_lean("slmShapeValid", fuel);
    AnnealBundle {
        unit_name,
        crate_name,
        profile: AnnealProfile::V1Scalar,
        roots,
        rust_source,
        request_json,
        spec_lean,
        proof_lean,
        preflight_warnings: Vec::new(),
    }
}

fn emit_lib_rs(ir: &SlmIr) -> String {
    let mut s = String::new();
    s.push_str("#![no_std]\n#![forbid(unsafe_code)]\n\n");

    let dim = ir.arch.dim as u64;
    let layers = ir.arch.layers as u64;
    let vocab = ir.arch.vocab as u64;
    let max_seq = ir.arch.max_seq as u64;
    let heads = ir.attention.heads as u64;
    let kv_heads = ir.attention.kv_heads as u64;
    let head_dim = ir.attention.head_dim as u64;
    let ffn_hidden = ir.ffn.hidden() as u64;
    let (moe_experts, moe_active) = match ir.ffn {
        FfnSpec::Moe { experts, active, .. } => (experts as u64, active as u64),
        FfnSpec::SwiGlu { .. } => (0u64, 0u64),
    };
    let schedule = ir.resolve_schedule();
    let has_deltanet = schedule.iter().any(|k| k.is_deltanet());
    let deltanet_dims: Vec<u64> = schedule
        .iter()
        .filter_map(|k| match k {
            LayerKind::GatedDeltaNet { state_dim } => Some(*state_dim as u64),
            LayerKind::Gqa => None,
        })
        .collect();
    let deltanet_state_dim = deltanet_dims
        .iter()
        .copied()
        .find(|&d| d == 0 || d % 2 != 0)
        .or_else(|| deltanet_dims.first().copied())
        .unwrap_or(0u64);
    let (has_engram, engram_alignment, engram_ngram_hashes, engram_entries, engram_dim) =
        match &ir.engram {
            Some(e) => (
                true,
                e.alignment as u64,
                e.ngram_hashes as u64,
                e.entries,
                e.dim as u64,
            ),
            None => (false, 0u64, 0u64, 0u64, 0u64),
        };
    let (peak_sram_tile_bytes, total_dram_bytes) = match &ir.layout {
        Some(l) => (l.peak_sram_tile_bytes, l.total_dram_bytes),
        None => (0u64, 0u64),
    };
    let has_sram_budget = ir.target.sram_budget_bytes.is_some();
    let sram_budget_bytes = ir.target.sram_budget_bytes.unwrap_or(0);
    let has_dram_budget = ir.target.dram_budget_bytes.is_some();
    let dram_budget_bytes = ir.target.dram_budget_bytes.unwrap_or(0);

    let _ = writeln!(s, "pub const DIM: u64 = {dim};");
    let _ = writeln!(s, "pub const LAYERS: u64 = {layers};");
    let _ = writeln!(s, "pub const VOCAB: u64 = {vocab};");
    let _ = writeln!(s, "pub const MAX_SEQ: u64 = {max_seq};");
    let _ = writeln!(s, "pub const HEADS: u64 = {heads};");
    let _ = writeln!(s, "pub const KV_HEADS: u64 = {kv_heads};");
    let _ = writeln!(s, "pub const HEAD_DIM: u64 = {head_dim};");
    let _ = writeln!(s, "pub const FFN_HIDDEN: u64 = {ffn_hidden};");
    let _ = writeln!(s, "pub const MOE_EXPERTS: u64 = {moe_experts};");
    let _ = writeln!(s, "pub const MOE_ACTIVE: u64 = {moe_active};");
    let _ = writeln!(s, "pub const HAS_DELTANET: bool = {has_deltanet};");
    let _ = writeln!(s, "pub const DELTANET_STATE_DIM: u64 = {deltanet_state_dim};");
    let _ = writeln!(s, "pub const HAS_ENGRAM: bool = {has_engram};");
    let _ = writeln!(s, "pub const ENGRAM_ALIGNMENT: u64 = {engram_alignment};");
    let _ = writeln!(s, "pub const ENGRAM_NGRAM_HASHES: u64 = {engram_ngram_hashes};");
    let _ = writeln!(s, "pub const ENGRAM_ENTRIES: u64 = {engram_entries};");
    let _ = writeln!(s, "pub const ENGRAM_DIM: u64 = {engram_dim};");
    let _ = writeln!(s, "pub const PEAK_SRAM_TILE_BYTES: u64 = {peak_sram_tile_bytes};");
    let _ = writeln!(s, "pub const HAS_SRAM_BUDGET: bool = {has_sram_budget};");
    let _ = writeln!(s, "pub const SRAM_BUDGET_BYTES: u64 = {sram_budget_bytes};");
    let _ = writeln!(s, "pub const TOTAL_DRAM_BYTES: u64 = {total_dram_bytes};");
    let _ = writeln!(s, "pub const HAS_DRAM_BUDGET: bool = {has_dram_budget};");
    let _ = writeln!(s, "pub const DRAM_BUDGET_BYTES: u64 = {dram_budget_bytes};");

    s.push('\n');
    s.push_str("pub fn valid_gqa_shape(dim: u64, heads: u64, kv_heads: u64, head_dim: u64) -> bool {\n");
    s.push_str("    if dim == 0 || heads == 0 || kv_heads == 0 || head_dim == 0 { return false; }\n");
    s.push_str("    if head_dim % 2 != 0 { return false; }\n");
    s.push_str("    if heads % kv_heads != 0 { return false; }\n");
    s.push_str("    if heads > u64::MAX / head_dim { return false; }\n");
    s.push_str("    heads * head_dim == dim\n");
    s.push_str("}\n\n");

    s.push_str("pub fn valid_moe_routing(experts: u64, active: u64) -> bool {\n");
    s.push_str("    experts > 0 && active > 0 && active <= experts\n");
    s.push_str("}\n\n");

    s.push_str("pub fn valid_pow2_alignment(alignment: u64) -> bool {\n");
    s.push_str("    alignment >= 512 && (alignment & (alignment - 1)) == 0\n");
    s.push_str("}\n\n");

    s.push_str("pub fn fits_budget(used: u64, budget: u64) -> bool {\n");
    s.push_str("    used <= budget\n");
    s.push_str("}\n\n");

    // Self-contained root: zero outgoing calls / zero method calls so the
    // selected_unit scope captures exactly one MIR body.
    s.push_str("pub fn slm_shape_valid() -> u64 {\n");
    s.push_str("    let mut ok = true;\n");
    s.push_str("    if DIM == 0 || LAYERS == 0 || VOCAB == 0 || MAX_SEQ == 0 { ok = false; }\n");
    s.push_str("    if HEADS == 0 || KV_HEADS == 0 || HEAD_DIM == 0 { ok = false; }\n");
    s.push_str("    if HEAD_DIM % 2 != 0 { ok = false; }\n");
    s.push_str("    if KV_HEADS != 0 && HEADS % KV_HEADS != 0 { ok = false; }\n");
    s.push_str("    if HEAD_DIM == 0 || HEADS > u64::MAX / HEAD_DIM || HEADS * HEAD_DIM != DIM { ok = false; }\n");
    s.push_str("    if FFN_HIDDEN == 0 { ok = false; }\n");
    s.push_str("    if MOE_EXPERTS > 0 || MOE_ACTIVE > 0 {\n");
    s.push_str("        if MOE_EXPERTS == 0 || MOE_ACTIVE == 0 || MOE_ACTIVE > MOE_EXPERTS { ok = false; }\n");
    s.push_str("    }\n");
    s.push_str("    if HAS_DELTANET {\n");
    s.push_str("        if DELTANET_STATE_DIM == 0 || DELTANET_STATE_DIM % 2 != 0 { ok = false; }\n");
    s.push_str("    }\n");
    s.push_str("    if HAS_ENGRAM {\n");
    s.push_str("        if ENGRAM_ALIGNMENT < 512 || (ENGRAM_ALIGNMENT & (ENGRAM_ALIGNMENT - 1)) != 0 || ENGRAM_NGRAM_HASHES == 0 || ENGRAM_ENTRIES == 0 || ENGRAM_DIM == 0 { ok = false; }\n");
    s.push_str("    }\n");
    s.push_str("    if HAS_SRAM_BUDGET {\n");
    s.push_str("        if PEAK_SRAM_TILE_BYTES > SRAM_BUDGET_BYTES { ok = false; }\n");
    s.push_str("    }\n");
    s.push_str("    if HAS_DRAM_BUDGET {\n");
    s.push_str("        if TOTAL_DRAM_BYTES > DRAM_BUDGET_BYTES { ok = false; }\n");
    s.push_str("    }\n");
    s.push_str("    if ok { 1u64 } else { 0u64 }\n");
    s.push_str("}\n");
    s
}
