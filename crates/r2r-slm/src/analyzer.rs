use crate::ir::{is_rust_safe_ident, FfnSpec, LayerKind, ModelLawKind, SlmIr};
use crate::layout;
use r2r_core::{CompileError, Diagnostic};
use std::collections::BTreeSet;

fn err(ir: &SlmIr, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(ir.source.clone(), ir.span, code, msg))
}

fn law_name(kind: &ModelLawKind) -> String {
    match kind {
        ModelLawKind::SramFitsFusedMoe => "sram_fits_fused_moe".to_string(),
        ModelLawKind::DramFitsBudget => "dram_fits_budget".to_string(),
        ModelLawKind::ZeroDramEngramResidency => "zero_dram_engram_residency".to_string(),
        ModelLawKind::KernelMatchesScalarRef { .. } => "kernel_matches_scalar_ref".to_string(),
        ModelLawKind::JepaFitsBudget => "jepa_fits_budget".to_string(),
        ModelLawKind::DirectorHorizonBounded => "director_horizon_bounded".to_string(),
        ModelLawKind::TaintNonInterference => "taint_non_interference".to_string(),
        ModelLawKind::ChipBudgetVerified => "chip_budget_verified".to_string(),
        ModelLawKind::Unknown { name } => name.clone(),
    }
}

fn has_law(ir: &SlmIr, name: &str) -> bool {
    ir.laws.iter().any(|l| law_name(&l.kind) == name)
}

fn divides_blocks(len: usize, block: usize) -> bool {
    len > 0 && (len % block == 0 || block % len == 0)
}

/// Validates identifiers, shapes, quant invariants, laws, and memory proofs.
pub fn analyze(ir: &mut SlmIr) -> Result<(), CompileError> {
    if !is_rust_safe_ident(&ir.name) {
        return Err(err(
            ir,
            "E-MODEL-IDENT",
            format!("unit name '{}' is not a safe Rust identifier", ir.name),
        ));
    }
    if let Some(e) = &ir.engram {
        if !is_rust_safe_ident(&e.name) {
            return Err(err(
                ir,
                "E-MODEL-IDENT",
                format!("engram name '{}' is not a safe Rust identifier", e.name),
            ));
        }
    }

    let dim = ir.arch.dim;
    let layers = ir.arch.layers;
    let vocab = ir.arch.vocab;
    let max_seq = ir.arch.max_seq;
    let heads = ir.attention.heads;
    let kv_heads = ir.attention.kv_heads;
    let head_dim = ir.attention.head_dim;
    if dim == 0 || layers == 0 || vocab == 0 || max_seq == 0 {
        return Err(err(ir, "E-MODEL-SHAPE", "dim, layers, vocab and max_seq must all be > 0"));
    }
    if heads == 0 || kv_heads == 0 || head_dim == 0 {
        return Err(err(ir, "E-MODEL-SHAPE", "heads, kv_heads and head_dim must all be > 0"));
    }
    if heads % kv_heads != 0 {
        return Err(err(
            ir,
            "E-MODEL-SHAPE",
            format!("heads ({heads}) must be a multiple of kv_heads ({kv_heads})"),
        ));
    }
    if head_dim % 2 != 0 {
        return Err(err(ir, "E-MODEL-SHAPE", format!("head_dim ({head_dim}) must be even for RoPE pairs")));
    }
    if heads.checked_mul(head_dim) != Some(dim) {
        return Err(err(
            ir,
            "E-MODEL-SHAPE",
            format!("dim ({dim}) must equal heads * head_dim ({} * {head_dim})", heads),
        ));
    }
    let theta = ir.attention.rope_theta;
    if !(theta > 0.0) || !theta.is_finite() {
        return Err(err(ir, "E-MODEL-SHAPE", "rope_theta must be finite and > 0"));
    }

    if ir.arch.quant.is_quantized() {
        let block = ir.arch.quant.block_size();
        let ffn_hidden = ir.ffn.hidden();
        let checks = [
            ("dim", dim),
            ("ffn_hidden", ffn_hidden),
            ("heads * head_dim", heads * head_dim),
            ("kv_heads * head_dim", kv_heads * head_dim),
        ];
        for (label, len) in checks {
            if !divides_blocks(len, block) {
                return Err(err(
                    ir,
                    "E-MODEL-QUANT",
                    format!("{label}={len} does not divide into {block}-element quant blocks"),
                ));
            }
        }
    }

    match ir.ffn {
        FfnSpec::SwiGlu { hidden } => {
            if hidden == 0 {
                return Err(err(ir, "E-MODEL-SHAPE", "ffn hidden must be > 0"));
            }
        }
        FfnSpec::Moe { experts, active, hidden, .. } => {
            if experts < 1 || active < 1 || active > experts {
                return Err(err(
                    ir,
                    "E-MODEL-SHAPE",
                    format!("moe experts={experts} active={active} must satisfy 1 <= active <= experts"),
                ));
            }
            if hidden == 0 {
                return Err(err(ir, "E-MODEL-SHAPE", "moe hidden must be > 0"));
            }
        }
    }

    let schedule = ir.resolve_schedule();
    for kind in &schedule {
        if let LayerKind::GatedDeltaNet { state_dim } = kind {
            if *state_dim == 0 || *state_dim % 2 != 0 {
                return Err(err(
                    ir,
                    "E-MODEL-SHAPE",
                    format!("gated_deltanet state_dim ({state_dim}) must be > 0 and even"),
                ));
            }
        }
    }

    if let Some(e) = &ir.engram {
        if e.alignment < 512 || !e.alignment.is_power_of_two() {
            return Err(err(
                ir,
                "E-MODEL-SHAPE",
                format!("engram alignment ({}) must be a power of two >= 512", e.alignment),
            ));
        }
        if e.ngram_hashes < 1 || e.entries < 1 || e.dim < 1 {
            return Err(err(ir, "E-MODEL-SHAPE", "engram ngram_hashes, entries and dim must all be >= 1"));
        }
        if has_law(ir, "zero_dram_engram_residency") && e.ram_budget_bytes != 0 {
            return Err(err(
                ir,
                "E-MODEL-ENGRAM-RAM",
                format!(
                    "zero_dram_engram_residency requires ram_budget 0, got {} bytes",
                    e.ram_budget_bytes
                ),
            ));
        }
    }

    for law in &ir.laws {
        match &law.kind {
            ModelLawKind::Unknown { name } => {
                return Err(err(ir, "E-MODEL-LAW", format!("unknown law '{name}'")));
            }
            ModelLawKind::KernelMatchesScalarRef { tol } => {
                if !(*tol > 0.0) || !tol.is_finite() {
                    return Err(err(ir, "E-MODEL-LAW", "kernel_matches_scalar_ref tol must be finite and > 0"));
                }
            }
            _ => {}
        }
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for law in &ir.laws {
        let name = law_name(&law.kind);
        if !seen.insert(name.clone()) {
            return Err(err(ir, "E-MODEL-IDENT", format!("duplicate law name '{name}'")));
        }
    }

    crate::laws_director::validate_director(ir)?;
    let computed = layout::compute(ir).map_err(|m| err(ir, "E-MODEL-SHAPE", m))?;
    if let Some(budget) = computed.sram_budget_bytes {
        if computed.peak_sram_tile_bytes > budget {
            return Err(err(
                ir,
                "E-MODEL-SRAM-SPILL",
                format!(
                    "peak SRAM tile {} bytes exceeds sram_budget {} bytes",
                    computed.peak_sram_tile_bytes, budget
                ),
            ));
        }
    }
    if let Some(budget) = computed.dram_budget_bytes {
        if computed.total_dram_bytes > budget {
            return Err(err(
                ir,
                "E-MODEL-DRAM-BUDGET",
                format!(
                    "resident DRAM {} bytes exceeds dram_budget {} bytes",
                    computed.total_dram_bytes, budget
                ),
            ));
        }
    }
    ir.schedule = computed.resolved_layers.clone();
    ir.layout = Some(computed);
    Ok(())
}
