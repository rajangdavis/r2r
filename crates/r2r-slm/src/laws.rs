#![forbid(unsafe_code)]
//! Fast native evaluator for the model laws declared by an SLM unit.

use crate::ir::{ModelLawKind, SlmIr};
use crate::layout::ComputedLayout;
use serde::Serialize;

/// One evaluated law outcome.
#[derive(Debug, Clone, Serialize)]
pub struct SlmLawOutcome {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Aggregate law-evaluation report for one SLM unit.
#[derive(Debug, Clone, Serialize)]
pub struct SlmLawReport {
    pub unit: String,
    pub schema_fp: String,
    pub target_chip: String,
    pub passed: bool,
    pub laws: Vec<SlmLawOutcome>,
}

fn outcome(name: &str, passed: bool, detail: String) -> SlmLawOutcome {
    SlmLawOutcome { name: name.to_string(), passed, detail }
}

/// Evaluates every declared model law for an analyzed unit.
pub fn eval_slm_laws(ir: &SlmIr) -> SlmLawReport {
    let layout = ir.layout.as_ref();
    let laws: Vec<SlmLawOutcome> = ir
        .laws
        .iter()
        .map(|spec| match &spec.kind {
            ModelLawKind::SramFitsFusedMoe => eval_sram(ir, layout),
            ModelLawKind::DramFitsBudget => eval_dram(ir, layout),
            ModelLawKind::ZeroDramEngramResidency => eval_engram(ir, layout),
            ModelLawKind::KernelMatchesScalarRef { tol } => eval_kernel(ir, *tol),
            ModelLawKind::JepaFitsBudget => crate::laws_director::eval_jepa_budget(ir, layout),
            ModelLawKind::DirectorHorizonBounded => crate::laws_director::eval_director_horizon(ir, layout),
            ModelLawKind::TaintNonInterference => crate::laws_director::eval_taint_non_interference(ir, layout),
            ModelLawKind::ChipBudgetVerified => crate::laws_director::eval_chip_budget_verified(ir, layout),
            ModelLawKind::Unknown { name } => outcome(name, false, "unknown law".to_string()),
        })
        .collect();
    let passed = laws.iter().all(|l| l.passed);
    SlmLawReport {
        unit: ir.name.clone(),
        schema_fp: layout
            .map(|l| format!("{:016x}", l.schema_fp))
            .unwrap_or_else(|| "0000000000000000".to_string()),
        target_chip: ir.target.chip.as_str().to_string(),
        passed,
        laws,
    }
}

fn eval_sram(ir: &SlmIr, layout: Option<&ComputedLayout>) -> SlmLawOutcome {
    let peak = layout.map(|l| l.peak_sram_tile_bytes).unwrap_or(0);
    match ir.target.sram_budget_bytes {
        Some(budget) => outcome(
            "sram_fits_fused_moe",
            peak <= budget,
            format!("peak_sram_tile_bytes={peak} <= sram_budget={budget}"),
        ),
        None => outcome(
            "sram_fits_fused_moe",
            true,
            format!("peak_sram_tile_bytes={peak} (no sram_budget declared: unconstrained)"),
        ),
    }
}

fn eval_dram(ir: &SlmIr, layout: Option<&ComputedLayout>) -> SlmLawOutcome {
    let total = layout.map(|l| l.total_dram_bytes).unwrap_or(0);
    match ir.target.dram_budget_bytes {
        Some(budget) => outcome(
            "dram_fits_budget",
            total <= budget,
            format!("total_dram_bytes={total} <= dram_budget={budget}"),
        ),
        None => outcome(
            "dram_fits_budget",
            true,
            format!("total_dram_bytes={total} (no dram_budget declared: unconstrained)"),
        ),
    }
}

fn eval_engram(ir: &SlmIr, layout: Option<&ComputedLayout>) -> SlmLawOutcome {
    let ram_budget = ir.engram.as_ref().map(|e| e.ram_budget_bytes);
    let ram_bytes = layout.map(|l| l.engram_ram_bytes).unwrap_or(0);
    let budget_zero = ram_budget.map(|b| b == 0).unwrap_or(true);
    let passed = budget_zero && ram_bytes == 0;
    outcome(
        "zero_dram_engram_residency",
        passed,
        format!(
            "engram_ram_budget={} engram_ram_bytes={ram_bytes}",
            ram_budget.map(|b| b.to_string()).unwrap_or_else(|| "none".to_string())
        ),
    )
}

const ROWS: usize = 6;
const COLS: usize = 64;
const BATCH: usize = 4;

fn next_u64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    x.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

fn gen_f32(state: &mut u64, idx: usize) -> f32 {
    if idx % 17 == 0 {
        return 0.0;
    }
    if idx % 19 == 0 {
        return 1.0e-42f32;
    }
    if idx % 23 == 0 {
        return -1.0e-40f32;
    }
    let u = (next_u64(state) >> 40) as f32 / 16_777_216.0;
    -3.25 + u * 8.0
}

fn fill(state: &mut u64, buf: &mut [f32]) {
    let mut i = 0usize;
    while i < buf.len() {
        buf[i] = gen_f32(state, i);
        i += 1;
    }
}

fn sanitize(x: f32) -> f32 {
    if !x.is_finite() {
        return 0.0;
    }
    let a = if x < 0.0 { -x } else { x };
    if a != 0.0 && a < 1.175_494_4e-38 {
        return 0.0;
    }
    x
}

fn dot_scalar(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut acc = 0.0f32;
    let mut i = 0usize;
    while i < n {
        acc += sanitize(a[i]) * sanitize(b[i]);
        i += 1;
    }
    sanitize(acc)
}

fn dot_tiled(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut lanes = [0.0f32; 8];
    let mut i = 0usize;
    while i + 8 <= n {
        let mut j = 0usize;
        while j < 8 {
            lanes[j] += sanitize(a[i + j]) * sanitize(b[i + j]);
            j += 1;
        }
        i += 8;
    }
    let mut acc = 0.0f32;
    let mut j = 0usize;
    while j < 8 {
        acc += lanes[j];
        j += 1;
    }
    while i < n {
        acc += sanitize(a[i]) * sanitize(b[i]);
        i += 1;
    }
    sanitize(acc)
}

fn gemm(w: &[f32], xb: &[f32], out: &mut [f32], tiled: bool) {
    let mut t = 0usize;
    while t < BATCH {
        let mut r = 0usize;
        while r < ROWS {
            let a = &w[r * COLS..(r + 1) * COLS];
            let b = &xb[t * COLS..(t + 1) * COLS];
            out[t * ROWS + r] = if tiled { dot_tiled(a, b) } else { dot_scalar(a, b) };
            r += 1;
        }
        t += 1;
    }
}

fn quant_round(x: f32) -> f32 {
    if !x.is_finite() {
        return 0.0;
    }
    if x >= 0.0 { (x + 0.5) as i32 as f32 } else { -(((-x) + 0.5) as i32 as f32) }
}

fn f32_to_f16(f: f32) -> u16 {
    let bits = f.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let mant = bits & 0x007f_ffff;
    if exp == 0xff {
        return sign | 0x7c00 | if mant != 0 { 0x0200 } else { 0 };
    }
    if exp == 0 {
        return sign;
    }
    let mut e = exp - 127 + 15;
    if e >= 0x1f {
        return sign | 0x7c00;
    }
    if e <= 0 {
        if e < -10 {
            return sign;
        }
        let m = mant | 0x0080_0000;
        let shift = (14 - e) as u32;
        let half = 1u32 << (shift - 1);
        let mut val = m >> shift;
        let rem = m & ((1u32 << shift) - 1);
        if rem > half || (rem == half && (val & 1) == 1) {
            val += 1;
        }
        return sign | (val as u16);
    }
    let mut m = mant >> 13;
    let rem = mant & 0x1fff;
    if rem > 0x1000 || (rem == 0x1000 && (m & 1) == 1) {
        m += 1;
        if m == 0x400 {
            m = 0;
            e += 1;
            if e >= 0x1f {
                return sign | 0x7c00;
            }
        }
    }
    sign | (((e as u32) << 10) as u16) | (m as u16)
}

fn f16_to_f32(h: u16) -> f32 {
    let sign = ((h >> 15) & 1) as u32;
    let exp = ((h >> 10) & 0x1f) as u32;
    let mant = (h & 0x03ff) as u32;
    let bits = if exp == 0 {
        if mant == 0 {
            sign << 31
        } else {
            let m = (mant as f32) * (1.0 / 16_777_216.0);
            (sign << 31) | m.to_bits()
        }
    } else if exp == 0x1f {
        (sign << 31) | 0x7f80_0000 | if mant != 0 { 0x0040_0000 } else { 0 }
    } else {
        (sign << 31) | ((exp + 112) << 23) | (mant << 13)
    };
    f32::from_bits(bits)
}

fn dequant_q8(input: &[f32]) -> Vec<f32> {
    let mut out = vec![0.0f32; input.len()];
    let blocks = input.len() / 32;
    for b in 0..blocks {
        let base = b * 32;
        let mut maxv = 0.0f32;
        for i in 0..32 {
            let v = sanitize(input[base + i]);
            let a = if v < 0.0 { -v } else { v };
            if a > maxv { maxv = a; }
        }
        let d = if maxv > 0.0 { (maxv / 127.0).min(65504.0) } else { 0.0 };
        let df = f16_to_f32(f32_to_f16(d));
        for i in 0..32 {
            let v = sanitize(input[base + i]);
            let q = if df > 0.0 { quant_round(v / df) } else { 0.0 };
            let q = if q < -127.0 { -127.0 } else if q > 127.0 { 127.0 } else { q };
            out[base + i] = sanitize(df * q);
        }
    }
    out
}

fn dequant_q4(input: &[f32]) -> Vec<f32> {
    let mut out = vec![0.0f32; input.len()];
    let blocks = input.len() / 32;
    for b in 0..blocks {
        let base = b * 32;
        let mut maxv = 0.0f32;
        for i in 0..32 {
            let v = sanitize(input[base + i]);
            let a = if v < 0.0 { -v } else { v };
            if a > maxv { maxv = a; }
        }
        let d = if maxv > 0.0 { (maxv / 7.0).min(65504.0) } else { 0.0 };
        let df = f16_to_f32(f32_to_f16(d));
        for i in 0..16 {
            let v0 = sanitize(input[base + i]);
            let v1 = sanitize(input[base + i + 16]);
            let q0 = if df > 0.0 { quant_round(v0 / df) } else { 0.0 };
            let q1 = if df > 0.0 { quant_round(v1 / df) } else { 0.0 };
            let q0 = if q0 < -8.0 { -8.0 } else if q0 > 7.0 { 7.0 } else { q0 };
            let q1 = if q1 < -8.0 { -8.0 } else if q1 > 7.0 { 7.0 } else { q1 };
            out[base + i] = sanitize(df * q0);
            out[base + i + 16] = sanitize(df * q1);
        }
    }
    out
}

fn measure(actual: &[f32], reference: &[f32], max_err: &mut f32, finite: &mut bool) {
    let mut i = 0usize;
    while i < actual.len() {
        if !actual[i].is_finite() || !reference[i].is_finite() {
            *finite = false;
        }
        let diff = if actual[i] > reference[i] {
            actual[i] - reference[i]
        } else {
            reference[i] - actual[i]
        };
        if diff > *max_err {
            *max_err = diff;
        }
        i += 1;
    }
}

fn eval_kernel(ir: &SlmIr, tol: f64) -> SlmLawOutcome {
    let name = "kernel_matches_scalar_ref";
    if !tol.is_finite() || tol <= 0.0 {
        return outcome(name, false, format!("tol={tol} must be finite and > 0"));
    }
    let tol = tol as f32;
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut w = [0.0f32; ROWS * COLS];
    let mut xb = [0.0f32; BATCH * COLS];
    fill(&mut state, &mut w);
    fill(&mut state, &mut xb);
    let mut actual = [0.0f32; ROWS * BATCH];
    let mut reference = [0.0f32; ROWS * BATCH];
    let mut cpu_max_err = 0.0f32;
    let mut finite = true;
    gemm(&w, &xb, &mut actual, true);
    gemm(&w, &xb, &mut reference, false);
    measure(&actual, &reference, &mut cpu_max_err, &mut finite);
    let q8 = dequant_q8(&w);
    gemm(&q8, &xb, &mut actual, true);
    gemm(&q8, &xb, &mut reference, false);
    measure(&actual, &reference, &mut cpu_max_err, &mut finite);
    let q4 = dequant_q4(&w);
    gemm(&q4, &xb, &mut actual, true);
    gemm(&q4, &xb, &mut reference, false);
    measure(&actual, &reference, &mut cpu_max_err, &mut finite);
    let cpu_passed = finite && cpu_max_err <= tol;
    match crate::gpu_parity::verify_gpu_kernels(ir, tol) {
        Err(err) => outcome(
            name,
            false,
            format!(
                "max_abs_err={cpu_max_err:.3e} cpu_max_err={cpu_max_err:.3e} tol={tol:.3e} gpu_parity_err={err}"
            ),
        ),
        Ok(gpu) => {
            let combined_max_err = cpu_max_err.max(gpu.max_abs_err);
            let passed = cpu_passed && gpu.passed;
            let gpu_ok = gpu.kernels.iter().filter(|k| k.passed).count();
            let gpu_total = gpu.kernels.len();
            let failed_gpu: Vec<&str> = gpu
                .kernels
                .iter()
                .filter(|k| !k.passed)
                .map(|k| k.name)
                .collect();
            let fail_suffix = if failed_gpu.is_empty() {
                String::new()
            } else {
                format!(" failed_gpu=[{}]", failed_gpu.join(","))
            };
            outcome(
                name,
                passed,
                format!(
                    "max_abs_err={combined_max_err:.3e} cpu_max_err={cpu_max_err:.3e} gpu_max_err={:.3e} tol={tol:.3e} gpu_kernels={gpu_ok}/{gpu_total}{fail_suffix} (f32/q8_0/q4_0 tiled vs scalar + r2r-glsl GPU compute; opt-in host SIMD/parallel: generated crate `cargo test --features simd_avx2|simd_neon|parallel`)",
                    gpu.max_abs_err
                ),
            )
        }
    }
}

/// Renders a law report as human-readable text or pretty JSON.
pub fn format_slm_law_report(file: &str, report: &SlmLawReport, format: &str) -> Result<String, String> {
    if format == "json" {
        return serde_json::to_string_pretty(report)
            .map_err(|e| format!("failed to serialize SLM law JSON: {e}"));
    }
    let status = if report.passed { "PASS" } else { "FAIL" };
    let mut out = String::new();
    out.push_str(&format!(
        "slm law  {}  [{status}]\n  file:      {file}\n  schema_fp: {}\n  target:    {}\n",
        report.unit, report.schema_fp, report.target_chip
    ));
    let passed = report.laws.iter().filter(|l| l.passed).count();
    out.push_str(&format!("laws ({passed}/{}):\n", report.laws.len()));
    for law in &report.laws {
        let tag = if law.passed { "PASS" } else { "FAIL" };
        out.push_str(&format!("  [{tag}] {}: {}\n", law.name, law.detail));
    }
    Ok(out.trim_end().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile;

    const FULL: &str = r#"slm "laws_full", version: "0.1.0" do
  target chip: :cpu_scalar, sram_budget: 8.mb, dram_budget: 1.gb
  arch dim: 32, layers: 2, vocab: 64, max_seq: 16, quant: :q8_0_f16, tie_embeddings: true do
    attention heads: 4, kv_heads: 2, head_dim: 8, qk_norm: true, rope_theta: 10000.0
    hybrid_schedule [
      { every: 2, kind: :gqa },
      { otherwise: :gated_deltanet, state_dim: 8 }
    ]
    moe_ffn experts: 2, active: 2, hidden: 64, fuse_in_sram: true
  end
  engram_table :mem do
    backing :direct_io, alignment: 512, ram_budget: 0
    ngram_hashes 4
    entries 4
    dim 128
    prefetch_ahead 2
    pin_schema_fp true
  end
  decoding grammar: :gbnf, vocab_mask: true
  law :sram_fits_fused_moe
  law :dram_fits_budget
  law :zero_dram_engram_residency
  law :kernel_matches_scalar_ref, tol: 1e-3
end
"#;

    const NONE: &str = r#"slm "laws_none", version: "0.1.0" do
  target chip: :cpu_scalar
  arch dim: 32, layers: 1, vocab: 32, max_seq: 8, quant: :f32, tie_embeddings: true
  attention heads: 2, kv_heads: 1, head_dim: 16, qk_norm: false, rope_theta: 10000.0
  ffn :swiglu, hidden: 32
end
"#;

    #[test]
    fn evaluates_declared_laws_with_real_kernel_parity() {
        let ir = compile("laws_full.rbst", FULL).expect("compile full");
        let report = eval_slm_laws(&ir);
        assert_eq!(report.laws.len(), 4);
        assert!(report.passed, "laws failed: {:?}", report.laws);
        assert!(report.laws.iter().all(|l| l.passed));
        let kernel = report.laws.iter().find(|l| l.name == "kernel_matches_scalar_ref").unwrap();
        assert!(kernel.detail.contains("max_abs_err="));
        assert!(kernel.detail.contains("cpu_max_err="));
        assert!(kernel.detail.contains("gpu_max_err="));
        assert!(kernel.detail.contains("gpu_kernels=7/7"));
        assert!(kernel.detail.contains("simd_avx2"));
        let json = format_slm_law_report("laws_full.rbst", &report, "json").expect("json");
        assert!(json.contains("\"passed\": true"));
        let text = format_slm_law_report("laws_full.rbst", &report, "text").expect("text");
        assert!(text.contains("PASS"));
    }

    #[test]
    fn kernel_law_fails_cleanly_on_impossible_tolerance() {
        let mut ir = compile("laws_full.rbst", FULL).expect("compile full");
        for law in &mut ir.laws {
            if let ModelLawKind::KernelMatchesScalarRef { tol } = &mut law.kind {
                *tol = 1e-12;
            }
        }
        let report = eval_slm_laws(&ir);
        assert!(!report.passed, "expected impossible tolerance to fail");
        let kernel = report.laws.iter().find(|l| l.name == "kernel_matches_scalar_ref").unwrap();
        assert!(!kernel.passed);
        assert!(kernel.detail.contains("gpu_kernels="), "detail={}", kernel.detail);
        assert!(kernel.detail.contains("failed_gpu=["), "detail={}", kernel.detail);

        for law in &mut ir.laws {
            if let ModelLawKind::KernelMatchesScalarRef { tol } = &mut law.kind {
                *tol = 0.0;
            }
        }
        let bad = eval_slm_laws(&ir);
        assert!(!bad.passed);
        let bad_k = bad.laws.iter().find(|l| l.name == "kernel_matches_scalar_ref").unwrap();
        assert!(!bad_k.passed && bad_k.detail.contains("must be finite and > 0"));
    }

    #[test]
    fn empty_laws_pass_vacuously() {
        let ir = compile("laws_none.rbst", NONE).expect("compile none");
        let report = eval_slm_laws(&ir);
        assert!(report.passed);
        assert!(report.laws.is_empty());
    }
}
