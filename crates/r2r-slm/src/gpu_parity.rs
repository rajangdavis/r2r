//! Host-side GPU compute shader parity verifier powered by `r2r-glsl::compute_eval`.

use crate::gpu_shaders::{
    compile_gpu_kernels, CompiledGpuKernel, DEFAULT_RMSNORM_EPS, GEMM_WG_X, GEMM_WG_Y,
    GPU_WORKGROUP_SIZE,
};
use crate::ir::SlmIr;
use r2r_glsl::compute_eval::{dispatch, BufferData, ComputeInputs, Value};
use std::collections::BTreeMap;

/// Parity result for one GPU compute kernel against its scalar reference.
#[derive(Debug, Clone, PartialEq)]
pub struct GpuKernelParity {
    pub name: &'static str,
    pub max_abs_err: f32,
    pub finite: bool,
    pub passed: bool,
    pub invocations: u64,
    pub barriers_hit: u64,
}

/// Aggregate parity report across all 7 SLM GPU compute kernels.
#[derive(Debug, Clone, PartialEq)]
pub struct GpuParityReport {
    pub kernels: Vec<GpuKernelParity>,
    pub max_abs_err: f32,
    pub finite: bool,
    pub passed: bool,
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn next_f32(&mut self, scale: f32) -> f32 {
        ((self.next_u64() >> 40) as f32 / ((1u32 << 24) as f32) * 2.0 - 1.0) * scale
    }
}

fn gen_vec(seed: u64, len: usize, scale: f32) -> Vec<f32> {
    let mut rng = SplitMix64(seed);
    (0..len).map(|_| rng.next_f32(scale)).collect()
}

fn f16_to_f32(h: u16) -> f32 {
    let (sign, exp, mant) = (((h >> 15) & 1) as u32, ((h >> 10) & 0x1f) as u32, (h & 0x03ff) as u32);
    let bits = if exp == 0 {
        if mant == 0 { sign << 31 } else { (sign << 31) | ((mant as f32) / 16_777_216.0).to_bits() }
    } else if exp == 0x1f {
        (sign << 31) | 0x7f80_0000 | if mant != 0 { 0x0040_0000 } else { 0 }
    } else {
        (sign << 31) | ((exp + 112) << 23) | (mant << 13)
    };
    f32::from_bits(bits)
}

fn f32_to_f16(f: f32) -> u16 {
    let bits = f.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let mant = bits & 0x007f_ffff;
    if exp == 0xff { return sign | 0x7c00 | if mant != 0 { 0x0200 } else { 0 }; }
    if exp == 0 { return sign; }
    let mut e = exp - 127 + 15;
    if e >= 0x1f { return sign | 0x7c00; }
    if e <= 0 {
        if e < -10 { return sign; }
        let m = mant | 0x0080_0000;
        let shift = (14 - e) as u32;
        let half = 1u32 << (shift - 1);
        let (mut val, rem) = (m >> shift, m & ((1u32 << shift) - 1));
        if rem > half || (rem == half && (val & 1) == 1) { val += 1; }
        return sign | (val as u16);
    }
    let (mut m, rem) = (mant >> 13, mant & 0x1fff);
    if rem > 0x1000 || (rem == 0x1000 && (m & 1) == 1) {
        m += 1;
        if m == 0x400 {
            m = 0;
            e += 1;
            if e >= 0x1f { return sign | 0x7c00; }
        }
    }
    sign | (((e as u32) << 10) as u16) | (m as u16)
}

fn quant_round(x: f32) -> f32 {
    if !x.is_finite() { return 0.0; }
    if x >= 0.0 { (x + 0.5) as i32 as f32 } else { -(((-x) + 0.5) as i32 as f32) }
}

struct HostQ8Block { d: u16, qs: [i8; 32] }
struct HostQ4Block { d: u16, qs: [u8; 16] }

fn quantize_q8_0(input: &[f32]) -> Vec<HostQ8Block> {
    (0..input.len() / 32).map(|b| {
        let base = b * 32;
        let maxv = input[base..base + 32].iter().map(|v| v.abs()).fold(0.0f32, f32::max);
        let dh = f32_to_f16(if maxv > 0.0 { (maxv / 127.0).min(65504.0) } else { 0.0 });
        let df = f16_to_f32(dh);
        let mut qs = [0i8; 32];
        for i in 0..32 {
            let q = if df > 0.0 { quant_round(input[base + i] / df) } else { 0.0 };
            qs[i] = q.clamp(-127.0, 127.0) as i8;
        }
        HostQ8Block { d: dh, qs }
    }).collect()
}

fn quantize_q4_0(input: &[f32]) -> Vec<HostQ4Block> {
    (0..input.len() / 32).map(|b| {
        let base = b * 32;
        let maxv = input[base..base + 32].iter().map(|v| v.abs()).fold(0.0f32, f32::max);
        let dh = f32_to_f16(if maxv > 0.0 { (maxv / 7.0).min(65504.0) } else { 0.0 });
        let df = f16_to_f32(dh);
        let mut qs = [0u8; 16];
        for i in 0..16 {
            let q0 = if df > 0.0 { quant_round(input[base + i] / df) } else { 0.0 }.clamp(-8.0, 7.0);
            let q1 = if df > 0.0 { quant_round(input[base + i + 16] / df) } else { 0.0 }.clamp(-8.0, 7.0);
            qs[i] = ((q0 as i8) as u8 & 0x0f) | ((((q1 as i8) as u8) & 0x0f) << 4);
        }
        HostQ4Block { d: dh, qs }
    }).collect()
}

fn compare_kernel(
    name: &'static str,
    actual: &[f32],
    expected: &[f32],
    tol: f32,
    invocations: u64,
    barriers_hit: u64,
    require_barrier: bool,
) -> Result<GpuKernelParity, String> {
    if actual.len() != expected.len() {
        return Err(format!("kernel `{name}` output len mismatch: {} vs {}", actual.len(), expected.len()));
    }
    let mut max_abs_err = 0.0f32;
    let mut finite = true;
    for (&a, &e) in actual.iter().zip(expected.iter()) {
        if !a.is_finite() || !e.is_finite() {
            finite = false;
        } else {
            max_abs_err = max_abs_err.max((a - e).abs());
        }
    }
    let passed = finite && max_abs_err <= tol && (!require_barrier || barriers_hit > 0);
    Ok(GpuKernelParity { name, max_abs_err, finite, passed, invocations, barriers_hit })
}

fn make_inputs<const U: usize, const B: usize>(
    uniforms: [(&str, Value); U],
    buffers: [(&str, BufferData); B],
) -> ComputeInputs {
    ComputeInputs {
        uniforms: BTreeMap::from(uniforms.map(|(k, v)| (k.to_string(), v))),
        buffers: BTreeMap::from(buffers.map(|(k, v)| (k.to_string(), v))),
    }
}

fn check_gemv_f32(kernel: &CompiledGpuKernel, tol: f32) -> Result<GpuKernelParity, String> {
    let (rows, cols) = (7usize, 64usize);
    let mut w = gen_vec(0x1101, rows * cols, 1.5);
    w[0] = -3.75;
    w[rows * cols - 1] = 4.25;
    let x = gen_vec(0x1102, cols, 1.2);
    let expected: Vec<f32> = (0..rows).map(|r| (0..cols).map(|c| w[r * cols + c] * x[c]).sum()).collect();
    let inputs = make_inputs(
        [("rows", Value::Uint(rows as u32)), ("cols", Value::Uint(cols as u32))],
        [("w", BufferData::f32(w)), ("x", BufferData::f32(x)), ("out", BufferData::f32(vec![0.0; rows]))],
    );
    let res = dispatch(&kernel.ir, [(rows as u32).div_ceil(GPU_WORKGROUP_SIZE), 1, 1], inputs)?;
    let actual = res.buffers["out"].as_f32().ok_or("gemv_f32 `out` is not f32")?;
    compare_kernel(kernel.name, actual, &expected, tol, res.invocations as u64, res.barriers_hit as u64, false)
}

fn check_gemv_q8_0(kernel: &CompiledGpuKernel, tol: f32) -> Result<GpuKernelParity, String> {
    let (rows, cols) = (7usize, 64usize);
    let bpr = cols / 32;
    let mut w = gen_vec(0x2201, rows * cols, 2.5);
    w[0] = -2.5;
    w[31] = 2.5;
    w[32] = 0.0;
    let x = gen_vec(0x2202, cols, 1.1);
    let blocks = quantize_q8_0(&w);
    let mut scales = Vec::with_capacity(blocks.len());
    let mut quants = Vec::with_capacity(blocks.len() * 8);
    for blk in &blocks {
        scales.push(f16_to_f32(blk.d));
        for wi in 0..8 {
            let o = wi * 4;
            quants.push(u32::from_le_bytes([
                blk.qs[o] as u8, blk.qs[o + 1] as u8, blk.qs[o + 2] as u8, blk.qs[o + 3] as u8,
            ]));
        }
    }
    let expected: Vec<f32> = (0..rows).map(|r| {
        (0..bpr).map(|b| {
            let blk = &blocks[r * bpr + b];
            f16_to_f32(blk.d) * (0..32).map(|i| blk.qs[i] as f32 * x[b * 32 + i]).sum::<f32>()
        }).sum()
    }).collect();
    let inputs = make_inputs(
        [("rows", Value::Uint(rows as u32)), ("blocks_per_row", Value::Uint(bpr as u32))],
        [
            ("scales", BufferData::f32(scales)),
            ("quants", BufferData::u32(quants)),
            ("x", BufferData::f32(x)),
            ("out", BufferData::f32(vec![0.0; rows])),
        ],
    );
    let res = dispatch(&kernel.ir, [(rows as u32).div_ceil(GPU_WORKGROUP_SIZE), 1, 1], inputs)?;
    let actual = res.buffers["out"].as_f32().ok_or("gemv_q8_0 `out` is not f32")?;
    compare_kernel(kernel.name, actual, &expected, tol, res.invocations as u64, res.barriers_hit as u64, false)
}

fn check_gemv_q4_0(kernel: &CompiledGpuKernel, tol: f32) -> Result<GpuKernelParity, String> {
    let (rows, cols) = (7usize, 64usize);
    let bpr = cols / 32;
    let mut w = gen_vec(0x3301, rows * cols, 2.0);
    w[0] = -2.0;
    w[16] = 2.0;
    let x = gen_vec(0x3302, cols, 1.0);
    let blocks = quantize_q4_0(&w);
    let mut scales = Vec::with_capacity(blocks.len());
    let mut quants = Vec::with_capacity(blocks.len() * 4);
    for blk in &blocks {
        scales.push(f16_to_f32(blk.d));
        for wi in 0..4 {
            let o = wi * 4;
            quants.push(u32::from_le_bytes([blk.qs[o], blk.qs[o + 1], blk.qs[o + 2], blk.qs[o + 3]]));
        }
    }
    let deq_nib = |n: u8| -> f32 {
        let v = (n & 0x0f) as i32;
        if v >= 8 { (v - 16) as f32 } else { v as f32 }
    };
    let expected: Vec<f32> = (0..rows).map(|r| {
        (0..bpr).map(|b| {
            let blk = &blocks[r * bpr + b];
            let d = f16_to_f32(blk.d);
            (0..16).map(|i| {
                (d * deq_nib(blk.qs[i])) * x[b * 32 + i] + (d * deq_nib(blk.qs[i] >> 4)) * x[b * 32 + i + 16]
            }).sum::<f32>()
        }).sum()
    }).collect();
    let inputs = make_inputs(
        [("rows", Value::Uint(rows as u32)), ("blocks_per_row", Value::Uint(bpr as u32))],
        [
            ("scales", BufferData::f32(scales)),
            ("quants", BufferData::u32(quants)),
            ("x", BufferData::f32(x)),
            ("out", BufferData::f32(vec![0.0; rows])),
        ],
    );
    let res = dispatch(&kernel.ir, [(rows as u32).div_ceil(GPU_WORKGROUP_SIZE), 1, 1], inputs)?;
    let actual = res.buffers["out"].as_f32().ok_or("gemv_q4_0 `out` is not f32")?;
    compare_kernel(kernel.name, actual, &expected, tol, res.invocations as u64, res.barriers_hit as u64, false)
}

fn check_gemm_f32(kernel: &CompiledGpuKernel, tol: f32) -> Result<GpuKernelParity, String> {
    let (rows, cols, batch) = (7usize, 64usize, 4usize);
    let w = gen_vec(0x4401, rows * cols, 1.25);
    let x = gen_vec(0x4402, batch * cols, 1.15);
    let mut expected = vec![0.0f32; batch * rows];
    for t in 0..batch {
        for r in 0..rows {
            expected[t * rows + r] = (0..cols).map(|c| w[r * cols + c] * x[t * cols + c]).sum();
        }
    }
    let inputs = make_inputs(
        [("rows", Value::Uint(rows as u32)), ("cols", Value::Uint(cols as u32)), ("batch", Value::Uint(batch as u32))],
        [("w", BufferData::f32(w)), ("x", BufferData::f32(x)), ("out", BufferData::f32(vec![0.0; batch * rows]))],
    );
    let grid = [(rows as u32).div_ceil(GEMM_WG_X), (batch as u32).div_ceil(GEMM_WG_Y), 1];
    let res = dispatch(&kernel.ir, grid, inputs)?;
    let actual = res.buffers["out"].as_f32().ok_or("gemm_f32 `out` is not f32")?;
    compare_kernel(kernel.name, actual, &expected, tol, res.invocations as u64, res.barriers_hit as u64, false)
}

fn check_rmsnorm(kernel: &CompiledGpuKernel, tol: f32) -> Result<GpuKernelParity, String> {
    let (rows, dim, eps) = (3usize, 64usize, DEFAULT_RMSNORM_EPS);
    let x = gen_vec(0x5501, rows * dim, 2.0);
    let w = gen_vec(0x5502, dim, 1.5);
    let mut expected = vec![0.0f32; rows * dim];
    for r in 0..rows {
        let base = r * dim;
        let mean_sq: f32 = x[base..base + dim].iter().map(|v| v * v).sum::<f32>() / (dim as f32);
        let inv = 1.0 / (mean_sq + eps).sqrt();
        for c in 0..dim {
            expected[base + c] = x[base + c] * w[c] * inv;
        }
    }
    let inputs = make_inputs(
        [("rows", Value::Uint(rows as u32)), ("dim", Value::Uint(dim as u32)), ("eps", Value::Float(eps))],
        [("x", BufferData::f32(x)), ("w", BufferData::f32(w)), ("out", BufferData::f32(vec![0.0; rows * dim]))],
    );
    let res = dispatch(&kernel.ir, [rows as u32, 1, 1], inputs)?;
    let actual = res.buffers["out"].as_f32().ok_or("rmsnorm `out` is not f32")?;
    compare_kernel(kernel.name, actual, &expected, tol, res.invocations as u64, res.barriers_hit as u64, true)
}

fn check_rope(kernel: &CompiledGpuKernel, ir: &SlmIr, tol: f32) -> Result<GpuKernelParity, String> {
    let (n_heads, head_dim, pos) = (4usize, 8usize, 5usize);
    let theta = if ir.attention.rope_theta > 0.0 && ir.attention.rope_theta.is_finite() { ir.attention.rope_theta } else { 10000.0 };
    let data = gen_vec(0x6601, n_heads * head_dim, 2.0);
    let mut expected = data.clone();
    let (half, ln_theta) = (head_dim / 2, theta.ln());
    for h in 0..n_heads {
        let base = h * head_dim;
        for i in 0..half {
            let freq = (-ln_theta * (2.0 * i as f32) / head_dim as f32).exp();
            let (s, c) = ((pos as f32) * freq).sin_cos();
            let (a, b) = (expected[base + i], expected[base + i + half]);
            expected[base + i] = a * c - b * s;
            expected[base + i + half] = a * s + b * c;
        }
    }
    let inputs = make_inputs(
        [
            ("n_heads", Value::Uint(n_heads as u32)),
            ("head_dim", Value::Uint(head_dim as u32)),
            ("pos", Value::Uint(pos as u32)),
            ("theta", Value::Float(theta)),
        ],
        [("data", BufferData::f32(data))],
    );
    let grid = [((n_heads * half) as u32).div_ceil(GPU_WORKGROUP_SIZE), 1, 1];
    let res = dispatch(&kernel.ir, grid, inputs)?;
    let actual = res.buffers["data"].as_f32().ok_or("rope `data` is not f32")?;
    compare_kernel(kernel.name, actual, &expected, tol, res.invocations as u64, res.barriers_hit as u64, false)
}

fn check_swiglu(kernel: &CompiledGpuKernel, tol: f32) -> Result<GpuKernelParity, String> {
    let len = 67usize;
    let mut gate = gen_vec(0x7701, len, 4.0);
    gate[0] = -6.0;
    gate[1] = 0.0;
    gate[2] = 6.0;
    let up = gen_vec(0x7702, len, 2.0);
    let expected: Vec<f32> = gate.iter().zip(up.iter()).map(|(&g, &u)| (g / (1.0 + (-g).exp())) * u).collect();
    let inputs = make_inputs(
        [("len", Value::Uint(len as u32))],
        [("gate", BufferData::f32(gate)), ("up", BufferData::f32(up)), ("out", BufferData::f32(vec![0.0; len]))],
    );
    let res = dispatch(&kernel.ir, [(len as u32).div_ceil(GPU_WORKGROUP_SIZE), 1, 1], inputs)?;
    let actual = res.buffers["out"].as_f32().ok_or("swiglu `out` is not f32")?;
    compare_kernel(kernel.name, actual, &expected, tol, res.invocations as u64, res.barriers_hit as u64, false)
}

/// Compiles and executes all 7 SLM GPU compute kernels via `r2r-glsl::compute_eval`,
/// checking each output against the deterministic host scalar reference within `tol`.
pub fn verify_gpu_kernels(ir: &SlmIr, tol: f32) -> Result<GpuParityReport, String> {
    if !tol.is_finite() || tol < 0.0 {
        return Err(format!("invalid GPU parity tolerance: {tol}"));
    }
    let compiled = compile_gpu_kernels(ir)?;
    let mut kernels = Vec::with_capacity(compiled.len());
    for k in &compiled {
        let res = match k.name {
            "gemv_f32" => check_gemv_f32(k, tol)?,
            "gemv_q8_0" => check_gemv_q8_0(k, tol)?,
            "gemv_q4_0" => check_gemv_q4_0(k, tol)?,
            "gemm_f32" => check_gemm_f32(k, tol)?,
            "rmsnorm" => check_rmsnorm(k, tol)?,
            "rope" => check_rope(k, ir, tol)?,
            "swiglu" => check_swiglu(k, tol)?,
            other => return Err(format!("unexpected GPU kernel `{other}`")),
        };
        kernels.push(res);
    }
    let max_abs_err = kernels.iter().map(|k| k.max_abs_err).fold(0.0f32, f32::max);
    let finite = kernels.iter().all(|k| k.finite);
    let passed = finite && kernels.iter().all(|k| k.passed);
    Ok(GpuParityReport { kernels, max_abs_err, finite, passed })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ir() -> SlmIr {
        let src = r#"
slm "gpu_parity_model", version: "0.1.0" do
  target chip: :apple_m4_max
  arch dim: 64, layers: 2, vocab: 64, max_seq: 32, quant: :q4_0_f16 do
    attention heads: 4, kv_heads: 2, head_dim: 16, rope_theta: 10000.0
    ffn :swiglu, hidden: 128
  end
end
"#;
        crate::compile("gpu_parity.rbst", src).expect("sample SLM should compile")
    }

    #[test]
    fn all_seven_gpu_kernels_match_scalar_reference() {
        let ir = sample_ir();
        let report = verify_gpu_kernels(&ir, 1e-4).expect("GPU parity should run");
        assert!(report.finite, "all outputs must be finite: {report:?}");
        assert!(report.passed, "all 7 GPU kernels must pass at 1e-4: {report:?}");
        assert_eq!(report.kernels.len(), 7);
        let rms = report.kernels.iter().find(|k| k.name == "rmsnorm").unwrap();
        assert!(rms.barriers_hit > 0, "rmsnorm must exercise workgroup_barrier()");
        for k in &report.kernels {
            assert!(k.invocations > 0, "kernel {} did not execute", k.name);
            assert!(k.passed, "kernel {} failed: {k:?}", k.name);
        }
    }

    #[test]
    fn rejects_invalid_tolerance_and_detects_perturbation() {
        let ir = sample_ir();
        assert!(verify_gpu_kernels(&ir, -1e-4).is_err());
        assert!(verify_gpu_kernels(&ir, f32::NAN).is_err());
        let tight = verify_gpu_kernels(&ir, 0.0).expect("zero tol runs cleanly");
        assert!(tight.finite);
        let perturbed = compare_kernel("synthetic", &[1.0, 2.001], &[1.0, 2.0], 1e-4, 64, 0, false).unwrap();
        assert!(!perturbed.passed);
        assert!(perturbed.max_abs_err > 1e-4);
        let missing_barrier = compare_kernel("rmsnorm", &[1.0], &[1.0], 1e-4, 64, 0, true).unwrap();
        assert!(!missing_barrier.passed);
    }
}
