//! Lowers SLM compute kernels into `.rbst` shaders compiled via `r2r-glsl`.

use crate::ir::SlmIr;
use r2r_glsl::ir::ShaderIr;

/// Default 1D compute workgroup width across SLM kernels.
pub const GPU_WORKGROUP_SIZE: u32 = 64;

/// 2D compute workgroup X width for `gemm_f32`.
pub const GEMM_WG_X: u32 = 16;

/// 2D compute workgroup Y height for `gemm_f32`.
pub const GEMM_WG_Y: u32 = 4;

/// Default RMSNorm epsilon matching scalar reference kernels.
pub const DEFAULT_RMSNORM_EPS: f32 = 1e-5;

/// Canonical names of the 7 SLM GPU compute kernels.
pub const GPU_KERNEL_NAMES: [&str; 7] = [
    "gemv_f32",
    "gemv_q8_0",
    "gemv_q4_0",
    "gemm_f32",
    "rmsnorm",
    "rope",
    "swiglu",
];

/// One compiled SLM GPU compute kernel with IR and target emissions.
#[derive(Debug, Clone)]
pub struct CompiledGpuKernel {
    pub name: &'static str,
    pub workgroup_size: [u32; 3],
    pub rbst_source: String,
    pub ir: ShaderIr,
    pub wgsl: String,
    pub msl: String,
    pub manifest_json: String,
}

#[derive(Debug, Clone, Copy)]
struct KernelBounds {
    max_blocks: usize,
    rmsnorm_steps: usize,
    rope_theta: f32,
    schema_fp: u64,
}

fn format_rbst_f32(v: f32) -> String {
    let s = format!("{v}");
    if s.contains('.') || s.contains('e') || s.contains('E') {
        s
    } else {
        format!("{s}.0")
    }
}

fn compute_bounds(ir: &SlmIr) -> KernelBounds {
    let attn_dim = ir.attention.heads.saturating_mul(ir.attention.head_dim);
    let max_cols = ir.arch.dim.max(ir.ffn.hidden()).max(attn_dim).max(64);
    let max_blocks = max_cols.div_ceil(32).clamp(2, 4096);
    let rmsnorm_steps = max_cols.div_ceil(GPU_WORKGROUP_SIZE as usize).clamp(1, 4096);
    let rope_theta = if ir.attention.rope_theta > 0.0 && ir.attention.rope_theta.is_finite() {
        ir.attention.rope_theta
    } else {
        10000.0
    };
    let schema_fp = ir.layout.as_ref().map(|l| l.schema_fp).unwrap_or(0);
    KernelBounds { max_blocks, rmsnorm_steps, rope_theta, schema_fp }
}

fn src_gemv_f32(max_blocks: usize) -> String {
    format!(
        r#"shader "slm_gemv_f32" do
  target :wgsl, :msl
  uniform :rows, :uint, default: 1
  uniform :cols, :uint, default: 1
  storage :w, array(:float), access: :read, group: 0, binding: 1
  storage :x, array(:float), access: :read, group: 0, binding: 2
  storage :out, array(:float), access: :read_write, group: 0, binding: 3
  compute workgroup_size: {GPU_WORKGROUP_SIZE} do
    r = global_invocation_id.x
    if r < rows
      acc = 0.0
      row_off = r * cols
      (0...{max_blocks}).each do |blk|
        c_base = uint(blk) * uint(32)
        if c_base >= cols
          break
        end
        (0...32).each do |j|
          c = c_base + uint(j)
          if c < cols
            acc = acc + w[row_off + c] * x[c]
          end
        end
      end
      out[r] = acc
    end
  end
end
"#
    )
}

fn src_gemv_q8_0(max_blocks: usize) -> String {
    format!(
        r#"shader "slm_gemv_q8_0" do
  target :wgsl, :msl
  uniform :rows, :uint, default: 1
  uniform :blocks_per_row, :uint, default: 1
  storage :scales, array(:float), access: :read, group: 0, binding: 1
  storage :quants, array(:uint), access: :read, group: 0, binding: 2
  storage :x, array(:float), access: :read, group: 0, binding: 3
  storage :out, array(:float), access: :read_write, group: 0, binding: 4
  compute workgroup_size: {GPU_WORKGROUP_SIZE} do
    r = global_invocation_id.x
    if r < rows
      acc = 0.0
      row_blk_base = r * blocks_per_row
      (0...{max_blocks}).each do |blk|
        blk_u = uint(blk)
        if blk_u >= blocks_per_row
          break
        end
        blk_idx = row_blk_base + blk_u
        scale = scales[blk_idx]
        q_base = blk_idx * uint(8)
        x_base = blk_u * uint(32)
        blk_sum = 0.0
        (0...8).each do |w_i|
          word = quants[q_base + uint(w_i)]
          w_off = x_base + uint(w_i) * uint(4)
          (0...4).each do |byte_i|
            raw = (word >> (uint(byte_i) * uint(8))) & uint(255)
            q_f = float(raw)
            if raw >= uint(128)
              q_f = q_f - 256.0
            end
            blk_sum = blk_sum + q_f * x[w_off + uint(byte_i)]
          end
        end
        acc = acc + scale * blk_sum
      end
      out[r] = acc
    end
  end
end
"#
    )
}

fn src_gemv_q4_0(max_blocks: usize) -> String {
    format!(
        r#"shader "slm_gemv_q4_0" do
  target :wgsl, :msl
  uniform :rows, :uint, default: 1
  uniform :blocks_per_row, :uint, default: 1
  storage :scales, array(:float), access: :read, group: 0, binding: 1
  storage :quants, array(:uint), access: :read, group: 0, binding: 2
  storage :x, array(:float), access: :read, group: 0, binding: 3
  storage :out, array(:float), access: :read_write, group: 0, binding: 4
  compute workgroup_size: {GPU_WORKGROUP_SIZE} do
    r = global_invocation_id.x
    if r < rows
      acc = 0.0
      row_blk_base = r * blocks_per_row
      (0...{max_blocks}).each do |blk|
        blk_u = uint(blk)
        if blk_u >= blocks_per_row
          break
        end
        blk_idx = row_blk_base + blk_u
        scale = scales[blk_idx]
        q_base = blk_idx * uint(4)
        x_base = blk_u * uint(32)
        blk_sum = 0.0
        (0...4).each do |w_i|
          word = quants[q_base + uint(w_i)]
          (0...4).each do |byte_i|
            bval = (word >> (uint(byte_i) * uint(8))) & uint(255)
            byte_idx = uint(w_i) * uint(4) + uint(byte_i)
            lo = bval & uint(15)
            lo_f = float(lo)
            if lo >= uint(8)
              lo_f = lo_f - 16.0
            end
            hi = (bval >> uint(4)) & uint(15)
            hi_f = float(hi)
            if hi >= uint(8)
              hi_f = hi_f - 16.0
            end
            blk_sum = blk_sum + lo_f * x[x_base + byte_idx] + hi_f * x[x_base + byte_idx + uint(16)]
          end
        end
        acc = acc + scale * blk_sum
      end
      out[r] = acc
    end
  end
end
"#
    )
}

fn src_gemm_f32(max_blocks: usize) -> String {
    format!(
        r#"shader "slm_gemm_f32" do
  target :wgsl, :msl
  uniform :rows, :uint, default: 1
  uniform :cols, :uint, default: 1
  uniform :batch, :uint, default: 1
  storage :w, array(:float), access: :read, group: 0, binding: 1
  storage :x, array(:float), access: :read, group: 0, binding: 2
  storage :out, array(:float), access: :read_write, group: 0, binding: 3
  compute workgroup_size: [{GEMM_WG_X}, {GEMM_WG_Y}, 1] do
    r = global_invocation_id.x
    t = global_invocation_id.y
    if r < rows
      if t < batch
        acc = 0.0
        row_off = r * cols
        x_off = t * cols
        (0...{max_blocks}).each do |blk|
          c_base = uint(blk) * uint(32)
          if c_base >= cols
            break
          end
          (0...32).each do |j|
            c = c_base + uint(j)
            if c < cols
              acc = acc + w[row_off + c] * x[x_off + c]
            end
          end
        end
        out[t * rows + r] = acc
      end
    end
  end
end
"#
    )
}

fn src_rmsnorm(rmsnorm_steps: usize) -> String {
    format!(
        r#"shader "slm_rmsnorm" do
  target :wgsl, :msl
  uniform :rows, :uint, default: 1
  uniform :dim, :uint, default: 1
  uniform :eps, :float, default: 0.00001
  storage :x, array(:float), access: :read, group: 0, binding: 1
  storage :w, array(:float), access: :read, group: 0, binding: 2
  storage :out, array(:float), access: :read_write, group: 0, binding: 3
  workgroup :scratch, array(:float, {GPU_WORKGROUP_SIZE})
  compute workgroup_size: {GPU_WORKGROUP_SIZE} do
    row = workgroup_id.x
    lid = local_invocation_index
    row_off = row * dim
    partial = 0.0
    if row < rows
      (0...{rmsnorm_steps}).each do |step|
        c = uint(step) * uint({GPU_WORKGROUP_SIZE}) + lid
        if c < dim
          v = x[row_off + c]
          partial = partial + v * v
        end
      end
    end
    scratch[lid] = partial
    workgroup_barrier()
    if lid < uint(32)
      scratch[lid] = scratch[lid] + scratch[lid + uint(32)]
    end
    workgroup_barrier()
    if lid < uint(16)
      scratch[lid] = scratch[lid] + scratch[lid + uint(16)]
    end
    workgroup_barrier()
    if lid < uint(8)
      scratch[lid] = scratch[lid] + scratch[lid + uint(8)]
    end
    workgroup_barrier()
    if lid < uint(4)
      scratch[lid] = scratch[lid] + scratch[lid + uint(4)]
    end
    workgroup_barrier()
    if lid < uint(2)
      scratch[lid] = scratch[lid] + scratch[lid + uint(2)]
    end
    workgroup_barrier()
    if lid == uint(0)
      inv_val = 0.0
      if dim > uint(0)
        eff_eps = eps
        if eff_eps <= 0.0
          eff_eps = 0.00001
        end
        total = scratch[uint(0)] + scratch[uint(1)]
        inv_val = inversesqrt(total / float(dim) + eff_eps)
      end
      scratch[uint(0)] = inv_val
    end
    workgroup_barrier()
    inv = scratch[uint(0)]
    if row < rows
      (0...{rmsnorm_steps}).each do |step|
        c = uint(step) * uint({GPU_WORKGROUP_SIZE}) + lid
        if c < dim
          out[row_off + c] = x[row_off + c] * w[c] * inv
        end
      end
    end
  end
end
"#
    )
}

fn src_rope(rope_theta: f32) -> String {
    let theta_lit = format_rbst_f32(rope_theta);
    format!(
        r#"shader "slm_rope" do
  target :wgsl, :msl
  uniform :n_heads, :uint, default: 1
  uniform :head_dim, :uint, default: 2
  uniform :pos, :uint, default: 0
  uniform :theta, :float, default: {theta_lit}
  storage :data, array(:float), access: :read_write, group: 0, binding: 1
  compute workgroup_size: {GPU_WORKGROUP_SIZE} do
    gid = global_invocation_id.x
    if head_dim >= uint(2)
      if (head_dim & uint(1)) == uint(0)
        half = head_dim / uint(2)
        total = n_heads * half
        if gid < total
          h = gid / half
          i = gid - h * half
          eff_theta = theta
          if eff_theta <= 0.0
            eff_theta = 10000.0
          end
          freq = exp(-log(eff_theta) * (2.0 * float(i)) / float(head_dim))
          angle = float(pos) * freq
          s = sin(angle)
          c = cos(angle)
          base = h * head_dim
          a = data[base + i]
          b = data[base + i + half]
          data[base + i] = a * c - b * s
          data[base + i + half] = a * s + b * c
        end
      end
    end
  end
end
"#
    )
}

fn src_swiglu() -> String {
    format!(
        r#"shader "slm_swiglu" do
  target :wgsl, :msl
  uniform :len, :uint, default: 1
  storage :gate, array(:float), access: :read, group: 0, binding: 1
  storage :up, array(:float), access: :read, group: 0, binding: 2
  storage :out, array(:float), access: :read_write, group: 0, binding: 3
  compute workgroup_size: {GPU_WORKGROUP_SIZE} do
    i = global_invocation_id.x
    if i < len
      g = gate[i]
      silu = g / (1.0 + exp(-g))
      out[i] = silu * up[i]
    end
  end
end
"#
    )
}

fn inject_slm_manifest_fields(raw_json: &str, unit_name: &str, schema_fp: u64) -> Result<String, String> {
    let mut val: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("failed to parse shader manifest JSON: {e}"))?;
    let obj = val
        .as_object_mut()
        .ok_or_else(|| "shader manifest JSON root is not an object".to_string())?;
    obj.insert("slm_unit".to_string(), serde_json::Value::String(unit_name.to_string()));
    obj.insert("slm_schema_fp".to_string(), serde_json::Value::String(format!("{schema_fp:016x}")));
    let mut out = serde_json::to_string_pretty(&val)
        .map_err(|e| format!("failed to format shader manifest JSON: {e}"))?;
    out.push('\n');
    Ok(out)
}

fn compile_one(
    name: &'static str,
    rbst_source: String,
    unit_name: &str,
    schema_fp: u64,
) -> Result<CompiledGpuKernel, String> {
    let path = format!("slm_{name}.rbst");
    let ir = r2r_glsl::compile(&path, &rbst_source)
        .map_err(|e| format!("failed to compile GPU kernel `{name}`: {e}"))?;
    let files = r2r_glsl::emit_manifest::emit_files(&ir)
        .map_err(|e| format!("failed to emit GPU kernel `{name}`: {e}"))?;
    let workgroup_size = ir
        .compute
        .as_ref()
        .map(|c| c.workgroup_size)
        .ok_or_else(|| format!("GPU kernel `{name}` is missing a compute stage"))?;
    let wgsl = files
        .get("shader.wgsl")
        .cloned()
        .ok_or_else(|| format!("GPU kernel `{name}` did not emit shader.wgsl"))?;
    let msl = files
        .get("shader.metal")
        .cloned()
        .ok_or_else(|| format!("GPU kernel `{name}` did not emit shader.metal"))?;
    let raw_manifest = files
        .get("manifest.json")
        .ok_or_else(|| format!("GPU kernel `{name}` did not emit manifest.json"))?;
    let manifest_json = inject_slm_manifest_fields(raw_manifest, unit_name, schema_fp)?;
    Ok(CompiledGpuKernel { name, workgroup_size, rbst_source, ir, wgsl, msl, manifest_json })
}

/// Compiles all 7 SLM GPU compute kernels for the given [`SlmIr`].
pub fn compile_gpu_kernels(ir: &SlmIr) -> Result<Vec<CompiledGpuKernel>, String> {
    let bounds = compute_bounds(ir);
    let specs: [(&'static str, String); 7] = [
        ("gemv_f32", src_gemv_f32(bounds.max_blocks)),
        ("gemv_q8_0", src_gemv_q8_0(bounds.max_blocks)),
        ("gemv_q4_0", src_gemv_q4_0(bounds.max_blocks)),
        ("gemm_f32", src_gemm_f32(bounds.max_blocks)),
        ("rmsnorm", src_rmsnorm(bounds.rmsnorm_steps)),
        ("rope", src_rope(bounds.rope_theta)),
        ("swiglu", src_swiglu()),
    ];
    let mut out = Vec::with_capacity(specs.len());
    for (name, src) in specs {
        out.push(compile_one(name, src, &ir.name, bounds.schema_fp)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ir() -> SlmIr {
        let src = r#"
slm "gpu_test_model", version: "0.1.0" do
  target chip: :apple_m4_max
  arch dim: 64, layers: 2, vocab: 64, max_seq: 32, quant: :q8_0_f16 do
    attention heads: 4, kv_heads: 2, head_dim: 16, rope_theta: 10000.0
    ffn :swiglu, hidden: 128
  end
end
"#;
        crate::compile("gpu_test.rbst", src).expect("sample SLM should compile")
    }

    #[test]
    fn compiles_all_seven_kernels_to_wgsl_msl_and_manifest() {
        let ir = sample_ir();
        let expected_fp = format!("{:016x}", ir.layout.as_ref().unwrap().schema_fp);
        let kernels = compile_gpu_kernels(&ir).expect("all 7 kernels should compile");
        assert_eq!(kernels.len(), 7);
        for (k, &expected_name) in kernels.iter().zip(GPU_KERNEL_NAMES.iter()) {
            assert_eq!(k.name, expected_name);
            assert!(k.wgsl.contains("@compute @workgroup_size"), "{}", k.wgsl);
            assert!(k.wgsl.contains("fn cs_main"), "{}", k.wgsl);
            assert!(k.msl.contains("kernel void cs_main"), "{}", k.msl);
            let manifest: serde_json::Value =
                serde_json::from_str(&k.manifest_json).expect("manifest must be valid JSON");
            assert_eq!(manifest["slm_schema_fp"].as_str(), Some(expected_fp.as_str()));
            assert_eq!(manifest["slm_unit"].as_str(), Some("gpu_test_model"));
        }
        assert_eq!(kernels[3].workgroup_size, [GEMM_WG_X, GEMM_WG_Y, 1]);
    }

    #[test]
    fn clamps_loop_bounds_safely_for_wide_architectures() {
        let mut ir = sample_ir();
        ir.arch.dim = 4096;
        ir.ffn = crate::ir::FfnSpec::SwiGlu { hidden: 14336 };
        let kernels = compile_gpu_kernels(&ir).expect("wide arch kernels should compile");
        assert_eq!(kernels.len(), 7);
    }
}
