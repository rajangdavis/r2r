mod expr;
mod stmts;

use crate::emit_glsl::format_float;
use crate::ir::{
    FnSpec, ShaderIr, StorageAccess,
};
use crate::types::{layout_uniforms, GlslType};
use std::collections::{BTreeMap, BTreeSet};

/// Emit Apple Metal Shading Language (MSL) compute source from a typed [`ShaderIr`].
pub fn emit(shader: &ShaderIr) -> String {
    MslEmitter::new(shader).emit()
}

/// Return the Metal `[[buffer(N)]]` slot assigned to `_R2rBufferLengths`, if any `array_length()` is used.
pub fn msl_lengths_buffer_slot(shader: &ShaderIr) -> Option<u32> {
    compute_buffer_slots(shader).lengths_slot
}

/// Return the Metal `[[buffer(N)]]` slot assigned to each storage buffer in declaration order.
pub fn msl_storage_slots(shader: &ShaderIr) -> Vec<u32> {
    compute_buffer_slots(shader).storage_slots
}

struct MslBufferSlots {
    storage_slots: Vec<u32>,
    length_buffers: Vec<String>,
    lengths_slot: Option<u32>,
}

fn compute_buffer_slots(shader: &ShaderIr) -> MslBufferSlots {
    let mut used = BTreeSet::new();
    if !shader.uniforms.is_empty() {
        used.insert(0u32);
    }
    for s in &shader.storages {
        if s.group == 0 {
            used.insert(s.binding);
        }
    }
    let mut storage_slots = Vec::with_capacity(shader.storages.len());
    for s in &shader.storages {
        if s.group == 0 {
            storage_slots.push(s.binding);
        } else {
            let mut next = 0u32;
            while used.contains(&next) {
                next += 1;
            }
            used.insert(next);
            storage_slots.push(next);
        }
    }
    let mut used_lengths = BTreeSet::new();
    if let Some(ref c) = shader.compute {
        stmts::collect_array_length_stmts(&c.body, &mut used_lengths);
    }
    for f in &shader.fns {
        stmts::collect_array_length_stmts(&f.body, &mut used_lengths);
    }
    let length_buffers: Vec<String> = shader
        .storages
        .iter()
        .filter(|s| used_lengths.contains(&s.name))
        .map(|s| s.name.clone())
        .collect();
    let lengths_slot = if length_buffers.is_empty() {
        None
    } else {
        let mut next = 0u32;
        while used.contains(&next) {
            next += 1;
        }
        Some(next)
    };
    MslBufferSlots {
        storage_slots,
        length_buffers,
        lengths_slot,
    }
}

pub(super) fn msl_type(ty: &GlslType) -> String {
    match ty {
        GlslType::Float => "float".to_string(),
        GlslType::Int => "int".to_string(),
        GlslType::Uint => "uint".to_string(),
        GlslType::Bool => "bool".to_string(),
        GlslType::Void => "void".to_string(),
        GlslType::Vec2 => "float2".to_string(),
        GlslType::Vec3 => "float3".to_string(),
        GlslType::Vec4 => "float4".to_string(),
        GlslType::IVec2 => "int2".to_string(),
        GlslType::IVec3 => "int3".to_string(),
        GlslType::IVec4 => "int4".to_string(),
        GlslType::UVec2 => "uint2".to_string(),
        GlslType::UVec3 => "uint3".to_string(),
        GlslType::UVec4 => "uint4".to_string(),
        GlslType::BVec2 => "bool2".to_string(),
        GlslType::BVec3 => "bool3".to_string(),
        GlslType::BVec4 => "bool4".to_string(),
        GlslType::Mat2 => "float2x2".to_string(),
        GlslType::Mat3 => "float3x3".to_string(),
        GlslType::Mat4 => "float4x4".to_string(),
        GlslType::Shader => "texture2d<float>".to_string(),
        GlslType::Struct(name) => name.clone(),
        GlslType::Array(elem, n) => format!("array<{}, {n}>", msl_type(elem)),
        GlslType::RuntimeArray(elem) => msl_type(elem),
    }
}

fn msl_uniform_type(ty: &GlslType) -> String {
    match ty {
        GlslType::Bool => "uint".to_string(),
        GlslType::Vec3 => "packed_float3".to_string(),
        GlslType::IVec3 => "packed_int3".to_string(),
        GlslType::UVec3 | GlslType::BVec3 => "packed_uint3".to_string(),
        _ => msl_type(ty),
    }
}

fn emit_msl_pad(lines: &mut Vec<String>, gap: usize, name: &str) {
    if gap == 4 {
        lines.push(format!("  uint {name};"));
    } else if gap.is_multiple_of(4) {
        lines.push(format!("  uint {name}[{}];", gap / 4));
    } else {
        lines.push(format!("  uchar {name}[{gap}];"));
    }
}

pub(super) fn format_float_msl(val: f64) -> String {
    format!("{}f", format_float(val))
}

struct MslEmitter<'a> {
    shader: &'a ShaderIr,
    fn_map: BTreeMap<&'a str, &'a FnSpec>,
    slots: MslBufferSlots,
    safe_pow_types: Vec<GlslType>,
    safe_atan_types: Vec<GlslType>,
    mod_types: Vec<GlslType>,
    mat_conv_pairs: Vec<(GlslType, GlslType)>,
    uses_global_invocation_id: bool,
    uses_local_invocation_id: bool,
    uses_local_invocation_index: bool,
    uses_workgroup_id: bool,
    uses_num_workgroups: bool,
    declared_names: BTreeSet<String>,
    fn_uses_uniforms: BTreeSet<String>,
    fn_calls: BTreeMap<String, BTreeSet<String>>,
    tmp_counter: usize,
    u_var: &'static str,
}

impl<'a> MslEmitter<'a> {
    fn new(shader: &'a ShaderIr) -> Self {
        let fn_map = shader.fns.iter().map(|f| (f.name.as_str(), f)).collect();
        let slots = compute_buffer_slots(shader);
        let mut emitter = Self {
            shader,
            fn_map,
            slots,
            safe_pow_types: Vec::new(),
            safe_atan_types: Vec::new(),
            mod_types: Vec::new(),
            mat_conv_pairs: Vec::new(),
            uses_global_invocation_id: false,
            uses_local_invocation_id: false,
            uses_local_invocation_index: false,
            uses_workgroup_id: false,
            uses_num_workgroups: false,
            declared_names: BTreeSet::new(),
            fn_uses_uniforms: BTreeSet::new(),
            fn_calls: BTreeMap::new(),
            tmp_counter: 0,
            u_var: "u",
        };
        emitter.analyze_usage();
        if emitter.declared_names.contains("u") {
            emitter.u_var = "_u";
        }
        emitter
    }

    pub(super) fn next_tmp(&mut self, prefix: &str) -> String {
        let n = self.tmp_counter;
        self.tmp_counter += 1;
        format!("_{prefix}_{n}")
    }

    fn emit(&mut self) -> String {
        let mut lines = vec![
            format!(
                "// Generated by glsl_dsl from {}. Do not edit by hand.",
                self.shader.name
            ),
            "#include <metal_stdlib>".to_string(),
            "using namespace metal;".to_string(),
            String::new(),
        ];

        self.emit_uniforms(&mut lines);
        self.emit_structs(&mut lines);
        self.emit_lengths_struct(&mut lines);
        self.emit_consts(&mut lines);
        self.emit_helpers(&mut lines);

        let shader = self.shader;
        for f in &shader.fns {
            self.emit_fn(f, &mut lines);
            lines.push(String::new());
        }

        self.emit_compute_entry(&mut lines);
        lines.join("\n") + "\n"
    }

    fn emit_uniforms(&self, lines: &mut Vec<String>) {
        if self.shader.uniforms.is_empty() {
            return;
        }
        let smap = self.shader.struct_map();
        let layout = layout_uniforms(&self.shader.uniforms, &smap);
        lines.push("struct Uniforms {".to_string());
        let mut cursor = 0usize;
        let mut pad_idx = 0usize;
        for f in &layout.fields {
            if f.offset > cursor {
                emit_msl_pad(lines, f.offset - cursor, &format!("_pad{pad_idx}"));
                pad_idx += 1;
                cursor = f.offset;
            }
            lines.push(format!("  {} {};", msl_uniform_type(&f.ty), f.name));
            cursor += f.size;
        }
        if layout.size > cursor {
            emit_msl_pad(lines, layout.size - cursor, "_pad_end");
        }
        lines.push("};".to_string());
        lines.push(String::new());
    }

    fn emit_structs(&self, lines: &mut Vec<String>) {
        for s in &self.shader.structs {
            lines.push(format!("struct {} {{", s.name));
            for f in &s.fields {
                lines.push(format!("  {} {};", msl_type(&f.ty), f.name));
            }
            lines.push("};".to_string());
            lines.push(String::new());
        }
    }

    fn emit_lengths_struct(&self, lines: &mut Vec<String>) {
        if self.slots.length_buffers.is_empty() {
            return;
        }
        lines.push("struct _R2rBufferLengths {".to_string());
        for name in &self.slots.length_buffers {
            lines.push(format!("  uint {name};"));
        }
        lines.push("};".to_string());
        lines.push(String::new());
    }

    fn emit_consts(&mut self, lines: &mut Vec<String>) {
        let shader = self.shader;
        if shader.consts.is_empty() {
            return;
        }
        for c in &shader.consts {
            let mut pre = Vec::new();
            let mut post = Vec::new();
            let rhs = self.emit_expr(&c.expr, 0, &mut pre, &mut post);
            lines.push(format!("constant {} {} = {rhs};", msl_type(&c.ty), c.name));
        }
        lines.push(String::new());
    }

    fn emit_helpers(&self, lines: &mut Vec<String>) {
        if self.shader.uses_safe_pow || !self.safe_pow_types.is_empty() {
            let default_types = [GlslType::Float];
            let types: &[GlslType] = if self.safe_pow_types.is_empty() {
                &default_types
            } else {
                &self.safe_pow_types
            };
            for t in types {
                let mt = msl_type(t);
                let eps = if *t == GlslType::Float {
                    "1e-6f".to_string()
                } else {
                    format!("{mt}(1e-6f)")
                };
                lines.push(format!(
                    "static inline {mt} glsl_dsl_safe_pow_{}({mt} b, {mt} e) {{",
                    t.wgsl_helper_suffix()
                ));
                lines.push(format!("  return pow(max({eps}, b), e);"));
                lines.push("}".to_string());
                lines.push(String::new());
            }
        }
        if self.shader.uses_safe_atan || !self.safe_atan_types.is_empty() {
            let default_types = [GlslType::Float];
            let types: &[GlslType] = if self.safe_atan_types.is_empty() {
                &default_types
            } else {
                &self.safe_atan_types
            };
            for t in types {
                let mt = msl_type(t);
                if *t == GlslType::Float {
                    lines.push("static inline float glsl_dsl_safe_atan(float y, float x) {".to_string());
                    lines.push("  if (abs(x) + abs(y) < 1e-6f) { return 0.0f; }".to_string());
                    lines.push("  return atan2(y, x);".to_string());
                    lines.push("}".to_string());
                } else {
                    lines.push(format!(
                        "static inline {mt} glsl_dsl_safe_atan_{}({mt} y, {mt} x) {{",
                        t.wgsl_helper_suffix()
                    ));
                    lines.push(format!("  auto z = abs(x) + abs(y) < {mt}(1e-6f);"));
                    lines.push(format!(
                        "  return atan2(select(y, {mt}(0.0f), z), select(x, {mt}(1.0f), z));"
                    ));
                    lines.push("}".to_string());
                }
                lines.push(String::new());
            }
        }
        for t in &self.mod_types {
            let mt = msl_type(t);
            lines.push(format!(
                "static inline {mt} glsl_dsl_mod_{}({mt} x, {mt} y) {{ return x - y * floor(x / y); }}",
                t.wgsl_helper_suffix()
            ));
            lines.push(String::new());
        }
        for (dst, src) in &self.mat_conv_pairs {
            lines.push(stmts::emit_msl_mat_conv(dst, src));
            lines.push(String::new());
        }
    }

    fn emit_fn(&mut self, f: &FnSpec, lines: &mut Vec<String>) {
        let mut params: Vec<String> = f
            .params
            .iter()
            .map(|p| {
                let mt = msl_type(&p.ty);
                if p.inout {
                    format!("thread {mt}& {}", p.name)
                } else {
                    format!("{mt} {}", p.name)
                }
            })
            .collect();
        if self.fn_uses_uniforms.contains(&f.name) {
            params.push(format!("constant Uniforms& {}", self.u_var));
        }
        lines.push(format!(
            "static inline {} {}({}) {{",
            msl_type(&f.return_type),
            f.name,
            params.join(", ")
        ));
        self.emit_stmts(&f.body, lines, 1);
        lines.push("}".to_string());
    }

    fn emit_compute_entry(&mut self, lines: &mut Vec<String>) {
        let shader = self.shader;
        let Some(comp) = shader.compute.as_ref() else {
            return;
        };
        let mut params = Vec::new();
        if !shader.uniforms.is_empty() {
            params.push(format!("constant Uniforms& {} [[buffer(0)]]", self.u_var));
        }
        for (s, &slot) in shader.storages.iter().zip(&self.slots.storage_slots) {
            let qual = if s.access == StorageAccess::Read {
                "device const"
            } else {
                "device"
            };
            let decl = match &s.ty {
                GlslType::RuntimeArray(elem) => {
                    format!("{qual} {}* {} [[buffer({slot})]]", msl_type(elem), s.name)
                }
                other => {
                    format!("{qual} {}& {} [[buffer({slot})]]", msl_type(other), s.name)
                }
            };
            params.push(decl);
        }
        if let Some(slot) = self.slots.lengths_slot {
            params.push(format!("constant _R2rBufferLengths& _r2r_lengths [[buffer({slot})]]"));
        }
        if self.uses_global_invocation_id {
            params.push("uint3 global_invocation_id [[thread_position_in_grid]]".to_string());
        }
        if self.uses_local_invocation_id {
            params.push("uint3 local_invocation_id [[thread_position_in_threadgroup]]".to_string());
        }
        if self.uses_local_invocation_index {
            params.push("uint local_invocation_index [[thread_index_in_threadgroup]]".to_string());
        }
        if self.uses_workgroup_id {
            params.push("uint3 workgroup_id [[threadgroup_position_in_grid]]".to_string());
        }
        if self.uses_num_workgroups {
            params.push("uint3 num_workgroups [[threadgroups_per_grid]]".to_string());
        }

        let [wx, wy, wz] = comp.workgroup_size;
        lines.push(format!("// @workgroup_size({wx}, {wy}, {wz})"));
        if params.is_empty() {
            lines.push("kernel void cs_main() {".to_string());
        } else {
            lines.push("kernel void cs_main(".to_string());
            for (idx, p) in params.iter().enumerate() {
                let comma = if idx + 1 < params.len() { "," } else { "" };
                lines.push(format!("  {p}{comma}"));
            }
            lines.push(") {".to_string());
        }

        for w in &shader.workgroups {
            match &w.ty {
                GlslType::Array(elem, n) => {
                    lines.push(format!("  threadgroup {} {}[{n}];", msl_type(elem), w.name));
                }
                other => {
                    lines.push(format!("  threadgroup {} {};", msl_type(other), w.name));
                }
            }
        }
        self.emit_stmts(&comp.body, lines, 1);
        lines.push("}".to_string());
    }

}

#[cfg(test)]
mod tests {
    use crate::{compile, emit_msl};

    #[test]
    fn emits_compute_msl_with_lengths_barriers_and_builtins() {
        let src = r#"
shader "vec_ops" do
  target :wgsl, :msl
  uniform :u_scale, :float
  storage :inp, array(:float), access: :read
  storage :out, array(:float), access: :read_write
  workgroup :tile, array(:float, 64)
  fn :scale_in_place, x: inout(:float), returns: :void do
    x = x * u_scale
  end
  compute workgroup_size: [64, 1, 1] do
    gid = global_invocation_id.x
    lid = local_invocation_index
    if gid < array_length(inp)
      v = inversesqrt(inp[gid]) + radians(90.0) + degrees(1.0) + mod(inp[gid], 2.0)
      scale_in_place(v)
      tile[lid] = v
    end
    workgroup_barrier()
    storage_barrier()
    if gid < array_length(inp)
      out[gid] = tile[lid] + float(bitCount(uint(7)))
    end
  end
end
"#;
        let ir = compile("vec_ops.rbst", src).expect("compile");
        assert_eq!(emit_msl::msl_lengths_buffer_slot(&ir), Some(3));
        let msl = emit_msl::emit(&ir);
        assert!(msl.contains("#include <metal_stdlib>"), "{msl}");
        assert!(msl.contains("using namespace metal;"), "{msl}");
        assert!(msl.contains("struct _R2rBufferLengths {"), "{msl}");
        assert!(msl.contains("  uint inp;"), "{msl}");
        assert!(msl.contains("static inline void scale_in_place(thread float& x, constant Uniforms& u)"), "{msl}");
        assert!(msl.contains("// @workgroup_size(64, 1, 1)"), "{msl}");
        assert!(msl.contains("constant Uniforms& u [[buffer(0)]]"), "{msl}");
        assert!(msl.contains("device const float* inp [[buffer(1)]]"), "{msl}");
        assert!(msl.contains("device float* out [[buffer(2)]]"), "{msl}");
        assert!(msl.contains("constant _R2rBufferLengths& _r2r_lengths [[buffer(3)]]"), "{msl}");
        assert!(msl.contains("uint3 global_invocation_id [[thread_position_in_grid]]"), "{msl}");
        assert!(msl.contains("uint local_invocation_index [[thread_index_in_threadgroup]]"), "{msl}");
        assert!(msl.contains("threadgroup float tile[64];"), "{msl}");
        assert!(msl.contains("_r2r_lengths.inp"), "{msl}");
        assert!(msl.contains("rsqrt(inp[gid])"), "{msl}");
        assert!(msl.contains("0.017453292519943295f"), "{msl}");
        assert!(msl.contains("57.29577951308232f"), "{msl}");
        assert!(msl.contains("popcount(7u)"), "{msl}");
        assert!(msl.contains("threadgroup_barrier(mem_flags::mem_threadgroup);"), "{msl}");
        assert!(msl.contains("threadgroup_barrier(mem_flags::mem_device);"), "{msl}");
    }

    #[test]
    fn omits_lengths_buffer_when_array_length_unused_and_assigns_group1_slot() {
        let src = r#"
shader "multi_group" do
  target :msl
  storage :cfg, :vec4, access: :read, group: 0, binding: 1
  storage :out, array(:float), access: :read_write, group: 1, binding: 0
  compute workgroup_size: [16, 1, 1] do
    out[global_invocation_id.x] = cfg.x
  end
end
"#;
        let ir = compile("multi_group.rbst", src).expect("compile");
        assert_eq!(emit_msl::msl_lengths_buffer_slot(&ir), None);
        let msl = emit_msl::emit(&ir);
        assert!(!msl.contains("_R2rBufferLengths"), "{msl}");
        assert!(msl.contains("device const float4& cfg [[buffer(1)]]"), "{msl}");
        assert!(msl.contains("device float* out [[buffer(0)]]"), "{msl}");
    }
}
