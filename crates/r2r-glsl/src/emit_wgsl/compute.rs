use super::*;

impl<'a> WgslEmitter<'a> {
    pub(super) fn emit_storages(&self, lines: &mut Vec<String>) {
        if self.shader.storages.is_empty() {
            return;
        }
        for s in &self.shader.storages {
            lines.push(format!(
                "@group({}) @binding({}) var<storage, {}> {}: {};",
                s.group,
                s.binding,
                s.access.as_str(),
                s.name,
                s.ty.wgsl_name()
            ));
        }
        lines.push(String::new());
    }

    pub(super) fn emit_workgroups(&self, lines: &mut Vec<String>) {
        if self.shader.workgroups.is_empty() {
            return;
        }
        for w in &self.shader.workgroups {
            lines.push(format!(
                "var<workgroup> {}: {};",
                w.name,
                w.ty.wgsl_name()
            ));
        }
        lines.push(String::new());
    }

    pub(super) fn emit_compute_entry(&mut self, lines: &mut Vec<String>) {
        let shader = self.shader;
        let Some(comp) = shader.compute.as_ref() else {
            return;
        };
        let mut params = Vec::new();
        if self.uses_global_invocation_id {
            params.push("@builtin(global_invocation_id) global_invocation_id: vec3<u32>");
        }
        if self.uses_local_invocation_id {
            params.push("@builtin(local_invocation_id) local_invocation_id: vec3<u32>");
        }
        if self.uses_local_invocation_index {
            params.push("@builtin(local_invocation_index) local_invocation_index: u32");
        }
        if self.uses_workgroup_id {
            params.push("@builtin(workgroup_id) workgroup_id: vec3<u32>");
        }
        if self.uses_num_workgroups {
            params.push("@builtin(num_workgroups) num_workgroups: vec3<u32>");
        }
        let [wx, wy, wz] = comp.workgroup_size;
        lines.push(format!("@compute @workgroup_size({wx}, {wy}, {wz})"));
        lines.push(format!("fn cs_main({}) {{", params.join(", ")));
        self.emit_stmts(&comp.body, lines, 1, WgslStage::Compute);
        lines.push("}".to_string());
    }
}

#[cfg(test)]
mod tests {
    use crate::{compile, emit_wgsl};

    #[test]
    fn emits_compute_wgsl_with_storages_workgroups_and_barriers() {
        let src = r#"
shader "vec_scale" do
  target :wgsl
  uniform :u_scale, :float
  storage :inp, array(:float), access: :read
  storage :out, array(:float), access: :read_write
  workgroup :tile, array(:float, 64)
  compute workgroup_size: [64, 1, 1] do
    gid = global_invocation_id.x
    lid = local_invocation_index
    if gid < array_length(inp)
      tile[lid] = inp[gid] * u_scale
    end
    workgroup_barrier()
    storage_barrier()
    if gid < array_length(out)
      out[gid] = tile[lid]
    end
  end
end
"#;
        let ir = compile("vec_scale.rbst", src).expect("compile");
        let wgsl = emit_wgsl::emit(&ir);
        assert!(wgsl.contains("@group(0) @binding(0) var<uniform> u: Uniforms;"), "{wgsl}");
        assert!(wgsl.contains("@group(0) @binding(1) var<storage, read> inp: array<f32>;"), "{wgsl}");
        assert!(wgsl.contains("@group(0) @binding(2) var<storage, read_write> out: array<f32>;"), "{wgsl}");
        assert!(wgsl.contains("var<workgroup> tile: array<f32, 64>;"), "{wgsl}");
        assert!(wgsl.contains("@compute @workgroup_size(64, 1, 1)"), "{wgsl}");
        assert!(
            wgsl.contains("fn cs_main(@builtin(global_invocation_id) global_invocation_id: vec3<u32>, @builtin(local_invocation_index) local_invocation_index: u32) {"),
            "{wgsl}"
        );
        assert!(wgsl.contains("arrayLength(&inp)"), "{wgsl}");
        assert!(wgsl.contains("workgroupBarrier();"), "{wgsl}");
        assert!(wgsl.contains("storageBarrier();"), "{wgsl}");
        assert!(!wgsl.contains("VsOut"), "{wgsl}");
        assert!(!wgsl.contains("vs_main"), "{wgsl}");
        assert!(!wgsl.contains("fs_main"), "{wgsl}");
    }

    #[test]
    fn renames_uniform_var_when_storage_named_u() {
        let src = r#"
shader "u_collide" do
  target :wgsl
  uniform :k, :float
  storage :u, array(:float), access: :read_write
  compute workgroup_size: [16, 1, 1] do
    i = global_invocation_id.x
    u[i] = k
  end
end
"#;
        let ir = compile("u_collide.rbst", src).expect("compile");
        let wgsl = emit_wgsl::emit(&ir);
        assert!(wgsl.contains("@group(0) @binding(0) var<uniform> _u: Uniforms;"), "{wgsl}");
        assert!(wgsl.contains("u[i] = _u.k;"), "{wgsl}");
    }

    #[test]
    fn canonical_builtin_param_order_and_omits_unused() {
        let src = r#"
shader "all_builtins" do
  target :wgsl
  storage :out, array(:uint), access: :read_write
  compute workgroup_size: [8, 4, 2] do
    s = num_workgroups.x + workgroup_id.x + local_invocation_index + local_invocation_id.x + global_invocation_id.x
    out[0] = s
  end
end
"#;
        let ir = compile("all_builtins.rbst", src).expect("compile");
        let wgsl = emit_wgsl::emit(&ir);
        let expected = "fn cs_main(@builtin(global_invocation_id) global_invocation_id: vec3<u32>, @builtin(local_invocation_id) local_invocation_id: vec3<u32>, @builtin(local_invocation_index) local_invocation_index: u32, @builtin(workgroup_id) workgroup_id: vec3<u32>, @builtin(num_workgroups) num_workgroups: vec3<u32>) {";
        assert!(wgsl.contains(expected), "{wgsl}");
    }
}
