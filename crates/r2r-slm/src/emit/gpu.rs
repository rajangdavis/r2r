use crate::gpu_shaders::{compile_gpu_kernels, CompiledGpuKernel};
use crate::ir::SlmIr;
use std::fmt::Write as _;

const TEMPLATE: &str = include_str!("templates/gpu.tpl");
const PLACEHOLDER: &str = "__GPU_KERNELS_ENTRIES__";

/// Emits the generated crate `src/gpu.rs` with precompiled shader artifacts embedded inline
/// as `&'static str` literals so composed crates work without external `shaders/` files.
pub fn emit_with_kernels(_ir: &SlmIr, kernels: &[CompiledGpuKernel]) -> String {
    let mut entries = String::new();
    for k in kernels {
        let [wx, wy, wz] = k.workgroup_size;
        let _ = writeln!(entries, "    GpuKernelSpec {{");
        let _ = writeln!(entries, "        name: {:?},", k.name);
        let _ = writeln!(entries, "        entry_point: \"cs_main\",");
        let _ = writeln!(entries, "        workgroup_size: [{wx}, {wy}, {wz}],");
        let _ = writeln!(entries, "        wgsl: {:?},", k.wgsl);
        let _ = writeln!(entries, "        msl: {:?},", k.msl);
        let _ = writeln!(entries, "        manifest_json: {:?},", k.manifest_json);
        let _ = writeln!(entries, "    }},");
    }
    TEMPLATE.replace(PLACEHOLDER, entries.trim_end_matches('\n'))
}

/// Compiles GPU kernels for `ir` and emits the generated crate `src/gpu.rs`.
pub fn emit(ir: &SlmIr) -> String {
    let kernels = compile_gpu_kernels(ir)
        .expect("r2r-slm: built-in GPU compute kernels failed to compile");
    emit_with_kernels(ir, &kernels)
}
