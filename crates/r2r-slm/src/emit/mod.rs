use crate::ir::SlmIr;
use std::collections::BTreeMap;

pub mod bpe;
pub mod director;
pub mod engram;
pub mod engine;
pub mod format;
pub mod gpu;
pub mod grammar;
pub mod jepa;
pub mod kernels;
pub mod layout;
pub mod parallel;
pub mod parity;
pub mod prefill;
pub mod quant;
pub mod quant_engine;
pub mod sampler;
pub mod simd;

fn cargo_toml(ir: &SlmIr) -> String {
    format!(
        "[package]\nname = \"{}\"\nversion = \"{}\"\nedition = \"2021\"\n\n[features]\ndefault = []\nstd = []\nparallel = [\"std\"]\nsimd_avx2 = []\nsimd_neon = []\n\n[dependencies]\n",
        ir.name, ir.version
    )
}

fn weight_manifest(ir: &SlmIr) -> String {
    match crate::packer::build_weight_manifest(ir) {
        Ok(manifest) => {
            serde_json::to_string_pretty(&manifest).unwrap_or_else(|_| "{}".to_string())
        }
        Err(_) => "{}".to_string(),
    }
}

/// Emits the full generated crate as a path-to-source map.
pub fn files(ir: &SlmIr) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    out.insert("Cargo.toml".to_string(), cargo_toml(ir));
    out.insert("src/lib.rs".to_string(), include_str!("templates/lib.tpl").to_string());
    out.insert("src/layout.rs".to_string(), layout::emit(ir));
    out.insert("src/jepa.rs".to_string(), jepa::emit(ir));
    out.insert("src/director.rs".to_string(), director::emit(ir));
    out.insert("src/quant.rs".to_string(), quant::emit(ir));
    out.insert("src/kernels.rs".to_string(), kernels::emit(ir));
    out.insert("src/format.rs".to_string(), format::emit(ir));
    out.insert("src/engram.rs".to_string(), engram::emit(ir));
    out.insert("src/grammar.rs".to_string(), grammar::emit(ir));
    out.insert("src/bpe.rs".to_string(), bpe::emit(ir));
    out.insert("src/simd.rs".to_string(), simd::emit(ir));
    out.insert("src/prefill.rs".to_string(), prefill::emit(ir));
    out.insert("src/parity.rs".to_string(), parity::emit(ir));
    out.insert("src/engine.rs".to_string(), engine::emit(ir));
    out.insert("src/quant_engine.rs".to_string(), quant_engine::emit(ir));
    out.insert("src/parallel.rs".to_string(), parallel::emit(ir));
    out.insert("src/sampler.rs".to_string(), sampler::emit(ir));
    let kernels = crate::gpu_shaders::compile_gpu_kernels(ir)
        .expect("r2r-slm: built-in GPU compute kernels failed to compile");
    out.insert("src/gpu.rs".to_string(), gpu::emit_with_kernels(ir, &kernels));
    for kernel in kernels {
        out.insert(format!("shaders/{}.wgsl", kernel.name), kernel.wgsl);
        out.insert(format!("shaders/{}.metal", kernel.name), kernel.msl);
        out.insert(format!("shaders/{}.json", kernel.name), kernel.manifest_json);
    }
    out.insert("weight_manifest.json".to_string(), weight_manifest(ir));
    out
}
