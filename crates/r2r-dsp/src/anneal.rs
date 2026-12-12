#![forbid(unsafe_code)]
//! DSP-specific Profile v1 anneal bundle emission.
//!
//! Domain-agnostic bundle/receipt/oracle types plus the cargo-anneal oracle live
//! in `r2r_core::anneal_emit` and are re-exported here unchanged, so every
//! existing `r2r_dsp::anneal::*` path keeps resolving.

pub use r2r_core::anneal_emit::*;

use crate::ir::{to_snake_ident, DspIr, NodeArg, NodeKind, ParamKind};
use std::fmt::Write as _;

fn delay_cap(ir: &DspIr, node: &crate::ir::NodeDecl) -> usize {
    let max_ms = match node.args.get("max_ms") {
        Some(NodeArg::Float(f)) => *f,
        Some(NodeArg::Int(i)) => *i as f64,
        _ => if matches!(node.kind, NodeKind::Chorus) { 50.0 } else { 500.0 },
    };
    let sr = ir.sample_rate.max(48_000) as f64;
    (((max_ms / 1000.0) * sr).ceil() as usize + 4).clamp(64, 65_536)
}

/// Emit the complete Profile v1 scalar bundle for a dsp unit.
pub fn emit_dsp_anneal_bundle(ir: &DspIr) -> AnnealBundle {
    let unit_name = to_snake_ident(&ir.name);
    let crate_name = unit_name.clone();
    let roots = vec!["dsp_config_valid".to_string()];
    let delay_nodes = ir.nodes.iter().filter(|n| matches!(n.kind, NodeKind::Delay | NodeKind::Chorus)).count();
    let fuel = 512usize.saturating_add(delay_nodes.saturating_mul(64));
    let rust_source = emit_lib_rs(ir);
    let request_json = emit_request_json(&crate_name, &roots);
    let spec_lean = emit_scalar_spec_lean("dspConfigValid");
    let proof_lean = emit_scalar_proof_lean("dspConfigValid", fuel);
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

fn emit_lib_rs(ir: &DspIr) -> String {
    let mut s = String::new();
    s.push_str("#![no_std]\n#![forbid(unsafe_code)]\n\n");
    let sample_rate = u32::try_from(ir.sample_rate).unwrap_or(0);
    let block_size = u32::try_from(ir.block_size).unwrap_or(0);
    let in_channels = u16::try_from(ir.in_channels).unwrap_or(0);
    let out_channels = u16::try_from(ir.out_channels).unwrap_or(0);
    let _ = writeln!(s, "pub const SAMPLE_RATE: u32 = {sample_rate};");
    let _ = writeln!(s, "pub const BLOCK_SIZE: u32 = {block_size};");
    let _ = writeln!(s, "pub const IN_CHANNELS: u16 = {in_channels};");
    let _ = writeln!(s, "pub const OUT_CHANNELS: u16 = {out_channels};");
    let _ = writeln!(s, "pub const PARAM_COUNT: u32 = {};", ir.params.len());
    let _ = writeln!(s, "pub const DENORMAL_FLUSH: bool = {};", ir.denormal_flush);
    let has_bypass = ir.params.iter().any(|p| p.name == "bypass" && p.kind == ParamKind::Bool);
    let _ = writeln!(s, "pub const HAS_BYPASS: bool = {has_bypass};");
    for n in &ir.nodes {
        if matches!(n.kind, NodeKind::Delay | NodeKind::Chorus) {
            let cap = delay_cap(ir, n);
            let _ = writeln!(s, "pub const DELAY_{}_CAP: u32 = {cap};", to_snake_ident(&n.name).to_uppercase());
        }
    }
    s.push_str("\npub fn valid_sample_rate(sr: u32) -> bool {\n    sr >= 8_000 && sr <= 384_000\n}\n\n");
    s.push_str("pub fn valid_block_size(bs: u32) -> bool {\n    bs >= 16 && bs <= 8_192 && (bs & (bs - 1)) == 0\n}\n\n");
    s.push_str("pub fn valid_channels(ch: u16) -> bool {\n    ch >= 1 && ch <= 16\n}\n\n");
    s.push_str("pub fn valid_audio_block_header(len: u16, ch: u16, sr: u32) -> bool {\n    len >= 1 && (len as u32) <= BLOCK_SIZE && valid_channels(ch) && valid_sample_rate(sr)\n}\n\n");
    s.push_str("pub fn delay_ring_wrap(idx: u32, cap: u32) -> u32 {\n    if cap == 0 { 0 } else { idx % cap }\n}\n\n");
    s.push_str("pub fn next_frame_index(frame: u64, len: u16) -> u64 {\n    let add = len as u64;\n    if frame > u64::MAX - add { u64::MAX } else { frame + add }\n}\n\n");
    s.push_str("pub fn bypass_routes_dry(bypass_flag: u8) -> bool {\n    bypass_flag != 0\n}\n\n");
    // Self-contained root: zero outgoing calls so selected_unit captures exactly 1 MIR body.
    s.push_str("pub fn dsp_config_valid() -> u64 {\n    let mut ok = true;\n");
    s.push_str("    if SAMPLE_RATE < 8_000 || SAMPLE_RATE > 384_000 { ok = false; }\n");
    s.push_str("    if BLOCK_SIZE < 16 || BLOCK_SIZE > 8_192 || (BLOCK_SIZE & (BLOCK_SIZE - 1)) != 0 { ok = false; }\n");
    s.push_str("    if IN_CHANNELS < 1 || IN_CHANNELS > 16 { ok = false; }\n");
    s.push_str("    if OUT_CHANNELS < 1 || OUT_CHANNELS > 16 { ok = false; }\n");
    s.push_str("    if PARAM_COUNT > 4_096 { ok = false; }\n");
    for n in &ir.nodes {
        if matches!(n.kind, NodeKind::Delay | NodeKind::Chorus) {
            let upper = to_snake_ident(&n.name).to_uppercase();
            let _ = writeln!(s, "    if DELAY_{upper}_CAP < 64 {{ ok = false; }}");
            let _ = writeln!(s, "    if DELAY_{upper}_CAP > 65_536 {{ ok = false; }}");
        }
    }
    s.push_str("    if ok { 1u64 } else { 0u64 }\n}\n");
    s
}
