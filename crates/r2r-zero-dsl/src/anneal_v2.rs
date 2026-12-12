#![forbid(unsafe_code)]
//! Profile v2 (`V2Memory`) google/anneal bundle emission for Zero-Core units
//! containing declarative wire `frame` codecs or fixed `bytesN` / array state layouts.

use crate::ir::{crate_ident, ZeroCoreIr, ZeroFrame, ZeroState, ZeroType};
use r2r_core::anneal_emit::{
    emit_request_json, emit_v2_proof_lean, emit_v2_spec_lean, AnnealBundle, AnnealProfile,
};
use std::fmt::Write as _;

/// Single-body Profile v2 root function captured by `cargo-anneal`.
pub const ZERO_ANNEAL_V2_ROOT: &str = "zero_core_v2_valid";
/// Lean specification predicate name for the Profile v2 root.
pub const ZERO_ANNEAL_V2_SPEC: &str = "zeroCoreV2Valid";

/// Returns `true` when `ir` declares wire `frame`s or fixed-byte/array state layouts
/// that benefit from Profile v2 (`V2Memory`) verification.
pub fn has_v2_memory_constructs(ir: &ZeroCoreIr) -> bool {
    !ir.frames.is_empty()
        || ir.states.iter().any(|st| {
            st.fields
                .iter()
                .any(|f| matches!(f.ty, ZeroType::Bytes(_) | ZeroType::Array(_, _)))
        })
}

/// Emit a complete Profile v2 (`V2Memory`) `AnnealBundle` strictly within the
/// verified `Anneal.MirSymExec.V2` subset (single-body `#![no_std]` root taking `&[u8]`).
pub fn emit_zero_anneal_v2_bundle(ir: &ZeroCoreIr) -> AnnealBundle {
    let crate_name = crate_ident(&ir.name);
    let roots = vec![ZERO_ANNEAL_V2_ROOT.to_string()];
    let rust_source = emit_v2_lib_rs(ir);
    let request_json = emit_request_json(&crate_name, &roots);
    AnnealBundle {
        unit_name: crate_name.clone(),
        crate_name,
        profile: AnnealProfile::V2Memory,
        roots,
        rust_source,
        request_json,
        spec_lean: emit_v2_spec_lean(ZERO_ANNEAL_V2_SPEC),
        proof_lean: emit_v2_proof_lean(ZERO_ANNEAL_V2_SPEC, 256),
        preflight_warnings: Vec::new(),
    }
}

struct LayoutSummary {
    struct_name: String,
    magic: [u8; 4],
    version: u8,
    total_bytes: u32,
    worst_hdr_bytes: u32,
    worst_max_payload: u32,
    primary_header_size: usize,
    valid: bool,
}

fn summarize_layout(ir: &ZeroCoreIr) -> LayoutSummary {
    let mut total_bytes: u32 = 0;
    let mut worst_sum: u64 = 0;
    let mut worst_hdr_bytes: u32 = 0;
    let mut worst_max_payload: u32 = 0;
    let mut primary_header_size: usize = 0;
    let mut valid = true;

    for frame in &ir.frames {
        match frame.header_size().and_then(|s| u32::try_from(s).ok()) {
            Some(hdr_sz) => {
                if primary_header_size == 0 {
                    primary_header_size = hdr_sz as usize;
                }
                if hdr_sz.checked_add(frame.max_payload).is_none() {
                    valid = false;
                }
                match total_bytes.checked_add(hdr_sz) {
                    Some(sum) => total_bytes = sum,
                    None => valid = false,
                }
                let frame_sum = u64::from(hdr_sz) + u64::from(frame.max_payload);
                if frame_sum >= worst_sum {
                    worst_sum = frame_sum;
                    worst_hdr_bytes = hdr_sz;
                    worst_max_payload = frame.max_payload;
                }
            }
            None => valid = false,
        }
        if !frame_fields_bounds_valid(frame) {
            valid = false;
        }
    }

    for st in &ir.states {
        let state_bytes = state_mem_bytes(st);
        match total_bytes.checked_add(state_bytes) {
            Some(sum) => total_bytes = sum,
            None => valid = false,
        }
    }

    let (struct_name, magic, version) = if let Some(first) = ir.frames.first() {
        (
            format!("{}Witness", first.name),
            first.magic.unwrap_or([0x52, 0x32, 0x52, 0x30]),
            first.version.unwrap_or(0),
        )
    } else if let Some(st) = ir.states.iter().find(|s| state_mem_bytes(s) > 0) {
        (format!("{}LayoutWitness", st.name), [0x5A, 0xA5, 0x11, 0x22], 1)
    } else {
        ("ZeroLayoutWitness".to_string(), [0x52, 0x32, 0x52, 0x30], 1)
    };

    LayoutSummary {
        struct_name,
        magic,
        version,
        total_bytes,
        worst_hdr_bytes,
        worst_max_payload,
        primary_header_size,
        valid,
    }
}

fn frame_fields_bounds_valid(frame: &ZeroFrame) -> bool {
    if frame.fields.is_empty() {
        return false;
    }
    for f in &frame.fields {
        if f.min.is_some() || f.max.is_some() {
            let (Some(ty_min), Some(ty_max)) = (f.ty.min_i128(), f.ty.max_i128()) else {
                return false;
            };
            let lo = f.min.unwrap_or(ty_min);
            let hi = f.max.unwrap_or(ty_max);
            if lo > hi || lo < ty_min || hi > ty_max {
                return false;
            }
        }
    }
    true
}

fn state_mem_bytes(st: &ZeroState) -> u32 {
    let mut total: u32 = 0;
    for f in &st.fields {
        match &f.ty {
            ZeroType::Bytes(n) => {
                total = total.saturating_add((*n).min(u32::MAX as usize) as u32);
            }
            ZeroType::Array(elem, n) => {
                let elem_sz: u32 = match elem.as_ref() {
                    ZeroType::Bool | ZeroType::U8 => 1,
                    ZeroType::U16 => 2,
                    ZeroType::U32 | ZeroType::I32 | ZeroType::F32 => 4,
                    _ => 8,
                };
                let cnt = (*n).min(u32::MAX as usize) as u32;
                total = total.saturating_add(cnt.saturating_mul(elem_sz));
            }
            _ => {}
        }
    }
    total
}

fn emit_v2_lib_rs(ir: &ZeroCoreIr) -> String {
    let s = summarize_layout(ir);
    let expected_total = if s.valid { s.total_bytes } else { s.total_bytes ^ 1u32 };
    let max_allowed = u32::MAX.saturating_sub(s.worst_max_payload);
    let mut out = String::from("#![no_std]\n#![forbid(unsafe_code)]\n\n");
    let _ = writeln!(out, "struct {} {{", s.struct_name);
    let _ = writeln!(out, "    magic: [u8; 4],");
    let _ = writeln!(out, "    version: u8,");
    let _ = writeln!(out, "    total_bytes: u32,");
    let _ = writeln!(out, "    frame_hdr_bytes: u32,");
    let _ = writeln!(out, "    max_payload: u32,");
    let _ = writeln!(out, "}}\n");
    let _ = writeln!(out, "pub fn {ZERO_ANNEAL_V2_ROOT}(buf: &[u8]) -> u64 {{");
    let _ = writeln!(out, "    let hdr = {} {{", s.struct_name);
    let _ = writeln!(
        out,
        "        magic: [0x{:02X}u8, 0x{:02X}u8, 0x{:02X}u8, 0x{:02X}u8],",
        s.magic[0], s.magic[1], s.magic[2], s.magic[3]
    );
    let _ = writeln!(out, "        version: {}u8,", s.version);
    let _ = writeln!(out, "        total_bytes: {}u32,", s.total_bytes);
    let _ = writeln!(out, "        frame_hdr_bytes: {}u32,", s.worst_hdr_bytes);
    let _ = writeln!(out, "        max_payload: {}u32,", s.worst_max_payload);
    let _ = writeln!(out, "    }};");
    let _ = writeln!(out, "    let bytes_le = hdr.total_bytes.to_le_bytes();");
    let _ = writeln!(out, "    let decoded_bytes = u32::from_le_bytes(bytes_le);");
    let _ = writeln!(out, "    let magic_val = u32::from_le_bytes(hdr.magic);");
    let _ = writeln!(
        out,
        "    let expected_magic = u32::from_le_bytes([0x{:02X}u8, 0x{:02X}u8, 0x{:02X}u8, 0x{:02X}u8]);",
        s.magic[0], s.magic[1], s.magic[2], s.magic[3]
    );
    let cap_clause = if max_allowed < u32::MAX {
        format!(" && hdr.frame_hdr_bytes <= {max_allowed}u32")
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "    let header_ok = hdr.version == {}u8 && decoded_bytes == {expected_total}u32 && hdr.frame_hdr_bytes == {}u32 && magic_val == expected_magic{cap_clause} && hdr.max_payload == {}u32;",
        s.version, s.worst_hdr_bytes, s.worst_max_payload
    );
    if s.primary_header_size > 0 {
        let _ = writeln!(out, "    if buf.len() < {}usize {{", s.primary_header_size);
    } else {
        let _ = writeln!(out, "    if buf.len() == 0usize {{");
    }
    let _ = writeln!(out, "        if header_ok {{ 1u64 }} else {{ 0u64 }}");
    let _ = writeln!(out, "    }} else if header_ok {{");
    let _ = writeln!(out, "        1u64");
    let _ = writeln!(out, "    }} else {{");
    let _ = writeln!(out, "        0u64");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    out
}
