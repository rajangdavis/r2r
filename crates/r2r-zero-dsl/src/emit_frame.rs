use crate::ir::{format_typed_int, ZeroCoreIr, ZeroFrame, ZeroFrameField, ZeroType};
use std::fmt::Write as _;

/// Emit `FrameError` and panic-free `#![no_std]` codecs for every `frame` in `ir`.
pub(crate) fn emit_frames(ir: &ZeroCoreIr, out: &mut String) {
    if ir.frames.is_empty() {
        return;
    }
    let _ = writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq)]");
    let _ = writeln!(out, "pub enum FrameError {{");
    let _ = writeln!(out, "    BufferTooSmall,");
    let _ = writeln!(out, "    Truncated,");
    let _ = writeln!(out, "    BadMagic,");
    let _ = writeln!(out, "    UnsupportedVersion,");
    let _ = writeln!(out, "    FieldOutOfBounds,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    for frame in &ir.frames {
        emit_one_frame(frame, out);
    }
}

fn emit_one_frame(frame: &ZeroFrame, out: &mut String) {
    let hdr_size = frame.header_size().unwrap_or(0);
    let _ = writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq)]");
    let _ = writeln!(out, "pub struct {} {{", frame.name);
    for f in &frame.fields {
        let _ = writeln!(out, "    pub {}: {},", f.name, f.ty.rust_type());
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "impl {} {{", frame.name);
    let _ = writeln!(out, "    pub const HEADER_SIZE: usize = {hdr_size}usize;");
    let _ = writeln!(out, "    pub const MAX_PAYLOAD: usize = {}usize;", frame.max_payload);
    if let Some(m) = frame.magic {
        let _ = writeln!(out, "    pub const MAGIC: [u8; 4] = [0x{:02X}u8, 0x{:02X}u8, 0x{:02X}u8, 0x{:02X}u8];", m[0], m[1], m[2], m[3]);
    }
    if let Some(v) = frame.version {
        let _ = writeln!(out, "    pub const VERSION: u8 = {v}u8;");
    }
    let _ = writeln!(out);
    emit_encode_header(frame, out);
    let _ = writeln!(out);
    emit_decode_header(frame, out);
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn emit_encode_header(frame: &ZeroFrame, out: &mut String) {
    let _ = writeln!(out, "    pub fn encode_header(&self, out: &mut [u8]) -> Result<usize, FrameError> {{");
    let _ = writeln!(out, "        if out.len() < Self::HEADER_SIZE {{");
    let _ = writeln!(out, "            return Err(FrameError::BufferTooSmall);");
    let _ = writeln!(out, "        }}");
    for f in &frame.fields {
        emit_field_bound_check(out, &format!("self.{}", f.name), f);
    }
    let _ = writeln!(out, "        let (__r2r_hdr, _) = out.split_at_mut(Self::HEADER_SIZE);");
    let mut off = 0usize;
    if frame.magic.is_some() {
        let _ = writeln!(out, "        __r2r_hdr[0..4].copy_from_slice(&Self::MAGIC);");
        off += 4;
    }
    if frame.version.is_some() {
        let _ = writeln!(out, "        __r2r_hdr[{off}] = Self::VERSION;");
        off += 1;
    }
    for f in &frame.fields {
        let sz = f.wire_size().unwrap_or(0);
        let end = off + sz;
        match &f.ty {
            ZeroType::Bool => {
                let _ = writeln!(out, "        __r2r_hdr[{off}] = if self.{} {{ 1u8 }} else {{ 0u8 }};", f.name);
            }
            ZeroType::U8 => {
                let _ = writeln!(out, "        __r2r_hdr[{off}] = self.{};", f.name);
            }
            ZeroType::U16 | ZeroType::U32 | ZeroType::U64 | ZeroType::I32 | ZeroType::I64 => {
                let _ = writeln!(out, "        __r2r_hdr[{off}..{end}].copy_from_slice(&self.{}.to_le_bytes());", f.name);
            }
            ZeroType::Bytes(_) => {
                let _ = writeln!(out, "        __r2r_hdr[{off}..{end}].copy_from_slice(&self.{});", f.name);
            }
            _ => {}
        }
        off = end;
    }
    let _ = writeln!(out, "        Ok(Self::HEADER_SIZE)");
    let _ = writeln!(out, "    }}");
}

fn emit_decode_header(frame: &ZeroFrame, out: &mut String) {
    let _ = writeln!(out, "    pub fn decode_header(buf: &[u8]) -> Result<(Self, &[u8]), FrameError> {{");
    let _ = writeln!(out, "        if buf.len() < Self::HEADER_SIZE {{");
    let _ = writeln!(out, "            return Err(FrameError::Truncated);");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        let (__r2r_hdr, __r2r_rest) = buf.split_at(Self::HEADER_SIZE);");
    let mut off = 0usize;
    if frame.magic.is_some() {
        let _ = writeln!(out, "        if __r2r_hdr[0..4] != Self::MAGIC {{");
        let _ = writeln!(out, "            return Err(FrameError::BadMagic);");
        let _ = writeln!(out, "        }}");
        off += 4;
    }
    if frame.version.is_some() {
        let _ = writeln!(out, "        if __r2r_hdr[{off}] != Self::VERSION {{");
        let _ = writeln!(out, "            return Err(FrameError::UnsupportedVersion);");
        let _ = writeln!(out, "        }}");
        off += 1;
    }
    for f in &frame.fields {
        let sz = f.wire_size().unwrap_or(0);
        let end = off + sz;
        match &f.ty {
            ZeroType::Bool => {
                let _ = writeln!(out, "        let {} = match __r2r_hdr[{off}] {{", f.name);
                let _ = writeln!(out, "            0u8 => false,");
                let _ = writeln!(out, "            1u8 => true,");
                let _ = writeln!(out, "            _ => return Err(FrameError::FieldOutOfBounds),");
                let _ = writeln!(out, "        }};");
            }
            ZeroType::U8 => {
                let _ = writeln!(out, "        let {} = __r2r_hdr[{off}];", f.name);
            }
            ZeroType::U16 | ZeroType::U32 | ZeroType::U64 | ZeroType::I32 | ZeroType::I64 => {
                let elems = (off..end).map(|i| format!("__r2r_hdr[{i}]")).collect::<Vec<_>>().join(", ");
                let _ = writeln!(out, "        let {} = {}::from_le_bytes([{elems}]);", f.name, f.ty.rust_type());
            }
            ZeroType::Bytes(n) => {
                let _ = writeln!(out, "        let mut {} = [0u8; {n}];", f.name);
                let _ = writeln!(out, "        {}.copy_from_slice(&__r2r_hdr[{off}..{end}]);", f.name);
            }
            _ => {}
        }
        emit_field_bound_check(out, &f.name, f);
        off = end;
    }
    let field_list = frame.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>().join(", ");
    let _ = writeln!(out, "        Ok((Self {{ {field_list} }}, __r2r_rest))");
    let _ = writeln!(out, "    }}");
}

fn emit_field_bound_check(out: &mut String, expr: &str, f: &ZeroFrameField) {
    let (Some(ty_min), Some(ty_max)) = (f.ty.min_i128(), f.ty.max_i128()) else { return };
    if let Some(lo) = f.min {
        if lo > ty_min && lo <= ty_max {
            let lit = format_typed_int(lo, &f.ty);
            let _ = writeln!(out, "        if {expr} < {lit} {{");
            let _ = writeln!(out, "            return Err(FrameError::FieldOutOfBounds);");
            let _ = writeln!(out, "        }}");
        }
    }
    if let Some(hi) = f.max {
        if hi < ty_max && hi >= ty_min {
            let lit = format_typed_int(hi, &f.ty);
            let _ = writeln!(out, "        if {expr} > {lit} {{");
            let _ = writeln!(out, "            return Err(FrameError::FieldOutOfBounds);");
            let _ = writeln!(out, "        }}");
        }
    }
}
