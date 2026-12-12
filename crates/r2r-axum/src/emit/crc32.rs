//! IEEE 802.3 CRC-32 checksum helper detection and runtime emitter.

use crate::ir::AxumIr;

/// Returns `true` when any route or not-found body calls `crc32(...)`.
pub(crate) fn ir_uses_crc32(ir: &AxumIr) -> bool {
    ir.routes.iter().any(|r| r.body_source.contains("crc32("))
        || ir.not_found.as_ref().is_some_and(|r| r.body_source.contains("crc32("))
}

/// Appends `pub fn r2r_crc32(text: &str) -> i64` to the emitted `web_runtime.rs`.
pub(crate) fn emit_crc32_runtime(out: &mut String) {
    out.push_str(CRC32_RS);
    out.push('\n');
}

const CRC32_RS: &str = r##"/// IEEE 802.3 CRC-32 checksum matching Ruby's `Zlib.crc32(text)`.
pub fn r2r_crc32(text: &str) -> i64 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for byte in text.as_bytes() {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    i64::from(!crc)
}
"##;
