use crate::emit_runtime;
use crate::ir::{
    parse_hex_bytes, to_snake_ident, EventKind, LawAssertionKind, MidiIr, RouteAction,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Emit a complete, self-contained, `#![forbid(unsafe_code)]` Rust crate for `ir`.
pub fn files(ir: &MidiIr) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    out.insert("Cargo.toml".to_string(), emit_cargo_toml(ir));
    out.insert("src/lib.rs".to_string(), emit_lib_rs(ir));
    out.insert("src/protocol.rs".to_string(), emit_protocol_rs(ir));
    if !ir.analyses.is_empty() {
        out.insert("src/analysis.rs".to_string(), emit_runtime::emit_analysis_rs(ir));
    }
    out.insert("src/runtime.rs".to_string(), emit_runtime::emit_runtime_rs(ir));
    out.insert("src/main.rs".to_string(), emit_runtime::emit_main_rs(ir));
    out
}

pub(crate) fn crate_ident(ir: &MidiIr) -> String {
    to_snake_ident(&ir.name)
}

fn emit_cargo_toml(ir: &MidiIr) -> String {
    let name = crate_ident(ir);
    format!(
        "[package]\nname = \"{name}\"\nversion = \"{}\"\nedition = \"2021\"\n\n[dependencies]\nmidir = \"0.10\"\n",
        ir.version
    )
}

fn emit_lib_rs(ir: &MidiIr) -> String {
    let mut s = String::from("#![forbid(unsafe_code)]\n\n");
    if !ir.analyses.is_empty() {
        s.push_str("#[allow(dead_code)]\npub mod analysis;\n");
    }
    s.push_str("#[allow(dead_code)]\npub mod protocol;\n#[allow(dead_code)]\npub mod runtime;\n");
    s
}

fn format_byte_slice(bytes: &[u8]) -> String {
    let inner: Vec<String> = bytes.iter().map(|b| format!("0x{b:02X}")).collect();
    format!("&[{}]", inner.join(", "))
}

fn resolve_sysex_fn(ir: &MidiIr, sysex_ref: &str) -> Option<String> {
    for dev in &ir.devices {
        for sx in &dev.sysexes {
            let qualified = format!("{}.{}", dev.name, sx.name);
            if sysex_ref == qualified || sysex_ref == sx.name {
                return Some(format!("{}_{}", to_snake_ident(&dev.name), to_snake_ident(&sx.name)));
            }
        }
    }
    None
}

fn emit_protocol_rs(ir: &MidiIr) -> String {
    let mut s = String::from(PROTOCOL_PREAMBLE);

    for dev in &ir.devices {
        let dev_id = to_snake_ident(&dev.name);
        let ch_zero = (dev.channel - 1) as u8;
        for cc in &dev.ccs {
            let fn_name = format!("{dev_id}_{}", to_snake_ident(&cc.name));
            let _ = writeln!(
                s,
                "\npub fn {fn_name}(value: u8) -> Result<[u8; 3], String> {{\n    if !({}u8..={}u8).contains(&value) {{\n        return Err(format!(\"{fn_name}: value {{value}} outside {}..={}\"));\n    }}\n    Ok([0x{:02X}, {}, value])\n}}",
                cc.min, cc.max, cc.min, cc.max, 0xB0u8 | ch_zero, cc.number
            );
        }
        for pc in &dev.pcs {
            let fn_name = format!("{dev_id}_{}", to_snake_ident(&pc.name));
            let _ = writeln!(
                s,
                "\npub fn {fn_name}(program: u8) -> Result<[u8; 2], String> {{\n    if !({}u8..={}u8).contains(&program) {{\n        return Err(format!(\"{fn_name}: program {{program}} outside {}..={}\"));\n    }}\n    Ok([0x{:02X}, program])\n}}",
                pc.min, pc.max, pc.min, pc.max, 0xC0u8 | ch_zero
            );
        }
        for sx in &dev.sysexes {
            let fn_name = format!("{dev_id}_{}", to_snake_ident(&sx.name));
            let slice = format_byte_slice(&sx.bytes);
            let _ = writeln!(s, "\npub fn {fn_name}() -> &'static [u8] {{\n    {slice}\n}}");
        }
    }

    s.push_str(
        "\npub fn dispatch_incoming(port: &str, bytes: &[u8], transport: &mut impl MidiTransport) -> Result<usize, String> {\n",
    );
    if ir.routes.is_empty() {
        s.push_str("    let _ = (port, bytes, transport);\n    Ok(0)\n}\n");
    } else {
        s.push_str("    let msg = MidiMessage::decode(bytes).unwrap_or_else(|_| MidiMessage::Raw(bytes.to_vec()));\n");
        s.push_str("    let _ = &msg;\n");
        let dis_kw = if ir.routes.iter().any(|r| !r.actions.is_empty()) { "let mut" } else { "let" };
        let _ = writeln!(s, "    {dis_kw} dispatched = 0usize;");
        for route in &ir.routes {
            emit_route_match(&mut s, ir, route);
        }
        s.push_str("    Ok(dispatched)\n}\n");
    }

    emit_protocol_tests(&mut s, ir);
    s
}

fn emit_route_match(s: &mut String, ir: &MidiIr, route: &crate::ir::RouteDecl) {
    let from = &route.from;
    let _ = writeln!(s, "    if port == {from:?} {{");
    let cond = match route.event {
        EventKind::NoteOn => "matches!(msg, MidiMessage::NoteOn { .. })",
        EventKind::NoteOff => "matches!(msg, MidiMessage::NoteOff { .. })",
        EventKind::Cc => "matches!(msg, MidiMessage::ControlChange { .. })",
        EventKind::Pc => "matches!(msg, MidiMessage::ProgramChange { .. })",
        EventKind::PitchBend => "matches!(msg, MidiMessage::PitchBend { .. })",
        EventKind::Sysex => "matches!(msg, MidiMessage::SysEx(_))",
        EventKind::Clock => "matches!(msg, MidiMessage::Clock)",
        EventKind::Raw => "true",
    };
    let match_kw = if route.channel.is_some() || route.cc.is_some() { "let mut" } else { "let" };
    let _ = writeln!(s, "        {match_kw} matched = {cond};");
    if let Some(ch) = route.channel {
        let _ = writeln!(s, "        matched &= msg.channel().map(|c| c.get()) == Some({ch});");
    }
    if let Some(cc) = route.cc {
        let _ = writeln!(s, "        matched &= matches!(msg, MidiMessage::ControlChange {{ controller, .. }} if controller.get() == {cc});");
    }
    s.push_str("        if matched {\n");
    for action in &route.actions {
        match action {
            RouteAction::SendCc { port, channel, cc, value } => {
                let ch_expr = match channel {
                    Some(c) => format!("{c}u8"),
                    None => "msg.channel().map(|c| c.get()).unwrap_or(1)".to_string(),
                };
                let cc_expr = match cc {
                    Some(c) => format!("{c}u8"),
                    None => "match &msg { MidiMessage::ControlChange { controller, .. } => controller.get(), _ => 0 }".to_string(),
                };
                let val_expr = match value {
                    Some(v) => format!("{v}u8"),
                    None => "match &msg { MidiMessage::ControlChange { value, .. } => value.get(), MidiMessage::NoteOn { velocity, .. } => velocity.get(), _ => 0 }".to_string(),
                };
                let _ = writeln!(
                    s,
                    "            let _ch = ({ch_expr}).clamp(1, 16) - 1;\n            let _cc = ({cc_expr}) & 0x7F;\n            let _val = ({val_expr}) & 0x7F;\n            transport.send({port:?}, &[0xB0 | _ch, _cc, _val])?;\n            dispatched += 1;"
                );
            }
            RouteAction::SendPc { port, channel, program } => {
                let ch_expr = match channel {
                    Some(c) => format!("{c}u8"),
                    None => "msg.channel().map(|c| c.get()).unwrap_or(1)".to_string(),
                };
                let prog_expr = match program {
                    Some(p) => format!("{p}u8"),
                    None => "match &msg { MidiMessage::ProgramChange { program, .. } => program.get(), _ => 0 }".to_string(),
                };
                let _ = writeln!(
                    s,
                    "            let _ch = ({ch_expr}).clamp(1, 16) - 1;\n            let _prog = ({prog_expr}) & 0x7F;\n            transport.send({port:?}, &[0xC0 | _ch, _prog])?;\n            dispatched += 1;"
                );
            }
            RouteAction::SendSysex { port, sysex_ref, hex } => {
                if let Some(r) = sysex_ref {
                    if let Some(fn_name) = resolve_sysex_fn(ir, r) {
                        let _ = writeln!(
                            s,
                            "            transport.send({port:?}, {fn_name}())?;\n            dispatched += 1;"
                        );
                    }
                } else if let Some(h) = hex {
                    if let Ok(bytes) = parse_hex_bytes(h) {
                        let slice = format_byte_slice(&bytes);
                        let _ = writeln!(
                            s,
                            "            transport.send({port:?}, {slice})?;\n            dispatched += 1;"
                        );
                    }
                }
            }
            RouteAction::Forward { port } => {
                let _ = writeln!(
                    s,
                    "            transport.send({port:?}, bytes)?;\n            dispatched += 1;"
                );
            }
            RouteAction::Log { prefix } => {
                let _ = writeln!(
                    s,
                    "            let _prefix = {prefix:?};\n            transport.log(&format!(\"{{_prefix}}: {{}}\", encode_hex_spaced(bytes)));\n            dispatched += 1;"
                );
            }
        }
    }
    s.push_str("        }\n    }\n");
}

fn emit_protocol_tests(s: &mut String, ir: &MidiIr) {
    s.push_str(PROTOCOL_TESTS_PREAMBLE);
    for law in &ir.laws {
        let test_fn = format!("law_{}", to_snake_ident(&law.name));
        let _ = writeln!(s, "\n    #[test]\n    fn {test_fn}() {{");
        for assertion in &law.assertions {
            let expected = format_byte_slice(&assertion.expect_bytes);
            match &assertion.kind {
                LawAssertionKind::Cc { device, cc, value } => {
                    let f = format!("{}_{}", to_snake_ident(device), to_snake_ident(cc));
                    let _ = writeln!(s, "        assert_eq!(&{f}({value}).unwrap()[..], {expected});");
                }
                LawAssertionKind::Pc { device, pc, value } => {
                    let f = format!("{}_{}", to_snake_ident(device), to_snake_ident(pc));
                    let _ = writeln!(s, "        assert_eq!(&{f}({value}).unwrap()[..], {expected});");
                }
                LawAssertionKind::Sysex { device, sysex } => {
                    let f = format!("{}_{}", to_snake_ident(device), to_snake_ident(sysex));
                    let _ = writeln!(s, "        assert_eq!({f}(), {expected});");
                }
            }
        }
        s.push_str("    }\n");
    }
    s.push_str("}\n");
}

const PROTOCOL_PREAMBLE: &str = r#"/// Validated MIDI channel (1..=16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MidiChannel(u8);

impl MidiChannel {
    pub fn new(ch: u8) -> Result<Self, String> {
        if (1..=16).contains(&ch) {
            Ok(Self(ch))
        } else {
            Err(format!("MIDI channel {ch} out of range 1..=16"))
        }
    }

    pub const fn get(self) -> u8 {
        self.0
    }

    pub const fn zero_based(self) -> u8 {
        self.0 - 1
    }
}

/// Validated 7-bit MIDI data value (0..=127).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct U7(u8);

impl U7 {
    pub fn new(v: u8) -> Result<Self, String> {
        if v <= 127 {
            Ok(Self(v))
        } else {
            Err(format!("MIDI 7-bit value {v} out of range 0..=127"))
        }
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Decoded MIDI wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MidiMessage {
    NoteOn { channel: MidiChannel, note: U7, velocity: U7 },
    NoteOff { channel: MidiChannel, note: U7, velocity: U7 },
    ControlChange { channel: MidiChannel, controller: U7, value: U7 },
    ProgramChange { channel: MidiChannel, program: U7 },
    PitchBend { channel: MidiChannel, value: u16 },
    SysEx(Vec<u8>),
    Clock,
    ActiveSensing,
    Raw(Vec<u8>),
}

impl MidiMessage {
    pub fn channel(&self) -> Option<MidiChannel> {
        match *self {
            Self::NoteOn { channel, .. }
            | Self::NoteOff { channel, .. }
            | Self::ControlChange { channel, .. }
            | Self::ProgramChange { channel, .. }
            | Self::PitchBend { channel, .. } => Some(channel),
            Self::SysEx(_) | Self::Clock | Self::ActiveSensing | Self::Raw(_) => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::NoteOn { channel, note, velocity } => vec![0x90 | channel.zero_based(), note.get(), velocity.get()],
            Self::NoteOff { channel, note, velocity } => vec![0x80 | channel.zero_based(), note.get(), velocity.get()],
            Self::ControlChange { channel, controller, value } => vec![0xB0 | channel.zero_based(), controller.get(), value.get()],
            Self::ProgramChange { channel, program } => vec![0xC0 | channel.zero_based(), program.get()],
            Self::PitchBend { channel, value } => {
                let clamped = (*value).min(0x3FFF);
                vec![0xE0 | channel.zero_based(), (clamped & 0x7F) as u8, ((clamped >> 7) & 0x7F) as u8]
            }
            Self::SysEx(b) | Self::Raw(b) => b.clone(),
            Self::Clock => vec![0xF8],
            Self::ActiveSensing => vec![0xFE],
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let &status = bytes.first().ok_or_else(|| "empty MIDI message".to_string())?;
        if status == 0xF8 {
            return Ok(Self::Clock);
        }
        if status == 0xFE {
            return Ok(Self::ActiveSensing);
        }
        if status == 0xF0 {
            if bytes.len() < 2 || *bytes.last().unwrap() != 0xF7 {
                return Err("unterminated SysEx message".to_string());
            }
            if bytes[1..bytes.len() - 1].iter().any(|&b| b > 0x7F) {
                return Err("SysEx interior byte exceeds 0x7F".to_string());
            }
            return Ok(Self::SysEx(bytes.to_vec()));
        }
        let kind = status & 0xF0;
        let ch = MidiChannel::new((status & 0x0F) + 1)?;
        match kind {
            0x80 if bytes.len() >= 3 => Ok(Self::NoteOff { channel: ch, note: U7::new(bytes[1])?, velocity: U7::new(bytes[2])? }),
            0x90 if bytes.len() >= 3 => {
                let note = U7::new(bytes[1])?;
                let velocity = U7::new(bytes[2])?;
                if velocity.get() == 0 {
                    Ok(Self::NoteOff { channel: ch, note, velocity })
                } else {
                    Ok(Self::NoteOn { channel: ch, note, velocity })
                }
            }
            0xB0 if bytes.len() >= 3 => Ok(Self::ControlChange { channel: ch, controller: U7::new(bytes[1])?, value: U7::new(bytes[2])? }),
            0xC0 if bytes.len() >= 2 => Ok(Self::ProgramChange { channel: ch, program: U7::new(bytes[1])? }),
            0xE0 if bytes.len() >= 3 => {
                let lsb = U7::new(bytes[1])?.get() as u16;
                let msb = U7::new(bytes[2])?.get() as u16;
                Ok(Self::PitchBend { channel: ch, value: (msb << 7) | lsb })
            }
            _ => Ok(Self::Raw(bytes.to_vec())),
        }
    }
}

/// Strictly decode a SysEx hex string (`F0 .. F7` with 7-bit interior bytes).
pub fn decode_sysex_hex(hex: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<char> = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if digits.len() < 4 || digits.len() % 2 != 0 {
        return Err("SysEx hex must have an even number of digits (>= 4)".to_string());
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks(2) {
        let hi = pair[0].to_digit(16).ok_or_else(|| format!("invalid hex char {:?}", pair[0]))?;
        let lo = pair[1].to_digit(16).ok_or_else(|| format!("invalid hex char {:?}", pair[1]))?;
        out.push(((hi << 4) | lo) as u8);
    }
    if out[0] != 0xF0 || *out.last().unwrap() != 0xF7 {
        return Err("SysEx must be framed by F0 .. F7".to_string());
    }
    if out[1..out.len() - 1].iter().any(|&b| b > 0x7F) {
        return Err("SysEx interior bytes must be 7-bit (<= 0x7F)".to_string());
    }
    Ok(out)
}

/// Format bytes as uppercase space-separated hex.
pub fn encode_hex_spaced(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

/// Headless transport abstraction for deterministic routing and unit tests.
pub trait MidiTransport {
    fn send(&mut self, port: &str, bytes: &[u8]) -> Result<(), String>;
    fn log(&mut self, msg: &str) {
        let _ = msg;
    }
}

/// In-memory transport recording all outbound MIDI messages and logs.
#[derive(Debug, Default)]
pub struct MockTransport {
    pub sent: Vec<(String, Vec<u8>)>,
    pub logs: Vec<String>,
}

impl MidiTransport for MockTransport {
    fn send(&mut self, port: &str, bytes: &[u8]) -> Result<(), String> {
        self.sent.push((port.to_string(), bytes.to_vec()));
        Ok(())
    }

    fn log(&mut self, msg: &str) {
        self.logs.push(msg.to_string());
    }
}
"#;

const PROTOCOL_TESTS_PREAMBLE: &str = r#"
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_roundtrip_and_sysex() {
        let cc = MidiMessage::ControlChange {
            channel: MidiChannel::new(1).unwrap(),
            controller: U7::new(14).unwrap(),
            value: U7::new(64).unwrap(),
        };
        let bytes = cc.encode();
        assert_eq!(bytes, vec![0xB0, 14, 64]);
        assert_eq!(MidiMessage::decode(&bytes).unwrap(), cc);
        assert_eq!(encode_hex_spaced(&bytes), "B0 0E 40");
        assert!(decode_sysex_hex("F0 7E 7F 06 01 F7").is_ok());
        assert!(decode_sysex_hex("F0 80 F7").is_err());
        assert!(MidiChannel::new(0).is_err());
        assert!(U7::new(128).is_err());
        assert!(matches!(MidiMessage::decode(&[0x90, 60, 0]).unwrap(), MidiMessage::NoteOff { .. }));
    }
"#;
