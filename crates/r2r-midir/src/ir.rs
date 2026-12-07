use r2r_core::diagnostic::Span;
use serde::{Deserialize, Serialize};

/// Default fallback span used for synthetic or default-constructed IR values.
pub const DEFAULT_SPAN: Span = Span {
    line: 1,
    col: 1,
    end_line: 1,
    end_col: 1,
};

/// Input message ignore filter mapped directly onto `midir::Ignore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreMode {
    #[default]
    None,
    Sysex,
    Time,
    ActiveSensing,
    SysexAndTime,
    All,
}

impl IgnoreMode {
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "sysex" => Some(Self::Sysex),
            "time" => Some(Self::Time),
            "active_sensing" | "active_sense" => Some(Self::ActiveSensing),
            "sysex_and_time" => Some(Self::SysexAndTime),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Sysex => "sysex",
            Self::Time => "time",
            Self::ActiveSensing => "active_sensing",
            Self::SysexAndTime => "sysex_and_time",
            Self::All => "all",
        }
    }

    pub fn midir_expr(self) -> &'static str {
        match self {
            Self::None => "midir::Ignore::None",
            Self::Sysex => "midir::Ignore::Sysex",
            Self::Time => "midir::Ignore::Time",
            Self::ActiveSensing => "midir::Ignore::ActiveSense",
            Self::SysexAndTime => "midir::Ignore::SysexAndTime",
            Self::All => "midir::Ignore::All",
        }
    }
}

/// Direction of a declared MIDI port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortDir {
    Input,
    Output,
}

impl PortDir {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Output => "output",
        }
    }
}

/// Declared physical or virtual MIDI port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortDecl {
    pub name: String,
    pub dir: PortDir,
    pub port_match: Option<String>,
    pub is_virtual: bool,
    pub virtual_name: Option<String>,
    pub span: Span,
}

/// Declared Control Change parameter on a MIDI device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CcDecl {
    pub name: String,
    pub number: i64,
    pub min: i64,
    pub max: i64,
    pub span: Span,
}

/// Declared Program Change parameter on a MIDI device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcDecl {
    pub name: String,
    pub min: i64,
    pub max: i64,
    pub span: Span,
}

/// Declared SysEx message template on a MIDI device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysexDecl {
    pub name: String,
    pub hex: String,
    pub bytes: Vec<u8>,
    pub span: Span,
}

/// Declared MIDI device bound to an output port and MIDI channel (1..=16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceDecl {
    pub name: String,
    pub port: String,
    pub channel: i64,
    pub ccs: Vec<CcDecl>,
    pub pcs: Vec<PcDecl>,
    pub sysexes: Vec<SysexDecl>,
    pub span: Span,
}

/// MIDI event selector for `on` route declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    NoteOn,
    NoteOff,
    Cc,
    Pc,
    PitchBend,
    Sysex,
    Clock,
    Raw,
}

impl EventKind {
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "note_on" => Some(Self::NoteOn),
            "note_off" => Some(Self::NoteOff),
            "cc" => Some(Self::Cc),
            "pc" => Some(Self::Pc),
            "pitch_bend" => Some(Self::PitchBend),
            "sysex" => Some(Self::Sysex),
            "clock" => Some(Self::Clock),
            "raw" => Some(Self::Raw),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoteOn => "note_on",
            Self::NoteOff => "note_off",
            Self::Cc => "cc",
            Self::Pc => "pc",
            Self::PitchBend => "pitch_bend",
            Self::Sysex => "sysex",
            Self::Clock => "clock",
            Self::Raw => "raw",
        }
    }
}

/// Action performed when an incoming MIDI event matches a route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    SendCc {
        port: String,
        channel: Option<i64>,
        cc: Option<i64>,
        value: Option<i64>,
    },
    SendPc {
        port: String,
        channel: Option<i64>,
        program: Option<i64>,
    },
    SendSysex {
        port: String,
        sysex_ref: Option<String>,
        hex: Option<String>,
    },
    Forward {
        port: String,
    },
    Log {
        prefix: String,
    },
}

/// Event route mapping an incoming MIDI event to one or more actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecl {
    pub event: EventKind,
    pub from: String,
    pub channel: Option<i64>,
    pub cc: Option<i64>,
    pub actions: Vec<RouteAction>,
    pub span: Span,
}

/// Real-time harmonic analysis mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisMode {
    Bitmask,
    ChromaDft,
}

impl AnalysisMode {
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "bitmask" => Some(Self::Bitmask),
            "chroma_dft" => Some(Self::ChromaDft),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bitmask => "bitmask",
            Self::ChromaDft => "chroma_dft",
        }
    }
}

/// Harmonic analysis pipeline bound to an input MIDI port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisDecl {
    pub name: String,
    pub from: String,
    pub mode: AnalysisMode,
    pub decay_ms: Option<i64>,
    pub span: Span,
}

/// Concrete declarative assertion inside a `law` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LawAssertionKind {
    Cc {
        device: String,
        cc: String,
        value: i64,
    },
    Pc {
        device: String,
        pc: String,
        value: i64,
    },
    Sysex {
        device: String,
        sysex: String,
    },
}

/// Single expected-bytes assertion checked in emitted unit tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawAssertion {
    pub kind: LawAssertionKind,
    pub expect_hex: String,
    pub expect_bytes: Vec<u8>,
    pub span: Span,
}

/// Declarative protocol verification law emitted into `#[cfg(test)]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawDecl {
    pub name: String,
    pub expect_device: Option<String>,
    pub expect_cc: Option<String>,
    pub input_val: Option<i64>,
    pub expect_bytes: Vec<u8>,
    pub raw_body: Option<String>,
    pub assertions: Vec<LawAssertion>,
    pub span: Span,
}

/// Complete intermediate representation for a `midi "name" do ... end` unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MidiIr {
    pub name: String,
    pub version: String,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub ignore: IgnoreMode,
    pub ports: Vec<PortDecl>,
    pub devices: Vec<DeviceDecl>,
    pub routes: Vec<RouteDecl>,
    pub analyses: Vec<AnalysisDecl>,
    pub laws: Vec<LawDecl>,
    pub source: String,
    pub span: Span,
}

impl Default for MidiIr {
    fn default() -> Self {
        Self::new("", "")
    }
}

impl MidiIr {
    /// Construct a fresh `MidiIr` with standard defaults so future fields do not break callers.
    pub fn new(name: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: "0.1.0".to_string(),
            pure_dsl: false,
            fips_strict: false,
            pqc_strict: false,
            ignore: IgnoreMode::None,
            ports: Vec::new(),
            devices: Vec::new(),
            routes: Vec::new(),
            analyses: Vec::new(),
            laws: Vec::new(),
            source: source.into(),
            span: DEFAULT_SPAN,
        }
    }
}

/// Convert an arbitrary DSL identifier into a safe Rust `snake_case` identifier.
pub fn to_snake_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    let trimmed = out.trim_end_matches('_');
    let mut s = if trimmed.is_empty() {
        "midi_item".to_string()
    } else {
        trimmed.to_string()
    };
    if s.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        s.insert(0, '_');
    }
    s
}

/// Convert an identifier into `PascalCase` for reflected type names.
pub fn to_pascal_case(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for part in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for c in chars {
                out.push(c.to_ascii_lowercase());
            }
        }
    }
    if out.is_empty() {
        "MidiItem".to_string()
    } else {
        out
    }
}

/// Check that a version string contains only safe semver characters.
pub fn is_valid_semver_str(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
}

/// Decode whitespace-separated hexadecimal byte pairs into a byte vector.
pub fn parse_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<char> = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if digits.is_empty() {
        return Err("hex byte string cannot be empty".to_string());
    }
    if digits.len() % 2 != 0 {
        return Err(format!("odd number of hex digits ({})", digits.len()));
    }
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks(2) {
        let hi = pair[0]
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex character {:?}", pair[0]))?;
        let lo = pair[1]
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex character {:?}", pair[1]))?;
        bytes.push(((hi << 4) | lo) as u8);
    }
    Ok(bytes)
}
