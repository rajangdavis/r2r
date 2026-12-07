use r2r_core::diagnostic::Span;
use serde::{Deserialize, Serialize};

/// Default fallback span used for synthetic or default-constructed IR values.
pub const DEFAULT_SPAN: Span = Span {
    line: 1,
    col: 1,
    end_line: 1,
    end_col: 1,
};

/// FIPS compliance mode declared by `set :fips, :off | :strict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioFipsMode {
    #[default]
    Off,
    Strict,
}

impl AudioFipsMode {
    pub fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Strict => "strict",
        }
    }
}

/// PQC compliance mode declared by `set :pqc, :off | :strict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioPqcMode {
    #[default]
    Off,
    Strict,
}

impl AudioPqcMode {
    pub fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Strict => "strict",
        }
    }
}

/// Kind of declared audio I/O source or sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    CpalInput,
    CpalOutput,
    FileInput,
    FileOutput,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CpalInput => "cpal_input",
            Self::CpalOutput => "cpal_output",
            Self::FileInput => "file_input",
            Self::FileOutput => "file_output",
        }
    }

    pub fn is_input(self) -> bool {
        matches!(self, Self::CpalInput | Self::FileInput)
    }
}

/// Supported audio file container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileFormat {
    #[default]
    Auto,
    Wav,
}

impl FileFormat {
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Self::Auto),
            "wav" => Some(Self::Wav),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Wav => "wav",
        }
    }
}

/// Declared live (`cpal`) or file-backed audio input/output endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceDecl {
    pub name: String,
    pub kind: SourceKind,
    pub device_match: Option<String>,
    pub path: Option<String>,
    pub format: FileFormat,
    pub channels: Option<i64>,
    pub span: Span,
}

/// Window function applied before STFT transforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowKind {
    #[default]
    Hann,
    Hamming,
    Blackman,
}

impl WindowKind {
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "hann" => Some(Self::Hann),
            "hamming" => Some(Self::Hamming),
            "blackman" => Some(Self::Blackman),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hann => "hann",
            Self::Hamming => "hamming",
            Self::Blackman => "blackman",
        }
    }

    pub fn rust_expr(self) -> &'static str {
        match self {
            Self::Hann => "WindowKind::Hann",
            Self::Hamming => "WindowKind::Hamming",
            Self::Blackman => "WindowKind::Blackman",
        }
    }
}

/// Declared STFT transient / onset / low-band analysis stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StftDecl {
    pub name: String,
    pub from: String,
    pub fft_size: i64,
    pub hop_size: i64,
    pub window: WindowKind,
    pub hpss: bool,
    pub low_band_hz: (f64, f64),
    pub span: Span,
}

/// Declared Constant-Q Transform (CQT) harmonic / chroma analysis stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CqtDecl {
    pub name: String,
    pub from: String,
    pub bins_per_octave: i64,
    pub min_hz: f64,
    pub max_hz: f64,
    pub hop_size: i64,
    pub span: Span,
}

/// Declared combined `AudioAnalysisFrame` emission stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameDecl {
    pub name: String,
    pub from: String,
    pub stft: Option<String>,
    pub threshold: f64,
    pub span: Span,
}

/// Individual declarative assertion inside a `law` block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LawKind {
    AssertSinePc { freq_hz: f64, expected_pc: i64 },
    AssertTriadMask { freqs_hz: Vec<f64>, expected_mask: i64 },
    AssertSilenceZero,
    AssertChugOnset { freq_hz: f64, min_onset: f64 },
    AssertWavRoundtrip { freq_hz: f64 },
}

/// Spanned assertion within a `law` block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LawAssertion {
    pub kind: LawKind,
    pub span: Span,
}

/// Declared deterministic verification law.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LawDecl {
    pub name: String,
    pub assertions: Vec<LawAssertion>,
    pub span: Span,
}

/// Analyzed intermediate representation of an `audio` DSL specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioIr {
    pub name: String,
    pub version: String,
    pub pure_dsl: bool,
    pub fips: AudioFipsMode,
    pub pqc: AudioPqcMode,
    pub sample_rate: i64,
    pub channels: i64,
    pub block_size: i64,
    pub ring_capacity: i64,
    pub sample_rate_span: Span,
    pub channels_span: Span,
    pub block_size_span: Span,
    pub ring_capacity_span: Span,
    pub sources: Vec<SourceDecl>,
    pub stfts: Vec<StftDecl>,
    pub cqts: Vec<CqtDecl>,
    pub frames: Vec<FrameDecl>,
    pub laws: Vec<LawDecl>,
    pub source: String,
    pub span: Span,
}

impl Default for AudioIr {
    fn default() -> Self {
        Self::new("", "")
    }
}

impl AudioIr {
    /// Construct a fresh `AudioIr` with standard DSP defaults.
    pub fn new(name: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: "0.1.0".to_string(),
            pure_dsl: false,
            fips: AudioFipsMode::Off,
            pqc: AudioPqcMode::Off,
            sample_rate: 44_100,
            channels: 1,
            block_size: 256,
            ring_capacity: 8_192,
            sample_rate_span: DEFAULT_SPAN,
            channels_span: DEFAULT_SPAN,
            block_size_span: DEFAULT_SPAN,
            ring_capacity_span: DEFAULT_SPAN,
            sources: Vec::new(),
            stfts: Vec::new(),
            cqts: Vec::new(),
            frames: Vec::new(),
            laws: Vec::new(),
            source: source.into(),
            span: DEFAULT_SPAN,
        }
    }
}

/// Compute total geometric CQT bin count: `floor(bpo * log2(max_hz / min_hz)) + 1`.
pub fn cqt_bin_count(min_hz: f64, max_hz: f64, bpo: i64) -> Option<usize> {
    if !min_hz.is_finite() || !max_hz.is_finite() || min_hz <= 0.0 || max_hz <= min_hz || bpo <= 0 {
        return None;
    }
    let raw = ((bpo as f64) * (max_hz / min_hz).log2()).floor();
    if !raw.is_finite() || raw < 0.0 || raw > 1_000_000.0 {
        return None;
    }
    Some((raw as usize) + 1)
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
        "audio_item".to_string()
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
        "AudioItem".to_string()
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
