use r2r_core::diagnostic::Span;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default fallback span used for synthetic or default-constructed IR values.
pub const DEFAULT_SPAN: Span = Span { line: 1, col: 1, end_line: 1, end_col: 1 };

/// Build target profile selected by `set :target, ...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DspTarget { #[default] All, Standalone, Plugin, Embedded }

impl DspTarget {
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "all" => Some(Self::All), "standalone" => Some(Self::Standalone),
            "plugin" => Some(Self::Plugin), "embedded" => Some(Self::Embedded),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self { Self::All => "all", Self::Standalone => "standalone", Self::Plugin => "plugin", Self::Embedded => "embedded" }
    }
    pub fn includes_plugin(self) -> bool { matches!(self, Self::All | Self::Plugin) }
    pub fn includes_standalone(self) -> bool { matches!(self, Self::All | Self::Standalone) }
}

/// Plugin binary format declared by `set :plugin_format, [...]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginFormat { Vst3, Clap, Au }

impl PluginFormat {
    pub fn from_name(s: &str) -> Option<Self> {
        match s { "vst3" => Some(Self::Vst3), "clap" => Some(Self::Clap), "au" => Some(Self::Au), _ => None }
    }
    pub fn as_str(self) -> &'static str {
        match self { Self::Vst3 => "vst3", Self::Clap => "clap", Self::Au => "au" }
    }
}

/// Optional plugin UI backend declared by `set :ui, :none | :baseview_wgpu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiMode { #[default] None, BaseviewWgpu }

impl UiMode {
    pub fn from_name(s: &str) -> Option<Self> {
        match s { "none" => Some(Self::None), "baseview_wgpu" => Some(Self::BaseviewWgpu), _ => None }
    }
    pub fn as_str(self) -> &'static str {
        match self { Self::None => "none", Self::BaseviewWgpu => "baseview_wgpu" }
    }
}

/// Parameter value kind declared by `param :name, type: ...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamKind { #[default] Float, Bool, Enum }

impl ParamKind {
    pub fn from_name(s: &str) -> Option<Self> {
        match s { "float" => Some(Self::Float), "bool" => Some(Self::Bool), "enum" => Some(Self::Enum), _ => None }
    }
    pub fn as_str(self) -> &'static str {
        match self { Self::Float => "float", Self::Bool => "bool", Self::Enum => "enum" }
    }
}

/// Parameter response taper declared by `curve:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamCurve { #[default] Linear, Log, Exp, Stepped }

impl ParamCurve {
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "linear" => Some(Self::Linear), "log" => Some(Self::Log),
            "exp" => Some(Self::Exp), "stepped" => Some(Self::Stepped), _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self { Self::Linear => "linear", Self::Log => "log", Self::Exp => "exp", Self::Stepped => "stepped" }
    }
}

/// Display unit declared by `unit:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamUnit { #[default] Linear, Db, Hz, Ms, Percent }

impl ParamUnit {
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "linear" => Some(Self::Linear), "db" => Some(Self::Db),
            "hz" => Some(Self::Hz), "ms" => Some(Self::Ms), "percent" => Some(Self::Percent), _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self { Self::Linear => "linear", Self::Db => "db", Self::Hz => "hz", Self::Ms => "ms", Self::Percent => "percent" }
    }
}

/// Declared automatable DSP parameter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParamDecl {
    pub name: String,
    pub kind: ParamKind,
    pub min: f64,
    pub max: f64,
    pub default_f64: f64,
    pub default_bool: bool,
    pub enum_values: Vec<String>,
    pub default_enum: Option<String>,
    pub unit: ParamUnit,
    pub curve: ParamCurve,
    pub smooth_ms: f64,
    pub span: Span,
}

/// Supported DSP processing node primitives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Sine, Saw, Square, Triangle, Noise,
    Lowpass, Highpass, Bandpass, Notch, Svf, Biquad, DcBlock,
    Gain, TanhDrive, SoftClip, HardClip, Limiter, Compressor, Mix,
    Delay, Chorus, Lfo, Envelope,
    DirectKernel { symbol: Option<String> },
}

impl NodeKind {
    pub fn from_name(s: &str, symbol: Option<String>) -> Option<Self> {
        match s {
            "sine" => Some(Self::Sine), "saw" => Some(Self::Saw), "square" => Some(Self::Square),
            "triangle" => Some(Self::Triangle), "noise" => Some(Self::Noise),
            "lowpass" => Some(Self::Lowpass), "highpass" => Some(Self::Highpass),
            "bandpass" => Some(Self::Bandpass), "notch" => Some(Self::Notch),
            "svf" => Some(Self::Svf), "biquad" => Some(Self::Biquad), "dc_block" => Some(Self::DcBlock),
            "gain" => Some(Self::Gain), "tanh_drive" => Some(Self::TanhDrive),
            "soft_clip" => Some(Self::SoftClip), "hard_clip" => Some(Self::HardClip),
            "limiter" => Some(Self::Limiter), "compressor" => Some(Self::Compressor), "mix" => Some(Self::Mix),
            "delay" => Some(Self::Delay), "chorus" => Some(Self::Chorus),
            "lfo" => Some(Self::Lfo), "envelope" => Some(Self::Envelope),
            "direct_kernel" => Some(Self::DirectKernel { symbol }),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sine => "sine", Self::Saw => "saw", Self::Square => "square",
            Self::Triangle => "triangle", Self::Noise => "noise",
            Self::Lowpass => "lowpass", Self::Highpass => "highpass",
            Self::Bandpass => "bandpass", Self::Notch => "notch",
            Self::Svf => "svf", Self::Biquad => "biquad", Self::DcBlock => "dc_block",
            Self::Gain => "gain", Self::TanhDrive => "tanh_drive",
            Self::SoftClip => "soft_clip", Self::HardClip => "hard_clip",
            Self::Limiter => "limiter", Self::Compressor => "compressor", Self::Mix => "mix",
            Self::Delay => "delay", Self::Chorus => "chorus",
            Self::Lfo => "lfo", Self::Envelope => "envelope",
            Self::DirectKernel { .. } => "direct_kernel",
        }
    }

    pub fn is_delay(&self) -> bool { matches!(self, Self::Delay) }
}

/// Typed argument attached to a DSP graph node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum NodeArg {
    Float(f64),
    Int(i64),
    ParamRef(String),
    Symbol(String),
    Bool(bool),
}

/// Declared DSP processing node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeDecl {
    pub name: String,
    pub kind: NodeKind,
    pub channels: Option<i64>,
    pub args: BTreeMap<String, NodeArg>,
    pub span: Span,
}

/// Directed signal routing edge between endpoints (`:input`, `:output`, or a node name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecl {
    pub from: String,
    pub to: String,
    pub feedback: bool,
    pub span: Span,
}

/// Built-in deterministic DSP verification laws.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LawKind { NoNanOutput, BoundedOutput, ParamClamp, DcSafe, CrossRateStable, BypassIdentity }

impl LawKind {
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "no_nan_output" => Some(Self::NoNanOutput), "bounded_output" => Some(Self::BoundedOutput),
            "param_clamp" => Some(Self::ParamClamp), "dc_safe" => Some(Self::DcSafe),
            "cross_rate_stable" => Some(Self::CrossRateStable), "bypass_identity" => Some(Self::BypassIdentity),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoNanOutput => "no_nan_output", Self::BoundedOutput => "bounded_output",
            Self::ParamClamp => "param_clamp", Self::DcSafe => "dc_safe",
            Self::CrossRateStable => "cross_rate_stable", Self::BypassIdentity => "bypass_identity",
        }
    }
}

/// Declared verification law on the DSP graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LawDecl {
    pub name: String,
    pub kind: LawKind,
    pub max_abs: Option<f64>,
    pub span: Span,
}

/// Recorded real-time allocation or forbidden escape violation for analyzer reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RtViolation {
    pub message: String,
    pub span: Span,
}

/// FIPS compliance mode declared by `set :fips, :off | :strict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DspFipsMode { #[default] Off, Strict }

impl DspFipsMode {
    pub fn is_strict(self) -> bool { matches!(self, Self::Strict) }
    pub fn as_str(self) -> &'static str { match self { Self::Off => "off", Self::Strict => "strict" } }
}

/// PQC compliance mode declared by `set :pqc, :off | :strict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DspPqcMode { #[default] Off, Strict }

impl DspPqcMode {
    pub fn is_strict(self) -> bool { matches!(self, Self::Strict) }
    pub fn as_str(self) -> &'static str { match self { Self::Off => "off", Self::Strict => "strict" } }
}

/// Analyzed intermediate representation of a `dsp` specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DspIr {
    pub name: String,
    pub version: String,
    pub rust_none: bool,
    pub sample_rate: i64,
    pub in_channels: i64,
    pub out_channels: i64,
    pub block_size: i64,
    pub target: DspTarget,
    pub plugin_formats: Vec<PluginFormat>,
    pub ui: UiMode,
    pub denormal_flush: bool,
    pub vendor: String,
    pub url: String,
    pub email: String,
    pub plugin_id: String,
    pub fips: DspFipsMode,
    pub pqc: DspPqcMode,
    pub sample_rate_span: Span,
    pub in_channels_span: Span,
    pub out_channels_span: Span,
    pub block_size_span: Span,
    pub plugin_formats_span: Span,
    pub params: Vec<ParamDecl>,
    pub nodes: Vec<NodeDecl>,
    pub routes: Vec<RouteDecl>,
    pub laws: Vec<LawDecl>,
    pub rt_violations: Vec<RtViolation>,
    pub topo_order: Vec<String>,
    pub source: String,
    pub span: Span,
}

impl Default for DspIr {
    fn default() -> Self { Self::new("", "") }
}

impl DspIr {
    pub fn new(name: impl Into<String>, source: impl Into<String>) -> Self {
        let name = name.into();
        let slug = to_snake_ident(&name);
        Self {
            vendor: "r2r Audio".to_string(),
            url: format!("https://r2rkernel.org/dsp/{slug}"),
            email: "dsp@r2rkernel.org".to_string(),
            plugin_id: format!("org.r2rkernel.dsp.{slug}"),
            name,
            version: "0.1.0".to_string(),
            rust_none: false,
            sample_rate: 48_000,
            in_channels: 2,
            out_channels: 2,
            block_size: 128,
            target: DspTarget::All,
            plugin_formats: vec![PluginFormat::Vst3, PluginFormat::Clap],
            ui: UiMode::None,
            denormal_flush: true,
            fips: DspFipsMode::Off,
            pqc: DspPqcMode::Off,
            sample_rate_span: DEFAULT_SPAN,
            in_channels_span: DEFAULT_SPAN,
            out_channels_span: DEFAULT_SPAN,
            block_size_span: DEFAULT_SPAN,
            plugin_formats_span: DEFAULT_SPAN,
            params: Vec::new(),
            nodes: Vec::new(),
            routes: Vec::new(),
            laws: Vec::new(),
            rt_violations: Vec::new(),
            topo_order: Vec::new(),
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
    let mut s = if trimmed.is_empty() { "dsp_item".to_string() } else { trimmed.to_string() };
    if s.chars().next().is_some_and(|c| c.is_ascii_digit()) { s.insert(0, '_'); }
    s
}

/// Convert an identifier into `PascalCase` for generated Rust types.
pub fn to_pascal_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for part in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() { continue; }
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for c in chars { out.push(c.to_ascii_lowercase()); }
        }
    }
    if out.is_empty() { "DspItem".to_string() } else { out }
}

/// Check that a version string contains only safe semver characters.
pub fn is_valid_semver_str(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
}

const RUST_KEYWORDS: &[&str] = &[
    "_", "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
    "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true",
    "type", "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final",
    "macro", "override", "priv", "try", "typeof", "unsized", "virtual", "yield", "gen",
];

/// Check whether a raw identifier is a valid non-keyword Rust identifier.
pub fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else { return false };
    let syntax_ok = (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    syntax_ok && !RUST_KEYWORDS.contains(&s)
}
