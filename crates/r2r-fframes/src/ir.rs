use r2r_core::diagnostic::Span;
use r2r_core::reflect::ResourceBudget;
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::ScalarType;
use r2r_glsl::ShaderIr;
use serde::{Deserialize, Serialize};

/// Render backend target for the emitted `fframes` video crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoBackend {
    #[default]
    Cpu,
    SkiaCpu,
    SkiaMetal,
    SkiaVulkan,
}

impl VideoBackend {
    pub const ALL_NAMES: &'static [&'static str] = &["cpu", "skia_cpu", "skia_metal", "skia_vulkan"];

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "cpu" => Some(Self::Cpu),
            "skia_cpu" => Some(Self::SkiaCpu),
            "skia_metal" => Some(Self::SkiaMetal),
            "skia_vulkan" => Some(Self::SkiaVulkan),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::SkiaCpu => "skia_cpu",
            Self::SkiaMetal => "skia_metal",
            Self::SkiaVulkan => "skia_vulkan",
        }
    }
}

/// Video encoder target for the emitted `fframes` video crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoEncoder {
    #[default]
    Auto,
    Videotoolbox,
    Libx264,
    Libx265,
}

impl VideoEncoder {
    pub const ALL_NAMES: &'static [&'static str] = &[
        "auto",
        "videotoolbox",
        "h264",
        "libx264",
        "h265",
        "libx265",
    ];

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Self::Auto),
            "videotoolbox" => Some(Self::Videotoolbox),
            "h264" | "libx264" => Some(Self::Libx264),
            "h265" | "libx265" => Some(Self::Libx265),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Videotoolbox => "videotoolbox",
            Self::Libx264 => "libx264",
            Self::Libx265 => "libx265",
        }
    }
}

/// Optional encoder directive (`encoder :auto | :videotoolbox | :libx264 | :libx265, ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncoderConfig {
    pub kind: VideoEncoder,
    pub crf: Option<u8>,
    pub bitrate: Option<i64>,
    pub preset: Option<String>,
    pub span: Span,
}

pub const KNOWN_ENCODER_PRESETS: &[&str] = &[
    "ultrafast",
    "superfast",
    "veryfast",
    "faster",
    "fast",
    "medium",
    "slow",
    "slower",
    "veryslow",
    "placebo",
];

/// Duration specification for a video or scene.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub enum DurationSpec {
    Seconds(f64),
    Frames(i64),
    Timecode(String),
    FromAudio(String),
    #[default]
    Auto,
}

impl DurationSpec {
    /// Resolve the duration into seconds when statically known.
    pub fn known_seconds(&self, fps: i64) -> Option<f64> {
        match self {
            Self::Seconds(s) => Some(*s),
            Self::Frames(f) if fps > 0 => Some(*f as f64 / fps as f64),
            Self::Timecode(tc) => parse_timecode(tc),
            _ => None,
        }
    }
}

/// CLI parameter block (`params :VideoArgs do ... end`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParamsSpec {
    pub name: String,
    pub fields: Vec<ParamField>,
    pub span: Span,
}

/// Single field inside `params`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParamField {
    pub name: String,
    pub ty: ScalarType,
    pub default: Option<String>,
    pub span: Span,
}

/// Source backing a `shader_layer` declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ShaderSourceKind {
    RbstFile(String),
    InlineRbst(String),
    RawSksl(String),
    RawShadertoy(String),
}

impl ShaderSourceKind {
    pub fn is_raw_escape(&self) -> bool {
        matches!(self, Self::RawSksl(_) | Self::RawShadertoy(_))
    }
}

/// Declared shader layer (`shader_layer :aurora, rbst: "..." do ... end`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShaderLayerSpec {
    pub name: String,
    pub source: ShaderSourceKind,
    pub compiled: Option<ShaderIr>,
    pub uniforms: Vec<ShaderUniformBinding>,
    pub span: Span,
}

/// Uniform binding inside `shader_layer`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShaderUniformBinding {
    pub name: String,
    pub value: UniformExpr,
    pub span: Span,
}

/// Static or animated value bound to a shader uniform.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UniformExpr {
    Float(f64),
    Int(i64),
    Vec2([f64; 2]),
    Vec3([f64; 3]),
    Vec4([f64; 4]),
    Color(String),
    Image(String),
    Animate(UniformAnimateSpec),
}

/// Animated uniform value (`animate: { from: ..., to: ..., start: ..., stop: ..., easing: ... }`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UniformAnimateSpec {
    pub from: AnimValue,
    pub to: AnimValue,
    pub start: f64,
    pub stop: Option<f64>,
    pub easing: EasingSpec,
    pub span: Span,
}

/// Audio track declaration (`audio_track :music, file: "...", start: 0.0, volume: 0.8`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioTrackSpec {
    pub name: String,
    pub file: String,
    pub start: f64,
    pub volume: f64,
    pub span: Span,
}

/// Named timeline scene (`scene :intro, duration: 3.0, overlap: 0.4 do ... end`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SceneSpec {
    pub name: String,
    pub duration: DurationSpec,
    pub duration_span: Span,
    pub overlap: Option<f64>,
    pub overlap_span: Option<Span>,
    pub nodes: Vec<SvgNode>,
    pub span: Span,
}

/// Font weight value (`font_weight: 600` or `font_weight: "bold"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FontWeightSpec {
    Numeric(i64),
    Keyword(String),
}

/// Declarative SVG / Skia tree node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SvgNode {
    pub kind: SvgNodeKind,
    pub animations: Vec<AnimationSpec>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SvgNodeKind {
    Rect {
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        rx: Option<f64>,
        fill: Option<String>,
        stroke: Option<String>,
        stroke_width: Option<f64>,
        opacity: Option<f64>,
    },
    Circle {
        cx: f64,
        cy: f64,
        r: f64,
        fill: Option<String>,
        stroke: Option<String>,
        stroke_width: Option<f64>,
        opacity: Option<f64>,
    },
    Text {
        content: String,
        x: f64,
        y: f64,
        font_family: Option<String>,
        font_size: Option<f64>,
        font_weight: Option<FontWeightSpec>,
        font_weight_span: Option<Span>,
        fill: Option<String>,
        text_anchor: Option<String>,
        opacity: Option<f64>,
    },
    Path {
        d: String,
        fill: Option<String>,
        stroke: Option<String>,
        stroke_width: Option<f64>,
        opacity: Option<f64>,
    },
    Image {
        href: String,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        opacity: Option<f64>,
    },
    Shader {
        layer: String,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        rx: Option<f64>,
        opacity: Option<f64>,
        uniforms: Vec<ShaderUniformBinding>,
    },
    Lottie {
        file: String,
        start: f64,
        x: f64,
        y: f64,
        width: f64,
        height: Option<f64>,
        looping: bool,
    },
    CaptionTrack {
        x: f64,
        y: f64,
        font_family: Option<String>,
        font_size: Option<f64>,
        fill: Option<String>,
        text_anchor: Option<String>,
    },
    Group {
        id: Option<String>,
        opacity: Option<f64>,
        transform: Option<String>,
        children: Vec<SvgNode>,
    },
}

/// Property animation attached to an SVG node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnimationSpec {
    pub prop: String,
    pub at: f64,
    pub to_time: Option<f64>,
    pub from: AnimValue,
    pub to: AnimValue,
    pub easing: EasingSpec,
    pub span: Span,
}

/// Typed animation endpoint value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AnimValue {
    Number(f64),
    Vec2([f64; 2]),
    Vec3([f64; 3]),
    Vec4([f64; 4]),
    Color(String),
}

/// Easing function or physics curve for timeline interpolation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EasingSpec {
    Linear,
    Named(String),
    Spring {
        mass: f64,
        stiffness: f64,
        damping: f64,
    },
    CubicBezier([f64; 4]),
}

pub const KNOWN_EASINGS: &[&str] = &[
    "linear",
    "ease_in",
    "ease_out",
    "ease_in_out",
    "ease_in_quad",
    "ease_out_quad",
    "ease_in_out_quad",
    "ease_in_cubic",
    "ease_out_cubic",
    "ease_in_out_cubic",
    "ease_in_expo",
    "ease_out_expo",
    "ease_in_out_expo",
    "ease_in_back",
    "ease_out_back",
    "ease_in_out_back",
    "smooth_step",
    "spring",
];

/// Complete analyzed IR for a `video "..." do ... end` compilation unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VideoIr {
    pub name: String,
    pub version: String,
    pub source: String,
    pub fps: i64,
    pub fps_span: Span,
    pub width: i64,
    pub height: i64,
    pub size_span: Span,
    pub background: String,
    pub duration: DurationSpec,
    pub duration_span: Span,
    pub media_dir: Option<String>,
    pub media_stereo: bool,
    pub captions: Option<String>,
    pub backend: VideoBackend,
    pub backend_explicit: bool,
    pub backend_span: Span,
    pub encoder: Option<EncoderConfig>,
    pub system_fonts: Option<bool>,
    pub portable: bool,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub sandbox_strict: bool,
    pub params: Option<ParamsSpec>,
    pub shader_layers: Vec<ShaderLayerSpec>,
    pub audio_tracks: Vec<AudioTrackSpec>,
    pub scenes: Vec<SceneSpec>,
    pub root_nodes: Vec<SvgNode>,
    pub tagged_enums: Vec<TaggedEnumSpec>,
    pub newtypes: Vec<NewtypeSpec>,
    pub resource_budget: Option<ResourceBudget>,
    pub rust_escapes: Vec<Span>,
}

impl VideoIr {
    /// Resolve the effective backend: defaults to headless CPU Skia (`:skia_cpu`)
    /// whenever `shader_layer` declarations are present and `backend` was not explicitly set.
    pub fn effective_backend(&self) -> VideoBackend {
        if !self.backend_explicit && !self.shader_layers.is_empty() {
            VideoBackend::SkiaCpu
        } else {
            self.backend
        }
    }

    /// Resolve whether system fonts should be loaded at render time.
    /// Auto-loads system fonts when no `media_dir` is embedded so typography works with zero font
    /// warnings, while remaining strict/deterministic when `media_dir` is used unless overridden.
    pub fn effective_system_fonts(&self) -> bool {
        self.system_fonts.unwrap_or(self.media_dir.is_none())
    }

    /// Resolve the effective video encoder (defaults to [`VideoEncoder::Auto`]).
    pub fn effective_encoder(&self) -> VideoEncoder {
        self.encoder.as_ref().map(|e| e.kind).unwrap_or(VideoEncoder::Auto)
    }
}

/// Parse a `HH:MM:SS(.fff)` or `MM:SS(.fff)` timecode into seconds.
pub fn parse_timecode(tc: &str) -> Option<f64> {
    let parts: Vec<&str> = tc.trim().split(':').collect();
    let (h, m, s) = match parts.as_slice() {
        [mm, ss] => (0u64, mm.parse::<u64>().ok()?, ss.parse::<f64>().ok()?),
        [hh, mm, ss] => (
            hh.parse::<u64>().ok()?,
            mm.parse::<u64>().ok()?,
            ss.parse::<f64>().ok()?,
        ),
        _ => return None,
    };
    if !s.is_finite() || s < 0.0 || s >= 60.0 || m >= 60 {
        return None;
    }
    let total = (h as f64) * 3600.0 + (m as f64) * 60.0 + s;
    if total > 0.0 { Some(total) } else { None }
}

/// Parse a `#rrggbb` or `#rrggbbaa` color literal into normalized `[r, g, b, a]` in `0.0..=1.0`.
pub fn parse_hex_color(hex: &str) -> Option<[f64; 4]> {
    let raw = hex.strip_prefix('#')?;
    if raw.len() == 6 {
        let r = u8::from_str_radix(&raw[0..2], 16).ok()? as f64 / 255.0;
        let g = u8::from_str_radix(&raw[2..4], 16).ok()? as f64 / 255.0;
        let b = u8::from_str_radix(&raw[4..6], 16).ok()? as f64 / 255.0;
        Some([r, g, b, 1.0])
    } else if raw.len() == 8 {
        let r = u8::from_str_radix(&raw[0..2], 16).ok()? as f64 / 255.0;
        let g = u8::from_str_radix(&raw[2..4], 16).ok()? as f64 / 255.0;
        let b = u8::from_str_radix(&raw[4..6], 16).ok()? as f64 / 255.0;
        let a = u8::from_str_radix(&raw[6..8], 16).ok()? as f64 / 255.0;
        Some([r, g, b, a])
    } else {
        None
    }
}

/// Convert a snake_case / kebab-case identifier to PascalCase.
pub fn to_pascal_case(s: &str) -> String {
    let mut out = String::new();
    for part in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
        }
    }
    if out.is_empty() { "Video".to_string() } else { out }
}

/// Convert an identifier to a safe Rust snake_case identifier.
pub fn to_snake_case(s: &str) -> String {
    let out = r2r_core::emit_util::to_snake_case(s);
    if out.is_empty() { "video".to_string() } else { out }
}
