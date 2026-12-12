use crate::layout::ComputedLayout;
pub use crate::director_ir::{
    is_privileged_tool, is_wildcard_tool, AgentRuntimeSpec, DirectorRole, JepaFfnKind, JepaLayout,
    JepaSpec, SchemaFpPin, TaintPolicy,
};
use r2r_core::diagnostic::Span;
use serde::{Deserialize, Serialize};

/// Default synthetic span for default-constructed IR values.
pub const DEFAULT_SPAN: Span = Span { line: 1, col: 1, end_line: 1, end_col: 1 };

/// Hardware target chip selected by the target directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetChip {
    CpuScalar,
    IntelAvx2,
    ArmNeon,
    AppleM4Max,
    CudaSm90,
    HexagonV81,
}

impl TargetChip {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "cpu_scalar" => Some(Self::CpuScalar),
            "intel_avx2" => Some(Self::IntelAvx2),
            "arm_neon" => Some(Self::ArmNeon),
            "apple_m4_max" => Some(Self::AppleM4Max),
            "cuda_sm90" => Some(Self::CudaSm90),
            "hexagon_v81" => Some(Self::HexagonV81),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::CpuScalar => "cpu_scalar",
            Self::IntelAvx2 => "intel_avx2",
            Self::ArmNeon => "arm_neon",
            Self::AppleM4Max => "apple_m4_max",
            Self::CudaSm90 => "cuda_sm90",
            Self::HexagonV81 => "hexagon_v81",
        }
    }
}

/// Weight quantization format.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuantFormat {
    #[serde(rename = "f32")]
    F32,
    #[serde(rename = "q8_0_f16")]
    Q8_0F16,
    #[serde(rename = "q4_0_f16")]
    Q4_0F16,
}

impl QuantFormat {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "f32" => Some(Self::F32),
            "q8_0_f16" => Some(Self::Q8_0F16),
            "q4_0_f16" => Some(Self::Q4_0F16),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::F32 => "f32",
            Self::Q8_0F16 => "q8_0_f16",
            Self::Q4_0F16 => "q4_0_f16",
        }
    }

    pub fn block_size(self) -> usize {
        match self {
            Self::F32 => 1,
            Self::Q8_0F16 | Self::Q4_0F16 => 32,
        }
    }

    pub fn block_bytes(self) -> usize {
        match self {
            Self::F32 => 4,
            Self::Q8_0F16 => 34,
            Self::Q4_0F16 => 18,
        }
    }

    pub fn is_quantized(self) -> bool {
        !matches!(self, Self::F32)
    }
}

/// Target description: chip plus optional memory budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSpec {
    pub chip: TargetChip,
    pub sram_budget_bytes: Option<u64>,
    pub dram_budget_bytes: Option<u64>,
}

/// Dense backbone shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchSpec {
    pub dim: usize,
    pub layers: usize,
    pub vocab: usize,
    pub max_seq: usize,
    pub quant: QuantFormat,
    pub tie_embeddings: bool,
}

/// Grouped-query attention description.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttentionSpec {
    pub heads: usize,
    pub kv_heads: usize,
    pub head_dim: usize,
    pub qk_norm: bool,
    pub rope_theta: f32,
}

/// Per-layer attention kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerKind {
    Gqa,
    GatedDeltaNet { state_dim: usize },
}

impl LayerKind {
    pub fn is_deltanet(self) -> bool {
        matches!(self, Self::GatedDeltaNet { .. })
    }
}

/// One rule of a hybrid attention schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HybridRule {
    Every { n: usize, kind: LayerKind },
    Otherwise(LayerKind),
}

/// Feed-forward network specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FfnSpec {
    SwiGlu { hidden: usize },
    Moe { experts: usize, active: usize, hidden: usize, fuse_in_sram: bool },
}

impl FfnSpec {
    pub fn hidden(self) -> usize {
        match self {
            Self::SwiGlu { hidden } | Self::Moe { hidden, .. } => hidden,
        }
    }
}

/// Engram backing store kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngramBacking {
    DirectIo,
}

/// On-disk Engram conditional-memory table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngramSpec {
    pub name: String,
    pub backing: EngramBacking,
    pub alignment: usize,
    pub ram_budget_bytes: u64,
    pub ngram_hashes: usize,
    pub entries: u64,
    pub dim: usize,
    pub prefetch_ahead: usize,
    pub pin_schema_fp: bool,
}

/// Grammar mode selected by the decoding directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrammarMode {
    None,
    Gbnf,
}

/// Decoding constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodingSpec {
    pub grammar: GrammarMode,
    pub vocab_mask: bool,
}

/// A model law kind declared by the law directive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelLawKind {
    SramFitsFusedMoe,
    DramFitsBudget,
    ZeroDramEngramResidency,
    KernelMatchesScalarRef { tol: f64 },
    JepaFitsBudget,
    DirectorHorizonBounded,
    TaintNonInterference,
    ChipBudgetVerified,
    /// Unknown law name; rejected by the analyzer with E-MODEL-LAW.
    Unknown { name: String },
}

/// One declared model law with its source line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelLawSpec {
    pub kind: ModelLawKind,
    pub line: usize,
}

/// Parsed small-language-model compilation unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlmIr {
    pub name: String,
    pub version: String,
    pub source: String,
    pub target: TargetSpec,
    pub arch: ArchSpec,
    pub attention: AttentionSpec,
    pub rules: Vec<HybridRule>,
    pub schedule: Vec<LayerKind>,
    pub ffn: FfnSpec,
    pub engram: Option<EngramSpec>,
    pub jepa: Option<JepaSpec>,
    pub agent_runtime: Option<AgentRuntimeSpec>,
    pub decoding: DecodingSpec,
    pub laws: Vec<ModelLawSpec>,
    pub layout: Option<ComputedLayout>,
    pub span: Span,
}

impl SlmIr {
    pub fn new(name: String, source: &str) -> Self {
        Self {
            name,
            version: "0.1.0".to_string(),
            source: source.to_string(),
            target: TargetSpec {
                chip: TargetChip::CpuScalar,
                sram_budget_bytes: None,
                dram_budget_bytes: None,
            },
            arch: ArchSpec {
                dim: 0,
                layers: 0,
                vocab: 0,
                max_seq: 0,
                quant: QuantFormat::F32,
                tie_embeddings: true,
            },
            attention: AttentionSpec {
                heads: 0,
                kv_heads: 0,
                head_dim: 0,
                qk_norm: false,
                rope_theta: 10000.0,
            },
            rules: Vec::new(),
            schedule: Vec::new(),
            ffn: FfnSpec::SwiGlu { hidden: 0 },
            engram: None,
            jepa: None,
            agent_runtime: None,
            decoding: DecodingSpec {
                grammar: GrammarMode::None,
                vocab_mask: false,
            },
            laws: Vec::new(),
            layout: None,
            span: DEFAULT_SPAN,
        }
    }

    /// Resolves the hybrid schedule to one LayerKind per layer.
    pub fn resolve_schedule(&self) -> Vec<LayerKind> {
        let otherwise = self
            .rules
            .iter()
            .find_map(|rule| match rule {
                HybridRule::Otherwise(kind) => Some(*kind),
                HybridRule::Every { .. } => None,
            })
            .unwrap_or(LayerKind::Gqa);
        let mut out = Vec::with_capacity(self.arch.layers);
        for layer in 1..=self.arch.layers {
            let mut kind = None;
            for rule in &self.rules {
                if let HybridRule::Every { n, kind: k } = rule {
                    if *n > 0 && layer % *n == 0 {
                        kind = Some(*k);
                    }
                }
            }
            out.push(kind.unwrap_or(otherwise));
        }
        out
    }
}

/// Validates a semver-ish major.minor.patch version string.
pub fn is_valid_semver_str(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

/// Rust keywords that may never be used as identifier names.
pub const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
    "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true",
    "type", "unsafe", "use", "where", "while", "box", "do", "final", "macro", "override", "priv",
    "try", "typeof", "unsized", "virtual", "yield", "abstract", "become",
];

/// Returns true when the name is a safe, non-keyword Rust identifier.
pub fn is_rust_safe_ident(name: &str) -> bool {
    if name.is_empty() || RUST_KEYWORDS.contains(&name) {
        return false;
    }
    let mut chars = name.chars();
    let first = match chars.next() {
        Some(c) => c,
        None => return false,
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}
