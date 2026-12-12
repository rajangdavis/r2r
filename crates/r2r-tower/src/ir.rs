use r2r_core::reflect::{Effect, ResourceBudget};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Supported Tower / HTTP middleware layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerKind {
    Trace,
    Cors,
    Compression,
    Timeout,
    ConcurrencyLimit,
    RateLimit,
    RequestId,
    SecurityHeaders,
    RackDefaults,
    Front,
    Csrf,
    MethodOverride,
    CanonicalHost,
    FetchMetadata,
    FormatExtension,
}

impl LayerKind {
    pub const ALL_NAMES: &'static [&'static str] = &[
        "trace",
        "cors",
        "compression",
        "timeout",
        "concurrency_limit",
        "rate_limit",
        "request_id",
        "security_headers",
        "rack_defaults",
        "front",
        "csrf",
        "method_override",
        "canonical_host",
        "fetch_metadata",
        "format_extension",
    ];

    pub fn as_dsl(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Cors => "cors",
            Self::Compression => "compression",
            Self::Timeout => "timeout",
            Self::ConcurrencyLimit => "concurrency_limit",
            Self::RateLimit => "rate_limit",
            Self::RequestId => "request_id",
            Self::SecurityHeaders => "security_headers",
            Self::RackDefaults => "rack_defaults",
            Self::Front => "front",
            Self::Csrf => "csrf",
            Self::MethodOverride => "method_override",
            Self::CanonicalHost => "canonical_host",
            Self::FetchMetadata => "fetch_metadata",
            Self::FormatExtension => "format_extension",
        }
    }

    pub fn from_dsl(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "trace" => Some(Self::Trace),
            "cors" => Some(Self::Cors),
            "compression" => Some(Self::Compression),
            "timeout" => Some(Self::Timeout),
            "concurrency_limit" => Some(Self::ConcurrencyLimit),
            "rate_limit" => Some(Self::RateLimit),
            "request_id" => Some(Self::RequestId),
            "security_headers" => Some(Self::SecurityHeaders),
            "rack_defaults" => Some(Self::RackDefaults),
            "front" => Some(Self::Front),
            "csrf" => Some(Self::Csrf),
            "method_override" => Some(Self::MethodOverride),
            "canonical_host" => Some(Self::CanonicalHost),
            "fetch_metadata" => Some(Self::FetchMetadata),
            "format_extension" => Some(Self::FormatExtension),
            _ => None,
        }
    }

    /// Static capability effects inferred for this middleware layer.
    pub fn inferred_effects(self) -> Vec<Effect> {
        match self {
            Self::Trace => vec![Effect::Io],
            Self::Timeout | Self::RateLimit => vec![Effect::Clock],
            Self::Csrf => vec![Effect::Crypto],
            Self::Cors
            | Self::Compression
            | Self::ConcurrencyLimit
            | Self::RequestId
            | Self::SecurityHeaders
            | Self::RackDefaults
            | Self::Front
            | Self::MethodOverride
            | Self::CanonicalHost
            | Self::FetchMetadata
            | Self::FormatExtension => Vec::new(),
        }
    }
}

/// Reusable specification of a single Tower middleware layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TowerLayerSpec {
    pub kind: LayerKind,
    pub line: usize,
    pub options: BTreeMap<String, String>,
}

/// Analyzed intermediate representation for a `middleware "name" do ... end` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TowerIr {
    pub name: String,
    pub version: String,
    pub source: String,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub force_ssl: bool,
    pub layers: Vec<TowerLayerSpec>,
    pub declared_effects: Option<Vec<Effect>>,
    pub resource_budget: Option<ResourceBudget>,
}
