use r2r_core::reflect::ResourceBudget;
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use serde::{Deserialize, Serialize};

/// Opt-in D10 HTTP TLS posture for `r2r-hyper` and composable web domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsProfile {
    #[default]
    None,
    RustlsStandard,
    RustlsFips,
    RustlsPqcHybrid,
    RustlsFipsPqcHybrid,
}

impl TlsProfile {
    pub const ALL_NAMES: &'static [&'static str] = &[
        "none",
        "rustls_standard",
        "rustls_fips",
        "rustls_pqc_hybrid",
        "rustls_fips_pqc_hybrid",
    ];

    pub fn as_dsl(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::RustlsStandard => "rustls_standard",
            Self::RustlsFips => "rustls_fips",
            Self::RustlsPqcHybrid => "rustls_pqc_hybrid",
            Self::RustlsFipsPqcHybrid => "rustls_fips_pqc_hybrid",
        }
    }

    pub fn is_enabled(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Parse a DSL TLS profile symbol or string into a [`TlsProfile`].
pub fn parse_tls_profile(name: &str) -> Option<TlsProfile> {
    match name.trim().to_ascii_lowercase().as_str() {
        "none" => Some(TlsProfile::None),
        "rustls_standard" => Some(TlsProfile::RustlsStandard),
        "rustls_fips" => Some(TlsProfile::RustlsFips),
        "rustls_pqc_hybrid" => Some(TlsProfile::RustlsPqcHybrid),
        "rustls_fips_pqc_hybrid" => Some(TlsProfile::RustlsFipsPqcHybrid),
        _ => None,
    }
}

/// Compute the effective TLS profile after applying FIPS/PQC strict upgrades.
///
/// When TLS is disabled (`TlsProfile::None`), strict flags do not force TLS on.
/// When TLS is active, `fips_strict` and `pqc_strict` upgrade the profile so
/// emitted code always satisfies `FipsStrictPass` and `PqcStrictPass`.
pub fn effective_tls_profile(
    configured: TlsProfile,
    fips_strict: bool,
    pqc_strict: bool,
) -> TlsProfile {
    if configured == TlsProfile::None {
        return TlsProfile::None;
    }
    match (configured, fips_strict, pqc_strict) {
        (_, true, true) => TlsProfile::RustlsFipsPqcHybrid,
        (TlsProfile::RustlsPqcHybrid | TlsProfile::RustlsFipsPqcHybrid, true, false) => {
            TlsProfile::RustlsFipsPqcHybrid
        }
        (_, true, false) => TlsProfile::RustlsFips,
        (TlsProfile::RustlsFips | TlsProfile::RustlsFipsPqcHybrid, false, true) => {
            TlsProfile::RustlsFipsPqcHybrid
        }
        (_, false, true) => TlsProfile::RustlsPqcHybrid,
        (profile, false, false) => profile,
    }
}

/// TLS configuration block (`tls :profile, cert_env: ..., key_env: ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsConfig {
    pub profile: TlsProfile,
    pub cert_env: String,
    pub key_env: String,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            profile: TlsProfile::None,
            cert_env: "TLS_CERT".to_string(),
            key_env: "TLS_KEY".to_string(),
        }
    }
}

/// Reusable HTTP listener & transport configuration shared by `r2r-hyper` and `r2r-axum`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HyperConfig {
    pub bind: String,
    pub port: u16,
    pub http1: bool,
    pub http2: bool,
    pub graceful_shutdown_secs: u64,
    pub max_header_bytes: usize,
    pub keep_alive_secs: u64,
    pub custom_listener: Option<String>,
    pub tls: TlsConfig,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub https_port: Option<u16>,
    #[serde(default)]
    pub tls_domain: Option<String>,
    #[serde(default)]
    pub http_idle_timeout_secs: Option<u64>,
}

impl Default for HyperConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0".to_string(),
            port: 8080,
            http1: true,
            http2: true,
            graceful_shutdown_secs: 10,
            max_header_bytes: 16_384,
            keep_alive_secs: 60,
            custom_listener: None,
            tls: TlsConfig::default(),
            fips_strict: false,
            pqc_strict: false,
            http_port: None,
            https_port: None,
            tls_domain: None,
            http_idle_timeout_secs: None,
        }
    }
}

impl HyperConfig {
    /// Effective TLS profile taking `fips_strict` and `pqc_strict` into account.
    pub fn tls_profile(&self) -> TlsProfile {
        effective_tls_profile(self.tls.profile, self.fips_strict, self.pqc_strict)
    }
}

/// Analyzed intermediate representation for an `http "name" do ... end` specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HyperIr {
    pub name: String,
    pub version: String,
    pub source: String,
    pub pure_dsl: bool,
    pub config: HyperConfig,
    pub tagged_enums: Vec<TaggedEnumSpec>,
    pub newtypes: Vec<NewtypeSpec>,
    pub resource_budget: Option<ResourceBudget>,
}

impl HyperIr {
    /// Effective TLS profile taking strict crypto settings into account.
    pub fn tls_profile(&self) -> TlsProfile {
        self.config.tls_profile()
    }
}

/// Validate a strict TLS hostname (no scheme, port, path, whitespace, `..`, or edge `-`/`.`).
pub fn is_valid_tls_domain(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 253 {
        return false;
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.starts_with('-') || raw.ends_with('-') {
        return false;
    }
    if raw.contains("..") {
        return false;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    for label in raw.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    true
}
