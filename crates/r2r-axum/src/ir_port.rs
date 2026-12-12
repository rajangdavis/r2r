//! Declarative `proxy_fallback` IR for the strangler-fig reverse proxy.
use serde::{Deserialize, Serialize};

/// Default upstream request/response timeout in seconds.
pub const DEFAULT_PROXY_TIMEOUT_SECS: u64 = 30;
/// Default maximum proxied body size (10 MiB).
pub const DEFAULT_PROXY_MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
/// Hard ceiling for `max_body_bytes` (64 MiB).
pub const MAX_PROXY_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Where the upstream base URL comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyTarget {
    /// Read the base URL from an environment variable at runtime.
    Env(String),
    /// Compiled-in literal base URL.
    Url(String),
}

impl ProxyTarget {
    /// Environment variable name for an `env` target.
    pub fn env_name(&self) -> Option<&str> {
        match self {
            ProxyTarget::Env(name) => Some(name.as_str()),
            ProxyTarget::Url(_) => None,
        }
    }

    /// Literal URL for a `url` target.
    pub fn literal_url(&self) -> Option<&str> {
        match self {
            ProxyTarget::Url(url) => Some(url.as_str()),
            ProxyTarget::Env(_) => None,
        }
    }
}

/// Declarative reverse-proxy fallback (`proxy_fallback ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyFallbackSpec {
    pub target: ProxyTarget,
    pub timeout_secs: u64,
    pub preserve_host: bool,
    pub allow_http_local: bool,
    pub max_body_bytes: usize,
    pub line: usize,
}

impl ProxyFallbackSpec {
    /// Environment variable name when the target is an `env` target.
    pub fn env_name(&self) -> Option<&str> {
        self.target.env_name()
    }

    /// Literal URL when the target is a `url` target.
    pub fn literal_url(&self) -> Option<&str> {
        self.target.literal_url()
    }
}

impl Default for ProxyFallbackSpec {
    fn default() -> Self {
        Self {
            target: ProxyTarget::Env("UPSTREAM_URL".to_string()),
            timeout_secs: DEFAULT_PROXY_TIMEOUT_SECS,
            preserve_host: true,
            allow_http_local: true,
            max_body_bytes: DEFAULT_PROXY_MAX_BODY_BYTES,
            line: 1,
        }
    }
}


/// Supported legacy session coexistence bridge kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LegacySessionKind {
    /// Rails 8+ ActiveSupport::MessageVerifier signed cookies.
    Rails8,
    /// Rails 7+ ActiveSupport::MessageEncryptor AES-256-GCM cookies.
    RailsCookie,
    /// Laravel Sanctum Authorization: Bearer id|plaintext tokens.
    LaravelSanctum,
}

impl LegacySessionKind {
    /// Stable DSL/emitted identifier for the kind.
    pub fn as_str(&self) -> &'static str {
        match self {
            LegacySessionKind::Rails8 => "rails8",
            LegacySessionKind::RailsCookie => "rails_cookie",
            LegacySessionKind::LaravelSanctum => "laravel_sanctum",
        }
    }
}

/// PBKDF2/HMAC digest used by Rails key derivation and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LegacyDigest {
    /// SHA-256 (Rails 7.1+/8 default).
    Sha256,
    /// SHA-1 (Rails 6/7 compatibility only).
    Sha1,
}

impl LegacyDigest {
    /// Stable DSL/emitted identifier for the digest.
    pub fn as_str(&self) -> &'static str {
        match self {
            LegacyDigest::Sha256 => "sha256",
            LegacyDigest::Sha1 => "sha1",
        }
    }
}

/// Authenticated-encryption cipher for rails_cookie cookies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LegacyCipher {
    /// AES-256-GCM, the only vetted Rails cookie cipher.
    Aes256Gcm,
}

impl LegacyCipher {
    /// Stable DSL/emitted identifier for the cipher.
    pub fn as_str(&self) -> &'static str {
        match self {
            LegacyCipher::Aes256Gcm => "aes_256_gcm",
        }
    }
}

/// Declarative legacy session coexistence bridge (legacy_session ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacySessionSpec {
    pub kind: LegacySessionKind,
    pub cookie: String,
    pub header: String,
    pub secret_env: String,
    pub salt: String,
    pub iterations: u32,
    pub digest: LegacyDigest,
    pub cipher: LegacyCipher,
    pub purpose: Option<String>,
    pub line: usize,
}
