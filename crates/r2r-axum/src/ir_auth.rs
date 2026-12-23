use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

fn default_key_epoch_current() -> u32 {
    1
}

fn default_auth_secret_env() -> String {
    "SOKURYU_AUTH_SECRET".to_string()
}

fn default_token_ttl_secs() -> u64 {
    900
}

fn default_authorize_path() -> String {
    "/oauth/authorize".to_string()
}

fn default_token_path() -> String {
    "/oauth/token".to_string()
}

fn default_credentials_path() -> String {
    "config/credentials.yml.enc".to_string()
}

fn default_credentials_key_env() -> String {
    "SOKURYU_MASTER_KEY".to_string()
}

fn default_credentials_key_file() -> Option<String> {
    Some("config/master.key".to_string())
}

/// Authenticated principal schema declared inside `auth do ... end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalSpec {
    pub name: String,
    pub id_type: String,
    #[serde(default)]
    pub claims: Vec<String>,
    #[serde(default)]
    pub line: usize,
}

/// Bit-indexed authorization scope (`scope :read, bit: 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeSpec {
    pub name: String,
    pub bit: u8,
    #[serde(default)]
    pub line: usize,
}

/// Named role with precomputed 64-bit scope bitmask (`role :admin, scopes: [:read, :write]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleSpec {
    pub name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub scope_mask: u64,
    #[serde(default)]
    pub line: usize,
}

/// Key rotation epoch configuration for token signing/verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEpochSpec {
    #[serde(default = "default_key_epoch_current")]
    pub current: u32,
    #[serde(default = "default_true")]
    pub accept_previous: bool,
    #[serde(default = "default_auth_secret_env")]
    pub secret_env: String,
}

impl Default for KeyEpochSpec {
    fn default() -> Self {
        Self {
            current: default_key_epoch_current(),
            accept_previous: true,
            secret_env: default_auth_secret_env(),
        }
    }
}

/// Token-bucket rate limiter settings inside `auth do ... end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitSpec {
    pub burst: u32,
    pub refill_per_sec: u32,
}

/// OAuth 2.1 resource/authorization server configuration (PKCE S256 required).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2Spec {
    pub resource: String,
    pub issuer: String,
    #[serde(default = "default_true")]
    pub pkce_s256: bool,
    #[serde(default = "default_authorize_path")]
    pub authorize_path: String,
    #[serde(default = "default_token_path")]
    pub token_path: String,
}

/// WebAuthn / Passkey relying-party configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeySpec {
    pub rp_id: String,
    pub origin: String,
}

/// Full declarative authentication and authorization specification (`auth do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSpec {
    #[serde(default)]
    pub kernel_part: Option<String>,
    #[serde(default)]
    pub principal: Option<PrincipalSpec>,
    #[serde(default)]
    pub scopes: Vec<ScopeSpec>,
    #[serde(default)]
    pub roles: Vec<RoleSpec>,
    #[serde(default)]
    pub key_epoch: KeyEpochSpec,
    #[serde(default = "default_token_ttl_secs")]
    pub token_ttl_secs: u64,
    #[serde(default)]
    pub rate_limit: Option<RateLimitSpec>,
    #[serde(default)]
    pub oauth2: Option<OAuth2Spec>,
    #[serde(default)]
    pub passkey: Option<PasskeySpec>,
    #[serde(default)]
    pub audit_jsonl: bool,
    #[serde(default)]
    pub line: usize,
}

impl Default for AuthSpec {
    fn default() -> Self {
        Self {
            kernel_part: None,
            principal: None,
            scopes: Vec::new(),
            roles: Vec::new(),
            key_epoch: KeyEpochSpec::default(),
            token_ttl_secs: default_token_ttl_secs(),
            rate_limit: None,
            oauth2: None,
            passkey: None,
            audit_jsonl: false,
            line: 1,
        }
    }
}

impl AuthSpec {
    /// Return the bit index (0..=63) for a declared scope name.
    pub fn scope_bit(&self, name: &str) -> Option<u8> {
        self.scopes.iter().find(|s| s.name == name).map(|s| s.bit)
    }

    /// Compute the 64-bit scope mask for a slice of scope names; returns `None` if any is unknown.
    pub fn scope_mask(&self, names: &[String]) -> Option<u64> {
        let mut mask = 0u64;
        for name in names {
            let bit = self.scope_bit(name)?;
            mask |= 1u64 << bit;
        }
        Some(mask)
    }

    /// Look up a declared role by name.
    pub fn find_role(&self, name: &str) -> Option<&RoleSpec> {
        self.roles.iter().find(|r| r.name == name)
    }

    /// Return `true` when `name` is a declared scope.
    pub fn has_scope(&self, name: &str) -> bool {
        self.scope_bit(name).is_some()
    }
}

/// Per-route authorization guard and feature pack metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteAuthGuard {
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default)]
    pub required_scopes: Vec<String>,
    #[serde(default)]
    pub required_roles: Vec<String>,
    #[serde(default)]
    pub pack: Option<String>,
}

impl RouteAuthGuard {
    /// Return `true` if the route requires authentication, scopes, or roles.
    pub fn is_protected(&self) -> bool {
        self.require_auth
            || !self.required_scopes.is_empty()
            || !self.required_roles.is_empty()
    }

    /// Merge another guard into `self` (union of flags/scopes/roles; `other.pack` overrides when set).
    pub fn merge_override(&mut self, other: &RouteAuthGuard) {
        self.require_auth |= other.require_auth;
        for s in &other.required_scopes {
            if !self.required_scopes.contains(s) {
                self.required_scopes.push(s.clone());
            }
        }
        for r in &other.required_roles {
            if !self.required_roles.contains(r) {
                self.required_roles.push(r.clone());
            }
        }
        if other.pack.is_some() {
            self.pack = other.pack.clone();
        }
    }
}

/// Controller-scoped guard directive (`require_auth`, `require_scope`, `require_role`, `pack`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerAuthGuard {
    pub guard: RouteAuthGuard,
    #[serde(default)]
    pub only: Option<Vec<String>>,
    #[serde(default)]
    pub except: Option<Vec<String>>,
    #[serde(default)]
    pub line: usize,
}

impl ControllerAuthGuard {
    /// Return `true` when this controller guard applies to `action`.
    pub fn applies_to(&self, action: &str) -> bool {
        match (&self.only, &self.except) {
            (Some(o), _) => o.iter().any(|x| x == action),
            (_, Some(e)) => !e.iter().any(|x| x == action),
            _ => true,
        }
    }
}

/// Encrypted application credentials store configuration (`credentials path: ..., key_env: ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialsSpec {
    #[serde(default = "default_credentials_path")]
    pub path: String,
    #[serde(default = "default_credentials_key_env")]
    pub key_env: String,
    #[serde(default = "default_credentials_key_file")]
    pub key_file: Option<String>,
    #[serde(default)]
    pub line: usize,
}

impl Default for CredentialsSpec {
    fn default() -> Self {
        Self {
            path: default_credentials_path(),
            key_env: default_credentials_key_env(),
            key_file: default_credentials_key_file(),
            line: 1,
        }
    }
}
