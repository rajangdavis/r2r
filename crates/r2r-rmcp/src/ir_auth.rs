use serde::{Deserialize, Serialize};

/// Optional kernel delegation target declared via `kernel :name, over: :direct`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthKernelSpec {
    pub name: String,
    pub over: String,
}

/// Principal identifier scalar kind declared via `principal :user, id: :i64 | :string`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalIdType {
    #[default]
    String,
    I64,
}

/// Authenticated principal schema declared via `principal :user, ...`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalSpec {
    pub name: String,
    pub id_type: PrincipalIdType,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claims: Vec<String>,
}

impl Default for PrincipalSpec {
    fn default() -> Self {
        Self {
            name: "user".to_string(),
            id_type: PrincipalIdType::String,
            claims: Vec::new(),
        }
    }
}

/// Bitmask-backed permission scope declared via `scope :name, bit: 0..63`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeSpec {
    pub name: String,
    pub bit: u8,
}

/// Named RBAC role mapping to a precomputed 64-bit scope bitmask.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleSpec {
    pub name: String,
    pub scopes: Vec<String>,
    pub scope_mask: u64,
}

/// HMAC-SHA256 / HKDF key epoch configuration for zero-downtime key rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEpochSpec {
    pub current: u32,
    pub accept_previous: bool,
    pub secret_env: String,
}

impl Default for KeyEpochSpec {
    fn default() -> Self {
        Self {
            current: 1,
            accept_previous: true,
            secret_env: "SOKURYU_AUTH_SECRET".to_string(),
        }
    }
}

/// Token-bucket rate limiter settings declared via `rate_limit burst: N, refill_per_sec: M`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitSpec {
    pub burst: u32,
    pub refill_per_sec: u32,
}

/// OAuth2 / RFC 9728 protected-resource metadata settings declared via `oauth2 ...`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OAuth2Spec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
}

/// Scoped principal binding for `transport :stdio` MCP servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StdioAuthSpec {
    pub env: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_scopes: Vec<String>,
    #[serde(default)]
    pub default_scope_mask: u64,
    #[serde(default)]
    pub allow_unauthenticated: bool,
}

impl Default for StdioAuthSpec {
    fn default() -> Self {
        Self {
            env: "SOKURYU_MCP_TOKEN".to_string(),
            default_scopes: Vec::new(),
            default_scope_mask: 0,
            allow_unauthenticated: false,
        }
    }
}

/// Complete declarative authentication, RBAC, pack-boundary, and audit IR for an MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAuthSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<AuthKernelSpec>,
    #[serde(default)]
    pub principal: PrincipalSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<ScopeSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleSpec>,
    #[serde(default)]
    pub key_epoch: KeyEpochSpec,
    pub token_ttl: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimitSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth2: Option<OAuth2Spec>,
    #[serde(default)]
    pub stdio_auth: StdioAuthSpec,
    #[serde(default)]
    pub audit_jsonl: bool,
    pub line: usize,
}

impl McpAuthSpec {
    pub fn scope_bit(&self, name: &str) -> Option<u8> {
        self.scopes.iter().find(|s| s.name == name).map(|s| s.bit)
    }

    pub fn has_role(&self, name: &str) -> bool {
        self.roles.iter().any(|r| r.name == name)
    }

    pub fn role_scope_mask(&self, name: &str) -> Option<u64> {
        self.roles
            .iter()
            .find(|r| r.name == name)
            .map(|r| r.scope_mask)
    }

    /// Build RFC 9728 protected-resource metadata URL when `oauth2 resource:` is declared.
    pub fn resource_metadata_url(&self) -> Option<String> {
        let res = self.oauth2.as_ref()?.resource.as_deref()?;
        let trimmed = res.trim_end_matches('/');
        Some(format!("{trimmed}/.well-known/oauth-protected-resource"))
    }
}

/// Per-tool authorization guard declared via `require_auth:`, `require_scope:`, `require_role:`, `pack:`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ToolAuthGuard {
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_scopes: Vec<String>,
    #[serde(default)]
    pub required_scope_mask: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<String>,
}

impl ToolAuthGuard {
    pub fn is_empty(&self) -> bool {
        !self.require_auth
            && self.require_scopes.is_empty()
            && self.require_roles.is_empty()
            && self.pack.is_none()
    }
}
