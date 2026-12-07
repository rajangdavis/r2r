use r2r_core::reflect::{Effect, ResourceBudget};
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::Type;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Compiler policy flags declared via `set :rust | :fips | :pqc, ...`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SetOptions {
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
}

/// Opt-in TLS profile for HTTP MCP servers (D10 / FIPS 140-3 / CNSA 2.0 PQC).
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
    pub fn is_enabled(self) -> bool {
        !matches!(self, TlsProfile::None)
    }
}

/// Wire transport selected via `transport :stdio` or `transport :http, ...`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportSpec {
    Stdio,
    Http {
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bind: Option<String>,
        port: u16,
        port_setting: Option<String>,
        path: String,
        auth_setting: Option<String>,
        allowed_hosts: Vec<String>,
        tls_profile: TlsProfile,
    },
}

impl Default for TransportSpec {
    fn default() -> Self {
        TransportSpec::Stdio
    }
}

/// Validation constraints on a single `params` / `output` / `record` field.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct FieldConstraints {
    pub min: Option<String>,
    pub max: Option<String>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub pattern: Option<String>,
    pub enum_values: Option<Vec<String>>,
    pub min_items: Option<usize>,
    pub max_items: Option<usize>,
}

/// A single typed field inside a `params` / `output` / `record` block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldSpec {
    pub name: String,
    pub dsl_type: String,
    pub ty: Type,
    pub description: Option<String>,
    pub optional: bool,
    pub default: Option<String>,
    pub constraints: FieldConstraints,
    pub line: usize,
}

/// A named parameter, output, or record schema declared in an MCP server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParamsSpec {
    pub name: String,
    pub kind: String,
    pub fields: Vec<FieldSpec>,
    pub line: usize,
}

/// MCP tool annotations (read-only, destructive, idempotent, open-world hints).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ToolAnnotations {
    pub read_only: Option<bool>,
    pub destructive: Option<bool>,
    pub idempotent: Option<bool>,
    pub open_world: Option<bool>,
}

/// Lowered executable Rust expression plus inferred side-effect metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoweredSnippet {
    pub rust_code: String,
    pub return_ty: Type,
    pub fallible: bool,
    pub uses_async: bool,
    pub uses_context: bool,
    #[serde(default)]
    pub uses_elicit: bool,
    pub inferred_effects: Vec<Effect>,
    pub used_helpers: BTreeSet<String>,
    pub used_externs: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub used_settings: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub used_bindings: BTreeSet<String>,
}

impl Default for LoweredSnippet {
    fn default() -> Self {
        Self {
            rust_code: "String::new()".to_string(),
            return_ty: Type::string(),
            fallible: false,
            uses_async: false,
            uses_context: false,
            uses_elicit: false,
            inferred_effects: vec![Effect::Pure],
            used_helpers: BTreeSet::new(),
            used_externs: BTreeSet::new(),
            used_settings: BTreeSet::new(),
            used_bindings: BTreeSet::new(),
        }
    }
}

/// A callable MCP tool declared with `tool :name, ...`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub title: Option<String>,
    pub description: String,
    pub params: Option<String>,
    pub output: Option<String>,
    pub returns: Type,
    pub annotations: ToolAnnotations,
    #[serde(default)]
    pub task: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_poll_ms: Option<u64>,
    #[serde(default)]
    pub uses_elicit: bool,
    pub declared_effects: Option<Vec<Effect>>,
    pub effects: Vec<Effect>,
    pub body: LoweredSnippet,
    pub line: usize,
}

/// A static or templated MCP resource declared with `resource` or `resource_template`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceSpec {
    pub name: String,
    pub uri: String,
    pub is_template: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uri_vars: Vec<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audience: Vec<String>,
    pub declared_effects: Option<Vec<Effect>>,
    pub effects: Vec<Effect>,
    pub body: LoweredSnippet,
    pub line: usize,
}

/// A single message template inside a `prompt` block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromptMessageSpec {
    pub role: String,
    pub body: LoweredSnippet,
    pub line: usize,
}

/// An MCP prompt declared with `prompt :name, ...`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromptSpec {
    pub name: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub params: Option<String>,
    pub declared_effects: Option<Vec<Effect>>,
    pub effects: Vec<Effect>,
    pub messages: Vec<PromptMessageSpec>,
    pub line: usize,
}

/// Environment variable, secret, or runtime setting declared via `env` / `secret` / `setting`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvSpec {
    pub name: String,
    pub env_var: String,
    pub secret: bool,
    pub optional: bool,
    pub default: Option<String>,
    pub ty: Type,
    pub description: Option<String>,
    pub line: usize,
}

/// Pure or effectful helper function declared via `helper :name, ...`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelperSpec {
    pub name: String,
    pub param_names: Vec<String>,
    pub arg_types: Vec<Type>,
    pub return_ty: Type,
    pub declared_effects: Option<Vec<Effect>>,
    pub effects: Vec<Effect>,
    pub body: LoweredSnippet,
    pub line: usize,
}

/// External Rust function binding declared via `rust_fn :name, ...`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternFnSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_module: Option<String>,
    pub arg_types: Vec<Type>,
    pub return_ty: Type,
    pub fallible: bool,
    pub is_async: bool,
    pub effects: Vec<Effect>,
    pub line: usize,
}

/// External Rust source file included via `rust_file "path", as: :mod`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustFileSpec {
    pub path: String,
    pub module_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub line: usize,
}

/// External Cargo crate dependency declared via `rust_crate` or a binding's `crate`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CrateSpec {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub line: usize,
}

/// A single function parsed from `bindings/<name>.rb`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BindingFnSpec {
    pub name: String,
    pub param_names: Vec<String>,
    pub arg_types: Vec<Type>,
    pub return_ty: Type,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_expr: Option<String>,
    #[serde(default)]
    pub is_async: bool,
    #[serde(default)]
    pub fallible: bool,
    pub line: usize,
}

/// Parsed native binding module loaded via `use_bindings :name`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BindingSpec {
    pub name: String,
    pub module_name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crates: Vec<CrateSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub opaque_types: Vec<(String, String)>,
    pub fns: Vec<BindingFnSpec>,
}

/// Verification law or property test declared via `law :name, ...`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawSpec {
    pub name: String,
    pub forall: Option<String>,
    pub cases: u32,
    pub is_property: bool,
    pub target_effects: Vec<Effect>,
    pub line: usize,
}

/// Complete analyzed IR for a single `mcp "..." do ... end` compilation unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpIr {
    pub name: String,
    pub version: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub instructions: Option<String>,
    pub source: String,
    pub transport: TransportSpec,
    pub params: Vec<ParamsSpec>,
    pub tagged_enums: Vec<TaggedEnumSpec>,
    pub newtypes: Vec<NewtypeSpec>,
    pub tools: Vec<ToolSpec>,
    pub resources: Vec<ResourceSpec>,
    pub prompts: Vec<PromptSpec>,
    pub envs: Vec<EnvSpec>,
    pub helpers: Vec<HelperSpec>,
    pub externs: Vec<ExternFnSpec>,
    pub rust_items: Vec<String>,
    pub rust_files: Vec<RustFileSpec>,
    pub crates: Vec<CrateSpec>,
    pub bindings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings_specs: Vec<BindingSpec>,
    pub use_dsls: Vec<String>,
    pub laws: Vec<LawSpec>,
    pub resource_budget: Option<ResourceBudget>,
    pub options: SetOptions,
}

impl McpIr {
    /// Returns `true` when this MCP server emits a dedicated `src/tls.rs` module.
    pub fn uses_tls_module(&self) -> bool {
        matches!(
            self.transport,
            TransportSpec::Http { tls_profile, .. } if tls_profile.is_enabled()
        )
    }

    /// Returns the active `TlsProfile` (`TlsProfile::None` for stdio or plain HTTP).
    pub fn tls_profile(&self) -> TlsProfile {
        match self.transport {
            TransportSpec::Http { tls_profile, .. } => tls_profile,
            TransportSpec::Stdio => TlsProfile::None,
        }
    }

    pub fn find_params(&self, name: &str) -> Option<&ParamsSpec> {
        self.params.iter().find(|p| p.name == name)
    }

    pub fn find_setting(&self, name: &str) -> Option<&EnvSpec> {
        self.envs.iter().find(|e| e.name == name)
    }

    pub fn find_binding(&self, module_name: &str) -> Option<&BindingSpec> {
        self.bindings_specs
            .iter()
            .find(|b| b.module_name == module_name)
    }

    pub fn uses_elicit(&self) -> bool {
        self.tools
            .iter()
            .any(|t| t.uses_elicit || t.body.uses_elicit)
    }

    pub fn uses_tasks(&self) -> bool {
        self.tools.iter().any(|t| t.task)
    }
}
