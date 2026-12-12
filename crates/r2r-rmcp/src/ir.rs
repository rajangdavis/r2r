use crate::ir_auth::{McpAuthSpec, ToolAuthGuard};
use r2r_core::reflect::{Effect, ResourceBudget};
use r2r_core::type_defs::{ModuleSpec, NewtypeSpec, StructImplSpec, StructSpec, TaggedEnumSpec};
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
        /// Optional auth-gated Server-Sent Events route (e.g. `"/events"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        events_route: Option<String>,
        /// Rust handler path for `events_route` (e.g. `"sse_mod::events"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        events_handler: Option<String>,
        /// Opt-in HTTP response gzip compression (`compression: :gzip`).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        compression: bool,
    },
}

impl Default for TransportSpec {
    fn default() -> Self {
        TransportSpec::Stdio
    }
}

/// Declarative auth-gated Server-Sent Events stream (`event_stream "/events", ring: 1024, keepalive_secs: 15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventStreamSpec {
    pub route: String,
    pub ring: usize,
    pub keepalive_secs: u64,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<String>,
    #[serde(default, skip_serializing_if = "ToolAuthGuard::is_empty")]
    pub auth_guard: ToolAuthGuard,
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

/// Declarative zero-trust external command specification (`command :name do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub name: String,
    pub bin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin_env: Option<String>,
    pub env_clear: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass_env: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_env: Vec<(String, String)>,
    pub max_stdout_bytes: u64,
    pub max_stderr_bytes: u64,
    pub default_timeout_secs: u64,
    pub max_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<usize>,
    pub line: usize,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structs: Vec<StructSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<ModuleSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub struct_impls: Vec<StructImplSpec>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<McpAuthSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<r2r_otel::dsl::OtelConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packs: Vec<r2r_core::packs::PackManifest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pack_symbols: Vec<r2r_core::packs::PackSymbol>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pack_accesses: Vec<r2r_core::packs::PackAccess>,
    /// Declarative SQL surface (database, schema, record, query, execute).
    #[serde(default = "empty_sql_ir", skip_serializing_if = "sql_ir_is_empty")]
    pub sql: r2r_sql::SqlIr,
    /// Regex literals interned from tool/resource/prompt bodies, in deterministic order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_regexes: Vec<(String, String)>,
    /// Compile-time `embed_file "path", as: :sym` assets.
    #[serde(skip)]
    pub embedded_files: Vec<r2r_core::EmbeddedFileSpec>,
    /// Deterministic set of pure-`.rbst` stdlib runtime helper tags requested by lowered bodies.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub stdlib_runtime: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub checked_ops: BTreeSet<String>,
    /// True when any lowered body invokes `Sqlite.*` runtime helpers.
    #[serde(default)]
    pub uses_sqlite_runtime: bool,
    /// Declarative zero-trust external commands (`command :name do ... end`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<CommandSpec>,
    /// Optional declarative Server-Sent Events stream (`event_stream "/events", ...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_stream: Option<EventStreamSpec>,
    pub options: SetOptions,
}

/// Default empty SQL IR used when an MCP server declares no database surface.
fn empty_sql_ir() -> r2r_sql::SqlIr {
    r2r_sql::SqlIr::empty(String::new(), String::new(), String::new())
}

fn sql_ir_is_empty(sql: &r2r_sql::SqlIr) -> bool {
    sql.database.is_none()
        && sql.schema.is_none()
        && sql.schema_path.is_none()
        && sql.migrations.is_none()
        && sql.records.is_empty()
        && sql.queries.is_empty()
        && sql.executes.is_empty()
        && sql.tagged_enums.is_empty()
        && sql.newtypes.is_empty()
}

impl McpIr {
    /// Returns true when this MCP server declares a database and emits src/db.rs.
    pub fn has_sql(&self) -> bool {
        self.sql.database.is_some()
    }

    /// Returns `true` when this MCP server emits a dedicated `src/auth.rs` module.
    pub fn uses_auth_module(&self) -> bool {
        self.auth.is_some()
    }

    /// Returns `true` when `telemetry :otel, ...` is enabled on this MCP server.
    pub fn has_telemetry(&self) -> bool {
        self.telemetry.is_some()
    }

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

    /// Returns `true` when HTTP transport enables gzip response compression.
    pub fn http_compression(&self) -> bool {
        matches!(self.transport, TransportSpec::Http { compression: true, .. })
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

    /// Returns `true` when this MCP server declares at least one `command :name`.
    pub fn uses_commands(&self) -> bool {
        !self.commands.is_empty()
    }

    /// Lookup a declared `command :name` by name.
    pub fn find_command(&self, name: &str) -> Option<&CommandSpec> {
        self.commands.iter().find(|c| c.name == name)
    }

    /// Returns `true` when a declarative `event_stream` is configured.
    pub fn has_event_stream(&self) -> bool {
        self.event_stream.is_some()
    }

    /// Returns the effective SSE events route, preferring declarative `event_stream`
    /// over legacy `transport :http, events_route: ...`.
    pub fn effective_events_route(&self) -> Option<&str> {
        if let Some(ref es) = self.event_stream {
            return Some(es.route.as_str());
        }
        match &self.transport {
            TransportSpec::Http { events_route, .. } => events_route.as_deref(),
            TransportSpec::Stdio => None,
        }
    }
}
