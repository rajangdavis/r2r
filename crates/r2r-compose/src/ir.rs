use r2r_core::{CompileError, Effect, ReflectionTable};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Supported scalar and list field types on composition shapes and contracts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractType {
    #[default]
    String,
    I32,
    I64,
    F64,
    Bool,
    StringList,
    I64List,
    F64List,
}

impl ContractType {
    pub const ALL_NAMES: &'static [&'static str] = &[
        "string", "i32", "i64", "f64", "bool", "string_list", "i64_list", "f64_list",
    ];

    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "string" | "String" => Some(Self::String),
            "i32" => Some(Self::I32),
            "i64" | "u64" | "u32" => Some(Self::I64),
            "f64" | "f32" => Some(Self::F64),
            "bool" => Some(Self::Bool),
            "string_list" | "Vec<String>" => Some(Self::StringList),
            "i64_list" | "Vec<i64>" => Some(Self::I64List),
            "f64_list" | "Vec<f64>" => Some(Self::F64List),
            _ => None,
        }
    }

    pub fn from_strict_dsl(s: &str) -> Option<Self> {
        match s {
            "string" => Some(Self::String),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "f64" => Some(Self::F64),
            "bool" => Some(Self::Bool),
            "string_list" => Some(Self::StringList),
            "i64_list" => Some(Self::I64List),
            "f64_list" => Some(Self::F64List),
            _ => None,
        }
    }

    pub const fn as_dsl(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::StringList => "string_list",
            Self::I64List => "i64_list",
            Self::F64List => "f64_list",
        }
    }

    pub const fn rust_type(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::StringList => "Vec<String>",
            Self::I64List => "Vec<i64>",
            Self::F64List => "Vec<f64>",
        }
    }
}

/// One typed field in a shape or contract operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShapeField {
    pub name: String,
    pub ty: ContractType,
    pub optional: bool,
    pub line: usize,
}

impl ShapeField {
    pub fn new(name: impl Into<String>, ty: ContractType) -> Self {
        Self { name: name.into(), ty, optional: false, line: 1 }
    }
    pub fn optional(mut self) -> Self { self.optional = true; self }
    pub fn at_line(mut self, line: usize) -> Self { self.line = line; self }
}

/// Named structural shape declared inline or via an external shapes file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShapeSpec {
    pub name: String,
    pub fields: Vec<ShapeField>,
    pub source: String,
    pub line: usize,
}

impl ShapeSpec {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), ..Self::default() }
    }
    pub fn with_field(mut self, field: ShapeField) -> Self {
        self.fields.push(field);
        self
    }
}

/// Operation declared inside an external contract part or extracted from a part file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractOp {
    pub name: String,
    pub about: Option<String>,
    pub input: Vec<ShapeField>,
    pub takes_shape: Option<String>,
    pub output: Option<String>,
    pub effects: Vec<Effect>,
    pub source: String,
    pub line: usize,
}

impl ContractOp {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), effects: vec![Effect::Pure], ..Self::default() }
    }
    pub fn with_field(mut self, field: ShapeField) -> Self { self.input.push(field); self }
    pub fn with_takes(mut self, shape: impl Into<String>) -> Self { self.takes_shape = Some(shape.into()); self }
    pub fn with_output(mut self, output: impl Into<String>) -> Self { self.output = Some(output.into()); self }
    pub fn with_effects(mut self, effects: Vec<Effect>) -> Self { self.effects = effects; self }
}

/// Kind of part participating in a composition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartKind {
    DomainFile { file: String, resolved_path: String, dsl: String, crate_name: Option<String> },
    Contract { operations: Vec<ContractOp> },
    Program { command: Vec<String> },
}

impl Default for PartKind {
    fn default() -> Self {
        Self::Contract { operations: Vec::new() }
    }
}

/// Declared part entry in a compose file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartSpec {
    pub name: String,
    pub kind: PartKind,
    #[serde(default)]
    pub optional: bool,
    pub line: usize,
}

impl PartSpec {
    pub fn domain_file(
        name: impl Into<String>,
        file: impl Into<String>,
        resolved_path: impl Into<String>,
        dsl: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            kind: PartKind::DomainFile {
                file: file.into(),
                resolved_path: resolved_path.into(),
                dsl: dsl.into(),
                crate_name: None,
            },
            optional: false,
            line: 1,
        }
    }
    pub fn contract(name: impl Into<String>, operations: Vec<ContractOp>) -> Self {
        Self { name: name.into(), kind: PartKind::Contract { operations }, optional: false, line: 1 }
    }
    pub fn program(name: impl Into<String>, command: Vec<String>) -> Self {
        Self { name: name.into(), kind: PartKind::Program { command }, optional: false, line: 1 }
    }
    pub fn optional(mut self, optional: bool) -> Self { self.optional = optional; self }
    pub fn is_contract(&self) -> bool { matches!(self.kind, PartKind::Contract { .. }) }
    pub fn is_program(&self) -> bool { matches!(self.kind, PartKind::Program { .. }) }
    pub fn dsl(&self) -> Option<&str> {
        match &self.kind { PartKind::DomainFile { dsl, .. } => Some(normalize_dsl(dsl.as_str())), _ => None }
    }
    pub fn resolved_path(&self) -> Option<&str> {
        match &self.kind { PartKind::DomainFile { resolved_path, .. } => Some(resolved_path.as_str()), _ => None }
    }
}

/// Transport linking consumer(s) to provider(s).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    #[default]
    Mcp,
    Lsp,
    Direct,
}

impl Transport {
    pub fn from_dsl(s: &str) -> Option<Self> {
        match s { "mcp" => Some(Self::Mcp), "lsp" => Some(Self::Lsp), "direct" => Some(Self::Direct), _ => None }
    }
    pub const fn as_dsl(self) -> &'static str {
        match self { Self::Mcp => "mcp", Self::Lsp => "lsp", Self::Direct => "direct" }
    }
}

/// Resolution action inside a connect block (rename or hide).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolveAction {
    Rename(String),
    #[default]
    Hide,
}

/// Operation resolution directive inside a connect block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveSpec {
    pub op: String,
    pub from: String,
    pub action: ResolveAction,
    pub line: usize,
}

impl ResolveSpec {
    pub fn rename(op: impl Into<String>, from: impl Into<String>, as_name: impl Into<String>) -> Self {
        Self { op: op.into(), from: from.into(), action: ResolveAction::Rename(as_name.into()), line: 1 }
    }
    pub fn hide(op: impl Into<String>, from: impl Into<String>) -> Self {
        Self { op: op.into(), from: from.into(), action: ResolveAction::Hide, line: 1 }
    }
}

/// Operation contract check (takes / gives / effects) inside a connect block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakesCheck {
    pub op: String,
    pub takes: Option<String>,
    pub gives: Option<String>,
    pub effects: Option<Vec<Effect>>,
    pub line: usize,
}

impl TakesCheck {
    pub fn new(op: impl Into<String>) -> Self { Self { op: op.into(), ..Self::default() } }
    pub fn with_takes(mut self, shape: impl Into<String>) -> Self { self.takes = Some(shape.into()); self }
    pub fn with_gives(mut self, ret: impl Into<String>) -> Self { self.gives = Some(ret.into()); self }
    pub fn with_effects(mut self, effects: Vec<Effect>) -> Self { self.effects = Some(effects); self }
}

/// Connection edge specification inside output.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectSpec {
    pub consumers: Vec<String>,
    pub providers: Vec<String>,
    pub over: Transport,
    pub resolves: Vec<ResolveSpec>,
    pub takes: Vec<TakesCheck>,
    pub line: usize,
}

impl ConnectSpec {
    pub fn new(consumers: Vec<String>, providers: Vec<String>, over: Transport) -> Self {
        Self { consumers, providers, over, ..Self::default() }
    }
    pub fn with_resolve(mut self, resolve: ResolveSpec) -> Self { self.resolves.push(resolve); self }
    pub fn with_takes(mut self, check: TakesCheck) -> Self { self.takes.push(check); self }
}

/// Binary output configuration block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputSpec {
    pub kind: String,
    pub serves: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub serve_aliases: BTreeMap<String, String>,
    pub entry: Option<String>,
    pub connects: Vec<ConnectSpec>,
    pub line: usize,
}

/// Declared pack boundary and optional Cargo workspace member settings inside `compose`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposePackSpec {
    pub manifest: r2r_core::packs::PackManifest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
    #[serde(default)]
    pub workspace: bool,
}

/// Scalar domain supported by executable composition property laws.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LawScalar {
    I64,
    Bool,
}

impl LawScalar {
    pub const fn rust_type(self) -> &'static str {
        match self {
            Self::I64 => "i64",
            Self::Bool => "bool",
        }
    }
    pub const fn as_dsl(self) -> &'static str {
        match self {
            Self::I64 => "i64",
            Self::Bool => "bool",
        }
    }
}

/// Inclusive or exclusive integer sampling range for a forall binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawRange {
    pub start: i64,
    pub end: i64,
    pub inclusive: bool,
}

impl LawRange {
    /// Number of distinct integer values covered by this range (always >= 1).
    pub fn span(self) -> u64 {
        let width = i128::from(self.end) - i128::from(self.start);
        let count = if self.inclusive { width + 1 } else { width };
        u64::try_from(count.max(1)).unwrap_or(u64::MAX)
    }
}

/// One forall binding in a property law.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawForall {
    pub name: String,
    pub scalar: LawScalar,
    pub range: Option<LawRange>,
    pub line: usize,
}

/// Declarative structural assertion inside a law block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LawAssertionKind {
    RequireAcyclic { over: Transport },
    RequirePure { over: Transport },
    ForbidExternal,
    RequireDirect { consumer: String, provider: String, ops: Vec<String> },
    SharedProvider { provider: String, consumers: Vec<String>, over: Transport },
    RequireOptional { part: String },
}

/// Structural law assertion with its source line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawAssertion {
    pub kind: LawAssertionKind,
    pub line: usize,
}

/// Executable cross-boundary property body (forall bindings + assertion expression).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyLaw {
    pub foralls: Vec<LawForall>,
    pub expr: String,
    pub line: usize,
}

/// Declarative structural law or executable property law.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawSpec {
    pub name: String,
    pub line: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cases: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assertions: Vec<LawAssertion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub property: Option<PropertyLaw>,
}

/// Top-level parsed IR for a compose unit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeIr {
    pub name: String,
    pub path: String,
    pub source: String,
    pub parts: Vec<PartSpec>,
    pub shapes: BTreeMap<String, ShapeSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packs: Vec<ComposePackSpec>,
    #[serde(default)]
    pub packs_workspace: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub laws: Vec<LawSpec>,
    #[serde(default)]
    pub pure_dsl: bool,
    pub output: OutputSpec,
    pub line: usize,
}

impl ComposeIr {
    pub fn part(&self, name: &str) -> Option<&PartSpec> {
        self.parts.iter().find(|p| p.name == name)
    }
}

/// Optional CLI/env configuration flag exposed by a served part.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServeFlag {
    pub flag: String,
    pub env: Option<String>,
    pub default: Option<String>,
}

impl ServeFlag {
    pub fn new(flag: impl Into<String>) -> Self { Self { flag: flag.into(), ..Self::default() } }
}

/// Compiled Rust artifact returned by a PartProvider for one domain part.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartArtifact {
    pub module_rs: String,
    pub extra_files: BTreeMap<String, String>,
    pub deps: BTreeMap<String, String>,
    pub dev_deps: BTreeMap<String, String>,
    #[serde(default)]
    pub features: BTreeMap<String, Vec<String>>,
    pub assets: BTreeMap<String, String>,
    #[serde(default)]
    pub binary_assets: BTreeMap<String, Vec<u8>>,
    pub entry_fn: String,
    pub entry_from_fn: Option<String>,
    pub entry_async: bool,
    pub main_thread: bool,
    pub serves: bool,
    pub serve_flag: Option<ServeFlag>,
}

impl PartArtifact {
    pub fn new(module_rs: impl Into<String>) -> Self {
        Self { module_rs: module_rs.into(), entry_fn: "run".to_string(), ..Self::default() }
    }
}

/// Compiled MCP client module and required Cargo dependencies returned by a PartProvider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpClientArtifact {
    pub source: String,
    pub default_addr: Option<String>,
    pub deps: BTreeMap<String, String>,
}

/// Cycle-free seam allowing orchestrators to supply compiled part artifacts.
pub trait PartProvider: Send + Sync {
    fn compile_part(
        &self,
        part: &PartSpec,
        resolved_path: &str,
        source: &str,
    ) -> Result<Option<PartArtifact>, CompileError>;

    /// Optional hook receiving validated outgoing transport links (`over: :mcp`, `over: :lsp`, and `over: :direct`) for this consumer part.
    fn compile_part_with_links(
        &self,
        part: &PartSpec,
        resolved_path: &str,
        source: &str,
        _links: &[crate::analyzer::AnalyzedLink],
    ) -> Result<Option<PartArtifact>, CompileError> {
        self.compile_part(part, resolved_path, source)
    }

    /// Optional hook returning a real typed MCP client module for a provider part.
    fn compile_mcp_client(
        &self,
        _provider_part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
        _bin_name: &str,
    ) -> Result<Option<McpClientArtifact>, CompileError> {
        Ok(None)
    }

    /// Optional hook returning the domain-neutral reflection table for a part.
    ///
    /// `r2r-compose` uses this to enforce transitive `set :rust, :none` across
    /// every composed part (rust items, externs, and external crate escapes).
    fn part_reflection(
        &self,
        _part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
    ) -> Result<Option<ReflectionTable>, CompileError> {
        Ok(None)
    }
}

/// Default provider used by ComposeDomain::standalone(); emits valid stub modules.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPartProvider;

impl PartProvider for NoopPartProvider {
    fn compile_part(
        &self,
        _part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
    ) -> Result<Option<PartArtifact>, CompileError> {
        Ok(None)
    }
}

/// Normalize DSL aliases (`:axum` -> `"web"`, `:rmcp` -> `"mcp"`) to canonical compose DSL names.
pub fn normalize_dsl(dsl: &str) -> &str {
    match dsl {
        "axum" => "web",
        "rmcp" => "mcp",
        "model" | "r2r-slm" | "slm_dsl" => "slm",
        other => other,
    }
}

pub fn is_valid_crate_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else { return false };
    first.is_ascii_lowercase()
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else { return false };
    first.is_ascii_lowercase()
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

pub fn is_valid_shape_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else { return false };
    first.is_ascii_alphabetic() && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn to_pascal_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut cap_next = true;
    for c in s.chars() {
        if c == '_' || c == '-' {
            cap_next = true;
        } else if cap_next {
            out.push(c.to_ascii_uppercase());
            cap_next = false;
        } else {
            out.push(c);
        }
    }
    out
}

pub fn to_upper_snake(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .collect()
}
