use r2r_core::packs::PackManifest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Supported input and output types for declarative services, interactors, and organizers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceType {
    String,
    I64,
    F64,
    Bool,
    Json,
}

impl ServiceType {
    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "string" | "str" | "text" => Some(Self::String),
            "i64" | "int" | "integer" => Some(Self::I64),
            "f64" | "float" | "decimal" => Some(Self::F64),
            "bool" | "boolean" => Some(Self::Bool),
            "json" | "value" | "object" | "hash" => Some(Self::Json),
            _ => None,
        }
    }

    pub fn as_dsl(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::I64 => "i64",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::Json => "json",
        }
    }

    pub fn as_rust(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::I64 => "i64",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::Json => "serde_json::Value",
        }
    }

    pub fn is_copy(self) -> bool {
        matches!(self, Self::I64 | Self::F64 | Self::Bool)
    }

    pub fn default_rust_expr(self) -> &'static str {
        match self {
            Self::String => "String::new()",
            Self::I64 => "0i64",
            Self::F64 => "0.0f64",
            Self::Bool => "false",
            Self::Json => "serde_json::Value::Null",
        }
    }
}

/// Kind of declarative business-logic unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    Service,
    Interactor,
    Organizer,
}

impl ServiceKind {
    pub fn as_dsl(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Interactor => "interactor",
            Self::Organizer => "organizer",
        }
    }
}

/// One typed input parameter of a service, interactor, or organizer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceFieldSpec {
    pub name: String,
    pub ty: ServiceType,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub default: Option<String>,
    pub line: usize,
}

impl ServiceFieldSpec {
    pub fn rust_type(&self) -> String {
        if self.optional {
            format!("Option<{}>", self.ty.as_rust())
        } else {
            self.ty.as_rust().to_string()
        }
    }

    pub fn dsl_type(&self) -> String {
        if self.optional {
            format!("{}?", self.ty.as_dsl())
        } else {
            self.ty.as_dsl().to_string()
        }
    }
}

/// Declarative `service`, `interactor`, or `organizer` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub name: String,
    pub kind: ServiceKind,
    #[serde(default)]
    pub pack: Option<String>,
    #[serde(default)]
    pub inputs: Vec<ServiceFieldSpec>,
    pub output: ServiceType,
    #[serde(default)]
    pub transactional: bool,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default)]
    pub body_source: String,
    pub line: usize,
}

impl ServiceSpec {
    /// Rust struct prefix (e.g. `CreateInvoice` or `Billing::CreateInvoice` -> `BillingCreateInvoice`).
    pub fn rust_ident(&self) -> String {
        let mut out = String::with_capacity(self.name.len() + 4);
        for part in self.name.split("::") {
            for seg in part.split('_').filter(|s| !s.is_empty()) {
                let mut chars = seg.chars();
                if let Some(first) = chars.next() {
                    out.push(first.to_ascii_uppercase());
                    for ch in chars {
                        if ch.is_ascii_alphanumeric() {
                            out.push(ch);
                        }
                    }
                }
            }
        }
        if out.is_empty() {
            "Service".to_string()
        } else {
            out
        }
    }

    /// Rust input struct name (`<Name>Input`).
    pub fn input_struct_name(&self) -> String {
        format!("{}Input", self.rust_ident())
    }

    /// Rust async function name (`<snake_name>`).
    pub fn fn_name(&self) -> String {
        let mut out = String::with_capacity(self.name.len() + 8);
        let mut prev_sep = true;
        for ch in self.name.chars() {
            if ch == ':' || ch == '-' || ch == '/' {
                if !prev_sep && !out.ends_with('_') {
                    out.push('_');
                }
                prev_sep = true;
            } else if ch.is_ascii_uppercase() {
                if !prev_sep && !out.is_empty() && !out.ends_with('_') {
                    out.push('_');
                }
                out.push(ch.to_ascii_lowercase());
                prev_sep = false;
            } else if ch.is_ascii_alphanumeric() || ch == '_' {
                out.push(ch.to_ascii_lowercase());
                prev_sep = ch == '_';
            }
        }
        let trimmed = out.trim_matches('_').to_string();
        if trimmed.is_empty() {
            "run_service".to_string()
        } else {
            trimmed
        }
    }
}

/// Declarative `mount :pack_name, at: "/prefix"` directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackMountSpec {
    pub pack: String,
    pub at: String,
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    pub line: usize,
}

/// Pack manifests, mounts, services, and declaration-to-pack ownership maps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacksConfig {
    #[serde(default)]
    pub packs: Vec<PackManifest>,
    #[serde(default)]
    pub mounts: Vec<PackMountSpec>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
    #[serde(default)]
    pub route_packs: BTreeMap<usize, String>,
    #[serde(skip)]
    pub pending_route_packs: BTreeMap<usize, String>,
    #[serde(default)]
    pub controller_packs: BTreeMap<String, String>,
    #[serde(default)]
    pub model_packs: BTreeMap<String, String>,
    #[serde(default)]
    pub query_packs: BTreeMap<String, String>,
    #[serde(default)]
    pub execute_packs: BTreeMap<String, String>,
    #[serde(skip)]
    pub use_dsl_packs: BTreeMap<String, String>,
}

impl PacksConfig {
    pub fn find_pack(&self, name: &str) -> Option<&PackManifest> {
        self.packs.iter().find(|p| p.name == name)
    }

    pub fn route_pack(&self, idx: usize) -> Option<&str> {
        self.route_packs.get(&idx).map(String::as_str)
    }

    /// Resolve a service by bare name or `Pack::ServiceName`, preferring `caller_pack`.
    pub fn find_service(&self, caller_pack: Option<&str>, raw: &str) -> Option<&ServiceSpec> {
        if let Some((pfx, bare)) = raw.split_once("::") {
            if let Some(svc) = self.services.iter().find(|s| {
                s.name == raw
                    || (s.name == bare
                        && s.pack.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(pfx)))
            }) {
                return Some(svc);
            }
        }
        if let Some(cp) = caller_pack {
            if let Some(svc) = self
                .services
                .iter()
                .find(|s| s.name == raw && s.pack.as_deref() == Some(cp))
            {
                return Some(svc);
            }
        }
        self.services.iter().find(|s| s.name == raw)
    }
}
