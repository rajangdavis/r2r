use r2r_core::reflect::{Effect, ResourceBudget};
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::ScalarType;
use r2r_html::HtmlIr;
use r2r_hyper::HyperConfig;
use r2r_jobs::JobsIr;
use r2r_sql::SqlIr;
use r2r_tower::TowerLayerSpec;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Supported HTTP route methods in `r2r-axum`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
}

impl HttpMethod {
    pub fn from_dsl(name: &str) -> Option<Self> {
        match name {
            "get" => Some(Self::Get),
            "post" => Some(Self::Post),
            "put" => Some(Self::Put),
            "patch" => Some(Self::Patch),
            "delete" => Some(Self::Delete),
            "head" => Some(Self::Head),
            "options" => Some(Self::Options),
            _ => None,
        }
    }

    pub fn as_upper(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
        }
    }

    pub fn as_axum_fn(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Post => "post",
            Self::Put => "put",
            Self::Patch => "patch",
            Self::Delete => "delete",
            Self::Head => "head",
            Self::Options => "options",
        }
    }
}

/// Extraction source for a typed `params` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamSource {
    Query,
    Path,
    Form,
    Json,
    Header,
}

impl ParamSource {
    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "query" => Some(Self::Query),
            "path" => Some(Self::Path),
            "form" => Some(Self::Form),
            "json" | "body" => Some(Self::Json),
            "header" => Some(Self::Header),
            _ => None,
        }
    }

    pub fn as_dsl(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Path => "path",
            Self::Form => "form",
            Self::Json => "json",
            Self::Header => "header",
        }
    }
}

/// One typed field inside a `params :Name do ... end` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamFieldSpec {
    pub name: String,
    pub ty: ScalarType,
    pub source: ParamSource,
    pub optional: bool,
    pub min: Option<String>,
    pub max: Option<String>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub pattern: Option<String>,
    pub default: Option<String>,
    pub line: usize,
}

impl ParamFieldSpec {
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

/// Typed HTTP parameter bundle declared via `params :Name do ... end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamsSpec {
    pub name: String,
    pub fields: Vec<ParamFieldSpec>,
    pub line: usize,
}

impl ParamsSpec {
    pub fn contains_f64(&self) -> bool {
        self.fields.iter().any(|f| f.ty == ScalarType::F64)
    }

    pub fn path_field_names(&self) -> Vec<&str> {
        self.fields
            .iter()
            .filter(|f| f.source == ParamSource::Path)
            .map(|f| f.name.as_str())
            .collect()
    }
}

/// HTTP route declaration (`get`, `post`, `put`, `patch`, `delete`, `head`, `options`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSpec {
    pub method: HttpMethod,
    pub path: String,
    pub params: Option<String>,
    pub description: Option<String>,
    pub body_source: String,
    pub declared_effects: Option<Vec<Effect>>,
    pub inferred_effects: Vec<Effect>,
    pub renders_view: Option<String>,
    pub line: usize,
}

impl RouteSpec {
    /// Extract `:param` path segment names from the route path.
    pub fn path_params(&self) -> Vec<String> {
        self.path
            .split('/')
            .filter_map(|seg| {
                seg.strip_prefix(':')
                    .or_else(|| seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            })
            .collect()
    }

    /// Deterministic Rust handler identifier for this route.
    pub fn handler_name(&self, idx: usize) -> String {
        let mut slug = String::new();
        for ch in self.path.chars() {
            if ch.is_ascii_alphanumeric() {
                slug.push(ch.to_ascii_lowercase());
            } else if !slug.ends_with('_') {
                slug.push('_');
            }
        }
        let trimmed = slug.trim_matches('_');
        if trimmed.is_empty() {
            format!("handle_{}_root_{idx}", self.method.as_axum_fn())
        } else {
            format!("handle_{}_{trimmed}_{idx}", self.method.as_axum_fn())
        }
    }
}

/// Static asset directory mount (`static "/assets", dir: "public", ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticSpec {
    pub mount: String,
    pub dir: String,
    pub digest: bool,
    pub max_age: Option<u64>,
    pub line: usize,
}

/// One hydrated static asset entry emitted for a `static` mount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticAssetEntry {
    pub mount_idx: usize,
    pub url_rel: String,
    pub disk_rel: String,
    pub content_type: String,
}

/// Single-file HTTP endpoint (`serve_file "/source/app.rbst", from: "config/application.rbst"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServeFileSpec {
    pub path: String,
    pub from: String,
    pub line: usize,
}

/// Compile-time embedded file (`file "config/application.rbst", as: :app_source`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedFileSpec {
    pub path: String,
    pub as_name: String,
    #[serde(default)]
    pub content: Option<String>,
    pub line: usize,
}

/// Subprocess external command helper (`cmd_fn :nap, program: "sleep", ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmdFnSpec {
    pub name: String,
    pub program: String,
    pub argv: Vec<String>,
    pub args: Vec<(String, ScalarType)>,
    pub returns: ScalarType,
    pub line: usize,
}

/// External Rust crate dependency escape (`rust_crate "tokio-rustls", "0.26", ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustCrateSpec {
    pub name: String,
    pub version: String,
    pub default_features: Option<bool>,
    pub features: Vec<String>,
    pub line: usize,
}

/// External Rust source module escape (`rust_file "rust/tls_listener.rs", as: :tls`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustFileSpec {
    pub path: String,
    pub as_name: String,
    pub line: usize,
}

/// Full composed Axum web application IR embedding all 5 sibling compiler IRs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AxumIr {
    pub name: String,
    pub version: String,
    pub source: String,
    pub root_keyword: String,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub force_ssl: bool,
    pub hyper: HyperConfig,
    pub layers: Vec<TowerLayerSpec>,
    pub sql: SqlIr,
    pub html: HtmlIr,
    pub jobs: JobsIr,
    pub params: Vec<ParamsSpec>,
    pub routes: Vec<RouteSpec>,
    #[serde(default)]
    pub not_found: Option<RouteSpec>,
    pub statics: Vec<StaticSpec>,
    #[serde(default)]
    pub static_assets: Vec<StaticAssetEntry>,
    #[serde(skip)]
    pub emitted_binaries: BTreeMap<String, Vec<u8>>,
    pub serve_files: Vec<ServeFileSpec>,
    pub embedded_files: Vec<EmbeddedFileSpec>,
    pub use_dsls: Vec<String>,
    pub cmd_fns: Vec<CmdFnSpec>,
    pub rust_crates: Vec<RustCrateSpec>,
    pub rust_files: Vec<RustFileSpec>,
    pub tagged_enums: Vec<TaggedEnumSpec>,
    pub newtypes: Vec<NewtypeSpec>,
    pub resource_budget: Option<ResourceBudget>,
}

impl AxumIr {
    pub fn has_tls(&self) -> bool {
        self.hyper.tls_profile().is_enabled()
    }

    pub fn has_layers(&self) -> bool {
        !self.layers.is_empty() || self.force_ssl
    }

    pub fn has_sql(&self) -> bool {
        self.sql.database.is_some()
            || self.sql.migrations.is_some()
            || !self.sql.records.is_empty()
            || !self.sql.queries.is_empty()
            || !self.sql.executes.is_empty()
    }

    pub fn has_views(&self) -> bool {
        !self.html.layouts.is_empty()
            || !self.html.partials.is_empty()
            || !self.html.views.is_empty()
            || self.html.options.views_dir.is_some()
    }

    pub fn has_inline_views(&self) -> bool {
        !self.html.layouts.is_empty()
            || !self.html.partials.is_empty()
            || !self.html.views.is_empty()
    }

    pub fn has_jobs(&self) -> bool {
        !self.jobs.jobs.is_empty() || !self.jobs.mailers.is_empty()
    }

    pub fn find_params(&self, name: &str) -> Option<&ParamsSpec> {
        self.params.iter().find(|p| p.name == name)
    }
}
