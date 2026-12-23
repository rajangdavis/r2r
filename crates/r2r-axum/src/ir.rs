pub use crate::ir_assets::*;
pub use crate::ir_auth::*;
pub use crate::ir_port::*;
pub use crate::ir_controllers::*;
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
    Multipart,
    Json,
    Header,
}

impl ParamSource {
    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "query" => Some(Self::Query),
            "path" => Some(Self::Path),
            "form" => Some(Self::Form),
            "multipart" => Some(Self::Multipart),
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
            Self::Multipart => "multipart",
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
    #[serde(default)]
    pub is_upload: bool,
    pub min: Option<String>,
    pub max: Option<String>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub pattern: Option<String>,
    pub default: Option<String>,
    #[serde(default)]
    pub list: bool,
    #[serde(default)]
    pub wire_name: Option<String>,
    pub line: usize,
}

impl ParamFieldSpec {
    pub fn rust_type(&self) -> String {
        let base = if self.is_upload { "crate::web_runtime::UploadedFile".to_string() } else if self.list { format!("Vec<{}>", self.ty.as_rust()) } else { self.ty.as_rust().to_string() };
        if self.optional { format!("Option<{base}>") } else { base }
    }

    pub fn dsl_type(&self) -> String {
        let base = if self.is_upload { "upload" } else { self.ty.as_dsl() };
        if self.optional {
            format!("{base}?")
        } else {
            base.to_string()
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
    #[serde(default)]
    pub auth_guard: RouteAuthGuard,
    #[serde(default)]
    pub cache: crate::ir_cp5c::RouteCache,
    #[serde(default)]
    pub skip_actions: Vec<String>,
    #[serde(default)]
    pub controller: Option<String>,
    pub line: usize,
}

impl RouteSpec {
    /// Extract path parameter names (`:param`, `*rest`, `{param}`, `{*rest}`, or prefix `@:param`).
    pub fn path_params(&self) -> Vec<String> {
        self.path
            .split('/')
            .filter_map(|seg| {
                if let Some(p) = seg.strip_prefix(':').or_else(|| seg.strip_prefix('*')).filter(|s| !s.is_empty()) {
                    return Some(p.to_string());
                }
                if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    let p = inner.strip_prefix('*').unwrap_or(inner);
                    return (!p.is_empty()).then(|| p.to_string());
                }
                let (pre, p) = seg.split_once(':')?;
                let non_alnum = !pre.is_empty() && !pre.chars().last().unwrap_or('a').is_ascii_alphanumeric();
                (non_alnum && !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then(|| p.to_string())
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

/// Application environment setting (`setting :secret_key, env: "SECRET_KEY_BASE", secret: true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingSpec {
    pub name: String,
    pub env: String,
    pub secret: bool,
    pub default: Option<String>,
    pub optional: bool,
    pub ty: ScalarType,
    pub line: usize,
}

/// Cookie signing/encryption wire format (`cookies format: ...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CookieFormat {
    #[default]
    Hmac,
    Rails,
    Rails7,
    Encrypted,
}

/// Signed/encrypted cookies configuration (`cookies secret: :secret_key`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookiesSpec {
    pub secret_setting: Option<String>,
    pub secret_env: Option<String>,
    #[serde(default)]
    pub format: CookieFormat,
    pub line: usize,
}

/// Cookie-backed session store configuration (`session cookie: :_sokuryu_session, ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSpec {
    pub cookie_name: String,
    pub encrypted: bool,
    pub http_only: bool,
    pub same_site: String,
    pub secure: bool,
    pub max_age: Option<u64>,
    pub line: usize,
}

impl Default for SessionSpec {
    fn default() -> Self {
        Self {
            cookie_name: "_sokuryu_session".to_string(),
            encrypted: true,
            http_only: true,
            same_site: "Lax".to_string(),
            secure: false,
            max_age: None,
            line: 1,
        }
    }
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
    #[serde(default)]
    pub settings: Vec<SettingSpec>,
    #[serde(default)]
    pub cookies: Option<CookiesSpec>,
    #[serde(default)]
    pub session: Option<SessionSpec>,
    #[serde(default)]
    pub flash: Option<FlashSpec>,
    #[serde(default)]
    pub auth: Option<AuthSpec>,
    #[serde(default)]
    pub credentials: Option<CredentialsSpec>,
    #[serde(default)]
    pub format_extensions: bool,
    #[serde(default)]
    pub max_upload_bytes: Option<usize>,
    #[serde(default)]
    pub controllers: Vec<ControllerSpec>,
    #[serde(default)]
    pub path_helpers: Vec<PathHelperSpec>,
    #[serde(default)]
    pub proxy_fallback: Option<crate::ir_port::ProxyFallbackSpec>,
    #[serde(default)]
    pub legacy_session: Option<crate::ir_port::LegacySessionSpec>,
    #[serde(default)]
    pub t6: crate::ir_t6::T6Config,
    #[serde(default)]
    pub t7c: crate::ir_t7c::T7cConfig,
    #[serde(default)]
    pub cp5c: crate::ir_cp5c::Cp5cConfig,
    #[serde(default)]
    pub packs_cfg: crate::ir_packs::PacksConfig,
    #[serde(default)]
    pub sanitizers: Vec<crate::ir_sanitizer::SanitizerSpec>,
    #[serde(default)]
    pub cable: Option<crate::ir_cable::CableSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_cable_channels: Vec<crate::ir_cable::CableChannelSpec>,
    #[serde(default)]
    pub turbo_frame_layout: Option<String>,
    #[serde(skip)]
    pub pending_routes: Vec<PendingControllerRoute>,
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
            || self.sql.schema_path.is_some()
            || self.sql.schema.is_some()
            || !self.sql.migration_files.is_empty()
            || !self.sql.records.is_empty()
            || !self.sql.models.is_empty()
            || !self.sql.serializers.is_empty()
            || !self.sql.model_queries.is_empty()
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
        !self.jobs.jobs.is_empty()
            || !self.jobs.crons.is_empty()
            || !self.jobs.mailers.is_empty()
            || self.t6.mail_inbox == Some(crate::ir_t6::MailInboxMode::Dev) || self.t6.has_storage_analyzers()
    }

    pub fn has_storage(&self) -> bool {
        self.t6.storage.is_some() || self.sql.has_attachments()
    }

    pub fn has_cache(&self) -> bool {
        self.t6.cache.is_some()
    }

    pub fn has_dev_mail_inbox(&self) -> bool {
        match self.t6.mail_inbox {
            Some(crate::ir_t6::MailInboxMode::Off) => false,
            Some(crate::ir_t6::MailInboxMode::Dev) => true,
            None => !self.jobs.mailers.is_empty() && self.jobs.mail_transport == r2r_jobs::MailTransport::Dev,
        }
    }

    pub fn has_auth(&self) -> bool {
        self.auth.is_some()
    }

    pub fn has_credentials(&self) -> bool {
        self.credentials.is_some()
    }

    pub fn has_services(&self) -> bool {
        !self.packs_cfg.services.is_empty()
    }
    pub fn has_sanitizers(&self) -> bool { !self.sanitizers.is_empty() }
    pub fn has_cable(&self) -> bool { self.cable.is_some() }
    pub fn has_telemetry(&self) -> bool { self.t6.telemetry.is_some() }
    pub fn has_otel_collector(&self) -> bool { self.t6.telemetry.as_ref().is_some_and(|t| t.collector) }

    pub fn find_params(&self, name: &str) -> Option<&ParamsSpec> {
        self.params.iter().find(|p| p.name == name)
    }

    /// True when a params bundle uses `in: :form` (needs axum's `form` feature).
    pub fn needs_axum_form(&self) -> bool { self.params.iter().any(|p| p.fields.iter().any(|f| f.source == ParamSource::Form)) }

    pub fn has_upload_params(&self) -> bool {
        self.params.iter().any(|p| p.fields.iter().any(|f| f.is_upload || f.source == ParamSource::Multipart))
    }

    pub fn needs_web_crypto(&self) -> bool {
        self.cookies.is_some()
            || self.session.is_some()
            || self.flash.is_some()
            || self.routes.iter().any(|r| body_uses_web_crypto(&r.body_source))
            || self.not_found.as_ref().is_some_and(|r| body_uses_web_crypto(&r.body_source))
    }

    pub fn needs_web_runtime(&self) -> bool {
        self.needs_web_crypto()
            || self.format_extensions
            || self.max_upload_bytes.is_some()
            || self.has_upload_params()
            || self.html.has_locales()
            || self.routes.iter().any(|r| body_uses_web_runtime(&r.body_source))
            || self.not_found.as_ref().is_some_and(|r| body_uses_web_runtime(&r.body_source))
    }

    pub fn route_uses_format_ext(&self, r: &RouteSpec) -> bool {
        self.format_extensions
            || r.body_source.contains("request_format")
            || r.body_source.contains("respond_to")
    }

    pub fn resolved_secret_env(&self) -> (&str, Option<&str>) {
        if let Some(ref c) = self.cookies {
            if let Some(ref sname) = c.secret_setting {
                if let Some(s) = self.settings.iter().find(|x| &x.name == sname) {
                    return (s.env.as_str(), s.default.as_deref());
                }
            }
            if let Some(ref env) = c.secret_env {
                return (env.as_str(), None);
            }
        }
        ("SECRET_KEY_BASE", None)
    }

    pub fn resolved_session_spec(&self) -> SessionSpec {
        self.session.clone().unwrap_or_default()
    }

    pub fn resolved_flash_cookie(&self) -> &str {
        self.flash.as_ref().map(|f| f.cookie_name.as_str()).unwrap_or("_sokuryu_flash")
    }

    /// True when any route opts into private response caching (`cache: :private`).
    pub fn has_response_cache(&self) -> bool { self.routes.iter().any(|r| r.cache != crate::ir_cp5c::RouteCache::None) }
    /// Private response-cache capacity in megabytes (`setting :response_cache_mb`).
    pub fn response_cache_mb(&self) -> usize { self.settings.iter().find(|s| s.name == "response_cache_mb").and_then(|s| s.default.as_deref()).and_then(|d| d.trim().parse().ok()).unwrap_or(64) }
    /// Optional env var declared by `setting :response_cache_mb, env: ...`.
    pub fn response_cache_env(&self) -> Option<&str> { self.settings.iter().find(|s| s.name == "response_cache_mb").map(|s| s.env.as_str()) }
    /// True when any route body calls a CP5c route helper.
    pub fn cp5c_body_helpers(&self) -> bool { self.routes.iter().any(|r| crate::ir_cp5c::body_uses_cp5c_runtime(&r.body_source)) || self.not_found.as_ref().is_some_and(|r| crate::ir_cp5c::body_uses_cp5c_runtime(&r.body_source)) }
    /// True when the emitted crate needs `src/cp5c_rt.rs`.
    pub fn needs_cp5c_runtime(&self) -> bool { self.cp5c.needs_runtime() || self.cp5c_body_helpers() || !self.cp5c.etags.is_empty() }
    /// True when the emitted crate needs the `reqwest` HTTP client for `webhook_post`.
    pub fn cp5c_needs_reqwest(&self) -> bool { self.routes.iter().any(|r| r.body_source.contains("webhook_post(")) || self.not_found.as_ref().is_some_and(|r| r.body_source.contains("webhook_post(")) }
}

/// Heuristic scan detecting cookie, session, or flash usage in a route body.
pub fn body_uses_web_crypto(body: &str) -> bool {
    body.contains("cookie(")
        || body.contains("set_cookie")
        || body.contains("delete_cookie")
        || body.contains("encrypted_cookie")
        || body.contains("session[")
        || body.contains("session.delete")
        || body.contains("reset_session")
        || body.contains("flash[")
        || body.contains("take_flash")
        || (body.contains("redirect_to") && (body.contains("notice:") || body.contains("alert:")))
}

/// Heuristic scan detecting any web-runtime primitive in a route body.
pub fn body_uses_web_runtime(body: &str) -> bool {
    body_uses_web_crypto(body)
        || body.contains("request_upload")
        || body.contains("request_format")
        || body.contains("respond_to")
}
