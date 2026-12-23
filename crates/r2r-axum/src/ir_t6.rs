use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default maximum upload/storage object size (10 MiB).
pub const DEFAULT_STORAGE_MAX_BYTES: usize = 10 * 1024 * 1024;
/// Default presigned direct upload URL TTL in seconds (5 minutes).
pub const DEFAULT_DIRECT_UPLOAD_TTL_SECS: u64 = 300;
/// Maximum allowed presigned direct upload URL TTL in seconds (7 days).
pub const MAX_DIRECT_UPLOAD_TTL_SECS: u64 = 604_800;
/// Default cache entry TTL in seconds (5 minutes).
pub const DEFAULT_CACHE_TTL_SECS: u64 = 300;
/// Default memory cache capacity (entries).
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 4096;

/// Configured object storage backend (`storage :local | :s3 | :gcs | :mirror`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageBackend {
    Local,
    S3,
    Gcs,
    Mirror,
}

impl StorageBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::S3 => "s3",
            Self::Gcs => "gcs",
            Self::Mirror => "mirror",
        }
    }

    pub fn from_dsl(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" | "disk" => Some(Self::Local),
            "s3" => Some(Self::S3),
            "gcs" => Some(Self::Gcs),
            "mirror" => Some(Self::Mirror),
            _ => None,
        }
    }

    pub fn is_sigv4(self) -> bool {
        matches!(self, Self::S3 | Self::Gcs)
    }
}

/// Replication mode for mirrored object storage (`:strict` vs `:best_effort`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MirrorMode {
    #[default]
    Strict,
    BestEffort,
}

impl MirrorMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::BestEffort => "best_effort",
        }
    }

    pub fn from_dsl(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" => Some(Self::Strict),
            "best_effort" | "best-effort" => Some(Self::BestEffort),
            _ => None,
        }
    }
}

/// Named storage service entry loaded from `config/storage.yml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageServiceSpec {
    pub name: String,
    pub backend: StorageBackend,
    #[serde(default)]
    pub root: String,
    #[serde(default)]
    pub bucket_env: String,
    #[serde(default)]
    pub region_env: String,
    #[serde(default)]
    pub endpoint_env: String,
    #[serde(default)]
    pub primary: Option<String>,
    #[serde(default)]
    pub mirrors: Vec<String>,
    #[serde(default)]
    pub mirror_mode: MirrorMode,
}

fn default_direct_upload_ttl() -> u64 {
    DEFAULT_DIRECT_UPLOAD_TTL_SECS
}

/// Declarative object storage configuration (`storage ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageConfig {
    pub backend: StorageBackend,
    pub root: String,
    pub bucket_env: String,
    pub region_env: String,
    pub endpoint_env: String,
    pub max_bytes: usize,
    #[serde(default)]
    pub active_service: Option<String>,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub services: BTreeMap<String, StorageServiceSpec>,
    #[serde(default)]
    pub direct_uploads: bool,
    #[serde(default = "default_direct_upload_ttl")]
    pub direct_upload_ttl_secs: u64,
    #[serde(default)]
    pub analyzers: bool,
    #[serde(default)]
    pub mirror_mode: MirrorMode,
    #[serde(skip)]
    pub requires_yaml: bool,
    #[serde(skip)]
    pub mirror_mode_overridden: bool,
    pub line: usize,
}

impl StorageConfig {
    pub fn default_for(backend: StorageBackend, line: usize) -> Self {
        let (root, bucket_env, region_env, endpoint_env) = match backend {
            StorageBackend::Local => ("storage".to_string(), String::new(), String::new(), String::new()),
            StorageBackend::S3 => (String::new(), "S3_BUCKET".to_string(), "S3_REGION".to_string(), "S3_ENDPOINT".to_string()),
            StorageBackend::Gcs => (String::new(), "GCS_BUCKET".to_string(), "GCS_REGION".to_string(), "GCS_ENDPOINT".to_string()),
            StorageBackend::Mirror => (String::new(), String::new(), String::new(), String::new()),
        };
        Self {
            backend,
            root,
            bucket_env,
            region_env,
            endpoint_env,
            max_bytes: DEFAULT_STORAGE_MAX_BYTES,
            active_service: None,
            config_path: None,
            services: BTreeMap::new(),
            direct_uploads: false,
            direct_upload_ttl_secs: DEFAULT_DIRECT_UPLOAD_TTL_SECS,
            analyzers: false,
            mirror_mode: MirrorMode::Strict,
            requires_yaml: false,
            mirror_mode_overridden: false,
            line,
        }
    }

    pub fn has_sigv4_backend(&self) -> bool {
        self.backend.is_sigv4() || self.services.values().any(|s| s.backend.is_sigv4())
    }
}

/// Configured cache backend (`cache :memory | :sqlite | :mysql | :postgres`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheBackend {
    Memory,
    Sqlite,
    Mysql,
    Postgres,
}

impl CacheBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Sqlite => "sqlite",
            Self::Mysql => "mysql",
            Self::Postgres => "postgres",
        }
    }

    pub fn from_dsl(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "memory" => Some(Self::Memory),
            "sqlite" => Some(Self::Sqlite),
            "mysql" => Some(Self::Mysql),
            "postgres" => Some(Self::Postgres),
            _ => None,
        }
    }
}

/// Declarative cache configuration (`cache ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfig {
    pub backend: CacheBackend,
    pub default_ttl_secs: u64,
    pub max_entries: usize,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub race_condition_ttl_secs: u64,
    pub line: usize,
}

impl CacheConfig {
    pub fn default_for(backend: CacheBackend, line: usize) -> Self {
        Self {
            backend,
            default_ttl_secs: DEFAULT_CACHE_TTL_SECS,
            max_entries: DEFAULT_CACHE_MAX_ENTRIES,
            namespace: String::new(),
            race_condition_ttl_secs: 0,
            line,
        }
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self::default_for(CacheBackend::Memory, 1)
    }
}

/// Development mail inbox mode (`mail_inbox :dev | :off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailInboxMode {
    Off,
    Dev,
}

impl MailInboxMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Dev => "dev",
        }
    }

    pub fn from_dsl(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "false" | "disabled" => Some(Self::Off),
            "dev" | "on" | "true" => Some(Self::Dev),
            _ => None,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Declarative telemetry configuration (`telemetry :otel, ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryConfig {
    pub otel: bool,
    pub request_id: bool,
    pub service_name: Option<String>,
    #[serde(default)]
    pub collector: bool,
    #[serde(default)]
    pub collector_mount: Option<String>,
    #[serde(default = "default_true")]
    pub collector_fail_closed: bool,
    pub line: usize,
}

/// Composed Sokuryu Wave T6 operational features attached to [`crate::ir::AxumIr`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct T6Config {
    #[serde(default)]
    pub storage: Option<StorageConfig>,
    #[serde(default)]
    pub cache: Option<CacheConfig>,
    #[serde(default)]
    pub mail_inbox: Option<MailInboxMode>,
    #[serde(default)]
    pub telemetry: Option<TelemetryConfig>,
}

impl T6Config {
    pub fn has_storage_analyzers(&self) -> bool {
        self.storage.as_ref().is_some_and(|s| s.analyzers)
    }

    pub fn has_direct_uploads(&self) -> bool {
        self.storage.as_ref().is_some_and(|s| s.direct_uploads)
    }
}
