use serde::{Deserialize, Serialize};

/// Default maximum upload/storage object size (10 MiB).
pub const DEFAULT_STORAGE_MAX_BYTES: usize = 10 * 1024 * 1024;
/// Default cache entry TTL in seconds (5 minutes).
pub const DEFAULT_CACHE_TTL_SECS: u64 = 300;
/// Default memory cache capacity (entries).
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 4096;

/// Configured object storage backend (`storage :local | :s3 | :gcs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageBackend {
    Local,
    S3,
    Gcs,
}

impl StorageBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::S3 => "s3",
            Self::Gcs => "gcs",
        }
    }

    pub fn from_dsl(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" | "disk" => Some(Self::Local),
            "s3" => Some(Self::S3),
            "gcs" => Some(Self::Gcs),
            _ => None,
        }
    }

    pub fn is_sigv4(self) -> bool {
        matches!(self, Self::S3 | Self::Gcs)
    }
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
    pub line: usize,
}

impl StorageConfig {
    pub fn default_for(backend: StorageBackend, line: usize) -> Self {
        match backend {
            StorageBackend::Local => Self {
                backend,
                root: "storage".to_string(),
                bucket_env: String::new(),
                region_env: String::new(),
                endpoint_env: String::new(),
                max_bytes: DEFAULT_STORAGE_MAX_BYTES,
                line,
            },
            StorageBackend::S3 => Self {
                backend,
                root: String::new(),
                bucket_env: "S3_BUCKET".to_string(),
                region_env: "S3_REGION".to_string(),
                endpoint_env: "S3_ENDPOINT".to_string(),
                max_bytes: DEFAULT_STORAGE_MAX_BYTES,
                line,
            },
            StorageBackend::Gcs => Self {
                backend,
                root: String::new(),
                bucket_env: "GCS_BUCKET".to_string(),
                region_env: "GCS_REGION".to_string(),
                endpoint_env: "GCS_ENDPOINT".to_string(),
                max_bytes: DEFAULT_STORAGE_MAX_BYTES,
                line,
            },
        }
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
    pub line: usize,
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

/// Composed Trax Wave T6 operational features attached to [`crate::ir::AxumIr`].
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
