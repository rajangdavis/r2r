use serde::{Deserialize, Serialize};

/// Static asset directory mount (`static "/assets", dir: "public", ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticSpec {
    pub mount: String,
    pub dir: String,
    pub digest: bool,
    pub max_age: Option<u64>,
    #[serde(default)]
    pub skip_actions: Vec<String>,
    pub line: usize,
}

/// One hydrated static asset entry emitted for a `static` mount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticAssetEntry {
    pub mount_idx: usize,
    pub url_rel: String,
    pub disk_rel: String,
    #[serde(default)]
    pub source_rel: String,
    pub content_type: String,
    #[serde(default)]
    pub etag: String,
}

/// Single-file HTTP endpoint (`serve_file "/source/app.rbst", from: "config/application.rbst"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServeFileSpec {
    pub path: String,
    pub from: String,
    #[serde(default)]
    pub max_age: Option<u64>,
    pub line: usize,
}

/// Compile-time embedded file (`file "config/application.rbst", as: :app_source`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedFileSpec {
    pub path: String,
    pub as_name: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub binary: bool,
    pub line: usize,
}
