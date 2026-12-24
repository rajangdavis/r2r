use crate::ir::{LayerKind, TowerLayerSpec};

mod cache;
mod sendfile;

/// Default in-memory public response cache budget (MiB) when `cache_mb:` is omitted.
pub const DEFAULT_FRONT_CACHE_MB: usize = 64;
/// Default gzip compression level for `:front` and `:compression` layers.
pub const DEFAULT_FRONT_GZIP_LEVEL: u32 = 6;

/// Resolved `:front` options (`enabled:`, `cache_mb:`, `gzip_level:`, `max_request_body:`, `sendfile_root:`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontConfig {
    pub cache_mb: usize,
    pub gzip_level: u32,
    pub enabled_env: Option<String>,
    pub enabled_default: bool,
    pub max_request_body: usize,
    pub sendfile_root: Option<String>,
    pub full: bool,
}

impl FrontConfig {
    /// Resolve `:front` options for one `:front` layer specification.
    pub fn from_layer(layer: &TowerLayerSpec) -> Self {
        let raw = layer.options.get("enabled").map(String::as_str);
        let enabled_env = raw
            .and_then(|value| value.strip_prefix("setting:"))
            .map(|name| name.trim().to_ascii_uppercase())
            .filter(|name| !name.is_empty());
        let enabled_default = !matches!(raw, Some("false"));
        let cache_mb = match layer.options.get("cache_mb").and_then(|v| v.parse::<usize>().ok()) {
            Some(explicit) => explicit,
            None if enabled_default => DEFAULT_FRONT_CACHE_MB,
            None => 0,
        };
        let gzip_level = layer
            .options
            .get("gzip_level")
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&n| n <= 9)
            .unwrap_or(DEFAULT_FRONT_GZIP_LEVEL);
        let max_request_body = layer
            .options
            .get("max_request_body")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let sendfile_root = layer
            .options
            .get("sendfile_root")
            .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
            .cloned();
        let full = cache_mb > 0 || raw.is_some() || max_request_body > 0 || sendfile_root.is_some();
        Self {
            cache_mb,
            gzip_level,
            enabled_env,
            enabled_default,
            max_request_body,
            sendfile_root,
            full,
        }
    }
}

/// Resolve the `:front` configuration of a layer pipeline, if one is present.
pub fn front_config(layers: &[TowerLayerSpec]) -> Option<FrontConfig> {
    layers
        .iter()
        .find(|layer| layer.kind == LayerKind::Front)
        .map(FrontConfig::from_layer)
}

/// Resolve the default gzip compression level across `:front` and `:compression` layers.
pub fn front_gzip_level(layers: &[TowerLayerSpec]) -> u32 {
    let parse = |kind: LayerKind| {
        layers
            .iter()
            .find(|layer| layer.kind == kind)
            .and_then(|layer| layer.options.get("gzip_level"))
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&n| n <= 9)
    };
    parse(LayerKind::Front)
        .or_else(|| parse(LayerKind::Compression))
        .unwrap_or(DEFAULT_FRONT_GZIP_LEVEL)
}

/// Emit the `FRONT_*` constants for a `:front` layer.
pub fn emit_front_consts(out: &mut String, layer: &TowerLayerSpec) {
    let config = FrontConfig::from_layer(layer);
    out.push_str(&format!("pub const FRONT_CACHE_MB: usize = {};\n", config.cache_mb));
    out.push_str(&format!("pub const FRONT_GZIP_LEVEL: u32 = {};\n", config.gzip_level));
    if !config.full {
        return;
    }
    match config.enabled_env.as_deref() {
        Some(env) => out.push_str(&format!(
            "pub const FRONT_ENABLED_SETTING: Option<&str> = Some(\"{}\");\n",
            r2r_core::emit_util::escape_rust_str(env)
        )),
        None => out.push_str("pub const FRONT_ENABLED_SETTING: Option<&str> = None;\n"),
    }
    out.push_str(&format!(
        "pub const FRONT_ENABLED_DEFAULT: bool = {};\n",
        config.enabled_default
    ));
    out.push_str(&format!(
        "pub const FRONT_MAX_REQUEST_BODY: usize = {};\n",
        config.max_request_body
    ));
    match config.sendfile_root.as_deref() {
        Some(root) => out.push_str(&format!(
            "pub const FRONT_SENDFILE_ROOT: Option<&str> = Some(\"{}\");\n",
            r2r_core::emit_util::escape_rust_str(root)
        )),
        None => out.push_str("pub const FRONT_SENDFILE_ROOT: Option<&str> = None;\n"),
    }
}

/// Emit the thread-local reusable single-pass `flate2::Compress` RFC 1952 gzip helper
/// without precompressed-media skipping (Thruster-style `:front` gzip parity).
fn emit_compress_gzip_core_fn(out: &mut String, default_level: u32) {
    let level = default_level.min(9).to_string();
    let template = r##"
fn compress_gzip_with(compress: &mut flate2::Compress, bytes: &[u8]) -> Option<Vec<u8>> {
    compress.reset();
    let mut out = Vec::with_capacity((bytes.len() / 2).clamp(256, 32 * 1024) + 18);
    loop {
        let before_in = compress.total_in() as usize;
        let before_out = out.len();
        if out.capacity() - out.len() < 1024 {
            out.reserve(out.len().clamp(1024, 65_536));
        }
        match compress.compress_vec(
            &bytes[before_in..],
            &mut out,
            flate2::FlushCompress::Finish,
        ) {
            Ok(flate2::Status::StreamEnd) => break,
            Ok(flate2::Status::Ok) | Ok(flate2::Status::BufError) => {
                if compress.total_in() as usize == before_in && out.len() == before_out {
                    out.reserve((out.capacity() - out.len()).max(4096).saturating_mul(2));
                }
            }
            Err(_) => return None,
        }
    }
    Some(out)
}

fn parse_front_gzip_level(raw: Option<&str>, default_level: u32) -> u32 {
    raw.and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&level| level <= 9)
        .unwrap_or(default_level)
}

fn front_gzip_level() -> flate2::Compression {
    static LEVEL: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    let level = *LEVEL.get_or_init(|| {
        parse_front_gzip_level(
            std::env::var("SOKURYU_FRONT_GZIP_LEVEL").ok().as_deref(),
            __DEFAULT_FRONT_GZIP_LEVEL__,
        )
    });
    flate2::Compression::new(level)
}

fn compress_gzip_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    thread_local! {
        static GZIP_COMPRESS: std::cell::RefCell<Option<flate2::Compress>> =
            const { std::cell::RefCell::new(None) };
    }
    GZIP_COMPRESS.with(|slot| {
        let Ok(mut guard) = slot.try_borrow_mut() else {
            let mut one_shot = flate2::Compress::new_gzip(front_gzip_level(), 15);
            return compress_gzip_with(&mut one_shot, bytes);
        };
        let compress = guard.get_or_insert_with(|| {
            flate2::Compress::new_gzip(front_gzip_level(), 15)
        });
        let out = compress_gzip_with(compress, bytes);
        if out.is_none() {
            *guard = None;
        }
        out
    })
}
"##;
    out.push_str(&template.replace("__DEFAULT_FRONT_GZIP_LEVEL__", &level));
}

/// Emit the thread-local reusable gzip helper with a custom default compression level.
pub(crate) fn emit_compress_gzip_bytes_fn_with_level(out: &mut String, default_level: u32) {
    emit_compress_gzip_core_fn(out, default_level);
    out.push_str(
        r##"
fn is_precompressed_media(ct: &str) -> bool {
    let mime = ct.split(';').next().unwrap_or("").trim().as_bytes();
    let has = |p: &[u8]| mime.len() >= p.len() && mime[..p.len()].eq_ignore_ascii_case(p);
    has(b"image/webp")
        || has(b"image/png")
        || has(b"image/jpeg")
        || has(b"image/jpg")
        || has(b"image/gif")
        || has(b"image/avif")
        || has(b"video/")
        || has(b"audio/")
        || has(b"font/woff2")
        || has(b"application/gzip")
        || has(b"application/zip")
        || has(b"application/zstd")
}
"##,
    );
}

/// Emit the full Thruster-style `:front` middleware: gzip negotiation, `Vary`
/// maintenance, and the bounded public response cache with `X-Cache` / `If-None-Match` handling.
pub fn emit_axum_front_fn(out: &mut String) {
    emit_axum_front_fn_with_level(out, DEFAULT_FRONT_GZIP_LEVEL);
}

/// Emit the full Thruster-style `:front` middleware with a custom default gzip compression level.
pub fn emit_axum_front_fn_with_level(out: &mut String, default_level: u32) {
    emit_compress_gzip_core_fn(out, default_level);
    out.push_str(cache::FRONT_MIDDLEWARE_HEAD);
    out.push_str(sendfile::FRONT_REQUEST_BODY_AND_SENDFILE);
    out.push_str("fn front_real_epoch() -> u64 {\n    r2r_proc_real_epoch().max(0) as u64\n}\n\n");
    out.push_str("fn front_real_epoch_ms() -> u64 {\n    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis().min(u64::MAX as u128) as u64).unwrap_or(0)\n}\n\n");
    out.push_str(r2r_jiff::http_date::PROC_EPOCH_RUNTIME_FN);
    out.push('\n');
    out.push_str(r2r_jiff::http_date::HTTP_DATE_RUNTIME_FN);
    out.push('\n');
    out.push_str("fn front_format_http_date(secs: u64) -> String {\n    r2r_format_http_date(secs as i64)\n}\n");
    out.push_str(cache::FRONT_CACHE_TAIL);
    out.push_str(sendfile::FRONT_APPLY_FN);
}
