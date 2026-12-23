use crate::ir::{LayerKind, TowerLayerSpec};

/// Default in-memory public response cache budget (MiB) when `cache_mb:` is omitted.
pub const DEFAULT_FRONT_CACHE_MB: usize = 64;
/// Default gzip compression level for `:front` and `:compression` layers.
pub const DEFAULT_FRONT_GZIP_LEVEL: u32 = 6;

/// Resolved `:front` options (`enabled:` runtime toggle, `cache_mb:` budget, `gzip_level:`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontConfig {
    pub cache_mb: usize,
    pub gzip_level: u32,
    pub enabled_env: Option<String>,
    pub enabled_default: bool,
    pub full: bool,
}

impl FrontConfig {
    /// Resolve `enabled:` / `cache_mb:` / `gzip_level:` for one `:front` layer specification.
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
        let full = cache_mb > 0 || raw.is_some();
        Self {
            cache_mb,
            gzip_level,
            enabled_env,
            enabled_default,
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
    out.push_str(FRONT_MIDDLEWARE_HEAD);
    out.push_str("fn front_real_epoch() -> u64 {\n    r2r_proc_real_epoch().max(0) as u64\n}\n\n");
    out.push_str("fn front_real_epoch_ms() -> u64 {\n    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis().min(u64::MAX as u128) as u64).unwrap_or(0)\n}\n\n");
    out.push_str(r2r_jiff::http_date::PROC_EPOCH_RUNTIME_FN);
    out.push('\n');
    out.push_str(r2r_jiff::http_date::HTTP_DATE_RUNTIME_FN);
    out.push('\n');
    out.push_str("fn front_format_http_date(secs: u64) -> String {\n    r2r_format_http_date(secs as i64)\n}\n");
    out.push_str(FRONT_MIDDLEWARE_TAIL);
}

const FRONT_MIDDLEWARE_HEAD: &str = r##"
/// Accept-Encoding negotiation used by the :front gzip middleware.
fn accepts_gzip(header: &str) -> bool {
    header.split(',').any(|item| {
        let mut parts = item.split(';');
        let Some(encoding) = parts.next() else { return false };
        if !encoding.trim().eq_ignore_ascii_case("gzip") { return false; }
        for param in parts {
            if let Some((name, value)) = param.split_once('=') {
                if name.trim().eq_ignore_ascii_case("q") && matches!(value.trim(), "0" | "0." | "0.0" | "0.00" | "0.000") { return false; }
            }
        }
        true
    })
}

fn front_contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    !needle_lower.is_empty()
        && haystack.len() >= needle_lower.len()
        && haystack.windows(needle_lower.len()).any(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn front_starts_with_ascii_ci(haystack: &[u8], prefix_lower: &[u8]) -> bool {
    haystack.len() >= prefix_lower.len() && haystack[..prefix_lower.len()].eq_ignore_ascii_case(prefix_lower)
}

fn front_strip_prefix_ascii_ci<'a>(s: &'a str, prefix_lower: &[u8]) -> Option<&'a str> {
    if front_starts_with_ascii_ci(s.as_bytes(), prefix_lower) {
        Some(&s[prefix_lower.len()..])
    } else {
        None
    }
}

fn front_enabled_live() -> bool {
    let Some(name) = FRONT_ENABLED_SETTING else { return FRONT_ENABLED_DEFAULT };
    let Ok(raw) = std::env::var(name) else { return FRONT_ENABLED_DEFAULT };
    let value = raw.trim();
    !(value.is_empty() || value == "0" || value.eq_ignore_ascii_case("false") || value.eq_ignore_ascii_case("off") || value.eq_ignore_ascii_case("no"))
}

/// Runtime enabled: gate; FRONT=0 turns the whole :front layer off.
#[cfg(not(test))]
fn front_enabled() -> bool {
    static FRONT_ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FRONT_ENABLED.get_or_init(front_enabled_live)
}

#[cfg(test)]
fn front_enabled() -> bool {
    front_enabled_live()
}

"##;

const FRONT_MIDDLEWARE_TAIL: &str = r##"
fn front_add_date(headers: &mut axum::http::HeaderMap) {
    thread_local! {
        static CACHED_DATE: std::cell::RefCell<(u64, axum::http::HeaderValue)> =
            const { std::cell::RefCell::new((u64::MAX, axum::http::HeaderValue::from_static(""))) };
    }
    let epoch = front_real_epoch();
    let value = CACHED_DATE.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.0 != epoch {
            if let Ok(v) = axum::http::HeaderValue::from_str(&front_format_http_date(epoch)) {
                *slot = (epoch, v);
            }
        }
        slot.1.clone()
    });
    if !value.is_empty() {
        headers.insert(axum::http::header::DATE, value);
    }
}

/// One stored public response: status, end-to-end headers, body, ETag and freshness.
struct FrontEntry {
    status: u16,
    headers: Vec<(axum::http::HeaderName, axum::http::HeaderValue)>,
    body: axum::body::Bytes,
    etag: Option<String>,
    expires_at: u64,
    stored: usize,
}

struct FrontCache {
    entries: std::collections::HashMap<String, std::sync::Arc<FrontEntry>>,
    bytes: usize,
}

static FRONT_CACHE: std::sync::OnceLock<std::sync::RwLock<FrontCache>> = std::sync::OnceLock::new();
static FRONT_CACHE_LEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn front_cache() -> &'static std::sync::RwLock<FrontCache> {
    FRONT_CACHE.get_or_init(|| std::sync::RwLock::new(FrontCache { entries: std::collections::HashMap::new(), bytes: 0 }))
}

fn front_cache_key(req: &axum::extract::Request) -> Option<String> {
    if req.method() != axum::http::Method::GET && req.method() != axum::http::Method::HEAD { return None; }
    if req.headers().contains_key(axum::http::header::UPGRADE) || req.headers().contains_key(axum::http::header::RANGE) { return None; }
    let path_and_query = req.uri().path_and_query().map(|value| value.as_str()).unwrap_or("/");
    if path_and_query.len() > 2048 { return None; }
    let method_str = if req.method() == axum::http::Method::GET { "GET" } else { "HEAD" };
    let host = req.headers().get(axum::http::header::HOST).and_then(|value| value.to_str().ok())
        .or_else(|| req.uri().authority().map(|authority| authority.as_str())).unwrap_or("");
    let mut enc_len = 0usize;
    let mut enc_count = 0usize;
    for value in req.headers().get_all(axum::http::header::ACCEPT_ENCODING).iter() {
        if let Ok(s) = value.to_str() {
            if enc_count > 0 { enc_len += 2; }
            enc_len += s.len();
            enc_count += 1;
        }
    }
    let mut key = String::with_capacity(method_str.len() + 3 + host.len() + path_and_query.len() + enc_len);
    key.push_str(method_str);
    key.push('|');
    key.push_str(host);
    key.push('|');
    key.push_str(path_and_query);
    key.push('|');
    let mut first = true;
    for value in req.headers().get_all(axum::http::header::ACCEPT_ENCODING).iter() {
        if let Ok(s) = value.to_str() {
            if !first { key.push_str(", "); }
            first = false;
            key.push_str(s);
        }
    }
    Some(key)
}

fn front_ttl_seconds(headers: &axum::http::HeaderMap) -> Option<u64> {
    let cache_control = headers.get(axum::http::header::CACHE_CONTROL)?.to_str().ok()?;
    let mut is_public = false;
    let mut max_age: Option<u64> = None;
    let mut s_maxage: Option<u64> = None;
    for directive in cache_control.split(',') {
        let directive = directive.trim();
        if directive.eq_ignore_ascii_case("public") {
            is_public = true;
        } else if directive.eq_ignore_ascii_case("private")
            || directive.eq_ignore_ascii_case("no-cache")
            || directive.eq_ignore_ascii_case("no-store")
            || front_starts_with_ascii_ci(directive.as_bytes(), b"private=")
            || front_starts_with_ascii_ci(directive.as_bytes(), b"no-cache=")
        {
            return None;
        } else if let Some(raw) = front_strip_prefix_ascii_ci(directive, b"s-maxage=") {
            s_maxage = raw.trim().trim_matches('"').parse().ok();
        } else if let Some(raw) = front_strip_prefix_ascii_ci(directive, b"max-age=") {
            max_age = raw.trim().trim_matches('"').parse().ok();
        }
    }
    if !is_public { return None; }
    match s_maxage.or(max_age) { Some(ttl) if ttl > 0 => Some(ttl), _ => None }
}

fn front_response_cacheable(headers: &axum::http::HeaderMap) -> bool {
    let total = FRONT_CACHE_MB.saturating_mul(1024 * 1024);
    if total == 0 || headers.contains_key(axum::http::header::CONTENT_ENCODING) { return false; }
    let is_sse = headers.get(axum::http::header::CONTENT_TYPE).and_then(|value| value.to_str().ok())
        .map(|value| front_starts_with_ascii_ci(value.as_bytes(), b"text/event-stream")).unwrap_or(false);
    if is_sse { return false; }
    let max_entry = (1024 * 1024usize).min(total);
    if let Some(length) = headers.get(axum::http::header::CONTENT_LENGTH).and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<usize>().ok())
    {
        if length > max_entry { return false; }
    }
    front_ttl_seconds(headers).is_some()
}

fn front_lookup(key: &str) -> Option<std::sync::Arc<FrontEntry>> {
    if FRONT_CACHE_LEN.load(std::sync::atomic::Ordering::Relaxed) == 0 {
        return None;
    }
    let now = front_real_epoch_ms();
    let expired = {
        let Ok(guard) = front_cache().read() else { return None };
        match guard.entries.get(key) {
            Some(entry) if entry.expires_at > now => return Some(std::sync::Arc::clone(entry)),
            Some(_) => true,
            None => return None,
        }
    };
    if expired {
        if let Ok(mut guard) = front_cache().write() {
            if guard.entries.get(key).is_some_and(|e| e.expires_at <= now) {
                if let Some(stale) = guard.entries.remove(key) {
                    guard.bytes = guard.bytes.saturating_sub(stale.stored);
                    FRONT_CACHE_LEN.store(guard.entries.len(), std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }
    None
}

fn front_if_none_match(req: &axum::extract::Request, etag: Option<&str>) -> bool {
    let Some(etag) = etag else { return false };
    req.headers().get_all(axum::http::header::IF_NONE_MATCH).iter()
        .filter_map(|value| value.to_str().ok()).flat_map(|value| value.split(','))
        .map(str::trim).any(|candidate| candidate == etag || candidate == "*" || candidate.strip_prefix("W/") == Some(etag))
}

fn front_response(entry: &FrontEntry, not_modified: bool) -> axum::response::Response {
    let status = if not_modified { axum::http::StatusCode::NOT_MODIFIED } else { axum::http::StatusCode::from_u16(entry.status).unwrap_or(axum::http::StatusCode::OK) };
    let body = if not_modified { axum::body::Body::empty() } else { axum::body::Body::from(entry.body.clone()) };
    let mut response = axum::response::Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in &entry.headers { headers.append(name.clone(), value.clone()); }
    headers.insert(axum::http::header::HeaderName::from_static("x-cache"), axum::http::HeaderValue::from_static("hit"));
    response
}

fn front_store(key: String, status: u16, headers: &axum::http::HeaderMap, body: axum::body::Bytes) {
    let total = FRONT_CACHE_MB.saturating_mul(1024 * 1024);
    let stored = body.len();
    if stored > 1024 * 1024 || total == 0 || stored > total { return; }
    if headers.contains_key(axum::http::header::CONTENT_ENCODING) { return; }
    let Some(ttl) = front_ttl_seconds(headers) else { return };
    let mut stored_headers: Vec<(axum::http::HeaderName, axum::http::HeaderValue)> = Vec::with_capacity(headers.len());
    for (name, value) in headers.iter() {
        let name_text = name.as_str();
        if name_text.eq_ignore_ascii_case("content-length")
            || name_text.eq_ignore_ascii_case("transfer-encoding")
            || name_text.eq_ignore_ascii_case("connection")
            || name_text.eq_ignore_ascii_case("x-cache")
            || name_text.eq_ignore_ascii_case("set-cookie")
            || name_text.eq_ignore_ascii_case("date")
        {
            continue;
        }
        stored_headers.push((name.clone(), value.clone()));
    }
    let etag = headers.get(axum::http::header::ETAG).and_then(|value| value.to_str().ok()).map(str::to_string);
    let now = front_real_epoch_ms();
    let entry = std::sync::Arc::new(FrontEntry {
        status,
        headers: stored_headers,
        body,
        etag,
        expires_at: now.saturating_add(ttl.saturating_mul(1000)),
        stored,
    });
    let Ok(mut guard) = front_cache().write() else { return };
    if guard.bytes.saturating_add(stored) > total {
        let now = front_real_epoch_ms();
        guard.entries.retain(|_, cached| cached.expires_at > now);
        guard.bytes = guard.entries.values().map(|cached| cached.stored).sum();
        while guard.bytes.saturating_add(stored) > total {
            let victim = guard.entries.iter().min_by_key(|(_, cached)| cached.expires_at).map(|(victim, _)| victim.clone());
            let Some(victim) = victim else { break };
            if let Some(evicted) = guard.entries.remove(&victim) { guard.bytes = guard.bytes.saturating_sub(evicted.stored); }
        }
    }
    if let Some(replaced) = guard.entries.insert(key, entry) { guard.bytes = guard.bytes.saturating_sub(replaced.stored); }
    guard.bytes = guard.bytes.saturating_add(stored);
    FRONT_CACHE_LEN.store(guard.entries.len(), std::sync::atomic::Ordering::Relaxed);
}

fn front_apply_vary(res: &mut axum::response::Response, is_bypass_method: bool, is_blocked: bool) {
    if !res.headers().contains_key(axum::http::header::VARY) && !is_bypass_method {
        res.headers_mut().insert(axum::http::header::VARY, axum::http::HeaderValue::from_static("accept-encoding"));
        return;
    }
    let mut base = String::new();
    for val in res.headers().get_all(axum::http::header::VARY).iter() {
        if let Ok(s) = val.to_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                if !base.is_empty() { base.push_str(", "); }
                base.push_str(trimmed);
            }
        }
    }
    let orig_len = base.len();
    let had_vary = front_contains_ascii_ci(base.as_bytes(), b"accept-encoding");
    if !had_vary {
        if !base.is_empty() { base.push_str(", "); }
        base.push_str("accept-encoding");
    }
    if is_bypass_method && (had_vary || !is_blocked) {
        base.push_str(", accept-encoding");
    }
    if base.len() != orig_len {
        if let Ok(value) = axum::http::HeaderValue::from_str(&base) {
            res.headers_mut().insert(axum::http::header::VARY, value);
        }
    }
}

async fn front_compress(res: axum::response::Response, is_head: bool, client_accepts_gzip: bool, is_blocked: bool) -> axum::response::Response {
    let status = res.status();
    if is_blocked || is_head || !client_accepts_gzip || status == axum::http::StatusCode::PARTIAL_CONTENT {
        return res;
    }
    let too_large = res.headers().get(axum::http::header::CONTENT_LENGTH).and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<usize>().ok()).map(|length| length > 16 * 1024 * 1024).unwrap_or(false);
    if too_large {
        return res;
    }
    let (mut parts, body) = res.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 16 * 1024 * 1024).await else {
        parts.headers.remove(axum::http::header::CONTENT_LENGTH);
        return axum::response::Response::from_parts(parts, axum::body::Body::empty());
    };
    if let Some(compressed) = compress_gzip_bytes(&bytes) {
        parts.headers.insert(axum::http::header::CONTENT_ENCODING, axum::http::HeaderValue::from_static("gzip"));
        parts.headers.remove(axum::http::header::CONTENT_LENGTH);
        parts.headers.remove(axum::http::header::ACCEPT_RANGES);
        return axum::response::Response::from_parts(parts, axum::body::Body::from(compressed));
    }
    axum::response::Response::from_parts(parts, axum::body::Body::from(bytes))
}

/// Thruster-style :front middleware: gzip negotiation, Vary maintenance,
/// X-Cache: hit|miss|bypass, 304 Not Modified on an If-None-Match hit, and a
/// bounded in-memory public/max-age response cache.
async fn apply_front(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    if !front_enabled() { return next.run(req).await; }
    let mut res = apply_front_inner(req, next).await;
    front_add_date(res.headers_mut());
    res
}

fn front_is_blocked(res: &axum::response::Response) -> bool {
    let status = res.status();
    let has_content_encoding = res.headers().contains_key(axum::http::header::CONTENT_ENCODING);
    let no_transform = res.headers().get(axum::http::header::CACHE_CONTROL).and_then(|value| value.to_str().ok())
        .map(|value| front_contains_ascii_ci(value.as_bytes(), b"no-transform")).unwrap_or(false);
    let ct = res.headers().get(axum::http::header::CONTENT_TYPE).and_then(|value| value.to_str().ok());
    let is_sse = ct.map(|value| front_starts_with_ascii_ci(value.as_bytes(), b"text/event-stream")).unwrap_or(false);
    status.is_informational()
        || status == axum::http::StatusCode::NO_CONTENT
        || status == axum::http::StatusCode::NOT_MODIFIED
        || has_content_encoding
        || no_transform
        || is_sse
}

async fn apply_front_inner(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let is_head = req.method() == axum::http::Method::HEAD;
    let is_bypass_method = !matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD);
    let has_range = req.headers().contains_key(axum::http::header::RANGE);
    let client_accepts_gzip = req.headers().get_all(axum::http::header::ACCEPT_ENCODING).iter()
        .filter_map(|value| value.to_str().ok()).any(accepts_gzip);
    let cache_key = if FRONT_CACHE_MB > 0 { front_cache_key(&req) } else { None };
    if let Some(key) = cache_key.as_deref() {
        if let Some(entry) = front_lookup(key) {
            let not_modified = front_if_none_match(&req, entry.etag.as_deref());
            let mut res = front_response(&entry, not_modified);
            let is_blocked = front_is_blocked(&res);
            front_apply_vary(&mut res, false, is_blocked);
            return front_compress(res, is_head, client_accepts_gzip, is_blocked).await;
        }
    }
    let mut res = next.run(req).await;
    let cacheable = cache_key.is_some()
        && res.status() != axum::http::StatusCode::PARTIAL_CONTENT
        && (200..300).contains(&res.status().as_u16())
        && front_response_cacheable(res.headers());
    if cacheable {
        if let Some(key) = cache_key {
            let (mut parts, body) = res.into_parts();
            parts.headers.remove(axum::http::header::SET_COOKIE);
            match axum::body::to_bytes(body, 1024 * 1024 + 4096).await {
                Ok(bytes) => {
                    front_store(key, parts.status.as_u16(), &parts.headers, bytes.clone());
                    res = axum::response::Response::from_parts(parts, axum::body::Body::from(bytes));
                }
                Err(_) => { res = axum::response::Response::from_parts(parts, axum::body::Body::empty()); }
            }
        }
    }
    res.headers_mut().insert(axum::http::header::HeaderName::from_static("x-cache"),
        axum::http::HeaderValue::from_static(if cacheable { "miss" } else { "bypass" }));
    let is_blocked = front_is_blocked(&res);
    front_apply_vary(&mut res, is_bypass_method || has_range, is_blocked);
    front_compress(res, is_head, client_accepts_gzip, is_blocked).await
}

"##;
