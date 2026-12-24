pub(crate) const FRONT_MIDDLEWARE_HEAD: &str = r##"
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

fn front_parse_usize_env(name: &str) -> Option<usize> {
    std::env::var(name).ok()?.trim().parse::<usize>().ok()
}

fn front_cache_size_bytes_live() -> usize {
    front_parse_usize_env("CACHE_SIZE").unwrap_or_else(|| FRONT_CACHE_MB.saturating_mul(1024 * 1024))
}

#[cfg(not(test))]
fn front_cache_size_bytes() -> usize {
    static VALUE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *VALUE.get_or_init(front_cache_size_bytes_live)
}

#[cfg(test)]
fn front_cache_size_bytes() -> usize {
    front_cache_size_bytes_live()
}

fn front_max_cache_item_bytes_live() -> usize {
    front_parse_usize_env("MAX_CACHE_ITEM_SIZE").unwrap_or(1024 * 1024)
}

#[cfg(not(test))]
fn front_max_cache_item_bytes() -> usize {
    static VALUE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *VALUE.get_or_init(front_max_cache_item_bytes_live)
}

#[cfg(test)]
fn front_max_cache_item_bytes() -> usize {
    front_max_cache_item_bytes_live()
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

pub(crate) const FRONT_CACHE_TAIL: &str = r##"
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
    let total = front_cache_size_bytes();
    let max_item = front_max_cache_item_bytes();
    if total == 0 || max_item == 0 || headers.contains_key(axum::http::header::CONTENT_ENCODING) { return false; }
    let is_sse = headers.get(axum::http::header::CONTENT_TYPE).and_then(|value| value.to_str().ok())
        .map(|value| front_starts_with_ascii_ci(value.as_bytes(), b"text/event-stream")).unwrap_or(false);
    if is_sse { return false; }
    let max_entry = max_item.min(total);
    if let Some(length) = headers.get(axum::http::header::CONTENT_LENGTH).and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<usize>().ok())
    {
        if length > max_entry { return false; }
    }
    front_ttl_seconds(headers).is_some()
}

fn front_lookup(key: &str) -> Option<std::sync::Arc<FrontEntry>> {
    if front_cache_size_bytes() == 0 || FRONT_CACHE_LEN.load(std::sync::atomic::Ordering::Relaxed) == 0 {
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
    let total = front_cache_size_bytes();
    let max_item = front_max_cache_item_bytes();
    let stored = body.len();
    if stored > max_item || total == 0 || stored > total { return; }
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
        status, headers: stored_headers, body, etag,
        expires_at: now.saturating_add(ttl.saturating_mul(1000)), stored,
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

"##;
