pub(crate) const FRONT_REQUEST_BODY_AND_SENDFILE: &str = r##"
fn front_max_request_body_bytes_live() -> usize {
    front_parse_usize_env("MAX_REQUEST_BODY").unwrap_or(FRONT_MAX_REQUEST_BODY)
}

#[cfg(not(test))]
fn front_max_request_body_bytes() -> usize {
    static VALUE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *VALUE.get_or_init(front_max_request_body_bytes_live)
}

#[cfg(test)]
fn front_max_request_body_bytes() -> usize {
    front_max_request_body_bytes_live()
}

fn front_status_response(status: axum::http::StatusCode) -> axum::response::Response {
    let mut res = axum::response::Response::new(axum::body::Body::empty());
    *res.status_mut() = status;
    res
}

async fn front_limit_request_body(
    req: axum::extract::Request,
) -> Result<axum::extract::Request, axum::response::Response> {
    let limit = front_max_request_body_bytes();
    if limit == 0 {
        return Ok(req);
    }
    let content_length = req
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok());
    if let Some(len) = content_length {
        if len > limit {
            return Err(front_status_response(axum::http::StatusCode::PAYLOAD_TOO_LARGE));
        }
    }
    let no_body_method = matches!(
        *req.method(),
        axum::http::Method::GET
            | axum::http::Method::HEAD
            | axum::http::Method::OPTIONS
            | axum::http::Method::TRACE
    );
    let has_te = req.headers().contains_key(axum::http::header::TRANSFER_ENCODING);
    if !has_te && (content_length == Some(0) || (no_body_method && content_length.is_none())) {
        return Ok(req);
    }
    let (parts, body) = req.into_parts();
    match axum::body::to_bytes(body, limit).await {
        Ok(bytes) => Ok(axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes))),
        Err(_) => Err(front_status_response(axum::http::StatusCode::PAYLOAD_TOO_LARGE)),
    }
}

fn front_sendfile_root() -> Option<std::path::PathBuf> {
    if let Ok(raw) = std::env::var("X_SENDFILE_ROOT") {
        if !raw.trim().is_empty() && !raw.contains('\0') {
            return Some(std::path::PathBuf::from(raw));
        }
    }
    FRONT_SENDFILE_ROOT
        .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
        .map(std::path::PathBuf::from)
}

fn front_resolve_sendfile_path(root: &std::path::Path, raw: &str) -> Result<std::path::PathBuf, u16> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(403);
    }
    let Ok(root_canon) = std::fs::canonicalize(root) else {
        return Err(403);
    };
    if !root_canon.is_dir() {
        return Err(403);
    }
    let raw_path = std::path::Path::new(raw);
    if raw_path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err(403);
    }
    if raw_path.is_absolute() && !raw_path.starts_with(&root_canon) && !raw_path.starts_with(root) {
        return Err(403);
    }
    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        root_canon.join(raw_path)
    };
    let target_canon = match std::fs::canonicalize(&candidate) {
        Ok(path) => path,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(404),
        Err(_) => return Err(403),
    };
    if !target_canon.starts_with(&root_canon) {
        return Err(403);
    }
    match std::fs::metadata(&target_canon) {
        Ok(meta) if meta.is_file() => Ok(target_canon),
        Ok(_) => Err(403),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(404),
        Err(_) => Err(403),
    }
}

async fn front_intercept_sendfile(
    res: axum::response::Response,
    is_head: bool,
) -> axum::response::Response {
    let (mut parts, _body) = res.into_parts();
    let Some(raw_header) = parts.headers.remove("x-sendfile") else {
        return front_status_response(axum::http::StatusCode::FORBIDDEN);
    };
    let Ok(raw_path) = raw_header.to_str() else {
        return front_status_response(axum::http::StatusCode::FORBIDDEN);
    };
    let Some(root) = front_sendfile_root() else {
        return front_status_response(axum::http::StatusCode::FORBIDDEN);
    };
    let target_canon = match front_resolve_sendfile_path(&root, raw_path) {
        Ok(path) => path,
        Err(404) => return front_status_response(axum::http::StatusCode::NOT_FOUND),
        Err(_) => return front_status_response(axum::http::StatusCode::FORBIDDEN),
    };
    parts.headers.remove(axum::http::header::TRANSFER_ENCODING);
    if !parts.headers.contains_key(axum::http::header::CONTENT_TYPE) {
        parts.headers.insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/octet-stream"),
        );
    }
    if is_head {
        let len = match tokio::task::spawn_blocking(move || std::fs::metadata(&target_canon).map(|m| m.len())).await {
            Ok(Ok(len)) => len,
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                return front_status_response(axum::http::StatusCode::NOT_FOUND);
            }
            _ => return front_status_response(axum::http::StatusCode::FORBIDDEN),
        };
        if let Ok(val) = axum::http::HeaderValue::from_str(&len.to_string()) {
            parts.headers.insert(axum::http::header::CONTENT_LENGTH, val);
        }
        return axum::response::Response::from_parts(parts, axum::body::Body::empty());
    }
    let bytes = match tokio::task::spawn_blocking(move || std::fs::read(&target_canon)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => {
            return front_status_response(axum::http::StatusCode::NOT_FOUND);
        }
        _ => return front_status_response(axum::http::StatusCode::FORBIDDEN),
    };
    if let Ok(val) = axum::http::HeaderValue::from_str(&bytes.len().to_string()) {
        parts.headers.insert(axum::http::header::CONTENT_LENGTH, val);
    }
    axum::response::Response::from_parts(parts, axum::body::Body::from(bytes))
}
"##;

pub(crate) const FRONT_APPLY_FN: &str = r##"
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
    let req = match front_limit_request_body(req).await {
        Ok(req) => req,
        Err(res) => return res,
    };
    let is_head = req.method() == axum::http::Method::HEAD;
    let is_bypass_method = !matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD);
    let has_range = req.headers().contains_key(axum::http::header::RANGE);
    let client_accepts_gzip = req.headers().get_all(axum::http::header::ACCEPT_ENCODING).iter()
        .filter_map(|value| value.to_str().ok()).any(accepts_gzip);
    let cache_size_bytes = front_cache_size_bytes();
    let cache_key = if cache_size_bytes == 0 {
        None
    } else if cache_size_bytes != FRONT_CACHE_MB.saturating_mul(1024 * 1024) {
        front_cache_key(&req)
    } else if FRONT_CACHE_MB > 0 { front_cache_key(&req) } else { None };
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
    let sendfile_served = res.headers().contains_key("x-sendfile");
    if sendfile_served {
        res = front_intercept_sendfile(res, is_head).await;
    }
    let cacheable = !sendfile_served
        && cache_key.is_some()
        && res.status() != axum::http::StatusCode::PARTIAL_CONTENT
        && (200..300).contains(&res.status().as_u16())
        && front_response_cacheable(res.headers());
    if cacheable {
        if let Some(key) = cache_key {
            let (mut parts, body) = res.into_parts();
            parts.headers.remove(axum::http::header::SET_COOKIE);
            match axum::body::to_bytes(body, front_max_cache_item_bytes().saturating_add(4096)).await {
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
