use crate::ir::TowerLayerSpec;
use r2r_core::emit_util::escape_rust_str;
use std::fmt::Write as _;

fn format_skip_paths(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return String::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|p| format!("\"{}\"", escape_rust_str(p)))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn emit_fetch_metadata_consts(out: &mut String, layer: &TowerLayerSpec) {
    let skip_items = format_skip_paths(layer.options.get("skip_paths").map(String::as_str));
    out.push_str("pub const FETCH_METADATA_ENABLED: bool = true;\n");
    let _ = writeln!(
        out,
        "pub const FETCH_METADATA_SKIP_PATHS: &[&str] = &[{skip_items}];"
    );
}

pub(crate) fn emit_csrf_consts(out: &mut String, layer: &TowerLayerSpec) {
    let cookie = layer
        .options
        .get("cookie")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("_sokuryu_csrf");
    let header = layer
        .options
        .get("header")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("x-csrf-token");
    let secret_env = layer
        .options
        .get("secret_env")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("SECRET_KEY_BASE");
    let skip_items = format_skip_paths(layer.options.get("skip_paths").map(String::as_str));
    out.push_str("pub const CSRF_ENABLED: bool = true;\n");
    let _ = writeln!(
        out,
        "pub const CSRF_COOKIE_NAME: &str = \"{}\";",
        escape_rust_str(cookie)
    );
    let _ = writeln!(
        out,
        "pub const CSRF_HEADER_NAME: &str = \"{}\";",
        escape_rust_str(header)
    );
    let _ = writeln!(
        out,
        "pub const CSRF_SECRET_ENV: &str = \"{}\";",
        escape_rust_str(secret_env)
    );
    let _ = writeln!(out, "pub const CSRF_SKIP_PATHS: &[&str] = &[{skip_items}];");
}

pub(crate) fn emit_shared_security_helpers(out: &mut String) {
    out.push_str(r##"
fn path_matches_skip(path: &str, skip_paths: &[&str]) -> bool {
    skip_paths.iter().any(|p| {
        path == *p
            || (p.len() > 1
                && path.starts_with(p)
                && path.as_bytes().get(p.len()) == Some(&b'/'))
    })
}

fn sec_fetch_site_allowed(headers: &axum::http::HeaderMap) -> bool {
    for val in headers.get_all("sec-fetch-site") {
        let Ok(s) = val.to_str() else {
            return false;
        };
        let v = s.trim();
        if !(v.eq_ignore_ascii_case("same-origin")
            || v.eq_ignore_ascii_case("same-site")
            || v.eq_ignore_ascii_case("none"))
        {
            return false;
        }
    }
    true
}

fn forbidden_plain(msg: &'static str) -> axum::response::Response {
    let mut res = axum::response::Response::new(axum::body::Body::from(msg));
    *res.status_mut() = axum::http::StatusCode::FORBIDDEN;
    res.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    res
}
"##);
}

pub(crate) fn emit_shared_form_helpers(out: &mut String) {
    out.push_str(r##"
fn is_form_urlencoded(ct: &str) -> bool {
    ct.split(';')
        .next()
        .map(|m| m.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"))
        .unwrap_or(false)
}

fn is_multipart_form_data(ct: &str) -> bool {
    ct.split(';')
        .next()
        .map(|m| m.trim().eq_ignore_ascii_case("multipart/form-data"))
        .unwrap_or(false)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_form(input: &[u8]) -> String {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < input.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_form_field(body: &[u8], target: &str) -> Option<String> {
    for pair in body.split(|&b| b == b'&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.iter().position(|&b| b == b'=') {
            Some(pos) => (&pair[..pos], &pair[pos + 1..]),
            None => (pair, &[][..]),
        };
        if k == target.as_bytes() || percent_decode_form(k) == target {
            return Some(percent_decode_form(v));
        }
    }
    None
}

fn extract_multipart_boundary(content_type: &str) -> Option<&str> {
    for param in content_type.split(';').skip(1) {
        if let Some((k, v)) = param.split_once('=') {
            if k.trim().eq_ignore_ascii_case("boundary") {
                let val = v.trim();
                let unquoted = val
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(val);
                if !unquoted.is_empty() {
                    return Some(unquoted);
                }
            }
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn multipart_part_matches_name(headers_raw: &str, target: &str) -> bool {
    for line in headers_raw.lines() {
        let line = line.trim();
        let Some((hname, hval)) = line.split_once(':') else {
            continue;
        };
        if !hname.trim().eq_ignore_ascii_case("content-disposition") {
            continue;
        }
        for param in hval.split(';').skip(1) {
            if let Some((k, v)) = param.split_once('=') {
                if k.trim().eq_ignore_ascii_case("name") {
                    let val = v.trim();
                    let unquoted = val
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .unwrap_or(val);
                    if unquoted == target {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn extract_multipart_field(body: &[u8], content_type: &str, target: &str) -> Option<String> {
    let boundary = extract_multipart_boundary(content_type)?;
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut cursor = find_subslice(body, delim_bytes)?;
    loop {
        cursor += delim_bytes.len();
        if cursor >= body.len() || body[cursor..].starts_with(b"--") {
            break;
        }
        if body[cursor..].starts_with(b"\r\n") {
            cursor += 2;
        } else if body[cursor..].starts_with(b"\n") {
            cursor += 1;
        }
        let next_rel = find_subslice(&body[cursor..], delim_bytes)?;
        let mut part = &body[cursor..cursor + next_rel];
        if let Some(stripped) = part.strip_suffix(b"\r\n") {
            part = stripped;
        } else if let Some(stripped) = part.strip_suffix(b"\n") {
            part = stripped;
        }
        let split = find_subslice(part, b"\r\n\r\n")
            .map(|idx| (idx, 4))
            .or_else(|| find_subslice(part, b"\n\n").map(|idx| (idx, 2)));
        if let Some((sep_idx, sep_len)) = split {
            if let Ok(headers_str) = std::str::from_utf8(&part[..sep_idx]) {
                if multipart_part_matches_name(headers_str, target) {
                    return std::str::from_utf8(&part[sep_idx + sep_len..])
                        .ok()
                        .map(str::to_string);
                }
            }
        }
        cursor += next_rel;
    }
    None
}
"##);
}

pub(crate) fn emit_axum_fetch_metadata_fn(out: &mut String) {
    out.push_str(r##"
async fn apply_fetch_metadata(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    ) || path_matches_skip(req.uri().path(), FETCH_METADATA_SKIP_PATHS)
    {
        return next.run(req).await;
    }
    if !sec_fetch_site_allowed(req.headers()) {
        return forbidden_plain("cross-site request blocked");
    }
    next.run(req).await
}
"##);
}

pub(crate) fn emit_axum_csrf_fn(out: &mut String) {
    out.push_str(r##"
/// Per-request CSRF authenticity token inserted into request extensions by `apply_csrf`.
#[derive(Debug, Clone)]
pub struct CsrfToken(pub String);

static CSRF_KEY: std::sync::OnceLock<ring::hmac::Key> = std::sync::OnceLock::new();

struct CsrfHkdfLen;

impl ring::hkdf::KeyType for CsrfHkdfLen {
    fn len(&self) -> usize {
        32
    }
}

/// Derive and cache the process-wide CSRF HMAC-SHA256 signing key from raw secret bytes.
pub fn init_csrf_key_from_bytes(secret: &[u8]) -> Result<(), String> {
    if secret.len() < 32 {
        return Err(format!(
            "{CSRF_SECRET_ENV} must be at least 32 bytes (got {})",
            secret.len()
        ));
    }
    let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"sokuryu:csrf:v1");
    let prk = salt.extract(secret);
    let info: [&[u8]; 1] = [b"cookie-hmac"];
    let okm = prk
        .expand(&info, CsrfHkdfLen)
        .map_err(|_| "failed to expand CSRF HKDF key".to_string())?;
    let mut derived = zeroize::Zeroizing::new([0u8; 32]);
    okm.fill(&mut *derived)
        .map_err(|_| "failed to fill CSRF HKDF key".to_string())?;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &*derived);
    let _ = CSRF_KEY.set(key);
    Ok(())
}

/// Initialize the CSRF HMAC-SHA256 signing key from `CSRF_SECRET_ENV` (fails closed if missing or < 32 bytes).
pub fn init_csrf_key() -> Result<(), String> {
    let secret = zeroize::Zeroizing::new(
        std::env::var(CSRF_SECRET_ENV)
            .map_err(|_| format!("missing required CSRF secret env var {CSRF_SECRET_ENV}"))?,
    );
    init_csrf_key_from_bytes(secret.as_bytes())
}

fn extract_csrf_cookie(headers: &axum::http::HeaderMap) -> Option<&str> {
    for hdr in headers.get_all(axum::http::header::COOKIE) {
        let Ok(s) = hdr.to_str() else {
            continue;
        };
        for pair in s.split(';') {
            let pair = pair.trim();
            if let Some((k, v)) = pair.split_once('=') {
                if k.trim() == CSRF_COOKIE_NAME {
                    return Some(v.trim());
                }
            }
        }
    }
    None
}

fn verify_csrf_cookie(raw_cookie: &str) -> Option<&str> {
    let key = CSRF_KEY.get()?;
    let (token_b64, mac_b64) = raw_cookie.split_once('.')?;
    if token_b64.is_empty() || mac_b64.len() != 43 {
        return None;
    }
    let mut mac_buf = [0u8; 48];
    let n = base64::Engine::decode_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        mac_b64.as_bytes(),
        &mut mac_buf,
    )
    .ok()?;
    if n != 32 {
        return None;
    }
    let mac = &mac_buf[..32];
    let name_bytes = CSRF_COOKIE_NAME.as_bytes();
    let tok_bytes = token_b64.as_bytes();
    let total_len = name_bytes.len() + 1 + tok_bytes.len();
    if total_len <= 256 {
        let mut msg = [0u8; 256];
        msg[..name_bytes.len()].copy_from_slice(name_bytes);
        msg[name_bytes.len()] = b'=';
        msg[name_bytes.len() + 1..total_len].copy_from_slice(tok_bytes);
        ring::hmac::verify(key, &msg[..total_len], mac).ok()?;
    } else {
        let mut msg = Vec::with_capacity(total_len);
        msg.extend_from_slice(name_bytes);
        msg.push(b'=');
        msg.extend_from_slice(tok_bytes);
        ring::hmac::verify(key, &msg, mac).ok()?;
    }
    Some(token_b64)
}

fn sign_csrf_token(token_b64: &str) -> Option<String> {
    let key = CSRF_KEY.get()?;
    let name_bytes = CSRF_COOKIE_NAME.as_bytes();
    let tok_bytes = token_b64.as_bytes();
    let total_len = name_bytes.len() + 1 + tok_bytes.len();
    let tag = if total_len <= 256 {
        let mut msg = [0u8; 256];
        msg[..name_bytes.len()].copy_from_slice(name_bytes);
        msg[name_bytes.len()] = b'=';
        msg[name_bytes.len() + 1..total_len].copy_from_slice(tok_bytes);
        ring::hmac::sign(key, &msg[..total_len])
    } else {
        let mut msg = Vec::with_capacity(total_len);
        msg.extend_from_slice(name_bytes);
        msg.push(b'=');
        msg.extend_from_slice(tok_bytes);
        ring::hmac::sign(key, &msg)
    };
    let mac_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        tag.as_ref(),
    );
    Some(format!("{token_b64}.{mac_b64}"))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq as _;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn generate_csrf_token() -> Option<String> {
    let rng = ring::rand::SystemRandom::new();
    let mut raw = zeroize::Zeroizing::new([0u8; 32]);
    ring::rand::SecureRandom::fill(&rng, &mut *raw).ok()?;
    Some(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &*raw,
    ))
}

async fn apply_csrf(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let is_safe = matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    );
    if is_safe {
        let existing = extract_csrf_cookie(req.headers())
            .and_then(verify_csrf_cookie)
            .map(str::to_string);
        let (token, set_cookie) = match existing {
            Some(tok) => (tok, None),
            None => {
                let Some(tok) = generate_csrf_token() else {
                    let mut res = axum::response::Response::new(axum::body::Body::from(
                        "CSRF token generation failed",
                    ));
                    *res.status_mut() = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
                    return res;
                };
                let Some(signed) = sign_csrf_token(&tok) else {
                    let mut res = axum::response::Response::new(axum::body::Body::from(
                        "CSRF key not initialized",
                    ));
                    *res.status_mut() = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
                    return res;
                };
                let cookie_hdr = if FORCE_SSL {
                    format!("{CSRF_COOKIE_NAME}={signed}; HttpOnly; SameSite=Lax; Path=/; Secure")
                } else {
                    format!("{CSRF_COOKIE_NAME}={signed}; HttpOnly; SameSite=Lax; Path=/")
                };
                (tok, Some(cookie_hdr))
            }
        };
        req.extensions_mut().insert(CsrfToken(token));
        let mut res = next.run(req).await;
        if let Some(cookie_hdr) = set_cookie {
            if let Ok(val) = axum::http::HeaderValue::from_str(&cookie_hdr) {
                res.headers_mut().append(axum::http::header::SET_COOKIE, val);
            }
        }
        return res;
    }

    if path_matches_skip(req.uri().path(), CSRF_SKIP_PATHS) {
        return next.run(req).await;
    }
    if !sec_fetch_site_allowed(req.headers()) {
        return forbidden_plain("cross-site request blocked");
    }
    let Some(cookie_token) = extract_csrf_cookie(req.headers())
        .and_then(verify_csrf_cookie)
        .map(str::to_string)
    else {
        return forbidden_plain("missing or invalid CSRF cookie");
    };

    let header_token = axum::http::header::HeaderName::from_bytes(CSRF_HEADER_NAME.as_bytes())
        .ok()
        .and_then(|name| req.headers().get(&name))
        .and_then(|v| v.to_str().ok());
    if let Some(submitted) = header_token {
        if !ct_eq(cookie_token.as_bytes(), submitted.trim().as_bytes()) {
            return forbidden_plain("invalid CSRF token");
        }
        req.extensions_mut().insert(CsrfToken(cookie_token));
        return next.run(req).await;
    }

    let ct_owned = req
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let is_form = ct_owned.as_deref().map(is_form_urlencoded).unwrap_or(false);
    let is_mp = ct_owned
        .as_deref()
        .map(is_multipart_form_data)
        .unwrap_or(false);
    if !is_form && !is_mp {
        return forbidden_plain("missing CSRF token");
    }

    let (mut parts, body) = req.into_parts();
    let Ok(bytes): Result<bytes::Bytes, _> = axum::body::to_bytes(body, 2 * 1024 * 1024).await
    else {
        return forbidden_plain("CSRF request body too large");
    };
    let submitted = if is_form {
        extract_form_field(&bytes, "authenticity_token")
    } else if let Some(ct) = ct_owned.as_deref() {
        extract_multipart_field(&bytes, ct, "authenticity_token")
    } else {
        None
    };
    let Some(submitted) = submitted else {
        return forbidden_plain("missing CSRF token");
    };
    if !ct_eq(cookie_token.as_bytes(), submitted.trim().as_bytes()) {
        return forbidden_plain("invalid CSRF token");
    }
    parts.extensions.insert(CsrfToken(cookie_token));
    let rebuilt = axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes));
    next.run(rebuilt).await
}
"##);
}
