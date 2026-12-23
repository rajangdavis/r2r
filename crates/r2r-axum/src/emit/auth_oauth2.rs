#![forbid(unsafe_code)]

use crate::ir_auth::{AuthSpec, OAuth2Spec};
use std::fmt::Write as _;

fn rust_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// Emit OAuth 2.1 + PKCE (`S256`) + RFC 9728/8414 metadata runtime inside `src/auth.rs`.
pub fn emit_oauth2_runtime(out: &mut String, auth: &AuthSpec, oauth: &OAuth2Spec) {
    let scopes: Vec<&str> = auth.scopes.iter().map(|s| s.name.as_str()).collect();
    let issuer = oauth.issuer.trim_end_matches('/');
    let auth_ep = format!("{issuer}{}", oauth.authorize_path);
    let tok_ep = format!("{issuer}{}", oauth.token_path);
    let default_role = auth.roles.first().map(|r| r.name.as_str()).unwrap_or("user");
    let pr_json = serde_json::json!({
        "resource": oauth.resource,
        "authorization_servers": [oauth.issuer],
        "scopes_supported": scopes,
        "bearer_methods_supported": ["header"],
    })
    .to_string();
    let as_json = serde_json::json!({
        "issuer": oauth.issuer,
        "authorization_endpoint": auth_ep,
        "token_endpoint": tok_ep,
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": scopes,
    })
    .to_string();
    let _ = writeln!(out, "pub const OAUTH_DEFAULT_ROLE: &str = {};", rust_str(default_role));
    let _ = writeln!(out, "pub fn oauth_protected_resource_json() -> &'static str {{ {} }}", rust_str(&pr_json));
    let _ = writeln!(out, "pub fn oauth_authorization_server_json() -> &'static str {{ {} }}\n", rust_str(&as_json));
    out.push_str(OAUTH2_RUNTIME);
}

const OAUTH2_RUNTIME: &str = r#"/// Verify RFC 7636 PKCE `S256` verifier against challenge in constant time.
pub fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> bool {
    let len = code_verifier.len();
    if !(43..=128).contains(&len) {
        return false;
    }
    if !code_verifier.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')) {
        return false;
    }
    let hash = ring::digest::digest(&ring::digest::SHA256, code_verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(hash.as_ref());
    ct_eq(computed.as_bytes(), code_challenge.as_bytes())
}

struct AuthCodeEntry {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    sub: String,
    role: String,
    scopes: u64,
    pack: Option<String>,
    exp: u64,
}

static AUTH_CODES: OnceLock<Mutex<HashMap<String, AuthCodeEntry>>> = OnceLock::new();
static OAUTH_CLIENTS: OnceLock<RwLock<HashMap<String, Vec<String>>>> = OnceLock::new();

pub fn is_valid_http_redirect_uri(uri: &str) -> bool {
    if uri.is_empty() || uri.bytes().any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace() || b == b'#') {
        return false;
    }
    let rest = if let Some(r) = uri.strip_prefix("https://") {
        r
    } else if let Some(r) = uri.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    !authority.is_empty() && !authority.contains('@')
}

pub fn register_oauth_client(client_id: &str, redirect_uris: &[&str]) -> Result<(), &'static str> {
    if client_id.is_empty() || redirect_uris.is_empty() {
        return Err("client_id and redirect_uris must be non-empty");
    }
    let mut uris = Vec::with_capacity(redirect_uris.len());
    for u in redirect_uris {
        if !is_valid_http_redirect_uri(u) {
            return Err("invalid oauth redirect_uri");
        }
        uris.push((*u).to_string());
    }
    let lock = OAUTH_CLIENTS.get_or_init(|| RwLock::new(HashMap::new()));
    let mut map = lock.write().map_err(|_| "lock poisoned")?;
    map.insert(client_id.to_string(), uris);
    Ok(())
}

pub fn clear_oauth_clients() {
    if let Some(lock) = OAUTH_CLIENTS.get() {
        if let Ok(mut map) = lock.write() {
            map.clear();
        }
    }
}

fn is_allowed_oauth_client(client_id: &str, redirect_uri: &str) -> bool {
    if client_id.is_empty() || !is_valid_http_redirect_uri(redirect_uri) {
        return false;
    }
    if let Some(lock) = OAUTH_CLIENTS.get() {
        if let Ok(map) = lock.read() {
            if let Some(uris) = map.get(client_id) {
                if uris.iter().any(|u| u == redirect_uri) {
                    return true;
                }
            }
        }
    }
    if let Ok(raw) = std::env::var("SOKURYU_OAUTH_CLIENTS") {
        if let Ok(env_map) = serde_json::from_str::<HashMap<String, Vec<String>>>(&raw) {
            if let Some(uris) = env_map.get(client_id) {
                if uris.iter().any(|u| u == redirect_uri && is_valid_http_redirect_uri(u)) {
                    return true;
                }
            }
        }
    }
    false
}

fn percent_encode_component(val: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(val.len());
    for &b in val.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn random_b64url(n: usize) -> Result<String, &'static str> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = zeroize::Zeroizing::new(vec![0u8; n]);
    SystemRandom::new().fill(&mut *buf).map_err(|_| "system csprng failed")?;
    Ok(URL_SAFE_NO_PAD.encode(&*buf))
}

pub fn issue_auth_code(
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    sub: &str,
    role: &str,
    scopes: u64,
    pack: Option<String>,
) -> Result<String, &'static str> {
    if client_id.is_empty() || !is_valid_http_redirect_uri(redirect_uri) || code_challenge.is_empty() {
        return Err("missing or invalid authorize parameter");
    }
    let code = random_b64url(32)?;
    let entry = AuthCodeEntry {
        client_id: client_id.to_string(),
        redirect_uri: redirect_uri.to_string(),
        code_challenge: code_challenge.to_string(),
        sub: sub.to_string(),
        role: role.to_string(),
        scopes,
        pack,
        exp: unix_now() + 300,
    };
    let mut map = AUTH_CODES.get_or_init(|| Mutex::new(HashMap::new())).lock().map_err(|_| "lock poisoned")?;
    map.insert(code.clone(), entry);
    Ok(code)
}

pub fn exchange_auth_code(
    code: &str,
    client_id: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<String, &'static str> {
    let entry = {
        let mut map = AUTH_CODES.get_or_init(|| Mutex::new(HashMap::new())).lock().map_err(|_| "lock poisoned")?;
        map.remove(code).ok_or("invalid or already-used authorization code")?
    };
    if entry.exp <= unix_now() {
        return Err("authorization code expired");
    }
    if entry.client_id != client_id || entry.redirect_uri != redirect_uri {
        return Err("client_id or redirect_uri mismatch");
    }
    if !verify_pkce_s256(code_verifier, &entry.code_challenge) {
        return Err("pkce code_verifier verification failed");
    }
    let claims = SokuryuTokenClaims {
        sub: entry.sub,
        role: entry.role,
        scopes: entry.scopes,
        epoch: CURRENT_KEY_EPOCH,
        exp: unix_now() + TOKEN_TTL_SECS,
        jti: random_b64url(16)?,
        pack: entry.pack,
    };
    mint_sokuryu_token(&claims)
}

pub async fn oauth_protected_resource_metadata() -> impl IntoResponse {
    (
        axum::http::StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        oauth_protected_resource_json(),
    )
}

pub async fn oauth_authorization_server_metadata() -> impl IntoResponse {
    (
        axum::http::StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        oauth_authorization_server_json(),
    )
}

pub async fn oauth_authorize(
    headers: axum::http::HeaderMap,
    axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>,
) -> axum::response::Response {
    let Some(token) = extract_http_token(&headers) else {
        return unauthorized_response();
    };
    let principal = match verify_sokuryu_token(&token) {
        Ok(c) => c,
        Err(AuthError::RateLimited) => {
            return (axum::http::StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
        }
        Err(_) => return unauthorized_response(),
    };
    if q.get("response_type").map(String::as_str) != Some("code") {
        return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"unsupported_response_type"}))).into_response();
    }
    if q.get("code_challenge_method").map(String::as_str) != Some("S256") {
        return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"invalid_request","error_description":"PKCE S256 required"}))).into_response();
    }
    let (Some(client_id), Some(redirect_uri), Some(challenge)) = (
        q.get("client_id").map(String::as_str),
        q.get("redirect_uri").map(String::as_str),
        q.get("code_challenge").map(String::as_str),
    ) else {
        return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"invalid_request"}))).into_response();
    };
    if !is_allowed_oauth_client(client_id, redirect_uri) {
        return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"invalid_request","error_description":"unknown client_id or disallowed redirect_uri"}))).into_response();
    }
    let state = q.get("state").cloned();
    if state.as_deref().is_some_and(|s| s.bytes().any(|b| b < 0x20 || b == 0x7f)) {
        return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"invalid_request","error_description":"invalid control characters in state"}))).into_response();
    }
    let mut scopes = principal.scopes;
    if let Some(scope_str) = q.get("scope") {
        let mut req_scopes = 0u64;
        for name in scope_str.split_whitespace() {
            let Some(bit) = scope_bit_by_name(name) else {
                return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"invalid_scope"}))).into_response();
            };
            let mask = 1u64 << bit;
            if (principal.scopes & mask) == 0 {
                return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"invalid_scope"}))).into_response();
            }
            req_scopes |= mask;
        }
        scopes = req_scopes;
    }
    match issue_auth_code(client_id, redirect_uri, challenge, &principal.sub, &principal.role, scopes, principal.pack) {
        Ok(code) => {
            let sep = if redirect_uri.contains('?') { '&' } else { '?' };
            let mut loc = format!("{redirect_uri}{sep}code={code}");
            if let Some(ref st) = state {
                loc.push_str("&state=");
                loc.push_str(&percent_encode_component(st));
            }
            (
                axum::http::StatusCode::FOUND,
                [(axum::http::header::LOCATION, loc)],
                axum::Json(serde_json::json!({"code": code, "state": state})),
            )
                .into_response()
        }
        Err(msg) => (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"invalid_request","error_description":msg}))).into_response(),
    }
}

fn decode_form_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = ((bytes[i + 1] as char).to_digit(16), (bytes[i + 2] as char).to_digit(16)) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_token_params(body: &str) -> HashMap<String, String> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(trimmed) {
            return map;
        }
    }
    let mut map = HashMap::new();
    for pair in trimmed.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(decode_form_component(k), decode_form_component(v));
        }
    }
    map
}

pub async fn oauth_token(body: String) -> axum::response::Response {
    let body = zeroize::Zeroizing::new(body);
    let mut p = parse_token_params(&body);
    let resp = if p.get("grant_type").map(String::as_str) != Some("authorization_code") {
        (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"unsupported_grant_type"}))).into_response()
    } else if let (Some(code), Some(client_id), Some(redirect_uri), Some(verifier)) = (
        p.get("code").map(String::as_str),
        p.get("client_id").map(String::as_str),
        p.get("redirect_uri").map(String::as_str),
        p.get("code_verifier").map(String::as_str),
    ) {
        match exchange_auth_code(code, client_id, redirect_uri, verifier) {
            Ok(token) => (
                axum::http::StatusCode::OK,
                [(axum::http::header::CACHE_CONTROL, "no-store")],
                axum::Json(serde_json::json!({
                    "access_token": token,
                    "token_type": "Bearer",
                    "expires_in": TOKEN_TTL_SECS,
                })),
            )
                .into_response(),
            Err(msg) => (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"invalid_grant","error_description":msg}))).into_response(),
        }
    } else {
        (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"invalid_request"}))).into_response()
    };
    for v in p.values_mut() {
        zeroize::Zeroize::zeroize(v);
    }
    resp
}
"#;
