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

fn random_b64url(n: usize) -> Result<String, &'static str> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = vec![0u8; n];
    SystemRandom::new().fill(&mut buf).map_err(|_| "system csprng failed")?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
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
    if client_id.is_empty() || redirect_uri.is_empty() || code_challenge.is_empty() {
        return Err("missing required authorize parameter");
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
    let claims = TraxTokenClaims {
        sub: entry.sub,
        role: entry.role,
        scopes: entry.scopes,
        epoch: CURRENT_KEY_EPOCH,
        exp: unix_now() + TOKEN_TTL_SECS,
        jti: random_b64url(16)?,
        pack: entry.pack,
    };
    mint_trax_token(&claims)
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
    axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>,
) -> axum::response::Response {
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
    let role = q.get("role").map(String::as_str).unwrap_or(OAUTH_DEFAULT_ROLE);
    let sub = q.get("sub").map(String::as_str).unwrap_or("oauth-user");
    let mut scopes = role_scope_mask(role).unwrap_or(0);
    if let Some(scope_str) = q.get("scope") {
        scopes = 0;
        for name in scope_str.split_whitespace() {
            if let Some(bit) = scope_bit_by_name(name) {
                scopes |= 1u64 << bit;
            }
        }
    }
    let pack = q.get("pack").cloned();
    match issue_auth_code(client_id, redirect_uri, challenge, sub, role, scopes, pack) {
        Ok(code) => {
            let state = q.get("state").cloned();
            let sep = if redirect_uri.contains('?') { '&' } else { '?' };
            let mut loc = format!("{redirect_uri}{sep}code={code}");
            if let Some(ref st) = state {
                loc.push_str(&format!("&state={st}"));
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
    let p = parse_token_params(&body);
    if p.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"unsupported_grant_type"}))).into_response();
    }
    let (Some(code), Some(client_id), Some(redirect_uri), Some(verifier)) = (
        p.get("code").map(String::as_str),
        p.get("client_id").map(String::as_str),
        p.get("redirect_uri").map(String::as_str),
        p.get("code_verifier").map(String::as_str),
    ) else {
        return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error":"invalid_request"}))).into_response();
    };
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
}
"#;
