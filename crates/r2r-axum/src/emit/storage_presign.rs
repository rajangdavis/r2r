//! SigV4 query presigner, local HMAC direct-upload tokens, and `src/storage_routes.rs` emitter.

use crate::ir::AxumIr;
use r2r_jobs::JobsBackend;

pub(crate) const STORAGE_DIRECT_UPLOAD_TYPES: &str = r##"#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirectUploadSpec {
    pub key: String,
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub expires_at_unix: i64,
    pub signed_id: String,
    pub service_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalUploadClaims {
    #[serde(default)]
    pub purpose: String,
    pub key: String,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub byte_size: usize,
    #[serde(default)]
    pub checksum_sha256: Option<String>,
    pub exp: i64,
}



pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let mut out: String = base.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' }).collect();
    while out.starts_with('.') { out.remove(0); }
    if out.is_empty() { "blob".to_string() } else { out.chars().take(120).collect() }
}

fn presign_now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn presign_amz_date(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}{m:02}{d:02}T{:02}{:02}{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60)
}

pub fn current_amz_date() -> String { presign_amz_date(presign_now_unix()) }

pub fn endpoint_host(endpoint: &str) -> String {
    endpoint.trim().trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or("localhost").to_string()
}

/// RFC 3986 URI path encoding preserving `/` separators for AWS SigV4 canonical URI.
pub fn uri_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') { out.push(b as char); }
        else { let _ = std::fmt::Write::write_fmt(&mut out, format_args!("%{:02X}", b)); }
    }
    out
}

/// Strict RFC 3986 URI component encoding (including `/`) for SigV4 query values.
pub fn uri_encode_component(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for &b in val.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') { out.push(b as char); }
        else { let _ = std::fmt::Write::write_fmt(&mut out, format_args!("%{:02X}", b)); }
    }
    out
}
"##;

pub(crate) const STORAGE_PRESIGN_CRYPTO: &str = r##"fn presign_hex_nib_char(nib: u8) -> char {
    let lo = nib & 0x0f;
    let diff = core::hint::black_box(9u8).wrapping_sub(lo);
    let mask = core::hint::black_box((diff >> 7).wrapping_neg());
    let byte = b'0'.wrapping_add(lo).wrapping_add(mask & 39);
    (byte & 0x7f) as char
}

fn presign_hex_encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(presign_hex_nib_char(b >> 4));
        out.push(presign_hex_nib_char(b));
    }
    out
}

fn presign_hex_nibble(b: u8) -> Option<u8> {
    let lt = |x: u8, bound: u8| -> u8 { ((u16::from(x).wrapping_sub(u16::from(bound))) >> 15) as u8 };
    let m_dec = (lt(b, b'9' + 1) & (1 ^ lt(b, b'0'))).wrapping_neg();
    let m_low = (lt(b, b'f' + 1) & (1 ^ lt(b, b'a'))).wrapping_neg();
    let m_upp = (lt(b, b'F' + 1) & (1 ^ lt(b, b'A'))).wrapping_neg();
    if (m_dec | m_low | m_upp) == 0 {
        return None;
    }
    Some(
        (m_dec & b.wrapping_sub(b'0'))
            | (m_low & b.wrapping_sub(b'a').wrapping_add(10))
            | (m_upp & b.wrapping_sub(b'A').wrapping_add(10)),
    )
}

fn presign_hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = presign_hex_nibble(bytes[i])?;
        let lo = presign_hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    let k = ::ring::hmac::Key::new(::ring::hmac::HMAC_SHA256, key);
    zeroize::Zeroizing::new(::ring::hmac::sign(&k, data).as_ref().to_vec())
}

/// Pure-Rust AWS Signature Version 4 header signer (S3, R2, MinIO, GCS XML API).
#[allow(clippy::too_many_arguments)]
pub fn sign_sigv4_headers(
    method: &str, host: &str, canonical_uri: &str, query: &str, payload_sha256: &str,
    region: &str, service: &str, access_key: &str, secret_key: &str, amz_date: &str,
) -> Vec<(String, String)> {
    let date_stamp = if amz_date.len() >= 8 { &amz_date[..8] } else { amz_date };
    let canonical_headers = format!("host:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!("{method}\n{canonical_uri}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}");
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}", compute_sha256_hex(canonical_request.as_bytes()));
    let aws4_secret = zeroize::Zeroizing::new(format!("AWS4{secret_key}"));
    let k_date = hmac_sha256(aws4_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = presign_hex_encode_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let authorization = format!("AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}");
    vec![
        ("Host".to_string(), host.to_string()),
        ("x-amz-content-sha256".to_string(), payload_sha256.to_string()),
        ("x-amz-date".to_string(), amz_date.to_string()),
        ("Authorization".to_string(), authorization),
    ]
}

/// Pure-Rust AWS SigV4 query-string presigner (works for AWS S3 and GCS S3-compatible XML API).
#[allow(clippy::too_many_arguments)]
pub fn presign_sigv4_url_at(
    method: &str, endpoint: &str, bucket: &str, region: &str, service: &str,
    access_key: &str, secret_key: &str, key: &str, content_type: Option<&str>,
    checksum_sha256: Option<&str>, expires_in: u64, amz_date: &str, now_unix: i64,
) -> Result<DirectUploadSpec, String> {
    validate_storage_key(key)?;
    if expires_in == 0 || expires_in > 604_800 {
        return Err(format!("presign expires_in `{expires_in}` must be in 1..=604800"));
    }
    let date_stamp = if amz_date.len() >= 8 { &amz_date[..8] } else { amz_date };
    let host = endpoint_host(endpoint);
    let canonical_uri = uri_encode_path(&format!("/{bucket}/{key}"));
    let mut hdr_map = std::collections::BTreeMap::<&str, String>::new();
    hdr_map.insert("host", host);
    let mut client_headers = Vec::new();
    if let Some(ct) = content_type.filter(|s| !s.is_empty()) {
        hdr_map.insert("content-type", ct.to_string());
        client_headers.push(("Content-Type".to_string(), ct.to_string()));
    }
    if let Some(cs) = checksum_sha256.filter(|s| !s.is_empty()) {
        hdr_map.insert("x-amz-checksum-sha256", cs.to_string());
        client_headers.push(("x-amz-checksum-sha256".to_string(), cs.to_string()));
    }
    let signed_headers: String = hdr_map.keys().copied().collect::<Vec<_>>().join(";");
    let mut canonical_headers = String::new();
    for (k, v) in &hdr_map {
        canonical_headers.push_str(k); canonical_headers.push(':'); canonical_headers.push_str(v); canonical_headers.push('\n');
    }
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let cred = format!("{access_key}/{scope}");
    let exp_str = expires_in.to_string();
    let query_params = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", cred.as_str()),
        ("X-Amz-Date", amz_date),
        ("X-Amz-Expires", exp_str.as_str()),
        ("X-Amz-SignedHeaders", signed_headers.as_str()),
    ];
    let canonical_query = query_params.iter().map(|(k, v)| format!("{}={}", uri_encode_component(k), uri_encode_component(v))).collect::<Vec<_>>().join("&");
    let canonical_request = format!("{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", compute_sha256_hex(canonical_request.as_bytes()));
    let aws4_secret = zeroize::Zeroizing::new(format!("AWS4{secret_key}"));
    let k_date = hmac_sha256(aws4_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = presign_hex_encode_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let url = format!("{}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}", endpoint.trim_end_matches('/'));
    Ok(DirectUploadSpec {
        key: key.to_string(), url, method: method.to_string(), headers: client_headers,
        expires_at_unix: now_unix.saturating_add(expires_in as i64), signed_id: signature, service_name: service.to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn presign_sigv4_url(
    method: &str, endpoint: &str, bucket: &str, region: &str, service: &str,
    access_key: &str, secret_key: &str, key: &str, content_type: Option<&str>,
    checksum_sha256: Option<&str>, expires_in: u64,
) -> Result<DirectUploadSpec, String> {
    let now = presign_now_unix();
    presign_sigv4_url_at(method, endpoint, bucket, region, service, access_key, secret_key, key, content_type, checksum_sha256, expires_in, &presign_amz_date(now), now)
}

pub fn generate_blob_key() -> Result<String, String> {
    let mut buf = [0u8; 16];
    ::ring::rand::SecureRandom::fill(&::ring::rand::SystemRandom::new(), &mut buf)
        .map_err(|_| "CSPRNG failure".to_string())?;
    Ok(presign_hex_encode_lower(&buf))
}

fn local_signing_secret() -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let raw = std::env::var("SOKURYU_STORAGE_SECRET").ok().filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("SECRET_KEY_BASE").ok().filter(|s| !s.trim().is_empty()))
        .ok_or_else(|| "storage signing secret missing: set SOKURYU_STORAGE_SECRET or SECRET_KEY_BASE".to_string())?;
    Ok(zeroize::Zeroizing::new(raw.into_bytes()))
}

fn presign_ct_eq(a: &[u8], b: &[u8]) -> bool {
    static CT_KEY: std::sync::OnceLock<::ring::hmac::Key> = std::sync::OnceLock::new();
    let key = CT_KEY.get_or_init(|| {
        let mut raw = zeroize::Zeroizing::new([0u8; 32]);
        ::ring::rand::SecureRandom::fill(&::ring::rand::SystemRandom::new(), &mut *raw)
            .expect("CSPRNG failure");
        ::ring::hmac::Key::new(::ring::hmac::HMAC_SHA256, &*raw)
    });
    let tag = ::ring::hmac::sign(key, a);
    ::ring::hmac::verify(key, b, tag.as_ref()).is_ok()
}

pub fn verify_direct_upload_bearer(token: &str) -> bool {
    let expected = std::env::var("SOKURYU_DIRECT_UPLOAD_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| zeroize::Zeroizing::new(s.into_bytes()))
        .or_else(|| local_signing_secret().ok());
    let Some(expected) = expected else { return false; };
    presign_ct_eq(&expected, token.as_bytes())
}

pub fn verify_sha256_hex_ct(actual_lower_hex: &str, expected_hex: &str) -> bool {
    let exp_lc = expected_hex.to_ascii_lowercase();
    presign_ct_eq(actual_lower_hex.as_bytes(), exp_lc.as_bytes())
}

fn sign_local_claims(claims: &LocalUploadClaims) -> Result<String, String> {
    use ::base64::Engine as _;
    let json = serde_json::to_string(claims).map_err(|e| format!("encode upload claims: {e}"))?;
    let b64 = ::base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes());
    let msg = format!("{}:{b64}", claims.purpose);
    let secret = local_signing_secret()?;
    let sig = presign_hex_encode_lower(&hmac_sha256(&secret, msg.as_bytes()));
    Ok(format!("{b64}.{sig}"))
}

pub fn presign_local_upload_at(
    key: &str, content_type: Option<&str>, byte_size: usize, checksum_sha256: Option<&str>,
    expires_in: u64, now_unix: i64, service_name: &str,
) -> Result<DirectUploadSpec, String> {
    validate_storage_key(key)?;
    if expires_in == 0 || expires_in > 604_800 {
        return Err(format!("presign expires_in `{expires_in}` must be in 1..=604800"));
    }
    let exp = now_unix.saturating_add(expires_in as i64);
    let claims = LocalUploadClaims {
        purpose: "upload".to_string(),
        key: key.to_string(),
        content_type: content_type.filter(|s| !s.is_empty()).map(str::to_string),
        byte_size,
        checksum_sha256: checksum_sha256.filter(|s| !s.is_empty()).map(str::to_string),
        exp,
    };
    let token = sign_local_claims(&claims)?;
    let mut headers = Vec::new();
    if let Some(ref ct) = claims.content_type { headers.push(("Content-Type".to_string(), ct.clone())); }
    if let Some(ref cs) = claims.checksum_sha256 { headers.push(("x-sokuryu-checksum-sha256".to_string(), cs.clone())); }
    Ok(DirectUploadSpec {
        key: key.to_string(), url: format!("/sokuryu/storage/direct_uploads/{token}"), method: "PUT".to_string(),
        headers, expires_at_unix: exp, signed_id: token, service_name: service_name.to_string(),
    })
}

pub fn presign_local_upload(
    key: &str, content_type: Option<&str>, byte_size: usize, checksum_sha256: Option<&str>, expires_in: u64, service_name: &str,
) -> Result<DirectUploadSpec, String> {
    presign_local_upload_at(key, content_type, byte_size, checksum_sha256, expires_in, presign_now_unix(), service_name)
}

fn verify_local_token_at(token: &str, expected_purpose: &str, now: i64) -> Result<LocalUploadClaims, String> {
    use ::base64::Engine as _;
    let (b64, sig_hex) = token.split_once('.').ok_or_else(|| "malformed storage token".to_string())?;
    if b64.is_empty() || sig_hex.contains('.') { return Err("malformed storage token".to_string()); }
    let sig_bytes = presign_hex_decode(sig_hex).ok_or_else(|| "invalid storage token signature".to_string())?;
    let secret = local_signing_secret()?;
    let k = ::ring::hmac::Key::new(::ring::hmac::HMAC_SHA256, &secret);
    let msg = format!("{expected_purpose}:{b64}");
    ::ring::hmac::verify(&k, msg.as_bytes(), &sig_bytes).map_err(|_| "storage token signature mismatch".to_string())?;
    let raw = ::base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64).map_err(|_| "invalid storage token payload".to_string())?;
    let claims: LocalUploadClaims = serde_json::from_slice(&raw).map_err(|_| "invalid storage token claims".to_string())?;
    if claims.purpose != expected_purpose { return Err("storage token purpose mismatch".to_string()); }
    if claims.exp <= now { return Err("storage token expired".to_string()); }
    validate_storage_key(&claims.key)?;
    Ok(claims)
}

pub fn verify_local_upload_token_at(token: &str, now: i64) -> Result<LocalUploadClaims, String> {
    verify_local_token_at(token, "upload", now)
}

pub fn verify_local_upload_token(token: &str) -> Result<LocalUploadClaims, String> {
    verify_local_upload_token_at(token, presign_now_unix())
}

pub fn verify_local_download_token_at(token: &str, now: i64) -> Result<LocalUploadClaims, String> {
    verify_local_token_at(token, "download", now)
}

pub fn verify_local_download_token(token: &str) -> Result<LocalUploadClaims, String> {
    verify_local_download_token_at(token, presign_now_unix())
}

pub fn presign_local_download_at(key: &str, expires_in: u64, now: i64) -> Result<String, String> {
    validate_storage_key(key)?;
    if expires_in == 0 || expires_in > 604_800 {
        return Err(format!("presign expires_in `{expires_in}` must be in 1..=604800"));
    }
    let claims = LocalUploadClaims {
        purpose: "download".to_string(), key: key.to_string(), content_type: None, byte_size: 0, checksum_sha256: None, exp: now.saturating_add(expires_in as i64),
    };
    Ok(format!("/sokuryu/storage/blobs/{}", sign_local_claims(&claims)?))
}

pub fn presign_local_download(key: &str, expires_in: u64) -> Result<String, String> {
    presign_local_download_at(key, expires_in, presign_now_unix())
}
"##;

/// Emit `src/storage_routes.rs` with Axum direct-upload endpoints.
pub(crate) fn emit_storage_routes_rs(ir: &AxumIr) -> String {
    let aw = if matches!(ir.jobs.backend, JobsBackend::Mysql | JobsBackend::Postgres) { ".await" } else { "" };
    let enqueue_arm = if ir.t6.has_storage_analyzers() {
        format!(
            "    let __apayload = serde_json::json!({{ \"key\": claims.key, \"content_type\": claims.content_type }}).to_string();\n    let _ = crate::routes::job_store().enqueue_with_options(\"analyzers\", \"__sokuryu_blob_analyze\", &__apayload, 3, 0, 0, None, None, None){aw};\n"
        )
    } else {
        String::new()
    };
    let auth_guard = if ir.has_auth() {
        "    if let Err(resp) = crate::auth::authorize_http_request(&headers, \"POST /sokuryu/storage/direct_uploads\", 0u64, \"\", &[], None) { return resp; }\n"
    } else {
        "    let __authorized = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|raw| raw.split_once(' ')).is_some_and(|(s, t)| s.eq_ignore_ascii_case(\"bearer\") && crate::storage::verify_direct_upload_bearer(t.trim()));\n    if !__authorized { return (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, \"Bearer\")], \"unauthorized\").into_response(); }\n"
    };
    STORAGE_ROUTES_TPL
        .replace("__AUTH_GUARD__", auth_guard)
        .replace("__ENQUEUE_ARM__", &enqueue_arm)
}

const STORAGE_ROUTES_TPL: &str = r##"#![forbid(unsafe_code)]
#![allow(dead_code)]

use axum::body::Bytes;
use axum::extract::Path;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};

#[derive(serde::Deserialize)]
struct DirectUploadCreateReq {
    filename: String,
    #[serde(default)]
    content_type: Option<String>,
    byte_size: usize,
    #[serde(default)]
    checksum_sha256: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

async fn create_direct_upload(headers: axum::http::HeaderMap, Json(req): Json<DirectUploadCreateReq>) -> Response {
__AUTH_GUARD__    if req.byte_size == 0 { return (StatusCode::BAD_REQUEST, "byte_size must be > 0").into_response(); }
    if req.byte_size > crate::storage::STORAGE_MAX_BYTES { return (StatusCode::PAYLOAD_TOO_LARGE, "byte_size exceeds max_bytes").into_response(); }
    let key = match req.key.filter(|k| !k.trim().is_empty()) {
        Some(k) => k,
        None => match crate::storage::generate_blob_key() {
            Ok(rand_key) => format!("uploads/{rand_key}/{}", crate::storage::sanitize_filename(&req.filename)),
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        },
    };
    if let Err(e) = crate::storage::validate_storage_key(&key) { return (StatusCode::BAD_REQUEST, e).into_response(); }
    match crate::storage::global().presign_upload(&key, req.content_type.as_deref(), req.byte_size, req.checksum_sha256.as_deref(), req.expires_in) {
        Ok(spec) => (StatusCode::CREATED, Json(spec)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

async fn receive_direct_upload(Path(token): Path<String>, body: Bytes) -> Response {
    let Ok(claims) = crate::storage::verify_local_upload_token(&token) else {
        return (StatusCode::FORBIDDEN, "invalid or expired direct upload token").into_response();
    };
    if body.len() > crate::storage::STORAGE_MAX_BYTES { return (StatusCode::PAYLOAD_TOO_LARGE, "upload body exceeds max_bytes").into_response(); }
    if claims.byte_size > 0 && body.len() != claims.byte_size { return (StatusCode::UNPROCESSABLE_ENTITY, "upload byte_size mismatch").into_response(); }
    if let Some(ref expected) = claims.checksum_sha256 {
        if !expected.is_empty() && !crate::storage::verify_sha256_hex_ct(&crate::storage::compute_sha256_hex(&body), expected) {
            return (StatusCode::UNPROCESSABLE_ENTITY, "upload checksum mismatch").into_response();
        }
    }
    if let Err(e) = crate::storage::global().put(&claims.key, &body).await { return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(); }
__ENQUEUE_ARM__    StatusCode::NO_CONTENT.into_response()
}

async fn serve_presigned_blob(Path(token): Path<String>) -> Response {
    let Ok(claims) = crate::storage::verify_local_download_token(&token) else {
        return (StatusCode::FORBIDDEN, "invalid or expired blob token").into_response();
    };
    match crate::storage::global().get(&claims.key).await {
        Ok(bytes) => (StatusCode::OK, [(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

pub fn direct_upload_router() -> Router {
    Router::new()
        .route("/sokuryu/storage/direct_uploads", post(create_direct_upload))
        .route("/sokuryu/storage/direct_uploads/{token}", put(receive_direct_upload))
        .route("/sokuryu/storage/blobs/{token}", get(serve_presigned_blob))
}
"##;
