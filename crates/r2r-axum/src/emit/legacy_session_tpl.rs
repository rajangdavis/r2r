//! Generated legacy-session coexistence bridge template source.
//!
//! Kept out of the LOC-limited emitter module; the emitter prepends per-kind
//! configuration constants before appending this body.

pub(crate) const BODY: &str = r###"
use axum::http::HeaderMap;
use base64::Engine as _;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct LegacySession {
    pub data: Value,
    pub token_id: Option<i64>,
    pub token_hash: Option<String>,
}

impl LegacySession {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.data.get(key).and_then(Value::as_str)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.data.get(key).and_then(Value::as_i64)
    }

    pub fn raw(&self) -> &Value {
        &self.data
    }

    pub fn token_id(&self) -> Option<i64> {
        self.token_id
    }

    pub fn token_hash(&self) -> Option<&str> {
        self.token_hash.as_deref()
    }
}

#[derive(Debug, Clone)]
pub struct SanctumToken {
    pub id: i64,
    pub token_hash: String,
}

fn hex_val(byte: u8) -> Option<u8> {
    let lt = |x: u8, bound: u8| -> u8 { ((u16::from(x).wrapping_sub(u16::from(bound))) >> 15) as u8 };
    let m_dec = (lt(byte, b'9' + 1) & (1 ^ lt(byte, b'0'))).wrapping_neg();
    let m_low = (lt(byte, b'f' + 1) & (1 ^ lt(byte, b'a'))).wrapping_neg();
    let m_upp = (lt(byte, b'F' + 1) & (1 ^ lt(byte, b'A'))).wrapping_neg();
    if (m_dec | m_low | m_upp) == 0 {
        return None;
    }
    Some(
        (m_dec & byte.wrapping_sub(b'0'))
            | (m_low & byte.wrapping_sub(b'a').wrapping_add(10))
            | (m_upp & byte.wrapping_sub(b'A').wrapping_add(10)),
    )
}

fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_nib_char(nib: u8) -> char {
    let lo = nib & 0x0f;
    let diff = core::hint::black_box(9u8).wrapping_sub(lo);
    let mask = core::hint::black_box((diff >> 7).wrapping_neg());
    let byte = b'0'.wrapping_add(lo).wrapping_add(mask & 39);
    (byte & 0x7f) as char
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(hex_nib_char(byte >> 4));
        out.push(hex_nib_char(byte));
    }
    out
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn derive_key(
    secret: &[u8],
    salt: &[u8],
    digest: &str,
    iterations: u32,
    len: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let algorithm = if digest == "sha1" {
        ring::pbkdf2::PBKDF2_HMAC_SHA1
    } else {
        ring::pbkdf2::PBKDF2_HMAC_SHA256
    };
    let iterations = std::num::NonZeroU32::new(iterations)
        .ok_or_else(|| "PBKDF2 iterations must be non-zero".to_string())?;
    let mut key = zeroize::Zeroizing::new(vec![0u8; len]);
    ring::pbkdf2::derive(algorithm, iterations, salt, secret, &mut key);
    Ok(key)
}

fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(u64::MAX)
}

fn parse_u32_digits(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + (doe as i64) - 719468
}

fn parse_iso8601_utc_secs(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = parse_u32_digits(&raw[0..4])? as i64;
    let month = parse_u32_digits(&raw[5..7])?;
    let day = parse_u32_digits(&raw[8..10])?;
    let hour = parse_u32_digits(&raw[11..13])?;
    let minute = parse_u32_digits(&raw[14..16])?;
    let second = parse_u32_digits(&raw[17..19])?;
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut rest = &raw[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 {
            return None;
        }
        rest = &after_dot[frac_len..];
    }
    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let sign: i64 = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
        let oh = parse_u32_digits(&rest[1..3])?;
        let om = parse_u32_digits(&rest[4..6])?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (i64::from(oh) * 3600 + i64::from(om) * 60)
    } else {
        return None;
    };
    let days = days_from_civil(year, month, day);
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?;
    let utc_secs = local_secs.checked_sub(offset_secs)?;
    u64::try_from(utc_secs).ok()
}

fn parse_exp_value(v: &Value) -> Result<Option<u64>, String> {
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| "malformed legacy session expiration".to_string()),
        Value::String(s) => parse_iso8601_utc_secs(s)
            .map(Some)
            .ok_or_else(|| "malformed legacy session expiration".to_string()),
        _ => Err("malformed legacy session expiration".to_string()),
    }
}

fn unwrap_rails_envelope(value: Value) -> Result<Value, String> {
    let Some(meta) = value.get("_rails") else {
        if PURPOSE.is_some() {
            return Err("legacy session purpose mismatch".to_string());
        }
        return Ok(value);
    };
    let message = meta
        .get("message")
        .cloned()
        .ok_or_else(|| "missing message in Rails envelope".to_string())?;
    if let Some(exp_val) = meta.get("exp") {
        if let Some(exp) = parse_exp_value(exp_val)? {
            if now_seconds() >= exp {
                return Err("legacy session token expired".to_string());
            }
        }
    }
    if let Some(expected) = PURPOSE {
        match meta.get("pur").and_then(Value::as_str) {
            Some(actual) if actual == expected => {}
            _ => return Err("legacy session purpose mismatch".to_string()),
        }
    }
    Ok(message)
}

fn env_secret() -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let name = if SECRET_ENV.is_empty() {
        "SECRET_KEY_BASE"
    } else {
        SECRET_ENV
    };
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Some(zeroize::Zeroizing::new(value.into_bytes())),
        _ => None,
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for hdr in headers.get_all(axum::http::header::COOKIE) {
        let Ok(raw) = hdr.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let part = part.trim();
            if let Some((key, value)) = part.split_once('=') {
                if key.trim() == name {
                    return Some(value.trim().to_string());
                }
            }
        }
    }
    None
}

fn hmac_algorithm() -> ring::hmac::Algorithm {
    if DIGEST == "sha1" {
        ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY
    } else {
        ring::hmac::HMAC_SHA256
    }
}

/// Verify an ActiveSupport::MessageVerifier-compatible Rails 8 signed cookie.
pub fn verify_rails8_cookie(cookie_val: &str, secret: &[u8]) -> Result<Value, String> {
    let decoded = url_decode(cookie_val);
    let (data_b64, signature_hex) = decoded
        .split_once("--")
        .ok_or_else(|| "malformed legacy session token".to_string())?;
    if data_b64.is_empty() || signature_hex.is_empty() {
        return Err("malformed legacy session token".to_string());
    }
    let signature =
        hex_decode(signature_hex).ok_or_else(|| "invalid signature encoding".to_string())?;
    let key = derive_key(secret, SALT.as_bytes(), DIGEST, ITERATIONS, 64)?;
    let hmac_key = ring::hmac::Key::new(hmac_algorithm(), &key);
    ring::hmac::verify(&hmac_key, data_b64.as_bytes(), &signature)
        .map_err(|_| "legacy session signature verification failed".to_string())?;
    let payload = zeroize::Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(data_b64)
            .map_err(|_| "invalid base64 payload".to_string())?,
    );
    let value: Value =
        serde_json::from_slice(&payload).map_err(|_| "invalid JSON payload".to_string())?;
    unwrap_rails_envelope(value)
}

/// Decrypt an ActiveSupport::MessageEncryptor (AES-256-GCM) Rails 7/8 cookie.
pub fn decrypt_rails_cookie(cookie_val: &str, secret: &[u8]) -> Result<Value, String> {
    let decoded = url_decode(cookie_val);
    let parts: Vec<&str> = decoded.split("--").collect();
    if parts.len() != 3 {
        return Err("malformed encrypted session token".to_string());
    }
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(parts[0])
        .map_err(|_| "invalid base64 ciphertext".to_string())?;
    let iv = base64::engine::general_purpose::STANDARD
        .decode(parts[1])
        .map_err(|_| "invalid base64 iv".to_string())?;
    let tag = base64::engine::general_purpose::STANDARD
        .decode(parts[2])
        .map_err(|_| "invalid base64 auth tag".to_string())?;
    if iv.len() != 12 {
        return Err("invalid AES-GCM iv length".to_string());
    }
    if tag.len() != 16 {
        return Err("invalid AES-GCM auth tag length".to_string());
    }
    let key_bytes = derive_key(secret, SALT.as_bytes(), DIGEST, ITERATIONS, 32)?;
    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &key_bytes)
        .map_err(|_| "failed to build AES-256-GCM key".to_string())?;
    let key = ring::aead::LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&iv);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
    let mut buffer = zeroize::Zeroizing::new(ciphertext);
    buffer.extend_from_slice(&tag);
    let plaintext = key
        .open_in_place(nonce, ring::aead::Aad::empty(), &mut buffer)
        .map_err(|_| "legacy session decryption failed".to_string())?;
    let value: Value =
        serde_json::from_slice(plaintext).map_err(|_| "invalid JSON payload".to_string())?;
    unwrap_rails_envelope(value)
}

/// Parse a Laravel Sanctum Bearer token of the form id|plaintext.
pub fn parse_sanctum_bearer(header_val: &str) -> Option<SanctumToken> {
    let trimmed = header_val.trim();
    if trimmed.len() <= 7
        || !trimmed.is_char_boundary(7)
        || !trimmed[..7].eq_ignore_ascii_case("bearer ")
    {
        return None;
    }
    let token = &trimmed[7..];
    let (id_raw, plaintext) = token.split_once('|')?;
    if id_raw.is_empty() || !id_raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if plaintext.is_empty() || plaintext.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let id: i64 = id_raw.parse().ok()?;
    if id < 1 {
        return None;
    }
    let plaintext_bytes = zeroize::Zeroizing::new(plaintext.as_bytes().to_vec());
    let digest = ring::digest::digest(&ring::digest::SHA256, &plaintext_bytes);
    Some(SanctumToken {
        id,
        token_hash: hex_lower(digest.as_ref()),
    })
}

fn from_headers_rails8(headers: &HeaderMap) -> Option<LegacySession> {
    let secret = env_secret()?;
    let cookie = cookie_value(headers, COOKIE_NAME)?;
    let data = verify_rails8_cookie(&cookie, &secret).ok()?;
    Some(LegacySession {
        data,
        token_id: None,
        token_hash: None,
    })
}

fn from_headers_rails_cookie(headers: &HeaderMap) -> Option<LegacySession> {
    let secret = env_secret()?;
    let cookie = cookie_value(headers, COOKIE_NAME)?;
    let data = decrypt_rails_cookie(&cookie, &secret).ok()?;
    Some(LegacySession {
        data,
        token_id: None,
        token_hash: None,
    })
}

fn from_headers_laravel(headers: &HeaderMap) -> Option<LegacySession> {
    let raw = headers.get(HEADER_NAME)?.to_str().ok()?;
    let token = parse_sanctum_bearer(raw)?;
    Some(LegacySession {
        data: Value::Object(serde_json::Map::new()),
        token_id: Some(token.id),
        token_hash: Some(token.token_hash),
    })
}

/// Extract the configured legacy session from request headers (fail-closed).
pub fn from_headers(headers: &HeaderMap) -> Option<LegacySession> {
    match KIND {
        "rails8" => from_headers_rails8(headers),
        "rails_cookie" => from_headers_rails_cookie(headers),
        _ => from_headers_laravel(headers),
    }
}
"###;
