use crate::ir::AxumIr;
use r2r_core::emit_util::escape_rust_str;
use std::fmt::Write as _;

/// Emit signed/encrypted cookie, session, and single-use flash runtime code.
pub(crate) fn emit_web_crypto_section(out: &mut String, ir: &AxumIr) {
    let (secret_env, secret_default) = ir.resolved_secret_env();
    let sess = ir.resolved_session_spec();
    let flash_cookie = ir.resolved_flash_cookie();

    let _ = writeln!(out, "pub const WEB_SECRET_ENV: &str = \"{}\";", escape_rust_str(secret_env));
    match secret_default {
        Some(d) => { let _ = writeln!(out, "pub const WEB_SECRET_DEFAULT: Option<&str> = Some(\"{}\");", escape_rust_str(d)); }
        None => out.push_str("pub const WEB_SECRET_DEFAULT: Option<&str> = None;\n"),
    }
    let _ = writeln!(out, "pub const SESSION_COOKIE_NAME: &str = \"{}\";", escape_rust_str(&sess.cookie_name));
    let _ = writeln!(out, "pub const SESSION_ENCRYPTED: bool = {};", sess.encrypted);
    let _ = writeln!(out, "pub const SESSION_HTTP_ONLY: bool = {};", sess.http_only);
    let _ = writeln!(out, "pub const SESSION_SAME_SITE: &str = \"{}\";", escape_rust_str(&sess.same_site));
    let _ = writeln!(out, "pub const SESSION_SECURE: bool = {};", sess.secure);
    match sess.max_age {
        Some(ma) => { let _ = writeln!(out, "pub const SESSION_MAX_AGE: Option<u64> = Some({ma});"); }
        None => out.push_str("pub const SESSION_MAX_AGE: Option<u64> = None;\n"),
    }
    let rails7 = crate::ir_cable::ir_uses_rails_cookies(ir);
    let has_rails_crypto = crate::ir_cable::ir_uses_rails_crypto(ir);
    let _ = writeln!(out, "pub const COOKIE_FORMAT_RAILS7: bool = {rails7};");
    let _ = writeln!(out, "pub const FLASH_COOKIE_NAME: &str = \"{}\";\n", escape_rust_str(flash_cookie));

    out.push_str(CRYPTO_RUNTIME_BODY);
    if rails7 {
        out.push_str(RAILS7_COOKIE_DISPATCH);
    } else if has_rails_crypto {
        out.push_str(HMAC_WITH_RAILS_COOKIE_DISPATCH);
    } else {
        out.push_str(HMAC_ONLY_COOKIE_DISPATCH);
    }
}

const CRYPTO_RUNTIME_BODY: &str = r##"struct WebKeys {
    sign_key: ring::hmac::Key,
    enc_key: ring::aead::LessSafeKey,
}

static WEB_KEYS: std::sync::OnceLock<WebKeys> = std::sync::OnceLock::new();
static WEB_SECRET_RAW: std::sync::OnceLock<std::sync::RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>> = std::sync::OnceLock::new();

/// Return the initialized raw secret bytes for Rails 7 PBKDF2 cookie signing.
pub fn web_secret_bytes() -> Option<zeroize::Zeroizing<Vec<u8>>> {
    WEB_SECRET_RAW
        .get()?
        .read()
        .ok()?
        .as_ref()
        .map(|v| zeroize::Zeroizing::new(v.to_vec()))
}

struct KeyLen32;

impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf_derive_32(secret: &[u8], salt_bytes: &[u8], info: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, salt_bytes);
    let prk = salt.extract(secret);
    let info_arr: [&[u8]; 1] = [info];
    let okm = prk
        .expand(&info_arr, KeyLen32)
        .map_err(|_| "failed to expand HKDF key".to_string())?;
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    okm.fill(&mut *out)
        .map_err(|_| "failed to fill HKDF key".to_string())?;
    Ok(out)
}

/// Derive and cache signing and AES-256-GCM encryption keys from raw secret bytes (>= 32 bytes).
pub fn init_web_keys_from_bytes(secret: &[u8]) -> Result<(), String> {
    if secret.len() < 32 {
        return Err(format!(
            "{WEB_SECRET_ENV} must be at least 32 bytes (got {})",
            secret.len()
        ));
    }
    let sign_raw = hkdf_derive_32(secret, b"sokuryu:cookie-sign:v1", b"hmac-sha256")?;
    let enc_raw = hkdf_derive_32(secret, b"sokuryu:cookie-enc:v1", b"aes-256-gcm")?;
    let sign_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &*sign_raw);
    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &*enc_raw)
        .map_err(|_| "failed to build AES-256-GCM key".to_string())?;
    let enc_key = ring::aead::LessSafeKey::new(unbound);
    let lock = WEB_SECRET_RAW.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(mut g) = lock.write() {
        *g = Some(zeroize::Zeroizing::new(secret.to_vec()));
    }
    let _ = WEB_KEYS.set(WebKeys { sign_key, enc_key });
    Ok(())
}

/// Initialize process-wide cookie signing & encryption keys from `WEB_SECRET_ENV` (fail-closed).
pub fn init_web_keys() -> Result<(), String> {
    let secret = zeroize::Zeroizing::new(match std::env::var(WEB_SECRET_ENV) {
        Ok(v) if !v.is_empty() => v,
        _ => match WEB_SECRET_DEFAULT {
            Some(d) => d.to_string(),
            None => return Err(format!("missing required secret env var {WEB_SECRET_ENV}")),
        },
    });
    init_web_keys_from_bytes(secret.as_bytes())
}

/// Sign a cookie value bound to its cookie name: `<b64url(val)>.<b64url(HMAC-SHA256)>`.
pub fn sign_cookie_value_hmac(name: &str, value: &str) -> Option<String> {
    let keys = WEB_KEYS.get()?;
    let val_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        value.as_bytes(),
    );
    let nb = name.as_bytes();
    let vb = val_b64.as_bytes();
    let total = nb.len() + 1 + vb.len();
    let tag = if total <= 256 {
        let mut msg = [0u8; 256];
        msg[..nb.len()].copy_from_slice(nb);
        msg[nb.len()] = b'=';
        msg[nb.len() + 1..total].copy_from_slice(vb);
        ring::hmac::sign(&keys.sign_key, &msg[..total])
    } else {
        let mut msg = Vec::with_capacity(total);
        msg.extend_from_slice(nb);
        msg.push(b'=');
        msg.extend_from_slice(vb);
        ring::hmac::sign(&keys.sign_key, &msg)
    };
    let mac_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        tag.as_ref(),
    );
    Some(format!("{val_b64}.{mac_b64}"))
}

/// Verify a name-bound signed cookie using stack buffers (heap fallback > 256 bytes).
pub fn verify_signed_cookie_hmac(name: &str, raw: &str) -> Option<String> {
    let keys = WEB_KEYS.get()?;
    let (val_b64, mac_b64) = raw.split_once('.')?;
    if mac_b64.len() != 43 {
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
    let nb = name.as_bytes();
    let vb = val_b64.as_bytes();
    let total = nb.len() + 1 + vb.len();
    if total <= 256 {
        let mut msg = [0u8; 256];
        msg[..nb.len()].copy_from_slice(nb);
        msg[nb.len()] = b'=';
        msg[nb.len() + 1..total].copy_from_slice(vb);
        ring::hmac::verify(&keys.sign_key, &msg[..total], mac).ok()?;
    } else {
        let mut msg = Vec::with_capacity(total);
        msg.extend_from_slice(nb);
        msg.push(b'=');
        msg.extend_from_slice(vb);
        ring::hmac::verify(&keys.sign_key, &msg, mac).ok()?;
    }
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        val_b64.as_bytes(),
    )
    .ok()?;
    String::from_utf8(decoded).ok()
}

/// Encrypt a cookie value with AES-256-GCM bound to AAD `"cookie:{name}"`.
pub fn encrypt_cookie_value(name: &str, value: &str) -> Option<String> {
    let keys = WEB_KEYS.get()?;
    let rng = ring::rand::SystemRandom::new();
    let mut nonce_bytes = [0u8; 12];
    ring::rand::SecureRandom::fill(&rng, &mut nonce_bytes).ok()?;
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = value.as_bytes().to_vec();
    let nb = name.as_bytes();
    let aad_len = 7 + nb.len();
    if aad_len <= 128 {
        let mut aad_buf = [0u8; 128];
        aad_buf[..7].copy_from_slice(b"cookie:");
        aad_buf[7..aad_len].copy_from_slice(nb);
        keys.enc_key
            .seal_in_place_append_tag(nonce, ring::aead::Aad::from(&aad_buf[..aad_len]), &mut in_out)
            .ok()?;
    } else {
        let mut aad_vec = Vec::with_capacity(aad_len);
        aad_vec.extend_from_slice(b"cookie:");
        aad_vec.extend_from_slice(nb);
        keys.enc_key
            .seal_in_place_append_tag(nonce, ring::aead::Aad::from(&aad_vec), &mut in_out)
            .ok()?;
    }
    let mut combined = Vec::with_capacity(12 + in_out.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&in_out);
    Some(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &combined,
    ))
}

/// Decrypt an AES-256-GCM cookie bound to AAD `"cookie:{name}"`. Returns `None` on any tamper or mismatch.
pub fn decrypt_cookie_value(name: &str, raw: &str) -> Option<String> {
    let keys = WEB_KEYS.get()?;
    let mut buf = zeroize::Zeroizing::new(
        base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            raw.as_bytes(),
        )
        .ok()?,
    );
    if buf.len() < 12 + 16 {
        return None;
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&buf[..12]);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
    let nb = name.as_bytes();
    let aad_len = 7 + nb.len();
    let plain_len = if aad_len <= 128 {
        let mut aad_buf = [0u8; 128];
        aad_buf[..7].copy_from_slice(b"cookie:");
        aad_buf[7..aad_len].copy_from_slice(nb);
        keys.enc_key
            .open_in_place(nonce, ring::aead::Aad::from(&aad_buf[..aad_len]), &mut buf[12..])
            .ok()?
            .len()
    } else {
        let mut aad_vec = Vec::with_capacity(aad_len);
        aad_vec.extend_from_slice(b"cookie:");
        aad_vec.extend_from_slice(nb);
        keys.enc_key
            .open_in_place(nonce, ring::aead::Aad::from(&aad_vec), &mut buf[12..])
            .ok()?
            .len()
    };
    let plain = zeroize::Zeroizing::new(buf[12..12 + plain_len].to_vec());
    std::str::from_utf8(&plain).ok().map(str::to_string)
}

pub fn read_raw_cookie<'a>(headers: &'a axum::http::HeaderMap, name: &str) -> Option<&'a str> {
    for hdr in headers.get_all(axum::http::header::COOKIE) {
        let Ok(s) = hdr.to_str() else { continue; };
        for pair in s.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                if k.trim() == name {
                    return Some(v.trim());
                }
            }
        }
    }
    None
}

pub fn read_cookie(headers: &axum::http::HeaderMap, name: &str, signed: bool) -> Option<String> {
    let raw = read_raw_cookie(headers, name)?;
    if signed {
        verify_signed_cookie(name, raw)
    } else {
        Some(raw.to_string())
    }
}

pub fn read_cookie_with_format(headers: &axum::http::HeaderMap, name: &str, signed: bool, format: &str) -> Option<String> {
    let raw = read_raw_cookie(headers, name)?;
    if signed {
        verify_signed_cookie_format(name, raw, format)
    } else {
        Some(raw.to_string())
    }
}

pub fn read_encrypted_cookie(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    let raw = read_raw_cookie(headers, name)?;
    decrypt_cookie_value(name, raw)
}

#[derive(Debug, Clone, Copy)]
pub struct CookieOptions {
    pub http_only: bool,
    pub same_site: &'static str,
    pub secure: bool,
    pub max_age: Option<u64>,
    pub path: &'static str,
}

impl Default for CookieOptions {
    fn default() -> Self {
        Self { http_only: true, same_site: "Lax", secure: false, max_age: None, path: "/" }
    }
}

pub fn format_set_cookie(name: &str, value: &str, opts: &CookieOptions) -> String {
    let mut s = format!("{name}={value}; Path={}; SameSite={}", opts.path, opts.same_site);
    if let Some(ma) = opts.max_age {
        s.push_str(&format!("; Max-Age={ma}"));
    }
    if opts.http_only {
        s.push_str("; HttpOnly");
    }
    if opts.secure {
        s.push_str("; Secure");
    }
    s
}

pub fn format_delete_cookie(name: &str, opts: &CookieOptions) -> String {
    let mut s = format!("{name}=; Path={}; Max-Age=0; SameSite={}", opts.path, opts.same_site);
    if opts.http_only {
        s.push_str("; HttpOnly");
    }
    if opts.secure {
        s.push_str("; Secure");
    }
    s
}

#[derive(Default)]
pub struct WebResponseBag {
    set_cookies: Vec<String>,
    extra_headers: Vec<(String, String)>,
}

impl WebResponseBag {
    pub fn new() -> Self {
        Self { set_cookies: Vec::new(), extra_headers: Vec::new() }
    }

    pub fn set_header(&mut self, name: String, value: String) {
        self.extra_headers.push((name, value));
    }

    pub fn push_set_cookie(&mut self, header: String) {
        self.set_cookies.push(header);
    }

    pub fn set_cookie(&mut self, name: &str, value: &str, signed: bool, encrypted: bool, opts: &CookieOptions) {
        let encoded = if encrypted {
            match encrypt_cookie_value(name, value) { Some(v) => v, None => return }
        } else if signed {
            match sign_cookie_value_with_max_age(name, value, opts.max_age) { Some(v) => v, None => return }
        } else {
            value.to_string()
        };
        self.set_cookies.push(format_set_cookie(name, &encoded, opts));
    }

    pub fn set_cookie_with_format(&mut self, name: &str, value: &str, signed: bool, encrypted: bool, format: &str, opts: &CookieOptions) {
        let encoded = if encrypted {
            match encrypt_cookie_value(name, value) { Some(v) => v, None => return }
        } else if signed {
            match sign_cookie_value_format(name, value, format, opts.max_age) { Some(v) => v, None => return }
        } else {
            value.to_string()
        };
        self.set_cookies.push(format_set_cookie(name, &encoded, opts));
    }

    pub fn delete_cookie(&mut self, name: &str) {
        self.set_cookies.push(format_delete_cookie(name, &CookieOptions::default()));
    }

    pub fn apply(self, mut res: axum::response::Response) -> axum::response::Response {
        for (k, v) in self.extra_headers {
            if let (Ok(hn), Ok(hv)) = (axum::http::header::HeaderName::from_bytes(k.as_bytes()), axum::http::header::HeaderValue::from_str(&v)) {
                res.headers_mut().insert(hn, hv);
            }
        }
        for sc in self.set_cookies {
            if let Ok(val) = axum::http::HeaderValue::from_str(&sc) {
                res.headers_mut().append(axum::http::header::SET_COOKIE, val);
            }
        }
        res
    }
}

pub struct SessionStore {
    data: std::collections::BTreeMap<String, String>,
    dirty: bool,
    cleared: bool,
}

impl SessionStore {
    pub fn from_headers(headers: &axum::http::HeaderMap) -> Self {
        let payload = if SESSION_ENCRYPTED {
            read_encrypted_cookie(headers, SESSION_COOKIE_NAME)
        } else {
            read_cookie(headers, SESSION_COOKIE_NAME, true)
        };
        let data = payload
            .and_then(|s| serde_json::from_str::<std::collections::BTreeMap<String, String>>(&s).ok())
            .unwrap_or_default();
        Self { data, dirty: false, cleared: false }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.data.get(key).map(String::as_str)
    }

    pub fn set(&mut self, key: &str, val: String) {
        self.data.insert(key.to_string(), val);
        self.dirty = true;
        self.cleared = false;
    }

    pub fn delete(&mut self, key: &str) {
        self.data.remove(key);
        self.dirty = true;
    }

    pub fn reset(&mut self) {
        self.data.clear();
        self.dirty = true;
        self.cleared = true;
    }

    pub fn commit(&self, bag: &mut WebResponseBag) {
        if !self.dirty {
            return;
        }
        let opts = CookieOptions {
            http_only: SESSION_HTTP_ONLY,
            same_site: SESSION_SAME_SITE,
            secure: SESSION_SECURE,
            max_age: SESSION_MAX_AGE,
            path: "/",
        };
        if self.cleared && self.data.is_empty() {
            bag.push_set_cookie(format_delete_cookie(SESSION_COOKIE_NAME, &opts));
            return;
        }
        if let Ok(json) = serde_json::to_string(&self.data) {
            bag.set_cookie(SESSION_COOKIE_NAME, &json, !SESSION_ENCRYPTED, SESSION_ENCRYPTED, &opts);
        }
    }
}

pub struct FlashStore {
    incoming: std::collections::BTreeMap<String, String>,
    outgoing: std::collections::BTreeMap<String, String>,
    had_cookie: bool,
    consumed: bool,
}

impl FlashStore {
    pub fn from_headers(headers: &axum::http::HeaderMap) -> Self {
        let payload = read_cookie(headers, FLASH_COOKIE_NAME, true);
        let incoming = payload
            .and_then(|s| serde_json::from_str::<std::collections::BTreeMap<String, String>>(&s).ok())
            .unwrap_or_default();
        let had_cookie = !incoming.is_empty();
        Self { incoming, outgoing: std::collections::BTreeMap::new(), had_cookie, consumed: false }
    }

    pub fn take(&mut self, key: &str) -> Option<String> {
        self.consumed = true;
        self.incoming.remove(key)
    }

    pub fn take_all(&mut self) -> std::collections::BTreeMap<String, String> {
        self.consumed = true;
        std::mem::take(&mut self.incoming)
    }

    pub fn set_next(&mut self, key: &str, val: String) {
        self.outgoing.insert(key.to_string(), val);
    }

    pub fn commit(&self, bag: &mut WebResponseBag) {
        let opts = CookieOptions::default();
        if !self.outgoing.is_empty() {
            if let Ok(json) = serde_json::to_string(&self.outgoing) {
                bag.set_cookie(FLASH_COOKIE_NAME, &json, true, false, &opts);
            }
        } else if self.had_cookie && self.consumed {
            bag.push_set_cookie(format_delete_cookie(FLASH_COOKIE_NAME, &opts));
        }
    }
}
"##;

const RAILS7_COOKIE_DISPATCH: &str = r##"
pub fn sign_cookie_value(name: &str, value: &str) -> Option<String> {
    Some(crate::rails_crypto::sign_rails7_cookie(&web_secret_bytes()?, name, value))
}
pub fn sign_cookie_value_with_max_age(name: &str, value: &str, max_age: Option<u64>) -> Option<String> {
    Some(crate::rails_crypto::sign_rails7_cookie_with_exp(&web_secret_bytes()?, name, value, max_age))
}
pub fn verify_signed_cookie(name: &str, raw: &str) -> Option<String> {
    crate::rails_crypto::verify_rails7_cookie(&web_secret_bytes()?, name, raw)
}
pub fn sign_cookie_value_format(name: &str, value: &str, format: &str, max_age: Option<u64>) -> Option<String> {
    if format == "hmac" { sign_cookie_value_hmac(name, value) } else { sign_cookie_value_with_max_age(name, value, max_age) }
}
pub fn verify_signed_cookie_format(name: &str, raw: &str, format: &str) -> Option<String> {
    if format == "hmac" { verify_signed_cookie_hmac(name, raw) } else { verify_signed_cookie(name, raw) }
}
"##;

const HMAC_WITH_RAILS_COOKIE_DISPATCH: &str = r##"
pub fn sign_cookie_value(name: &str, value: &str) -> Option<String> { sign_cookie_value_hmac(name, value) }
pub fn sign_cookie_value_with_max_age(name: &str, value: &str, _max_age: Option<u64>) -> Option<String> { sign_cookie_value_hmac(name, value) }
pub fn verify_signed_cookie(name: &str, raw: &str) -> Option<String> { verify_signed_cookie_hmac(name, raw) }
pub fn sign_cookie_value_format(name: &str, value: &str, format: &str, max_age: Option<u64>) -> Option<String> {
    if format == "rails7" { Some(crate::rails_crypto::sign_rails7_cookie_with_exp(&web_secret_bytes()?, name, value, max_age)) } else { sign_cookie_value_hmac(name, value) }
}
pub fn verify_signed_cookie_format(name: &str, raw: &str, format: &str) -> Option<String> {
    if format == "rails7" { crate::rails_crypto::verify_rails7_cookie(&web_secret_bytes()?, name, raw) } else { verify_signed_cookie_hmac(name, raw) }
}
"##;

const HMAC_ONLY_COOKIE_DISPATCH: &str = r##"
pub fn sign_cookie_value(name: &str, value: &str) -> Option<String> { sign_cookie_value_hmac(name, value) }
pub fn sign_cookie_value_with_max_age(name: &str, value: &str, _max_age: Option<u64>) -> Option<String> { sign_cookie_value_hmac(name, value) }
pub fn verify_signed_cookie(name: &str, raw: &str) -> Option<String> { verify_signed_cookie_hmac(name, raw) }
pub fn sign_cookie_value_format(name: &str, value: &str, _format: &str, _max_age: Option<u64>) -> Option<String> { sign_cookie_value_hmac(name, value) }
pub fn verify_signed_cookie_format(name: &str, raw: &str, _format: &str) -> Option<String> { verify_signed_cookie_hmac(name, raw) }
"##;
