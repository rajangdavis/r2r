//! Rails 7/8 ActiveStorage verifier, signed blob IDs, disk service URLs, direct uploads, and `SokuryuUpload`.
#![forbid(unsafe_code)]

use crate::ir::AxumIr;

fn any_body_matches(ir: &AxumIr, mut pred: impl FnMut(&str) -> bool) -> bool {
    if ir.routes.iter().any(|r| pred(&r.body_source))
        || ir.not_found.as_ref().is_some_and(|r| pred(&r.body_source))
        || ir.controllers.iter().any(|c| {
            c.defs.iter().any(|d| pred(&d.body_source))
                || c.layout_locals.iter().any(|l| pred(&l.expr))
        })
        || ir.packs_cfg.services.iter().any(|s| pred(&s.body_source))
    {
        return true;
    }
    ir.cable.as_ref().is_some_and(|cable| {
        cable.channels.iter().any(|ch| {
            ch.stream_from.as_ref().is_some_and(|(_, b)| pred(b))
                || ch.stream_for.as_ref().is_some_and(|(_, b)| pred(b))
                || ch.after_subscribe.as_ref().is_some_and(|(_, b)| pred(b))
                || ch.on_unsubscribe.as_ref().is_some_and(|(_, b)| pred(b))
                || ch.performs.iter().any(|p| pred(&p.body_source))
        })
    })
}

/// Return `true` when any view, route, controller, service, or cable body uses ActiveStorage helpers or `image_variant`.
pub fn ir_uses_active_storage(ir: &AxumIr) -> bool {
    const NEEDLES: &[&str] = &[
        "active_storage_",
        "inline_disposition",
        "image_variant",
        "SokuryuUpload",
    ];
    r2r_html::ir_uses_active_storage_helpers(&ir.html)
        || any_body_matches(ir, |body| NEEDLES.iter().any(|n| body.contains(n)))
}

/// Emit `src/active_storage.rs` implementing Rails 7/8 ActiveStorage wire compatibility.
pub fn emit_active_storage_rs() -> String {
    ACTIVE_STORAGE_TPL.to_string()
}

const ACTIVE_STORAGE_TPL: &str = r##"//! Rails 7/8 ActiveStorage verifier, signed IDs, disk URLs, direct uploads, and `SokuryuUpload`.
#![forbid(unsafe_code)]
#![allow(dead_code)]

/// Uploaded or generated ActiveStorage blob payload ready to persist to local disk.
#[derive(Debug, Clone)]
pub struct SokuryuUpload {
    pub filename: String,
    pub content_type: String,
    pub metadata: String,
    pub size: i64,
    pub checksum: String,
    pub bytes: Vec<u8>,
}

impl SokuryuUpload {
    /// Persist bytes under `<root>/<key[0..2]>/<key[2..4]>/<key>` and return the generated key (or `""` on IO error).
    pub fn store(&self, root: &str) -> String {
        let key = active_storage_key();
        if key.len() < 4 {
            return String::new();
        }
        let dir = std::path::Path::new(root).join(&key[0..2]).join(&key[2..4]);
        if std::fs::create_dir_all(&dir).is_err() {
            return String::new();
        }
        static STORE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = STORE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dir.join(format!(".{key}.{}.{seq}.tmp", std::process::id()));
        if std::fs::write(&tmp, &self.bytes).is_err() || std::fs::rename(&tmp, dir.join(&key)).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return String::new();
        }
        key
    }
}

/// Compute the Rails ActiveStorage STANDARD padded base64 MD5 checksum for `bytes`.
pub fn upload_checksum(bytes: &[u8]) -> String {
    use base64::Engine;
    use md5::Digest;
    base64::engine::general_purpose::STANDARD.encode(md5::Md5::digest(bytes))
}

/// Generate a 28-character CSPRNG lowercase base36 ActiveStorage blob key.
pub fn active_storage_key() -> String {
    use ring::rand::SecureRandom;
    const ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let rng = ring::rand::SystemRandom::new();
    let mut out = String::with_capacity(28);
    let mut buf = [0u8; 64];
    while out.len() < 28 {
        rng.fill(&mut buf).expect("CSPRNG failure");
        for &b in &buf {
            if b < 252 {
                out.push(ALPHABET[(b % 36) as usize] as char);
                if out.len() == 28 {
                    break;
                }
            }
        }
    }
    out
}

/// Format an RFC 5987 `inline` Content-Disposition header matching ActionDispatch.
pub fn inline_disposition(filename: &str) -> String {
    let (mut plain, mut star) = (String::new(), String::new());
    for c in filename.chars() {
        if c.is_ascii_alphanumeric() || " !#$+.^_`|~-".contains(c) {
            plain.push(c);
        } else if !c.is_ascii() {
            plain.push('?');
        } else {
            plain.push_str(&format!("%{:02X}", c as u32));
        }
        let mut buf = [0u8; 4];
        for b in c.encode_utf8(&mut buf).bytes() {
            if b.is_ascii_alphanumeric() || b"!#$&+.^_`|~-".contains(&b) {
                star.push(b as char);
            } else {
                star.push_str(&format!("%{:02X}", b));
            }
        }
    }
    format!("inline; filename=\"{plain}\"; filename*=UTF-8''{star}")
}

fn active_storage_hmac_key(secret: &[u8]) -> std::sync::Arc<ring::hmac::Key> {
    static FP_KEY: std::sync::OnceLock<ring::hmac::Key> = std::sync::OnceLock::new();
    static CACHE: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashMap<[u8; 32], std::sync::Arc<ring::hmac::Key>>>,
    > = std::sync::OnceLock::new();
    let fp_key = FP_KEY.get_or_init(|| {
        ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
            .expect("OS CSPRNG failed")
    });
    let mut fp = [0u8; 32];
    fp.copy_from_slice(ring::hmac::sign(fp_key, secret).as_ref());
    let cache = CACHE.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    if let Some(k) = cache.read().ok().and_then(|g| g.get(&fp).cloned()) {
        return k;
    }
    let mut derived = zeroize::Zeroizing::new([0u8; 64]);
    let iters = std::num::NonZeroU32::new(1_000).expect("non-zero pbkdf2 iterations");
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, iters, b"ActiveStorage", secret, &mut *derived);
    let key = std::sync::Arc::new(ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &*derived));
    drop(derived);
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= 128 { guard.clear(); }
        guard.insert(fp, std::sync::Arc::clone(&key));
    }
    key
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    let hex_nib = |n: u8| -> char {
        let lo = n & 0x0f;
        let alpha = (9u8.wrapping_sub(lo)) >> 7;
        (b'0' + lo + alpha * 39) as char
    };
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(hex_nib(b >> 4));
        out.push(hex_nib(b));
    }
    out
}

fn hex_decode_20(s: &str) -> Option<[u8; 20]> {
    let bytes = s.as_bytes();
    if bytes.len() != 40 {
        return None;
    }
    let nibble = |b: u8| -> Option<u8> {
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
    };
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = (nibble(bytes[i * 2])? << 4) | nibble(bytes[i * 2 + 1])?;
    }
    Some(out)
}

fn activesupport_json_string(s: &str) -> String {
    let base = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

fn now_utc_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
}

fn iso8601_utc_ms(unix_ms: i64) -> String {
    let secs = unix_ms.div_euclid(1000);
    let ms = unix_ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn path_segment(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn active_storage_sign_until(secret: &[u8], data: &str, purpose: &str, expires: Option<&str>) -> String {
    use base64::Engine;
    let exp = expires.map(|at| format!(",\"exp\":\"{at}\"")).unwrap_or_default();
    let json = format!("{{\"_rails\":{{\"data\":{data}{exp},\"pur\":{}}}}}", activesupport_json_string(purpose));
    let b64 = base64::engine::general_purpose::STANDARD.encode(json.as_bytes());
    let hmac_key = active_storage_hmac_key(secret);
    let tag = ring::hmac::sign(&hmac_key, b64.as_bytes());
    format!("{b64}--{}", hex_encode_lower(tag.as_ref()))
}

fn active_storage_verified(secret: &[u8], token: &str, purpose: &str) -> Option<serde_json::Value> {
    use base64::Engine;
    let (b64, digest) = token.rsplit_once("--")?;
    let tag = hex_decode_20(digest)?;
    let hmac_key = active_storage_hmac_key(secret);
    ring::hmac::verify(&hmac_key, b64.as_bytes(), &tag).ok()?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(b64))
        .ok()?;
    let outer: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    let rails = outer.get("_rails")?;
    if rails.get("pur")?.as_str()? != purpose {
        return None;
    }
    if let Some(exp_val) = rails.get("exp").filter(|v| !v.is_null()) {
        let expires = exp_val.as_str()?;
        let exp_ms = crate::rails_crypto::parse_iso8601_utc_ms(expires)?;
        if exp_ms <= now_utc_ms() {
            return None;
        }
    }
    rails.get("data").cloned()
}

/// Sign an ActiveStorage blob ID (`purpose: "blob_id"`).
pub fn active_storage_blob_id(secret: &[u8], id: i64) -> String {
    active_storage_sign_until(secret, &id.to_string(), "blob_id", None)
}

/// Sign an ActiveStorage variation key (`purpose: "variation"`).
pub fn active_storage_variation(secret: &[u8], format: &str, width: u32, height: u32) -> String {
    let data = format!(
        "{{\"format\":{},\"resize_to_limit\":[{},{}]}}",
        activesupport_json_string(format),
        width,
        height
    );
    active_storage_sign_until(secret, &data, "variation", None)
}

/// Verify an ActiveStorage signed blob ID (`purpose: "blob_id"`).
pub fn active_storage_verified_id(secret: &[u8], token: &str) -> Option<i64> {
    active_storage_verified(secret, token, "blob_id")?.as_i64()
}

/// Verify an ActiveStorage disk service blob key token (`purpose: "blob_key"`).
pub fn active_storage_verified_key(secret: &[u8], token: &str) -> Option<String> {
    active_storage_verified(secret, token, "blob_key")?.get("key")?.as_str().map(str::to_owned)
}

/// Generate a 5-minute expiring ActiveStorage disk download path (`/rails/active_storage/disk/<tok>/<file>`).
pub fn active_storage_disk_path(secret: &[u8], key: &str, filename: &str, content_type: &str) -> String {
    let data = format!(
        "{{\"key\":{},\"disposition\":{},\"content_type\":{},\"service_name\":\"local\"}}",
        activesupport_json_string(key),
        activesupport_json_string(&inline_disposition(filename)),
        activesupport_json_string(content_type)
    );
    let expires = iso8601_utc_ms(now_utc_ms().saturating_add(300_000));
    let token = active_storage_sign_until(secret, &data, "blob_key", Some(&expires));
    format!("/rails/active_storage/disk/{}/{}", path_segment(&token), path_segment(filename))
}

/// Generate a 5-minute expiring ActiveStorage direct upload path (`/rails/active_storage/disk/<tok>`).
pub fn active_storage_direct_upload_url(secret: &[u8], key: &str, content_type: &str, byte_size: i64, checksum: &str) -> String {
    let data = format!(
        "{{\"key\":{},\"content_type\":{},\"content_length\":{},\"checksum\":{},\"service_name\":\"local\"}}",
        activesupport_json_string(key),
        activesupport_json_string(content_type),
        byte_size,
        activesupport_json_string(checksum)
    );
    let expires = iso8601_utc_ms(now_utc_ms().saturating_add(300_000));
    let token = active_storage_sign_until(secret, &data, "blob_token", Some(&expires));
    format!("/rails/active_storage/disk/{}", path_segment(&token))
}

/// Handle an ActiveStorage disk direct upload PUT request, returning HTTP status (`204`, `404`, `422`, or `500`).
pub async fn active_storage_disk_upload(
    secret: &[u8],
    token: &str,
    root: &str,
    content_type: Option<&str>,
    content_length: Option<&str>,
    body: &[u8],
) -> i64 {
    let Some(data) = active_storage_verified(secret, token, "blob_token") else { return 404 };
    let field = |name: &str| data.get(name).and_then(|v| v.as_str()).unwrap_or_default().to_owned();
    let (key, expected_ct, checksum) = (field("key"), field("content_type"), field("checksum"));
    let Some(expected_len) = data.get("content_length").and_then(|v| v.as_i64()) else {
        return 422;
    };
    let media_type = content_type.unwrap_or_default().split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    if media_type != expected_ct.to_ascii_lowercase() || body.len() as i64 != expected_len {
        return 422;
    }
    if let Some(cl_raw) = content_length {
        if cl_raw.trim().parse::<i64>().ok() != Some(expected_len) {
            return 422;
        }
    }
    if key.len() < 4 || !key.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return 422;
    }
    if upload_checksum(body) != checksum {
        return 422;
    }
    let dir = std::path::Path::new(root).join(&key[0..2]).join(&key[2..4]);
    if tokio::fs::create_dir_all(&dir).await.is_err() {
        return 500;
    }
    static UPLOAD_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = UPLOAD_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!(".{key}.{}.{seq}.tmp", std::process::id()));
    if tokio::fs::write(&tmp, body).await.is_err() || tokio::fs::rename(&tmp, dir.join(&key)).await.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
        return 500;
    }
    204
}
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emit::cargo_deps::collect_cargo_deps;

    #[test]
    fn plain_app_has_zero_storage_variant_og_bloat() {
        let ir = crate::compile("plain.rbst", "application \"plain\" do\n  get \"/\" do\n    text(\"ok\")\n  end\nend\n").unwrap();
        assert!(!ir_uses_active_storage(&ir));
        let deps = collect_cargo_deps(&ir);
        for k in ["md-5", "libloading", "reqwest", "scraper", "ring", "base64"] {
            assert!(!deps.contains_key(k), "plain app should not pull {k}");
        }
        assert!(!deps["tokio"].contains("\"fs\""));
        let files = crate::emit::files(&ir);
        assert!(!files.contains_key("src/active_storage.rs"));
        assert!(!files.contains_key("src/image_variant.rs"));
        assert!(!files.contains_key("src/opengraph.rs"));
    }

    #[test]
    fn active_storage_gates_deps_and_emits_module() {
        let src = "application \"store\" do\n  get \"/blob\" do\n    text(active_storage_key())\n  end\nend\n";
        let ir = crate::compile("store.rbst", src).unwrap();
        assert!(ir_uses_active_storage(&ir));
        let deps = collect_cargo_deps(&ir);
        assert_eq!(deps.get("ring").map(String::as_str), Some("\"0.17\""));
        assert_eq!(deps.get("base64").map(String::as_str), Some("\"0.22\""));
        assert_eq!(deps.get("md-5").map(String::as_str), Some("\"0.10\""));
        assert!(deps["tokio"].contains("\"fs\""));
        let files = crate::emit::files(&ir);
        let emitted = files.get("src/active_storage.rs").expect("active_storage.rs emitted");
        assert!(emitted.contains("#![forbid(unsafe_code)]"));
        assert!(emitted.contains("pub struct SokuryuUpload"));
        assert!(emitted.contains("pub fn active_storage_blob_id("));
        assert!(emitted.contains("pub async fn active_storage_disk_upload("));
        assert!(files.contains_key("src/rails_crypto.rs"));
        assert!(files["src/main.rs"].contains("mod active_storage;"));
    }

    #[test]
    fn parses_binary_embedded_file_and_turbo_frame_layout() {
        let src = "application \"bin\" do\n  set :turbo_frame_layout, :frame\n  file \"public/icon.png\", as: :icon, binary: true\n  get \"/\" do\n    text(\"ok\")\n  end\nend\n";
        let ir = crate::compile("bin.rbst", src).unwrap();
        assert_eq!(ir.turbo_frame_layout.as_deref(), Some("frame"));
        assert_eq!(ir.embedded_files.len(), 1);
        assert!(ir.embedded_files[0].binary);
        let bad = "application \"bin\" do\n  file \"public/icon.png\", as: :icon, binary: true, entries: [\"a\"]\nend\n";
        let err = crate::compile("bad.rbst", bad).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-AXUM-STATIC"));
    }
}
