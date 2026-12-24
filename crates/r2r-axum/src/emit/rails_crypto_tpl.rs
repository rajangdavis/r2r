//! Static runtime templates emitted into `src/rails_crypto.rs`.

/// Secret lookup helper shared by Rails crypto and ActionCable signed stream handlers.
pub(crate) const RAILS_CRYPTO_COMMON_TPL: &str = r##"/// Resolve secret bytes from an environment variable with optional declared default.
pub fn setting_secret_bytes(env_name: &str, default_val: Option<&str>) -> Vec<u8> {
    let resolve = || match std::env::var(env_name) {
        Ok(v) if !v.is_empty() => v.into_bytes(),
        _ => default_val.unwrap_or_default().as_bytes().to_vec(),
    };
    #[cfg(not(test))]
    {
        static CACHE: std::sync::OnceLock<std::sync::RwLock<std::collections::HashMap<String, Vec<u8>>>> = std::sync::OnceLock::new();
        let cache = CACHE.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
        if let Some(bytes) = cache.read().ok().and_then(|g| g.get(env_name).cloned()) {
            return bytes;
        }
        let bytes = resolve();
        if let Ok(mut guard) = cache.write() {
            if guard.len() < 128 { guard.insert(env_name.to_string(), bytes.clone()); }
        }
        return bytes;
    }
    #[cfg(test)]
    resolve()
}
"##;

/// Rails 7 PBKDF2-HMAC-SHA256 key derivation, signed cookies, signed IDs, GlobalIDs, and Turbo streams.
pub(crate) const RAILS_CRYPTO_SIGN_TPL: &str = r##"fn cache_fingerprint(parts: &[&[u8]]) -> [u8; 32] {
    static FP_KEY: std::sync::OnceLock<ring::hmac::Key> = std::sync::OnceLock::new();
    let key = FP_KEY.get_or_init(|| {
        ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
            .expect("OS CSPRNG failed")
    });
    let mut ctx = ring::hmac::Context::with_key(key);
    for part in parts {
        ctx.update(&(part.len() as u64).to_le_bytes());
        ctx.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

fn cached_hmac_key(secret: &[u8], salt: &[u8], sha256: bool) -> std::sync::Arc<ring::hmac::Key> {
    type KeyCache = std::collections::HashMap<([u8; 32], bool), std::sync::Arc<ring::hmac::Key>>;
    static CACHE: std::sync::OnceLock<std::sync::RwLock<KeyCache>> = std::sync::OnceLock::new();
    let fp = (cache_fingerprint(&[secret, salt]), sha256);
    let cache = CACHE.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    if let Some(k) = cache.read().ok().and_then(|g| g.get(&fp).cloned()) { return k; }
    let mut derived = zeroize::Zeroizing::new([0u8; 64]);
    let iters = std::num::NonZeroU32::new(1_000).expect("non-zero pbkdf2 iterations");
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, iters, salt, secret, &mut *derived);
    let alg = if sha256 { ring::hmac::HMAC_SHA256 } else { ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY };
    let key = std::sync::Arc::new(ring::hmac::Key::new(alg, &*derived));
    drop(derived);
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= 128 { guard.clear(); }
        guard.insert(fp, std::sync::Arc::clone(&key));
    }
    key
}

fn hex_nib_char(nib: u8, upper: bool) -> char {
    let lo = nib & 0x0f;
    let diff = core::hint::black_box(9u8).wrapping_sub(lo);
    let mask = core::hint::black_box((diff >> 7).wrapping_neg());
    let delta = if upper { 7u8 } else { 39u8 };
    let byte = b'0'.wrapping_add(lo).wrapping_add(mask & delta);
    (byte & 0x7f) as char
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes { out.push(hex_nib_char(b >> 4, false)); out.push(hex_nib_char(b, false)); }
    out
}

fn hex_nibble_ct(b: u8) -> (u8, u8) {
    let lt = |x: u8, bound: u8| -> u8 { ((u16::from(x).wrapping_sub(u16::from(bound))) >> 15) as u8 };
    let m_dec = (lt(b, b'9' + 1) & (1 ^ lt(b, b'0'))).wrapping_neg();
    let m_low = (lt(b, b'f' + 1) & (1 ^ lt(b, b'a'))).wrapping_neg();
    let m_upp = (lt(b, b'F' + 1) & (1 ^ lt(b, b'A'))).wrapping_neg();
    let valid = m_dec | m_low | m_upp;
    let nib = (m_dec & b.wrapping_sub(b'0'))
        | (m_low & b.wrapping_sub(b'a').wrapping_add(10))
        | (m_upp & b.wrapping_sub(b'A').wrapping_add(10));
    (nib, valid)
}

#[inline(never)]
fn hex_decode_fixed_bytes<const N: usize>(bytes: &[u8]) -> ([u8; N], u8) {
    if bytes.len() != N * 2 {
        return ([0u8; N], 0);
    }
    let mut out = [0u8; N];
    let mut valid = 0xffu8;
    for i in 0..N {
        let (hi, ok_hi) = hex_nibble_ct(bytes[i * 2]);
        let (lo, ok_lo) = hex_nibble_ct(bytes[i * 2 + 1]);
        valid &= ok_hi & ok_lo;
        out[i] = (hi << 4) | lo;
    }
    for slot in &mut out {
        *slot &= valid;
    }
    (out, valid & 1)
}

fn hex_decode_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    let (out, ok) = hex_decode_fixed_bytes::<N>(s.as_bytes());
    if ok != 0 { Some(out) } else { None }
}

/// Apply ActiveSupport HTML-safe JSON escaping for `<`, `>`, `&`, and Unicode line separators.
pub fn activesupport_json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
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

/// Rack `URI.encode_www_form_component`-compatible cookie quoting.
pub fn rack_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_nib_char(b >> 4, true));
            out.push(hex_nib_char(b, true));
        }
    }
    out
}

/// Rack `URI.decode_www_form_component`-compatible cookie unquoting.
pub fn rack_unquote(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let (hi, ok_hi) = hex_nibble_ct(bytes[i + 1]);
                let (lo, ok_lo) = hex_nibble_ct(bytes[i + 2]);
                if (ok_hi & ok_lo) == 0 {
                    return None;
                }
                out.push((hi << 4) | lo);
                i += 3;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap_year(y) { 29 } else { 28 },
        _ => 0,
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Format Unix epoch milliseconds as ISO-8601 UTC `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn format_iso8601_utc_ms(ms: i64) -> String {
    let total_secs = ms.div_euclid(1_000);
    let rem_ms = ms.rem_euclid(1_000);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = secs_of_day / 3_600;
    let mm = (secs_of_day % 3_600) / 60;
    let ss = secs_of_day % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{rem_ms:03}Z")
}

fn parse_ascii_digits(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

/// Strictly parse an ISO-8601 UTC/offset timestamp into Unix epoch milliseconds.
pub fn parse_iso8601_utc_ms(s: &str) -> Option<i64> {
    if !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || !(b[10] == b'T' || b[10] == b't') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y = parse_ascii_digits(&s[0..4])?;
    let m = parse_ascii_digits(&s[5..7])? as u32;
    let d = parse_ascii_digits(&s[8..10])? as u32;
    let hh = parse_ascii_digits(&s[11..13])?;
    let mm = parse_ascii_digits(&s[14..16])?;
    let ss = parse_ascii_digits(&s[17..19])?;
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let mut rest = &s[19..];
    let mut frac_ms: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
        let mut scaled = [b'0'; 3];
        for (i, ch) in after_dot[..frac_len].bytes().take(3).enumerate() {
            scaled[i] = ch;
        }
        frac_ms = std::str::from_utf8(&scaled).ok()?.parse::<i64>().ok()?;
        rest = &after_dot[frac_len..];
    }
    let tz_offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) && rest.as_bytes()[3] == b':' {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let tzh = parse_ascii_digits(&rest[1..3])?;
        let tzm = parse_ascii_digits(&rest[4..6])?;
        if tzh > 23 || tzm > 59 {
            return None;
        }
        sign * (tzh * 3_600 + tzm * 60)
    } else {
        return None;
    };
    let days = days_from_civil(y, m, d);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hh * 3_600 + mm * 60 + ss)?
        .checked_sub(tz_offset_secs)?;
    secs.checked_mul(1_000)?.checked_add(frac_ms)
}

/// Sign a cookie value in Rails 7 `ActiveSupport::MessageVerifier` wire format (no expiry).
pub fn sign_rails7_cookie(secret: &[u8], name: &str, value: &str) -> String {
    sign_rails7_cookie_with_exp(secret, name, value, None)
}

/// Sign a cookie value in Rails 7 wire format with optional `max_age_secs` expiry embedded in `_rails.exp`.
pub fn sign_rails7_cookie_with_exp(
    secret: &[u8],
    name: &str,
    value: &str,
    max_age_secs: Option<u64>,
) -> String {
    let inner_raw = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string());
    let inner_json = activesupport_json_escape(&inner_raw);
    let msg_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        inner_json.as_bytes(),
    );
    let exp_json = match max_age_secs {
        Some(secs) => {
            let clamped = secs.min(i64::MAX as u64) as i64;
            let exp_ms = now_ms().saturating_add(clamped.saturating_mul(1_000));
            serde_json::to_string(&format_iso8601_utc_ms(exp_ms)).unwrap_or_else(|_| "null".to_string())
        }
        None => "null".to_string(),
    };
    let pur = format!("cookie.{name}");
    let pur_json = activesupport_json_escape(
        &serde_json::to_string(&pur).unwrap_or_else(|_| "\"\"".to_string()),
    );
    let envelope = format!(
        "{{\"_rails\":{{\"message\":\"{msg_b64}\",\"exp\":{exp_json},\"pur\":{pur_json}}}}}"
    );
    let data_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        envelope.as_bytes(),
    );
    let hmac_key = cached_hmac_key(secret, b"signed cookie", false);
    let sig = ring::hmac::sign(&hmac_key, data_b64.as_bytes());
    let signed = format!("{data_b64}--{}", hex_encode_lower(sig.as_ref()));
    rack_quote(&signed)
}

/// Verify a Rails 7 signed cookie (Rack-unquoted `<b64>--<hmac_sha1_hex>`), enforcing `pur` and `exp`.
pub fn verify_rails7_cookie(secret: &[u8], name: &str, raw: &str) -> Option<String> {
    type CookieCache = std::collections::HashMap<[u8; 32], (String, Option<i64>)>;
    static CACHE: std::sync::OnceLock<std::sync::RwLock<CookieCache>> = std::sync::OnceLock::new();
    let unquoted = rack_unquote(raw)?;
    let (data_b64, sig_hex) = unquoted.split_once("--")?;
    let sig_bytes = hex_decode_fixed::<20>(sig_hex)?;
    let hmac_key = cached_hmac_key(secret, b"signed cookie", false);
    ring::hmac::verify(&hmac_key, data_b64.as_bytes(), &sig_bytes).ok()?;
    let fp = cache_fingerprint(&[secret, name.as_bytes(), data_b64.as_bytes()]);
    let cache = CACHE.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    if let Some((val, exp)) = cache.read().ok().and_then(|g| g.get(&fp).cloned()) {
        if exp.is_none_or(|e| e > now_ms()) { return Some(val); }
    }
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, data_b64.as_bytes()).ok()?;
    let outer: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    if let Some(rails_obj) = outer.get("_rails").and_then(|v| v.as_object()) {
        let expected_pur = format!("cookie.{name}");
        if rails_obj.get("pur").and_then(|v| v.as_str())? != expected_pur { return None; }
        let mut exp_opt: Option<i64> = None;
        if let Some(exp_v) = rails_obj.get("exp").filter(|v| !v.is_null()) {
            let exp_ms = parse_iso8601_utc_ms(exp_v.as_str()?)?;
            if exp_ms <= now_ms() { return None; }
            exp_opt = Some(exp_ms);
        }
        let msg_b64 = rails_obj.get("message").and_then(|v| v.as_str())?;
        let msg_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, msg_b64.as_bytes()).ok()?;
        let val = serde_json::from_slice::<String>(&msg_bytes).ok()?;
        if let Ok(mut guard) = cache.write() {
            if guard.len() >= 4096 { guard.clear(); }
            guard.insert(fp, (val.clone(), exp_opt));
        }
        return Some(val);
    }
    outer.as_str().map(str::to_string)
}

fn sign_active_record_id_envelope(secret: &[u8], envelope: &str) -> String {
    let data_b64 = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, envelope.as_bytes());
    let hmac_key = cached_hmac_key(secret, b"active_record/signed_id", true);
    let sig = ring::hmac::sign(&hmac_key, data_b64.as_bytes());
    format!("{data_b64}--{}", hex_encode_lower(sig.as_ref()))
}

/// Sign an integer record ID in Rails `ActiveRecord::SignedId` wire format without expiry.
pub fn rails_signed_id_for(secret: &[u8], id: i64, purpose: &str) -> String {
    static CACHE: std::sync::OnceLock<std::sync::RwLock<std::collections::HashMap<[u8; 32], String>>> = std::sync::OnceLock::new();
    let fp = cache_fingerprint(&[secret, &id.to_le_bytes(), purpose.as_bytes()]);
    let cache = CACHE.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    if let Some(signed) = cache.read().ok().and_then(|g| g.get(&fp).cloned()) { return signed; }
    let pur_json = activesupport_json_escape(&serde_json::to_string(purpose).unwrap_or_else(|_| "\"\"".to_string()));
    let envelope = format!("{{\"_rails\":{{\"data\":{id},\"pur\":{pur_json}}}}}");
    let signed = sign_active_record_id_envelope(secret, &envelope);
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= 4096 { guard.clear(); }
        guard.insert(fp, signed.clone());
    }
    signed
}

/// Sign an integer record ID with an embedded ISO-8601 expiry (`expires_in_secs` from now).
pub fn rails_signed_id_for_expiring(
    secret: &[u8],
    id: i64,
    purpose: &str,
    expires_in_secs: i64,
) -> String {
    let exp_ms = now_ms().saturating_add(expires_in_secs.saturating_mul(1_000));
    let exp_json = serde_json::to_string(&format_iso8601_utc_ms(exp_ms)).unwrap_or_else(|_| "\"\"".to_string());
    let pur_json = activesupport_json_escape(
        &serde_json::to_string(purpose).unwrap_or_else(|_| "\"\"".to_string()),
    );
    let envelope = format!("{{\"_rails\":{{\"data\":{id},\"exp\":{exp_json},\"pur\":{pur_json}}}}}");
    sign_active_record_id_envelope(secret, &envelope)
}

/// Verify a Rails signed ID with fail-closed purpose and expiry semantics.
pub fn find_signed(secret: &[u8], token: &str, purpose: &str, check_expiry: bool) -> Option<i64> {
    let (data_b64, sig_hex) = token.split_once("--")?;
    let sig_bytes = hex_decode_fixed::<32>(sig_hex)?;
    let hmac_key = cached_hmac_key(secret, b"active_record/signed_id", true);
    ring::hmac::verify(&hmac_key, data_b64.as_bytes(), &sig_bytes).ok()?;
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        data_b64.as_bytes(),
    )
    .or_else(|_| {
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            data_b64.as_bytes(),
        )
    })
    .ok()?;
    let outer: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    let rails_obj = outer.get("_rails")?.as_object()?;
    if rails_obj.get("pur").and_then(|v| v.as_str()) != Some(purpose) {
        return None;
    }
    if let Some(exp_v) = rails_obj.get("exp") {
        if !exp_v.is_null() {
            if !check_expiry {
                return None;
            }
            let exp_str = exp_v.as_str()?;
            let exp_ms = parse_iso8601_utc_ms(exp_str)?;
            if exp_ms <= now_ms() {
                return None;
            }
        }
    }
    rails_obj.get("data")?.as_i64()
}

/// Encode `gid://<app>/<model>/<id>` in URL-safe unpadded base64.
pub fn global_id_param(model: &str, id: i64, app: &str) -> String {
    let gid = format!("gid://{app}/{model}/{id}");
    base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        gid.as_bytes(),
    )
}

/// Sign a Rails GlobalID (`gid://<app>/<model>/<id>?expires_in`) with HMAC-SHA1 and padded `URL_SAFE` base64.
pub fn rails_signed_global_id(
    secret: &[u8],
    model: &str,
    id: i64,
    app: &str,
    purpose: &str,
) -> String {
    let gid = format!("gid://{app}/{model}/{id}?expires_in");
    let gid_json = activesupport_json_escape(
        &serde_json::to_string(&gid).unwrap_or_else(|_| "\"\"".to_string()),
    );
    let pur_json = activesupport_json_escape(
        &serde_json::to_string(purpose).unwrap_or_else(|_| "\"\"".to_string()),
    );
    let envelope = format!("{{\"_rails\":{{\"data\":{gid_json},\"pur\":{pur_json}}}}}");
    let data_b64 = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE, envelope.as_bytes());
    let hmac_key = cached_hmac_key(secret, b"signed_global_ids", false);
    let sig = ring::hmac::sign(&hmac_key, data_b64.as_bytes());
    format!("{data_b64}--{}", hex_encode_lower(sig.as_ref()))
}

/// Verify a Rails signed GlobalID and return `(app, model, id)`.
pub fn find_rails_signed_global_id(secret: &[u8], token: &str, purpose: &str) -> Option<(String, String, i64)> {
    let (data_b64, sig_hex) = token.split_once("--")?;
    let sig_bytes = hex_decode_fixed::<20>(sig_hex)?;
    let hmac_key = cached_hmac_key(secret, b"signed_global_ids", false);
    ring::hmac::verify(&hmac_key, data_b64.as_bytes(), &sig_bytes).ok()?;
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE, data_b64.as_bytes())
        .or_else(|_| base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, data_b64.as_bytes()))
        .ok()?;
    let outer: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    let rails_obj = outer.get("_rails")?.as_object()?;
    if rails_obj.get("pur").and_then(|v| v.as_str()) != Some(purpose) {
        return None;
    }
    if let Some(exp_v) = rails_obj.get("exp") {
        if !exp_v.is_null() {
            let exp_str = exp_v.as_str()?;
            let exp_ms = parse_iso8601_utc_ms(exp_str)?;
            if exp_ms <= now_ms() {
                return None;
            }
        }
    }
    let raw_gid = rails_obj.get("data")?.as_str()?;
    let no_query = raw_gid.split('?').next()?;
    let rest = no_query.strip_prefix("gid://")?;
    let mut segs = rest.splitn(3, '/');
    let app = segs.next()?.to_string();
    let model = segs.next()?.to_string();
    let id = segs.next()?.parse::<i64>().ok()?;
    if app.is_empty() || model.is_empty() {
        return None;
    }
    Some((app, model, id))
}

/// Sign a Turbo Streams channel name (`parts.join(":")`) with HMAC-SHA256 and padded `STANDARD` base64.
pub fn turbo_signed_stream_name(secret: &[u8], parts: &[String]) -> String {
    let joined = parts.join(":");
    let payload = activesupport_json_escape(&serde_json::to_string(&joined).unwrap_or_else(|_| "\"\"".to_string()));
    let data_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, payload.as_bytes());
    let hmac_key = cached_hmac_key(secret, b"turbo/signed_stream_verifier_key", true);
    let sig = ring::hmac::sign(&hmac_key, data_b64.as_bytes());
    format!("{data_b64}--{}", hex_encode_lower(sig.as_ref()))
}

/// Verify a Turbo signed stream name and recover the original joined stream identifier.
pub fn verify_turbo_signed_stream_name(secret: &[u8], signed: &str) -> Option<String> {
    let (data_b64, sig_hex) = signed.split_once("--")?;
    let sig_bytes = hex_decode_fixed::<32>(sig_hex)?;
    let hmac_key = cached_hmac_key(secret, b"turbo/signed_stream_verifier_key", true);
    ring::hmac::verify(&hmac_key, data_b64.as_bytes(), &sig_bytes).ok()?;
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, data_b64.as_bytes()).ok()?;
    serde_json::from_slice::<String>(&decoded).ok()
}
"##;

/// Bcrypt cost-12 password hashing and constant-work verification offloaded to blocking threads.
pub(crate) const RAILS_BCRYPT_TPL: &str = r##"/// Valid cost-12 bcrypt digest burned when verifying against missing or malformed stored hashes.
pub const DUMMY_BCRYPT_DIGEST: &str = "$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/X4aBcDeFgHiJkLmN.";

/// Synchronously hash `plain` with bcrypt cost 12.
pub fn bcrypt_hash_sync(plain: &str) -> Result<String, String> {
    bcrypt::hash(plain, 12).map_err(|e| format!("bcrypt hash failed: {e}"))
}

/// Synchronously verify `plain` against `digest`, burning `DUMMY_BCRYPT_DIGEST` on missing/invalid hashes.
pub fn bcrypt_verify_sync(plain: &str, digest: &str) -> bool {
    if !digest.is_empty()
        && (digest.starts_with("$2a$") || digest.starts_with("$2b$") || digest.starts_with("$2y$"))
    {
        if let Ok(matched) = bcrypt::verify(plain, digest) {
            return matched;
        }
    }
    let _ = bcrypt::verify(plain, DUMMY_BCRYPT_DIGEST);
    false
}

/// Hash `plain` with bcrypt cost 12 on a Tokio blocking worker thread.
pub async fn bcrypt_hash(plain: &str) -> Result<String, String> {
    let owned = zeroize::Zeroizing::new(plain.to_string());
    tokio::task::spawn_blocking(move || bcrypt_hash_sync(owned.as_str()))
        .await
        .map_err(|e| format!("bcrypt task failed: {e}"))?
}

/// Verify `plain` against `digest` on a Tokio blocking worker thread with constant-work dummy fallback.
pub async fn bcrypt_verify(plain: &str, digest: &str) -> bool {
    let owned_plain = zeroize::Zeroizing::new(plain.to_string());
    let owned_digest = digest.to_string();
    tokio::task::spawn_blocking(move || bcrypt_verify_sync(owned_plain.as_str(), &owned_digest))
        .await
        .unwrap_or(false)
}
"##;
