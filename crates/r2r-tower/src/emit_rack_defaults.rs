use crate::ir::{LayerKind, TowerLayerSpec};
use r2r_core::emit_util::escape_rust_str;
use std::collections::BTreeSet;
use std::fmt::Write as _;

const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("x-frame-options", "SAMEORIGIN"),
    ("x-xss-protection", "0"),
    ("x-content-type-options", "nosniff"),
    ("x-permitted-cross-domain-policies", "none"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
];
const PERMANENT_MAX_AGE: u64 = 20 * 31_556_952;
const BODY_LIMIT: usize = 16 * 1024 * 1024;

fn split_csv(raw: Option<&String>) -> Vec<&str> {
    raw.map(String::as_str).unwrap_or("").split(',').map(str::trim).filter(|s| !s.is_empty()).collect()
}

fn opt_bool_true(layer: &TowerLayerSpec, key: &str) -> bool {
    layer.options.get(key).is_some_and(|v| v == "true")
}

fn opt_non_empty(layer: &TowerLayerSpec, key: &str) -> bool {
    layer.options.get(key).is_some_and(|v| !v.trim().is_empty())
}

/// Returns `true` when any `:rack_defaults` layer configures extended Rack semantics
/// (`etag`, `vary_accept`, `preload`, `refresh_cookies`, `session_cookie`, `except`, `version`, `revision`).
pub fn rack_defaults_needs_full_middleware(layers: &[TowerLayerSpec]) -> bool {
    layers.iter().any(|l| {
        l.kind == LayerKind::RackDefaults
            && (opt_bool_true(l, "etag")
                || opt_bool_true(l, "vary_accept")
                || opt_non_empty(l, "preload")
                || opt_non_empty(l, "refresh_cookies")
                || opt_non_empty(l, "session_cookie")
                || opt_non_empty(l, "except")
                || opt_non_empty(l, "version")
                || opt_non_empty(l, "revision"))
    })
}

pub(crate) fn rack_defaults_has_session(layer: &TowerLayerSpec) -> bool {
    opt_non_empty(layer, "session_cookie")
}

pub(crate) fn rack_defaults_buffers(layer: &TowerLayerSpec) -> bool {
    opt_bool_true(layer, "etag") || !split_csv(layer.options.get("preload")).is_empty()
}

pub(crate) fn emit_axum_rack_defaults_for_layers(out: &mut String, layers: &[TowerLayerSpec], force_ssl: bool) {
    if let Some(layer) = layers.iter().find(|l| l.kind == LayerKind::RackDefaults) {
        let mut adjusted = layer.clone();
        if force_ssl && !adjusted.options.contains_key("hsts_secs") {
            adjusted.options.insert("hsts_secs".to_string(), "31536000".to_string());
        }
        emit_axum_rack_defaults_fn(out, &adjusted);
    }
}

fn format_preload_link(entries: &[&str]) -> String {
    let mut link = String::new();
    for entry in entries {
        let url = if entry.starts_with('/') || entry.starts_with("http://") || entry.starts_with("https://") {
            (*entry).to_string()
        } else {
            format!("/assets/{entry}")
        };
        let item = format!("<{url}>; rel=preload; as=style; nopush");
        let extra = if link.is_empty() { 0 } else { 1 };
        if link.len() + item.len() + extra <= 1_000 {
            if !link.is_empty() { link.push(','); }
            link.push_str(&item);
        }
    }
    link
}

fn emit_rack_helpers(out: &mut String, except: &[&str], etag: bool, vary_accept: bool, has_session: bool) {
    if !except.is_empty() {
        let items: Vec<String> = except.iter().map(|p| format!("\"{}\"", escape_rust_str(p))).collect();
        let _ = writeln!(out, "\nconst R2R_RACK_EXCEPT: &[&str] = &[{}];", items.join(", "));
        out.push_str(r##"
fn r2r_rack_exempt(path: &str) -> bool {
    R2R_RACK_EXCEPT.iter().any(|prefix| { let p = prefix.trim_end_matches('/'); path == p || path.strip_prefix(p).is_some_and(|rest| rest.starts_with('/')) })
}
"##);
    }
    if etag {
        out.push_str(r##"
fn r2r_rack_digest(bytes: &[u8], unique: bool) -> [u8; 32] {
    static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static STARTED: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x9e37_79b9_7f4a_7c15 ^ (bytes.len() as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let v = u64::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7]]);
        h1 = (h1 ^ v).wrapping_mul(0x1000_0000_01b3).rotate_left(27);
        h2 = h2.wrapping_add(v ^ 0x94d0_49bb_1331_11eb).wrapping_mul(0xbf58_476d_1ce4_e5b9).rotate_right(31);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut tail = 0u64;
        for (i, &b) in rem.iter().enumerate() {
            tail |= (b as u64) << (i * 8);
        }
        h1 = (h1 ^ tail).wrapping_mul(0x1000_0000_01b3).rotate_left(19);
        h2 = h2.wrapping_add(tail).wrapping_mul(0x94d0_49bb_1331_11eb).rotate_right(29);
    }
    if unique {
        let started = *STARTED.get_or_init(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
        let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        h1 ^= (started as u64) ^ serial.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h2 ^= ((started >> 64) as u64).wrapping_add(serial.rotate_left(17));
    }
    h1 ^= h1 >> 30; h1 = h1.wrapping_mul(0xbf58_476d_1ce4_e5b9); h1 ^= h1 >> 27; h1 = h1.wrapping_mul(0x94d0_49bb_1331_11eb); h1 ^= h1 >> 31;
    h2 ^= h2 >> 30; h2 = h2.wrapping_mul(0xbf58_476d_1ce4_e5b9); h2 ^= h2 >> 27; h2 = h2.wrapping_mul(0x94d0_49bb_1331_11eb); h2 ^= h2 >> 31;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 32];
    for i in 0..8 {
        let b1 = ((h1 >> ((7 - i) * 8)) & 0xff) as usize;
        out[i * 2] = HEX[b1 >> 4];
        out[i * 2 + 1] = HEX[b1 & 0xf];
        let b2 = ((h2 >> ((7 - i) * 8)) & 0xff) as usize;
        out[16 + i * 2] = HEX[b2 >> 4];
        out[16 + i * 2 + 1] = HEX[b2 & 0xf];
    }
    out
}
"##);
    }
    if vary_accept {
        out.push_str(r##"
fn r2r_rack_accept_format(accept: &str, xhr: bool) -> bool {
    let (mut has_any, mut prev_exists, mut prev_ends_wildcard) = (false, false, false);
    for part in accept.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() { has_any = true; }
        if !xhr {
            if (prev_exists && trimmed.starts_with("*/*")) || prev_ends_wildcard { return false; }
            prev_ends_wildcard = trimmed.ends_with("*/*");
            prev_exists = true;
        }
    }
    has_any
}
"##);
    }
    if has_session {
        out.push_str(r##"
fn r2r_random_token() -> String {
    let rng = ring::rand::SystemRandom::new();
    let mut buf = zeroize::Zeroizing::new([0u8; 16]);
    ring::rand::SecureRandom::fill(&rng, &mut *buf).expect("OS CSPRNG unavailable");
    let mut out = String::with_capacity(32);
    let nib = |n: u8| -> char {
        let gt9 = ((9u8.wrapping_sub(n)) >> 7) & 1;
        (b'0' + n + gt9 * (b'a' - b'0' - 10)) as char
    };
    for &b in buf.iter() {
        out.push(nib(b >> 4));
        out.push(nib(b & 0x0f));
    }
    out
}
"##);
    }
}

fn emit_version_header_block(out: &mut String, lock_name: &str, hdr_name: &str, raw_key: &str) {
    let upper_esc = escape_rust_str(&raw_key.to_ascii_uppercase());
    let raw_esc = escape_rust_str(raw_key);
    let _ = writeln!(out, "    static {lock_name}: std::sync::OnceLock<Option<HeaderValue>> = std::sync::OnceLock::new();");
    let _ = writeln!(out, "    if !engine {{");
    let _ = writeln!(out, "        if let Some(value) = {lock_name}.get_or_init(|| {{");
    let _ = writeln!(out, "            let raw = std::env::var(\"{upper_esc}\").ok().or_else(|| std::env::var(\"{raw_esc}\").ok()).unwrap_or_else(|| \"{raw_esc}\".to_string());");
    let _ = writeln!(out, "            if raw.is_empty() {{ None }} else {{ HeaderValue::from_str(&raw).ok() }}");
    let _ = writeln!(out, "        }}) {{ headers.insert(header::HeaderName::from_static(\"{hdr_name}\"), value.clone()); }}");
    let _ = writeln!(out, "    }}");
}

fn emit_buffer_block(out: &mut String, etag: bool, has_preload: bool) {
    let parts_mut = if etag { "mut " } else { "" };
    out.push_str(r##"    let starts_ci = |bytes: &[u8], prefix: &[u8]| bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix);
    let status_u16 = response.status().as_u16();
    let bufferable_type = response.headers().get(header::CONTENT_TYPE).is_some_and(|v| {
        let b = v.as_bytes();
        starts_ci(b, b"text/html") || starts_ci(b, b"text/vnd.turbo-stream.html") || starts_ci(b, b"application/json") || starts_ci(b, b"text/javascript")
    });
"##);
    if etag {
        out.push_str("    let is_live_hdr = response.headers().get(\"x-rack-defaults\").and_then(|v| v.to_str().ok()).is_some_and(|m| m.split(',').any(|token| token.trim() == \"live\"));\n");
        out.push_str("    let need_etag = !is_live_hdr && matches!(status_u16, 200 | 201) && !response.headers().contains_key(header::ETAG) && !response.headers().contains_key(header::LAST_MODIFIED);\n");
    } else {
        out.push_str("    let need_etag = false;\n");
    }
    if has_preload {
        out.push_str("    let need_preload = matches!(status_u16, 200 | 201 | 401);\n");
    } else {
        out.push_str("    let need_preload = false;\n");
    }
    out.push_str("    if (need_etag || need_preload) && !response.headers().contains_key(header::CONTENT_ENCODING) && bufferable_type {\n");
    let _ = writeln!(out, "        let ({parts_mut}parts, body) = response.into_parts();");
    let _ = writeln!(out, "        let bytes = match axum::body::to_bytes(body, {BODY_LIMIT}).await {{");
    out.push_str(r##"            Ok(bytes) => bytes,
            Err(_) => return axum::response::Response::builder().status(StatusCode::INTERNAL_SERVER_ERROR).body(axum::body::Body::empty()).unwrap(),
        };
        let head = bytes[..bytes.len().min(32)].trim_ascii_start();
        full_page = head.len() >= 14 && head[..14].eq_ignore_ascii_case(b"<!doctype html");
"##);
    if etag {
        out.push_str(r##"        if need_etag && !bytes.is_empty() {
            let digest = r2r_rack_digest(&bytes, full_page);
            let mut etag_buf = [0u8; 36];
            etag_buf[0] = b'W';
            etag_buf[1] = b'/';
            etag_buf[2] = b'"';
            etag_buf[3..35].copy_from_slice(&digest);
            etag_buf[35] = b'"';
            if let Ok(value) = HeaderValue::from_bytes(&etag_buf) {
                parts.headers.insert(header::ETAG, value);
            }
        }
"##);
    }
    out.push_str("        response = axum::response::Response::from_parts(parts, axum::body::Body::from(bytes));\n    }\n");
    if etag {
        out.push_str(r##"    if is_get && matches!(response.status().as_u16(), 200 | 201) {
        let fresh = match (response.headers().get(header::ETAG).and_then(|v| v.to_str().ok()), if_none_match.as_deref()) {
            (Some(etag), Some(listed)) => {
                fn norm(t: &str) -> &str { let t = t.trim(); t.strip_prefix("W/").unwrap_or(t) }
                listed.split(',').any(|tag| tag.trim() == "*" || norm(tag) == norm(etag))
            }
            _ => false,
        };
        if fresh {
            let (mut parts, _) = response.into_parts();
            parts.status = StatusCode::NOT_MODIFIED;
            parts.headers.remove(header::CONTENT_TYPE);
            parts.headers.remove(header::CONTENT_LENGTH);
            response = axum::response::Response::from_parts(parts, axum::body::Body::empty());
        }
    }
"##);
    }
}

fn emit_cookies_block(out: &mut String, refresh_cookies: &[&str], session_cookie: Option<&str>) {
    out.push_str(r##"    if (status.as_u16() < 400 || status == StatusCode::UNAUTHORIZED || from_action) && !(status.is_redirection() && headers.get(header::LOCATION).and_then(|v| v.to_str().ok()).is_some_and(|l| l.ends_with("/session/new"))) {
        let written = |headers: &axum::http::HeaderMap, name: &str| headers.get_all(header::SET_COOKIE).iter().any(|v| v.to_str().is_ok_and(|s| s.starts_with(name) && s.as_bytes().get(name.len()) == Some(&b'=')));
        let cookie_hdr = |prefix: &[u8], value: &str| -> Option<HeaderValue> {
"##);
    let _ = writeln!(out, "            const SUFFIX: &[u8] = b\"; Path=/; Max-Age={PERMANENT_MAX_AGE}; SameSite=Lax; HttpOnly\";");
    out.push_str(r##"            let mut buf = Vec::with_capacity(prefix.len() + value.len() + SUFFIX.len());
            buf.extend_from_slice(prefix); buf.extend_from_slice(value.as_bytes()); buf.extend_from_slice(SUFFIX);
            HeaderValue::from_bytes(&buf).ok()
        };
"##);
    for name in refresh_cookies {
        let esc = escape_rust_str(name);
        let eq_esc = escape_rust_str(&format!("{name}="));
        let _ = writeln!(out, "        if !engine && !unauthenticated && !written(headers, \"{esc}\") {{");
        let _ = writeln!(out, "            if let Some(value) = carried(\"{esc}\") {{");
        let _ = writeln!(out, "                if let Some(line) = cookie_hdr(\"{eq_esc}\".as_bytes(), &value) {{ headers.append(header::SET_COOKIE, line); }}");
        out.push_str("            }\n        }\n");
    }
    if let Some(name) = session_cookie {
        let esc = escape_rust_str(name);
        let bare_esc = escape_rust_str(&format!("{name}="));
        let empty_esc = escape_rust_str(&format!("{name}=;"));
        out.push_str("        if headers.contains_key(header::SET_COOKIE) {\n");
        let _ = writeln!(out, "            const BARE: &str = \"{bare_esc}\"; const EMPTY: &str = \"{empty_esc}\";");
        out.push_str(r##"            if headers.get_all(header::SET_COOKIE).iter().any(|v| v.to_str().is_ok_and(|s| s == BARE || s.starts_with(EMPTY))) {
                let kept: Vec<HeaderValue> = headers.get_all(header::SET_COOKIE).iter().filter(|v| v.to_str().is_ok_and(|s| s != BARE && !s.starts_with(EMPTY))).cloned().collect();
                headers.remove(header::SET_COOKIE);
                for line in kept { headers.append(header::SET_COOKIE, line); }
            }
        }
"##);
        let _ = writeln!(out, "        if !written(headers, \"{esc}\") && !(engine && !write_session && carried(\"{esc}\").is_some_and(|v| !v.is_empty())) {{");
        let _ = writeln!(out, "            let value = carried(\"{esc}\").filter(|v| !v.is_empty()).unwrap_or_else(r2r_random_token);");
        let _ = writeln!(out, "            if let Some(line) = cookie_hdr(\"{bare_esc}\".as_bytes(), &value) {{ headers.append(header::SET_COOKIE, line); }}");
        out.push_str("        }\n");
    }
    out.push_str("    }\n");
}

/// Emits the full `r2r_rack_defaults` Axum middleware function for a configured `:rack_defaults` layer.
pub fn emit_axum_rack_defaults_fn(out: &mut String, layer: &TowerLayerSpec) {
    let sec_headers = layer.options.get("security_headers").is_none_or(|v| v != "false");
    let hsts_secs: u64 = layer.options.get("hsts_secs").and_then(|v| v.parse().ok()).unwrap_or(0);
    let csp = layer.options.get("csp").map(String::as_str).filter(|s| !s.is_empty());
    let etag = opt_bool_true(layer, "etag");
    let vary_accept = opt_bool_true(layer, "vary_accept");
    let except = split_csv(layer.options.get("except"));
    let preload_link = format_preload_link(&split_csv(layer.options.get("preload")));
    let refresh_cookies = split_csv(layer.options.get("refresh_cookies"));
    let session_cookie = layer.options.get("session_cookie").map(String::as_str).map(str::trim).filter(|s| !s.is_empty());
    let version = layer.options.get("version").map(String::as_str).map(str::trim).filter(|s| !s.is_empty());
    let revision = layer.options.get("revision").map(String::as_str).map(str::trim).filter(|s| !s.is_empty());
    let buffers = etag || !preload_link.is_empty();

    emit_rack_helpers(out, &except, etag, vary_accept, session_cookie.is_some());

    out.push_str("\nasync fn r2r_rack_defaults(\n    request: axum::extract::Request,\n    next: axum::middleware::Next,\n) -> axum::response::Response {\n");
    out.push_str("    #[allow(unused_imports)]\n    use axum::http::{header, HeaderValue, Method, StatusCode};\n");
    if !except.is_empty() {
        out.push_str("    if r2r_rack_exempt(request.uri().path()) { return next.run(request).await; }\n");
    }
    out.push_str("    let is_get = matches!(*request.method(), Method::GET | Method::HEAD);\n    let _ = is_get;\n");
    if vary_accept {
        out.push_str(r##"    let xhr = request.headers().get("x-requested-with").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("xmlhttprequest"));
    let accept_format = request.headers().get(header::ACCEPT).and_then(|v| v.to_str().ok()).is_some_and(|a| r2r_rack_accept_format(a, xhr));
    let named_format = request.uri().query().is_some_and(|q| q.split('&').any(|p| p == "format" || p.starts_with("format=")))
        || request.uri().path().rsplit('/').next().is_some_and(|last| last.contains('.'));
"##);
    }
    if etag {
        out.push_str("    let if_none_match = if is_get { request.headers().get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()).map(str::to_owned) } else { None };\n");
    }
    let mut wanted: Vec<&str> = Vec::new();
    let mut seen_cookies = BTreeSet::new();
    for c in refresh_cookies.iter().chain(session_cookie.iter()) {
        if seen_cookies.insert(*c) { wanted.push(*c); }
    }
    if !wanted.is_empty() {
        for idx in 0..wanted.len() {
            let _ = writeln!(out, "    let mut __carried_{idx}: Option<String> = None;");
        }
        out.push_str("    if request.headers().contains_key(header::COOKIE) {\n");
        out.push_str("        for hdr in request.headers().get_all(header::COOKIE).iter() {\n");
        out.push_str("            if let Ok(raw) = hdr.to_str() {\n");
        out.push_str("                for pair in raw.split(';') {\n");
        out.push_str("                    if let Some((key, value)) = pair.trim().split_once('=') {\n");
        out.push_str("                        match key.trim() {\n");
        for (idx, c) in wanted.iter().enumerate() {
            let esc = escape_rust_str(c);
            let _ = writeln!(out, "                            \"{esc}\" if __carried_{idx}.is_none() => __carried_{idx} = Some(value.to_owned()),");
        }
        out.push_str("                            _ => {}\n");
        out.push_str("                        }\n");
        out.push_str("                    }\n");
        out.push_str("                }\n");
        out.push_str("            }\n");
        out.push_str("        }\n");
        out.push_str("    }\n");
        let arms: Vec<String> = wanted.iter().enumerate().map(|(idx, c)| format!("\"{}\" => __carried_{idx}.clone(),", escape_rust_str(c))).collect();
        let _ = writeln!(out, "    let carried = |name: &str| -> Option<String> {{ match name {{ {} _ => None }} }};", arms.join(" "));
    }
    out.push_str("    let mut response = next.run(request).await;\n");
    out.push_str("    if response.headers().get(header::CONTENT_TYPE).is_some_and(|v| v.as_bytes() == b\"text/html; charset=UTF-8\") { return response; }\n");
    let fp_mut = if buffers { "mut " } else { "" };
    let _ = writeln!(out, "    let {fp_mut}full_page = false;");
    if buffers {
        emit_buffer_block(out, etag, !preload_link.is_empty());
    }
    out.push_str(r##"    let status = response.status();
    let _ = (&status, full_page);
    let headers = response.headers_mut();
    let marker_val = headers.remove("x-rack-defaults");
    let (mut live, mut engine, mut write_session, mut from_action, mut unauthenticated) = (false, false, false, false, false);
    if let Some(raw) = marker_val.as_ref().and_then(|v| v.to_str().ok()) {
        for token in raw.split(',') {
            match token.trim() {
                "live" => live = true,
                "engine" => engine = true,
                "write_session" => write_session = true,
                "head" => from_action = true,
                "unauthenticated" => unauthenticated = true,
                _ => {}
            }
        }
    }
    let _ = (live, engine, write_session, from_action, unauthenticated);
"##);
    if sec_headers {
        out.push_str("    if !live {\n");
        for (name, val) in SECURITY_HEADERS {
            let _ = writeln!(out, "        if !headers.contains_key(header::HeaderName::from_static(\"{name}\")) {{ headers.insert(header::HeaderName::from_static(\"{name}\"), HeaderValue::from_static(\"{val}\")); }}");
        }
        if hsts_secs > 0 {
            let _ = writeln!(out, "        if !headers.contains_key(header::HeaderName::from_static(\"strict-transport-security\")) {{ headers.insert(header::HeaderName::from_static(\"strict-transport-security\"), HeaderValue::from_static(\"max-age={hsts_secs}\")); }}");
        }
        if let Some(csp_val) = csp {
            let csp_esc = escape_rust_str(csp_val);
            let _ = writeln!(out, "        if !headers.contains_key(header::HeaderName::from_static(\"content-security-policy\")) {{ headers.insert(header::HeaderName::from_static(\"content-security-policy\"), HeaderValue::from_static(\"{csp_esc}\")); }}");
        }
        out.push_str("    }\n");
    }
    if let Some(ver) = version { emit_version_header_block(out, "X_VERSION_HDR", "x-version", ver); }
    if let Some(rev) = revision { emit_version_header_block(out, "X_REV_HDR", "x-rev", rev); }
    if !preload_link.is_empty() {
        let link_esc = escape_rust_str(&preload_link);
        let _ = writeln!(out, "    if full_page && !headers.contains_key(header::LINK) {{ headers.insert(header::LINK, HeaderValue::from_static(\"{link_esc}\")); }}");
    }
    if vary_accept {
        out.push_str(r##"    if (status.is_success() && status != StatusCode::NO_CONTENT || status == StatusCode::UNAUTHORIZED) && !named_format && accept_format {
        let varies = headers.get_all(header::VARY).iter().filter_map(|v| v.to_str().ok()).flat_map(|s| s.split(',')).any(|tok| tok.trim().eq_ignore_ascii_case("accept"));
        if !varies { headers.append(header::VARY, HeaderValue::from_static("Accept")); }
    }
"##);
    }
    if etag {
        out.push_str(r##"    if !headers.contains_key(header::CACHE_CONTROL) {
        let value = if headers.contains_key(header::ETAG) { "max-age=0, private, must-revalidate" } else { "no-cache" };
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(value));
    }
"##);
    }
    if !wanted.is_empty() {
        emit_cookies_block(out, &refresh_cookies, session_cookie);
    }
    out.push_str("    response\n}\n");
}
