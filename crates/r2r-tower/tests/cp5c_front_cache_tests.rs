#![forbid(unsafe_code)]

use r2r_tower::{
    compile, emit_axum_layers_rs, emit_axum_layers_rs_with_otel, emit_response_cache_rs, emit_response_cache_rs_with_env, LayerKind,
};

fn assert_clean_public_rust(code: &str, context: &str) {
    assert!(!code.contains("unsafe"), "{context}: unexpected unsafe");
    assert!(!code.contains(concat!("axum", "_dsl")), "{context}: leaked internal name");
    assert!(!code.contains(concat!("raj", "-daemon")), "{context}: leaked internal name");
}

fn run_rustc_test_oracle(tag: &str, body: &str) {
    let tmp = std::env::temp_dir().join(format!("r2r_tower_cp5c_{tag}_{}", std::process::id()));
    let src_path = tmp.with_extension("rs");
    let bin_path = tmp.with_extension("bin");
    std::fs::write(&src_path, body).expect("write oracle source");
    let status = std::process::Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "--test", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("invoke rustc");
    assert!(status.success(), "{tag}: rustc --test -D warnings failed");
    let run = std::process::Command::new(&bin_path)
        .status()
        .expect("run oracle binary");
    assert!(run.success(), "{tag}: oracle runtime failed");
    let _ = std::fs::remove_file(&src_path);
    let _ = std::fs::remove_file(&bin_path);
}

#[test]
fn front_enabled_setting_symbol_emits_runtime_toggle() {
    let src = r##"
middleware "front_setting" do
  use_layer :front, enabled: :front
end
"##;
    let ir = compile("front_setting.rbst", src).unwrap();
    assert_eq!(ir.layers.len(), 1);
    assert_eq!(ir.layers[0].kind, LayerKind::Front);
    assert_eq!(
        ir.layers[0].options.get("enabled").map(String::as_str),
        Some("setting:front")
    );
    let code = emit_axum_layers_rs_with_otel(&ir.layers, false, false, None);
    assert!(code.contains("pub const FRONT_CACHE_MB: usize = 64;"));
    assert!(code.contains("pub const FRONT_ENABLED_SETTING: Option<&str> = Some(\"FRONT\");"));
    assert!(code.contains("pub const FRONT_ENABLED_DEFAULT: bool = true;"));
    assert!(code.contains(".layer(axum::middleware::from_fn(apply_front))"));
    assert!(!code.contains(".layer(axum::middleware::from_fn(apply_gzip_front))"));
    assert!(code.contains("async fn apply_front("));
    assert!(code.contains("axum::http::header::VARY"));
    assert!(code.contains("from_static(\"x-cache\")"));
    assert!(code.contains("axum::http::header::IF_NONE_MATCH"));
    assert!(code.contains("axum::http::StatusCode::NOT_MODIFIED"));
    assert!(code.contains("flate2::Compress::new_gzip("));
    assert!(code.contains("compress.reset()"));
    assert!(!code.contains("flate2::Crc"));
    assert!(code.contains("thread_local!"));
    assert!(code.contains("compress_gzip_bytes"));
    assert!(!code.contains("GzEncoder"));
    assert!(code.contains("FRONT_CACHE_MB.saturating_mul(1024 * 1024)"));
    assert!(code.contains("X-Cache: hit|miss|bypass"));
    assert!(code.contains("If-None-Match"));
    assert_clean_public_rust(&code, "front setting");
}

#[test]
fn front_enabled_false_passes_through_at_runtime() {
    let src = r##"
middleware "front_off" do
  use_layer :front, enabled: false
end
"##;
    let ir = compile("front_off.rbst", src).unwrap();
    assert_eq!(
        ir.layers[0].options.get("enabled").map(String::as_str),
        Some("false")
    );
    let code = emit_axum_layers_rs(&ir.layers, false);
    assert!(code.contains("pub const FRONT_ENABLED_SETTING: Option<&str> = None;"));
    assert!(code.contains("pub const FRONT_ENABLED_DEFAULT: bool = false;"));
    assert!(code.contains("if !front_enabled() {"));
    assert_clean_public_rust(&code, "front off");
}

#[test]
fn front_cache_mb_sets_budget_and_zero_keeps_legacy_gzip() {
    let src = r##"
middleware "front_cache" do
  use_layer :front, cache_mb: 32
end
"##;
    let ir = compile("front_cache.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    assert!(code.contains("pub const FRONT_CACHE_MB: usize = 32;"));
    assert!(code.contains("pub const FRONT_ENABLED_SETTING: Option<&str> = None;"));
    assert!(code.contains("pub const FRONT_ENABLED_DEFAULT: bool = true;"));
    assert!(code.contains("s-maxage="));
    assert!(code.contains("from_static(\"x-cache\")"));
    assert_clean_public_rust(&code, "front cache");

    let legacy_src = r##"
middleware "front_legacy" do
  front cache_mb: 0
end
"##;
    let legacy = compile("front_legacy.rbst", legacy_src).unwrap();
    let legacy_code = emit_axum_layers_rs(&legacy.layers, false);
    assert!(legacy_code.contains("async fn apply_gzip_front("));
    assert!(legacy_code.contains("pub const FRONT_CACHE_MB: usize = 0;"));
    assert!(!legacy_code.contains("FRONT_ENABLED_SETTING"));
    assert!(!legacy_code.contains("FrontEntry"));
}

#[test]
fn enabled_option_rejects_non_front_layers_and_bad_values() {
    let trace_src = r##"
middleware "trace_enabled" do
  use_layer :trace, enabled: true
end
"##;
    let err = compile("trace_enabled.rbst", trace_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-LAYER-OPT"));

    let bad_src = r##"
middleware "front_bad" do
  use_layer :front, enabled: 7
end
"##;
    let bad = compile("front_bad.rbst", bad_src).unwrap_err();
    assert_eq!(bad.diagnostics[0].code.as_deref(), Some("E-LAYER-OPT"));
}

#[test]
fn front_checks_cacheable_before_buffering_large_or_sse_bodies() {
    let src = r##"
middleware "front_stream_guard" do
  use_layer :front, cache_mb: 16
end
"##;
    let ir = compile("front_stream_guard.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    assert!(code.contains("fn front_response_cacheable("));
    assert!(code.contains("directive.eq_ignore_ascii_case(\"private\")"));
    assert!(code.contains("front_starts_with_ascii_ci(value.as_bytes(), b\"text/event-stream\")"));
    assert!(code.contains("axum::http::header::CONTENT_LENGTH"));
    let apply_start = code.find("async fn apply_front(").expect("apply_front emitted");
    let apply_body = &code[apply_start..];
    let guard_pos = apply_body.find("front_response_cacheable(res.headers())").expect("cacheable guard in apply_front");
    let parts_pos = apply_body.find("res.into_parts()").expect("into_parts in apply_front");
    let to_bytes_pos = apply_body.find("axum::body::to_bytes(").expect("to_bytes in apply_front");
    assert!(guard_pos < parts_pos, "must check cacheability before res.into_parts()");
    assert!(guard_pos < to_bytes_pos, "must check cacheability before axum::body::to_bytes()");
    assert_clean_public_rust(&code, "front stream guard");
}

#[test]
fn response_cache_module_passes_rustc_test_oracle() {
    let module = emit_response_cache_rs(1);
    assert!(module.contains("#![forbid(unsafe_code)]"));
    assert!(module.contains("pub fn bump_write_gen()"));
    assert!(module.contains("pub fn current_write_gen() -> u64"));
    assert!(module.contains("pub struct CachedResponse"));
    assert!(module.contains("pub fn get(key: &str) -> Option<CachedResponse>"));
    assert!(module.contains("pub fn put("));
    assert!(module.contains("pub fn clear()"));
    assert!(module.contains("RESPONSE_CACHE_MB"));
    assert!(module.contains("pub const CACHE_MB_DEFAULT: usize = 1;"));
    assert!(!module.contains("unsafe {"));
    let body = format!("{module}{ORACLE_TESTS}");
    run_rustc_test_oracle("response_cache", &body);
}

const ORACLE_TESTS: &str = r##"

static ORACLE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_oracle() -> std::sync::MutexGuard<'static, ()> {
    match ORACLE_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[test]
fn oracle_put_get_and_write_gen_invalidation() {
    let _guard = lock_oracle();
    clear();
    put("k1".to_string(), 200, "text/plain".to_string(), Some("\"v1\"".to_string()), b"hello".to_vec(), 0);
    let hit = get("k1").expect("k1 must hit");
    assert_eq!(hit.status, 200);
    assert_eq!(hit.content_type, "text/plain");
    assert_eq!(hit.body, b"hello".to_vec());
    assert_eq!(hit.etag.as_deref(), Some("\"v1\""));
    bump_write_gen();
    assert!(get("k1").is_none(), "bump_write_gen must invalidate instantly");
}

#[test]
fn oracle_ttl_expiry() {
    let _guard = lock_oracle();
    clear();
    put("ttl".to_string(), 200, "text/plain".to_string(), None, b"x".to_vec(), 1);
    assert!(get("ttl").is_some());
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(get("ttl").is_none(), "entry must expire after its TTL");
}

#[test]
fn oracle_oversize_body_skipped() {
    let _guard = lock_oracle();
    clear();
    let big = vec![0u8; 1024 * 1024 + 1];
    put("big".to_string(), 200, "application/octet-stream".to_string(), None, big, 0);
    assert!(get("big").is_none(), "bodies over 1 MiB must be skipped");
}

#[test]
fn oracle_bounded_byte_eviction() {
    let _guard = lock_oracle();
    clear();
    let chunk = vec![7u8; 300 * 1024];
    for key in ["a", "b", "c"] {
        put(key.to_string(), 200, "text/plain".to_string(), None, chunk.clone(), 0);
    }
    assert!(get("a").is_some() && get("c").is_some());
    put("d".to_string(), 200, "text/plain".to_string(), None, chunk.clone(), 0);
    assert!(get("a").is_none(), "nearest-expiry entry must be evicted");
    assert!(get("b").is_some() && get("c").is_some() && get("d").is_some());
}

#[test]
fn oracle_zero_env_disables_cache_and_arc_preserves_headers() {
    let _guard = lock_oracle();
    clear();
    put_with_headers(
        "hdr".to_string(),
        200,
        "text/html".to_string(),
        Some("\"e1\"".to_string()),
        vec![("set-cookie".to_string(), "last_room=1".to_string())],
        b"<html>ok</html>".to_vec(),
        0,
    );
    let hit = get_arc("hdr").expect("hdr must hit via get_arc");
    assert_eq!(hit.headers, vec![("set-cookie".to_string(), "last_room=1".to_string())]);
    std::env::set_var("RESPONSE_CACHE_MB", "0");
    assert_eq!(cache_budget_bytes(), 0);
    assert!(get_arc("hdr").is_none(), "RESPONSE_CACHE_MB=0 must bypass cache");
    put("nope".to_string(), 200, "text/plain".to_string(), None, b"x".to_vec(), 0);
    std::env::remove_var("RESPONSE_CACHE_MB");
    assert!(get_arc("nope").is_none(), "put while disabled must not store");
}

#[test]
fn oracle_write_gen_flush_and_replacement_byte_accounting() {
    let _guard = lock_oracle();
    clear();
    put("k1".to_string(), 200, "text/plain".to_string(), None, vec![1u8; 400 * 1024], 0);
    std::thread::sleep(std::time::Duration::from_millis(5));
    put("k2".to_string(), 200, "text/plain".to_string(), None, vec![2u8; 500 * 1024], 0);
    std::thread::sleep(std::time::Duration::from_millis(5));
    put("k1".to_string(), 200, "text/plain".to_string(), None, vec![3u8; 50 * 1024], 0);
    std::thread::sleep(std::time::Duration::from_millis(5));
    put("k3".to_string(), 200, "text/plain".to_string(), None, vec![4u8; 450 * 1024], 0);
    assert!(get("k1").is_some() && get("k2").is_some() && get("k3").is_some(), "replacement must subtract old byte size");
    put("k4".to_string(), 200, "text/plain".to_string(), None, vec![5u8; 100 * 1024], 0);
    assert!(get("k2").is_none(), "nearest-expiry k2 must be evicted once budget exceeded");
    assert!(get("k1").is_some() && get("k3").is_some() && get("k4").is_some());
    bump_write_gen();
    put("fresh1".to_string(), 200, "text/plain".to_string(), None, vec![6u8; 100 * 1024], 0);
    put("fresh2".to_string(), 200, "text/plain".to_string(), None, vec![7u8; 900 * 1024], 0);
    assert!(get("fresh1").is_some() && get("fresh2").is_some(), "O(1) write-gen flush must reset byte count to 0");
    assert!(get("k1").is_none() && get("k3").is_none() && get("k4").is_none());
}
"##;

#[test]
fn response_cache_custom_env_var_overrides_default_and_allows_zero() {
    let module = emit_response_cache_rs_with_env(8, Some("APP_RESPONSE_CACHE_MB"));
    assert!(module.contains(r#"pub const CACHE_MB_ENV: &str = "APP_RESPONSE_CACHE_MB";"#));
    let oracle = format!(
        "{module}\n#[test] fn custom_env_zero() {{ std::env::set_var(\"APP_RESPONSE_CACHE_MB\", \"0\"); assert_eq!(cache_budget_bytes(), 0); std::env::set_var(\"APP_RESPONSE_CACHE_MB\", \"2\"); assert_eq!(cache_budget_bytes(), 2 * 1024 * 1024); std::env::remove_var(\"APP_RESPONSE_CACHE_MB\"); }}"
    );
    run_rustc_test_oracle("response_cache_custom_env", &oracle);
}

#[test]
fn front_cache_uses_rwlock_bytes_oncelock_and_negotiates_media_gzip() {
    let src = r##"
middleware "front_opt" do
  use_layer :front, enabled: :front, cache_mb: 16
end
"##;
    let ir = compile("front_opt.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    assert!(code.contains("std::sync::RwLock<FrontCache>"));
    assert!(code.contains("std::sync::Arc<FrontEntry>"));
    assert!(code.contains("body: axum::body::Bytes"));
    assert!(code.contains("Vec<(axum::http::HeaderName, axum::http::HeaderValue)>"));
    assert!(code.contains("headers.append(name.clone(), value.clone())"));
    assert!(code.contains("axum::body::Body::from(entry.body.clone())"));
    assert!(code.contains("bytes.clone()"));
    assert!(code.contains("static FRONT_ENABLED: std::sync::OnceLock<bool>"));
    assert!(code.contains("#[cfg(not(test))]"));
    assert!(code.contains("#[cfg(test)]"));
    assert!(
        !code.contains("is_precompressed_media"),
        ":front must not emit is_precompressed_media so image/png etc. are gzip-negotiated"
    );
    assert!(!code.contains("is_media"), ":front must not skip media in front_compress");

    let fc_start = code.find("async fn front_compress(").expect("front_compress emitted");
    let apply_start = code.find("async fn apply_front(").expect("apply_front emitted");
    let fc_body = &code[fc_start..apply_start];
    let bytes_pos = fc_body.find("axum::body::to_bytes(").expect("to_bytes in front_compress");
    assert!(fc_body.contains("is_blocked: bool"), "front_compress must accept is_blocked");
    assert!(!fc_body.contains("contains_key(axum::http::header::CONTENT_ENCODING)") && !fc_body.contains("CACHE_CONTROL") && !fc_body.contains("CONTENT_TYPE"), "front_compress must not re-scan headers already checked by front_is_blocked");
    for (label, needle) in [
        ("is_blocked", "is_blocked || is_head || !client_accepts_gzip"),
        ("too_large", "too_large"),
    ] {
        let pos = fc_body.find(needle).unwrap_or_else(|| panic!("missing {label} guard in front_compress"));
        assert!(pos < bytes_pos, "{label} guard must precede body buffering");
    }
    assert!(fc_body.find("is_blocked || is_head || !client_accepts_gzip").unwrap() < fc_body.find("too_large").unwrap(), "too_large must be checked lazily after cheap guards");
    assert!(
        !fc_body.contains("bytes.is_empty()"),
        "front_compress must gzip empty non-204/304 bodies like 302 redirects"
    );

    let apply_body = &code[apply_start..];
    let blocked_start = apply_body.find("fn front_is_blocked(").expect("front_is_blocked emitted");
    let inner_start = apply_body.find("async fn apply_front_inner(").expect("apply_front_inner emitted");
    let blocked_body = &apply_body[blocked_start..inner_start];
    for needle in ["status.is_informational()", "axum::http::StatusCode::NO_CONTENT", "axum::http::StatusCode::NOT_MODIFIED", "has_content_encoding", "no_transform", "is_sse", "text/event-stream"] {
        assert!(blocked_body.contains(needle), "missing {needle} in front_is_blocked");
    }
    let inner_body = &apply_body[inner_start..];
    assert!(inner_body.contains("if FRONT_CACHE_MB > 0 { front_cache_key(&req) } else { None }"), "apply_front_inner must skip cache key when FRONT_CACHE_MB == 0");
    assert!(inner_body.contains("front_compress(res, is_head, client_accepts_gzip, is_blocked)"), "apply_front_inner must pass is_blocked to front_compress");
    assert!(apply_body.contains("apply_front_inner("), "apply_front must delegate to apply_front_inner");
    assert!(apply_body.contains("front_add_date(res.headers_mut())"), "apply_front must stamp Date on every response");
    let into_parts_pos = apply_body.find("let (mut parts, body) = res.into_parts();").expect("mut parts in apply_front");
    let remove_cookie_pos = apply_body.find("parts.headers.remove(axum::http::header::SET_COOKIE);").expect("SET_COOKIE removal in apply_front");
    let store_pos = apply_body.find("front_store(").expect("front_store in apply_front");
    assert!(into_parts_pos < remove_cookie_pos && remove_cookie_pos < store_pos, "apply_front must strip SET_COOKIE before front_store");

    let store_start = code.find("fn front_store(").expect("front_store emitted");
    let store_end = code.find("fn front_apply_vary(").expect("front_apply_vary emitted");
    assert!(
        code[store_start..store_end].contains(r#"eq_ignore_ascii_case("set-cookie")"#),
        "front_store must never persist set-cookie"
    );
    assert!(
        code[store_start..store_end].contains(r#"eq_ignore_ascii_case("date")"#),
        "front_store must skip date so cache hits emit fresh Date"
    );
}

#[test]
fn front_cacheable_strips_set_cookie_and_preserves_private_oracle() {
    let src = r##"
middleware "front_cookie" do
  use_layer :front, enabled: :front, cache_mb: 16
end
"##;
    let ir = compile("front_cookie.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);

    let h_start = code.find("fn front_starts_with_ascii_ci(").expect("ascii prefix helper");
    let h_end = code.find("fn front_enabled_live(").expect("front_enabled_live");
    let epoch_ms_start = code.find("fn front_real_epoch_ms(").expect("front_real_epoch_ms");
    let epoch_ms_end = epoch_ms_start + code[epoch_ms_start..].find("}\n").expect("front_real_epoch_ms end") + 2;
    let entry_start = code.find("struct FrontEntry").expect("FrontEntry");
    let key_start = code.find("fn front_cache_key(").expect("front_cache_key");
    let ttl_start = code.find("fn front_ttl_seconds(").expect("front_ttl_seconds");
    let inm_start = code.find("fn front_if_none_match(").expect("front_if_none_match");
    let resp_start = code.find("fn front_response(").expect("front_response");
    let vary_start = code.find("fn front_apply_vary(").expect("front_apply_vary");

    let oracle = format!(
        r##"#![forbid(unsafe_code)]
const FRONT_CACHE_MB: usize = 16;
mod axum {{
    pub mod body {{
        #[derive(Clone, Default)] pub struct Bytes(pub Vec<u8>);
        impl Bytes {{
            pub fn len(&self) -> usize {{ self.0.len() }}
            pub fn from(v: Vec<u8>) -> Self {{ Self(v) }}
        }}
        #[derive(Default)] pub struct Body(pub Vec<u8>);
        impl Body {{
            pub fn empty() -> Self {{ Self(Vec::new()) }}
            pub fn from(b: Bytes) -> Self {{ Self(b.0) }}
        }}
    }}
    pub mod http {{
        pub use header::HeaderName;
        pub mod header {{
            #[derive(Clone, PartialEq, Eq, Debug)] pub struct HeaderName(String);
            impl HeaderName {{
                pub fn from_static(s: &'static str) -> Self {{ Self(s.to_string()) }}
                pub fn as_str(&self) -> &str {{ &self.0 }}
            }}
            impl AsRef<str> for HeaderName {{
                fn as_ref(&self) -> &str {{ &self.0 }}
            }}
            pub fn make(s: &str) -> HeaderName {{ HeaderName(s.to_ascii_lowercase()) }}
            pub const CACHE_CONTROL: &str = "cache-control";
            pub const CONTENT_ENCODING: &str = "content-encoding";
            pub const CONTENT_TYPE: &str = "content-type";
            pub const CONTENT_LENGTH: &str = "content-length";
            pub const ETAG: &str = "etag";
            pub const SET_COOKIE: &str = "set-cookie";
        }}
        #[derive(Clone, Copy, PartialEq, Eq, Debug)] pub struct StatusCode(pub u16);
        impl StatusCode {{
            pub const OK: Self = Self(200);
            pub const NOT_MODIFIED: Self = Self(304);
            pub fn from_u16(c: u16) -> Result<Self, ()> {{ Ok(Self(c)) }}
            pub fn as_u16(self) -> u16 {{ self.0 }}
        }}
        #[derive(Clone, PartialEq, Eq, Debug)] pub struct HeaderValue(String);
        impl HeaderValue {{
            pub fn from_static(s: &'static str) -> Self {{ Self(s.to_string()) }}
            pub fn to_str(&self) -> Result<&str, ()> {{ Ok(&self.0) }}
        }}
        #[derive(Default)] pub struct HeaderMap(pub Vec<(header::HeaderName, HeaderValue)>);
        impl HeaderMap {{
            pub fn len(&self) -> usize {{ self.0.len() }}
            pub fn get(&self, k: impl AsRef<str>) -> Option<&HeaderValue> {{
                let k = k.as_ref();
                self.0.iter().find(|(n, _)| n.as_str().eq_ignore_ascii_case(k)).map(|(_, v)| v)
            }}
            pub fn contains_key(&self, k: impl AsRef<str>) -> bool {{ self.get(k).is_some() }}
            pub fn insert(&mut self, k: impl AsRef<str>, v: HeaderValue) {{
                let k = k.as_ref();
                self.remove(k);
                self.0.push((header::make(k), v));
            }}
            pub fn append(&mut self, k: header::HeaderName, v: HeaderValue) {{
                self.0.push((k, v));
            }}
            pub fn remove(&mut self, k: impl AsRef<str>) -> Option<HeaderValue> {{
                let k = k.as_ref();
                let mut first = None;
                self.0.retain(|(n, v)| {{
                    if n.as_str().eq_ignore_ascii_case(k) {{
                        if first.is_none() {{ first = Some(v.clone()); }}
                        false
                    }} else {{
                        true
                    }}
                }});
                first
            }}
            pub fn iter(&self) -> impl Iterator<Item = (&header::HeaderName, &HeaderValue)> {{
                self.0.iter().map(|(n, v)| (n, v))
            }}
        }}
    }}
    pub mod response {{
        pub struct Parts {{ pub status: super::http::StatusCode, pub headers: super::http::HeaderMap }}
        pub struct Response {{ pub status: super::http::StatusCode, pub headers: super::http::HeaderMap, pub body: super::body::Body }}
        impl Response {{
            pub fn new(body: super::body::Body) -> Self {{
                Self {{ status: super::http::StatusCode::OK, headers: super::http::HeaderMap::default(), body }}
            }}
            pub fn status(&self) -> super::http::StatusCode {{ self.status }}
            pub fn status_mut(&mut self) -> &mut super::http::StatusCode {{ &mut self.status }}
            pub fn headers(&self) -> &super::http::HeaderMap {{ &self.headers }}
            pub fn headers_mut(&mut self) -> &mut super::http::HeaderMap {{ &mut self.headers }}
            pub fn into_parts(self) -> (Parts, super::body::Body) {{
                (Parts {{ status: self.status, headers: self.headers }}, self.body)
            }}
            pub fn from_parts(parts: Parts, body: super::body::Body) -> Self {{
                Self {{ status: parts.status, headers: parts.headers, body }}
            }}
        }}
    }}
}}
{helpers}
{epoch_ms}
{entry_and_cache}
{ttl_to_lookup}
{resp_and_store}

fn apply_front_cache_step(mut res: axum::response::Response, cache_key: Option<String>, body_bytes: &[u8]) -> axum::response::Response {{
    let cacheable = cache_key.is_some()
        && (200..300).contains(&res.status().as_u16())
        && front_response_cacheable(res.headers());
    if cacheable {{
        if let Some(key) = cache_key {{
            let (mut parts, _body) = res.into_parts();
            parts.headers.remove(axum::http::header::SET_COOKIE);
            let bytes = axum::body::Bytes::from(body_bytes.to_vec());
            front_store(key, parts.status.as_u16(), &parts.headers, bytes.clone());
            res = axum::response::Response::from_parts(parts, axum::body::Body::from(bytes));
        }}
    }}
    res
}}

#[test]
fn cacheable_strips_set_cookie_and_private_preserves_it() {{
    let mut pub_res = axum::response::Response::new(axum::body::Body::empty());
    pub_res.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("max-age=300, public"));
    pub_res.headers_mut().insert(axum::http::header::CONTENT_TYPE, axum::http::HeaderValue::from_static("image/png"));
    pub_res.headers_mut().append(axum::http::header::HeaderName::from_static("set-cookie"), axum::http::HeaderValue::from_static("_campfire_session=secret; Path=/; HttpOnly"));
    pub_res.headers_mut().append(axum::http::header::HeaderName::from_static("set-cookie"), axum::http::HeaderValue::from_static("second=val"));
    assert!(front_response_cacheable(pub_res.headers()));

    let live_miss = apply_front_cache_step(pub_res, Some("GET|example|/account/logo|gzip".to_string()), b"pngdata");
    assert!(!live_miss.headers().contains_key(axum::http::header::SET_COOKIE), "live miss must strip Set-Cookie");

    let cached = front_lookup("GET|example|/account/logo|gzip").expect("public response must be cached");
    assert!(cached.etag.is_none());
    assert!(!cached.headers.iter().any(|(n, _)| n.as_str().eq_ignore_ascii_case("set-cookie")), "cached entry must not retain Set-Cookie");
    let hit = front_response(&cached, false);
    assert!(!hit.headers().contains_key(axum::http::header::SET_COOKIE), "cached hit must not emit Set-Cookie");
    assert_eq!(live_miss.body.0, b"pngdata");
    assert_eq!(hit.body.0, b"pngdata");
    let not_mod = front_response(&cached, true);
    assert_eq!(not_mod.status(), axum::http::StatusCode::NOT_MODIFIED);
    assert!(not_mod.body.0.is_empty());
    assert!(!not_mod.headers().contains_key(axum::http::header::SET_COOKIE));

    let mut direct_hdrs = axum::http::HeaderMap::default();
    direct_hdrs.insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("public, max-age=60"));
    direct_hdrs.append(axum::http::header::HeaderName::from_static("set-cookie"), axum::http::HeaderValue::from_static("leak=1"));
    front_store("GET|example|/direct|".to_string(), 200, &direct_hdrs, axum::body::Bytes::from(b"ok".to_vec()));
    let direct_cached = front_lookup("GET|example|/direct|").expect("direct store entry");
    assert!(!direct_cached.headers.iter().any(|(n, _)| n.as_str().eq_ignore_ascii_case("set-cookie")));

    for cc in ["private, max-age=300", "no-store", "max-age=300"] {{
        let mut priv_res = axum::response::Response::new(axum::body::Body::empty());
        priv_res.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static(cc));
        priv_res.headers_mut().append(axum::http::header::HeaderName::from_static("set-cookie"), axum::http::HeaderValue::from_static("_campfire_session=keep"));
        assert!(!front_response_cacheable(priv_res.headers()), "{{cc}} must not be cacheable");
        let out = apply_front_cache_step(priv_res, Some(format!("GET|example|/priv/{{cc}}|")), b"ok");
        assert!(out.headers().contains_key(axum::http::header::SET_COOKIE), "{{cc}} must preserve Set-Cookie");
        assert!(front_lookup(&format!("GET|example|/priv/{{cc}}|")).is_none(), "{{cc}} must not be cached");
    }}
}}
"##,
        helpers = &code[h_start..h_end],
        epoch_ms = &code[epoch_ms_start..epoch_ms_end],
        entry_and_cache = &code[entry_start..key_start],
        ttl_to_lookup = &code[ttl_start..inm_start],
        resp_and_store = &code[resp_start..vary_start],
    );
    run_rustc_test_oracle("front_cacheable_set_cookie", &oracle);
}
#[test]
fn response_cache_non_test_caches_budget_with_oncelock() {
    let module = emit_response_cache_rs(1);
    assert!(module.contains("#[cfg(not(test))]"));
    assert!(module.contains("static BUDGET: OnceLock<usize> = OnceLock::new();"));
    let body = format!(
        "{module}\nfn main() {{\n\
std::env::set_var(\"RESPONSE_CACHE_MB\", \"4\");\n\
assert_eq!(cache_budget_bytes(), 4 * 1024 * 1024);\n\
std::env::set_var(\"RESPONSE_CACHE_MB\", \"0\");\n\
assert_eq!(cache_budget_bytes(), 4 * 1024 * 1024, \"non-test build must cache budget in OnceLock\");\n\
}}\n"
    );
    let tmp = std::env::temp_dir().join(format!("r2r_tower_cp5c_nontest_{}", std::process::id()));
    let src_path = tmp.with_extension("rs");
    let bin_path = tmp.with_extension("bin");
    std::fs::write(&src_path, body).expect("write non-test oracle");
    let status = std::process::Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("invoke rustc");
    assert!(status.success(), "non-test response_cache rustc -D warnings failed");
    let run = std::process::Command::new(&bin_path).status().expect("run non-test oracle");
    assert!(run.success(), "non-test response_cache OnceLock oracle failed");
    let _ = std::fs::remove_file(&src_path);
    let _ = std::fs::remove_file(&bin_path);
}

#[test]
fn front_zero_alloc_headers_mixed_case_oracle() {
    let src = r##"
middleware "front_zero_alloc" do
  use_layer :front, enabled: :front, cache_mb: 16
end
"##;
    let ir = compile("front_zero_alloc.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    let f_start = code.find("fn compress_gzip_with(").expect("compress_gzip_with");
    let front_slice = &code[f_start..];
    assert!(!front_slice.contains("to_ascii_lowercase"), "apply_front runtime must not allocate with to_ascii_lowercase");
    assert!(front_slice.contains("(bytes.len() / 2).clamp(256, 32 * 1024) + 18"));
    assert!(front_slice.contains("front_gzip_level()"));
    assert!(front_slice.contains("flate2::Compression::new(level)"));
    let store_s = front_slice.find("fn front_store(").expect("front_store");
    let vary_s = front_slice.find("fn front_apply_vary(").expect("front_apply_vary");
    let store_body = &front_slice[store_s..vary_s];
    assert!(store_body.contains("if guard.bytes.saturating_add(stored) > total"), "front_store must guard retain/recount on budget pressure");
    assert!(store_body.contains("guard.bytes = guard.bytes.saturating_add(stored);"), "front_store must update bytes incrementally");
    assert_eq!(store_body.matches(".sum()").count(), 1, "front_store must not do a second O(N) sum");
    let vary_e = front_slice.find("async fn front_compress(").expect("front_compress");
    let vary_body = &front_slice[vary_s..vary_e];
    assert!(vary_body.contains(r#"axum::http::HeaderValue::from_static("accept-encoding")"#), "front_apply_vary must have zero-alloc static Vary fast path");

    let h_start = code.find("fn front_contains_ascii_ci(").expect("ascii helpers");
    let h_end = code.find("fn front_enabled_live(").expect("front_enabled_live");
    let acc_start = code.find("fn accepts_gzip(").expect("accepts_gzip");
    let acc_end = code.find("fn front_contains_ascii_ci(").expect("ascii helpers");
    let ttl_start = code.find("fn front_ttl_seconds(").expect("front_ttl_seconds");
    let ttl_end = code.find("fn front_lookup(").expect("front_lookup");
    let vary_start = code.find("fn front_apply_vary(").expect("front_apply_vary");
    let vary_end = code.find("async fn front_compress(").expect("front_compress");

    let oracle = format!(r##"#![forbid(unsafe_code)]
const FRONT_CACHE_MB: usize = 16;
mod axum {{
    pub mod http {{
        pub mod header {{
            pub const CACHE_CONTROL: &str = "cache-control";
            pub const CONTENT_ENCODING: &str = "content-encoding";
            pub const CONTENT_TYPE: &str = "content-type";
            pub const CONTENT_LENGTH: &str = "content-length";
            pub const VARY: &str = "vary";
        }}
        #[derive(Clone, PartialEq, Eq, Debug)] pub struct HeaderValue(String);
        impl HeaderValue {{
            pub fn from_static(s: &'static str) -> Self {{ Self(s.to_string()) }}
            pub fn from_str(s: &str) -> Result<Self, ()> {{ Ok(Self(s.to_string())) }}
            pub fn to_str(&self) -> Result<&str, ()> {{ Ok(&self.0) }}
        }}
        #[derive(Default)] pub struct HeaderMap(pub Vec<(String, HeaderValue)>);
        impl HeaderMap {{
            pub fn get(&self, k: &str) -> Option<&HeaderValue> {{ self.0.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v) }}
            pub fn get_all(&self, k: &str) -> Vec<&HeaderValue> {{ self.0.iter().filter(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v).collect() }}
            pub fn contains_key(&self, k: &str) -> bool {{ self.get(k).is_some() }}
            pub fn append(&mut self, k: &str, v: HeaderValue) {{ self.0.push((k.to_string(), v)); }}
            pub fn insert(&mut self, k: &str, v: HeaderValue) {{
                self.0.retain(|(n, _)| !n.eq_ignore_ascii_case(k));
                self.0.push((k.to_string(), v));
            }}
        }}
    }}
    pub mod response {{
        #[derive(Default)] pub struct Response {{ pub headers: super::http::HeaderMap }}
        impl Response {{
            pub fn headers(&self) -> &super::http::HeaderMap {{ &self.headers }}
            pub fn headers_mut(&mut self) -> &mut super::http::HeaderMap {{ &mut self.headers }}
        }}
    }}
}}
{accepts}
{helpers}
{ttl_and_cacheable}
{vary}
#[test] fn mixed_case_headers_zero_alloc() {{
    assert!(accepts_gzip("br, GZip;q=0.8"));
    assert!(!accepts_gzip("GZIP;Q=0.0"));
    assert!(front_contains_ascii_ci(b"public, NO-TRANSFORM", b"no-transform"));
    let mut h = axum::http::HeaderMap::default();
    h.insert("cache-control", axum::http::HeaderValue::from_static("Public, Max-Age=60, S-MaxAge=120"));
    assert_eq!(front_ttl_seconds(&h), Some(120));
    assert!(front_response_cacheable(&h));
    h.insert("content-type", axum::http::HeaderValue::from_static("Text/Event-Stream; charset=utf-8"));
    assert!(!front_response_cacheable(&h));
    let mut r0 = axum::response::Response::default();
    front_apply_vary(&mut r0, false, false);
    assert_eq!(r0.headers().get("vary").unwrap().to_str().unwrap(), "accept-encoding");
    let mut r1 = axum::response::Response::default();
    r1.headers_mut().insert("vary", axum::http::HeaderValue::from_static("Origin, ACCEPT-ENCODING"));
    front_apply_vary(&mut r1, false, false);
    assert_eq!(r1.headers().get("vary").unwrap().to_str().unwrap(), "Origin, ACCEPT-ENCODING");
    let mut r2 = axum::response::Response::default();
    r2.headers_mut().insert("vary", axum::http::HeaderValue::from_static("Origin"));
    front_apply_vary(&mut r2, false, false);
    assert_eq!(r2.headers().get("vary").unwrap().to_str().unwrap(), "Origin, accept-encoding");
    let mut r3 = axum::response::Response::default();
    r3.headers_mut().insert("vary", axum::http::HeaderValue::from_static("Accept"));
    front_apply_vary(&mut r3, true, false);
    assert_eq!(r3.headers().get("vary").unwrap().to_str().unwrap(), "Accept, accept-encoding, accept-encoding");
    let mut r4 = axum::response::Response::default();
    r4.headers_mut().insert("vary", axum::http::HeaderValue::from_static("Accept, accept-encoding"));
    front_apply_vary(&mut r4, true, false);
    assert_eq!(r4.headers().get("vary").unwrap().to_str().unwrap(), "Accept, accept-encoding, accept-encoding");
    let mut r5 = axum::response::Response::default();
    front_apply_vary(&mut r5, true, false);
    assert_eq!(r5.headers().get("vary").unwrap().to_str().unwrap(), "accept-encoding, accept-encoding");
    let mut r6 = axum::response::Response::default();
    r6.headers_mut().insert("vary", axum::http::HeaderValue::from_static("Accept"));
    front_apply_vary(&mut r6, true, true);
    assert_eq!(r6.headers().get("vary").unwrap().to_str().unwrap(), "Accept, accept-encoding");
    let mut r7 = axum::response::Response::default();
    r7.headers_mut().append("vary", axum::http::HeaderValue::from_static("Origin"));
    r7.headers_mut().append("vary", axum::http::HeaderValue::from_static("Accept"));
    front_apply_vary(&mut r7, false, false);
    assert_eq!(r7.headers().get_all("vary").iter().map(|v| v.to_str().unwrap()).collect::<Vec<_>>(), vec!["Origin, Accept, accept-encoding"]);
    let mut r8 = axum::response::Response::default();
    r8.headers_mut().append("vary", axum::http::HeaderValue::from_static("Accept-Encoding"));
    r8.headers_mut().append("vary", axum::http::HeaderValue::from_static("Accept"));
    front_apply_vary(&mut r8, true, false);
    assert_eq!(r8.headers().get_all("vary").iter().map(|v| v.to_str().unwrap()).collect::<Vec<_>>(), vec!["Accept-Encoding, Accept, accept-encoding"]);
    let mut r9 = axum::response::Response::default();
    r9.headers_mut().append("vary", axum::http::HeaderValue::from_static("Accept"));
    r9.headers_mut().append("vary", axum::http::HeaderValue::from_static("Accept-Encoding"));
    front_apply_vary(&mut r9, false, false);
    assert_eq!(r9.headers().get_all("vary").iter().map(|v| v.to_str().unwrap()).collect::<Vec<_>>(), vec!["Accept", "Accept-Encoding"]);
}}
"##, accepts = &code[acc_start..acc_end], helpers = &code[h_start..h_end], ttl_and_cacheable = &code[ttl_start..ttl_end], vary = &code[vary_start..vary_end]);
    run_rustc_test_oracle("front_zero_alloc_headers", &oracle);
}
#[test]
fn front_real_epoch_and_http_date_oracle() {
    let src = r##"
middleware "front_date" do
  use_layer :front, enabled: :front, cache_mb: 16
end
"##;
    let ir = compile("front_date.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    assert_clean_public_rust(&code, "front date");
    let date_start = code.find("fn front_real_epoch(").expect("front_real_epoch");
    let date_end = code.find("struct FrontEntry").expect("FrontEntry");
    let date_helpers = &code[date_start..date_end];

    let oracle = format!(r##"#![forbid(unsafe_code)]
mod axum {{
    pub mod http {{
        pub mod header {{
            pub const DATE: &str = "date";
        }}
        #[derive(Clone, PartialEq, Eq, Debug)] pub struct HeaderValue(String);
        impl HeaderValue {{
            pub const fn from_static(_s: &'static str) -> Self {{ Self(String::new()) }}
            pub fn from_str(s: &str) -> Result<Self, ()> {{ Ok(Self(s.to_string())) }}
            pub fn is_empty(&self) -> bool {{ self.0.is_empty() }}
            pub fn to_str(&self) -> Result<&str, ()> {{ Ok(&self.0) }}
        }}
        #[derive(Default)] pub struct HeaderMap(pub Vec<(String, HeaderValue)>);
        impl HeaderMap {{
            pub fn get(&self, k: &str) -> Option<&HeaderValue> {{
                self.0.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v)
            }}
            pub fn insert(&mut self, k: &str, v: HeaderValue) {{
                if let Some((_, slot)) = self.0.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(k)) {{
                    *slot = v;
                }} else {{
                    self.0.push((k.to_string(), v));
                }}
            }}
        }}
    }}
}}
{date_helpers}
#[test]
fn http_date_and_real_epoch_oracle() {{
    assert_eq!(front_format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(front_format_http_date(1_709_210_096), "Thu, 29 Feb 2024 12:34:56 GMT");
    assert_eq!(front_format_http_date(1_772_467_200), "Mon, 02 Mar 2026 16:00:00 GMT");
    assert_eq!(front_format_http_date(1_797_465_600), "Thu, 17 Dec 2026 00:00:00 GMT");
    let epoch = front_real_epoch();
    assert!(epoch > 1_700_000_000, "real epoch must be recent, got {{epoch}}");
    let epoch_ms = front_real_epoch_ms();
    assert!(epoch_ms >= epoch.saturating_mul(1000), "real epoch_ms must track epoch, got {{epoch_ms}}");

    let mut hdrs = axum::http::HeaderMap::default();
    hdrs.insert("date", axum::http::HeaderValue::from_str("Mon, 01 Jan 2024 00:00:00 GMT").unwrap());
    front_add_date(&mut hdrs);
    let date_val = hdrs.get("date").expect("date inserted").to_str().unwrap();
    assert!(date_val.ends_with(" GMT"), "date must end with GMT: {{date_val}}");
    assert_ne!(date_val, "Mon, 01 Jan 2024 00:00:00 GMT", "front_add_date must overwrite stale Date");
}}
"##);
    run_rustc_test_oracle("front_http_date", &oracle);
}

#[test]
fn front_compress_empty_body_gzip_oracle() {
    let src = r##"
middleware "front_empty_gzip" do
  use_layer :front, enabled: :front, cache_mb: 16
end
"##;
    let ir = compile("front_empty_gzip.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    let gz_start = code.find("fn compress_gzip_with(").expect("compress_gzip_with");
    let gz_end = code.find("fn accepts_gzip(").expect("accepts_gzip");
    let gz_helpers = &code[gz_start..gz_end];

    let oracle = format!(r##"#![forbid(unsafe_code)]
mod flate2 {{
    #[allow(dead_code)]
    #[derive(Clone, Copy)]
    pub struct Compression;
    impl Compression {{
        pub fn new(_level: u32) -> Self {{ Self }}
    }}
    #[allow(dead_code)]
    #[derive(Clone, Copy)]
    pub enum FlushCompress {{
        Finish,
    }}
    #[allow(dead_code)]
    #[derive(Clone, Copy)]
    pub enum Status {{
        Ok,
        BufError,
        StreamEnd,
    }}
    pub struct Compress {{
        total_in: u64,
    }}
    impl Compress {{
        pub fn new_gzip(_level: Compression, window_bits: u8) -> Self {{
            assert_eq!(window_bits, 15);
            Self {{ total_in: 0 }}
        }}
        pub fn reset(&mut self) {{
            self.total_in = 0;
        }}
        pub fn total_in(&self) -> u64 {{
            self.total_in
        }}
        pub fn compress_vec(
            &mut self,
            input: &[u8],
            output: &mut Vec<u8>,
            _flush: FlushCompress,
        ) -> Result<Status, ()> {{
            assert!(input.is_empty(), "oracle expects empty slice");
            output.extend_from_slice(&[
                0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
                0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]);
            Ok(Status::StreamEnd)
        }}
    }}
}}
{gz_helpers}
#[test]
fn empty_body_compresses_to_valid_gzip_stream() {{
    use std::io::Write;
    let gz = compress_gzip_bytes(&[]).expect("empty slice must gzip");
    assert_eq!(gz.len(), 20);
    assert_eq!(&gz[..2], &[0x1f, 0x8b]);

    let mut child = std::process::Command::new("gzip")
        .arg("-dc")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn gzip -dc");
    child.stdin.take().unwrap().write_all(&gz).unwrap();
    let out = child.wait_with_output().expect("wait gzip -dc");
    assert!(out.status.success(), "gzip -dc must accept empty gzip stream");
    assert!(out.stdout.is_empty(), "decompressed empty gzip stream must be empty");
}}
"##);
    run_rustc_test_oracle("front_empty_gzip", &oracle);
}

#[test]
fn front_range_bypasses_cache_skips_gzip_and_duplicates_vary_oracle() {
    let src = r##"
middleware "front_range" do
  use_layer :front, enabled: :front, cache_mb: 16
end
"##;
    let ir = compile("front_range.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    assert_clean_public_rust(&code, "front range");
    let apply_start = code.find("async fn apply_front_inner(").expect("apply_front_inner");
    let apply_slice = &code[apply_start..];
    assert!(apply_slice.contains("let has_range = req.headers().contains_key(axum::http::header::RANGE);"));
    assert!(apply_slice.contains("res.status() != axum::http::StatusCode::PARTIAL_CONTENT"));
    assert!(apply_slice.contains("front_apply_vary(&mut res, is_bypass_method || has_range, is_blocked);"));
    let fc_start = code.find("async fn front_compress(").expect("front_compress");
    let fc_slice = &code[fc_start..apply_start];
    assert!(fc_slice.contains("status == axum::http::StatusCode::PARTIAL_CONTENT"));

    let key_start = code.find("fn front_cache_key(").expect("front_cache_key");
    let key_end = code.find("fn front_ttl_seconds(").expect("front_ttl_seconds");
    let vary_start = code.find("fn front_apply_vary(").expect("front_apply_vary");
    let vary_end = code.find("async fn front_compress(").expect("front_compress");
    let h_start = code.find("fn front_contains_ascii_ci(").expect("front_contains_ascii_ci");
    let h_end = code.find("fn front_starts_with_ascii_ci(").expect("front_starts_with_ascii_ci");

    let oracle = format!(r##"#![forbid(unsafe_code)]
mod axum {{
    pub mod http {{
        pub mod header {{
            pub const UPGRADE: &str = "upgrade";
            pub const RANGE: &str = "range";
            pub const HOST: &str = "host";
            pub const ACCEPT_ENCODING: &str = "accept-encoding";
            pub const VARY: &str = "vary";
        }}
        #[derive(Clone, PartialEq, Eq, Debug)] pub struct Method(&'static str);
        impl Method {{
            pub const GET: Self = Self("GET");
            pub const HEAD: Self = Self("HEAD");
        }}
        impl PartialEq<Method> for &Method {{
            fn eq(&self, other: &Method) -> bool {{ (*self).0 == other.0 }}
        }}
        impl std::fmt::Display for Method {{
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{ f.write_str(self.0) }}
        }}
        #[derive(Clone, PartialEq, Eq, Debug)] pub struct HeaderValue(String);
        impl HeaderValue {{
            pub fn from_static(s: &'static str) -> Self {{ Self(s.to_string()) }}
            pub fn from_str(s: &str) -> Result<Self, ()> {{ Ok(Self(s.to_string())) }}
            pub fn to_str(&self) -> Result<&str, ()> {{ Ok(&self.0) }}
        }}
        #[derive(Default)] pub struct HeaderMap(pub Vec<(String, HeaderValue)>);
        impl HeaderMap {{
            pub fn get(&self, k: &str) -> Option<&HeaderValue> {{ self.0.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v) }}
            pub fn get_all(&self, k: &str) -> Vec<&HeaderValue> {{ self.0.iter().filter(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v).collect() }}
            pub fn contains_key(&self, k: &str) -> bool {{ self.get(k).is_some() }}
            pub fn insert(&mut self, k: &str, v: HeaderValue) {{ self.0.retain(|(n, _)| !n.eq_ignore_ascii_case(k)); self.0.push((k.to_string(), v)); }}
        }}
        pub struct Uri;
        impl Uri {{
            pub fn path_and_query(&self) -> Option<&PathAndQuery> {{ Some(&PathAndQuery) }}
            pub fn authority(&self) -> Option<&Authority> {{ None }}
        }}
        pub struct PathAndQuery;
        impl PathAndQuery {{ pub fn as_str(&self) -> &str {{ "/assets/app.css" }} }}
        pub struct Authority;
        impl Authority {{ pub fn as_str(&self) -> &str {{ "" }} }}
    }}
    pub mod extract {{
        pub struct Request {{ pub method: super::http::Method, pub headers: super::http::HeaderMap, pub uri: super::http::Uri }}
        impl Request {{
            pub fn method(&self) -> &super::http::Method {{ &self.method }}
            pub fn headers(&self) -> &super::http::HeaderMap {{ &self.headers }}
            pub fn uri(&self) -> &super::http::Uri {{ &self.uri }}
        }}
    }}
    pub mod response {{
        #[derive(Default)] pub struct Response {{ pub headers: super::http::HeaderMap }}
        impl Response {{
            pub fn headers(&self) -> &super::http::HeaderMap {{ &self.headers }}
            pub fn headers_mut(&mut self) -> &mut super::http::HeaderMap {{ &mut self.headers }}
        }}
    }}
}}
{helpers}
{cache_key}
{vary}
#[test] fn range_bypasses_cache_and_sets_double_vary() {{
    let hdrs = axum::http::HeaderMap::default();
    let req_ok = axum::extract::Request {{ method: axum::http::Method::GET, headers: hdrs, uri: axum::http::Uri }};
    assert!(front_cache_key(&req_ok).is_some());
    let mut range_hdrs = axum::http::HeaderMap::default();
    range_hdrs.insert("range", axum::http::HeaderValue::from_static("bytes=0-3"));
    let req_range = axum::extract::Request {{ method: axum::http::Method::GET, headers: range_hdrs, uri: axum::http::Uri }};
    assert!(front_cache_key(&req_range).is_none(), "Range requests must bypass front cache");
    let mut res = axum::response::Response::default();
    front_apply_vary(&mut res, true, false);
    assert_eq!(res.headers().get("vary").unwrap().to_str().unwrap(), "accept-encoding, accept-encoding");
}}
"##, helpers = &code[h_start..h_end], cache_key = &code[key_start..key_end], vary = &code[vary_start..vary_end]);
    run_rustc_test_oracle("front_range_bypass", &oracle);
}

#[test]
fn front_and_compression_gzip_level_options_and_rejections() {
    let front_src = r##"
middleware "front_gz_1" do
  use_layer :front, gzip_level: 1
end
"##;
    let front_ir = compile("front_gz_1.rbst", front_src).unwrap();
    assert_eq!(
        front_ir.layers[0].options.get("gzip_level").map(String::as_str),
        Some("1")
    );
    let front_code = emit_axum_layers_rs(&front_ir.layers, false);
    assert!(front_code.contains("pub const FRONT_GZIP_LEVEL: u32 = 1;"));
    assert!(front_code.contains("SOKURYU_FRONT_GZIP_LEVEL"));
    assert!(front_code.contains("fn parse_front_gzip_level("));
    assert!(front_code.contains("flate2::Compression::new(level)"));
    assert!(front_code.contains("            1,
"));
    assert_clean_public_rust(&front_code, "front gzip_level 1");

    let legacy_src = r##"
middleware "front_gz_2" do
  use_layer :front, cache_mb: 0, gzip_level: 2
end
"##;
    let legacy_ir = compile("front_gz_2.rbst", legacy_src).unwrap();
    let legacy_code = emit_axum_layers_rs(&legacy_ir.layers, false);
    assert!(legacy_code.contains("pub const FRONT_GZIP_LEVEL: u32 = 2;"));
    assert!(legacy_code.contains("async fn apply_gzip_front("));
    assert!(legacy_code.contains("            2,
"));
    assert_clean_public_rust(&legacy_code, "front cache_mb 0 gzip_level 2");

    let comp_src = r##"
middleware "comp_gz_4" do
  use_layer :compression, gzip_level: 4
end
"##;
    let comp_ir = compile("comp_gz_4.rbst", comp_src).unwrap();
    assert_eq!(
        comp_ir.layers[0].options.get("gzip_level").map(String::as_str),
        Some("4")
    );
    let comp_code = emit_axum_layers_rs(&comp_ir.layers, false);
    assert!(comp_code.contains("async fn apply_gzip_front("));
    assert!(comp_code.contains("            4,
"));
    assert_clean_public_rust(&comp_code, "compression gzip_level 4");

    let default_src = r##"
middleware "front_gz_default" do
  use_layer :front
end
"##;
    let default_ir = compile("front_gz_default.rbst", default_src).unwrap();
    let default_code = emit_axum_layers_rs(&default_ir.layers, false);
    assert!(default_code.contains("pub const FRONT_GZIP_LEVEL: u32 = 6;"));
    assert!(default_code.contains("            6,
"));

    for (name, bad_src) in [
        (
            "neg.rbst",
            r#"middleware "neg" do
  use_layer :front, gzip_level: -1
end"#,
        ),
        (
            "high.rbst",
            r#"middleware "high" do
  use_layer :front, gzip_level: 10
end"#,
        ),
        (
            "str.rbst",
            r#"middleware "str" do
  use_layer :front, gzip_level: "fast"
end"#,
        ),
        (
            "comp_high.rbst",
            r#"middleware "comp_high" do
  use_layer :compression, gzip_level: 10
end"#,
        ),
        (
            "trace_opt.rbst",
            r#"middleware "trace_opt" do
  use_layer :trace, gzip_level: 3
end"#,
        ),
    ] {
        let err = compile(name, bad_src).unwrap_err();
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some("E-LAYER-OPT"),
            "{name}: expected E-LAYER-OPT, got {:?}",
            err.diagnostics
        );
    }
}

fn run_gzip_level_oracle(tag: &str, level: u32, runs: &[(Option<&str>, u32)]) -> Vec<Vec<u8>> {
    let src = format!(
        "middleware \"front_gz_oracle_{level}\" do\n  use_layer :front, gzip_level: {level}\nend\n"
    );
    let ir = compile(&format!("front_gz_oracle_{level}.rbst"), &src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    let gz_start = code.find("fn compress_gzip_with(").expect("compress_gzip_with");
    let gz_end = code.find("fn accepts_gzip(").expect("accepts_gzip");
    let gz_helpers = &code[gz_start..gz_end];

    let tmp = std::env::temp_dir().join(format!("r2r_tower_cp5c_{tag}_{}", std::process::id()));
    let src_path = tmp.with_extension("rs");
    let bin_path = tmp.with_extension("bin");
    let out_gz_path = tmp.with_extension("gz");

    let oracle = format!(
        r##"#![forbid(unsafe_code)]
mod flate2 {{
    use std::io::Write;
    #[derive(Clone, Copy)]
    pub struct Compression(pub u32);
    impl Compression {{
        pub fn new(level: u32) -> Self {{
            Self(level)
        }}
    }}
    #[allow(dead_code)]
    #[derive(Clone, Copy)]
    pub enum FlushCompress {{
        Finish,
    }}
    #[allow(dead_code)]
    #[derive(Clone, Copy)]
    pub enum Status {{
        Ok,
        BufError,
        StreamEnd,
    }}
    pub struct Compress {{
        level: u32,
        total_in: u64,
    }}
    impl Compress {{
        pub fn new_gzip(level: Compression, window_bits: u8) -> Self {{
            assert_eq!(window_bits, 15);
            Self {{ level: level.0, total_in: 0 }}
        }}
        pub fn reset(&mut self) {{
            self.total_in = 0;
        }}
        pub fn total_in(&self) -> u64 {{
            self.total_in
        }}
        pub fn compress_vec(
            &mut self,
            input: &[u8],
            output: &mut Vec<u8>,
            _flush: FlushCompress,
        ) -> Result<Status, ()> {{
            let flag = format!("-{{}}", self.level.clamp(1, 9));
            let mut child = std::process::Command::new("gzip")
                .args([flag.as_str(), "-c"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .map_err(|_| ())?;
            child.stdin.take().ok_or(())?.write_all(input).map_err(|_| ())?;
            let res = child.wait_with_output().map_err(|_| ())?;
            if !res.status.success() || res.stdout.len() < 18 {{
                return Err(());
            }}
            output.extend_from_slice(&res.stdout);
            self.total_in = input.len() as u64;
            Ok(Status::StreamEnd)
        }}
    }}
}}
{gz_helpers}
#[test]
fn gzip_level_parse_and_roundtrip() {{
    use std::io::Write;
    let d = {level};
    assert_eq!(parse_front_gzip_level(None, d), d);
    assert_eq!(parse_front_gzip_level(Some("0"), d), 0);
    assert_eq!(parse_front_gzip_level(Some("1"), d), 1);
    assert_eq!(parse_front_gzip_level(Some("9"), d), 9);
    assert_eq!(parse_front_gzip_level(Some(" 4 "), d), 4);
    assert_eq!(parse_front_gzip_level(Some("10"), d), d);
    assert_eq!(parse_front_gzip_level(Some("-1"), d), d);
    assert_eq!(parse_front_gzip_level(Some("abc"), d), d);
    let expected = std::env::var("EXPECTED_GZIP_LEVEL")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(d);
    assert_eq!(front_gzip_level().0, expected);

    let payload = "<html><body><h1>Sokuryu</h1><p>fast front gzip cache</p></body></html>".repeat(128);
    let gz = compress_gzip_bytes(payload.as_bytes()).expect("compress repetitive html");
    assert_eq!(&gz[..2], &[0x1f, 0x8b]);

    let mut child = std::process::Command::new("gzip")
        .arg("-dc")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn gzip -dc");
    child.stdin.take().unwrap().write_all(&gz).unwrap();
    let out = child.wait_with_output().expect("wait gzip -dc");
    assert!(out.status.success(), "gzip -dc must decode emitted gzip output");
    assert_eq!(out.stdout, payload.as_bytes(), "decoded payload must match original");
    std::fs::write({out_path:?}, &gz).expect("write oracle gz");
}}
"##,
        out_path = out_gz_path.to_string_lossy().as_ref()
    );

    std::fs::write(&src_path, oracle).expect("write gzip level oracle");
    let status = std::process::Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "--test", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("invoke rustc");
    assert!(status.success(), "{tag}: rustc --test -D warnings failed");
    let mut outputs = Vec::with_capacity(runs.len());
    for &(env_val, expected_level) in runs {
        let mut cmd = std::process::Command::new(&bin_path);
        cmd.env("EXPECTED_GZIP_LEVEL", expected_level.to_string());
        match env_val {
            Some(v) => {
                cmd.env("SOKURYU_FRONT_GZIP_LEVEL", v);
            }
            None => {
                cmd.env_remove("SOKURYU_FRONT_GZIP_LEVEL");
            }
        }
        let run = cmd.status().expect("run gzip level oracle");
        assert!(run.success(), "{tag}: oracle runtime failed for env={env_val:?}");
        outputs.push(std::fs::read(&out_gz_path).expect("read oracle gz bytes"));
    }
    let _ = std::fs::remove_file(&src_path);
    let _ = std::fs::remove_file(&bin_path);
    let _ = std::fs::remove_file(&out_gz_path);
    outputs
}

#[test]
fn front_gzip_level_executable_oracle() {
    let level_1_runs = run_gzip_level_oracle(
        "front_gzip_level_1",
        1,
        &[(None, 1), (Some("9"), 9), (Some("99"), 1)],
    );
    let level_9_runs = run_gzip_level_oracle("front_gzip_level_9", 9, &[(None, 9)]);
    let gz_1 = &level_1_runs[0];
    let gz_env_9 = &level_1_runs[1];
    let gz_env_bad = &level_1_runs[2];
    let gz_9 = &level_9_runs[0];
    assert!(
        gz_9.len() <= gz_1.len(),
        "level 9 ({} B) must be <= level 1 ({} B) on repetitive HTML",
        gz_9.len(),
        gz_1.len()
    );
    assert_eq!(gz_env_9, gz_9, "SOKURYU_FRONT_GZIP_LEVEL=9 must match compile-time level 9");
    assert_eq!(gz_env_bad, gz_1, "invalid SOKURYU_FRONT_GZIP_LEVEL must fall back to compile-time level");
}

#[test]
fn front_cache_uses_wall_clock_epoch_ms_and_expires_after_ttl_oracle() {
    let src = r##"
middleware "front_wall_clock" do
  use_layer :front, enabled: :front, cache_mb: 16
end
"##;
    let ir = compile("front_wall_clock.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    assert_clean_public_rust(&code, "front wall clock");

    let epoch_ms_start = code.find("fn front_real_epoch_ms(").expect("front_real_epoch_ms");
    let epoch_ms_end = epoch_ms_start + code[epoch_ms_start..].find("}\n").expect("front_real_epoch_ms end") + 2;
    let entry_start = code.find("struct FrontEntry").expect("FrontEntry");
    let key_start = code.find("fn front_cache_key(").expect("front_cache_key");
    let ttl_start = code.find("fn front_ttl_seconds(").expect("front_ttl_seconds");
    let inm_start = code.find("fn front_if_none_match(").expect("front_if_none_match");
    let resp_start = code.find("fn front_response(").expect("front_response");
    let vary_start = code.find("fn front_apply_vary(").expect("front_apply_vary");
    let h_start = code.find("fn front_starts_with_ascii_ci(").expect("ascii prefix helper");
    let h_end = code.find("fn front_enabled_live(").expect("front_enabled_live");

    let epoch_ms_slice = &code[epoch_ms_start..epoch_ms_end];
    let entry_slice = &code[entry_start..key_start];
    let lookup_slice = &code[ttl_start..inm_start];
    let store_slice = &code[resp_start..vary_start];

    assert!(epoch_ms_slice.contains("std::time::SystemTime::now()"), "front_real_epoch_ms must use wall-clock SystemTime");
    assert!(entry_slice.contains("expires_at: u64,"), "FrontEntry.expires_at must be u64 epoch ms");
    assert!(!entry_slice.contains("Instant"), "FrontEntry must not use monotonic Instant");
    assert!(lookup_slice.contains("front_real_epoch_ms()"), "front_lookup must use front_real_epoch_ms()");
    assert!(!lookup_slice.contains("Instant"), "front_lookup must not use monotonic Instant");
    assert!(store_slice.contains("front_real_epoch_ms()"), "front_store must use front_real_epoch_ms()");
    assert!(store_slice.contains("now.saturating_add(ttl.saturating_mul(1000))"), "front_store must store epoch ms expiry");
    assert!(!store_slice.contains("Instant"), "front_store must not use monotonic Instant");

    let oracle = format!(
        r##"#![forbid(unsafe_code)]
const FRONT_CACHE_MB: usize = 16;
mod axum {{
    pub mod body {{
        #[derive(Clone, Default)] pub struct Bytes(pub Vec<u8>);
        impl Bytes {{
            pub fn len(&self) -> usize {{ self.0.len() }}
            pub fn from(v: Vec<u8>) -> Self {{ Self(v) }}
        }}
        #[derive(Default)] pub struct Body(pub Vec<u8>);
        impl Body {{
            pub fn empty() -> Self {{ Self(Vec::new()) }}
            pub fn from(b: Bytes) -> Self {{ Self(b.0) }}
        }}
    }}
    pub mod http {{
        pub use header::HeaderName;
        pub mod header {{
            #[derive(Clone, PartialEq, Eq, Debug)] pub struct HeaderName(String);
            impl HeaderName {{
                pub fn from_static(s: &'static str) -> Self {{ Self(s.to_string()) }}
                pub fn as_str(&self) -> &str {{ &self.0 }}
            }}
            impl AsRef<str> for HeaderName {{
                fn as_ref(&self) -> &str {{ &self.0 }}
            }}
            pub fn make(s: &str) -> HeaderName {{ HeaderName(s.to_ascii_lowercase()) }}
            pub const CACHE_CONTROL: &str = "cache-control";
            pub const CONTENT_ENCODING: &str = "content-encoding";
            pub const CONTENT_TYPE: &str = "content-type";
            pub const CONTENT_LENGTH: &str = "content-length";
            pub const ETAG: &str = "etag";
        }}
        #[derive(Clone, Copy, PartialEq, Eq, Debug)] pub struct StatusCode(pub u16);
        impl StatusCode {{
            pub const OK: Self = Self(200);
            pub const NOT_MODIFIED: Self = Self(304);
            pub fn from_u16(c: u16) -> Result<Self, ()> {{ Ok(Self(c)) }}
            pub fn as_u16(self) -> u16 {{ self.0 }}
        }}
        #[derive(Clone, PartialEq, Eq, Debug)] pub struct HeaderValue(String);
        impl HeaderValue {{
            pub fn from_static(s: &'static str) -> Self {{ Self(s.to_string()) }}
            pub fn to_str(&self) -> Result<&str, ()> {{ Ok(&self.0) }}
        }}
        #[derive(Default)] pub struct HeaderMap(pub Vec<(header::HeaderName, HeaderValue)>);
        impl HeaderMap {{
            pub fn len(&self) -> usize {{ self.0.len() }}
            pub fn get(&self, k: impl AsRef<str>) -> Option<&HeaderValue> {{
                let k = k.as_ref();
                self.0.iter().find(|(n, _)| n.as_str().eq_ignore_ascii_case(k)).map(|(_, v)| v)
            }}
            pub fn contains_key(&self, k: impl AsRef<str>) -> bool {{ self.get(k).is_some() }}
            pub fn insert(&mut self, k: impl AsRef<str>, v: HeaderValue) {{
                let k = k.as_ref();
                self.0.retain(|(n, _)| !n.as_str().eq_ignore_ascii_case(k));
                self.0.push((header::make(k), v));
            }}
            pub fn append(&mut self, k: header::HeaderName, v: HeaderValue) {{
                self.0.push((k, v));
            }}
            pub fn iter(&self) -> impl Iterator<Item = (&header::HeaderName, &HeaderValue)> {{
                self.0.iter().map(|(n, v)| (n, v))
            }}
        }}
    }}
    pub mod response {{
        pub struct Response {{ pub status: super::http::StatusCode, pub headers: super::http::HeaderMap, pub body: super::body::Body }}
        impl Response {{
            pub fn new(body: super::body::Body) -> Self {{
                Self {{ status: super::http::StatusCode::OK, headers: super::http::HeaderMap::default(), body }}
            }}
            pub fn status_mut(&mut self) -> &mut super::http::StatusCode {{ &mut self.status }}
            pub fn headers_mut(&mut self) -> &mut super::http::HeaderMap {{ &mut self.headers }}
        }}
    }}
}}
{helpers}
{epoch_ms}
{entry_and_cache}
{ttl_to_lookup}
{resp_and_store}

#[test]
fn front_wall_clock_ttl_hit_then_expiry() {{
    let mut headers = axum::http::HeaderMap::default();
    headers.insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("public, max-age=1"));
    headers.insert(axum::http::header::CONTENT_TYPE, axum::http::HeaderValue::from_static("image/png"));
    let key = "GET|example|/account/logo?v=1|gzip".to_string();
    assert!(front_response_cacheable(&headers), "public max-age=1 must be cacheable");
    let before_ms = front_real_epoch_ms();
    assert!(before_ms > 1_700_000_000_000, "epoch ms must be recent: {{before_ms}}");
    front_store(key.clone(), 200, &headers, axum::body::Bytes::from(b"logo-bytes".to_vec()));

    let hit_entry = front_lookup(&key).expect("entry must hit immediately within 1s TTL");
    assert!(hit_entry.etag.is_none());
    assert!(hit_entry.expires_at >= before_ms + 1000, "expires_at must reflect 1000ms wall-clock TTL");
    let hit_res = front_response(&hit_entry, false);
    assert_eq!(hit_res.status.as_u16(), 200);
    assert_eq!(hit_res.headers.get("x-cache").and_then(|v| v.to_str().ok()), Some("hit"));
    assert_eq!(hit_res.body.0, b"logo-bytes");

    std::thread::sleep(std::time::Duration::from_millis(1150));
    assert!(front_lookup(&key).is_none(), "entry must expire after >1s elapsed wall time");
    assert_eq!(FRONT_CACHE_LEN.load(std::sync::atomic::Ordering::Relaxed), 0, "expired entry must be purged on lookup");
}}
"##,
        helpers = &code[h_start..h_end],
        epoch_ms = epoch_ms_slice,
        entry_and_cache = entry_slice,
        ttl_to_lookup = lookup_slice,
        resp_and_store = store_slice,
    );
    run_rustc_test_oracle("front_wall_clock_expiry", &oracle);
}
