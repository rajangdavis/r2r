#![forbid(unsafe_code)]

use r2r_tower::{compile, emit_axum_layers_rs, front_config, LayerKind};

fn run_rustc_test_oracle(tag: &str, body: &str) {
    let tmp = std::env::temp_dir().join(format!("r2r_tower_thruster_{tag}_{}", std::process::id()));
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
fn reader_parses_max_request_body_and_sendfile_root() {
    let src = r##"
middleware "thruster_front" do
  use_layer :front, cache_mb: 0, max_request_body: 4096, sendfile_root: "/var/app/uploads"
end
"##;
    let ir = compile("thruster_front.rbst", src).unwrap();
    assert_eq!(ir.layers.len(), 1);
    assert_eq!(ir.layers[0].kind, LayerKind::Front);
    let cfg = front_config(&ir.layers).expect("front config");
    assert_eq!(cfg.cache_mb, 0);
    assert_eq!(cfg.max_request_body, 4096);
    assert_eq!(cfg.sendfile_root.as_deref(), Some("/var/app/uploads"));
    assert!(cfg.full, "max_request_body / sendfile_root must activate full :front layer");

    let code = emit_axum_layers_rs(&ir.layers, false);
    assert!(code.contains("pub const FRONT_CACHE_MB: usize = 0;"));
    assert!(code.contains("pub const FRONT_MAX_REQUEST_BODY: usize = 4096;"));
    assert!(code.contains(r#"pub const FRONT_SENDFILE_ROOT: Option<&str> = Some("/var/app/uploads");"#));
    assert!(code.contains(".layer(axum::middleware::from_fn(apply_front))"));
    assert!(code.contains("front_limit_request_body(req).await"));
    assert!(code.contains("front_intercept_sendfile(res, is_head).await"));
    assert!(code.contains("tokio::task::spawn_blocking"));
    assert!(code.contains("std::fs::read(&target_canon)"));
    assert!(code.contains(r#"parts.headers.remove("x-sendfile")"#));
    assert!(code.contains("!sendfile_served"));
    assert!(code.contains("front_max_cache_item_bytes().saturating_add(4096)"));

    let zero_src = r##"
middleware "front_zero_body" do
  use_layer :front, max_request_body: 0
end
"##;
    let zero_ir = compile("front_zero_body.rbst", zero_src).unwrap();
    let zero_cfg = front_config(&zero_ir.layers).unwrap();
    assert_eq!(zero_cfg.max_request_body, 0);
    assert_eq!(zero_cfg.sendfile_root, None);
    let zero_code = emit_axum_layers_rs(&zero_ir.layers, false);
    assert!(zero_code.contains("pub const FRONT_MAX_REQUEST_BODY: usize = 0;"));
    assert!(zero_code.contains("pub const FRONT_SENDFILE_ROOT: Option<&str> = None;"));
}

#[test]
fn reader_rejects_invalid_max_request_body_and_sendfile_root() {
    let cases = [
        ("neg_body", r#"middleware "m" do use_layer :front, max_request_body: -1 end"#),
        ("str_body", r#"middleware "m" do use_layer :front, max_request_body: "1024" end"#),
        ("bool_body", r#"middleware "m" do use_layer :front, max_request_body: true end"#),
        ("empty_root", r#"middleware "m" do use_layer :front, sendfile_root: "" end"#),
        ("blank_root", r#"middleware "m" do use_layer :front, sendfile_root: "   " end"#),
        ("int_root", r#"middleware "m" do use_layer :front, sendfile_root: 123 end"#),
        ("nul_root", "middleware \"m\" do\n  use_layer :front, sendfile_root: \"/tmp/a\0b\"\nend\n"),
        ("wrong_layer_body", r#"middleware "m" do use_layer :trace, max_request_body: 1024 end"#),
        ("wrong_layer_root", r#"middleware "m" do use_layer :compression, sendfile_root: "/tmp" end"#),
    ];
    for (name, src) in cases {
        let err = compile(&format!("{name}.rbst"), src).expect_err(name);
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-LAYER-OPT"), "{name}: unexpected code");
    }
}
#[test]
fn thruster_env_overrides_and_sendfile_path_oracle() {
    let src = r##"
middleware "thruster_oracle" do
  use_layer :front, cache_mb: 0, max_request_body: 2048, sendfile_root: "/default/sendfile"
end
"##;
    let ir = compile("thruster_oracle.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);

    let helpers_start = code.find("fn front_starts_with_ascii_ci(").expect("front_starts_with_ascii_ci");
    let helpers_end = code.find("fn front_enabled_live(").expect("front_enabled_live");
    let req_body_start = code.find("fn front_max_request_body_bytes_live(").expect("front_max_request_body_bytes_live");
    let req_body_end = code.find("fn front_status_response(").expect("front_status_response");
    let sf_start = code.find("fn front_sendfile_root(").expect("front_sendfile_root");
    let sf_end = code.find("async fn front_intercept_sendfile(").expect("front_intercept_sendfile");
    let epoch_ms_start = code.find("fn front_real_epoch_ms(").expect("front_real_epoch_ms");
    let epoch_ms_end = epoch_ms_start + code[epoch_ms_start..].find("}\n").expect("epoch_ms end") + 2;
    let entry_start = code.find("struct FrontEntry").expect("FrontEntry");
    let key_start = code.find("fn front_cache_key(").expect("front_cache_key");
    let ttl_start = code.find("fn front_ttl_seconds(").expect("front_ttl_seconds");
    let inm_start = code.find("fn front_if_none_match(").expect("front_if_none_match");
    let resp_start = code.find("fn front_response(").expect("front_response");
    let vary_start = code.find("fn front_apply_vary(").expect("front_apply_vary");

    let oracle = format!(r##"#![forbid(unsafe_code)]
const FRONT_CACHE_MB: usize = 0;
const FRONT_MAX_REQUEST_BODY: usize = 2048;
const FRONT_SENDFILE_ROOT: Option<&str> = Some("/default/sendfile");
mod axum {{
    pub mod body {{
        #[derive(Clone, Default)] pub struct Bytes(pub Vec<u8>);
        impl Bytes {{ pub fn len(&self) -> usize {{ self.0.len() }} }}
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
            impl AsRef<str> for HeaderName {{ fn as_ref(&self) -> &str {{ &self.0 }} }}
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
            pub fn append(&mut self, k: header::HeaderName, v: HeaderValue) {{ self.0.push((k, v)); }}
            pub fn iter(&self) -> impl Iterator<Item = (&header::HeaderName, &HeaderValue)> {{ self.0.iter().map(|(n, v)| (n, v)) }}
        }}
    }}
    pub mod response {{
        pub struct Response {{ pub status: super::http::StatusCode, pub headers: super::http::HeaderMap, pub body: super::body::Body }}
        impl Response {{
            pub fn new(body: super::body::Body) -> Self {{ Self {{ status: super::http::StatusCode::OK, headers: super::http::HeaderMap::default(), body }} }}
            pub fn status_mut(&mut self) -> &mut super::http::StatusCode {{ &mut self.status }}
            pub fn headers_mut(&mut self) -> &mut super::http::HeaderMap {{ &mut self.headers }}
        }}
    }}
}}
{helpers}
{req_body}
{sendfile}
{epoch_ms}
{entry_and_cache}
{ttl_to_lookup}
{resp_and_store}

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn oracle_env_overrides_cache_and_body_limits() {{
    let _g = ENV_LOCK.lock().unwrap();
    std::env::remove_var("CACHE_SIZE");
    std::env::remove_var("MAX_CACHE_ITEM_SIZE");
    std::env::remove_var("MAX_REQUEST_BODY");
    std::env::remove_var("X_SENDFILE_ROOT");

    assert_eq!(front_cache_size_bytes(), 0);
    assert_eq!(front_max_cache_item_bytes(), 1024 * 1024);
    assert_eq!(front_max_request_body_bytes(), 2048);
    assert_eq!(front_sendfile_root().as_deref(), Some(std::path::Path::new("/default/sendfile")));

    let mut hdrs = axum::http::HeaderMap::default();
    hdrs.insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("public, max-age=60"));
    assert!(!front_response_cacheable(&hdrs), "FRONT_CACHE_MB=0 without CACHE_SIZE is non-cacheable");

    std::env::set_var("CACHE_SIZE", "4096");
    std::env::set_var("MAX_CACHE_ITEM_SIZE", "64");
    std::env::set_var("MAX_REQUEST_BODY", "512");
    std::env::set_var("X_SENDFILE_ROOT", "/override/sendfile");
    assert_eq!(front_cache_size_bytes(), 4096);
    assert_eq!(front_max_cache_item_bytes(), 64);
    assert_eq!(front_max_request_body_bytes(), 512);
    assert_eq!(front_sendfile_root().as_deref(), Some(std::path::Path::new("/override/sendfile")));
    assert!(front_response_cacheable(&hdrs), "CACHE_SIZE=4096 enables cache even when FRONT_CACHE_MB=0");

    hdrs.insert(axum::http::header::CONTENT_LENGTH, axum::http::HeaderValue::from_static("65"));
    assert!(!front_response_cacheable(&hdrs), "Content-Length > MAX_CACHE_ITEM_SIZE must skip");
    hdrs.insert(axum::http::header::CONTENT_LENGTH, axum::http::HeaderValue::from_static("10"));
    assert!(front_response_cacheable(&hdrs));

    front_store("GET|ex|/big|".to_string(), 200, &hdrs, axum::body::Bytes(vec![1u8; 65]));
    assert!(front_lookup("GET|ex|/big|").is_none(), "front_store must enforce MAX_CACHE_ITEM_SIZE");
    front_store("GET|ex|/ok|".to_string(), 200, &hdrs, axum::body::Bytes(vec![2u8; 10]));
    let hit_entry = front_lookup("GET|ex|/ok|").expect("CACHE_SIZE > 0 must store & hit even when FRONT_CACHE_MB=0");
    assert!(hit_entry.etag.is_none());
    let hit_res = front_response(&hit_entry, false);
    assert_eq!(hit_res.status, axum::http::StatusCode::OK);
    assert_eq!(hit_res.body.0, vec![2u8; 10]);
    assert_eq!(hit_res.headers.get("x-cache").and_then(|v| v.to_str().ok()), Some("hit"));

    std::env::set_var("CACHE_SIZE", "0");
    assert_eq!(front_cache_size_bytes(), 0);
    assert!(!front_response_cacheable(&hdrs), "CACHE_SIZE=0 disables cacheability");
    assert!(front_lookup("GET|ex|/ok|").is_none(), "CACHE_SIZE=0 disables lookup");

    std::env::set_var("MAX_REQUEST_BODY", "0");
    assert_eq!(front_max_request_body_bytes(), 0, "MAX_REQUEST_BODY=0 disables body limit");
    std::env::set_var("X_SENDFILE_ROOT", "");
    assert_eq!(front_sendfile_root().as_deref(), Some(std::path::Path::new("/default/sendfile")), "empty X_SENDFILE_ROOT falls back");

    std::env::remove_var("CACHE_SIZE");
    std::env::remove_var("MAX_CACHE_ITEM_SIZE");
    std::env::remove_var("MAX_REQUEST_BODY");
    std::env::remove_var("X_SENDFILE_ROOT");
}}

#[test]
fn oracle_sendfile_canonicalization_and_fail_closed() {{
    let base = std::env::temp_dir().join(format!("r2r_sf_oracle_{{}}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    let sub = root.join("sub");
    let outside = base.join("outside");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let ok_file = root.join("hello.txt");
    let sub_file = sub.join("nested.bin");
    let secret_file = outside.join("secret.txt");
    std::fs::write(&ok_file, b"hello").unwrap();
    std::fs::write(&sub_file, b"nested").unwrap();
    std::fs::write(&secret_file, b"topsecret").unwrap();

    let root_canon = std::fs::canonicalize(&root).unwrap();
    assert_eq!(front_resolve_sendfile_path(&root, "hello.txt"), Ok(std::fs::canonicalize(&ok_file).unwrap()));
    assert_eq!(front_resolve_sendfile_path(&root, "sub/nested.bin"), Ok(std::fs::canonicalize(&sub_file).unwrap()));
    assert_eq!(front_resolve_sendfile_path(&root, ok_file.to_str().unwrap()), Ok(std::fs::canonicalize(&ok_file).unwrap()));
    assert!(front_resolve_sendfile_path(&root, "hello.txt").unwrap().starts_with(&root_canon));

    assert_eq!(front_resolve_sendfile_path(&root, "../outside/secret.txt"), Err(403));
    assert_eq!(front_resolve_sendfile_path(&root, "../outside/nonexistent.txt"), Err(403));
    assert_eq!(front_resolve_sendfile_path(&root, secret_file.to_str().unwrap()), Err(403));
    assert_eq!(front_resolve_sendfile_path(&root, "/etc/r2r_nonexistent_sendfile_probe"), Err(403));
    assert_eq!(front_resolve_sendfile_path(&root, "missing.txt"), Err(404));
    assert_eq!(front_resolve_sendfile_path(&root, "sub"), Err(403));
    assert_eq!(front_resolve_sendfile_path(&root, ""), Err(403));
    assert_eq!(front_resolve_sendfile_path(&root, "   "), Err(403));
    assert_eq!(front_resolve_sendfile_path(&root, "hello.txt\0.png"), Err(403));
    assert_eq!(front_resolve_sendfile_path(&base.join("nonexistent_root"), "hello.txt"), Err(403));

    #[cfg(unix)]
    {{
        let escape_link = root.join("escape");
        std::os::unix::fs::symlink(&secret_file, &escape_link).unwrap();
        assert_eq!(front_resolve_sendfile_path(&root, "escape"), Err(403), "symlink escape must 403");
        let ok_link = root.join("good_link");
        std::os::unix::fs::symlink(&ok_file, &ok_link).unwrap();
        assert_eq!(front_resolve_sendfile_path(&root, "good_link"), Ok(std::fs::canonicalize(&ok_file).unwrap()));
    }}

    let _ = std::fs::remove_dir_all(&base);
}}
"##,
        helpers = &code[helpers_start..helpers_end],
        req_body = &code[req_body_start..req_body_end],
        sendfile = &code[sf_start..sf_end],
        epoch_ms = &code[epoch_ms_start..epoch_ms_end],
        entry_and_cache = &code[entry_start..key_start],
        ttl_to_lookup = &code[ttl_start..inm_start],
        resp_and_store = &code[resp_start..vary_start],
    );
    run_rustc_test_oracle("env_and_sendfile", &oracle);
}
