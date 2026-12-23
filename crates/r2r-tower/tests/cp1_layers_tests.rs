use r2r_tower::{
    axum_layers_has_format_extension, axum_layers_needs_bytes, axum_layers_needs_ring,
    compile,
    emit_axum_format_extension_fn, emit_axum_layers_rs, emit_axum_rack_defaults_fn,
    rack_defaults_needs_full_middleware, validate_layers, LayerKind, TowerLayerSpec,
};
use std::collections::BTreeMap;

fn assert_clean_public_rust(code: &str, context: &str) {
    assert!(!code.contains("unsafe"), "{context}: unexpected unsafe");
    assert!(!code.contains(concat!("axum", "_dsl")), "{context}: leaked internal name");
    assert!(!code.contains(concat!("rr", "ails")), "{context}: leaked retired name");
}

fn compile_and_run_rustc(tag: &str, body: &str) {
    let tmp = std::env::temp_dir().join(format!("r2r_tower_{tag}_{}", std::process::id()));
    let src_path = tmp.with_extension("rs");
    let bin_path = tmp.with_extension("bin");
    std::fs::write(&src_path, body).unwrap();
    let status = std::process::Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("invoke rustc");
    assert!(status.success(), "{tag}: rustc failed");
    let run = std::process::Command::new(&bin_path)
        .status()
        .expect("run compiled test binary");
    assert!(run.success(), "{tag}: runtime check failed");
    let _ = std::fs::remove_file(&src_path);
    let _ = std::fs::remove_file(&bin_path);
}

#[test]
fn parses_format_extension_and_extended_rack_defaults_options() {
    let src = r##"
middleware "cp1_stack" do
  use_layer :format_extension
  use_layer :rack_defaults,
    security_headers: true,
    etag: true,
    vary_accept: true,
    preload: ["app.css", "/assets/extra.css"],
    refresh_cookies: ["session_token", "remember_me"],
    session_cookie: "_app_session",
    except: ["/assets", "/cable"],
    version: :app_version,
    revision: "rev-42"
end
"##;
    let ir = compile("cp1.rbst", src).unwrap();
    assert_eq!(ir.layers.len(), 2);
    assert_eq!(ir.layers[0].kind, LayerKind::FormatExtension);
    assert!(ir.layers[0].kind.inferred_effects().is_empty());
    assert!(axum_layers_has_format_extension(&ir.layers));
    assert!(rack_defaults_needs_full_middleware(&ir.layers));
    assert!(axum_layers_needs_bytes(&ir.layers));

    let rack_opts = &ir.layers[1].options;
    assert_eq!(rack_opts.get("security_headers").map(String::as_str), Some("true"));
    assert_eq!(rack_opts.get("etag").map(String::as_str), Some("true"));
    assert_eq!(rack_opts.get("vary_accept").map(String::as_str), Some("true"));
    assert_eq!(rack_opts.get("preload").map(String::as_str), Some("app.css,/assets/extra.css"));
    assert_eq!(rack_opts.get("refresh_cookies").map(String::as_str), Some("session_token,remember_me"));
    assert_eq!(rack_opts.get("session_cookie").map(String::as_str), Some("_app_session"));
    assert_eq!(rack_opts.get("except").map(String::as_str), Some("/assets,/cable"));
    assert_eq!(rack_opts.get("version").map(String::as_str), Some("app_version"));
    assert_eq!(rack_opts.get("revision").map(String::as_str), Some("rev-42"));
    validate_layers("cp1.rbst", src, &ir.layers).unwrap();
}

#[test]
fn rejects_invalid_format_extension_and_rack_defaults_options() {
    let dup_fmt = compile(
        "dup.rbst",
        r##"middleware "d" do use_layer :format_extension; format_extension end"##,
    )
    .unwrap_err();
    assert_eq!(dup_fmt.diagnostics[0].code.as_deref(), Some("E-DUP-LAYER"));

    for bad_src in [
        r##"middleware "a" do use_layer :rack_defaults, etag: "yes" end"##,
        r##"middleware "a" do use_layer :rack_defaults, vary_accept: 1 end"##,
        r##"middleware "a" do use_layer :rack_defaults, preload: "app.css" end"##,
        r##"middleware "a" do use_layer :rack_defaults, refresh_cookies: [""] end"##,
        r##"middleware "a" do use_layer :rack_defaults, session_cookie: "" end"##,
        r##"middleware "a" do use_layer :rack_defaults, version: 123 end"##,
        r##"middleware "a" do use_layer :trace, etag: true end"##,
    ] {
        let err = compile("bad.rbst", bad_src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-LAYER-OPT"), "src: {bad_src}");
    }
}

#[test]
fn emits_and_executes_format_extension_routing_helpers() {
    let mut code = String::new();
    let routes = vec![
        "/messages/{id}/boosts".to_string(),
        "/boosts/{id}".to_string(),
        "/account/users.turbo_stream".to_string(),
        "/files/{*rest}".to_string(),
    ];
    let statics = vec!["/".to_string(), "/assets".to_string()];
    emit_axum_format_extension_fn(&mut code, &routes, &statics);
    assert_clean_public_rust(&code, "format_extension");
    assert!(code.contains("pub fn apply_format_extension(router: axum::Router) -> axum::Router"));
    assert!(code.contains("async fn r2r_format_extension("));
    assert!(code.contains("text/vnd.turbo-stream.html"));
    assert!(code.contains("application/json"));
    assert!(!code.contains("\"/\""), "root mount `/` should be filtered from R2R_FORMAT_MOUNTS");

    let start = code.find("const R2R_FORMAT_ROUTES").unwrap();
    let end = code.find("async fn r2r_format_extension").unwrap();
    let harness = format!(
        "#![forbid(unsafe_code)]\n{}\nfn main() {{\n\
assert!(!r2r_format_routed(\"/messages/1/boosts.turbo_stream\"));\n\
assert!(r2r_format_routed(\"/messages/1/boosts\"));\n\
assert!(!r2r_format_routed(\"/boosts/5.turbo_stream\"));\n\
assert!(r2r_format_routed(\"/boosts/5\"));\n\
assert!(r2r_format_routed(\"/account/users.turbo_stream\"));\n\
assert!(r2r_format_routed(\"/assets/app.css\"));\n\
assert!(r2r_format_routed(\"/files/a/b.json\"));\n\
assert!(R2R_FORMATS.iter().any(|(k, v)| *k == \"turbo_stream\" && *v == \"text/vnd.turbo-stream.html\"));\n\
}}\n",
        &code[start..end]
    );
    compile_and_run_rustc("format_ext_helpers", &harness);
}

#[test]
fn emits_simple_vs_full_rack_defaults_and_executes_helpers() {
    let simple_ir = compile(
        "simple.rbst",
        r##"middleware "s" do use_layer :rack_defaults, security_headers: true end"##,
    )
    .unwrap();
    assert!(!rack_defaults_needs_full_middleware(&simple_ir.layers));
    assert!(!axum_layers_needs_bytes(&simple_ir.layers));
    assert!(!axum_layers_needs_ring(&simple_ir.layers));
    let simple_code = emit_axum_layers_rs(&simple_ir.layers, false);
    assert!(simple_code.contains("apply_security_headers"));
    assert!(!simple_code.contains("r2r_rack_defaults"));

    let no_sess_ir = compile(
        "no_sess.rbst",
        r##"middleware "ns" do use_layer :rack_defaults, etag: true end"##,
    )
    .unwrap();
    assert!(!axum_layers_needs_ring(&no_sess_ir.layers));

    let full_ir = compile(
        "full.rbst",
        r##"
middleware "f" do
  set :force_ssl, true
  use_layer :rack_defaults,
    security_headers: true,
    etag: true,
    vary_accept: true,
    preload: ["app.css"],
    refresh_cookies: ["session_token"],
    session_cookie: "_app_session",
    except: ["/assets"],
    version: :app_version,
    revision: "deadbeef"
end
"##,
    )
    .unwrap();
    assert!(rack_defaults_needs_full_middleware(&full_ir.layers));
    assert!(axum_layers_needs_bytes(&full_ir.layers));
    assert!(axum_layers_needs_ring(&full_ir.layers));
    let full_code = emit_axum_layers_rs(&full_ir.layers, full_ir.force_ssl);
    assert_clean_public_rust(&full_code, "full_rack_defaults");
    assert!(full_code.contains(".layer(axum::middleware::from_fn(r2r_rack_defaults))"));
    assert!(!full_code.contains("apply_security_headers"));
    assert!(full_code.contains("</assets/app.css>; rel=preload; as=style; nopush"));
    assert!(full_code.contains("strict-transport-security"));
    assert!(full_code.contains("max-age=31536000"));
    assert!(full_code.contains("x-version"));
    assert!(full_code.contains("x-rev"));
    assert!(full_code.contains("max-age=0, private, must-revalidate"));
    assert!(full_code.contains("r2r_random_token"));

    let mut standalone = String::new();
    let mut opts = BTreeMap::new();
    opts.insert("etag".to_string(), "true".to_string());
    opts.insert("vary_accept".to_string(), "true".to_string());
    opts.insert("except".to_string(), "/assets".to_string());
    opts.insert("session_cookie".to_string(), "_sid".to_string());
    emit_axum_rack_defaults_fn(
        &mut standalone,
        &TowerLayerSpec { kind: LayerKind::RackDefaults, line: 1, options: opts },
    );
    let h_start = standalone.find("const R2R_RACK_EXCEPT").unwrap();
    let h_end = standalone.find("fn r2r_random_token(").unwrap();
    let harness = format!(
        "#![forbid(unsafe_code)]\n{}\nfn main() {{\n\
assert!(r2r_rack_exempt(\"/assets\"));\n\
assert!(r2r_rack_exempt(\"/assets/app.css\"));\n\
assert!(!r2r_rack_exempt(\"/assets2\"));\n\
let d1 = r2r_rack_digest(b\"hello\", false);\n\
let d2 = r2r_rack_digest(b\"hello\", false);\n\
assert_eq!(d1.len(), 32);\n\
assert_eq!(d1, d2);\n\
assert_ne!(r2r_rack_digest(b\"hello\", true), r2r_rack_digest(b\"hello\", true));\n\
assert!(r2r_rack_accept_format(\"text/vnd.turbo-stream.html, text/html\", false));\n\
assert!(!r2r_rack_accept_format(\"text/html, */*;q=0.8\", false));\n\
assert!(r2r_rack_accept_format(\"text/html, */*;q=0.8\", true));\n\
assert!(!r2r_rack_accept_format(\"   \", false));\n\
}}\n",
        &standalone[h_start..h_end]
    );
    compile_and_run_rustc("rack_defaults_helpers", &harness);
}

#[test]
fn method_override_fast_scan_skips_plain_forms_and_rewrites_variants() {
    let src = r##"middleware "mo" do use_layer :method_override end"##;
    let ir = compile("mo.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    assert_clean_public_rust(&code, "method_override_opt");
    assert!(code.contains("mo_contains_bytes(&bytes, b\"_method\")"));
    assert!(code.contains("mo_contains_ascii_ci(&bytes, b\"%5fmethod\")"));
    assert!(code.contains("let ct_owned = if is_mp { ct.map(str::to_string) } else { None };"));

    let f_start = code.find("fn is_form_urlencoded(").expect("form helpers");
    let f_end = code.find("/// Outer pre-routing Tower service").expect("MethodOverrideService");
    let helpers = &code[f_start..f_end];
    let service = &code[f_end..];

    let oracle = format!(r##"#![forbid(unsafe_code)]
mod bytes {{
    #[derive(Clone)] pub struct Bytes(Vec<u8>);
    impl std::ops::Deref for Bytes {{ type Target = [u8]; fn deref(&self) -> &[u8] {{ &self.0 }} }}
    impl From<Vec<u8>> for Bytes {{ fn from(v: Vec<u8>) -> Self {{ Self(v) }} }}
}}
mod tower {{
    pub trait Service<R> {{
        type Response; type Error; type Future: std::future::Future<Output = Result<Self::Response, Self::Error>>;
        fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>>;
        fn call(&mut self, req: R) -> Self::Future;
    }}
}}
mod axum {{
    pub struct Router;
    pub mod http {{
        #[derive(Clone, PartialEq, Eq, Debug)] pub enum Method {{ GET, POST, PUT, PATCH, DELETE }}
        impl PartialEq<Method> for &Method {{ fn eq(&self, other: &Method) -> bool {{ **self == *other }} }}
        #[derive(Clone, Copy, PartialEq, Eq, Debug)] pub struct StatusCode(pub u16);
        impl StatusCode {{ pub const PAYLOAD_TOO_LARGE: Self = Self(413); pub const OK: Self = Self(200); }}
        pub mod header {{ pub const CONTENT_TYPE: &str = "content-type"; }}
        pub struct HeaderVal(String);
        impl HeaderVal {{ pub fn to_str(&self) -> Result<&str, ()> {{ Ok(&self.0) }} }}
        pub struct Headers(pub Vec<(String, HeaderVal)>);
        impl Headers {{ pub fn get(&self, k: &str) -> Option<&HeaderVal> {{ self.0.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v) }} }}
        pub struct Parts {{ pub method: Method, pub headers: Headers }}
        pub struct Request<B> {{ pub parts: Parts, pub body: B }}
        impl<B> Request<B> {{
            pub fn new(method: Method, headers: Vec<(&str, &str)>, body: B) -> Self {{
                Self {{ parts: Parts {{ method, headers: Headers(headers.into_iter().map(|(k, v)| (k.to_string(), HeaderVal(v.to_string()))).collect()) }}, body }}
            }}
            pub fn method(&self) -> &Method {{ &self.parts.method }}
            pub fn method_mut(&mut self) -> &mut Method {{ &mut self.parts.method }}
            pub fn headers(&self) -> &Headers {{ &self.parts.headers }}
            pub fn into_parts(self) -> (Parts, B) {{ (self.parts, self.body) }}
            pub fn from_parts(parts: Parts, body: B) -> Self {{ Self {{ parts, body }} }}
        }}
    }}
    pub mod body {{
        pub struct Body(pub Vec<u8>);
        impl From<&str> for Body {{ fn from(s: &str) -> Self {{ Self(s.as_bytes().to_vec()) }} }}
        impl From<crate::bytes::Bytes> for Body {{ fn from(b: crate::bytes::Bytes) -> Self {{ Self(b.to_vec()) }} }}
        pub async fn to_bytes(b: Body, max: usize) -> Result<crate::bytes::Bytes, ()> {{
            if b.0.len() > max {{ Err(()) }} else {{ Ok(crate::bytes::Bytes::from(b.0)) }}
        }}
    }}
    pub mod response {{
        pub struct Response {{ pub status: super::http::StatusCode, pub method_seen: Option<super::http::Method> }}
        impl Response {{
            pub fn new(_b: super::body::Body) -> Self {{ Self {{ status: super::http::StatusCode::OK, method_seen: None }} }}
            pub fn status_mut(&mut self) -> &mut super::http::StatusCode {{ &mut self.status }}
        }}
    }}
}}
#[derive(Clone)] struct Echo;
impl tower::Service<axum::http::Request<axum::body::Body>> for Echo {{
    type Response = axum::response::Response; type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;
    fn poll_ready(&mut self, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {{ std::task::Poll::Ready(Ok(())) }}
    fn call(&mut self, req: axum::http::Request<axum::body::Body>) -> Self::Future {{
        std::future::ready(Ok(axum::response::Response {{ status: axum::http::StatusCode::OK, method_seen: Some(req.method().clone()) }}))
    }}
}}
struct NoopWake;
impl std::task::Wake for NoopWake {{ fn wake(self: std::sync::Arc<Self>) {{}} }}
fn poll_ready_fut<F: std::future::Future>(fut: F) -> F::Output {{
    let waker = std::task::Waker::from(std::sync::Arc::new(NoopWake));
    let mut cx = std::task::Context::from_waker(&waker);
    let mut pinned = std::pin::pin!(fut);
    match pinned.as_mut().poll(&mut cx) {{
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("unexpected pending"),
    }}
}}
{helpers}
{service}
fn main() {{
    assert!(!mo_contains_bytes(b"message%5Bbody%5D=bench+write", b"_method"));
    assert!(!mo_contains_ascii_ci(b"message%5Bbody%5D=bench+write", b"%5fmethod"));
    let mut svc = MethodOverrideService {{ inner: Echo }};
    let w = std::task::Waker::from(std::sync::Arc::new(NoopWake));
    assert!(matches!(tower::Service::poll_ready(&mut svc, &mut std::task::Context::from_waker(&w)), std::task::Poll::Ready(Ok(()))));
    let plain = axum::http::Request::new(axum::http::Method::POST, vec![("content-type", "application/x-www-form-urlencoded")], axum::body::Body(b"message%5Bbody%5D=bench+write".to_vec()));
    assert_eq!(poll_ready_fut(tower::Service::call(&mut svc, plain)).unwrap().method_seen, Some(axum::http::Method::POST));
    let del = axum::http::Request::new(axum::http::Method::POST, vec![("content-type", "application/x-www-form-urlencoded")], axum::body::Body(b"x=1&_method=DELETE".to_vec()));
    assert_eq!(poll_ready_fut(tower::Service::call(&mut svc, del)).unwrap().method_seen, Some(axum::http::Method::DELETE));
    let enc_patch = axum::http::Request::new(axum::http::Method::POST, vec![("content-type", "application/x-www-form-urlencoded")], axum::body::Body(b"%5Fmethod=PATCH&x=1".to_vec()));
    assert_eq!(poll_ready_fut(tower::Service::call(&mut svc, enc_patch)).unwrap().method_seen, Some(axum::http::Method::PATCH));
    let mp_body = b"--b1\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nPUT\r\n--b1--\r\n".to_vec();
    let mp = axum::http::Request::new(axum::http::Method::POST, vec![("content-type", "multipart/form-data; boundary=b1")], axum::body::Body(mp_body));
    assert_eq!(poll_ready_fut(tower::Service::call(&mut svc, mp)).unwrap().method_seen, Some(axum::http::Method::PUT));
}}
"##, helpers = helpers, service = service);
    compile_and_run_rustc("method_override_fast_scan", &oracle);
}
