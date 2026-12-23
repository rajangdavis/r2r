use r2r_core::{CompilePolicy, Domain, InvariantSuite, Profiler};
use r2r_tower::{
    axum_layers_has_csrf, axum_layers_needs_base64, axum_layers_needs_bytes,
    axum_layers_needs_gzip, axum_layers_needs_outer_method_override, axum_layers_needs_ring,
    axum_layers_needs_tower, compile, emit_axum_gzip_front_fn, emit_axum_layers_rs,
    emit_axum_layers_rs_with_otel,
    emit_files, emit_layers_rs, emit_trace_module, emit_trace_module_with_service,
    otel_needs_ring_hex, validate_layers, LayerKind, TowerDomain,
    TowerLayerSpec,
};
use std::collections::BTreeMap;

#[test]
fn full_pipeline_shorthand_and_use_layer_emits_and_passes_invariants() {
    let src = r##"
middleware "web_stack", version: "0.2.0", effects: [:io, :clock, :crypto] do
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict
  set :force_ssl, true
  rack_defaults security_headers: true
  front cache_mb: 0
  use_layer :trace
  use_layer :timeout, secs: 30
  use_layer :csrf
  use_layer :concurrency_limit, max: 256
  use_layer :rate_limit, per_sec: 100
  use_layer :cors, origins: ["https://r2rkernel.org"]
  use_layer :compression
  use_layer :request_id
  use_layer :method_override
  budget max_binary_kb: 2048, max_rss_mb: 32, max_p99_ms: 5
end
"##;
    let domain = TowerDomain;
    let mut profiler = Profiler::new("stack.rbst", src.len());
    let (table, files) = domain.compile_emit("stack.rbst", src, &mut profiler).unwrap();
    assert_eq!(table.compiler, "r2r-tower");
    assert_eq!(table.domain, "web");
    assert_eq!(table.root_keyword, "middleware");
    assert_eq!(table.unit_name, "web_stack");
    assert!(table.pure_dsl);
    assert!(table.fips_strict);
    assert!(table.pqc_strict);
    assert_eq!(table.resource_budget.as_ref().unwrap().max_p99_ms, Some(5));

    let layers_rs = &files["src/layers.rs"];
    assert!(layers_rs.contains("pub const FORCE_SSL: bool = true;"));
    assert!(layers_rs.contains("rack_defaults"));
    assert!(layers_rs.contains("front"));
    assert!(layers_rs.contains("TIMEOUT_SECS: u64 = 30"));
    assert!(layers_rs.contains("CONCURRENCY_LIMIT_MAX: usize = 256"));
    assert!(layers_rs.contains("RATE_LIMIT_PER_SEC: u64 = 100"));
    assert!(layers_rs.contains("FRONT_CACHE_MB: usize = 0"));
    assert!(layers_rs.contains("https://r2rkernel.org"));
    assert!(layers_rs.contains("CSRF_ENABLED: bool = true"));
    assert!(layers_rs.contains("METHOD_OVERRIDE_ENABLED: bool = true"));
    assert!(layers_rs.contains("pub fn apply_layers"));
    assert!(layers_rs.contains("pub const fn security_headers"));

    let strict = CompilePolicy {
        forbid_rust_escape: true,
        fips_strict: true,
        pqc_strict: true,
        ..CompilePolicy::default()
    };
    InvariantSuite::default_universal()
        .run(&table, &files, &strict)
        .unwrap();
}

#[test]
fn force_ssl_and_security_headers_csp_work() {
    let src = r##"
middleware "secure_edge" do
  set :force_ssl, true
  use_layer :security_headers, csp: "default-src 'self'"
end
"##;
    let ir = compile("sec.rbst", src).unwrap();
    assert!(ir.force_ssl);
    let files = emit_files(&ir);
    let layers_rs = &files["src/layers.rs"];
    assert!(layers_rs.contains("FORCE_SSL: bool = true"));
    assert!(layers_rs.contains("hsts_secs: 31536000"));
    assert!(layers_rs.contains("default-src 'self'"));
}

#[test]
fn library_api_validate_and_emit_layers_directly() {
    let mut opts = BTreeMap::new();
    opts.insert("secs".to_string(), "15".to_string());
    let layers = vec![
        TowerLayerSpec {
            kind: LayerKind::Trace,
            line: 2,
            options: BTreeMap::new(),
        },
        TowerLayerSpec {
            kind: LayerKind::Timeout,
            line: 3,
            options: opts,
        },
    ];
    validate_layers("inline.rbst", "", &layers).unwrap();
    let code = emit_layers_rs(&layers, false);
    assert!(code.contains("LAYER_PIPELINE: &[&str] = &[\"trace\", \"timeout\"]"));
    assert!(code.contains("TIMEOUT_SECS: u64 = 15"));
}

#[test]
fn refuses_unknown_layer_duplicate_layer_and_invalid_bounds() {
    let err_unk = compile("u.rbst", r##"middleware "a" do use_layer :trce end"##).unwrap_err();
    assert_eq!(err_unk.diagnostics[0].code.as_deref(), Some("E-LAYER"));
    assert!(!err_unk.diagnostics[0].fixes.is_empty());

    let err_dup = compile(
        "d.rbst",
        r##"middleware "a" do use_layer :trace; use_layer :trace end"##,
    )
    .unwrap_err();
    assert_eq!(err_dup.diagnostics[0].code.as_deref(), Some("E-DUP-LAYER"));

    let err_secs = compile(
        "t0.rbst",
        r##"middleware "a" do use_layer :timeout, secs: 0 end"##,
    )
    .unwrap_err();
    assert_eq!(err_secs.diagnostics[0].code.as_deref(), Some("E-LAYER-OPT"));

    let err_max = compile(
        "m0.rbst",
        r##"middleware "a" do use_layer :concurrency_limit, max: 0 end"##,
    )
    .unwrap_err();
    assert_eq!(err_max.diagnostics[0].code.as_deref(), Some("E-LAYER-OPT"));

    let err_rate = compile(
        "r0.rbst",
        r##"middleware "a" do use_layer :rate_limit, per_sec: 0 end"##,
    )
    .unwrap_err();
    assert_eq!(err_rate.diagnostics[0].code.as_deref(), Some("E-LAYER-OPT"));
}

#[test]
fn emit_axum_layers_wires_security_headers_sameorigin_and_outermost_gzip() {
    let mut rack_opts = BTreeMap::new();
    rack_opts.insert("security_headers".to_string(), "true".to_string());
    let mut front_opts = BTreeMap::new();
    front_opts.insert("cache_mb".to_string(), "0".to_string());
    let layers = vec![
        TowerLayerSpec {
            kind: LayerKind::RackDefaults,
            line: 2,
            options: rack_opts,
        },
        TowerLayerSpec {
            kind: LayerKind::Front,
            line: 3,
            options: front_opts,
        },
    ];

    assert!(axum_layers_needs_gzip(&layers));
    assert!(!axum_layers_needs_gzip(&layers[..1]));

    let standalone = emit_layers_rs(&layers, false);
    assert!(standalone.contains("x_frame_options: \"SAMEORIGIN\""));

    let code = emit_axum_layers_rs(&layers, true);
    assert!(code.contains("x_frame_options: \"SAMEORIGIN\""));
    assert!(code.contains("pub fn apply_layers(router: axum::Router) -> axum::Router"));
    let sec_pos = code.find(".layer(axum::middleware::from_fn(apply_security_headers))").unwrap();
    let gz_pos = code.find(".layer(axum::middleware::from_fn(apply_gzip_front))").unwrap();
    assert!(sec_pos < gz_pos, "apply_gzip_front must be attached outermost after apply_security_headers");
    assert!(code.contains("x-permitted-cross-domain-policies"));
    assert!(code.contains("x-xss-protection"));
    assert!(code.contains("strict-transport-security"));
    assert!(code.contains("flate2::Compress::new_gzip("));
    assert!(code.contains("compress.reset()"));
    assert!(!code.contains("flate2::Crc"));
    assert!(code.contains("thread_local!"));
    assert!(code.contains("compress_gzip_bytes"));
    assert!(!code.contains("GzEncoder"));
    assert!(code.contains("accept-encoding"));
    assert!(code.contains("axum::http::Method::HEAD"));
    assert!(code.contains("bytes.is_empty()"));
    assert!(code.contains("too_large"));
    let sse_pos = code.find("text/event-stream").expect("apply_gzip_front must detect SSE");
    let media_pos = code.find("is_precompressed_media(ct)").or_else(|| code.find("ct.map(is_precompressed_media)")).expect("apply_gzip_front must skip precompressed media");
    let buf_pos = code.find("axum::body::to_bytes").expect("gzip body buffering present");
    assert!(sse_pos < buf_pos, "SSE guard must short-circuit before body buffering");
    assert!(media_pos < buf_pos, "media guard must short-circuit before body buffering");
    assert!(code.contains("|| is_sse"));
    assert!(code.contains("|| is_media"));

    let mut standalone_gz = String::new();
    emit_axum_gzip_front_fn(&mut standalone_gz);
    assert!(standalone_gz.contains("async fn apply_gzip_front("));
    assert!(standalone_gz.contains("fn is_precompressed_media("));
    assert!(standalone_gz.contains("text/event-stream"));
    assert!(standalone_gz.contains("|| is_sse"));
    assert!(standalone_gz.contains("|| is_media"));

    let no_gzip = emit_axum_layers_rs(&layers[..1], false);
    assert!(no_gzip.contains("apply_security_headers"));
    assert!(!no_gzip.contains("apply_gzip_front"));
    assert!(!no_gzip.contains("flate2"));
}

#[test]
fn canonical_host_standalone_shorthand_and_options_emit() {
    let src_default = r##"
middleware "edge" do
  canonical_host host: "R2RKernel.ORG"
end
"##;
    let ir = compile("edge.rbst", src_default).unwrap();
    let files = emit_files(&ir);
    let layers_rs = &files["src/layers.rs"];
    assert!(layers_rs.contains(r#"pub const CANONICAL_HOST: &str = "r2rkernel.org";"#));
    assert!(layers_rs.contains("pub const CANONICAL_HOST_STATUS: u16 = 301;"));
    assert!(layers_rs.contains(r#"pub const CANONICAL_HOST_SKIP_PATHS: &[&str] = &["/up"];"#));
    assert!(!files["Cargo.toml"].contains("tower-http"));

    let src_custom = r##"
middleware "edge_custom" do
  rack_defaults security_headers: true
  front cache_mb: 0
  use_layer :canonical_host, host: "www.r2rkernel.org", status: 308, skip_paths: "/up,/healthz"
end
"##;
    let ir_custom = compile("edge_custom.rbst", src_custom).unwrap();
    let axum_rs = emit_axum_layers_rs(&ir_custom.layers, true);
    assert!(axum_rs.contains(r#"pub const CANONICAL_HOST: &str = "www.r2rkernel.org";"#));
    assert!(axum_rs.contains("pub const CANONICAL_HOST_STATUS: u16 = 308;"));
    assert!(axum_rs.contains(r#"pub const CANONICAL_HOST_SKIP_PATHS: &[&str] = &["/up", "/healthz"];"#));
    assert!(axum_rs.contains("async fn apply_canonical_host"));
    assert!(axum_rs.contains("CANONICAL_HOST_SKIP_PATHS.iter().any"));
    assert!(axum_rs.contains(r#"host.eq_ignore_ascii_case("localhost")"#));
    assert!(axum_rs.contains(r#"host == "127.0.0.1""#));
    assert!(axum_rs.contains(r#"host == "[::1]""#));
    assert!(axum_rs.contains(r#"host == "::1""#));
    assert!(axum_rs.contains(r#"host == "0.0.0.0""#));
    assert!(axum_rs.contains("trim_start_matches('/')"));

    let sec_pos = axum_rs.find(".layer(axum::middleware::from_fn(apply_security_headers))").unwrap();
    let gz_pos = axum_rs.find(".layer(axum::middleware::from_fn(apply_gzip_front))").unwrap();
    let ch_pos = axum_rs.find(".layer(axum::middleware::from_fn(apply_canonical_host))").unwrap();
    assert!(sec_pos < gz_pos && gz_pos < ch_pos, "apply_canonical_host must be attached outermost");
}

#[test]
fn canonical_host_compile_time_refusals() {
    let cases = [
        ("missing_host", r#"middleware "a" do use_layer :canonical_host end"#),
        ("empty_host", r#"middleware "a" do canonical_host host: "   " end"#),
        ("scheme_host", r#"middleware "a" do use_layer :canonical_host, host: "https://r2rkernel.org" end"#),
        ("path_host", r#"middleware "a" do use_layer :canonical_host, host: "r2rkernel.org/path" end"#),
        ("port_host", r#"middleware "a" do use_layer :canonical_host, host: "r2rkernel.org:443" end"#),
        ("space_host", r#"middleware "a" do use_layer :canonical_host, host: "r2r kernel.org" end"#),
        ("leading_dot", r#"middleware "a" do use_layer :canonical_host, host: ".r2rkernel.org" end"#),
        ("empty_label", r#"middleware "a" do use_layer :canonical_host, host: "r2r..org" end"#),
        ("bad_char", r#"middleware "a" do use_layer :canonical_host, host: "r2r_kernel.org" end"#),
        ("bad_status", r#"middleware "a" do use_layer :canonical_host, host: "r2rkernel.org", status: 302 end"#),
        ("unknown_opt", r#"middleware "a" do use_layer :canonical_host, host: "r2rkernel.org", secs: 10 end"#),
        ("dup_layer", r#"middleware "a" do use_layer :canonical_host, host: "r2rkernel.org"; canonical_host host: "www.r2rkernel.org" end"#),
        ("empty_skip", r#"middleware "a" do use_layer :canonical_host, host: "r2rkernel.org", skip_paths: " , " end"#),
        ("bad_skip", r#"middleware "a" do use_layer :canonical_host, host: "r2rkernel.org", skip_paths: "/up,healthz" end"#),
    ];
    for (name, src) in cases {
        let err = compile(&format!("{name}.rbst"), src)
            .expect_err(&format!("expected failure for case {name}"));
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some("E-TOWER-CANONICAL-HOST"),
            "unexpected diagnostic for {name}: {:?}",
            err.diagnostics
        );
    }
}

#[test]
fn fetch_metadata_csrf_and_method_override_parse_and_predicates() {
    let src = r##"
middleware "secure_app" do
  use_layer :fetch_metadata, skip_paths: "/webhooks,/up"
  use_layer :csrf, cookie: "_app_csrf", header: "X-CSRF-Token", skip_paths: "/webhooks", secret_env: "APP_SECRET"
  use_layer :method_override
end
"##;
    let ir = compile("sec_app.rbst", src).unwrap();
    assert_eq!(ir.layers.len(), 3);
    assert_eq!(ir.layers[0].kind, LayerKind::FetchMetadata);
    assert!(LayerKind::FetchMetadata.inferred_effects().is_empty());
    assert_eq!(ir.layers[1].kind, LayerKind::Csrf);
    assert_eq!(ir.layers[2].kind, LayerKind::MethodOverride);

    // Full security stack predicates
    assert!(!axum_layers_needs_gzip(&ir.layers));
    assert!(axum_layers_has_csrf(&ir.layers));
    assert!(axum_layers_needs_ring(&ir.layers));
    assert!(axum_layers_needs_base64(&ir.layers));
    assert!(axum_layers_needs_bytes(&ir.layers));
    assert!(axum_layers_needs_tower(&ir.layers));
    assert!(axum_layers_needs_outer_method_override(&ir.layers));

    // FetchMetadata-only requires zero extra crates
    let fm_only = &ir.layers[0..1];
    assert!(!axum_layers_has_csrf(fm_only));
    assert!(!axum_layers_needs_ring(fm_only));
    assert!(!axum_layers_needs_base64(fm_only));
    assert!(!axum_layers_needs_bytes(fm_only));
    assert!(!axum_layers_needs_tower(fm_only));
    assert!(!axum_layers_needs_outer_method_override(fm_only));

    // CSRF-only needs ring + base64 + bytes, not tower/outer
    let csrf_only = &ir.layers[1..2];
    assert!(axum_layers_has_csrf(csrf_only));
    assert!(axum_layers_needs_ring(csrf_only));
    assert!(axum_layers_needs_base64(csrf_only));
    assert!(axum_layers_needs_bytes(csrf_only));
    assert!(!axum_layers_needs_tower(csrf_only));
    assert!(!axum_layers_needs_outer_method_override(csrf_only));

    // MethodOverride-only needs bytes + tower + outer, not ring/base64/csrf
    let mo_only = &ir.layers[2..3];
    assert!(!axum_layers_has_csrf(mo_only));
    assert!(!axum_layers_needs_ring(mo_only));
    assert!(!axum_layers_needs_base64(mo_only));
    assert!(axum_layers_needs_bytes(mo_only));
    assert!(axum_layers_needs_tower(mo_only));
    assert!(axum_layers_needs_outer_method_override(mo_only));
}

#[test]
fn fetch_metadata_csrf_and_method_override_refusals() {
    let opt_cases = [
        ("fm_empty_skip", r#"middleware "a" do use_layer :fetch_metadata, skip_paths: " , " end"#),
        ("fm_bad_skip", r#"middleware "a" do fetch_metadata skip_paths: "/up,webhooks" end"#),
        ("fm_int_skip", r#"middleware "a" do use_layer :fetch_metadata, skip_paths: 42 end"#),
        ("fm_secret_env", r#"middleware "a" do use_layer :fetch_metadata, secret_env: "FOO" end"#),
        ("csrf_empty_skip", r#"middleware "a" do use_layer :csrf, skip_paths: "" end"#),
        ("csrf_bad_skip", r#"middleware "a" do use_layer :csrf, skip_paths: "webhooks" end"#),
        ("csrf_empty_env", r#"middleware "a" do use_layer :csrf, secret_env: "   " end"#),
    ];
    for (name, src) in opt_cases {
        let err = compile(&format!("{name}.rbst"), src)
            .expect_err(&format!("expected failure for {name}"));
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-LAYER-OPT"), "case {name}");
    }

    let dup_cases = [
        ("dup_fm", r#"middleware "a" do use_layer :fetch_metadata; fetch_metadata end"#),
        ("dup_csrf", r#"middleware "a" do use_layer :csrf; csrf end"#),
        ("dup_mo", r#"middleware "a" do use_layer :method_override; method_override end"#),
    ];
    for (name, src) in dup_cases {
        let err = compile(&format!("{name}.rbst"), src)
            .expect_err(&format!("expected duplicate refusal for {name}"));
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-DUP-LAYER"), "case {name}");
    }
}

#[test]
fn emit_axum_layers_security_and_method_override_code_shape_and_zero_diff() {
    // Non-security stack emits zero CSRF / FetchMetadata / MethodOverride symbols
    let plain_ir = compile(
        "plain.rbst",
        r##"middleware "plain" do rack_defaults security_headers: true; front cache_mb: 0 end"##,
    )
    .unwrap();
    let plain_code = emit_axum_layers_rs(&plain_ir.layers, false);
    for forbidden in [
        "apply_fetch_metadata",
        "apply_csrf",
        "CsrfToken",
        "init_csrf_key",
        "MethodOverrideService",
        "apply_outer_layers",
        "ring::",
        "base64::",
        "tower::Service",
    ] {
        assert!(!plain_code.contains(forbidden), "unexpected `{forbidden}` in plain stack");
    }

    // Default CSRF constants
    let def_csrf = compile("def_csrf.rbst", r##"middleware "d" do use_layer :csrf end"##).unwrap();
    let def_code = emit_axum_layers_rs(&def_csrf.layers, false);
    assert!(def_code.contains(r#"pub const CSRF_COOKIE_NAME: &str = "_sokuryu_csrf";"#));
    assert!(def_code.contains(r#"pub const CSRF_HEADER_NAME: &str = "x-csrf-token";"#));
    assert!(def_code.contains(r#"pub const CSRF_SECRET_ENV: &str = "SECRET_KEY_BASE";"#));
    assert!(def_code.contains("pub const CSRF_SKIP_PATHS: &[&str] = &[];"));
    assert!(!def_code.contains("apply_fetch_metadata"));
    assert!(!def_code.contains("MethodOverrideService"));

    // Full combined stack
    let full_src = r##"
middleware "full_sec" do
  set :force_ssl, true
  rack_defaults security_headers: true
  front cache_mb: 0
  canonical_host host: "example.org"
  use_layer :fetch_metadata, skip_paths: "/webhooks,/up"
  use_layer :csrf, cookie: "_sid_csrf", header: "x-app-csrf", skip_paths: "/webhooks", secret_env: "MY_SECRET"
  use_layer :method_override
end
"##;
    let full_ir = compile("full_sec.rbst", full_src).unwrap();
    let code = emit_axum_layers_rs(&full_ir.layers, full_ir.force_ssl);
    assert!(!code.contains("unsafe"), "emitted middleware must contain zero unsafe");
    assert!(code.contains(r#"pub const FETCH_METADATA_SKIP_PATHS: &[&str] = &["/webhooks", "/up"];"#));
    assert!(code.contains(r#"pub const CSRF_COOKIE_NAME: &str = "_sid_csrf";"#));
    assert!(code.contains(r#"pub const CSRF_HEADER_NAME: &str = "x-app-csrf";"#));
    assert!(code.contains(r#"pub const CSRF_SECRET_ENV: &str = "MY_SECRET";"#));
    assert!(code.contains(r#"pub const CSRF_SKIP_PATHS: &[&str] = &["/webhooks"];"#));
    assert!(code.contains("pub struct CsrfToken(pub String);"));
    assert!(code.contains("pub fn init_csrf_key() -> Result<(), String>"));
    assert!(code.contains("pub fn init_csrf_key_from_bytes(secret: &[u8]) -> Result<(), String>"));
    assert!(code.contains("ring::hkdf::HKDF_SHA256"));
    assert!(code.contains(r#"b"sokuryu:csrf:v1""#));
    assert!(code.contains(r#"b"cookie-hmac""#));
    assert!(code.contains("fn ct_eq("));
    assert!(!code.contains("verify_slices_are_equal"));
    assert!(code.contains("URL_SAFE_NO_PAD"));
    assert!(code.contains("cross-site request blocked"));
    assert!(code.contains("authenticity_token"));
    assert!(code.contains("pub struct MethodOverrideService<S>"));
    assert!(code.contains("pub fn apply_outer_layers(router: axum::Router) -> MethodOverrideService<axum::Router>"));
    assert!(code.contains("x-http-method-override"));
    assert!(code.contains(r#""_method""#));
    assert!(code.contains("axum::body::to_bytes(body, 2 * 1024 * 1024)"));

    // Layer attachment order in apply_layers (innermost to outermost)
    let csrf_pos = code.find(".layer(axum::middleware::from_fn(apply_csrf))").unwrap();
    let fm_pos = code.find(".layer(axum::middleware::from_fn(apply_fetch_metadata))").unwrap();
    let sec_pos = code.find(".layer(axum::middleware::from_fn(apply_security_headers))").unwrap();
    let gz_pos = code.find(".layer(axum::middleware::from_fn(apply_gzip_front))").unwrap();
    let ch_pos = code.find(".layer(axum::middleware::from_fn(apply_canonical_host))").unwrap();
    assert!(csrf_pos < fm_pos && fm_pos < sec_pos && sec_pos < gz_pos && gz_pos < ch_pos);

    // Shared helpers emitted once (no duplicate fn definitions)
    assert_eq!(code.matches("fn sec_fetch_site_allowed(").count(), 1);
    assert_eq!(code.matches("fn extract_form_field(").count(), 1);
    assert_eq!(code.matches("fn extract_multipart_field(").count(), 1);
}

#[test]
fn emit_trace_and_request_id_layers_otel_w3c_and_zero_unsafe() {
    assert!(emit_trace_module(false, false).is_empty());

    let plain_ir = compile("plain_tr.rbst", r##"middleware "p" do use_layer :compression end"##).unwrap();
    assert!(!otel_needs_ring_hex(&plain_ir.layers));
    assert!(!axum_layers_needs_ring(&plain_ir.layers));
    let plain_code = emit_axum_layers_rs(&plain_ir.layers, false);
    assert!(!plain_code.contains("apply_trace"));
    assert!(!plain_code.contains("apply_request_id"));

    let trace_only = compile("tr.rbst", r##"middleware "t" do use_layer :trace end"##).unwrap();
    assert!(otel_needs_ring_hex(&trace_only.layers));
    assert!(axum_layers_needs_ring(&trace_only.layers));
    let tr_code = emit_axum_layers_rs(&trace_only.layers, false);
    assert!(!tr_code.contains("unsafe"));
    assert!(tr_code.contains(".layer(axum::middleware::from_fn(apply_trace))"));
    assert!(!tr_code.contains("apply_request_id"));
    assert!(!tr_code.contains("pub struct RequestId"));
    assert!(tr_code.contains("pub fn parse_traceparent("));
    assert!(tr_code.contains("pub fn format_traceparent("));
    assert!(tr_code.contains("OTEL_EXPORTER_OTLP_ENDPOINT"));
    assert!(tr_code.contains("resourceSpans"));

    let rid_only = compile("rid.rbst", r##"middleware "r" do use_layer :request_id end"##).unwrap();
    assert!(otel_needs_ring_hex(&rid_only.layers));
    assert!(axum_layers_needs_ring(&rid_only.layers));
    let rid_code = emit_axum_layers_rs(&rid_only.layers, false);
    assert!(!rid_code.contains("unsafe"));
    assert!(rid_code.contains(".layer(axum::middleware::from_fn(apply_request_id))"));
    assert!(rid_code.contains("pub struct RequestId(pub String);"));
    assert!(!rid_code.contains("apply_trace"));
    assert!(!rid_code.contains("parse_traceparent"));

    let both_ir = compile(
        "both.rbst",
        r##"middleware "b" do
  use_layer :security_headers
  use_layer :trace
  use_layer :request_id
end"##,
    )
    .unwrap();
    let both_code = emit_axum_layers_rs(&both_ir.layers, false);
    assert!(!both_code.contains("unsafe"));
    let sec_pos = both_code.find(".layer(axum::middleware::from_fn(apply_security_headers))").unwrap();
    let tr_pos = both_code.find(".layer(axum::middleware::from_fn(apply_trace))").unwrap();
    let rid_pos = both_code.find(".layer(axum::middleware::from_fn(apply_request_id))").unwrap();
    assert!(sec_pos < tr_pos && tr_pos < rid_pos, "request_id must wrap outermost around trace");
    assert!(both_code.contains("OTEL_SERVICE_NAME"));
    assert!(both_code.contains("SOKURYU_OTEL_LOG"));
    assert!(both_code.contains("x-request-id"));
    assert!(both_code.contains("traceparent"));

    // Extract and execute the emitted pure W3C traceparent / request_id / OTLP helpers via rustc.
    let emitted = emit_trace_module(true, true);
    let sanitize_start = emitted.find("pub fn sanitize_request_id(").unwrap();
    let sanitize_end = emitted.find("#[derive(Debug, Clone, PartialEq, Eq)]\npub struct RequestId").unwrap();
    let parse_start = emitted.find("fn is_lower_hex(").unwrap();
    let parse_end = emitted.find("pub async fn export_otlp_span_http(").unwrap();
    let harness = format!(
        "#![forbid(unsafe_code)]\n{}\n{}\nfn main() {{\n\
         assert_eq!(parse_traceparent(\"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\"),\n\
             Some((\"4bf92f3577b34da6a3ce929d0e0e4736\".to_string(), \"00f067aa0ba902b7\".to_string(), \"01\".to_string())));\n\
         assert_eq!(parse_traceparent(\"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\"), None);\n\
         assert_eq!(parse_traceparent(\"00-00000000000000000000000000000000-00f067aa0ba902b7-01\"), None);\n\
         assert_eq!(parse_traceparent(\"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01\"), None);\n\
         assert_eq!(parse_traceparent(\"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01\"), None);\n\
         assert_eq!(format_traceparent(\"4bf92f3577b34da6a3ce929d0e0e4736\", \"00f067aa0ba902b7\", \"01\"),\n\
             \"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\");\n\
         assert_eq!(sanitize_request_id(\"req-123_abc\"), Some(\"req-123_abc\".to_string()));\n\
         assert_eq!(sanitize_request_id(\"bad\\r\\nid\"), None);\n\
         assert_eq!(sanitize_request_id(\"\"), None);\n\
         assert_eq!(sanitize_request_id(&\"a\".repeat(129)), None);\n\
         assert_eq!(parse_otlp_http_endpoint(\"http://127.0.0.1:4318/v1/traces\"),\n\
             Some((\"127.0.0.1:4318\".to_string(), \"127.0.0.1:4318\".to_string(), \"/v1/traces\".to_string())));\n\
         assert_eq!(parse_otlp_http_endpoint(\"http://collector.local\"),\n\
             Some((\"collector.local:80\".to_string(), \"collector.local\".to_string(), \"/v1/traces\".to_string())));\n\
         assert_eq!(parse_otlp_http_endpoint(\"https://unsupported\"), None);\n\
         let _ = unix_time_nanos();\n\
        }}\n",
        &emitted[sanitize_start..sanitize_end],
        &emitted[parse_start..parse_end],
    );
    let tmp = std::env::temp_dir().join(format!("r2r_tower_trace_test_{}", std::process::id()));
    let src_path = tmp.with_extension("rs");
    let bin_path = tmp.with_extension("bin");
    std::fs::write(&src_path, harness).unwrap();
    let status = std::process::Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("invoke rustc");
    assert!(status.success(), "emitted trace helpers failed to compile");
    let run = std::process::Command::new(&bin_path).status().expect("run harness");
    assert!(run.success(), "emitted trace helpers failed runtime assertions");
    let _ = std::fs::remove_file(&src_path);
    let _ = std::fs::remove_file(&bin_path);
}

#[test]
fn emit_axum_layers_rs_with_otel_delegates_and_inlines_service_name() {
    let both_ir = compile(
        "both_otel.rbst",
        r##"middleware "b" do
  use_layer :security_headers
  use_layer :trace
  use_layer :request_id
end"##,
    )
    .unwrap();

    // When use_crate_otel == true, layers.rs delegates to crate::otel::apply_trace / apply_request_id
    // and does NOT inline a duplicate trace module or task-local.
    let delegated = emit_axum_layers_rs_with_otel(&both_ir.layers, false, true, Some("my-svc"));
    assert!(!delegated.contains("unsafe"));
    assert!(delegated.contains(".layer(axum::middleware::from_fn(crate::otel::apply_trace))"));
    assert!(delegated.contains(".layer(axum::middleware::from_fn(crate::otel::apply_request_id))"));
    assert!(!delegated.contains("CURRENT_TRACE"));
    assert!(!delegated.contains("pub fn parse_traceparent("));
    assert!(!delegated.contains("pub struct RequestId"));

    // Even without explicit :trace layer, use_crate_otel == true attaches crate::otel::apply_trace.
    let sec_only = compile(
        "sec_only.rbst",
        r##"middleware "s" do
  use_layer :security_headers
end"##,
    )
    .unwrap();
    let delegated_sec =
        emit_axum_layers_rs_with_otel(&sec_only.layers, false, true, Some("my-svc"));
    assert!(delegated_sec.contains(".layer(axum::middleware::from_fn(crate::otel::apply_trace))"));
    assert!(!delegated_sec.contains("crate::otel::apply_request_id"));

    // When use_crate_otel == false, inline trace module is emitted with the custom service_name.
    let inlined = emit_axum_layers_rs_with_otel(&both_ir.layers, false, false, Some("my-svc"));
    assert!(!inlined.contains("unsafe"));
    assert!(inlined.contains(".layer(axum::middleware::from_fn(apply_trace))"));
    assert!(inlined.contains(".layer(axum::middleware::from_fn(apply_request_id))"));
    assert!(inlined.contains(r#"DEFAULT_SERVICE_NAME: &str = "my-svc""#));
    assert!(inlined.contains("pub fn parse_traceparent("));

    let compat_svc = emit_trace_module_with_service(true, false, Some("custom-svc"));
    assert!(compat_svc.contains(r#"DEFAULT_SERVICE_NAME: &str = "custom-svc""#));
}

#[test]
fn rack_defaults_single_pass_etag_and_zero_alloc_marker() {
    let src = r##"
middleware "rack_opt" do
  use_layer :rack_defaults, security_headers: true, etag: true, session_cookie: "_sid"
end
"##;
    let ir = compile("rack_opt.rbst", src).unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    let d_start = code.find("fn r2r_rack_digest(").expect("r2r_rack_digest emitted");
    let d_end = code.find("fn r2r_random_token(").expect("r2r_random_token emitted");
    let digest_fn = &code[d_start..d_end];
    assert!(!digest_fn.contains("DefaultHasher"), "r2r_rack_digest must use single-pass mixing, not DefaultHasher");
    assert!(!digest_fn.contains("format!"), "r2r_rack_digest must format on stack without format!");
    assert!(digest_fn.contains("chunks_exact(8)"));
    assert!(digest_fn.contains("[u8; 32]"));
    assert!(code.contains("let mut etag_buf = [0u8; 36];"));
    assert!(code.contains("HeaderValue::from_bytes(&etag_buf)"));
    assert!(code.contains(r#"let marker_val = headers.remove("x-rack-defaults");"#));
    assert!(!code.contains("map(str::to_owned)).unwrap_or_default()"));

    let harness = format!(
        "#![forbid(unsafe_code)]\n{digest_fn}\nfn main() {{\n\
for input in [&b\"\"[..], &b\"abc\"[..], &b\"0123456789abcdef01234\"[..]] {{\n\
    let d1 = r2r_rack_digest(input, false);\n\
    let d2 = r2r_rack_digest(input, false);\n\
    assert_eq!(d1, d2);\n\
    assert!(d1.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));\n\
}}\n\
assert_ne!(r2r_rack_digest(b\"0123456789abcdef01234\", false), r2r_rack_digest(b\"0123456789abcdef01235\", false));\n\
assert_ne!(r2r_rack_digest(b\"hello\", true), r2r_rack_digest(b\"hello\", true));\n\
}}\n"
    );
    let tmp = std::env::temp_dir().join(format!("r2r_tower_rack_digest_{}", std::process::id()));
    let src_path = tmp.with_extension("rs");
    let bin_path = tmp.with_extension("bin");
    std::fs::write(&src_path, harness).unwrap();
    let status = std::process::Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("invoke rustc");
    assert!(status.success(), "r2r_rack_digest oracle failed to compile");
    let run = std::process::Command::new(&bin_path).status().expect("run digest oracle");
    assert!(run.success(), "r2r_rack_digest oracle failed runtime assertions");
    let _ = std::fs::remove_file(&src_path);
    let _ = std::fs::remove_file(&bin_path);
}

#[test]
fn compression_layer_gzip_level_emits_custom_default_and_preserves_standalone() {
    let ir = compile(
        "comp_lvl.rbst",
        r##"middleware "comp_lvl" do
  use_layer :compression, gzip_level: 3
end"##,
    )
    .unwrap();
    assert_eq!(
        ir.layers[0].options.get("gzip_level").map(String::as_str),
        Some("3")
    );
    let code = emit_axum_layers_rs(&ir.layers, false);
    assert!(code.contains("async fn apply_gzip_front("));
    assert!(code.contains("fn is_precompressed_media("));
    assert!(code.contains("SOKURYU_FRONT_GZIP_LEVEL"));
    assert!(code.contains("            3,
"));

    let mut standalone = String::new();
    emit_axum_gzip_front_fn(&mut standalone);
    assert!(standalone.contains("async fn apply_gzip_front("));
    assert!(standalone.contains("SOKURYU_FRONT_GZIP_LEVEL"));
    assert!(standalone.contains("            6,
"));
}

#[test]
fn apply_gzip_front_zero_alloc_and_early_short_circuit() {
    let ir = compile(
        "comp_zero.rbst",
        r##"middleware "comp_zero" do
  use_layer :compression
end"##,
    )
    .unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    let start = code.find("async fn apply_gzip_front(").expect("apply_gzip_front");
    let body = &code[start..];
    assert!(!body.contains("to_ascii_lowercase"), "apply_gzip_front must not allocate with to_ascii_lowercase");
    assert!(body.contains(r#"eq_ignore_ascii_case(b"accept-encoding")"#));
    assert!(body.contains(r#"eq_ignore_ascii_case(b"no-transform")"#));
    assert!(body.contains(r#"eq_ignore_ascii_case(b"text/event-stream")"#));
    let vary_pos = body.find("res.headers_mut().insert(axum::http::header::VARY").expect("Vary insert");
    let early_pos = body.find("if is_head || !client_accepts_gzip || status.is_informational()").expect("early return");
    let ce_pos = body.find("axum::http::header::CONTENT_ENCODING").expect("CONTENT_ENCODING");
    let cc_pos = body.find("axum::http::header::CACHE_CONTROL").expect("CACHE_CONTROL");
    let cl_pos = body.find("axum::http::header::CONTENT_LENGTH").expect("CONTENT_LENGTH");
    let ct_pos = body.find("axum::http::header::CONTENT_TYPE").expect("CONTENT_TYPE");
    assert!(vary_pos < early_pos, "Vary: accept-encoding must be inserted before early return");
    assert!(early_pos < ce_pos && early_pos < cc_pos && early_pos < cl_pos && early_pos < ct_pos, "early return must precede header scans");
}

#[test]
fn front_cache_len_empty_fast_path_and_zero_vec_key() {
    let ir = compile(
        "front_s4.rbst",
        r##"middleware "front_s4" do
  use_layer :front, enabled: :front, cache_mb: 16
end"##,
    )
    .unwrap();
    let code = emit_axum_layers_rs(&ir.layers, false);
    assert!(code.contains("static FRONT_CACHE_LEN: std::sync::atomic::AtomicUsize"));
    assert!(code.contains("if FRONT_CACHE_MB > 0 { front_cache_key(&req) } else { None }"));
    let lookup_start = code.find("fn front_lookup(").expect("front_lookup");
    let lookup_end = code.find("fn front_if_none_match(").expect("front_if_none_match");
    let lookup_body = &code[lookup_start..lookup_end];
    let atomic_pos = lookup_body
        .find("FRONT_CACHE_LEN.load(std::sync::atomic::Ordering::Relaxed) == 0")
        .expect("empty fast path");
    let lock_pos = lookup_body.find("front_cache().read()").expect("front_cache read");
    assert!(atomic_pos < lock_pos, "FRONT_CACHE_LEN == 0 must precede RwLock read");

    let key_start = code.find("fn front_cache_key(").expect("front_cache_key");
    let key_end = code.find("fn front_ttl_seconds(").expect("front_ttl_seconds");
    let key_body = &code[key_start..key_end];
    assert!(key_body.contains("String::with_capacity("));
    assert!(!key_body.contains(".collect::<Vec<_>>().join("));
    assert!(!key_body.contains("format!("));
}

#[test]
fn method_override_uses_stack_future_pass_through_and_rack_defaults_fast_paths() {
    let mo_ir = compile(
        "mo_s4.rbst",
        r##"middleware "mo_s4" do
  use_layer :method_override
end"##,
    )
    .unwrap();
    let mo_code = emit_axum_layers_rs(&mo_ir.layers, false);
    assert!(mo_code.contains("pub enum MethodOverrideFuture<F>"));
    assert!(mo_code.contains("type Future = MethodOverrideFuture<S::Future>;"));
    assert_eq!(mo_code.matches("MethodOverrideFuture::Pass(").count(), 3);
    assert_eq!(mo_code.matches("Box::pin(").count(), 1);

    let rd_ir = compile(
        "rd_s4.rbst",
        r##"middleware "rd_s4" do
  use_layer :rack_defaults, security_headers: true, etag: true, refresh_cookies: ["a", "b"], session_cookie: "_sid", hsts_secs: 31536000, version: "v1"
end"##,
    )
    .unwrap();
    let rd_code = emit_axum_layers_rs(&rd_ir.layers, false);
    assert!(rd_code.contains("let if_none_match = if is_get {"));
    assert!(rd_code.contains("if request.headers().contains_key(header::COOKIE)"));
    assert_eq!(rd_code.matches("request.headers().get_all(header::COOKIE)").count(), 1);
    assert!(rd_code.contains("let need_etag = !is_live_hdr && matches!(status_u16, 200 | 201)"));
    assert!(rd_code.contains("let need_preload = false;"));
    assert!(rd_code.contains(r#"header::HeaderName::from_static("x-frame-options")"#));
    assert!(rd_code.contains(r#"header::HeaderName::from_static("strict-transport-security")"#));
    assert!(rd_code.contains(r#"header::HeaderName::from_static("x-version")"#));
}

#[test]
fn response_cache_put_with_headers_arc_zero_copy_and_fallback_oracle() {
    let module = r2r_tower::emit_response_cache_rs(1);
    let oracle = format!(
        r##"{module}
#[test]
fn put_with_headers_arc_returns_entry_or_original_vec() {{
    clear();
    let body = b"hello-arc".to_vec();
    let arc = put_with_headers_arc(
        "k_arc".to_string(),
        200,
        "text/plain".to_string(),
        Some("\"e1\"".to_string()),
        vec![("x-custom".to_string(), "1".to_string())],
        body,
        0,
    )
    .expect("must store and return Arc");
    assert_eq!(arc.body, b"hello-arc");
    assert_eq!(get_arc("k_arc").unwrap().body, b"hello-arc");

    let oversized = vec![9u8; MAX_BODY_BYTES + 1];
    let returned = put_with_headers_arc(
        "k_big".to_string(),
        200,
        "text/plain".to_string(),
        None,
        Vec::new(),
        oversized,
        0,
    )
    .expect_err("oversized body must return original Vec");
    assert_eq!(returned.len(), MAX_BODY_BYTES + 1);
    assert_eq!(returned[0], 9u8);
}}
"##
    );
    let tmp = std::env::temp_dir().join(format!("r2r_tower_rc_arc_{}", std::process::id()));
    let src_path = tmp.with_extension("rs");
    let bin_path = tmp.with_extension("bin");
    std::fs::write(&src_path, oracle).unwrap();
    let status = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("invoke rustc");
    assert!(status.success(), "response_cache arc oracle failed to compile");
    let run = std::process::Command::new(&bin_path).status().expect("run oracle");
    let _ = std::fs::remove_file(&src_path);
    let _ = std::fs::remove_file(&bin_path);
    assert!(run.success(), "response_cache arc oracle failed");
}
