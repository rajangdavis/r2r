use r2r_core::{CompilePolicy, Domain, InvariantSuite, Profiler};
use r2r_tower::{
    axum_layers_needs_gzip, compile, emit_axum_layers_rs, emit_files, emit_layers_rs,
    validate_layers, LayerKind, TowerDomain, TowerLayerSpec,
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
    assert!(code.contains("flate2::write::GzEncoder"));
    assert!(code.contains("accept-encoding"));
    assert!(code.contains("axum::http::Method::HEAD"));
    assert!(code.contains("bytes.is_empty()"));
    assert!(code.contains("too_large"));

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
