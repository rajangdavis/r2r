use r2r_core::{CompilePolicy, Domain, InvariantSuite, Profiler};
use r2r_hyper::{
    cargo_tls_deps, compile, effective_tls_profile, emit_files, emit_listener_rs, emit_tls_rs,
    parse_tls_profile, HyperConfig, HyperDomain, TlsProfile,
};

#[test]
fn plain_http_emits_listener_without_tls() {
    let src = r##"
http "edge_api", version: "0.2.0" do
  set :bind, "127.0.0.1"
  set :port, 9090
  set :http1, true
  set :http2, true
  set :graceful_shutdown_secs, 15
  set :max_header_bytes, 32768
  set :keep_alive_secs, 120
  set :rust, :none
end
"##;
    let domain = HyperDomain;
    let mut profiler = Profiler::new("edge.rbst", src.len());
    let (table, files) = domain.compile_emit("edge.rbst", src, &mut profiler).unwrap();
    assert_eq!(table.compiler, "r2r-hyper");
    assert_eq!(table.domain, "web");
    assert_eq!(table.root_keyword, "http");
    assert_eq!(table.unit_name, "edge_api");
    assert!(table.pure_dsl);
    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("src/lib.rs"));
    assert!(files.contains_key("src/listener.rs"));
    assert!(!files.contains_key("src/tls.rs"));
    assert!(files["src/listener.rs"].contains("DEFAULT_PORT: u16 = 9090"));
    assert!(files["src/listener.rs"].contains("DEFAULT_BIND: &str = \"127.0.0.1\""));
    assert!(files["src/listener.rs"].contains("GRACEFUL_SHUTDOWN_SECS: u64 = 15"));
    assert!(files["src/listener.rs"].contains("MAX_HEADER_BYTES: usize = 32768"));
    assert!(files["src/listener.rs"].contains("KEEP_ALIVE_SECS: u64 = 120"));
    InvariantSuite::default_universal()
        .run(&table, &files, &CompilePolicy::default())
        .unwrap();
}

#[test]
fn fips_tls_profile_emits_aws_lc_rs_fips_and_passes_strict_invariants() {
    let src = r##"
http "fips_gateway", version: "1.0.0" do
  set :port, 8443
  set :fips, :strict
  tls :rustls_fips, cert_env: "APP_CERT", key_env: "APP_KEY"
end
"##;
    let domain = HyperDomain;
    let mut profiler = Profiler::new("fips.rbst", src.len());
    let (table, files) = domain.compile_emit("fips.rbst", src, &mut profiler).unwrap();
    assert!(table.fips_strict);
    let tls = &files["src/tls.rs"];
    assert!(tls.contains("TLS13_AES_256_GCM_SHA384"));
    assert!(tls.contains("rustls_fips"));
    assert!(tls.contains("APP_CERT"));
    assert!(tls.contains("APP_KEY"));
    assert!(files["Cargo.toml"].contains("aws-lc-rs"));
    assert!(files["Cargo.toml"].contains("fips"));
    let policy = CompilePolicy {
        fips_strict: true,
        ..CompilePolicy::default()
    };
    InvariantSuite::default_universal()
        .run(&table, &files, &policy)
        .unwrap();
}

#[test]
fn pqc_hybrid_tls_profile_emits_x25519mlkem768_and_passes_pqc_strict() {
    let src = r##"
http "pqc_edge", version: "1.0.0" do
  set :pqc, :strict
  tls :rustls_pqc_hybrid
end
"##;
    let domain = HyperDomain;
    let mut profiler = Profiler::new("pqc.rbst", src.len());
    let (table, files) = domain.compile_emit("pqc.rbst", src, &mut profiler).unwrap();
    assert!(table.pqc_strict);
    let tls = &files["src/tls.rs"];
    assert!(tls.contains("X25519MLKEM768"));
    assert!(tls.contains("TLS13_AES_256_GCM_SHA384"));
    let policy = CompilePolicy {
        pqc_strict: true,
        ..CompilePolicy::default()
    };
    InvariantSuite::default_universal()
        .run(&table, &files, &policy)
        .unwrap();
}

#[test]
fn fips_pqc_hybrid_auto_upgrades_and_passes_both_strict_policies() {
    let src = r##"
http "cnsa_edge", version: "2.0.0" do
  set :fips, :strict
  set :pqc, :strict
  tls :rustls_standard
end
"##;
    let domain = HyperDomain;
    let mut profiler = Profiler::new("cnsa.rbst", src.len());
    let (table, files) = domain.compile_emit("cnsa.rbst", src, &mut profiler).unwrap();
    let tls = &files["src/tls.rs"];
    assert!(tls.contains("rustls_fips_pqc_hybrid"));
    assert!(tls.contains("MLKEM1024"));
    assert!(tls.contains("TLS13_AES_256_GCM_SHA384"));
    let strict = CompilePolicy {
        fips_strict: true,
        pqc_strict: true,
        ..CompilePolicy::default()
    };
    InvariantSuite::default_universal()
        .run(&table, &files, &strict)
        .unwrap();
}

#[test]
fn custom_listener_and_lang2_types_emit_and_reflect() {
    let src = r##"
http "typed_http", version: "0.3.0" do
  set :listener, "tls::TlsListener"
  enum :TransportMode do
    variant :Plain
    variant :Tls, :string
  end
  newtype :PortNum, :i64, min: 1, max: 65535
  budget max_binary_kb: 4096, max_rss_mb: 64, max_p99_ms: 10
end
"##;
    let domain = HyperDomain;
    let mut profiler = Profiler::new("typed.rbst", src.len());
    let (table, files) = domain.compile_emit("typed.rbst", src, &mut profiler).unwrap();
    assert!(files["src/listener.rs"].contains("tls::TlsListener"));
    assert!(files["src/listener.rs"].contains("custom_listener_target"));
    assert!(files["src/lib.rs"].contains("pub enum TransportMode"));
    assert!(files["src/lib.rs"].contains("pub struct PortNum"));
    assert_eq!(table.types.len(), 2);
    let budget = table.resource_budget.as_ref().unwrap();
    assert_eq!(budget.max_binary_kb, Some(4096));
    assert_eq!(budget.max_rss_mb, Some(64));
    assert_eq!(budget.max_p99_ms, Some(10));
}

#[test]
fn library_api_helpers_work_directly() {
    assert_eq!(parse_tls_profile("rustls_fips"), Some(TlsProfile::RustlsFips));
    assert_eq!(parse_tls_profile("nope"), None);
    assert_eq!(
        effective_tls_profile(TlsProfile::None, true, true),
        TlsProfile::None
    );
    assert_eq!(
        effective_tls_profile(TlsProfile::RustlsStandard, true, true),
        TlsProfile::RustlsFipsPqcHybrid
    );
    assert!(cargo_tls_deps(TlsProfile::None).is_empty());
    assert_eq!(cargo_tls_deps(TlsProfile::RustlsFips).len(), 2);

    let mut cfg = HyperConfig::default();
    cfg.tls.profile = TlsProfile::RustlsFipsPqcHybrid;
    let tls_code = emit_tls_rs(&cfg);
    assert!(tls_code.contains("MLKEM1024"));
    let listener_code = emit_listener_rs(&cfg);
    assert!(listener_code.contains("bind_tcp_listener"));
    let ir = compile("inline.rbst", r##"http "mini" do set :port, 3000 end"##).unwrap();
    assert!(emit_files(&ir).contains_key("src/listener.rs"));
}

#[test]
fn refuses_bad_ports_unknown_tls_and_unknown_setting() {
    let err0 = compile("p0.rbst", r##"http "a" do set :port, 0 end"##).unwrap_err();
    assert_eq!(err0.diagnostics[0].code.as_deref(), Some("E-PORT"));

    let err_hi = compile("p70k.rbst", r##"http "a" do set :port, 70000 end"##).unwrap_err();
    assert_eq!(err_hi.diagnostics[0].code.as_deref(), Some("E-PORT"));

    let err_tls = compile("tls.rbst", r##"http "a" do tls :rustls_fip end"##).unwrap_err();
    assert_eq!(err_tls.diagnostics[0].code.as_deref(), Some("E-TLS"));
    assert!(!err_tls.diagnostics[0].fixes.is_empty());

    let err_set = compile("set.rbst", r##"http "a" do set :prots, 80 end"##).unwrap_err();
    assert_eq!(err_set.diagnostics[0].code.as_deref(), Some("E-SET"));

    let err_proto = compile(
        "proto.rbst",
        r##"http "a" do set :http1, false; set :http2, false end"##,
    )
    .unwrap_err();
    assert_eq!(err_proto.diagnostics[0].code.as_deref(), Some("E-HTTP-PROTO"));
}
