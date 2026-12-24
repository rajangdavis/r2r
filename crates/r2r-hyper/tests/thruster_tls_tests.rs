use r2r_core::fips::scan_rust_source_for_banned_algos;
use r2r_core::pqc::scan_rust_source_for_banned_pqc_algos;
use r2r_hyper::{
    cargo_tls_deps, cargo_tls_server_deps, compile, emit_listener_rs, emit_tls_rs,
    emit_tls_server_rs, is_valid_tls_domain, HyperConfig, TlsProfile,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[test]
fn reader_parses_and_validates_thruster_tls_settings() {
    let ok_src = r##"
http "thruster_edge", version: "0.1.0" do
  set :port, 8080
  set :http_port, 80
  set :https_port, 8443
  set :tls_domain, "  app-1.example.com  "
  set :http_idle_timeout_secs, 45
  tls :rustls_fips
end
"##;
    let ir = compile("ok.rbst", ok_src).expect("valid thruster settings should compile");
    assert_eq!(ir.config.port, 8080);
    assert_eq!(ir.config.http_port, Some(80));
    assert_eq!(ir.config.https_port, Some(8443));
    assert_eq!(ir.config.tls_domain.as_deref(), Some("app-1.example.com"));
    assert_eq!(ir.config.http_idle_timeout_secs, Some(45));

    let zero_timeout = compile(
        "z.rbst",
        r##"http "z" do set :http_idle_timeout_secs, 0 end"##,
    )
    .unwrap();
    assert_eq!(zero_timeout.config.http_idle_timeout_secs, Some(0));

    for bad_port in [
        r##"http "a" do set :http_port, 0 end"##,
        r##"http "a" do set :http_port, 65536 end"##,
        r##"http "a" do set :http_port, "80" end"##,
        r##"http "a" do set :https_port, 0 end"##,
        r##"http "a" do set :https_port, 70000 end"##,
        r##"http "a" do set :https_port, "443" end"##,
    ] {
        let err = compile("bad_port.rbst", bad_port).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-PORT"), "src: {bad_port}");
    }

    for bad_timeout in [
        r##"http "a" do set :http_idle_timeout_secs, -1 end"##,
        r##"http "a" do set :http_idle_timeout_secs, "30" end"##,
    ] {
        let err = compile("bad_to.rbst", bad_timeout).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-SET"), "src: {bad_timeout}");
    }

    let too_long = "a".repeat(254);
    let hostile_domains = [
        "",
        "   ",
        "https://example.com",
        "example.com:443",
        "example.com/path",
        "bad domain.com",
        "bad\r\ndomain.com",
        "a..b.com",
        ".example.com",
        "example.com.",
        "-bad.com",
        "bad-.com",
        "a.-b.com",
        "a.b-.com",
        &too_long,
    ];
    for dom in hostile_domains {
        assert!(!is_valid_tls_domain(dom), "should reject hostile domain: {dom:?}");
        let src = format!("http \"a\" do\n  set :tls_domain, {:?}\nend\n", dom);
        let err = compile("bad_dom.rbst", &src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-SET"), "dom: {dom:?}");
    }
}

#[test]
fn emitted_listener_compiles_and_passes_rustc_executable_oracle() {
    let mut cfg = HyperConfig::default();
    cfg.bind = "127.0.0.1".to_string();
    cfg.port = 8080;
    cfg.keep_alive_secs = 60;
    cfg.http_port = Some(8088);
    cfg.https_port = Some(8443);
    cfg.tls_domain = Some("app.example.com".to_string());
    cfg.http_idle_timeout_secs = Some(25);
    let listener_rs = emit_listener_rs(&cfg);

    let mut default_cfg = HyperConfig::default();
    default_cfg.port = 9090;
    default_cfg.keep_alive_secs = 75;
    let default_listener_rs = emit_listener_rs(&default_cfg);
    assert!(default_listener_rs.contains("DEFAULT_HTTP_PORT: Option<u16> = None;"));
    assert!(default_listener_rs.contains("DEFAULT_HTTPS_PORT: u16 = 443;"));
    assert!(default_listener_rs.contains("DEFAULT_TLS_DOMAIN: Option<&str> = None;"));
    assert!(default_listener_rs.contains("DEFAULT_HTTP_IDLE_TIMEOUT_SECS: u64 = 75;"));

    let dir = std::env::temp_dir().join(format!("r2r_hyper_listener_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("tokio_stub.rs"), TOKIO_STUB_SRC).unwrap();
    std::fs::write(dir.join("listener.rs"), &listener_rs).unwrap();
    std::fs::write(dir.join("main.rs"), LISTENER_ORACLE_MAIN).unwrap();

    let tokio_rlib = dir.join("libtokio.rlib");
    let stub_out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "rlib", "--crate-name", "tokio", "-Dwarnings"])
        .arg(dir.join("tokio_stub.rs"))
        .arg("-o")
        .arg(&tokio_rlib)
        .output()
        .expect("rustc should build tokio stub");
    assert!(stub_out.status.success(), "tokio stub failed: {}", String::from_utf8_lossy(&stub_out.stderr));

    let bin_path = dir.join("listener_oracle_test");
    let compile_out = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-Dwarnings"])
        .arg("--extern")
        .arg(format!("tokio={}", tokio_rlib.display()))
        .arg(dir.join("main.rs"))
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("rustc should run");
    assert!(
        compile_out.status.success(),
        "rustc --test failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&compile_out.stdout),
        String::from_utf8_lossy(&compile_out.stderr)
    );

    let run_out = Command::new(&bin_path).output().expect("oracle binary should run");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run_out.status.success(),
        "listener oracle tests failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}

#[test]
fn cargo_deps_and_emitted_tls_server_satisfy_security_contracts() {
    assert_eq!(cargo_tls_deps(TlsProfile::RustlsFips).len(), 2);
    assert_eq!(cargo_tls_deps(TlsProfile::RustlsStandard).len(), 2);

    let server_deps = cargo_tls_server_deps();
    let dep_map: std::collections::BTreeMap<&str, &str> = server_deps.iter().copied().collect();
    assert_eq!(dep_map.len(), 4);
    assert!(dep_map["tokio-rustls"].contains("default-features = false"));
    assert!(!dep_map["tokio-rustls"].contains("ring"));
    assert!(dep_map.contains_key("rustls-pki-types"));
    assert!(!dep_map["hyper"].contains("h2"));
    assert!(!dep_map["hyper-util"].contains("h2"));
    assert!(!dep_map.contains_key("h2"));

    let mut cfg = HyperConfig::default();
    cfg.tls.profile = TlsProfile::RustlsFips;
    let server_rs = emit_tls_server_rs(&cfg);
    for required in [
        "PemObject",
        "TLS_PROTOCOL_VERSIONS",
        "build_https_redirect_location",
        "pub fn tls_certs_configured() -> bool",
        "pub fn load_rustls_server_config()",
        "pub fn axum_router_service(",
        "pub async fn serve_https_http1<S>(",
        "pub async fn serve_http_redirect(",
        "pub async fn serve_http1_plain<S>(",
    ] {
        assert!(server_rs.contains(required), "missing `{required}` in tls_server.rs");
    }
    assert!(!server_rs.contains("unsafe"));
    assert!(!server_rs.contains("header::HOST"));
    assert!(!server_rs.contains("\"host\""));
    assert!(!server_rs.contains("\"Host\""));
    assert!(scan_rust_source_for_banned_algos(&server_rs).is_empty());
    assert!(scan_rust_source_for_banned_pqc_algos(&server_rs).is_empty());
}

#[test]
fn emitted_tls_server_compiles_with_cargo_check_forbid_unsafe() {
    let mut cfg = HyperConfig::default();
    cfg.tls.profile = TlsProfile::RustlsFips;
    cfg.https_port = Some(8443);
    cfg.tls_domain = Some("app.example.com".to_string());

    let crate_dir = std::env::temp_dir().join(format!("r2r_hyper_tls_srv_chk_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&crate_dir);
    std::fs::create_dir_all(crate_dir.join("src")).unwrap();

    let mut deps = std::collections::BTreeMap::new();
    deps.insert("axum", r#"{ version = "0.8", default-features = false, features = ["http1", "tokio"] }"#);
    deps.insert("tokio", r#"{ version = "1", features = ["macros", "net", "rt-multi-thread", "signal"] }"#);
    for (k, v) in cargo_tls_deps(cfg.tls_profile()) {
        deps.insert(k, v);
    }
    for (k, v) in cargo_tls_server_deps() {
        deps.insert(k, v);
    }
    let mut cargo = String::from("[package]\nname = \"tls_srv_oracle\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n");
    for (k, v) in deps {
        cargo.push_str(&format!("{k} = {v}\n"));
    }
    std::fs::write(crate_dir.join("Cargo.toml"), cargo).unwrap();
    std::fs::write(crate_dir.join("src/listener.rs"), emit_listener_rs(&cfg)).unwrap();
    std::fs::write(crate_dir.join("src/tls.rs"), emit_tls_rs(&cfg)).unwrap();
    std::fs::write(crate_dir.join("src/tls_server.rs"), emit_tls_server_rs(&cfg)).unwrap();
    std::fs::write(
        crate_dir.join("src/lib.rs"),
        concat!(
            "#![forbid(unsafe_code)]\n",
            "pub mod listener;\npub mod tls;\npub mod tls_server;\n",
            "pub async fn _check_generic_server(l: tokio::net::TcpListener, a: tokio_rustls::TlsAcceptor) -> std::io::Result<()> {\n",
            "    let svc = tls_server::axum_router_service(axum::Router::new());\n",
            "    tls_server::serve_https_http1(l, a, svc, std::time::Duration::from_secs(5), std::future::pending()).await\n",
            "}\n",
            "pub async fn _check_plain_server(l: tokio::net::TcpListener) -> std::io::Result<()> {\n",
            "    let svc = tls_server::axum_router_service(axum::Router::new());\n",
            "    tls_server::serve_http1_plain(l, svc, std::time::Duration::from_secs(5), std::future::pending()).await\n",
            "}\n",
            "pub async fn _check_redirect_server(l: tokio::net::TcpListener) -> std::io::Result<()> {\n",
            "    tls_server::serve_http_redirect(l, String::from(\"app.example.com\"), 443, std::future::pending()).await\n",
            "}\n",
        ),
    )
    .unwrap();

    let target_dir = shared_emitted_target_dir();
    let out = run_cargo_check_offline_first(&crate_dir.join("Cargo.toml"), &target_dir);
    let _ = std::fs::remove_dir_all(&crate_dir);
    assert!(
        out.status.success(),
        "emitted tls_server cargo check failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn shared_emitted_target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| {
            let p = PathBuf::from(d);
            let abs = if p.is_absolute() {
                p
            } else {
                std::env::current_dir().map(|cwd| cwd.join(&p)).unwrap_or(p)
            };
            abs.join("hyper_tls_server_emitted_shared")
        })
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_hyper_tls_server_emitted_shared"))
}

fn run_cargo_check_offline_first(manifest_path: &Path, target_dir: &Path) -> Output {
    let run = |offline: bool| -> Output {
        let mut cmd = Command::new("cargo");
        if let Some(dir) = manifest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            cmd.current_dir(dir);
        }
        cmd.arg("check");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path").arg(manifest_path);
        cmd.arg("--target-dir").arg(target_dir);
        cmd.env("RUSTFLAGS", "-Dwarnings");
        cmd.output().expect("cargo should execute")
    };
    let out = run(true);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success()
        && (stderr.contains("--offline")
            || stderr.contains("no matching package named")
            || stderr.contains("attempting to make an HTTP request")
            || stderr.contains("failed to select a version")
            || stderr.contains("cannot access the network"))
    {
        return run(false);
    }
    out
}

const TOKIO_STUB_SRC: &str = r###"
#![allow(dead_code)]
pub mod net {
    pub struct TcpListener;
    impl TcpListener {
        pub async fn bind(_addr: String) -> Result<Self, std::io::Error> {
            Ok(Self)
        }
    }
}
pub mod signal {
    pub async fn ctrl_c() -> Result<(), std::io::Error> { Ok(()) }
    pub mod unix {
        pub enum SignalKind { Terminate }
        impl SignalKind { pub fn terminate() -> Self { Self::Terminate } }
        pub struct Signal;
        impl Signal { pub async fn recv(&mut self) -> Option<()> { None } }
        pub fn signal(_k: SignalKind) -> Result<Signal, std::io::Error> { Ok(Signal) }
    }
}
#[macro_export]
macro_rules! select {
    ($(_ = $e:expr => $b:tt)*) => { $(let _ = $e;)* };
}
"###;

const LISTENER_ORACLE_MAIN: &str = r###"
#![allow(dead_code)]
mod listener;
#[cfg(test)]
mod tests {
    use super::listener::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn clear_env() {
        for k in ["BIND", "HTTP_PORT", "PORT", "HTTPS_PORT", "TLS_DOMAIN", "HTTP_IDLE_TIMEOUT"] {
            std::env::remove_var(k);
        }
    }

    #[test]
    fn port_and_bind_resolution_precedence() {
        let _g = ENV_LOCK.lock().unwrap();
        clear_env();
        assert_eq!(resolve_http_port(), 8088);
        assert_eq!(resolve_bind_addr(), "127.0.0.1:8088");
        assert_eq!(resolve_https_port(), 8443);
        assert_eq!(resolve_https_bind_addr(), "127.0.0.1:8443");

        std::env::set_var("PORT", "3000");
        assert_eq!(resolve_http_port(), 3000);
        std::env::set_var("HTTP_PORT", "8081");
        assert_eq!(resolve_http_port(), 8081);
        std::env::set_var("HTTP_PORT", "0");
        assert_eq!(resolve_http_port(), 3000);
        std::env::set_var("HTTP_PORT", "bad");
        assert_eq!(resolve_http_port(), 3000);
        std::env::set_var("PORT", "0");
        assert_eq!(resolve_http_port(), 8088);

        std::env::set_var("HTTPS_PORT", "9443");
        assert_eq!(resolve_https_port(), 9443);
        std::env::set_var("HTTPS_PORT", "0");
        assert_eq!(resolve_https_port(), 8443);
        std::env::set_var("BIND", "0.0.0.0");
        assert_eq!(resolve_https_bind_addr(), "0.0.0.0:8443");
        clear_env();
    }

    #[test]
    fn tls_domain_idle_timeout_and_redirect_sanitization() {
        let _g = ENV_LOCK.lock().unwrap();
        clear_env();
        assert_eq!(resolve_tls_domain().as_deref(), Some("app.example.com"));
        assert_eq!(resolve_http_idle_timeout(), std::time::Duration::from_secs(25));

        std::env::set_var("TLS_DOMAIN", "  edge.example.org  ");
        assert_eq!(resolve_tls_domain().as_deref(), Some("edge.example.org"));
        std::env::set_var("TLS_DOMAIN", "https://evil.com");
        assert_eq!(resolve_tls_domain().as_deref(), Some("app.example.com"));
        std::env::set_var("HTTP_IDLE_TIMEOUT", "12");
        assert_eq!(resolve_http_idle_timeout(), std::time::Duration::from_secs(12));
        clear_env();

        assert!(is_valid_tls_domain("api-1.example.com"));
        assert!(!is_valid_tls_domain("https://evil.com"));
        assert!(!is_valid_tls_domain("evil.com:8443"));
        assert!(!is_valid_tls_domain("a..b.com"));

        assert_eq!(
            build_https_redirect_location("app.example.com", 443, "/login?next=%2F").as_deref(),
            Some("https://app.example.com/login?next=%2F")
        );
        assert_eq!(
            build_https_redirect_location("app.example.com", 8443, "/login?next=%2F").as_deref(),
            Some("https://app.example.com:8443/login?next=%2F")
        );
        assert_eq!(
            build_https_redirect_location("app.example.com", 443, "//evil.com").as_deref(),
            Some("https://app.example.com/")
        );
        assert_eq!(
            build_https_redirect_location("app.example.com", 443, "/\\evil.com").as_deref(),
            Some("https://app.example.com/")
        );
        assert_eq!(
            build_https_redirect_location("app.example.com", 443, "/\r\n/evil.com").as_deref(),
            Some("https://app.example.com/")
        );
        assert_eq!(
            build_https_redirect_location("app.example.com", 443, "/ok\r\nInject: 1").as_deref(),
            Some("https://app.example.com/okInject: 1")
        );
        assert_eq!(build_https_redirect_location("https://evil.com", 443, "/"), None);
        assert_eq!(build_https_redirect_location("", 443, "/"), None);
    }
}
"###;
