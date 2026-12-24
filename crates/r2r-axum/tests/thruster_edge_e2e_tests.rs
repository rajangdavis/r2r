//! Live `--locked --offline` `-Dwarnings` E2E oracles for Thruster edge features:
//! `:front` request body limits, cache env overrides, `X-Sendfile` containment,
//! static-cert TLS 1.3 + hostile-Host-immune HTTPS redirect, and `< 5ms` external-SQLite cache freshness.

use crate::common;
use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_thruster_{label}_{}_{}", std::process::id(), n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_and_run_e2e(tag: &str, dsl_src: &str, rust_tests: &str) -> std::path::PathBuf {
    let ir = compile(&format!("{tag}.rbst"), dsl_src).expect("DSL app should compile");
    let mut files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "{tag}: Cargo.lock must be pinned");
    files.get_mut("src/main.rs").unwrap().push_str(rust_tests);

    let out_dir = make_temp_dir(tag);
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &out_dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let stdout = String::from_utf8_lossy(&test_out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&test_out.stderr).into_owned();
    assert!(
        test_out.status.success(),
        "{tag} failed RUSTFLAGS=-Dwarnings cargo test --locked --offline:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
    out_dir
}

#[test]
fn thruster_front_limits_and_sendfile_e2e() {
    let fixture_root = make_temp_dir("sendfile_fixture");
    let sf_root = fixture_root.join("root");
    let outside = fixture_root.join("outside");
    std::fs::create_dir_all(&sf_root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(sf_root.join("allowed.txt"), b"hello-sendfile-bytes").unwrap();
    std::fs::write(outside.join("secret.txt"), b"TOP_SECRET").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.join("secret.txt"), sf_root.join("escape_link")).unwrap();

    let sf_root_lit = sf_root.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
    let dsl_src = format!(r##"
application "thruster_front_e2e", version: "0.1.0" do
  set :rust, :none
  use_layer :front, enabled: :front, cache_mb: 1, max_request_body: 32, sendfile_root: "{sf_root_lit}"
  post "/echo" do
    text "ok"
  end
  get "/cached" do
    render plain: "cached-body", headers: {{ "Cache-Control" => "public, max-age=60" }}
  end
  get "/big" do
    render plain: "0123456789abcdef0123456789abcdef", headers: {{ "Cache-Control" => "public, max-age=60" }}
  end
  get "/dl" do
    p = params[:file] || ""
    render plain: "placeholder", headers: {{ "X-Sendfile" => p }}
  end
  get "/ping" do
    text "pong"
  end
  law :smoke do
    res = respond(:get, "/ping")
    assert_eq res.status, 200
    assert_eq res.header("x-cache"), "bypass"
    assert res.body.include?("pong")
  end
end
"##);

    let rust_tests = r##"
#[cfg(test)]
mod thruster_front_e2e_oracle {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[tokio::test]
    async fn front_limits_cache_env_and_sendfile_work_live() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        std::env::remove_var("CACHE_SIZE");
        std::env::set_var("MAX_CACHE_ITEM_SIZE", "16");

        let app = layers::apply_layers(routes::router());

        // 1. MAX_REQUEST_BODY: 33 bytes -> 413, 32 bytes -> 200
        let req_too_big = Request::builder()
            .method("POST")
            .uri("/echo")
            .body(Body::from(vec![b'a'; 33]))
            .unwrap();
        let res_too_big = app.clone().oneshot(req_too_big).await.unwrap();
        assert_eq!(res_too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let req_ok = Request::builder()
            .method("POST")
            .uri("/echo")
            .body(Body::from(vec![b'a'; 32]))
            .unwrap();
        let res_ok = app.clone().oneshot(req_ok).await.unwrap();
        assert_eq!(res_ok.status(), StatusCode::OK);

        // 2. MAX_CACHE_ITEM_SIZE & CACHE_SIZE env overrides
        let r1 = app.clone().oneshot(Request::builder().uri("/cached").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r1.headers().get("x-cache").and_then(|v| v.to_str().ok()), Some("miss"));
        let r2 = app.clone().oneshot(Request::builder().uri("/cached").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r2.headers().get("x-cache").and_then(|v| v.to_str().ok()), Some("hit"));

        let b1 = app.clone().oneshot(Request::builder().uri("/big").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(b1.headers().get("x-cache").and_then(|v| v.to_str().ok()), Some("miss"));
        let b2 = app.clone().oneshot(Request::builder().uri("/big").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(b2.headers().get("x-cache").and_then(|v| v.to_str().ok()), Some("miss"));

        std::env::set_var("CACHE_SIZE", "0");
        let c0 = app.clone().oneshot(Request::builder().uri("/cached?z=1").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(c0.headers().get("x-cache").and_then(|v| v.to_str().ok()), Some("bypass"));
        std::env::remove_var("CACHE_SIZE");
        std::env::remove_var("MAX_CACHE_ITEM_SIZE");

        // 3. X-Sendfile allowed, traversal, symlink escape, and missing file
        let ok_sf = app.clone().oneshot(Request::builder().uri("/dl?file=allowed.txt").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(ok_sf.status(), StatusCode::OK);
        assert!(ok_sf.headers().get("x-sendfile").is_none(), "x-sendfile header must be stripped");
        assert_eq!(ok_sf.headers().get("content-length").and_then(|v| v.to_str().ok()), Some("20"));
        let ok_bytes = axum::body::to_bytes(ok_sf.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&ok_bytes[..], b"hello-sendfile-bytes");

        let trav_sf = app.clone().oneshot(Request::builder().uri("/dl?file=../outside/secret.txt").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(trav_sf.status(), StatusCode::FORBIDDEN);
        assert!(trav_sf.headers().get("x-sendfile").is_none());

        #[cfg(unix)]
        {
            let sym_sf = app.clone().oneshot(Request::builder().uri("/dl?file=escape_link").body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(sym_sf.status(), StatusCode::FORBIDDEN);
            assert!(sym_sf.headers().get("x-sendfile").is_none());
        }

        let miss_sf = app.clone().oneshot(Request::builder().uri("/dl?file=missing.txt").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(miss_sf.status(), StatusCode::NOT_FOUND);
        assert!(miss_sf.headers().get("x-sendfile").is_none());
    }
}
"##;

    let out_dir = write_and_run_e2e("front_e2e", &dsl_src, rust_tests);
    let _ = std::fs::remove_dir_all(&out_dir);
    let _ = std::fs::remove_dir_all(&fixture_root);
}

#[test]
fn thruster_static_cert_tls_and_redirect_e2e() {
    let cert_dir = make_temp_dir("tls_certs");
    let cert_path = cert_dir.join("cert.pem");
    let key_path = cert_dir.join("key.pem");
    let openssl_out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1",
            "-subj", "/CN=localhost",
            "-addext", "basicConstraints=CA:FALSE",
            "-addext", "keyUsage=digitalSignature",
            "-addext", "extendedKeyUsage=serverAuth",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout",
        ])
        .arg(&key_path)
        .arg("-out")
        .arg(&cert_path)
        .output()
        .expect("openssl should execute");
    assert!(
        openssl_out.status.success(),
        "openssl self-signed cert generation failed: {}",
        String::from_utf8_lossy(&openssl_out.stderr)
    );

    let dsl_src = r##"
application "thruster_tls_e2e", version: "0.1.0" do
  set :rust, :none
  set :port, 8080
  set :http_port, 8080
  set :https_port, 8443
  set :tls_domain, "app.example.test"
  set :http_idle_timeout_secs, 15
  tls :rustls_standard
  get "/health" do
    text "tls-ok"
  end
end
"##;

    let cert_lit = cert_path.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
    let key_lit = key_path.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
    let rust_tests = format!(r##"
#[cfg(test)]
mod thruster_tls_e2e_oracle {{
    use super::*;

    async fn write_all_raw<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S, mut buf: &[u8]) -> std::io::Result<()> {{
        while !buf.is_empty() {{
            let n = std::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_write(cx, buf)).await?;
            if n == 0 {{ return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "eof")); }}
            buf = &buf[n..];
        }}
        std::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_flush(cx)).await
    }}

    async fn read_to_end_raw<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<String> {{
        let mut out = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {{
            let mut rb = tokio::io::ReadBuf::new(&mut tmp);
            std::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_read(cx, &mut rb)).await?;
            let filled = rb.filled();
            if filled.is_empty() {{ break; }}
            out.extend_from_slice(filled);
        }}
        Ok(String::from_utf8_lossy(&out).into_owned())
    }}

    #[tokio::test]
    async fn static_cert_tls13_and_hostile_host_redirect_work_live() {{
        std::env::set_var("TLS_CERT", "{cert_lit}");
        std::env::set_var("TLS_KEY", "{key_lit}");
        tls::init_crypto_provider().unwrap();
        assert!(tls_server::tls_certs_configured());
        let server_cfg = tls_server::load_rustls_server_config().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);

        let https_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_addr = https_listener.local_addr().unwrap();
        let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();

        let (https_tx, https_rx) = tokio::sync::oneshot::channel::<()>();
        let (http_tx, http_rx) = tokio::sync::oneshot::channel::<()>();

        let svc = tls_server::axum_router_service(routes::router());
        let idle = listener::resolve_http_idle_timeout();
        assert_eq!(idle, std::time::Duration::from_secs(15));
        let tls_domain = listener::resolve_tls_domain().unwrap();
        assert_eq!(tls_domain, "app.example.test");

        let https_task = tokio::spawn(tls_server::serve_https_http1(
            https_listener,
            acceptor,
            svc,
            idle,
            async move {{ let _ = https_rx.await; }},
        ));
        let http_task = tokio::spawn(tls_server::serve_http_redirect(
            http_listener,
            tls_domain,
            https_addr.port(),
            async move {{ let _ = http_rx.await; }},
        ));

        // 1. Real TLS 1.3 loopback handshake
        use rustls_pki_types::pem::PemObject as _;
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pki_types::CertificateDer::pem_file_iter("{cert_lit}").unwrap() {{
            roots.add(cert.unwrap()).unwrap();
        }}
        let client_cfg = rustls::ClientConfig::builder_with_provider(tls::build_provider())
            .with_protocol_versions(tls::TLS_PROTOCOL_VERSIONS)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client_cfg));
        let tcp_tls = tokio::net::TcpStream::connect(https_addr).await.unwrap();
        let server_name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls_stream = connector.connect(server_name, tcp_tls).await.unwrap();
        assert_eq!(tls_stream.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        write_all_raw(&mut tls_stream, b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
        let tls_resp = read_to_end_raw(&mut tls_stream).await.unwrap();
        assert!(tls_resp.starts_with("HTTP/1.1 200 OK"), "tls_resp:\n{{tls_resp}}");
        assert!(tls_resp.ends_with("tls-ok"), "tls_resp:\n{{tls_resp}}");

        // 2. Plain HTTP redirect ignoring hostile Host header
        let mut tcp_plain = tokio::net::TcpStream::connect(http_addr).await.unwrap();
        write_all_raw(&mut tcp_plain, b"GET /login?next=1 HTTP/1.1\r\nHost: evil.attacker.test\r\nConnection: close\r\n\r\n").await.unwrap();
        let plain_resp = read_to_end_raw(&mut tcp_plain).await.unwrap();
        assert!(plain_resp.starts_with("HTTP/1.1 301 Moved Permanently"), "plain_resp:\n{{plain_resp}}");
        let expected_loc = format!("location: https://app.example.test:{{}}/login?next=1", https_addr.port());
        assert!(plain_resp.to_ascii_lowercase().contains(&expected_loc), "missing expected Location in:\n{{plain_resp}}");
        assert!(!plain_resp.contains("evil.attacker.test"), "hostile Host must not appear in redirect:\n{{plain_resp}}");

        // 3. Graceful shutdown via oneshot
        let _ = https_tx.send(());
        let _ = http_tx.send(());
        https_task.await.unwrap().unwrap();
        http_task.await.unwrap().unwrap();
    }}
}}
"##);

    let out_dir = write_and_run_e2e("tls_e2e", dsl_src, &rust_tests);
    let _ = std::fs::remove_dir_all(&out_dir);
    let _ = std::fs::remove_dir_all(&cert_dir);
}

#[test]
fn sqlite_external_write_cache_freshness_under_5ms_e2e() {
    let dsl_src = r##"
application "sqlite_ext_cache_e2e", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "ext_cache.db", env: "DATABASE_PATH"
  table :notes do
    column :id, :bigint, primary_key: true
    column :body, :string, null: false
  end
  record :Note do
    field :id, :i64
    field :body, :string
  end
  query :get_note, args: { id: :i64 }, returns: :Note, sql: "SELECT id, body FROM notes WHERE id = :id"
  execute :upsert_note, args: { id: :i64, body: :string }, sql: "INSERT OR REPLACE INTO notes (id, body) VALUES (:id, :body)"
  params :NoteId do
    field :id, :i64, in: :path
  end
  get "/notes/:id", params: :NoteId, cache: :private do
    row = get_note(id: params[:id])
    text row.body
  end
  get "/ping" do
    text "pong"
  end
  law :smoke do
    res = respond(:get, "/ping")
    assert_eq res.status, 200
    assert_eq res.header("content-type"), "text/plain; charset=utf-8"
    assert res.body.include?("pong")
  end
end
"##;

    let rust_tests = r##"
#[cfg(test)]
mod sqlite_ext_freshness_oracle {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn external_sqlite_write_invalidates_response_cache_under_5ms() {
        let db_path = std::env::temp_dir().join(format!("r2r_ext_cache_{}.sqlite3", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));

        let mut dbh = db::open_db_at(db_path.to_str().unwrap(), 2).unwrap();
        let _ = db::run_migrations(&mut dbh).await.unwrap();
        let _ = db::prepare_all_queries(&mut dbh).await.unwrap();
        let db = std::sync::Arc::new(dbh);
        db::upsert_note(&db, &db::UpsertNoteParams { id: 1, body: "v1".to_string() }).await.unwrap();

        crate::db::register_write_notifier(crate::response_cache::bump_write_gen);
        crate::response_cache::register_sqlite_target(&db.target);
        let app = routes::router(db);

        // 1. Warm cache (miss -> hit)
        let r1 = app.clone().oneshot(Request::builder().uri("/notes/1").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r1.headers().get("x-r2r-cache").and_then(|v| v.to_str().ok()), Some("miss"));
        assert_eq!(&axum::body::to_bytes(r1.into_body(), usize::MAX).await.unwrap()[..], b"v1");

        let r2 = app.clone().oneshot(Request::builder().uri("/notes/1").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(r2.headers().get("x-r2r-cache").and_then(|v| v.to_str().ok()), Some("hit"));

        // 2. External connection write (sqlite3 CLI if installed, else independent rusqlite connection)
        let sqlite3_res = std::process::Command::new("sqlite3")
            .arg(&db_path)
            .arg("UPDATE notes SET body = 'v2-external' WHERE id = 1;")
            .output();
        match sqlite3_res {
            Ok(out) if out.status.success() => {}
            _ => {
                let ext = ::rusqlite::Connection::open(&db_path).unwrap();
                ext.execute("UPDATE notes SET body = 'v2-external' WHERE id = 1", []).unwrap();
            }
        }

        // 3. Poll asynchronously until background watcher invalidates both r2r-sql & response_cache in < 5ms
        let t0 = std::time::Instant::now();
        let mut saw_fresh = false;
        let mut elapsed = std::time::Duration::ZERO;
        while t0.elapsed() < std::time::Duration::from_millis(50) {
            let r3 = app.clone().oneshot(Request::builder().uri("/notes/1").body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(r3.status(), StatusCode::OK);
            let cache_hdr = r3.headers().get("x-r2r-cache").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let b3 = axum::body::to_bytes(r3.into_body(), usize::MAX).await.unwrap();
            if &b3[..] == b"v2-external" {
                assert_ne!(cache_hdr.as_deref(), Some("hit"), "fresh response after external SQLite write must not be a stale cache hit");
                elapsed = t0.elapsed();
                saw_fresh = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_micros(250)).await;
        }
        assert!(saw_fresh, "external SQLite write never invalidated response cache within 50ms");
        assert!(
            elapsed < std::time::Duration::from_millis(5),
            "external SQLite write cache freshness took {:?} (>= 5ms)",
            elapsed
        );

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }
}
"##;

    let ir = compile("sqlite_ext_cache.rbst", dsl_src).expect("DSL app should compile");
    let emitted = emit_files(&ir);
    let resp_cache_rs = emitted.get("src/response_cache.rs").expect("response_cache.rs");
    assert!(resp_cache_rs.contains("r2r-resp-cache-sqlite-watch"), "background SQLite watcher thread required");
    let mw_idx = resp_cache_rs.find("pub async fn cache_middleware(").expect("cache_middleware");
    let mw_src = &resp_cache_rs[mw_idx..];
    assert!(!mw_src.contains("std::fs::metadata"), "cache_middleware hot path must not stat()");
    assert!(!mw_src.contains("sync_external_sqlite_writes"), "cache_middleware hot path must not lock/stat");

    let out_dir = write_and_run_e2e("sqlite_ext_cache", dsl_src, rust_tests);
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn thruster_tls_with_method_override_compiles_locked() {
    let dsl_src = r##"
application "thruster_tls_mo_e2e", version: "0.1.0" do
  set :rust, :none
  set :tls_domain, "app.example.test"
  tls :rustls_standard
  use_layer :method_override
  delete "/items" do
    text "deleted"
  end
end
"##;
    let ir = compile("thruster_tls_mo.rbst", dsl_src).expect("DSL app with TLS + method_override should compile");
    let files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "Cargo.lock must be pinned");
    let out_dir = make_temp_dir("tls_mo_check");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let check_out = common::run_cargo_offline_first(
        &["check", "--locked"],
        &out_dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let stdout = String::from_utf8_lossy(&check_out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&check_out.stderr).into_owned();
    let _ = std::fs::remove_dir_all(&out_dir);
    assert!(
        check_out.status.success(),
        "TLS + method_override failed cargo check --locked --offline -Dwarnings:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
}
