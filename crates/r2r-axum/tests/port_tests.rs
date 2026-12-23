use r2r_axum::{compile, emit_files};
use std::collections::BTreeMap;
use std::path::PathBuf;
use crate::common;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_proxy_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn err_code(src: &str) -> Option<String> {
    compile("proxy.rbst", src)
        .err()
        .and_then(|e| e.diagnostics.first().and_then(|d| d.code.clone()))
}

fn app_with(body: &str) -> String {
    format!(
        "application \"legacy_proxy\", version: \"0.1.0\" do\n  set :rust, :none\n{body}\nend\n"
    )
}

const HEALTH: &str = "  get \"/health\" do\n    render plain: \"ok\"\n  end";

#[test]
fn env_keyword_emits_module_fallback_and_pins_lockfile() {
    let src = app_with(&format!("  proxy_fallback env: \"UPSTREAM_URL\"\n{HEALTH}"));
    let ir = compile("proxy.rbst", &src).unwrap();
    assert!(ir.proxy_fallback.is_some());
    let files = emit_files(&ir);
    assert!(files.contains_key("src/proxy_fallback.rs"), "missing generated module");
    assert!(files.contains_key("Cargo.lock"), "Cargo.lock must stay pinned");
    let proxy = &files["src/proxy_fallback.rs"];
    assert!(proxy.starts_with("#![forbid(unsafe_code)]"));
    assert!(proxy.contains("pub const UPSTREAM_ENV: &str = \"UPSTREAM_URL\";"));
    assert!(proxy.contains("pub const TIMEOUT_SECS: u64 = 30;"));
    assert!(proxy.contains("pub const MAX_BODY_BYTES: usize = 10485760;"));
    assert!(files["src/main.rs"].contains("mod proxy_fallback;"));
    assert!(files["src/routes.rs"].contains(".fallback(proxy_fallback::handle_proxy_fallback)"));
    assert!(files["Cargo.toml"].contains("rustls"));
    for (rel, body) in &files {
        if rel.ends_with(".rs") {
            assert!(!body.contains("unsafe "), "unsafe found in {rel}");
        }
    }
}

#[test]
fn env_shorthand_matches_keyword_form() {
    let a = compile(
        "proxy.rbst",
        &app_with(&format!("  proxy_fallback env: \"UPSTREAM_URL\"\n{HEALTH}")),
    )
    .unwrap();
    let b = compile(
        "proxy.rbst",
        &app_with(&format!("  proxy_fallback env(\"UPSTREAM_URL\")\n{HEALTH}")),
    )
    .unwrap();
    let fa = emit_files(&a);
    let fb = emit_files(&b);
    assert_eq!(fa["src/proxy_fallback.rs"], fb["src/proxy_fallback.rs"]);
    assert_eq!(fa["src/routes.rs"], fb["src/routes.rs"]);
}

#[test]
fn url_target_and_timeout_compile() {
    let src = app_with(&format!(
        "  proxy_fallback url: \"http://127.0.0.1:3000\", timeout: 5, max_body_bytes: 4096\n{HEALTH}"
    ));
    let ir = compile("proxy.rbst", &src).unwrap();
    let files = emit_files(&ir);
    let proxy = &files["src/proxy_fallback.rs"];
    assert!(proxy.contains("pub const UPSTREAM_LITERAL: &str = \"http://127.0.0.1:3000\";"));
    assert!(proxy.contains("pub const UPSTREAM_ENV: &str = \"\";"));
    assert!(proxy.contains("pub const TIMEOUT_SECS: u64 = 5;"));
    assert!(proxy.contains("pub const MAX_BODY_BYTES: usize = 4096;"));
}

#[test]
fn telemetry_wires_current_traceparent() {
    let src = app_with(&format!(
        "  proxy_fallback env: \"UPSTREAM_URL\"\n  telemetry :otel, service: \"legacy-proxy\"\n{HEALTH}"
    ));
    let ir = compile("proxy.rbst", &src).unwrap();
    assert!(ir.has_telemetry());
    let files = emit_files(&ir);
    assert!(files.contains_key("src/otel.rs"));
    assert!(files["src/proxy_fallback.rs"].contains("crate::otel::current_traceparent()"));
}

#[test]
fn plain_app_has_no_proxy_artifacts() {
    let src = app_with(HEALTH);
    let ir = compile("proxy.rbst", &src).unwrap();
    assert!(ir.proxy_fallback.is_none());
    let files: BTreeMap<String, String> = emit_files(&ir);
    assert!(!files.contains_key("src/proxy_fallback.rs"));
    assert!(!files["Cargo.toml"].contains("rustls"));
    assert!(!files["src/routes.rs"].contains("handle_proxy_fallback"));
}

#[test]
fn duplicate_proxy_fallback_is_refused() {
    let src = app_with(&format!(
        "  proxy_fallback env: \"UPSTREAM_URL\"\n  proxy_fallback env: \"UPSTREAM_URL\"\n{HEALTH}"
    ));
    assert_eq!(err_code(&src).as_deref(), Some("E-PROXY-DUP"));
}

#[test]
fn proxy_fallback_conflicts_with_not_found() {
    let src = app_with(&format!(
        "  proxy_fallback env: \"UPSTREAM_URL\"\n  not_found do\n    render plain: \"nf\"\n  end\n{HEALTH}"
    ));
    assert_eq!(err_code(&src).as_deref(), Some("E-PROXY-CONFLICT"));
}

#[test]
fn missing_or_ambiguous_target_is_refused() {
    assert_eq!(err_code(&app_with(&format!("  proxy_fallback\n{HEALTH}"))).as_deref(), Some("E-PROXY-TARGET"));
    let both = app_with(&format!(
        "  proxy_fallback env: \"UPSTREAM_URL\", url: \"https://example.com\"\n{HEALTH}"
    ));
    assert_eq!(err_code(&both).as_deref(), Some("E-PROXY-TARGET"));
}

#[test]
fn invalid_literal_scheme_is_refused() {
    let src = app_with(&format!("  proxy_fallback url: \"ftp://example.com\"\n{HEALTH}"));
    assert_eq!(err_code(&src).as_deref(), Some("E-PROXY-URL"));
}

const LIVE_TESTS: &str = r##"

#[cfg(test)]
mod proxy_live_tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use axum::body::{to_bytes, Body};
    use axum::extract::Request;
    use axum::http::{Method, Request as HttpRequest};

    fn make_req(method: Method, uri: &str, headers: &[(&str, &str)], body: &[u8]) -> Request {
        let mut builder = HttpRequest::builder().method(method).uri(uri);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        builder.body(Body::from(body.to_vec())).unwrap()
    }

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn spawn_stub(expected: usize) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..expected {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if find(&buf, b"\r\n\r\n").is_some() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let head_end = find(&buf, b"\r\n\r\n").unwrap_or(buf.len());
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let mut clen = 0usize;
                for line in head.split("\r\n") {
                    let lower = line.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("content-length:") {
                        clen = v.trim().parse().unwrap_or(0);
                    }
                }
                let body_start = (head_end + 4).min(buf.len());
                let mut body = buf[body_start..].to_vec();
                while body.len() < clen {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => body.extend_from_slice(&tmp[..n]),
                        Err(_) => break,
                    }
                }
                let raw_req = format!("{}\r\n\r\n{}", head, String::from_utf8_lossy(&body));
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                if path.starts_with("/slow") {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                } else if path.starts_with("/legacy/chunked-overflow") {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nffffffffffffffff\r\nhello\r\n0\r\n\r\n",
                    );
                } else if path.starts_with("/legacy/chunked") {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n",
                    );
                } else if path.starts_with("/legacy/conn-hop") {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nConnection: close, X-Custom-Hop\r\nX-Custom-Hop: drop-me\r\nX-Keep: keep-me\r\nContent-Length: 2\r\n\r\nok",
                    );
                } else if path.starts_with("/legacy/exact-max") {
                    let body = "a".repeat(2048);
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 2048\r\nConnection: close\r\n\r\n{body}");
                    let _ = stream.write_all(resp.as_bytes());
                } else if path.starts_with("/legacy/over-max") {
                    let body = "b".repeat(2049);
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 2049\r\nConnection: close\r\n\r\n{body}");
                    let _ = stream.write_all(resp.as_bytes());
                } else if path.starts_with("/legacy/login") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        raw_req.len(),
                        raw_req
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        raw_req.len(),
                        raw_req
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                let _ = stream.flush();
            }
        });
        port
    }

    async fn call(req: Request) -> (u16, axum::http::HeaderMap, String) {
        let resp = crate::proxy_fallback::handle_proxy_fallback(req).await;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = to_bytes(resp.into_body(), 8 * 1024 * 1024).await.unwrap();
        (status, headers, String::from_utf8_lossy(&body).to_string())
    }

    #[tokio::test]
    async fn loopback_proxy_forwards_and_refuses() {
        let port = spawn_stub(8);
        let base = format!("http://127.0.0.1:{port}");
        std::env::set_var("UPSTREAM_URL", base.as_str());

        let (status, _, body) = call(make_req(
            Method::GET,
            "/legacy/items?page=2",
            &[
                ("host", "legacy.example:8080"),
                ("cookie", "session=abc"),
                ("traceparent", "00-aaaabbbbccccddddeeeeffff00001111-2222333344445555-01"),
            ],
            b"",
        ))
        .await;
        assert_eq!(status, 200);
        assert!(body.contains("GET /legacy/items?page=2"), "path/query not forwarded: {body}");
        assert!(
            body.contains("cookie: session=abc") || body.contains("Cookie: session=abc"),
            "cookie lost: {body}"
        );
        assert!(body.contains("X-Forwarded-Host: legacy.example:8080"), "xff-host lost: {body}");
        assert!(body.contains("X-Forwarded-Proto:"), "xff-proto lost: {body}");
        assert!(
            body.contains("traceparent: 00-aaaabbbbccccddddeeeeffff00001111-2222333344445555-01"),
            "traceparent lost: {body}"
        );

        let (status, hdrs, body) = call(make_req(
            Method::POST,
            "/legacy/login",
            &[("content-type", "application/x-www-form-urlencoded")],
            b"user=alice&pass=secret",
        ))
        .await;
        assert_eq!(status, 200);
        assert_eq!(hdrs.get_all("set-cookie").iter().count(), 2, "multi-value Set-Cookie not preserved");
        assert!(body.contains("user=alice&pass=secret"), "body not forwarded: {body}");
        assert!(
            body.contains("application/x-www-form-urlencoded"),
            "content-type lost: {body}"
        );

        let (status, _, body) = call(make_req(Method::GET, "/legacy/chunked", &[], b"")).await;
        assert_eq!(status, 200);
        assert_eq!(body, "helloworld", "chunked decode failed: {body}");

        let (status, _, _) = call(make_req(Method::GET, "/legacy/chunked-overflow", &[], b"")).await;
        assert_eq!(status, 502, "overflowing chunk size must fail closed with 502");

        let (status, hdrs, body) = call(make_req(Method::GET, "/legacy/conn-hop", &[], b"")).await;
        assert_eq!(status, 200);
        assert_eq!(body, "ok");
        assert!(hdrs.get("x-custom-hop").is_none(), "Connection-listed hop header must be stripped");
        assert_eq!(hdrs.get("x-keep").and_then(|v| v.to_str().ok()), Some("keep-me"));

        let (status, _, body) = call(make_req(Method::GET, "/legacy/exact-max", &[], b"")).await;
        assert_eq!(status, 200, "exact max_body_bytes response must succeed");
        assert_eq!(body.len(), 2048);

        let (status, _, _) = call(make_req(Method::GET, "/legacy/over-max", &[], b"")).await;
        assert_eq!(status, 502, "over max_body_bytes response must fail closed with 502");

        std::env::set_var("UPSTREAM_URL", "http://example.com");
        let (status, _, _) = call(make_req(Method::GET, "/x", &[], b"")).await;
        assert_eq!(status, 502, "non-loopback http must be refused");

        std::env::set_var("UPSTREAM_URL", "http://127.0.0.1:1");
        let (status, _, _) = call(make_req(Method::GET, "/x", &[], b"")).await;
        assert_eq!(status, 502, "unreachable upstream must be 502");

        std::env::set_var("UPSTREAM_URL", base.as_str());
        let (status, _, _) = call(make_req(Method::GET, "/slow", &[], b"")).await;
        assert_eq!(status, 504, "slow upstream must be 504");
    }
}
"##;

#[test]
fn live_loopback_proxy_forwards_and_refuses_under_dwarnings() {
    let src = app_with(&format!("  proxy_fallback env: \"UPSTREAM_URL\", timeout: 1, max_body_bytes: 2048\n{HEALTH}"));
    let ir = compile("proxy_live.rbst", &src).unwrap();
    let mut files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"));
    files
        .get_mut("src/main.rs")
        .unwrap()
        .push_str(LIVE_TESTS);

    let dir = make_temp_dir("live");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }

    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "Emitted proxy crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn emitted_main_uses_cgroup_aware_tokio_runtime_oracle() {
    let ir = compile("runtime.rbst", &app_with(HEALTH)).unwrap();
    let files = emit_files(&ir);
    let main_rs = &files["src/main.rs"];
    assert!(
        main_rs.contains("tokio::runtime::Builder::new_multi_thread()"),
        "expected Builder::new_multi_thread() in src/main.rs:\n{main_rs}"
    );
    assert!(
        !main_rs.contains("#[tokio::main]"),
        "must not emit #[tokio::main] in src/main.rs:\n{main_rs}"
    );
    assert!(
        main_rs.contains("pub async fn run() -> std::process::ExitCode"),
        "expected composed pub async fn run() in src/main.rs:\n{main_rs}"
    );
    let start = main_rs
        .find("#[allow(dead_code)]\nfn parse_cgroup_v2_cpu_max")
        .expect("missing emitted parse_cgroup_v2_cpu_max");
    let end = main_rs
        .find("async fn run_inner() -> Result<(), Box<dyn std::error::Error>> {")
        .expect("missing async fn run_inner");
    let helpers_slice = &main_rs[start..end];
    let harness = format!(
        "{helpers_slice}\n\
fn main() {{\n\
    assert_eq!(parse_cgroup_v2_cpu_max(\"max 100000\"), None);\n\
    assert_eq!(parse_cgroup_v2_cpu_max(\"50000 100000\"), Some(1));\n\
    assert_eq!(parse_cgroup_v2_cpu_max(\"100000 100000\"), Some(1));\n\
    assert_eq!(parse_cgroup_v2_cpu_max(\"150000 100000\"), Some(2));\n\
    assert_eq!(parse_cgroup_v2_cpu_max(\"200000 100000\"), Some(2));\n\
    assert_eq!(parse_cgroup_v2_cpu_max(\"0 100000\"), None);\n\
    assert_eq!(parse_cgroup_v2_cpu_max(\"100000 0\"), None);\n\
    assert_eq!(parse_cgroup_v2_cpu_max(\"bad\"), None);\n\
    assert_eq!(parse_cgroup_v1_quota(\"-1\", \"100000\"), None);\n\
    assert_eq!(parse_cgroup_v1_quota(\"50000\", \"100000\"), Some(1));\n\
    assert_eq!(parse_cgroup_v1_quota(\"250000\", \"100000\"), Some(3));\n\
    assert_eq!(parse_cgroup_v1_quota(\"100000\", \"0\"), None);\n\
    assert_eq!(resolve_tokio_worker_threads_from(Some(\"4\"), Some(1), 2), 4);\n\
    assert_eq!(resolve_tokio_worker_threads_from(Some(\"0\"), Some(2), 8), 2);\n\
    assert_eq!(resolve_tokio_worker_threads_from(Some(\"abc\"), Some(2), 8), 2);\n\
    assert_eq!(resolve_tokio_worker_threads_from(None, Some(16), 4), 4);\n\
    assert_eq!(resolve_tokio_worker_threads_from(None, None, 6), 6);\n\
    assert_eq!(resolve_tokio_worker_threads_from(None, Some(4), 0), 1);\n\
    assert_eq!(resolve_tokio_worker_threads_from(None, None, 0), 1);\n\
    assert!(resolve_tokio_worker_threads() >= 1);\n\
}}\n"
    );
    let dir = make_temp_dir("tokio_oracle");
    let src_path = dir.join("oracle.rs");
    let bin_path = dir.join("oracle_bin");
    std::fs::write(&src_path, harness).unwrap();
    let compile_out = std::process::Command::new("rustc")
        .arg("-D")
        .arg("warnings")
        .arg("--edition")
        .arg("2021")
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("rustc should execute");
    assert!(
        compile_out.status.success(),
        "rustc -Dwarnings failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&compile_out.stdout),
        String::from_utf8_lossy(&compile_out.stderr),
    );
    let run_out = std::process::Command::new(&bin_path)
        .output()
        .expect("oracle binary should execute");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run_out.status.success(),
        "oracle binary failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr),
    );
}
