//! Executable-oracle integration tests for the `r2r-hyper` generic HTTP client emitter.

use r2r_hyper::{
    cargo_http_client_deps, cargo_http_client_deps_with_fips, emit_http_client_rs,
    emit_http_client_rs_with_fips,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn shared_emitted_target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| {
            let p = PathBuf::from(d);
            let abs = if p.is_absolute() {
                p
            } else {
                std::env::current_dir().map(|cwd| cwd.join(&p)).unwrap_or(p)
            };
            abs.join("hyper_http_client_emitted_shared")
        })
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_hyper_http_client_emitted_shared"))
}

fn is_offline_cache_miss(stderr: &str) -> bool {
    stderr.contains("--offline")
        || stderr.contains("no matching package named")
        || stderr.contains("attempting to make an HTTP request")
        || stderr.contains("failed to select a version")
        || stderr.contains("cannot access the network")
}

fn run_cargo_offline_first(
    subcmd_and_flags: &[&str],
    manifest_path: &Path,
    target_dir: &Path,
) -> Output {
    let run = |offline: bool| -> Output {
        let mut cmd = Command::new("cargo");
        if let Some(dir) = manifest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            cmd.current_dir(dir);
        }
        cmd.args(subcmd_and_flags);
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path").arg(manifest_path);
        cmd.arg("--target-dir").arg(target_dir);
        cmd.env("RUSTFLAGS", "-Dwarnings");
        cmd.output().expect("cargo should execute")
    };
    let out = run(true);
    if !out.status.success() && is_offline_cache_miss(&String::from_utf8_lossy(&out.stderr)) {
        return run(false);
    }
    out
}

#[test]
fn emitted_http_client_module_and_deps_satisfy_contract() {
    let src = emit_http_client_rs();
    assert!(!src.trim().is_empty());
    for sig in [
        "pub fn http_request(",
        "pub fn http_multipart(",
        "pub fn html_dom_nodes(html: &str) -> Result<String, String>",
        "pub fn regex_replace_all(text: &str, pattern: &str, replacement: &str) -> Result<String, String>",
    ] {
        assert!(src.contains(sig), "missing expected signature: {sig}");
    }
    assert!(!src.contains("unsafe "));
    assert!(!src.contains("unsafe{"));
    assert!(!src.contains("rusqlite"));
    assert!(!src.contains("authenticity_token"));
    assert!(!src.contains("csrf-token"));

    let deps = cargo_http_client_deps();
    let names: Vec<&str> = deps.iter().map(|(k, _)| *k).collect();
    assert!(!names.contains(&"rusqlite"), "http_client must not depend on rusqlite");
    for expected in [
        "bytes",
        "http",
        "http-body-util",
        "hyper",
        "hyper-util",
        "regex",
        "rustls",
        "scraper",
        "serde",
        "serde_json",
        "tokio",
        "tokio-rustls",
        "url",
        "webpki-roots",
    ] {
        assert!(names.contains(&expected), "missing expected dep: {expected}");
    }
}

#[test]
fn emitted_http_client_compiles_and_passes_live_oracle_suite() {
    let crate_dir = std::env::temp_dir().join(format!("r2r_hyper_http_client_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&crate_dir);
    std::fs::create_dir_all(crate_dir.join("src")).unwrap();

    let mut cargo = String::from(
        "[package]\nname = \"http_client_oracle\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    );
    for (name, spec) in cargo_http_client_deps() {
        cargo.push_str(&format!("{name} = {spec}\n"));
    }
    std::fs::write(crate_dir.join("Cargo.toml"), cargo).unwrap();
    std::fs::write(crate_dir.join("src/http_client.rs"), emit_http_client_rs()).unwrap();
    std::fs::write(crate_dir.join("src/lib.rs"), "pub mod http_client;\n").unwrap();
    std::fs::create_dir_all(crate_dir.join("tests")).unwrap();
    std::fs::write(crate_dir.join("tests/oracle.rs"), ORACLE_TEST_SRC).unwrap();

    let target_dir = shared_emitted_target_dir();
    let out = run_cargo_offline_first(&["test", "--test", "oracle"], &crate_dir.join("Cargo.toml"), &target_dir);
    let _ = std::fs::remove_dir_all(&crate_dir);
    assert!(
        out.status.success(),
        "emitted http_client oracle failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

const ORACLE_TEST_SRC: &str = r###"use http_client_oracle::http_client::{
    html_dom_nodes, http_multipart, http_request, regex_replace_all,
};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

fn spawn_scripted_server<F>(handler: F) -> (u16, thread::JoinHandle<()>) where F: FnOnce(Vec<u8>) -> Vec<u8> + Send + 'static {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let mut expected_total: Option<usize> = None;
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if expected_total.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdr = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                            let cl = hdr.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
                            expected_total = Some(pos + 4 + cl);
                        }
                    }
                    if let Some(tot) = expected_total {
                        if raw.len() >= tot { break; }
                    }
                }
                Err(_) => break,
            }
        }
        let resp = handler(raw);
        let _ = stream.write_all(&resp);
    });
    (port, handle)
}

#[test]
fn exercises_get_post_no_redirect_multi_cookie_and_tokio_runtime() {
    let (p_get, h_get) = spawn_scripted_server(|req| {
        let text = String::from_utf8_lossy(&req);
        assert!(text.starts_with("GET /hello?a=1 HTTP/1.1"));
        assert!(text.to_ascii_lowercase().contains("x-pair: one"));
        b"HTTP/1.1 302 Found\r\nLocation: /next\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; HttpOnly\r\nContent-Length: 4\r\n\r\nredi".to_vec()
    });
    let raw = http_request("GET", &format!("http://127.0.0.1:{p_get}/hello?a=1"), r#"[["X-Pair","one"]]"#, "", 5).unwrap();
    h_get.join().unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["status"], 302);
    assert_eq!(v["body"], "redi");
    let hdrs = v["headers"].as_array().unwrap();
    let cookies: Vec<&str> = hdrs.iter().filter(|e| e[0] == "set-cookie").map(|e| e[1].as_str().unwrap()).collect();
    assert_eq!(cookies, vec!["a=1; Path=/", "b=2; HttpOnly"]);

    let (p_post, h_post) = spawn_scripted_server(|req| {
        let text = String::from_utf8_lossy(&req);
        assert!(text.starts_with("POST /submit HTTP/1.1"));
        assert!(text.to_ascii_lowercase().contains("x-obj: yes"));
        assert!(text.ends_with("payload=42"));
        b"HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok".to_vec()
    });
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let post_raw = rt.block_on(async move {
        http_request("post", &format!("http://127.0.0.1:{p_post}/submit"), r#"{"X-Obj":"yes"}"#, "payload=42", 0)
    }).unwrap();
    h_post.join().unwrap();
    let pv: serde_json::Value = serde_json::from_str(&post_raw).unwrap();
    assert_eq!(pv["status"], 201);
    assert_eq!(pv["body"], "ok");
}

#[test]
fn exercises_multipart_binary_and_empty_file_parts() {
    let bin_path = std::env::temp_dir().join(format!("r2r_mp_bin_{}.bin", std::process::id()));
    let payload: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x00, 0xff, 0x0a];
    std::fs::write(&bin_path, &payload).unwrap();
    let expected_payload = payload.clone();
    let (port, handle) = spawn_scripted_server(move |req| {
        let lossy = String::from_utf8_lossy(&req);
        assert!(lossy.to_ascii_lowercase().contains("content-type: multipart/form-data; boundary=bnd123"));
        assert!(lossy.contains("name=\"title\"\r\n\r\nhello\r\n"));
        assert!(lossy.contains("name=\"avatar\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n"));
        assert!(lossy.contains("name=\"empty\"; filename=\"\"\r\nContent-Type: application/octet-stream\r\n\r\n\r\n"));
        assert!(req.windows(expected_payload.len()).any(|w| w == expected_payload.as_slice()));
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nup".to_vec()
    });
    let parts = serde_json::json!([
        {"name": "title", "value": "hello"},
        {"name": "avatar", "filename": "a.png", "content_type": "image/png", "file_path": bin_path.to_str().unwrap()},
        {"name": "empty", "filename": "ignored.bin", "file_path": ""}
    ]).to_string();
    let res = http_multipart("POST", &format!("http://127.0.0.1:{port}/up"), "", "bnd123", &parts, 5).unwrap();
    handle.join().unwrap();
    let _ = std::fs::remove_file(&bin_path);
    let v: serde_json::Value = serde_json::from_str(&res).unwrap();
    assert_eq!(v["status"], 200);
    assert_eq!(v["body"], "up");
}

#[test]
fn exercises_html_dom_nodes_regex_and_errors() {
    let html = "<html><head><meta name=\"csrf-token\" content=\"tok\"></head><body><div z=\"2\" a=\"1\">  hello\n\tworld  </div><input name=\"authenticity_token\" value=\"raw\"></body></html>";
    let nodes: Vec<[String; 2]> = serde_json::from_str(&html_dom_nodes(html).unwrap()).unwrap();
    assert!(nodes.contains(&["html/head/meta".to_string(), "<meta content=\"tok\" name=\"csrf-token\">".to_string()]));
    assert!(nodes.contains(&["html/body/div".to_string(), "<div a=\"1\" z=\"2\">".to_string()]));
    assert!(nodes.contains(&["html/body/div".to_string(), "hello world".to_string()]));
    assert!(nodes.contains(&["html/body/input".to_string(), "<input name=\"authenticity_token\" value=\"raw\">".to_string()]));

    assert_eq!(regex_replace_all("v=123&v=456", r"\d+", "N").unwrap(), "v=N&v=N");
    assert!(regex_replace_all("abc", "[", "x").is_err());
    assert!(http_request("GET", "ftp://example.com/", "", "", 1).is_err());
    assert!(http_request("GET", "http://127.0.0.1:1/", "not-json", "", 1).is_err());
    assert!(http_multipart("POST", "http://127.0.0.1:1/", "", "", "[]", 1).is_err());
    assert!(http_multipart("POST", "http://127.0.0.1:1/", "", "b", r#"[{"name":"f","file_path":"/nonexistent/path/xyz"}]"#, 1).is_err());
}
"###;

#[test]
fn fips_strict_http_client_uses_aws_lc_rs_and_passes_banned_algo_scan() {
    assert_eq!(cargo_http_client_deps_with_fips(false), cargo_http_client_deps());
    assert_eq!(emit_http_client_rs_with_fips(false), emit_http_client_rs());

    let deps = cargo_http_client_deps_with_fips(true);
    let aws_spec = deps
        .iter()
        .find(|(k, _)| *k == "aws-lc-rs")
        .map(|(_, v)| *v)
        .expect("fips mode must include aws-lc-rs");
    assert!(aws_spec.contains("fips"), "aws-lc-rs must enable fips feature: {aws_spec}");
    let rustls_spec = deps
        .iter()
        .find(|(k, _)| *k == "rustls")
        .map(|(_, v)| *v)
        .expect("fips mode must include rustls");
    assert!(rustls_spec.contains("fips"), "rustls must enable fips feature: {rustls_spec}");
    let tokio_rustls_spec = deps
        .iter()
        .find(|(k, _)| *k == "tokio-rustls")
        .map(|(_, v)| *v)
        .expect("fips mode must include tokio-rustls");
    assert!(!tokio_rustls_spec.contains("tls12") && !tokio_rustls_spec.contains("ring"));
    for (name, spec) in &deps {
        assert_ne!(*name, "ring", "fips deps must not include ring crate");
        assert!(!spec.contains("ring"), "fips dep {name} must not enable ring feature: {spec}");
    }

    let src = emit_http_client_rs_with_fips(true);
    assert!(src.contains("aws_lc_rs::default_provider()"));
    assert!(src.contains("TLS13_AES_256_GCM_SHA384"));
    assert!(!src.contains("ring::default_provider"));
    assert!(!src.contains("#[allow(deprecated)]"));
    assert!(
        r2r_core::fips::scan_rust_source_for_banned_algos(&src).is_empty(),
        "fips http_client.rs must have zero banned algo scan hits"
    );
}