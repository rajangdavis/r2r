use r2r_tower::{
    axum_layers_needs_ring, compile, emit_axum_layers_rs, emit_axum_rack_defaults_fn, LayerKind,
    TowerLayerSpec,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn rack_random_token_and_csrf_primitives_compile_and_behave_securely() {
    let mut opts = BTreeMap::new();
    opts.insert("session_cookie".to_string(), "_sid".to_string());
    let mut rack_code = String::new();
    emit_axum_rack_defaults_fn(
        &mut rack_code,
        &TowerLayerSpec { kind: LayerKind::RackDefaults, line: 1, options: opts },
    );
    let tok_start = rack_code.find("fn r2r_random_token(").expect("r2r_random_token emitted");
    let tok_end = rack_code.find("async fn r2r_rack_defaults(").expect("r2r_rack_defaults emitted");
    let random_token_fn = &rack_code[tok_start..tok_end];
    assert!(random_token_fn.contains("SystemRandom"));
    assert!(random_token_fn.contains("Zeroizing"));
    assert!(!random_token_fn.contains("/dev/urandom"));
    assert!(!random_token_fn.contains("DefaultHasher"));

    let csrf_ir = compile(
        "csrf_sec.rbst",
        r##"middleware "sec" do use_layer :csrf end"##,
    )
    .unwrap();
    assert!(axum_layers_needs_ring(&csrf_ir.layers));
    let csrf_code = emit_axum_layers_rs(&csrf_ir.layers, false);
    assert!(csrf_code.contains("subtle::ConstantTimeEq"));
    assert!(csrf_code.contains("zeroize::Zeroizing"));
    assert!(!csrf_code.contains("black_box(diff)"));

    let env_start = csrf_code.find("pub const CSRF_SECRET_ENV").expect("CSRF_SECRET_ENV");
    let env_end = csrf_code[env_start..].find('\n').map(|i| env_start + i + 1).unwrap();
    let csrf_env_const = &csrf_code[env_start..env_end];

    let key_start = csrf_code.find("static CSRF_KEY:").expect("CSRF_KEY");
    let key_end = csrf_code.find("fn extract_csrf_cookie(").expect("extract_csrf_cookie");
    let csrf_key_fns = &csrf_code[key_start..key_end];

    let ct_start = csrf_code.find("fn ct_eq(").expect("ct_eq");
    let ct_end = csrf_code.find("async fn apply_csrf(").expect("apply_csrf");
    let csrf_ct_gen_fns = &csrf_code[ct_start..ct_end];

    let main_rs = format!(
        r##"#![forbid(unsafe_code)]
#![allow(dead_code)]
{csrf_env_const}
{random_token_fn}
{csrf_key_fns}
{csrf_ct_gen_fns}
fn main() {{
    let t1 = r2r_random_token();
    let t2 = r2r_random_token();
    assert_eq!(t1.len(), 32);
    assert_eq!(t2.len(), 32);
    assert!(t1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert!(t2.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(t1, t2);

    assert!(ct_eq(b"abcdef", b"abcdef"));
    assert!(!ct_eq(b"abcdef", b"Xbcdef"));
    assert!(!ct_eq(b"abcdef", b"abcdeX"));
    assert!(!ct_eq(b"abcdef", b"abcde"));
    assert!(!ct_eq(b"abcde", b"abcdef"));
    assert!(ct_eq(b"", b""));
    assert!(!ct_eq(b"", b"a"));

    std::env::remove_var(CSRF_SECRET_ENV);
    assert!(init_csrf_key().is_err());
    assert!(init_csrf_key_from_bytes(b"too-short-31-bytes-0123456789ab").is_err());
    assert!(init_csrf_key_from_bytes(b"").is_err());
    init_csrf_key_from_bytes(b"0123456789abcdef0123456789abcdef").unwrap();

    let g1 = generate_csrf_token().expect("token 1");
    let g2 = generate_csrf_token().expect("token 2");
    assert_eq!(g1.len(), 43);
    assert_eq!(g2.len(), 43);
    assert!(g1.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    assert_ne!(g1, g2);
}}
"##
    );

    let dir = std::env::temp_dir().join(format!("r2r_ct2b_tower_sec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "ct2b_tower_security_oracle"
version = "0.1.0"
edition = "2021"

[dependencies]
ring = "0.17"
subtle = "2"
zeroize = "1"
base64 = "0.22"
"##;
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    std::fs::write(dir.join("src/main.rs"), main_rs).unwrap();

    let lock_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../r2r-axum/vetted/Cargo.lock");
    assert!(lock_path.exists(), "missing vetted Cargo.lock at {lock_path:?}");
    let lock_src = std::fs::read_to_string(&lock_path).unwrap();
    let adjusted = lock_src.replace("name = \"sokuryu-app\"", "name = \"ct2b_tower_security_oracle\"");
    std::fs::write(dir.join("Cargo.lock"), adjusted).unwrap();

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_ct2b_tower_sec_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_ct2b_tower_sec_shared"));
    let manifest = dir.join("Cargo.toml");
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.env("RUSTFLAGS", "-Dwarnings").arg("run");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(&manifest)
            .arg("--target-dir")
            .arg(&target_dir)
            .output()
            .unwrap()
    };
    let mut out = run(true);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if ["--offline", "no matching package named", "attempting to make an HTTP request", "failed to select a version", "cannot access the network"]
            .iter()
            .any(|p| stderr.contains(p))
        {
            out = run(false);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "ct2b tower security oracle failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
