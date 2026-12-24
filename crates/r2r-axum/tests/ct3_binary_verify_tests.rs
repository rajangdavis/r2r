//! Real `--release` LTO binary CT, anti-DSE, Valgrind, and 100% mutant-kill oracle (Target B).

use crate::common;
use r2r_axum::{compile, emit_files};
use r2r_core::r2r_laws::ct_verify::{
    disassemble_binary_demangled, disassemble_symbol, discover_ct_symbols,
    emit_binsec_target_b_ini, emit_valgrind_client_request_rs, extract_symbol_block,
    env_flag_enabled, find_objdump, find_valgrind, mutate_inject_ct_early_return,
    mutate_strip_zeroize_wipe, run_valgrind_ct, verify_anti_dse_zeroize, verify_branchless_ct,
    verify_consumer_binary, Arch, ConsumerBinaryCtOptions, CtBranchPolicy,
};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(label: &str) -> TempDir {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_ct3_{label}_{}_{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(dir)
}

const TARGET_B_SPEC: &str = r##"
application "ct3_target_b", version: "0.1.0" do
  set :rust, :none
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", secret: true
  cookies secret: :secret_key, format: :rails7
  use_layer :csrf
  use_layer :rack_defaults, security_headers: true

  auth do
    kernel :auth_core, over: :direct
    principal :user, id: :i64, claims: [:email]
    scope :read, bit: 0
    role :viewer, scopes: [:read]
    key_epoch current: 1, accept_previous: true, secret_env: "CT3_AUTH_SECRET"
  end

  credentials path: "config/credentials.yml.enc", key_env: "CT3_MASTER_KEY"
  webhook :hook_in, path: "/hooks/in", secret_env: "HOOK_SECRET"

  get "/health" do
    text "ok"
  end
end
"##;

fn build_target_b_bin_rs() -> String {
    let vg = emit_valgrind_client_request_rs();
    let body = r##"
#[no_mangle]
#[inline(never)]
pub extern "C" fn ct_target_b_auth_ct_eq(a: *const u8, b: *const u8, len: usize) -> u8 {
    let sa = unsafe { core::slice::from_raw_parts(a, len) };
    let sb = unsafe { core::slice::from_raw_parts(b, len) };
    ct3_target_b::auth_crypto::ct_eq(sa, sb) as u8
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn ct_target_b_csrf_ct_eq(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> u8 {
    let sa = unsafe { core::slice::from_raw_parts(a, a_len) };
    let sb = unsafe { core::slice::from_raw_parts(b, b_len) };
    ct3_target_b::layers::ct_eq(sa, sb) as u8
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn ct_target_b_hex_decode_32(hex: *const u8, out: *mut u8) -> u8 {
    let raw = unsafe { core::slice::from_raw_parts(hex, 64) };
    let (decoded, ok) = ct3_target_b::rails_crypto::hex_decode_fixed_bytes::<32>(raw);
    unsafe {
        core::ptr::copy_nonoverlapping(decoded.as_ptr(), out, 32);
    }
    ok
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn ct_target_b_credentials_drop(ptr: *mut u8) {
    unsafe {
        core::ptr::drop_in_place(ptr.cast::<ct3_target_b::credentials::CredentialsStore>());
    }
}

fn main() {
    let eq_only = std::env::args().any(|arg| arg == "--mode=eq-only");
    let hex_only = std::env::args().any(|arg| arg == "--mode=hex-only");
    let tweak = if std::env::args().len() > 100 { 0x11u8 } else { 0u8 };
    let mut a = std::hint::black_box([0x5au8 ^ tweak; 32]);
    let mut b = std::hint::black_box([0x5au8 ^ tweak; 32]);
    let mut c = std::hint::black_box([0x5au8 ^ tweak; 32]);
    c[29] ^= 0x02;
    let len = std::hint::black_box(32usize);

    if !hex_only {
        valgrind_ct::make_mem_undefined(a.as_ptr(), 32);
        valgrind_ct::make_mem_undefined(b.as_ptr(), 32);
        valgrind_ct::make_mem_undefined(c.as_ptr(), 32);
        let eq_fn: extern "C" fn(*const u8, *const u8, usize) -> u8 = std::hint::black_box(ct_target_b_auth_ct_eq);
        let eq1 = eq_fn(std::hint::black_box(a.as_ptr()), std::hint::black_box(b.as_ptr()), len);
        let eq2 = eq_fn(std::hint::black_box(a.as_ptr()), std::hint::black_box(c.as_ptr()), len);
        valgrind_ct::make_mem_defined(a.as_ptr(), 32);
        valgrind_ct::make_mem_defined(b.as_ptr(), 32);
        valgrind_ct::make_mem_defined(c.as_ptr(), 32);
        valgrind_ct::make_mem_defined(&eq1 as *const u8, 1);
        valgrind_ct::make_mem_defined(&eq2 as *const u8, 1);
        assert_eq!(eq1, 1);
        assert_eq!(eq2, 0);
        if eq_only { return; }

        valgrind_ct::make_mem_undefined(a.as_ptr(), 32);
        valgrind_ct::make_mem_undefined(b.as_ptr(), 32);
        valgrind_ct::make_mem_undefined(c.as_ptr(), 32);
        let csrf_fn: extern "C" fn(*const u8, usize, *const u8, usize) -> u8 = std::hint::black_box(ct_target_b_csrf_ct_eq);
        let ceq1 = csrf_fn(std::hint::black_box(a.as_ptr()), len, std::hint::black_box(b.as_ptr()), std::hint::black_box(32usize));
        let ceq2 = csrf_fn(std::hint::black_box(a.as_ptr()), len, std::hint::black_box(c.as_ptr()), std::hint::black_box(32usize));
        valgrind_ct::make_mem_defined(a.as_ptr(), 32);
        valgrind_ct::make_mem_defined(b.as_ptr(), 32);
        valgrind_ct::make_mem_defined(c.as_ptr(), 32);
        valgrind_ct::make_mem_defined(&ceq1 as *const u8, 1);
        valgrind_ct::make_mem_defined(&ceq2 as *const u8, 1);
        assert_eq!(ceq1, 1);
        assert_eq!(ceq2, 0);
    }

    let expected = std::hint::black_box([0x5au8 ^ tweak; 32]);
    let mut hex_buf = [0u8; 64];
    let hex_digits = b"0123456789abcdef";
    for i in 0..32 {
        hex_buf[i * 2] = hex_digits[(expected[i] >> 4) as usize];
        hex_buf[i * 2 + 1] = hex_digits[(expected[i] & 0x0f) as usize];
    }
    let hex = std::hint::black_box(hex_buf);
    let mut bad_hex = std::hint::black_box(hex_buf);
    bad_hex[31] = std::hint::black_box(b'z');
    let hex_fn: extern "C" fn(*const u8, *mut u8) -> u8 = std::hint::black_box(ct_target_b_hex_decode_32);

    let mut dec_out = [0u8; 32];
    valgrind_ct::make_mem_undefined(hex.as_ptr(), 64);
    let dec_ok = hex_fn(std::hint::black_box(hex.as_ptr()), std::hint::black_box(dec_out.as_mut_ptr()));
    valgrind_ct::make_mem_defined(hex.as_ptr(), 64);
    valgrind_ct::make_mem_defined(&dec_ok as *const u8, 1);
    valgrind_ct::make_mem_defined(dec_out.as_ptr(), 32);
    assert_eq!(dec_ok, 1);
    assert_eq!(dec_out, expected);

    let mut bad_out = [0xffu8; 32];
    valgrind_ct::make_mem_undefined(bad_hex.as_ptr(), 64);
    let bad_ok = hex_fn(std::hint::black_box(bad_hex.as_ptr()), std::hint::black_box(bad_out.as_mut_ptr()));
    valgrind_ct::make_mem_defined(bad_hex.as_ptr(), 64);
    valgrind_ct::make_mem_defined(&bad_ok as *const u8, 1);
    valgrind_ct::make_mem_defined(bad_out.as_ptr(), 32);
    assert_eq!(bad_ok, 0);
    assert_eq!(bad_out, [0u8; 32]);
    if hex_only { return; }

    let mut store = std::mem::ManuallyDrop::new(ct3_target_b::credentials::CredentialsStore::from_yaml(
        "stripe:
  api_key: sk_live_ct3_secret_value_0123456789
",
    ));
    assert_eq!(store.fetch("stripe.api_key"), Some("sk_live_ct3_secret_value_0123456789"));
    let store_ptr: *mut ct3_target_b::credentials::CredentialsStore = &mut *store;
    let drop_fn: extern "C" fn(*mut u8) = std::hint::black_box(ct_target_b_credentials_drop);
    drop_fn(std::hint::black_box(store_ptr.cast::<u8>()));

    let wh_secret = std::hint::black_box(*b"whsec_ct3_0123456789abcdef0123456789");
    let wh_body = std::hint::black_box(*b"payload-ok");
    valgrind_ct::make_mem_undefined(wh_secret.as_ptr(), wh_secret.len());
    valgrind_ct::make_mem_undefined(wh_body.as_ptr(), wh_body.len());
    let wh_secret_str = unsafe { core::str::from_utf8_unchecked(&wh_secret) };
    let sig_hex = ct3_target_b::webhooks::compute_signature_hex(
        std::hint::black_box(wh_secret_str),
        1_700_000_000,
        std::hint::black_box(&wh_body),
    );
    valgrind_ct::make_mem_defined(wh_secret.as_ptr(), wh_secret.len());
    valgrind_ct::make_mem_defined(wh_body.as_ptr(), wh_body.len());
    valgrind_ct::make_mem_defined(sig_hex.as_ptr(), sig_hex.len());
    let ts = ct3_target_b::webhooks::verify_signature(wh_secret_str, "1700000000", &sig_hex, &wh_body, 1_700_000_010, 300).expect("webhook sig");
    assert_eq!(ts, 1_700_000_000);

    let auth_secret = std::hint::black_box(*b"0123456789abcdef0123456789abcdef0123456789abcdef");
    valgrind_ct::make_mem_undefined(auth_secret.as_ptr(), auth_secret.len());
    ct3_target_b::auth::init_auth_from_bytes(std::hint::black_box(&auth_secret)).expect("init auth");
    let claims = ct3_target_b::auth::SokuryuTokenClaims {
        sub: "user:42".to_string(),
        role: "viewer".to_string(),
        scopes: 1,
        pack: None,
        epoch: 1,
        jti: "jti-ct3-1".to_string(),
        exp: 4_102_444_800,
    };
    let token = ct3_target_b::auth::mint_sokuryu_token(&claims).expect("mint token");
    valgrind_ct::make_mem_defined(auth_secret.as_ptr(), auth_secret.len());
    valgrind_ct::make_mem_defined(token.as_ptr(), token.len());
    ct3_target_b::auth::init_auth_from_bytes(&auth_secret).expect("re-init defined auth secret");
    let verified = ct3_target_b::auth::verify_sokuryu_token(&token).expect("verify token");
    assert_eq!(verified.sub, "user:42");
    for len in 0..=65usize {
        let buf: Vec<u8> = (0..len).map(|i| ((i * 37 + len * 13) & 0xff) as u8).collect();
        let got = ct3_target_b::auth::ct_base64url_encode(&buf);
        let expected_b64 = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &buf);
        assert_eq!(got, expected_b64, "ct_base64url_encode parity mismatch at len {len}");
    }
    let all_bytes: Vec<u8> = (0..=255u8).collect();
    assert_eq!(
        ct3_target_b::auth::ct_base64url_encode(&all_bytes),
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &all_bytes),
        "ct_base64url_encode parity mismatch on 0..=255"
    );
    let _ = (&mut a, &mut b, &mut c);
}
"##;
    format!("mod valgrind_ct {{
{vg}
}}

{body}
")
}

#[test]
fn target_b_release_lto_ct_anti_dse_valgrind_and_100pct_mutant_kill() {
    let ir = compile("ct3_target_b.rbst", TARGET_B_SPEC).expect("target_b spec compiles");
    let files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "Cargo.lock must be pinned");
    assert!(files.contains_key("src/auth_crypto.rs"));
    assert!(files.contains_key("src/rails_crypto.rs"));
    assert!(files.contains_key("src/credentials.rs"));
    assert!(files.contains_key("src/webhooks.rs"));

    let dir = make_temp_dir("target_b");
    for (rel, content) in &files {
        let full = dir.0.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(&full, content).expect("write emitted file");
    }

    let mut cargo_toml = files["Cargo.toml"].clone();
    let rel_needle = "[profile.release]
lto = \"fat\"
codegen-units = 1";
    assert!(cargo_toml.contains(rel_needle), "expected profile.release in emitted Cargo.toml");
    cargo_toml = cargo_toml.replacen(
        rel_needle,
        "[profile.release]
lto = \"thin\"
codegen-units = 1
opt-level = 3
debug = \"line-tables-only\"
strip = false",
        1,
    );
    cargo_toml.push_str("
[[bin]]
name = \"target_b\"
path = \"src/bin/target_b.rs\"
");
    std::fs::write(dir.0.join("Cargo.toml"), &cargo_toml).expect("write Cargo.toml");

    let lib_rs = [
        "#![allow(dead_code, unused_imports)]",
        "pub mod auth;",
        "pub mod auth_crypto;",
        "pub mod credentials;",
        "pub mod layers;",
        "pub mod rails_crypto;",
        "pub mod web_runtime;",
        "pub mod webhooks;",
    ]
    .join("
");
    std::fs::write(dir.0.join("src/lib.rs"), format!("{lib_rs}
")).expect("write src/lib.rs");

    let clean_rails_crypto = files["src/rails_crypto.rs"]
        .replacen(
            "fn hex_decode_fixed_bytes<const N: usize>",
            "pub fn hex_decode_fixed_bytes<const N: usize>",
            1,
        )
        .replacen(
            "fn hex_decode_fixed<const N: usize>",
            "pub fn hex_decode_fixed<const N: usize>",
            1,
        );
    assert!(clean_rails_crypto.contains("pub fn hex_decode_fixed_bytes<const N: usize>"));
    assert!(clean_rails_crypto.contains("pub fn hex_decode_fixed<const N: usize>"));
    std::fs::write(dir.0.join("src/rails_crypto.rs"), &clean_rails_crypto).expect("write src/rails_crypto.rs");

    let clean_layers = files["src/layers.rs"].replacen(
        "fn ct_eq(a: &[u8], b: &[u8]) -> bool {",
        "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {",
        1,
    );
    assert!(clean_layers.contains("pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {"));
    std::fs::write(dir.0.join("src/layers.rs"), &clean_layers).expect("write src/layers.rs");

    let clean_creds = files["src/credentials.rs"].replacen(
        "impl Drop for CredentialsStore {\n    fn drop(&mut self) {",
        "impl Drop for CredentialsStore {\n    #[inline(always)]\n    fn drop(&mut self) {",
        1,
    );
    assert!(clean_creds.contains("#[inline(always)]\n    fn drop(&mut self)"));
    std::fs::write(dir.0.join("src/credentials.rs"), &clean_creds).expect("write src/credentials.rs");

    std::fs::create_dir_all(dir.0.join("src/bin")).expect("mkdir src/bin");
    std::fs::write(dir.0.join("src/bin/target_b.rs"), build_target_b_bin_rs()).expect("write target_b.rs");

    let target_dir = common::shared_emitted_target_dir();
    let manifest = dir.0.join("Cargo.toml");
    let out = common::run_cargo_offline_first(
        &["build", "--release", "--locked", "--bin", "target_b"],
        &manifest,
        Some(&target_dir),
        true,
    );
    assert!(
        out.status.success(),
        "target_b release LTO build failed:
stdout:
{}
stderr:
{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let bin_path = target_dir.join("release/target_b");
    assert!(bin_path.is_file(), "expected compiled binary at {}", bin_path.display());
    let direct_run = Command::new(&bin_path).output().expect("run target_b");
    assert!(
        direct_run.status.success(),
        "target_b direct run failed:
stdout:
{}
stderr:
{}",
        String::from_utf8_lossy(&direct_run.stdout),
        String::from_utf8_lossy(&direct_run.stderr)
    );

    let ini_auth = emit_binsec_target_b_ini("ct_target_b_auth_ct_eq", 32);
    let ini_csrf = emit_binsec_target_b_ini("ct_target_b_csrf_ct_eq", 32);
    let ini_hex = emit_binsec_target_b_ini("ct_target_b_hex_decode_32", 64);
    assert!(ini_auth.contains("starting from <ct_target_b_auth_ct_eq>"));
    assert!(ini_csrf.contains("starting from <ct_target_b_csrf_ct_eq>"));
    assert!(ini_hex.contains("starting from <ct_target_b_hex_decode_32>"));
    assert!(!ini_hex.contains("@[0x0010_1000"));
    if let Ok(art_dir) = std::env::var("R2R_CT_ARTIFACT_DIR") {
        let trimmed = art_dir.trim();
        if !trimmed.is_empty() {
            let art_path = std::path::Path::new(trimmed);
            std::fs::create_dir_all(art_path).expect("create R2R_CT_ARTIFACT_DIR");
            std::fs::copy(&bin_path, art_path.join("target_b_elf")).expect("copy target_b_elf");
            std::fs::write(art_path.join("target_b_auth_ct_eq.ini"), &ini_auth).expect("write target_b_auth_ct_eq.ini");
            std::fs::write(art_path.join("target_b_csrf_ct_eq.ini"), &ini_csrf).expect("write target_b_csrf_ct_eq.ini");
            std::fs::write(art_path.join("target_b_hex_decode_32.ini"), &ini_hex).expect("write target_b_hex_decode_32.ini");
        }
    }

    let has_objdump = find_objdump().is_some();
    if !has_objdump && env_flag_enabled("R2R_REQUIRE_OBJDUMP") {
        panic!("R2R_REQUIRE_OBJDUMP is enabled but no objdump binary was found");
    }
    let has_valgrind = find_valgrind().is_some();
    if !has_valgrind && env_flag_enabled("R2R_REQUIRE_VALGRIND") {
        panic!("R2R_REQUIRE_VALGRIND is enabled but no valgrind binary was found");
    }

    if has_objdump {
        let arch = Arch::host().expect("supported host arch");
        let receipt = verify_consumer_binary(&bin_path, &ConsumerBinaryCtOptions::default())
            .unwrap_or_else(|e| panic!("clean target_b verify_consumer_binary failed: {e}"));
        assert!(receipt.verify_self_digest().is_ok(), "receipt self-digest must verify");
        assert!(receipt.all_ct_passed, "clean target_b must pass CT checks");
        assert!(
            receipt.ct_reports.iter().any(|r| r.symbol.ends_with("::ct_eq") || r.symbol.contains("::ct_eq::")),
            "expected ct_eq in ct_reports: {:?}",
            receipt.ct_reports
        );
        assert!(
            receipt.ct_reports.iter().any(|r| r.symbol.contains("hex_decode_fixed_bytes")),
            "expected hex_decode_fixed_bytes in ct_reports: {:?}",
            receipt.ct_reports
        );

        let eq_policy = CtBranchPolicy { max_forward_cond_branches: 2, max_backward_cond_branches: 2, forbid_cond_branch_inside_loop: true };
        let csrf_dis = disassemble_symbol(&bin_path, "ct_target_b_csrf_ct_eq").expect("disasm ct_target_b_csrf_ct_eq");
        verify_branchless_ct(&csrf_dis, "ct_target_b_csrf_ct_eq", arch, eq_policy)
            .unwrap_or_else(|e| panic!("ct_target_b_csrf_ct_eq CT check failed: {e}\n{csrf_dis}"));

        let drop_dis = disassemble_symbol(&bin_path, "ct_target_b_credentials_drop").expect("disasm ct_target_b_credentials_drop");
        verify_anti_dse_zeroize(&drop_dis, "ct_target_b_credentials_drop", arch)
            .unwrap_or_else(|e| panic!("ct_target_b_credentials_drop anti-DSE check failed: {e}\n{drop_dis}"));

        let full_dis = disassemble_binary_demangled(&bin_path).expect("disasm target_b");
        let zero_branch_policy = CtBranchPolicy { max_forward_cond_branches: 0, max_backward_cond_branches: 0, forbid_cond_branch_inside_loop: true };
        let prim_syms = discover_ct_symbols(&full_dis, &["webhooks::hex_nib_byte".to_string(), "auth::ct_b64url_byte".to_string()])
            .expect("discover hex_nib_byte and ct_b64url_byte in target_b");
        assert_eq!(prim_syms.len(), 2, "expected both hex_nib_byte and ct_b64url_byte symbols: {prim_syms:?}");
        for sym in &prim_syms {
            let block = extract_symbol_block(&full_dis, &sym.full_name).expect("extract primitive disasm");
            verify_branchless_ct(&block, &sym.full_name, arch, zero_branch_policy)
                .unwrap_or_else(|e| panic!("{} CT branchless check failed: {e}\n{block}", sym.full_name));
            for line in block.lines().skip(1) {
                let low = line.to_ascii_lowercase();
                assert!(!low.contains("cmov") && !low.contains("csel"), "{} synthesized cmov/csel: {line}\n{block}", sym.full_name);
            }
        }
        let enc_syms = discover_ct_symbols(&full_dis, &["webhooks::to_hex".to_string(), "auth::ct_base64url_encode".to_string()])
            .expect("discover to_hex and ct_base64url_encode in target_b");
        assert_eq!(enc_syms.len(), 2, "expected both to_hex and ct_base64url_encode symbols: {enc_syms:?}");
        for sym in &enc_syms {
            let block = extract_symbol_block(&full_dis, &sym.full_name).expect("extract encoder disasm");
            assert!(!block.to_ascii_lowercase().contains("encode_utf8"), "{} kept String::push UTF-8 branch:\n{block}", sym.full_name);
            for line in block.lines().skip(1) {
                let low = line.to_ascii_lowercase();
                assert!(!low.contains("cmov") && !low.contains("csel"), "{} synthesized cmov/csel: {line}\n{block}", sym.full_name);
            }
        }
    }

    if has_valgrind {
        run_valgrind_ct(&bin_path, &[]).expect("clean target_b must pass Valgrind CT-Grind");
    }

    let clean_auth_crypto = files["src/auth_crypto.rs"].clone();
    let m1_auth = mutate_inject_ct_early_return(
        &clean_auth_crypto,
        "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    if a.len() != b.len() {
        let _ = a.ct_eq(a);
        return false;
    }
    bool::from(a.ct_eq(b))
}",
        "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}",
    )
    .expect("inject Target B Mutant 1");
    std::fs::write(dir.0.join("src/auth_crypto.rs"), &m1_auth).expect("write Mutant 1 auth_crypto.rs");
    let m1_build = common::run_cargo_offline_first(&["build", "--release", "--locked", "--bin", "target_b"], &manifest, Some(&target_dir), true);
    assert!(m1_build.status.success(), "Target B Mutant 1 build failed:
{}", String::from_utf8_lossy(&m1_build.stderr));
    let m1_run = Command::new(&bin_path).args(["--mode=eq-only"]).output().expect("run Target B Mutant 1");
    assert!(m1_run.status.success(), "Target B Mutant 1 functional run should pass");
    if has_objdump {
        assert!(
            verify_consumer_binary(&bin_path, &ConsumerBinaryCtOptions::default()).is_err(),
            "Target B Mutant 1 must be killed by verify_consumer_binary"
        );
    }
    if has_valgrind {
        assert!(
            run_valgrind_ct(&bin_path, &["--mode=eq-only"]).is_err(),
            "Target B Mutant 1 must be killed by Valgrind CT-Grind"
        );
    }
    std::fs::write(dir.0.join("src/auth_crypto.rs"), &clean_auth_crypto).expect("restore auth_crypto.rs");

    let m2_creds = mutate_strip_zeroize_wipe(
        &clean_creds,
        "impl Drop for CredentialsStore {
    #[inline(always)]
    fn drop(&mut self) {
        for v in self.entries.values_mut() {
            zeroize::Zeroize::zeroize(v);
        }
    }
}",
        "impl Drop for CredentialsStore {
    fn drop(&mut self) {
        let _ = self;
    }
}",
    )
    .expect("inject Target B Mutant 2");
    std::fs::write(dir.0.join("src/credentials.rs"), &m2_creds).expect("write Mutant 2 credentials.rs");
    let m2_build = common::run_cargo_offline_first(&["build", "--release", "--locked", "--bin", "target_b"], &manifest, Some(&target_dir), true);
    assert!(m2_build.status.success(), "Target B Mutant 2 build failed:
{}", String::from_utf8_lossy(&m2_build.stderr));
    if has_objdump {
        let arch = Arch::host().expect("supported host arch");
        let m2_dis = disassemble_symbol(&bin_path, "ct_target_b_credentials_drop").expect("disasm Target B Mutant 2");
        assert!(
            verify_anti_dse_zeroize(&m2_dis, "ct_target_b_credentials_drop", arch).is_err(),
            "Target B Mutant 2 must be killed by verify_anti_dse_zeroize:
{m2_dis}"
        );
    }
    std::fs::write(dir.0.join("src/credentials.rs"), &clean_creds).expect("restore credentials.rs");

    let m3_rails = mutate_inject_ct_early_return(
        &clean_rails_crypto,
        "        let (hi, ok_hi) = hex_nibble_ct(bytes[i * 2]);\n        let (lo, ok_lo) = hex_nibble_ct(bytes[i * 2 + 1]);\n        valid &= ok_hi & ok_lo;",
        "        let (hi, ok_hi) = hex_nibble_ct(bytes[i * 2]);\n        let (lo, ok_lo) = hex_nibble_ct(bytes[i * 2 + 1]);\n        if ok_hi == 0 || ok_lo == 0 { return ([0u8; N], 0); }\n        valid &= ok_hi & ok_lo;",
    )
    .expect("inject Target B Mutant 3");
    std::fs::write(dir.0.join("src/rails_crypto.rs"), &m3_rails).expect("write Mutant 3 rails_crypto.rs");
    let m3_build = common::run_cargo_offline_first(&["build", "--release", "--locked", "--bin", "target_b"], &manifest, Some(&target_dir), true);
    assert!(m3_build.status.success(), "Target B Mutant 3 build failed:\n{}", String::from_utf8_lossy(&m3_build.stderr));
    let m3_run = Command::new(&bin_path).args(["--mode=hex-only"]).output().expect("run Target B Mutant 3");
    assert!(m3_run.status.success(), "Target B Mutant 3 functional run should pass");
    if has_objdump {
        assert!(
            verify_consumer_binary(&bin_path, &ConsumerBinaryCtOptions::default()).is_err(),
            "Target B Mutant 3 must be killed by verify_consumer_binary"
        );
    }
    if has_valgrind {
        assert!(
            run_valgrind_ct(&bin_path, &["--mode=hex-only"]).is_err(),
            "Target B Mutant 3 must be killed by Valgrind CT-Grind"
        );
    }
    std::fs::write(dir.0.join("src/rails_crypto.rs"), &clean_rails_crypto).expect("restore rails_crypto.rs");
}
