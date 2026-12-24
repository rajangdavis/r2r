//! Real `--release` LTO binary CT, anti-DSE, Valgrind, Binsec, and 100% mutant-kill oracle (Target A).

use r2r_core::r2r_laws::ct_verify::{
    disassemble_symbol, emit_binsec_target_a_ini, emit_valgrind_client_request_rs,
    env_flag_enabled, find_objdump, find_valgrind, mutate_inject_ct_early_return,
    mutate_strip_zeroize_wipe, run_valgrind_ct, verify_anti_dse_zeroize, verify_branchless_ct,
    verify_consumer_binary, Arch, ConsumerBinaryCtOptions, CtBranchPolicy,
};
use r2r_core::Domain;
use r2r_zero_dsl::ZeroCoreDomain;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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
    let dir = std::env::temp_dir().join(format!("r2r_zero_ct3_{label}_{}_{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(dir)
}

const SOKURYU_AUTH_CT3_SPEC: &str = r#"
core "sokuryu_auth", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :hash_abc, returns: :bytes32 do
    param :msg, :bytes3
    body do |msg|
      Crypto.sha256(msg)
    end
  end

  fn :verify_hmac, returns: :bool do
    param :key, bytes: 20
    param :msg, bytes: 8
    param :expected, :bytes32
    body do |key, msg, expected|
      tag = Crypto.hmac_sha256(key, msg)
      Crypto.ct_eq(tag, expected)
    end
  end
end
"#;

const TARGET_A_LOCK: &str = r#"version = 4

[[package]]
name = "r2r-zero"
version = "{{R2R_ZERO_VERSION}}"

[[package]]
name = "sokuryu_auth"
version = "0.1.0"
dependencies = [
 "r2r-zero",
 "subtle",
 "zeroize",
]

[[package]]
name = "subtle"
version = "2.6.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292"

[[package]]
name = "zeroize"
version = "1.9.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa"
"#;

fn shared_target_a_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| {
            let p = PathBuf::from(d);
            let abs = if p.is_absolute() {
                p
            } else {
                std::env::current_dir().map(|cwd| cwd.join(&p)).unwrap_or(p)
            };
            abs.join("ct3_target_a_shared")
        })
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_ct3_target_a_shared"))
}

fn run_cargo_release_locked(manifest_path: &Path, target_dir: &Path) -> Output {
    let run = |offline: bool| -> Output {
        let mut cmd = Command::new("cargo");
        cmd.args(["build", "--release", "--locked", "--bin", "target_a"]);
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(manifest_path)
            .env("CARGO_TARGET_DIR", target_dir)
            .env("RUSTFLAGS", "-Dwarnings");
        cmd.output().expect("invoke cargo build")
    };
    let out = run(true);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline")
            || err.contains("no matching package named")
            || err.contains("attempting to make an HTTP request")
            || err.contains("cannot access the network")
        {
            return run(false);
        }
    }
    out
}

fn build_target_a_bin_rs() -> String {
    let vg = emit_valgrind_client_request_rs();
    let body = r##"
#[no_mangle]
#[inline(never)]
pub extern "C" fn ct_target_a_eq_32(a: *const u8, b: *const u8) -> u8 {
    let xa: &[u8; 32] = unsafe { &*(a as *const [u8; 32]) };
    let xb: &[u8; 32] = unsafe { &*(b as *const [u8; 32]) };
    sokuryu_auth::__r2r_crypto::ct_eq_32(xa, xb) as u8
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn ct_target_a_eq_slice(a: *const u8, b: *const u8, len: usize) -> u8 {
    let sa = unsafe { core::slice::from_raw_parts(a, len) };
    let sb = unsafe { core::slice::from_raw_parts(b, len) };
    sokuryu_auth::__r2r_crypto::ct_eq(sa, sb) as u8
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn ct_target_a_format_hex32(src: *const u8, out: *mut u8) {
    let digest: &[u8; 32] = unsafe { &*(src as *const [u8; 32]) };
    let hex = r2r_zero::format_hex32(digest);
    unsafe {
        core::ptr::copy_nonoverlapping(hex.as_ptr(), out, 64);
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn ct_target_a_scrub_32(buf: *mut u8) {
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, 32) };
    sokuryu_auth::__r2r_crypto::scrub_bytes(slice);
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn ct_target_a_sha256_drop(seed: *const u8) {
    let s = unsafe { core::slice::from_raw_parts(seed, 32) };
    let mut h = sokuryu_auth::__r2r_crypto::Sha256::new();
    h.update(s);
    let _ = core::hint::black_box(&mut h);
    drop(h);
}

fn main() {
    let eq_only = std::env::args().any(|arg| arg == "--mode=eq-only");
    let tweak = if std::env::args().len() > 100 { 0x55u8 } else { 0u8 };
    let mut a = std::hint::black_box([0x42u8 ^ tweak; 32]);
    let mut b = std::hint::black_box([0x42u8 ^ tweak; 32]);
    let mut c = std::hint::black_box([0x42u8 ^ tweak; 32]);
    c[17] ^= 0x01;

    valgrind_ct::make_mem_undefined(a.as_ptr(), 32);
    valgrind_ct::make_mem_undefined(b.as_ptr(), 32);
    valgrind_ct::make_mem_undefined(c.as_ptr(), 32);
    let eq32_fn: extern "C" fn(*const u8, *const u8) -> u8 = std::hint::black_box(ct_target_a_eq_32);
    let eq1 = eq32_fn(std::hint::black_box(a.as_ptr()), std::hint::black_box(b.as_ptr()));
    let eq2 = eq32_fn(std::hint::black_box(a.as_ptr()), std::hint::black_box(c.as_ptr()));
    valgrind_ct::make_mem_defined(a.as_ptr(), 32);
    valgrind_ct::make_mem_defined(b.as_ptr(), 32);
    valgrind_ct::make_mem_defined(c.as_ptr(), 32);
    valgrind_ct::make_mem_defined(&eq1 as *const u8, 1);
    valgrind_ct::make_mem_defined(&eq2 as *const u8, 1);
    assert_eq!(eq1, 1);
    assert_eq!(eq2, 0);

    if eq_only {
        return;
    }

    let len = std::hint::black_box(32usize);
    valgrind_ct::make_mem_undefined(a.as_ptr(), 32);
    valgrind_ct::make_mem_undefined(b.as_ptr(), 32);
    valgrind_ct::make_mem_undefined(c.as_ptr(), 32);
    let seq1 = ct_target_a_eq_slice(std::hint::black_box(a.as_ptr()), std::hint::black_box(b.as_ptr()), len);
    let seq2 = ct_target_a_eq_slice(std::hint::black_box(a.as_ptr()), std::hint::black_box(c.as_ptr()), len);
    valgrind_ct::make_mem_defined(a.as_ptr(), 32);
    valgrind_ct::make_mem_defined(b.as_ptr(), 32);
    valgrind_ct::make_mem_defined(c.as_ptr(), 32);
    valgrind_ct::make_mem_defined(&seq1 as *const u8, 1);
    valgrind_ct::make_mem_defined(&seq2 as *const u8, 1);
    assert_eq!(seq1, 1);
    assert_eq!(seq2, 0);

    let mut hex_out = [0u8; 64];
    valgrind_ct::make_mem_undefined(a.as_ptr(), 32);
    ct_target_a_format_hex32(std::hint::black_box(a.as_ptr()), std::hint::black_box(hex_out.as_mut_ptr()));
    valgrind_ct::make_mem_defined(a.as_ptr(), 32);
    valgrind_ct::make_mem_defined(hex_out.as_ptr(), 64);
    assert_eq!(&hex_out, b"4242424242424242424242424242424242424242424242424242424242424242");

    let mut secret_buf = std::hint::black_box([0xa5u8; 32]);
    let scrub_fn: extern "C" fn(*mut u8) = std::hint::black_box(ct_target_a_scrub_32);
    scrub_fn(std::hint::black_box(secret_buf.as_mut_ptr()));
    assert_eq!(std::hint::black_box(secret_buf), [0u8; 32]);

    let seed = std::hint::black_box([0x3cu8; 32]);
    let sha_drop_fn: extern "C" fn(*const u8) = std::hint::black_box(ct_target_a_sha256_drop);
    sha_drop_fn(std::hint::black_box(seed.as_ptr()));

    let hmac_key = std::hint::black_box([0x0bu8 ^ tweak; 20]);
    let hmac_msg = std::hint::black_box(*b"Hi There");
    let hmac_expected = sokuryu_auth::__r2r_crypto::hmac_sha256(&hmac_key, &hmac_msg);
    valgrind_ct::make_mem_undefined(hmac_key.as_ptr(), hmac_key.len());
    valgrind_ct::make_mem_undefined(hmac_msg.as_ptr(), hmac_msg.len());
    valgrind_ct::make_mem_undefined(hmac_expected.as_ptr(), hmac_expected.len());
    let hmac_ok = sokuryu_auth::verify_hmac(
        std::hint::black_box(hmac_key),
        std::hint::black_box(hmac_msg),
        std::hint::black_box(hmac_expected),
    );
    valgrind_ct::make_mem_defined(hmac_key.as_ptr(), hmac_key.len());
    valgrind_ct::make_mem_defined(hmac_msg.as_ptr(), hmac_msg.len());
    valgrind_ct::make_mem_defined(hmac_expected.as_ptr(), hmac_expected.len());
    valgrind_ct::make_mem_defined(&hmac_ok as *const bool as *const u8, 1);
    assert!(hmac_ok);

    let mut abc = std::hint::black_box(*b"abc");
    abc[0] ^= tweak;
    valgrind_ct::make_mem_undefined(abc.as_ptr(), abc.len());
    let abc_digest = sokuryu_auth::hash_abc(std::hint::black_box(abc));
    valgrind_ct::make_mem_defined(abc.as_ptr(), abc.len());
    valgrind_ct::make_mem_defined(abc_digest.as_ptr(), abc_digest.len());
    if tweak == 0 {
        assert_eq!(
            abc_digest,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }
    let _ = (&mut a, &mut b, &mut c);
}
"##;
    format!("mod valgrind_ct {{
{vg}
}}

{body}
")
}

fn expose_crypto_internals_for_bin(lib_rs: &str) -> String {
    let out = lib_rs
        .replace("    fn scrub_bytes(buf: &mut [u8]) {", "    pub fn scrub_bytes(buf: &mut [u8]) {")
        .replace("    struct Sha256 {", "    pub struct Sha256 {")
        .replace("        const fn new() -> Self {", "        pub const fn new() -> Self {")
        .replace("        fn update(&mut self, mut data: &[u8]) {", "        pub fn update(&mut self, mut data: &[u8]) {");
    assert!(out.contains("pub fn scrub_bytes(buf: &mut [u8])"));
    assert!(out.contains("pub struct Sha256"));
    assert!(out.contains("#![no_std]"));
    assert!(out.contains("#![forbid(unsafe_code)]"));
    out
}

#[test]
fn target_a_release_lto_ct_anti_dse_valgrind_binsec_and_100pct_mutant_kill() {
    let files = ZeroCoreDomain
        .emit("sokuryu_auth.rbst", SOKURYU_AUTH_CT3_SPEC)
        .expect("ZeroCoreDomain emits sokuryu_auth");
    assert!(files["Cargo.toml"].contains("ct-barriers"));
    assert!(files["src/lib.rs"].contains("#![no_std]"));
    assert!(files["src/lib.rs"].contains("#![forbid(unsafe_code)]"));

    let dir = make_temp_dir("target_a");
    for (rel, content) in &files {
        let full = dir.0.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(&full, content).expect("write emitted file");
    }

    let r2r_zero_path = std::fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .join("r2r-zero"),
    )
    .expect("canonicalize r2r-zero");
    let mut cargo_toml = files["Cargo.toml"].clone();
    let dep_needle = "[dependencies]
";
    assert!(cargo_toml.contains(dep_needle));
    cargo_toml = cargo_toml.replacen(
        dep_needle,
        &format!("[dependencies]
r2r-zero = {{ path = \"{}\" }}
", r2r_zero_path.display()),
        1,
    );
    let rel_needle = "[profile.release]
overflow-checks = true
lto = true
panic = \"abort\"";
    assert!(cargo_toml.contains(rel_needle));
    cargo_toml = cargo_toml.replacen(
        rel_needle,
        "[profile.release]
overflow-checks = true
lto = true
panic = \"abort\"
opt-level = 3
codegen-units = 1
debug = \"line-tables-only\"
strip = false",
        1,
    );
    cargo_toml.push_str("
[[bin]]
name = \"target_a\"
path = \"src/bin/target_a.rs\"
");
    std::fs::write(dir.0.join("Cargo.toml"), &cargo_toml).expect("write Cargo.toml");
    let target_a_lock = TARGET_A_LOCK.replace("{{R2R_ZERO_VERSION}}", env!("CARGO_PKG_VERSION"));
    std::fs::write(dir.0.join("Cargo.lock"), target_a_lock).expect("write Cargo.lock");

    let clean_lib_rs = expose_crypto_internals_for_bin(&files["src/lib.rs"]);
    std::fs::write(dir.0.join("src/lib.rs"), &clean_lib_rs).expect("write src/lib.rs");
    std::fs::create_dir_all(dir.0.join("src/bin")).expect("mkdir src/bin");
    std::fs::write(dir.0.join("src/bin/target_a.rs"), build_target_a_bin_rs()).expect("write target_a.rs");

    let target_dir = shared_target_a_dir();
    let manifest = dir.0.join("Cargo.toml");
    let out = run_cargo_release_locked(&manifest, &target_dir);
    assert!(
        out.status.success(),
        "target_a release LTO build failed:
stdout:
{}
stderr:
{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let bin_path = target_dir.join("release/target_a");
    assert!(bin_path.is_file(), "expected compiled binary at {}", bin_path.display());
    let direct_run = Command::new(&bin_path).output().expect("run target_a");
    assert!(
        direct_run.status.success(),
        "target_a direct run failed:
stdout:
{}
stderr:
{}",
        String::from_utf8_lossy(&direct_run.stdout),
        String::from_utf8_lossy(&direct_run.stderr)
    );

    let ini_eq = emit_binsec_target_a_ini("ct_target_a_eq_32", 32);
    let ini_slice = emit_binsec_target_a_ini("ct_target_a_eq_slice", 32);
    let ini_hex = emit_binsec_target_a_ini("ct_target_a_format_hex32", 32);
    assert!(ini_eq.contains("starting from <ct_target_a_eq_32>"));
    assert!(ini_eq.contains("secret global @[0x0010_0000, 32], @[0x0010_1000, 32]"));
    assert!(ini_slice.contains("starting from <ct_target_a_eq_slice>"));
    assert!(ini_slice.contains("secret global @[0x0010_0000, 32], @[0x0010_1000, 32]"));
    assert!(ini_hex.contains("starting from <ct_target_a_format_hex32>"));
    assert!(!ini_hex.contains("@[0x0010_1000"));
    if let Ok(art_dir) = std::env::var("R2R_CT_ARTIFACT_DIR") {
        let trimmed = art_dir.trim();
        if !trimmed.is_empty() {
            let art_path = Path::new(trimmed);
            std::fs::create_dir_all(art_path).expect("create R2R_CT_ARTIFACT_DIR");
            std::fs::copy(&bin_path, art_path.join("target_a_elf")).expect("copy target_a_elf");
            std::fs::write(art_path.join("target_a_eq_32.ini"), &ini_eq).expect("write target_a_eq_32.ini");
            std::fs::write(art_path.join("target_a_eq_slice.ini"), &ini_slice).expect("write target_a_eq_slice.ini");
            std::fs::write(art_path.join("target_a_format_hex32.ini"), &ini_hex).expect("write target_a_format_hex32.ini");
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
        let opts = ConsumerBinaryCtOptions {
            require_dse: true,
            ..Default::default()
        };
        let receipt = verify_consumer_binary(&bin_path, &opts)
            .unwrap_or_else(|e| panic!("clean target_a verify_consumer_binary failed: {e}"));
        assert!(receipt.verify_self_digest().is_ok(), "receipt self-digest must verify");
        assert!(receipt.all_ct_passed, "clean target_a must pass CT checks");
        assert!(receipt.all_dse_passed, "clean target_a must pass anti-DSE checks");
        assert!(
            receipt.ct_reports.iter().any(|r| r.symbol.contains("ct_eq_32")),
            "expected ct_eq_32 in ct_reports: {:?}",
            receipt.ct_reports
        );
        assert!(
            receipt.ct_reports.iter().any(|r| r.symbol.ends_with("::ct_eq") || r.symbol.contains("::ct_eq::")),
            "expected ct_eq in ct_reports: {:?}",
            receipt.ct_reports
        );
        assert!(
            receipt.dse_reports.iter().any(|r| r.symbol.contains("scrub_bytes")),
            "expected scrub_bytes in dse_reports: {:?}",
            receipt.dse_reports
        );

        let hex_policy = CtBranchPolicy { max_forward_cond_branches: 0, max_backward_cond_branches: 1, forbid_cond_branch_inside_loop: true };
        let hex_dis = disassemble_symbol(&bin_path, "ct_target_a_format_hex32").expect("disasm ct_target_a_format_hex32");
        verify_branchless_ct(&hex_dis, "ct_target_a_format_hex32", arch, hex_policy)
            .unwrap_or_else(|e| panic!("ct_target_a_format_hex32 CT check failed: {e}\n{hex_dis}"));

        let sha_drop_dis = disassemble_symbol(&bin_path, "ct_target_a_sha256_drop").expect("disasm ct_target_a_sha256_drop");
        verify_anti_dse_zeroize(&sha_drop_dis, "ct_target_a_sha256_drop", arch)
            .unwrap_or_else(|e| panic!("ct_target_a_sha256_drop anti-DSE check failed: {e}\n{sha_drop_dis}"));
    }

    if has_valgrind {
        run_valgrind_ct(&bin_path, &[]).expect("clean target_a must pass Valgrind CT-Grind");
    }

    let ct_mutant = mutate_inject_ct_early_return(
        &clean_lib_rs,
        "        use subtle::ConstantTimeEq as _;
        bool::from(a.ct_eq(b))",
        "        let mut i = 0;
        while i < 32 {
            if core::hint::black_box(a[i] != b[i]) {
                return false;
            }
            i += 1;
        }
        true",
    )
    .expect("inject CT early return mutant");
    std::fs::write(dir.0.join("src/lib.rs"), &ct_mutant).expect("write Mutant 1 src/lib.rs");
    let m1_build = run_cargo_release_locked(&manifest, &target_dir);
    assert!(m1_build.status.success(), "Mutant 1 build failed:
{}", String::from_utf8_lossy(&m1_build.stderr));
    let m1_run = Command::new(&bin_path).args(["--mode=eq-only"]).output().expect("run Mutant 1");
    assert!(m1_run.status.success(), "Mutant 1 functional run should pass");
    if has_objdump {
        if let Ok(r) = verify_consumer_binary(&bin_path, &ConsumerBinaryCtOptions::default()) {
            let d = r2r_core::r2r_laws::ct_verify::disassemble_binary_demangled(&bin_path).unwrap_or_default();
            let blk = r.ct_reports.iter().find(|c| c.symbol.contains("ct_eq_32")).map(|c| r2r_core::r2r_laws::ct_verify::extract_symbol_block(&d, &c.symbol).unwrap_or_default()).unwrap_or_default();
            panic!("Mutant 1 must be killed by verify_consumer_binary; receipt={r:?}\nct_eq_32 disasm:\n{blk}");
        }
    }
    if has_valgrind {
        assert!(
            run_valgrind_ct(&bin_path, &["--mode=eq-only"]).is_err(),
            "Mutant 1 must be killed by Valgrind CT-Grind"
        );
    }

    let dse_mutant = mutate_strip_zeroize_wipe(
        &clean_lib_rs,
        "        zeroize::Zeroize::zeroize(buf);",
        "        let _ = buf;",
    )
    .expect("inject DSE zeroize strip mutant");
    std::fs::write(dir.0.join("src/lib.rs"), &dse_mutant).expect("write Mutant 2 src/lib.rs");
    let m2_build = run_cargo_release_locked(&manifest, &target_dir);
    assert!(m2_build.status.success(), "Mutant 2 build failed:
{}", String::from_utf8_lossy(&m2_build.stderr));
    if has_objdump {
        let opts = ConsumerBinaryCtOptions {
            require_dse: true,
            ..Default::default()
        };
        assert!(
            verify_consumer_binary(&bin_path, &opts).is_err(),
            "Mutant 2 must be killed by verify_consumer_binary"
        );
    }

    let sha_drop_mutant = mutate_strip_zeroize_wipe(
        &clean_lib_rs,
        "    impl Drop for Sha256 {\n        fn drop(&mut self) {\n            scrub_u32s(&mut self.state);\n            scrub_bytes(&mut self.buf);\n            self.buf_len = 0;\n            self.total_bytes = 0;\n        }\n    }",
        "    impl Drop for Sha256 {\n        fn drop(&mut self) {\n            let _ = self;\n        }\n    }",
    )
    .expect("inject Sha256::drop DSE mutant");
    std::fs::write(dir.0.join("src/lib.rs"), &sha_drop_mutant).expect("write Mutant 3 src/lib.rs");
    let m3_build = run_cargo_release_locked(&manifest, &target_dir);
    assert!(m3_build.status.success(), "Mutant 3 build failed:\n{}", String::from_utf8_lossy(&m3_build.stderr));
    if has_objdump {
        let arch = Arch::host().expect("supported host arch");
        let m3_dis = disassemble_symbol(&bin_path, "ct_target_a_sha256_drop").expect("disasm Mutant 3");
        assert!(
            verify_anti_dse_zeroize(&m3_dis, "ct_target_a_sha256_drop", arch).is_err(),
            "Mutant 3 (Sha256::drop wiped) must be killed by verify_anti_dse_zeroize:\n{m3_dis}"
        );
    }
}
