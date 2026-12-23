use r2r_core::effects::EffectPolicyPass;
use r2r_core::invariants::{CompilePolicy, InvariantPass};
use r2r_core::reflect::Effect;
use r2r_core::{Domain, Profiler};
use r2r_zero_dsl::{compile, emit_via_ir, ZeroCoreDomain};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_error_code(src: &str, expected_code: &str) {
    let err = compile("secret_neg.rbst", src).expect_err("expected compile failure");
    let codes: Vec<Option<&str>> = err.diagnostics.iter().map(|d| d.code.as_deref()).collect();
    assert!(
        codes.iter().any(|c| *c == Some(expected_code)),
        "expected diagnostic code `{expected_code}`, got {codes:?} (messages: {:?})",
        err.diagnostics.iter().map(|d| &d.message).collect::<Vec<_>>()
    );
}

#[test]
fn rejects_secret_leaks_with_exact_diagnostic_code() {
    let leak_bodies = [
        ("eq", "a == b"),
        ("ne", "a != b"),
        ("lt", "a < b"),
        ("le", "a <= b"),
        ("gt", "a > b"),
        ("ge", "a >= b"),
        ("if_stmt", "x = 0\nif a\n  x = 1\nend\nx == 1"),
        ("if_expr", "if a then true else false end"),
        ("unless_stmt", "x = 0\nunless a\n  x = 1\nend\nx == 1"),
        ("unless_expr", "unless a then false else true end"),
        ("not_expr", "!a"),
        ("and_expr", "a && true"),
        ("or_expr", "false || a"),
        ("to_s", "_s = a.to_s\ntrue"),
        ("inspect", "_s = a.inspect\ntrue"),
    ];
    for (label, body) in leak_bodies {
        let spec = format!(
            r#"core "leak_{label}", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  fn :bad, returns: :bool do
    param :a, :secret_bytes32
    param :b, :secret_bytes32
    body do |a, b|
      {body}
    end
  end
end"#
        );
        assert_error_code(&spec, "E-SECRET-LEAK");
    }

    let local_spec = r#"
core "local_leak", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  fn :bad_local, returns: :bool do
    param :raw, :bytes4
    body do |raw|
      s1 = SecretBytes.new(raw)
      s2 = SecretBytes.new([1, 2, 3, 4])
      s1 == s2
    end
  end
end
"#;
    assert_error_code(local_spec, "E-SECRET-LEAK");

    let lower_crypto = r#"
core "lower_crypto", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  fn :bad_lower, returns: :bool do
    param :a, :secret_bytes32
    param :b, :secret_bytes32
    body do |a, b|
      crypto.ct_eq(a, b)
    end
  end
end
"#;
    assert!(compile("lower_crypto.rbst", lower_crypto).is_err(), "lowercase crypto.ct_eq must be rejected");

    let bad_len = r#"
core "bad_len", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  fn :f, returns: :bool do
    param :a, :secret_bytes0
    body do |a|
      a.len == 0
    end
  end
end
"#;
    assert_error_code(bad_len, "E-ZERO-BAD-BOUNDS");
}

const SECRET_VAULT_SPEC: &str = r#"
core "secret_vault", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  state :Vault do
    field :master_key, :secret_bytes32, default: 0
    field :counter, :u64, default: 0
  end

  step :rotate_key, state: :Vault, returns: :usize do
    param :next_key, :secret_bytes32
    body do |v, next_key|
      v.master_key = next_key
      v.counter = v.counter.saturating_add(1)
      v.master_key.len
    end
  end

  step :verify_key, state: :Vault, returns: :bool do
    param :candidate, :secret_bytes32
    body do |v, candidate|
      Crypto.ct_eq(v.master_key, candidate)
    end
  end

  step :verify_mac, state: :Vault, returns: :bool do
    param :msg, bytes: 8
    param :expected, :bytes32
    body do |v, msg, expected|
      tag = Crypto.hmac_sha256(v.master_key, msg)
      Crypto.ct_eq(tag, expected)
    end
  end

  fn :make_secret4, returns: :secret_bytes4 do
    body do
      SecretBytes.new([0xde, 0xad, 0xbe, 0xef])
    end
  end

  fn :secret_info, returns: :usize do
    param :k, secret_bytes: 16
    body do |k|
      if k.is_empty
        0
      else
        k.len
      end
    end
  end

  fn :ct_eq_32_secret, returns: :bool do
    param :a, :secret_bytes32
    param :b, SecretBytes(32)
    body do |a, b|
      Crypto.ct_eq(a, b)
    end
  end

  fn :ct_eq_16_secret, returns: :bool do
    param :a, :secret_bytes16
    param :b, :secret_bytes16
    body do |a, b|
      Crypto.ct_eq(a, b)
    end
  end

  fn :ct_eq_32_wrapper, returns: :bool do
    param :a, :secret_bytes32
    param :b, :secret_bytes32
    body do |a, b|
      ct_eq_32_secret(a, b)
    end
  end

  fn :digest_secret, returns: :bytes32 do
    param :k, :secret_bytes32
    body do |k|
      Crypto.sha256(k)
    end
  end

  law :ct_eq_reflexive, cases: 8 do
    forall :k, :secret_bytes32
    body do |k|
      Crypto.ct_eq(k, k)
    end
  end
end
"#;

#[test]
fn reflection_and_ir_mark_secret_and_constant_time_effects() {
    let ir = compile("secret_vault.rbst", SECRET_VAULT_SPEC).expect("secret_vault compiles");
    assert!(ir.uses_crypto, "SecretBytes/Crypto must set uses_crypto");
    assert!(ir.uses_secret, "SecretBytes must set uses_secret");

    let domain = ZeroCoreDomain;
    let mut profiler = Profiler::new("secret_vault.rbst", SECRET_VAULT_SPEC.len());
    let (table, files) = domain
        .compile_emit("secret_vault.rbst", SECRET_VAULT_SPEC, &mut profiler)
        .expect("compile_emit succeeds");

    EffectPolicyPass
        .check(&table, &files, &CompilePolicy::default())
        .expect("EffectPolicyPass passes on reflected secret/constant_time effects");

    let ep_verify = table.entrypoints.iter().find(|e| e.name == "Vault::verify_key").unwrap();
    assert_eq!(ep_verify.effects, vec![Effect::Crypto, Effect::Secret, Effect::ConstantTime]);

    let ep_rotate = table.entrypoints.iter().find(|e| e.name == "Vault::rotate_key").unwrap();
    assert_eq!(ep_rotate.effects, vec![Effect::Secret]);

    let fn_make = table.helpers.iter().find(|h| h.name == "make_secret4").unwrap();
    assert_eq!(fn_make.effects, vec![Effect::Secret]);

    let fn_info = table.helpers.iter().find(|h| h.name == "secret_info").unwrap();
    assert_eq!(fn_info.effects, vec![Effect::Secret]);

    let fn_ct32 = table.helpers.iter().find(|h| h.name == "ct_eq_32_secret").unwrap();
    assert_eq!(fn_ct32.effects, vec![Effect::Crypto, Effect::Secret, Effect::ConstantTime]);

    let fn_wrap = table.helpers.iter().find(|h| h.name == "ct_eq_32_wrapper").unwrap();
    assert_eq!(fn_wrap.effects, vec![Effect::Crypto, Effect::Secret, Effect::ConstantTime]);

    let fn_dig = table.helpers.iter().find(|h| h.name == "digest_secret").unwrap();
    assert_eq!(fn_dig.effects, vec![Effect::Crypto, Effect::Secret]);

    let law_ref = table.laws.iter().find(|l| l.name == "ct_eq_reflexive").unwrap();
    assert_eq!(law_ref.target_effects, vec![Effect::Crypto, Effect::Secret, Effect::ConstantTime]);
}

#[test]
fn executable_oracle_no_std_zero_unsafe_secret_bytes_and_drop_scrub() {
    let (files, digest, _notices) = emit_via_ir("secret_vault.rbst", SECRET_VAULT_SPEC).expect("emit_via_ir");
    assert_eq!(digest.sha256.len(), 64);
    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs");
    let laws_rs = files.get("tests/laws.rs").expect("tests/laws.rs");

    assert!(lib_rs.contains("#![no_std]"), "must be #![no_std]");
    assert!(lib_rs.contains("#![forbid(unsafe_code)]"), "must forbid unsafe");
    assert!(!lib_rs.contains("unsafe {") && !lib_rs.contains("unsafe fn") && !lib_rs.contains("unsafe impl"), "emitted Rust must contain zero unsafe");
    assert!(lib_rs.contains("pub struct R2rZeroSecretBytes<const N: usize>([u8; N]);"));
    assert!(lib_rs.contains(r#"f.write_str("[REDACTED]")"#));
    assert!(lib_rs.contains("__r2r_crypto::ct_eq_32(a.as_bytes(), b.as_bytes())"));
    assert!(lib_rs.contains("__r2r_crypto::ct_eq(a.as_bytes(), b.as_bytes())"));
    assert!(!lib_rs.contains("impl<const N: usize> core::fmt::Display for R2rZeroSecretBytes"));
    assert!(!lib_rs.contains("impl<const N: usize> PartialEq for R2rZeroSecretBytes"));

    let tmp = TempDirGuard::new("ct4_secret_oracle");
    let lib_path = tmp.0.join("lib.rs");
    let rlib_path = tmp.0.join("libsecret_vault.rlib");
    let probe_path = tmp.0.join("probe.rs");
    let bin_path = tmp.0.join("probe");
    let laws_path = tmp.0.join("laws.rs");
    let laws_bin = tmp.0.join("laws_test");

    fs::write(&lib_path, lib_rs).expect("write lib.rs");
    fs::write(&laws_path, laws_rs).expect("write laws.rs");

    let compile_lib = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "secret_vault", "-D", "warnings"])
        .arg(&lib_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .expect("spawn rustc lib");
    assert!(
        compile_lib.status.success(),
        "rustc -D warnings failed on secret_vault lib.rs:\n{}\n--- lib.rs ---\n{lib_rs}",
        String::from_utf8_lossy(&compile_lib.stderr)
    );

    let probe_rs = r#"
extern crate secret_vault;
use secret_vault::{
    ct_eq_16_secret, ct_eq_32_secret, ct_eq_32_wrapper, digest_secret, make_secret4,
    secret_info, R2rZeroSecretBytes, Vault, __r2r_crypto,
};

fn main() {
    let s4 = make_secret4();
    assert_eq!(s4.len(), 4);
    assert!(!s4.is_empty());
    assert_eq!(s4.as_bytes(), &[0xde, 0xad, 0xbe, 0xef]);
    let dbg = format!("{:?}", s4);
    assert_eq!(dbg, "[REDACTED]");
    assert!(!dbg.contains("222"));
    assert!(!dbg.contains("de"));

    let k16a = R2rZeroSecretBytes::new([7u8; 16]);
    let k16b = R2rZeroSecretBytes::new([7u8; 16]);
    let mut k16c_arr = [7u8; 16];
    k16c_arr[15] = 8;
    let k16c = R2rZeroSecretBytes::new(k16c_arr);
    assert_eq!(secret_info(k16a.clone()), 16);
    assert!(ct_eq_16_secret(k16a.clone(), k16b));
    assert!(!ct_eq_16_secret(k16a, k16c));

    let k32a = R2rZeroSecretBytes::new([0x42u8; 32]);
    let k32b = R2rZeroSecretBytes::new([0x42u8; 32]);
    let mut k32c_arr = [0x42u8; 32];
    k32c_arr[31] = 0x43;
    let k32c = R2rZeroSecretBytes::new(k32c_arr);
    assert!(ct_eq_32_secret(k32a.clone(), k32b.clone()));
    assert!(ct_eq_32_wrapper(k32a.clone(), k32b.clone()));
    assert!(!ct_eq_32_secret(k32a.clone(), k32c));

    let d = digest_secret(k32a.clone());
    assert_eq!(d, __r2r_crypto::sha256(&[0x42u8; 32]));

    let mut vault = Vault::new();
    let v_dbg = format!("{:?}", vault);
    assert!(v_dbg.contains("[REDACTED]"), "Vault Debug must redact master_key: {v_dbg}");
    assert_eq!(vault.rotate_key(k32a.clone()), 32);
    assert!(vault.verify_key(k32b));
    assert!(!vault.verify_key(R2rZeroSecretBytes::new([0x01u8; 32])));
    let msg = *b"hello-ct";
    let expected_mac = __r2r_crypto::hmac_sha256(&[0x42u8; 32], &msg);
    assert!(vault.verify_mac(msg, expected_mac));
    let mut bad_mac = expected_mac;
    bad_mac[0] ^= 0xff;
    assert!(!vault.verify_mac(msg, bad_mac));

    let mut buf = [0x5au8; 32];
    __r2r_crypto::scrub_bytes(&mut buf);
    assert_eq!(buf, [0u8; 32]);
}
"#;
    fs::write(&probe_path, probe_rs).expect("write probe.rs");

    let compile_probe = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "--extern"])
        .arg(format!("secret_vault={}", rlib_path.display()))
        .arg(&probe_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("spawn rustc probe");
    assert!(
        compile_probe.status.success(),
        "rustc probe failed:\n{}",
        String::from_utf8_lossy(&compile_probe.stderr)
    );
    let run_probe = Command::new(&bin_path).output().expect("run probe");
    assert!(run_probe.status.success(), "probe failed: {}", String::from_utf8_lossy(&run_probe.stderr));

    let compile_laws = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings", "--extern"])
        .arg(format!("secret_vault={}", rlib_path.display()))
        .arg(&laws_path)
        .arg("-o")
        .arg(&laws_bin)
        .output()
        .expect("spawn rustc laws");
    assert!(
        compile_laws.status.success(),
        "rustc laws failed:\n{}",
        String::from_utf8_lossy(&compile_laws.stderr)
    );
    let run_laws = Command::new(&laws_bin).output().expect("run laws");
    assert!(run_laws.status.success(), "laws failed: {}", String::from_utf8_lossy(&run_laws.stderr));
}

#[test]
fn taint_propagates_across_fold_unless_case_array_index_and_rejects_secret_index() {
    let leak_specs: &[(&str, &str)] = &[
        (
            "fold_secret_init",
            r#"core "leak_fold_init", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  fn :bad, returns: :bool do
    param :a, :secret_bytes4
    param :b, :secret_bytes4
    body do |a, b|
      x = (0...2).fold(a) { |acc, _i| acc }
      x == b
    end
  end
end"#,
        ),
        (
            "fold_secret_body",
            r#"core "leak_fold_body", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  fn :bad, returns: :bool do
    param :a, :secret_bytes4
    body do |a|
      x = (0...4).fold(0.to_u8) { |acc, i| acc ^ a[i] }
      x == 0.to_u8
    end
  end
end"#,
        ),
        (
            "unless_secret",
            r#"core "leak_unless", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  fn :bad, returns: :bool do
    param :flag, :bool
    param :a, :secret_bytes4
    param :b, :secret_bytes4
    body do |flag, a, b|
      x = unless flag
        a
      else
        b
      end
      x == a
    end
  end
end"#,
        ),
        (
            "case_secret",
            r#"core "leak_case", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  enum :Mode, variants: [:fast, :safe]
  fn :bad, returns: :bool do
    param :m, :Mode
    param :a, :secret_bytes4
    param :b, :secret_bytes4
    body do |m, a, b|
      x = case m
      when Mode::Fast
        a
      when Mode::Safe
        b
      end
      x == a
    end
  end
end"#,
        ),
        (
            "array_and_index_secret",
            r#"core "leak_arr_idx", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  fn :bad, returns: :bool do
    param :a, :secret_bytes4
    param :b, :secret_bytes4
    body do |a, b|
      arr = [a, b]
      arr[0] == a
    end
  end
end"#,
        ),
        (
            "secret_index_lookup",
            r#"core "leak_sec_idx", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  fn :bad, returns: :u8 do
    param :a, :secret_bytes4
    body do |a|
      tbl = [10.to_u8, 20.to_u8, 30.to_u8, 40.to_u8]
      idx = a[0] & 3.to_u8
      tbl[idx]
    end
  end
end"#,
        ),
        (
            "secret_index_cast",
            r#"core "leak_sec_idx_cast", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  fn :bad, returns: :u8 do
    param :a, :secret_bytes4
    body do |a|
      tbl = [10.to_u8, 20.to_u8, 30.to_u8, 40.to_u8]
      tbl[(a[0] & 3.to_u8).to_usize]
    end
  end
end"#,
        ),
    ];
    for (label, spec) in leak_specs {
        let err = compile(&format!("{label}.rbst"), spec)
            .expect_err(&format!("{label} must fail with E-SECRET-LEAK"));
        assert!(
            err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-SECRET-LEAK")),
            "{label}: expected E-SECRET-LEAK, got {err}"
        );
    }
}

#[test]
fn ct_eq_no_len_branch_and_kani_arbitrary_for_secret_bytes_compiles() {
    let (files, _digest, _notices) = emit_via_ir("secret_vault.rbst", SECRET_VAULT_SPEC).expect("emit_via_ir");
    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs");
    assert!(!lib_rs.contains("b.ct_eq(b)"), "ct_eq must not call b.ct_eq(b)");
    assert!(!lib_rs.contains("b[j] ^ b[j]"), "ct_eq fallback must not self-XOR b[j]");
    assert!(
        lib_rs.contains("impl<const N: usize> kani::Arbitrary for R2rZeroSecretBytes<N>"),
        "missing kani::Arbitrary impl for R2rZeroSecretBytes<N>"
    );

    let tmp = TempDirGuard::new("ct4_kani_secret");
    let proc_rs = tmp.0.join("kani_proc.rs");
    let proc_so = tmp.0.join(format!("{}kani_proc{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX));
    fs::write(&proc_rs, "extern crate proc_macro;\nuse proc_macro::TokenStream;\n#[proc_macro_attribute]\npub fn proof(_attr: TokenStream, item: TokenStream) -> TokenStream { format!(\"#[allow(dead_code)] {item}\").parse().unwrap() }\n").unwrap();
    assert!(Command::new("rustc").args(["--crate-type", "proc-macro", "--edition", "2021", "--crate-name", "kani_proc", "-o"]).arg(&proc_so).arg(&proc_rs).output().unwrap().status.success());
    let kani_rs = tmp.0.join("kani.rs");
    let kani_rlib = tmp.0.join("libkani.rlib");
    let kani_src_code = r#"#![no_std]
pub use kani_proc::proof;
pub trait Arbitrary { fn any() -> Self; }
pub fn any<T: Arbitrary>() -> T { T::any() }
impl Arbitrary for bool { fn any() -> Self { false } }
impl Arbitrary for u8 { fn any() -> Self { 0 } }
impl Arbitrary for u64 { fn any() -> Self { 0 } }
impl Arbitrary for usize { fn any() -> Self { 0 } }
impl<const N: usize> Arbitrary for [u8; N] { fn any() -> Self { [0u8; N] } }
pub fn assume(_cond: bool) {}
#[macro_export] macro_rules! cover { ($cond:expr $(, $($rest:tt)*)?) => {{ let _: bool = $cond; }}; }
"#;
    fs::write(&kani_rs, kani_src_code).unwrap();
    assert!(Command::new("rustc").args(["--crate-type", "lib", "--edition", "2021", "--crate-name", "kani", "--extern"]).arg(format!("kani_proc={}", proc_so.display())).arg("-o").arg(&kani_rlib).arg(&kani_rs).output().unwrap().status.success());

    let kani_lib = tmp.0.join("lib.rs");
    let kani_out = tmp.0.join("libsecret_vault_kani.rlib");
    fs::write(&kani_lib, lib_rs).expect("write lib.rs");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "secret_vault", "--cfg", "kani", "-D", "warnings", "--extern"])
        .arg(format!("kani={}", kani_rlib.display()))
        .arg("-L").arg(&tmp.0)
        .arg("-o").arg(&kani_out)
        .arg(&kani_lib)
        .output()
        .expect("spawn rustc --cfg kani");
    assert!(
        out.status.success(),
        "rustc --cfg kani -D warnings failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
