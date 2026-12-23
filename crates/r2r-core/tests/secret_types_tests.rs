use r2r_core::body::{emit_stdlib_runtime, BodyCompiler, BodyConfig, LoweredBody};
use r2r_core::domain::NoopExtension;
use r2r_core::effects::mask_to_effects;
use r2r_core::reflect::Effect;
use r2r_core::types::{SecretKind, Type};
use r2r_zero::EffectMask;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-secret-test-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn compile(src: &str, params: Vec<(&str, Type)>) -> LoweredBody {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("secret_test.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("compile failed for `{src}`: {e}"))
}

fn compile_err_code(src: &str, params: Vec<(&str, Type)>) -> String {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("secret_test.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
    let err = BodyCompiler::compile_source(cfg).expect_err(&format!("expected compile error for `{src}`"));
    err.diagnostics
        .first()
        .and_then(|d| d.code.clone())
        .unwrap_or_else(|| panic!("missing diagnostic code for `{src}`: {err}"))
}

#[test]
fn secret_types_and_effects_parse_and_roundtrip() {
    assert_eq!(Effect::from_dsl("secret"), Some(Effect::Secret));
    assert_eq!(Effect::from_dsl("constant_time"), Some(Effect::ConstantTime));
    assert_eq!(Effect::Secret.to_string(), "secret");
    assert_eq!(Effect::ConstantTime.to_string(), "constant_time");
    assert!(!Effect::Secret.is_side_effect());
    assert!(!Effect::ConstantTime.is_side_effect());
    assert!(!Effect::Secret.is_impure_for_law());
    assert!(!Effect::ConstantTime.is_impure_for_law());
    assert_eq!(
        mask_to_effects(EffectMask::CRYPTO.union(EffectMask::SECRET).union(EffectMask::CONSTANT_TIME)),
        vec![Effect::Crypto, Effect::Secret, Effect::ConstantTime]
    );

    assert_eq!(Type::from_dsl("secret_string"), Some(Type::secret_string()));
    assert_eq!(Type::from_dsl("SecretString"), Some(Type::secret_string()));
    assert_eq!(Type::from_dsl("secret_bytes"), Some(Type::secret_bytes()));
    assert_eq!(Type::from_dsl("SecretBytes"), Some(Type::secret_bytes()));
    assert_eq!(Type::from_dsl("secret_string?"), Some(Type::opt(Type::secret_string())));
    assert_eq!(Type::Secret(SecretKind::String).rust_type(), "R2rSecretString");
    assert_eq!(Type::Secret(SecretKind::Bytes).rust_type(), "R2rSecretBytes");
    assert_eq!(Type::Secret(SecretKind::String).rust_param_type(), "&R2rSecretString");
    assert_eq!(Type::opt(Type::secret_bytes()).rust_param_type(), "Option<&R2rSecretBytes>");
    assert!(!Type::secret_string().is_copy_value());
}

#[test]
fn executable_oracle_forbid_unsafe_secret_types_and_ct_eq() {
    let b_ct_eq = compile(
        r#"s1 = SecretString.new("alpha-secret")
s2 = SecretString.new("alpha-secret")
s3 = SecretString.new("alpha-secreX")
s4 = SecretString.new("alpha")
e1 = SecretString.new("")
e2 = SecretString.new("")
b1 = SecretBytes.new("abc")
b2 = SecretBytes.new([97, 98, 99])
b_empty = SecretBytes.new([])
ok1 = Crypto.ct_eq(s1, s2)
ok2 = Crypto.ct_eq(s1, "alpha-secret")
bad_same_len = Crypto.ct_eq(s1, s3)
bad_diff_len = Crypto.ct_eq(s1, s4)
ok_empty = Crypto.ct_eq(e1, e2)
bad_empty = Crypto.ct_eq(e1, s4)
ok_bytes = Crypto.ct_eq(b1, b2) && !Crypto.ct_eq(b1, b_empty)
h_str = Crypto.sha256_hex(b1)
h_sec = Crypto.sha256_hex(SecretString.new("abc"))
h_plain = Crypto.sha256_hex("abc")
meta_ok = s1.length == 12 && s1.size == 12 && s1.bytesize == 12 && !s1.empty? && e1.empty? && b_empty.empty? && b2.length == 3
ok1 && ok2 && !bad_same_len && !bad_diff_len && ok_empty && !bad_empty && ok_bytes && h_str == h_plain && h_sec == h_plain && meta_ok"#,
        vec![],
    );
    let expected_effects = EffectMask::CRYPTO
        .union(EffectMask::SECRET)
        .union(EffectMask::CONSTANT_TIME);
    assert!(b_ct_eq.inferred_effects.contains(expected_effects));
    assert!(b_ct_eq.code.contains("r2r_crypto_ct_eq("));

    let b_opt = compile(
        r#"is_nil = opt_a == nil
has_nil_dot = if opt_a.nil?; 1; else; 0; end
has_eq_nil = if opt_a == nil; 1; else; 0; end
has_ne_nil = if opt_b != nil; 1; else; 0; end
unless_nil = unless opt_a.nil?; 0; else; 1; end
nav_len = opt_a&.length || 0
fb = opt_b || SecretString.new("fallback")
is_nil && fb.length == 8 && nav_len == 0 && has_nil_dot == 1 && has_eq_nil == 1 && has_ne_nil == 0 && unless_nil == 1"#,
        vec![
            ("opt_a", Type::opt(Type::secret_string())),
            ("opt_b", Type::opt(Type::secret_string())),
        ],
    );

    let b_debug = compile(
        r#"SecretString.new("top-secret")"#,
        vec![],
    );
    assert_eq!(b_debug.inferred_effects, EffectMask::SECRET);

    let mut tags = BTreeSet::new();
    tags.extend(b_ct_eq.stdlib_runtime.iter().cloned());
    tags.extend(b_opt.stdlib_runtime.iter().cloned());
    tags.extend(b_debug.stdlib_runtime.iter().cloned());
    let runtime = emit_stdlib_runtime(&tags);

    let program = format!(
        r##"#![forbid(unsafe_code)]
{runtime}

#[allow(unused_parens)]
fn run_ct_eq() -> bool {{
    {ct_eq}
}}

#[allow(unused_parens)]
fn run_opt(opt_a: Option<R2rSecretString>, opt_b: Option<R2rSecretString>) -> bool {{
    {opt}
}}

fn make_secret() -> R2rSecretString {{
    {dbg}
}}

fn main() {{
    assert!(run_ct_eq());
    assert!(run_opt(None, None));
    assert!(!run_opt(Some(R2rSecretString::new("abc")), Some(R2rSecretString::new("12345678"))));
    let sec = make_secret();
    assert_eq!(format!("{{sec:?}}"), "[REDACTED]");
    let bytes = R2rSecretBytes::new(vec![1_u8, 2, 3]);
    assert_eq!(format!("{{bytes:?}}"), "[REDACTED]");
    let mut cap_vec = Vec::with_capacity(64);
    cap_vec.extend_from_slice(b"abc");
    let spare_bytes = R2rSecretBytes::new(cap_vec);
    assert_eq!(spare_bytes.len(), 3);
    drop(spare_bytes);
    assert!(!r2r_crypto_ct_eq(b"abcdef", b"abcxyz"));
    assert!(!r2r_crypto_ct_eq(b"abc", b"abcdef"));
    assert!(!r2r_crypto_ct_eq(b"abcdef", b"abc"));
    assert!(r2r_crypto_ct_eq(b"", b""));
}}"##,
        ct_eq = b_ct_eq.code,
        opt = b_opt.code,
        dbg = b_debug.code,
    );

    let tmp = fresh_dir("oracle");
    let src_path = tmp.join("secret_oracle.rs");
    let bin_path = tmp.join("secret_oracle_bin");
    fs::write(&src_path, &program).unwrap();
    let compile_out = Command::new("rustc")
        .args(["--edition=2021", "-D", "warnings"])
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("invoke rustc");
    assert!(
        compile_out.status.success(),
        "rustc failed:\n{}\n--- SOURCE ---\n{program}",
        String::from_utf8_lossy(&compile_out.stderr)
    );
    let run_out = Command::new(&bin_path).output().expect("run secret oracle");
    assert!(
        run_out.status.success(),
        "secret oracle binary failed:\nstderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn negative_compile_fail_enforces_e_secret_leak_everywhere() {
    let params = vec![
        ("sec", Type::secret_string()),
        ("other", Type::secret_string()),
        ("sec_bytes", Type::secret_bytes()),
        ("opt_sec", Type::opt(Type::secret_string())),
    ];
    let leak_cases = [
        "sec == other",
        "sec == \"abc\"",
        "\"abc\" == sec",
        "sec != other",
        "sec < other",
        "sec <= other",
        "sec > other",
        "sec >= other",
        "opt_sec == opt_sec",
        "\"#{sec}\"",
        "\"#{opt_sec}\"",
        "if sec; 1; else; 2; end",
        "x = 0; if sec; x = 1; end; x",
        "unless sec; 1; else; 2; end",
        "x = 0; unless sec; x = 1; end; x",
        "!sec",
        "sec && true",
        "true && sec",
        "sec || false",
        "false || sec",
        "sec ? 1 : 2",
        "if opt_sec; 1; else; 2; end",
        "x = 0; if opt_sec; x = 1; end; x",
        "unless opt_sec; 1; else; 2; end",
        "x = 0; unless opt_sec; x = 1; end; x",
        "!opt_sec",
        "opt_sec && true",
        "true && opt_sec",
        "false || opt_sec",
        "opt_sec || false",
        "opt_sec ? 1 : 2",
        "\"prefix-\" + sec",
        "sec + \"-suffix\"",
        "\"prefix-\" + opt_sec",
        "opt_sec + \"-suffix\"",
        "sec + other",
        "\"prefix-\" + sec_bytes",
        "sec_bytes + \"-suffix\"",
        "Io.puts(sec)",
        "Io.puts(opt_sec)",
        "Io.print(sec)",
        "Io.eprintln(sec)",
        "puts(sec)",
        "print(sec)",
        "p(sec)",
        "puts(opt_sec)",
        "sec.to_s",
        "sec.inspect",
        "sec_bytes.to_s",
        "sec_bytes.inspect",
        "opt_sec&.to_s",
    ];
    for src in leak_cases {
        assert_eq!(
            compile_err_code(src, params.clone()),
            "E-SECRET-LEAK",
            "expected E-SECRET-LEAK for `{src}`"
        );
    }
}

#[test]
fn rejects_lowercase_crypto_ct_eq() {
    let params = vec![
        ("sec".to_string(), Type::secret_string()),
        ("other".to_string(), Type::secret_string()),
    ];
    let ext = NoopExtension;
    let cfg = BodyConfig::new("secret_test.rbst", "crypto.ct_eq(sec, other)", &ext)
        .with_params(params);
    assert!(
        BodyCompiler::compile_source(cfg).is_err(),
        "lowercase crypto.ct_eq must be rejected (singular Crypto.ct_eq only)"
    );
}
