use r2r_core::Domain;
use r2r_ir::{IrExpr, IrStmt, IrType};
use r2r_zero_dsl::{compile, lower_to_ir, ZeroCoreDomain};

fn assert_error_code(src: &str, expected_code: &str) {
    let err = compile("test.rbst", src).expect_err("expected compile failure");
    let codes: Vec<Option<&str>> = err.diagnostics.iter().map(|d| d.code.as_deref()).collect();
    assert!(
        codes.iter().any(|c| *c == Some(expected_code)),
        "expected diagnostic code `{expected_code}`, got {codes:?} (messages: {:?})",
        err.diagnostics.iter().map(|d| &d.message).collect::<Vec<_>>()
    );
}

const SOKURYU_AUTH_SPEC: &str = r#"
core "sokuryu_auth", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  bitflags :Scope do
    flag :read_posts, 0
    flag :write_posts, 1
    flag :delete_posts, 2
    flag :admin, 3
  end

  bitflags :AuditFlag, flags: [:login, :logout, :denied]

  state :RateLimitBucket do
    field :tokens, :u64, default: 10, min: 0, max: 100
    field :capacity, :u64, default: 100, min: 1, max: 100
    field :scopes, :Scope, default: Scope::READ_POSTS
    field :audit, :AuditFlag
    invariant :tokens_within_capacity do |s|
      s.tokens <= s.capacity
    end
  end

  step :refill, state: :RateLimitBucket, returns: :u64 do
    param :added, :u64, min: 0, max: 100
    body do |b, added|
      next_tokens = b.tokens.saturating_add(added)
      b.tokens = if next_tokens > b.capacity
        b.capacity
      else
        next_tokens
      end
      b.tokens
    end
  end

  step :consume, state: :RateLimitBucket, returns: :bool do
    param :cost, :u64, min: 1, max: 100
    body do |b, cost|
      if b.tokens >= cost
        b.tokens = b.tokens - cost
        true
      else
        b.audit = b.audit.union(AuditFlag::DENIED)
        false
      end
    end
  end

  step :grant_scope, state: :RateLimitBucket, returns: :Scope do
    param :extra, :Scope
    body do |b, extra|
      b.scopes = b.scopes.union(extra)
      b.scopes
    end
  end

  fn :can_write, returns: :bool do
    param :s, :Scope
    body do |s|
      s.contains(Scope::WRITE_POSTS) || s.intersects(Scope::ADMIN)
    end
  end

  fn :scope_roundtrip, returns: :u64 do
    param :raw, :u64
    body do |raw|
      s = Scope.from_bits(raw)
      s.intersect(Scope::ALL).bits()
    end
  end

  fn :hash_abc, returns: :bytes32 do
    param :msg, :bytes3
    body do |msg|
      Crypto.sha256(msg)
    end
  end

  fn :hash_block56, returns: :bytes32 do
    param :msg, bytes: 56
    body do |msg|
      Crypto.sha256(msg)
    end
  end

  fn :mac_rfc4231_tc1, returns: :bytes32 do
    param :key, bytes: 20
    param :msg, bytes: 8
    body do |key, msg|
      Crypto.hmac_sha256(key, msg)
    end
  end

  fn :mac_rfc4231_tc2, returns: :bytes32 do
    param :key, bytes: 4
    param :msg, bytes: 28
    body do |key, msg|
      Crypto.hmac_sha256(key, msg)
    end
  end

  fn :mac_rfc4231_tc6, returns: :bytes32 do
    param :key, bytes: 131
    param :msg, bytes: 54
    body do |key, msg|
      Crypto.hmac_sha256(key, msg)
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

  law :bucket_invariant_preserved, cases: 32 do
    forall :added, :u64, min: 0, max: 100
    forall :cost, :u64, min: 1, max: 100
    body do |added, cost|
      b = RateLimitBucket.new
      _t = b.refill(added)
      _ok = b.consume(cost)
      b.tokens <= b.capacity
    end
  end

  law :scope_union_contains_both, cases: 32 do
    forall :a, :Scope
    forall :b, :Scope
    body do |a, b|
      u = a.union(b)
      u.contains(a) && u.contains(b)
    end
  end
end
"#;

#[test]
fn bitflags_parsing_emission_and_no_crypto_overhead() {
    let spec = r#"
core "flags_only" do
  bitflags :Perm do
    flag :read, 0
    flag :write, 4
  end
  bitflags :Mode, flags: [:fast, :safe]
  fn :combine, returns: :Perm do
    param :a, :Perm
    param :b, :Perm
    body do |a, b|
      a.union(b)
    end
  end
end
"#;
    let ir = compile("flags_only.rbst", spec).expect("flags_only compiles");
    assert!(!ir.uses_crypto);
    assert_eq!(ir.bitflags.len(), 2);
    assert_eq!(ir.bitflags[0].flags[1].bit, 4);
    assert_eq!(ir.bitflags[1].flags[0].bit, 0);
    assert_eq!(ir.bitflags[1].flags[1].bit, 1);

    let files = ZeroCoreDomain.emit("flags_only.rbst", spec).expect("emits");
    let cargo = files.get("Cargo.toml").expect("Cargo.toml");
    assert!(!cargo.contains("ct-barriers"), "non-crypto zero-core crate must remain zero-dep");
    let lib = files.get("src/lib.rs").expect("lib.rs");
    assert!(lib.contains("pub struct Perm(pub u64);"));
    assert!(lib.contains("pub const EMPTY: Self = Self(0);"));
    assert!(lib.contains("pub const ALL: Self = Self(0x11u64);"));
    assert!(lib.contains("pub const READ: Self = Self(1u64 << 0);"));
    assert!(lib.contains("pub const WRITE: Self = Self(1u64 << 4);"));
    assert!(lib.contains("pub struct Mode(pub u64);"));
    assert!(lib.contains("pub const FAST: Self = Self(1u64 << 0);"));
    assert!(lib.contains("pub const SAFE: Self = Self(1u64 << 1);"));
    assert!(!lib.contains("__r2r_crypto"), "must not emit __r2r_crypto when unused");
}

#[test]
fn refuses_invalid_bitflags_range_dups_and_collisions() {
    // Explicit bit >= 64 -> E-ZERO-BITFLAG-RANGE
    let oob_high = r#"
core "bad_bf" do
  bitflags :S do
    flag :too_high, 64
  end
end
"#;
    assert_error_code(oob_high, "E-ZERO-BITFLAG-RANGE");

    // Explicit negative bit -> E-ZERO-BITFLAG-RANGE
    let oob_neg = r#"
core "bad_bf" do
  bitflags :S do
    flag :neg, -1
  end
end
"#;
    assert_error_code(oob_neg, "E-ZERO-BITFLAG-RANGE");

    // Duplicate flag name -> E-ZERO-DUP-BITFLAG
    let dup_name = r#"
core "bad_bf" do
  bitflags :S do
    flag :read_posts, 0
    flag :read_posts, 1
  end
end
"#;
    assert_error_code(dup_name, "E-ZERO-DUP-BITFLAG");

    // Duplicate bit position -> E-ZERO-DUP-BITFLAG
    let dup_bit = r#"
core "bad_bf" do
  bitflags :S do
    flag :read_posts, 2
    flag :write_posts, 2
  end
end
"#;
    assert_error_code(dup_bit, "E-ZERO-DUP-BITFLAG");

    // Reserved flag name EMPTY -> E-ZERO-DUP-BITFLAG
    let reserved_name = r#"
core "bad_bf" do
  bitflags :S do
    flag :empty, 0
  end
end
"#;
    assert_error_code(reserved_name, "E-ZERO-DUP-BITFLAG");

    // Collision with enum name -> E-ZERO-DUP-DECL
    let enum_collision = r#"
core "bad_bf" do
  enum :Scope, variants: [:a]
  bitflags :Scope, flags: [:read]
end
"#;
    assert_error_code(enum_collision, "E-ZERO-DUP-DECL");

    // Collision with state name -> E-ZERO-DUP-DECL
    let state_collision = r#"
core "bad_bf" do
  bitflags :Account, flags: [:active]
  state :Account do
    field :n, :u64
  end
end
"#;
    assert_error_code(state_collision, "E-ZERO-DUP-DECL");
}

#[test]
fn live_rustc_no_std_sokuryu_auth_kernel_crypto_vectors_and_bitflags() {
    let files = ZeroCoreDomain.emit("sokuryu_auth.rbst", SOKURYU_AUTH_SPEC).expect("sokuryu_auth emits");
    let cargo_toml = files.get("Cargo.toml").expect("Cargo.toml");
    assert!(cargo_toml.contains(r#"default = ["ct-barriers"]"#), "crypto zero-core must default-enable ct-barriers:\n{cargo_toml}");
    assert!(cargo_toml.contains(r#"subtle = { version = "2", default-features = false, optional = true }"#), "missing subtle:\n{cargo_toml}");
    assert!(cargo_toml.contains(r#"zeroize = { version = "1", default-features = false, optional = true }"#), "missing zeroize:\n{cargo_toml}");
    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs");
    let laws_rs = files.get("tests/laws.rs").expect("tests/laws.rs");

    assert!(lib_rs.contains("#![no_std]"));
    assert!(lib_rs.contains("#![forbid(unsafe_code)]"));
    assert!(lib_rs.contains("pub mod __r2r_crypto"));

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("r2r_zero_sokuryu_auth_{}_{}", std::process::id(), nanos));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let lib_path = dir.join("lib.rs");
    let rlib_path = dir.join("libsokuryu_auth.rlib");
    let driver_path = dir.join("driver.rs");
    let driver_bin = dir.join("driver_bin");
    let laws_path = dir.join("laws.rs");
    let laws_bin = dir.join("laws_bin");
    std::fs::write(&lib_path, lib_rs).expect("write lib.rs");
    std::fs::write(&laws_path, laws_rs).expect("write laws.rs");

    let driver_src = r#"
use sokuryu_auth::*;

fn hex32(bytes: [u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn fips_180_4_sha256_vectors() {
    // Empty string vector
    assert_eq!(
        hex32(__r2r_crypto::sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    // "abc" vector via emitted DSL fn
    assert_eq!(
        hex32(hash_abc(*b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // 56-byte boundary vector (two-block padding)
    let msg56 = *b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(
        hex32(hash_block56(msg56)),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn rfc_4231_hmac_sha256_vectors_and_ct_eq() {
    // RFC 4231 Test Case 1
    let key1 = [0x0bu8; 20];
    let data1 = *b"Hi There";
    let mac1 = mac_rfc4231_tc1(key1, data1);
    assert_eq!(
        hex32(mac1),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert!(verify_hmac(key1, data1, mac1));
    let mut flipped = mac1;
    flipped[31] ^= 0x01;
    assert!(!verify_hmac(key1, data1, flipped));
    assert!(__r2r_crypto::ct_eq_32(&mac1, &mac1));
    assert!(!__r2r_crypto::ct_eq_32(&mac1, &flipped));
    assert!(!__r2r_crypto::ct_eq(&mac1, &mac1[..31]));
    assert!(__r2r_crypto::ct_eq(b"", b""));

    // RFC 4231 Test Case 2
    let mac2 = mac_rfc4231_tc2(*b"Jefe", *b"what do ya want for nothing?");
    assert_eq!(
        hex32(mac2),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // RFC 4231 Test Case 6 (key > 64 bytes -> hashed first on stack)
    let key6 = [0xaau8; 131];
    let data6 = *b"Test Using Larger Than Block-Size Key - Hash Key First";
    let mac6 = mac_rfc4231_tc6(key6, data6);
    assert_eq!(
        hex32(mac6),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn bitflags_and_rate_limit_bucket_behavior() {
    let rw = Scope::READ_POSTS.union(Scope::WRITE_POSTS);
    assert!(rw.contains(Scope::READ_POSTS));
    assert!(rw.contains(Scope::WRITE_POSTS));
    assert!(!rw.contains(Scope::ADMIN));
    assert!(rw.intersects(Scope::WRITE_POSTS));
    assert_eq!(rw.intersect(Scope::WRITE_POSTS), Scope::WRITE_POSTS);
    assert_eq!(scope_roundtrip(0xff), Scope::ALL.bits());
    assert!(!can_write(Scope::READ_POSTS));
    assert!(can_write(rw));
    assert!(can_write(Scope::ADMIN));

    let mut bucket = RateLimitBucket::new();
    assert!(bucket.check_invariants());
    assert_eq!(bucket.scopes, Scope::READ_POSTS);
    assert_eq!(bucket.audit, AuditFlag::EMPTY);
    assert!(bucket.consume(5));
    assert_eq!(bucket.tokens, 5);
    assert!(!bucket.consume(50));
    assert!(bucket.audit.contains(AuditFlag::DENIED));
    let s = bucket.grant_scope(Scope::WRITE_POSTS);
    assert!(s.contains(Scope::READ_POSTS.union(Scope::WRITE_POSTS)));
    assert_eq!(bucket.refill(100), 100);
    assert!(bucket.check_invariants());
}
"#;
    std::fs::write(&driver_path, driver_src).expect("write driver.rs");

    // 1. Compile emitted #![no_std] lib.rs with -D warnings
    let out_lib = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "sokuryu_auth", "-D", "warnings"])
        .arg(&lib_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .expect("invoke rustc on emitted lib.rs");
    assert!(
        out_lib.status.success(),
        "emitted #![no_std] lib.rs failed to compile with -D warnings:\n{}\n---lib.rs---\n{}",
        String::from_utf8_lossy(&out_lib.stderr),
        lib_rs
    );

    // 2. Compile & run driver tests with --test -D warnings
    let out_drv = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(&driver_path)
        .arg("--extern")
        .arg(format!("sokuryu_auth={}", rlib_path.display()))
        .arg("-o")
        .arg(&driver_bin)
        .output()
        .expect("invoke rustc on driver.rs");
    assert!(
        out_drv.status.success(),
        "driver.rs failed to compile:\n{}",
        String::from_utf8_lossy(&out_drv.stderr)
    );
    let run_drv = std::process::Command::new(&driver_bin).output().expect("run driver_bin");
    assert!(
        run_drv.status.success(),
        "driver_bin failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run_drv.stdout),
        String::from_utf8_lossy(&run_drv.stderr)
    );

    // 3. Compile & run emitted tests/laws.rs with --test -D warnings
    let out_laws = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(&laws_path)
        .arg("--extern")
        .arg(format!("sokuryu_auth={}", rlib_path.display()))
        .arg("-o")
        .arg(&laws_bin)
        .output()
        .expect("invoke rustc on emitted laws.rs");
    assert!(
        out_laws.status.success(),
        "emitted laws.rs failed to compile with -D warnings:\n{}\n---laws.rs---\n{}",
        String::from_utf8_lossy(&out_laws.stderr),
        laws_rs
    );
    let run_laws = std::process::Command::new(&laws_bin).output().expect("run laws_bin");
    assert!(
        run_laws.status.success(),
        "emitted laws_bin failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run_laws.stdout),
        String::from_utf8_lossy(&run_laws.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lower_ir_round_trip_with_bitflags_and_crypto() {
    let module = lower_to_ir("sokuryu_auth.rbst", SOKURYU_AUTH_SPEC).expect("lower_to_ir succeeds");
    assert!(module.no_std);
    let scope_struct = module.structs.iter().find(|s| s.name == "Scope").expect("Scope struct lowered");
    assert_eq!(scope_struct.fields.len(), 1);
    assert_eq!(scope_struct.fields[0].name, "bits");
    assert_eq!(scope_struct.fields[0].ty, IrType::U64);
    assert!(module.consts.iter().any(|c| c.name == "Scope__READ_POSTS"));
    assert!(module.consts.iter().any(|c| c.name == "Scope__ALL"));
    assert!(module.consts.iter().any(|c| c.name == "AuditFlag__DENIED"));

    let verify_fn = module.functions.iter().find(|f| f.name == "verify_hmac").expect("verify_hmac fn");
    let has_hmac = verify_fn.body.iter().any(|s| matches!(s, IrStmt::Let { value: IrExpr::Call { func, .. }, .. } if func == "crypto::hmac_sha256"));
    let has_ct_eq = verify_fn.body.iter().any(|s| matches!(s, IrStmt::Expr(IrExpr::Call { func, .. }) if func == "crypto::ct_eq"));
    assert!(has_hmac, "expected crypto::hmac_sha256 call in verify_hmac");
    assert!(has_ct_eq, "expected crypto::ct_eq call in verify_hmac");

    let hash_fn = module.functions.iter().find(|f| f.name == "hash_abc").expect("hash_abc fn");
    let has_sha = hash_fn.body.iter().any(|s| matches!(s, IrStmt::Expr(IrExpr::Call { func, .. }) if func == "crypto::sha256"));
    assert!(has_sha, "expected crypto::sha256 call in hash_abc");
}

#[test]
fn live_cargo_ct_barriers_subtle_and_zeroize_compile_and_pass_laws() {
    let files = ZeroCoreDomain.emit("sokuryu_auth.rbst", SOKURYU_AUTH_SPEC).expect("emits");
    let dir = std::env::temp_dir().join(format!(
        "r2r_zero_dsl_ct_barriers_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(&full, content).expect("write emitted file");
    }
    let lock = r#"version = 4

[[package]]
name = "sokuryu_auth"
version = "0.1.0"
dependencies = [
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
    std::fs::write(dir.join("Cargo.lock"), lock).expect("write Cargo.lock");
    let ct_test = r#"use sokuryu_auth::{__r2r_crypto, mac_rfc4231_tc1, mac_rfc4231_tc6, verify_hmac};

#[test]
fn ct_barriers_executes_subtle_and_zeroize_paths() {
    let key1 = [0x0bu8; 20];
    let data1 = *b"Hi There";
    let mac1 = mac_rfc4231_tc1(key1, data1);
    assert!(verify_hmac(key1, data1, mac1));
    let mut flipped = mac1;
    flipped[31] ^= 0x01;
    assert!(!verify_hmac(key1, data1, flipped));
    assert!(__r2r_crypto::ct_eq_32(&mac1, &mac1));
    assert!(!__r2r_crypto::ct_eq_32(&mac1, &flipped));
    assert!(__r2r_crypto::ct_eq(&mac1, &mac1));
    assert!(!__r2r_crypto::ct_eq(&mac1, &flipped));
    assert!(!__r2r_crypto::ct_eq(&mac1, &mac1[..31]));
    assert!(__r2r_crypto::ct_eq(b"", b""));
    let mac6 = mac_rfc4231_tc6([0xaau8; 131], *b"Test Using Larger Than Block-Size Key - Hash Key First");
    assert_eq!(mac6[0], 0x60);
    assert_eq!(mac6[31], 0x54);
}
"#;
    std::fs::write(dir.join("tests/ct_barriers_runtime.rs"), ct_test).expect("write ct_barriers_runtime.rs");

    let target_dir = std::env::temp_dir().join("r2r_zero_dsl_ct_barriers_target");
    let run = |offline: bool| {
        let mut cmd = std::process::Command::new("cargo");
        cmd.args(["test", "--locked"]);
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(dir.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("RUSTFLAGS", "-Dwarnings");
        cmd.output().expect("invoke cargo test")
    };
    let mut out = run(true);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline") || err.contains("no matching package named") {
            out = run(false);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "ct-barriers cargo test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
