use r2r_zero_dsl::anneal::{
    audit_receipt_v3_for_profile, emit_zero_anneal_bundle, emit_zero_anneal_v2_bundle,
    has_v2_memory_constructs, preflight_bundle, verify_bundle_with_cargo_anneal, AnnealBundle,
    AnnealProfile, AnnealRunStatus, ZERO_ANNEAL_V2_ROOT,
};
use r2r_zero_dsl::{compile, emit_files, emit_via_ir, is_pure_ir_compatible, ZeroCoreIr};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDirGuard {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = format!("r2r_zero_anneal_{label}_{}_{id}", std::process::id());
    let dir = std::env::temp_dir().join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    TempDirGuard(dir)
}

const RICH_SPEC: &str = r#"
core "anneal_zero_ledger", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  enum :Status, variants: [:idle, :active, :halted]

  bitflags :Scope do
    flag :read_posts, 0
    flag :write_posts, 1
    flag :admin, 3
  end

  state :Account do
    field :balance, :u64, default: 0, min: 0, max: 1_000_000
    field :delta, :i32, default: 0, min: -100, max: 100
    field :status, :Status, default: :idle
    field :digest, :bytes32
  end

  step :credit, state: :Account, returns: :u64 do
    param :amount, :u64, min: 1, max: 100_000
    body do |state, amount|
      state.balance = state.balance.saturating_add(amount)
      state.balance
    end
  end

  fn :clamp_i64, returns: :i64 do
    param :v, :i64, min: 0, max: 9_000
    body do |v|
      v
    end
  end

  law :credit_monotonic, cases: 32 do
    forall :amount, :u64, min: 1, max: 1_000
    body do |amount|
      acc = Account.new
      before = acc.balance
      after = acc.credit(amount)
      after >= before
    end
  end
end
"#;

fn rich_ir() -> ZeroCoreIr {
    compile("rich.rbst", RICH_SPEC).expect("rich core unit compiles")
}

fn build_and_run(dir: &Path, crate_name: &str, source: &str, driver: &str) -> String {
    let lib = dir.join("lib.rs");
    fs::write(&lib, source).expect("write lib.rs");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", crate_name, "-D", "warnings", "--out-dir"])
        .arg(dir)
        .arg(&lib)
        .output()
        .expect("rustc is available");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "rustc failed:\n{stderr}");
    assert!(stderr.trim().is_empty(), "rustc warnings:\n{stderr}");
    let rlib = dir.join(format!("lib{crate_name}.rlib"));
    assert!(rlib.exists(), "missing rlib {}", rlib.display());
    let driver_path = dir.join("driver.rs");
    fs::write(&driver_path, driver).expect("write driver");
    let exe = dir.join("driver");
    let out2 = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-L"])
        .arg(dir)
        .arg("--extern")
        .arg(format!("{crate_name}={}", rlib.display()))
        .arg("-o")
        .arg(&exe)
        .arg(&driver_path)
        .output()
        .expect("rustc driver");
    assert!(out2.status.success(), "driver build failed: {}", String::from_utf8_lossy(&out2.stderr));
    let run = Command::new(&exe).output().expect("run driver");
    assert!(run.status.success(), "driver failed: {}", String::from_utf8_lossy(&run.stderr));
    String::from_utf8_lossy(&run.stdout).to_string()
}

#[test]
fn emitted_zero_profile_v1_passes_preflight_and_rustc_oracle() {
    let bundle: AnnealBundle = emit_zero_anneal_bundle(&rich_ir());
    assert_eq!(bundle.roots, vec!["zero_core_scalar_valid".to_string()]);
    assert!(bundle.rust_source.starts_with("#![no_std]\n#![forbid(unsafe_code)]\n\n"));
    for banned in ["f32", "f64", "panic!(", ".unwrap(", ".expect(", "&mut "] {
        assert!(!bundle.rust_source.contains(banned), "lib.rs contains {banned}");
    }
    assert!(bundle.spec_lean.contains("zeroCoreScalarValid"));
    let root = bundle
        .rust_source
        .split("pub fn zero_core_scalar_valid()")
        .nth(1)
        .expect("root fn");
    assert!(!root.contains("valid_enum_tag("), "root must be self-contained");
    assert!(root.contains("SCOPE_ADMIN_BIT"));
    assert!(root.contains("ACCOUNT_BALANCE_MAX"));
    let fuel: usize = bundle
        .proof_lean
        .split("execProg (entryProgForBody Captured.program 0) ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("fuel in proof")
        .parse()
        .expect("numeric fuel");
    assert!(fuel >= 512 && (fuel - 512) % 64 == 0, "unexpected fuel {fuel}");
    let preflight = preflight_bundle(&bundle);
    assert!(preflight.is_ok(), "{preflight:?}");

    let dir = temp_dir("rustc_ok");
    let driver = format!(
        "fn main() {{ println!(\"{{}}\", {}::zero_core_scalar_valid()); }}\n",
        bundle.crate_name
    );
    let stdout = build_and_run(&dir.0, &bundle.crate_name, &bundle.rust_source, &driver);
    assert_eq!(stdout.trim(), "1");
}

#[test]
fn invalid_zero_mutant_compiles_and_returns_zero() {
    let mut ir = rich_ir();
    ir.states[0].fields[0].min = Some(2_000_000);
    ir.bitflags[0].flags[1].bit = 0;
    let bundle = emit_zero_anneal_bundle(&ir);
    assert!(preflight_bundle(&bundle).is_ok());
    let dir = temp_dir("rustc_mutant");
    let driver = format!(
        "fn main() {{ assert_eq!({}::zero_core_scalar_valid(), 0); }}\n",
        bundle.crate_name
    );
    let stdout = build_and_run(&dir.0, &bundle.crate_name, &bundle.rust_source, &driver);
    assert_eq!(stdout.trim(), "");

    // One-sided out-of-range lower bound on narrow unsigned type (u8 min = 300, max = None).
    let mut ir2 = rich_ir();
    ir2.states[0].fields[0].ty = r2r_zero_dsl::ir::ZeroType::U8;
    ir2.states[0].fields[0].min = Some(300);
    ir2.states[0].fields[0].max = None;
    let bundle2 = emit_zero_anneal_bundle(&ir2);
    assert!(preflight_bundle(&bundle2).is_ok());
    let dir2 = temp_dir("rustc_mutant_u8_min");
    let driver2 = format!(
        "fn main() {{ assert_eq!({}::zero_core_scalar_valid(), 0); }}\n",
        bundle2.crate_name
    );
    let stdout2 = build_and_run(&dir2.0, &bundle2.crate_name, &bundle2.rust_source, &driver2);
    assert_eq!(stdout2.trim(), "");
}

#[test]
fn live_cargo_anneal_verifies_positive_and_kills_negative_mutant() {
    let positive = emit_zero_anneal_bundle(&rich_ir());
    let mut ir = rich_ir();
    ir.bitflags[0].flags[2].bit = 64;
    let negative = emit_zero_anneal_bundle(&ir);
    assert!(preflight_bundle(&positive).is_ok());
    assert!(preflight_bundle(&negative).is_ok());
    if r2r_core::skip_live_anneal_requested() {
        eprintln!("R2R_SKIP_LIVE_ANNEAL=1; skipping live cargo-anneal verification");
        return;
    }
    let installed = Command::new("cargo")
        .args(["anneal", "--version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !installed {
        eprintln!("cargo-anneal unavailable; live oracle skipped");
        return;
    }

    let pos_dir = temp_dir("anneal_positive");
    let pos = verify_bundle_with_cargo_anneal(&positive, &pos_dir.0);
    if pos.status == AnnealRunStatus::SetupRequired {
        eprintln!("cargo-anneal setup required; live oracle skipped: {}", pos.detail);
        return;
    }
    assert_eq!(pos.status, AnnealRunStatus::Verified, "positive: {}", pos.detail);
    let audit = pos.audit.as_ref().expect("verified run must carry an audit");
    assert!(audit.valid && audit.untainted, "{audit:?}");
    let receipt = pos.receipt.as_ref().expect("verified run must carry a receipt");
    assert_eq!(receipt.schema_version, 3);
    assert!(receipt.taint_reasons.is_empty());
    let sandbox = receipt.elaboration_sandbox.as_deref().unwrap_or("");
    assert!(!sandbox.is_empty() && sandbox != "none", "sandbox: {sandbox:?}");

    let neg_dir = temp_dir("anneal_negative");
    let neg = verify_bundle_with_cargo_anneal(&negative, &neg_dir.0);
    assert_eq!(neg.status, AnnealRunStatus::Failed, "mutant must be killed: {}", neg.detail);
}

const OTP_FRAME_SPEC: &str = r#"
core "otp_frame" do
  set :version, "0.1.0"
  frame :PacketHeader, magic: "R2R1", version: 1, max_payload: 4096 do
    field :epoch_id, :u64
    field :offset, :u64
    field :payload_len, :u32, max: 4096
    field :flags, :u8
  end
  frame :AuxTag, magic: "AUX0", version: 2, max_payload: 512 do
    field :seq, :i32, min: -10, max: 1000
    field :active, :bool
    field :nonce, :bytes4
  end
end
"#;

#[test]
fn frame_codec_compiles_warning_free_and_roundtrips_oracle() {
    let ir = compile("otp_frame.rbst", OTP_FRAME_SPEC).expect("otp_frame compiles");
    assert_eq!(ir.frames.len(), 2);
    assert_eq!(ir.frames[0].header_size(), Some(26));
    assert_eq!(ir.frames[1].header_size(), Some(14));
    assert!(!is_pure_ir_compatible(&ir));

    let files = emit_files(&ir);
    let lib_src = files.get("src/lib.rs").expect("emitted src/lib.rs");
    let (via_ir_files, _, _) = emit_via_ir("otp_frame.rbst", OTP_FRAME_SPEC).expect("emit_via_ir");
    assert_eq!(via_ir_files.get("src/lib.rs"), Some(lib_src));
    assert!(!lib_src.contains(".unwrap(") && !lib_src.contains("unsafe {"));

    let driver = r#"
use otp_frame::{AuxTag, FrameError, PacketHeader};
fn main() {
    assert_eq!(PacketHeader::HEADER_SIZE, 26);
    assert_eq!(PacketHeader::MAX_PAYLOAD, 4096);
    assert_eq!(PacketHeader::MAGIC, *b"R2R1");
    assert_eq!(PacketHeader::VERSION, 1);
    let hdr = PacketHeader { epoch_id: 42, offset: 1024, payload_len: 5, flags: 0x03 };
    let mut small = [0u8; 25];
    assert_eq!(hdr.encode_header(&mut small), Err(FrameError::BufferTooSmall));
    let mut wire = [0u8; 31];
    assert_eq!(hdr.encode_header(&mut wire), Ok(26));
    wire[26..31].copy_from_slice(b"hello");
    let (dec, rest) = PacketHeader::decode_header(&wire).expect("decode");
    assert_eq!(dec, hdr);
    assert_eq!(rest, b"hello");
    assert_eq!(PacketHeader::decode_header(&wire[..25]), Err(FrameError::Truncated));
    let mut bad_magic = wire; bad_magic[0] = b'X';
    assert_eq!(PacketHeader::decode_header(&bad_magic), Err(FrameError::BadMagic));
    let mut bad_ver = wire; bad_ver[4] = 9;
    assert_eq!(PacketHeader::decode_header(&bad_ver), Err(FrameError::UnsupportedVersion));
    let bad_hdr = PacketHeader { payload_len: 4097, ..hdr };
    assert_eq!(bad_hdr.encode_header(&mut wire), Err(FrameError::FieldOutOfBounds));
    let mut bad_wire = wire; bad_wire[21..25].copy_from_slice(&4097u32.to_le_bytes());
    assert_eq!(PacketHeader::decode_header(&bad_wire), Err(FrameError::FieldOutOfBounds));
    let aux = AuxTag { seq: -7, active: true, nonce: [1, 2, 3, 4] };
    let mut abuf = [0u8; 16];
    assert_eq!(aux.encode_header(&mut abuf), Ok(14));
    let (adec, arest) = AuxTag::decode_header(&abuf).expect("aux decode");
    assert_eq!(adec, aux); assert_eq!(arest.len(), 2);
    let mut bad_bool = abuf; bad_bool[9] = 2;
    assert_eq!(AuxTag::decode_header(&bad_bool), Err(FrameError::FieldOutOfBounds));
    println!("FRAME_OK");
}
"#;
    let dir = temp_dir("frame_oracle");
    let stdout = build_and_run(&dir.0, "otp_frame", lib_src, driver);
    assert_eq!(stdout.trim(), "FRAME_OK");
}

#[test]
fn frame_analyzer_rejects_invalid_specs() {
    let cases = [
        ("bad_magic", r#"core "t" do frame :H, magic: "BAD" do field :x, :u8 end end"#),
        ("empty_frame", r#"core "t" do frame :Empty, magic: "R2R1" do end end"#),
        ("dup_field", r#"core "t" do frame :H do field :x, :u8; field :x, :u16 end end"#),
        ("float_field", r#"core "t" do frame :H do field :x, :f32 end end"#),
        ("float_allowed_still_rejected", r#"core "t" do set :float, :allow; frame :H do field :x, :f64 end end"#),
        ("min_gt_max", r#"core "t" do frame :H do field :x, :u32, min: 100, max: 10 end end"#),
        ("dup_type", r#"core "t" do state :Dup do field :a, :u8 end; frame :Dup do field :b, :u8 end end"#),
    ];
    for (label, src) in cases {
        assert!(compile(&format!("{label}.rbst"), src).is_err(), "case `{label}` must be rejected");
    }
}

#[test]
fn zero_frame_v2_bundle_live_verified_and_mutant_killed() {
    let ir = compile("otp_frame.rbst", OTP_FRAME_SPEC).expect("otp_frame compiles");
    assert!(has_v2_memory_constructs(&ir));
    assert!(has_v2_memory_constructs(&rich_ir()));

    let state_v2 = emit_zero_anneal_v2_bundle(&rich_ir());
    assert!(preflight_bundle(&state_v2).is_ok(), "{:?}", preflight_bundle(&state_v2));
    let sdir = temp_dir("v2_state_rustc");
    let sdrv = format!("fn main() {{ assert_eq!({}::{ZERO_ANNEAL_V2_ROOT}(&[]), 1); }}\n", state_v2.crate_name);
    build_and_run(&sdir.0, &state_v2.crate_name, &state_v2.rust_source, &sdrv);

    let bundle = emit_zero_anneal_v2_bundle(&ir);
    assert_eq!(bundle.profile, AnnealProfile::V2Memory);
    assert_eq!(bundle.roots, vec![ZERO_ANNEAL_V2_ROOT.to_string()]);
    assert!(preflight_bundle(&bundle).is_ok(), "{:?}", preflight_bundle(&bundle));

    let mut mutant = bundle.clone();
    assert!(mutant.rust_source.contains("magic: [0x52u8, 0x32u8, 0x52u8, 0x31u8]"));
    mutant.rust_source = mutant.rust_source.replacen(
        "magic: [0x52u8, 0x32u8, 0x52u8, 0x31u8]",
        "magic: [0x53u8, 0x32u8, 0x52u8, 0x31u8]",
        1,
    );
    assert!(preflight_bundle(&mutant).is_ok());

    let rdir = temp_dir("v2_frame_rustc");
    let rdrv = format!("
        fn main() {{
            assert_eq!({c}::{ZERO_ANNEAL_V2_ROOT}(&[]), 1);
            assert_eq!({c}::{ZERO_ANNEAL_V2_ROOT}(&[0u8; 32]), 1);
        }}",
        c = bundle.crate_name
    );
    build_and_run(&rdir.0, &bundle.crate_name, &bundle.rust_source, &rdrv);
    let mdir = temp_dir("v2_frame_mutant_rustc");
    let mdrv = format!("fn main() {{ assert_eq!({}::{ZERO_ANNEAL_V2_ROOT}(&[]), 0); }}\n", mutant.crate_name);
    build_and_run(&mdir.0, &mutant.crate_name, &mutant.rust_source, &mdrv);

    if r2r_core::skip_live_anneal_requested() {
        eprintln!("R2R_SKIP_LIVE_ANNEAL=1; skipping live cargo-anneal verification");
        return;
    }

    let installed = Command::new("cargo")
        .args(["anneal", "--version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    assert!(installed, "cargo-anneal must be installed in raj-dev for live Profile v2 verification");

    let pos_dir = temp_dir("v2_live_pos");
    let pos = verify_bundle_with_cargo_anneal(&bundle, &pos_dir.0);
    assert_eq!(pos.status, AnnealRunStatus::Verified, "v2 positive failed: {}", pos.detail);
    let audit = pos.audit.as_ref().expect("v2 positive must carry audit");
    assert!(audit.valid && audit.untainted, "{audit:?}");
    let receipt = pos.receipt.as_ref().expect("v2 positive must carry receipt");
    assert_eq!(receipt.schema_version, 3);
    assert_eq!(receipt.status, "selected_unit_verified");
    assert!(receipt.taint_reasons.is_empty());
    let sandbox = receipt.elaboration_sandbox.as_deref().unwrap_or("");
    assert!(!sandbox.is_empty() && sandbox != "none", "sandbox={sandbox:?}");
    assert!(
        receipt.assumptions.iter().any(|a| a.to_ascii_lowercase().contains("profile v2")),
        "expected Profile v2 assumption, got {:?}",
        receipt.assumptions
    );
    let re_audit = audit_receipt_v3_for_profile(&serde_json::to_string(receipt).expect("ser"), AnnealProfile::V2Memory);
    assert!(re_audit.valid && re_audit.untainted, "{re_audit:?}");

    let neg_dir = temp_dir("v2_live_neg");
    let neg = verify_bundle_with_cargo_anneal(&mutant, &neg_dir.0);
    assert_eq!(neg.status, AnnealRunStatus::Failed, "v2 mutant must be killed: {}", neg.detail);
}

#[test]
fn frame_hygienic_locals_and_tight_multi_frame_v2_layout() {
    let spec = r#"
core "hygienic_tight" do
  set :version, "0.1.0"
  state :Buf do
    field :key, :bytes16
  end
  frame :TightA, magic: "T001", version: 1, max_payload: 4294967285 do
    field :hdr, :u8
    field :rest, :u32
  end
  frame :TightB, magic: "T002", version: 2, max_payload: 64 do
    field :len, :u16
  end
end
"#;
    let ir = compile("hygienic_tight.rbst", spec).expect("hygienic_tight compiles");
    assert_eq!(ir.frames[0].header_size(), Some(10));
    let files = emit_files(&ir);
    let lib_src = files.get("src/lib.rs").expect("src/lib.rs");
    let drv = r#"
use hygienic_tight::TightA;
fn main() {
    let a = TightA { hdr: 7, rest: 99 };
    let mut buf = [0u8; 12];
    assert_eq!(a.encode_header(&mut buf), Ok(10));
    buf[10..12].copy_from_slice(b"ok");
    let (dec, tail) = TightA::decode_header(&buf).expect("decode");
    assert_eq!(dec, a);
    assert_eq!(tail, b"ok");
}
"#;
    let dir = temp_dir("frame_hygienic");
    build_and_run(&dir.0, "hygienic_tight", lib_src, drv);

    let bundle = emit_zero_anneal_v2_bundle(&ir);
    assert!(preflight_bundle(&bundle).is_ok(), "{:?}", preflight_bundle(&bundle));
    let v2_dir = temp_dir("v2_tight_multi");
    let v2_drv = format!("fn main() {{ assert_eq!({}::{ZERO_ANNEAL_V2_ROOT}(&[]), 1); }}
", bundle.crate_name);
    build_and_run(&v2_dir.0, &bundle.crate_name, &bundle.rust_source, &v2_drv);
}
