use r2r_compose::{
    analyze_with_policy, build_boundary_lock, build_boundary_lock_with_context, compile,
    compile_with_policy, discover_lock_context, emit_crate, extract_vetted_ct_primitives,
    render_boundary_lock, verify_against_lock, verify_self_digest, BoundaryLockContext,
    ComposeDomain, BOUNDARY_LOCK_SCHEMA_VERSION,
};
use r2r_core::r2r_laws::ct_verify::{CtDisasmReport, DseDisasmReport};
use r2r_core::r2r_laws::CtReceipt;

fn sample_ct_reports() -> Vec<CtDisasmReport> {
    vec![CtDisasmReport { symbol: "sign_token".into(), instruction_count: 16, forward_cond_branches: 0, backward_cond_branches: 0, in_loop_cond_branches: 0, var_time_div_insns: 0 }]
}
fn sample_dse_reports() -> Vec<DseDisasmReport> {
    vec![DseDisasmReport { symbol: "wipe_key".into(), instruction_count: 8, zero_store_evidence: 1 }]
}
fn passing_receipt(prims: BTreeMap<String, String>) -> CtReceipt {
    CtReceipt::new("crypto_core", "x86_64", "ab".repeat(32), "x86_64-unknown-linux-gnu", Vec::new(), sample_ct_reports(), sample_dse_reports(), prims, true, true)
}
use r2r_core::{CompileError, CompilePolicy, Domain, DomainRegistry, InvariantSuite, Profiler};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "r2r_compose_bv2_{}_{}_{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn write(&self, rel: &str, body: &str) -> PathBuf {
        let p = self.path.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&p, body).expect("write fixture");
        p
    }

    fn path_str(&self, rel: &str) -> String {
        self.path.join(rel).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn assert_code(res: Result<impl std::fmt::Debug, CompileError>, expected: &str) {
    let err = res.expect_err(&format!("expected error code {expected}, got Ok"));
    let codes: Vec<&str> = err
        .diagnostics
        .iter()
        .filter_map(|d| d.code.as_deref())
        .collect();
    assert!(
        codes.contains(&expected),
        "expected diagnostic code {expected}, got {codes:?}: {err}"
    );
}

const CLI_SRC: &str = r#"
cli "edge_cli", version: "0.1.0" do
  command :ping do
  end
end
"#;

const CORE_CRYPTO_SRC: &str = r#"
core "crypto_core", version: "0.1.0" do
  step :sign_token, returns: :string, effects: [:crypto, :constant_time] do
    param :payload, :string
  end
end
"#;

const COMPOSE_SRC: &str = r#"
compose :secure_app do
  shape :SignReq do
    field :payload, :string
  end

  part :edge, dsl: :cli
  part :vault, dsl: :zero_core

  output :binary do
    entry :edge
    connect :edge, to: :vault, over: :direct do
      operation :sign_token, takes: :SignReq, gives: :string, effects: [:crypto, :constant_time]
    end
  end
end
"#;

fn write_base_parts(dir: &TempDir) -> String {
    dir.write("edge.rbst", CLI_SRC);
    dir.write("vault.rbst", CORE_CRYPTO_SRC);
    dir.path_str("compose.rbst")
}

#[test]
fn v2_schema_emission_and_self_digest_verification() {
    assert_eq!(BOUNDARY_LOCK_SCHEMA_VERSION, 2);
    let dir = TempDir::new("emit_v2");
    let compose_path = write_base_parts(&dir);
    let (ir, analyzed) = compile(&compose_path, COMPOSE_SRC).expect("compile");
    assert_eq!(analyzed.boundary_lock.schema_version, 2);
    verify_self_digest(&analyzed.boundary_lock).expect("valid v2 self digest");

    let direct_lock = build_boundary_lock(&ir, &analyzed.links);
    assert_eq!(direct_lock, analyzed.boundary_lock);
    verify_self_digest(&direct_lock).expect("build_boundary_lock backward-compat v2");

    let mut custom_prims = BTreeMap::new();
    custom_prims.insert("zeroize@1.8.1".to_string(), "deadbeef".to_string());
    let custom_ctx = BoundaryLockContext {
        vetted_ct_primitives: custom_prims,
        ct_receipt_sha256: Some("cafebabe".to_string()),
    };
    let ctx_lock = build_boundary_lock_with_context(&ir, &analyzed.links, &custom_ctx);
    verify_self_digest(&ctx_lock).expect("custom context self digest");
    assert_eq!(ctx_lock.ct_receipt_sha256.as_deref(), Some("cafebabe"));

    let files = emit_crate(&ir, &analyzed, &r2r_compose::NoopPartProvider).expect("emit");
    let lock_json = files.get("boundary.lock").expect("emitted boundary.lock");
    verify_against_lock(&analyzed.boundary_lock, lock_json).expect("v2 lock verifies against self");
}

#[test]
fn rejects_schema_v1_and_tampered_digests_fail_closed() {
    let dir = TempDir::new("tamper");
    let compose_path = write_base_parts(&dir);
    let (_ir, analyzed) = compile(&compose_path, COMPOSE_SRC).expect("compile");
    let v2_lock = analyzed.boundary_lock.clone();

    let mut v1_lock = v2_lock.clone();
    v1_lock.schema_version = 1;
    let v1_json = render_boundary_lock(&v1_lock);
    assert_code(verify_self_digest(&v1_lock), "E-COMPOSE-BOUNDARY-LOCK");
    assert_code(verify_against_lock(&v2_lock, &v1_json), "E-COMPOSE-BOUNDARY-LOCK");

    let mut bad_sha256 = v2_lock.clone();
    bad_sha256.digests.sha256 = "0".repeat(64);
    assert_code(verify_self_digest(&bad_sha256), "E-COMPOSE-BOUNDARY-TAMPERED");
    assert_code(
        verify_against_lock(&v2_lock, &render_boundary_lock(&bad_sha256)),
        "E-COMPOSE-BOUNDARY-TAMPERED",
    );

    let mut bad_sha384 = v2_lock.clone();
    bad_sha384.digests.sha384 = "f".repeat(96);
    assert_code(verify_self_digest(&bad_sha384), "E-COMPOSE-BOUNDARY-TAMPERED");

    let mut bad_fp = v2_lock.clone();
    bad_fp.compose_fp = format!("r2r1:{}", "a".repeat(64));
    assert_code(verify_self_digest(&bad_fp), "E-COMPOSE-BOUNDARY-TAMPERED");

    let mut bad_op_fp = v2_lock.clone();
    bad_op_fp.boundaries[0].operations[0].op_fp = format!("r2r1:{}", "b".repeat(64));
    assert_code(verify_self_digest(&bad_op_fp), "E-COMPOSE-BOUNDARY-TAMPERED");

    let mut sneaky_field_edit = v2_lock.clone();
    sneaky_field_edit.compose_name = "evil_app".to_string();
    assert_code(verify_self_digest(&sneaky_field_edit), "E-COMPOSE-BOUNDARY-TAMPERED");
}

#[test]
fn extracts_ct_primitives_from_cargo_lock_and_detects_drift() {
    let sample_cargo_lock = r#"
version = 3

[[package]]
name = "serde"
version = "1.0.215"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "deadbeef"

[[package]]
name = "subtle"
version = "2.6.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1111aaaa"
dependencies = [
 "serde",
]

[[package]]
name = "zeroize"
version = "1.8.1"
checksum = "2222bbbb"

[[package]]
name = "ring"
version = "0.17.8"
checksum = "3333cccc"

[[package]]
name = "aws-lc-rs"
version = "1.11.0"
checksum = "4444dddd"

[[package]]
name = "aws-lc-sys"
version = "0.24.0"
checksum = "5555eeee"

[[package]]
name = "aws-lc-fips-sys"
version = "0.13.0"
checksum = "6666ffff"

[[package]]
name = "subtle"
version = "2.5.0"
"#;
    let extracted = extract_vetted_ct_primitives(sample_cargo_lock);
    assert_eq!(extracted.len(), 7);
    assert_eq!(extracted.get("subtle@2.6.1").map(String::as_str), Some("1111aaaa"));
    assert_eq!(extracted.get("zeroize@1.8.1").map(String::as_str), Some("2222bbbb"));
    assert_eq!(extracted.get("ring@0.17.8").map(String::as_str), Some("3333cccc"));
    assert_eq!(extracted.get("aws-lc-rs@1.11.0").map(String::as_str), Some("4444dddd"));
    assert_eq!(extracted.get("aws-lc-sys@0.24.0").map(String::as_str), Some("5555eeee"));
    assert_eq!(extracted.get("aws-lc-fips-sys@0.13.0").map(String::as_str), Some("6666ffff"));
    assert_eq!(extracted.get("subtle@2.5.0").map(String::as_str), Some("UNVERIFIED_SOURCE_NO_CHECKSUM"));
    assert!(!extracted.contains_key("serde@1.0.215"));

    let clean_cargo_lock = sample_cargo_lock.replace("[[package]]\nname = \"subtle\"\nversion = \"2.5.0\"\n", "");
    let dir = TempDir::new("ct_drift");
    let compose_path = write_base_parts(&dir);
    dir.write("Cargo.lock", &clean_cargo_lock);
    let (_ir, pinned) = compile(&compose_path, COMPOSE_SRC).expect("compile with Cargo.lock");
    assert_eq!(pinned.boundary_lock.vetted_ct_primitives, extract_vetted_ct_primitives(&clean_cargo_lock));
    let pinned_json = render_boundary_lock(&pinned.boundary_lock);
    dir.write("boundary.lock", &pinned_json);

    // Mutating subtle checksum in Cargo.lock must trigger E-COMPOSE-BOUNDARY-DRIFT
    let mutated_lock = clean_cargo_lock.replace("1111aaaa", "9999ffff");
    dir.write("Cargo.lock", &mutated_lock);
    assert_code(compile(&compose_path, COMPOSE_SRC), "E-COMPOSE-BOUNDARY-DRIFT");

    // Removing Cargo.lock so pinned CT primitives vanish must also trigger E-COMPOSE-BOUNDARY-DRIFT
    fs::remove_file(dir.path.join("Cargo.lock")).expect("remove Cargo.lock");
    assert_code(compile(&compose_path, COMPOSE_SRC), "E-COMPOSE-BOUNDARY-DRIFT");
}

#[test]
fn sibling_ct_receipt_pins_digest_and_rejects_tamper_or_drift() {
    let dir = TempDir::new("ct_receipt");
    let compose_path = write_base_parts(&dir);
    let mut rcpt_prims = BTreeMap::new();
    rcpt_prims.insert("subtle@2.6.1".to_string(), "abcd1234".to_string());
    let receipt = passing_receipt(rcpt_prims);
    let receipt_json = receipt.to_json_pretty().expect("serialize ct receipt");
    dir.write("ct-receipt.json", &receipt_json);

    let ctx = discover_lock_context(&dir.path).expect("discover context");
    assert_eq!(ctx.ct_receipt_sha256.as_deref(), Some(receipt.receipt_sha256.as_str()));
    assert_eq!(ctx.vetted_ct_primitives.get("subtle@2.6.1").map(String::as_str), Some("abcd1234"));

    let (ir, analyzed) = compile(&compose_path, COMPOSE_SRC).expect("compile with ct-receipt.json");
    assert_eq!(analyzed.boundary_lock.ct_receipt_sha256.as_deref(), Some(receipt.receipt_sha256.as_str()));
    let explicit = build_boundary_lock_with_context(&ir, &analyzed.links, &ctx);
    assert_eq!(explicit, analyzed.boundary_lock);

    let pinned_json = render_boundary_lock(&analyzed.boundary_lock);
    dir.write("boundary.lock", &pinned_json);
    compile(&compose_path, COMPOSE_SRC).expect("matching receipt and lock succeed");

    // Replacing sibling ct-receipt.json with a different valid receipt -> drift
    let receipt2 = CtReceipt::new("crypto_core", "aarch64", "cd".repeat(32), "aarch64-unknown-linux-gnu", Vec::new(), sample_ct_reports(), sample_dse_reports(), analyzed.boundary_lock.vetted_ct_primitives.clone(), true, true);
    dir.write("ct-receipt.json", &receipt2.to_json_pretty().unwrap());
    assert_code(compile(&compose_path, COMPOSE_SRC), "E-COMPOSE-BOUNDARY-DRIFT");

    // Tampering sibling ct-receipt.json without valid digest -> E-COMPOSE-BOUNDARY-LOCK
    let tampered_receipt = receipt_json.replace("crypto_core", "evil_core");
    dir.write("ct-receipt.json", &tampered_receipt);
    assert_code(compile(&compose_path, COMPOSE_SRC), "E-COMPOSE-BOUNDARY-LOCK");
}

#[test]
fn release_and_fips_fail_closed_without_boundary_lock_and_propagate_table_flags() {
    let dir = TempDir::new("strict_policy");
    let compose_path = write_base_parts(&dir);

    let release_policy = CompilePolicy { release: true, ..CompilePolicy::default() };
    let fips_policy = CompilePolicy { fips_strict: true, ..CompilePolicy::default() };
    let fips_pqc_policy = CompilePolicy {
        fips_strict: true,
        pqc_strict: true,
        ..CompilePolicy::default()
    };

    // Missing boundary.lock fails closed under --release and --fips via compile_with_policy
    assert_code(compile_with_policy(&compose_path, COMPOSE_SRC, &release_policy), "E-COMPOSE-BOUNDARY-LOCK-MISSING");
    assert_code(compile_with_policy(&compose_path, COMPOSE_SRC, &fips_policy), "E-COMPOSE-BOUNDARY-LOCK-MISSING");

    // Also fail closed via analyze_with_policy when path is empty under strict policy
    let (mut ir, _) = compile(&compose_path, COMPOSE_SRC).expect("dev compile");
    ir.path.clear();
    assert_code(analyze_with_policy(&ir, &release_policy), "E-COMPOSE-BOUNDARY-LOCK-MISSING");
    assert_code(analyze_with_policy(&ir, &fips_policy), "E-COMPOSE-BOUNDARY-LOCK-MISSING");

    // Also fail closed via ComposeDomain + DomainRegistry
    let domain = ComposeDomain::standalone();
    let mut profiler = Profiler::new(&compose_path, COMPOSE_SRC.len());
    assert_code(
        domain.compile_check_with_policy(&compose_path, COMPOSE_SRC, &release_policy, &mut profiler),
        "E-COMPOSE-BOUNDARY-LOCK-MISSING",
    );
    assert_code(
        domain.compile_emit_with_binaries_and_policy(&compose_path, COMPOSE_SRC, &fips_policy, &mut profiler),
        "E-COMPOSE-BOUNDARY-LOCK-MISSING",
    );

    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ComposeDomain::standalone())).expect("register compose domain");
    assert_code(
        reg.check_unit(&compose_path, COMPOSE_SRC, &fips_policy, &InvariantSuite::default()),
        "E-COMPOSE-BOUNDARY-LOCK-MISSING",
    );

    // Committing boundary.lock WITHOUT ct-receipt.json on a CT-sensitive compose fails --release and --fips
    let (_, dev_analyzed) = compile(&compose_path, COMPOSE_SRC).expect("dev compile");
    dir.write("boundary.lock", &render_boundary_lock(&dev_analyzed.boundary_lock));
    assert_code(compile_with_policy(&compose_path, COMPOSE_SRC, &release_policy), "E-COMPOSE-BOUNDARY-LOCK");
    assert_code(compile_with_policy(&compose_path, COMPOSE_SRC, &fips_policy), "E-COMPOSE-BOUNDARY-LOCK");

    // Commit ct-receipt.json + v2 boundary.lock -> --release, --fips, and DomainRegistry all pass
    let _ = fs::remove_file(dir.path.join("boundary.lock"));
    dir.write("ct-receipt.json", &passing_receipt(BTreeMap::new()).to_json_pretty().unwrap());
    let (_, analyzed) = compile(&compose_path, COMPOSE_SRC).expect("dev compile with receipt");
    dir.write("boundary.lock", &render_boundary_lock(&analyzed.boundary_lock));

    compile_with_policy(&compose_path, COMPOSE_SRC, &release_policy).expect("release with v2 lock");
    compile_with_policy(&compose_path, COMPOSE_SRC, &fips_policy).expect("fips with v2 lock");

    let table = domain
        .compile_check_with_policy(&compose_path, COMPOSE_SRC, &fips_pqc_policy, &mut profiler)
        .expect("domain compile_check_with_policy");
    assert!(table.fips_strict, "fips_strict must propagate to ReflectionTable");
    assert!(table.pqc_strict, "pqc_strict must propagate to ReflectionTable");
    assert_eq!(table.schema_fp, table.compute_schema_fp());

    let reg_unit = reg
        .check_unit(&compose_path, COMPOSE_SRC, &fips_policy, &InvariantSuite::default())
        .expect("DomainRegistry::check_unit passes with committed v2 lock");
    assert!(reg_unit.reflection.fips_strict);

    let (emit_table, files, _) = domain
        .compile_emit_with_binaries_and_policy(&compose_path, COMPOSE_SRC, &fips_policy, &mut profiler)
        .expect("compile_emit_with_binaries_and_policy passes with committed v2 lock");
    assert!(emit_table.fips_strict);
    assert!(files.contains_key("boundary.lock"));
}

#[test]
fn rejects_failing_ct_receipt_and_checksum_conflict_fail_closed() {
    let dir = TempDir::new("ct_fail_closed");
    let compose_path = write_base_parts(&dir);

    // 1) Failing CT check (all_ct_passed = false) must fail closed
    let failed_ct = CtReceipt::new("crypto_core", "x86_64", "ab".repeat(32), "x86_64-unknown-linux-gnu", Vec::new(), sample_ct_reports(), sample_dse_reports(), BTreeMap::new(), false, true);
    dir.write("ct-receipt.json", &failed_ct.to_json_pretty().unwrap());
    assert_code(discover_lock_context(&dir.path), "E-COMPOSE-BOUNDARY-LOCK");
    assert_code(compile(&compose_path, COMPOSE_SRC), "E-COMPOSE-BOUNDARY-LOCK");

    // 2) Failing anti-DSE check (all_dse_passed = false) must fail closed
    let failed_dse = CtReceipt::new("crypto_core", "x86_64", "ab".repeat(32), "x86_64-unknown-linux-gnu", Vec::new(), sample_ct_reports(), sample_dse_reports(), BTreeMap::new(), true, false);
    dir.write("ct-receipt.json", &failed_dse.to_json_pretty().unwrap());
    assert_code(discover_lock_context(&dir.path), "E-COMPOSE-BOUNDARY-LOCK");
    assert_code(compile(&compose_path, COMPOSE_SRC), "E-COMPOSE-BOUNDARY-LOCK");

    // 3) Checksum conflict between Cargo.lock and ct-receipt.json must fail closed
    let cargo_lock = "version = 3\n\n[[package]]\nname = \"subtle\"\nversion = \"2.6.1\"\nchecksum = \"1111aaaa\"\n";
    dir.write("Cargo.lock", cargo_lock);
    let mut conflict_prims = BTreeMap::new();
    conflict_prims.insert("subtle@2.6.1".to_string(), "9999ffff".to_string());
    let conflict_rcpt = passing_receipt(conflict_prims);
    dir.write("ct-receipt.json", &conflict_rcpt.to_json_pretty().unwrap());
    assert_code(discover_lock_context(&dir.path), "E-COMPOSE-BOUNDARY-LOCK");
    assert_code(compile(&compose_path, COMPOSE_SRC), "E-COMPOSE-BOUNDARY-LOCK");

    // 4) Matching checksum + passing CT/DSE receipt succeeds
    let mut matching_prims = BTreeMap::new();
    matching_prims.insert("subtle@2.6.1".to_string(), "1111aaaa".to_string());
    let ok_rcpt = passing_receipt(matching_prims);
    dir.write("ct-receipt.json", &ok_rcpt.to_json_pretty().unwrap());
    let ctx = discover_lock_context(&dir.path).expect("matching receipt and Cargo.lock succeed");
    assert_eq!(ctx.ct_receipt_sha256.as_deref(), Some(ok_rcpt.receipt_sha256.as_str()));
    assert_eq!(ctx.vetted_ct_primitives.get("subtle@2.6.1").map(String::as_str), Some("1111aaaa"));
    compile(&compose_path, COMPOSE_SRC).expect("compile passes with matching CT receipt");
}

#[test]
fn vetted_cargo_lock_fallback_precedence_and_conflict_checks() {
    let dir = TempDir::new("vetted_lock_fallback");
    let compose_path = write_base_parts(&dir);
    let vetted_lock = r#"
version = 3

[[package]]
name = "subtle"
version = "2.6.1"
checksum = "aaaa1111"

[[package]]
name = "zeroize"
version = "1.8.1"
checksum = "bbbb2222"

[[package]]
name = "ring"
version = "0.17.8"
checksum = "cccc3333"
"#;
    dir.write("vetted/Cargo.lock", vetted_lock);

    let ctx = discover_lock_context(&dir.path).expect("discover vetted/Cargo.lock");
    assert_eq!(ctx.vetted_ct_primitives.len(), 3);
    assert_eq!(ctx.vetted_ct_primitives.get("subtle@2.6.1").map(String::as_str), Some("aaaa1111"));
    assert_eq!(ctx.vetted_ct_primitives.get("zeroize@1.8.1").map(String::as_str), Some("bbbb2222"));
    assert_eq!(ctx.vetted_ct_primitives.get("ring@0.17.8").map(String::as_str), Some("cccc3333"));

    let (_ir, analyzed) = compile(&compose_path, COMPOSE_SRC).expect("compile pins vetted/Cargo.lock");
    assert_eq!(analyzed.boundary_lock.vetted_ct_primitives, ctx.vetted_ct_primitives);

    let mut conflict_prims = BTreeMap::new();
    conflict_prims.insert("subtle@2.6.1".to_string(), "ffff9999".to_string());
    let conflict_rcpt = passing_receipt(conflict_prims);
    dir.write("ct-receipt.json", &conflict_rcpt.to_json_pretty().unwrap());
    assert_code(discover_lock_context(&dir.path), "E-COMPOSE-BOUNDARY-LOCK");
    assert_code(compile(&compose_path, COMPOSE_SRC), "E-COMPOSE-BOUNDARY-LOCK");

    let mut ok_prims = BTreeMap::new();
    ok_prims.insert("subtle@2.6.1".to_string(), "aaaa1111".to_string());
    let ok_rcpt = passing_receipt(ok_prims);
    dir.write("ct-receipt.json", &ok_rcpt.to_json_pretty().unwrap());
    let matched = discover_lock_context(&dir.path).expect("matching receipt + vetted/Cargo.lock");
    assert_eq!(matched.ct_receipt_sha256.as_deref(), Some(ok_rcpt.receipt_sha256.as_str()));
    assert_eq!(matched.vetted_ct_primitives.get("ring@0.17.8").map(String::as_str), Some("cccc3333"));

    let root_lock = r#"
version = 3

[[package]]
name = "subtle"
version = "2.6.1"
checksum = "dddd4444"
"#;
    dir.write("Cargo.lock", root_lock);
    assert_code(discover_lock_context(&dir.path), "E-COMPOSE-BOUNDARY-LOCK");

    fs::remove_file(dir.path.join("ct-receipt.json")).expect("remove ct-receipt.json");
    let root_ctx = discover_lock_context(&dir.path).expect("root Cargo.lock precedence");
    assert_eq!(root_ctx.vetted_ct_primitives.len(), 1);
    assert_eq!(root_ctx.vetted_ct_primitives.get("subtle@2.6.1").map(String::as_str), Some("dddd4444"));
}

#[test]
fn rejects_unchecksummed_ct_crates_vacuous_receipts_and_additive_drift() {
    let lock_unverified = "version = 3\n\n[[package]]\nname = \"argon2\"\nversion = \"0.5.3\"\nsource = \"git+https://example.invalid/argon2\"\n";
    let prims = extract_vetted_ct_primitives(lock_unverified);
    assert_eq!(prims.get("argon2@0.5.3").map(String::as_str), Some("UNVERIFIED_SOURCE_NO_CHECKSUM"));

    let dir = TempDir::new("unverified_ct");
    let compose_path = write_base_parts(&dir);
    dir.write("Cargo.lock", lock_unverified);
    dir.write("ct-receipt.json", &passing_receipt(BTreeMap::new()).to_json_pretty().unwrap());
    let (_, analyzed) = compile(&compose_path, COMPOSE_SRC).expect("dev compile records marker");
    dir.write("boundary.lock", &render_boundary_lock(&analyzed.boundary_lock));
    assert_code(compile_with_policy(&compose_path, COMPOSE_SRC, &CompilePolicy { release: true, ..CompilePolicy::default() }), "E-COMPOSE-BOUNDARY-LOCK");

    let vacuous = CtReceipt::new("crypto_core", "x86_64", "ab".repeat(32), "x86_64-unknown-linux-gnu", Vec::new(), Vec::new(), Vec::new(), BTreeMap::new(), true, true);
    let dir_vac = TempDir::new("vacuous_rcpt");
    let compose_vac = write_base_parts(&dir_vac);
    dir_vac.write("ct-receipt.json", &vacuous.to_json_pretty().unwrap());
    assert_code(discover_lock_context(&dir_vac.path), "E-COMPOSE-BOUNDARY-LOCK");
    assert_code(compile(&compose_vac, COMPOSE_SRC), "E-COMPOSE-BOUNDARY-LOCK");

    let dir_ws = TempDir::new("ws_ancestor");
    dir_ws.write("Cargo.lock", "version = 3\n\n[[package]]\nname = \"subtle\"\nversion = \"2.6.1\"\nchecksum = \"aaaa9999\"\n");
    dir_ws.write("apps/sub/vetted/Cargo.lock", "version = 3\n\n[[package]]\nname = \"subtle\"\nversion = \"2.6.1\"\nchecksum = \"bbbb0000\"\n");
    let ws_ctx = discover_lock_context(&dir_ws.path.join("apps/sub")).expect("ancestor lock");
    assert_eq!(ws_ctx.vetted_ct_primitives.get("subtle@2.6.1").map(String::as_str), Some("aaaa9999"));

    let dir_add = TempDir::new("additive_drift");
    let compose_add = write_base_parts(&dir_add);
    let (_, base_an) = compile(&compose_add, COMPOSE_SRC).expect("base compile");
    let pinned_json = render_boundary_lock(&base_an.boundary_lock);

    let mut added_shape = base_an.boundary_lock.clone();
    added_shape.shapes.insert("ExtraShape".into(), Vec::new());
    assert_code(verify_against_lock(&added_shape, &pinned_json), "E-COMPOSE-BOUNDARY-DRIFT");

    let mut added_op = base_an.boundary_lock.clone();
    let mut extra_op = added_op.boundaries[0].operations[0].clone();
    extra_op.name = "extra_op".into();
    added_op.boundaries[0].operations.push(extra_op);
    assert_code(verify_against_lock(&added_op, &pinned_json), "E-COMPOSE-BOUNDARY-DRIFT");

    let mut added_boundary = base_an.boundary_lock.clone();
    let mut extra_b = added_boundary.boundaries[0].clone();
    extra_b.over = "ipc".into();
    added_boundary.boundaries.push(extra_b);
    assert_code(verify_against_lock(&added_boundary, &pinned_json), "E-COMPOSE-BOUNDARY-DRIFT");

    let mut added_rcpt = base_an.boundary_lock;
    added_rcpt.ct_receipt_sha256 = Some("cc".repeat(32));
    assert_code(verify_against_lock(&added_rcpt, &pinned_json), "E-COMPOSE-BOUNDARY-DRIFT");
}
