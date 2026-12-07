use r2r_clap::ClapDomain;
use r2r_core::{
    run_pqc_self_test, sha256_hex, sha384_hex, BuildManifest, CompilePolicy, DomainRegistry,
    InvariantSuite,
};
use std::collections::BTreeSet;

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).unwrap();
    reg
}

#[test]
fn set_pqc_strict_passes_clean_cli_and_binds_schema_fp() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let strict_src = r#"
cli "pqc_vault", version: "1.0.0" do
  set :pqc, :strict

  command :status do
    run do
      "ok"
    end
  end
end
"#;

    let off_src = r#"
cli "pqc_vault", version: "1.0.0" do
  set :pqc, :off

  command :status do
    run do
      "ok"
    end
  end
end
"#;

    let omitted_src = r#"
cli "pqc_vault", version: "1.0.0" do
  # pqc setting omitted (defaults to off)

  command :status do
    run do
      "ok"
    end
  end
end
"#;

    let strict_checked = reg
        .check_unit("pqc_vault.rbst", strict_src, &policy, &suite)
        .expect("clean CLI with set :pqc, :strict should pass check_unit");
    let strict_emitted = reg
        .emit_unit("pqc_vault.rbst", strict_src, &policy, &suite)
        .expect("clean CLI with set :pqc, :strict should pass emit_unit");
    assert!(strict_checked.reflection.pqc_strict);
    assert!(!strict_checked.reflection.fips_strict);
    assert!(strict_emitted.reflection.pqc_strict);
    assert!(strict_checked.reflection.schema_fp.starts_with("r2r1:"));
    assert_eq!(
        strict_checked.reflection.schema_fp,
        strict_emitted.reflection.schema_fp
    );

    let off_checked = reg
        .check_unit("pqc_vault.rbst", off_src, &policy, &suite)
        .expect("clean CLI with set :pqc, :off should pass check_unit");
    let omitted_checked = reg
        .check_unit("pqc_vault.rbst", omitted_src, &policy, &suite)
        .expect("clean CLI without set :pqc should pass check_unit");

    assert!(!off_checked.reflection.pqc_strict);
    assert!(!omitted_checked.reflection.pqc_strict);
    assert_ne!(
        strict_checked.reflection.schema_fp, off_checked.reflection.schema_fp,
        "set :pqc, :strict must change schema_fp relative to set :pqc, :off"
    );
    assert_ne!(
        strict_checked.reflection.schema_fp, omitted_checked.reflection.schema_fp,
        "set :pqc, :strict must change schema_fp relative to omitted pqc setting"
    );
    assert_eq!(
        off_checked.reflection.schema_fp, omitted_checked.reflection.schema_fp,
        "set :pqc, :off and omitted pqc setting should share the same schema_fp"
    );
}

#[test]
fn fips_and_pqc_compose_orthogonally_with_distinct_schema_fps() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let combos = [
        (false, false, ""),
        (true, false, "set :fips, :strict"),
        (false, true, "set :pqc, :strict"),
        (true, true, "set :fips, :strict\n  set :pqc, :strict"),
    ];

    let mut fps = BTreeSet::new();
    for (want_fips, want_pqc, settings) in combos {
        let src = format!(
            r#"
cli "combo", version: "1.0.0" do
  {settings}
  set :rust, :none

  command :ping do
    run do
      "pong"
    end
  end
end
"#
        );
        let checked = reg
            .check_unit("combo.rbst", &src, &policy, &suite)
            .expect("clean CLI should pass all (fips, pqc) combinations");
        assert_eq!(checked.reflection.fips_strict, want_fips);
        assert_eq!(checked.reflection.pqc_strict, want_pqc);
        assert!(checked.reflection.pure_dsl);
        fps.insert(checked.reflection.schema_fp);
    }
    assert_eq!(
        fps.len(),
        4,
        "all 4 (fips_strict, pqc_strict) combinations must produce distinct schema_fp values"
    );
}

#[test]
fn set_pqc_strict_refuses_banned_crates_and_algos() {
    let reg = clap_registry();
    let default_policy = CompilePolicy::default();
    let pqc_policy = CompilePolicy {
        pqc_strict: true,
        ..CompilePolicy::default()
    };
    let suite = InvariantSuite::default_universal();

    for (crate_name, ver) in [
        ("rsa", "0.9"),
        ("p256", "0.13"),
        ("ed25519-dalek", "2"),
        ("md5", "0.7"),
    ] {
        let src_with_set = format!(
            r#"
cli "badcrate", version: "0.1.0" do
  set :pqc, :strict
  rust_crate "{crate_name}", "{ver}"

  command :run do
    run do
      "x"
    end
  end
end
"#
        );
        let err = reg
            .check_unit("badcrate.rbst", &src_with_set, &default_policy, &suite)
            .expect_err("set :pqc, :strict must refuse Shor-vulnerable / legacy crate");
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some("E-PQC-CRATE"),
            "expected E-PQC-CRATE for crate {crate_name}, got: {err}"
        );

        let src_no_set = format!(
            r#"
cli "badcrate", version: "0.1.0" do
  rust_crate "{crate_name}", "{ver}"

  command :run do
    run do
      "x"
    end
  end
end
"#
        );
        // Allowed when PQC is off (opt-in invariant)
        assert!(
            reg.check_unit("badcrate.rbst", &src_no_set, &default_policy, &suite)
                .is_ok(),
            "crate {crate_name} should remain allowed when pqc_strict is off"
        );
        // Refused when CompilePolicy::pqc_strict is enabled
        let err_policy = reg
            .check_unit("badcrate.rbst", &src_no_set, &pqc_policy, &suite)
            .expect_err("CompilePolicy::pqc_strict must refuse banned PQC crate");
        assert_eq!(
            err_policy.diagnostics[0].code.as_deref(),
            Some("E-PQC-CRATE")
        );
    }

    let algo_cases = [
        ("AES_128_GCM", "fn bad() -> String { format!(\"{:?}\", AES_128_GCM) }"),
        ("Sha256", "fn bad() -> String { let _ = Sha256::digest(b\"hi\"); String::new() }"),
        ("X25519", "fn bad() -> String { let _ = X25519::diffie_hellman(); String::new() }"),
        ("Rsa", "fn bad() -> String { let _ = RsaPrivateKey::new(); String::new() }"),
        ("Ecdsa", "fn bad() -> String { let _ = EcdsaKeyPair::generate(); String::new() }"),
    ];
    for (label, rust_fn_body) in algo_cases {
        let src_with_set = format!(
            r#"
cli "badalgo", version: "0.1.0" do
  set :pqc, :strict

  rust_item <<~RUST
    {rust_fn_body}
  RUST

  rust_fn :bad, args: %i[], returns: :string

  command :run do
    run do
      bad()
    end
  end
end
"#
        );
        let err = reg
            .emit_unit("badalgo.rbst", &src_with_set, &default_policy, &suite)
            .expect_err("set :pqc, :strict must refuse banned PQC algorithm token");
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code.as_deref() == Some("E-PQC-ALGO")),
            "expected E-PQC-ALGO for {label}, got: {err}"
        );

        let src_no_set = format!(
            r#"
cli "badalgo", version: "0.1.0" do
  rust_item <<~RUST
    {rust_fn_body}
  RUST

  rust_fn :bad, args: %i[], returns: :string

  command :run do
    run do
      bad()
    end
  end
end
"#
        );
        let err_policy = reg
            .emit_unit("badalgo.rbst", &src_no_set, &pqc_policy, &suite)
            .expect_err("CompilePolicy::pqc_strict must refuse banned PQC algo token");
        assert!(
            err_policy
                .diagnostics
                .iter()
                .any(|d| d.code.as_deref() == Some("E-PQC-ALGO")),
            "expected E-PQC-ALGO for {label} under CompilePolicy::pqc_strict, got: {err_policy}"
        );
    }
}

#[test]
fn set_pqc_strict_accepts_hybrid_x25519mlkem768_and_approved_providers() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let hybrid_src = r#"
cli "hybrid_tls", version: "1.0.0" do
  set :pqc, :strict
  rust_crate "fips203", "0.4"
  rust_crate "aws-lc-rs", "1"

  rust_item <<~RUST
    fn select_kx() -> &'static str {
        let _kx = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
        let _cipher = aws_lc_rs::aead::AES_256_GCM;
        let _hash = aws_lc_rs::digest::SHA384;
        "X25519MLKEM768"
    }
  RUST

  rust_fn :select_kx, args: %i[], returns: :string

  command :kx do
    run do
      select_kx()
    end
  end
end
"#;

    let emitted = reg
        .emit_unit("hybrid_tls.rbst", hybrid_src, &policy, &suite)
        .expect("hybrid X25519MLKEM768 + AES_256_GCM + SHA384 + fips203 must be accepted under set :pqc, :strict");
    assert!(emitted.reflection.pqc_strict);
    assert!(!emitted.reflection.fips_strict);
}
#[test]
fn set_pqc_refusals_emit_e_cli_set() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let bad_cases = [
        ("invalid pqc value", "set :pqc, :hybrid"),
        ("too few args", "set :pqc"),
        ("too many args", "set :pqc, :strict, :extra"),
        ("non-symbol value", r#"set :pqc, "strict""#),
        ("keyword arg", "set :pqc, :strict, extra: true"),
        ("duplicate pqc same", "set :pqc, :strict\n  set :pqc, :strict"),
        ("duplicate pqc diff", "set :pqc, :strict\n  set :pqc, :off"),
        ("trailing block", "set :pqc, :strict do\n  end"),
    ];

    for (label, decl) in bad_cases {
        let src = format!(
            r#"
cli "badpqc", version: "0.1.0" do
  {decl}

  command :hi do
    run do
      "hi"
    end
  end
end
"#
        );
        let err = reg
            .check_unit("badpqc.rbst", &src, &policy, &suite)
            .expect_err("malformed set :pqc declaration must fail");
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some("E-CLI-SET"),
            "case {label} must emit E-CLI-SET, got: {err}"
        );
    }

    // Unknown key diagnostic lists :pqc among supported keys
    let unknown_src = r#"
cli "badkey", version: "0.1.0" do
  set :pq, :strict

  command :hi do
    run do
      "hi"
    end
  end
end
"#;
    let err = reg
        .check_unit("badkey.rbst", unknown_src, &policy, &suite)
        .expect_err("unknown key :pq must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-CLI-SET"));
    assert!(
        err.diagnostics[0].message.contains(":pqc"),
        "expected supported keys message to mention :pqc, got: {}",
        err.diagnostics[0].message
    );
}

#[test]
fn pqc_build_manifest_is_deterministic_and_runs_runtime_pqc_audit() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    // PQC-strict + FIPS-strict + pure-DSL CLI with a property law
    // (proptest dev-dependency is scoped out by runtime PQC lockfile audit)
    let prop_src = r#"
cli "pqc_audited", version: "1.0.0" do
  set :fips, :strict
  set :pqc, :strict
  set :rust, :none

  args :Pair do
    arg :a, :i64, min: -100, max: 100
    arg :b, :i64, min: -100, max: 100
  end

  helper :add, args: %i[i64 i64], returns: :i64 do |a, b|
    a + b
  end

  command :sum, args: :Pair do
    run do |a, b|
      add(a, b).to_s
    end
  end

  law :add_commutes, forall: :Pair, cases: 16 do |a, b|
    add(a, b) == add(b, a)
  end
end
"#;

    let unit1 = reg
        .emit_unit("pqc_audited.rbst", prop_src, &policy, &suite)
        .expect("emit_unit should succeed for clean FIPS + PQC + pure_dsl CLI");
    let unit2 = reg
        .emit_unit("pqc_audited.rbst", prop_src, &policy, &suite)
        .expect("second emit_unit should succeed");

    let passes = suite.pass_names();
    assert!(passes.contains(&"pqc_strict"));

    let m1 = BuildManifest::from_unit(&unit1, &policy, &passes);
    let m2 = BuildManifest::from_unit(&unit2, &policy, &passes);

    assert_eq!(m1, m2);
    assert_eq!(m1.manifest_version, 1);
    assert!(m1.policy.pure_dsl);
    assert!(m1.policy.fips_strict);
    assert!(m1.policy.pqc_strict);
    assert!(m1.invariants_passed.iter().any(|p| p == "pqc_strict"));
    assert!(m1.lockfile_present);

    let pqc_audit = m1
        .pqc_lockfile_audit
        .as_ref()
        .expect("pqc_lockfile_audit must be populated when pqc_strict=true and Cargo.lock is emitted");
    assert!(
        pqc_audit.passed,
        "expected clean runtime PQC Cargo.lock audit to pass: {pqc_audit:?}"
    );

    assert_eq!(m1.to_json_pretty().unwrap(), m2.to_json_pretty().unwrap());
    let text = m1.format_text();
    assert!(text.contains("pqc_strict=true"));
    assert!(text.contains("pqc_lockfile_audit: passed=true"));

    // Verify artifact digests & self-test re-exports from r2r_core
    for art in &m1.artifacts {
        let content = unit1.files.get(&art.path).unwrap();
        assert_eq!(art.sha256, sha256_hex(content.as_bytes()));
    }
    assert_eq!(sha384_hex(b"").len(), 96);
    assert!(run_pqc_self_test().passed);
}
