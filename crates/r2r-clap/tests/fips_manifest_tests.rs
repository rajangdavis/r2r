use r2r_clap::ClapDomain;
use r2r_core::{sha256_hex, BuildManifest, CompilePolicy, DomainRegistry, InvariantSuite};

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).unwrap();
    reg
}

#[test]
fn set_rust_none_enforces_pure_dsl_without_cli_flag() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let clean_src = r#"
cli "pure_tool", version: "0.1.0" do
  set :rust, :none

  command :hello do
    run do
      "hello"
    end
  end
end
"#;

    let checked = reg
        .check_unit("pure_tool.rbst", clean_src, &policy, &suite)
        .expect("clean CLI with set :rust, :none should pass check_unit");
    assert!(checked.reflection.pure_dsl);
    assert!(!checked.reflection.fips_strict);

    let escape_src = r#"
cli "escape_tool", version: "0.1.0" do
  set :rust, :none

  rust_item <<~RUST
    fn native_echo(s: &str) -> String {
        s.to_string()
    }
  RUST

  rust_fn :native_echo, args: %i[string], returns: :string

  command :echo do
    run do
      native_echo("ok")
    end
  end
end
"#;

    let err = reg
        .check_unit("escape_tool.rbst", escape_src, &policy, &suite)
        .expect_err("set :rust, :none + rust_item must fail even under default CompilePolicy");
    assert_eq!(
        err.diagnostics[0].code.as_deref(),
        Some("E-INV-RUST-ESCAPE")
    );
}

#[test]
fn set_fips_strict_passes_clean_cli_and_binds_schema_fp() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let strict_src = r#"
cli "vault", version: "1.0.0" do
  set :fips, :strict

  command :status do
    run do
      "ok"
    end
  end
end
"#;

    let off_src = r#"
cli "vault", version: "1.0.0" do
  set :fips, :off

  command :status do
    run do
      "ok"
    end
  end
end
"#;

    let omitted_src = r#"
cli "vault", version: "1.0.0" do
  # fips setting omitted (defaults to off)

  command :status do
    run do
      "ok"
    end
  end
end
"#;

    let strict_checked = reg
        .check_unit("vault.rbst", strict_src, &policy, &suite)
        .expect("clean CLI with set :fips, :strict should pass check_unit");
    let strict_emitted = reg
        .emit_unit("vault.rbst", strict_src, &policy, &suite)
        .expect("clean CLI with set :fips, :strict should pass emit_unit");
    assert!(strict_checked.reflection.fips_strict);
    assert!(strict_emitted.reflection.fips_strict);
    assert!(strict_checked.reflection.schema_fp.starts_with("r2r1:"));
    assert_eq!(
        strict_checked.reflection.schema_fp,
        strict_emitted.reflection.schema_fp
    );

    let off_checked = reg
        .check_unit("vault.rbst", off_src, &policy, &suite)
        .expect("clean CLI with set :fips, :off should pass check_unit");
    let omitted_checked = reg
        .check_unit("vault.rbst", omitted_src, &policy, &suite)
        .expect("clean CLI without set :fips should pass check_unit");

    assert!(!off_checked.reflection.fips_strict);
    assert!(!omitted_checked.reflection.fips_strict);
    assert!(off_checked.reflection.schema_fp.starts_with("r2r1:"));
    assert_ne!(
        strict_checked.reflection.schema_fp, off_checked.reflection.schema_fp,
        "set :fips, :strict must change schema_fp relative to set :fips, :off"
    );
    assert_ne!(
        strict_checked.reflection.schema_fp, omitted_checked.reflection.schema_fp,
        "set :fips, :strict must change schema_fp relative to omitted fips setting"
    );
    assert_eq!(
        off_checked.reflection.schema_fp, omitted_checked.reflection.schema_fp,
        "set :fips, :off and omitted fips setting should share the same schema_fp"
    );
}

#[test]
fn set_fips_strict_refuses_banned_crates_and_algos() {
    let reg = clap_registry();
    let default_policy = CompilePolicy::default();
    let fips_policy = CompilePolicy {
        fips_strict: true,
        ..CompilePolicy::default()
    };
    let suite = InvariantSuite::default_universal();

    for (crate_name, ver) in [("md5", "0.7"), ("ring", "0.17")] {
        let src_in_dsl = format!(
            r#"
cli "badcrate", version: "0.1.0" do
  set :fips, :strict
  rust_crate "{crate_name}", "{ver}"

  command :run_it do
    run do
      "ok"
    end
  end
end
"#
        );
        let err = reg
            .check_unit("badcrate.rbst", &src_in_dsl, &default_policy, &suite)
            .expect_err("set :fips, :strict must refuse banned crate");
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some("E-FIPS-CRATE"),
            "expected E-FIPS-CRATE for crate {crate_name} with set :fips, :strict"
        );

        let src_no_set = format!(
            r#"
cli "badcrate", version: "0.1.0" do
  rust_crate "{crate_name}", "{ver}"

  command :run_it do
    run do
      "ok"
    end
  end
end
"#
        );
        let err_policy = reg
            .check_unit("badcrate.rbst", &src_no_set, &fips_policy, &suite)
            .expect_err("CompilePolicy::fips_strict must refuse banned crate");
        assert_eq!(
            err_policy.diagnostics[0].code.as_deref(),
            Some("E-FIPS-CRATE"),
            "expected E-FIPS-CRATE for crate {crate_name} under CompilePolicy::fips_strict"
        );
    }

    let algo_snippets = [
        ("SmallRng::from_entropy", "let _rng = SmallRng::from_entropy();"),
        ("md5::compute", r#"let _digest = md5::compute(b"x");"#),
    ];

    for (label, stmt) in algo_snippets {
        let src_in_dsl = format!(
            r#"
cli "badalgo", version: "0.1.0" do
  set :fips, :strict

  rust_item <<~RUST
    fn helper_crypto() -> String {{
        {stmt}
        "done".to_string()
    }}
  RUST

  rust_fn :helper_crypto, args: %i[], returns: :string

  command :run_it do
    run do
      helper_crypto()
    end
  end
end
"#
        );

        let err = reg
            .emit_unit("badalgo.rbst", &src_in_dsl, &default_policy, &suite)
            .expect_err("set :fips, :strict must refuse non-FIPS algorithm token during emit_unit");
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code.as_deref() == Some("E-FIPS-ALGO")),
            "expected E-FIPS-ALGO for {label}, got: {err}"
        );

        let src_no_set = format!(
            r#"
cli "badalgo", version: "0.1.0" do
  rust_item <<~RUST
    fn helper_crypto() -> String {{
        {stmt}
        "done".to_string()
    }}
  RUST

  rust_fn :helper_crypto, args: %i[], returns: :string

  command :run_it do
    run do
      helper_crypto()
    end
  end
end
"#
        );

        let err_policy = reg
            .emit_unit("badalgo.rbst", &src_no_set, &fips_policy, &suite)
            .expect_err("CompilePolicy::fips_strict must refuse non-FIPS algorithm token during emit_unit");
        assert!(
            err_policy
                .diagnostics
                .iter()
                .any(|d| d.code.as_deref() == Some("E-FIPS-ALGO")),
            "expected E-FIPS-ALGO for {label} under CompilePolicy::fips_strict, got: {err_policy}"
        );
    }
}

#[test]
fn set_refusals_emit_e_cli_set() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let bad_cases = [
        ("unknown key", "set :unknown, :val"),
        ("invalid fips value", "set :fips, :loose"),
        ("invalid rust value", "set :rust, :bogus"),
        ("too few args", "set :fips"),
        ("too many args", "set :fips, :strict, :extra"),
        ("non-symbol key", r#"set "fips", :strict"#),
        ("non-symbol value", r#"set :fips, "strict""#),
        ("keyword arg", "set :fips, :strict, extra: true"),
        ("duplicate fips same", "set :fips, :strict\n  set :fips, :strict"),
        ("duplicate fips diff", "set :fips, :strict\n  set :fips, :off"),
        ("duplicate rust", "set :rust, :none\n  set :rust, :none"),
        ("trailing block", "set :fips, :strict do\n  end"),
    ];

    for (label, decl) in bad_cases {
        let src = format!(
            r#"
cli "badset", version: "0.1.0" do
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
            .check_unit("badset.rbst", &src, &policy, &suite)
            .expect_err("malformed set declaration must fail");
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some("E-CLI-SET"),
            "case {label} must emit E-CLI-SET, got: {err}"
        );
    }
}

#[test]
fn build_manifest_is_deterministic_with_laws_witness_and_lockfile_audit() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    // Clean FIPS-strict + pure-DSL CLI with a verified law
    let fips_src = r#"
cli "audited", version: "1.2.3" do
  set :fips, :strict
  set :rust, :none

  args :Pair do
    arg :a, :i64, min: -100, max: 100
    arg :b, :i64, min: -100, max: 100
  end

  helper :add, args: %i[i64 i64], returns: :i64 do |a, b|
    a + b
  end

  command :check do
    run do
      add(2, 3).to_s
    end
  end

  law :zero_identity, forall: :Pair, cases: 16 do |a, b|
    add(a, 0) == a && add(a, b) == add(b, a)
  end
end
"#;

    let unit1 = reg
        .emit_unit("audited.rbst", fips_src, &policy, &suite)
        .expect("emit_unit should succeed for clean FIPS + pure_dsl CLI");
    let unit2 = reg
        .emit_unit("audited.rbst", fips_src, &policy, &suite)
        .expect("second emit_unit should succeed");

    let passes = suite.pass_names();
    let manifest1 = BuildManifest::from_unit(&unit1, &policy, &passes);
    let manifest2 = BuildManifest::from_unit(&unit2, &policy, &passes);

    assert_eq!(manifest1.manifest_version, 1);
    assert!(manifest1.policy.fips_strict);
    assert!(manifest1.policy.pure_dsl);
    assert!(
        manifest1.invariants_passed.iter().any(|p| p == "fips_strict"),
        "expected invariants_passed to include fips_strict: {:?}",
        manifest1.invariants_passed
    );

    assert!(manifest1.laws_witness.non_vacuous);
    assert_eq!(manifest1.laws_witness.total_laws, 1);
    assert!(manifest1.laws_witness.total_cases > 0);

    assert!(manifest1.lockfile_present);
    let audit = manifest1
        .lockfile_audit
        .as_ref()
        .expect("lockfile_audit must be present when Cargo.lock is emitted");
    assert!(audit.passed, "expected clean Cargo.lock audit to pass: {audit:?}");

    assert!(!manifest1.artifacts.is_empty());
    assert_eq!(manifest1.artifacts.len(), unit1.files.len());
    for art in &manifest1.artifacts {
        let content = unit1
            .files
            .get(&art.path)
            .unwrap_or_else(|| panic!("artifact {} missing from unit.files", art.path));
        assert_eq!(art.bytes, content.len());
        assert_eq!(art.sha256, sha256_hex(content.as_bytes()));
    }

    let json_a = manifest1
        .to_json_pretty()
        .expect("serialize manifest1 first time");
    let json_b = manifest1
        .to_json_pretty()
        .expect("serialize manifest1 second time");
    assert_eq!(json_a, json_b, "to_json_pretty() must be deterministic");
    assert_eq!(manifest1, manifest2);
    assert_eq!(
        json_a,
        manifest2.to_json_pretty().expect("serialize manifest2")
    );

    // Also verify property-law witness counts, determinism, and FIPS strict mode
    // with a forall law unit (proptest dev-dependency is scoped out by runtime lockfile audit)
    let prop_src = r#"
cli "propcheck", version: "1.0.0" do
  set :fips, :strict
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

    let prop_unit = reg
        .emit_unit("propcheck.rbst", prop_src, &policy, &suite)
        .expect("emit_unit should succeed for property-law CLI");
    let prop_manifest = BuildManifest::from_unit(&prop_unit, &policy, &passes);
    assert!(prop_manifest.policy.pure_dsl);
    assert!(prop_manifest.policy.fips_strict);
    assert!(prop_manifest.lockfile_present);
    assert!(
        prop_manifest
            .lockfile_audit
            .as_ref()
            .expect("lockfile_audit must be present for propcheck")
            .passed
    );
    assert!(prop_manifest.laws_witness.non_vacuous);
    assert_eq!(prop_manifest.laws_witness.total_laws, 1);
    assert_eq!(prop_manifest.laws_witness.property_laws, 1);
    assert_eq!(prop_manifest.laws_witness.total_cases, 16);
    assert_eq!(
        prop_manifest.to_json_pretty().unwrap(),
        prop_manifest.to_json_pretty().unwrap()
    );
}
