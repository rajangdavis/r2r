use r2r_clap::ClapDomain;
use r2r_core::{CompilePolicy, DomainRegistry, Effect, InvariantSuite};
use std::path::PathBuf;

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures")
}

fn load_example(name: &str) -> (String, String) {
    let abs = fixtures_root().join("clap_dsl").join("examples").join(name);
    let src = std::fs::read_to_string(&abs)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", abs.display()));
    let canonical = format!("clap_dsl/examples/{name}");
    (canonical, src)
}

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).unwrap();
    reg
}

#[test]
fn pipeline_profiles_and_reflects_all_three_examples() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let cases = [
        ("calc.rbst", "calc", 2usize, 4usize, 3usize, 4usize),
        ("text.rbst", "text", 3usize, 3usize, 3usize, 4usize),
        ("goldcrest.rbst", "goldcrest", 3usize, 3usize, 10usize, 5usize),
    ];

    for (file, unit_name, exp_types, exp_eps, exp_helpers, exp_laws) in cases {
        let (path, src) = load_example(file);

        let checked = reg
            .check_unit(&path, &src, &policy, &suite)
            .unwrap_or_else(|e| panic!("check_unit failed for {file}: {e}"));
        let checked_again = reg
            .check_unit(&path, &src, &policy, &suite)
            .unwrap_or_else(|e| panic!("second check_unit failed for {file}: {e}"));
        let emitted = reg
            .emit_unit(&path, &src, &policy, &suite)
            .unwrap_or_else(|e| panic!("emit_unit failed for {file}: {e}"));

        let check_phases: Vec<&str> = checked
            .profile
            .phases
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(
            check_phases,
            vec![
                "detect_root",
                "prism_parse",
                "read_and_lower",
                "reflect",
                "invariants",
            ],
            "unexpected check phases for {file}"
        );
        let lower_phase = checked
            .profile
            .phases
            .iter()
            .find(|p| p.name == "read_and_lower")
            .unwrap();
        assert_eq!(
            lower_phase.count,
            Some((exp_eps + exp_helpers + exp_laws) as u64),
            "read_and_lower body count mismatch for {file}"
        );

        let emit_phases: Vec<&str> = emitted
            .profile
            .phases
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(
            emit_phases,
            vec![
                "detect_root",
                "prism_parse",
                "read_and_lower",
                "reflect",
                "emit_code",
                "lockfile_pin",
                "invariants",
            ],
            "unexpected emit phases for {file}"
        );
        assert_eq!(emitted.profile.emitted_files, 3, "emitted_files for {file}");
        assert!(emitted.profile.emitted_lines > 0, "emitted_lines for {file}");
        assert!(emitted.files.contains_key("Cargo.toml"));
        assert!(emitted.files.contains_key("src/main.rs"));
        assert!(emitted.files.contains_key("Cargo.lock"));

        let refl = &checked.reflection;
        assert_eq!(refl.compiler, "r2r-clap");
        assert_eq!(refl.domain, "terminal");
        assert_eq!(refl.root_keyword, "cli");
        assert_eq!(refl.unit_name, unit_name);
        assert_eq!(refl.source, file);
        assert_eq!(checked.profile.source, path);
        assert!(!refl.pure_dsl);
        assert!(refl.schema_fp.starts_with("r2r1:"));
        assert_eq!(refl.schema_fp, checked_again.reflection.schema_fp);
        assert_eq!(refl.schema_fp, emitted.reflection.schema_fp);

        assert_eq!(refl.types.len(), exp_types, "types count for {file}");
        assert_eq!(refl.entrypoints.len(), exp_eps, "entrypoints count for {file}");
        assert_eq!(refl.helpers.len(), exp_helpers, "helpers count for {file}");
        assert_eq!(refl.laws.len(), exp_laws, "laws count for {file}");
    }
}

#[test]
fn pipeline_pure_policy_refuses_rust_escape() {
    let reg = clap_registry();
    let suite = InvariantSuite::default_universal();
    let src = r#"
cli "escape", version: "0.1.0" do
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

    let strict_policy = CompilePolicy {
        forbid_rust_escape: true,
        ..CompilePolicy::default()
    };
    let err = reg
        .check_unit("escape.rbst", src, &strict_policy, &suite)
        .expect_err("forbid_rust_escape policy must reject rust_item/rust_fn");
    assert_eq!(
        err.diagnostics[0].code.as_deref(),
        Some("E-INV-RUST-ESCAPE")
    );

    let default_policy = CompilePolicy::default();
    let ok = reg
        .check_unit("escape.rbst", src, &default_policy, &suite)
        .expect("default policy should allow rust_item/rust_fn");
    assert_eq!(ok.reflection.rust_items_count, 1);
    assert_eq!(ok.reflection.externs.len(), 1);
    assert_eq!(ok.reflection.entrypoints[0].effects, vec![Effect::Extern]);
}

#[test]
fn fallible_rust_fn_lowers_and_emits_try_operator() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();
    let src = r#"
cli "worker", version: "0.1.0" do
  rust_item <<~RUST
    fn do_work(s: &str) -> Result<String, String> {
        if s.is_empty() {
            Err("empty input".to_string())
        } else {
            Ok(s.to_uppercase())
        }
    }
  RUST

  rust_fn :do_work, args: %i[string], returns: :string, fallible: true

  args :Work do
    arg :input, :string
  end

  helper :wrap_work, args: %i[string], returns: :string do |s|
    do_work(s)
  end

  command :direct, args: :Work do
    run do |input|
      do_work(input)
    end
  end

  command :via_helper, args: :Work do
    run do |input|
      wrap_work(input)
    end
  end
end
"#;

    let ir = r2r_clap::read("worker.rbst", src).expect("parse fallible rust_fn CLI");
    assert_eq!(ir.externs.len(), 1);
    assert!(ir.externs[0].fallible);
    assert!(ir.helpers[0].body.fallible);
    assert!(ir.commands[0].body.fallible);
    assert!(ir.commands[1].body.fallible);

    let checked = reg
        .check_unit("worker.rbst", src, &policy, &suite)
        .expect("check_unit passes");
    assert!(checked.reflection.externs[0].fallible);
    assert!(checked.reflection.helpers[0].fallible);
    for ep in &checked.reflection.entrypoints {
        assert!(ep.fallible, "entrypoint {} should be fallible", ep.name);
        assert!(
            ep.effects.contains(&Effect::Fallible),
            "entrypoint {} should record Effect::Fallible",
            ep.name
        );
        assert!(
            ep.effects.contains(&Effect::Extern),
            "entrypoint {} should record Effect::Extern (directly or transitively)",
            ep.name
        );
    }

    let emitted = reg
        .emit_unit("worker.rbst", src, &policy, &suite)
        .expect("emit_unit passes");
    let main_rs = emitted
        .files
        .get("src/main.rs")
        .expect("emitted src/main.rs");
    assert!(
        main_rs.contains("do_work(&*input)?"),
        "expected fallible extern call with `?` in src/main.rs:\n{main_rs}"
    );
    assert!(
        main_rs.contains("do_work(&*s)?"),
        "expected fallible extern call inside helper with `?` in src/main.rs:\n{main_rs}"
    );
    assert!(
        main_rs.contains("helper_wrap_work(&*input)?"),
        "expected fallible helper call with `?` in src/main.rs:\n{main_rs}"
    );
}

#[test]
fn emit_crate_uses_shared_mtime_preserving_writer() {
    let (path, src) = load_example("calc.rbst");
    let ir = r2r_clap::read(&path, &src).expect("read calc.rbst");
    let expected = r2r_clap::emit_files(&ir);

    let out_dir = std::env::temp_dir().join(format!(
        "r2r_clap_pipeline_mtime_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&out_dir);

    let pinned1 = r2r_clap::emit_crate(&ir, &out_dir).expect("first emit_crate");
    assert!(pinned1);

    let main_path = out_dir.join("src").join("main.rs");
    let mtime1 = std::fs::metadata(&main_path)
        .expect("stat main.rs")
        .modified()
        .expect("mtime1");

    let pinned2 = r2r_clap::emit_crate(&ir, &out_dir).expect("second emit_crate");
    assert!(pinned2);

    let mtime2 = std::fs::metadata(&main_path)
        .expect("stat main.rs after second emit")
        .modified()
        .expect("mtime2");
    assert_eq!(mtime1, mtime2, "second emit_crate must preserve mtime");

    for (rel, content) in &expected {
        let disk = std::fs::read_to_string(out_dir.join(rel))
            .unwrap_or_else(|e| panic!("missing emitted file {rel}: {e}"));
        assert_eq!(&disk, content, "content mismatch for {rel}");
    }

    let _ = std::fs::remove_dir_all(&out_dir);
}
