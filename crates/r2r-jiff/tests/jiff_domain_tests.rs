use r2r_core::reflect::REFLECTION_SCHEMA_VERSION;
use r2r_core::{CompilePolicy, Domain, DomainRegistry, InvariantSuite, Profiler};
use r2r_jiff::{compile, JiffDomain, TemporalIr};
use std::path::PathBuf;

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures")
}

fn read_example(name: &str) -> (String, String) {
    let path = fixtures_root()
        .join("jiff_dsl")
        .join("examples")
        .join(name);
    let src = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    (path.display().to_string(), src)
}

#[test]
fn compiles_reflects_and_emits_billing_sla_example() {
    let (path, src) = read_example("billing_sla.rbst");
    let ir = compile(&path, &src).expect("billing_sla.rbst must compile");

    assert_eq!(ir.name, "billing_sla");
    assert_eq!(ir.version, "0.1.0");
    assert_eq!(ir.timezones.len(), 2);
    assert_eq!(ir.formats.len(), 2);
    assert_eq!(ir.calendars.len(), 1);
    assert_eq!(ir.slas.len(), 1);
    assert_eq!(ir.schedules.len(), 6);
    assert_eq!(ir.dst_laws().len(), 6);
    assert_eq!(ir.unit_laws().len(), 5);

    // JSON round-trip of the full TemporalIr.
    let json = serde_json::to_string(&ir).expect("serialize TemporalIr");
    let roundtrip: TemporalIr = serde_json::from_str(&json).expect("deserialize TemporalIr");
    assert_eq!(roundtrip, ir);

    let domain = JiffDomain;
    let mut profiler = Profiler::new(&path, src.len());
    let (refl, files) = domain
        .compile_emit(&path, &src, &mut profiler)
        .expect("compile_emit billing_sla.rbst");

    assert_eq!(refl.schema_version, REFLECTION_SCHEMA_VERSION);
    assert_eq!(refl.compiler, "r2r-jiff");
    assert_eq!(refl.domain, "core");
    assert_eq!(refl.root_keyword, "temporal");
    assert_eq!(refl.unit_name, "billing_sla");
    assert!(!refl.schema_fp.is_empty());
    assert_eq!(refl.laws.len(), 11);

    // Universal invariant suite passes cleanly.
    let suite = InvariantSuite::default_universal();
    suite
        .run(&refl, &files, &CompilePolicy::default())
        .expect("billing_sla passes universal invariants");

    let cargo_toml = files.get("Cargo.toml").expect("Cargo.toml emitted");
    assert!(cargo_toml.contains(r#"name = "billing_sla""#));
    assert!(cargo_toml.contains("tzdb-bundle-always"));
    assert!(cargo_toml.contains("[dev-dependencies]"));
    assert!(cargo_toml.contains("proptest"));

    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs emitted");
    assert!(lib_rs.contains("#![forbid(unsafe_code)]"));
    assert!(lib_rs.contains("pub fn tz_ny()"));
    assert!(lib_rs.contains("pub fn format_iso_day("));
    assert!(lib_rs.contains("pub fn parse_rfc_zoned_timestamp("));
    assert!(lib_rs.contains("pub mod us_business"));
    assert!(lib_rs.contains("pub mod support_p1"));
    assert!(lib_rs.contains("pub mod daily_billing"));
    assert!(lib_rs.contains("fn dst_law_0_daily_billing_transitions()"));
    assert!(lib_rs.contains("fn law_0_spring_forward_gap_2026_03_08()"));

    let main_rs = files.get("src/main.rs").expect("src/main.rs emitted");
    assert!(main_rs.contains("billing_sla::KNOWN_TIMEZONES"));
    assert!(main_rs.contains("billing_sla::support_p1::sla_status"));
}

#[test]
fn compiles_reflects_and_emits_oncall_cron_example() {
    let (path, src) = read_example("oncall_cron.rbst");
    let ir = compile(&path, &src).expect("oncall_cron.rbst must compile");

    assert_eq!(ir.name, "oncall_cron");
    assert_eq!(ir.timezones.len(), 3);
    assert_eq!(ir.schedules.len(), 5);
    assert_eq!(ir.dst_laws().len(), 5);
    assert_eq!(ir.unit_laws().len(), 2);

    let domain = JiffDomain;
    let mut profiler = Profiler::new(&path, src.len());
    let (refl, files) = domain
        .compile_emit(&path, &src, &mut profiler)
        .expect("compile_emit oncall_cron.rbst");

    let suite = InvariantSuite::default_universal();
    suite
        .run(&refl, &files, &CompilePolicy::default())
        .expect("oncall_cron passes universal invariants");

    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs emitted");
    assert!(lib_rs.contains("pub mod uk_weekday_handover"));
    assert!(lib_rs.contains("const CRON_DOWS: &[i8] = &[1, 2, 3, 4, 5];"));
    assert!(lib_rs.contains("pub mod month_end_close"));
    assert!(lib_rs.contains("pub mod tokyo_heartbeat"));
    assert!(lib_rs.contains("const STEP_NS: i128 = 900000000000;"));
}

#[test]
fn compiles_starter_templates_for_temporal_and_schedule_roots() {
    let temporal_starter = r#"# frozen_string_literal: true

temporal "my_sched" do
  timezone :utc, "UTC"
  format :iso_day, "%Y-%m-%d"
end
"#;
    let domain = JiffDomain;
    let mut p1 = Profiler::new("my_sched.rbst", temporal_starter.len());
    let (r1, f1) = domain
        .compile_emit("my_sched.rbst", temporal_starter, &mut p1)
        .expect("temporal starter compiles");
    assert_eq!(r1.unit_name, "my_sched");
    assert!(f1.get("src/lib.rs").unwrap().contains("pub fn format_iso_day"));
    assert!(!f1.get("Cargo.toml").unwrap().contains("proptest"));

    let schedule_root = r#"
schedule "nightly_jobs", version: "0.2.0", timezone: "America/New_York" do
  format :iso_day, "%Y-%m-%d"
  schedule :nightly do
    every :day, at: "03:00"
    dst :compatible
  end
end
"#;
    let mut p2 = Profiler::new("nightly_jobs.rbst", schedule_root.len());
    let (r2, f2) = domain
        .compile_emit("nightly_jobs.rbst", schedule_root, &mut p2)
        .expect("schedule root compiles with inherited default timezone");
    assert_eq!(r2.unit_name, "nightly_jobs");
    assert_eq!(r2.version, "0.2.0");
    assert!(f2.get("Cargo.toml").unwrap().contains(r#"version = "0.2.0""#));
    assert!(f2.get("src/lib.rs").unwrap().contains("America/New_York"));
}

#[test]
fn refuses_invalid_timezone_cron_strtime_and_duplicates() {
    let bad_tz = r#"
schedule "bad_tz" do
  timezone :ny, "America/New_Yrok"
end
"#;
    let err = compile("bad_tz.rbst", bad_tz).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-JIFF-TZ"));
    assert!(
        err.suggestions.iter().any(|s| s == "America/New_York"),
        "expected America/New_York suggestion, got {:?}",
        err.suggestions
    );

    let bad_cron = r#"
schedule "bad_cron" do
  schedule :broken do
    zone "UTC"
    cron "60 1 * * *"
  end
end
"#;
    let err = compile("bad_cron.rbst", bad_cron).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-JIFF-CRON"));

    let bad_fmt = r#"
schedule "bad_fmt" do
  format :oops, "%Y-%q-%d"
end
"#;
    let err = compile("bad_fmt.rbst", bad_fmt).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-JIFF-FORMAT"));

    let dup_sym = r#"
schedule "dup_sym" do
  timezone :ny, "America/New_York"
  timezone :ny, "UTC"
  calendar :shared do
    zone :ny
  end
  schedule :shared do
    zone :ny
    every :day, at: "09:00"
  end
end
"#;
    let err = compile("dup_sym.rbst", dup_sym).unwrap_err();
    let codes: Vec<Option<&str>> = err.diagnostics.iter().map(|d| d.code.as_deref()).collect();
    assert_eq!(codes.len(), 2);
    assert!(codes.iter().all(|c| *c == Some("E-JIFF-DUP")));

    let bad_hours = r#"
schedule "bad_hours" do
  calendar :office do
    zone "UTC"
    hours "17:00".."09:00"
    holiday "2025-02-29", "Not a leap year"
  end
end
"#;
    let err = compile("bad_hours.rbst", bad_hours).unwrap_err();
    assert!(err
        .diagnostics
        .iter()
        .any(|d| d.code.as_deref() == Some("E-JIFF-HOURS")));
    assert!(err
        .diagnostics
        .iter()
        .any(|d| d.code.as_deref() == Some("E-JIFF-HOLIDAY")));
}

#[test]
fn supports_policy_settings_and_schema_fp_sensitivity() {
    let base_src = r#"
schedule "policy_demo" do
  timezone :utc, "UTC"
  schedule :tick do
    zone :utc
    every :minutes, interval: 10
  end
end
"#;
    let pure_src = r#"
schedule "policy_demo" do
  set :rust, :none
  timezone :utc, "UTC"
  schedule :tick do
    zone :utc
    every :minutes, interval: 10
  end
end
"#;
    let fips_src = r#"
schedule "policy_demo" do
  set :fips, :strict
  timezone :utc, "UTC"
  schedule :tick do
    zone :utc
    every :minutes, interval: 10
  end
end
"#;
    let pqc_src = r#"
schedule "policy_demo" do
  set :pqc, :strict
  timezone :utc, "UTC"
  schedule :tick do
    zone :utc
    every :minutes, interval: 10
  end
end
"#;
    let all_src = r#"
schedule "policy_demo" do
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict
  timezone :utc, "UTC"
  schedule :tick do
    zone :utc
    every :minutes, interval: 10
  end
end
"#;

    let domain = JiffDomain;
    let r_base = domain
        .compile_check("policy_demo.rbst", base_src, &mut Profiler::new("p", base_src.len()))
        .unwrap();
    let r_pure = domain
        .compile_check("policy_demo.rbst", pure_src, &mut Profiler::new("p", pure_src.len()))
        .unwrap();
    let r_fips = domain
        .compile_check("policy_demo.rbst", fips_src, &mut Profiler::new("p", fips_src.len()))
        .unwrap();
    let r_pqc = domain
        .compile_check("policy_demo.rbst", pqc_src, &mut Profiler::new("p", pqc_src.len()))
        .unwrap();
    let (r_all, f_all) = domain
        .compile_emit("policy_demo.rbst", all_src, &mut Profiler::new("p", all_src.len()))
        .unwrap();

    assert!(!r_base.pure_dsl && !r_base.fips_strict && !r_base.pqc_strict);
    assert!(r_pure.pure_dsl && !r_pure.fips_strict && !r_pure.pqc_strict);
    assert!(!r_fips.pure_dsl && r_fips.fips_strict && !r_fips.pqc_strict);
    assert!(!r_pqc.pure_dsl && !r_pqc.fips_strict && r_pqc.pqc_strict);
    assert!(r_all.pure_dsl && r_all.fips_strict && r_all.pqc_strict);

    assert_ne!(r_base.schema_fp, r_pure.schema_fp);
    assert_ne!(r_base.schema_fp, r_fips.schema_fp);
    assert_ne!(r_base.schema_fp, r_pqc.schema_fp);
    assert_ne!(r_fips.schema_fp, r_pqc.schema_fp);

    let suite = InvariantSuite::default_universal();
    let strict_policy = CompilePolicy {
        forbid_rust_escape: true,
        fips_strict: true,
        ..CompilePolicy::default()
    };
    suite
        .run(&r_all, &f_all, &strict_policy)
        .expect("pure + fips + pqc temporal crate passes universal invariants");

    let bad_set = r#"
schedule "bad_set" do
  set :pqc, :maybe
end
"#;
    let err = compile("bad_set.rbst", bad_set).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-JIFF-SET"));
}

#[test]
fn domain_registry_dispatches_temporal_root_to_jiff_domain() {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(JiffDomain))
        .expect("register JiffDomain");

    assert_eq!(reg.get_by_root("temporal").unwrap().name(), "r2r-jiff");
    assert_eq!(reg.get_by_domain("core").unwrap().name(), "r2r-jiff");

    let src = r#"
temporal "ops_pulse", version: "1.0.0", timezone: "UTC" do
  set :rust, :none
  format :iso_day, "%Y-%m-%d"
  schedule :heartbeat do
    every :minutes, interval: 5
  end
  dst_law :heartbeat, years: 2025..2026
end
"#;
    let unit = reg
        .emit_unit(
            "ops_pulse.rbst",
            src,
            &CompilePolicy::default(),
            &InvariantSuite::default_universal(),
        )
        .expect("DomainRegistry::emit_unit succeeds");

    assert_eq!(unit.reflection.compiler, "r2r-jiff");
    assert_eq!(unit.reflection.root_keyword, "temporal");
    assert_eq!(unit.reflection.domain, "core");
    assert_eq!(unit.reflection.unit_name, "ops_pulse");
    assert_eq!(unit.files.len(), 3);

    let phase_names: Vec<&str> = unit
        .profile
        .phases
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert!(phase_names.contains(&"parse_and_read"));
    assert!(phase_names.contains(&"analyze"));
    assert!(phase_names.contains(&"reflect"));
    assert!(phase_names.contains(&"emit_code"));
}
