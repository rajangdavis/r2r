use r2r_core::domain::CompiledUnit;
use r2r_core::invariants::CompilePolicy;
use r2r_core::kani_emit::{
    emit_kani_from_reflection, emit_kani_harnesses, is_kani_eligible, KaniProofSpec,
};
use r2r_core::manifest::BuildManifest;
use r2r_core::prism_util::ParsedFile;
use r2r_core::profile::Profiler;
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectLaw, ReflectType,
    ReflectionTable, ResourceBudget, REFLECTION_SCHEMA_VERSION,
};
use r2r_core::sandbox::{generate_sandbox, generate_sandbox_for_manifest};
use r2r_core::type_def_reader::{
    parse_effects_value, parse_newtype_call, parse_resource_budget_call, parse_tagged_enum_call,
};
use r2r_core::type_defs::{EnumPayload, EnumVariantSpec};
use r2r_core::types::{ScalarType, Type};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

fn sample_table(pure_dsl: bool, budget: Option<ResourceBudget>) -> ReflectionTable {
    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-clap".to_string(),
        domain: "terminal".to_string(),
        root_keyword: "cli".to_string(),
        unit_name: "vault".to_string(),
        version: "1.2.3".to_string(),
        source: "vault.rbst".to_string(),
        pure_dsl,
        fips_strict: true,
        pqc_strict: false,
        rust_items_count: 0,
        types: vec![ReflectType {
            name: "CalcInput".to_string(),
            kind: "command_args".to_string(),
            line: 4,
            fields: vec![
                ReflectField {
                    name: "port".to_string(),
                    kind: "arg".to_string(),
                    dsl_type: "i64".to_string(),
                    rust_type: "i64".to_string(),
                    optional: false,
                    constraints: ConstraintSummary {
                        min: Some("1".to_string()),
                        max: Some("65535".to_string()),
                        ..ConstraintSummary::default()
                    },
                },
                ReflectField {
                    name: "ratio".to_string(),
                    kind: "arg".to_string(),
                    dsl_type: "f64".to_string(),
                    rust_type: "f64".to_string(),
                    optional: false,
                    constraints: ConstraintSummary {
                        min: Some("0.0".to_string()),
                        max: Some("1.0".to_string()),
                        ..ConstraintSummary::default()
                    },
                },
            ],
        }],
        entrypoints: vec![ReflectEntrypoint {
            name: "compute".to_string(),
            kind: "command".to_string(),
            line: 3,
            input_type: Some("CalcInput".to_string()),
            return_type: "i64".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: Some(vec![Effect::Pure]),
            fallible: false,
            uses_async: false,
        }],
        helpers: Vec::new(),
        externs: Vec::new(),
        crates: Vec::new(),
        laws: vec![
            ReflectLaw {
                name: "port_bounds".to_string(),
                line: 20,
                forall: Some("CalcInput".to_string()),
                cases: 64,
                is_property: true,
                target_effects: vec![Effect::Pure],
            },
            ReflectLaw {
                name: "net_probe".to_string(),
                line: 28,
                forall: None,
                cases: 16,
                is_property: true,
                target_effects: vec![Effect::Net, Effect::Io],
            },
        ],
        resource_budget: budget,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}

fn check_rustc_lib_clean(tag: &str, src: &str) {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let rs_path: PathBuf = dir.join(format!("r2r_kani_{tag}_{pid}.rs"));
    let rlib_path: PathBuf = dir.join(format!("libr2r_kani_{tag}_{pid}.rlib"));
    std::fs::write(&rs_path, src).expect("write temp rust source");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "-D", "warnings"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .expect("invoke rustc");
    let _ = std::fs::remove_file(&rs_path);
    let _ = std::fs::remove_file(&rlib_path);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stderr.is_empty(),
        "rustc -D warnings failed for `{tag}`:\n{stderr}\n--- src ---\n{src}"
    );
}

#[test]
fn kani_emit_filters_impure_emits_assumes_and_compiles_cleanly() {
    let table = sample_table(true, None);
    assert!(is_kani_eligible(&table.laws[0]));
    assert!(!is_kani_eligible(&table.laws[1]));

    let specs = vec![
        KaniProofSpec {
            law_name: "port_bounds".to_string(),
            fn_name: "proof_port_bounds".to_string(),
            params: vec![
                ("port".to_string(), Type::i64()),
                ("ratio".to_string(), Type::f64()),
                ("flag".to_string(), Type::bool()),
            ],
            body_rust: "port >= 1 && !ratio.is_nan() && (flag || !flag)".to_string(),
        },
        KaniProofSpec {
            law_name: "net_probe".to_string(),
            fn_name: "proof_net_probe".to_string(),
            params: vec![],
            body_rust: "true".to_string(),
        },
    ];
    let h1 = emit_kani_harnesses(&table, &specs);
    let h2 = emit_kani_harnesses(&table, &specs);
    assert_eq!(h1, h2);
    assert!(h1.contains("#[cfg(kani)]"));
    assert!(h1.contains("#[kani::proof]"));
    assert!(h1.contains("let port: i64 = kani::any::<i64>();"));
    assert!(h1.contains("kani::assume(port >= 1i64);"));
    assert!(h1.contains("kani::assume(port <= 65535i64);"));
    assert!(h1.contains("kani::assume(!ratio.is_nan());"));
    assert!(h1.contains("kani::assume(ratio >= 0.0f64);"));
    assert!(h1.contains("kani::assume(ratio <= 1.0f64);"));
    assert!(h1.contains("Skipped impure law `net_probe`"));
    assert!(!h1.contains("fn proof_net_probe"));
    check_rustc_lib_clean("harnesses", &h1);

    let refl_code = emit_kani_from_reflection(&table);
    assert_eq!(refl_code, emit_kani_from_reflection(&table));
    assert!(refl_code.contains("fn kani_law_port_bounds()"));
    assert!(refl_code.contains("kani::assume(port >= 1i64);"));
    assert!(refl_code.contains("kani::assume(!ratio.is_nan());"));
    assert!(refl_code.contains("Skipped impure law `net_probe`"));
    assert!(!refl_code.contains("assert!(true)"), "reflection Kani stub must never emit vacuous assert!(true)");
    check_rustc_lib_clean("from_reflection", &refl_code);

    let mut refl_empty_table = table.clone();
    refl_empty_table.laws[0].forall = None;
    let refl_empty = emit_kani_from_reflection(&refl_empty_table);
    assert!(refl_empty.contains("E-KANI-UNVERIFIED"), "reflection stub without bounds must fail closed: {refl_empty}");
    assert!(!refl_empty.contains("assert!(true)"), "reflection stub without bounds must never emit assert!(true)");
    check_rustc_lib_clean("from_reflection_empty", &refl_empty);

    let empty_specs = [KaniProofSpec {
        law_name: "empty_law".into(),
        fn_name: "proof_empty_law".into(),
        params: vec![],
        body_rust: String::new(),
    }];
    let empty_h = emit_kani_harnesses(&table, &empty_specs);
    assert!(empty_h.contains("E-KANI-UNVERIFIED"), "empty Kani law must fail closed: {empty_h}");
    assert!(!empty_h.contains("assert!(true)"), "empty Kani law must never emit vacuous assert!(true)");
    check_rustc_lib_clean("empty_harnesses", &empty_h);

    assert!(h1.contains("kani::cover!(true,"), "expected kani::cover! in harness: {h1}");
    assert!(refl_code.contains("kani::cover!(true,"), "expected kani::cover! in reflection harness: {refl_code}");
    let kl = r2r_core::KaniLedger::from_source(&h1);
    assert!(kl.assumptions.iter().any(|a| a.contains("i64 bounded by min=1")), "{:?}", kl.assumptions);
    assert!(kl.assumptions.iter().any(|a| a.contains("f64 finite")), "{:?}", kl.assumptions);

    let full_specs = vec![KaniProofSpec {
        law_name: "full_domains".to_string(),
        fn_name: "proof_full_domains".to_string(),
        params: vec![
            ("tag".to_string(), Type::string()),
            ("items".to_string(), Type::list(Type::i64())),
        ],
        body_rust: "tag.len() <= 16 && items.len() <= 4".to_string(),
    }];
    let full_h = emit_kani_harnesses(&table, &full_specs);
    let kl_full = r2r_core::KaniLedger::from_source(&full_h);
    assert!(kl_full.assumptions.iter().any(|a| a.contains("constant-char") && a.contains("64 cap")), "{:?}", kl_full.assumptions);
    assert!(kl_full.assumptions.iter().any(|a| a.contains("List<i64> len in")), "{:?}", kl_full.assumptions);

    let kdir = std::env::temp_dir().join(format!("r2r_kani_emit_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&kdir);
    std::fs::create_dir_all(&kdir).expect("create kdir");
    let proc_rs = kdir.join("kani_proc.rs");
    let proc_so = kdir.join(format!("{}kani_proc{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX));
    std::fs::write(&proc_rs, "extern crate proc_macro;\nuse proc_macro::TokenStream;\n#[proc_macro_attribute]\npub fn proof(_attr: TokenStream, item: TokenStream) -> TokenStream { format!(\"#[allow(dead_code)] {item}\").parse().unwrap() }\n").unwrap();
    assert!(Command::new("rustc").args(["--crate-type", "proc-macro", "--edition", "2021", "--crate-name", "kani_proc", "-o"]).arg(&proc_so).arg(&proc_rs).output().unwrap().status.success());
    let kani_shim = kdir.join("kani.rs");
    let kani_rlib = kdir.join("libkani.rlib");
    std::fs::write(&kani_shim, "pub use kani_proc::proof;\npub fn any<T: Default>() -> T { T::default() }\npub fn assume(_cond: bool) {}\n#[macro_export] macro_rules! cover { ($cond:expr $(, $($rest:tt)*)?) => {{ let _: bool = $cond; }}; }\n").unwrap();
    assert!(Command::new("rustc").args(["--crate-type", "lib", "--edition", "2021", "--crate-name", "kani", "--extern"]).arg(format!("kani_proc={}", proc_so.display())).arg("-o").arg(&kani_rlib).arg(&kani_shim).output().unwrap().status.success());
    let ktest_rs = kdir.join("ktest.rs");
    let ktest_rlib = kdir.join("libktest.rlib");
    std::fs::write(&ktest_rs, format!("{h1}\n")).unwrap();
    let k_out = Command::new("rustc").args(["--crate-type", "lib", "--edition", "2021", "--cfg", "kani", "-D", "warnings", "--extern"]).arg(format!("kani={}", kani_rlib.display())).arg("-L").arg(&kdir).arg("-o").arg(&ktest_rlib).arg(&ktest_rs).output().unwrap();
    let _ = std::fs::remove_dir_all(&kdir);
    assert!(k_out.status.success(), "--cfg kani rustc failed: {}", String::from_utf8_lossy(&k_out.stderr));
}

#[test]
fn kani_emit_fails_closed_on_unsupported_forall_type() {
    let table = sample_table(true, None);
    let specs = vec![KaniProofSpec {
        law_name: "bad_type".to_string(),
        fn_name: "proof_bad_type".to_string(),
        params: vec![("m".to_string(), Type::Opaque("CustomBlob".to_string()))],
        body_rust: "true".to_string(),
    }];
    let emitted = emit_kani_harnesses(&table, &specs);
    assert!(emitted.contains("compile_error!"), "must fail closed with compile_error!: {emitted}");
    assert!(emitted.contains("E-KANI-UNSUPPORTED-TYPE"), "{emitted}");
    assert!(!emitted.contains("Default::default()"), "must never emit Default::default() theater: {emitted}");
}

#[test]
fn sandbox_generates_least_privilege_systemd_and_valid_oci_seccomp() {
    let pure = generate_sandbox("calc", &[Effect::Pure]);
    assert_eq!(pure, generate_sandbox("calc", &[Effect::Pure]));
    assert!(pure.systemd_unit.contains("NoNewPrivileges=yes"));
    assert!(pure.systemd_unit.contains("PrivateNetwork=yes"));
    assert!(pure.systemd_unit.contains("RestrictAddressFamilies=AF_UNIX"));
    assert!(pure.systemd_unit.contains("ProtectSystem=strict"));
    assert!(pure.systemd_unit.contains("ProtectHome=yes"));
    assert!(pure.systemd_unit.contains("PrivateTmp=yes"));
    let pure_json: serde_json::Value = serde_json::from_str(&pure.seccomp_json).unwrap();
    assert_eq!(pure_json["defaultAction"], "SCMP_ACT_ERRNO");
    assert_eq!(pure_json["architectures"], serde_json::json!(["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"]));
    assert!(!pure.seccomp_json.contains("\"socket\""));
    assert!(!pure.seccomp_json.contains("\"openat\""));
    assert!(!pure.seccomp_json.contains("\"getrandom\""));

    let net = generate_sandbox("gw", &[Effect::Net]);
    assert!(net.systemd_unit.contains("PrivateNetwork=no"));
    assert!(net.systemd_unit.contains("AF_INET"));
    for sc in ["socket", "connect", "sendto", "recvfrom", "bind", "listen", "accept4"] {
        assert!(net.seccomp_json.contains(&format!("\"{sc}\"")), "missing {sc}");
    }

    let full = generate_sandbox("vault", &[Effect::Io, Effect::Clock, Effect::Crypto, Effect::Extern]);
    assert!(full.systemd_unit.contains("ProtectSystem=full"));
    assert!(full.systemd_unit.contains("StateDirectory=vault"));
    let full_json: serde_json::Value = serde_json::from_str(&full.seccomp_json).unwrap();
    assert!(full_json["syscalls"].is_array());
    for sc in ["openat", "write", "fsync", "fdatasync", "unlinkat", "renameat", "clock_gettime", "gettimeofday", "getrandom", "clone", "execve"] {
        assert!(full.seccomp_json.contains(&format!("\"{sc}\"")), "missing {sc}");
    }
    assert!(full.summary.contains("extern_warning"));

    let budget = ResourceBudget { max_binary_kb: Some(4096), max_rss_mb: Some(32), max_p99_ms: Some(10), ..Default::default() };
    let mut files = BTreeMap::new();
    files.insert("src/main.rs".to_string(), "fn main() {}\n".to_string());
    let unit = CompiledUnit {
        reflection: sample_table(true, Some(budget)),
        files,
        binary_files: BTreeMap::new(),
        profile: Profiler::new("vault.rbst", 32).finish("r2r-clap", 1, 1),
        ir_sha256: None,
        ir_sha384: None,
        provenance: None,
    };
    let manifest = BuildManifest::from_unit(&unit, &CompilePolicy::default(), &[]);
    let from_manifest = generate_sandbox_for_manifest(&manifest);
    assert!(from_manifest.systemd_unit.contains("MemoryMax=32M"));
}

#[test]
fn type_def_reader_parses_tagged_enums_and_refuses_invalid() {
    let src = r#"
enum :Msg do
  variant :Quit
  variant :Tick, :i64
  variant :Tags, [:string], "Option<i64>"
  variant :Resize, w: :i64, h: :i64
  variant :Patch, fields: { name: :string, active: :bool }
end
"#;
    let parsed = ParsedFile::parse("msg.rbst", src).unwrap();
    let call = parsed.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap().as_call_node().unwrap();
    let spec = parse_tagged_enum_call("msg.rbst", src, &call).unwrap();
    assert_eq!(spec.name, "Msg");
    assert_eq!(spec.variants.len(), 5);
    assert_eq!(spec.variants[0], EnumVariantSpec::unit("Quit"));
    assert_eq!(spec.variants[1], EnumVariantSpec::tuple("Tick", vec![Type::i64()]));
    assert_eq!(
        spec.variants[2].payload,
        EnumPayload::Tuple(vec![Type::list(Type::string()), Type::opt(Type::i64())])
    );
    assert_eq!(
        spec.variants[3],
        EnumVariantSpec::struct_variant("Resize", vec![("w".into(), Type::i64()), ("h".into(), Type::i64())])
    );
    assert_eq!(
        spec.variants[4],
        EnumVariantSpec::struct_variant("Patch", vec![("name".into(), Type::string()), ("active".into(), Type::bool())])
    );

    for bad in [
        "enum :bad_case do variant :Ok end",
        "enum :Empty do end",
        "enum :Dup do variant :A; variant :A end",
        "enum :BadVar do variant :not_pascal end",
    ] {
        let p = ParsedFile::parse("bad.rbst", bad).unwrap();
        let c = p.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap().as_call_node().unwrap();
        let err = parse_tagged_enum_call("bad.rbst", bad, &c).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TYPEDEF"), "src={bad}");
    }
}

#[test]
fn type_def_reader_parses_newtype_effects_and_budget() {
    let nt_src = "newtype :Port, :i64, min: 1, max: 65535";
    let nt_p = ParsedFile::parse("nt.rbst", nt_src).unwrap();
    let nt_c = nt_p.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap().as_call_node().unwrap();
    let port = parse_newtype_call("nt.rbst", nt_src, &nt_c).unwrap();
    assert_eq!(port.name, "Port");
    assert_eq!(port.inner, ScalarType::I64);
    assert_eq!(port.min_i64, Some(1));
    assert_eq!(port.max_i64, Some(65535));
    assert!(port.uses_nonzero_niche());
    assert_eq!(port.rust_repr_type(), "std::num::NonZeroI64");

    let slug_src = r#"newtype :Slug, :string, min_length: 2, max_length: 32, non_empty: true, pattern: "^[a-z0-9-]+$""#;
    let sp = ParsedFile::parse("slug.rbst", slug_src).unwrap();
    let sc = sp.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap().as_call_node().unwrap();
    let slug = parse_newtype_call("slug.rbst", slug_src, &sc).unwrap();
    assert!(slug.non_empty);
    assert_eq!(slug.min_length, Some(2));
    assert_eq!(slug.max_length, Some(32));

    let bad_nt = "newtype :Port, :i64, min: 100, max: 10";
    let bp = ParsedFile::parse("bad_nt.rbst", bad_nt).unwrap();
    let bc = bp.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap().as_call_node().unwrap();
    assert_eq!(parse_newtype_call("bad_nt.rbst", bad_nt, &bc).unwrap_err().diagnostics[0].code.as_deref(), Some("E-TYPEDEF"));

    for (src, expected) in [
        ("f effects: %i[pure io net crypto proc]", vec![Effect::Pure, Effect::Io, Effect::Net, Effect::Crypto, Effect::Proc]),
        ("f effects: [:pure, :io]", vec![Effect::Pure, Effect::Io]),
        ("f effects: :pure", vec![Effect::Pure]),
    ] {
        let ep = ParsedFile::parse("eff.rbst", src).unwrap();
        let calls = ep.top_level_calls().unwrap();
        let node = calls[0].kw_get("effects").unwrap();
        assert_eq!(parse_effects_value("eff.rbst", src, node).unwrap(), expected);
    }
    let bad_eff = "f effects: %i[pure warp_drive]";
    let bep = ParsedFile::parse("be.rbst", bad_eff).unwrap();
    let bcalls = bep.top_level_calls().unwrap();
    let err = parse_effects_value("be.rbst", bad_eff, bcalls[0].kw_get("effects").unwrap()).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EFFECT"));
    assert!(err.diagnostics[0].message.contains("crypto"));

    let b_src = "budget max_binary_kb: 4096, max_rss_mb: 32, max_p99_ms: 10";
    let bud_p = ParsedFile::parse("b.rbst", b_src).unwrap();
    let bud_c = bud_p.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap().as_call_node().unwrap();
    let bud = parse_resource_budget_call("b.rbst", b_src, &bud_c).unwrap();
    assert_eq!(bud, ResourceBudget { max_binary_kb: Some(4096), max_rss_mb: Some(32), max_p99_ms: Some(10), ..Default::default() });

    for bad_b in ["budget max_rss_mb: 0", "budget max_cpu: 5", "budget"] {
        let p = ParsedFile::parse("bb.rbst", bad_b).unwrap();
        let c = p.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap().as_call_node().unwrap();
        assert_eq!(parse_resource_budget_call("bb.rbst", bad_b, &c).unwrap_err().diagnostics[0].code.as_deref(), Some("E-BUDGET"));
    }
}

#[test]
fn resource_budget_serde_compat_and_receipt_html_truthfulness() {
    let base = sample_table(true, None);
    let json_none = serde_json::to_string(&base).unwrap();
    assert!(!json_none.contains("resource_budget"));
    assert!(!base.format_text().contains("budget:"));
    let decoded_legacy: ReflectionTable = serde_json::from_str(&json_none).unwrap();
    assert_eq!(decoded_legacy.resource_budget, None);

    let budget = ResourceBudget { max_binary_kb: Some(2048), max_rss_mb: Some(16), max_p99_ms: Some(5), ..Default::default() };
    let with_budget = sample_table(true, Some(budget.clone()));
    assert_ne!(with_budget.schema_fp, base.schema_fp);
    assert!(with_budget.format_text().contains("budget: max_binary_kb=2048, max_rss_mb=16, max_p99_ms=5"));

    let mut files = BTreeMap::new();
    files.insert("src/<main>.rs".to_string(), "fn main() {}\n".to_string());
    let mut xss_refl = with_budget;
    xss_refl.unit_name = "<script>alert(1)</script>".to_string();
    let verified_unit = CompiledUnit {
        reflection: xss_refl,
        files: files.clone(),
        binary_files: BTreeMap::new(),
        profile: Profiler::new("vault.rbst", 32).finish("r2r-clap", 1, 1),
        ir_sha256: None,
        ir_sha384: None,
        provenance: None,
    };
    let verified = BuildManifest::from_unit(
        &verified_unit,
        &CompilePolicy { forbid_rust_escape: true, ..CompilePolicy::default() },
        &["effect_policy"],
    );
    let html = verified.format_receipt_html();
    assert_eq!(html, verified.format_receipt_html());
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("@media print"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("http://") && !html.contains("https://"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("src/&lt;main&gt;.rs"));
    assert!(html.contains(">VERIFIED<"));
    assert!(html.contains("Resource Budget"));
    assert!(html.contains("2048"));

    let unverified_unit = CompiledUnit {
        reflection: sample_table(false, None),
        files,
        binary_files: BTreeMap::new(),
        profile: Profiler::new("vault.rbst", 32).finish("r2r-clap", 1, 1),
        ir_sha256: None,
        ir_sha384: None,
        provenance: None,
    };
    let unverified = BuildManifest::from_unit(&unverified_unit, &CompilePolicy::default(), &[]);
    let unv_html = unverified.format_receipt_html();
    assert!(unv_html.contains(">UNVERIFIED<"));
    assert!(!unv_html.contains(">VERIFIED<"));
    assert!(!unv_html.contains("Resource Budget"));
}

#[test]
fn century_longevity_multi_digest_vectors_and_wasi_capabilities() {
    // Canonical NIST FIPS 180-4 empty & "abc" multi-digest vectors pinned for clean-room parity
    let mut files = BTreeMap::new();
    files.insert("src/empty.txt".to_string(), String::new());
    files.insert("src/abc.txt".to_string(), "abc".to_string());
    let unit = CompiledUnit {
        reflection: sample_table(true, None),
        files: files.clone(),
        binary_files: BTreeMap::new(),
        profile: Profiler::new("demo.rbst", 4).finish("r2r-clap", 2, 3),
        ir_sha256: None,
        ir_sha384: None,
        provenance: None,
    };
    let manifest = BuildManifest::from_unit(&unit, &CompilePolicy::default(), &["EffectPolicyPass"]);
    let abc = manifest.artifacts.iter().find(|a| a.path == "src/abc.txt").unwrap();
    assert_eq!(
        abc.digests.get("sha256").map(String::as_str),
        Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        abc.digests.get("sha384").map(String::as_str),
        Some("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
    );
    assert!(manifest.verify_artifacts(&files).is_ok());
    assert!(manifest.format_receipt_html().contains("sha384:cb00753f"));

    // Tampering only sha384 or introducing an unknown future algorithm must fail closed
    let mut tampered = manifest.clone();
    tampered.artifacts[0].digests.insert("sha384".to_string(), "0".repeat(96));
    assert!(tampered.verify_artifacts(&files).is_err());

    let mut future_alg = manifest.clone();
    future_alg.artifacts[0].digests.insert("blake3".to_string(), "deadbeef".to_string());
    let errs = future_alg.verify_artifacts(&files).unwrap_err();
    assert!(errs.iter().any(|e| e.contains("unsupported digest algorithm")));

    // WASI Preview 2 least-privilege capability profile derived from Effect
    let pure_sb = generate_sandbox("pure_worker", &[Effect::Pure]);
    let pure_wasi: serde_json::Value = serde_json::from_str(&pure_sb.wasi_capabilities_json).unwrap();
    assert_eq!(pure_wasi["default_deny"], true);
    let pure_denied = pure_wasi["denied_capabilities"].as_array().unwrap();
    assert!(pure_denied.iter().any(|v| v == "wasi:sockets"));
    assert!(pure_denied.iter().any(|v| v == "wasi:filesystem"));

    let net_sb = generate_sandbox("net_worker", &[Effect::Net, Effect::Crypto]);
    let net_wasi: serde_json::Value = serde_json::from_str(&net_sb.wasi_capabilities_json).unwrap();
    let net_allowed = net_wasi["allowed_imports"].as_array().unwrap();
    assert!(net_allowed.iter().any(|v| v == "wasi:sockets/tcp@0.2.0"));
    assert!(net_allowed.iter().any(|v| v == "wasi:random/random@0.2.0"));
}

#[test]
fn sandbox_unit_name_sanitization_blocks_path_traversal_and_newlines() {
    use r2r_core::sandbox::sanitize_unit_name;
    assert_eq!(sanitize_unit_name(""), "r2r-unit");
    assert_eq!(sanitize_unit_name("."), "r2r-unit");
    assert_eq!(sanitize_unit_name(".."), "r2r-unit");
    assert_eq!(sanitize_unit_name("..."), "r2r-unit");
    let evil = sanitize_unit_name("../../evil\nExecStart=/bin/sh");
    assert!(!evil.contains('/'));
    assert!(!evil.contains(".."));
    assert!(!evil.contains('\n'));
    assert!(!evil.starts_with('.'));
}
