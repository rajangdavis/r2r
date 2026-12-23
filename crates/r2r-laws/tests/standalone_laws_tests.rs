use r2r_laws::{
    collect_kani_assumptions_from_specs, emit_kani_harnesses_from_specs, emit_proptest_suite,
    extract_kani_assumptions_from_source, extract_kani_harness_names,
    fnv1a64_seed, preflight_bundle, sha256_hex, AnnealBundle, AnnealLedger, AnnealProfile,
    AnnealRunResult, AnnealRunStatus, FieldBounds, KaniLedger, LawParam, LawSpec, LawSuite,
    KaniRunStatus, LawType, LawsWitness, PccLedger, ReceiptAudit, ReceiptV3, SeededRng,
    Tier0Ledger,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDir {
    let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_laws_{label}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(dir)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn dialect_neutrality_layering_invariant() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![manifest_dir.join("Cargo.toml")];
    collect_rs_files(&manifest_dir.join("src"), &mut files);
    assert!(files.len() >= 7, "expected Cargo.toml + src/*.rs, got {}", files.len());

    let forbidden = [
        "ruby-prism", "ruby_prism", "r2r-core", "r2r_core", "axum", "clap", "gpui",
        "ratatui", "rmcp", "glsl", "jiff", "fframes", "midir", "r2r-slm", "r2r-dsp",
        "zero-dsl", "zero_dsl",
    ];
    for path in files {
        let text = std::fs::read_to_string(&path).expect("read file");
        let low = text.to_ascii_lowercase();
        for tok in forbidden {
            assert!(
                !low.contains(tok),
                "dialect-neutrality violation: {} contains forbidden token `{tok}`",
                path.display()
            );
        }
    }
}

#[test]
fn law_suite_deterministic_seed_vacuous_rejection_and_counterexample() {
    let s1 = fnv1a64_seed("addition_commutes");
    let s2 = fnv1a64_seed("addition_commutes");
    let s3 = fnv1a64_seed("multiplication_commutes");
    assert_eq!(s1, s2);
    assert_eq!(s1, r2r_zero::fnv1a_64(0xcbf2_9ce4_8422_2325, b"addition_commutes"));
    assert_ne!(s1, s3);

    let mut r1 = SeededRng::from_law_name("addition_commutes");
    let mut r2 = SeededRng::new(s1);
    for _ in 0..32 {
        assert_eq!(r1.next_u64(), r2.next_u64());
        let a = r1.gen_i64_range(-50, 50);
        let b = r2.gen_i64_range(-50, 50);
        assert_eq!(a, b);
        assert!((-50..=50).contains(&a));
        let c = r1.gen_i32_range(-10, 10);
        let d = r2.gen_i32_range(-10, 10);
        assert_eq!(c, d);
        assert!((-10..=10).contains(&c));
        let u1 = r1.gen_u64_range(5, 25);
        let u2 = r2.gen_u64_range(5, 25);
        assert_eq!(u1, u2);
        assert!((5..=25).contains(&u1));
        assert_eq!(r1.gen_bool(), r2.gen_bool());
        let st1 = r1.gen_ascii_string(2, 8);
        let st2 = r2.gen_ascii_string(2, 8);
        assert_eq!(st1, st2);
        assert!((2..=8).contains(&st1.len()));
    }

    let mut suite = LawSuite::new();
    assert!(!suite.witness().non_vacuous);

    // Vacuous property law (cases == 0) must fail closed.
    let vac = suite.check_property("vacuous_law", 0, |_| Ok(())).unwrap_err();
    assert_eq!(vac.law_name, "vacuous_law");
    assert_eq!(vac.seed, fnv1a64_seed("vacuous_law"));
    assert!(vac.message.contains("vacuous"));

    // Counterexample must report exact seed and case_index.
    let mut seen = 0u64;
    let fail = suite
        .check_property("fails_on_case_7", 20, |rng| {
            let v = rng.gen_u64_range(0, 100);
            if seen == 7 {
                return Err(format!("counterexample v={v}"));
            }
            seen += 1;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(fail.law_name, "fails_on_case_7");
    assert_eq!(fail.seed, fnv1a64_seed("fails_on_case_7"));
    assert_eq!(fail.case_index, 7);
    assert!(fail.message.contains("counterexample"));

    // Passing suite produces non_vacuous witness.
    suite.check_example("zero_identity", || Ok(())).unwrap();
    suite
        .check_property("add_commutes", 64, |rng| {
            let a = rng.gen_i64_range(-1_000, 1_000);
            let b = rng.gen_i64_range(-1_000, 1_000);
            if a + b == b + a { Ok(()) } else { Err("not commutative".to_string()) }
        })
        .unwrap();
    suite
        .check_property("non_empty_ascii", 36, |rng| {
            let s = rng.gen_ascii_string(1, 12);
            if !s.is_empty() && s.is_ascii() { Ok(()) } else { Err("bad string".to_string()) }
        })
        .unwrap();
    let witness = suite.finish();
    assert_eq!(
        witness,
        LawsWitness {
            total_laws: 3,
            property_laws: 2,
            total_cases: 101,
            non_vacuous: true,
        }
    );
}

fn sample_specs() -> Vec<LawSpec> {
    vec![
        LawSpec {
            law_name: "bounded_integers_and_bool".to_string(),
            fn_name: "bounded_integers_and_bool".to_string(),
            params: vec![
                LawParam {
                    name: "a".to_string(),
                    ty: LawType::I32,
                    bounds: FieldBounds { min: Some(-100), max: Some(100), ..Default::default() },
                },
                LawParam {
                    name: "b".to_string(),
                    ty: LawType::I64,
                    bounds: FieldBounds { min: Some(0), max: Some(500), ..Default::default() },
                },
                LawParam {
                    name: "flag".to_string(),
                    ty: LawType::Bool,
                    bounds: FieldBounds::default(),
                },
            ],
            body_rust: "assert!(i64::from(a) + b >= -100 && (!flag || flag));".to_string(),
            cases: 16,
        },
        LawSpec {
            law_name: "float_and_unsigned".to_string(),
            fn_name: "float_and_unsigned".to_string(),
            params: vec![
                LawParam {
                    name: "u".to_string(),
                    ty: LawType::U32,
                    bounds: FieldBounds { min: Some(1), max: Some(50), ..Default::default() },
                },
                LawParam {
                    name: "w".to_string(),
                    ty: LawType::U64,
                    bounds: FieldBounds { min: Some(0), max: Some(100), ..Default::default() },
                },
                LawParam {
                    name: "x".to_string(),
                    ty: LawType::F64,
                    bounds: FieldBounds { min_f64: Some(-10.0), max_f64: Some(10.0), ..Default::default() },
                },
            ],
            body_rust: "assert!(u64::from(u) + w <= 150 && x.is_finite());".to_string(),
            cases: 12,
        },
        LawSpec {
            law_name: "strings_and_list".to_string(),
            fn_name: "strings_and_list".to_string(),
            params: vec![
                LawParam {
                    name: "role".to_string(),
                    ty: LawType::String,
                    bounds: FieldBounds {
                        enum_values: vec!["reader".to_string(), "writer".to_string()],
                        ..Default::default()
                    },
                },
                LawParam {
                    name: "tag".to_string(),
                    ty: LawType::String,
                    bounds: FieldBounds { min_len: Some(1), max_len: Some(6), ..Default::default() },
                },
                LawParam {
                    name: "items".to_string(),
                    ty: LawType::List(Box::new(LawType::U32)),
                    bounds: FieldBounds { min_len: Some(0), max_len: Some(3), ..Default::default() },
                },
            ],
            body_rust: "assert!((role == \"reader\" || role == \"writer\") && tag.len() <= 6 && items.len() <= 3);".to_string(),
            cases: 10,
        },
    ]
}

#[test]
fn emitted_kani_and_proptest_compile_cleanly_under_rustc_d_warnings() {
    let specs = sample_specs();
    let kani_src = emit_kani_harnesses_from_specs("demo_unit", &specs);
    assert!(kani_src.contains("kani::cover!(true,"), "expected kani::cover! non-vacuity check");
    assert!(!kani_src.contains("_cases_tested"), "must not emit _cases_tested theater");
    let extracted_assumptions = extract_kani_assumptions_from_source(&kani_src);
    assert_eq!(extracted_assumptions, collect_kani_assumptions_from_specs(&specs));
    assert!(extracted_assumptions.iter().any(|a| a.contains("verify_bounded_integers_and_bool::a: i32 bounded by min=-100, max=100")));
    assert!(extracted_assumptions.iter().any(|a| a.contains("verify_float_and_unsigned::x: f64 finite, min=-10.0, max=10.0")));
    assert!(extracted_assumptions.iter().any(|a| a.contains("verify_strings_and_list::role: String in enum [\"reader\", \"writer\"]")));
    assert!(extracted_assumptions.iter().any(|a| a.contains("verify_strings_and_list::tag: String len in [1, 6], charset ascii_lowercase a..=z")));
    assert!(extracted_assumptions.iter().any(|a| a.contains("verify_strings_and_list::items: List<u32> len in [0, 3]")));
    let names = extract_kani_harness_names(&kani_src);
    assert_eq!(
        names,
        vec![
            "verify_bounded_integers_and_bool".to_string(),
            "verify_float_and_unsigned".to_string(),
            "verify_strings_and_list".to_string(),
        ]
    );
    // Comments containing #[kani::proof] must not be extracted.
    let commented = format!("// #[kani::proof]\n// fn ignored_line() {{}}\n/* #[kani::proof] fn ignored_block() {{}} */\n{kani_src}");
    assert_eq!(extract_kani_harness_names(&commented), names);

    // Executable-oracle rustc check for Kani harnesses under --cfg kani -D warnings.
    let kdir = temp_dir("kani_oracle");
    let proc_rs = kdir.0.join("kani_proc.rs");
    let proc_so = kdir.0.join(format!("{}kani_proc{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX));
    std::fs::write(
        &proc_rs,
        "extern crate proc_macro;\nuse proc_macro::TokenStream;\n#[proc_macro_attribute]\npub fn proof(_attr: TokenStream, item: TokenStream) -> TokenStream { item }\n",
    ).expect("write kani_proc.rs");
    let out_proc = Command::new("rustc")
        .args(["--crate-type", "proc-macro", "--edition", "2021", "--crate-name", "kani_proc", "-o"])
        .arg(&proc_so)
        .arg(&proc_rs)
        .output()
        .expect("compile kani_proc");
    assert!(out_proc.status.success(), "kani_proc failed: {}", String::from_utf8_lossy(&out_proc.stderr));

    let kani_stub_rs = kdir.0.join("kani.rs");
    let kani_rlib = kdir.0.join("libkani.rlib");
    std::fs::write(
        &kani_stub_rs,
        "pub use kani_proc::proof;\npub fn any<T: Default>() -> T { T::default() }\npub fn assume(_cond: bool) {}\n#[macro_export] macro_rules! cover { ($cond:expr $(, $($rest:tt)*)?) => {{ let _: bool = $cond; }}; }\n",
    ).expect("write kani stub");
    let out_stub = Command::new("rustc")
        .args(["--crate-type", "lib", "--edition", "2021", "--crate-name", "kani", "--extern"])
        .arg(format!("kani_proc={}", proc_so.display()))
        .arg("-o").arg(&kani_rlib)
        .arg(&kani_stub_rs)
        .output()
        .expect("compile kani stub");
    assert!(out_stub.status.success(), "kani stub failed: {}", String::from_utf8_lossy(&out_stub.stderr));

    let emitted_kani_rs = kdir.0.join("emitted_kani.rs");
    let emitted_kani_rlib = kdir.0.join("libemitted_kani.rlib");
    std::fs::write(&emitted_kani_rs, &kani_src).expect("write emitted_kani.rs");
    let out_kani = Command::new("rustc")
        .args(["--crate-type", "lib", "--edition", "2021", "--cfg", "kani", "-D", "warnings", "--extern"])
        .arg(format!("kani={}", kani_rlib.display()))
        .arg("-L").arg(format!("dependency={}", kdir.0.display()))
        .arg("-o").arg(&emitted_kani_rlib)
        .arg(&emitted_kani_rs)
        .output()
        .expect("compile emitted kani harnesses");
    assert!(
        out_kani.status.success(),
        "emitted Kani harnesses failed rustc -D warnings:\n{}\n--- SOURCE ---\n{kani_src}",
        String::from_utf8_lossy(&out_kani.stderr)
    );

    // Executable-oracle rustc check for emitted proptest suite (lib + --test execution).
    let pt_src = emit_proptest_suite("demo_unit", "R2R_DEMO_SEED", &specs);
    let pdir = temp_dir("proptest_oracle");
    let pt_stub_rs = pdir.0.join("proptest.rs");
    let pt_rlib = pdir.0.join("libproptest.rlib");
    std::fs::write(&pt_stub_rs, PROPTEST_STUB).expect("write proptest stub");
    let out_pt_stub = Command::new("rustc")
        .args(["--crate-type", "lib", "--edition", "2021", "--crate-name", "proptest", "-o"])
        .arg(&pt_rlib)
        .arg(&pt_stub_rs)
        .output()
        .expect("compile proptest stub");
    assert!(out_pt_stub.status.success(), "proptest stub failed: {}", String::from_utf8_lossy(&out_pt_stub.stderr));

    let emitted_pt_rs = pdir.0.join("emitted_proptest.rs");
    let emitted_pt_rlib = pdir.0.join("libemitted_proptest.rlib");
    let emitted_pt_bin = pdir.0.join("emitted_proptest_test");
    std::fs::write(&emitted_pt_rs, &pt_src).expect("write emitted_proptest.rs");
    let out_pt_lib = Command::new("rustc")
        .args(["--crate-type", "lib", "--edition", "2021", "-D", "warnings", "--extern"])
        .arg(format!("proptest={}", pt_rlib.display()))
        .arg("-o").arg(&emitted_pt_rlib)
        .arg(&emitted_pt_rs)
        .output()
        .expect("compile emitted proptest lib");
    assert!(
        out_pt_lib.status.success(),
        "emitted proptest lib failed rustc -D warnings:\n{}\n--- SOURCE ---\n{pt_src}",
        String::from_utf8_lossy(&out_pt_lib.stderr)
    );
    let out_pt_test = Command::new("rustc")
        .args(["--test", "--edition", "2021", "-D", "warnings", "--extern"])
        .arg(format!("proptest={}", pt_rlib.display()))
        .arg("-o").arg(&emitted_pt_bin)
        .arg(&emitted_pt_rs)
        .output()
        .expect("compile emitted proptest test binary");
    assert!(out_pt_test.status.success(), "proptest --test failed: {}", String::from_utf8_lossy(&out_pt_test.stderr));
    let run_pt = Command::new(&emitted_pt_bin).output().expect("run emitted proptest tests");
    assert!(run_pt.status.success(), "emitted proptest tests failed: {}", String::from_utf8_lossy(&run_pt.stdout));
}

#[test]
fn pcc_ledger_json_text_html_xss_and_truthfulness() {
    let witness = LawsWitness { total_laws: 4, property_laws: 3, total_cases: 256, non_vacuous: true };
    let tier0 = Tier0Ledger::from_witness(&witness, &["no_overflow".to_string()]);
    let kani_src = emit_kani_harnesses_from_specs("ledger_unit", &sample_specs());
    let kani = KaniLedger::from_source(&kani_src);
    assert_eq!(kani.harness_count, 3);
    assert_eq!(kani.status, "emitted_unproved");
    assert_eq!(kani.harness_sha256, sha256_hex(kani_src.as_bytes()));
    assert!(kani.assumptions.iter().any(|a| a.contains("i32 bounded by")));
    assert!(kani.assumptions.iter().any(|a| a.contains("f64 finite")));
    assert!(kani.assumptions.iter().any(|a| a.contains("String len in [1, 6]")));
    assert!(kani.assumptions.iter().any(|a| a.contains("List<u32> len in [0, 3]")));
    assert_eq!(KaniLedger::from_source("// empty").status, "empty");
    assert_eq!(KaniLedger::from_run("// empty", KaniRunStatus::Proved).status, "empty");
    let kani_proved = KaniLedger::from_run(&kani_src, KaniRunStatus::Proved);
    assert_eq!(kani_proved.status, "proved");
    let kani_failed = KaniLedger::from_run(&kani_src, KaniRunStatus::Failed);
    assert_eq!(kani_failed.status, "failed");
    let kani_missing = KaniLedger::from_run(&kani_src, KaniRunStatus::ToolchainMissing);
    assert_eq!(kani_missing.status, "toolchain_missing");

    let bundle = AnnealBundle::scalar_from_rust_source(
        "demo",
        "demo_crate",
        "demo_root",
        0,
        "#![no_std]\n#![forbid(unsafe_code)]\npub fn demo_root() -> u64 { 1 }\n",
    );
    assert!(preflight_bundle(&bundle).is_ok());

    // 1. Genuinely verified & untainted Receipt v3.
    let verified_run = AnnealRunResult {
        status: AnnealRunStatus::Verified,
        tool_version: Some("cargo-anneal 0.2.0-alpha.17".to_string()),
        receipt: Some(ReceiptV3 {
            schema_version: 3,
            status: "selected_unit_verified".to_string(),
            taint_reasons: vec![],
            elaboration_sandbox: Some("linux_landlock_seccomp".to_string()),
            spec_closure_sha256: Some("abc123def456".to_string()),
            assumptions: vec!["profile v1 scalar semantics".to_string()],
        }),
        audit: Some(ReceiptAudit { valid: true, untainted: true, status: "selected_unit_verified".to_string(), errors: vec![] }),
        detail: "ok".to_string(),
    };
    let ok_ledger = PccLedger {
        tier0: tier0.clone(),
        kani: Some(kani.clone()),
        anneal: Some(AnnealLedger::from_bundle_and_run(&bundle, &verified_run)),
    };
    assert!(ok_ledger.anneal.as_ref().unwrap().untainted);
    assert!(!ok_ledger.anneal.as_ref().unwrap().universal_proof);
    assert_eq!(ok_ledger.anneal.as_ref().unwrap().emitted_source_sha256, None);
    assert!(!ok_ledger.is_anneal_verified());
    assert!(ok_ledger.has_unverified_anneal_failure());
    assert!(!ok_ledger.is_kani_proved());
    let mut universal_ledger = ok_ledger.clone();
    universal_ledger.anneal.as_mut().unwrap().universal_proof = true;
    universal_ledger.anneal.as_mut().unwrap().emitted_source_sha256 = Some("ee".repeat(32));
    assert!(universal_ledger.is_anneal_verified());
    assert!(!universal_ledger.has_unverified_anneal_failure());
    let proved_ledger = PccLedger {
        tier0: tier0.clone(),
        kani: Some(kani_proved),
        anneal: None,
    };
    assert!(proved_ledger.is_kani_proved());
    assert!(proved_ledger.render_html_section().contains(">PROVED<"));
    let failed_kani_ledger = PccLedger {
        tier0: tier0.clone(),
        kani: Some(kani_failed),
        anneal: None,
    };
    assert!(!failed_kani_ledger.is_kani_proved());
    assert!(failed_kani_ledger.render_html_section().contains(">FAILED<"));
    let missing_kani_ledger = PccLedger {
        tier0: tier0.clone(),
        kani: Some(kani_missing),
        anneal: None,
    };
    assert!(missing_kani_ledger.render_html_section().contains(">UNPROVED (NO KANI)<"));
    let empty_kani_ledger = PccLedger {
        tier0: tier0.clone(),
        kani: Some(KaniLedger::from_source("// empty")),
        anneal: None,
    };
    assert!(empty_kani_ledger.render_html_section().contains(">EMPTY<"));
    let json1 = serde_json::to_string(&universal_ledger).expect("serialize ledger");
    let roundtrip: PccLedger = serde_json::from_str(&json1).expect("deserialize ledger");
    assert_eq!(universal_ledger, roundtrip);
    assert_eq!(json1, serde_json::to_string(&roundtrip).unwrap());
    let text = universal_ledger.format_text();
    assert!(text.contains("verdict=VERIFIED") && text.contains("abc123def456") && text.contains("linux_landlock_seccomp"));
    let html = universal_ledger.render_standalone_html("PCC Verification Report");
    assert!(html.contains("VERIFIED") && html.contains("#065f46") && html.contains("v1_scalar"));
    assert!(html.contains(">EMITTED (UNPROVED)<") && html.contains("#92400e"));
    assert!(html.contains("demo_root") && html.contains("abc123def456") && html.contains("linux_landlock_seccomp"));
    assert_no_script_or_urls(&html);

    // 2. Tainted receipt -> fail-closed UNVERIFIED (#991b1b).
    let mut tainted_run = verified_run.clone();
    tainted_run.receipt.as_mut().unwrap().taint_reasons = vec!["unsandboxed_elaboration".to_string()];
    tainted_run.audit.as_mut().unwrap().untainted = false;
    let tainted_ledger = PccLedger {
        tier0: tier0.clone(),
        kani: None,
        anneal: Some(AnnealLedger::from_bundle_and_run(&bundle, &tainted_run)),
    };
    assert!(!tainted_ledger.anneal.as_ref().unwrap().untainted);
    assert!(!tainted_ledger.is_anneal_verified());
    assert!(tainted_ledger.has_unverified_anneal_failure());
    let tainted_html = tainted_ledger.render_html_section();
    assert!(tainted_html.contains("#991b1b") && !tainted_html.contains(">VERIFIED<"));

    // 3. Missing / "none" sandbox -> fail-closed UNVERIFIED (#991b1b).
    let mut nosb_run = verified_run.clone();
    nosb_run.receipt.as_mut().unwrap().elaboration_sandbox = Some("none".to_string());
    let nosb_ledger = PccLedger {
        tier0: tier0.clone(),
        kani: None,
        anneal: Some(AnnealLedger::from_bundle_and_run(&bundle, &nosb_run)),
    };
    assert!(!nosb_ledger.anneal.as_ref().unwrap().untainted);
    assert!(!nosb_ledger.is_anneal_verified());
    assert!(nosb_ledger.has_unverified_anneal_failure());

    // 4. Forged JSON claiming verified+untainted with sandbox=none still fails closed.
    let mut forged = ok_ledger.clone();
    forged.anneal.as_mut().unwrap().elaboration_sandbox = Some("none".to_string());
    assert!(!forged.is_anneal_verified());
    assert!(forged.has_unverified_anneal_failure());

    // 5. Failed run -> FAILED (#991b1b).
    let failed_run = AnnealRunResult {
        status: AnnealRunStatus::Failed,
        tool_version: Some("cargo-anneal 0.2.0-alpha.17".to_string()),
        receipt: None,
        audit: None,
        detail: "proof rejected".to_string(),
    };
    let failed_ledger = PccLedger {
        tier0: tier0.clone(),
        kani: None,
        anneal: Some(AnnealLedger::from_bundle_and_run(&bundle, &failed_run)),
    };
    assert!(!failed_ledger.is_anneal_verified());
    assert!(failed_ledger.has_unverified_anneal_failure());
    let failed_html = failed_ledger.render_html_section();
    assert!(failed_html.contains(">FAILED<") && failed_html.contains("#991b1b") && !failed_html.contains(">VERIFIED<"));

    // 6. ToolchainMissing -> TOOLCHAIN MISSING (#92400e), never VERIFIED.
    let missing_run = AnnealRunResult {
        status: AnnealRunStatus::ToolchainMissing,
        tool_version: None,
        receipt: None,
        audit: None,
        detail: "missing".to_string(),
    };
    let missing_ledger = PccLedger {
        tier0: tier0.clone(),
        kani: None,
        anneal: Some(AnnealLedger::from_bundle_and_run(&bundle, &missing_run)),
    };
    assert!(!missing_ledger.is_anneal_verified());
    assert!(!missing_ledger.has_unverified_anneal_failure());
    let missing_html = missing_ledger.render_html_section();
    assert!(missing_html.contains("TOOLCHAIN MISSING") && missing_html.contains("#92400e") && !missing_html.contains(">VERIFIED<"));

    // 7. XSS escaping across roots, assumptions, taint_reasons, invariants, and title.
    let payload = "<script>alert(\"xss\")</script>&'\"";
    let xss_ledger = PccLedger {
        tier0: Tier0Ledger::from_witness(&witness, &[payload.to_string()]),
        kani: None,
        anneal: Some(AnnealLedger {
            schema_version: 3,
            profile: "v1_scalar".to_string(),
            roots: vec![payload.to_string()],
            status: "failed".to_string(),
            untainted: false,
            elaboration_sandbox: Some(payload.to_string()),
            taint_reasons: vec![payload.to_string()],
            assumptions: vec![payload.to_string()],
            spec_closure_sha256: Some(payload.to_string()),
            bundle_sha256: sha256_hex(b"xss"),
            tool_version: Some(payload.to_string()),
            universal_proof: false,
            emitted_source_sha256: None,
        }),
    };
    let xss_html = xss_ledger.render_standalone_html(payload);
    assert_no_script_or_urls(&xss_html);
    assert!(xss_html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;&amp;&#39;&quot;"));
}

#[test]
fn anneal_bundle_standalone_ergonomics_from_rust_source() {
    let ok_scalar = AnnealBundle::scalar_from_rust_source(
        "unit_scalar",
        "crate_scalar",
        "check_scalar",
        0,
        "#![no_std]\n#![forbid(unsafe_code)]\npub fn check_scalar() -> u64 { 1 }\n",
    );
    assert!(ok_scalar.preflight_warnings.is_empty(), "{:?}", ok_scalar.preflight_warnings);
    assert!(preflight_bundle(&ok_scalar).is_ok());

    let warned_params = AnnealBundle::scalar_from_rust_source(
        "unit_params",
        "crate_params",
        "check_params",
        2,
        "#![no_std]\n#![forbid(unsafe_code)]\npub fn check_params() -> u64 { 1 }\n",
    );
    assert!(warned_params.preflight_warnings.iter().any(|w| w.contains("param_count=2")));

    let ok_v2 = AnnealBundle::from_rust_source(
        "unit_v2",
        "crate_v2",
        AnnealProfile::V2Memory,
        vec!["check_v2".to_string()],
        "checkV2Valid",
        256,
        "#![no_std]\n#![forbid(unsafe_code)]\npub fn check_v2(buf: &[u8]) -> u64 { if buf.len() == 0 { 1 } else { 1 } }\n",
    );
    assert!(ok_v2.preflight_warnings.is_empty(), "{:?}", ok_v2.preflight_warnings);
    assert!(preflight_bundle(&ok_v2).is_ok());
}

#[test]
fn law_suite_example_only_remains_vacuous_and_proptest_counts_post_body() {
    let mut ex_suite = LawSuite::new();
    ex_suite.check_example("only_example", || Ok(())).unwrap();
    let w = ex_suite.finish();
    assert_eq!(w.total_laws, 1);
    assert_eq!(w.property_laws, 0);
    assert_eq!(w.total_cases, 1);
    assert!(!w.non_vacuous, "example-only suite must stay vacuous");

    let spec = LawSpec {
        law_name: "post_body_count".into(),
        fn_name: "post_body_count".into(),
        params: vec![LawParam {
            name: "x".into(),
            ty: LawType::I32,
            bounds: FieldBounds { min: Some(1), max: Some(5), ..Default::default() },
        }],
        body_rust: "assert!(x > 10);".into(),
        cases: 4,
    };
    let pt = emit_proptest_suite("post_body", "", &[spec]);
    let assert_pos = pt.find("assert!(x > 10);").expect("body emitted");
    let count_pos = pt.find("cases_tested.fetch_add(1").expect("counter emitted");
    assert!(count_pos > assert_pos, "cases_tested must increment AFTER body_rust:\n{pt}");
}

fn assert_no_script_or_urls(html: &str) {
    let low = html.to_ascii_lowercase();
    assert!(!low.contains("<script"), "HTML must never contain <script");
    assert!(!low.contains("javascript:"), "HTML must never contain javascript:");
    assert!(!low.contains("http://"), "HTML must never contain http://");
    assert!(!low.contains("https://"), "HTML must never contain https://");
}

const PROPTEST_STUB: &str = r#"
pub mod strategy {
    pub trait Strategy: Sized {
        type Value;
        fn sample(&self) -> Self::Value;
        fn prop_map<U, F: Fn(Self::Value) -> U>(self, f: F) -> Map<Self, F> { Map(self, f) }
    }
    pub struct Map<S, F>(S, F);
    impl<S: Strategy, U, F: Fn(S::Value) -> U> Strategy for Map<S, F> {
        type Value = U;
        fn sample(&self) -> U { (self.1)(self.0.sample()) }
    }
    pub struct Just<T: Clone>(pub T);
    impl<T: Clone> Strategy for Just<T> {
        type Value = T;
        fn sample(&self) -> T { self.0.clone() }
    }
    impl<T: Clone> Strategy for std::ops::RangeInclusive<T> {
        type Value = T;
        fn sample(&self) -> T { self.start().clone() }
    }
    impl<A: Strategy, B: Strategy> Strategy for (A, B) {
        type Value = (A::Value, B::Value);
        fn sample(&self) -> Self::Value { (self.0.sample(), self.1.sample()) }
    }
    impl<A: Strategy, B: Strategy, C: Strategy> Strategy for (A, B, C) {
        type Value = (A::Value, B::Value, C::Value);
        fn sample(&self) -> Self::Value { (self.0.sample(), self.1.sample(), self.2.sample()) }
    }
}
pub mod bool {
    use crate::strategy::Strategy;
    pub struct AnyBool;
    pub const ANY: AnyBool = AnyBool;
    impl Strategy for AnyBool {
        type Value = bool;
        fn sample(&self) -> bool { true }
    }
}
pub mod sample {
    use crate::strategy::Strategy;
    pub struct Select<T>(Vec<T>);
    pub fn select<T>(values: Vec<T>) -> Select<T> { Select(values) }
    impl<T: Clone> Strategy for Select<T> {
        type Value = T;
        fn sample(&self) -> T { self.0[0].clone() }
    }
}
pub mod collection {
    use crate::strategy::Strategy;
    pub struct VecStrategy<S>(S, usize);
    pub fn vec<S: Strategy>(elem: S, size: std::ops::RangeInclusive<usize>) -> VecStrategy<S> {
        VecStrategy(elem, *size.start())
    }
    impl<S: Strategy> Strategy for VecStrategy<S> {
        type Value = Vec<S::Value>;
        fn sample(&self) -> Vec<S::Value> { (0..self.1).map(|_| self.0.sample()).collect() }
    }
}
pub mod test_runner {
    use crate::strategy::Strategy;
    pub struct Config { pub cases: u32 }
    impl Config { pub fn with_cases(cases: u32) -> Self { Self { cases } } }
    pub enum RngAlgorithm { ChaCha }
    pub struct TestRng;
    impl TestRng { pub fn from_seed(_alg: RngAlgorithm, _seed: &[u8; 32]) -> Self { Self } }
    pub struct TestRunner { cases: u32 }
    impl TestRunner {
        pub fn new_with_rng(config: Config, _rng: TestRng) -> Self { Self { cases: config.cases } }
        pub fn run<S: Strategy>(&mut self, strat: &S, mut f: impl FnMut(S::Value) -> Result<(), String>) -> Result<(), String> {
            for _ in 0..self.cases { f(strat.sample())?; }
            Ok(())
        }
    }
}
"#;
