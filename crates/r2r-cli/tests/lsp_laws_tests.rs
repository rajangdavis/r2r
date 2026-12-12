#[path = "../src/lsp_codec.rs"]
mod lsp_codec;

use lsp_codec::{
    decode_semantic_tokens, encode_semantic_tokens, normalize_lsp_range, path_to_uri,
    span_to_lsp_range, transition, uri_to_path, uri_to_path_lossy, utf16_col_to_utf8,
    utf8_col_to_utf16, LifecycleAction, LspPhase, SemanticToken, SEMANTIC_TOKEN_TYPES,
};
use proptest::prelude::*;
use r2r_core::r2r_laws::{
    emit_kani_harnesses_from_specs, emit_proptest_suite, extract_kani_harness_names, FieldBounds,
    LawParam, LawSpec, LawSuite, LawType, LawsWitness,
};
use r2r_core::{CompilePolicy, Domain, InvariantSuite, Profiler, Span};
use r2r_ir::{eval_module_laws, EvalConfig, DEFAULT_LAW_SEED};
use std::path::PathBuf;
use std::process::Command;

fn laws_spec_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("laws/lsp_protocol.rbst")
}

fn r2r_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r")
}

fn run_r2r(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(r2r_bin())
        .args(args)
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .output()
        .unwrap_or_else(|e| panic!("failed to run r2r {:?}: {e}", args));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn unicode_line_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just('a'),
            Just('Z'),
            Just(' '),
            Just('_'),
            Just('中'),
            Just('文'),
            Just('é'),
            Just('🦀'),
            Just('🚀'),
        ],
        0..40,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

fn unix_path_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::collection::vec(
            prop_oneof![
                Just('a'),
                Just('z'),
                Just('0'),
                Just(' '),
                Just('%'),
                Just('-'),
                Just('_'),
                Just('.'),
                Just('+'),
                Just('中'),
                Just('🦀'),
            ],
            1..12,
        )
        .prop_map(|cs| cs.into_iter().collect::<String>()),
        1..5,
    )
    .prop_map(|segs| format!("/tmp/{}", segs.join("/")))
}

fn sorted_tokens_strategy() -> impl Strategy<Value = Vec<SemanticToken>> {
    prop::collection::vec((0u32..5, 0u32..40, 1u32..12, 0u32..10, 0u32..8), 0..24).prop_map(
        |raw| {
            let mut line = 0u32;
            let mut col = 0u32;
            let mut out = Vec::with_capacity(raw.len());
            for (dl, dc, len, tt, mods) in raw {
                if dl == 0 {
                    col = col.saturating_add(dc);
                } else {
                    line = line.saturating_add(dl);
                    col = dc;
                }
                out.push(SemanticToken {
                    line,
                    start_utf16: col,
                    len_utf16: len,
                    token_type: tt,
                    modifiers: mods,
                });
                col = col.saturating_add(len);
            }
            out
        },
    )
}

proptest! {
    #[test]
    fn prop_utf8_utf16_roundtrip_and_monotonicity(line in unicode_line_strategy(), raw_col in 0usize..60) {
        let char_len = line.chars().count();
        let col = raw_col.min(char_len);
        let u16_col = utf8_col_to_utf16(&line, col);
        prop_assert_eq!(utf16_col_to_utf8(&line, u16_col), col);
        prop_assert_eq!(utf8_col_to_utf16(&line, char_len), line.encode_utf16().count() as u32);
        if col > 0 {
            let prev_u16 = utf8_col_to_utf16(&line, col - 1);
            prop_assert!(prev_u16 <= u16_col);
        }
        prop_assert!(utf16_col_to_utf8(&line, u16_col.saturating_add(100)) == char_len);
    }

    #[test]
    fn prop_uri_codec_roundtrip_and_authority_rules(path in unix_path_strategy()) {
        let uri = path_to_uri(&path);
        prop_assert!(uri.starts_with("file:///"));
        prop_assert_eq!(uri_to_path(&uri), Some(path.clone()));
        prop_assert_eq!(uri_to_path_lossy(&uri), path);
    }

    #[test]
    fn prop_normalize_lsp_range_never_inverts(sl in any::<u32>(), sc in any::<u32>(), el in any::<u32>(), ec in any::<u32>()) {
        let (rsl, rsc, rel, rec) = normalize_lsp_range(sl, sc, el, ec);
        prop_assert_eq!(rsl, sl);
        prop_assert_eq!(rsc, sc);
        prop_assert!(rel > rsl || (rel == rsl && rec >= rsc));
        if sc < u32::MAX {
            prop_assert!(rel > rsl || (rel == rsl && rec > rsc));
        }
    }

    #[test]
    fn prop_semantic_tokens_delta_roundtrip(toks in sorted_tokens_strategy()) {
        let encoded = encode_semantic_tokens(&toks);
        prop_assert_eq!(encoded.len(), toks.len() * 5);
        for chunk in encoded.chunks_exact(5) {
            prop_assert!(chunk[2] > 0);
        }
        let decoded = decode_semantic_tokens(&encoded);
        prop_assert_eq!(decoded, toks);
    }

    #[test]
    fn prop_lifecycle_state_machine_invariants(
        steps in prop::collection::vec(
            (prop_oneof![
                Just("initialize"),
                Just("shutdown"),
                Just("exit"),
                Just("textDocument/hover"),
                Just("textDocument/definition"),
                Just("initialized"),
            ], any::<bool>()),
            1..30
        )
    ) {
        let mut phase = LspPhase::default();
        let mut saw_shutdown = false;
        for (method, has_id) in steps {
            let prev = phase;
            let (next, action) = transition(prev, method, has_id);
            match prev {
                LspPhase::Uninitialized => {
                    if method != "initialize" && method != "exit" && has_id {
                        prop_assert_eq!(action, LifecycleAction::RejectNotInitialized);
                        prop_assert_eq!(next, LspPhase::Uninitialized);
                    }
                }
                LspPhase::ShuttingDown => {
                    if method != "exit" && has_id {
                        prop_assert_eq!(action, LifecycleAction::RejectInvalidRequest);
                    }
                }
                LspPhase::Exited(c) => {
                    if has_id {
                        prop_assert_eq!(action, LifecycleAction::RejectInvalidRequest);
                    } else {
                        prop_assert_eq!(action, LifecycleAction::Exit(c));
                    }
                }
                LspPhase::Initialized => {}
            }
            if method == "exit" && !matches!(prev, LspPhase::Exited(_)) {
                let expected = if saw_shutdown { 0 } else { 1 };
                prop_assert_eq!(action, LifecycleAction::Exit(expected));
                prop_assert_eq!(next, LspPhase::Exited(expected));
            }
            if prev == LspPhase::Initialized && method == "shutdown" {
                saw_shutdown = true;
            }
            phase = next;
        }
    }
}

#[test]
fn lsp_codec_unit_edge_cases_uri_span_and_tokens() {
    assert_eq!(SEMANTIC_TOKEN_TYPES.len(), 10);
    assert_eq!(SEMANTIC_TOKEN_TYPES[0], "keyword");

    // Mid-surrogate clamps to start of emoji (char index 1)
    assert_eq!(utf16_col_to_utf8("a🦀b", 2), 1);
    assert_eq!(utf8_col_to_utf16("a🦀b", 2), 3);

    // Non-file:// schemes & non-localhost authorities rejected; localhost + ?query/#fragment accepted
    assert_eq!(uri_to_path("untitled:Untitled-1"), None);
    assert_eq!(uri_to_path("git:/a/b.rbst"), None);
    assert_eq!(uri_to_path("http://localhost/a/b.rbst"), None);
    assert_eq!(uri_to_path("file://example.com/a/b.rbst"), None);
    assert_eq!(uri_to_path("file:///bad%ZZ"), None);
    assert_eq!(uri_to_path_lossy("untitled:foo"), "");
    assert_eq!(uri_to_path("file://localhost/a/b%20c.rbst?x=1#L2"), Some("/a/b c.rbst".to_string()));

    // Span with 4-byte emoji -> UTF-16 range, and inverted/zero-width spans normalize cleanly
    let src = "let x = \"🦀a\"\nnext";
    let span = Span { line: 1, col: 10, end_line: 1, end_col: 11 };
    assert_eq!(span_to_lsp_range(src, &span), (0, 9, 0, 11));
    let zero = Span { line: 2, col: 1, end_line: 2, end_col: 1 };
    assert_eq!(span_to_lsp_range(src, &zero), (1, 0, 1, 1));

    // Unsorted, zero-length, and overlapping tokens are normalized deterministically
    let toks = [
        SemanticToken { line: 1, start_utf16: 4, len_utf16: 0, token_type: 0, modifiers: 0 },
        SemanticToken { line: 0, start_utf16: 2, len_utf16: 5, token_type: 1, modifiers: 0 },
        SemanticToken { line: 0, start_utf16: 4, len_utf16: 3, token_type: 2, modifiers: 0 },
        SemanticToken { line: 0, start_utf16: 0, len_utf16: 2, token_type: 0, modifiers: 0 },
    ];
    let dec = decode_semantic_tokens(&encode_semantic_tokens(&toks));
    assert_eq!(dec.len(), 2);
    assert_eq!(dec[0].start_utf16, 0);
    assert_eq!(dec[1].start_utf16, 2);
}

#[test]
fn lsp_protocol_rbst_pipeline_tier0_laws_kani_and_anneal() {
    let spec_path = laws_spec_path();
    let spec_str = spec_path.to_str().expect("utf8 path");
    let src = std::fs::read_to_string(&spec_path).expect("read lsp_protocol.rbst");

    // 1. ZeroCoreDomain compile + universal invariant suite (set :rust, :none pure)
    let domain = r2r_zero_dsl::ZeroCoreDomain;
    let mut profiler = Profiler::new(spec_str, src.len());
    let (table, files) = domain.compile_emit(spec_str, &src, &mut profiler).expect("compile_emit lsp_protocol.rbst");
    let policy = CompilePolicy::default();
    InvariantSuite::default_universal().run(&table, &files, &policy).expect("universal invariants pass");
    assert_eq!(table.laws.len(), 6);

    // Negative check: rust escape & vacuous 0-case law must fail closed
    assert!(domain.check("<bad>", &format!("{src}\n")).is_ok());
    let bad_rust = src.replace("set :rust, :none", "set :rust, :allow");
    assert!(domain.check("<bad-rust>", &bad_rust).is_err());
    let bad_vac = src.replace("cases: 64", "cases: 0");
    let vac_err = domain.compile_emit("<bad-vac>", &bad_vac, &mut profiler).unwrap_err();
    assert!(vac_err.to_string().contains("E-ZERO-VACUOUS-LAW"), "vac_err={vac_err}");

    // Feed emitted #![no_std] Rust from ZeroCoreDomain directly to rustc -Dwarnings
    let rust_tmp = std::env::temp_dir().join(format!("r2r_lsp_proto_rustc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&rust_tmp);
    std::fs::create_dir_all(&rust_tmp).unwrap();
    let lib_rs_path = rust_tmp.join("lib.rs");
    std::fs::write(&lib_rs_path, files.get("src/lib.rs").expect("emitted src/lib.rs")).unwrap();
    let rustc_out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "-D", "warnings", "--check-cfg", "cfg(kani)", "--out-dir"])
        .arg(&rust_tmp)
        .arg(&lib_rs_path)
        .output()
        .expect("invoke rustc");
    let _ = std::fs::remove_dir_all(&rust_tmp);
    assert!(rustc_out.status.success(), "rustc failed on emitted lsp_protocol lib.rs:\n{}", String::from_utf8_lossy(&rustc_out.stderr));

    // 2. Tier-0 evaluation via r2r_ir::eval_module_laws
    let ir_mod = r2r_zero_dsl::lower_to_ir(spec_str, &src).expect("lower_to_ir lsp_protocol.rbst");
    let report = eval_module_laws(&ir_mod, DEFAULT_LAW_SEED, None, &EvalConfig::default());
    assert!(report.passed, "Tier-0 laws failed: {report:?}");
    assert_eq!(report.laws.len(), 6);
    for l in &report.laws {
        assert!(l.passed && l.cases_tested >= 64, "law {} failed: {l:?}", l.name);
    }

    // 3. r2r-laws LawSuite / LawsWitness + proptest_emit + kani harness emission
    let mut suite = LawSuite::new();
    suite.check_property("lifecycle_exit_zero_iff_shutdown", 64, |rng| {
        let p = rng.gen_u64_range(0, 2);
        let phase = match p { 0 => LspPhase::Uninitialized, 1 => LspPhase::Initialized, _ => LspPhase::ShuttingDown };
        let (next, action) = transition(phase, "exit", rng.gen_bool());
        let expected = if phase == LspPhase::ShuttingDown { 0 } else { 1 };
        if next == LspPhase::Exited(expected) && action == LifecycleAction::Exit(expected) { Ok(()) } else { Err("bad exit".into()) }
    }).unwrap();
    suite.check_property("range_non_inversion", 64, |rng| {
        let (sl, sc, el, ec) = (
            rng.gen_u64_range(0, 10_000) as u32,
            rng.gen_u64_range(0, 10_000) as u32,
            rng.gen_u64_range(0, 10_000) as u32,
            rng.gen_u64_range(0, 10_000) as u32,
        );
        let (rsl, rsc, rel, rec) = normalize_lsp_range(sl, sc, el, ec);
        if rel > rsl || (rel == rsl && rec > rsc) { Ok(()) } else { Err("inverted".into()) }
    }).unwrap();
    let witness: LawsWitness = suite.finish();
    assert!(witness.non_vacuous);
    assert_eq!(witness.total_laws, 2);

    let bound = |min, max| FieldBounds { min: Some(min), max: Some(max), ..Default::default() };
    let law_specs: Vec<LawSpec> = table.laws.iter().map(|l| {
        let (params, body_rust) = match l.name.as_str() {
            "lifecycle_exit_zero_iff_shutdown" => (
                vec![LawParam { name: "phase".into(), ty: LawType::U64, bounds: bound(0, 2) }],
                "let next_phase = if phase == 2 { 3u64 } else { 4u64 };\n\
                 let exit_code = if phase == 2 { 0u64 } else { 1u64 };\n\
                 assert!((phase == 2 && next_phase == 3 && exit_code == 0) || (phase < 2 && next_phase == 4 && exit_code == 1));".into(),
            ),
            "lifecycle_pre_init_rejects_requests" => (
                vec![LawParam { name: "method".into(), ty: LawType::U64, bounds: bound(2, 8) }],
                "let err_code: i64 = if method == 3 { 0 } else { -32_002 };\n\
                 assert!((method == 3 && err_code == 0) || (method != 3 && err_code == -32_002));".into(),
            ),
            "utf16_codepoint_width" => (
                vec![LawParam { name: "cp".into(), ty: LawType::U64, bounds: bound(0, 1_114_111) }],
                "let units = if cp <= 65_535 { 1u64 } else { 2u64 };\n\
                 assert!((cp <= 65_535 && units == 1) || (cp > 65_535 && units == 2));".into(),
            ),
            "range_non_inversion" => (
                vec![
                    LawParam { name: "sl".into(), ty: LawType::U32, bounds: bound(0, 10_000) },
                    LawParam { name: "sc".into(), ty: LawType::U32, bounds: bound(0, 10_000) },
                    LawParam { name: "el".into(), ty: LawType::U32, bounds: bound(0, 10_000) },
                    LawParam { name: "ec".into(), ty: LawType::U32, bounds: bound(0, 10_000) },
                ],
                "let (nl, nc) = if el < sl || (el == sl && ec <= sc) { (sl, sc.saturating_add(1)) } else { (el, ec) };\n\
                 assert!(nl > sl || (nl == sl && nc > sc));".into(),
            ),
            "frame_len_bounded" => (
                vec![LawParam { name: "len".into(), ty: LawType::U64, bounds: bound(0, 33_554_432) }],
                "let allowed = len <= 16_777_216u64;\n\
                 assert!((allowed && len <= 16_777_216u64) || (!allowed && len > 16_777_216u64));".into(),
            ),
            "token_delta_reconstruct" => (
                vec![
                    LawParam { name: "prev_line".into(), ty: LawType::U32, bounds: bound(0, 1_000) },
                    LawParam { name: "prev_col".into(), ty: LawType::U32, bounds: bound(0, 1_000) },
                    LawParam { name: "d_line".into(), ty: LawType::U32, bounds: bound(0, 500) },
                    LawParam { name: "d_col".into(), ty: LawType::U32, bounds: bound(0, 500) },
                ],
                "let next_line = prev_line.saturating_add(d_line);\n\
                 let next_col = if d_line == 0 { prev_col.saturating_add(d_col) } else { d_col };\n\
                 let dl = next_line.saturating_sub(prev_line);\n\
                 let ds = if next_line == prev_line { next_col.saturating_sub(prev_col) } else { next_col };\n\
                 let rec_line = prev_line.saturating_add(dl);\n\
                 let rec_col = if dl == 0 { prev_col.saturating_add(ds) } else { ds };\n\
                 assert!(rec_line == next_line && rec_col == next_col);".into(),
            ),
            other => panic!("unexpected lsp_protocol law `{other}`"),
        };
        LawSpec { law_name: l.name.clone(), fn_name: l.name.clone(), params, body_rust, cases: 64 }
    }).collect();
    let proptest_code = emit_proptest_suite("lsp_protocol", "R2R_LSP_SEED", &law_specs);
    for l in &table.laws {
        assert!(proptest_code.contains(&format!("pub fn {}()", l.name)), "missing proptest fn {}", l.name);
    }
    let kani_from_specs = emit_kani_harnesses_from_specs("lsp_protocol", &law_specs);
    for needle in ["-32_002", "65_535", "sc.saturating_add(1)", "16_777_216u64", "rec_line == next_line && rec_col == next_col"] {
        assert!(proptest_code.contains(needle), "missing real invariant `{needle}` in proptest_code");
        assert!(kani_from_specs.contains(needle), "missing real invariant `{needle}` in kani_from_specs");
    }
    let harness_names = extract_kani_harness_names(&kani_from_specs);
    assert_eq!(harness_names.len(), table.laws.len());

    // 4. kani_emit reflection + Anneal Profile v1 bundle preflight + CLI check/law/verify
    let kani_refl = r2r_core::kani_emit::emit_kani_from_reflection(&table);
    assert!(kani_refl.contains("#[kani::proof]"));
    let zero_ir = r2r_zero_dsl::compile(spec_str, &src).expect("compile zero ir");
    let bundle = r2r_zero_dsl::anneal::emit_zero_anneal_bundle(&zero_ir);
    r2r_core::anneal_emit::preflight_bundle(&bundle).expect("anneal preflight must pass");

    let (ccode, cout, cerr) = run_r2r(&["check", spec_str, "--pure"]);
    assert_eq!(ccode, 0, "r2r check --pure failed: stdout={cout} stderr={cerr}");

    let (lcode, lout, lerr) = run_r2r(&["law", spec_str, "--format", "json"]);
    assert_eq!(lcode, 0, "r2r law failed: stdout={lout} stderr={lerr}");
    let lv: serde_json::Value = serde_json::from_str(&lout).expect("valid law json");
    assert_eq!(lv["passed"], serde_json::Value::Bool(true));

    let (code, out, err) = run_r2r(&["verify", spec_str, "--kani"]);
    assert_eq!(code, 0, "r2r verify --kani failed: stderr={err}");
    assert!(out.contains("[kani]") && out.contains("#[cfg(kani)]"), "out={out}");

    if !r2r_core::skip_live_anneal_requested() {
        let (acode, aout, aerr) = run_r2r(&["verify", spec_str, "--anneal", "--format", "json"]);
        assert_eq!(acode, 0, "r2r verify --anneal failed: stderr={aerr}");
        let v: serde_json::Value = serde_json::from_str(&aout).expect("valid anneal json");
        assert_eq!(v["verified"], serde_json::Value::Bool(true));
    }
}
