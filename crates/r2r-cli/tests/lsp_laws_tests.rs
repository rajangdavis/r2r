#[path = "../src/lsp_codec.rs"]
mod lsp_codec;

use lsp_codec::{
    decode_semantic_tokens, encode_semantic_tokens, normalize_lsp_range, path_to_uri,
    span_to_lsp_range, transition, uri_to_path, uri_to_path_lossy, utf16_col_to_utf8,
    utf8_col_to_utf16, LifecycleAction, LspPhase, SemanticToken, SEMANTIC_TOKEN_TYPES,
};
use proptest::prelude::*;
use r2r_core::r2r_laws::{
    collect_kani_assumptions_from_specs, emit_kani_harnesses_from_specs, emit_proptest_suite,
    extract_kani_harness_names, FieldBounds, KaniLedger, KaniRunStatus, LawParam, LawSpec,
    LawSuite, LawType, LawsWitness,
};
use r2r_core::{CompilePolicy, Domain, InvariantSuite, Profiler, Span};
use r2r_ir::{eval_module_laws, EvalConfig, DEFAULT_LAW_SEED};
use std::path::PathBuf;
use std::process::Command;

fn bounded_counter_fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures/zero_dsl/bounded_counter.rbst")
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
fn bounded_counter_fixture_pipeline_tier0_laws_kani_and_verify() {
    let spec_path = bounded_counter_fixture_path();
    let spec_str = spec_path.to_str().expect("utf8 path");
    let src = std::fs::read_to_string(&spec_path).expect("read bounded_counter.rbst");

    // 1. ZeroCoreDomain compile + universal invariant suite (set :rust, :none pure)
    let domain = r2r_zero_dsl::ZeroCoreDomain;
    let mut profiler = Profiler::new(spec_str, src.len());
    let (table, files) = domain.compile_emit(spec_str, &src, &mut profiler).expect("compile_emit bounded_counter.rbst");
    let policy = CompilePolicy::default();
    InvariantSuite::default_universal().run(&table, &files, &policy).expect("universal invariants pass");
    assert_eq!(table.laws.len(), 1);
    assert!(table.pure_dsl);

    // Negative check: rust escape & vacuous 0-case law must fail closed
    let bad_rust = src.replace("set :rust, :none", "set :rust, :allow");
    assert!(domain.check("<bad-rust>", &bad_rust).is_err());
    let bad_vac = src.replace("cases: 64", "cases: 0");
    let vac_err = domain.compile_emit("<bad-vac>", &bad_vac, &mut profiler).unwrap_err();
    assert!(vac_err.to_string().contains("E-ZERO-VACUOUS-LAW"), "vac_err={vac_err}");

    // Feed emitted #![no_std] Rust from ZeroCoreDomain directly to rustc -Dwarnings
    let rust_tmp = std::env::temp_dir().join(format!("r2r_bounded_counter_rustc_{}", std::process::id()));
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
    assert!(rustc_out.status.success(), "rustc failed on emitted bounded_counter lib.rs:\n{}", String::from_utf8_lossy(&rustc_out.stderr));

    // 2. Tier-0 evaluation via r2r_ir::eval_module_laws
    let ir_mod = r2r_zero_dsl::lower_to_ir(spec_str, &src).expect("lower_to_ir bounded_counter.rbst");
    let report = eval_module_laws(&ir_mod, DEFAULT_LAW_SEED, None, &EvalConfig::default());
    assert!(report.passed, "Tier-0 laws failed: {report:?}");
    assert_eq!(report.laws.len(), 1);
    assert!(report.laws[0].passed && report.laws[0].cases_tested >= 64, "law failed: {:?}", report.laws[0]);

    // 3. r2r-laws LawSuite / LawsWitness + emit_proptest_suite + emit_kani_harnesses_from_specs (cover! & assumptions)
    let mut suite = LawSuite::new();
    suite.check_property("increment_bounded", 64, |rng| {
        let delta = rng.gen_u64_range(1, 100);
        let after = delta.min(1_000);
        if (1..=1_000).contains(&after) { Ok(()) } else { Err("out of bounds".into()) }
    }).unwrap();
    let witness: LawsWitness = suite.finish();
    assert!(witness.non_vacuous);
    assert_eq!(witness.total_laws, 1);

    let bound = |min, max| FieldBounds { min: Some(min), max: Some(max), ..Default::default() };
    let law_specs = vec![LawSpec {
        law_name: "increment_bounded".into(),
        fn_name: "increment_bounded".into(),
        params: vec![LawParam { name: "delta".into(), ty: LawType::U64, bounds: bound(1, 100) }],
        body_rust: "let after = if delta > 1_000 { 1_000 } else { delta };\nassert!(after >= 1 && after <= 1_000);".into(),
        cases: 64,
    }];
    let proptest_code = emit_proptest_suite("bounded_counter", "R2R_COUNTER_SEED", &law_specs);
    assert!(proptest_code.contains("pub fn increment_bounded()"));
    let kani_from_specs = emit_kani_harnesses_from_specs("bounded_counter", &law_specs);
    assert!(kani_from_specs.contains("kani::cover!("), "missing kani::cover! in {kani_from_specs}");
    let assumptions = collect_kani_assumptions_from_specs(&law_specs);
    assert_eq!(assumptions, vec!["verify_increment_bounded::delta: u64 bounded by min=1, max=100".to_string()]);
    let kani_ledger = KaniLedger::from_run(&kani_from_specs, KaniRunStatus::EmittedUnproved);
    assert_eq!(kani_ledger.assumptions, assumptions);
    assert_eq!(extract_kani_harness_names(&kani_from_specs), vec!["verify_increment_bounded".to_string()]);

    // 4. CLI check --pure, law, report (tier0_checked), and build -> verify --kani over emitted crate
    let (ccode, cout, cerr) = run_r2r(&["check", spec_str, "--pure"]);
    assert_eq!(ccode, 0, "r2r check --pure failed: stdout={cout} stderr={cerr}");

    let (lcode, lout, lerr) = run_r2r(&["law", spec_str, "--format", "json"]);
    assert_eq!(lcode, 0, "r2r law failed: stdout={lout} stderr={lerr}");
    let lv: serde_json::Value = serde_json::from_str(&lout).expect("valid law json");
    assert_eq!(lv["passed"], serde_json::Value::Bool(true));

    let (rcode, rout, rerr) = run_r2r(&["report", spec_str, "--format", "json", "--no-cache"]);
    assert_eq!(rcode, 0, "r2r report failed: stdout={rout} stderr={rerr}");
    let rv: serde_json::Value = serde_json::from_str(&rout).expect("valid report json");
    assert_eq!(rv["grade"].as_str(), Some("tier0_checked"), "rv={rv}");

    let build_tmp = std::env::temp_dir().join(format!("r2r_bounded_counter_build_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&build_tmp);
    let build_s = build_tmp.to_str().expect("utf8 tmp");
    let (bcode, _bout, berr) = run_r2r(&["build", spec_str, "-o", build_s]);
    assert_eq!(bcode, 0, "r2r build failed: stderr={berr}");

    let (vcode, vout, verr) = run_r2r(&["verify", build_s, "--kani", "--format", "json"]);
    let _ = std::fs::remove_dir_all(&build_tmp);
    assert_eq!(vcode, 0, "r2r verify <emitted> --kani failed: stderr={verr}");
    let vv: serde_json::Value = serde_json::from_str(&vout).expect("valid verify json");
    assert_eq!(vv["verified"], serde_json::Value::Bool(false));
    assert_eq!(vv["kani_status"].as_str(), Some("emitted_unproved"));
    let kani_src = vv["kani_source"].as_str().expect("kani_source");
    assert!(kani_src.contains("mod kani_proofs"), "must read real emitted src/lib.rs: {kani_src}");
    assert!(kani_src.contains("proof_step_counter_increment"), "missing emitted step harness: {kani_src}");
    assert!(kani_src.contains("proof_law_increment_bounded"), "missing emitted law harness: {kani_src}");
    assert!(vv["kani_harnesses"].as_u64().unwrap_or(0) >= 2, "vv={vv}");
    let kani_assumptions = vv["pcc_ledger"]["kani"]["assumptions"]
        .as_array()
        .expect("pcc_ledger.kani.assumptions array");
    assert!(
        kani_assumptions.iter().any(|a| a.as_str().is_some_and(|s| s.contains("Counter assumes check_invariants()"))),
        "missing state invariant assumption in {kani_assumptions:?}"
    );
    assert!(
        kani_assumptions.iter().any(|a| a.as_str().is_some_and(|s| s.contains("u64 bounded by min=1"))),
        "missing delta min bound assumption in {kani_assumptions:?}"
    );
}

fn lsp_uri(path: &std::path::Path) -> String {
    path_to_uri(&path.to_string_lossy())
}

fn frame_msg(buf: &mut Vec<u8>, msg: &serde_json::Value) {
    let body = serde_json::to_vec(msg).unwrap();
    buf.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    buf.extend_from_slice(&body);
}

fn parse_lsp_frames(bytes: &[u8]) -> Vec<serde_json::Value> {
    let (mut frames, mut pos) = (Vec::new(), 0usize);
    while pos < bytes.len() {
        let Some(found) = bytes[pos..].windows(4).position(|w| w == b"\r\n\r\n") else { break };
        let header = String::from_utf8_lossy(&bytes[pos..pos + found]);
        let len: usize = header
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length:"))
            .map(|v| v.trim().parse().unwrap())
            .unwrap();
        let start = pos + found + 4;
        frames.push(serde_json::from_slice(&bytes[start..start + len]).unwrap());
        pos = start + len;
    }
    frames
}

fn run_lsp_stdio_session(messages: &[serde_json::Value]) -> Vec<serde_json::Value> {
    use std::io::Write as _;
    use std::process::Stdio;
    let mut child = Command::new(r2r_bin())
        .args(["lsp", "--stdio"])
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn r2r lsp --stdio");
    let mut input = Vec::new();
    for m in messages {
        frame_msg(&mut input, m);
    }
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "r2r lsp --stdio exited nonzero: {}", String::from_utf8_lossy(&out.stderr));
    parse_lsp_frames(&out.stdout)
}

fn lsp_result(frames: &[serde_json::Value], id: i64) -> &serde_json::Value {
    &frames.iter().find(|m| m["id"] == id).unwrap_or_else(|| panic!("missing response id={id}"))["result"]
}

fn last_diags<'a>(frames: &'a [serde_json::Value], uri: &str) -> &'a [serde_json::Value] {
    frames
        .iter()
        .filter(|m| m["method"] == "textDocument/publishDiagnostics" && m["params"]["uri"] == uri)
        .last()
        .and_then(|m| m["params"]["diagnostics"].as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

#[test]
fn lsp_status_capabilities_and_red_amber_core_fixtures() {
    use serde_json::json;
    let tmp = std::env::temp_dir().join(format!("r2r_lsp_status_core_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let red_path = tmp.join("red_law.rbst");
    let red_src = "core \"red_law\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  const :LIM, :u64, 10\n  law :must_be_tiny, cases: 32 do\n    forall :x, :u64, min: 0, max: 500\n    body do |x|\n      x < LIM\n    end\n  end\nend\n";
    std::fs::write(&red_path, red_src).unwrap();

    let amber_path = tmp.join("amber_law.rbst");
    let amber_src = std::fs::read_to_string(bounded_counter_fixture_path()).unwrap();
    std::fs::write(&amber_path, &amber_src).unwrap();
    let amber_law_line = amber_src.lines().position(|l| l.contains("law :increment_bounded")).unwrap() as u32;

    let (red_uri, amber_uri) = (lsp_uri(&red_path), lsp_uri(&amber_path));
    let frames = run_lsp_stdio_session(&[
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"rootUri":lsp_uri(&tmp),"capabilities":{}}}),
        json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":red_uri,"languageId":"ruby","version":1,"text":red_src}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"textDocument/codeLens","params":{"textDocument":{"uri":red_uri}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"textDocument/inlayHint","params":{"textDocument":{"uri":red_uri},"range":{"start":{"line":0,"character":0},"end":{"line":20,"character":0}}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"textDocument/hover","params":{"textDocument":{"uri":red_uri},"position":{"line":4,"character":6}}}),
        json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":amber_uri,"languageId":"ruby","version":1,"text":amber_src}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"textDocument/codeLens","params":{"textDocument":{"uri":amber_uri}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"textDocument/inlayHint","params":{"textDocument":{"uri":amber_uri},"range":{"start":{"line":0,"character":0},"end":{"line":40,"character":0}}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"textDocument/hover","params":{"textDocument":{"uri":amber_uri},"position":{"line":amber_law_line,"character":6}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"shutdown"}),
        json!({"jsonrpc":"2.0","method":"exit"}),
    ]);
    let _ = std::fs::remove_dir_all(&tmp);

    let caps = &lsp_result(&frames, 1)["capabilities"];
    assert_eq!(caps["textDocumentSync"], 1);
    assert_eq!(caps["codeLensProvider"]["resolveProvider"], false);
    assert_eq!(caps["inlayHintProvider"], true);

    let red_diags = last_diags(&frames, &red_uri);
    assert!(red_diags.iter().any(|d| d["code"] == "L-TIER0-LAW"), "expected L-TIER0-LAW: {red_diags:?}");
    let red_lenses = lsp_result(&frames, 2).as_array().unwrap();
    assert!(red_lenses.iter().any(|l| l["range"]["start"]["line"] == 4 && l["command"]["title"].as_str().unwrap_or("").contains("[RED]")));
    let red_hints = lsp_result(&frames, 3).as_array().unwrap();
    assert!(red_hints.iter().any(|h| h["position"]["line"] == 4 && h["label"].as_str().unwrap_or("").contains("[RED]")));
    let red_hover = lsp_result(&frames, 4)["contents"]["value"].as_str().unwrap_or("");
    assert!(red_hover.contains("[RED]"), "red_hover={red_hover}");

    let amber_diags = last_diags(&frames, &amber_uri);
    assert!(amber_diags.iter().all(|d| d["severity"] != 1), "unexpected error diag on amber fixture: {amber_diags:?}");
    let amber_lenses = lsp_result(&frames, 5).as_array().unwrap();
    assert!(amber_lenses.iter().any(|l| l["range"]["start"]["line"] == amber_law_line && l["command"]["title"].as_str().unwrap_or("").contains("[AMBER]")));
    let amber_hints = lsp_result(&frames, 6).as_array().unwrap();
    assert!(amber_hints.iter().any(|h| h["position"]["line"] == amber_law_line && h["label"].as_str().unwrap_or("").contains("[AMBER]")));
    let amber_hover = lsp_result(&frames, 7)["contents"]["value"].as_str().unwrap_or("");
    assert!(amber_hover.contains("[AMBER]"), "amber_hover={amber_hover}");
}

#[test]
fn lsp_status_compose_boundary_lock_amber_green_red_lifecycle() {
    use serde_json::json;
    let tmp = std::env::temp_dir().join(format!("r2r_lsp_status_compose_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let calc = "core \"calc_core\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  fn :add, returns: :i64 do\n    param :a, :i64\n    param :b, :i64\n    body do |a, b|\n      a + b\n    end\n  end\nend\n";
    let cli = "cli \"calc_cli\", version: \"0.1.0\", about: \"Calc CLI\" do\n  command :status, about: \"Print status\" do\n    run do\n      \"ok\"\n    end\n  end\nend\n";
    let compose = "compose :calc_direct do\n  shape :pair do\n    field :a, :i64\n    field :b, :i64\n  end\n  part :calc, dsl: :zero_core\n  part :cli, dsl: :cli\n  output :binary do\n    entry :cli\n    connect :cli, to: :calc, over: :direct do\n      operation :add, takes: :pair, gives: :i64, effects: [:pure]\n    end\n  end\nend\n";
    std::fs::write(tmp.join("calc.rbst"), calc).unwrap();
    std::fs::write(tmp.join("cli.rbst"), cli).unwrap();
    let compose_path = tmp.join("compose.rbst");
    std::fs::write(&compose_path, compose).unwrap();
    let compose_uri = lsp_uri(&compose_path);

    // 1. Missing boundary.lock -> [AMBER] with 0 red errors
    let amber_frames = run_lsp_stdio_session(&[
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"rootUri":lsp_uri(&tmp),"capabilities":{}}}),
        json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":compose_uri,"languageId":"ruby","version":1,"text":compose}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"textDocument/codeLens","params":{"textDocument":{"uri":compose_uri}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"textDocument/inlayHint","params":{"textDocument":{"uri":compose_uri},"range":{"start":{"line":0,"character":0},"end":{"line":15,"character":0}}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"shutdown"}),
        json!({"jsonrpc":"2.0","method":"exit"}),
    ]);
    assert!(last_diags(&amber_frames, &compose_uri).iter().all(|d| d["severity"] != 1));
    assert!(lsp_result(&amber_frames, 2).as_array().unwrap().iter().any(|l| l["command"]["title"].as_str().unwrap_or("").contains("[AMBER]")));
    assert!(lsp_result(&amber_frames, 3).as_array().unwrap().iter().any(|h| h["label"].as_str().unwrap_or("").contains("[AMBER]")));

    // 2. Generate valid boundary.lock v2 -> [GREEN]
    let (ir, analyzed) = r2r_compose::compile(compose_path.to_str().unwrap(), compose).unwrap();
    let ctx = r2r_compose::discover_lock_context(&tmp).unwrap();
    let lock = r2r_compose::build_boundary_lock_with_context(&ir, &analyzed.links, &ctx);
    std::fs::write(tmp.join("boundary.lock"), r2r_compose::render_boundary_lock(&lock)).unwrap();
    let green_frames = run_lsp_stdio_session(&[
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"rootUri":lsp_uri(&tmp),"capabilities":{}}}),
        json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":compose_uri,"languageId":"ruby","version":1,"text":compose}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"textDocument/codeLens","params":{"textDocument":{"uri":compose_uri}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"textDocument/inlayHint","params":{"textDocument":{"uri":compose_uri},"range":{"start":{"line":0,"character":0},"end":{"line":15,"character":0}}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"textDocument/hover","params":{"textDocument":{"uri":compose_uri},"position":{"line":0,"character":2}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"shutdown"}),
        json!({"jsonrpc":"2.0","method":"exit"}),
    ]);
    assert!(lsp_result(&green_frames, 2).as_array().unwrap().iter().any(|l| l["command"]["title"].as_str().unwrap_or("").contains("[GREEN]")));
    assert!(lsp_result(&green_frames, 3).as_array().unwrap().iter().any(|h| h["label"].as_str().unwrap_or("").contains("[GREEN]")));
    assert!(lsp_result(&green_frames, 4)["contents"]["value"].as_str().unwrap_or("").contains("[GREEN]"));

    // 3. Tamper boundary.lock and send didSave -> Red E-BOUNDARY-LOCK diagnostic + [RED] codeLens
    let lock_path = tmp.join("boundary.lock");
    let tampered = std::fs::read_to_string(&lock_path).unwrap().replace("calc_direct", "tampered_direct");
    std::fs::write(&lock_path, tampered).unwrap();
    let red_frames = run_lsp_stdio_session(&[
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"rootUri":lsp_uri(&tmp),"capabilities":{}}}),
        json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":compose_uri,"languageId":"ruby","version":1,"text":compose}}}),
        json!({"jsonrpc":"2.0","method":"textDocument/didSave","params":{"textDocument":{"uri":compose_uri},"text":compose}}),
        json!({"jsonrpc":"2.0","id":2,"method":"textDocument/codeLens","params":{"textDocument":{"uri":compose_uri}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"shutdown"}),
        json!({"jsonrpc":"2.0","method":"exit"}),
    ]);
    let _ = std::fs::remove_dir_all(&tmp);
    let red_diags = last_diags(&red_frames, &compose_uri);
    assert!(red_diags.iter().any(|d| d["severity"] == 1 && matches!(d["code"].as_str(), Some("E-BOUNDARY-LOCK" | "E-COMPOSE-BOUNDARY-DRIFT"))), "expected boundary error: {red_diags:?}");
    assert!(lsp_result(&red_frames, 2).as_array().unwrap().iter().any(|l| l["command"]["title"].as_str().unwrap_or("").contains("[RED]")));
}
