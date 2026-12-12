#![forbid(unsafe_code)]
//! Executable-oracle + adversarial tests for the Tier-3 director: the closed
//! SLM -> JEPA -> r2r -> SLM loop is emitted into a zero-heap crate, compiled
//! under no_std and std with -D warnings, and driven from a linked binary.

use r2r_slm::laws::eval_slm_laws;
use r2r_slm::{build_reflection, compile, emit_files};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("r2r_slm_dir_{tag}_{}_{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
    fn path(&self) -> &Path { &self.0 }
}

impl Drop for TempDir {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

const DIRECTOR_SPEC: &str = r#"slm "director_loop", version: "0.1.0" do
  target chip: :apple_m4_max, sram_budget: 64.kb, dram_budget: 32.mb
  arch dim: 32, layers: 2, vocab: 64, max_seq: 32, quant: :q8_0_f16
  attention heads: 4, kv_heads: 2, head_dim: 8, qk_norm: true
  ffn :swiglu, hidden: 64
  jepa :tool_director do
    state_dim 32
    action_vocab 8
    predictor layers: 1, dim: 32, heads: 4, ffn: :swiglu, hidden: 32
    quant :q8_0_f16
    horizon max_k: 2, escalate_energy: 24.0, escalate_surprise: 5.0
  end
  agent_runtime :director_loop do
    schema_fp :from_catalog
    roles [:front_end, :refiner]
    max_steps 2
    taint_policy :strict
    allow_tools [:inspect_catalog, :check, :grammar, :law, :search, :apply]
    deny_unscoped true
  end
  law :sram_fits_fused_moe
  law :dram_fits_budget
  law :jepa_fits_budget
  law :director_horizon_bounded
  law :taint_non_interference
  law :chip_budget_verified
end
"#;

// Same backbone and unit name, no jepa/agent_runtime directives at all.
const LEGACY_SPEC: &str = r#"slm "director_loop", version: "0.1.0" do
  target chip: :apple_m4_max, sram_budget: 64.kb, dram_budget: 32.mb
  arch dim: 32, layers: 2, vocab: 64, max_seq: 32, quant: :q8_0_f16
  attention heads: 4, kv_heads: 2, head_dim: 8, qk_norm: true
  ffn :swiglu, hidden: 64
  law :sram_fits_fused_moe
  law :dram_fits_budget
end
"#;

fn s(v: &str) -> String { v.to_string() }

fn rustc(args: Vec<String>) {
    let out = Command::new("rustc").args(&args).output().expect("spawn rustc");
    assert!(out.status.success(), "rustc failed: {}\n{}", args.join(" "), String::from_utf8_lossy(&out.stderr));
}

fn compile_lib(src: &Path, out: &Path, std_feature: bool) {
    let mut args: Vec<String> = ["--edition", "2021", "--crate-type", "lib", "--crate-name", "model", "-D", "warnings"]
        .iter()
        .map(|a| a.to_string())
        .collect();
    if std_feature {
        args.push(s("--cfg"));
        args.push(s("feature=\"std\""));
    }
    args.push(src.to_string_lossy().into_owned());
    args.push(s("-o"));
    args.push(out.to_string_lossy().into_owned());
    rustc(args);
}

fn emit_crate(dir: &Path, spec: &str) {
    let ir = compile("director.slm", spec).expect("compile spec");
    for (rel, text) in emit_files(&ir) {
        if rel.starts_with("shaders/") { continue; }
        let full = dir.join(&rel);
        if let Some(parent) = full.parent() { std::fs::create_dir_all(parent).expect("create emitted dir"); }
        std::fs::write(&full, text).expect("write emitted file");
    }
}

fn strip_block(src: &str, from: &str, to: &str) -> String {
    let a = src.find(from).expect("block start marker");
    let b = src.find(to).expect("block end marker");
    format!("{}{}", &src[..a], &src[b..])
}

#[test]
fn director_spec_passes_all_six_laws_and_reflects_the_loop() {
    let ir = compile("director.slm", DIRECTOR_SPEC).expect("compile director spec");
    let report = eval_slm_laws(&ir);
    assert!(report.passed, "laws failed: {:?}", report.laws);
    assert_eq!(report.laws.len(), 6);
    let expected = [
        "sram_fits_fused_moe", "dram_fits_budget", "jepa_fits_budget",
        "director_horizon_bounded", "taint_non_interference", "chip_budget_verified",
    ];
    for law in expected {
        assert!(report.laws.iter().any(|l| l.name == law && l.passed), "law {law} did not pass");
    }
    let table = build_reflection(&ir);
    for ty in ["JepaConfig", "AgentRuntimeConfig"] {
        assert!(table.types.iter().any(|t| t.name == ty), "missing reflection type {ty}");
    }
    let step = table.entrypoints.iter().find(|e| e.name == "director_step").expect("director_step");
    assert_eq!(step.kind, "slm_director");
}

#[test]
fn legacy_spec_emits_a_disabled_director_and_jepa_bytes_are_additive() {
    let legacy = compile("director.slm", LEGACY_SPEC).expect("compile legacy spec");
    assert!(legacy.jepa.is_none() && legacy.agent_runtime.is_none());
    let ll = legacy.layout.as_ref().expect("legacy layout");
    assert!(ll.jepa.is_none());
    let dir = TempDir::new("legacy");
    emit_crate(dir.path(), LEGACY_SPEC);
    let lib = dir.path().join("src/lib.rs");
    compile_lib(&lib, &dir.path().join("legacy_nostd.rlib"), false);
    compile_lib(&lib, &dir.path().join("legacy_std.rlib"), true);
    let layout = std::fs::read_to_string(dir.path().join("src/layout.rs")).expect("read layout");
    let probe = format!("{layout}\nconst _: () = assert!(LEN_JEPA == 0);\nconst _: () = assert!(!JEPA_ENABLED);\nconst _: () = assert!(!DIRECTOR_ENABLED);\n");
    let probe_src = dir.path().join("probe.rs");
    std::fs::write(&probe_src, probe).expect("write legacy layout probe");
    compile_lib(&probe_src, &dir.path().join("l.rlib"), false);

    let director = compile("director.slm", DIRECTOR_SPEC).expect("compile director spec");
    let dl = director.layout.as_ref().expect("director layout");
    let jl = dl.jepa.as_ref().expect("jepa layout");
    // Q8_0_F16: 34 bytes per 32-element block; 1 layer of (w_in+w_gate+w_up+w_down) + w_out = 5*(32*32/32)*34.
    let expected_pred: u64 = 5 * 32 * 34;
    let expected_norm: u64 = (32 + 32) * 4;
    assert_eq!(jl.predictor_weight_bytes, expected_pred);
    assert_eq!(jl.norm_bytes, expected_norm);
    assert_eq!(
        jl.weight_bytes,
        jl.encoder_weight_bytes + jl.action_embed_bytes + jl.predictor_weight_bytes + jl.norm_bytes
    );
    assert_eq!(dl.total_dram_bytes, ll.total_dram_bytes + jl.weight_bytes);
    assert_ne!(dl.schema_fp, ll.schema_fp);
}

#[test]
fn adversarial_specs_fail_with_the_declared_diagnostic_codes() {
    let director = compile("director.slm", DIRECTOR_SPEC).expect("compile director spec");
    let dl = director.layout.as_ref().expect("layout");
    let jw = dl.jepa.as_ref().expect("jepa").weight_bytes;
    let tight = DIRECTOR_SPEC.replace("dram_budget: 32.mb", &format!("dram_budget: {}", dl.total_dram_bytes - jw / 2));
    let tools = "allow_tools [:inspect_catalog, :check, :grammar, :law, :search, :apply]";
    let cases = [
        (DIRECTOR_SPEC.replace("max_k: 2", "max_k: 3"), "E-MODEL-JEPA"),
        (DIRECTOR_SPEC.replace("action_vocab 8", "action_vocab 65"), "E-MODEL-JEPA"),
        (DIRECTOR_SPEC.replace("state_dim 32", "state_dim 16"), "E-MODEL-JEPA"),
        (tight, "E-MODEL-DRAM-BUDGET"),
        (DIRECTOR_SPEC.replace("deny_unscoped true", "deny_unscoped false"), "E-MODEL-TAINT"),
        (DIRECTOR_SPEC.replace(tools, "allow_tools [:*]"), "E-MODEL-TAINT"),
        (strip_block(DIRECTOR_SPEC, "  jepa :tool_director", "  agent_runtime"), "E-MODEL-LAW"),
        (strip_block(DIRECTOR_SPEC, "  agent_runtime", "  law :sram_fits_fused_moe"), "E-MODEL-LAW"),
    ];
    for (src, code) in cases {
        let err = compile("bad.slm", &src).expect_err("expected a compile failure");
        let first = &err.diagnostics[0];
        assert_eq!(first.code.as_deref(), Some(code), "unexpected diagnostic: {}", first.message);
    }
}

const DRIVER_SRC: &str = r#"#![allow(dead_code, unused_mut)]
extern crate model;
use model::director::{
    ActionCall, ActionSpec, DirectorConfig, DirectorDecision, DirectorError, DirectorRuntime,
    Facilitator, FacilitatorOutcome, GoalEncoder, RefinerResult, SelectiveRefiner, TaintLabel,
};
use model::jepa::{
    jepa_step_scratch_words, predict_next_state, score_candidates_mpc, ActionScore, CanonicalState,
    JepaError, JepaLayerWeights, JepaMatrix, JepaWeights,
};
use model::layout::{
    StaticArena, ARENA_WORDS, DIRECTOR_MAX_STEPS, JEPA_ACTION_VOCAB, JEPA_DIM,
    JEPA_ESCALATE_ENERGY, JEPA_ESCALATE_SURPRISE, JEPA_HIDDEN, JEPA_SCRATCH_BYTES, JEPA_STATE_DIM,
    SCHEMA_FP,
};
use model::quant::{quantize_q8_0, BlockQ8_0};
const S: usize = JEPA_STATE_DIM;
const D: usize = JEPA_DIM;
const H: usize = JEPA_HIDDEN;
const AV: usize = JEPA_ACTION_VOCAB;

fn dot(a: &[f32], b: &[f32]) -> f32 { a.iter().zip(b).map(|(x, y)| x * y).sum() }
fn enc(st: &CanonicalState) -> Vec<f32> {
    let mut z = vec![0.0; S];
    st.encode_into(&mut z);
    z
}
fn goal() -> Vec<f32> {
    let mut g = vec![0.0; S];
    CanonicalState::invariant_goal_into(0, u64::MAX, &mut g);
    g
}
// The first canonical feature slot is zero inside the invariant goal, so the unit
// basis-0 vector is exactly orthogonal to it and gives a well separated candidate.
fn ortho(g: &[f32]) -> Vec<f32> {
    let mut q = vec![0.0; S];
    q[0] = dot(g, g).sqrt();
    q
}
fn clean_state(diag: u16) -> CanonicalState {
    let mut st = CanonicalState {
        diag_counts: [0; 8], law_pass_mask: u64::MAX, law_fail_mask: 0,
        domain_tag: 0, open_hunks: 0, clean_target: true,
    };
    st.diag_counts[1] = diag;
    st
}
fn start_state() -> CanonicalState {
    CanonicalState {
        diag_counts: [1, 0, 0, 0, 0, 0, 0, 0], law_pass_mask: u64::MAX & !8, law_fail_mask: 8,
        domain_tag: 0, open_hunks: 1, clean_target: false,
    }
}
struct Raw {
    enc: Vec<f32>, embed: Vec<f32>, norm: Vec<f32>, win: Vec<f32>, gate: Vec<f32>, up: Vec<f32>,
    down: Vec<f32>, fout: Vec<f32>, wout: Vec<f32>,
}
impl Raw {
    // A zero predictor plus an identity decoder: prediction == rmsnorm(action_embed).
    fn zeros() -> Self {
        let mut wout = vec![0.0; S * D];
        for i in 0..S.min(D) { wout[i * D + i] = 1.0; }
        Raw {
            enc: vec![0.0; D * S], embed: vec![0.0; AV * D], norm: vec![1.0; D], win: vec![0.0; D * D],
            gate: vec![0.0; H * D], up: vec![0.0; H * D], down: vec![0.0; D * H],
            fout: vec![1.0; S], wout,
        }
    }
    fn set_row(&mut self, r: usize, v: &[f32]) {
        self.embed[r * D..(r + 1) * D].copy_from_slice(&v[..D]);
    }
    fn layer(&self) -> JepaLayerWeights<'_> {
        JepaLayerWeights {
            norm: &self.norm, w_in: JepaMatrix::F32(&self.win), w_gate: JepaMatrix::F32(&self.gate),
            w_up: JepaMatrix::F32(&self.up), w_down: JepaMatrix::F32(&self.down),
        }
    }
    fn weights<'a>(&'a self, layers: &'a [JepaLayerWeights<'a>]) -> JepaWeights<'a> {
        JepaWeights {
            schema_fp: SCHEMA_FP, w_enc: JepaMatrix::F32(&self.enc), action_embed: &self.embed,
            layers, final_norm: &self.fout, w_out: JepaMatrix::F32(&self.wout),
        }
    }
}
struct Enc;
impl GoalEncoder for Enc {
    fn encode_goal(&mut self, _s: &CanonicalState, z: &mut [f32]) -> Result<f32, DirectorError> {
        for v in z.iter_mut() { *v = 0.0; }
        Ok(1.0)
    }
}
struct Fac { next: CanonicalState, sanitize: bool, calls: usize }
impl Facilitator for Fac {
    fn execute_action(&mut self, _c: ActionCall<'_>) -> Result<FacilitatorOutcome, DirectorError> {
        self.calls += 1;
        Ok(FacilitatorOutcome { next_state: self.next, sanitized: self.sanitize })
    }
}
struct Ref { calls: usize, converged: bool }
impl SelectiveRefiner for Ref {
    fn refine_patch(&mut self, _s: &CanonicalState, _c: ActionCall<'_>) -> Result<RefinerResult, DirectorError> {
        self.calls += 1;
        Ok(RefinerResult { emitted_tokens: 7, converged: self.converged })
    }
}
struct Run { res: Result<DirectorDecision, DirectorError>, fac: usize, refr: usize, trace: Vec<(bool, bool, u64)> }

fn episode(raw: &Raw, actions: &[ActionSpec<'_>], next: CanonicalState, sanitize: bool, taint: TaintLabel) -> Run {
    let mut cfg = DirectorConfig::default();
    cfg.initial_taint = taint;
    cfg.horizon_k = 1;
    cfg.expected_laws_mask = u64::MAX;
    let mut rt = DirectorRuntime::<8>::new(cfg);
    let mut goal_enc = Enc;
    let mut fac = Fac { next, sanitize, calls: 0 };
    let mut refr = Ref { calls: 0, converged: true };
    let ls = [raw.layer()];
    let w = raw.weights(&ls);
    let mut buf = vec![0.0f32; ARENA_WORDS];
    let arena = StaticArena::new(&mut buf).expect("arena");
    let res = rt.run_episode(start_state(), actions, &w, arena.jepa_scratch.as_mut(), &mut goal_enc, &mut fac, &mut refr);
    let trace = rt.trace.as_slice().iter().map(|e| (e.selective_decoded, e.escalated, e.schema_fp));
    Run { res, fac: fac.calls, refr: refr.calls, trace: trace.collect() }
}
fn inspect(id: usize) -> ActionSpec<'static> {
    ActionSpec { action_id: id, tool_verb: "inspect_catalog", opaque_handle: 11, requires_refiner: false, privileged: false }
}
fn q8(m: &[f32]) -> Vec<BlockQ8_0> {
    let mut blocks = vec![BlockQ8_0 { d: 0, qs: [0i8; 32] }; m.len() / 32];
    assert_eq!(quantize_q8_0(m, &mut blocks), m.len() / 32);
    blocks
}

#[test]
fn closed_loop_selects_then_refines() {
    let g = goal();
    let q = ortho(&g);
    let z1 = enc(&start_state());
    let z2 = enc(&clean_state(4));
    // u annihilates z1 and has u . z2 == 1, so W = (g - q) u^T predicts the goal at
    // step 1 (recon wins) and predicts 2g - q once the state is sanitized (apply wins).
    let c = dot(&z2, &z1) / dot(&z1, &z1);
    let mut wv = vec![0.0; S];
    let mut den = 0.0f32;
    for i in 0..S { wv[i] = z2[i] - c * z1[i]; den += wv[i] * wv[i]; }
    assert!(den > 0.0);
    let mut raw = Raw::zeros();
    for i in 0..S {
        for j in 0..S { raw.enc[i * S + j] = (g[i] - q[i]) * (wv[j] / den); }
    }
    raw.set_row(0, &g);
    raw.set_row(1, &q);
    let apply = ActionSpec { action_id: 1, tool_verb: "apply", opaque_handle: 22, requires_refiner: true, privileged: true };
    let run = episode(&raw, &[inspect(0), apply], clean_state(4), true, TaintLabel::Untrusted);
    match run.res {
        Ok(DirectorDecision::Converged { steps, refiner_invocations, .. }) => {
            assert_eq!((steps, refiner_invocations), (2, 1));
        }
        other => panic!("closed loop did not converge: {:?}", other),
    }
    assert_eq!((run.fac, run.refr), (2, 1));
    assert_eq!(run.trace.len(), 2);
    assert_eq!(run.trace[0], (false, false, SCHEMA_FP));
    assert_eq!(run.trace[1], (true, false, SCHEMA_FP));
}

#[test]
fn q8_and_f32_mpc_stay_in_parity() {
    let g = goal();
    let q = ortho(&g);
    let neg: Vec<f32> = g.iter().map(|v| -v).collect();
    let mut raw = Raw::zeros();
    for i in 0..S {
        for j in 0..S { raw.enc[i * S + j] = (((i * 7 + j * 3) % 11) as f32 - 5.0) * 0.002; }
    }
    raw.set_row(0, &g);
    raw.set_row(1, &q);
    raw.set_row(2, &neg);
    raw.fout = vec![0.05; S];
    let z1 = enc(&start_state());
    let cands = [0usize, 1, 2];
    let mut arena = vec![0.0f32; (JEPA_SCRATCH_BYTES / 4) as usize];
    let mut sf = [ActionScore { action_id: 0, energy: 0.0 }; 3];
    let mut pf = [0.0f32; S];
    let ls = [raw.layer()];
    let rf = score_candidates_mpc(&raw.weights(&ls), &z1, &g, &cands, 1, &mut arena, &mut sf, &mut pf).expect("f32 mpc");
    let (be, bi, bgn, bu, bd, bo) =
        (q8(&raw.enc), q8(&raw.win), q8(&raw.gate), q8(&raw.up), q8(&raw.down), q8(&raw.wout));
    let lq = [JepaLayerWeights {
        norm: &raw.norm, w_in: JepaMatrix::Q8(&bi), w_gate: JepaMatrix::Q8(&bgn),
        w_up: JepaMatrix::Q8(&bu), w_down: JepaMatrix::Q8(&bd),
    }];
    let wq = JepaWeights {
        schema_fp: SCHEMA_FP, w_enc: JepaMatrix::Q8(&be), action_embed: &raw.embed,
        layers: &lq, final_norm: &raw.fout, w_out: JepaMatrix::Q8(&bo),
    };
    let mut aq = vec![0.0f32; (JEPA_SCRATCH_BYTES / 4) as usize];
    let mut sq = [ActionScore { action_id: 0, energy: 0.0 }; 3];
    let mut pq = [0.0f32; S];
    let rq = score_candidates_mpc(&wq, &z1, &g, &cands, 1, &mut aq, &mut sq, &mut pq).expect("q8 mpc");
    assert_eq!(rf.best_action, rq.best_action);
    assert!((rf.min_energy - rq.min_energy).abs() < 0.05, "drift {}", rf.min_energy - rq.min_energy);
}

#[test]
fn mpc_lookahead_and_horizon_cliff() {
    let g = goal();
    let mut e0 = vec![0.0f32; S];
    e0[0] = 1.0;
    let mut e1 = vec![0.0f32; S];
    e1[1] = 1.0;
    let partial: Vec<f32> = g.iter().zip(&e0).map(|(a, b)| 0.3 * a + b).collect();
    let mut raw = Raw::zeros();
    // Action 0 is greedily closer to g at k=1, while action 1 activates coordinate 1
    // (zero in start_state and g) so w_enc drives step-2 directly onto g.
    for i in 0..S { raw.enc[i * S + 1] = 10.0 * g[i]; }
    raw.set_row(0, &partial);
    raw.set_row(1, &e1);
    let z1 = enc(&start_state());
    let ls = [raw.layer()];
    let w = raw.weights(&ls);
    let cands = [0usize, 1];
    let mut arena = vec![0.0f32; (JEPA_SCRATCH_BYTES / 4) as usize];
    let mut sc = [ActionScore { action_id: 0, energy: 0.0 }; 2];
    let mut pred = [0.0f32; S];
    let r1 = score_candidates_mpc(&w, &z1, &g, &cands, 1, &mut arena, &mut sc, &mut pred).expect("k=1");
    assert_eq!((r1.best_action, r1.horizon_k, r1.evaluated), (0, 1, 2));
    let r2 = score_candidates_mpc(&w, &z1, &g, &cands, 2, &mut arena, &mut sc, &mut pred).expect("k=2");
    assert_eq!((r2.best_action, r2.horizon_k, r2.evaluated), (1, 2, 2));
    assert!(r2.min_energy < r1.min_energy, "k=2 {} did not beat k=1 {}", r2.min_energy, r1.min_energy);
    let mut scratch = vec![0.0f32; jepa_step_scratch_words()];
    let mut one = [0.0f32; S];
    predict_next_state(&w, &z1, r2.best_action, &mut scratch, &mut one).expect("predict");
    assert_eq!(pred, one);
    let cliff = score_candidates_mpc(&w, &z1, &g, &cands, 3, &mut arena, &mut sc, &mut pred);
    assert_eq!(cliff.unwrap_err(), JepaError::InvalidHorizon);
    let too_many = [0usize; AV + 1];
    let mut big_sc = [ActionScore { action_id: 0, energy: 0.0 }; AV + 1];
    let ov = score_candidates_mpc(&w, &z1, &g, &too_many, 1, &mut arena, &mut big_sc, &mut pred);
    assert_eq!(ov.unwrap_err(), JepaError::BufferTooSmall);
}

#[test]
fn escalation_valves_and_step_budget() {
    assert!(JEPA_ESCALATE_ENERGY > 20.0 && JEPA_ESCALATE_ENERGY < 32.0);
    assert!(JEPA_ESCALATE_SURPRISE > 4.0 && JEPA_ESCALATE_SURPRISE < 6.0);
    assert_eq!(DIRECTOR_MAX_STEPS, 2);
    let g = goal();
    let q = ortho(&g);
    let neg: Vec<f32> = g.iter().map(|v| -v).collect();
    let mut hot = Raw::zeros();
    hot.set_row(0, &neg);
    let run = episode(&hot, &[inspect(0)], clean_state(4), true, TaintLabel::Untrusted);
    assert!(matches!(run.res, Ok(DirectorDecision::EscalatePlanEnergy { .. })), "{:?}", run.res);
    assert_eq!(run.fac, 0);
    assert!(run.trace[0].1);
    let mut aligned = Raw::zeros();
    aligned.set_row(0, &g);
    let hostile = CanonicalState {
        diag_counts: [0; 8], law_pass_mask: 0, law_fail_mask: u64::MAX,
        domain_tag: 32767, open_hunks: 0, clean_target: false,
    };
    let run = episode(&aligned, &[inspect(0)], hostile, true, TaintLabel::Untrusted);
    assert!(matches!(run.res, Ok(DirectorDecision::EscalateSurprise { .. })), "{:?}", run.res);
    assert_eq!(run.fac, 1);
    assert!(run.trace[0].1);
    let mut drift = Raw::zeros();
    let mid: Vec<f32> = g.iter().zip(&q).map(|(a, b)| a + b).collect();
    drift.set_row(0, &mid);
    let run = episode(&drift, &[inspect(0)], clean_state(4), true, TaintLabel::Untrusted);
    match run.res {
        Ok(DirectorDecision::BudgetExhausted { steps, .. }) => assert_eq!(steps, DIRECTOR_MAX_STEPS),
        other => panic!("expected budget exhaustion, got {:?}", other),
    }
    assert_eq!((run.fac, run.trace.len()), (2, 2));
    assert!(run.trace.iter().all(|e| !e.1));
}

#[test]
fn d9_guard_fails_closed() {
    let g = goal();
    let q = ortho(&g);
    let mut raw = Raw::zeros();
    raw.set_row(0, &q);
    raw.set_row(1, &g);
    let apply = ActionSpec { action_id: 1, tool_verb: "apply", opaque_handle: 3, requires_refiner: false, privileged: true };
    let run = episode(&raw, &[apply, inspect(0)], clean_state(4), true, TaintLabel::Untrusted);
    assert_eq!(run.res, Err(DirectorError::TaintViolation { action_id: 1 }));
    assert_eq!(run.fac, 0);
    raw.set_row(5, &g);
    let shell = ActionSpec { action_id: 5, tool_verb: "shell_exec", opaque_handle: 9, requires_refiner: false, privileged: false };
    let run = episode(&raw, &[shell, inspect(0)], clean_state(4), true, TaintLabel::Clean);
    assert_eq!(run.res, Err(DirectorError::ToolScopeDenied { action_id: 5 }));
    assert_eq!(run.fac, 0);
}

#[test]
fn schema_fingerprint_fails_closed() {
    let g = goal();
    let mut raw = Raw::zeros();
    raw.set_row(0, &g);
    let ls = [raw.layer()];
    let mut perturbed = raw.weights(&ls);
    perturbed.schema_fp = SCHEMA_FP ^ 1;
    assert_eq!(perturbed.validate().unwrap_err(), JepaError::SchemaMismatch { expected: SCHEMA_FP, found: SCHEMA_FP ^ 1 });
    let mut scratch = vec![0.0f32; jepa_step_scratch_words()];
    let mut out = [0.0f32; S];
    let p_err = predict_next_state(&perturbed, &g, 0, &mut scratch, &mut out).unwrap_err();
    assert_eq!(p_err, JepaError::SchemaMismatch { expected: SCHEMA_FP, found: SCHEMA_FP ^ 1 });
    let mut cfg = DirectorConfig::default();
    cfg.schema_fp = SCHEMA_FP ^ 1;
    let mut rt = DirectorRuntime::<4>::new(cfg);
    let mut goal_enc = Enc;
    let mut fac = Fac { next: clean_state(4), sanitize: true, calls: 0 };
    let mut refr = Ref { calls: 0, converged: true };
    let good = raw.weights(&ls);
    let mut buf = vec![0.0f32; ARENA_WORDS];
    let arena = StaticArena::new(&mut buf).expect("arena");
    let res = rt.run_episode(start_state(), &[inspect(0)], &good, arena.jepa_scratch.as_mut(), &mut goal_enc, &mut fac, &mut refr);
    assert_eq!(res, Err(DirectorError::SchemaMismatch { expected: SCHEMA_FP, found: SCHEMA_FP ^ 1 }));
    assert_eq!(fac.calls, 0);
}
"#;

#[test]
fn generated_crate_compiles_no_std_and_std_and_runs_the_director_driver() {
    let dir = TempDir::new("crate");
    emit_crate(dir.path(), DIRECTOR_SPEC);
    let lib = dir.path().join("src/lib.rs");
    let nostd = dir.path().join("libmodel_nostd.rlib");
    let stdlib = dir.path().join("libmodel_std.rlib");
    compile_lib(&lib, &nostd, false);
    compile_lib(&lib, &stdlib, true);
    // No shaders/ directory is written: gpu.rs embeds its kernels, so the crate stays
    // standalone and every const budget proof already ran under -D warnings.
    assert!(!dir.path().join("shaders").exists());

    let driver = dir.path().join("driver.rs");
    std::fs::write(&driver, DRIVER_SRC).expect("write driver");
    let bin = dir.path().join("driver_bin");
    rustc(vec![
        s("--edition"), s("2021"), s("--test"), s("-D"), s("warnings"),
        s("--crate-name"), s("director_driver"),
        s("--extern"), format!("model={}", stdlib.to_string_lossy()),
        driver.to_string_lossy().into_owned(), s("-o"), bin.to_string_lossy().into_owned(),
    ]);
    let out = Command::new(&bin).output().expect("run driver");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "driver failed\n{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("running 6 tests"), "driver: {stdout}");
    assert!(stdout.contains("test result: ok. 6 passed"), "driver: {stdout}");
}
