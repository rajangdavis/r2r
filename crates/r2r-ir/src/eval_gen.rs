//! Deterministic SplitMix64 generator, bounded counterexample shrinker, and module law runner.

use std::collections::BTreeMap;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::eval::{eval_law_once, eval_state_invariants, eval_state_new, EvalConfig};
use crate::eval_ops::{EvalError, IrValue};
use crate::module::{IrLaw, IrModule, IrParam};
use crate::types::{IrType, VariantPayload};

/// Default base seed matching `r2r-zero-dsl/src/emit_verify.rs` (law `i` uses `seed.wrapping_add(i as u64)`).
pub const DEFAULT_LAW_SEED: u64 = 0x5A30_C0DE_0000_0001;

const DEFAULT_SHRINK_BUDGET: usize = 200;

/// Deterministic SplitMix64 PRNG bit-for-bit identical to `r2r-zero-dsl`'s emitted law tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitMix64(u64);

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    pub fn gen_u64_range(&mut self, lo: u64, hi: u64) -> u64 {
        if lo >= hi {
            return lo;
        }
        let span = u128::from(hi) - u128::from(lo) + 1;
        lo + (u128::from(self.next_u64()) % span) as u64
    }

    pub fn gen_i64_range(&mut self, lo: i64, hi: i64) -> i64 {
        if lo >= hi {
            return lo;
        }
        let span = (i128::from(hi) - i128::from(lo) + 1) as u128;
        (i128::from(lo) + (u128::from(self.next_u64()) % span) as i128) as i64
    }

    pub fn gen_bytes(&mut self, n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        for b in &mut buf {
            *b = (self.next_u64() & 0xff) as u8;
        }
        buf
    }

    pub fn gen_f64_unit(&mut self) -> f64 {
        let u = (self.next_u64() >> 11) as f64 * (1.0 / ((1u64 << 53) as f64));
        (u * 200.0) - 100.0
    }

    pub fn gen_f32_unit(&mut self) -> f32 {
        self.gen_f64_unit() as f32
    }
}

/// Generates a deterministic `IrValue` for `ty` and optional `(min, max)` bounds,
/// matching `rng_gen_expr` in `r2r-zero-dsl/src/emit_verify.rs`.
pub fn gen_value(
    rng: &mut SplitMix64,
    module: &IrModule,
    ty: &IrType,
    min: Option<i128>,
    max: Option<i128>,
    config: &EvalConfig,
) -> Result<IrValue, EvalError> {
    match ty {
        IrType::Unit => Ok(IrValue::Unit),
        IrType::Bool => Ok(IrValue::Bool(rng.gen_bool())),
        IrType::U8 => {
            let lo = min.unwrap_or(0).clamp(0, i128::from(u8::MAX)) as u64;
            let hi = max.unwrap_or(i128::from(u8::MAX)).clamp(0, i128::from(u8::MAX)) as u64;
            Ok(IrValue::U8(rng.gen_u64_range(lo, hi) as u8))
        }
        IrType::U16 => {
            let lo = min.unwrap_or(0).clamp(0, i128::from(u16::MAX)) as u64;
            let hi = max.unwrap_or(i128::from(u16::MAX)).clamp(0, i128::from(u16::MAX)) as u64;
            Ok(IrValue::U16(rng.gen_u64_range(lo, hi) as u16))
        }
        IrType::U32 => {
            let lo = min.unwrap_or(0).clamp(0, i128::from(u32::MAX)) as u64;
            let hi = max.unwrap_or(i128::from(u32::MAX)).clamp(0, i128::from(u32::MAX)) as u64;
            Ok(IrValue::U32(rng.gen_u64_range(lo, hi) as u32))
        }
        IrType::U64 => {
            let (lo, hi) = match (min, max) {
                (Some(a), Some(b)) => (a as u64, b as u64),
                (Some(a), None) => (a as u64, (a as u64).saturating_add(1_000_000)),
                (None, Some(b)) => ((b as u64).saturating_sub(1_000_000), b as u64),
                (None, None) => (0u64, 1_000_000u64),
            };
            Ok(IrValue::U64(rng.gen_u64_range(lo, hi)))
        }
        IrType::Usize => {
            let (lo, hi) = match (min, max) {
                (Some(a), Some(b)) => (a as u64, b as u64),
                (Some(a), None) => (a as u64, (a as u64).saturating_add(10_000)),
                (None, Some(b)) => ((b as u64).saturating_sub(10_000), b as u64),
                (None, None) => (0u64, 10_000u64),
            };
            Ok(IrValue::Usize(rng.gen_u64_range(lo, hi) as usize))
        }
        IrType::I32 => {
            let (lo, hi) = match (min, max) {
                (Some(a), Some(b)) => (a as i64, b as i64),
                (Some(a), None) => (a as i64, (a as i64).saturating_add(10_000).min(i64::from(i32::MAX))),
                (None, Some(b)) => ((b as i64).saturating_sub(10_000).max(i64::from(i32::MIN)), b as i64),
                (None, None) => (-10_000i64, 10_000i64),
            };
            Ok(IrValue::I32(rng.gen_i64_range(lo, hi) as i32))
        }
        IrType::I64 => {
            let (lo, hi) = match (min, max) {
                (Some(a), Some(b)) => (a as i64, b as i64),
                (Some(a), None) => (a as i64, a.saturating_add(1_000_000).min(i128::from(i64::MAX)) as i64),
                (None, Some(b)) => (b.saturating_sub(1_000_000).max(i128::from(i64::MIN)) as i64, b as i64),
                (None, None) => (-1_000_000i64, 1_000_000i64),
            };
            Ok(IrValue::I64(rng.gen_i64_range(lo, hi)))
        }
        IrType::F32 => Ok(IrValue::F32(rng.gen_f32_unit())),
        IrType::F64 => Ok(IrValue::F64(rng.gen_f64_unit())),
        IrType::Str => Ok(IrValue::Str(format!("s_{}", rng.gen_u64_range(0, 9999)))),
        IrType::Bytes => Ok(IrValue::Bytes(rng.gen_bytes(16))),
        IrType::FixedArray(inner, n) => {
            let mut items = Vec::with_capacity(*n);
            for _ in 0..*n {
                items.push(gen_value(rng, module, inner, None, None, config)?);
            }
            Ok(IrValue::Array(items))
        }
        IrType::Vec(inner) => {
            let n = rng.gen_u64_range(0, 8) as usize;
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                items.push(gen_value(rng, module, inner, None, None, config)?);
            }
            Ok(IrValue::Array(items))
        }
        IrType::Map(_, _) => Ok(IrValue::Array(Vec::new())),
        IrType::Option(inner) => {
            if rng.gen_bool() {
                Ok(IrValue::Option(Some(Box::new(gen_value(rng, module, inner, min, max, config)?))))
            } else {
                Ok(IrValue::Option(None))
            }
        }
        IrType::Result { ok, err } => {
            if rng.gen_bool() {
                Ok(IrValue::Result(Ok(Box::new(gen_value(rng, module, ok, min, max, config)?))))
            } else {
                Ok(IrValue::Result(Err(Box::new(gen_value(rng, module, err, None, None, config)?))))
            }
        }
        IrType::Named(name) => {
            if let Some(en) = module.enums.iter().find(|e| e.name == *name) {
                if en.variants.is_empty() {
                    return Err(EvalError::InvalidOperation(format!("enum `{name}` has no variants")));
                }
                let idx = rng.gen_u64_range(0, (en.variants.len() - 1) as u64) as usize;
                let v = &en.variants[idx];
                let fields = match &v.payload {
                    VariantPayload::Unit => Vec::new(),
                    VariantPayload::Tuple(tys) => {
                        let mut out = Vec::with_capacity(tys.len());
                        for t in tys { out.push(gen_value(rng, module, t, None, None, config)?); }
                        out
                    }
                    VariantPayload::Struct(fs) => {
                        let mut out = Vec::with_capacity(fs.len());
                        for f in fs { out.push(gen_value(rng, module, &f.ty, None, None, config)?); }
                        out
                    }
                };
                return Ok(IrValue::Enum {
                    enum_name: en.name.clone(),
                    variant: v.name.clone(),
                    fields,
                });
            }
            if module.states.iter().any(|s| s.name == *name) {
                return eval_state_new(module, name, config);
            }
            if let Some(nt) = module.newtypes.iter().find(|n| n.name == *name) {
                let nmin = min.or_else(|| nt.min.map(i128::from));
                let nmax = max.or_else(|| nt.max.map(i128::from));
                return gen_value(rng, module, &nt.inner, nmin, nmax, config);
            }
            if let Some(st) = module.structs.iter().find(|s| s.name == *name) {
                let mut fields = BTreeMap::new();
                for f in &st.fields {
                    fields.insert(f.name.clone(), gen_value(rng, module, &f.ty, None, None, config)?);
                }
                return Ok(IrValue::Struct { name: st.name.clone(), fields });
            }
            Err(EvalError::InvalidOperation(format!("cannot generate value for unknown type `{name}`")))
        }
    }
}

/// Initial state invariant check outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateCheckResult {
    pub state_name: String,
    pub passed: bool,
    pub error: Option<String>,
}

/// Counterexample detail recorded when a law fails or errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawFailure {
    pub case_index: u32,
    pub original_args: Vec<(String, String)>,
    pub shrunk_args: Vec<(String, String)>,
    pub shrink_steps: u32,
    pub error: Option<String>,
}

/// Verification result for a single `IrLaw`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawResult {
    pub name: String,
    pub seed: u64,
    pub cases_tested: u32,
    pub passed: bool,
    pub failure: Option<LawFailure>,
    pub elapsed_us: u64,
}

/// Complete Tier-0 verification report for all states and laws in an `IrModule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleLawReport {
    pub module_name: String,
    pub seed: u64,
    pub total_cases: u64,
    pub passed: bool,
    pub states_checked: Vec<StateCheckResult>,
    pub laws: Vec<LawResult>,
    pub elapsed_us: u64,
}

/// Evaluates initial state constructor and invariant checks for every state in `module`.
pub fn eval_module_states(module: &IrModule, config: &EvalConfig) -> Vec<StateCheckResult> {
    module.states.iter().map(|st| {
        let res = eval_state_new(module, &st.name, config)
            .and_then(|val| eval_state_invariants(module, &st.name, &val, config));
        match res {
            Ok(true) => StateCheckResult { state_name: st.name.clone(), passed: true, error: None },
            Ok(false) => StateCheckResult {
                state_name: st.name.clone(), passed: false,
                error: Some(format!("initial invariants failed for `{}`", st.name)),
            },
            Err(e) => StateCheckResult {
                state_name: st.name.clone(), passed: false, error: Some(e.to_string()),
            },
        }
    }).collect()
}

/// Evaluates a single `IrLaw` deterministically with `law_seed` and bounded shrinking.
pub fn eval_single_law(
    module: &IrModule,
    law: &IrLaw,
    law_seed: u64,
    cases_override: Option<u32>,
    config: &EvalConfig,
) -> LawResult {
    let law_t0 = Instant::now();
    let target_cases = cases_override.unwrap_or(law.cases);
    if target_cases == 0 {
        return LawResult {
            name: law.name.clone(), seed: law_seed, cases_tested: 0, passed: false,
            failure: Some(LawFailure {
                case_index: 0, original_args: Vec::new(), shrunk_args: Vec::new(), shrink_steps: 0,
                error: Some(format!("vacuous truth guard: law `{}` has cases == 0", law.name)),
            }),
            elapsed_us: law_t0.elapsed().as_micros() as u64,
        };
    }
    let mut rng = SplitMix64::new(law_seed);
    let mut tested = 0u32;
    let mut failure = None;
    for case_idx in 0..target_cases {
        let mut args = Vec::with_capacity(law.params.len());
        let mut gen_err = None;
        for p in &law.params {
            match gen_value(&mut rng, module, &p.ty, p.min, p.max, config) {
                Ok(v) => args.push(v),
                Err(e) => { gen_err = Some(e); break; }
            }
        }
        tested += 1;
        if let Some(e) = gen_err {
            failure = Some(LawFailure {
                case_index: case_idx, original_args: format_args(&law.params, &args),
                shrunk_args: format_args(&law.params, &args), shrink_steps: 0, error: Some(e.to_string()),
            });
            break;
        }
        match eval_law_once(module, law, &args, config) {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                let (shrunk, steps, final_err) =
                    shrink_counterexample(module, law, &args, config, DEFAULT_SHRINK_BUDGET);
                failure = Some(LawFailure {
                    case_index: case_idx, original_args: format_args(&law.params, &args),
                    shrunk_args: format_args(&law.params, &shrunk), shrink_steps: steps,
                    error: final_err.map(|e| e.to_string()),
                });
                break;
            }
        }
    }
    LawResult {
        name: law.name.clone(), seed: law_seed, cases_tested: tested,
        passed: failure.is_none(), failure, elapsed_us: law_t0.elapsed().as_micros() as u64,
    }
}

/// Runs initial state invariant checks and all module laws deterministically with shrinking.
pub fn eval_module_laws(
    module: &IrModule,
    seed: u64,
    cases_override: Option<u32>,
    config: &EvalConfig,
) -> ModuleLawReport {
    let t0 = Instant::now();
    let states_checked = eval_module_states(module, config);
    let n = module.laws.len();
    let workers = if n <= 1 {
        1
    } else {
        std::thread::available_parallelism().map(|p| p.get()).unwrap_or(1).min(n)
    };
    let laws: Vec<LawResult> = if workers <= 1 {
        module.laws.iter().enumerate()
            .map(|(i, law)| eval_single_law(module, law, seed.wrapping_add(i as u64), cases_override, config))
            .collect()
    } else {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let slots: Vec<std::sync::Mutex<Option<LawResult>>> = (0..n).map(|_| std::sync::Mutex::new(None)).collect();
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= n { break; }
                    let res = eval_single_law(module, &module.laws[i], seed.wrapping_add(i as u64), cases_override, config);
                    *slots[i].lock().unwrap() = Some(res);
                });
            }
        });
        slots.into_iter().map(|m| m.into_inner().unwrap().unwrap()).collect()
    };
    let total_cases: u64 = laws.iter().map(|l| u64::from(l.cases_tested)).sum();
    let all_passed = states_checked.iter().all(|s| s.passed) && laws.iter().all(|l| l.passed);
    ModuleLawReport {
        module_name: module.name.clone(), seed, total_cases, passed: all_passed,
        states_checked, laws, elapsed_us: t0.elapsed().as_micros() as u64,
    }
}

fn format_args(params: &[IrParam], vals: &[IrValue]) -> Vec<(String, String)> {
    params
        .iter()
        .zip(vals.iter())
        .map(|(p, v)| (p.name.clone(), v.to_string()))
        .collect()
}

fn still_fails(
    module: &IrModule,
    law: &IrLaw,
    candidate: &[IrValue],
    config: &EvalConfig,
    budget: &mut usize,
) -> Option<Option<EvalError>> {
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    match eval_law_once(module, law, candidate, config) {
        Ok(true) => None,
        Ok(false) => Some(None),
        Err(e) => Some(Some(e)),
    }
}

fn shrink_counterexample(
    module: &IrModule,
    law: &IrLaw,
    orig: &[IrValue],
    config: &EvalConfig,
    mut budget: usize,
) -> (Vec<IrValue>, u32, Option<EvalError>) {
    let mut best = orig.to_vec();
    let mut steps = 0u32;
    let mut last_err = match eval_law_once(module, law, &best, config) {
        Err(e) => Some(e),
        _ => None,
    };

    for _pass in 0..8 {
        let mut improved = false;
        for idx in 0..best.len() {
            if budget == 0 {
                break;
            }
            let param = &law.params[idx];
            if shrink_one_param(
                module,
                law,
                param,
                idx,
                &mut best,
                config,
                &mut budget,
                &mut steps,
                &mut last_err,
            ) {
                improved = true;
            }
        }
        if !improved || budget == 0 {
            break;
        }
    }
    (best, steps, last_err)
}

#[allow(clippy::too_many_arguments)]
fn shrink_one_param(
    module: &IrModule,
    law: &IrLaw,
    param: &IrParam,
    idx: usize,
    best: &mut [IrValue],
    config: &EvalConfig,
    budget: &mut usize,
    steps: &mut u32,
    last_err: &mut Option<EvalError>,
) -> bool {
    let mut changed = false;
    match best[idx].clone() {
        IrValue::Bool(true) => {
            let mut cand = best.to_vec();
            cand[idx] = IrValue::Bool(false);
            if let Some(err) = still_fails(module, law, &cand, config, budget) {
                best[idx] = IrValue::Bool(false);
                *last_err = err;
                *steps += 1;
                changed = true;
            }
        }
        v if v.as_i128().is_ok() => {
            let cur = v.as_i128().unwrap();
            let lo_bound = param.min.or_else(|| param.ty.min_i128()).unwrap_or(i128::MIN);
            let hi_bound = param.max.or_else(|| param.ty.max_i128()).unwrap_or(i128::MAX);
            let target = 0i128.clamp(lo_bound, hi_bound);
            if cur == target {
                return false;
            }
            // 1. Try target directly
            if let Ok(tv) = v.from_i128_like(target) {
                let mut cand = best.to_vec();
                cand[idx] = tv.clone();
                if let Some(err) = still_fails(module, law, &cand, config, budget) {
                    best[idx] = tv;
                    *last_err = err;
                    *steps += 1;
                    return true;
                }
            }
            // 2. Binary search between target (passes) and cur (fails)
            let mut pass_edge = target;
            let mut fail_edge = cur;
            while *budget > 0 && (fail_edge - pass_edge).abs() > 1 {
                let mid = pass_edge + (fail_edge - pass_edge) / 2;
                if mid == pass_edge || mid == fail_edge {
                    break;
                }
                let Ok(mv) = v.from_i128_like(mid) else { break };
                let mut cand = best.to_vec();
                cand[idx] = mv.clone();
                if let Some(err) = still_fails(module, law, &cand, config, budget) {
                    fail_edge = mid;
                    best[idx] = mv;
                    *last_err = err;
                    *steps += 1;
                    changed = true;
                } else {
                    pass_edge = mid;
                }
            }
            // 3. Step-by-1 check toward target
            let step_val = if fail_edge > target { fail_edge - 1 } else { fail_edge + 1 };
            if step_val != pass_edge && *budget > 0 {
                if let Ok(sv) = v.from_i128_like(step_val) {
                    let mut cand = best.to_vec();
                    cand[idx] = sv.clone();
                    if let Some(err) = still_fails(module, law, &cand, config, budget) {
                        best[idx] = sv;
                        *last_err = err;
                        *steps += 1;
                        changed = true;
                    }
                }
            }
        }
        IrValue::Enum { enum_name, variant, fields } if fields.is_empty() => {
            if let Some(en) = module.enums.iter().find(|e| e.name == enum_name) {
                let cur_pos = en.variants.iter().position(|v| v.name == variant).unwrap_or(0);
                for cand_var in en.variants.iter().take(cur_pos) {
                    if !matches!(cand_var.payload, VariantPayload::Unit) || *budget == 0 {
                        continue;
                    }
                    let mut cand = best.to_vec();
                    let next_v = IrValue::Enum {
                        enum_name: enum_name.clone(),
                        variant: cand_var.name.clone(),
                        fields: Vec::new(),
                    };
                    cand[idx] = next_v.clone();
                    if let Some(err) = still_fails(module, law, &cand, config, budget) {
                        best[idx] = next_v;
                        *last_err = err;
                        *steps += 1;
                        changed = true;
                        break;
                    }
                }
            }
        }
        _ => {}
    }
    changed
}
