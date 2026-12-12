//! Deterministic Tier-0 simulation host, fault injection, replay traces, and module simulator.

use std::collections::BTreeMap;
use std::time::Instant;

use r2r_zero::{encode_uleb128, sha256_hex_bytes, sha384_hex_bytes};
use serde::{Deserialize, Serialize};

use crate::cap::{CapabilityDecl, CapabilityId, EffectMask};
use crate::eval::{eval_fn_inner, eval_state_invariants, eval_state_new, eval_state_step_inner, EvalConfig};
use crate::eval_gen::{gen_value, SplitMix64, DEFAULT_LAW_SEED};
use crate::eval_ops::{EvalError, IrValue};
use crate::hash::IrDigest;
use crate::module::{validate_module, IrFn, IrModule, IrParam};
use crate::sim_web::{invoke_web_cap, SimRequest, SimResponse, SimWebContext, CAP_HTML_RENDER};

const TRACE_CANON_MAGIC: &[u8] = b"R2R-SIM-TRACE-V1\0";

/// Deterministic monotonic/jumpable virtual nanosecond clock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimClock { now_ns: i64 }

impl SimClock {
    pub fn new(start_ns: i64) -> Self { Self { now_ns: start_ns } }
    pub fn now_ns(&self) -> i64 { self.now_ns }
    pub fn advance_ns(&mut self, delta_ns: i64) -> i64 { self.now_ns = self.now_ns.saturating_add(delta_ns); self.now_ns }
    pub fn jump_to(&mut self, ns: i64) { self.now_ns = ns; }
}

/// Deterministic seeded PRNG wrapper around [`SplitMix64`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimRng { inner: SplitMix64, seed: u64 }

impl SimRng {
    pub fn new(seed: u64) -> Self { Self { inner: SplitMix64::new(seed), seed } }
    pub fn seed(&self) -> u64 { self.seed }
    pub fn next_u64(&mut self) -> u64 { self.inner.next_u64() }
    pub fn gen_bool(&mut self) -> bool { self.inner.gen_bool() }
    pub fn gen_u64_range(&mut self, lo: u64, hi: u64) -> u64 { self.inner.gen_u64_range(lo, hi) }
    pub fn gen_i64_range(&mut self, lo: i64, hi: i64) -> i64 { self.inner.gen_i64_range(lo, hi) }
    pub fn inner_mut(&mut self) -> &mut SplitMix64 { &mut self.inner }
}

/// Deterministic in-memory key-value store with nested transactional snapshots.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SimStore {
    data: BTreeMap<String, IrValue>,
    tx_stack: Vec<BTreeMap<String, IrValue>>,
}

impl SimStore {
    pub fn new() -> Self { Self::default() }
    pub fn get(&self, key: &str) -> Option<&IrValue> { self.data.get(key) }
    pub fn put(&mut self, key: String, val: IrValue) { self.data.insert(key, val); }
    pub fn delete(&mut self, key: &str) -> bool { self.data.remove(key).is_some() }
    pub fn begin(&mut self) { self.tx_stack.push(self.data.clone()); }
    pub fn commit(&mut self) -> bool { self.tx_stack.pop().is_some() }
    pub fn rollback(&mut self) -> bool {
        if let Some(prev) = self.tx_stack.pop() { self.data = prev; true } else { false }
    }
    pub fn len(&self) -> usize { self.data.len() }
    pub fn is_empty(&self) -> bool { self.data.is_empty() }
}

/// Fault classes supported by [`SimHost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FaultKind { Drop, Delay, Reorder, StorageError, ClockJump }

impl FaultKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Drop => "drop",
            Self::Delay => "delay",
            Self::Reorder => "reorder",
            Self::StorageError => "storage",
            Self::ClockJump => "clock",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "drop" => Ok(Self::Drop),
            "delay" => Ok(Self::Delay),
            "reorder" => Ok(Self::Reorder),
            "storage" | "storage_error" => Ok(Self::StorageError),
            "clock" | "clock_jump" => Ok(Self::ClockJump),
            other => Err(format!("unknown fault kind `{other}`")),
        }
    }
}

/// Deterministic fault-injection profile (rate expressed in per-mille, 0..=1000).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultProfile {
    pub enabled: Vec<FaultKind>,
    pub rate_per_mille: u16,
}

impl FaultProfile {
    pub fn none() -> Self { Self { enabled: Vec::new(), rate_per_mille: 0 } }
    pub fn with_faults(mut faults: Vec<FaultKind>, rate_per_mille: u16) -> Self {
        faults.sort();
        faults.dedup();
        Self { enabled: faults, rate_per_mille: rate_per_mille.min(1000) }
    }
    pub fn parse_csv(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() { return Ok(Self::none()); }
        let mut faults = Vec::new();
        for part in trimmed.split(',') {
            let token = part.trim();
            if token.is_empty() { return Err("empty fault name in CSV".to_string()); }
            faults.push(FaultKind::parse(token)?);
        }
        Ok(Self::with_faults(faults, 200))
    }
    pub fn has(&self, kind: FaultKind) -> bool { self.enabled.contains(&kind) }
    pub fn should_inject(&self, kind: FaultKind, rng: &mut SimRng) -> bool {
        self.has(kind) && self.rate_per_mille > 0 && rng.gen_u64_range(0, 999) < u64::from(self.rate_per_mille)
    }
}

/// Single deterministic event recorded in a [`ReplayTrace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEvent {
    pub step: u64,
    pub time_ns: i64,
    pub kind: String,
    pub target: String,
    pub args: Vec<String>,
    pub outcome: String,
    pub fault: Option<String>,
}

/// Deterministic trace of a simulation run with canonical digest receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayTrace {
    pub domain: String,
    pub module: String,
    pub seed: u64,
    pub faults: Vec<String>,
    pub events: Vec<ReplayEvent>,
}

impl ReplayTrace {
    pub fn new(domain: impl Into<String>, module: impl Into<String>, seed: u64, faults: Vec<String>) -> Self {
        Self { domain: domain.into(), module: module.into(), seed, faults, events: Vec::new() }
    }

    pub fn record(&mut self, event: ReplayEvent) { self.events.push(event); }

    pub fn canonical_digest(&self) -> IrDigest {
        let mut out = Vec::new();
        out.extend_from_slice(TRACE_CANON_MAGIC);
        write_str(&mut out, &self.domain);
        write_str(&mut out, &self.module);
        out.extend_from_slice(&self.seed.to_le_bytes());
        write_uleb(&mut out, self.faults.len() as u64);
        for f in &self.faults { write_str(&mut out, f); }
        write_uleb(&mut out, self.events.len() as u64);
        for ev in &self.events {
            out.extend_from_slice(&ev.step.to_le_bytes());
            out.extend_from_slice(&ev.time_ns.to_le_bytes());
            write_str(&mut out, &ev.kind);
            write_str(&mut out, &ev.target);
            write_uleb(&mut out, ev.args.len() as u64);
            for a in &ev.args { write_str(&mut out, a); }
            write_str(&mut out, &ev.outcome);
            match &ev.fault {
                None => out.push(0),
                Some(f) => { out.push(1); write_str(&mut out, f); }
            }
        }
        IrDigest {
            sha256: hex_from_bytes(&sha256_hex_bytes(&out)),
            sha384: hex_from_bytes(&sha384_hex_bytes(&out)),
            canonical_bytes: out.len(),
        }
    }
}

fn hex_from_bytes(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("valid ascii hex")
}

fn write_uleb(out: &mut Vec<u8>, value: u64) {
    let mut tmp = [0u8; 10];
    let n = encode_uleb128(value, &mut tmp).expect("10-byte uleb128 scratch");
    out.extend_from_slice(&tmp[..n]);
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    write_uleb(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

/// Host interface invoked by Tier-0 evaluation on `IrExpr::CapCall`.
pub trait CapHost {
    fn invoke(&mut self, cap: &CapabilityDecl, args: Vec<IrValue>, config: &EvalConfig) -> Result<IrValue, EvalError>;
}

/// Deterministic virtualized capability host for Tier-0 simulation.
pub struct SimHost {
    pub clock: SimClock,
    pub rng: SimRng,
    pub store: SimStore,
    pub faults: FaultProfile,
    pub trace: ReplayTrace,
    pub step_counter: u64,
    pub faults_injected: usize,
    pub web: SimWebContext,
    pub(crate) direct_modules: BTreeMap<String, IrModule>,
    net_queue: Vec<(String, IrValue)>,
}

impl SimHost {
    pub fn new(domain: impl Into<String>, module: impl Into<String>, seed: u64, faults: FaultProfile) -> Self {
        let labels = faults.enabled.iter().map(|f| f.as_str().to_string()).collect();
        Self {
            clock: SimClock::new(0), rng: SimRng::new(seed), store: SimStore::new(), faults,
            trace: ReplayTrace::new(domain, module, seed, labels),
            step_counter: 0, faults_injected: 0, web: SimWebContext::new(),
            direct_modules: BTreeMap::new(), net_queue: Vec::new(),
        }
    }

    pub fn mount_direct_module(&mut self, provider: impl Into<String>, module: IrModule) {
        self.direct_modules.insert(provider.into(), module);
    }

    pub fn mount_html_module(&mut self, name: impl Into<String>, module: IrModule) { self.web.mount_html_module(name, module); }
    pub fn set_request(&mut self, req: SimRequest) { self.web.set_request(req); }
    pub fn take_response(&mut self) -> Option<SimResponse> { self.web.take_response() }
    pub fn register_file(&mut self, path: impl Into<String>, content: impl Into<String>) { self.web.register_file(path, content); }

    pub fn has_direct_module(&self, provider: &str) -> bool { self.direct_modules.contains_key(provider) }

    pub fn record_event(&mut self, kind: &str, target: &str, args: Vec<String>, outcome: impl Into<String>, fault: Option<FaultKind>) {
        self.trace.record(ReplayEvent {
            step: self.step_counter, time_ns: self.clock.now_ns(),
            kind: kind.to_string(), target: target.to_string(), args,
            outcome: outcome.into(), fault: fault.map(|f| f.as_str().to_string()),
        });
    }

    fn maybe_storage_fault(&mut self) -> Option<EvalError> {
        if self.faults.should_inject(FaultKind::StorageError, &mut self.rng) {
            self.faults_injected += 1;
            Some(EvalError::InvalidOperation("injected storage fault".to_string()))
        } else { None }
    }

    fn invoke_builtin(&mut self, cap_id: &str, args: Vec<IrValue>) -> (Result<IrValue, EvalError>, Option<FaultKind>) {
        let mut fault = None;
        let res = match cap_id {
            "clock::now_ns" => {
                if self.faults.should_inject(FaultKind::ClockJump, &mut self.rng) {
                    let jump_secs = self.rng.gen_i64_range(1, 3600);
                    self.clock.advance_ns(jump_secs.saturating_mul(1_000_000_000));
                    self.faults_injected += 1;
                    fault = Some(FaultKind::ClockJump);
                }
                Ok(IrValue::I64(self.clock.now_ns()))
            }
            "clock::advance_ns" => expect_arg(&args, 0, cap_id).and_then(IrValue::as_i128).map(|d| IrValue::I64(self.clock.advance_ns(d as i64))),
            "rand::next_u64" => Ok(IrValue::U64(self.rng.next_u64())),
            "rand::range_i64" => match (expect_arg(&args, 0, cap_id).and_then(IrValue::as_i128), expect_arg(&args, 1, cap_id).and_then(IrValue::as_i128)) {
                (Ok(lo), Ok(hi)) => Ok(IrValue::I64(self.rng.gen_i64_range(lo as i64, hi as i64))),
                (Err(e), _) | (_, Err(e)) => Err(e),
            },
            "store::get" => expect_arg(&args, 0, cap_id).and_then(|v| expect_str(v, cap_id)).and_then(|key| {
                if let Some(e) = self.maybe_storage_fault() { fault = Some(FaultKind::StorageError); return Err(e); }
                Ok(IrValue::Option(self.store.get(key).cloned().map(Box::new)))
            }),
            "store::put" => expect_arg(&args, 0, cap_id).and_then(|v| expect_str(v, cap_id)).map(str::to_string).and_then(|key| {
                let val = expect_arg(&args, 1, cap_id)?.clone();
                if let Some(e) = self.maybe_storage_fault() { fault = Some(FaultKind::StorageError); return Err(e); }
                self.store.put(key, val);
                Ok(IrValue::Unit)
            }),
            "store::delete" => expect_arg(&args, 0, cap_id).and_then(|v| expect_str(v, cap_id)).and_then(|key| {
                if let Some(e) = self.maybe_storage_fault() { fault = Some(FaultKind::StorageError); return Err(e); }
                Ok(IrValue::Bool(self.store.delete(key)))
            }),
            "store::begin" => { self.store.begin(); Ok(IrValue::Bool(true)) }
            "store::commit" => Ok(IrValue::Bool(self.store.commit())),
            "store::rollback" => Ok(IrValue::Bool(self.store.rollback())),
            "net::send" => expect_arg(&args, 0, cap_id).and_then(|v| expect_str(v, cap_id)).map(str::to_string).and_then(|topic| {
                let payload = expect_arg(&args, 1, cap_id)?.clone();
                if self.faults.should_inject(FaultKind::Drop, &mut self.rng) {
                    self.faults_injected += 1;
                    fault = Some(FaultKind::Drop);
                    return Ok(IrValue::Bool(false));
                }
                if self.faults.should_inject(FaultKind::Delay, &mut self.rng) {
                    self.faults_injected += 1;
                    self.clock.advance_ns(50_000_000);
                    fault = Some(FaultKind::Delay);
                }
                if self.faults.should_inject(FaultKind::Reorder, &mut self.rng) {
                    self.faults_injected += 1;
                    self.net_queue.insert(0, (topic, payload));
                    fault = Some(FaultKind::Reorder);
                } else {
                    self.net_queue.push((topic, payload));
                }
                Ok(IrValue::Bool(true))
            }),
            "net::recv" => {
                let item = if self.net_queue.is_empty() { None } else { Some(self.net_queue.remove(0)) };
                Ok(IrValue::Option(item.map(|(_, v)| Box::new(v))))
            }
            "crypto::sha256" => expect_arg(&args, 0, cap_id).and_then(|v| match v {
                IrValue::Bytes(b) => Ok(IrValue::Str(hex_from_bytes(&sha256_hex_bytes(b)))),
                IrValue::Str(s) => Ok(IrValue::Str(hex_from_bytes(&sha256_hex_bytes(s.as_bytes())))),
                other => Err(EvalError::TypeMismatch(format!("crypto::sha256 expects bytes or str, got {}", other.type_name()))),
            }),
            _ => Err(EvalError::CapabilityUnsupported(cap_id.to_string())),
        };
        (res, fault)
    }
}

impl CapHost for SimHost {
    fn invoke(&mut self, cap: &CapabilityDecl, args: Vec<IrValue>, config: &EvalConfig) -> Result<IrValue, EvalError> {
        let variadic_render = cap.id.as_str() == CAP_HTML_RENDER && args.len() >= cap.takes.len() && !args.is_empty();
        if args.len() != cap.takes.len() && !variadic_render {
            return Err(EvalError::TypeMismatch(format!(
                "capability `{}` expects {} arg(s), got {}", cap.id, cap.takes.len(), args.len()
            )));
        }
        self.step_counter += 1;
        let arg_strs: Vec<String> = args.iter().map(ToString::to_string).collect();
        if let Some(direct_mod) = self.direct_modules.get(&cap.provider).cloned() {
            let res = match direct_mod.functions.iter().find(|f| f.name == cap.op) {
                None => Err(EvalError::UnknownFunction(cap.op.clone())),
                Some(func) if !func.effects.is_subset_of(cap.effects) => Err(EvalError::InvalidOperation(
                    format!("capability `{}` effect ceiling exceeded by `{}`", cap.id, cap.op),
                )),
                Some(_) => eval_fn_with_host(&direct_mod, &cap.op, args, config, self),
            };
            self.record_event("direct_cap", cap.id.as_str(), arg_strs, fmt_outcome(&res), None);
            return res;
        }
        if let Some(res) = invoke_web_cap(self, cap, &args, config) {
            self.record_event("cap", cap.id.as_str(), arg_strs, fmt_outcome(&res), None);
            return res;
        }
        let (res, fault) = self.invoke_builtin(cap.id.as_str(), args);
        self.record_event("cap", cap.id.as_str(), arg_strs, fmt_outcome(&res), fault);
        res
    }
}

fn expect_arg<'a>(args: &'a [IrValue], idx: usize, cap: &str) -> Result<&'a IrValue, EvalError> {
    args.get(idx).ok_or_else(|| EvalError::TypeMismatch(format!("{cap} missing argument at index {idx}")))
}

fn expect_str<'a>(val: &'a IrValue, cap_id: &str) -> Result<&'a str, EvalError> {
    match val {
        IrValue::Str(s) => Ok(s.as_str()),
        other => Err(EvalError::TypeMismatch(format!("{cap_id} expects str key/topic, got {}", other.type_name()))),
    }
}

fn fmt_outcome(res: &Result<IrValue, EvalError>) -> String {
    match res { Ok(v) => format!("ok:{v}"), Err(e) => format!("err:{e}") }
}

pub(crate) fn dispatch_cap_call(
    module: &IrModule,
    current_effects: EffectMask,
    config: &EvalConfig,
    host: &mut Option<&mut dyn CapHost>,
    cap: &CapabilityId,
    arg_vals: Vec<IrValue>,
) -> Result<IrValue, EvalError> {
    let decl = module.capabilities.iter().find(|c| c.id == *cap)
        .ok_or_else(|| EvalError::CapabilityUnsupported(cap.as_str().to_string()))?;
    if !decl.effects.is_subset_of(current_effects) {
        return Err(EvalError::InvalidOperation(format!("capability `{cap}` requires effects outside caller mask")));
    }
    match host.as_deref_mut() {
        Some(h) => h.invoke(decl, arg_vals, config),
        None => Err(EvalError::CapabilityUnsupported(cap.as_str().to_string())),
    }
}

/// Evaluates a named function in `module` with a live [`CapHost`] for `IrExpr::CapCall`.
pub fn eval_fn_with_host(
    module: &IrModule, fn_name: &str, args: Vec<IrValue>, config: &EvalConfig, host: &mut dyn CapHost,
) -> Result<IrValue, EvalError> {
    eval_fn_inner(module, fn_name, args, config, Some(host))
}

/// Executes a mutating state step function on `state_val` with a live [`CapHost`].
pub fn eval_state_step_with_host(
    module: &IrModule, state_val: &mut IrValue, step_fn: &str, args: Vec<IrValue>,
    config: &EvalConfig, host: &mut dyn CapHost,
) -> Result<IrValue, EvalError> {
    eval_state_step_inner(module, state_val, step_fn, args, config, Some(host))
}

/// Configuration for [`run_module_sim`].
#[derive(Debug, Clone)]
pub struct SimConfig {
    pub seed: u64,
    pub steps: usize,
    pub eval: EvalConfig,
    pub faults: FaultProfile,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self { seed: DEFAULT_LAW_SEED, steps: 64, eval: EvalConfig::default(), faults: FaultProfile::none() }
    }
}

/// Single failure recorded during a deterministic simulation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimFailure { pub step: usize, pub target: String, pub reason: String }

/// Summary report produced by [`run_module_sim`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimReport {
    pub domain: String,
    pub module: String,
    pub seed: u64,
    pub steps_executed: usize,
    pub faults_injected: usize,
    pub invariants_checked: usize,
    pub passed: bool,
    pub failures: Vec<SimFailure>,
    pub trace_sha256: String,
    pub trace: ReplayTrace,
    pub elapsed_us: u64,
}

fn gen_params(host: &mut SimHost, module: &IrModule, params: &[IrParam], eval: &EvalConfig) -> Result<Vec<IrValue>, EvalError> {
    params.iter().map(|p| gen_value(host.rng.inner_mut(), module, &p.ty, p.min, p.max, eval)).collect()
}

fn push_failure(failures: &mut Vec<SimFailure>, step: usize, target: impl Into<String>, reason: impl Into<String>) {
    failures.push(SimFailure { step, target: target.into(), reason: reason.into() });
}

/// Runs a deterministic seeded simulation over `module` using `host` and `config`.
pub fn run_module_sim(module: &IrModule, host: &mut SimHost, config: &SimConfig) -> SimReport {
    let start = Instant::now();
    let mut failures = Vec::new();
    let mut steps_executed = 0usize;
    let mut invariants_checked = 0usize;

    if let Err(validation_errors) = validate_module(module) {
        for err in validation_errors { push_failure(&mut failures, 0, err.location.clone(), err.to_string()); }
        return finish_report(module, host, config, steps_executed, invariants_checked, failures, start);
    }

    if !module.states.is_empty() {
        let mut live_states: BTreeMap<String, IrValue> = BTreeMap::new();
        for st in &module.states {
            match eval_state_new(module, &st.name, &config.eval) {
                Err(e) => { push_failure(&mut failures, 0, &st.name, e.to_string()); break; }
                Ok(val) => {
                    invariants_checked += 1;
                    match eval_state_invariants(module, &st.name, &val, &config.eval) {
                        Ok(true) => { live_states.insert(st.name.clone(), val); }
                        Ok(false) => { push_failure(&mut failures, 0, &st.name, format!("initial invariant failed for state `{}`", st.name)); break; }
                        Err(e) => { push_failure(&mut failures, 0, &st.name, e.to_string()); break; }
                    }
                }
            }
        }
        let step_fns: Vec<&IrFn> = module.functions.iter().filter(|f| f.mut_self_state.is_some()).collect();
        if failures.is_empty() && !step_fns.is_empty() {
            for step_idx in 0..config.steps {
                let func = step_fns[host.rng.gen_u64_range(0, (step_fns.len() - 1) as u64) as usize];
                let Some(state_name) = func.mut_self_state.as_deref() else { continue; };
                let args = match gen_params(host, module, func.params.get(1..).unwrap_or(&[]), &config.eval) {
                    Ok(a) => a,
                    Err(e) => { push_failure(&mut failures, step_idx + 1, &func.name, e.to_string()); break; }
                };
                host.clock.advance_ns(1_000_000);
                host.step_counter += 1;
                let arg_strs: Vec<String> = args.iter().map(ToString::to_string).collect();
                let before_faults = host.faults_injected;
                let Some(state_val) = live_states.get_mut(state_name) else {
                    push_failure(&mut failures, step_idx + 1, &func.name, format!("missing live state `{state_name}`"));
                    break;
                };
                let step_res = eval_state_step_with_host(module, state_val, &func.name, args, &config.eval, host);
                host.record_event("state_step", &func.name, arg_strs, fmt_outcome(&step_res), None);
                steps_executed += 1;
                if let Err(e) = step_res {
                    if host.faults_injected == before_faults {
                        push_failure(&mut failures, step_idx + 1, &func.name, e.to_string());
                        break;
                    }
                }
                invariants_checked += 1;
                match eval_state_invariants(module, state_name, state_val, &config.eval) {
                    Ok(true) => {}
                    Ok(false) => {
                        push_failure(&mut failures, step_idx + 1, format!("{state_name}::{}", func.name),
                            format!("invariant violated on state `{state_name}` after `{}`", func.name));
                        break;
                    }
                    Err(e) => { push_failure(&mut failures, step_idx + 1, state_name, e.to_string()); break; }
                }
            }
        }
    } else if !module.functions.is_empty() {
        let pub_fns: Vec<&IrFn> = module.functions.iter().filter(|f| f.public).collect();
        let targets: Vec<&IrFn> = if pub_fns.is_empty() { module.functions.iter().collect() } else { pub_fns };
        for step_idx in 0..config.steps {
            let func = targets[host.rng.gen_u64_range(0, (targets.len() - 1) as u64) as usize];
            let args = match gen_params(host, module, &func.params, &config.eval) {
                Ok(a) => a,
                Err(e) => { push_failure(&mut failures, step_idx + 1, &func.name, e.to_string()); break; }
            };
            host.clock.advance_ns(1_000_000);
            host.step_counter += 1;
            let arg_strs: Vec<String> = args.iter().map(ToString::to_string).collect();
            let before_faults = host.faults_injected;
            let call_res = eval_fn_with_host(module, &func.name, args, &config.eval, host);
            host.record_event("fn_call", &func.name, arg_strs, fmt_outcome(&call_res), None);
            steps_executed += 1;
            if let Err(e) = call_res {
                if host.faults_injected == before_faults {
                    push_failure(&mut failures, step_idx + 1, &func.name, e.to_string());
                    break;
                }
            }
        }
    }

    finish_report(module, host, config, steps_executed, invariants_checked, failures, start)
}

fn finish_report(
    module: &IrModule, host: &SimHost, config: &SimConfig,
    steps_executed: usize, invariants_checked: usize, failures: Vec<SimFailure>, start: Instant,
) -> SimReport {
    SimReport {
        domain: module.domain.clone(), module: module.name.clone(), seed: config.seed,
        steps_executed, faults_injected: host.faults_injected, invariants_checked,
        passed: failures.is_empty(), failures,
        trace_sha256: host.trace.canonical_digest().sha256,
        trace: host.trace.clone(),
        elapsed_us: start.elapsed().as_micros() as u64,
    }
}
