use crate::diagnostic::{CompileError, Diagnostic, Severity, Span};
use crate::invariants::{CompilePolicy, InvariantPass};
use crate::reflect::{Effect, ReflectionTable};
use r2r_zero::{propagate_masks_slice, EffectMask};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const ORDERED_NON_PURE_EFFECTS: [(EffectMask, Effect); r2r_zero::EFFECT_COUNT] = [
    (EffectMask::FALLIBLE, Effect::Fallible),
    (EffectMask::ASYNC, Effect::Async),
    (EffectMask::EXTERN, Effect::Extern),
    (EffectMask::IO, Effect::Io),
    (EffectMask::DB_READ, Effect::DbRead),
    (EffectMask::DB_WRITE, Effect::DbWrite),
    (EffectMask::NET, Effect::Net),
    (EffectMask::CLOCK, Effect::Clock),
    (EffectMask::ELICIT, Effect::Elicit),
    (EffectMask::CRYPTO, Effect::Crypto),
    (EffectMask::PROC, Effect::Proc),
    (EffectMask::SECRET, Effect::Secret),
    (EffectMask::CONSTANT_TIME, Effect::ConstantTime),
];

/// Unpacks a compact `EffectMask` into a deterministically ordered `Vec<Effect>`.
///
/// `EffectMask::EMPTY` unpacks to `vec![Effect::Pure]`.
pub fn mask_to_effects(mask: EffectMask) -> Vec<Effect> {
    if mask.is_pure() {
        return vec![Effect::Pure];
    }
    let mut out = Vec::with_capacity(mask.count() as usize);
    for (bit, eff) in ORDERED_NON_PURE_EFFECTS {
        if mask.contains(bit) {
            out.push(eff);
        }
    }
    out
}

/// Deterministically deduplicates and sorts an effect set.
///
/// An empty input normalizes to `[Effect::Pure]`. When non-`Pure` effects are present,
/// redundant `Effect::Pure` entries are stripped.
pub fn normalize_effects(effects: impl IntoIterator<Item = Effect>) -> Vec<Effect> {
    let mut mask = EffectMask::EMPTY;
    for e in effects {
        mask = mask.union(e.to_mask());
    }
    mask_to_effects(mask)
}

fn intern_node<'a>(
    name: &'a str,
    node_idx: &mut HashMap<&'a str, usize>,
    names: &mut Vec<&'a str>,
) -> usize {
    if let Some(&idx) = node_idx.get(name) {
        idx
    } else {
        let idx = names.len();
        node_idx.insert(name, idx);
        names.push(name);
        idx
    }
}

/// Computes the transitive closure of effects over an arbitrary call graph
/// using `r2r_zero::propagate_masks_slice` bitmask fixed-point propagation.
///
/// Cycles and self-loops converge deterministically in `<= N` passes with zero
/// per-step heap allocations.
pub fn infer_transitive_effects(
    direct_effects: &BTreeMap<String, Vec<Effect>>,
    call_graph: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, Vec<Effect>> {
    let mut node_idx: HashMap<&str, usize> = HashMap::new();
    let mut names: Vec<&str> = Vec::new();
    for k in direct_effects.keys() {
        intern_node(k.as_str(), &mut node_idx, &mut names);
    }
    for (caller, callees) in call_graph {
        intern_node(caller.as_str(), &mut node_idx, &mut names);
        for callee in callees {
            intern_node(callee.as_str(), &mut node_idx, &mut names);
        }
    }

    let mut masks = vec![EffectMask::EMPTY; names.len()];
    for (k, effs) in direct_effects {
        if let Some(&idx) = node_idx.get(k.as_str()) {
            let mut m = EffectMask::EMPTY;
            for &e in effs {
                m = m.union(e.to_mask());
            }
            masks[idx] = m;
        }
    }

    let mut edges: Vec<(usize, usize)> = Vec::new();
    for (caller, callees) in call_graph {
        let c_idx = node_idx[caller.as_str()];
        for callee in callees {
            edges.push((c_idx, node_idx[callee.as_str()]));
        }
    }

    propagate_masks_slice(&mut masks, &edges);

    let mut out = BTreeMap::new();
    for (idx, name) in names.into_iter().enumerate() {
        out.insert(name.to_string(), mask_to_effects(masks[idx]));
    }
    out
}

/// Returns the deterministic union of all entrypoint, helper, and extern effects in a unit.
pub fn summarize_unit_effects(table: &ReflectionTable) -> Vec<Effect> {
    let mut all = Vec::new();
    for ep in &table.entrypoints {
        all.extend(ep.effects.iter().copied());
    }
    for h in &table.helpers {
        all.extend(h.effects.iter().copied());
    }
    for ex in &table.externs {
        all.extend(ex.effects.iter().copied());
    }
    normalize_effects(all)
}

/// Lists every entrypoint and helper in the unit that carries `Effect::Crypto`
/// (deduplicated and sorted deterministically).
pub fn crypto_capability_symbols(table: &ReflectionTable) -> Vec<String> {
    let mut symbols = BTreeSet::new();
    for ep in &table.entrypoints {
        if ep.effects.contains(&Effect::Crypto) {
            symbols.insert(ep.name.clone());
        }
    }
    for h in &table.helpers {
        if h.effects.contains(&Effect::Crypto) {
            symbols.insert(h.name.clone());
        }
    }
    symbols.into_iter().collect()
}

fn format_effects(effects: &[Effect]) -> String {
    effects
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn effect_diag(source: &str, line: Option<usize>, code: &str, message: String) -> Diagnostic {
    let path = if source.is_empty() {
        None
    } else {
        Some(source.to_string())
    };
    let span = line.filter(|&l| l > 0).map(|l| Span {
        line: l,
        col: 1,
        end_line: l,
        end_col: 1,
    });
    Diagnostic {
        path,
        span,
        severity: Severity::Error,
        code: Some(code.to_string()),
        message,
        fixes: Vec::new(),
        related: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn check_declared_effects(
    table: &ReflectionTable,
    policy: &CompilePolicy,
    kind: &str,
    name: &str,
    line: usize,
    inferred: &[Effect],
    declared: &[Effect],
    diags: &mut Vec<Diagnostic>,
) {
    let has_pure = declared.contains(&Effect::Pure);
    let has_non_pure = declared.iter().any(|e| *e != Effect::Pure);
    if has_pure && has_non_pure {
        diags.push(effect_diag(
            &table.source,
            Some(line),
            "E-EFFECT-PURE-CONFLICT",
            format!(
                "{kind} `{name}` declares conflicting effects [{}]: `pure` cannot be combined with other effects",
                format_effects(declared)
            ),
        ));
        return;
    }

    let allowed: BTreeSet<Effect> = declared.iter().copied().collect();
    let undeclared: Vec<Effect> = inferred
        .iter()
        .copied()
        .filter(|e| *e != Effect::Pure && !allowed.contains(e))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !undeclared.is_empty() {
        let crypto_note = if undeclared.contains(&Effect::Crypto)
            && (policy.fips_strict || table.fips_strict || policy.pqc_strict || table.pqc_strict)
        {
            " (crypto capability requires explicit `crypto` effect declaration under strict FIPS/PQC policy)"
        } else {
            ""
        };
        let decl_str = if declared.is_empty() {
            "none".to_string()
        } else {
            format_effects(declared)
        };
        diags.push(effect_diag(
            &table.source,
            Some(line),
            "E-EFFECT-UNDECLARED",
            format!(
                "{kind} `{name}` uses undeclared effect(s) [{}] not permitted by declared effects [{decl_str}]{crypto_note}",
                format_effects(&undeclared)
            ),
        ));
    }
}

/// Compiler-wide invariant pass enforcing declared algebraic effects and pure laws.
pub struct EffectPolicyPass;

impl InvariantPass for EffectPolicyPass {
    fn name(&self) -> &'static str {
        "effect_policy"
    }

    fn check(
        &self,
        table: &ReflectionTable,
        _files: &BTreeMap<String, String>,
        policy: &CompilePolicy,
    ) -> Result<(), CompileError> {
        let mut diags = Vec::new();

        for ep in &table.entrypoints {
            if let Some(decl) = &ep.declared_effects {
                check_declared_effects(
                    table,
                    policy,
                    "entrypoint",
                    &ep.name,
                    ep.line,
                    &ep.effects,
                    decl,
                    &mut diags,
                );
            }
        }

        for h in &table.helpers {
            if let Some(decl) = &h.declared_effects {
                check_declared_effects(
                    table,
                    policy,
                    "helper",
                    &h.name,
                    h.line,
                    &h.effects,
                    decl,
                    &mut diags,
                );
            }
        }

        if policy.forbid_impure_laws {
            for law in &table.laws {
                if !(law.is_property || law.cases > 0) {
                    continue;
                }
                let impure: Vec<Effect> = law
                    .target_effects
                    .iter()
                    .copied()
                    .filter(|e| e.is_impure_for_law())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if !impure.is_empty() {
                    diags.push(effect_diag(
                        &table.source,
                        Some(law.line),
                        "E-EFFECT-LAW-IMPURE",
                        format!(
                            "law `{}` targets impure external effect(s) [{}], which are forbidden inside deterministic `r2r-laws` verification",
                            law.name,
                            format_effects(&impure)
                        ),
                    ));
                }
            }
        }

        if diags.is_empty() {
            Ok(())
        } else {
            Err(CompileError::from_diagnostics(diags))
        }
    }
}
