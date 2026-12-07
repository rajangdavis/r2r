use crate::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectType, ReflectionTable,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Compatibility severity classification for a schema evolution change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeSeverity {
    /// Safe additive or relaxing evolution (e.g. new optional field, narrowed effects).
    Compatible,
    /// Breaking evolution (e.g. removed field, new required field, tightened constraint, widened effects).
    Breaking,
}

/// Single deterministic schema change detected between v1 and v2 [`ReflectionTable`] snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvolutionChange {
    pub severity: ChangeSeverity,
    pub code: String,
    pub target: String,
    pub message: String,
}

/// Full v1 -> v2 schema-evolution compatibility report anchored to `r2r1:` fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvolutionReport {
    pub old_schema_fp: String,
    pub new_schema_fp: String,
    pub identical: bool,
    pub compatible: bool,
    pub changes: Vec<EvolutionChange>,
}

impl EvolutionReport {
    /// Renders a concise, deterministic human-readable report suitable for CLI output.
    pub fn format_text(&self) -> String {
        let mut out = String::new();
        let status = if self.identical {
            "IDENTICAL"
        } else if self.compatible {
            "COMPATIBLE"
        } else {
            "BREAKING"
        };
        let breaking = self
            .changes
            .iter()
            .filter(|c| c.severity == ChangeSeverity::Breaking)
            .count();
        let compat = self.changes.len() - breaking;
        let _ = writeln!(out, "schema evolution: {status}");
        let _ = writeln!(out, "old_schema_fp: {}", self.old_schema_fp);
        let _ = writeln!(out, "new_schema_fp: {}", self.new_schema_fp);
        let _ = writeln!(
            out,
            "changes: {} total ({breaking} breaking, {compat} compatible)",
            self.changes.len()
        );
        for ch in &self.changes {
            let tag = match ch.severity {
                ChangeSeverity::Compatible => "COMPATIBLE",
                ChangeSeverity::Breaking => "BREAKING",
            };
            let _ = writeln!(out, "  - [{tag}] {} ({}): {}", ch.code, ch.target, ch.message);
        }
        out
    }
}

fn push_change(
    out: &mut Vec<EvolutionChange>,
    severity: ChangeSeverity,
    code: &str,
    target: impl Into<String>,
    message: String,
) {
    out.push(EvolutionChange {
        severity,
        code: code.to_string(),
        target: target.into(),
        message,
    });
}

fn breaking(out: &mut Vec<EvolutionChange>, code: &str, target: impl Into<String>, msg: String) {
    push_change(out, ChangeSeverity::Breaking, code, target, msg);
}

fn compat(out: &mut Vec<EvolutionChange>, code: &str, target: impl Into<String>, msg: String) {
    push_change(out, ChangeSeverity::Compatible, code, target, msg);
}

/// Parses a decimal number `[+-]?digits(.digits)?` into normalized
/// `(is_negative, integer_digits_without_leading_zeros, frac_digits_without_trailing_zeros)`.
/// Rejects `NaN`, `inf`, empty strings, and non-decimal input cleanly.
fn parse_decimal(raw: &str) -> Option<(bool, &str, &str)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (mut neg, body) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest)
    } else {
        (false, s)
    };
    if body.is_empty() {
        return None;
    }
    let (int_raw, frac_raw) = match body.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') || (i.is_empty() && f.is_empty()) {
                return None;
            }
            (i, f)
        }
        None => (body, ""),
    };
    if !int_raw.bytes().all(|b| b.is_ascii_digit()) || !frac_raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let int_norm = int_raw.trim_start_matches('0');
    let frac_norm = frac_raw.trim_end_matches('0');
    if int_norm.is_empty() && frac_norm.is_empty() {
        neg = false;
    }
    Some((neg, int_norm, frac_norm))
}

/// Exact arbitrary-precision decimal/integer comparison with zero `f64` rounding loss.
fn cmp_numeric(old: &str, new: &str) -> Option<Ordering> {
    let (neg_a, int_a, frac_a) = parse_decimal(old)?;
    let (neg_b, int_b, frac_b) = parse_decimal(new)?;
    match (neg_a, neg_b) {
        (true, false) => Some(Ordering::Less),
        (false, true) => Some(Ordering::Greater),
        _ => {
            let mag = int_a
                .len()
                .cmp(&int_b.len())
                .then_with(|| int_a.as_bytes().cmp(int_b.as_bytes()))
                .then_with(|| frac_a.as_bytes().cmp(frac_b.as_bytes()));
            Some(if neg_a { mag.reverse() } else { mag })
        }
    }
}

fn diff_usize_bound(
    label: &str,
    is_lower: bool,
    target: &str,
    old: Option<usize>,
    new: Option<usize>,
    out: &mut Vec<EvolutionChange>,
) {
    match (old, new) {
        (None, Some(n)) => breaking(out, "EV-CONSTRAINT-TIGHTENED", target, format!("added `{label}` bound {n}")),
        (Some(o), None) => compat(out, "EV-CONSTRAINT-RELAXED", target, format!("removed `{label}` bound {o}")),
        (Some(o), Some(n)) if o != n => {
            let tightened = if is_lower { n > o } else { n < o };
            if tightened {
                breaking(out, "EV-CONSTRAINT-TIGHTENED", target, format!("tightened `{label}` from {o} to {n}"));
            } else {
                compat(out, "EV-CONSTRAINT-RELAXED", target, format!("relaxed `{label}` from {o} to {n}"));
            }
        }
        _ => {}
    }
}

fn diff_numeric_bound(
    label: &str,
    is_lower: bool,
    target: &str,
    old: Option<&str>,
    new: Option<&str>,
    out: &mut Vec<EvolutionChange>,
) {
    match (old, new) {
        (None, Some(n)) => breaking(out, "EV-CONSTRAINT-TIGHTENED", target, format!("added `{label}` numeric bound {n}")),
        (Some(o), None) => compat(out, "EV-CONSTRAINT-RELAXED", target, format!("removed `{label}` numeric bound {o}")),
        (Some(o), Some(n)) if o != n => match cmp_numeric(o, n) {
            Some(Ordering::Equal) => {}
            Some(ord) => {
                let tightened = if is_lower { ord == Ordering::Less } else { ord == Ordering::Greater };
                if tightened {
                    breaking(out, "EV-CONSTRAINT-TIGHTENED", target, format!("tightened `{label}` from {o} to {n}"));
                } else {
                    compat(out, "EV-CONSTRAINT-RELAXED", target, format!("relaxed `{label}` from {o} to {n}"));
                }
            }
            None => breaking(out, "EV-CONSTRAINT-TIGHTENED", target, format!("changed `{label}` from `{o}` to `{n}` (non-comparable)")),
        },
        _ => {}
    }
}

fn diff_constraints(
    target: &str,
    old: &ConstraintSummary,
    new: &ConstraintSummary,
    out: &mut Vec<EvolutionChange>,
) {
    diff_numeric_bound("min", true, target, old.min.as_deref(), new.min.as_deref(), out);
    diff_numeric_bound("max", false, target, old.max.as_deref(), new.max.as_deref(), out);
    diff_usize_bound("min_length", true, target, old.min_length, new.min_length, out);
    diff_usize_bound("max_length", false, target, old.max_length, new.max_length, out);
    diff_usize_bound("min_items", true, target, old.min_items, new.min_items, out);
    diff_usize_bound("max_items", false, target, old.max_items, new.max_items, out);

    match (old.pattern.as_deref(), new.pattern.as_deref()) {
        (None, Some(p)) => breaking(out, "EV-CONSTRAINT-TIGHTENED", target, format!("added regex pattern `{p}`")),
        (Some(p), None) => compat(out, "EV-CONSTRAINT-RELAXED", target, format!("removed regex pattern `{p}`")),
        (Some(o), Some(n)) if o != n => breaking(out, "EV-CONSTRAINT-TIGHTENED", target, format!("changed regex pattern from `{o}` to `{n}`")),
        _ => {}
    }

    match (&old.enum_values, &new.enum_values) {
        (None, Some(vals)) => breaking(out, "EV-CONSTRAINT-TIGHTENED", target, format!("restricted field to enum values [{}]", vals.join(", "))),
        (Some(_), None) => compat(out, "EV-CONSTRAINT-RELAXED", target, "removed enum value restriction".to_string()),
        (Some(old_vals), Some(new_vals)) => {
            let old_set: BTreeSet<&str> = old_vals.iter().map(String::as_str).collect();
            let new_set: BTreeSet<&str> = new_vals.iter().map(String::as_str).collect();
            let removed: Vec<&str> = old_set.difference(&new_set).copied().collect();
            let added: Vec<&str> = new_set.difference(&old_set).copied().collect();
            if !removed.is_empty() {
                breaking(out, "EV-CONSTRAINT-TIGHTENED", target, format!("removed enum variant(s): [{}]", removed.join(", ")));
            }
            if !added.is_empty() {
                compat(out, "EV-CONSTRAINT-RELAXED", target, format!("added enum variant(s): [{}]", added.join(", ")));
            }
        }
        (None, None) => {}
    }
}

fn diff_fields(
    type_name: &str,
    old_ty: &ReflectType,
    new_ty: &ReflectType,
    out: &mut Vec<EvolutionChange>,
) {
    let old_map: BTreeMap<&str, &ReflectField> = old_ty.fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let new_map: BTreeMap<&str, &ReflectField> = new_ty.fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let names: BTreeSet<&str> = old_map.keys().chain(new_map.keys()).copied().collect();

    for fname in names {
        let target = format!("type:{type_name}.{fname}");
        match (old_map.get(fname), new_map.get(fname)) {
            (Some(_), None) => breaking(out, "EV-FIELD-REMOVED", target, format!("field `{fname}` removed from type `{type_name}`")),
            (None, Some(nf)) if nf.optional => compat(out, "EV-FIELD-ADDED-OPTIONAL", target, format!("optional field `{fname}` added to type `{type_name}`")),
            (None, Some(_)) => breaking(out, "EV-FIELD-ADDED-REQUIRED", target, format!("required field `{fname}` added to type `{type_name}`")),
            (Some(of), Some(nf)) => {
                if of.dsl_type != nf.dsl_type || of.rust_type != nf.rust_type {
                    breaking(
                        out,
                        "EV-FIELD-TYPE-CHANGED",
                        target.clone(),
                        format!("field `{fname}` type changed from `{} ({})` to `{} ({})`", of.dsl_type, of.rust_type, nf.dsl_type, nf.rust_type),
                    );
                }
                if of.optional && !nf.optional {
                    breaking(out, "EV-FIELD-REQUIRED-NOW", target.clone(), format!("field `{fname}` changed from optional to required"));
                } else if !of.optional && nf.optional {
                    compat(out, "EV-FIELD-OPTIONAL-NOW", target.clone(), format!("field `{fname}` changed from required to optional"));
                }
                diff_constraints(&target, &of.constraints, &nf.constraints, out);
            }
            (None, None) => {}
        }
    }
}

fn diff_types(old_types: &[ReflectType], new_types: &[ReflectType], out: &mut Vec<EvolutionChange>) {
    let old_map: BTreeMap<&str, &ReflectType> = old_types.iter().map(|t| (t.name.as_str(), t)).collect();
    let new_map: BTreeMap<&str, &ReflectType> = new_types.iter().map(|t| (t.name.as_str(), t)).collect();
    let names: BTreeSet<&str> = old_map.keys().chain(new_map.keys()).copied().collect();

    for name in names {
        let target = format!("type:{name}");
        match (old_map.get(name), new_map.get(name)) {
            (Some(_), None) => breaking(out, "EV-TYPE-REMOVED", target, format!("type `{name}` was removed")),
            (None, Some(_)) => compat(out, "EV-TYPE-ADDED", target, format!("type `{name}` was added")),
            (Some(old_ty), Some(new_ty)) => diff_fields(name, old_ty, new_ty, out),
            (None, None) => {}
        }
    }
}

fn non_pure_effects(effects: &[Effect]) -> BTreeSet<Effect> {
    effects.iter().copied().filter(|e| *e != Effect::Pure).collect()
}

fn format_effects_list(effects: &[Effect]) -> String {
    effects.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

fn diff_entrypoints(
    old_eps: &[ReflectEntrypoint],
    new_eps: &[ReflectEntrypoint],
    out: &mut Vec<EvolutionChange>,
) {
    let old_map: BTreeMap<&str, &ReflectEntrypoint> = old_eps.iter().map(|e| (e.name.as_str(), e)).collect();
    let new_map: BTreeMap<&str, &ReflectEntrypoint> = new_eps.iter().map(|e| (e.name.as_str(), e)).collect();
    let names: BTreeSet<&str> = old_map.keys().chain(new_map.keys()).copied().collect();

    for name in names {
        let target = format!("entrypoint:{name}");
        match (old_map.get(name), new_map.get(name)) {
            (Some(_), None) => breaking(out, "EV-ENTRYPOINT-REMOVED", target, format!("entrypoint `{name}` was removed")),
            (None, Some(_)) => compat(out, "EV-ENTRYPOINT-ADDED", target, format!("entrypoint `{name}` was added")),
            (Some(old_ep), Some(new_ep)) => {
                if old_ep.input_type != new_ep.input_type || old_ep.return_type != new_ep.return_type {
                    breaking(
                        out,
                        "EV-ENTRYPOINT-SIG-CHANGED",
                        target.clone(),
                        format!("entrypoint `{name}` signature changed from `{:?} -> {}` to `{:?} -> {}`", old_ep.input_type, old_ep.return_type, new_ep.input_type, new_ep.return_type),
                    );
                }
                let old_eff = non_pure_effects(&old_ep.effects);
                let new_eff = non_pure_effects(&new_ep.effects);
                let widened: Vec<Effect> = new_eff.difference(&old_eff).copied().collect();
                let narrowed: Vec<Effect> = old_eff.difference(&new_eff).copied().collect();
                if !widened.is_empty() {
                    breaking(out, "EV-EFFECT-WIDENED", target.clone(), format!("entrypoint `{name}` added effect(s): [{}]", format_effects_list(&widened)));
                }
                if !narrowed.is_empty() {
                    compat(out, "EV-EFFECT-NARROWED", target, format!("entrypoint `{name}` removed effect(s): [{}]", format_effects_list(&narrowed)));
                }
            }
            (None, None) => {}
        }
    }
}

/// Compares two [`ReflectionTable`] snapshots (`old` -> `new`) and produces a deterministic
/// schema-evolution compatibility report anchored to their `r2r1:` fingerprints.
pub fn check_evolution(old: &ReflectionTable, new: &ReflectionTable) -> EvolutionReport {
    let old_schema_fp = old.compute_schema_fp();
    let new_schema_fp = new.compute_schema_fp();
    let mut changes = Vec::new();

    if old.compiler != new.compiler {
        breaking(&mut changes, "EV-DOMAIN-CHANGED", "unit:compiler", format!("compiler changed from `{}` to `{}`", old.compiler, new.compiler));
    }
    if old.root_keyword != new.root_keyword {
        breaking(&mut changes, "EV-DOMAIN-CHANGED", "unit:root_keyword", format!("root_keyword changed from `{}` to `{}`", old.root_keyword, new.root_keyword));
    }

    for (flag, old_val, new_val) in [
        ("pure_dsl", old.pure_dsl, new.pure_dsl),
        ("fips_strict", old.fips_strict, new.fips_strict),
        ("pqc_strict", old.pqc_strict, new.pqc_strict),
    ] {
        if old_val && !new_val {
            breaking(&mut changes, "EV-POLICY-RELAXED", format!("policy:{flag}"), format!("security policy `{flag}` relaxed from true to false"));
        } else if !old_val && new_val {
            compat(&mut changes, "EV-POLICY-TIGHTENED", format!("policy:{flag}"), format!("security policy `{flag}` tightened from false to true"));
        }
    }

    diff_types(&old.types, &new.types, &mut changes);
    diff_entrypoints(&old.entrypoints, &new.entrypoints, &mut changes);

    let compatible = !changes.iter().any(|c| c.severity == ChangeSeverity::Breaking);
    let identical = old_schema_fp == new_schema_fp && changes.is_empty();

    EvolutionReport {
        old_schema_fp,
        new_schema_fp,
        identical,
        compatible,
        changes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reflect::{ConstraintSummary, ReflectField, ReflectType};

    fn table_with_max_bound(max_val: &str) -> ReflectionTable {
        ReflectionTable {
            schema_version: 1,
            compiler: "r2r-clap".to_string(),
            domain: "terminal".to_string(),
            root_keyword: "cli".to_string(),
            unit_name: "demo".to_string(),
            version: "1.0.0".to_string(),
            source: "demo.rbst".to_string(),
            pure_dsl: true,
            fips_strict: false,
            pqc_strict: false,
            rust_items_count: 0,
            types: vec![ReflectType {
                name: "Input".to_string(),
                kind: "struct".to_string(),
                line: 1,
                fields: vec![ReflectField {
                    name: "limit".to_string(),
                    kind: "arg".to_string(),
                    dsl_type: "i64".to_string(),
                    rust_type: "i64".to_string(),
                    optional: false,
                    constraints: ConstraintSummary {
                        max: Some(max_val.to_string()),
                        ..Default::default()
                    },
                }],
            }],
            entrypoints: Vec::new(),
            helpers: Vec::new(),
            externs: Vec::new(),
            crates: Vec::new(),
            laws: Vec::new(),
            resource_budget: None,
            schema_fp: String::new(),
        }
        .with_computed_fp()
    }

    #[test]
    fn exact_decimal_cmp_avoids_f64_precision_loss_and_handles_edge_cases() {
        assert_eq!(
            cmp_numeric("9007199254740993", "9007199254740992.0"),
            Some(Ordering::Greater)
        );
        assert_eq!(cmp_numeric("-0.0", "0"), Some(Ordering::Equal));
        assert_eq!(cmp_numeric("10", "10.00"), Some(Ordering::Equal));
        assert_eq!(cmp_numeric("-10.5", "-2.5"), Some(Ordering::Less));
        assert_eq!(cmp_numeric("0.12", "0.1205"), Some(Ordering::Less));
        assert_eq!(cmp_numeric("NaN", "1"), None);
        assert_eq!(cmp_numeric("inf", "1"), None);
        assert_eq!(cmp_numeric("", "0"), None);

        let old_t = table_with_max_bound("9007199254740993");
        let new_t = table_with_max_bound("9007199254740992.0");
        let report = check_evolution(&old_t, &new_t);
        assert!(!report.compatible, "tightening max above 2^53 must be breaking");
        assert!(report.changes.iter().any(|c| c.code == "EV-CONSTRAINT-TIGHTENED"));

        let nan_t = table_with_max_bound("NaN");
        let nan_report = check_evolution(&old_t, &nan_t);
        assert!(!nan_report.compatible, "NaN bound must be non-comparable breaking");
        assert!(nan_report.changes.iter().any(|c| c.message.contains("non-comparable")));
    }
}
