use crate::director_ir::{is_wildcard_tool, TaintPolicy};
use crate::ir::{is_rust_safe_ident, ModelLawKind, SlmIr};
use crate::laws::SlmLawOutcome;
use crate::layout::ComputedLayout;
use r2r_core::{CompileError, Diagnostic};
use std::collections::BTreeSet;

fn err(ir: &SlmIr, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(ir.source.clone(), ir.span, code, msg))
}

fn outcome(name: &str, passed: bool, detail: String) -> SlmLawOutcome {
    SlmLawOutcome { name: name.to_string(), passed, detail }
}

fn divides_blocks(len: usize, block: usize) -> bool {
    len > 0 && len % block == 0
}

/// Validates JEPA, agent-runtime, and director-law structural invariants.
pub fn validate_director(ir: &SlmIr) -> Result<(), CompileError> {
    if let Some(j) = &ir.jepa {
        if !is_rust_safe_ident(&j.name) {
            return Err(err(
                ir,
                "E-MODEL-IDENT",
                format!("jepa name '{}' is not a safe Rust identifier", j.name),
            ));
        }
        if j.state_dim == 0
            || j.predictor_layers == 0
            || j.predictor_dim == 0
            || j.predictor_heads == 0
            || j.predictor_hidden == 0
        {
            return Err(err(
                ir,
                "E-MODEL-JEPA",
                "jepa state_dim, predictor layers/dim/heads/hidden must all be > 0",
            ));
        }
        if j.predictor_dim % j.predictor_heads != 0 {
            return Err(err(
                ir,
                "E-MODEL-JEPA",
                format!(
                    "jepa predictor_dim ({}) must be a multiple of predictor_heads ({})",
                    j.predictor_dim, j.predictor_heads
                ),
            ));
        }
        if j.action_vocab < 1 || j.action_vocab > 64 {
            return Err(err(
                ir,
                "E-MODEL-JEPA",
                format!("jepa action_vocab ({}) must satisfy 1 <= action_vocab <= 64", j.action_vocab),
            ));
        }
        if j.max_k < 1 || j.max_k > 2 {
            return Err(err(
                ir,
                "E-MODEL-JEPA",
                format!("jepa max_k ({}) must satisfy 1 <= max_k <= 2 (Agentic-JEPA horizon cliff)", j.max_k),
            ));
        }
        if !(j.escalate_energy > 0.0 && j.escalate_energy.is_finite()) {
            return Err(err(ir, "E-MODEL-JEPA", "jepa escalate_energy must be finite and > 0"));
        }
        if !(j.escalate_surprise > 0.0 && j.escalate_surprise.is_finite()) {
            return Err(err(ir, "E-MODEL-JEPA", "jepa escalate_surprise must be finite and > 0"));
        }
        if j.quant.is_quantized() {
            let block = j.quant.block_size();
            let checks = [
                ("state_dim", j.state_dim),
                ("predictor_dim", j.predictor_dim),
                ("predictor_hidden", j.predictor_hidden),
            ];
            for (label, len) in checks {
                if !divides_blocks(len, block) {
                    return Err(err(
                        ir,
                        "E-MODEL-JEPA",
                        format!("jepa {label}={len} does not divide into {block}-element quant blocks"),
                    ));
                }
            }
        }
    }

    if let Some(a) = &ir.agent_runtime {
        if !is_rust_safe_ident(&a.name) {
            return Err(err(
                ir,
                "E-MODEL-IDENT",
                format!("agent_runtime name '{}' is not a safe Rust identifier", a.name),
            ));
        }
        if a.max_steps < 1 {
            return Err(err(ir, "E-MODEL-TAINT", "agent_runtime max_steps must be >= 1"));
        }
        if a.roles.is_empty() {
            return Err(err(ir, "E-MODEL-TAINT", "agent_runtime roles must not be empty"));
        }
        let mut role_seen = BTreeSet::new();
        for role in &a.roles {
            if !role_seen.insert(role.as_str()) {
                return Err(err(
                    ir,
                    "E-MODEL-TAINT",
                    format!("duplicate agent_runtime role '{}'", role.as_str()),
                ));
            }
        }
        let mut tool_seen = BTreeSet::new();
        for tool in &a.allow_tools {
            if tool.is_empty() {
                return Err(err(ir, "E-MODEL-TAINT", "agent_runtime allow_tools entries must not be empty"));
            }
            if is_wildcard_tool(tool) {
                return Err(err(
                    ir,
                    "E-MODEL-TAINT",
                    format!("agent_runtime allow_tools wildcard '{tool}' is not allowed"),
                ));
            }
            if !is_rust_safe_ident(tool) {
                return Err(err(
                    ir,
                    "E-MODEL-TAINT",
                    format!("agent_runtime tool '{tool}' is not a safe Rust identifier"),
                ));
            }
            if !tool_seen.insert(tool.as_str()) {
                return Err(err(
                    ir,
                    "E-MODEL-TAINT",
                    format!("duplicate agent_runtime tool '{tool}'"),
                ));
            }
        }
        if a.taint_policy == TaintPolicy::Strict && (!a.deny_unscoped || a.allow_tools.is_empty()) {
            return Err(err(
                ir,
                "E-MODEL-TAINT",
                "strict taint_policy requires deny_unscoped true and a non-empty allow_tools list",
            ));
        }
    }

    for law in &ir.laws {
        match &law.kind {
            ModelLawKind::JepaFitsBudget | ModelLawKind::DirectorHorizonBounded
                if ir.jepa.is_none() =>
            {
                return Err(err(
                    ir,
                    "E-MODEL-LAW",
                    "director law requires a jepa directive in this unit",
                ));
            }
            ModelLawKind::TaintNonInterference if ir.agent_runtime.is_none() => {
                return Err(err(
                    ir,
                    "E-MODEL-LAW",
                    "taint_non_interference requires an agent_runtime directive in this unit",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Evaluates jepa_fits_budget against declared DRAM/SRAM budgets.
pub fn eval_jepa_budget(ir: &SlmIr, layout: Option<&ComputedLayout>) -> SlmLawOutcome {
    let name = "jepa_fits_budget";
    let Some(jso) = ir.jepa.as_ref() else {
        return outcome(name, false, "jepa directive is not declared".to_string());
    };
    let Some(jl) = layout.and_then(|l| l.jepa.as_ref()) else {
        return outcome(name, false, "jepa layout is unavailable".to_string());
    };
    let mut passed = true;
    let mut parts = vec![format!(
        "jepa_weight_bytes={} jepa_scratch_bytes={} peak_sram_tile_bytes={}",
        jl.weight_bytes, jl.scratch_bytes, jl.peak_sram_tile_bytes
    )];
    if let Some(budget) = ir.target.dram_budget_bytes {
        passed &= jl.weight_bytes <= budget;
        parts.push(format!("jepa_weight_bytes={} <= dram_budget={budget}", jl.weight_bytes));
    }
    if let Some(budget) = ir.target.sram_budget_bytes {
        passed &= jl.peak_sram_tile_bytes <= budget;
        parts.push(format!(
            "peak_sram_tile_bytes={} <= sram_budget={budget}",
            jl.peak_sram_tile_bytes
        ));
    }
    if jso.quant.is_quantized() {
        parts.push(format!("quant_block_size={}", jso.quant.block_size()));
    }
    if ir.target.dram_budget_bytes.is_none() && ir.target.sram_budget_bytes.is_none() {
        parts.push("no hardware budget declared: unconstrained".to_string());
    }
    outcome(name, passed, parts.join("; "))
}

/// Evaluates director_horizon_bounded against the Agentic-JEPA horizon cliff.
pub fn eval_director_horizon(ir: &SlmIr, layout: Option<&ComputedLayout>) -> SlmLawOutcome {
    let name = "director_horizon_bounded";
    match ir.jepa.as_ref() {
        Some(j) => {
            let passed = (1..=2).contains(&j.max_k);
            let detail = format!(
                "max_k={} within 1..=2; predictor_layers={} predictor_dim={} scratch_bytes={}",
                j.max_k,
                j.predictor_layers,
                j.predictor_dim,
                layout.and_then(|l| l.jepa.as_ref()).map(|j| j.scratch_bytes).unwrap_or(0)
            );
            outcome(name, passed, detail)
        }
        None => outcome(name, false, "jepa directive is not declared".to_string()),
    }
}

/// Evaluates taint_non_interference over the declared tool surface.
pub fn eval_taint_non_interference(ir: &SlmIr, _layout: Option<&ComputedLayout>) -> SlmLawOutcome {
    let name = "taint_non_interference";
    let Some(a) = ir.agent_runtime.as_ref() else {
        return outcome(name, false, "agent_runtime directive is not declared".to_string());
    };
    let mut passed = true;
    let mut seen = BTreeSet::new();
    for tool in &a.allow_tools {
        passed &= !tool.is_empty() && !is_wildcard_tool(tool) && is_rust_safe_ident(tool);
        passed &= seen.insert(tool.as_str());
    }
    if a.taint_policy == TaintPolicy::Strict {
        passed &= a.deny_unscoped && !a.allow_tools.is_empty();
    }
    let detail = format!(
        "tools={} taint_policy={} deny_unscoped={} role_count={}",
        a.allow_tools.len(),
        a.taint_policy.as_str(),
        a.deny_unscoped,
        a.roles.len()
    );
    outcome(name, passed, detail)
}

/// Evaluates chip_budget_verified against the computed memory layout.
pub fn eval_chip_budget_verified(ir: &SlmIr, layout: Option<&ComputedLayout>) -> SlmLawOutcome {
    let name = "chip_budget_verified";
    let Some(l) = layout else {
        return outcome(name, false, "computed layout is unavailable".to_string());
    };
    let mut passed = true;
    let mut parts = vec![format!(
        "total_dram_bytes={} peak_sram_tile_bytes={}",
        l.total_dram_bytes, l.peak_sram_tile_bytes
    )];
    if let Some(budget) = ir.target.dram_budget_bytes {
        passed &= l.total_dram_bytes <= budget;
        parts.push(format!("total_dram_bytes={} <= dram_budget={budget}", l.total_dram_bytes));
    }
    if let Some(budget) = ir.target.sram_budget_bytes {
        passed &= l.peak_sram_tile_bytes <= budget;
        parts.push(format!(
            "peak_sram_tile_bytes={} <= sram_budget={budget}",
            l.peak_sram_tile_bytes
        ));
    }
    if ir.target.dram_budget_bytes.is_none() && ir.target.sram_budget_bytes.is_none() {
        parts.push("no hardware budget declared: unconstrained".to_string());
    }
    outcome(name, passed, parts.join("; "))
}

#[cfg(test)]
mod tests {
    const DIRECTOR: &str = r#"slm "director_laws", version: "0.1.0" do
  target chip: :cpu_scalar, sram_budget: 1.mb, dram_budget: 64.mb
  arch dim: 32, layers: 1, vocab: 32, max_seq: 8, quant: :f32, tie_embeddings: true
  attention heads: 2, kv_heads: 1, head_dim: 16, qk_norm: false, rope_theta: 10000.0
  ffn :swiglu, hidden: 32
  jepa :tool_director do
    state_dim 32
    action_vocab 8
    predictor layers: 2, dim: 32, heads: 4, hidden: 64
    quant :q8_0_f16
    horizon max_k: 2
  end
  agent_runtime :director_loop do
    roles [:front_end, :refiner]
    max_steps 8
    taint_policy :strict
    allow_tools [:inspect_catalog, :check, :grammar, :law, :search, :apply]
    deny_unscoped true
  end
  law :jepa_fits_budget
  law :director_horizon_bounded
  law :taint_non_interference
  law :chip_budget_verified
end
"#;

    #[test]
    fn director_laws_pass_on_a_valid_unit() {
        let ir = crate::compile("director_laws.rbst", DIRECTOR).expect("compile");
        let report = crate::laws::eval_slm_laws(&ir);
        assert!(report.passed, "laws failed: {:?}", report.laws);
        assert_eq!(report.laws.len(), 4);
        for expected in [
            "jepa_fits_budget",
            "director_horizon_bounded",
            "taint_non_interference",
            "chip_budget_verified",
        ] {
            assert!(report.laws.iter().any(|l| l.name == expected), "missing {expected}");
        }
    }

    #[test]
    fn jepa_budget_fails_on_tight_dram_budget() {
        let mut ir = crate::compile("director_laws.rbst", DIRECTOR).expect("compile");
        ir.target.dram_budget_bytes = Some(1);
        let report = crate::laws::eval_slm_laws(&ir);
        assert!(!report.passed);
        let law = report.laws.iter().find(|l| l.name == "jepa_fits_budget").expect("law");
        assert!(!law.passed);
        assert!(law.detail.contains("dram_budget=1"), "detail={}", law.detail);
    }

    #[test]
    fn director_law_requires_its_directive() {
        let start = DIRECTOR.find("  jepa :tool_director").expect("jepa start");
        let end = DIRECTOR.find("  agent_runtime").expect("agent start");
        let source = format!("{}{}", &DIRECTOR[..start], &DIRECTOR[end..]);
        let err = crate::compile("missing_jepa.rbst", &source).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-MODEL-LAW"));
    }
}
