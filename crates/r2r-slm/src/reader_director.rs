use crate::director_ir::{
    AgentRuntimeSpec, DirectorRole, JepaFfnKind, JepaSpec, SchemaFpPin, TaintPolicy,
};
use crate::ir::{ModelLawKind, QuantFormat, SlmIr};
use crate::reader::{allow_kw, bad, no_block};
use r2r_core::prism_util::{
    as_bool, as_f64, as_i64, as_string_array, as_symbol_or_string, block_children, DslCall,
    ParsedFile,
};
use r2r_core::CompileError;
use std::collections::BTreeSet;

fn pos_sym(p: &ParsedFile<'_>, c: &DslCall<'_>, what: &str) -> Result<String, CompileError> {
    if c.pos.len() != 1 {
        return Err(bad(
            p,
            &c.loc,
            "E-MODEL-SYNTAX",
            format!("'{}' requires {what}", c.name),
        ));
    }
    as_symbol_or_string(&c.pos[0]).ok_or_else(|| {
        bad(
            p,
            &c.pos[0].location(),
            "E-MODEL-SYNTAX",
            format!("{what} must be a symbol or string"),
        )
    })
}

fn pos_usize(p: &ParsedFile<'_>, c: &DslCall<'_>, what: &str) -> Result<usize, CompileError> {
    if c.pos.len() != 1 {
        return Err(bad(
            p,
            &c.loc,
            "E-MODEL-SYNTAX",
            format!("'{}' requires {what}", c.name),
        ));
    }
    match as_i64(&c.pos[0]) {
        Some(v) if v >= 0 => Ok(v as usize),
        Some(_) => Err(bad(
            p,
            &c.pos[0].location(),
            "E-MODEL-SYNTAX",
            format!("{what} must be non-negative"),
        )),
        None => Err(bad(
            p,
            &c.pos[0].location(),
            "E-MODEL-SYNTAX",
            format!("{what} must be an integer"),
        )),
    }
}

fn pos_bool(p: &ParsedFile<'_>, c: &DslCall<'_>, what: &str) -> Result<bool, CompileError> {
    if c.pos.len() != 1 {
        return Err(bad(
            p,
            &c.loc,
            "E-MODEL-SYNTAX",
            format!("'{}' requires {what}", c.name),
        ));
    }
    as_bool(&c.pos[0]).ok_or_else(|| {
        bad(
            p,
            &c.pos[0].location(),
            "E-MODEL-SYNTAX",
            format!("{what} must be true or false"),
        )
    })
}

fn pos_array(p: &ParsedFile<'_>, c: &DslCall<'_>, what: &str) -> Result<Vec<String>, CompileError> {
    if c.pos.len() != 1 {
        return Err(bad(
            p,
            &c.loc,
            "E-MODEL-SYNTAX",
            format!("'{}' requires {what}", c.name),
        ));
    }
    as_string_array(&c.pos[0]).ok_or_else(|| {
        bad(
            p,
            &c.pos[0].location(),
            "E-MODEL-SYNTAX",
            format!("{what} must be an array of symbols or strings"),
        )
    })
}

fn kw_usize(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    key: &str,
) -> Result<Option<usize>, CompileError> {
    c.kw_get(key)
        .map(|n| match as_i64(n) {
            Some(v) if v >= 0 => Ok(v as usize),
            Some(_) => Err(bad(
                p,
                &n.location(),
                "E-MODEL-SYNTAX",
                format!("{key} must be non-negative"),
            )),
            None => Err(bad(
                p,
                &n.location(),
                "E-MODEL-SYNTAX",
                format!("{key} must be an integer"),
            )),
        })
        .transpose()
}

fn kw_f32(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str) -> Result<Option<f32>, CompileError> {
    c.kw_get(key)
        .map(|n| {
            as_f64(n).map(|v| v as f32).ok_or_else(|| {
                bad(
                    p,
                    &n.location(),
                    "E-MODEL-SYNTAX",
                    format!("{key} must be a number"),
                )
            })
        })
        .transpose()
}

fn no_kw(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<(), CompileError> {
    match c.kw.first() {
        Some((_, loc, _)) => Err(bad(
            p,
            loc,
            "E-MODEL-UNKNOWN",
            format!("'{}' accepts no keyword options", c.name),
        )),
        None => Ok(()),
    }
}

fn reject_dup_kw(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<(), CompileError> {
    let mut seen = BTreeSet::new();
    for (name, loc, _) in &c.kw {
        if !seen.insert(name.clone()) {
            return Err(bad(
                p,
                loc,
                "E-MODEL-DUPLICATE",
                format!("duplicate option '{}' on '{}'", name, c.name),
            ));
        }
    }
    Ok(())
}

fn parse_quant(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<QuantFormat, CompileError> {
    match pos_sym(p, c, "a quant format")?.as_str() {
        "f32" => Ok(QuantFormat::F32),
        "q8_0" | "q8_0_f16" => Ok(QuantFormat::Q8_0F16),
        "q4_0" | "q4_0_f16" => Ok(QuantFormat::Q4_0F16),
        other => Err(bad(
            p,
            &c.pos[0].location(),
            "E-MODEL-UNKNOWN",
            format!("unknown quant format '{other}'"),
        )),
    }
}

/// Parses the jepa directive and its predictor/horizon block.
pub fn parse_jepa(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    ir: &mut SlmIr,
) -> Result<(), CompileError> {
    allow_kw(p, c, "E-MODEL-UNKNOWN", &[])?;
    let name = pos_sym(p, c, "a JEPA name")?;
    let blk = c.block.as_ref().ok_or_else(|| {
        bad(
            p,
            &c.loc,
            "E-MODEL-SYNTAX",
            "jepa requires a do ... end block",
        )
    })?;
    let mut state_dim = 0usize;
    let mut action_vocab = 0usize;
    let mut predictor_layers = 0usize;
    let mut predictor_dim = 0usize;
    let mut predictor_heads = 0usize;
    let mut predictor_ffn = JepaFfnKind::SwiGlu;
    let mut predictor_hidden = None;
    let mut quant = QuantFormat::Q8_0F16;
    let mut max_k = 1usize;
    let mut escalate_energy = 0.45f32;
    let mut escalate_surprise = 0.35f32;
    let mut seen = BTreeSet::new();
    for child in block_children(blk, &p.index, &p.path, p.source)? {
        if !seen.insert(child.name.clone()) {
            return Err(bad(
                p,
                &child.loc,
                "E-MODEL-DUPLICATE",
                format!("duplicate jepa directive '{}'", child.name),
            ));
        }
        match child.name.as_str() {
            "state_dim" => {
                no_kw(p, &child)?;
                no_block(p, &child)?;
                state_dim = pos_usize(p, &child, "a state dimension")?;
            }
            "action_vocab" => {
                no_kw(p, &child)?;
                no_block(p, &child)?;
                action_vocab = pos_usize(p, &child, "an action vocabulary size")?;
            }
            "predictor" => {
                allow_kw(
                    p,
                    &child,
                    "E-MODEL-UNKNOWN",
                    &["layers", "dim", "heads", "ffn", "hidden"],
                )?;
                no_block(p, &child)?;
                if !child.pos.is_empty() {
                    return Err(bad(
                        p,
                        &child.loc,
                        "E-MODEL-SYNTAX",
                        "predictor accepts keyword arguments only",
                    ));
                }
                reject_dup_kw(p, &child)?;
                if let Some(v) = kw_usize(p, &child, "layers")? {
                    predictor_layers = v;
                }
                if let Some(v) = kw_usize(p, &child, "dim")? {
                    predictor_dim = v;
                }
                if let Some(v) = kw_usize(p, &child, "heads")? {
                    predictor_heads = v;
                }
                if let Some(v) = kw_usize(p, &child, "hidden")? {
                    predictor_hidden = Some(v);
                }
                if let Some(v) = child.kw_get("ffn") {
                    let kind = match as_symbol_or_string(v) {
                        Some(s) if s == "swiglu" => JepaFfnKind::SwiGlu,
                        Some(s) => {
                            return Err(bad(
                                p,
                                &v.location(),
                                "E-MODEL-UNKNOWN",
                                format!("unknown JEPA ffn '{s}'"),
                            ))
                        }
                        None => {
                            return Err(bad(
                                p,
                                &v.location(),
                                "E-MODEL-SYNTAX",
                                "ffn must be a symbol",
                            ))
                        }
                    };
                    predictor_ffn = kind;
                }
            }
            "quant" => {
                no_kw(p, &child)?;
                no_block(p, &child)?;
                quant = parse_quant(p, &child)?;
            }
            "horizon" => {
                allow_kw(
                    p,
                    &child,
                    "E-MODEL-UNKNOWN",
                    &["max_k", "escalate_energy", "escalate_surprise"],
                )?;
                no_block(p, &child)?;
                if !child.pos.is_empty() {
                    return Err(bad(
                        p,
                        &child.loc,
                        "E-MODEL-SYNTAX",
                        "horizon accepts keyword arguments only",
                    ));
                }
                reject_dup_kw(p, &child)?;
                if let Some(v) = kw_usize(p, &child, "max_k")? {
                    max_k = v;
                }
                if let Some(v) = kw_f32(p, &child, "escalate_energy")? {
                    escalate_energy = v;
                }
                if let Some(v) = kw_f32(p, &child, "escalate_surprise")? {
                    escalate_surprise = v;
                }
            }
            other => {
                return Err(bad(
                    p,
                    &child.loc,
                    "E-MODEL-UNKNOWN",
                    format!("unknown jepa directive '{other}'"),
                ))
            }
        }
    }
    ir.jepa = Some(JepaSpec {
        name,
        state_dim,
        action_vocab,
        predictor_layers,
        predictor_dim,
        predictor_heads,
        predictor_ffn,
        predictor_hidden: predictor_hidden.unwrap_or(predictor_dim.saturating_mul(2)),
        quant,
        max_k,
        escalate_energy,
        escalate_surprise,
    });
    Ok(())
}

fn parse_role(p: &ParsedFile<'_>, c: &DslCall<'_>, role: &str) -> Result<DirectorRole, CompileError> {
    match role {
        "front_end" => Ok(DirectorRole::FrontEnd),
        "refiner" => Ok(DirectorRole::Refiner),
        other => Err(bad(
            p,
            &c.loc,
            "E-MODEL-UNKNOWN",
            format!("unknown director role '{other}'"),
        )),
    }
}

/// Parses the agent_runtime directive and its taint policy block.
pub fn parse_agent_runtime(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    ir: &mut SlmIr,
) -> Result<(), CompileError> {
    allow_kw(p, c, "E-MODEL-UNKNOWN", &[])?;
    let name = pos_sym(p, c, "an agent runtime name")?;
    let blk = c.block.as_ref().ok_or_else(|| {
        bad(
            p,
            &c.loc,
            "E-MODEL-SYNTAX",
            "agent_runtime requires a do ... end block",
        )
    })?;
    let mut schema_fp = SchemaFpPin::FromCatalog;
    let mut roles = vec![DirectorRole::FrontEnd, DirectorRole::Refiner];
    let mut max_steps = 8usize;
    let mut taint_policy = TaintPolicy::Strict;
    let mut allow_tools = Vec::new();
    let mut deny_unscoped = true;
    let mut seen = BTreeSet::new();
    for child in block_children(blk, &p.index, &p.path, p.source)? {
        if !seen.insert(child.name.clone()) {
            return Err(bad(
                p,
                &child.loc,
                "E-MODEL-DUPLICATE",
                format!("duplicate agent_runtime directive '{}'", child.name),
            ));
        }
        match child.name.as_str() {
            "schema_fp" => {
                no_kw(p, &child)?;
                no_block(p, &child)?;
                schema_fp = match pos_sym(p, &child, "a schema fingerprint mode")?.as_str() {
                    "from_catalog" => SchemaFpPin::FromCatalog,
                    "pinned" => SchemaFpPin::Pinned,
                    other => {
                        return Err(bad(
                            p,
                            &child.pos[0].location(),
                            "E-MODEL-UNKNOWN",
                            format!("unknown schema_fp mode '{other}'"),
                        ))
                    }
                };
            }
            "roles" => {
                no_kw(p, &child)?;
                no_block(p, &child)?;
                let names = pos_array(p, &child, "a role array")?;
                roles.clear();
                for role in names {
                    roles.push(parse_role(p, &child, &role)?);
                }
            }
            "max_steps" => {
                no_kw(p, &child)?;
                no_block(p, &child)?;
                max_steps = pos_usize(p, &child, "a maximum step count")?;
            }
            "taint_policy" => {
                no_kw(p, &child)?;
                no_block(p, &child)?;
                taint_policy = match pos_sym(p, &child, "a taint policy")?.as_str() {
                    "strict" => TaintPolicy::Strict,
                    "audit" => TaintPolicy::Audit,
                    other => {
                        return Err(bad(
                            p,
                            &child.pos[0].location(),
                            "E-MODEL-UNKNOWN",
                            format!("unknown taint policy '{other}'"),
                        ))
                    }
                };
            }
            "allow_tools" => {
                no_kw(p, &child)?;
                no_block(p, &child)?;
                allow_tools = pos_array(p, &child, "a tool array")?;
            }
            "deny_unscoped" => {
                no_kw(p, &child)?;
                no_block(p, &child)?;
                deny_unscoped = pos_bool(p, &child, "a boolean")?;
            }
            other => {
                return Err(bad(
                    p,
                    &child.loc,
                    "E-MODEL-UNKNOWN",
                    format!("unknown agent_runtime directive '{other}'"),
                ))
            }
        }
    }
    ir.agent_runtime = Some(AgentRuntimeSpec {
        name,
        schema_fp,
        roles,
        max_steps,
        taint_policy,
        allow_tools,
        deny_unscoped,
    });
    Ok(())
}

/// Maps a declared law name to a director law kind.
pub fn parse_director_law_kind(name: &str) -> Option<ModelLawKind> {
    match name {
        "jepa_fits_budget" => Some(ModelLawKind::JepaFitsBudget),
        "director_horizon_bounded" => Some(ModelLawKind::DirectorHorizonBounded),
        "taint_non_interference" => Some(ModelLawKind::TaintNonInterference),
        "chip_budget_verified" => Some(ModelLawKind::ChipBudgetVerified),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    const BASE: &str = r#"slm "director_unit", version: "0.1.0" do
  target chip: :cpu_scalar, sram_budget: 1.mb, dram_budget: 64.mb
  arch dim: 32, layers: 1, vocab: 32, max_seq: 8, quant: :f32, tie_embeddings: true
  attention heads: 2, kv_heads: 1, head_dim: 16, qk_norm: false, rope_theta: 10000.0
  ffn :swiglu, hidden: 32
{extra}
end
"#;

    fn src(extra: &str) -> String {
        BASE.replace("{extra}", extra)
    }

    const FULL: &str = r#"  jepa :tool_director do
    state_dim 32
    action_vocab 8
    predictor layers: 2, dim: 32, heads: 4, ffn: :swiglu, hidden: 64
    quant :q8_0
    horizon max_k: 2, escalate_energy: 0.45, escalate_surprise: 0.35
  end
  agent_runtime :director_loop do
    schema_fp :from_catalog
    roles [:front_end, :refiner]
    max_steps 8
    taint_policy :strict
    allow_tools [:inspect_catalog, :check, :grammar, :law, :search, :apply]
    deny_unscoped true
  end
  law :jepa_fits_budget
  law :director_horizon_bounded
  law :taint_non_interference
  law :chip_budget_verified"#;

    fn code_of(err: &r2r_core::CompileError) -> &str {
        err.diagnostics[0].code.as_deref().unwrap_or("")
    }

    #[test]
    fn parses_director_directives_and_laws() {
        let ir = crate::compile("director.rbst", &src(FULL)).expect("compile director unit");
        let jepa = ir.jepa.as_ref().expect("jepa");
        assert_eq!(jepa.name, "tool_director");
        assert_eq!(jepa.predictor_hidden, 64);
        assert_eq!(jepa.max_k, 2);
        assert!(jepa.quant.is_quantized());
        let rt = ir.agent_runtime.as_ref().expect("agent runtime");
        assert_eq!(rt.roles.len(), 2);
        assert_eq!(rt.max_steps, 8);
        assert_eq!(rt.allow_tools.len(), 6);
        assert!(ir.laws.iter().any(|l| l.kind == crate::ir::ModelLawKind::JepaFitsBudget));
        assert!(ir.laws.iter().any(|l| l.kind == crate::ir::ModelLawKind::ChipBudgetVerified));
        assert!(ir.layout.as_ref().and_then(|l| l.jepa.as_ref()).is_some());
    }

    #[test]
    fn rejects_unknown_option_and_duplicate_directive() {
        let unknown = src("  jepa :x do\n    state_dim 32, bogus: 1\n  end");
        assert_eq!(code_of(&crate::compile("u.rbst", &unknown).unwrap_err()), "E-MODEL-UNKNOWN");
        let dup = src("  jepa :x do\n    state_dim 32\n    state_dim 33\n  end");
        assert_eq!(code_of(&crate::compile("d.rbst", &dup).unwrap_err()), "E-MODEL-DUPLICATE");
    }

    #[test]
    fn rejects_horizon_cliff_and_strict_taint_gap() {
        let cliff = src(
            "  jepa :x do\n    state_dim 32\n    action_vocab 8\n    predictor layers: 1, dim: 32, heads: 4\n    horizon max_k: 3\n  end",
        );
        assert_eq!(code_of(&crate::compile("h.rbst", &cliff).unwrap_err()), "E-MODEL-JEPA");
        let taint = src(
            "  agent_runtime :rt do\n    taint_policy :strict\n    allow_tools [:check]\n    deny_unscoped false\n  end",
        );
        assert_eq!(code_of(&crate::compile("t.rbst", &taint).unwrap_err()), "E-MODEL-TAINT");
    }
}
