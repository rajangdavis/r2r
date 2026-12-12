use crate::ir::{LayerKind, ModelLawKind, SlmIr};
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectLaw, ReflectType,
    ReflectionTable, ResourceBudget, REFLECTION_SCHEMA_VERSION,
};

fn field(name: &str, kind: &str, dsl_type: &str, rust_type: &str) -> ReflectField {
    ReflectField {
        name: name.to_string(),
        kind: kind.to_string(),
        dsl_type: dsl_type.to_string(),
        rust_type: rust_type.to_string(),
        optional: false,
        constraints: ConstraintSummary::default(),
    }
}

fn law_name(kind: &ModelLawKind) -> String {
    match kind {
        ModelLawKind::SramFitsFusedMoe => "sram_fits_fused_moe".to_string(),
        ModelLawKind::DramFitsBudget => "dram_fits_budget".to_string(),
        ModelLawKind::ZeroDramEngramResidency => "zero_dram_engram_residency".to_string(),
        ModelLawKind::KernelMatchesScalarRef { .. } => "kernel_matches_scalar_ref".to_string(),
        ModelLawKind::JepaFitsBudget => "jepa_fits_budget".to_string(),
        ModelLawKind::DirectorHorizonBounded => "director_horizon_bounded".to_string(),
        ModelLawKind::TaintNonInterference => "taint_non_interference".to_string(),
        ModelLawKind::ChipBudgetVerified => "chip_budget_verified".to_string(),
        ModelLawKind::Unknown { name } => name.clone(),
    }
}

fn layer_name(kind: LayerKind) -> &'static str {
    match kind {
        LayerKind::Gqa => "gqa",
        LayerKind::GatedDeltaNet { .. } => "gated_deltanet",
    }
}

/// Builds a domain-neutral reflection table from an analyzed unit.
pub fn build_reflection(ir: &SlmIr) -> ReflectionTable {
    let line = ir.span.line;
    let mut types = vec![
        ReflectType {
            name: "ModelConfig".to_string(),
            kind: "slm_config".to_string(),
            line,
            fields: vec![
                field("dim", "meta", &ir.arch.dim.to_string(), "usize"),
                field("layers", "meta", &ir.arch.layers.to_string(), "usize"),
                field("vocab", "meta", &ir.arch.vocab.to_string(), "usize"),
                field("max_seq", "meta", &ir.arch.max_seq.to_string(), "usize"),
                field("quant", "meta", ir.arch.quant.as_str(), "&'static str"),
                field("chip", "meta", ir.target.chip.as_str(), "&'static str"),
            ],
        },
        ReflectType {
            name: "AttentionConfig".to_string(),
            kind: "slm_attention".to_string(),
            line,
            fields: vec![
                field("heads", "meta", &ir.attention.heads.to_string(), "usize"),
                field("kv_heads", "meta", &ir.attention.kv_heads.to_string(), "usize"),
                field("head_dim", "meta", &ir.attention.head_dim.to_string(), "usize"),
                field("qk_norm", "meta", &ir.attention.qk_norm.to_string(), "bool"),
                field(
                    "rope_theta",
                    "meta",
                    &format!("{:.6}", ir.attention.rope_theta),
                    "f32",
                ),
            ],
        },
    ];

    let grammar_mode = match ir.decoding.grammar {
        crate::ir::GrammarMode::Gbnf => "gbnf",
        crate::ir::GrammarMode::None => "none",
    };
    types.push(ReflectType {
        name: "DecodingConfig".to_string(),
        kind: "slm_decoding".to_string(),
        line,
        fields: vec![
            field("grammar", "meta", grammar_mode, "&'static str"),
            field(
                "vocab_mask",
                "meta",
                if ir.decoding.vocab_mask { "true" } else { "false" },
                "bool",
            ),
        ],
    });

    let layer_fields = ir
        .schedule
        .iter()
        .enumerate()
        .map(|(i, kind)| field(&format!("layer_{i}"), "layer", layer_name(*kind), "LayerKind"))
        .collect();
    types.push(ReflectType {
        name: "LayerSchedule".to_string(),
        kind: "slm_schedule".to_string(),
        line,
        fields: layer_fields,
    });

    if let Some(layout) = &ir.layout {
        types.push(ReflectType {
            name: "MemoryLayout".to_string(),
            kind: "slm_layout".to_string(),
            line,
            fields: vec![
                field("total_weight_bytes", "meta", &layout.total_weight_bytes.to_string(), "u64"),
                field("state_bytes", "meta", &layout.state_bytes.to_string(), "u64"),
                field("total_dram_bytes", "meta", &layout.total_dram_bytes.to_string(), "u64"),
                field(
                    "peak_sram_tile_bytes",
                    "meta",
                    &layout.peak_sram_tile_bytes.to_string(),
                    "u64",
                ),
                field(
                    "total_scratch_bytes",
                    "meta",
                    &layout.arena.total_scratch_bytes.to_string(),
                    "u64",
                ),
                field("schema_fp", "meta", &format!("{:016x}", layout.schema_fp), "u64"),
            ],
        });
    }

    if let Some(e) = &ir.engram {
        types.push(ReflectType {
            name: "EngramTable".to_string(),
            kind: "slm_engram".to_string(),
            line,
            fields: vec![
                field("name", "meta", &e.name, "&'static str"),
                field("alignment", "meta", &e.alignment.to_string(), "usize"),
                field("ram_budget_bytes", "meta", &e.ram_budget_bytes.to_string(), "u64"),
                field("ngram_hashes", "meta", &e.ngram_hashes.to_string(), "usize"),
                field("entries", "meta", &e.entries.to_string(), "u64"),
                field("dim", "meta", &e.dim.to_string(), "usize"),
                field("prefetch_ahead", "meta", &e.prefetch_ahead.to_string(), "usize"),
            ],
        });
    }

    if let Some(j) = &ir.jepa {
        types.push(ReflectType {
            name: "JepaConfig".to_string(),
            kind: "slm_jepa".to_string(),
            line,
            fields: vec![
                field("name", "meta", &j.name, "&'static str"),
                field("state_dim", "meta", &j.state_dim.to_string(), "usize"),
                field("action_vocab", "meta", &j.action_vocab.to_string(), "usize"),
                field("predictor_layers", "meta", &j.predictor_layers.to_string(), "usize"),
                field("predictor_dim", "meta", &j.predictor_dim.to_string(), "usize"),
                field("predictor_heads", "meta", &j.predictor_heads.to_string(), "usize"),
                field("predictor_ffn", "meta", j.predictor_ffn.as_str(), "&'static str"),
                field("predictor_hidden", "meta", &j.predictor_hidden.to_string(), "usize"),
                field("quant", "meta", j.quant.as_str(), "&'static str"),
                field("max_k", "meta", &j.max_k.to_string(), "usize"),
                field("escalate_energy", "meta", &format!("{:.6}", j.escalate_energy), "f32"),
                field("escalate_surprise", "meta", &format!("{:.6}", j.escalate_surprise), "f32"),
            ],
        });
    }

    if let Some(a) = &ir.agent_runtime {
        let roles = a.roles.iter().map(|r| r.as_str()).collect::<Vec<_>>().join(",");
        types.push(ReflectType {
            name: "AgentRuntimeConfig".to_string(),
            kind: "slm_agent_runtime".to_string(),
            line,
            fields: vec![
                field("name", "meta", &a.name, "&'static str"),
                field("schema_fp", "meta", a.schema_fp.as_str(), "&'static str"),
                field("roles", "meta", &roles, "&'static str"),
                field("max_steps", "meta", &a.max_steps.to_string(), "usize"),
                field("taint_policy", "meta", a.taint_policy.as_str(), "&'static str"),
                field("allow_tools", "meta", &a.allow_tools.join(","), "&'static str"),
                field("deny_unscoped", "meta", &a.deny_unscoped.to_string(), "bool"),
            ],
        });
    }

    let mut entrypoints = vec![
        ReflectEntrypoint {
            name: "forward_layer_step".to_string(),
            kind: "slm_inference".to_string(),
            line,
            input_type: Some("ModelState".to_string()),
            return_type: "Result<(), RuntimeError>".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: Some(vec![Effect::Pure]),
            fallible: true,
            uses_async: false,
        },
        ReflectEntrypoint {
            name: "forward_token".to_string(),
            kind: "slm_inference".to_string(),
            line,
            input_type: Some("u32".to_string()),
            return_type: "Result<&[f32], EngineError>".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: Some(vec![Effect::Pure]),
            fallible: true,
            uses_async: false,
        },
        ReflectEntrypoint {
            name: "infer_direct".to_string(),
            kind: "slm_direct".to_string(),
            line,
            input_type: Some("String".to_string()),
            return_type: "Result<String, String>".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: Some(vec![Effect::Pure]),
            fallible: true,
            uses_async: false,
        },
    ];
    if ir.jepa.is_some() || ir.agent_runtime.is_some() {
        entrypoints.push(ReflectEntrypoint {
            name: "director_step".to_string(),
            kind: "slm_director".to_string(),
            line,
            input_type: Some("DirectorState".to_string()),
            return_type: "Result<DirectorAction, RuntimeError>".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: Some(vec![Effect::Pure]),
            fallible: true,
            uses_async: false,
        });
    }

    let laws = ir
        .laws
        .iter()
        .map(|law| ReflectLaw {
            name: law_name(&law.kind),
            line: law.line,
            forall: None,
            cases: 1,
            is_property: false,
            target_effects: Vec::new(),
        })
        .collect::<Vec<_>>();

    let layout = ir.layout.as_ref();
    let budget = ResourceBudget {
        max_binary_kb: None,
        max_rss_mb: None,
        max_p99_ms: None,
        sram_budget_bytes: layout.and_then(|l| l.sram_budget_bytes),
        dram_budget_bytes: layout.and_then(|l| l.dram_budget_bytes),
    };

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-slm".to_string(),
        domain: "ai".to_string(),
        root_keyword: "slm".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: true,
        fips_strict: false,
        pqc_strict: false,
        rust_items_count: 0,
        types,
        entrypoints,
        helpers: Vec::new(),
        externs: Vec::new(),
        crates: Vec::new(),
        laws,
        resource_budget: Some(budget),
        schema_fp: String::new(),
    }
    .with_computed_fp()
}
