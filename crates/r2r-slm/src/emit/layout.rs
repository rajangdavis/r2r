use crate::ir::{ModelLawKind, SlmIr, TargetChip};
use crate::layout::ComputedLayout;

fn bool_lit(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

fn layer_array(layers: &[bool]) -> String {
    let items = layers.iter().map(|b| bool_lit(*b)).collect::<Vec<_>>().join(", ");
    format!("[{items}]")
}

/// Emits the generated crate src/layout.rs with const dimensions and arena proofs.
pub fn emit(ir: &SlmIr) -> String {
    let l: &ComputedLayout = ir.layout.as_ref().expect("analyzed layout");
    let arch = &ir.arch;
    let arena = &l.arena;
    let engram = ir.engram.as_ref();
    let mut asserts = String::new();
    asserts.push_str("const _: () = assert!(DIM > 0 && LAYERS > 0 && VOCAB > 0 && MAX_SEQ > 0);\n");
    asserts.push_str("const _: () = assert!(HEADS > 0 && KV_HEADS > 0 && HEAD_DIM > 0);\n");
    asserts.push_str("const _: () = assert!(HEADS % KV_HEADS == 0 && HEAD_DIM % 2 == 0);\n");
    asserts.push_str("const _: () = assert!(DIM == HEADS * HEAD_DIM);\n");
    if arch.quant.is_quantized() {
        asserts.push_str(
            "const _: () = assert!(DIM % QUANT_BLOCK_SIZE == 0 || QUANT_BLOCK_SIZE % DIM == 0);\n",
        );
        asserts.push_str(
            "const _: () = assert!(FFN_HIDDEN % QUANT_BLOCK_SIZE == 0 || QUANT_BLOCK_SIZE % FFN_HIDDEN == 0);\n",
        );
        asserts.push_str(
            "const _: () = assert!((HEADS * HEAD_DIM) % QUANT_BLOCK_SIZE == 0 || QUANT_BLOCK_SIZE % (HEADS * HEAD_DIM) == 0);\n",
        );
        asserts.push_str(
            "const _: () = assert!((KV_HEADS * HEAD_DIM) % QUANT_BLOCK_SIZE == 0 || QUANT_BLOCK_SIZE % (KV_HEADS * HEAD_DIM) == 0);\n",
        );
    }
    if l.sram_budget_bytes.is_some() {
        asserts.push_str("const _: () = assert!(PEAK_SRAM_TILE_BYTES <= SRAM_BUDGET_BYTES);\n");
    }
    if l.dram_budget_bytes.is_some() {
        asserts.push_str("const _: () = assert!(TOTAL_DRAM_BYTES <= DRAM_BUDGET_BYTES);\n");
    }
    if engram.is_some() {
        asserts.push_str(
            "const _: () = assert!(ENGRAM_ALIGNMENT >= 512 && (ENGRAM_ALIGNMENT & (ENGRAM_ALIGNMENT - 1)) == 0);\n",
        );
    }
    if ir.jepa.is_some() {
        asserts.push_str("const _: () = assert!(JEPA_ENABLED);\n");
        asserts.push_str("const _: () = assert!(JEPA_ACTION_VOCAB >= 1 && JEPA_ACTION_VOCAB <= 64);\n");
        asserts.push_str("const _: () = assert!(JEPA_MAX_K >= 1 && JEPA_MAX_K <= 2);\n");
        asserts.push_str("const _: () = assert!(JEPA_DIM % JEPA_HEADS == 0);\n");
    }
    if ir
        .agent_runtime
        .as_ref()
        .is_some_and(|a| a.taint_policy == crate::director_ir::TaintPolicy::Strict)
    {
        asserts.push_str(
            "const _: () = assert!(DIRECTOR_DENY_UNSCOPED && !DIRECTOR_ALLOWED_TOOLS.is_empty());\n",
        );
    }
    asserts.push_str("const _: () = assert!(ARENA_WORDS == LEN_X + LEN_XB + LEN_XB2 + LEN_Q + LEN_K + LEN_V + LEN_SCORES + LEN_H1 + LEN_H3 + LEN_LOGITS + LEN_ENGRAM + LEN_JEPA);\n");
    asserts.push_str("const _: () = assert!(LEN_X >= DIM && LEN_XB >= DIM && LEN_XB2 >= DIM && LEN_Q >= HEADS * HEAD_DIM && LEN_SCORES >= MAX_SEQ && LEN_LOGITS >= VOCAB);\n");
    asserts.push_str("const _: () = assert!(TOTAL_SCRATCH_BYTES % 4 == 0);\n");
    asserts.push_str("const _: () = assert!(TOTAL_SCRATCH_BYTES % 64 == 0);\n");
    asserts.push_str("const _: () = assert!((LEN_JEPA as u64) * 4 >= JEPA_SCRATCH_BYTES);\n");
    asserts.push_str("const _: () = assert!(GQA_LAYERS + DELTANET_LAYERS == LAYERS);\n");
    asserts.push_str("const _: () = assert!(LOGIT_MASK_WORDS >= 1);\n");

    let jepa = ir.jepa.as_ref();
    let director = ir.agent_runtime.as_ref();
    let jl = l.jepa.as_ref();
    let jepa_enabled = jepa.is_some();
    let jepa_state_dim = jepa.map(|j| j.state_dim).unwrap_or(0);
    let jepa_action_vocab = jepa.map(|j| j.action_vocab).unwrap_or(0);
    let jepa_layers = jepa.map(|j| j.predictor_layers).unwrap_or(0);
    let jepa_dim = jepa.map(|j| j.predictor_dim).unwrap_or(0);
    let jepa_heads = jepa.map(|j| j.predictor_heads).unwrap_or(0);
    let jepa_hidden = jepa.map(|j| j.predictor_hidden).unwrap_or(0);
    let jepa_max_k = jepa.map(|j| j.max_k).unwrap_or(1);
    let jepa_esc_energy = jepa
        .map(|j| format!("{:.6}f32", j.escalate_energy))
        .unwrap_or_else(|| "0.0f32".to_string());
    let jepa_esc_surprise = jepa
        .map(|j| format!("{:.6}f32", j.escalate_surprise))
        .unwrap_or_else(|| "0.0f32".to_string());
    let jepa_weight_bytes = jl.map(|j| j.weight_bytes).unwrap_or(0);
    let jepa_scratch_bytes = jl.map(|j| j.scratch_bytes).unwrap_or(0);
    let jepa_quant_block_size = jepa.map(|j| j.quant.block_size()).unwrap_or(1);
    let jepa_is_q8 = matches!(jepa.map(|j| j.quant), Some(crate::ir::QuantFormat::Q8_0F16));
    let director_enabled = director.is_some();
    let director_max_steps = director.map(|a| a.max_steps).unwrap_or(0);
    let director_taint_strict = matches!(
        director.map(|a| a.taint_policy),
        Some(crate::director_ir::TaintPolicy::Strict)
    );
    let director_deny_unscoped = director.map(|a| a.deny_unscoped).unwrap_or(false);
    let director_schema_pin_catalog = matches!(
        director.map(|a| a.schema_fp),
        Some(crate::director_ir::SchemaFpPin::FromCatalog)
    );
    let director_allowed_tools = director
        .map(|a| {
            format!(
                "&[{}]",
                a.allow_tools
                    .iter()
                    .map(|t| format!("{t:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
        .unwrap_or_else(|| "&[]".to_string());
    let engram_dim = engram.map(|e| e.dim).unwrap_or(0);
    let engram_alignment = engram.map(|e| e.alignment).unwrap_or(0);
    let engram_entries = engram.map(|e| e.entries).unwrap_or(0);
    let gqa_layers = l.layer_is_deltanet.iter().filter(|b| !**b).count();
    let deltanet_layers = l.layer_is_deltanet.iter().filter(|b| **b).count();
    let mut state_index = Vec::with_capacity(l.layer_is_deltanet.len());
    let mut gqa_seen = 0usize;
    let mut deltanet_seen = 0usize;
    for &is_deltanet in &l.layer_is_deltanet {
        if is_deltanet {
            state_index.push(deltanet_seen);
            deltanet_seen += 1;
        } else {
            state_index.push(gqa_seen);
            gqa_seen += 1;
        }
    }
    let layer_state_index = format!(
        "[{}]",
        state_index
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    let decoding_grammar_gbnf = matches!(ir.decoding.grammar, crate::ir::GrammarMode::Gbnf);
    let decoding_vocab_mask = ir.decoding.vocab_mask;
    let sram = l.sram_budget_bytes.unwrap_or(0);
    let dram = l.dram_budget_bytes.unwrap_or(0);
    let target_chip = ir.target.chip.as_str();
    let recommended = match ir.target.chip {
        TargetChip::IntelAvx2 => "Some(\"simd_avx2\")",
        TargetChip::ArmNeon | TargetChip::AppleM4Max => "Some(\"simd_neon\")",
        _ => "None",
    };
    let mut parity_declared = false;
    let mut parity_tol = 1e-3f32;
    for law in ir.laws.iter() {
        if let ModelLawKind::KernelMatchesScalarRef { tol } = &law.kind {
            parity_declared = true;
            let t = *tol as f32;
            if t.is_finite() && t > 0.0 {
                parity_tol = t;
            }
            break;
        }
    }

    format!(
        "// Generated by r2r-slm. Do not edit by hand.\n\
\n\
pub const DIM: usize = {dim};\n\
pub const LAYERS: usize = {layers};\n\
pub const VOCAB: usize = {vocab};\n\
pub const MAX_SEQ: usize = {max_seq};\n\
pub const HEADS: usize = {heads};\n\
pub const KV_HEADS: usize = {kv_heads};\n\
pub const HEAD_DIM: usize = {head_dim};\n\
pub const QK_NORM: bool = {qk_norm};\n\
pub const ROPE_THETA: f32 = {rope_theta};\n\
pub const TIED_EMBEDDINGS: bool = {tied};\n\
pub const QUANT_BLOCK_SIZE: usize = {block_size};\n\
pub const QUANT_BLOCK_BYTES: usize = {block_bytes};\n\
pub const FFN_HIDDEN: usize = {ffn_hidden};\n\
pub const MOE_EXPERTS: usize = {moe_experts};\n\
pub const MOE_ACTIVE: usize = {moe_active};\n\
pub const DELTANET_STATE_DIM: usize = {deltanet_state_dim};\n\
pub const GQA_LAYERS: usize = {gqa_layers};\n\
pub const DELTANET_LAYERS: usize = {deltanet_layers};\n\
pub const KV_STRIDE_PER_POS: usize = KV_HEADS * HEAD_DIM;\n\
pub const KV_CACHE_WORDS_PER_LAYER: usize = MAX_SEQ * KV_STRIDE_PER_POS;\n\
pub const KV_CACHE_WORDS: usize = GQA_LAYERS * KV_CACHE_WORDS_PER_LAYER;\n\
pub const DELTANET_STATE_WORDS_PER_LAYER: usize = DELTANET_STATE_DIM * DELTANET_STATE_DIM;\n\
pub const DELTANET_STATE_WORDS: usize = DELTANET_LAYERS * DELTANET_STATE_WORDS_PER_LAYER;\n\
pub const DECODING_GRAMMAR_GBNF: bool = {decoding_grammar_gbnf};\n\
pub const DECODING_VOCAB_MASK: bool = {decoding_vocab_mask};\n\
pub const LOGIT_MASK_WORDS: usize = (VOCAB + 63) / 64;\n\
pub const ENGRAM_ENABLED: bool = {engram_enabled};\n\
pub const ENGRAM_DIM: usize = {engram_dim};\n\
pub const ENGRAM_ALIGNMENT: usize = {engram_alignment};\n\
pub const ENGRAM_ENTRIES: u64 = {engram_entries};\n\
pub const TARGET_CHIP: &str = \"{target_chip}\";\n\
pub const RECOMMENDED_SIMD_FEATURE: Option<&str> = {recommended};\n\
pub const LAW_KERNEL_PARITY_DECLARED: bool = {parity_declared};\n\
pub const LAW_KERNEL_PARITY_TOL: f32 = {tol}f32;\n\
pub const SCHEMA_FP: u64 = 0x{schema_fp:016x};\n\
pub const SRAM_BUDGET_BYTES: u64 = {sram};\n\
pub const DRAM_BUDGET_BYTES: u64 = {dram};\n\
pub const TOTAL_WEIGHT_BYTES: u64 = {total_weight};\n\
pub const TOTAL_DRAM_BYTES: u64 = {total_dram};\n\
pub const PEAK_SRAM_TILE_BYTES: u64 = {peak_sram};\n\
pub const TOTAL_SCRATCH_BYTES: usize = {scratch_bytes};\n\
pub const ARENA_WORDS: usize = {arena_words};\n\
pub const LAYER_IS_DELTANET: [bool; LAYERS] = {layer_array};\n\
pub const LAYER_STATE_INDEX: [usize; LAYERS] = {layer_state_index};\n\
\n\
pub const LEN_X: usize = {len_x};\n\
pub const LEN_XB: usize = {len_xb};\n\
pub const LEN_XB2: usize = {len_xb2};\n\
pub const LEN_Q: usize = {len_q};\n\
pub const LEN_K: usize = {len_k};\n\
pub const LEN_V: usize = {len_v};\n\
pub const LEN_SCORES: usize = {len_scores};\n\
pub const LEN_H1: usize = {len_h1};\n\
pub const LEN_H3: usize = {len_h3};\n\
pub const LEN_LOGITS: usize = {len_logits};\n\
pub const LEN_ENGRAM: usize = {len_engram};\n\
pub const LEN_JEPA: usize = {len_jepa};\n\
\n\
pub const JEPA_ENABLED: bool = {jepa_enabled};\n\
pub const JEPA_STATE_DIM: usize = {jepa_state_dim};\n\
pub const JEPA_ACTION_VOCAB: usize = {jepa_action_vocab};\n\
pub const JEPA_LAYERS: usize = {jepa_layers};\n\
pub const JEPA_DIM: usize = {jepa_dim};\n\
pub const JEPA_HEADS: usize = {jepa_heads};\n\
pub const JEPA_HIDDEN: usize = {jepa_hidden};\n\
pub const JEPA_MAX_K: usize = {jepa_max_k};\n\
pub const JEPA_ESCALATE_ENERGY: f32 = {jepa_esc_energy};\n\
pub const JEPA_ESCALATE_SURPRISE: f32 = {jepa_esc_surprise};\n\
pub const JEPA_WEIGHT_BYTES: u64 = {jepa_weight_bytes};\n\
pub const JEPA_SCRATCH_BYTES: u64 = {jepa_scratch_bytes};\n\
pub const JEPA_QUANT_BLOCK_SIZE: usize = {jepa_quant_block_size};\n\
pub const JEPA_IS_Q8: bool = {jepa_is_q8};\n\
pub const DIRECTOR_ENABLED: bool = {director_enabled};\n\
pub const DIRECTOR_MAX_STEPS: usize = {director_max_steps};\n\
pub const DIRECTOR_TAINT_STRICT: bool = {director_taint_strict};\n\
pub const DIRECTOR_DENY_UNSCOPED: bool = {director_deny_unscoped};\n\
pub const DIRECTOR_SCHEMA_PIN_CATALOG: bool = {director_schema_pin_catalog};\n\
pub const DIRECTOR_ALLOWED_TOOLS: &[&str] = {director_allowed_tools};\n\
\n\
#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
pub struct ArenaOffsets {{\n\
    pub x: u64,\n\
    pub xb: u64,\n\
    pub xb2: u64,\n\
    pub q: u64,\n\
    pub k: u64,\n\
    pub v: u64,\n\
    pub att_scores: u64,\n\
    pub ffn_h1: u64,\n\
    pub ffn_h3: u64,\n\
    pub logits: u64,\n\
    pub engram_scratch: u64,\n\
    pub jepa_scratch: u64,\n\
    pub total_scratch_bytes: u64,\n\
}}\n\
\n\
pub const ARENA: ArenaOffsets = ArenaOffsets {{\n\
    x: {off_x},\n\
    xb: {off_xb},\n\
    xb2: {off_xb2},\n\
    q: {off_q},\n\
    k: {off_k},\n\
    v: {off_v},\n\
    att_scores: {off_scores},\n\
    ffn_h1: {off_h1},\n\
    ffn_h3: {off_h3},\n\
    logits: {off_logits},\n\
    engram_scratch: {off_engram},\n\
    jepa_scratch: {off_jepa},\n\
    total_scratch_bytes: {scratch_bytes},\n\
}};\n\
\n\
{asserts}\
\n\
/// Zero-heap scratch arena partitioned from a single caller-supplied f32 buffer.\n\
pub struct StaticArena<'a> {{\n\
    pub x: &'a mut [f32],\n\
    pub xb: &'a mut [f32],\n\
    pub xb2: &'a mut [f32],\n\
    pub q: &'a mut [f32],\n\
    pub k: &'a mut [f32],\n\
    pub v: &'a mut [f32],\n\
    pub att_scores: &'a mut [f32],\n\
    pub ffn_h1: &'a mut [f32],\n\
    pub ffn_h3: &'a mut [f32],\n\
    pub logits: &'a mut [f32],\n\
    pub engram_scratch: &'a mut [f32],\n\
    pub jepa_scratch: &'a mut [f32],\n\
}}\n\
\n\
impl<'a> StaticArena<'a> {{\n\
    pub fn new(buf: &'a mut [f32]) -> Option<Self> {{\n\
        if buf.len() < ARENA_WORDS {{\n\
            return None;\n\
        }}\n\
        let (x, rest) = buf.split_at_mut(LEN_X);\n\
        let (xb, rest) = rest.split_at_mut(LEN_XB);\n\
        let (xb2, rest) = rest.split_at_mut(LEN_XB2);\n\
        let (q, rest) = rest.split_at_mut(LEN_Q);\n\
        let (k, rest) = rest.split_at_mut(LEN_K);\n\
        let (v, rest) = rest.split_at_mut(LEN_V);\n\
        let (att_scores, rest) = rest.split_at_mut(LEN_SCORES);\n\
        let (ffn_h1, rest) = rest.split_at_mut(LEN_H1);\n\
        let (ffn_h3, rest) = rest.split_at_mut(LEN_H3);\n\
        let (logits, rest) = rest.split_at_mut(LEN_LOGITS);\n\
        let (engram_scratch, rest) = rest.split_at_mut(LEN_ENGRAM);\n\
        let (jepa_scratch, _tail) = rest.split_at_mut(LEN_JEPA);\n\
        Some(Self {{ x, xb, xb2, q, k, v, att_scores, ffn_h1, ffn_h3, logits, engram_scratch, jepa_scratch }})\n\
    }}\n\
}}\n\
\n\
#[allow(unexpected_cfgs)]\n\
#[cfg(kani)]\n\
mod kani_budget_proofs {{\n\
    use super::*;\n\
\n\
    #[kani::proof]\n\
    fn jepa_action_vocab_bounded() {{\n\
        assert!(!JEPA_ENABLED || (JEPA_ACTION_VOCAB >= 1 && JEPA_ACTION_VOCAB <= 64));\n\
        assert!(!JEPA_ENABLED || (JEPA_MAX_K >= 1 && JEPA_MAX_K <= 2));\n\
    }}\n\
\n\
    #[kani::proof]\n\
    fn director_taint_guard() {{\n\
        assert!(!DIRECTOR_ENABLED || !DIRECTOR_TAINT_STRICT || (DIRECTOR_DENY_UNSCOPED && !DIRECTOR_ALLOWED_TOOLS.is_empty()));\n\
    }}\n\
}}\n",
        dim = arch.dim,
        layers = arch.layers,
        vocab = arch.vocab,
        max_seq = arch.max_seq,
        heads = ir.attention.heads,
        kv_heads = ir.attention.kv_heads,
        head_dim = ir.attention.head_dim,
        qk_norm = bool_lit(ir.attention.qk_norm),
        rope_theta = format!("{:.6}", ir.attention.rope_theta),
        tied = bool_lit(arch.tie_embeddings),
        block_size = arch.quant.block_size(),
        block_bytes = arch.quant.block_bytes(),
        ffn_hidden = l.ffn_hidden,
        moe_experts = l.moe_experts,
        moe_active = l.moe_active,
        deltanet_state_dim = l.deltanet_state_dim,
        gqa_layers = gqa_layers,
        deltanet_layers = deltanet_layers,
        layer_state_index = layer_state_index,
        decoding_grammar_gbnf = bool_lit(decoding_grammar_gbnf),
        decoding_vocab_mask = bool_lit(decoding_vocab_mask),
        engram_enabled = bool_lit(engram.is_some()),
        engram_dim = engram_dim,
        engram_alignment = engram_alignment,
        engram_entries = engram_entries,
        jepa_enabled = bool_lit(jepa_enabled),
        jepa_state_dim = jepa_state_dim,
        jepa_action_vocab = jepa_action_vocab,
        jepa_layers = jepa_layers,
        jepa_dim = jepa_dim,
        jepa_heads = jepa_heads,
        jepa_hidden = jepa_hidden,
        jepa_max_k = jepa_max_k,
        jepa_esc_energy = jepa_esc_energy,
        jepa_esc_surprise = jepa_esc_surprise,
        jepa_weight_bytes = jepa_weight_bytes,
        jepa_scratch_bytes = jepa_scratch_bytes,
        jepa_quant_block_size = jepa_quant_block_size,
        jepa_is_q8 = bool_lit(jepa_is_q8),
        director_enabled = bool_lit(director_enabled),
        director_max_steps = director_max_steps,
        director_taint_strict = bool_lit(director_taint_strict),
        director_deny_unscoped = bool_lit(director_deny_unscoped),
        director_schema_pin_catalog = bool_lit(director_schema_pin_catalog),
        director_allowed_tools = director_allowed_tools,
        schema_fp = l.schema_fp,
        sram = sram,
        dram = dram,
        total_weight = l.total_weight_bytes,
        total_dram = l.total_dram_bytes,
        peak_sram = l.peak_sram_tile_bytes,
        scratch_bytes = arena.total_scratch_bytes,
        arena_words = l.arena_words,
        layer_array = layer_array(&l.layer_is_deltanet),
        len_x = (arena.xb - arena.x) / 4,
        len_xb = (arena.xb2 - arena.xb) / 4,
        len_xb2 = (arena.q - arena.xb2) / 4,
        len_q = (arena.k - arena.q) / 4,
        len_k = (arena.v - arena.k) / 4,
        len_v = (arena.att_scores - arena.v) / 4,
        len_scores = (arena.ffn_h1 - arena.att_scores) / 4,
        len_h1 = (arena.ffn_h3 - arena.ffn_h1) / 4,
        len_h3 = (arena.logits - arena.ffn_h3) / 4,
        len_logits = (arena.engram_scratch - arena.logits) / 4,
        len_engram = (arena.jepa_scratch - arena.engram_scratch) / 4,
        len_jepa = (arena.total_scratch_bytes - arena.jepa_scratch) / 4,
        off_x = arena.x,
        off_xb = arena.xb,
        off_xb2 = arena.xb2,
        off_q = arena.q,
        off_k = arena.k,
        off_v = arena.v,
        off_scores = arena.att_scores,
        off_h1 = arena.ffn_h1,
        off_h3 = arena.ffn_h3,
        off_logits = arena.logits,
        off_engram = arena.engram_scratch,
        off_jepa = arena.jepa_scratch,
        asserts = asserts,
        target_chip = target_chip,
        recommended = recommended,
        parity_declared = bool_lit(parity_declared),
        tol = format!("{:e}", parity_tol),
    )
}
