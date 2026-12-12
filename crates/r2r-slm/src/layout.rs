use crate::director_ir::{JepaLayout, JepaSpec};
use crate::ir::{FfnSpec, LayerKind, QuantFormat, SlmIr};
use serde::{Deserialize, Serialize};

/// Byte offsets of the zero-heap scratch arena, 64-byte aligned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArenaOffsets {
    pub x: u64,
    pub xb: u64,
    pub xb2: u64,
    pub q: u64,
    pub k: u64,
    pub v: u64,
    pub att_scores: u64,
    pub ffn_h1: u64,
    pub ffn_h3: u64,
    pub logits: u64,
    pub engram_scratch: u64,
    pub jepa_scratch: u64,
    pub total_scratch_bytes: u64,
}

/// Deterministic compile-time layout, memory hierarchy, and schema fingerprint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComputedLayout {
    pub embedding_bytes: u64,
    pub lm_head_bytes: u64,
    pub gqa_weight_bytes: u64,
    pub deltanet_weight_bytes: u64,
    pub ffn_weight_bytes: u64,
    pub norm_bytes: u64,
    pub total_weight_bytes: u64,
    pub kv_cache_bytes: u64,
    pub deltanet_state_bytes: u64,
    pub state_bytes: u64,
    pub engram_storage_bytes: u64,
    pub engram_ram_bytes: u64,
    pub engram_scratch_bytes: u64,
    pub total_dram_bytes: u64,
    pub peak_sram_tile_bytes: u64,
    pub jepa: Option<JepaLayout>,
    pub arena: ArenaOffsets,
    pub arena_words: u64,
    pub resolved_layers: Vec<LayerKind>,
    pub layer_is_deltanet: Vec<bool>,
    pub deltanet_state_dim: usize,
    pub ffn_hidden: usize,
    pub moe_experts: usize,
    pub moe_active: usize,
    pub sram_budget_bytes: Option<u64>,
    pub dram_budget_bytes: Option<u64>,
    pub schema_fp: u64,
}

fn cmul(a: u64, b: u64, what: &str) -> Result<u64, String> {
    a.checked_mul(b).ok_or_else(|| format!("{what} overflow"))
}

fn cadd(a: u64, b: u64, what: &str) -> Result<u64, String> {
    a.checked_add(b).ok_or_else(|| format!("{what} overflow"))
}

fn align_up(n: u64, a: u64) -> Result<u64, String> {
    if a == 0 {
        Ok(n)
    } else {
        cmul(n.div_ceil(a), a, "alignment")
    }
}

fn push(off: &mut u64, bytes: u64) -> Result<u64, String> {
    let start = align_up(*off, 64)?;
    let padded = align_up(bytes, 64)?;
    *off = cadd(start, padded, "arena offset")?;
    Ok(start)
}

/// Byte size of a quantized tensor with the given scalar element count.
pub fn quant_tensor_bytes(elems: u64, quant: QuantFormat) -> Result<u64, String> {
    let block = quant.block_size() as u64;
    let bytes = quant.block_bytes() as u64;
    if block == 0 || elems % block != 0 {
        return Err(format!("tensor of {elems} elements is not divisible by block size {block}"));
    }
    (elems / block)
        .checked_mul(bytes)
        .ok_or_else(|| "quantized tensor byte overflow".to_string())
}

fn jepa_layout(j: &JepaSpec) -> Result<JepaLayout, String> {
    let sd = j.state_dim as u64;
    let av = j.action_vocab as u64;
    let pl = j.predictor_layers as u64;
    let pd = j.predictor_dim as u64;
    let ph = j.predictor_hidden as u64;
    let encoder_weight_bytes = quant_tensor_bytes(cmul(sd, pd, "jepa encoder")?, j.quant)?;
    let action_embed_bytes = cmul(cmul(av, pd, "jepa action embed")?, 4, "jepa action embed")?;
    let w_in = quant_tensor_bytes(cmul(pd, pd, "jepa w_in")?, j.quant)?;
    let w_gate = quant_tensor_bytes(cmul(pd, ph, "jepa w_gate")?, j.quant)?;
    let w_up = quant_tensor_bytes(cmul(pd, ph, "jepa w_up")?, j.quant)?;
    let w_down = quant_tensor_bytes(cmul(ph, pd, "jepa w_down")?, j.quant)?;
    let layer_proj = cadd(
        cadd(cadd(w_in, w_gate, "jepa layer")?, w_up, "jepa layer")?,
        w_down,
        "jepa layer",
    )?;
    let w_out = quant_tensor_bytes(cmul(pd, sd, "jepa w_out")?, j.quant)?;
    let predictor_weight_bytes = cadd(cmul(pl, layer_proj, "jepa predictor")?, w_out, "jepa predictor")?;
    let norm_bytes = cmul(cadd(cmul(pl, pd, "jepa norms")?, sd, "jepa norms")?, 4, "jepa norms")?;
    let weight_bytes = cadd(
        cadd(cadd(encoder_weight_bytes, action_embed_bytes, "jepa weights")?, predictor_weight_bytes, "jepa weights")?,
        norm_bytes,
        "jepa weights",
    )?;
    let mut scratch_bytes = cmul(sd, 4, "jepa z_cur")?;
    scratch_bytes = cadd(scratch_bytes, cmul(sd, 4, "jepa z_goal")?, "jepa scratch")?;
    scratch_bytes = cadd(scratch_bytes, cmul(cmul(av, sd, "jepa z_pred")?, 4, "jepa z_pred")?, "jepa scratch")?;
    scratch_bytes = cadd(scratch_bytes, cmul(pd, 4, "jepa h_buf")?, "jepa scratch")?;
    scratch_bytes = cadd(scratch_bytes, cmul(pd, 4, "jepa h_norm")?, "jepa scratch")?;
    scratch_bytes = cadd(scratch_bytes, cmul(ph, 4, "jepa ffn_gate")?, "jepa scratch")?;
    scratch_bytes = cadd(scratch_bytes, cmul(ph, 4, "jepa ffn_up")?, "jepa scratch")?;
    scratch_bytes = cadd(scratch_bytes, cmul(av, 4, "jepa scores")?, "jepa scratch")?;
    let scratch_bytes = align_up(scratch_bytes, 64)?;
    let peak_sram_tile_bytes = cadd(cmul(pd, 12, "jepa sram")?, cmul(ph, 8, "jepa sram")?, "jepa sram")?;
    Ok(JepaLayout {
        weight_bytes,
        scratch_bytes,
        peak_sram_tile_bytes,
        encoder_weight_bytes,
        action_embed_bytes,
        predictor_weight_bytes,
        norm_bytes,
    })
}

/// FNV-1a 64 over a canonical byte string.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn layer_tag(kind: LayerKind) -> String {
    match kind {
        LayerKind::Gqa => "gqa".to_string(),
        LayerKind::GatedDeltaNet { state_dim } => format!("gdn:{state_dim}"),
    }
}

fn ffn_tag(ffn: FfnSpec) -> String {
    match ffn {
        FfnSpec::SwiGlu { hidden } => format!("swiglu:{hidden}"),
        FfnSpec::Moe { experts, active, hidden, fuse_in_sram } => {
            format!("moe:{experts}:{active}:{hidden}:{fuse_in_sram}")
        }
    }
}

fn director_canonical(ir: &SlmIr) -> String {
    let mut tag = String::new();
    if let Some(j) = &ir.jepa {
        tag.push_str(&format!(
            "|jepa={}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{:08x}:{:08x}",
            j.name,
            j.state_dim,
            j.action_vocab,
            j.predictor_layers,
            j.predictor_dim,
            j.predictor_heads,
            j.predictor_ffn.as_str(),
            j.predictor_hidden,
            j.quant.as_str(),
            j.max_k,
            j.escalate_energy.to_bits(),
            j.escalate_surprise.to_bits()
        ));
    }
    if let Some(a) = &ir.agent_runtime {
        let roles = a.roles.iter().map(|r| r.as_str()).collect::<Vec<_>>().join(",");
        let mut tools = a.allow_tools.clone();
        tools.sort();
        tag.push_str(&format!(
            "|director={}:{}:{}:{}:{}:{}:{}",
            a.name,
            a.schema_fp.as_str(),
            roles,
            a.max_steps,
            a.taint_policy.as_str(),
            tools.join(","),
            a.deny_unscoped
        ));
    }
    tag
}

/// Computes the deterministic layout for an analyzed unit.
pub fn compute(ir: &SlmIr) -> Result<ComputedLayout, String> {
    let d = ir.arch.dim as u64;
    let layers = ir.arch.layers as u64;
    let vocab = ir.arch.vocab as u64;
    let max_seq = ir.arch.max_seq as u64;
    let q = ir.arch.quant;
    let heads = ir.attention.heads as u64;
    let kv = ir.attention.kv_heads as u64;
    let hd = ir.attention.head_dim as u64;
    let schedule = ir.resolve_schedule();
    let deltanet_layers = schedule.iter().filter(|k| k.is_deltanet()).count() as u64;
    let gqa_layers = layers - deltanet_layers;
    let deltanet_state_dim = schedule
        .iter()
        .find_map(|k| match k {
            LayerKind::GatedDeltaNet { state_dim } => Some(*state_dim),
            LayerKind::Gqa => None,
        })
        .unwrap_or(0);
    let sd = deltanet_state_dim as u64;
    let ffn_hidden = ir.ffn.hidden() as u64;
    let (moe_experts, moe_active) = match ir.ffn {
        FfnSpec::Moe { experts, active, .. } => (experts, active),
        FfnSpec::SwiGlu { .. } => (0, 0),
    };

    let vocab_d = cmul(vocab, d, "embedding element count")?;
    let d_sq = cmul(d, d, "d*d element count")?;
    let kv_hd = cmul(kv, hd, "kv*head_dim element count")?;
    let d_kv_hd = cmul(d, kv_hd, "attention kv element count")?;
    let d_sd = cmul(d, sd, "deltanet element count")?;
    let d_ffn = cmul(d, ffn_hidden, "ffn element count")?;

    let embedding_bytes = quant_tensor_bytes(vocab_d, q)?;
    let lm_head_bytes = if ir.arch.tie_embeddings {
        0
    } else {
        quant_tensor_bytes(vocab_d, q)?
    };
    let gqa_per_layer = cadd(
        cmul(quant_tensor_bytes(d_sq, q)?, 2, "gqa qo weight bytes")?,
        cmul(quant_tensor_bytes(d_kv_hd, q)?, 2, "gqa kv weight bytes")?,
        "gqa per-layer weight bytes",
    )?;
    let gqa_weight_bytes = cmul(gqa_layers, gqa_per_layer, "gqa weight bytes")?;
    let deltanet_per_layer = cadd(
        cmul(quant_tensor_bytes(d_sq, q)?, 4, "deltanet proj weight bytes")?,
        cmul(quant_tensor_bytes(d_sd, q)?, 2, "deltanet gate weight bytes")?,
        "deltanet per-layer weight bytes",
    )?;
    let deltanet_weight_bytes = cmul(deltanet_layers, deltanet_per_layer, "deltanet weight bytes")?;
    let router_bytes = match ir.ffn {
        FfnSpec::Moe { experts, .. } => {
            quant_tensor_bytes(cmul(d, experts as u64, "router element count")?, q)?
        }
        FfnSpec::SwiGlu { .. } => 0,
    };
    let ffn_per_layer = match ir.ffn {
        FfnSpec::SwiGlu { .. } => cmul(quant_tensor_bytes(d_ffn, q)?, 3, "swiglu weight bytes")?,
        FfnSpec::Moe { experts, .. } => {
            let per_expert = cmul(quant_tensor_bytes(d_ffn, q)?, 3, "moe expert weight bytes")?;
            cadd(
                cmul(per_expert, experts as u64, "moe experts weight bytes")?,
                router_bytes,
                "moe layer weight bytes",
            )?
        }
    };
    let ffn_weight_bytes = cmul(layers, ffn_per_layer, "ffn weight bytes")?;
    let d_bytes = cmul(d, 4, "d f32 bytes")?;
    let norm_bytes = cadd(
        cmul(cmul(layers, 2, "norm layer count")?, d_bytes, "layer norm bytes")?,
        d_bytes,
        "norm bytes",
    )?;
    let total_weight_bytes = cadd(
        cadd(
            cadd(embedding_bytes, lm_head_bytes, "weight bytes")?,
            cadd(gqa_weight_bytes, deltanet_weight_bytes, "weight bytes")?,
            "weight bytes",
        )?,
        cadd(ffn_weight_bytes, norm_bytes, "weight bytes")?,
        "weight bytes",
    )?;

    let kv_cache_bytes = cmul(
        cmul(cmul(gqa_layers, 2, "kv cache")?, max_seq, "kv cache")?,
        cmul(kv_hd, 4, "kv cache")?,
        "kv cache",
    )?;
    let deltanet_state_bytes = cmul(
        cmul(deltanet_layers, heads, "deltanet state")?,
        cmul(cmul(sd, sd, "deltanet state")?, 4, "deltanet state")?,
        "deltanet state",
    )?;
    let state_bytes = cadd(kv_cache_bytes, deltanet_state_bytes, "state bytes")?;

    let (engram_storage_bytes, engram_ram_bytes, engram_scratch_bytes) = match &ir.engram {
        Some(e) => {
            let dim = e.dim as u64;
            let rec_bytes = cmul(dim, 4, "engram record bytes")?;
            let storage = cmul(e.entries, rec_bytes, "engram storage bytes")?;
            let ram = e.ram_budget_bytes.min(storage);
            let align = e.alignment.max(1) as u64;
            let scratch = align_up(rec_bytes.max(e.alignment as u64), align)?;
            (storage, ram, scratch)
        }
        None => (0, 0, 0),
    };
    let jepa = match ir.jepa.as_ref() {
        Some(j) => Some(jepa_layout(j)?),
        None => None,
    };
    let total_dram_bytes = cadd(
        cadd(
            cadd(total_weight_bytes, state_bytes, "dram bytes")?,
            engram_ram_bytes,
            "dram bytes",
        )?,
        jepa.as_ref().map(|j| j.weight_bytes).unwrap_or(0),
        "dram bytes",
    )?;

    let mut off = 0u64;
    let x = push(&mut off, d_bytes)?;
    let xb = push(&mut off, d_bytes)?;
    let xb2 = push(&mut off, d_bytes)?;
    let aq = push(&mut off, cmul(cmul(heads, hd, "arena q")?, 4, "arena q")?)?;
    let ak = push(&mut off, cmul(kv_hd, 4, "arena k")?)?;
    let av = push(&mut off, cmul(kv_hd, 4, "arena v")?)?;
    let att_scores = push(&mut off, cmul(max_seq, 4, "arena scores")?)?;
    let ffn_h1_bytes = cmul(ffn_hidden, 4, "arena ffn_h1")?;
    let ffn_h1 = push(&mut off, ffn_h1_bytes)?;
    let ffn_h3 = push(&mut off, cmul(ffn_h1_bytes, 2, "arena ffn_h3")?)?;
    let logits = push(&mut off, cmul(vocab, 4, "arena logits")?)?;
    let engram_scratch = push(&mut off, engram_scratch_bytes)?;
    let jepa_scratch = match &jepa {
        Some(j) => push(&mut off, j.scratch_bytes)?,
        None => align_up(off, 64)?,
    };
    let total_scratch_bytes = align_up(off, 64)?;
    let arena = ArenaOffsets {
        x,
        xb,
        xb2,
        q: aq,
        k: ak,
        v: av,
        att_scores,
        ffn_h1,
        ffn_h3,
        logits,
        engram_scratch,
        jepa_scratch,
        total_scratch_bytes,
    };

    let activation = cmul(d_bytes, 2, "sram activation")?;
    let mut peak = activation;
    for kind in &schedule {
        let candidate = match kind {
            LayerKind::GatedDeltaNet { state_dim } => {
                let s = *state_dim as u64;
                let s2 = cmul(cmul(s, s, "sram deltanet")?, 4, "sram deltanet")?;
                let s3 = cmul(cmul(s, 3, "sram deltanet")?, 4, "sram deltanet")?;
                cadd(cadd(s2, s3, "sram deltanet")?, activation, "sram deltanet")?
            }
            LayerKind::Gqa => {
                let h2 = cmul(cmul(hd, 2, "sram gqa")?, 4, "sram gqa")?;
                let d3 = cmul(d_bytes, 3, "sram gqa")?;
                cadd(cadd(h2, d3, "sram gqa")?, activation, "sram gqa")?
            }
        };
        if candidate > peak {
            peak = candidate;
        }
    }
    let ffn_pair = cmul(ffn_h1_bytes, 2, "sram ffn")?;
    if let FfnSpec::Moe { active, fuse_in_sram: true, .. } = ir.ffn {
        let per_active = cadd(d_bytes, ffn_pair, "sram moe")?;
        let moe_tile = cadd(cmul(active as u64, per_active, "sram moe")?, activation, "sram moe")?;
        if moe_tile > peak {
            peak = moe_tile;
        }
    }
    let dense_ffn_tile = cadd(ffn_pair, activation, "sram ffn")?;
    if dense_ffn_tile > peak {
        peak = dense_ffn_tile;
    }
    let peak_sram_tile_bytes = match &jepa {
        Some(j) => peak.max(j.peak_sram_tile_bytes),
        None => peak,
    };

    let schedule_tag = schedule.iter().map(|k| layer_tag(*k)).collect::<Vec<_>>().join(",");
    let mut canonical = format!(
        "r2r-slm|v1|dim={d}|layers={layers}|vocab={vocab}|max_seq={max_seq}|q={}|tie={}|heads={heads}|kv={kv}|hd={hd}|qk={}|theta={:.6}|schedule={schedule_tag}|ffn={}|engram={:?}",
        q.as_str(),
        ir.arch.tie_embeddings,
        ir.attention.qk_norm,
        ir.attention.rope_theta,
        ffn_tag(ir.ffn),
        ir.engram.as_ref().map(|e| (e.alignment, e.ram_budget_bytes, e.ngram_hashes, e.entries, e.dim)),
    );
    if ir.jepa.is_some() || ir.agent_runtime.is_some() {
        canonical.push_str(&director_canonical(ir));
    }
    let schema_fp = fnv1a64(canonical.as_bytes());

    Ok(ComputedLayout {
        embedding_bytes,
        lm_head_bytes,
        gqa_weight_bytes,
        deltanet_weight_bytes,
        ffn_weight_bytes,
        norm_bytes,
        total_weight_bytes,
        kv_cache_bytes,
        deltanet_state_bytes,
        state_bytes,
        engram_storage_bytes,
        engram_ram_bytes,
        engram_scratch_bytes,
        total_dram_bytes,
        peak_sram_tile_bytes,
        jepa,
        arena,
        arena_words: total_scratch_bytes / 4,
        layer_is_deltanet: schedule.iter().map(|k| k.is_deltanet()).collect(),
        deltanet_state_dim,
        ffn_hidden: ffn_hidden as usize,
        moe_experts,
        moe_active,
        sram_budget_bytes: ir.target.sram_budget_bytes,
        dram_budget_bytes: ir.target.dram_budget_bytes,
        schema_fp,
        resolved_layers: schedule,
    })
}
