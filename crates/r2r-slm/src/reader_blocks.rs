use crate::ir::{
    ArchSpec, AttentionSpec, DecodingSpec, EngramBacking, EngramSpec, FfnSpec, GrammarMode,
    HybridRule, LayerKind, ModelLawKind, ModelLawSpec, QuantFormat, SlmIr, TargetChip,
};
use crate::reader::{allow_kw, bad, no_block};
use r2r_core::prism_util::{
    as_bool, as_f64, as_i64, as_symbol_or_string, block_children, DslCall, ParsedFile,
};
use r2r_core::CompileError;
use std::collections::BTreeSet;

fn sym(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    idx: usize,
    what: &str,
) -> Result<String, CompileError> {
    let node = c.pos.get(idx).ok_or_else(|| {
        bad(p, &c.loc, "E-MODEL-SYNTAX", format!("'{}' requires {what}", c.name))
    })?;
    as_symbol_or_string(node).ok_or_else(|| {
        bad(p, &node.location(), "E-MODEL-SYNTAX", format!("{what} must be a symbol or string"))
    })
}

fn num_u64(
    p: &ParsedFile<'_>,
    node: &ruby_prism::Node<'_>,
    code: &str,
    what: &str,
) -> Result<u64, CompileError> {
    match as_i64(node) {
        Some(v) if v >= 0 => Ok(v as u64),
        Some(_) => Err(bad(p, &node.location(), code, format!("{what} must be non-negative"))),
        None => Err(bad(p, &node.location(), code, format!("{what} must be an integer"))),
    }
}

fn size_bytes(
    p: &ParsedFile<'_>,
    node: &ruby_prism::Node<'_>,
    code: &str,
    what: &str,
) -> Result<u64, CompileError> {
    if let Some(v) = as_i64(node) {
        if v < 0 {
            return Err(bad(p, &node.location(), code, format!("{what} must be non-negative")));
        }
        return Ok(v as u64);
    }
    if let Some(call) = node.as_call_node() {
        if call.arguments().is_none() && call.block().is_none() {
            if let Some(recv) = call.receiver() {
                let base = size_bytes(p, &recv, code, what)?;
                let name = call.name().as_slice();
                let mult = if name == b"b" || name == b"bytes" {
                    1u64
                } else if name == b"kb" || name == b"kb_threadgroup" {
                    1024
                } else if name == b"mb" {
                    1024 * 1024
                } else if name == b"gb" {
                    1024 * 1024 * 1024
                } else {
                    0
                };
                if mult != 0 {
                    return base
                        .checked_mul(mult)
                        .ok_or_else(|| bad(p, &node.location(), code, format!("{what} overflows u64")));
                }
            }
        }
    }
    Err(bad(
        p,
        &node.location(),
        code,
        format!("{what} must be an integer or a size call such as 8.mb"),
    ))
}

fn opt_u64(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    key: &str,
    code: &str,
) -> Result<Option<u64>, CompileError> {
    c.kw_get(key)
        .map(|n| size_bytes(p, n, code, key))
        .transpose()
}

fn opt_usize(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    key: &str,
    code: &str,
) -> Result<Option<usize>, CompileError> {
    c.kw_get(key)
        .map(|n| num_u64(p, n, code, key).map(|v| v as usize))
        .transpose()
}

fn opt_f32(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    key: &str,
    code: &str,
) -> Result<Option<f32>, CompileError> {
    c.kw_get(key)
        .map(|n| {
            as_f64(n)
                .map(|v| v as f32)
                .ok_or_else(|| bad(p, &n.location(), code, format!("{key} must be a number")))
        })
        .transpose()
}

fn opt_bool(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    key: &str,
    code: &str,
) -> Result<Option<bool>, CompileError> {
    c.kw_get(key)
        .map(|n| {
            as_bool(n).ok_or_else(|| bad(p, &n.location(), code, format!("{key} must be true or false")))
        })
        .transpose()
}

fn opt_sym(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    key: &str,
    code: &str,
) -> Result<Option<String>, CompileError> {
    c.kw_get(key)
        .map(|n| {
            as_symbol_or_string(n)
                .ok_or_else(|| bad(p, &n.location(), code, format!("{key} must be a symbol")))
        })
        .transpose()
}

fn parse_quant(p: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Result<QuantFormat, CompileError> {
    let s = as_symbol_or_string(node).ok_or_else(|| {
        bad(p, &node.location(), "E-MODEL-SYNTAX", "quant must be a symbol")
    })?;
    QuantFormat::from_name(&s).ok_or_else(|| {
        bad(p, &node.location(), "E-MODEL-UNKNOWN", format!("unknown quant format '{s}'"))
    })
}

fn parse_layer_kind(
    p: &ParsedFile<'_>,
    node: &ruby_prism::Node<'_>,
) -> Result<LayerKind, CompileError> {
    let s = as_symbol_or_string(node).ok_or_else(|| {
        bad(p, &node.location(), "E-MODEL-SYNTAX", "layer kind must be a symbol")
    })?;
    match s.as_str() {
        "gqa" => Ok(LayerKind::Gqa),
        "gated_deltanet" => Ok(LayerKind::GatedDeltaNet { state_dim: 0 }),
        _ => Err(bad(
            p,
            &node.location(),
            "E-MODEL-UNKNOWN",
            format!("unknown layer kind '{s}'"),
        )),
    }
}

/// Parses the target directive.
pub fn parse_target(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut SlmIr) -> Result<(), CompileError> {
    allow_kw(p, c, "E-MODEL-UNKNOWN", &["chip", "sram_budget", "dram_budget"])?;
    no_block(p, c)?;
    if !c.pos.is_empty() {
        return Err(bad(p, &c.loc, "E-MODEL-SYNTAX", "target accepts keyword arguments only"));
    }
    let chip_node = c
        .kw_get("chip")
        .ok_or_else(|| bad(p, &c.loc, "E-MODEL-SYNTAX", "target requires chip:"))?;
    let chip_s = as_symbol_or_string(chip_node).ok_or_else(|| {
        bad(p, &chip_node.location(), "E-MODEL-SYNTAX", "chip: must be a symbol")
    })?;
    let chip = TargetChip::from_name(&chip_s).ok_or_else(|| {
        bad(p, &chip_node.location(), "E-MODEL-UNKNOWN", format!("unknown chip '{chip_s}'"))
    })?;
    ir.target.chip = chip;
    if let Some(n) = c.kw_get("sram_budget") {
        ir.target.sram_budget_bytes = Some(size_bytes(p, n, "E-MODEL-SYNTAX", "sram_budget")?);
    }
    if let Some(n) = c.kw_get("dram_budget") {
        ir.target.dram_budget_bytes = Some(size_bytes(p, n, "E-MODEL-SYNTAX", "dram_budget")?);
    }
    Ok(())
}

/// Parses arch (or its backbone alias), including its optional nested block.
pub fn parse_arch(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut SlmIr) -> Result<(), CompileError> {
    allow_kw(
        p,
        c,
        "E-MODEL-UNKNOWN",
        &["dim", "layers", "vocab", "max_seq", "quant", "tie_embeddings"],
    )?;
    if !c.pos.is_empty() {
        return Err(bad(p, &c.loc, "E-MODEL-SYNTAX", "arch accepts keyword arguments only"));
    }
    let mut arch = ArchSpec {
        dim: ir.arch.dim,
        layers: ir.arch.layers,
        vocab: ir.arch.vocab,
        max_seq: ir.arch.max_seq,
        quant: ir.arch.quant,
        tie_embeddings: ir.arch.tie_embeddings,
    };
    if let Some(v) = opt_usize(p, c, "dim", "E-MODEL-SYNTAX")? {
        arch.dim = v;
    }
    if let Some(v) = opt_usize(p, c, "layers", "E-MODEL-SYNTAX")? {
        arch.layers = v;
    }
    if let Some(v) = opt_usize(p, c, "vocab", "E-MODEL-SYNTAX")? {
        arch.vocab = v;
    }
    if let Some(v) = opt_usize(p, c, "max_seq", "E-MODEL-SYNTAX")? {
        arch.max_seq = v;
    }
    if let Some(n) = c.kw_get("quant") {
        arch.quant = parse_quant(p, n)?;
    }
    if let Some(v) = opt_bool(p, c, "tie_embeddings", "E-MODEL-SYNTAX")? {
        arch.tie_embeddings = v;
    }
    ir.arch = arch;
    if let Some(blk) = &c.block {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for child in block_children(blk, &p.index, &p.path, p.source)? {
            if !seen.insert(child.name.clone()) {
                return Err(bad(
                    p,
                    &child.loc,
                    "E-MODEL-DUPLICATE",
                    format!("duplicate directive '{}'", child.name),
                ));
            }
            match child.name.as_str() {
                "attention" => parse_attention(p, &child, ir)?,
                "hybrid_schedule" => parse_schedule(p, &child, ir)?,
                "ffn" => parse_ffn(p, &child, ir)?,
                "moe_ffn" => parse_moe(p, &child, ir)?,
                other => {
                    return Err(bad(
                        p,
                        &child.loc,
                        "E-MODEL-UNKNOWN",
                        format!("unknown arch directive '{other}'"),
                    ))
                }
            }
        }
    }
    Ok(())
}

/// Parses the attention directive.
pub fn parse_attention(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    ir: &mut SlmIr,
) -> Result<(), CompileError> {
    allow_kw(
        p,
        c,
        "E-MODEL-UNKNOWN",
        &["heads", "kv_heads", "head_dim", "qk_norm", "rope_theta"],
    )?;
    no_block(p, c)?;
    if !c.pos.is_empty() {
        return Err(bad(p, &c.loc, "E-MODEL-SYNTAX", "attention accepts keyword arguments only"));
    }
    let mut spec = AttentionSpec {
        heads: ir.attention.heads,
        kv_heads: ir.attention.kv_heads,
        head_dim: ir.attention.head_dim,
        qk_norm: ir.attention.qk_norm,
        rope_theta: ir.attention.rope_theta,
    };
    if let Some(v) = opt_usize(p, c, "heads", "E-MODEL-SYNTAX")? {
        spec.heads = v;
    }
    if let Some(v) = opt_usize(p, c, "kv_heads", "E-MODEL-SYNTAX")? {
        spec.kv_heads = v;
    }
    if let Some(v) = opt_usize(p, c, "head_dim", "E-MODEL-SYNTAX")? {
        spec.head_dim = v;
    }
    if let Some(v) = opt_bool(p, c, "qk_norm", "E-MODEL-SYNTAX")? {
        spec.qk_norm = v;
    }
    if let Some(v) = opt_f32(p, c, "rope_theta", "E-MODEL-SYNTAX")? {
        spec.rope_theta = v;
    }
    ir.attention = spec;
    Ok(())
}

/// Parses the hybrid_schedule array of rule hashes.
pub fn parse_schedule(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    ir: &mut SlmIr,
) -> Result<(), CompileError> {
    no_block(p, c)?;
    if c.pos.len() != 1 {
        return Err(bad(
            p,
            &c.loc,
            "E-MODEL-SYNTAX",
            "hybrid_schedule expects one array of rule hashes",
        ));
    }
    let node = &c.pos[0];
    let arr = node.as_array_node().ok_or_else(|| {
        bad(p, &node.location(), "E-MODEL-SYNTAX", "hybrid_schedule expects an array of hashes")
    })?;
    let mut rules = Vec::new();
    for elem in arr.elements().iter() {
        let hash = elem.as_hash_node().ok_or_else(|| {
            bad(p, &elem.location(), "E-MODEL-SYNTAX", "each hybrid rule must be a hash")
        })?;
        let mut every: Option<usize> = None;
        let mut otherwise: Option<LayerKind> = None;
        let mut kind: Option<LayerKind> = None;
        let mut state_dim: Option<usize> = None;
        for entry in hash.elements().iter() {
            let assoc = entry.as_assoc_node().ok_or_else(|| {
                bad(p, &entry.location(), "E-MODEL-SYNTAX", "rule entries must be key: value")
            })?;
            let key = as_symbol_or_string(&assoc.key()).ok_or_else(|| {
                bad(p, &assoc.key().location(), "E-MODEL-SYNTAX", "rule keys must be symbols")
            })?;
            let value = assoc.value();
            match key.as_str() {
                "every" => every = Some(num_u64(p, &value, "E-MODEL-SYNTAX", "every")? as usize),
                "otherwise" => otherwise = Some(parse_layer_kind(p, &value)?),
                "kind" => kind = Some(parse_layer_kind(p, &value)?),
                "state_dim" => {
                    state_dim = Some(num_u64(p, &value, "E-MODEL-SYNTAX", "state_dim")? as usize)
                }
                other => {
                    return Err(bad(
                        p,
                        &assoc.key().location(),
                        "E-MODEL-UNKNOWN",
                        format!("unknown schedule key '{other}'"),
                    ))
                }
            }
        }
        let with_state = |base: LayerKind| match state_dim {
            Some(sd) => LayerKind::GatedDeltaNet { state_dim: sd },
            None => base,
        };
        match (every, otherwise) {
            (Some(n), None) => {
                if n == 0 {
                    return Err(bad(p, &elem.location(), "E-MODEL-SYNTAX", "every must be >= 1"));
                }
                rules.push(HybridRule::Every { n, kind: with_state(kind.unwrap_or(LayerKind::Gqa)) });
            }
            (None, Some(o)) => rules.push(HybridRule::Otherwise(with_state(o))),
            _ => {
                return Err(bad(
                    p,
                    &elem.location(),
                    "E-MODEL-SYNTAX",
                    "a hybrid rule needs exactly one of every: or otherwise:",
                ))
            }
        }
    }
    ir.rules = rules;
    Ok(())
}

/// Parses the dense ffn directive.
pub fn parse_ffn(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut SlmIr) -> Result<(), CompileError> {
    allow_kw(p, c, "E-MODEL-UNKNOWN", &["hidden"])?;
    no_block(p, c)?;
    let kind = sym(p, c, 0, "an ffn kind")?;
    if kind != "swiglu" {
        return Err(bad(
            p,
            &c.loc,
            "E-MODEL-UNKNOWN",
            format!("unknown ffn kind '{kind}'"),
        ));
    }
    let hidden = opt_usize(p, c, "hidden", "E-MODEL-SYNTAX")?.unwrap_or(0);
    ir.ffn = FfnSpec::SwiGlu { hidden };
    Ok(())
}

/// Parses the moe_ffn directive.
pub fn parse_moe(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut SlmIr) -> Result<(), CompileError> {
    allow_kw(
        p,
        c,
        "E-MODEL-UNKNOWN",
        &["experts", "active", "hidden", "fuse_in_sram"],
    )?;
    no_block(p, c)?;
    if !c.pos.is_empty() {
        return Err(bad(p, &c.loc, "E-MODEL-SYNTAX", "moe_ffn accepts keyword arguments only"));
    }
    let experts = opt_usize(p, c, "experts", "E-MODEL-SYNTAX")?.unwrap_or(0);
    let active = opt_usize(p, c, "active", "E-MODEL-SYNTAX")?.unwrap_or(0);
    let hidden = opt_usize(p, c, "hidden", "E-MODEL-SYNTAX")?.unwrap_or(0);
    let fuse_in_sram = opt_bool(p, c, "fuse_in_sram", "E-MODEL-SYNTAX")?.unwrap_or(false);
    ir.ffn = FfnSpec::Moe { experts, active, hidden, fuse_in_sram };
    Ok(())
}

/// Parses the decoding directive.
pub fn parse_decoding(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    ir: &mut SlmIr,
) -> Result<(), CompileError> {
    allow_kw(p, c, "E-MODEL-UNKNOWN", &["grammar", "vocab_mask"])?;
    no_block(p, c)?;
    if !c.pos.is_empty() {
        return Err(bad(p, &c.loc, "E-MODEL-SYNTAX", "decoding accepts keyword arguments only"));
    }
    let grammar = match opt_sym(p, c, "grammar", "E-MODEL-SYNTAX")? {
        None => ir.decoding.grammar,
        Some(s) => match s.as_str() {
            "none" => GrammarMode::None,
            "gbnf" => GrammarMode::Gbnf,
            other => {
                return Err(bad(
                    p,
                    &c.loc,
                    "E-MODEL-UNKNOWN",
                    format!("unknown grammar mode '{other}'"),
                ))
            }
        },
    };
    let vocab_mask = opt_bool(p, c, "vocab_mask", "E-MODEL-SYNTAX")?.unwrap_or(ir.decoding.vocab_mask);
    ir.decoding = DecodingSpec { grammar, vocab_mask };
    Ok(())
}

/// Parses the engram_table directive and its block.
pub fn parse_engram(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    ir: &mut SlmIr,
) -> Result<(), CompileError> {
    if c.pos.len() > 1 {
        return Err(bad(p, &c.loc, "E-MODEL-SYNTAX", "engram_table expects a single name"));
    }
    if !c.kw.is_empty() {
        return Err(bad(p, &c.loc, "E-MODEL-UNKNOWN", "engram_table accepts no keyword options"));
    }
    let name = if c.pos.is_empty() {
        "engram".to_string()
    } else {
        as_symbol_or_string(&c.pos[0]).ok_or_else(|| {
            bad(p, &c.pos[0].location(), "E-MODEL-SYNTAX", "engram_table name must be a symbol or string")
        })?
    };
    let blk = c.block.as_ref().ok_or_else(|| {
        bad(p, &c.loc, "E-MODEL-SYNTAX", "engram_table requires a do ... end block")
    })?;
    let mut backing: Option<EngramBacking> = None;
    let mut alignment = 0usize;
    let mut ram_budget = 0u64;
    let mut ngram_hashes = 0usize;
    let mut entries = 0u64;
    let mut dim = 0usize;
    let mut prefetch_ahead = 0usize;
    let mut pin_schema_fp = false;
    for child in block_children(blk, &p.index, &p.path, p.source)? {
        match child.name.as_str() {
            "backing" => {
                allow_kw(p, &child, "E-MODEL-UNKNOWN", &["alignment", "ram_budget"])?;
                no_block(p, &child)?;
                let s = sym(p, &child, 0, "a backing kind")?;
                backing = Some(match s.as_str() {
                    "direct_io" => EngramBacking::DirectIo,
                    other => {
                        return Err(bad(
                            p,
                            &child.loc,
                            "E-MODEL-UNKNOWN",
                            format!("unknown engram backing '{other}'"),
                        ))
                    }
                });
                if let Some(v) = opt_usize(p, &child, "alignment", "E-MODEL-SYNTAX")? {
                    alignment = v;
                }
                if let Some(v) = opt_u64(p, &child, "ram_budget", "E-MODEL-SYNTAX")? {
                    ram_budget = v;
                }
            }
            "alignment" | "ram_budget" | "ngram_hashes" | "entries" | "dim"
            | "prefetch_ahead" | "pin_schema_fp" => {
                no_block(p, &child)?;
                if child.pos.len() != 1 {
                    return Err(bad(
                        p,
                        &child.loc,
                        "E-MODEL-SYNTAX",
                        format!("'{}' expects one value", child.name),
                    ));
                }
                let node = &child.pos[0];
                match child.name.as_str() {
                    "alignment" => alignment = num_u64(p, node, "E-MODEL-SYNTAX", "alignment")? as usize,
                    "ram_budget" => ram_budget = size_bytes(p, node, "E-MODEL-SYNTAX", "ram_budget")?,
                    "ngram_hashes" => {
                        ngram_hashes = num_u64(p, node, "E-MODEL-SYNTAX", "ngram_hashes")? as usize
                    }
                    "entries" => entries = num_u64(p, node, "E-MODEL-SYNTAX", "entries")?,
                    "dim" => dim = num_u64(p, node, "E-MODEL-SYNTAX", "dim")? as usize,
                    "prefetch_ahead" => {
                        prefetch_ahead = num_u64(p, node, "E-MODEL-SYNTAX", "prefetch_ahead")? as usize
                    }
                    _ => {
                        pin_schema_fp = as_bool(node).ok_or_else(|| {
                            bad(p, &node.location(), "E-MODEL-SYNTAX", "pin_schema_fp must be true or false")
                        })?
                    }
                }
            }
            other => {
                return Err(bad(
                    p,
                    &child.loc,
                    "E-MODEL-UNKNOWN",
                    format!("unknown engram directive '{other}'"),
                ))
            }
        }
    }
    let backing = backing.ok_or_else(|| {
        bad(p, &c.loc, "E-MODEL-SYNTAX", "engram_table requires backing :direct_io")
    })?;
    ir.engram = Some(EngramSpec {
        name,
        backing,
        alignment,
        ram_budget_bytes: ram_budget,
        ngram_hashes,
        entries,
        dim,
        prefetch_ahead,
        pin_schema_fp,
    });
    Ok(())
}

/// Parses the law directive.
pub fn parse_law(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut SlmIr) -> Result<(), CompileError> {
    allow_kw(p, c, "E-MODEL-UNKNOWN", &["tol"])?;
    no_block(p, c)?;
    let name = sym(p, c, 0, "a law name")?;
    let tol = opt_f32(p, c, "tol", "E-MODEL-SYNTAX")?.map(|v| v as f64);
    let kind = match name.as_str() {
        "sram_fits_fused_moe" => ModelLawKind::SramFitsFusedMoe,
        "dram_fits_budget" => ModelLawKind::DramFitsBudget,
        "zero_dram_engram_residency" => ModelLawKind::ZeroDramEngramResidency,
        "kernel_matches_scalar_ref" => ModelLawKind::KernelMatchesScalarRef {
            tol: tol.unwrap_or(1e-3),
        },
        other => crate::reader_director::parse_director_law_kind(other).unwrap_or(ModelLawKind::Unknown { name: other.to_string() }),
    };
    ir.laws.push(ModelLawSpec { kind, line: c.loc.start_line() as usize });
    Ok(())
}
