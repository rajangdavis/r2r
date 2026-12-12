use r2r_core::{CompileError, Domain};
use r2r_slm::ir::FfnSpec;
use r2r_slm::{compile, reflect::build_reflection, SlmDomain};

const DENSE: &str = r#"slm "dense", version: "0.1.0" do
  target chip: :cpu_scalar
  arch dim: 64, layers: 2, vocab: 128, max_seq: 32, quant: :q8_0_f16, tie_embeddings: true
  attention heads: 4, kv_heads: 2, head_dim: 16, qk_norm: true, rope_theta: 10000.0
  ffn :swiglu, hidden: 128
  decoding grammar: :gbnf, vocab_mask: true
  law :sram_fits_fused_moe
  law :dram_fits_budget
end
"#;

const HYBRID: &str = r#"slm "hybrid", version: "0.1.0" do
  target chip: :apple_m4_max, sram_budget: 8.mb, dram_budget: 6.gb
  backbone dim: 64, layers: 4, vocab: 256, max_seq: 32, quant: :q4_0_f16, tie_embeddings: false do
    attention heads: 4, kv_heads: 2, head_dim: 16, qk_norm: true, rope_theta: 10000.0
    hybrid_schedule [
      { every: 4, kind: :gqa },
      { otherwise: :gated_deltanet, state_dim: 16 }
    ]
    moe_ffn experts: 4, active: 2, hidden: 128, fuse_in_sram: true
  end
  engram_table :facts do
    backing :direct_io, alignment: 4096, ram_budget: 0
    ngram_hashes 4
    entries 65536
    dim 256
    prefetch_ahead 2
    pin_schema_fp true
  end
  decoding grammar: :gbnf, vocab_mask: true
  law :sram_fits_fused_moe
  law :dram_fits_budget
  law :zero_dram_engram_residency
  law :kernel_matches_scalar_ref, tol: 1e-3
end
"#;

fn code(err: &CompileError) -> &str {
    err.diagnostics[0].code.as_deref().unwrap_or("")
}

fn expect_code(src: &str, want: &str) {
    let err = compile("bad.slm", src).expect_err("expected a compile error");
    assert_eq!(code(&err), want, "message: {}", err.diagnostics[0].message);
}

#[test]
fn dense_compiles_and_reflects() {
    let ir = compile("dense.slm", DENSE).expect("dense spec should compile");
    assert_eq!(ir.name, "dense");
    assert_eq!(ir.version, "0.1.0");
    assert_eq!(ir.arch.dim, 64);
    assert_eq!(ir.arch.layers, 2);
    assert!(matches!(ir.ffn, FfnSpec::SwiGlu { hidden: 128 }));
    assert_eq!(ir.schedule.len(), 2);
    assert!(ir.schedule.iter().all(|k| !k.is_deltanet()));
    let layout = ir.layout.as_ref().expect("layout computed");
    assert!(layout.peak_sram_tile_bytes > 0);
    assert!(layout.total_dram_bytes > layout.total_weight_bytes);
    let four_layer = compile("dense4.slm", &DENSE.replace("layers: 2", "layers: 4")).expect("4-layer");
    assert_eq!(four_layer.layout.as_ref().unwrap().ffn_weight_bytes, layout.ffn_weight_bytes * 2);

    let table = build_reflection(&ir);
    assert_eq!(table.compiler, "r2r-slm");
    assert_eq!(table.domain, "ai");
    assert_eq!(table.root_keyword, "slm");
    assert_eq!(table.unit_name, "dense");
    assert!(table.pure_dsl);
    let budget = table.resource_budget.as_ref().expect("budget present");
    assert_eq!(budget.sram_budget_bytes, None);
    assert_eq!(budget.dram_budget_bytes, None);
    assert_eq!(table.laws.len(), 2);
    assert!(table.schema_fp.starts_with("r2r1:"));
}

#[test]
fn hybrid_compiles_with_hybrid_schedule_and_engram() {
    let ir = compile("hybrid.slm", HYBRID).expect("hybrid spec should compile");
    assert_eq!(ir.arch.layers, 4);
    assert_eq!(ir.schedule.len(), 4);
    assert_eq!(ir.schedule[3], r2r_slm::ir::LayerKind::Gqa);
    for k in &ir.schedule[..3] {
        assert_eq!(*k, r2r_slm::ir::LayerKind::GatedDeltaNet { state_dim: 16 });
    }
    let engram = ir.engram.as_ref().expect("engram table");
    assert_eq!(engram.dim, 256);
    assert_eq!(engram.entries, 65536);
    assert_eq!(engram.alignment, 4096);
    let layout = ir.layout.as_ref().expect("layout computed");
    assert_eq!(layout.deltanet_state_dim, 16);
    assert_eq!(layout.engram_storage_bytes, 65536 * 256 * 4);
    assert_eq!(layout.engram_ram_bytes, 0);
    assert_eq!(layout.peak_sram_tile_bytes < 8 * 1024 * 1024, true);

    let table = build_reflection(&ir);
    let budget = table.resource_budget.as_ref().expect("budget present");
    assert_eq!(budget.sram_budget_bytes, Some(8 * 1024 * 1024));
    assert_eq!(budget.dram_budget_bytes, Some(6 * 1024 * 1024 * 1024));
    assert!(table.types.iter().any(|t| t.name == "EngramTable"));
    assert!(table.types.iter().any(|t| t.name == "LayerSchedule"));
}

#[test]
fn schema_fp_is_sensitive_to_changes() {
    let a = compile("dense.slm", DENSE).expect("compile a");
    let changed = DENSE.replace("vocab: 128", "vocab: 256");
    let b = compile("dense.slm", &changed).expect("compile b");
    let fa = a.layout.as_ref().unwrap().schema_fp;
    let fb = b.layout.as_ref().unwrap().schema_fp;
    assert_ne!(fa, fb);
    assert_eq!(a.layout.as_ref().unwrap().schema_fp, fa);
}

#[test]
fn gbnf_recognizes_slm_and_validates() {
    let grammar = r2r_core::gbnf::emit_core_gbnf(Some("slm"));
    assert!(grammar.contains("slm"));
    let valid = r2r_core::gbnf::validate_gbnf_syntax(&grammar);
    assert!(valid.is_ok(), "grammar invalid: {:?}", valid.err());
    let ir = compile("dense.slm", DENSE).expect("compile");
    let table = build_reflection(&ir);
    let specialized = r2r_core::gbnf::emit_reflection_gbnf(&table);
    assert!(r2r_core::gbnf::validate_gbnf_syntax(&specialized).is_ok());
    assert_eq!(SlmDomain.domain(), "ai");
}

#[test]
fn fails_closed_on_memory_budgets() {
    let sram = HYBRID.replace("sram_budget: 8.mb", "sram_budget: 1.kb");
    expect_code(&sram, "E-MODEL-SRAM-SPILL");
    let dram = DENSE.replace("target chip: :cpu_scalar", "target chip: :cpu_scalar, dram_budget: 1.kb");
    expect_code(&dram, "E-MODEL-DRAM-BUDGET");
    let engram_ram = HYBRID.replace("ram_budget: 0", "ram_budget: 4096");
    expect_code(&engram_ram, "E-MODEL-ENGRAM-RAM");
}

#[test]
fn fails_closed_on_shape_and_quant() {
    let bad_heads = DENSE.replace("kv_heads: 2", "kv_heads: 3");
    expect_code(&bad_heads, "E-MODEL-SHAPE");
    let odd_dim = DENSE.replace("head_dim: 16", "head_dim: 15");
    expect_code(&odd_dim, "E-MODEL-SHAPE");
    let bad_quant = DENSE
        .replace("dim: 64", "dim: 48")
        .replace("heads: 4", "heads: 3")
        .replace("kv_heads: 2", "kv_heads: 3");
    expect_code(&bad_quant, "E-MODEL-QUANT");
    let active = HYBRID.replace("active: 2", "active: 5");
    expect_code(&active, "E-MODEL-SHAPE");
    let theta = DENSE.replace("rope_theta: 10000.0", "rope_theta: 0.0");
    expect_code(&theta, "E-MODEL-SHAPE");
}

#[test]
fn fails_closed_on_identifiers_and_laws() {
    let keyword = DENSE.replace("slm \"dense\"", "slm :fn");
    expect_code(&keyword, "E-MODEL-IDENT");
    let dup = DENSE.replace("  law :dram_fits_budget\nend", "  law :dram_fits_budget\n  law :dram_fits_budget\nend");
    expect_code(&dup, "E-MODEL-IDENT");
    let unknown_law = DENSE.replace("law :sram_fits_fused_moe", "law :bogus");
    expect_code(&unknown_law, "E-MODEL-LAW");
    let tol = DENSE.replace("law :dram_fits_budget", "law :kernel_matches_scalar_ref, tol: 0.0");
    expect_code(&tol, "E-MODEL-LAW");
}

#[test]
fn fails_closed_on_syntax_and_unknowns() {
    expect_code("slm \"x\"", "E-MODEL-SYNTAX");
    let unknown = DENSE.replace("decoding", "banana");
    expect_code(&unknown, "E-MODEL-UNKNOWN");
    let chip = DENSE.replace("chip: :cpu_scalar", "chip: :quantum");
    expect_code(&chip, "E-MODEL-UNKNOWN");
    let dup_directive = format!("{}{}", DENSE, "slm \"other\" do\nend\n");
    expect_code(&dup_directive, "E-MODEL-SYNTAX");
    let empty = "slm \"empty\" do\n  target chip: :cpu_scalar\nend\n";
    expect_code(empty, "E-MODEL-SHAPE");
}
