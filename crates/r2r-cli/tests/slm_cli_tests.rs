use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const TINY: &str = r#"# frozen_string_literal: true

slm "tiny_lm", version: "0.1.0" do
  target chip: :cpu_scalar, sram_budget: 8.mb, dram_budget: 6.gb
  arch dim: 64, layers: 2, vocab: 128, max_seq: 32, quant: :q8_0_f16, tie_embeddings: true do
    attention heads: 4, kv_heads: 2, head_dim: 16, qk_norm: true, rope_theta: 10000.0
    ffn :swiglu, hidden: 128
  end
  engram_table :facts do
    backing :direct_io, alignment: 4096, ram_budget: 0
    ngram_hashes 4
    entries 1024
    dim 64
    prefetch_ahead 2
    pin_schema_fp true
  end
  decoding grammar: :gbnf, vocab_mask: true
  law :dram_fits_budget
end
"#;

const CLI_SRC: &str = r#"# frozen_string_literal: true

cli "lm_rig", version: "0.1.0", about: "SLM rig CLI" do
  command :status, about: "Show rig status" do
    run do
      "ok"
    end
  end
end
"#;

fn r2r_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r")
}

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base
        .join("r2r-cli-slm-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

fn run_r2r(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(r2r_bin())
        .args(args)
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .output()
        .unwrap_or_else(|e| panic!("failed to run r2r {:?}: {e}", args));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn write_spec(dir: &Path, name: &str, src: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, src).expect("write spec");
    path
}

#[test]
fn slm_new_starter_checks_and_emits_native_crate() {
    let dir = temp_dir("slm-new");
    let dir_s = dir.to_str().unwrap();

    for (alias, unit) in [
        ("slm", "starter_lm"),
        ("r2r-slm", "alias_crate"),
        ("model_dsl", "alias_dsl"),
    ] {
        let (code, out, err) = run_r2r(&["new", alias, unit, "-o", dir_s]);
        assert_eq!(code, 0, "new {alias} failed: stderr={err}");
        let spec = dir.join(format!("{unit}.rbst"));
        assert!(spec.is_file(), "expected {}", spec.display());
        assert!(out.contains(&format!("{unit}.rbst")), "out={out}");

        let (chk_code, chk_out, chk_err) = run_r2r(&["check", spec.to_str().unwrap(), "--pure"]);
        assert_eq!(chk_code, 0, "check {alias} --pure failed: stderr={chk_err}");
        assert!(chk_out.contains("r2r-slm"), "chk_out={chk_out}");
        assert!(chk_out.contains("fp=r2r1:"), "chk_out={chk_out}");

        let out_dir = dir.join(format!("{unit}_emitted"));
        let (b_code, b_out, b_err) = run_r2r(&[
            "build",
            spec.to_str().unwrap(),
            "--emit-only",
            "-o",
            out_dir.to_str().unwrap(),
        ]);
        assert_eq!(b_code, 0, "build {alias} --emit-only failed: stderr={b_err}");
        assert!(b_out.contains("emitted"), "out={b_out}");

        for expected in [
            "Cargo.toml",
            "src/lib.rs",
            "src/layout.rs",
            "src/quant.rs",
            "src/kernels.rs",
            "src/engram.rs",
            "src/format.rs",
            "src/grammar.rs",
            "weight_manifest.json",
        ] {
            assert!(
                out_dir.join(expected).is_file(),
                "missing emitted file {expected} for {alias}"
            );
        }

        let manifest: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(out_dir.join("r2r-manifest.json")).expect("read manifest"),
        )
        .expect("valid r2r-manifest.json");
        assert_eq!(manifest["compiler"], "r2r-slm");
        assert_eq!(manifest["domain"], "ai");
        assert_eq!(manifest["root_keyword"], "slm");
    }
}

#[test]
fn slm_inspect_emits_reflection_table_with_sram_and_dram_budgets() {
    let dir = temp_dir("slm-inspect");
    let spec = write_spec(&dir, "tiny_lm.rbst", TINY);

    let (code, out, err) = run_r2r(&["inspect", spec.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code, 0, "inspect failed: stderr={err}");
    let refl: serde_json::Value = serde_json::from_str(&out).expect("valid inspect json");
    assert_eq!(refl["compiler"], "r2r-slm");
    assert_eq!(refl["domain"], "ai");
    assert_eq!(refl["root_keyword"], "slm");
    assert_eq!(refl["unit_name"], "tiny_lm");
    assert_eq!(refl["pure_dsl"], true);
    assert_eq!(
        refl["resource_budget"]["sram_budget_bytes"].as_u64(),
        Some(8 * 1024 * 1024)
    );
    assert_eq!(
        refl["resource_budget"]["dram_budget_bytes"].as_u64(),
        Some(6 * 1024 * 1024 * 1024)
    );
}

#[test]
fn slm_grammar_emits_valid_gbnf_rooted_at_slm() {
    let dir = temp_dir("slm-grammar");
    let spec = write_spec(&dir, "tiny_lm.rbst", TINY);

    let (code, out, err) = run_r2r(&["grammar", spec.to_str().unwrap()]);
    assert_eq!(code, 0, "grammar failed: stderr={err}");
    assert!(out.contains("root-keyword"), "out={out}");
    assert!(out.contains("\"slm\""), "out={out}");
    assert!(!out.trim().is_empty());
}

#[test]
fn slm_and_rmcp_both_appear_in_doctor_ai_domain() {
    let (code, out, err) = run_r2r(&["doctor", "--format", "json"]);
    assert_eq!(code, 0, "doctor failed: stderr={err}");
    let doc: serde_json::Value = serde_json::from_str(&out).expect("valid doctor json");
    let domains = doc["domains"].as_array().expect("domains array");

    for gem in ["rmcp_dsl", "r2r-slm"] {
        let entry = domains
            .iter()
            .find(|d| d["gem"] == gem)
            .unwrap_or_else(|| panic!("{gem} missing from doctor json: {out}"));
        assert_eq!(entry["domain"], "ai", "gem {gem}");
        assert_eq!(entry["engine"], "native", "gem {gem}");
    }
}


const DEMO_DRIVER: &str = r#"#![allow(dead_code, unused_imports)]
mod slm_core;
mod slm_core_direct;

use slm_core::engine::ModelWeights;
use slm_core::format::{encode_f32_model, expected_f32_model_bytes, ModelHeader};
use slm_core_direct::SlmCoreCap;

fn demo_flat() -> Vec<f32> {
    let total = ModelWeights::flat_f32_len();
    let dim = slm_core::DIM;
    let mut flat = vec![0.0f32; total];
    let scales = [
        (0usize, 2.0f32),
        (1, 1.0),
        (2, 1.3),
        (3, 1.5),
        (4, 1.05),
        (5, 1.5),
        (7, 1.0),
        (8, 1.0),
        (31, 4.0),
    ];
    for (row, scale) in scales {
        flat[row * dim] = scale;
    }
    for w in flat[total - dim..].iter_mut() {
        *w = 1.0;
    }
    flat
}

#[test]
fn demo_direct_infer_runs_constrained() {
    let dir = std::env::temp_dir().join(format!("r2r_slm_cli_demo_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let flat = demo_flat();
    let header = ModelHeader { schema_fp: slm_core::SCHEMA_FP, tensor_count: 1, flags: 0 };
    let mut bytes = vec![0u8; expected_f32_model_bytes(flat.len()).unwrap()];
    encode_f32_model(&header, &flat, &mut bytes).unwrap();
    let model_path = dir.join("demo.r2rmodel");
    std::fs::write(&model_path, &bytes).unwrap();

    let record = slm_core::ENGRAM_DIM * 4;
    let mut rec = Vec::with_capacity(record);
    for i in 0..slm_core::ENGRAM_DIM {
        let value = 0.5f32 + (i % 4) as f32 * 0.125;
        rec.extend_from_slice(&value.to_le_bytes());
    }
    let mut blob = Vec::with_capacity(record * slm_core::ENGRAM_ENTRIES as usize);
    for _ in 0..slm_core::ENGRAM_ENTRIES {
        blob.extend_from_slice(&rec);
    }
    let engram_path = dir.join("demo.engram");
    std::fs::write(&engram_path, &blob).unwrap();

    let cap = slm_core_direct::in_process();
    let out = cap
        .infer_direct(
            model_path.to_string_lossy().into_owned(),
            engram_path.to_string_lossy().into_owned(),
            "hi".to_string(),
            16,
        )
        .unwrap();
    assert!(out.starts_with("slm "), "output was {out:?}");
    assert!(out.contains("do"), "output was {out:?}");
    assert!(out.contains("end"), "output was {out:?}");
    assert!(!out.contains("eval") && !out.contains("class"), "output was {out:?}");

    let mut corrupt = bytes;
    corrupt[36] ^= 0x01;
    let bad_path = dir.join("bad.r2rmodel");
    std::fs::write(&bad_path, &corrupt).unwrap();
    assert!(cap
        .infer_direct(
            bad_path.to_string_lossy().into_owned(),
            String::new(),
            "hi".to_string(),
            8,
        )
        .is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
"#;

#[test]
fn slm_compose_direct_part_checks_and_emits_cleanly() {
    let dir = temp_dir("slm-compose");
    let slm_spec = write_spec(&dir, "tiny_lm.rbst", TINY);
    let cli_spec = write_spec(&dir, "lm_cli.rbst", CLI_SRC);
    let compose_path = dir.join("compose.rbst");
    let compose_src = format!(
        "# frozen_string_literal: true\n\ncompose :lm_stack do\n  part :slm_core, \"{}\", dsl: :slm\n  part :cli, \"{}\", dsl: :cli\n\n  output :binary do\n    entry :cli\n    connect :cli, to: :slm_core, over: :direct\n  end\nend\n",
        slm_spec.file_name().unwrap().to_str().unwrap(),
        cli_spec.file_name().unwrap().to_str().unwrap(),
    );
    fs::write(&compose_path, compose_src).expect("write compose.rbst");

    let (chk_code, chk_out, chk_err) = run_r2r(&["check", compose_path.to_str().unwrap()]);
    assert_eq!(chk_code, 0, "compose check failed: stdout={chk_out} stderr={chk_err}");

    let out_dir = dir.join("composed_out");
    let (code, out, err) = run_r2r(&[
        "build",
        compose_path.to_str().unwrap(),
        "--emit-only",
        "-o",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "compose build failed: stdout={out} stderr={err}");

    for rel in [
        "Cargo.toml",
        "src/main.rs",
        "src/cli.rs",
        "src/slm_core.rs",
        "src/slm_core_direct.rs",
        "boundary.lock",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(rel).is_file(),
            "missing composed artifact {rel} under {}",
            out_dir.display()
        );
    }

    let manifest: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("r2r-manifest.json")).expect("read manifest"),
    )
    .expect("valid composed manifest");
    assert_eq!(manifest["compiler"], "r2r-compose");
}

#[test]
fn slm_compose_direct_demo_compiles_and_generates_constrained_tokens() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("test")
        .join("fixtures")
        .join("slm_compose_demo");
    let compose = fixtures.join("compose.rbst");
    assert!(compose.is_file(), "missing fixture {}", compose.display());

    let (chk_code, chk_out, chk_err) = run_r2r(&["check", compose.to_str().unwrap()]);
    assert_eq!(
        chk_code, 0,
        "demo compose check failed: stdout={chk_out} stderr={chk_err}"
    );

    let out_dir = temp_dir("slm-demo");
    let (code, out, err) = run_r2r(&[
        "build",
        compose.to_str().unwrap(),
        "--emit-only",
        "-o",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "demo compose build failed: stdout={out} stderr={err}");

    for rel in [
        "Cargo.toml",
        "src/main.rs",
        "src/cli.rs",
        "src/slm_core.rs",
        "src/slm_core/engine.rs",
        "src/slm_core/bpe.rs",
        "src/slm_core/grammar.rs",
        "src/slm_core/sampler.rs",
        "src/slm_core_direct.rs",
        "boundary.lock",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(rel).is_file(),
            "missing demo artifact {rel} under {}",
            out_dir.display()
        );
    }

    let cargo = fs::read_to_string(out_dir.join("Cargo.toml")).expect("read demo Cargo.toml");
    assert!(
        cargo.contains("default = [\"std\"]"),
        "composed slm part must default-enable std: {cargo}"
    );
    assert!(cargo.contains("std = []"), "composed slm part must expose std: {cargo}");

    let driver = out_dir.join("src").join("demo_driver.rs");
    fs::write(&driver, DEMO_DRIVER).expect("write demo driver");
    let bin = out_dir.join("demo_driver_bin");
    let compile = Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "--test",
            "-D",
            "warnings",
            "--cfg",
            "feature=\"std\"",
        ])
        .arg(&driver)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("spawn rustc for demo driver");
    assert!(
        compile.status.success(),
        "demo driver rustc failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let run = Command::new(&bin).output().expect("run demo driver");
    assert!(
        run.status.success(),
        "demo driver failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const LAW_SPEC: &str = r#"# frozen_string_literal: true

slm "cli_laws", version: "0.1.0" do
  target chip: :cpu_scalar, sram_budget: 8.mb, dram_budget: 6.gb
  arch dim: 64, layers: 2, vocab: 128, max_seq: 32, quant: :q8_0_f16, tie_embeddings: true do
    attention heads: 4, kv_heads: 2, head_dim: 16, qk_norm: true, rope_theta: 10000.0
    ffn :swiglu, hidden: 128
  end
  engram_table :facts do
    backing :direct_io, alignment: 4096, ram_budget: 0
    ngram_hashes 4
    entries 1024
    dim 64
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

#[test]
fn slm_law_cli_reports_all_declared_laws_and_emits_simd_features() {
    let dir = temp_dir("slm-law");
    let spec = write_spec(&dir, "cli_laws.rbst", LAW_SPEC);
    let spec_s = spec.to_str().unwrap();

    let (code, out, err) = run_r2r(&["law", spec_s]);
    assert_eq!(code, 0, "r2r law text failed: stderr={err} stdout={out}");
    assert!(out.contains("PASS"), "out={out}");
    for law in [
        "sram_fits_fused_moe",
        "dram_fits_budget",
        "zero_dram_engram_residency",
        "kernel_matches_scalar_ref",
    ] {
        assert!(out.contains(law), "missing law {law} in {out}");
    }

    let (jcode, jout, jerr) = run_r2r(&["law", spec_s, "--format", "json"]);
    assert_eq!(jcode, 0, "r2r law json failed: stderr={jerr}");
    let report: serde_json::Value = serde_json::from_str(&jout).expect("valid SLM law JSON");
    assert_eq!(report["passed"], true);
    assert_eq!(report["unit"], "cli_laws");
    assert_eq!(report["target_chip"], "cpu_scalar");
    let laws = report["laws"].as_array().expect("laws array");
    assert_eq!(laws.len(), 4);
    assert!(laws.iter().all(|l| l["passed"] == true));

    let out_dir = dir.join("cli_laws_emitted");
    let (bcode, bout, berr) = run_r2r(&[
        "build",
        spec_s,
        "--emit-only",
        "-o",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(bcode, 0, "build failed: stderr={berr} stdout={bout}");
    let cargo = fs::read_to_string(out_dir.join("Cargo.toml")).expect("emitted Cargo.toml");
    assert!(cargo.contains("simd_avx2 = []"), "Cargo.toml: {cargo}");
    assert!(cargo.contains("simd_neon = []"), "Cargo.toml: {cargo}");
    let manifest: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("weight_manifest.json")).expect("weight_manifest.json"),
    )
    .expect("valid weight manifest");
    assert!(manifest["schema_fp"].is_string(), "manifest: {manifest}");
    let tensors = manifest["tensors"].as_array().expect("tensors array");
    assert!(
        tensors.iter().any(|t| t["name"] == "token_embeddings"),
        "missing per-tensor token_embeddings: {manifest}"
    );
}
