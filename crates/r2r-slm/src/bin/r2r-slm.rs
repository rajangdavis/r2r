#![forbid(unsafe_code)]

//! Offline r2r-slm weight packer CLI: safetensors plus a .rbst spec or a
//! weight manifest JSON in, canonical .r2rmodel and aligned Engram shard out.

use r2r_slm::inspect::{inspect_r2rmodel_bytes, verify_r2rmodel_against_manifest};
use r2r_slm::packer::{
    build_weight_manifest, pack_engram_shard, pack_safetensors_to_r2rmodel,
    parse_schema_fp_hex, parse_weight_manifest_json, EngramPackReceipt, PackQuantMode, WeightManifest,
};
use std::process::ExitCode;

const USAGE: &str = "r2r-slm - offline SLM weight packer
USAGE:
    r2r-slm pack <spec.rbst|weight_manifest.json> --in <weights.safetensors> --out <model.r2rmodel> [OPTIONS]
    r2r-slm inspect <model.r2rmodel> [--format text|json]
    r2r-slm verify <spec.rbst|weight_manifest.json> --in <model.r2rmodel> [OPTIONS]
OPTIONS:
    --engram-in <engram.safetensors>   Engram weights to pack
    --engram-out <table.engram>        Aligned Engram shard destination
    --engram-tensor <name>             Engram tensor name (default engram.table)
    --quant auto|f32|q8_0|q4_0         Output quantization (default auto)
    --schema-fp <16-hex>               Require this schema fingerprint
    --format text|json                 Output format (default text)
    --help, -h                         Show this help
    --version, -V                      Show the version";

struct CliError {
    code: u8,
    message: String,
}

fn fail(code: u8, message: impl Into<String>) -> CliError {
    CliError {
        code,
        message: message.into(),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("r2r-slm: {}", error.message);
            ExitCode::from(error.code)
        }
    }
}

fn run(args: &[String]) -> Result<(), CliError> {
    let Some(first) = args.first() else {
        return Err(fail(2, "missing command (try 'r2r-slm --help')"));
    };
    match first.as_str() {
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        "--version" | "-V" => {
            println!("r2r-slm {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "pack" => run_pack(&args[1..]),
        "inspect" => run_inspect(&args[1..]),
        "verify" => run_verify(&args[1..]),
        other => Err(fail(
            2,
            format!("unknown command '{other}' (expected 'pack', 'inspect', or 'verify')"),
        )),
    }
}

fn next_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, CliError> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| fail(2, format!("{flag} requires a value")))
}

fn run_pack(args: &[String]) -> Result<(), CliError> {
    let mut spec: Option<String> = None;
    let mut input: Option<String> = None;
    let mut out: Option<String> = None;
    let mut engram_in: Option<String> = None;
    let mut engram_out: Option<String> = None;
    let mut engram_tensor: Option<String> = None;
    let mut quant = PackQuantMode::Auto;
    let mut schema_fp: Option<u64> = None;
    let mut format = String::from("text");

    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].clone();
        match arg.as_str() {
            "--in" => input = Some(next_value(args, &mut index, "--in")?),
            "--out" => out = Some(next_value(args, &mut index, "--out")?),
            "--engram-in" => engram_in = Some(next_value(args, &mut index, "--engram-in")?),
            "--engram-out" => engram_out = Some(next_value(args, &mut index, "--engram-out")?),
            "--engram-tensor" => {
                engram_tensor = Some(next_value(args, &mut index, "--engram-tensor")?)
            }
            "--quant" => {
                let value = next_value(args, &mut index, "--quant")?;
                quant = PackQuantMode::parse(&value)
                    .ok_or_else(|| fail(2, format!("invalid --quant '{value}' (auto|f32|q8_0|q4_0)")))?;
            }
            "--schema-fp" => {
                let value = next_value(args, &mut index, "--schema-fp")?;
                schema_fp = Some(
                    parse_schema_fp_hex(&value)
                        .map_err(|error| fail(2, format!("invalid --schema-fp: {error}")))?,
                );
            }
            "--format" => {
                let value = next_value(args, &mut index, "--format")?;
                if value != "text" && value != "json" {
                    return Err(fail(2, format!("invalid --format '{value}' (text|json)")));
                }
                format = value;
            }
            flag if flag.starts_with('-') => {
                return Err(fail(2, format!("unknown flag '{flag}'")));
            }
            positional => {
                if spec.is_some() {
                    return Err(fail(2, format!("unexpected argument '{positional}'")));
                }
                spec = Some(positional.to_string());
            }
        }
        index += 1;
    }

    let spec_path = spec.ok_or_else(|| fail(2, "missing spec path (.rbst or weight_manifest.json)"))?;
    let input = input.ok_or_else(|| fail(2, "missing --in weights file"))?;
    let out = out.ok_or_else(|| fail(2, "missing --out model path"))?;
    if engram_in.is_some() != engram_out.is_some() {
        return Err(fail(2, "--engram-in and --engram-out must be supplied together"));
    }

    let manifest = load_manifest(&spec_path)?;

    let weights = std::fs::read(&input)
        .map_err(|error| fail(1, format!("read {input}: {error}")))?;
    let (model, receipt) = pack_safetensors_to_r2rmodel(&manifest, &weights, quant, schema_fp)
        .map_err(|error| fail(1, error.to_string()))?;
    std::fs::write(&out, &model).map_err(|error| fail(1, format!("write {out}: {error}")))?;

    let mut engram_receipt: Option<EngramPackReceipt> = None;
    if let (Some(engram_input), Some(engram_output)) = (engram_in.as_ref(), engram_out.as_ref()) {
        let bytes = std::fs::read(engram_input)
            .map_err(|error| fail(1, format!("read {engram_input}: {error}")))?;
        let (shard, summary) =
            pack_engram_shard(&manifest, &bytes, engram_tensor.as_deref(), schema_fp)
                .map_err(|error| fail(1, error.to_string()))?;
        std::fs::write(engram_output, &shard)
            .map_err(|error| fail(1, format!("write {engram_output}: {error}")))?;
        engram_receipt = Some(summary);
    }

    if format == "json" {
        let document = serde_json::json!({
            "model": receipt,
            "engram": engram_receipt,
        });
        let encoded = serde_json::to_string_pretty(&document)
            .map_err(|error| fail(1, error.to_string()))?;
        println!("{encoded}");
    } else {
        println!(
            "packed {input} -> {out} ({}, {} tensors, {} elements, {} payload bytes)",
            receipt.quant, receipt.tensor_count, receipt.element_count, receipt.payload_bytes
        );
        if let Some(summary) = &engram_receipt {
            println!(
                "packed engram -> {} ({} x {}, {} bytes)",
                engram_out.clone().unwrap_or_default(),
                summary.entries,
                summary.dim,
                summary.total_bytes
            );
        }
    }
    Ok(())
}

fn load_manifest(spec_path: &str) -> Result<WeightManifest, CliError> {
    if spec_path.ends_with(".json") {
        let json = std::fs::read_to_string(spec_path)
            .map_err(|error| fail(1, format!("read {spec_path}: {error}")))?;
        parse_weight_manifest_json(&json).map_err(|error| fail(1, error.to_string()))
    } else {
        let source = std::fs::read_to_string(spec_path)
            .map_err(|error| fail(1, format!("read {spec_path}: {error}")))?;
        let ir = r2r_slm::compile(spec_path, &source)
            .map_err(|error| fail(1, format!("compile {spec_path}: {error}")))?;
        build_weight_manifest(&ir).map_err(|error| fail(1, error.to_string()))
    }
}

fn run_inspect(args: &[String]) -> Result<(), CliError> {
    let mut model: Option<String> = None;
    let mut format = String::from("text");
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].clone();
        match arg.as_str() {
            "--format" => {
                let value = next_value(args, &mut index, "--format")?;
                if value != "text" && value != "json" {
                    return Err(fail(2, format!("invalid --format '{value}' (text|json)")));
                }
                format = value;
            }
            flag if flag.starts_with('-') => {
                return Err(fail(2, format!("unknown flag '{flag}'")));
            }
            positional => {
                if model.is_some() {
                    return Err(fail(2, format!("unexpected argument '{positional}'")));
                }
                model = Some(positional.to_string());
            }
        }
        index += 1;
    }
    let model_path = model.ok_or_else(|| fail(2, "missing model path (.r2rmodel)"))?;
    let bytes = std::fs::read(&model_path)
        .map_err(|error| fail(1, format!("read {model_path}: {error}")))?;
    let report = inspect_r2rmodel_bytes(&bytes).map_err(|error| fail(1, error.to_string()))?;
    if format == "json" {
        let encoded = serde_json::to_string_pretty(&report)
            .map_err(|error| fail(1, error.to_string()))?;
        println!("{encoded}");
    } else {
        println!(
            "inspected {model_path}: format v{}, quant {}, {} tensors, {} elements, {} blocks, {} payload bytes, {} total bytes, crc ok",
            report.format_version, report.quant, report.tensor_count, report.element_count,
            report.block_count, report.payload_bytes, report.total_bytes
        );
    }
    Ok(())
}

fn run_verify(args: &[String]) -> Result<(), CliError> {
    let mut spec: Option<String> = None;
    let mut input: Option<String> = None;
    let mut quant = PackQuantMode::Auto;
    let mut schema_fp: Option<u64> = None;
    let mut format = String::from("text");
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].clone();
        match arg.as_str() {
            "--in" => input = Some(next_value(args, &mut index, "--in")?),
            "--quant" => {
                let value = next_value(args, &mut index, "--quant")?;
                quant = PackQuantMode::parse(&value)
                    .ok_or_else(|| fail(2, format!("invalid --quant '{value}' (auto|f32|q8_0|q4_0)")))?;
            }
            "--schema-fp" => {
                let value = next_value(args, &mut index, "--schema-fp")?;
                schema_fp = Some(
                    parse_schema_fp_hex(&value)
                        .map_err(|error| fail(2, format!("invalid --schema-fp: {error}")))?,
                );
            }
            "--format" => {
                let value = next_value(args, &mut index, "--format")?;
                if value != "text" && value != "json" {
                    return Err(fail(2, format!("invalid --format '{value}' (text|json)")));
                }
                format = value;
            }
            flag if flag.starts_with('-') => {
                return Err(fail(2, format!("unknown flag '{flag}'")));
            }
            positional => {
                if spec.is_some() {
                    return Err(fail(2, format!("unexpected argument '{positional}'")));
                }
                spec = Some(positional.to_string());
            }
        }
        index += 1;
    }
    let spec_path = spec.ok_or_else(|| fail(2, "missing spec path (.rbst or weight_manifest.json)"))?;
    let input = input.ok_or_else(|| fail(2, "missing --in model file"))?;
    let manifest = load_manifest(&spec_path)?;
    let bytes = std::fs::read(&input)
        .map_err(|error| fail(1, format!("read {input}: {error}")))?;
    let report = verify_r2rmodel_against_manifest(&bytes, &manifest, schema_fp, quant)
        .map_err(|error| fail(1, error.to_string()))?;
    if format == "json" {
        let encoded = serde_json::to_string_pretty(&report)
            .map_err(|error| fail(1, error.to_string()))?;
        println!("{encoded}");
    } else {
        println!(
            "verified {input}: schema_fp {} quant {} ({} tensors, {} elements) ok",
            report.expected_schema_fp, report.expected_quant,
            report.model.tensor_count, report.model.element_count
        );
    }
    Ok(())
}
