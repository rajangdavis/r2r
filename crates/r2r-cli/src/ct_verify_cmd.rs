#![forbid(unsafe_code)]

use r2r_core::r2r_laws::ct_verify::{verify_consumer_binary, ConsumerBinaryCtOptions};
use r2r_core::r2r_laws::CtReceipt;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static CT_RECEIPT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn parse_symbol_list(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for seg in trimmed.split(',') {
        let item = seg.trim();
        if item.is_empty() {
            return Err(format!(
                "invalid --symbol list `{raw}`: empty segment (expected comma-separated symbol names)"
            ));
        }
        out.push(item.to_string());
    }
    Ok(out)
}

fn atomic_write_file(dest: &Path, content: &[u8]) -> Result<(), String> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create directory `{}`: {e}", parent.display()))?;
    let seq = CT_RECEIPT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ct-receipt.json");
    let tmp = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));
    let res = fs::write(&tmp, content).and_then(|()| fs::rename(&tmp, dest));
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write `{}`: {e}", dest.display()));
    }
    Ok(())
}

fn format_ct_text_summary(receipt: &CtReceipt, receipt_written: Option<&str>) -> String {
    let ct_syms: Vec<&str> = receipt.ct_reports.iter().map(|r| r.symbol.as_str()).collect();
    let dse_syms: Vec<&str> = receipt.dse_reports.iter().map(|r| r.symbol.as_str()).collect();
    let mut out = String::new();
    let _ = writeln!(out, "ct-verify: PASS");
    let _ = writeln!(out, "target: {}", receipt.target);
    let _ = writeln!(out, "arch: {}", receipt.arch);
    let _ = writeln!(out, "target_triple: {}", receipt.target_triple);
    let _ = writeln!(out, "binary_sha256: {}", receipt.binary_sha256);
    let _ = writeln!(
        out,
        "verified_ct: {} ({})",
        ct_syms.len(),
        if ct_syms.is_empty() {
            "none".to_string()
        } else {
            ct_syms.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "verified_dse: {} ({})",
        dse_syms.len(),
        if dse_syms.is_empty() {
            "none".to_string()
        } else {
            dse_syms.join(", ")
        }
    );
    let _ = writeln!(out, "receipt_sha256: {}", receipt.receipt_sha256);
    if let Some(path) = receipt_written {
        let _ = writeln!(out, "receipt_path: {path}");
    }
    out.trim_end().to_string()
}

pub fn run_ct_verify(
    binary: &str,
    symbol: &str,
    receipt_path: &str,
    require_dse: bool,
    target_triple: &str,
    format: &str,
) -> Result<String, String> {
    if !matches!(format, "text" | "json") {
        return Err(format!("invalid --format `{format}`; expected text or json"));
    }
    let bin_trimmed = binary.trim();
    if bin_trimmed.is_empty() {
        return Err("missing consumer binary path".to_string());
    }
    let explicit_symbols = parse_symbol_list(symbol)?;
    let triple = target_triple.trim();
    let opts = ConsumerBinaryCtOptions {
        explicit_symbols,
        target_triple: (!triple.is_empty()).then(|| triple.to_string()),
        require_dse,
    };
    let receipt = verify_consumer_binary(Path::new(bin_trimmed), &opts)?;
    receipt.verify_self_digest()?;

    let receipt_out = receipt_path.trim();
    let receipt_written = if !receipt_out.is_empty() {
        let json = receipt.to_json_pretty()?;
        atomic_write_file(Path::new(receipt_out), json.as_bytes())?;
        Some(receipt_out)
    } else {
        None
    };

    if format == "json" {
        receipt.to_json_pretty()
    } else {
        Ok(format_ct_text_summary(&receipt, receipt_written))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2r_core::r2r_laws::ct_verify::{CtDisasmReport, DseDisasmReport};
    use std::collections::BTreeMap;

    #[test]
    fn parse_symbol_list_handles_empty_valid_and_malformed_inputs() {
        assert!(parse_symbol_list("").unwrap().is_empty());
        assert!(parse_symbol_list("   ").unwrap().is_empty());
        assert_eq!(
            parse_symbol_list(" ct_eq_32 , scrub_bytes ").unwrap(),
            vec!["ct_eq_32".to_string(), "scrub_bytes".to_string()]
        );
        assert!(parse_symbol_list(", ").is_err());
        assert!(parse_symbol_list("ct_eq_32, ").is_err());
        assert!(parse_symbol_list("foo,,bar").is_err());
    }

    #[test]
    fn format_ct_text_summary_renders_expected_fields() {
        let mut vetted = BTreeMap::new();
        vetted.insert("app::ct_eq_32".into(), "branchless_ct:fixed".into());
        let receipt = CtReceipt::new(
            "target/demo",
            "x86_64",
            "a".repeat(64),
            "x86_64-unknown-linux-gnu",
            vec![],
            vec![CtDisasmReport {
                symbol: "app::ct_eq_32".into(),
                instruction_count: 10,
                forward_cond_branches: 0,
                backward_cond_branches: 1,
                in_loop_cond_branches: 0,
                var_time_div_insns: 0,
            }],
            vec![DseDisasmReport {
                symbol: "app::scrub_bytes".into(),
                instruction_count: 4,
                zero_store_evidence: 1,
            }],
            vetted,
            true,
            true,
        );
        let summary = format_ct_text_summary(&receipt, Some("/tmp/r.json"));
        assert!(summary.contains("ct-verify: PASS"));
        assert!(summary.contains("verified_ct: 1 (app::ct_eq_32)"));
        assert!(summary.contains("verified_dse: 1 (app::scrub_bytes)"));
        assert!(summary.contains("receipt_path: /tmp/r.json"));
    }
}
