//! Fail-closed Alive2 LLVM translation-validation harness and receipt emitter.

use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::pcc_ledger::sha256_hex;

/// Core `r2r-zero` heart modules audited under Alive2 O0 -> O3 validation.
pub const R2R_ZERO_ALIVE2_HEARTS: &[&str] = &[
    "otp_wire",
    "wire",
    "effects",
    "proto",
    "sha256",
    "sha384",
];

/// Parsed summary counters from `alive-tv` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alive2Summary {
    pub correct: usize,
    pub incorrect: usize,
    pub failed_to_prove: usize,
    pub errors: usize,
    pub raw_summary: String,
}

/// Digest-bound receipt for an `alive-tv` IR equivalence verification run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alive2Receipt {
    pub crate_name: String,
    pub opt_pipeline: String,
    pub pre_ir_sha256: String,
    pub post_ir_sha256: String,
    pub summary: Alive2Summary,
    pub passed: bool,
}

fn tool_responds(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn find_tool(env_var: &str, candidates: &[&str]) -> Option<String> {
    if let Ok(custom) = std::env::var(env_var) {
        let trimmed = custom.trim();
        if !trimmed.is_empty() && tool_responds(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    candidates
        .iter()
        .find(|cand| tool_responds(cand))
        .map(|s| (*s).to_string())
}

/// Locate `alive-tv` (`R2R_ALIVE_TV` first, then `alive-tv`).
pub fn find_alive_tv() -> Option<String> {
    find_tool("R2R_ALIVE_TV", &["alive-tv"])
}

/// Locate LLVM `opt` (`R2R_LLVM_OPT` first, then `opt`, `opt-19..14`).
pub fn find_llvm_opt() -> Option<String> {
    find_tool(
        "R2R_LLVM_OPT",
        &["opt", "opt-19", "opt-18", "opt-17", "opt-16", "opt-15", "opt-14"],
    )
}

/// Locate LLVM `llvm-dis` (`R2R_LLVM_DIS` first, then `llvm-dis`, `llvm-dis-19..14`).
pub fn find_llvm_dis() -> Option<String> {
    find_tool(
        "R2R_LLVM_DIS",
        &[
            "llvm-dis",
            "llvm-dis-19",
            "llvm-dis-18",
            "llvm-dis-17",
            "llvm-dis-16",
            "llvm-dis-15",
            "llvm-dis-14",
        ],
    )
}

/// Parse `alive-tv` output and fail closed on missing summary, 0 correct, or any failure.
pub fn parse_alive2_output(stdout: &str, stderr: &str) -> Result<Alive2Summary, String> {
    let combined = if stderr.trim().is_empty() {
        stdout.to_string()
    } else if stdout.trim().is_empty() {
        stderr.to_string()
    } else {
        format!("{stdout}\n{stderr}")
    };

    let has_incorrect_banner = combined.contains("Transformation seems to be incorrect!");
    let has_error_banner = combined.lines().any(|l| {
        let t = l.trim();
        t.starts_with("ERROR:") || t.contains(" Alive2 error") && !t.starts_with("0 ")
    });

    let mut correct: Option<usize> = None;
    let mut incorrect: Option<usize> = None;
    let mut failed_to_prove: Option<usize> = None;
    let mut errors: Option<usize> = None;
    let mut summary_lines: Vec<String> = Vec::new();

    for line in combined.lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        let Ok(count) = first.parse::<usize>() else {
            continue;
        };
        let rest: String = parts.collect::<Vec<_>>().join(" ").to_ascii_lowercase();
        if rest.starts_with("correct transformation") {
            correct = Some(count);
            summary_lines.push(trimmed.to_string());
        } else if rest.starts_with("incorrect transformation") {
            incorrect = Some(count);
            summary_lines.push(trimmed.to_string());
        } else if rest.starts_with("failed-to-prove transformation")
            || rest.starts_with("failed to prove transformation")
        {
            failed_to_prove = Some(count);
            summary_lines.push(trimmed.to_string());
        } else if rest.starts_with("alive2 error") {
            errors = Some(count);
            summary_lines.push(trimmed.to_string());
        }
    }

    if has_incorrect_banner && incorrect.unwrap_or(0) == 0 {
        return Err("Alive2 reported `Transformation seems to be incorrect!`".to_string());
    }

    let Some(c) = correct else {
        return Err(format!(
            "Alive2 output missing canonical Summary counters (stdout/stderr len={})",
            combined.len()
        ));
    };
    let inc = incorrect.unwrap_or(0);
    let ftp = failed_to_prove.unwrap_or(0);
    let err_count = errors.unwrap_or(0);

    if inc > 0 || has_incorrect_banner {
        return Err(format!(
            "Alive2 verification failed: {inc} incorrect transformation(s)"
        ));
    }
    if ftp > 0 {
        return Err(format!(
            "Alive2 verification failed: {ftp} failed-to-prove transformation(s)"
        ));
    }
    if err_count > 0 || has_error_banner {
        return Err(format!(
            "Alive2 verification failed: {err_count} Alive2 error(s)"
        ));
    }
    if c == 0 {
        return Err(
            "Alive2 verification failed closed: 0 correct transformations (vacuous run)"
                .to_string(),
        );
    }

    Ok(Alive2Summary {
        correct: c,
        incorrect: inc,
        failed_to_prove: ftp,
        errors: err_count,
        raw_summary: summary_lines.join("\n"),
    })
}

/// Run `alive-tv --smt-to=20000 --disable-undef-input` on `pre_ll` and `post_ll`.
pub fn verify_ir_pair_with_alive2(
    crate_name: &str,
    opt_pipeline: &str,
    pre_ll: &Path,
    post_ll: &Path,
) -> Result<Alive2Receipt, String> {
    let tool = find_alive_tv().ok_or_else(|| {
        "alive-tv not available (checked R2R_ALIVE_TV and alive-tv on PATH)".to_string()
    })?;
    let pre_bytes = std::fs::read(pre_ll)
        .map_err(|e| format!("failed to read pre-opt LLVM IR `{}`: {e}", pre_ll.display()))?;
    let post_bytes = std::fs::read(post_ll)
        .map_err(|e| format!("failed to read post-opt LLVM IR `{}`: {e}", post_ll.display()))?;
    let pre_ir_sha256 = sha256_hex(&pre_bytes);
    let post_ir_sha256 = sha256_hex(&post_bytes);

    let out = Command::new(&tool)
        .args(["--smt-to=20000", "--disable-undef-input"])
        .arg(pre_ll)
        .arg(post_ll)
        .output()
        .map_err(|e| format!("failed to execute {tool}: {e}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let summary = parse_alive2_output(&stdout, &stderr)?;

    if !out.status.success() {
        return Err(format!(
            "{tool} exited with status {} despite summary: {}",
            out.status,
            stderr.trim()
        ));
    }

    Ok(Alive2Receipt {
        crate_name: crate_name.to_string(),
        opt_pipeline: opt_pipeline.to_string(),
        pre_ir_sha256,
        post_ir_sha256,
        summary,
        passed: true,
    })
}
