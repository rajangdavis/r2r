#![forbid(unsafe_code)]

use crate::runtime::read_source_file;
use r2r_compose::{
    analyze_with_policy, build_boundary_lock_with_context, discover_lock_context,
    read as read_compose, render_boundary_lock, verify_against_lock, verify_self_digest,
    BoundaryLock,
};
use r2r_core::{CompilePolicy, DomainRegistry};
use serde::Serialize;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static LOCK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize)]
struct LockSummaryJson<'a> {
    ok: bool,
    mode: &'a str,
    path: &'a str,
    schema_version: u32,
    compose_fp: &'a str,
    sha256: &'a str,
    boundaries: usize,
    packs: usize,
    ct_receipt_sha256: Option<&'a str>,
}

#[derive(Serialize)]
struct LockErrorJson<'a> {
    ok: bool,
    mode: &'a str,
    path: &'a str,
    error: &'a str,
}

fn format_lock_err(format: &str, mode: &str, path: &str, msg: &str) -> String {
    if format == "json" {
        serde_json::to_string_pretty(&LockErrorJson {
            ok: false,
            mode,
            path,
            error: msg,
        })
        .unwrap_or_else(|_| msg.to_string())
    } else {
        msg.to_string()
    }
}

fn resolve_compose_target(raw_path: &str) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    let p = Path::new(if trimmed.is_empty() { "." } else { trimmed });
    if p.is_file() {
        return Ok(p.to_path_buf());
    }
    if !p.is_dir() {
        return Err(format!("lock target `{}` does not exist", p.display()));
    }
    let direct = p.join("compose.rbst");
    if direct.is_file() {
        return Ok(direct);
    }
    let mut found: Vec<PathBuf> = fs::read_dir(p)
        .map_err(|e| format!("cannot read directory `{}`: {e}", p.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|path| path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("rbst"))
        .collect();
    found.sort();
    match found.len() {
        0 => Err(format!("no .rbst compose file found in directory `{}`", p.display())),
        1 => Ok(found.remove(0)),
        _ => {
            let mut compose_roots: Vec<PathBuf> = Vec::new();
            for cand in &found {
                if let Ok(src) = fs::read_to_string(cand) {
                    if DomainRegistry::detect_root(&src).ok().flatten().as_deref() == Some("compose") {
                        compose_roots.push(cand.clone());
                    }
                }
            }
            if compose_roots.len() == 1 {
                return Ok(compose_roots.remove(0));
            }
            let names: Vec<String> = found
                .iter()
                .filter_map(|f| f.file_name().and_then(|n| n.to_str()).map(str::to_string))
                .collect();
            Err(format!(
                "multiple .rbst files found in `{}` ({}); pass an explicit compose .rbst path",
                p.display(),
                names.join(", ")
            ))
        }
    }
}

fn atomic_write_file(dest: &Path, content: &[u8]) -> Result<(), String> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create directory `{}`: {e}", parent.display()))?;
    let seq = LOCK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = dest.file_name().and_then(|s| s.to_str()).unwrap_or("boundary.lock");
    let tmp = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));
    let res = fs::write(&tmp, content).and_then(|()| fs::rename(&tmp, dest));
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write `{}`: {e}", dest.display()));
    }
    Ok(())
}

fn format_summary(mode: &str, lock_path: &Path, lock: &BoundaryLock, format: &str) -> Result<String, String> {
    let path_str = lock_path.to_string_lossy().into_owned();
    if format == "json" {
        return serde_json::to_string_pretty(&LockSummaryJson {
            ok: true,
            mode,
            path: &path_str,
            schema_version: lock.schema_version,
            compose_fp: &lock.compose_fp,
            sha256: &lock.digests.sha256,
            boundaries: lock.boundaries.len(),
            packs: lock.packs.len(),
            ct_receipt_sha256: lock.ct_receipt_sha256.as_deref(),
        })
        .map_err(|e| format!("failed to serialize lock JSON: {e}"));
    }
    let mut out = String::new();
    let label = if mode == "check" { "ok (verified)" } else { "wrote" };
    let _ = writeln!(
        out,
        "r2r lock  [{label}]  path={path_str}  schema=v{}  boundaries={}  packs={}",
        lock.schema_version,
        lock.boundaries.len(),
        lock.packs.len()
    );
    let _ = writeln!(out, "  compose_fp: {}", lock.compose_fp);
    let _ = writeln!(out, "  sha256:     {}", lock.digests.sha256);
    if let Some(ref ct) = lock.ct_receipt_sha256 {
        let _ = writeln!(out, "  ct_receipt: {ct}");
    }
    Ok(out.trim_end().to_string())
}

pub fn run_lock(path: &str, check: bool, output: &str, format: &str) -> Result<String, String> {
    let mode = if check { "check" } else { "write" };
    if format != "text" && format != "json" {
        return Err(format!("unsupported --format `{format}` (expected text or json)"));
    }
    let resolved = resolve_compose_target(path)
        .map_err(|e| format_lock_err(format, mode, path, &e))?;
    let target_path = resolved.to_string_lossy().into_owned();
    let src = read_source_file(&target_path)
        .map_err(|e| format_lock_err(format, mode, &target_path, &e))?;
    let root_kw = DomainRegistry::detect_root(&src)
        .map_err(|e| format_lock_err(format, mode, &target_path, &e.to_string()))?
        .unwrap_or_default();
    if root_kw != "compose" {
        let msg = format!(
            "`r2r lock` requires a `compose` .rbst specification (found `{}` in `{target_path}`)",
            if root_kw.is_empty() { "unknown" } else { &root_kw }
        );
        return Err(format_lock_err(format, mode, &target_path, &msg));
    }

    let spec_dir = resolved
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock_path = if output.trim().is_empty() {
        spec_dir.join("boundary.lock")
    } else {
        PathBuf::from(output.trim())
    };
    let lock_path_str = lock_path.to_string_lossy().into_owned();

    let policy = CompilePolicy::default();
    let ir_with_path = read_compose(&target_path, &src)
        .map_err(|e| format_lock_err(format, mode, &lock_path_str, &e.to_string()))?;
    let mut ir_no_lock = ir_with_path.clone();
    ir_no_lock.path.clear();
    let analyzed = analyze_with_policy(&ir_no_lock, &policy)
        .map_err(|e| format_lock_err(format, mode, &lock_path_str, &e.to_string()))?;
    let ctx = discover_lock_context(spec_dir)
        .map_err(|e| format_lock_err(format, mode, &lock_path_str, &e.to_string()))?;
    let expected = build_boundary_lock_with_context(&ir_with_path, &analyzed.links, &ctx);

    if check {
        if !lock_path.is_file() {
            let msg = format!(
                "boundary.lock missing at `{lock_path_str}`; run `r2r lock {target_path}`"
            );
            return Err(format_lock_err(format, mode, &lock_path_str, &msg));
        }
        let existing_raw = fs::read_to_string(&lock_path).map_err(|e| {
            let msg = format!("failed to read `{lock_path_str}`: {e}");
            format_lock_err(format, mode, &lock_path_str, &msg)
        })?;
        let pinned: BoundaryLock = serde_json::from_str(&existing_raw).map_err(|e| {
            let msg = format!("invalid boundary.lock JSON at `{lock_path_str}`: {e}");
            format_lock_err(format, mode, &lock_path_str, &msg)
        })?;
        verify_self_digest(&pinned)
            .map_err(|e| format_lock_err(format, mode, &lock_path_str, &e.to_string()))?;
        verify_against_lock(&expected, &existing_raw)
            .map_err(|e| format_lock_err(format, mode, &lock_path_str, &e.to_string()))?;
        return format_summary(mode, &lock_path, &pinned, format);
    }

    let mut json = render_boundary_lock(&expected);
    if !json.ends_with('\n') {
        json.push('\n');
    }
    atomic_write_file(&lock_path, json.as_bytes())
        .map_err(|e| format_lock_err(format, mode, &lock_path_str, &e))?;
    format_summary(mode, &lock_path, &expected, format)
}
