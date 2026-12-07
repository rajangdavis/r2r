//! Offline external-crate API-surface stub `rustc` verification harness.
//!
//! Compiles emitted multi-file Rust crates (and simulated `r2r-compose`
//! embedded modules) against in-memory stub `.rlib` crates under
//! `rustc --edition 2021 -D warnings`, with zero network access and RAII
//! temporary-directory cleanup.

use crate::emit_rust::strip_inner_crate_attrs;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// An offline stub crate compiled into a `.rlib` before checking a target crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubCrate {
    pub name: String,
    pub lib_rs: String,
    pub deps: Vec<String>,
}

impl StubCrate {
    pub fn new(name: impl Into<String>, lib_rs: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            lib_rs: lib_rs.into(),
            deps: Vec::new(),
        }
    }

    pub fn with_dep(mut self, dep: impl Into<String>) -> Self {
        self.deps.push(dep.into());
        self
    }

    pub fn with_deps<I, S>(mut self, deps: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.deps.extend(deps.into_iter().map(Into::into));
        self
    }
}

/// Captured outcome of a `rustc` or test-binary invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeCheckResult {
    pub ok: bool,
    pub command: String,
    pub stderr: String,
    pub stdout: String,
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn normalize_crate_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    while out.contains("__") {
        out = out.replace("__", "_");
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "r2r_check".to_string()
    } else if trimmed.as_bytes()[0].is_ascii_digit() {
        format!("r2r_{trimmed}")
    } else {
        trimmed
    }
}

fn validate_rel_path(rel: &str) -> Result<&Path, String> {
    let p = Path::new(rel);
    if rel.is_empty() || p.is_absolute() {
        return Err(format!("invalid relative path in check files: `{rel}`"));
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path traversal rejected in check files: `{rel}`"));
            }
            Component::Normal(_) | Component::CurDir => {}
        }
    }
    Ok(p)
}

fn format_cmd(program: &str, args: &[String]) -> String {
    format!("{program} {}", args.join(" "))
}

fn run_cmd(program: &str, args: &[String]) -> Result<RuntimeCheckResult, String> {
    let command = format_cmd(program, args);
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("failed to spawn `{command}`: {e}"))?;
    Ok(RuntimeCheckResult {
        ok: output.status.success(),
        command,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn format_failure(stage: &str, res: &RuntimeCheckResult) -> String {
    let mut msg = format!("{stage} failed\ncommand: {}", res.command);
    if !res.stdout.trim().is_empty() {
        msg.push_str("\n--- stdout ---\n");
        msg.push_str(&res.stdout);
    }
    if !res.stderr.trim().is_empty() {
        msg.push_str("\n--- stderr ---\n");
        msg.push_str(&res.stderr);
    }
    msg
}

fn setup_workspace(
    tag: &str,
    files: &BTreeMap<String, String>,
    stubs: &[StubCrate],
) -> Result<(TempDirGuard, PathBuf, BTreeMap<String, PathBuf>), String> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let safe_tag = normalize_crate_name(tag);
    let root = std::env::temp_dir().join(format!(
        "r2r_runtime_check_{safe_tag}_{}_{}",
        std::process::id(),
        seq
    ));
    let out_dir = root.join("out");
    let stub_dir = root.join("stubs");
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("failed to create temp out dir `{}`: {e}", out_dir.display()))?;
    fs::create_dir_all(&stub_dir)
        .map_err(|e| format!("failed to create temp stub dir `{}`: {e}", stub_dir.display()))?;
    let guard = TempDirGuard(root.clone());

    for (rel, content) in files {
        let rel_path = validate_rel_path(rel)?;
        let dst = root.join(rel_path);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create dir `{}`: {e}", parent.display()))?;
        }
        fs::write(&dst, content)
            .map_err(|e| format!("failed to write `{}`: {e}", dst.display()))?;
    }

    let mut rlibs: BTreeMap<String, PathBuf> = BTreeMap::new();
    for stub in stubs {
        let crate_name = normalize_crate_name(&stub.name);
        let stub_rs = stub_dir.join(format!("{crate_name}.rs"));
        fs::write(&stub_rs, &stub.lib_rs)
            .map_err(|e| format!("failed to write stub `{}`: {e}", stub_rs.display()))?;

        let mut args = vec![
            "--edition".to_string(),
            "2021".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--crate-name".to_string(),
            crate_name.clone(),
            "-A".to_string(),
            "warnings".to_string(),
            "--out-dir".to_string(),
            out_dir.display().to_string(),
            "-L".to_string(),
            format!("dependency={}", out_dir.display()),
        ];
        for dep in &stub.deps {
            let dep_name = normalize_crate_name(dep);
            let Some(dep_rlib) = rlibs.get(&dep_name) else {
                return Err(format!(
                    "stub crate `{}` depends on `{dep}` (`{dep_name}`), which has not been compiled yet",
                    stub.name
                ));
            };
            args.push("--extern".to_string());
            args.push(format!("{dep_name}={}", dep_rlib.display()));
        }
        args.push(stub_rs.display().to_string());

        let res = run_cmd("rustc", &args)?;
        if !res.ok {
            return Err(format_failure(
                &format!("compiling stub crate `{}`", stub.name),
                &res,
            ));
        }
        let rlib = out_dir.join(format!("lib{crate_name}.rlib"));
        if !rlib.exists() {
            return Err(format!(
                "expected stub rlib `{}` was not produced",
                rlib.display()
            ));
        }
        rlibs.insert(crate_name, rlib);
    }

    Ok((guard, out_dir, rlibs))
}

fn compile_target(
    root: &Path,
    out_dir: &Path,
    rlibs: &BTreeMap<String, PathBuf>,
    tag: &str,
    entry_rel: &str,
    crate_type: &str,
) -> Result<(PathBuf, RuntimeCheckResult), String> {
    let rel = validate_rel_path(entry_rel)?;
    let entry_path = root.join(rel);
    if !entry_path.exists() {
        return Err(format!("entry file `{entry_rel}` not found in check files"));
    }
    let target_name = normalize_crate_name(tag);
    let artifact = match crate_type {
        "test" => out_dir.join(format!("{target_name}_test")),
        "bin" => out_dir.join(&target_name),
        "lib" | "rlib" => out_dir.join(format!("lib{target_name}.rlib")),
        _ => out_dir.join(format!("{target_name}.out")),
    };

    let mut args = vec!["--edition".to_string(), "2021".to_string()];
    if crate_type == "test" {
        args.push("--test".to_string());
    } else {
        args.push("--crate-type".to_string());
        args.push(crate_type.to_string());
    }
    args.extend([
        "--crate-name".to_string(),
        target_name,
        "-D".to_string(),
        "warnings".to_string(),
        "-L".to_string(),
        format!("dependency={}", out_dir.display()),
    ]);
    for (name, rlib) in rlibs {
        args.push("--extern".to_string());
        args.push(format!("{name}={}", rlib.display()));
    }
    args.push("-o".to_string());
    args.push(artifact.display().to_string());
    args.push(entry_path.display().to_string());

    let res = run_cmd("rustc", &args)?;
    Ok((artifact, res))
}

/// Compile-check a multi-file Rust crate against offline stub `.rlib` crates
/// under `rustc --edition 2021 -D warnings`.
pub fn check_crate_with_stubs(
    tag: &str,
    files: &BTreeMap<String, String>,
    entry_rel: &str,
    crate_type: &str,
    stubs: &[StubCrate],
) -> Result<(), String> {
    let (guard, out_dir, rlibs) = setup_workspace(tag, files, stubs)?;
    let (_, res) = compile_target(&guard.0, &out_dir, &rlibs, tag, entry_rel, crate_type)?;
    if !res.ok {
        return Err(format_failure(&format!("compiling `{tag}` ({entry_rel})"), &res));
    }
    Ok(())
}

/// Compile a multi-file crate with `rustc --test -D warnings` against offline
/// stub crates and execute the resulting test binary.
pub fn run_tests_with_stubs(
    tag: &str,
    files: &BTreeMap<String, String>,
    entry_rel: &str,
    stubs: &[StubCrate],
) -> Result<(), String> {
    let (guard, out_dir, rlibs) = setup_workspace(tag, files, stubs)?;
    let (bin_path, compile_res) =
        compile_target(&guard.0, &out_dir, &rlibs, tag, entry_rel, "test")?;
    if !compile_res.ok {
        return Err(format_failure(
            &format!("compiling test binary for `{tag}` ({entry_rel})"),
            &compile_res,
        ));
    }
    let run_res = run_cmd(&bin_path.display().to_string(), &[])?;
    if !run_res.ok {
        return Err(format_failure(
            &format!("running test binary for `{tag}`"),
            &run_res,
        ));
    }
    Ok(())
}

/// Simulate `r2r-compose` embedding: mount `src/lib.rs` (with `#![...]` stripped)
/// at `src/<part_name>/mod.rs` and sibling `src/*.rs` under `src/<part_name>/`,
/// wrapped by `pub mod <part_name>;`, then compile under `rustc -D warnings`.
pub fn check_composed_module_with_stubs(
    tag: &str,
    part_name: &str,
    files: &BTreeMap<String, String>,
    stubs: &[StubCrate],
) -> Result<(), String> {
    let Some(lib_rs) = files.get("src/lib.rs") else {
        return Err("composed module check requires `src/lib.rs` in files".to_string());
    };
    let part_mod = normalize_crate_name(part_name);
    let mut composed: BTreeMap<String, String> = BTreeMap::new();
    composed.insert("src/lib.rs".to_string(), format!("pub mod {part_mod};\n"));
    composed.insert(
        format!("src/{part_mod}/mod.rs"),
        strip_inner_crate_attrs(lib_rs),
    );
    for (rel, content) in files {
        if rel == "src/lib.rs" || rel == "src/main.rs" {
            continue;
        }
        if let Some(rest) = rel.strip_prefix("src/") {
            composed.insert(format!("src/{part_mod}/{rest}"), content.clone());
        }
    }
    check_crate_with_stubs(
        &format!("{tag}_composed"),
        &composed,
        "src/lib.rs",
        "lib",
        stubs,
    )
}
