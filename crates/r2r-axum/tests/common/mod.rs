#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub fn shared_emitted_target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| {
            let p = PathBuf::from(d);
            let abs = if p.is_absolute() {
                p
            } else {
                std::env::current_dir().map(|cwd| cwd.join(&p)).unwrap_or(p)
            };
            abs.join("axum_emitted_shared")
        })
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_axum_emitted_shared"))
}

pub fn is_offline_cache_miss(stderr: &str) -> bool {
    stderr.contains("--offline")
        || stderr.contains("no matching package named")
        || stderr.contains("attempting to make an HTTP request")
        || stderr.contains("failed to select a version")
        || stderr.contains("cannot access the network")
}

pub fn run_cargo_offline_first(
    subcmd_and_flags: &[&str],
    manifest_path: &Path,
    target_dir: Option<&Path>,
    deny_warnings: bool,
) -> Output {
    let run = |offline: bool| -> Output {
        let mut cmd = Command::new("cargo");
        if let Some(dir) = manifest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            cmd.current_dir(dir);
        }
        cmd.args(subcmd_and_flags);
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path").arg(manifest_path);
        if let Some(td) = target_dir {
            cmd.arg("--target-dir").arg(td);
        }
        if deny_warnings {
            cmd.env("RUSTFLAGS", "-Dwarnings");
        }
        cmd.output().expect("cargo should execute")
    };

    let out = run(true);
    if !out.status.success() && is_offline_cache_miss(&String::from_utf8_lossy(&out.stderr)) {
        return run(false);
    }
    out
}
