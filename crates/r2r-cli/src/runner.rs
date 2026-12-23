use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Compute the cached build directory for `r2r run`.
///
/// Uses `out` when non-empty; otherwise `<parent_dir_of_file>/.r2r-build/<file_stem>`
/// (falling back to `.` when `file` has no parent directory).
pub(crate) fn resolve_build_dir(file: &str, out: &str) -> PathBuf {
    if !out.is_empty() {
        return PathBuf::from(out);
    }
    let path = Path::new(file);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("app");
    parent.join(".r2r-build").join(stem)
}

#[allow(clippy::too_many_arguments)]
pub fn run_run(
    file: &str,
    out: &str,
    debug: bool,
    pure: bool,
    fips: bool,
    pqc: bool,
    pass: &[String],
) -> Result<String, String> {
    let build_dir = resolve_build_dir(file, out);
    let build_dir_str = build_dir.to_string_lossy();

    crate::runtime::run_build(
        file,
        &build_dir_str,
        !debug,
        true,
        false,
        pure,
        fips,
        pqc,
        false,
    )?;

    let manifest_path = build_dir.join("Cargo.toml");
    if !manifest_path.is_file() {
        return Err(format!(
            "`r2r run` requires a Cargo-emitting domain; {file} emitted artifacts only (see {})",
            build_dir.display()
        ));
    }

    let mut cmd = Command::new("cargo");
    crate::runtime::dev_cmd::configure_cargo_dev_env(&mut cmd, !debug);
    cmd.arg("run");
    if !debug {
        cmd.arg("--release");
    }
    cmd.arg("--manifest-path").arg(&manifest_path);
    if !pass.is_empty() {
        cmd.arg("--");
        cmd.args(pass);
    }
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let status = cmd.status().map_err(|e| {
        format!(
            "failed to run `cargo run --manifest-path {}`: {e}",
            manifest_path.display()
        )
    })?;

    if status.success() {
        Ok(String::new())
    } else {
        let code = status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        Err(format!("cargo run exited with status {code}"))
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_build_dir;
    use std::path::PathBuf;

    #[test]
    fn resolve_build_dir_honors_explicit_out_and_defaults() {
        assert_eq!(
            resolve_build_dir("demo.rbst", "/tmp/custom"),
            PathBuf::from("/tmp/custom")
        );
        assert_eq!(
            resolve_build_dir("demo.rbst", ""),
            PathBuf::from("./.r2r-build/demo")
        );
        assert_eq!(
            resolve_build_dir("examples/video/intro.rbst", ""),
            PathBuf::from("examples/video/.r2r-build/intro")
        );
        assert_eq!(
            resolve_build_dir("/tmp/work/calc.rbst", ""),
            PathBuf::from("/tmp/work/.r2r-build/calc")
        );
    }
}
