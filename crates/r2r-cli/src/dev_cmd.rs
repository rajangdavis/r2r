use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

#[path = "dev_port.rs"]
mod dev_port;

const WATCH_SKIP_DIRS: &[&str] = &[
    "target", "build", ".r2r-build", ".git", ".hg", ".svn",
    "node_modules", "vendor", "tmp", "storage", "log",
];
const WATCH_EXTS: &[&str] = &[
    "rbst", "html", "erb", "css", "js", "sql", "yml", "yaml", "toml", "json",
];

fn env_flag(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|v| {
        let t = v.trim();
        t == "1" || t.eq_ignore_ascii_case("true")
    })
}

fn has_cranelift_backend(sysroot: &Path) -> bool {
    let Ok(targets) = fs::read_dir(sysroot.join("lib").join("rustlib")) else {
        return false;
    };
    targets.flatten().any(|t| {
        fs::read_dir(t.path().join("codegen-backends"))
            .ok()
            .is_some_and(|ents| {
                ents.flatten().any(|e| {
                    e.file_name().to_str().is_some_and(|n| n.contains("cranelift"))
                })
            })
    })
}

fn cranelift_available() -> bool {
    static PROBE: OnceLock<bool> = OnceLock::new();
    *PROBE.get_or_init(|| {
        let sysroot = Command::new("rustc")
            .args(["+nightly", "--print", "sysroot"])
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());
        let ok = sysroot.is_some_and(|s| has_cranelift_backend(Path::new(&s)));
        if !ok {
            eprintln!("r2r: R2R_FAST_DEV=1 requested but nightly cranelift is unavailable; using default rustc");
        }
        ok
    })
}

pub(crate) fn configure_cargo_dev_env(cmd: &mut Command, release: bool) {
    if release || !env_flag("R2R_FAST_DEV") || !cranelift_available() {
        return;
    }
    cmd.env("RUSTUP_TOOLCHAIN", "nightly");
    let existing = std::env::var("RUSTFLAGS").unwrap_or_default();
    let extra = "-Z codegen-backend=cranelift -Z threads=4";
    let combined = if existing.trim().is_empty() {
        extra.to_string()
    } else {
        format!("{} {extra}", existing.trim_end())
    };
    cmd.env("RUSTFLAGS", combined);
}

pub(crate) fn parse_package_name(cargo_toml: &str) -> Option<String> {
    let mut in_pkg = false;
    for raw in cargo_toml.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() { continue; }
        if line.starts_with('[') && line.ends_with(']') {
            in_pkg = line == "[package]";
            continue;
        }
        if !in_pkg { continue; }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == "name" {
                let val = v.trim();
                if let Some(s) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                    return Some(s.to_string());
                }
                if let Some(s) = val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

pub(crate) fn resolve_binary_path(
    build_dir: &Path,
    pkg_name: &str,
    release: bool,
    cargo_target_dir: Option<&OsStr>,
) -> PathBuf {
    let target_dir = cargo_target_dir
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .map(|p| if p.is_relative() { build_dir.join(p) } else { p })
        .unwrap_or_else(|| build_dir.join("target"));
    let profile = if release { "release" } else { "debug" };
    let bin_name = format!("{pkg_name}{}", std::env::consts::EXE_SUFFIX);
    target_dir.join(profile).join(bin_name)
}

fn is_watched_path(path: &Path, entry_file: &Path) -> bool {
    path == entry_file
        || path.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
            WATCH_EXTS.iter().any(|w| w.eq_ignore_ascii_case(ext))
        })
}

pub(crate) fn snapshot_watch_tree(
    root: &Path,
    entry_file: &Path,
    build_dir: &Path,
) -> Vec<(PathBuf, Option<SystemTime>, u64)> {
    let canon_build = fs::canonicalize(build_dir).ok();
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue; };
        for ent in entries.flatten() {
            let path = ent.path();
            if path == build_dir {
                continue;
            }
            if let Some(cb) = canon_build.as_ref() {
                if fs::canonicalize(&path).ok().is_some_and(|cp| cp.starts_with(cb)) {
                    continue;
                }
            }
            let Ok(meta) = ent.metadata() else { continue; };
            if meta.is_dir() {
                let skip = ent.file_name().to_str().is_some_and(|n| WATCH_SKIP_DIRS.contains(&n));
                if !skip { stack.push(path); }
            } else if meta.is_file() && is_watched_path(&path, entry_file) {
                out.push((path, meta.modified().ok(), meta.len()));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub(crate) fn resolve_watch_root(entry_path: &Path) -> &Path {
    let parent = entry_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    match parent {
        Some(p) if p.file_name() == Some(OsStr::new("config")) => p
            .parent()
            .filter(|g| !g.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
        Some(p) => p,
        None => Path::new("."),
    }
}

fn absolutize_bin(bin: &Path) -> PathBuf {
    if bin.is_absolute() {
        return bin.to_path_buf();
    }
    fs::canonicalize(bin)
        .or_else(|_| std::env::current_dir().map(|d| d.join(bin)))
        .unwrap_or_else(|_| bin.to_path_buf())
}

fn is_static_in_place_edit(
    watch_root: &Path,
    prev: &[(PathBuf, Option<SystemTime>, u64)],
    next: &[(PathBuf, Option<SystemTime>, u64)],
) -> bool {
    if prev.len() != next.len() {
        return false;
    }
    let public_dir = watch_root.join("public");
    let mut any_changed = false;
    for (p, n) in prev.iter().zip(next.iter()) {
        if p.0 != n.0 {
            return false;
        }
        if p.1 != n.1 || p.2 != n.2 {
            if !p.0.starts_with(&public_dir) {
                return false;
            }
            any_changed = true;
        }
    }
    any_changed
}

fn build_dev_child_command(
    bin: &Path,
    run_dir: &Path,
    emit_dir: &Path,
    port_override: Option<u16>,
) -> Command {
    let abs_bin = absolutize_bin(bin);
    let mut cmd = Command::new(&abs_bin);
    cmd.current_dir(run_dir)
        .env("R2R_EMIT_DIR", absolutize_bin(emit_dir))
        .env("R2R_DEV_LIVE_ASSETS", "1")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(p) = port_override {
        cmd.env("PORT", p.to_string()).env_remove("HTTP_PORT");
    }
    cmd
}

fn spawn_dev_child(
    bin: &Path,
    run_dir: &Path,
    emit_dir: &Path,
    port_override: Option<u16>,
) -> Result<Child, String> {
    let mut cmd = build_dev_child_command(bin, run_dir, emit_dir, port_override);
    let prog = cmd.get_program().to_string_lossy().into_owned();
    cmd.spawn()
        .map_err(|e| format!("failed to spawn `{prog}`: {e}"))
}

fn log_port_fallback(listen: Option<&dev_port::DevListen>) {
    if let Some(declared) = listen.and_then(|l| l.fallback_from) {
        let l = listen.expect("fallback_from implies listen");
        eprintln!("r2r dev: port {declared} is in use on {}; falling back to port {}", l.bind, l.port);
    }
}

fn log_dev_running(pkg_name: &str, watch_root: &Path, listen: Option<&dev_port::DevListen>) {
    match listen {
        Some(l) => eprintln!("r2r dev: running {pkg_name} on http://{}:{} (watching {}; live public/ reload enabled)", l.bind, l.port, watch_root.display()),
        None => eprintln!("r2r dev: running {pkg_name} (watching {})", watch_root.display()),
    }
}

pub(crate) fn run_dev(file: &str, out: &str, release: bool) -> Result<String, String> {
    let build_dir = crate::runner::resolve_build_dir(file, out);
    let build_dir_str = build_dir.to_string_lossy().into_owned();
    eprintln!("r2r dev: building {file}...");
    crate::runtime::run_build(file, &build_dir_str, release, false, false, false, false, false, false)?;

    let manifest_path = build_dir.join("Cargo.toml");
    if !manifest_path.is_file() {
        return Err(format!("`r2r dev` requires a Cargo-emitting domain; {file} emitted artifacts only (see {})", build_dir.display()));
    }
    let cargo_toml = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read `{}`: {e}", manifest_path.display()))?;
    let pkg_name = parse_package_name(&cargo_toml)
        .ok_or_else(|| format!("missing [package] name in `{}`", manifest_path.display()))?;
    let target_env = std::env::var_os("CARGO_TARGET_DIR");
    let bin = resolve_binary_path(&build_dir, &pkg_name, release, target_env.as_deref());

    if env_flag("R2R_DEV_ONCE") {
        if !bin.is_file() {
            return Err(format!("expected built binary `{}` not found", bin.display()));
        }
        return Ok(format!("r2r dev ready: {} ({})", bin.display(), build_dir.display()));
    }

    let entry_path = Path::new(file);
    let watch_root = resolve_watch_root(entry_path);
    let mut snapshot = snapshot_watch_tree(watch_root, entry_path, &build_dir);
    let listen = dev_port::resolve_from_env(&build_dir);
    log_port_fallback(listen.as_ref());
    let port_override = listen.as_ref().and_then(|l| l.env_override.then_some(l.port));
    let mut child: Option<Child> = Some(spawn_dev_child(&bin, watch_root, &build_dir, port_override)?);
    log_dev_running(&pkg_name, watch_root, listen.as_ref());

    loop {
        std::thread::sleep(Duration::from_millis(300));
        if let Some(ch) = child.as_mut() {
            match ch.try_wait() {
                Ok(Some(status)) => {
                    eprintln!("r2r dev: process exited ({status}); waiting for file changes...");
                    child = None;
                }
                Ok(None) => {}
                Err(e) => {
                    eprintln!("r2r dev: process wait error: {e}");
                    child = None;
                }
            }
        }
        let next = snapshot_watch_tree(watch_root, entry_path, &build_dir);
        if next != snapshot {
            if child.is_some() && is_static_in_place_edit(watch_root, &snapshot, &next) {
                snapshot = next;
                eprintln!("r2r dev: public/ asset updated — serving live (no rebuild)");
                continue;
            }
            snapshot = next;
            eprintln!("r2r dev: change detected, rebuilding...");
            match crate::runtime::run_build(file, &build_dir_str, release, false, false, false, false, false, false) {
                Ok(_) => {
                    if let Some(mut prev) = child.take() {
                        let _ = prev.kill();
                        let _ = prev.wait();
                    }
                    let listen = dev_port::resolve_from_env(&build_dir);
                    log_port_fallback(listen.as_ref());
                    let port_override = listen.as_ref().and_then(|l| l.env_override.then_some(l.port));
                    match spawn_dev_child(&bin, watch_root, &build_dir, port_override) {
                        Ok(c) => {
                            child = Some(c);
                            log_dev_running(&pkg_name, watch_root, listen.as_ref());
                        }
                        Err(e) => eprintln!("r2r dev: {e}"),
                    }
                }
                Err(e) => eprintln!("r2r dev: rebuild failed (keeping previous process): {e}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{absolutize_bin, build_dev_child_command, has_cranelift_backend, is_static_in_place_edit, parse_package_name, resolve_binary_path, resolve_watch_root, run_dev, snapshot_watch_tree};
    use std::ffi::OsStr;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_tmp(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let dir = std::env::temp_dir().join(format!("r2r-dev-cmd-{tag}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn parse_package_name_reads_package_section_only() {
        let toml = "[workspace]\nname = \"ignored\"\n[package]\nversion = \"0.1.0\"\nname = \"demo_app\" # inline\n[dependencies]\nname = \"also_ignored\"\n";
        assert_eq!(parse_package_name(toml).as_deref(), Some("demo_app"));
        assert_eq!(resolve_watch_root(Path::new("config/application.rbst")), Path::new("."));
        assert_eq!(resolve_watch_root(Path::new("app/config/application.rbst")), Path::new("app"));
    }

    #[test]
    fn resolve_binary_path_handles_target_dir_and_profile() {
        let bd = Path::new("/tmp/app-build");
        let suf = std::env::consts::EXE_SUFFIX;
        assert_eq!(
            resolve_binary_path(bd, "web", false, None),
            PathBuf::from(format!("/tmp/app-build/target/debug/web{suf}"))
        );
        assert_eq!(
            resolve_binary_path(bd, "web", true, Some(OsStr::new("/cache/target"))),
            PathBuf::from(format!("/cache/target/release/web{suf}"))
        );
        assert_eq!(
            resolve_binary_path(bd, "web", false, Some(OsStr::new(""))),
            PathBuf::from(format!("/tmp/app-build/target/debug/web{suf}"))
        );
    }

    #[test]
    fn snapshot_watch_tree_skips_build_dirs_and_detects_edits() {
        let root = make_tmp("watch");
        let entry = root.join("app.rbst");
        let out_dir = root.join("custom_out");
        fs::create_dir_all(root.join("target")).unwrap();
        fs::create_dir_all(root.join("build")).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(&entry, "cli \"x\" do end\n").unwrap();
        fs::write(root.join("target/ignored.rbst"), "ignored").unwrap();
        fs::write(root.join("build/ignored.rbst"), "ignored").unwrap();
        fs::write(out_dir.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        let s1 = snapshot_watch_tree(&root, &entry, &out_dir);
        assert_eq!(s1.len(), 1);
        assert_eq!(s1[0].0, entry);
        fs::write(&entry, "cli \"x\", version: \"0.1.0\" do end\n").unwrap();
        let s2 = snapshot_watch_tree(&root, &entry, &out_dir);
        assert_ne!(s1, s2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_binary_path_rel_target_and_cranelift_sysroot_probe() {
        let bd = Path::new("/tmp/app-build");
        let rel = resolve_binary_path(bd, "demo", false, Some(OsStr::new("rel-target")));
        assert_eq!(rel, PathBuf::from(format!("/tmp/app-build/rel-target/debug/demo{}", std::env::consts::EXE_SUFFIX)));
        let abs = absolutize_bin(Path::new("rel/path/bin"));
        assert!(abs.is_absolute());

        let sysroot = make_tmp("sysroot");
        assert!(!has_cranelift_backend(&sysroot));
        let cb = sysroot.join("lib/rustlib/x86_64-unknown-linux-gnu/codegen-backends");
        fs::create_dir_all(&cb).unwrap();
        fs::write(cb.join("librustc_codegen_cranelift-nightly.so"), b"").unwrap();
        assert!(has_cranelift_backend(&sysroot));
        let _ = fs::remove_dir_all(&sysroot);
    }

    #[test]
    fn build_dev_child_command_sets_absolute_emit_dir() {
        let cmd = build_dev_child_command(
            Path::new("rel/bin"),
            Path::new("app"),
            Path::new("rel/build/dev"),
            None,
        );
        assert_eq!(cmd.get_current_dir(), Some(Path::new("app")));
        let emit_dir = cmd
            .get_envs()
            .find(|(k, _)| *k == OsStr::new("R2R_EMIT_DIR"))
            .and_then(|(_, v)| v)
            .expect("R2R_EMIT_DIR should be set");
        let emit_path = Path::new(emit_dir);
        assert!(emit_path.is_absolute(), "expected absolute R2R_EMIT_DIR, got {:?}", emit_path);
        assert!(emit_path.ends_with(Path::new("rel/build/dev")));
        let live_assets = cmd
            .get_envs()
            .find(|(k, _)| *k == OsStr::new("R2R_DEV_LIVE_ASSETS"))
            .and_then(|(_, v)| v)
            .expect("R2R_DEV_LIVE_ASSETS should be set");
        assert_eq!(live_assets, OsStr::new("1"));
    }

    #[test]
    fn is_static_in_place_edit_matches_existing_public_files_only() {
        let root = Path::new("/tmp/demo_app");
        let app_rbst = root.join("config/application.rbst");
        let css = root.join("public/site.css");
        let js = root.join("public/app.js");
        let t1 = Some(UNIX_EPOCH + std::time::Duration::from_secs(10));
        let t2 = Some(UNIX_EPOCH + std::time::Duration::from_secs(20));
        let base = vec![
            (app_rbst.clone(), t1, 100),
            (js.clone(), t1, 50),
            (css.clone(), t1, 200),
        ];
        assert!(!is_static_in_place_edit(root, &base, &base));
        let css_edited = vec![
            (app_rbst.clone(), t1, 100),
            (js.clone(), t1, 50),
            (css.clone(), t2, 210),
        ];
        assert!(is_static_in_place_edit(root, &base, &css_edited));
        let rbst_edited = vec![
            (app_rbst.clone(), t2, 105),
            (js.clone(), t1, 50),
            (css.clone(), t1, 200),
        ];
        assert!(!is_static_in_place_edit(root, &base, &rbst_edited));
        let mixed_edited = vec![
            (app_rbst.clone(), t2, 105),
            (js.clone(), t1, 50),
            (css.clone(), t2, 210),
        ];
        assert!(!is_static_in_place_edit(root, &base, &mixed_edited));
        let added = vec![
            (app_rbst.clone(), t1, 100),
            (js.clone(), t1, 50),
            (root.join("public/new.css"), t2, 10),
            (css.clone(), t1, 200),
        ];
        assert!(!is_static_in_place_edit(root, &base, &added));
        let removed = vec![
            (app_rbst.clone(), t1, 100),
            (css.clone(), t1, 200),
        ];
        assert!(!is_static_in_place_edit(root, &base, &removed));
    }
    #[test]
    fn run_dev_does_not_force_feature_superset_env() {
        let before = std::env::var_os("R2R_DEV_FEATURE_SUPERSET");
        let dir = make_tmp("no-superset");
        let missing = dir.join("missing.rbst");
        let out = dir.join("build");
        let res = run_dev(&missing.to_string_lossy(), &out.to_string_lossy(), false);
        assert!(res.is_err(), "missing entry file should return Err");
        assert_eq!(
            std::env::var_os("R2R_DEV_FEATURE_SUPERSET"),
            before,
            "run_dev must not force R2R_DEV_FEATURE_SUPERSET on"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_dev_child_command_applies_port_override() {
        let cmd = build_dev_child_command(Path::new("rel/bin"), Path::new("app"), Path::new("rel/build/dev"), Some(8099));
        assert_eq!(cmd.get_envs().find(|(k, _)| *k == OsStr::new("PORT")).and_then(|(_, v)| v), Some(OsStr::new("8099")));
        assert_eq!(cmd.get_envs().find(|(k, _)| *k == OsStr::new("HTTP_PORT")), Some((OsStr::new("HTTP_PORT"), None)));
    }
}
