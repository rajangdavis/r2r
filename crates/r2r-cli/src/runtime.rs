use crate::templates::{self, DomainCatalogEntry};
use r2r_core::{
    BuildManifest, CompilePolicy, DomainRegistry, FipsCryptoAudit, InvariantSuite, PhaseRecord,
    PqcCryptoAudit, ProfileReport, ReflectionTable,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const SKIP_DIRS: &[&str] = &[".git", ".hg", ".svn", "target", "build", "node_modules", "vendor", "tmp"];

#[path = "domains.rs"]
mod domains;
#[path = "dev_cmd.rs"]
pub(crate) mod dev_cmd;
#[path = "lock_pin.rs"]
mod lock_pin;

pub(crate) use self::domains::default_registry;

pub(crate) fn default_suite() -> InvariantSuite {
    InvariantSuite::default_universal()
}

pub(crate) fn read_source_file(file: &str) -> Result<String, String> {
    fs::read_to_string(file).map_err(|e| format!("cannot read `{file}`: {e}"))
}

fn is_valid_unit_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

#[derive(Serialize)]
struct CheckJson<'a> {
    file: &'a str,
    compiler: &'a str,
    domain: &'a str,
    schema_fp: &'a str,
    ok: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<r2r_core::diagnostic::Diagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<ProfileReport>,
}

#[derive(Serialize)]
struct InspectJson {
    #[serde(flatten)]
    reflection: ReflectionTable,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<ProfileReport>,
}

#[derive(Serialize)]
struct InspectManifestJson {
    #[serde(flatten)]
    manifest: BuildManifest,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<ProfileReport>,
}

#[derive(Serialize)]
struct ToolProbe {
    name: &'static str,
    required: bool,
    available: bool,
    version: Option<String>,
}

#[derive(Serialize)]
struct DomainStatus {
    gem: &'static str,
    domain: &'static str,
    roots: &'static [&'static str],
    engine: &'static str,
}

#[derive(Serialize)]
struct DoctorFipsJson {
    compiler_ready: bool,
    kat_passed: bool,
    policy_gates_passed: bool,
    checks: Vec<r2r_core::fips::KatResult>,
    lockfile_path: Option<String>,
    lockfile_audit: Option<FipsCryptoAudit>,
    host_kernel_fips: &'static str,
    cmvp_provider_guidance: &'static str,
}

#[derive(Serialize)]
struct DoctorPqcJson {
    compiler_ready: bool,
    kat_passed: bool,
    policy_gates_passed: bool,
    lockfile_clean: bool,
    lockfile_path: Option<String>,
    lockfile_error: Option<String>,
    checks: Vec<r2r_core::fips::KatResult>,
    lockfile_audit: Option<PqcCryptoAudit>,
    recommended_stack: &'static str,
}

#[derive(Serialize)]
struct DoctorJson {
    version: &'static str,
    engine: &'static str,
    layout: &'static str,
    workspace_root: String,
    ok: bool,
    tools: Vec<ToolProbe>,
    domains: Vec<DomainStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fips: Option<DoctorFipsJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pqc: Option<DoctorPqcJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<crate::doctor_provenance::DoctorProvenanceAudit>,
}

#[derive(Serialize)]
struct PackGroupJson {
    domain: &'static str,
    compilers: Vec<DomainStatus>,
}

fn env_strict(k: &str) -> bool {
    std::env::var(k).ok().is_some_and(|v| v.trim().eq_ignore_ascii_case("strict") || v.trim() == "1")
}

pub fn run_check(
    file: &str,
    format: &str,
    profile: bool,
    pure: bool,
    fips: bool,
    pqc: bool,
) -> Result<String, String> {
    let (fips, pqc) = (fips || env_strict("R2R_FIPS"), pqc || env_strict("R2R_PQC"));
    let src = read_source_file(file)?;
    let registry = default_registry();

    if let Some(root) = DomainRegistry::detect_root(&src).map_err(|e| e.to_string())? {
        if registry.get_by_root(&root).is_none() {
            let domain_desc = templates::find_entry_by_root(&root)
                .map(|e| format!("`{root}` ({})", e.gem))
                .unwrap_or_else(|| format!("`{root}`"));
            if fips {
                return Err(format!(
                    "--fips enforcement requires a native Rust domain; {domain_desc} is not yet native"
                ));
            }
            if pqc {
                return Err(format!(
                    "--pqc enforcement requires a native Rust domain; {domain_desc} is not yet native"
                ));
            }
            let argv = vec![
                "check".to_string(),
                file.to_string(),
                "--format".to_string(),
                format.to_string(),
            ];
            return exec_ruby_fallback(
                &argv,
                Some(&format!("domain root {domain_desc} is not yet native")),
            );
        }
    }

    let policy = CompilePolicy {
        forbid_rust_escape: pure,
        forbid_vacuous_laws: true,
        fips_strict: fips,
        pqc_strict: pqc, ..CompilePolicy::default()
    };
    let suite = default_suite();
    let unit = registry.check_unit(file, &src, &policy, &suite).map_err(|e| e.to_string())?;
    let warnings = registry.lint_unit(file, &src);
    if format == "json" {
        let payload = CheckJson { file, compiler: &unit.reflection.compiler, domain: &unit.reflection.domain, schema_fp: &unit.reflection.schema_fp, ok: true, warnings, profile: if profile { Some(unit.profile) } else { None } };
        return serde_json::to_string_pretty(&payload).map_err(|e| format!("failed to serialize check JSON: {e}"));
    }
    let mut out = format!("ok: {file} ({}) [fp={}]", unit.reflection.compiler, unit.reflection.schema_fp);
    for w in &warnings { out.push('\n'); out.push_str(&w.format_short(file)); }
    if profile { out.push('\n'); out.push_str(unit.profile.format_text().trim_end()); }
    Ok(out)
}

pub fn run_inspect(
    file: &str,
    format: &str,
    profile: bool,
    manifest: bool,
    catalog: bool,
    at: &str,
) -> Result<String, String> {
    if !at.is_empty() {
        return crate::inspect_expand::run_inspect_at(file, at, format);
    }
    let src = read_source_file(file)?;
    let registry = default_registry();

    if let Some(root) = DomainRegistry::detect_root(&src).map_err(|e| e.to_string())? {
        if registry.get_by_root(&root).is_none() {
            let domain_desc = templates::find_entry_by_root(&root)
                .map(|e| format!("`{root}` ({})", e.gem))
                .unwrap_or_else(|| format!("`{root}`"));
            let registered: Vec<String> = registry
                .list()
                .into_iter()
                .map(|d| format!("{} / {}", d.root_keyword(), d.name()))
                .collect();
            return Err(format!(
                "inspect is currently supported for native domains only (registered: {}); {domain_desc} is not yet native",
                registered.join(", ")
            ));
        }
    }

    let policy = CompilePolicy::default();
    let suite = default_suite();

    if manifest {
        let mut unit = registry
            .emit_unit(file, &src, &policy, &suite)
            .map_err(|e| e.to_string())?;
        crate::doctor_provenance::attach_ir_provenance(file, &src, &mut unit);
        let pass_names = suite.pass_names();
        let bm = BuildManifest::from_unit(&unit, &policy, &pass_names);

        if format == "json" {
            if !profile {
                let json = bm
                    .to_json_pretty()
                    .map_err(|e| format!("failed to serialize inspect manifest JSON: {e}"))?;
                return Ok(json.trim_end().to_string());
            }
            let payload = InspectManifestJson {
                manifest: bm,
                profile: Some(unit.profile),
            };
            return serde_json::to_string_pretty(&payload)
                .map_err(|e| format!("failed to serialize inspect manifest JSON: {e}"));
        }

        let mut out = bm.format_text().trim_end().to_string();
        if profile {
            out.push_str("\n\n");
            out.push_str(unit.profile.format_text().trim_end());
        }
        return Ok(out);
    }

    let unit = registry
        .check_unit(file, &src, &policy, &suite)
        .map_err(|e| e.to_string())?;

    if catalog {
        return crate::tier0::render_inspect_catalog(file, &src, &unit.reflection, format);
    }

    if format == "json" {
        let payload = InspectJson {
            reflection: unit.reflection,
            profile: if profile { Some(unit.profile) } else { None },
        };
        serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize inspect JSON: {e}"))
    } else {
        let mut out = unit.reflection.format_text().trim_end().to_string();
        if profile {
            out.push_str("\n\n");
            out.push_str(unit.profile.format_text().trim_end());
        }
        Ok(out)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_build(
    file: &str,
    out: &str,
    release: bool,
    emit_only: bool,
    profile: bool,
    pure: bool,
    fips: bool,
    pqc: bool,
    sandbox: bool,
) -> Result<String, String> {
    let (fips, pqc) = (fips || env_strict("R2R_FIPS"), pqc || env_strict("R2R_PQC"));
    let src = read_source_file(file)?;
    let registry = default_registry();

    if let Some(root) = DomainRegistry::detect_root(&src).map_err(|e| e.to_string())? {
        if registry.get_by_root(&root).is_none() {
            let domain_desc = templates::find_entry_by_root(&root)
                .map(|e| format!("`{root}` ({})", e.gem))
                .unwrap_or_else(|| format!("`{root}`"));
            if fips {
                return Err(format!(
                    "--fips enforcement requires a native Rust domain; {domain_desc} is not yet native"
                ));
            }
            if pqc {
                return Err(format!(
                    "--pqc enforcement requires a native Rust domain; {domain_desc} is not yet native"
                ));
            }
            let mut argv = vec!["build".to_string(), file.to_string()];
            if !out.is_empty() {
                argv.push("-o".to_string());
                argv.push(out.to_string());
            }
            if release {
                argv.push("--release".to_string());
            }
            if emit_only {
                argv.push("--emit-only".to_string());
            }
            return exec_ruby_fallback(
                &argv,
                Some(&format!("domain root {domain_desc} is not yet native")),
            );
        }
    }

    let policy = CompilePolicy {
        forbid_rust_escape: pure,
        forbid_vacuous_laws: true,
        fips_strict: fips,
        pqc_strict: pqc, release, ..CompilePolicy::default()
    };
    let suite = default_suite();
    let mut unit = registry
        .emit_unit(file, &src, &policy, &suite)
        .map_err(|e| e.to_string())?;

    crate::doctor_provenance::attach_ir_provenance(file, &src, &mut unit);
    lock_pin::apply_r2r_lock(&mut unit.files)?;
    let pass_names = suite.pass_names();
    let manifest = BuildManifest::from_unit(&unit, &policy, &pass_names);
    let manifest_json = manifest
        .to_json_pretty()
        .map_err(|e| format!("failed to serialize r2r-manifest.json: {e}"))?;
    unit.files
        .insert("r2r-manifest.json".to_string(), manifest_json);

    let out_dir = if out.is_empty() {
        let unit_name = if unit.reflection.unit_name.is_empty() {
            "app"
        } else {
            unit.reflection.unit_name.as_str()
        };
        let parent = Path::new(file).parent().unwrap_or_else(|| Path::new(""));
        if parent.as_os_str().is_empty() {
            PathBuf::from("build").join(unit_name)
        } else {
            parent.join("build").join(unit_name)
        }
    } else {
        PathBuf::from(out)
    };

    let prev_emitted = r2r_core::read_manifest_artifact_paths(&out_dir);
    let t_write = Instant::now();
    let mut report = if unit.binary_files.is_empty() {
        r2r_core::WriteReport::default()
    } else {
        r2r_core::write_emitted_bytes(&out_dir, &unit.binary_files)
            .map_err(|e| format!("failed to write binary assets to `{}`: {e}", out_dir.display()))?
    };
    let text = r2r_core::write_emitted_files(&out_dir, &unit.files)
        .map_err(|e| format!("failed to write emitted files to `{}`: {e}", out_dir.display()))?;
    report.written += text.written;
    report.unchanged += text.unchanged;
    r2r_core::prune_stale_emitted_files(&out_dir, &prev_emitted, &unit.files, &unit.binary_files)
        .map_err(|e| format!("failed to prune stale files in `{}`: {e}", out_dir.display()))?;
    let write_micros = u64::try_from(t_write.elapsed().as_micros()).unwrap_or(u64::MAX);
    unit.profile.phases.push(PhaseRecord {
        name: "write_files".to_string(),
        micros: write_micros,
        count: Some((report.written + report.unchanged) as u64),
    });
    unit.profile.total_micros = unit.profile.total_micros.saturating_add(write_micros);
    unit.profile.files_written = Some(report.written);
    unit.profile.files_unchanged = Some(report.unchanged);

    let has_cargo_toml = unit.files.contains_key("Cargo.toml");
    if !emit_only && has_cargo_toml {
        let mut cmd = Command::new("cargo");
        dev_cmd::configure_cargo_dev_env(&mut cmd, release);
        cmd.arg("build");
        if unit.files.contains_key("Cargo.lock") {
            cmd.arg("--locked");
        }
        if release {
            cmd.arg("--release");
        }
        let t_cargo = Instant::now();
        let output = cmd
            .current_dir(&out_dir)
            .output()
            .map_err(|e| format!("failed to run `cargo build` in `{}`: {e}", out_dir.display()))?;
        let cargo_micros = u64::try_from(t_cargo.elapsed().as_micros()).unwrap_or(u64::MAX);
        unit.profile.phases.push(PhaseRecord {
            name: "cargo_build".to_string(),
            micros: cargo_micros,
            count: None,
        });
        unit.profile.total_micros = unit.profile.total_micros.saturating_add(cargo_micros);
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let mut tail: Vec<&str> = stderr.lines().rev().take(25).collect();
            tail.reverse();
            return Err(format!(
                "cargo build failed in `{}` (exit {}):\n{}",
                out_dir.display(),
                output.status.code().unwrap_or(-1),
                tail.join("\n")
            ));
        }
    }

    let sandbox_paths = if sandbox {
        crate::superpowers::write_sandbox_artifacts(&out_dir, &manifest)?
    } else {
        Vec::new()
    };

    let verb = if emit_only || !has_cargo_toml { "emitted" } else { "built" };
    let mut summary = format!("{verb} {} ({} written, {} unchanged)", out_dir.display(), report.written, report.unchanged);
    if !sandbox_paths.is_empty() {
        let _ = write!(summary, "\nsandbox: {}", sandbox_paths.join(", "));
    }
    if profile {
        summary.push('\n');
        summary.push_str(unit.profile.format_text().trim_end());
    }
    Ok(summary)
}

fn probe_host_kernel_fips() -> &'static str {
    match fs::read_to_string("/proc/sys/crypto/fips_enabled") {
        Ok(val) => match val.trim() {
            "1" => "enabled",
            "0" => "disabled",
            _ => "unavailable",
        },
        Err(_) => "unavailable",
    }
}

fn find_workspace_cargo_lock(root: &Path) -> Option<PathBuf> {
    for candidate in [root.join("Cargo.lock"), root.join("r2r").join("Cargo.lock")] {
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    for start in [
        std::env::current_dir().ok(),
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf)),
    ]
    .into_iter()
    .flatten()
    {
        for anc in start.ancestors() {
            for candidate in [anc.join("Cargo.lock"), anc.join("r2r").join("Cargo.lock")] {
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

type LockfileBundle = (String, Result<(String, Vec<String>), String>);

fn read_workspace_lockfile_bundle(root: &Path) -> Option<LockfileBundle> {
    let lock_path = find_workspace_cargo_lock(root)?;
    let path_str = lock_path.display().to_string();
    let lock_content = match fs::read_to_string(&lock_path) {
        Ok(content) => content,
        Err(err) => return Some((path_str, Err(format!("cannot read `{}`: {err}", lock_path.display())))),
    };

    let mut toml_contents: Vec<String> = Vec::new();
    if let Some(lock_dir) = lock_path.parent() {
        let root_toml = lock_dir.join("Cargo.toml");
        if root_toml.is_file() {
            if let Ok(content) = fs::read_to_string(&root_toml) {
                toml_contents.push(content);
            }
        }
        let crates_dir = lock_dir.join("crates");
        if crates_dir.is_dir() {
            if let Ok(entries) = fs::read_dir(&crates_dir) {
                let mut member_tomls: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path().join("Cargo.toml"))
                    .filter(|p| p.is_file())
                    .collect();
                member_tomls.sort();
                for toml_path in member_tomls {
                    if let Ok(content) = fs::read_to_string(&toml_path) {
                        toml_contents.push(content);
                    }
                }
            }
        }
    }

    Some((path_str, Ok((lock_content, toml_contents))))
}

fn audit_workspace_lockfile(root: &Path) -> (Option<String>, Option<FipsCryptoAudit>) {
    let Some((path_str, bundle)) = read_workspace_lockfile_bundle(root) else {
        return (None, None);
    };
    let Ok((lock_content, toml_contents)) = bundle else {
        return (Some(path_str), None);
    };
    let toml_slices: Vec<&str> = toml_contents.iter().map(String::as_str).collect();
    let audit = r2r_core::audit_cargo_lock_runtime(&lock_content, &toml_slices);
    (Some(path_str), Some(audit))
}

fn audit_workspace_lockfile_pqc(
    root: &Path,
) -> (Option<String>, Option<String>, Option<PqcCryptoAudit>) {
    let Some((path_str, bundle)) = read_workspace_lockfile_bundle(root) else {
        return (None, None, None);
    };
    match bundle {
        Ok((lock_content, toml_contents)) => {
            let toml_slices: Vec<&str> = toml_contents.iter().map(String::as_str).collect();
            let audit = r2r_core::audit_cargo_lock_pqc_runtime(&lock_content, &toml_slices);
            (Some(path_str), None, Some(audit))
        }
        Err(err) => (Some(path_str), Some(err), None),
    }
}

pub fn run_doctor(format: &str, fips: bool, pqc: bool) -> Result<String, String> {
    let tools = vec![
        probe_tool("rustc", true, &["--version"]),
        probe_tool("cargo", true, &["--version"]),
        probe_tool("cargo-auditable", false, &["--version"]),
        probe_tool("cargo-audit", false, &["--version"]),
        probe_tool("cargo-deny", false, &["--version"]),
        probe_tool("ruby", false, &["--version"]),
        probe_tool("nsh", false, &["--version"]),
    ];
    let tools_ok = tools.iter().filter(|t| t.required).all(|t| t.available);
    let (layout, root) = detect_workspace_layout();
    let domains: Vec<DomainStatus> = templates::ENTRIES
        .iter()
        .chain(std::iter::once(&templates::COMPOSE_ENTRY))
        .map(domain_status)
        .collect();
    let fips_report = if fips {
        let self_test = r2r_core::run_fips_self_test();
        let (lockfile_path, lockfile_audit) = audit_workspace_lockfile(&root);
        let lockfile_ok = match (&lockfile_path, &lockfile_audit) {
            (Some(_), None) => false,
            (_, Some(a)) => a.passed,
            (None, None) => true,
        };
        let compiler_ready = self_test.passed && lockfile_ok;
        Some(DoctorFipsJson {
            compiler_ready,
            kat_passed: self_test.kat_passed,
            policy_gates_passed: self_test.policy_gates_passed,
            checks: self_test.checks,
            lockfile_path,
            lockfile_audit,
            host_kernel_fips: probe_host_kernel_fips(),
            cmvp_provider_guidance:
                "aws-lc-rs / aws-lc-fips-sys + rustls (CMVP-validated runtime crypto)",
        })
    } else {
        None
    };

    let pqc_report = if pqc {
        let self_test = r2r_core::run_pqc_self_test();
        let (lockfile_path, lockfile_error, lockfile_audit) = audit_workspace_lockfile_pqc(&root);
        let lockfile_clean = match (&lockfile_path, &lockfile_audit) {
            (Some(_), None) => false,
            (_, Some(a)) => a.passed,
            (None, None) => true,
        };
        let compiler_ready = self_test.passed && lockfile_clean;
        Some(DoctorPqcJson {
            compiler_ready,
            kat_passed: self_test.kat_passed,
            policy_gates_passed: self_test.policy_gates_passed,
            lockfile_clean,
            lockfile_path,
            lockfile_error,
            checks: self_test.checks,
            lockfile_audit,
            recommended_stack:
                "FIPS 203 ML-KEM-768/1024 + FIPS 204 ML-DSA-65/87 + FIPS 205 SLH-DSA + AES-256-GCM + SHA-384/512 + hybrid PQ TLS 1.3 X25519MLKEM768 (rustls + aws-lc-rs/aws-lc-fips-sys)",
        })
    } else {
        None
    };

    let provenance_audit = crate::doctor_provenance::discover_and_audit_manifest();
    let ok = tools_ok
        && fips_report.as_ref().is_none_or(|r| r.compiler_ready)
        && pqc_report.as_ref().is_none_or(|r| r.compiler_ready)
        && provenance_audit.as_ref().is_none_or(|p| p.passed);

    if format == "json" {
        let payload = DoctorJson {
            version: env!("CARGO_PKG_VERSION"),
            engine: "native",
            layout,
            workspace_root: root.display().to_string(),
            ok,
            tools,
            domains,
            fips: fips_report,
            pqc: pqc_report,
            provenance: provenance_audit,
        };
        let json = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize doctor JSON: {e}"))?;
        return if ok { Ok(json) } else { Err(json) };
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "r2r doctor (r2r {}, native)",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(out, "workspace: {layout} ({})", root.display());
    let _ = writeln!(out, "tools:");
    for t in &tools {
        let req = if t.required { "required" } else { "optional" };
        match &t.version {
            Some(v) => {
                let _ = writeln!(out, "  [ok]      {:<16} ({req}) {v}", t.name);
            }
            None => {
                let tag = if t.required { "[missing]" } else { "[absent] " };
                let _ = writeln!(out, "  {tag} {:<16} ({req})", t.name);
            }
        }
    }
    let _ = writeln!(out, "domains:");
    for d in &domains {
        let _ = writeln!(
            out,
            "  {:<12} domain={:<8} engine={:<13} roots={}",
            d.gem,
            d.domain,
            d.engine,
            d.roots.join(",")
        );
    }
    if let Some(f) = &fips_report {
        let _ = writeln!(out, "fips:");
        let _ = writeln!(out, "  compiler_ready: {}", f.compiler_ready);
        let _ = writeln!(out, "  kat_passed: {}", f.kat_passed);
        let _ = writeln!(out, "  policy_gates_passed: {}", f.policy_gates_passed);
        for check in &f.checks {
            let tag = if check.passed { "[ok]  " } else { "[fail]" };
            let _ = writeln!(out, "    {tag} {}: {}", check.name, check.detail);
        }
        match (&f.lockfile_path, &f.lockfile_audit) {
            (Some(path), Some(audit)) => {
                let providers = if audit.approved_providers.is_empty() {
                    "none".to_string()
                } else {
                    audit.approved_providers.join(", ")
                };
                let _ = writeln!(
                    out,
                    "  lockfile_audit: passed={} (packages_scanned={}, violations={}, approved_providers=[{providers}]) [{path}]",
                    audit.passed,
                    audit.packages_scanned,
                    audit.violations.len()
                );
            }
            (Some(path), None) => {
                let _ = writeln!(out, "  lockfile_audit: unreadable [{path}]");
            }
            (None, _) => {
                let _ = writeln!(out, "  lockfile_audit: none (no workspace Cargo.lock found)");
            }
        }
        let _ = writeln!(out, "  host_kernel_fips: {} (advisory)", f.host_kernel_fips);
        let _ = writeln!(
            out,
            "  cmvp_provider_guidance: {}",
            f.cmvp_provider_guidance
        );
    }
    if let Some(p) = &pqc_report {
        let _ = writeln!(out, "pqc:");
        let _ = writeln!(out, "  compiler_ready: {}", p.compiler_ready);
        let _ = writeln!(out, "  kat_passed: {}", p.kat_passed);
        let _ = writeln!(out, "  policy_gates_passed: {}", p.policy_gates_passed);
        let _ = writeln!(out, "  lockfile_clean: {}", p.lockfile_clean);
        for check in &p.checks {
            let tag = if check.passed { "[ok]  " } else { "[fail]" };
            let _ = writeln!(out, "    {tag} {}: {}", check.name, check.detail);
        }
        match (&p.lockfile_path, &p.lockfile_audit, &p.lockfile_error) {
            (Some(path), Some(audit), _) => {
                let providers = if audit.approved_providers.is_empty() {
                    "none".to_string()
                } else {
                    audit.approved_providers.join(", ")
                };
                let _ = writeln!(
                    out,
                    "  lockfile_audit: passed={} (packages_scanned={}, violations={}, approved_providers=[{providers}]) [{path}]",
                    audit.passed,
                    audit.packages_scanned,
                    audit.violations.len()
                );
            }
            (Some(path), None, Some(err)) => {
                let _ = writeln!(out, "  lockfile_audit: unreadable ({err}) [{path}]");
            }
            (Some(path), None, None) => {
                let _ = writeln!(out, "  lockfile_audit: unreadable [{path}]");
            }
            (None, _, _) => {
                let _ = writeln!(out, "  lockfile_audit: none (no workspace Cargo.lock found)");
            }
        }
        let _ = writeln!(out, "  recommended_stack: {}", p.recommended_stack);
    }
    if let Some(prov) = &provenance_audit {
        crate::doctor_provenance::format_doctor_provenance_text(prov, &mut out);
    }
    let rendered = out.trim_end().to_string();
    if ok { Ok(rendered) } else { Err(rendered) }
}

pub fn run_packs(format: &str) -> Result<String, String> {
    let groups: Vec<PackGroupJson> = templates::DOMAIN_ORDER
        .iter()
        .filter_map(|&domain| {
            let compilers: Vec<DomainStatus> = templates::ENTRIES
                .iter()
                .chain(std::iter::once(&templates::COMPOSE_ENTRY))
                .filter(|e| e.domain == domain)
                .map(domain_status)
                .collect();
            (!compilers.is_empty()).then_some(PackGroupJson { domain, compilers })
        })
        .collect();

    if format == "json" {
        return serde_json::to_string_pretty(&groups)
            .map_err(|e| format!("failed to serialize packs JSON: {e}"));
    }

    let mut out = String::new();
    for g in &groups {
        let _ = writeln!(out, "{}:", g.domain);
        for d in &g.compilers {
            let _ = writeln!(out, "  {:<12} domain={:<8} engine={:<13} roots={}", d.gem, d.domain, d.engine, d.roots.join(", "));
        }
    }
    Ok(out.trim_end().to_string())
}

pub fn run_domains(dir: &str) -> Result<String, String> {
    let root_path = PathBuf::from(if dir.is_empty() { "." } else { dir });
    if !root_path.is_dir() {
        return Err(format!(
            "directory `{}` does not exist or is not a directory",
            root_path.display()
        ));
    }

    let mut rbst_files = Vec::new();
    walk_rbst(&root_path, &mut rbst_files)?;
    rbst_files.sort();

    let mut by_gem: BTreeMap<&'static str, (&'static DomainCatalogEntry, Vec<String>)> =
        BTreeMap::new();
    let mut unknown: Vec<String> = Vec::new();

    for path in &rbst_files {
        let rel = path
            .strip_prefix(&root_path)
            .unwrap_or(path)
            .display()
            .to_string();
        let Ok(src) = fs::read_to_string(path) else {
            continue;
        };
        let entry = DomainRegistry::detect_root(&src)
            .ok()
            .flatten()
            .and_then(|r| templates::find_entry_by_root(&r));
        match entry {
            Some(e) => {
                by_gem
                    .entry(e.gem)
                    .or_insert_with(|| (e, Vec::new()))
                    .1
                    .push(rel);
            }
            None => unknown.push(rel),
        }
    }

    if by_gem.is_empty() && unknown.is_empty() {
        return Ok(format!("no .rbst files found under {}", root_path.display()));
    }

    let mut out = String::new();
    let _ = writeln!(out, "domains in {} ({} .rbst file(s)):", root_path.display(), rbst_files.len());
    for (gem, (entry, files)) in &by_gem {
        let engine = if entry.native { "native" } else { "ruby-fallback" };
        let _ = writeln!(out, "  {gem:<12} domain={:<8} engine={engine:<13} files={}", entry.domain, files.len());
        for f in files {
            let _ = writeln!(out, "    - {f}");
        }
    }
    if !unknown.is_empty() {
        let _ = writeln!(out, "  unknown      files={}", unknown.len());
        for f in &unknown {
            let _ = writeln!(out, "    - {f}");
        }
    }
    Ok(out.trim_end().to_string())
}

pub fn run_new(domain: &str, name: &str, out: &str, force: bool) -> Result<String, String> {
    let Some(entry) = templates::find_entry_by_name(domain) else {
        let known: Vec<&str> = templates::ENTRIES.iter().map(|e| e.gem).collect();
        return Err(format!(
            "unknown domain `{domain}` (known: {})",
            known.join(", ")
        ));
    };

    if !is_valid_unit_name(name) {
        return Err(format!(
            "invalid name `{name}`: must match ^[a-z][a-z0-9_]*$"
        ));
    }

    let out_dir = if out.is_empty() {
        PathBuf::from(".")
    } else {
        PathBuf::from(out)
    };
    let target = out_dir.join(format!("{name}.rbst"));
    if target.exists() && !force {
        return Err(format!(
            "`{}` already exists (pass --force to overwrite)",
            target.display()
        ));
    }

    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("failed to create directory `{}`: {e}", out_dir.display()))?;
    let template_key = if domain == "server" { "server" } else { entry.gem };
    let content = templates::starter_template(template_key, name);
    fs::write(&target, content)
        .map_err(|e| format!("failed to write `{}`: {e}", target.display()))?;
    Ok(target.display().to_string())
}

pub fn run_dev(file: &str, out: &str, release: bool) -> Result<String, String> {
    dev_cmd::run_dev(file, out, release)
}

pub fn run_lsp(_stdio: bool) -> Result<String, String> {
    crate::lsp::run_lsp_stdio()
}

pub fn run_install(dsl: &str, path: &str) -> Result<String, String> {
    let mut argv = vec!["install".to_string(), dsl.to_string()];
    if !path.is_empty() {
        argv.push("--path".to_string());
        argv.push(path.to_string());
    }
    exec_ruby_fallback(&argv, Some("`install` command is not yet native"))
}

pub fn run_version() -> Result<String, String> {
    Ok(format!("r2r {} (native)", env!("CARGO_PKG_VERSION")))
}

fn domain_status(entry: &DomainCatalogEntry) -> DomainStatus {
    DomainStatus {
        gem: entry.gem,
        domain: entry.domain,
        roots: entry.roots,
        engine: if entry.native { "native" } else { "ruby-fallback" },
    }
}

fn probe_tool(name: &'static str, required: bool, args: &[&str]) -> ToolProbe {
    match Command::new(name).args(args).output() {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            ToolProbe {
                name,
                required,
                available: true,
                version: line,
            }
        }
        _ => ToolProbe {
            name,
            required,
            available: false,
            version: None,
        },
    }
}

fn classify_root(dir: &Path) -> Option<(&'static str, PathBuf)> {
    if (dir.join("domains").is_dir() || dir.join("dialects").is_dir())
        && dir.join("kernel").join("r2r-core").is_dir()
    {
        return Some(("monorepo", dir.to_path_buf()));
    }
    if dir.join("r2r-core").is_dir()
        || templates::ENTRIES.iter().any(|e| dir.join(e.dir).is_dir())
    {
        return Some(("sibling", dir.to_path_buf()));
    }
    None
}

fn detect_workspace_layout() -> (&'static str, PathBuf) {
    if let Ok(env_root) = std::env::var("R2R_ROOT") {
        let trimmed = env_root.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if let Some(found) = classify_root(&p) {
                return found;
            }
        }
    }

    for start in [
        std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)),
        std::env::current_dir().ok(),
    ]
    .into_iter()
    .flatten()
    {
        for anc in start.ancestors() {
            if let Some(found) = classify_root(anc) {
                return found;
            }
        }
    }

    let fallback = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    ("standalone", fallback)
}

fn walk_rbst(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory `{}`: {e}", dir.display()))?;
    for item in entries {
        let Ok(entry) = item else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if SKIP_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            walk_rbst(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rbst") {
            out.push(path);
        }
    }
    Ok(())
}

fn find_r2r_core_libs() -> Option<(PathBuf, Option<PathBuf>)> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(env_root) = std::env::var("R2R_ROOT") {
        let trimmed = env_root.trim();
        if !trimmed.is_empty() {
            roots.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors() {
            roots.push(anc.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for anc in cwd.ancestors() {
            roots.push(anc.to_path_buf());
        }
    }

    for base in roots {
        for (core_rel, laws_rel) in [
            ("kernel/r2r-core/lib", "kernel/r2r-laws/lib"),
            ("r2r-core/lib", "r2r-laws/lib"),
        ] {
            let core_lib = base.join(core_rel);
            if core_lib.join("r2r_core.rb").is_file() {
                let laws_lib = base.join(laws_rel);
                let laws = laws_lib.is_dir().then_some(laws_lib);
                return Some((core_lib, laws));
            }
        }
    }
    None
}

fn resolve_domain_home() -> Option<String> {
    ["R2R_DOMAIN_HOME", "R2R_DIALECT_HOME"]
        .into_iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
}

fn exec_ruby_fallback(argv: &[String], hint: Option<&str>) -> Result<String, String> {
    if std::env::var("R2R_NO_RUBY_FALLBACK").as_deref() == Ok("1") {
        let detail = hint.unwrap_or("domain or command is not yet native");
        return Err(format!(
            "{detail}; Ruby fallback disabled by R2R_NO_RUBY_FALLBACK=1"
        ));
    }

    let (core_lib, laws_lib) = find_r2r_core_libs().ok_or_else(|| {
        let detail = hint.unwrap_or("domain or command requires Ruby fallback");
        format!(
            "{detail}, and r2r-core/lib could not be located (set R2R_ROOT to your r2r workspace)"
        )
    })?;

    let mut cmd = Command::new("ruby");
    cmd.arg("-I").arg(&core_lib);
    if let Some(laws) = &laws_lib {
        cmd.arg("-I").arg(laws);
    }
    cmd.arg("-rr2r_core")
        .arg("-e")
        .arg("exit R2rCore::Cli.run(ARGV)")
        .arg("--")
        .args(argv)
        .env("R2R_FORCE_RUBY", "1");
    if let Some(home) = resolve_domain_home() {
        cmd.env("R2R_DOMAIN_HOME", &home)
            .env("R2R_DIALECT_HOME", &home);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec();
        Err(format!("failed to exec ruby fallback: {err}"))
    }

    #[cfg(not(unix))]
    {
        let status = cmd
            .status()
            .map_err(|e| format!("failed to spawn ruby fallback: {e}"))?;
        std::process::exit(status.code().unwrap_or(1));
    }
}
