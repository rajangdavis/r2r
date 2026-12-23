#[cfg(feature = "full")]
#[path = "domains_gpui.rs"]
mod domains_gpui;
#[cfg(feature = "full")]
#[path = "domains_tui.rs"]
mod domains_tui;

#[cfg(feature = "full")]
use domains_gpui::{compile_gpui_part, WorkspaceGpuiDomain};
#[cfg(feature = "full")]
use domains_tui::{compile_tui_part, WorkspaceRatatuiDomain};
use r2r_compose::{
    AnalyzedLink, McpClientArtifact, PartArtifact, PartKind, PartProvider, PartSpec,
};
use r2r_core::emit_rust::{rewrite_crate_root_imports, rewrite_crate_to_self, strip_inner_crate_attrs};
use r2r_core::{CompileError, Domain, DomainRegistry};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Build the default native Rust domain registry covering all 15 core domain compilers
/// (`clap`, `jiff`, `glsl`, `fframes`, `ratatui`, `rmcp`, `gpui`, `nsh`, `axum`, `zero_core`, `midi`, `audio`, `dsp`, `slm`, `laws`),
/// the 5 composable web-stack compilers (`hyper`, `tower`, `sql`, `html`, `jobs`), and
/// `r2r-compose` — 22 native roots.
pub(crate) fn default_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(r2r_clap::ClapDomain))
        .expect("register r2r-clap");
    reg.register(Box::new(r2r_jiff::JiffDomain))
        .expect("register r2r-jiff");
    #[cfg(feature = "full")]
    {
        reg.register(Box::new(r2r_glsl::GlslDomain)).expect("register r2r-glsl");
        reg.register(Box::new(r2r_fframes::FframesDomain)).expect("register r2r-fframes");
        reg.register(Box::new(WorkspaceRatatuiDomain)).expect("register r2r-ratatui");
        reg.register(Box::new(WorkspaceGpuiDomain)).expect("register r2r-gpui");
        reg.register(Box::new(r2r_nsh::NshDomain)).expect("register r2r-nsh");
    }
    reg.register(Box::new(r2r_rmcp::RmcpDomain))
        .expect("register r2r-rmcp");
    reg.register(Box::new(r2r_axum::AxumDomain))
        .expect("register r2r-axum");
    reg.register(Box::new(r2r_axum::AxumServerDomain))
        .expect("register r2r-axum server");
    reg.register(Box::new(r2r_hyper::HyperDomain))
        .expect("register r2r-hyper");
    reg.register(Box::new(r2r_tower::TowerDomain))
        .expect("register r2r-tower");
    reg.register(Box::new(r2r_sql::SqlDomain))
        .expect("register r2r-sql");
    reg.register(Box::new(r2r_html::HtmlDomain))
        .expect("register r2r-html");
    reg.register(Box::new(r2r_jobs::JobsDomain))
        .expect("register r2r-jobs");
    reg.register(Box::new(r2r_zero_dsl::ZeroCoreDomain))
        .expect("register r2r-zero-dsl");
    #[cfg(feature = "full")]
    {
        reg.register(Box::new(r2r_midir::MidirDomain)).expect("register r2r-midir");
        reg.register(Box::new(r2r_audio::AudioDomain)).expect("register r2r-audio");
        reg.register(Box::new(r2r_dsp::DspDomain)).expect("register r2r-dsp");
        reg.register(Box::new(r2r_slm::SlmDomain)).expect("register r2r-slm");
    }
    reg.register(Box::new(r2r_core::LawsDomain))
        .expect("register r2r-laws");
    reg.register(Box::new(r2r_compose::ComposeDomain::with_provider(
        Arc::new(NativePartProvider),
    )))
    .expect("register r2r-compose");
    reg
}

/// Bridges `r2r-compose` built parts to the native workspace domain emitters.
#[derive(Debug, Default, Clone, Copy)]
struct NativePartProvider;

impl PartProvider for NativePartProvider {
    fn compile_part(
        &self,
        part: &PartSpec,
        resolved_path: &str,
        source: &str,
    ) -> Result<Option<PartArtifact>, CompileError> {
        let PartKind::DomainFile { dsl, crate_name, .. } = &part.kind else {
            return Ok(None);
        };
        if source.trim().is_empty() {
            return Ok(None);
        }

        if dsl == "mcp" {
            return compile_mcp_part(resolved_path, source).map(Some);
        }
        if dsl == "ui" && crate_name.as_deref() == Some("nsh") {
            #[cfg(feature = "full")] return compile_nsh_part(resolved_path, source).map(Some);
            #[cfg(not(feature = "full"))] return Err(full_feature_required("nsh"));
        }
        if dsl == "ui" {
            #[cfg(feature = "full")] return compile_gpui_part(resolved_path, source, &[]).map(Some);
            #[cfg(not(feature = "full"))] return Err(full_feature_required("ui"));
        }
        if dsl == "tui" {
            #[cfg(feature = "full")] return compile_tui_part(resolved_path, source, &[]).map(Some);
            #[cfg(not(feature = "full"))] return Err(full_feature_required("tui"));
        }

        let (emitted, emitted_binaries) = if dsl.as_str() == "web" {
            let ir = r2r_axum::compile(resolved_path, source)?;
            let files = r2r_axum::emit_files(&ir);
            (files, ir.emitted_binaries)
        } else {
            let Some(res) = emit_native_part(dsl.as_str(), resolved_path, source) else {
                return Ok(None);
            };
            // Fail closed: propagate real domain CompileError instead of masking it behind a stub.
            (res?, BTreeMap::new())
        };

        let prefer_lib = matches!(
            dsl.as_str(),
            "zero_core" | "temporal" | "tui" | "shader" | "video" | "audio"
        );
        let primary_key = if prefer_lib {
            if emitted.contains_key("src/lib.rs") {
                "src/lib.rs"
            } else if emitted.contains_key("src/main.rs") {
                "src/main.rs"
            } else {
                return Ok(None);
            }
        } else if emitted.contains_key("src/main.rs") {
            "src/main.rs"
        } else if emitted.contains_key("src/lib.rs") {
            "src/lib.rs"
        } else {
            return Ok(None);
        };

        let mut raw_extra: BTreeMap<String, String> = BTreeMap::new();
        for (rel, body) in &emitted {
            if rel == primary_key {
                continue;
            }
            if primary_key == "src/lib.rs" && rel == "src/main.rs" {
                continue;
            }
            if let Some(sub_rel) = rel.strip_prefix("src/") {
                raw_extra.insert(sub_rel.to_string(), body.clone());
            }
        }

        let local_mods = collect_local_mods(&raw_extra);
        let local_mod_refs: Vec<&str> = local_mods.iter().map(String::as_str).collect();

        let raw_primary = &emitted[primary_key];
        let adapted = adapt_module_source(dsl.as_str(), raw_primary);
        let module_rs = rewrite_crate_to_self(&adapted, &local_mod_refs);

        let mut extra_files = BTreeMap::new();
        for (sub_rel, body) in raw_extra {
            let cleaned = strip_inner_crate_attrs(&body);
            let rewritten = rewrite_crate_root_imports(&cleaned, &local_mod_refs);
            extra_files.insert(sub_rel, rewritten);
        }

        // Web parts may emit non-src assets (migrations, static files, templates).
        // Preserve them at the composed crate root, but never leak the standalone
        // part's Cargo.toml/Cargo.lock (the composed manifest owns those).
        let mut assets = BTreeMap::new();
        let mut binary_assets = BTreeMap::new();
        if dsl.as_str() == "web" {
            for (rel, body) in &emitted {
                if rel.starts_with("src/") || rel == "Cargo.toml" || rel == "Cargo.lock" { continue; }
                assets.insert(rel.clone(), body.clone());
            }
            for (rel, bytes) in emitted_binaries {
                if rel.starts_with("src/") || rel == "Cargo.toml" || rel == "Cargo.lock" { continue; }
                match String::from_utf8(bytes) {
                    Ok(text) => { assets.insert(rel, text); }
                    Err(e) => { binary_assets.insert(rel, e.into_bytes()); }
                }
            }
        }

        let (deps, dev_deps) = emitted
            .get("Cargo.toml")
            .map(|toml| parse_cargo_deps(toml))
            .unwrap_or_default();

        let is_server = matches!(dsl.as_str(), "mcp" | "web");
        let entry_from_fn = if dsl == "cli" && module_rs.contains("pub fn run_from(") {
            Some("run_from".to_string())
        } else {
            None
        };

        // Composed SLM parts opt into `std` by default so in-process callers get
        // `DirectIoEngramFile` and `infer_direct`; the standalone crate stays `#![no_std]`.
        let mut features: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if dsl == "slm" {
            features.insert("default".to_string(), vec!["std".to_string()]);
            features.insert("std".to_string(), Vec::new());
        }

        Ok(Some(PartArtifact {
            module_rs,
            extra_files,
            deps,
            dev_deps,
            assets,
            binary_assets,
            features,
            entry_fn: "run".to_string(),
            entry_from_fn,
            entry_async: is_server,
            main_thread: dsl == "ui",
            serves: is_server,
            serve_flag: None,
        }))
    }

    fn compile_part_with_links(
        &self,
        part: &PartSpec,
        resolved_path: &str,
        source: &str,
        #[cfg_attr(not(feature = "full"), allow(unused_variables))] links: &[AnalyzedLink],
    ) -> Result<Option<PartArtifact>, CompileError> {
        let PartKind::DomainFile { dsl, crate_name, .. } = &part.kind else {
            return Ok(None);
        };
        if source.trim().is_empty() {
            return Ok(None);
        }
        if dsl == "ui" && crate_name.as_deref() != Some("nsh") {
            #[cfg(feature = "full")] return compile_gpui_part(resolved_path, source, links).map(Some);
            #[cfg(not(feature = "full"))] return Err(full_feature_required("ui"));
        }
        if dsl == "tui" {
            #[cfg(feature = "full")] return compile_tui_part(resolved_path, source, links).map(Some);
            #[cfg(not(feature = "full"))] return Err(full_feature_required("tui"));
        }
        self.compile_part(part, resolved_path, source)
    }

    fn compile_mcp_client(
        &self,
        provider_part: &PartSpec,
        resolved_path: &str,
        source: &str,
        bin_name: &str,
    ) -> Result<Option<McpClientArtifact>, CompileError> {
        let PartKind::DomainFile { dsl, .. } = &provider_part.kind else {
            return Ok(None);
        };
        if dsl != "mcp" || source.trim().is_empty() {
            return Ok(None);
        }
        let ir = r2r_rmcp::compile(resolved_path, source)?;
        let art = r2r_rmcp::emit::client_rs(&ir, &provider_part.name, bin_name)?;
        Ok(Some(McpClientArtifact {
            source: art.source,
            default_addr: art.default_addr,
            deps: art.deps,
        }))
    }

    fn part_reflection(
        &self,
        part: &PartSpec,
        resolved_path: &str,
        source: &str,
    ) -> Result<Option<r2r_core::ReflectionTable>, CompileError> {
        let PartKind::DomainFile { dsl, crate_name, .. } = &part.kind else {
            return Ok(None);
        };
        if source.trim().is_empty() {
            return Ok(None);
        }
        let mut profiler = r2r_core::Profiler::new(resolved_path, source.len());
        let res = match dsl.as_str() {
            "cli" => Some(r2r_clap::ClapDomain.compile_check(resolved_path, source, &mut profiler)),
            "zero_core" => Some(r2r_zero_dsl::ZeroCoreDomain.compile_check(resolved_path, source, &mut profiler)),
            "temporal" => Some(r2r_jiff::JiffDomain.compile_check(resolved_path, source, &mut profiler)),
            "mcp" => Some(r2r_rmcp::RmcpDomain.compile_check(resolved_path, source, &mut profiler)),
            "web" => {
                if DomainRegistry::detect_root(source).ok().flatten().as_deref() == Some("server") {
                    Some(r2r_axum::AxumServerDomain.compile_check(resolved_path, source, &mut profiler))
                } else {
                    Some(r2r_axum::AxumDomain.compile_check(resolved_path, source, &mut profiler))
                }
            }
            #[cfg(feature = "full")] "ui" if crate_name.as_deref() == Some("nsh") => Some(r2r_nsh::NshDomain.compile_check(resolved_path, source, &mut profiler)),
            #[cfg(feature = "full")] "ui" => Some(WorkspaceGpuiDomain.compile_check(resolved_path, source, &mut profiler)),
            #[cfg(feature = "full")] "tui" => Some(r2r_ratatui::RatatuiDomain.compile_check(resolved_path, source, &mut profiler)),
            #[cfg(feature = "full")] "shader" => Some(r2r_glsl::GlslDomain.compile_check(resolved_path, source, &mut profiler)),
            #[cfg(feature = "full")] "slm" => Some(r2r_slm::SlmDomain.compile_check(resolved_path, source, &mut profiler)),
            #[cfg(feature = "full")] "video" => Some(r2r_fframes::FframesDomain.compile_check(resolved_path, source, &mut profiler)),
            #[cfg(feature = "full")] "audio" => match DomainRegistry::detect_root(source).ok().flatten().as_deref() {
                Some("audio") => Some(r2r_audio::AudioDomain.compile_check(resolved_path, source, &mut profiler)),
                Some("dsp") => Some(r2r_dsp::DspDomain.compile_check(resolved_path, source, &mut profiler)),
                _ => Some(r2r_midir::MidirDomain.compile_check(resolved_path, source, &mut profiler)),
            },
            #[cfg(not(feature = "full"))] "ui" if crate_name.as_deref() == Some("nsh") => Some(Err(full_feature_required("nsh"))),
            #[cfg(not(feature = "full"))] "ui" | "tui" | "shader" | "slm" | "video" | "audio" => Some(Err(full_feature_required(dsl.as_str()))),
            _ => None,
        };
        res.transpose()
    }
}

fn compile_mcp_part(resolved_path: &str, source: &str) -> Result<PartArtifact, CompileError> {
    let ir = r2r_rmcp::compile(resolved_path, source)?;
    let mut part_files = r2r_rmcp::emit::part_files(&ir);
    let deps = r2r_rmcp::emit::cargo::collect_deps(&ir);
    let raw_mod = part_files.remove("mod.rs").unwrap_or_default();

    let local_mods = collect_local_mods(&part_files);
    let local_mod_refs: Vec<&str> = local_mods.iter().map(String::as_str).collect();
    let module_rs = rewrite_crate_to_self(&strip_inner_crate_attrs(&raw_mod), &local_mod_refs);

    let mut extra_files = BTreeMap::new();
    for (rel, body) in part_files {
        let cleaned = strip_inner_crate_attrs(&body);
        let rewritten = rewrite_crate_root_imports(&cleaned, &local_mod_refs);
        extra_files.insert(rel, rewritten);
    }

    Ok(PartArtifact {
        module_rs,
        extra_files,
        deps,
        dev_deps: BTreeMap::new(),
        assets: BTreeMap::new(),
        binary_assets: BTreeMap::new(),
        features: BTreeMap::new(),
        entry_fn: "run".to_string(),
        entry_from_fn: None,
        entry_async: true,
        main_thread: false,
        serves: true,
        serve_flag: None,
    })
}

#[cfg(feature = "full")]
fn compile_nsh_part(resolved_path: &str, source: &str) -> Result<PartArtifact, CompileError> {
    let ir = r2r_nsh::compile(resolved_path, source)?;
    let pf = r2r_nsh::emit::part_files(&ir);

    Ok(PartArtifact {
        module_rs: pf.mod_rs,
        extra_files: pf.extra_files,
        deps: pf.deps,
        dev_deps: pf.dev_deps,
        assets: pf.assets,
        binary_assets: BTreeMap::new(),
        features: pf.features,
        entry_fn: "run".to_string(),
        entry_from_fn: None,
        entry_async: false,
        main_thread: true,
        serves: false,
        serve_flag: None,
    })
}

fn emit_native_part(
    dsl: &str,
    path: &str,
    source: &str,
) -> Option<Result<BTreeMap<String, String>, CompileError>> {
    match dsl {
        "cli" => Some(r2r_clap::ClapDomain.emit(path, source)),
        "zero_core" => Some(r2r_zero_dsl::ZeroCoreDomain.emit(path, source)),
        "temporal" => Some(r2r_jiff::JiffDomain.emit(path, source)),
        "mcp" => Some(r2r_rmcp::RmcpDomain.emit(path, source)),
        "web" => {
            if DomainRegistry::detect_root(source).ok().flatten().as_deref() == Some("server") {
                Some(r2r_axum::AxumServerDomain.emit(path, source))
            } else {
                Some(r2r_axum::AxumDomain.emit(path, source))
            }
        }
        #[cfg(feature = "full")] "ui" => Some(WorkspaceGpuiDomain.emit(path, source)),
        #[cfg(feature = "full")] "tui" => Some(r2r_ratatui::RatatuiDomain.emit(path, source)),
        #[cfg(feature = "full")] "shader" => Some(r2r_glsl::GlslDomain.emit(path, source)),
        #[cfg(feature = "full")] "slm" => Some(r2r_slm::SlmDomain.emit(path, source)),
        #[cfg(feature = "full")] "video" => Some(r2r_fframes::FframesDomain.emit(path, source)),
        #[cfg(feature = "full")] "audio" => match DomainRegistry::detect_root(source).ok().flatten().as_deref() {
            Some("audio") => Some(r2r_audio::AudioDomain.emit(path, source)),
            Some("dsp") => Some(r2r_dsp::DspDomain.emit(path, source)),
            _ => Some(r2r_midir::MidirDomain.emit(path, source)),
        },
        #[cfg(not(feature = "full"))] "ui" | "tui" | "shader" | "slm" | "video" | "audio" => Some(Err(full_feature_required(dsl))),
        _ => None,
    }
}

#[cfg(not(feature = "full"))]
fn full_feature_required(name: &str) -> CompileError {
    CompileError::new(format!("domain `{name}` requires the `full` feature of `r2r-cli`"))
}

fn collect_local_mods(extra_files: &BTreeMap<String, String>) -> Vec<String> {
    let mut mods = BTreeSet::new();
    for rel in extra_files.keys() {
        if let Some(stem) = rel.strip_suffix(".rs") {
            let top = stem.split('/').next().unwrap_or(stem);
            if !top.is_empty() && top != "mod" && top != "lib" && top != "main" {
                mods.insert(top.to_string());
            }
        }
    }
    mods.into_iter().collect()
}

fn adapt_module_source(dsl: &str, raw: &str) -> String {
    let mut code = strip_inner_crate_attrs(raw);
    if code.contains("pub fn run(") || code.contains("pub async fn run(") {
        code = code.replace(
            "fn main() -> std::process::ExitCode {\n    run()\n}\n",
            "",
        );
        return code;
    }
    if matches!(dsl, "mcp" | "web") {
        code = code.replace("#[tokio::main]\n", "");
        if code.contains("async fn main() -> Result<(), Box<dyn std::error::Error>> {") {
            code = code.replace(
                "async fn main() -> Result<(), Box<dyn std::error::Error>> {",
                "async fn run_inner() -> Result<(), Box<dyn std::error::Error>> {",
            );
            code.push_str(
                "\npub async fn run() -> std::process::ExitCode {\n    match run_inner().await {\n        Ok(()) => std::process::ExitCode::SUCCESS,\n        Err(e) => {\n            eprintln!(\"error: {e}\");\n            std::process::ExitCode::FAILURE\n        }\n    }\n}\n",
            );
            return code;
        }
    }
    if code.contains("fn main() -> std::process::ExitCode {") {
        return code.replace(
            "fn main() -> std::process::ExitCode {",
            "pub fn run() -> std::process::ExitCode {",
        );
    }
    if code.contains("fn main() {") {
        code = code.replace("fn main() {", "fn run_inner() {");
        code.push_str(
            "\npub fn run() -> std::process::ExitCode {\n    run_inner();\n    std::process::ExitCode::SUCCESS\n}\n",
        );
        return code;
    }
    if dsl == "tui" && code.contains("pub fn run_from(") {
        code.push_str(
            "\npub fn run() -> std::process::ExitCode {\n    run_from(std::env::args_os().collect())\n}\n",
        );
    }
    code
}

fn parse_cargo_deps(toml: &str) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut deps = BTreeMap::new();
    let mut dev_deps = BTreeMap::new();
    let mut section = 0u8; // 0 = other, 1 = dependencies, 2 = dev-dependencies
    for raw in toml.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            section = match line {
                "[dependencies]" => 1,
                "[dev-dependencies]" => 2,
                _ => 0,
            };
            continue;
        }
        if section == 0 {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        let val = v.trim().to_string();
        if key.is_empty() || val.is_empty() {
            continue;
        }
        if section == 1 {
            deps.insert(key, val);
        } else {
            dev_deps.insert(key, val);
        }
    }
    (deps, dev_deps)
}

#[cfg(test)]
mod web_compose_seam_tests {
    use super::*;

    const WEB_SRC: &str = r##"
application "hello_web", version: "0.1.0" do
  set :rust, :none
  set :port, 8080
  get "/", description: "Root greeting" do
    text("hello")
  end
end
"##;

    fn web_part() -> PartSpec {
        PartSpec {
            name: "web".to_string(),
            kind: PartKind::DomainFile {
                dsl: "web".to_string(),
                crate_name: None,
                file: "web.rbst".to_string(),
                resolved_path: "web.rbst".to_string(),
            },
            optional: false,
            line: 1,
        }
    }

    #[test]
    fn web_part_preserves_src_modules_and_async_run_entry() {
        let artifact = NativePartProvider
            .compile_part(&web_part(), "web.rbst", WEB_SRC)
            .expect("web part compiles")
            .expect("web part emits an artifact");
        assert!(artifact.entry_async, "web part must be served on the async entry path");
        assert!(artifact.module_rs.contains("pub async fn run()"), "web main must be adapted into run()");
        assert!(artifact.extra_files.contains_key("routes.rs"));
        assert!(artifact.extra_files.contains_key("listener.rs"));
        assert!(artifact.deps.contains_key("axum"));
        assert!(artifact.deps.contains_key("tokio"));
        assert!(artifact.assets.is_empty(), "starter web app emits no root assets");
    }

    #[test]
    fn web_part_preserves_fingerprinted_static_assets() {
        let dir = std::env::temp_dir().join(format!("r2r_web_compose_assets_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("public")).expect("create public dir");
        std::fs::write(dir.join("public/app.css"), ":root { --ink: #111; }\n").expect("write app.css");
        let app_path = dir.join("application.rbst");
        let src = r##"
application "asset_web", version: "0.1.0" do
  set :rust, :none
  static "/assets", dir: "public", digest: true
  get "/" do
    text("ok")
  end
end
"##;
        std::fs::write(&app_path, src).expect("write application.rbst");
        let artifact = NativePartProvider
            .compile_part(&web_part(), app_path.to_str().unwrap(), src)
            .expect("web part compiles")
            .expect("web part emits artifact");
        let _ = std::fs::remove_dir_all(&dir);
        let css = artifact
            .assets
            .iter()
            .find(|(k, _)| k.starts_with("public/app-") && k.ends_with(".css"));
        let (rel, body) = css.expect("fingerprinted public/app-<hash>.css preserved in PartArtifact.assets");
        assert!(rel.len() > "public/app-.css".len());
        assert!(body.contains("--ink: #111"));
    }

    #[test]
    fn default_registry_registers_web_and_sokuryu_domains() {
        let reg = default_registry();
        for (root, expected) in [
            ("application", "r2r-axum"),
            ("sql", "r2r-sql"),
            ("views", "r2r-html"),
            ("jobs", "r2r-jobs"),
            ("cli", "r2r-clap"),
            ("mcp", "r2r-rmcp"),
            ("compose", "r2r-compose"),
            ("core", "r2r-zero-dsl"),
            ("temporal", "r2r-jiff"),
            ("laws", "r2r-laws"),
        ] {
            assert_eq!(reg.get_by_root(root).map(|d| d.name()), Some(expected), "missing root {root}");
        }
    }
}
