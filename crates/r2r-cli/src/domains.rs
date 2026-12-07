#[path = "domains_gpui.rs"]
mod domains_gpui;
#[path = "domains_tui.rs"]
mod domains_tui;

use domains_gpui::{compile_gpui_part, WorkspaceGpuiDomain};
use domains_tui::{compile_tui_part, WorkspaceRatatuiDomain};
use r2r_compose::{
    AnalyzedLink, McpClientArtifact, PartArtifact, PartKind, PartProvider, PartSpec,
};
use r2r_core::emit_rust::{rewrite_crate_root_imports, strip_inner_crate_attrs};
use r2r_core::{CompileError, Domain, DomainRegistry};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Build the default native Rust domain registry covering all 13 core domain compilers
/// (`clap`, `jiff`, `glsl`, `fframes`, `ratatui`, `rmcp`, `gpui`, `nsh`, `axum`, `zero_core`, `midi`, `audio`, `dsp`),
/// the 5 composable web-stack compilers (`hyper`, `tower`, `sql`, `html`, `jobs`), and
/// `r2r-compose` — 20 native roots.
pub(crate) fn default_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(r2r_clap::ClapDomain))
        .expect("register r2r-clap");
    reg.register(Box::new(r2r_jiff::JiffDomain))
        .expect("register r2r-jiff");
    reg.register(Box::new(r2r_glsl::GlslDomain))
        .expect("register r2r-glsl");
    reg.register(Box::new(r2r_fframes::FframesDomain))
        .expect("register r2r-fframes");
    reg.register(Box::new(WorkspaceRatatuiDomain))
        .expect("register r2r-ratatui");
    reg.register(Box::new(r2r_rmcp::RmcpDomain))
        .expect("register r2r-rmcp");
    reg.register(Box::new(WorkspaceGpuiDomain))
        .expect("register r2r-gpui");
    reg.register(Box::new(r2r_nsh::NshDomain))
        .expect("register r2r-nsh");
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
    reg.register(Box::new(r2r_midir::MidirDomain))
        .expect("register r2r-midir");
    reg.register(Box::new(r2r_audio::AudioDomain))
        .expect("register r2r-audio");
    reg.register(Box::new(r2r_dsp::DspDomain))
        .expect("register r2r-dsp");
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
            return compile_nsh_part(resolved_path, source).map(Some);
        }
        if dsl == "ui" {
            return compile_gpui_part(resolved_path, source, &[]).map(Some);
        }
        if dsl == "tui" {
            return compile_tui_part(resolved_path, source, &[]).map(Some);
        }

        let Some(res) = emit_native_part(dsl.as_str(), resolved_path, source) else {
            return Ok(None);
        };
        // Fail closed: propagate real domain CompileError instead of masking it behind a stub.
        let emitted = res?;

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

        Ok(Some(PartArtifact {
            module_rs,
            extra_files,
            deps,
            dev_deps,
            assets: BTreeMap::new(),
            features: BTreeMap::new(),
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
        links: &[AnalyzedLink],
    ) -> Result<Option<PartArtifact>, CompileError> {
        let PartKind::DomainFile { dsl, crate_name, .. } = &part.kind else {
            return Ok(None);
        };
        if source.trim().is_empty() {
            return Ok(None);
        }
        if dsl == "ui" && crate_name.as_deref() != Some("nsh") {
            return compile_gpui_part(resolved_path, source, links).map(Some);
        }
        if dsl == "tui" {
            return compile_tui_part(resolved_path, source, links).map(Some);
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
        features: BTreeMap::new(),
        entry_fn: "run".to_string(),
        entry_from_fn: None,
        entry_async: true,
        main_thread: false,
        serves: true,
        serve_flag: None,
    })
}

fn compile_nsh_part(resolved_path: &str, source: &str) -> Result<PartArtifact, CompileError> {
    let ir = r2r_nsh::compile(resolved_path, source)?;
    let pf = r2r_nsh::emit::part_files(&ir);

    Ok(PartArtifact {
        module_rs: pf.mod_rs,
        extra_files: pf.extra_files,
        deps: pf.deps,
        dev_deps: pf.dev_deps,
        assets: pf.assets,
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
        "ui" => Some(WorkspaceGpuiDomain.emit(path, source)),
        "tui" => Some(r2r_ratatui::RatatuiDomain.emit(path, source)),
        "web" => {
            if DomainRegistry::detect_root(source).ok().flatten().as_deref() == Some("server") {
                Some(r2r_axum::AxumServerDomain.emit(path, source))
            } else {
                Some(r2r_axum::AxumDomain.emit(path, source))
            }
        }
        "shader" => Some(r2r_glsl::GlslDomain.emit(path, source)),
        "video" => Some(r2r_fframes::FframesDomain.emit(path, source)),
        "audio" => match DomainRegistry::detect_root(source).ok().flatten().as_deref() {
            Some("audio") => Some(r2r_audio::AudioDomain.emit(path, source)),
            Some("dsp") => Some(r2r_dsp::DspDomain.emit(path, source)),
            _ => Some(r2r_midir::MidirDomain.emit(path, source)),
        },
        _ => None,
    }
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

/// Rewrite `crate::<local_mod>` references to `self::<local_mod>` for code living
/// in the part's root module (`src/<part>.rs`), skipping comments and string literals.
fn rewrite_crate_to_self(src: &str, local_mods: &[&str]) -> String {
    if local_mods.is_empty() {
        return src.to_string();
    }
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        if !prev_is_ident && src[i..].starts_with("crate::") {
            let after = &src[i + 7..];
            let rewrite = if let Some(rest) = after.strip_prefix('{') {
                braced_all_local(rest, local_mods)
            } else {
                let len = after.bytes().take_while(|&b| is_ident_byte(b)).count();
                let ident = &after[..len];
                !ident.is_empty() && local_mods.contains(&ident)
            };
            if rewrite {
                out.push_str("self::");
                i += 7;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn braced_all_local(rest: &str, local_mods: &[&str]) -> bool {
    let Some(close) = rest.find('}') else {
        return false;
    };
    let mut count = 0;
    for item in rest[..close].split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let len = trimmed.bytes().take_while(|&b| is_ident_byte(b)).count();
        let ident = &trimmed[..len];
        if ident.is_empty() || !local_mods.contains(&ident) {
            return false;
        }
        count += 1;
    }
    count > 0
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
