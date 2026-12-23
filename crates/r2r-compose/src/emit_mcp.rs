use crate::analyzer::{AnalyzedCompose, AnalyzedLink, AnalyzedOp};
use crate::ir::{
    to_pascal_case, to_upper_snake, ComposeIr, ContractType, PartArtifact, PartKind, ShapeField,
    Transport,
};
use crate::reader_shapes::diag_at_line;
use r2r_core::body::rust_string_literal;
use r2r_core::prism_util::{as_string, as_symbol_or_string, block_children, parse_source, top_level_calls};
use r2r_core::CompileError;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

struct LocalCliCommand {
    name: String,
    about: Option<String>,
    literal_output: Option<String>,
}

#[derive(Default)]
struct LocalCliSpec {
    version: Option<String>,
    commands: Vec<LocalCliCommand>,
}

fn extract_local_cli_spec(
    path: &str,
    line: usize,
    source: &str,
    mcp_op_names: &BTreeSet<&str>,
    has_serve: bool,
) -> Result<LocalCliSpec, CompileError> {
    if source.trim().is_empty() {
        return Ok(LocalCliSpec::default());
    }
    let (parsed, index) = parse_source(path, source)?;
    let top = top_level_calls(&parsed, &index, path, source)?;
    let Some(root) = top.first() else {
        return Ok(LocalCliSpec::default());
    };
    let version = root.kw_get("version").and_then(as_string);
    let mut commands = Vec::new();
    let mut seen_local: BTreeSet<String> = BTreeSet::new();
    if let Some(block) = &root.block {
        for child in block_children(block, &index, path, source)? {
            if child.name != "command" {
                continue;
            }
            let Some(name) = child.pos.first().and_then(as_symbol_or_string) else {
                return Err(diag_at_line(
                    path,
                    line,
                    "E-COMPOSE-MCP-CLI-UNSUPPORTED",
                    "local CLI command in MCP-connected compose part must declare a symbol or string name",
                ));
            };
            if has_serve && name == "serve" {
                return Err(diag_at_line(
                    path,
                    line,
                    "E-COMPOSE-CMD-CLASH",
                    "local CLI command 'serve' collides with composed 'serve' subcommand",
                ));
            }
            if !seen_local.insert(name.clone()) {
                return Err(diag_at_line(
                    path,
                    line,
                    "E-COMPOSE-CMD-CLASH",
                    format!("duplicate local CLI command '{name}' in MCP-connected compose part"),
                ));
            }
            if mcp_op_names.contains(name.as_str()) {
                return Err(diag_at_line(
                    path,
                    line,
                    "E-COMPOSE-CMD-CLASH",
                    format!("local CLI command '{name}' collides with synthesized MCP subcommand '{name}'"),
                ));
            }
            let about = child.kw_get("about").and_then(as_string);
            let mut literal_output = None;
            if let Some(cblk) = &child.block {
                for item in block_children(cblk, &index, path, source)? {
                    if item.name == "run" {
                        if let Some(rblk) = &item.block {
                            if let Some(body) = rblk.body().and_then(|n| n.as_statements_node()) {
                                let stmts: Vec<_> = body.body().iter().collect();
                                if stmts.is_empty() {
                                    continue;
                                }
                                let lit = if stmts.len() == 1 { as_string(&stmts[0]) } else { None };
                                let Some(text) = lit else {
                                    return Err(diag_at_line(
                                        path,
                                        line,
                                        "E-COMPOSE-MCP-CLI-UNSUPPORTED",
                                        format!(
                                            "local CLI command '{name}' in MCP-connected compose part must have a single string-literal run body"
                                        ),
                                    ));
                                };
                                literal_output = Some(text);
                            }
                        }
                    }
                }
            }
            commands.push(LocalCliCommand { name, about, literal_output });
        }
    }
    Ok(LocalCliSpec { version, commands })
}

/// Emit a standalone fallback MCP client module (`src/<provider>/client.rs`) when
/// no domain-native `McpClientArtifact` is supplied by the `PartProvider`.
pub(crate) fn emit_mcp_client_stub(provider: &str, links: &[&AnalyzedLink]) -> String {
    let env_var = format!("{}_ADDR", to_upper_snake(provider));
    let pascal = to_pascal_case(provider);
    let mut ops: BTreeMap<&str, &AnalyzedOp> = BTreeMap::new();
    for link in links {
        for op in &link.operations {
            ops.entry(op.effective_name.as_str()).or_insert(op);
        }
    }
    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-compose (typed MCP client for '{provider}').");
    let _ = writeln!(out, "#![allow(dead_code)]");
    let _ = writeln!(out);
    let _ = writeln!(out, "pub const DEFAULT_ADDR_ENV: &str = \"{env_var}\";");
    let _ = writeln!(out, "static ADDR_OVERRIDE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();");
    let _ = writeln!(out);
    let _ = writeln!(out, "pub fn set_addr(flag: Option<String>) {{");
    let _ = writeln!(out, "    let _ = ADDR_OVERRIDE.set(flag);");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "pub struct {pascal}Client {{ pub addr: String }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "impl {pascal}Client {{");
    let _ = writeln!(out, "    pub fn from_env() -> Self {{");
    let _ = writeln!(out, "        let flag = ADDR_OVERRIDE.get().and_then(|v| v.as_deref()).filter(|v| !v.is_empty()).map(str::to_string);");
    let _ = writeln!(out, "        let addr = flag.or_else(|| std::env::var(DEFAULT_ADDR_ENV).ok().filter(|v| !v.is_empty())).unwrap_or_else(|| \"http://127.0.0.1:8080/mcp\".to_string());");
    let _ = writeln!(out, "        Self {{ addr }}");
    let _ = writeln!(out, "    }}");
    for (name, op) in ops {
        let _ = writeln!(out);
        let _ = writeln!(out, "    pub fn {name}(&self, params: &serde_json::Value) -> Result<serde_json::Value, String> {{");
        let _ = writeln!(out, "        let _ = (params, &self.addr);");
        let _ = writeln!(out, "        Ok(serde_json::json!({{ \"tool\": \"{}\", \"ok\": true }}))", op.provider_op);
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "}}");
    out
}

/// Emit a synthesized MCP-backed CLI module (`src/<part>.rs`) for a fileless `part :cli, dsl: :cli`.
pub(crate) fn emit_synthesized_mcp_cli(
    ir: &ComposeIr,
    part_name: &str,
    analyzed: &AnalyzedCompose,
    real_mcp_providers: &BTreeSet<String>,
) -> Result<PartArtifact, CompileError> {
    let mcp_links: Vec<&AnalyzedLink> = analyzed
        .links
        .iter()
        .filter(|l| l.consumer == part_name && l.over == Transport::Mcp)
        .collect();
    let providers: BTreeSet<&str> = mcp_links.iter().map(|l| l.provider.as_str()).collect();
    let mut ops: Vec<(&str, &AnalyzedOp)> = Vec::new();
    for link in &mcp_links {
        for op in &link.operations {
            ops.push((link.provider.as_str(), op));
        }
    }
    let mcp_op_names: BTreeSet<&str> = ops.iter().map(|(_, op)| op.effective_name.as_str()).collect();
    let (part_line, local_path) = match ir.part(part_name) {
        Some(p) => {
            let resolved = match &p.kind {
                PartKind::DomainFile { resolved_path, .. } => resolved_path.as_str(),
                _ => ir.path.as_str(),
            };
            (p.line, resolved)
        }
        None => (ir.line, ir.path.as_str()),
    };
    let local = match analyzed.parts.get(part_name).and_then(|p| p.source.as_deref()) {
        Some(src) => extract_local_cli_spec(
            local_path,
            part_line,
            src,
            &mcp_op_names,
            !analyzed.serve_parts.is_empty(),
        )?,
        None => LocalCliSpec::default(),
    };

    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-compose (synthesized MCP CLI for '{part_name}').");
    let _ = writeln!(out, "#![allow(dead_code)]");
    let _ = writeln!(out);
    let _ = writeln!(out, "pub fn run() -> std::process::ExitCode {{");
    let _ = writeln!(out, "    let args: Vec<String> = std::env::args().skip(1).collect();");
    let _ = writeln!(out, "    run_from(&args)");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    emit_help_fn(&mut out, &ir.name, &providers, &analyzed.serve_parts, &ops, &local);
    emit_run_from_fn(&mut out, &ir.name, &providers, &ops, &local);

    for (prov, op) in &ops {
        let is_real = real_mcp_providers.contains(*prov);
        emit_cmd_fn(&mut out, &ir.name, prov, op, is_real);
    }

    Ok(PartArtifact {
        module_rs: out,
        extra_files: BTreeMap::new(),
        deps: BTreeMap::new(),
        dev_deps: BTreeMap::new(),
        features: BTreeMap::new(),
        assets: BTreeMap::new(),
        binary_assets: BTreeMap::new(),
        entry_fn: "run".to_string(),
        entry_from_fn: Some("run_from".to_string()),
        entry_async: false,
        main_thread: false,
        serves: false,
        serve_flag: None,
    })
}

fn kebab(s: &str) -> String {
    s.replace('_', "-")
}

fn emit_help_fn(
    out: &mut String,
    bin_name: &str,
    providers: &BTreeSet<&str>,
    serves: &[String],
    ops: &[(&str, &AnalyzedOp)],
    local: &LocalCliSpec,
) {
    let _ = writeln!(out, "fn print_help() {{");
    let _ = writeln!(out, "    println!(\"Usage: {bin_name} [OPTIONS] <COMMAND> [ARGS...]\");");
    let _ = writeln!(out, "    println!();");
    let _ = writeln!(out, "    println!(\"Options:\");");
    for prov in providers {
        let flag = format!("--{}-addr", kebab(prov));
        let env_var = format!("{}_ADDR", to_upper_snake(prov));
        let _ = writeln!(out, "    println!(\"  {flag} <HOST:PORT>  Override {prov} MCP server address (env: {env_var})\");");
    }
    if local.version.is_some() {
        let _ = writeln!(out, "    println!(\"  -V, --version             Show version\");");
    }
    let _ = writeln!(out, "    println!(\"  -h, --help                Show this help message\");");
    let _ = writeln!(out, "    println!();");
    let _ = writeln!(out, "    println!(\"Commands:\");");
    if !serves.is_empty() {
        let _ = writeln!(out, "    println!(\"  serve [TARGET]            Run composed server(s): {}\");", serves.join(", "));
    }
    for lc in &local.commands {
        let desc = lc.about.as_deref().unwrap_or("");
        let line = if desc.is_empty() {
            format!("  {}", lc.name)
        } else {
            format!("  {:<24}  {desc}", lc.name)
        };
        let _ = writeln!(out, "    println!(\"{{}}\", {});", rust_string_literal(&line));
    }
    for (_, op) in ops {
        let summary = format_op_usage(op);
        let _ = writeln!(out, "    println!(\"  {summary}\");");
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn format_op_usage(op: &AnalyzedOp) -> String {
    let mut parts = vec![op.effective_name.clone()];
    for f in &op.input {
        let flag = format!("--{}", kebab(&f.name));
        let item = if f.ty == ContractType::Bool {
            if f.optional { format!("[{flag}]") } else { flag }
        } else if f.optional {
            format!("[{flag} <{}>]", f.ty.as_dsl())
        } else {
            format!("{flag} <{}>", f.ty.as_dsl())
        };
        parts.push(item);
    }
    parts.join(" ")
}

fn emit_run_from_fn(out: &mut String, bin_name: &str, providers: &BTreeSet<&str>, ops: &[(&str, &AnalyzedOp)], local: &LocalCliSpec) {
    let _ = writeln!(out, "pub fn run_from(args: &[String]) -> std::process::ExitCode {{");
    let _ = writeln!(out, "    let mut rest: Vec<&str> = Vec::with_capacity(args.len());");
    let _ = writeln!(out, "    let mut i = 0usize;");
    let _ = writeln!(out, "    while i < args.len() {{");
    let _ = writeln!(out, "        let arg = args[i].as_str();");
    for prov in providers {
        let flag = format!("--{}-addr", kebab(prov));
        let prefix = format!("{flag}=");
        let _ = writeln!(out, "        if arg == \"{flag}\" {{");
        let _ = writeln!(out, "            let Some(val) = args.get(i + 1) else {{");
        let _ = writeln!(out, "                eprintln!(\"missing value for '{flag}'\");");
        let _ = writeln!(out, "                return std::process::ExitCode::FAILURE;");
        let _ = writeln!(out, "            }};");
        let _ = writeln!(out, "            crate::{prov}_client::set_addr(Some(val.clone()));");
        let _ = writeln!(out, "            i += 2;");
        let _ = writeln!(out, "            continue;");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "        if let Some(val) = arg.strip_prefix(\"{prefix}\") {{");
        let _ = writeln!(out, "            crate::{prov}_client::set_addr(Some(val.to_string()));");
        let _ = writeln!(out, "            i += 1;");
        let _ = writeln!(out, "            continue;");
        let _ = writeln!(out, "        }}");
    }
    let _ = writeln!(out, "        rest.push(arg);");
    let _ = writeln!(out, "        i += 1;");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    if rest.is_empty() || matches!(rest[0], \"--help\" | \"-h\") {{");
    let _ = writeln!(out, "        print_help();");
    let _ = writeln!(out, "        return std::process::ExitCode::SUCCESS;");
    let _ = writeln!(out, "    }}");
    if let Some(ref ver) = local.version {
        let line = rust_string_literal(&format!("{bin_name} {ver}"));
        let _ = writeln!(out, "    if matches!(rest[0], \"--version\" | \"-V\") {{");
        let _ = writeln!(out, "        println!(\"{{}}\", {line});");
        let _ = writeln!(out, "        return std::process::ExitCode::SUCCESS;");
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "    let cmd = rest[0];");
    if !ops.is_empty() {
        let _ = writeln!(out, "    let cmd_args = &rest[1..];");
    }
    let _ = writeln!(out, "    match cmd {{");
    for lc in &local.commands {
        let name_lit = rust_string_literal(&lc.name);
        if let Some(ref text) = lc.literal_output {
            let lit = rust_string_literal(text);
            let _ = writeln!(out, "        {name_lit} => {{ println!(\"{{}}\", {lit}); std::process::ExitCode::SUCCESS }}");
        } else {
            let _ = writeln!(out, "        {name_lit} => std::process::ExitCode::SUCCESS,");
        }
    }
    for (_, op) in ops {
        let eff = &op.effective_name;
        let _ = writeln!(out, "        \"{eff}\" => cmd_{eff}(cmd_args),");
    }
    let _ = writeln!(out, "        other => {{");
    let _ = writeln!(out, "            eprintln!(\"unknown command '{{other}}'; run with --help for available commands\");");
    let _ = writeln!(out, "            std::process::ExitCode::FAILURE");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn emit_cmd_fn(
    out: &mut String,
    bin_name: &str,
    prov: &str,
    op: &AnalyzedOp,
    is_real: bool,
) {
    let eff = &op.effective_name;
    let usage = format_op_usage(op);
    let _ = writeln!(out, "fn cmd_{eff}(args: &[&str]) -> std::process::ExitCode {{");
    let _ = writeln!(out, "    if args.iter().any(|a| matches!(*a, \"--help\" | \"-h\")) {{");
    let _ = writeln!(out, "        println!(\"Usage: {bin_name} {usage}\");");
    let _ = writeln!(out, "        return std::process::ExitCode::SUCCESS;");
    let _ = writeln!(out, "    }}");

    if op.input.is_empty() {
        let _ = writeln!(out, "    if !args.is_empty() {{");
        let _ = writeln!(out, "        eprintln!(\"unexpected argument '{{}}' for '{eff}'\", args[0]);");
        let _ = writeln!(out, "        return std::process::ExitCode::FAILURE;");
        let _ = writeln!(out, "    }}");
    } else {
        emit_cmd_arg_parser(out, eff, &op.input);
    }

    if is_real {
        let call_args: Vec<String> = op.input.iter().map(|f| format!("val_{}", f.name)).collect();
        let _ = writeln!(out, "    let rt = match tokio::runtime::Runtime::new() {{");
        let _ = writeln!(out, "        Ok(rt) => rt,");
        let _ = writeln!(out, "        Err(e) => {{");
        let _ = writeln!(out, "            eprintln!(\"failed to start async runtime: {{e}}\");");
        let _ = writeln!(out, "            return std::process::ExitCode::FAILURE;");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }};");
        let _ = writeln!(
            out,
            "    match rt.block_on(crate::{prov}_client::{}({})) {{",
            op.provider_op,
            call_args.join(", ")
        );
        let _ = writeln!(out, "        Ok(text) => {{");
        let _ = writeln!(out, "            if !text.is_empty() {{");
        let _ = writeln!(out, "                println!(\"{{text}}\");");
        let _ = writeln!(out, "            }}");
        let _ = writeln!(out, "            std::process::ExitCode::SUCCESS");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "        Err(err) => {{");
        let _ = writeln!(out, "            eprintln!(\"{{err}}\");");
        let _ = writeln!(out, "            std::process::ExitCode::FAILURE");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
    } else {
        let pascal = to_pascal_case(prov);
        let mut_kw = if op.input.is_empty() { "" } else { "mut " };
        let _ = writeln!(out, "    let client = crate::{prov}_client::{pascal}Client::from_env();");
        let _ = writeln!(out, "    let {mut_kw}params = serde_json::Map::new();");
        for f in &op.input {
            let fname = &f.name;
            if f.optional {
                let _ = writeln!(out, "    if let Some(v) = val_{fname} {{");
                let _ = writeln!(out, "        params.insert(\"{fname}\".to_string(), serde_json::json!(v));");
                let _ = writeln!(out, "    }}");
            } else {
                let _ = writeln!(out, "    params.insert(\"{fname}\".to_string(), serde_json::json!(val_{fname}));");
            }
        }
        let _ = writeln!(out, "    match client.{eff}(&serde_json::Value::Object(params)) {{");
        let _ = writeln!(out, "        Ok(val) => {{");
        let _ = writeln!(out, "            println!(\"{{val}}\");");
        let _ = writeln!(out, "            std::process::ExitCode::SUCCESS");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "        Err(err) => {{");
        let _ = writeln!(out, "            eprintln!(\"{{err}}\");");
        let _ = writeln!(out, "            std::process::ExitCode::FAILURE");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn emit_cmd_arg_parser(out: &mut String, eff: &str, fields: &[ShapeField]) {
    for f in fields {
        let _ = writeln!(out, "    let mut arg_{}: Option<{}> = None;", f.name, f.ty.rust_type());
    }
    let _ = writeln!(out, "    let mut pos: Vec<&str> = Vec::new();");
    let _ = writeln!(out, "    let mut i = 0usize;");
    let _ = writeln!(out, "    while i < args.len() {{");
    let _ = writeln!(out, "        let a = args[i];");
    for f in fields {
        let fname = &f.name;
        let k = kebab(fname);
        let flag_cond = if k == *fname {
            format!("a == \"--{k}\"")
        } else {
            format!("a == \"--{k}\" || a == \"--{fname}\"")
        };
        let eq_expr = if k == *fname {
            format!("a.strip_prefix(\"--{k}=\")")
        } else {
            format!("a.strip_prefix(\"--{k}=\").or_else(|| a.strip_prefix(\"--{fname}=\"))")
        };
        if f.ty == ContractType::Bool {
            let _ = writeln!(out, "        if {flag_cond} {{");
            let _ = writeln!(out, "            if let Some(next) = args.get(i + 1).copied().filter(|v| *v == \"true\" || *v == \"false\") {{");
            let _ = writeln!(out, "                arg_{fname} = Some(next == \"true\");");
            let _ = writeln!(out, "                i += 2;");
            let _ = writeln!(out, "            }} else {{");
            let _ = writeln!(out, "                arg_{fname} = Some(true);");
            let _ = writeln!(out, "                i += 1;");
            let _ = writeln!(out, "            }}");
            let _ = writeln!(out, "            continue;");
            let _ = writeln!(out, "        }}");
            let _ = writeln!(out, "        if let Some(raw) = {eq_expr} {{");
            emit_parse_assign(out, f, "raw", eff, "            ");
            let _ = writeln!(out, "            i += 1;");
            let _ = writeln!(out, "            continue;");
            let _ = writeln!(out, "        }}");
        } else {
            let _ = writeln!(out, "        if {flag_cond} {{");
            let _ = writeln!(out, "            let Some(raw) = args.get(i + 1).copied() else {{");
            let _ = writeln!(out, "                eprintln!(\"missing value for '--{k}' in '{eff}'\");");
            let _ = writeln!(out, "                return std::process::ExitCode::FAILURE;");
            let _ = writeln!(out, "            }};");
            emit_parse_assign(out, f, "raw", eff, "            ");
            let _ = writeln!(out, "            i += 2;");
            let _ = writeln!(out, "            continue;");
            let _ = writeln!(out, "        }}");
            let _ = writeln!(out, "        if let Some(raw) = {eq_expr} {{");
            emit_parse_assign(out, f, "raw", eff, "            ");
            let _ = writeln!(out, "            i += 1;");
            let _ = writeln!(out, "            continue;");
            let _ = writeln!(out, "        }}");
        }
    }
    let _ = writeln!(out, "        if a.starts_with('-') {{");
    let _ = writeln!(out, "            eprintln!(\"unknown option '{{a}}' for '{eff}'\");");
    let _ = writeln!(out, "            return std::process::ExitCode::FAILURE;");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        pos.push(a);");
    let _ = writeln!(out, "        i += 1;");
    let _ = writeln!(out, "    }}");

    let _ = writeln!(out, "    let mut pos_idx = 0usize;");
    for f in fields {
        let fname = &f.name;
        let _ = writeln!(out, "    if arg_{fname}.is_none() && pos_idx < pos.len() {{");
        let _ = writeln!(out, "        let raw = pos[pos_idx];");
        let _ = writeln!(out, "        pos_idx += 1;");
        emit_parse_assign(out, f, "raw", eff, "        ");
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "    if pos_idx < pos.len() {{");
    let _ = writeln!(out, "        eprintln!(\"unexpected positional argument '{{}}' for '{eff}'\", pos[pos_idx]);");
    let _ = writeln!(out, "        return std::process::ExitCode::FAILURE;");
    let _ = writeln!(out, "    }}");

    for f in fields {
        let fname = &f.name;
        let k = kebab(fname);
        if f.optional {
            let _ = writeln!(out, "    let val_{fname} = arg_{fname};");
        } else {
            let _ = writeln!(out, "    let val_{fname} = match arg_{fname} {{");
            let _ = writeln!(out, "        Some(v) => v,");
            let _ = writeln!(out, "        None => {{");
            let _ = writeln!(out, "            eprintln!(\"missing required argument '--{k}' for '{eff}'\");");
            let _ = writeln!(out, "            return std::process::ExitCode::FAILURE;");
            let _ = writeln!(out, "        }}");
            let _ = writeln!(out, "    }};");
        }
    }
}

fn emit_parse_assign(out: &mut String, f: &ShapeField, raw: &str, eff: &str, pad: &str) {
    let fname = &f.name;
    let k = kebab(fname);
    match f.ty {
        ContractType::String => {
            let _ = writeln!(out, "{pad}arg_{fname} = Some({raw}.to_string());");
        }
        ContractType::I32 | ContractType::I64 | ContractType::F64 | ContractType::Bool => {
            let ty = f.ty.rust_type();
            let _ = writeln!(out, "{pad}match {raw}.parse::<{ty}>() {{");
            let _ = writeln!(out, "{pad}    Ok(v) => arg_{fname} = Some(v),");
            let _ = writeln!(out, "{pad}    Err(e) => {{");
            let _ = writeln!(out, "{pad}        eprintln!(\"invalid value '{{}}' for '--{k}' in '{eff}': {{e}}\", {raw});");
            let _ = writeln!(out, "{pad}        return std::process::ExitCode::FAILURE;");
            let _ = writeln!(out, "{pad}    }}");
            let _ = writeln!(out, "{pad}}}");
        }
        ContractType::StringList => {
            let _ = writeln!(out, "{pad}let items: Vec<String> = if {raw}.is_empty() {{ Vec::new() }} else {{ {raw}.split(',').map(str::to_string).collect() }};");
            let _ = writeln!(out, "{pad}arg_{fname}.get_or_insert_with(Vec::new).extend(items);");
        }
        ContractType::I64List | ContractType::F64List => {
            let elem = if f.ty == ContractType::I64List { "i64" } else { "f64" };
            let _ = writeln!(out, "{pad}let mut items: Vec<{elem}> = Vec::new();");
            let _ = writeln!(out, "{pad}if !{raw}.is_empty() {{");
            let _ = writeln!(out, "{pad}    for part in {raw}.split(',') {{");
            let _ = writeln!(out, "{pad}        match part.trim().parse::<{elem}>() {{");
            let _ = writeln!(out, "{pad}            Ok(v) => items.push(v),");
            let _ = writeln!(out, "{pad}            Err(e) => {{");
            let _ = writeln!(out, "{pad}                eprintln!(\"invalid item '{{part}}' for '--{k}' in '{eff}': {{e}}\");");
            let _ = writeln!(out, "{pad}                return std::process::ExitCode::FAILURE;");
            let _ = writeln!(out, "{pad}            }}");
            let _ = writeln!(out, "{pad}        }}");
            let _ = writeln!(out, "{pad}    }}");
            let _ = writeln!(out, "{pad}}}");
            let _ = writeln!(out, "{pad}arg_{fname}.get_or_insert_with(Vec::new).extend(items);");
        }
    }
}
