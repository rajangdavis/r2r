//! Flat root-CLI (`run args: ...`), void streaming `run`, count-flag, and domain-law helpers.

use crate::direct_cli::{emit_direct_laws_mod, DIRECT_MAIN_HEAD};
use crate::emit::checked_struct;
use crate::laws;
use crate::schema::{ArgsStruct, CliIr, CommandSpec, FieldKind, FieldSpec, LawSpec};
use r2r_core::body::rust_string_literal;

/// Whether `a` claims `-h` via `short: "h"` (auto-yields clap/direct `-h` help).
pub(crate) fn args_claims_short_h(a: &ArgsStruct) -> bool { a.fields.iter().any(|f| f.short == Some('h')) }
pub(crate) fn cmd_claims_short_h(ir: &CliIr, c: &CommandSpec) -> bool {
    c.args_struct.as_deref().and_then(|n| ir.args.iter().find(|a| a.name == n)).is_some_and(args_claims_short_h)
}
pub(crate) fn push_clap_subcommand_variant(o: &mut Vec<String>, ir: &CliIr, c: &CommandSpec) {
    if let Some(ref about) = c.about { o.push(format!("    /// {about}")); }
    crate::emit_modules::push_command_attrs(o, c);
    let variant = crate::emit::snake_to_camel(&c.name);
    match &c.args_struct {
        Some(a) if cmd_claims_short_h(ir, c) => {
            o.push("    #[command(disable_help_flag = true)]".to_string());
            o.push(format!("    {variant} {{ #[command(flatten)] args: {a}, #[arg(long = \"help\", action = clap::ArgAction::Help)] _r2r_help: Option<bool> }},"));
        }
        Some(a) => o.push(format!("    {variant}({a}),")),
        None => o.push(format!("    {variant},")),
    }
}

/// Emit `struct Cli` (without `enum Command`) for clap-mode flat root-CLI.
pub fn emit_clap_cli_lines(ir: &CliIr, root: &CommandSpec) -> Vec<String> {
    let about = match ir.about.as_deref().or(root.about.as_deref()) {
        Some(a) => format!(", about = {}", rust_string_literal(a)),
        None => String::new(),
    };
    let claims_h = cmd_claims_short_h(ir, root);
    let disable_help = if claims_h { ", disable_help_flag = true" } else { "" };
    let mut o = vec![
        "#[derive(Parser, Debug)]".to_string(),
        format!(
            "#[command(name = {}, version = {}{about}{disable_help})]",
            rust_string_literal(&ir.name),
            rust_string_literal(&ir.version)
        ),
        "struct Cli {".to_string(),
        "    /// Print the result as one JSON object: {\"ok\":true,\"output\":...} or {\"ok\":false,\"error\":...,\"exit\":N}".to_string(),
        "    #[arg(long, global = true)]".to_string(),
        "    json: bool,".to_string(),
    ];
    if claims_h {
        o.push("    #[arg(long = \"help\", action = clap::ArgAction::Help)]".to_string());
        o.push("    _r2r_help: Option<bool>,".to_string());
    }
    if let Some(ref a) = root.args_struct {
        o.push("    #[command(flatten)]".to_string());
        o.push(format!("    args: {a},"));
    }
    o.push("}".to_string());
    o.push(String::new());
    o
}

fn clap_main_preamble(ir: &CliIr) -> Vec<String> {
    let mut out: Vec<String> = [
        "/// A JSON string literal for `s` (no serde dependency).",
        "fn json_str(s: &str) -> String {",
        "    let mut o = String::with_capacity(s.len() + 2);",
        "    o.push('\"');",
        "    for c in s.chars() {\n        match c {",
        "            '\"' => o.push_str(\"\\\\\\\"\"),\n            '\\\\' => o.push_str(\"\\\\\\\\\"),",
        "            '\\n' => o.push_str(\"\\\\n\"),\n            '\\r' => o.push_str(\"\\\\r\"),\n            '\\t' => o.push_str(\"\\\\t\"),",
        "            c if (c as u32) < 0x20 => o.push_str(&format!(\"\\\\u{:04x}\", c as u32)),\n            c => o.push(c),",
        "        }\n    }\n    o.push('\"');\n    o\n}\n",
        "fn fail(json: bool, code: u8, msg: &str) -> ExitCode {",
        "    if json {\n        println!(\"{{\\\"ok\\\":false,\\\"error\\\":{},\\\"exit\\\":{}}}\", json_str(msg), code);",
        "    } else if msg.starts_with(\"error:\") {\n        eprintln!(\"{msg}\");",
        "    } else {\n        eprintln!(\"error: {msg}\");\n    }",
        "    ExitCode::from(code)\n}\n",
        "pub fn run() -> ExitCode {\n    let cli = match Cli::try_parse() {\n        Ok(cli) => cli,\n        Err(e) => {",
        "            use clap::error::ErrorKind;",
        "            let shown = matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand);",
        "            if shown || !std::env::args().any(|a| a == \"--json\") {\n                e.exit();\n            }",
        "            return fail(true, 2, e.render().to_string().trim_end());\n        }\n    };",
    ].into_iter().map(str::to_string).collect();
    if crate::sql::has_db(ir) { crate::sql::emit_db_open_lines(&mut out); }
    out
}

fn root_call_expr(ir: &CliIr, root: &CommandSpec) -> String {
    let has_db = crate::sql::has_db(ir);
    let call_a = if has_db { "cmd_root(&__db, &cli.args)" } else { "cmd_root(&cli.args)" };
    let call_0 = if has_db { "cmd_root(&__db)" } else { "cmd_root()" };
    match &root.args_struct {
        None => format!("{call_0}.map_err(|e| (1, e))"),
        Some(n) if checked_struct(ir, n) => format!("match cli.args.check() {{ Err(e) => Err((2, e)), Ok(()) => {call_a}.map_err(|e| (1, e)) }}"),
        Some(_) => format!("{call_a}.map_err(|e| (1, e))"),
    }
}

fn push_root_result_match(root: &CommandSpec, out: &mut Vec<String>) {
    if root.returns_unit {
        out.extend([
            "    match result {",
            "        Ok(()) => ExitCode::SUCCESS,",
            "        Err((code, msg)) => fail(cli.json, code, &msg),",
            "    }",
            "}",
            "",
            "fn main() -> std::process::ExitCode {",
            "    run()",
            "}",
        ].into_iter().map(str::to_string));
    } else {
        out.extend([
            "    match result {",
            "        Ok(out) => {",
            "            if cli.json {",
            "                println!(\"{{\\\"ok\\\":true,\\\"output\\\":{}}}\", json_str(&out));",
            "            } else {",
            "                if !out.is_empty() { println!(\"{out}\"); }",
            "            }",
            "            ExitCode::SUCCESS",
            "        }",
            "        Err((code, msg)) => fail(cli.json, code, &msg),",
            "    }",
            "}",
            "",
            "fn main() -> std::process::ExitCode {",
            "    run()",
            "}",
        ].into_iter().map(str::to_string));
    }
}

/// Emit `json_str`, `fail`, `run`, `main` for clap-mode flat root-CLI.
pub fn emit_clap_main_fn(ir: &CliIr, root: &CommandSpec) -> Vec<String> {
    let mut out = clap_main_preamble(ir);
    let res_ty = if root.returns_unit { "Result<(), (u8, String)>" } else { "Result<String, (u8, String)>" };
    out.push(format!("    let result: {res_ty} = {};", root_call_expr(ir, root)));
    push_root_result_match(root, &mut out);
    out
}

/// Emit `run`/`main` for clap-mode subcommand CLIs that contain at least one void (`returns_unit`) command.
pub fn emit_clap_subcommand_main_with_unit(ir: &CliIr) -> Vec<String> {
    let mut out = clap_main_preamble(ir);
    let has_db = crate::sql::has_db(ir);
    out.push("    let result: Result<Option<String>, (u8, String)> = match &cli.command {".to_string());
    for c in &ir.commands {
        let variant = format!("Command::{}", crate::emit::snake_to_camel(&c.name));
        let call_a = if has_db { format!("cmd_{}(&__db, a)", c.name) } else { format!("cmd_{}(a)", c.name) };
        let call_0 = if has_db { format!("cmd_{}(&__db)", c.name) } else { format!("cmd_{}()", c.name) };
        let map_ok = if c.returns_unit { ".map(|()| None)" } else { ".map(Some)" };
        let pat = if cmd_claims_short_h(ir, c) { format!("{variant} {{ args: a, .. }}") } else { format!("{variant}(a)") };
        let arm = match &c.args_struct {
            None => format!("        {variant} => {call_0}{map_ok}.map_err(|e| (1, e)),"),
            Some(n) if checked_struct(ir, n) => format!("        {pat} => match a.check() {{ Err(e) => Err((2, e)), Ok(()) => {call_a}{map_ok}.map_err(|e| (1, e)) }},"),
            Some(_) => format!("        {pat} => {call_a}{map_ok}.map_err(|e| (1, e)),"),
        };
        out.push(arm);
    }
    out.extend([
        "    };",
        "    match result {",
        "        Ok(Some(out)) => {",
        "            if cli.json { println!(\"{{\\\"ok\\\":true,\\\"output\\\":{}}}\", json_str(&out)); }",
        "            else if !out.is_empty() { println!(\"{out}\"); }",
        "            ExitCode::SUCCESS",
        "        }",
        "        Ok(None) => ExitCode::SUCCESS,",
        "        Err((code, msg)) => fail(cli.json, code, &msg),",
        "    }",
        "}",
        "",
        "fn main() -> std::process::ExitCode {",
        "    run()",
        "}",
    ].into_iter().map(str::to_string));
    out
}

/// Format `--help` output for a flat root-CLI in `:direct` parser mode.
pub fn format_root_help(ir: &CliIr, root: &CommandSpec) -> String {
    let mut s = format!("{} {}", ir.name, ir.version);
    if let Some(about) = ir.about.as_deref().or(root.about.as_deref()) {
        s.push_str(&format!("\n{about}"));
    }
    let a_opt = root.args_struct.as_deref().and_then(|n| ir.args.iter().find(|a| a.name == n));
    s.push_str(&format!("\n\nUsage: {} [OPTIONS]", ir.name));
    if let Some(a) = a_opt {
        for f in a.fields.iter().filter(|f| f.kind == FieldKind::Arg) {
            let up = f.name.to_uppercase();
            if laws::is_list(&f.dsl_type) {
                if !f.optional && f.default.is_none() && f.min_items.is_some_and(|m| m > 0) {
                    s.push_str(&format!(" <{up}>..."));
                } else {
                    s.push_str(&format!(" [{up}...]"));
                }
            } else if f.optional || f.default.is_some() {
                s.push_str(&format!(" [{up}]"));
            } else {
                s.push_str(&format!(" <{up}>"));
            }
        }
        let pos: Vec<&FieldSpec> = a.fields.iter().filter(|f| f.kind == FieldKind::Arg).collect();
        if !pos.is_empty() {
            s.push_str("\n\nArguments:\n");
            for f in pos {
                let tag = format!("<{}>", f.name.to_uppercase());
                match &f.help { Some(h) => s.push_str(&format!("  {tag:<16} {h}\n")), None => s.push_str(&format!("  {tag}\n")) }
            }
        }
    }
    s.push_str("\nOptions:\n");
    if let Some(a) = a_opt {
        for f in a.fields.iter().filter(|f| f.kind != FieldKind::Arg) {
            let long = format!("--{}", f.name.replace('_', "-"));
            let left = f.short.map_or_else(|| format!("      {long}"), |ch| format!("  -{ch}, {long}"));
            let suffix = if f.kind == FieldKind::Option { format!(" <{}>", f.dsl_type.to_uppercase()) } else { String::new() };
            let full = format!("{left}{suffix}");
            match &f.help { Some(h) => s.push_str(&format!("{full:<24} {h}\n")), None => s.push_str(&format!("{full}\n")) }
        }
    }
    let help_line = if cmd_claims_short_h(ir, root) { "      --help             Print help" } else { "  -h, --help             Print help" };
    s.push_str(&format!("      --json             Print the result as one JSON object\n{help_line}\n  -V, --version          Print version"));
    s
}

/// Emit direct-mode flat root `struct Cli` and `Cli::try_parse_from*`.
pub fn emit_direct_cli_and_parser(ir: &CliIr, root: &CommandSpec, o: &mut Vec<String>) {
    o.push("#[allow(dead_code)]\nfn r2r_is_neg_num(s: &str) -> bool {\n    let b = s.as_bytes();\n    b.len() >= 2 && b[0] == b'-' && (b[1].is_ascii_digit() || (b[1] == b'.' && b.get(2).is_some_and(u8::is_ascii_digit)))\n}\n".to_string());
    match &root.args_struct {
        Some(a) => o.push(format!("#[derive(Debug)]\nstruct Cli {{ json: bool, args: {a} }}\n")),
        None => o.push("#[derive(Debug)]\nstruct Cli { json: bool }\n".to_string()),
    }
    let top_help = rust_string_literal(&format_root_help(ir, root));
    let ver_str = rust_string_literal(&format!("{} {}", ir.name, ir.version));
    o.push("impl Cli {".to_string());
    o.push("    fn try_parse_from_env() -> Result<Self, (u8, String)> { Self::try_parse_from(std::env::args()) }".to_string());
    o.push("    #[allow(dead_code)]".to_string());
    o.push("    fn try_parse_from<I, S>(args: I) -> Result<Self, (u8, String)> where I: IntoIterator<Item = S>, S: Into<String> {".to_string());
    o.push(format!("        const TOP_HELP: &str = {top_help};"));
    o.push("        let argv: Vec<String> = args.into_iter().map(Into::into).collect();".to_string());
    o.push("        let rest = if argv.len() > 1 { &argv[1..] } else { &[] };".to_string());
    o.push("        let mut json = false;".to_string());
    match &root.args_struct {
        Some(a) => {
            o.push(format!("        let args = {a}::parse_direct(rest, &mut json, TOP_HELP)?;"));
            o.push("        Ok(Self { json, args })".to_string());
        }
        None => {
            o.push("        let mut after_dd = false;".to_string());
            o.push("        for arg in rest {".to_string());
            o.push("            if !after_dd && arg == \"--\" { after_dd = true; continue; }".to_string());
            o.push("            if !after_dd && (arg == \"-h\" || arg == \"--help\") { return Err((0, TOP_HELP.to_string())); }".to_string());
            o.push(format!("            if !after_dd && (arg == \"-V\" || arg == \"--version\") {{ return Err((0, {ver_str}.to_string())); }}"));
            o.push("            if !after_dd && arg == \"--json\" { json = true; continue; }".to_string());
            o.push("            if !after_dd && arg.starts_with('-') { return Err((2, format!(\"unknown option `{arg}`\"))); }".to_string());
            o.push("            return Err((2, format!(\"unexpected argument '{arg}'\")));".to_string());
            o.push("        }".to_string());
            o.push("        Ok(Self { json })".to_string());
        }
    }
    o.push("    }\n}\n".to_string());
}

/// Emit direct-mode flat root `run`, `main`, and `laws`.
pub fn emit_direct_main_and_laws(ir: &CliIr, root: &CommandSpec, o: &mut Vec<String>) {
    o.push(DIRECT_MAIN_HEAD.to_string());
    if crate::sql::has_db(ir) { crate::sql::emit_db_open_lines(o); }
    let res_ty = if root.returns_unit { "Result<(), (u8, String)>" } else { "Result<String, (u8, String)>" };
    o.push(format!("    let result: {res_ty} = {};", root_call_expr(ir, root)));
    push_root_result_match(root, o);
    emit_direct_laws_mod(ir, o);
}

/// Emit direct-mode subcommand `run`/`main` when any subcommand returns unit.
pub fn emit_direct_subcommand_main_with_unit(ir: &CliIr, o: &mut Vec<String>) {
    let has_db = crate::sql::has_db(ir);
    o.push(DIRECT_MAIN_HEAD.to_string());
    if has_db { crate::sql::emit_db_open_lines(o); }
    o.push("    let result: Result<Option<String>, (u8, String)> = match &cli.command {".to_string());
    for c in &ir.commands {
        let variant = format!("Command::{}", crate::emit::snake_to_camel(&c.name));
        let call_a = if has_db { format!("cmd_{}(&__db, a)", c.name) } else { format!("cmd_{}(a)", c.name) };
        let call_0 = if has_db { format!("cmd_{}(&__db)", c.name) } else { format!("cmd_{}()", c.name) };
        let map_ok = if c.returns_unit { ".map(|()| None)" } else { ".map(Some)" };
        let arm = match &c.args_struct {
            None => format!("        {variant} => {call_0}{map_ok}.map_err(|e| (1, e)),"),
            Some(n) if checked_struct(ir, n) => format!("        {variant}(a) => match a.check() {{ Err(e) => Err((2, e)), Ok(()) => {call_a}{map_ok}.map_err(|e| (1, e)) }},"),
            Some(_) => format!("        {variant}(a) => {call_a}{map_ok}.map_err(|e| (1, e)),"),
        };
        o.push(arm);
    }
    o.extend([
        "    };",
        "    match result {",
        "        Ok(Some(out)) => {",
        "            if cli.json { println!(\"{{\\\"ok\\\":true,\\\"output\\\":{}}}\", json_str(&out)); }",
        "            else if !out.is_empty() { println!(\"{out}\"); }",
        "            ExitCode::SUCCESS",
        "        }",
        "        Ok(None) => ExitCode::SUCCESS,",
        "        Err((code, msg)) => fail(cli.json, code, &msg),",
        "    }",
        "}",
        "fn main() -> std::process::ExitCode { run() }",
    ].into_iter().map(str::to_string));
    emit_direct_laws_mod(ir, o);
}

/// Domain proptest strategy for one `FieldSpec`, accounting for `count: true` and optional lists.
pub fn domain_field_strategy(field: &FieldSpec, clap_count_u8: bool) -> String {
    if field.kind == FieldKind::Flag && field.is_count {
        return if clap_count_u8 { "(0u8..=8u8)" } else { "(0i64..=8i64)" }.to_string();
    }
    if field.optional && laws::is_list(&field.dsl_type) {
        let mut inner = field.clone();
        inner.optional = false;
        inner.min_items = Some(field.min_items.unwrap_or(0).max(1));
        return format!("proptest::option::of({})", laws::strategy(&inner));
    }
    laws::strategy(field)
}

/// Proptest guard skipping CLI-unrepresentable `(None, Some/non-empty)` optional-positional combos.
pub fn domain_positional_guard(a: &ArgsStruct) -> Option<String> {
    let pos: Vec<&FieldSpec> = a.fields.iter().filter(|f| f.kind == FieldKind::Arg).collect();
    let mut guards = Vec::new();
    for (i, f) in pos.iter().enumerate() {
        if !f.optional || i + 1 >= pos.len() { continue; }
        let later: Vec<String> = pos[i + 1..].iter().map(|g| {
            if g.optional { format!("{}.is_some()", g.name) }
            else if laws::is_list(&g.dsl_type) { format!("!{}.is_empty()", g.name) }
            else { "true".to_string() }
        }).collect();
        guards.push(format!("if {}.is_none() && ({}) {{ return Ok(()); }}", f.name, later.join(" || ")));
    }
    if guards.is_empty() { None } else { Some(guards.join(" ")) }
}

/// Whether clap-mode `mod laws` needs count-flag / optional-list / optional-positional domain handling.
pub fn needs_custom_clap_laws(ir: &CliIr) -> bool {
    ir.args.iter().any(|a| {
        a.fields.iter().any(|f| f.is_count || (f.optional && laws::is_list(&f.dsl_type)))
            || domain_positional_guard(a).is_some()
    })
}

/// Emit clap-mode `#[cfg(test)] mod laws` when `needs_custom_clap_laws(ir)` is true.
pub fn emit_clap_laws_mod(ir: &CliIr, o: &mut Vec<String>) {
    if !laws::has_laws_mod(ir) { return; }
    o.push("\n// ---- laws: `cargo test` checks them ----\n#[cfg(test)]\nmod laws {\n    use super::*;".to_string());
    if laws::needs_proptest(ir) {
        o.push(format!("    use proptest::prelude::*;\n    use proptest::test_runner::{{Config, RngSeed, TestCaseError, TestRunner}};\n    fn runner(name: &str, cases: u32) -> TestRunner {{\n        let seed = std::env::var({}).ok().and_then(|s| s.parse().ok())\n            .unwrap_or_else(|| name.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3)));\n        TestRunner::new(Config {{ cases, failure_persistence: None, rng_seed: RngSeed::Fixed(seed), ..Config::default() }})\n    }}", rust_string_literal(laws::SEED_ENV)));
    }
    for (i, re) in ir.regexes.iter().enumerate() {
        o.push(format!("    #[test] fn regex_{}_compiles() {{ std::sync::LazyLock::force(&{}); }}", i + 1, re.id));
    }
    for law in &ir.laws { emit_clap_law(law, &ir.source, o); }
    for a in &ir.args { emit_clap_domain(a, ir, o); }
    o.push("}".to_string());
}

fn emit_clap_law(law: &LawSpec, source: &str, o: &mut Vec<String>) {
    let esc_at = laws::escape_for_format(&format!("{source}:{}", law.line));
    let params = law.params.iter().map(|f| format!("{}: {}", f.name, f.ty.rust_type())).collect::<Vec<_>>().join(", ");
    o.push(format!("    fn law_{}({params}) -> Result<bool, String> {{", law.name));
    o.extend(laws::format_body_expr(&law.body.code, "        ", true));
    o.push("    }".to_string());
    if law.params.is_empty() {
        o.push(format!("    #[test] fn {}() {{ match law_{}() {{ Ok(true) => {{}}, Ok(false) => panic!(\"law {} ({esc_at}) does not hold\"), Err(e) => panic!(\"law {} ({esc_at}) failed: {{e}}\") }} }}", law.name, law.name, law.name, law.name));
        return;
    }
    let names: Vec<String> = law.params.iter().map(|f| f.name.clone()).collect();
    o.push(format!("    #[test] fn {}() {{ let mut r = runner({}, {}); let res = r.run(&{}, |{}| match law_{}({}) {{ Ok(true) => Ok(()), Ok(false) => Err(TestCaseError::fail(\"returned false\")), Err(e) => Err(TestCaseError::fail(e)) }}); if let Err(e) = res {{ panic!(\"law {} ({esc_at}) does not hold: {{e}}\"); }} }}", law.name, rust_string_literal(&law.name), law.cases, laws::strategies(&law.params), laws::tuple(&names), law.name, names.join(", "), law.name));
}

fn emit_clap_domain(a: &ArgsStruct, ir: &CliIr, o: &mut Vec<String>) {
    if a.fields.is_empty() { return; }
    let names: Vec<String> = a.fields.iter().map(|f| f.name.clone()).collect();
    let strats: Vec<String> = a.fields.iter().map(|f| domain_field_strategy(f, true)).collect();
    let init = names.iter().map(|n| format!("{n}: {n}.clone()")).collect::<Vec<_>>().join(", ");
    let probe = format!("Probe{}", a.name);
    if args_claims_short_h(a) {
        o.push(format!("    #[derive(Parser, Debug)] #[command(disable_help_flag = true)] struct {probe} {{ #[arg(long = \"help\", action = clap::ArgAction::Help)] _r2r_help: Option<bool>, #[command(flatten)] inner: {} }}", a.name));
    } else {
        o.push(format!("    #[derive(Parser, Debug)] struct {probe} {{ #[command(flatten)] inner: {} }}", a.name));
    }
    o.push(format!("    #[test] fn domain_{}() {{", laws::snake_case(&a.name)));
    o.push(format!("        let mut r = runner({}, 256);", rust_string_literal(&format!("domain_{}", a.name))));
    o.push(format!("        let res = r.run(&{}, |{}| {{", laws::tuple(&strats), laws::tuple(&names)));
    if let Some(guard) = domain_positional_guard(a) { o.push(format!("            {guard}")); }
    o.push(format!("            let want = {} {{ {init} }};", a.name));
    o.push("            let mut argv: Vec<std::ffi::OsString> = vec![\"probe\".into()];".to_string());
    for f in a.fields.iter().filter(|f| f.kind != FieldKind::Arg) {
        let long = format!("--{}", f.name.replace('_', "-"));
        let line = if f.kind == FieldKind::Flag && f.is_count { format!("for _ in 0..{} {{ argv.push({}.into()); }}", f.name, rust_string_literal(&long)) }
        else if f.kind == FieldKind::Flag { format!("if {} {{ argv.push({}.into()); }}", f.name, rust_string_literal(&long)) }
        else if laws::is_list(&f.dsl_type) { format!("for v in {}.iter(){} {{ argv.push(format!(\"{long}={{v}}\").into()); }}", f.name, if f.optional { ".flatten()" } else { "" }) }
        else if f.optional { format!("if let Some(v) = &{} {{ argv.push(format!(\"{long}={{v}}\").into()); }}", f.name) }
        else { format!("argv.push(format!(\"{long}={{}}\", {}).into());", f.name) };
        o.push(format!("            {line}"));
    }
    o.push("            argv.push(\"--\".into());".to_string());
    for f in a.fields.iter().filter(|f| f.kind == FieldKind::Arg) {
        let line = if laws::is_list(&f.dsl_type) { format!("for v in {}.iter(){} {{ argv.push(v.to_string().into()); }}", f.name, if f.optional { ".flatten()" } else { "" }) }
        else if f.optional { format!("if let Some(v) = &{} {{ argv.push(v.to_string().into()); }}", f.name) }
        else { format!("argv.push({}.to_string().into());", f.name) };
        o.push(format!("            {line}"));
    }
    o.push(format!("            let got = {probe}::try_parse_from(&argv).map_err(|e| TestCaseError::fail(format!(\"the CLI rejects generated input {{argv:?}}: {{e}}\")))?;"));
    if laws::has_item_checks(a) { o.push("            got.inner.check().map_err(|e| TestCaseError::fail(format!(\"the CLI rejects generated input: {e}\")))?;".to_string()); }
    o.push("            prop_assert_eq!(format!(\"{:?}\", got.inner), format!(\"{:?}\", want)); Ok(())".to_string());
    let esc = laws::escape_for_format(&format!("args {} ({}:{}): generators and parser disagree", a.name, ir.source, a.line));
    o.push(format!("        }}); if let Err(e) = res {{ panic!(\"{esc}: {{e}}\"); }}\n    }}"));
}
