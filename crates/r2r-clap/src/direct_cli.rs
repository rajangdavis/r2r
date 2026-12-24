//! Zero-clap, pure-std CLI parser emitter for `set :parser, :direct`.

use crate::emit::{checked_struct, item_checks, parser_fn, parser_name, snake_to_camel};
use crate::laws;
use crate::schema::{ArgsStruct, CliIr, CommandSpec, DefaultValue, FieldKind, FieldSpec, LawSpec};
use r2r_core::body::rust_string_literal;
use r2r_core::{ScalarType, Type};
use std::collections::BTreeSet;

fn default_owned_expr(val: &DefaultValue, ty: &Type) -> String {
    match (val, match ty { Type::Opt(t) => t.as_ref(), o => o }) {
        (DefaultValue::Str(s), _) => format!("{}.to_string()", rust_string_literal(s)),
        (DefaultValue::Int(n), Type::Scalar(ScalarType::I32)) => format!("{n}i32"),
        (DefaultValue::Int(n), Type::Scalar(ScalarType::F64)) => laws::format_f64_lit(*n as f64),
        (DefaultValue::Int(n), _) => format!("{n}i64"),
        (DefaultValue::Float(f), _) => laws::format_f64_lit(*f),
        (DefaultValue::Bool(b), _) => b.to_string(),
        (DefaultValue::StrList(xs), _) => format!("vec![{}]", xs.iter().map(|s| format!("{}.to_string()", rust_string_literal(s))).collect::<Vec<_>>().join(", ")),
        (DefaultValue::IntList(xs), _) => format!("vec![{}]", xs.iter().map(|n| format!("{n}i64")).collect::<Vec<_>>().join(", ")),
        (DefaultValue::FloatList(xs), _) => format!("vec![{}]", xs.iter().map(|f| laws::format_f64_lit(*f)).collect::<Vec<_>>().join(", ")),
    }
}

fn field_label(f: &FieldSpec) -> String {
    if f.kind == FieldKind::Arg { format!("<{}>", f.name.to_uppercase()) } else { format!("--{}", f.name.replace('_', "-")) }
}

fn assign_opt_expr(f: &FieldSpec) -> String {
    if laws::is_list(&f.dsl_type) {
        let seen = if f.optional || f.default.is_some() { format!(" seen_{} = true;", f.name) } else { String::new() };
        format!("v_{}.push(__parse_{}(__val).map_err(|e| (2u8, e))?);{seen}", f.name, f.name)
    } else {
        format!("v_{} = Some(__parse_{}(__val).map_err(|e| (2u8, e))?);", f.name, f.name)
    }
}

fn parse_closure_body(a: &ArgsStruct, f: &FieldSpec) -> String {
    let ty = laws::scalar_rust(&f.dsl_type);
    let label = laws::escape_for_format(&field_label(f));
    if parser_fn(a, f).is_some() {
        return format!("{}(__raw).map_err(|e| format!(\"invalid value '{{__raw}}' for {label}: {{e}}\"))", parser_name(a, f));
    }
    if let Some(ref vals) = f.enum_values {
        let items: Vec<String> = vals.iter().map(|v| rust_string_literal(v)).collect();
        let allowed = laws::escape_for_format(&vals.join(", "));
        return format!("if [{}].contains(&__raw) {{ Ok(__raw.to_string()) }} else {{ Err(format!(\"invalid value '{{__raw}}' for {label} (expected one of: {allowed})\")) }}", items.join(", "));
    }
    if matches!(f.dsl_type.as_str(), "i32" | "i64" | "i64_list") && (f.min.is_some() || f.max.is_some()) {
        let mut checks = String::new();
        if let Some(b) = f.min {
            let m = b.as_i64().unwrap_or(b.as_f64() as i64);
            checks.push_str(&format!(" if __v < {m}{ty} {{ return Err(format!(\"{{__v}} is below the minimum {m} for {label}\")); }}"));
        }
        if let Some(b) = f.max {
            let m = b.as_i64().unwrap_or(b.as_f64() as i64);
            checks.push_str(&format!(" if __v > {m}{ty} {{ return Err(format!(\"{{__v}} is above the maximum {m} for {label}\")); }}"));
        }
        return format!("let __v: {ty} = __raw.parse().map_err(|e| format!(\"invalid value '{{__raw}}' for {label}: {{e}}\"))?;{checks} Ok(__v)");
    }
    if ty == "String" { "Ok(__raw.to_string())".to_string() }
    else { format!("__raw.parse::<{ty}>().map_err(|e| format!(\"invalid value '{{__raw}}' for {label}: {{e}}\"))") }
}

/// Emit plain `struct <Name>` (no `clap::Args`), `check()`, and pure-std `parse_direct(...)`.
pub fn struct_lines(a: &ArgsStruct, ir: &CliIr, test_only: bool) -> Vec<String> {
    let mut used_fields: BTreeSet<&str> = ir.iter_commands().filter(|c| c.args_struct.as_deref() == Some(a.name.as_str())).flat_map(|c| c.param_names.iter().map(String::as_str)).collect();
    for f in &a.fields { if laws::is_list(&f.dsl_type) && (f.min_items.is_some() || f.max_items.is_some()) { used_fields.insert(f.name.as_str()); } }
    let mut o = vec![format!("/// args :{} (line {})", a.name, a.line)];
    if test_only { o.push("#[cfg(test)]".to_string()); }
    o.push("#[derive(Debug, Clone)]".to_string());
    o.push(format!("struct {} {{", a.name));
    for f in &a.fields {
        if test_only || !used_fields.contains(f.name.as_str()) { o.push("    #[allow(dead_code)]".to_string()); }
        o.push(format!("    {}: {},", f.name, f.ty.rust_type()));
    }
    o.push("}\n".to_string());
    if test_only { o.push("#[cfg(test)]".to_string()); }
    o.push(format!("impl {} {{", a.name));
    let checks = item_checks(a);
    if !checks.is_empty() {
        o.push("    fn check(&self) -> Result<(), String> {".to_string());
        for c in checks { o.push(format!("        {c}")); }
        o.push("        Ok(())\n    }\n".to_string());
    }
    emit_parse_direct(a, ir, &mut o);
    o.push("}".to_string());
    o
}

fn emit_parse_direct(a: &ArgsStruct, ir: &CliIr, o: &mut Vec<String>) {
    let has_pos = a.fields.iter().any(|f| f.kind == FieldKind::Arg);
    let long_fields: Vec<&FieldSpec> = a.fields.iter().filter(|f| f.kind != FieldKind::Arg).collect();
    let short_fields: Vec<&FieldSpec> = long_fields.iter().copied().filter(|f| f.short.is_some()).collect();
    let short_chars: Vec<char> = short_fields.iter().filter_map(|f| f.short).collect();
    o.push("    fn parse_direct(raw: &[String], json: &mut bool, help_text: &str) -> Result<Self, (u8, String)> {".to_string());
    for f in &a.fields {
        let ty = laws::scalar_rust(&f.dsl_type);
        if f.kind == FieldKind::Flag { o.push(if f.is_count { format!("        let mut v_{}: i64 = 0;", f.name) } else { format!("        let mut v_{} = false;", f.name) }); continue; }
        if laws::is_list(&f.dsl_type) {
            o.push(format!("        let mut v_{}: Vec<{ty}> = Vec::new();", f.name));
            if f.optional || f.default.is_some() { o.push(format!("        let mut seen_{} = false;", f.name)); }
        } else { o.push(format!("        let mut v_{}: Option<{ty}> = None;", f.name)); }
        o.push(format!("        let __parse_{} = |__raw: &str| -> Result<{ty}, String> {{ {} }};", f.name, parse_closure_body(a, f)));
    }
    if has_pos { o.push("        let mut pos: Vec<String> = Vec::new();".to_string()); }
    let claims_h = crate::flat_cli::args_claims_short_h(a);
    let mut head = if claims_h { PARSE_LOOP_HEAD.replace("(arg == \"--help\" || arg == \"-h\")", "arg == \"--help\"") } else { PARSE_LOOP_HEAD.to_string() };
    if ir.root_command.is_some() {
        let ver_lit = rust_string_literal(&format!("{} {}", ir.name, ir.version));
        head = head.replace("if !after_dd && arg == \"--json\"", &format!("if !after_dd && (arg == \"--version\" || arg == \"-V\") {{ return Err((0, {ver_lit}.to_string())); }}\n            if !after_dd && arg == \"--json\""));
    }
    o.push(head);
    if long_fields.is_empty() {
        o.push("                let _ = inline_val; return Err((2, format!(\"unknown option `{flag_name}`\")));".to_string());
    } else {
        o.push("                match flag_name {".to_string());
        for f in &long_fields {
            let long_flag = format!("--{}", f.name.replace('_', "-"));
            if f.kind == FieldKind::Flag {
                let set_expr = if f.is_count { format!("v_{} += 1;", f.name) } else { format!("v_{} = true;", f.name) };
                o.push(format!("                    {:?} => {{ if inline_val.is_some() {{ return Err((2, format!(\"flag `{{flag_name}}` does not take a value\"))); }} {set_expr} }}", long_flag));
            } else {
                let assign = assign_opt_expr(f);
                o.push(format!("                    {:?} => {{ let __val = match inline_val {{ Some(v) => v, None => {{ i += 1; raw.get(i).map(String::as_str).ok_or_else(|| (2u8, format!(\"option `{{flag_name}}` requires a value\")))? }} }}; {assign} }}", long_flag));
            }
        }
        o.push("                    _ => return Err((2, format!(\"unknown option `{flag_name}`\"))),".to_string());
        o.push("                }".to_string());
        o.push("                i += 1; continue;".to_string());
    }
    o.push("            }".to_string());
    o.push("            if !after_dd && arg.len() > 1 && arg.starts_with('-') {".to_string());
    if has_pos {
        let neg_guard = if short_chars.is_empty() { "r2r_is_neg_num(arg)".to_string() }
        else { format!("r2r_is_neg_num(arg) && !arg[1..].chars().next().is_some_and(|c| [{}].contains(&c))", short_chars.iter().map(|c| format!("'{c}'")).collect::<Vec<_>>().join(", ")) };
        o.push(format!("                if {neg_guard} {{ pos.push(arg.clone()); i += 1; continue; }}"));
    }
    o.push("                for (byte_off, ch) in arg[1..].char_indices() { match ch {".to_string());
    if !claims_h { o.push("                    'h' => return Err((0, help_text.to_string())),".to_string()); }
    if ir.root_command.is_some() {
        let ver_lit = rust_string_literal(&format!("{} {}", ir.name, ir.version));
        o.push(format!("                    'V' => return Err((0, {ver_lit}.to_string())),"));
    }
    for f in &short_fields {
        let ch = f.short.expect("filtered");
        if f.kind == FieldKind::Flag {
            o.push(if f.is_count { format!("                    '{ch}' => {{ v_{} += 1; }}", f.name) } else { format!("                    '{ch}' => {{ v_{} = true; }}", f.name) });
        } else {
            let assign = assign_opt_expr(f);
            o.push(format!("                    '{ch}' => {{ let __rest = &arg[1 + byte_off + ch.len_utf8()..]; let __val = if !__rest.is_empty() {{ __rest }} else {{ i += 1; raw.get(i).map(String::as_str).ok_or_else(|| (2u8, format!(\"option `-{ch}` requires a value\")))? }}; {assign} break; }}"));
        }
    }
    if short_fields.iter().all(|f| f.kind == FieldKind::Flag) {
        o.push("                    _ => { let _ = byte_off; return Err((2, format!(\"unknown flag `-{ch}`\"))); }".to_string());
    } else {
        o.push("                    _ => return Err((2, format!(\"unknown flag `-{ch}`\"))),".to_string());
    }
    o.push("                } }".to_string());
    o.push("                i += 1; continue;".to_string());
    o.push("            }".to_string());
    if has_pos { o.push("            pos.push(arg.clone()); i += 1;".to_string()); }
    else { o.push("            return Err((2, format!(\"unexpected argument '{arg}'\")));".to_string()); }
    o.push("        }".to_string());
    emit_pos_env_and_build(a, has_pos, o);
    o.push("    }".to_string());
}

fn emit_pos_env_and_build(a: &ArgsStruct, has_pos: bool, o: &mut Vec<String>) {
    if has_pos {
        o.push("        let mut pi = 0usize;".to_string());
        for f in a.fields.iter().filter(|f| f.kind == FieldKind::Arg) {
            if laws::is_list(&f.dsl_type) {
                let seen = if f.optional || f.default.is_some() { format!(" seen_{} = true;", f.name) } else { String::new() };
                o.push(format!("        while pi < pos.len() {{ v_{}.push(__parse_{}(&pos[pi]).map_err(|e| (2u8, e))?);{seen} pi += 1; }}", f.name, f.name));
            } else {
                o.push(format!("        if pi < pos.len() {{ v_{} = Some(__parse_{}(&pos[pi]).map_err(|e| (2u8, e))?); pi += 1; }}", f.name, f.name));
            }
        }
        o.push("        if pi < pos.len() { return Err((2, format!(\"unexpected argument '{}'\", pos[pi]))); }".to_string());
    }
    for f in &a.fields {
        let Some(ref env_var) = f.env else { continue; };
        let env_lit = rust_string_literal(env_var);
        if laws::is_list(&f.dsl_type) {
            let cond = if f.optional || f.default.is_some() { format!("!seen_{}", f.name) } else { format!("v_{}.is_empty()", f.name) };
            let seen = if f.optional || f.default.is_some() { format!(" seen_{} = true;", f.name) } else { String::new() };
            o.push(format!("        if {cond} {{ if let Ok(__ev) = std::env::var({env_lit}) {{ v_{}.push(__parse_{}(&__ev).map_err(|e| (2u8, e))?);{seen} }} }}", f.name, f.name));
        } else if f.kind != FieldKind::Flag {
            o.push(format!("        if v_{}.is_none() {{ if let Ok(__ev) = std::env::var({env_lit}) {{ v_{} = Some(__parse_{}(&__ev).map_err(|e| (2u8, e))?); }} }}", f.name, f.name, f.name));
        }
    }
    o.push("        Ok(Self {".to_string());
    for f in &a.fields {
        let rhs = if f.kind == FieldKind::Flag {
            format!("v_{}", f.name)
        } else if laws::is_list(&f.dsl_type) {
            match (f.optional, &f.default) {
                (true, Some(d)) => format!("if seen_{} {{ Some(v_{}) }} else {{ Some({}) }}", f.name, f.name, default_owned_expr(d, &f.ty)),
                (true, None) => format!("if seen_{} {{ Some(v_{}) }} else {{ None }}", f.name, f.name),
                (false, Some(d)) => format!("if seen_{} {{ v_{} }} else {{ {} }}", f.name, f.name, default_owned_expr(d, &f.ty)),
                (false, None) => format!("v_{}", f.name),
            }
        } else {
            let label = field_label(f);
            let what = if f.kind == FieldKind::Arg { "argument" } else { "option" };
            match (f.optional, &f.default) {
                (true, Some(d)) => format!("v_{}.or_else(|| Some({}))", f.name, default_owned_expr(d, &f.ty)),
                (true, None) => format!("v_{}", f.name),
                (false, Some(d)) => format!("v_{}.unwrap_or_else(|| {})", f.name, default_owned_expr(d, &f.ty)),
                (false, None) => format!("v_{}.ok_or_else(|| (2u8, \"missing required {what} {label}\".to_string()))?", f.name),
            }
        };
        o.push(format!("            {}: {rhs},", f.name));
    }
    o.push("        })".to_string());
}

fn format_top_help(ir: &CliIr) -> String {
    let mut s = format!("{} {}", ir.name, ir.version);
    if let Some(ref about) = ir.about { s.push_str(&format!("\n{about}")); }
    s.push_str(&format!("\n\nUsage: {} [OPTIONS] <COMMAND>\n\nCommands:\n", ir.name));
    for c in &ir.commands {
        let cname = c.cli_name.as_deref().map(str::to_string).unwrap_or_else(|| c.name.replace('_', "-"));
        let alias_note = if c.aliases.is_empty() { String::new() } else { format!(" [aliases: {}]", c.aliases.join(", ")) };
        if let Some(a) = &c.about { s.push_str(&format!("  {cname:<16} {a}{alias_note}\n")); } else { s.push_str(&format!("  {cname}{alias_note}\n")); }
    }
    s.push_str("\nOptions:\n      --json       Print the result as one JSON object\n  -h, --help       Print help\n  -V, --version    Print version");
    s
}

fn format_sub_help(ir: &CliIr, c: &CommandSpec) -> String {
    let cname = c.cli_name.as_deref().map(str::to_string).unwrap_or_else(|| c.name.replace('_', "-"));
    let mut s = c.about.as_deref().map_or_else(String::new, |a| format!("{a}\n\n"));
    let a_opt = c.args_struct.as_deref().and_then(|n| ir.args.iter().find(|a| a.name == n));
    s.push_str(&format!("Usage: {} {cname} [OPTIONS]", ir.name));
    if let Some(a) = a_opt {
        for f in a.fields.iter().filter(|f| f.kind == FieldKind::Arg) {
            let up = f.name.to_uppercase();
            s.push_str(&if f.optional || f.default.is_some() { format!(" [{up}]") } else { format!(" <{up}>") });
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
    let help_line = if crate::flat_cli::cmd_claims_short_h(ir, c) { "      --help             Print help" } else { "  -h, --help             Print help" };
    s.push_str(&format!("      --json             Print the result as one JSON object\n{help_line}"));
    s
}

/// Emit direct parser helpers, `struct Cli`, `enum Command`, and `Cli::try_parse_from*`.
pub fn emit_cli_and_parser(ir: &CliIr, o: &mut Vec<String>) {
    if let Some(ref root) = ir.root_command { crate::flat_cli::emit_direct_cli_and_parser(ir, root, o); return; }
    o.push(DIRECT_CLI_PREAMBLE.to_string());
    for c in &ir.commands {
        let variant = snake_to_camel(&c.name);
        match &c.args_struct {
            Some(a) => o.push(format!("    {variant}({a}),")),
            None => o.push(format!("    {variant},")),
        }
    }
    o.push("}\n".to_string());
    let top_help = rust_string_literal(&format_top_help(ir));
    let ver_str = rust_string_literal(&format!("{} {}", ir.name, ir.version));
    o.push(DIRECT_TRY_PARSE_HEAD.replace("__TOP_HELP__", &top_help).replace("__VER_STR__", &ver_str));
    for c in &ir.commands {
        let variant = snake_to_camel(&c.name);
        let mut pats: Vec<String> = Vec::new();
        if let Some(ref cn) = c.cli_name {
            pats.push(rust_string_literal(cn));
        } else {
            pats.push(rust_string_literal(&c.name));
            let kebab = c.name.replace('_', "-");
            if kebab != c.name { pats.push(rust_string_literal(&kebab)); }
        }
        for al in &c.aliases { pats.push(rust_string_literal(al)); }
        let pat = pats.join(" | ");
        let sub_help = rust_string_literal(&format_sub_help(ir, c));
        match &c.args_struct {
            Some(a) => o.push(format!("            {pat} => Command::{variant}({a}::parse_direct(sub_args, &mut json, {sub_help})?),")),
            None => o.push(format!("            {pat} => {{ r2r_parse_no_args(sub_args, &mut json, {sub_help})?; Command::{variant} }}")),
        }
    }
    o.push("            other => return Err((2, format!(\"unknown subcommand `{other}`\n\n{TOP_HELP}\"))),\n        };\n        Ok(Self { json, command })\n    }\n}\n".to_string());
}

/// Emit `json_str`, `fail`, `run()`, `main()`, and zero-clap `#[cfg(test)] mod laws`.
pub fn emit_main_and_laws(ir: &CliIr, o: &mut Vec<String>) {
    if let Some(ref root) = ir.root_command { crate::flat_cli::emit_direct_main_and_laws(ir, root, o); return; }
    if ir.commands.iter().any(|c| c.returns_unit) { crate::flat_cli::emit_direct_subcommand_main_with_unit(ir, o); return; }
    let has_db = crate::sql::has_db(ir);
    o.push(DIRECT_MAIN_HEAD.to_string());
    if has_db { crate::sql::emit_db_open_lines(o); }
    o.push("    let result: Result<String, (u8, String)> = match &cli.command {".to_string());
    for c in &ir.commands {
        let variant = format!("Command::{}", snake_to_camel(&c.name));
        let call_a = if has_db { format!("cmd_{}(&__db, a)", c.name) } else { format!("cmd_{}(a)", c.name) };
        let call_0 = if has_db { format!("cmd_{}(&__db)", c.name) } else { format!("cmd_{}()", c.name) };
        let arm = match &c.args_struct {
            None => format!("        {variant} => {call_0}.map_err(|e| (1, e)),"),
            Some(n) if checked_struct(ir, n) => format!("        {variant}(a) => match a.check() {{ Err(e) => Err((2, e)), Ok(()) => {call_a}.map_err(|e| (1, e)) }},"),
            Some(_) => format!("        {variant}(a) => {call_a}.map_err(|e| (1, e)),"),
        };
        o.push(arm);
    }
    o.push(DIRECT_MAIN_TAIL.to_string());
    emit_direct_laws_mod(ir, o);
}

pub(crate) fn emit_direct_laws_mod(ir: &CliIr, o: &mut Vec<String>) {
    if !laws::has_laws_mod(ir) { return; }
    o.push("\n// ---- laws: `cargo test` checks them (direct parser mode) ----\n#[cfg(test)]\nmod laws {\n    use super::*;".to_string());
    if laws::needs_proptest(ir) {
        o.push(DIRECT_LAWS_RUNNER.replace("__SEED_ENV__", &rust_string_literal(laws::SEED_ENV)));
    }
    for (i, re) in ir.regexes.iter().enumerate() {
        o.push(format!("    #[test] fn regex_{}_compiles() {{ std::sync::LazyLock::force(&{}); }}", i + 1, re.id));
    }
    for law in &ir.laws { emit_law_test(law, &ir.source, o); }
    for a in &ir.args { emit_domain_test(a, ir, o); }
    o.push("}".to_string());
}

fn emit_law_test(law: &LawSpec, source: &str, o: &mut Vec<String>) {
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

fn emit_domain_test(a: &ArgsStruct, ir: &CliIr, o: &mut Vec<String>) {
    if a.fields.is_empty() { return; }
    let names: Vec<String> = a.fields.iter().map(|f| f.name.clone()).collect();
    let init = names.iter().map(|n| format!("{n}: {n}.clone()")).collect::<Vec<_>>().join(", ");
    o.push(format!("    #[test] fn domain_{}() {{", laws::snake_case(&a.name)));
    o.push(format!("        let mut r = runner({}, 256);", rust_string_literal(&format!("domain_{}", a.name))));
    let strats: Vec<String> = a.fields.iter().map(|f| crate::flat_cli::domain_field_strategy(f, false)).collect();
    o.push(format!("        let res = r.run(&{}, |{}| {{", laws::tuple(&strats), laws::tuple(&names)));
    if let Some(guard) = crate::flat_cli::domain_positional_guard(a) { o.push(format!("            {guard}")); }
    o.push(format!("            let want = {} {{ {init} }};", a.name));
    o.push("            let mut argv: Vec<String> = Vec::new();".to_string());
    for f in a.fields.iter().filter(|f| f.kind != FieldKind::Arg) {
        let long = format!("--{}", f.name.replace('_', "-"));
        let line = if f.kind == FieldKind::Flag && f.is_count { format!("for _ in 0..{} {{ argv.push({}.to_string()); }}", f.name, rust_string_literal(&long)) }
        else if f.kind == FieldKind::Flag { format!("if {} {{ argv.push({}.to_string()); }}", f.name, rust_string_literal(&long)) }
        else if laws::is_list(&f.dsl_type) { format!("for v in {}.iter(){} {{ argv.push(format!(\"{long}={{v}}\")); }}", f.name, if f.optional { ".flatten()" } else { "" }) }
        else if f.optional { format!("if let Some(v) = &{} {{ argv.push(format!(\"{long}={{v}}\")); }}", f.name) }
        else { format!("argv.push(format!(\"{long}={{}}\", {}));", f.name) };
        o.push(format!("            {line}"));
    }
    o.push("            argv.push(\"--\".to_string());".to_string());
    for f in a.fields.iter().filter(|f| f.kind == FieldKind::Arg) {
        let line = if laws::is_list(&f.dsl_type) { format!("for v in {}.iter(){} {{ argv.push(v.to_string()); }}", f.name, if f.optional { ".flatten()" } else { "" }) }
        else if f.optional { format!("if let Some(v) = &{} {{ argv.push(v.to_string()); }}", f.name) }
        else { format!("argv.push({}.to_string());", f.name) };
        o.push(format!("            {line}"));
    }
    o.push(format!("            let mut _json = false; let got = {}::parse_direct(&argv, &mut _json, \"\").map_err(|(_, e)| TestCaseError::fail(format!(\"the CLI rejects generated input {{argv:?}}: {{e}}\" )))?;", a.name));
    if laws::has_item_checks(a) {
        o.push("            got.check().map_err(|e| TestCaseError::fail(format!(\"the CLI rejects generated input: {e}\")))?;".to_string());
    }
    o.push("            prop_assert_eq!(format!(\"{:?}\", got), format!(\"{:?}\", want)); Ok(())".to_string());
    let esc = laws::escape_for_format(&format!("args {} ({}:{}): generators and parser disagree", a.name, ir.source, a.line));
    o.push(format!("        }}); if let Err(e) = res {{ panic!(\"{esc}: {{e}}\"); }}\n    }}"));
}

const PARSE_LOOP_HEAD: &str = r#"        let mut after_dd = false;
        let mut i = 0usize;
        while i < raw.len() {
            let arg = &raw[i];
            if !after_dd && arg == "--" { after_dd = true; i += 1; continue; }
            if !after_dd && (arg == "--help" || arg == "-h") { return Err((0, help_text.to_string())); }
            if !after_dd && arg == "--json" { *json = true; i += 1; continue; }
            if !after_dd && arg.starts_with("--") {
                let (flag_name, inline_val) = match arg.split_once('=') { Some((k, v)) => (k, Some(v)), None => (arg.as_str(), None) };"#;

const DIRECT_CLI_PREAMBLE: &str = r#"#[allow(dead_code)]
fn r2r_is_neg_num(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0] == b'-' && (b[1].is_ascii_digit() || (b[1] == b'.' && b.get(2).is_some_and(u8::is_ascii_digit)))
}

#[allow(dead_code)]
fn r2r_parse_no_args(raw: &[String], json: &mut bool, help_text: &str) -> Result<(), (u8, String)> {
    let mut after_dd = false;
    for arg in raw {
        if !after_dd && arg == "--" { after_dd = true; continue; }
        if !after_dd && (arg == "-h" || arg == "--help") { return Err((0, help_text.to_string())); }
        if !after_dd && arg == "--json" { *json = true; continue; }
        if !after_dd && arg.starts_with('-') { return Err((2, format!("unknown option `{arg}`"))); }
        return Err((2, format!("unexpected argument '{arg}'")));
    }
    Ok(())
}

#[derive(Debug)]
struct Cli { json: bool, command: Command }

#[derive(Debug)]
enum Command {"#;

const DIRECT_TRY_PARSE_HEAD: &str = r#"impl Cli {
    fn try_parse_from_env() -> Result<Self, (u8, String)> { Self::try_parse_from(std::env::args()) }
    #[allow(dead_code)]
    fn try_parse_from<I, S>(args: I) -> Result<Self, (u8, String)> where I: IntoIterator<Item = S>, S: Into<String> {
        const TOP_HELP: &str = __TOP_HELP__;
        let argv: Vec<String> = args.into_iter().map(Into::into).collect();
        let rest = if argv.len() > 1 { &argv[1..] } else { &[] };
        let mut json = false;
        let mut i = 0usize;
        while i < rest.len() {
            match rest[i].as_str() {
                "--json" => { json = true; i += 1; }
                "-h" | "--help" => return Err((0, TOP_HELP.to_string())),
                "-V" | "--version" => return Err((0, __VER_STR__.to_string())),
                s if s.starts_with('-') => return Err((2, format!("unknown option `{s}`"))),
                _ => break,
            }
        }
        if i >= rest.len() { return Err((2, format!("missing subcommand\n\n{TOP_HELP}"))); }
        let sub = rest[i].as_str();
        let sub_args = &rest[i + 1..];
        let command = match sub {"#;

pub(crate) const DIRECT_MAIN_HEAD: &str = r#"fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"), '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
fn fail(json: bool, code: u8, msg: &str) -> ExitCode {
    if json { println!("{{\"ok\":false,\"error\":{},\"exit\":{}}}", json_str(msg), code); }
    else if msg.starts_with("error:") { eprintln!("{msg}"); }
    else { eprintln!("error: {msg}"); }
    ExitCode::from(code)
}
pub fn run() -> ExitCode {
    let cli = match Cli::try_parse_from_env() {
        Ok(cli) => cli,
        Err((0, msg)) => { println!("{msg}"); return ExitCode::SUCCESS; }
        Err((code, msg)) => {
            let json = std::env::args().skip(1).take_while(|a| a != "--").any(|a| a == "--json");
            return fail(json, code, &msg);
        }
    };"#;

const DIRECT_MAIN_TAIL: &str = r#"    };
    match result {
        Ok(out) => {
            if cli.json { println!("{{\"ok\":true,\"output\":{}}}", json_str(&out)); }
            else if !out.is_empty() { println!("{out}"); }
            ExitCode::SUCCESS
        }
        Err((code, msg)) => fail(cli.json, code, &msg),
    }
}
fn main() -> std::process::ExitCode { run() }"#;

const DIRECT_LAWS_RUNNER: &str = r#"    use proptest::prelude::*;
    use proptest::test_runner::{Config, RngSeed, TestCaseError, TestRunner};
    fn runner(name: &str, cases: u32) -> TestRunner {
        let seed = std::env::var(__SEED_ENV__).ok().and_then(|s| s.parse().ok())
            .unwrap_or_else(|| name.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3)));
        TestRunner::new(Config { cases, failure_persistence: None, rng_seed: RngSeed::Fixed(seed), ..Config::default() })
    }"#;
