use crate::schema::{ArgsStruct, CliIr, FieldKind, FieldSpec, LawSpec, NumBound};
use r2r_core::body::rust_string_literal;

pub const SEED_ENV: &str = "CLAP_DSL_SEED";
pub const MAX_LIST: usize = 8;
pub const MAX_STRING: usize = 32;

/// Convert `CamelCase` (e.g. `Pair`, `MyURL`, `Foo2Bar`) to `snake_case`.
pub fn snake_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    let mut prev: Option<char> = None;
    for ch in name.chars() {
        if let Some(p) = prev {
            if (p.is_ascii_lowercase() || p.is_ascii_digit()) && ch.is_ascii_uppercase() {
                out.push('_');
            }
        }
        out.push(ch.to_ascii_lowercase());
        prev = Some(ch);
    }
    out
}

/// Format an `f64` as a valid Rust float token without suffix (ensuring `.0` on whole numbers).
pub fn format_f64_bare(v: f64) -> String {
    let s = v.to_string();
    if s.contains('.') || s.contains('e') || s.contains('E') {
        s
    } else {
        format!("{s}.0")
    }
}

/// Format an `f64` as an explicit `f64` Rust literal (e.g. `0.0f64`, `1.5f64`).
pub fn format_f64_lit(v: f64) -> String {
    format!("{}f64", format_f64_bare(v))
}

/// Escape text for inclusion inside a Rust `format!` / `panic!` string literal.
pub use r2r_core::emit_util::escape_format_literal as escape_for_format;

/// Whether a DSL field type is a list (`string_list`, `i64_list`, `f64_list`).
pub fn is_list(dsl_type: &str) -> bool {
    matches!(dsl_type, "string_list" | "i64_list" | "f64_list")
}

/// Scalar element Rust type for a DSL field type.
pub fn scalar_rust(dsl_type: &str) -> &'static str {
    match dsl_type {
        "string" | "string_list" => "String",
        "i32" => "i32",
        "i64" | "i64_list" => "i64",
        "f64" | "f64_list" => "f64",
        "bool" => "bool",
        _ => "String",
    }
}

/// Whether an `args` struct has list item-count checks (`min_items` / `max_items`).
pub fn has_item_checks(a: &ArgsStruct) -> bool {
    a.fields
        .iter()
        .any(|f| is_list(&f.dsl_type) && (f.min_items.is_some() || f.max_items.is_some()))
}

/// Whether the emitted crate needs `proptest` (any `forall` law or non-empty `args` struct).
pub fn needs_proptest(ir: &CliIr) -> bool {
    ir.laws.iter().any(|l| !l.params.is_empty()) || ir.args.iter().any(|a| !a.fields.is_empty())
}

/// Whether `#[cfg(test)] mod laws` should be emitted at all.
pub fn has_laws_mod(ir: &CliIr) -> bool {
    !ir.laws.is_empty() || ir.args.iter().any(|a| !a.fields.is_empty()) || !ir.regexes.is_empty()
}

/// Strip one balanced outer `(...)` pair around an expression when present (avoids `Ok((...))` `unused_parens`).
fn strip_outer_parens(s: &str) -> &str {
    let t = s.trim();
    if !t.starts_with('(') || !t.ends_with(')') {
        return t;
    }
    let bytes = t.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return if i + 1 == bytes.len() {
                        &t[1..bytes.len() - 1]
                    } else {
                        t
                    };
                }
            }
            _ => {}
        }
    }
    t
}

/// Format a lowered Rust expression (single- or multi-line) with indentation, optionally wrapped in `Ok(...)`.
pub fn format_body_expr(code: &str, indent: &str, wrap_ok: bool) -> Vec<String> {
    let lines: Vec<&str> = code.lines().collect();
    if lines.is_empty() {
        return vec![if wrap_ok {
            format!("{indent}Ok(())")
        } else {
            format!("{indent}()")
        }];
    }
    if lines.len() == 1 {
        let expr = if wrap_ok {
            strip_outer_parens(lines[0])
        } else {
            lines[0]
        };
        return vec![if wrap_ok {
            format!("{indent}Ok({expr})")
        } else {
            format!("{indent}{expr}")
        }];
    }
    let mut out = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        if wrap_ok && idx == 0 {
            out.push(format!("{indent}Ok({line}"));
        } else if wrap_ok && idx + 1 == lines.len() {
            out.push(format!("{indent}{line})"));
        } else if line.is_empty() {
            out.push(String::new());
        } else {
            out.push(format!("{indent}{line}"));
        }
    }
    out
}

/// Emit a proptest strategy expression matching a `FieldSpec` domain.
pub fn strategy(field: &FieldSpec) -> String {
    let elem_type = match field.dsl_type.as_str() {
        "string_list" => "string",
        "i64_list" => "i64",
        "f64_list" => "f64",
        other => other,
    };
    let mut base = element_strategy(field, elem_type);
    if is_list(&field.dsl_type) {
        let mut lo = field.min_items.unwrap_or(0);
        if field.default.is_some() {
            lo = lo.max(1);
        }
        let hi = field.max_items.unwrap_or_else(|| lo.max(MAX_LIST));
        base = format!("proptest::collection::vec({base}, {lo}..={hi})");
    }
    if field.optional {
        format!("proptest::option::of({base})")
    } else {
        base
    }
}

fn element_strategy(field: &FieldSpec, elem_type: &str) -> String {
    match elem_type {
        "bool" => "any::<bool>()".to_string(),
        "i32" | "i64" => {
            if field.min.is_none() && field.max.is_none() {
                return format!("any::<{elem_type}>()");
            }
            let lo = match field.min {
                Some(NumBound::Int(n)) => format!("{n}{elem_type}"),
                Some(NumBound::Float(f)) => format!("{}{elem_type}", f as i64),
                None => format!("{elem_type}::MIN"),
            };
            let hi = match field.max {
                Some(NumBound::Int(n)) => format!("{n}{elem_type}"),
                Some(NumBound::Float(f)) => format!("{}{elem_type}", f as i64),
                None => format!("{elem_type}::MAX"),
            };
            format!("({lo}..={hi})")
        }
        "f64" => {
            if field.min.is_none() && field.max.is_none() {
                return "any::<f64>()".to_string();
            }
            let lo = field
                .min
                .map(|b| format_f64_lit(b.as_f64()))
                .unwrap_or_else(|| "f64::MIN".to_string());
            let hi = field
                .max
                .map(|b| format_f64_lit(b.as_f64()))
                .unwrap_or_else(|| "f64::MAX".to_string());
            format!("({lo}..={hi})")
        }
        "string" => {
            if let Some(ref vals) = field.enum_values {
                let items: Vec<String> = vals.iter().map(|v| rust_string_literal(v)).collect();
                format!(
                    "proptest::sample::select(vec![{}]).prop_map(|s: &str| s.to_string())",
                    items.join(", ")
                )
            } else if let Some(ref pat) = field.pattern {
                format!(
                    "proptest::string::string_regex({}).expect(\"pattern: is a proptest-compatible regex\")",
                    rust_string_literal(pat)
                )
            } else if field.min_length.is_some() || field.max_length.is_some() {
                let lo = field.min_length.unwrap_or(0);
                let hi = field.max_length.unwrap_or(MAX_STRING);
                format!(
                    "proptest::collection::vec(any::<char>(), {lo}..={hi}).prop_map(|cs| cs.into_iter().collect::<String>())"
                )
            } else {
                "any::<String>()".to_string()
            }
        }
        _ => "any::<String>()".to_string(),
    }
}

pub fn tuple(items: &[String]) -> String {
    if items.len() == 1 {
        format!("({},)", items[0])
    } else {
        format!("({})", items.join(", "))
    }
}

pub fn strategies(fields: &[FieldSpec]) -> String {
    let parts: Vec<String> = fields.iter().map(strategy).collect();
    tuple(&parts)
}

fn report_lines(what: &str) -> Vec<String> {
    let msg = escape_for_format(what);
    vec![
        "        match res {".to_string(),
        "            Ok(()) => {}".to_string(),
        format!(
            "            Err(proptest::test_runner::TestError::Fail(why, input)) => panic!(\"{msg}: {{why}}\\n  minimal failing input: {{input:?}}\"),"
        ),
        format!("            Err(e) => panic!(\"{msg}: {{e}}\"),"),
        "        }".to_string(),
    ]
}

fn law_lines(law: &LawSpec, source: &str) -> Vec<String> {
    let at = format!("{source}:{}", law.line);
    let params = law
        .params
        .iter()
        .map(|f| format!("{}: {}", f.name, f.ty.rust_type()))
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = vec![
        format!("    // law `{}` ({at})", law.name),
        format!("    fn law_{}({params}) -> Result<bool, String> {{", law.name),
    ];
    out.extend(format_body_expr(&law.body.code, "        ", true));
    out.push("    }".to_string());
    out.push(String::new());

    if law.params.is_empty() {
        let esc_at = escape_for_format(&at);
        out.extend([
            "    #[test]".to_string(),
            format!("    fn {}() {{", law.name),
            format!("        match law_{}() {{", law.name),
            "            Ok(true) => {}".to_string(),
            format!(
                "            Ok(false) => panic!(\"law {} ({esc_at}) does not hold\"),",
                law.name
            ),
            format!(
                "            Err(e) => panic!(\"law {} ({esc_at}) failed: {{e}}\"),",
                law.name
            ),
            "        }".to_string(),
            "    }".to_string(),
            String::new(),
        ]);
        return out;
    }

    let names: Vec<String> = law.params.iter().map(|f| f.name.clone()).collect();
    out.extend([
        "    #[test]".to_string(),
        format!("    fn {}() {{", law.name),
        format!(
            "        let mut r = runner({}, {});",
            rust_string_literal(&law.name),
            law.cases
        ),
        format!(
            "        let res = r.run(&{}, |{}| match law_{}({}) {{",
            strategies(&law.params),
            tuple(&names),
            law.name,
            names.join(", ")
        ),
        "            Ok(true) => Ok(()),".to_string(),
        "            Ok(false) => Err(TestCaseError::fail(\"returned false\")),".to_string(),
        "            Err(e) => Err(TestCaseError::fail(e)),".to_string(),
        "        });".to_string(),
    ]);
    out.extend(report_lines(&format!(
        "law {} ({at}) does not hold",
        law.name
    )));
    out.push("    }".to_string());
    out.push(String::new());
    out
}

fn domain_lines(a: &ArgsStruct, ir: &CliIr) -> Vec<String> {
    if a.fields.is_empty() {
        return Vec::new();
    }
    let names: Vec<String> = a.fields.iter().map(|f| f.name.clone()).collect();
    let mut push = Vec::new();

    for f in a.fields.iter().filter(|f| f.kind != FieldKind::Arg) {
        let long = format!("--{}", f.name.replace('_', "-"));
        if f.kind == FieldKind::Flag {
            push.push(format!(
                "if {} {{ argv.push({}.into()); }}",
                f.name,
                rust_string_literal(&long)
            ));
        } else if is_list(&f.dsl_type) {
            let src = if f.optional {
                format!("{}.iter().flatten()", f.name)
            } else {
                format!("{}.iter()", f.name)
            };
            push.push(format!(
                "for v in {src} {{ argv.push(format!(\"{long}={{v}}\").into()); }}"
            ));
        } else if f.optional {
            push.push(format!(
                "if let Some(v) = &{} {{ argv.push(format!(\"{long}={{v}}\").into()); }}",
                f.name
            ));
        } else {
            push.push(format!(
                "argv.push(format!(\"{long}={{}}\", {}).into());",
                f.name
            ));
        }
    }

    push.push("argv.push(\"--\".into());".to_string());

    for f in a.fields.iter().filter(|f| f.kind == FieldKind::Arg) {
        if is_list(&f.dsl_type) {
            let src = if f.optional {
                format!("{}.iter().flatten()", f.name)
            } else {
                format!("{}.iter()", f.name)
            };
            push.push(format!(
                "for v in {src} {{ argv.push(v.to_string().into()); }}"
            ));
        } else if f.optional {
            push.push(format!(
                "if let Some(v) = &{} {{ argv.push(v.to_string().into()); }}",
                f.name
            ));
        } else {
            push.push(format!("argv.push({}.to_string().into());", f.name));
        }
    }

    let probe = format!("Probe{}", a.name);
    let init_fields = names
        .iter()
        .map(|n| format!("{n}: {n}.clone()"))
        .collect::<Vec<_>>()
        .join(", ");

    let mut out = vec![
        "    #[derive(Parser, Debug)]".to_string(),
        format!("    struct {probe} {{"),
        "        #[command(flatten)]".to_string(),
        format!("        inner: {},", a.name),
        "    }".to_string(),
        String::new(),
        format!(
            "    // automatic law: every generated {} is accepted by the CLI and parses back to itself",
            a.name
        ),
        "    #[test]".to_string(),
        format!("    fn domain_{}() {{", snake_case(&a.name)),
        format!(
            "        let mut r = runner({}, 256);",
            rust_string_literal(&format!("domain_{}", a.name))
        ),
        format!(
            "        let res = r.run(&{}, |{}| {{",
            strategies(&a.fields),
            tuple(&names)
        ),
        format!("            let want = {} {{ {init_fields} }};", a.name),
        "            let mut argv: Vec<std::ffi::OsString> = vec![\"probe\".into()];".to_string(),
    ];
    for p in push {
        out.push(format!("            {p}"));
    }
    out.push(format!("            let got = {probe}::try_parse_from(&argv)"));
    out.push(
        "                .map_err(|e| TestCaseError::fail(format!(\"the CLI rejects generated input {argv:?}: {e}\")))?;"
            .to_string(),
    );
    if has_item_checks(a) {
        out.push(
            "            got.inner.check().map_err(|e| TestCaseError::fail(format!(\"the CLI rejects generated input: {e}\")))?;"
                .to_string(),
        );
    }
    out.push(
        "            prop_assert_eq!(format!(\"{:?}\", got.inner), format!(\"{:?}\", want));"
            .to_string(),
    );
    out.push("            Ok(())".to_string());
    out.push("        });".to_string());
    out.extend(report_lines(&format!(
        "args {} ({}:{}): generators and parser disagree",
        a.name, ir.source, a.line
    )));
    out.push("    }".to_string());
    out.push(String::new());
    out
}

/// Emit the `#[cfg(test)] mod laws { ... }` module, or empty when nothing needs testing.
pub fn laws_mod(ir: &CliIr) -> Vec<String> {
    if !has_laws_mod(ir) {
        return Vec::new();
    }

    let mut out = vec![
        String::new(),
        "// ---- laws: `cargo test` checks them ----".to_string(),
        "#[cfg(test)]".to_string(),
        "mod laws {".to_string(),
        "    use super::*;".to_string(),
    ];

    if needs_proptest(ir) {
        out.extend([
            "    use proptest::prelude::*;".to_string(),
            "    use proptest::test_runner::{Config, RngSeed, TestCaseError, TestRunner};"
                .to_string(),
            String::new(),
            format!(
                "    /// A fixed seed per law, so a run is reproducible; {SEED_ENV}=<u64> overrides it."
            ),
            "    fn runner(name: &str, cases: u32) -> TestRunner {".to_string(),
            format!(
                "        let seed = std::env::var({}).ok().and_then(|s| s.parse().ok())",
                rust_string_literal(SEED_ENV)
            ),
            "            .unwrap_or_else(|| name.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3)));"
                .to_string(),
            "        TestRunner::new(Config { cases, failure_persistence: None, rng_seed: RngSeed::Fixed(seed), ..Config::default() })"
                .to_string(),
            "    }".to_string(),
            String::new(),
        ]);
    }

    if !ir.regexes.is_empty() {
        for (i, re) in ir.regexes.iter().enumerate() {
            out.push(format!(
                "    #[test] fn regex_{}_compiles() {{ std::sync::LazyLock::force(&{}); }}",
                i + 1,
                re.id
            ));
        }
        out.push(String::new());
    }

    for law in &ir.laws {
        out.extend(law_lines(law, &ir.source));
    }

    for a in &ir.args {
        out.extend(domain_lines(a, ir));
    }

    if out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    out.push("}".to_string());
    out
}
