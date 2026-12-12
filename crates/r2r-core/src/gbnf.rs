use crate::effects::summarize_unit_effects;
use crate::reflect::ReflectionTable;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Known top-level `.rbst` domain root keywords.
const KNOWN_ROOT_KEYWORDS: &[&str] = &[
    "cli",
    "mcp",
    "application",
    "ui",
    "tui",
    "temporal",
    "schedule",
    "shader",
    "slm",
];

/// Escapes a literal string for safe inclusion inside a GBNF double-quoted terminal.
fn escape_gbnf_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn sanitize_comment(raw: &str) -> String {
    raw.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect()
}

fn alternation_literals(
    items: impl IntoIterator<Item = String>,
    fallback_rule: &str,
) -> String {
    let unique: BTreeSet<String> = items.into_iter().filter(|s| !s.is_empty()).collect();
    if unique.is_empty() {
        return fallback_rule.to_string();
    }
    unique
        .into_iter()
        .map(|item| escape_gbnf_literal(&item))
        .collect::<Vec<_>>()
        .join(" | ")
}

fn emit_grammar(root_keyword: Option<&str>, table: Option<&ReflectionTable>) -> String {
    let mut out = String::with_capacity(4096);
    let allow_rust_escape = table.map_or(true, |t| !t.pure_dsl);

    if let Some(t) = table {
        let fp = if t.schema_fp.is_empty() {
            t.compute_schema_fp()
        } else {
            t.schema_fp.clone()
        };
        let unit = if t.unit_name.is_empty() {
            "<unnamed>"
        } else {
            t.unit_name.as_str()
        };
        let _ = writeln!(out, "# r2r compiler-exported GBNF grammar (unit-specialized)");
        let _ = writeln!(
            out,
            "# unit: {} | compiler: {} | schema_fp: {}",
            sanitize_comment(unit),
            sanitize_comment(&t.compiler),
            sanitize_comment(&fp)
        );
        let _ = writeln!(
            out,
            "# posture: pure_dsl={}, fips_strict={}, pqc_strict={}",
            t.pure_dsl, t.fips_strict, t.pqc_strict
        );
    } else {
        let kw_label = root_keyword.unwrap_or("any");
        let _ = writeln!(out, "# r2r compiler-exported GBNF grammar (core)");
        let _ = writeln!(out, "# root_keyword: {}", sanitize_comment(kw_label));
    }
    out.push('\n');

    let root_kw_rhs = match root_keyword.filter(|k| !k.trim().is_empty()) {
        Some(kw) => escape_gbnf_literal(kw.trim()),
        None => KNOWN_ROOT_KEYWORDS
            .iter()
            .map(|kw| escape_gbnf_literal(kw))
            .collect::<Vec<_>>()
            .join(" | "),
    };

    let _ = writeln!(out, r#"root ::= ws root-keyword hws string-lit hws "do" nl unit-body "end" ws"#);
    let _ = writeln!(out, "root-keyword ::= {root_kw_rhs}");
    let _ = writeln!(out, "unit-body ::= (decl-item nl)*");

    if allow_rust_escape {
        let _ = writeln!(
            out,
            "decl-item ::= policy-setting | effects-decl | type-decl | entrypoint-decl | helper-def | law-decl | rust-escape-stmt"
        );
        let _ = writeln!(
            out,
            r#"rust-escape-stmt ::= "rust_fn" hws symbol-lit (hws "," hws expr)* | "rust_crate" hws string-lit (hws "," hws string-lit)?"#
        );
    } else {
        let _ = writeln!(
            out,
            "decl-item ::= policy-setting | effects-decl | type-decl | entrypoint-decl | helper-def | law-decl"
        );
    }

    let _ = writeln!(
        out,
        r#"policy-setting ::= "set" hws ":rust," hws ":none" | "set" hws ":fips," hws (":strict" | ":off") | "set" hws ":pqc," hws (":strict" | ":off")"#
    );

    if let Some(t) = table {
        let type_rhs = alternation_literals(
            t.types.iter().map(|ty| ty.name.clone()),
            "pascal-ident",
        );
        let helper_rhs = alternation_literals(
            t.helpers.iter().map(|h| h.name.clone()),
            "ident",
        );
        let ep_rhs = alternation_literals(
            t.entrypoints.iter().map(|ep| ep.name.clone()),
            "ident",
        );
        let effs = summarize_unit_effects(t);
        let eff_rhs = alternation_literals(
            effs.into_iter().map(|e| format!(":{e}")),
            r#"":pure""#,
        );
        let _ = writeln!(out, "unit-type-name ::= {type_rhs}");
        let _ = writeln!(out, "unit-helper-name ::= {helper_rhs}");
        let _ = writeln!(out, "unit-entrypoint-name ::= {ep_rhs}");
        let _ = writeln!(out, "unit-allowed-effect ::= {eff_rhs}");
        let _ = writeln!(out, r#"effects-decl ::= "effects" hws unit-allowed-effect (ws "," ws unit-allowed-effect)*"#);
        let _ = writeln!(out, r#"type-decl ::= "type" hws unit-type-name hws "do" nl field-decl* "end""#);
        let _ = writeln!(
            out,
            r#"entrypoint-decl ::= ("command" | "tool" | "action" | "route") hws (symbol-lit | string-lit | unit-entrypoint-name) hws "do" nl stmt-list "end""#
        );
        let _ = writeln!(
            out,
            r#"helper-def ::= "def" hws (unit-helper-name | ident) ("(" ws param-list? ws ")")? nl stmt-list "end""#
        );
        let _ = writeln!(out, "type-expr ::= scalar-type | composite-type | unit-type-name | pascal-ident");
    } else {
        let _ = writeln!(out, r#"effects-decl ::= "effects" hws effect-symbol (ws "," ws effect-symbol)*"#);
        let _ = writeln!(out, r#"type-decl ::= "type" hws pascal-ident hws "do" nl field-decl* "end""#);
        let _ = writeln!(
            out,
            r#"entrypoint-decl ::= ("command" | "tool" | "action" | "route") hws (symbol-lit | string-lit) hws "do" nl stmt-list "end""#
        );
        let _ = writeln!(
            out,
            r#"helper-def ::= "def" hws ident ("(" ws param-list? ws ")")? nl stmt-list "end""#
        );
        let _ = writeln!(out, "type-expr ::= scalar-type | composite-type | pascal-ident");
    }

    let core_rules: &[&str] = &[
        r#"field-decl ::= ("field" | "arg" | "opt") hws symbol-lit ws "," ws type-expr nl"#,
        r#"law-decl ::= "law" hws string-lit hws "do" nl stmt-list "end""#,
        r#"scalar-type ::= ":string" | ":i32" | ":i64" | ":f64" | ":bool""#,
        r#"scalar-name ::= "string" | "i32" | "i64" | "f64" | "bool""#,
        r#"composite-type ::= "list(" ws type-expr ws ")" | "map(" ws type-expr ws ")" | "opt(" ws type-expr ws ")" | "result<" ws type-expr ws "," ws type-expr ws ">" | "newtype:" pascal-ident "(" scalar-name ")" | "enum:" pascal-ident"#,
        r#"effect-symbol ::= ":pure" | ":fallible" | ":async" | ":extern" | ":io" | ":db_read" | ":db_write" | ":net" | ":clock" | ":elicit" | ":crypto""#,
        r#"param-list ::= ident (ws "," ws ident)*"#,
        r#"stmt-list ::= (stmt nl)*"#,
        r#"stmt ::= assign-stmt | return-stmt | expr"#,
        r#"assign-stmt ::= ident ws "=" ws expr"#,
        r#"return-stmt ::= "return" hws expr"#,
        r#"expr ::= if-expr | case-expr | result-expr | bin-expr"#,
        r#"if-expr ::= ("if" | "unless") hws expr nl stmt-list ("elsif" hws expr nl stmt-list)* ("else" nl stmt-list)? "end""#,
        r#"case-expr ::= "case" hws expr nl case-arm+ ("else" nl stmt-list)? "end""#,
        r#"case-arm ::= "in" hws pattern (hws "if" hws expr)? nl stmt-list"#,
        r#"pattern ::= "Ok(" ws pattern ws ")" | "Err(" ws pattern ws ")" | pascal-ident ("(" ws pattern-list ws ")")? | literal | "_" | ident"#,
        r#"pattern-list ::= pattern (ws "," ws pattern)*"#,
        r#"result-expr ::= ("ok" | "err" | "fail" | "try!" | "raise") "(" ws arg-list? ws ")""#,
        r#"bin-expr ::= unary-expr (ws bin-op ws unary-expr)*"#,
        r#"bin-op ::= "+" | "-" | "*" | "/" | "%" | "==" | "!=" | "<=" | ">=" | "<" | ">" | "&&" | "||""#,
        r#"unary-expr ::= ("!" | "-") ws unary-expr | postfix-expr"#,
        r#"postfix-expr ::= primary-expr iter-stage*"#,
        r#"iter-stage ::= iter-method ("(" ws arg-list? ws ")")? (hws block-expr)? | "." ident ("(" ws arg-list? ws ")")?"#,
        r#"iter-method ::= ".select" | ".reject" | ".filter" | ".map" | ".reduce" | ".count" | ".to_a" | ".any?" | ".all?" | ".find""#,
        r#"block-expr ::= "{" ws ("|" ws param-list ws "|" ws)? expr ws "}" | "do" (hws "|" ws param-list ws "|")? nl stmt-list "end""#,
        r#"primary-expr ::= range-expr | "(" ws expr ws ")" | call-expr | literal | ident"#,
        r#"range-expr ::= "(" ws primary-expr ws (".." | "...") ws primary-expr ws ")""#,
        r#"call-expr ::= ident "(" ws arg-list? ws ")""#,
        r#"arg-list ::= expr (ws "," ws expr)*"#,
        r#"literal ::= float-lit | int-lit | string-lit | bool-lit | "nil" | symbol-lit | array-lit"#,
        r#"array-lit ::= "[" ws arg-list? ws "]""#,
        r#"int-lit ::= "-"? [0-9] [0-9_]*"#,
        r#"float-lit ::= "-"? [0-9]+ "." [0-9]+"#,
        r#"string-lit ::= "\"" ([^"\\] | "\\" ["\\nrt])* "\"""#,
        r#"bool-lit ::= "true" | "false""#,
        r#"symbol-lit ::= ":" ident"#,
        r#"ident ::= [a-z_] [a-zA-Z0-9_]* [?!]?"#,
        r#"pascal-ident ::= [A-Z] [a-zA-Z0-9_]*"#,
        r#"ws ::= [ \t\r\n]*"#,
        r#"hws ::= [ \t]+"#,
        r#"nl ::= [ \t]* "\n" [ \t\r\n]*"#,
    ];

    for rule in core_rules {
        out.push_str(rule);
        out.push('\n');
    }
    out
}

/// Emits a deterministic, valid llama.cpp GBNF grammar for core `.rbst` decoding.
///
/// When `root_keyword` is `Some(kw)`, the `root-keyword` production is constrained
/// to that exact domain keyword; when `None`, all known domain root keywords are allowed.
pub fn emit_core_gbnf(root_keyword: Option<&str>) -> String {
    emit_grammar(root_keyword, None)
}

/// Emits a llama.cpp GBNF grammar specialized to a concrete [`ReflectionTable`].
///
/// Embeds unit-closed `unit-type-name`, `unit-helper-name`, `unit-entrypoint-name`, and
/// `unit-allowed-effect` rules, and omits Rust escape productions when `table.pure_dsl` is true.
pub fn emit_reflection_gbnf(table: &ReflectionTable) -> String {
    let kw = if table.root_keyword.trim().is_empty() {
        None
    } else {
        Some(table.root_keyword.as_str())
    };
    emit_grammar(kw, Some(table))
}

fn is_valid_rule_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_alphabetic() => {
            bytes.all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        }
        _ => false,
    }
}

fn scan_gbnf_rhs(
    rule_name: &str,
    line_no: usize,
    rhs: &str,
    refs: &mut Vec<(String, usize, String)>,
) -> Result<(), String> {
    let bytes = rhs.as_bytes();
    let mut i = 0;
    let mut paren_depth: usize = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'#' => break,
            b' ' | b'\t' | b'|' | b'*' | b'+' | b'?' => i += 1,
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                if paren_depth == 0 {
                    return Err(format!("line {line_no}: unmatched `)` in rule `{rule_name}`"));
                }
                paren_depth -= 1;
                i += 1;
            }
            b'"' => {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        if i > bytes.len() {
                            return Err(format!(
                                "line {line_no}: dangling escape in string literal in rule `{rule_name}`"
                            ));
                        }
                    } else if bytes[i] == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return Err(format!(
                        "line {line_no}: unbalanced double quote in rule `{rule_name}`"
                    ));
                }
            }
            b'[' => {
                i += 1;
                if i < bytes.len() && bytes[i] == b'^' {
                    i += 1;
                }
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        if i > bytes.len() {
                            return Err(format!(
                                "line {line_no}: dangling escape in character class in rule `{rule_name}`"
                            ));
                        }
                    } else if bytes[i] == b']' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return Err(format!(
                        "line {line_no}: unbalanced `[` character class in rule `{rule_name}`"
                    ));
                }
            }
            b']' => {
                return Err(format!("line {line_no}: unmatched `]` in rule `{rule_name}`"));
            }
            b if b.is_ascii_alphabetic() => {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_')
                {
                    i += 1;
                }
                refs.push((rule_name.to_string(), line_no, rhs[start..i].to_string()));
            }
            other => {
                return Err(format!(
                    "line {line_no}: unexpected character `{}` in rule `{rule_name}`",
                    other as char
                ));
            }
        }
    }

    if paren_depth != 0 {
        return Err(format!("line {line_no}: unbalanced `(` in rule `{rule_name}`"));
    }
    Ok(())
}

/// Validates llama.cpp GBNF grammar syntax, checking rule headers, duplicate definitions,
/// balanced delimiters, presence of `root`, and that every referenced non-terminal is defined.
///
/// Returns `Ok(rule_count)` on success or `Err(reason)` on any violation.
pub fn validate_gbnf_syntax(grammar: &str) -> Result<usize, String> {
    let mut defined: BTreeSet<String> = BTreeSet::new();
    let mut refs: Vec<(String, usize, String)> = Vec::new();

    for (idx, raw_line) in grammar.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((lhs_raw, rhs_raw)) = line.split_once("::=") else {
            return Err(format!("line {line_no}: expected `<rule-name> ::= <rhs>`"));
        };
        let lhs = lhs_raw.trim();
        let rhs = rhs_raw.trim();
        if !is_valid_rule_name(lhs) {
            return Err(format!("line {line_no}: invalid rule name `{lhs}`"));
        }
        if rhs.is_empty() {
            return Err(format!("line {line_no}: rule `{lhs}` has empty RHS"));
        }
        if !defined.insert(lhs.to_string()) {
            return Err(format!("line {line_no}: duplicate rule definition `{lhs}`"));
        }
        scan_gbnf_rhs(lhs, line_no, rhs, &mut refs)?;
    }

    if !defined.contains("root") {
        return Err("missing required `root` rule".to_string());
    }

    for (owner, line_no, target) in refs {
        if !defined.contains(&target) {
            return Err(format!(
                "line {line_no}: undefined non-terminal `{target}` referenced in rule `{owner}`"
            ));
        }
    }

    Ok(defined.len())
}
