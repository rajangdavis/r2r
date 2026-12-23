//! Bounded `#[cfg(kani)]` harness emission and deterministic harness name extraction.

use crate::witness::{FieldBounds, LawSpec, LawType};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Collect deterministic, deduplicated Kani input-domain assumptions for all `specs`.
pub fn collect_kani_assumptions_from_specs(specs: &[LawSpec]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for spec in specs {
        let fn_name = format!("verify_{}", sanitize_ident(&spec.fn_name));
        for param in &spec.params {
            let p_name = sanitize_ident(&param.name);
            let mut items = Vec::new();
            collect_param_assumptions(&fn_name, &p_name, &param.ty, &param.bounds, &mut items);
            for item in items {
                if seen.insert(item.clone()) {
                    out.push(item);
                }
            }
        }
    }
    out
}

/// Extract deterministic, deduplicated `// r2r-kani-assumption: <desc>` lines from source.
pub fn extract_kani_assumptions_from_source(source: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in source.lines() {
        if let Some(rest) = line.trim().strip_prefix("// r2r-kani-assumption:") {
            let desc = rest.trim();
            if !desc.is_empty() && seen.insert(desc.to_string()) {
                out.push(desc.to_string());
            }
        }
    }
    out
}

fn collect_param_assumptions(
    fn_name: &str,
    param: &str,
    ty: &LawType,
    bounds: &FieldBounds,
    out: &mut Vec<String>,
) {
    match ty {
        LawType::I32 => record_int_bounds(fn_name, param, "i32", bounds.min.map(|v| v.clamp(i64::from(i32::MIN), i64::from(i32::MAX))), bounds.max.map(|v| v.clamp(i64::from(i32::MIN), i64::from(i32::MAX))), out),
        LawType::I64 => record_int_bounds(fn_name, param, "i64", bounds.min, bounds.max, out),
        LawType::U32 => record_int_bounds(fn_name, param, "u32", bounds.min.map(|v| v.clamp(0, i64::from(u32::MAX))), bounds.max.map(|v| v.clamp(0, i64::from(u32::MAX))), out),
        LawType::U64 => {
            let lo = bounds.min.map(|v| v.max(0) as u64);
            let hi = bounds.max.map(|v| v.max(0) as u64);
            match (lo, hi) {
                (Some(a), Some(b)) => out.push(format!("{fn_name}::{param}: u64 bounded by min={a}, max={b}")),
                (Some(a), None) => out.push(format!("{fn_name}::{param}: u64 bounded by min={a}")),
                (None, Some(b)) => out.push(format!("{fn_name}::{param}: u64 bounded by max={b}")),
                (None, None) => {}
            }
        }
        LawType::F64 => {
            let lo = bounds.min_f64.filter(|v| v.is_finite());
            let hi = bounds.max_f64.filter(|v| v.is_finite());
            match (lo, hi) {
                (Some(a), Some(b)) => out.push(format!("{fn_name}::{param}: f64 finite, min={a:?}, max={b:?}")),
                (Some(a), None) => out.push(format!("{fn_name}::{param}: f64 finite, min={a:?}")),
                (None, Some(b)) => out.push(format!("{fn_name}::{param}: f64 finite, max={b:?}")),
                (None, None) => out.push(format!("{fn_name}::{param}: f64 finite")),
            }
        }
        LawType::Bool => {}
        LawType::String => {
            if !bounds.enum_values.is_empty() {
                let choices: Vec<String> = bounds.enum_values.iter().map(|v| format!("{v:?}")).collect();
                out.push(format!("{fn_name}::{param}: String in enum [{}]", choices.join(", ")));
            } else {
                let lo = bounds.min_len.unwrap_or(0);
                let hi = bounds.max_len.unwrap_or(16).max(lo);
                out.push(format!("{fn_name}::{param}: String len in [{lo}, {hi}], charset ascii_lowercase a..=z"));
            }
        }
        LawType::List(inner) => {
            let lo = bounds.min_len.unwrap_or(0);
            let hi = bounds.max_len.unwrap_or(4).max(lo);
            let elem_ty = rust_type_name(inner);
            out.push(format!("{fn_name}::{param}: List<{elem_ty}> len in [{lo}, {hi}]"));
            let inner_param = format!("{param}[]");
            collect_param_assumptions(fn_name, &inner_param, inner, &FieldBounds::default(), out);
        }
    }
}

fn record_int_bounds(fn_name: &str, param: &str, ty: &str, lo: Option<i64>, hi: Option<i64>, out: &mut Vec<String>) {
    match (lo, hi) {
        (Some(a), Some(b)) => out.push(format!("{fn_name}::{param}: {ty} bounded by min={a}, max={b}")),
        (Some(a), None) => out.push(format!("{fn_name}::{param}: {ty} bounded by min={a}")),
        (None, Some(b)) => out.push(format!("{fn_name}::{param}: {ty} bounded by max={b}")),
        (None, None) => {}
    }
}

/// Emit bounded `#[cfg(kani)]` `#[kani::proof]` harnesses from dialect-neutral `LawSpec`s.
pub fn emit_kani_harnesses_from_specs(unit_name: &str, specs: &[LawSpec]) -> String {
    let mod_name = format!("kani_{}", sanitize_ident(unit_name));
    let mut out = String::new();
    let _ = writeln!(out, "#[cfg(kani)]");
    let _ = writeln!(out, "pub mod {mod_name} {{");
    for spec in specs {
        let fn_name = format!("verify_{}", sanitize_ident(&spec.fn_name));
        let _ = writeln!(out);
        let _ = writeln!(out, "    #[kani::proof]");
        let _ = writeln!(out, "    pub fn {fn_name}() {{");
        let mut assumptions = Vec::new();
        for param in &spec.params {
            let p_name = sanitize_ident(&param.name);
            collect_param_assumptions(&fn_name, &p_name, &param.ty, &param.bounds, &mut assumptions);
        }
        for desc in &assumptions {
            let _ = writeln!(out, "        // r2r-kani-assumption: {desc}");
        }
        for param in &spec.params {
            let p_name = sanitize_ident(&param.name);
            emit_kani_binding(&mut out, "        ", &p_name, &param.ty, &param.bounds, 0);
        }
        for line in spec.body_rust.lines() {
            if line.trim().is_empty() {
                let _ = writeln!(out);
            } else {
                let _ = writeln!(out, "        {line}");
            }
        }
        let nv_msg = format!("non-vacuous kani harness {}", spec.law_name);
        let _ = writeln!(out, "        kani::cover!(true, {nv_msg:?});");
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "}}");
    out
}

fn emit_kani_binding(
    out: &mut String,
    indent: &str,
    name: &str,
    ty: &LawType,
    bounds: &FieldBounds,
    depth: usize,
) {
    match ty {
        LawType::I32 => {
            let _ = writeln!(out, "{indent}let {name}: i32 = kani::any();");
            if let Some(lo) = bounds.min {
                let lo = lo.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
                let _ = writeln!(out, "{indent}kani::assume({name} >= {lo}i32);");
            }
            if let Some(hi) = bounds.max {
                let hi = hi.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
                let _ = writeln!(out, "{indent}kani::assume({name} <= {hi}i32);");
            }
        }
        LawType::I64 => {
            let _ = writeln!(out, "{indent}let {name}: i64 = kani::any();");
            if let Some(lo) = bounds.min {
                let _ = writeln!(out, "{indent}kani::assume({name} >= {lo}i64);");
            }
            if let Some(hi) = bounds.max {
                let _ = writeln!(out, "{indent}kani::assume({name} <= {hi}i64);");
            }
        }
        LawType::U32 => {
            let _ = writeln!(out, "{indent}let {name}: u32 = kani::any();");
            if let Some(lo) = bounds.min {
                let lo = lo.clamp(0, i64::from(u32::MAX)) as u32;
                if lo > 0 {
                    let _ = writeln!(out, "{indent}kani::assume({name} >= {lo}u32);");
                }
            }
            if let Some(hi) = bounds.max {
                let hi = hi.clamp(0, i64::from(u32::MAX)) as u32;
                let _ = writeln!(out, "{indent}kani::assume({name} <= {hi}u32);");
            }
        }
        LawType::U64 => {
            let _ = writeln!(out, "{indent}let {name}: u64 = kani::any();");
            if let Some(lo) = bounds.min {
                let lo = lo.max(0) as u64;
                if lo > 0 {
                    let _ = writeln!(out, "{indent}kani::assume({name} >= {lo}u64);");
                }
            }
            if let Some(hi) = bounds.max {
                let hi = hi.max(0) as u64;
                let _ = writeln!(out, "{indent}kani::assume({name} <= {hi}u64);");
            }
        }
        LawType::F64 => {
            let _ = writeln!(out, "{indent}let {name}: f64 = kani::any();");
            let _ = writeln!(out, "{indent}kani::assume({name}.is_finite());");
            if let Some(lo) = bounds.min_f64.filter(|v| v.is_finite()) {
                let _ = writeln!(out, "{indent}kani::assume({name} >= {lo:?}f64);");
            }
            if let Some(hi) = bounds.max_f64.filter(|v| v.is_finite()) {
                let _ = writeln!(out, "{indent}kani::assume({name} <= {hi:?}f64);");
            }
        }
        LawType::Bool => {
            let _ = writeln!(out, "{indent}let {name}: bool = kani::any();");
        }
        LawType::String => {
            if !bounds.enum_values.is_empty() {
                let choices: Vec<String> = bounds.enum_values.iter().map(|v| format!("{v:?}")).collect();
                let _ = writeln!(out, "{indent}let {name}_choices: &[&str] = &[{}];", choices.join(", "));
                let _ = writeln!(out, "{indent}let {name}_idx: usize = kani::any();");
                let _ = writeln!(out, "{indent}kani::assume({name}_idx < {name}_choices.len());");
                let _ = writeln!(out, "{indent}let {name}: String = String::from({name}_choices[{name}_idx]);");
            } else {
                let lo = bounds.min_len.unwrap_or(0);
                let hi = bounds.max_len.unwrap_or(16).max(lo);
                let _ = writeln!(out, "{indent}let {name}_len: usize = kani::any();");
                if lo > 0 {
                    let _ = writeln!(out, "{indent}kani::assume({name}_len >= {lo}usize && {name}_len <= {hi}usize);");
                } else {
                    let _ = writeln!(out, "{indent}kani::assume({name}_len <= {hi}usize);");
                }
                let _ = writeln!(out, "{indent}let mut {name}_bytes: Vec<u8> = Vec::with_capacity({name}_len);");
                let _ = writeln!(out, "{indent}for _ in 0..{name}_len {{");
                let _ = writeln!(out, "{indent}    let b: u8 = kani::any();");
                let _ = writeln!(out, "{indent}    kani::assume((b'a'..=b'z').contains(&b));");
                let _ = writeln!(out, "{indent}    {name}_bytes.push(b);");
                let _ = writeln!(out, "{indent}}}");
                let _ = writeln!(out, "{indent}let {name}: String = String::from_utf8({name}_bytes).unwrap_or_default();");
            }
        }
        LawType::List(inner) => {
            let lo = bounds.min_len.unwrap_or(0);
            let hi = bounds.max_len.unwrap_or(4).max(lo);
            let elem_ty = rust_type_name(inner);
            let elem_name = format!("{name}_elem_{depth}");
            let inner_indent = format!("{indent}    ");
            let _ = writeln!(out, "{indent}let {name}_len: usize = kani::any();");
            if lo > 0 {
                let _ = writeln!(out, "{indent}kani::assume({name}_len >= {lo}usize && {name}_len <= {hi}usize);");
            } else {
                let _ = writeln!(out, "{indent}kani::assume({name}_len <= {hi}usize);");
            }
            let _ = writeln!(out, "{indent}let mut {name}: Vec<{elem_ty}> = Vec::with_capacity({name}_len);");
            let _ = writeln!(out, "{indent}for _ in 0..{name}_len {{");
            emit_kani_binding(out, &inner_indent, &elem_name, inner, &FieldBounds::default(), depth + 1);
            let _ = writeln!(out, "{indent}    {name}.push({elem_name});");
            let _ = writeln!(out, "{indent}}}");
        }
    }
}

fn rust_type_name(ty: &LawType) -> String {
    match ty {
        LawType::I32 => "i32".to_string(),
        LawType::I64 => "i64".to_string(),
        LawType::U32 => "u32".to_string(),
        LawType::U64 => "u64".to_string(),
        LawType::F64 => "f64".to_string(),
        LawType::Bool => "bool".to_string(),
        LawType::String => "String".to_string(),
        LawType::List(inner) => format!("Vec<{}>", rust_type_name(inner)),
    }
}

/// Deterministically extract every `fn <name>` immediately annotated by `#[kani::proof]`.
pub fn extract_kani_harness_names(source: &str) -> Vec<String> {
    let cleaned = strip_comments(source);
    let mut names = Vec::new();
    let mut awaiting_fn = false;
    for raw_line in cleaned.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if is_kani_proof_attr(line) {
            awaiting_fn = true;
            if let Some(idx) = line.find(']') {
                let rest = line[idx + 1..].trim();
                if let Some(name) = extract_fn_name_from_line(rest) {
                    names.push(name);
                    awaiting_fn = false;
                }
            }
            continue;
        }
        if awaiting_fn {
            if line.starts_with("#[") {
                continue;
            }
            if let Some(name) = extract_fn_name_from_line(line) {
                names.push(name);
            }
            awaiting_fn = false;
        }
    }
    names
}

fn is_kani_proof_attr(line: &str) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    compact.starts_with("#[kani::proof]")
}

fn extract_fn_name_from_line(line: &str) -> Option<String> {
    let mut iter = line.split_whitespace();
    while let Some(tok) = iter.next() {
        if tok == "fn" {
            let next = iter.next()?;
            let ident: String = next
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            return if ident.is_empty() { None } else { Some(ident) };
        }
    }
    None
}

fn strip_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        format!("law_{out}")
    } else {
        out
    }
}
