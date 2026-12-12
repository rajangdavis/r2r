use crate::bindings::BindingTy;
use crate::ir::UiIr;
use r2r_core::body::rust_string_literal;
use r2r_core::emit_rust::strip_inner_crate_attrs;
use r2r_core::types::camel_to_snake;
use std::fmt::Write as _;

pub(crate) struct EffectVariant {
    pub variant: String,
    pub module_name: String,
    pub module_snake: String,
    pub op_name: String,
    pub fields: Vec<(String, String)>,
    pub has_then: bool,
}

pub(crate) fn uses_builtin_set_appearance(ir: &UiIr) -> bool {
    ir.actions.iter().all(|a| a.name != "set_appearance")
        && ir_mentions_ruby_ident(ir, "set_appearance")
}

pub(crate) fn ir_mentions_ruby_ident(ir: &UiIr, ident: &str) -> bool {
    if let Some(init) = &ir.init {
        if ruby_mentions_ident(&init.body_src, ident) {
            return true;
        }
    }
    if ir
        .actions
        .iter()
        .any(|a| ruby_mentions_ident(&a.body_src, ident))
    {
        return true;
    }
    ir.laws
        .iter()
        .any(|l| ruby_mentions_ident(&l.body_src, ident))
}

fn ruby_mentions_ident(src: &str, ident: &str) -> bool {
    let b = src.as_bytes();
    let (mut i, n) = (0usize, b.len());
    let is_id = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    while i < n {
        match b[i] {
            b'#' => {
                while i < n && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' | b'\'' => {
                let q = b[i];
                i += 1;
                while i < n && b[i] != q {
                    if b[i] == b'\\' && i + 1 < n {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if i < n {
                    i += 1;
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < n && is_id(b[i]) {
                    i += 1;
                }
                let prev = if start > 0 { Some(b[start - 1]) } else { None };
                if !matches!(prev, Some(b'@') | Some(b':') | Some(b'.')) && &src[start..i] == ident
                {
                    return true;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    false
}

pub(crate) fn collect_effect_variants(ir: &UiIr) -> Vec<EffectVariant> {
    let mut out = Vec::new();
    for b in &ir.bindings {
        let ms = camel_to_snake(&b.module_name);
        for bfn in b.fns.values().filter(|f| f.effect) {
            out.push(EffectVariant {
                variant: b.variant_name(&bfn.name),
                module_name: b.module_name.clone(),
                module_snake: ms.clone(),
                op_name: bfn.name.clone(),
                fields: bfn
                    .params
                    .iter()
                    .map(|p| (p.name.clone(), p.ty.rust_type().to_string()))
                    .collect(),
                has_then: true,
            });
        }
    }
    if ir.find_binding("Clipboard").is_none()
        && (ir.clipboard || ir_mentions_ruby_ident(ir, "Clipboard"))
    {
        out.push(EffectVariant {
            variant: "ClipboardWrite".to_string(),
            module_name: "Clipboard".to_string(),
            module_snake: "clipboard".to_string(),
            op_name: "write".to_string(),
            fields: vec![("text".to_string(), "String".to_string())],
            has_then: true,
        });
        out.push(EffectVariant {
            variant: "ClipboardRead".to_string(),
            module_name: "Clipboard".to_string(),
            module_snake: "clipboard".to_string(),
            op_name: "read".to_string(),
            fields: Vec::new(),
            has_then: true,
        });
    }
    for cm in &ir.connected {
        let ms = camel_to_snake(&cm.module_name);
        for op in cm.ops.values() {
            out.push(EffectVariant {
                variant: cm.variant_name(op),
                module_name: cm.module_name.clone(),
                module_snake: ms.clone(),
                op_name: op.name.clone(),
                fields: op
                    .params
                    .iter()
                    .map(|p| (p.name.clone(), p.ty.rust_type().to_string()))
                    .collect(),
                has_then: true,
            });
        }
    }
    for (idx, srv) in ir.servers.iter().enumerate() {
        let sb = srv.to_binding_spec(idx);
        let ms = camel_to_snake(&sb.module_name);
        for bfn in sb.fns.values() {
            out.push(EffectVariant {
                variant: sb.variant_name(&bfn.name),
                module_name: sb.module_name.clone(),
                module_snake: ms.clone(),
                op_name: bfn.name.clone(),
                fields: bfn
                    .params
                    .iter()
                    .map(|p| (p.name.clone(), p.ty.rust_type().to_string()))
                    .collect(),
                has_then: true,
            });
        }
    }
    if uses_builtin_set_appearance(ir) {
        out.push(EffectVariant {
            variant: "SetAppearance".to_string(),
            module_name: "Appearance".to_string(),
            module_snake: "appearance".to_string(),
            op_name: "set_appearance".to_string(),
            fields: vec![("mode".to_string(), "String".to_string())],
            has_then: false,
        });
    }
    if ir_mentions_ruby_ident(ir, "after") {
        out.push(EffectVariant {
            variant: "After".to_string(),
            module_name: "Timer".to_string(),
            module_snake: "timer".to_string(),
            op_name: "after".to_string(),
            fields: vec![
                ("delay_ms".to_string(), "i64".to_string()),
                ("action".to_string(), "Action".to_string()),
            ],
            has_then: false,
        });
    }
    out
}

pub(crate) fn emit_effect_enum(out: &mut String, ir: &UiIr) {
    let variants = collect_effect_variants(ir);
    let _ = writeln!(
        out,
        "#[allow(dead_code)]\n#[derive(Debug, Clone, PartialEq)]\npub enum Effect {{"
    );
    for v in &variants {
        let mut fs: Vec<String> = v
            .fields
            .iter()
            .map(|(n, t)| format!("{n}: {t}"))
            .collect();
        if v.has_then {
            fs.push("then: Option<&'static str>".to_string());
            fs.push("fail: Option<&'static str>".to_string());
        }
        let _ = writeln!(out, "    {} {{ {} }},", v.variant, fs.join(", "));
    }
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "impl Effect {{");
    for (fn_name, kind) in [("module_name", 0u8), ("module_snake", 1u8), ("op_name", 2u8)] {
        let _ = writeln!(
            out,
            "    #[allow(dead_code)]\n    pub fn {fn_name}(&self) -> &'static str {{"
        );
        if variants.is_empty() {
            let _ = writeln!(out, "        match *self {{}}");
        } else {
            let _ = writeln!(out, "        match self {{");
            for v in &variants {
                let s = match kind {
                    0 => &v.module_name,
                    1 => &v.module_snake,
                    _ => &v.op_name,
                };
                let _ = writeln!(
                    out,
                    "            Self::{} {{ .. }} => {},",
                    v.variant,
                    rust_string_literal(s)
                );
            }
            let _ = writeln!(out, "        }}");
        }
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "}}\n");
}

/// Emit src/bindings.rs embedding binding rust_files and pure binding wrapper functions.
pub fn emit_bindings_rs(ir: &UiIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-gpui for '{}' (bindings)", ir.name);
    let _ = writeln!(out, "#![allow(dead_code, unused_imports, unused_variables)]\n");

    for spec in &ir.bindings {
        if spec.connected {
            continue;
        }
        for rf in &spec.rust_files {
            let cleaned = strip_inner_crate_attrs(&rf.source);
            let _ = writeln!(out, "pub mod {} {{", rf.mod_name);
            for line in cleaned.lines() {
                let _ = writeln!(out, "    {line}");
            }
            let _ = writeln!(out, "}}\n");
        }
    }

    for spec in &ir.bindings {
        if spec.connected {
            continue;
        }
        let mod_snake = camel_to_snake(&spec.module_name);
        let pure_fns: Vec<_> = spec.fns.values().filter(|f| !f.effect).collect();
        if pure_fns.is_empty() && spec.rust_files.is_empty() {
            continue;
        }
        let _ = writeln!(out, "pub mod {mod_snake} {{");
        for rf in &spec.rust_files {
            let _ = writeln!(out, "    #[allow(unused_imports)]\n    use super::{};", rf.mod_name);
        }
        for bfn in &pure_fns {
            let params = format_binding_params(&bfn.params);
            let ret = bfn.returns.map_or("()", BindingTy::rust_type);
            let _ = writeln!(out, "    pub fn {}({params}) -> {ret} {{", bfn.name);
            let _ = writeln!(out, "        {}", bfn.rust);
            let _ = writeln!(out, "    }}");
        }
        let _ = writeln!(out, "}}\n");

        for bfn in &pure_fns {
            let wrap = spec.wrapper_name(&bfn.name);
            let params = format_binding_params(&bfn.params);
            let args: Vec<&str> = bfn.params.iter().map(|p| p.name.as_str()).collect();
            let ret = bfn.returns.map_or("()", BindingTy::rust_type);
            let _ = writeln!(out, "pub fn {wrap}({params}) -> {ret} {{");
            let _ = writeln!(out, "    {mod_snake}::{}({})", bfn.name, args.join(", "));
            let _ = writeln!(out, "}}\n");
        }
    }
    out
}

fn format_binding_params(params: &[crate::bindings::BindingParam]) -> String {
    params
        .iter()
        .map(|p| {
            let rty = match p.ty {
                BindingTy::String => "&str",
                BindingTy::StringList => "&[String]",
                other => other.rust_type(),
            };
            format!("{}: {rty}", p.name)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn emit_state_helpers(out: &mut String) {
    out.push_str(
r#"#[allow(dead_code)]
pub fn __r2r_rjust(s: &str, width: usize, pad: &str) -> String {
    let cur = s.chars().count();
    if cur >= width || pad.is_empty() { return s.to_string(); }
    let need = width - cur;
    let mut out = String::with_capacity(width);
    for c in pad.chars().cycle().take(need) { out.push(c); }
    out.push_str(s);
    out
}

#[allow(dead_code)]
pub fn __r2r_delete_prefix(s: &str, prefix: &str) -> String {
    s.strip_prefix(prefix).unwrap_or(s).to_string()
}

#[allow(dead_code)]
pub fn __r2r_delete_suffix(s: &str, suffix: &str) -> String {
    s.strip_suffix(suffix).unwrap_or(s).to_string()
}

#[allow(dead_code)]
pub fn __r2r_hex(s: &str) -> i64 {
    let t = s.trim_start();
    let (neg, rest) = if let Some(r) = t.strip_prefix('-') { (true, r) }
        else if let Some(r) = t.strip_prefix('+') { (false, r) }
        else { (false, t) };
    let rest = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")).unwrap_or(rest);
    let mut acc: i64 = 0;
    for ch in rest.chars() {
        if ch == '_' { continue; }
        let Some(d) = ch.to_digit(16) else { break; };
        acc = acc.wrapping_mul(16).wrapping_add(d as i64);
    }
    if neg { acc.wrapping_neg() } else { acc }
}

#[allow(dead_code)]
pub fn __r2r_int_to_s(n: i64, base: i64) -> String {
    match base {
        16 => if n < 0 { format!("-{:x}", n.unsigned_abs()) } else { format!("{n:x}") },
        8 => if n < 0 { format!("-{:o}", n.unsigned_abs()) } else { format!("{n:o}") },
        2 => if n < 0 { format!("-{:b}", n.unsigned_abs()) } else { format!("{n:b}") },
        _ => n.to_string(),
    }
}

#[allow(dead_code)]
pub fn __r2r_invert_color(c: i64) -> i64 {
    let (r, g, b) = ((c >> 16) & 255, (c >> 8) & 255, c & 255);
    let s = 255 - (r.max(g).max(b) + r.min(g).min(b));
    ((r + s) << 16) | ((g + s) << 8) | (b + s)
}

#[allow(dead_code)]
pub fn __r2r_contrast(a: i64, b: i64) -> f64 {
    let lum = |c: i64| -> f64 {
        let ch = |v: i64| -> f64 {
            let s = (v & 255) as f64 / 255.0;
            if s <= 0.03928 { s / 12.92 } else { ((s + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * ch(c >> 16) + 0.7152 * ch(c >> 8) + 0.0722 * ch(c)
    };
    let (la, lb) = (lum(a), lum(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}
"#);
}
