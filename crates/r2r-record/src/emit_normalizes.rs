//! Pure Ruby-to-Rust normalizer expression lowering and codegen (`normalizes`).

use crate::emit_dirty::method_slug;
use crate::ir::RecordFieldSpec;
use crate::model::ModelSpec;
use crate::model_ext::rust_field_ident;
use crate::model_r2::NormalizeSpec;
use crate::util::rust_str_lit;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq, Eq)]
enum NormTy {
    Str,
    Int,
    Other,
}

fn expand_tr_spec(spec: &str) -> String {
    let chars: Vec<char> = spec.chars().collect();
    let mut out = String::with_capacity(chars.len());
    let mut i = 0usize;
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i + 1] == '-' && chars[i] <= chars[i + 2] {
            for c in chars[i]..=chars[i + 2] {
                out.push(c);
            }
            i += 3;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn lower_node(
    node: &ruby_prism::Node<'_>,
    param: &str,
    param_ty: NormTy,
) -> Result<(String, NormTy), String> {
    if let Some(p) = node.as_parentheses_node() {
        let body = p.body().and_then(|b| b.as_statements_node()).ok_or("empty parentheses in normalizer")?;
        let stmts: Vec<_> = body.body().iter().collect();
        if stmts.len() != 1 {
            return Err("normalizer parentheses must contain a single expression".to_string());
        }
        return lower_node(&stmts[0], param, param_ty);
    }
    if let Some(lv) = node.as_local_variable_read_node() {
        let name = String::from_utf8_lossy(lv.name().as_slice());
        if name == param {
            let expr = if param_ty == NormTy::Str { "_v.clone()".to_string() } else { "_v".to_string() };
            return Ok((expr, param_ty));
        }
        return Err(format!("unknown identifier `{name}` in normalizer (expected `{param}`)"));
    }
    if let Some(s) = prism_util::as_string(node) {
        return Ok((format!("{}.to_string()", rust_str_lit(&s)), NormTy::Str));
    }
    if let Some(n) = prism_util::as_i64(node) {
        return Ok((format!("{n}_i64"), NormTy::Int));
    }
    let Some(call) = node.as_call_node() else {
        return Err("unsupported expression in `normalizes` lambda".to_string());
    };
    if call.block().is_some() {
        return Err("blocks are not supported inside `normalizes` lambda".to_string());
    }
    let mname = String::from_utf8_lossy(call.name().as_slice()).into_owned();
    let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
    let Some(recv_node) = call.receiver() else {
        if mname == param && args.is_empty() {
            let expr = if param_ty == NormTy::Str { "_v.clone()".to_string() } else { "_v".to_string() };
            return Ok((expr, param_ty));
        }
        return Err(format!("unknown identifier `{mname}` in normalizer (expected `{param}`)"));
    };
    let (recv, rty) = lower_node(&recv_node, param, param_ty)?;
    match (mname.as_str(), args.as_slice()) {
        ("strip", []) => Ok((format!("({recv}).trim().to_string()"), NormTy::Str)),
        ("lstrip", []) => Ok((format!("({recv}).trim_start().to_string()"), NormTy::Str)),
        ("rstrip", []) => Ok((format!("({recv}).trim_end().to_string()"), NormTy::Str)),
        ("downcase", []) => Ok((format!("({recv}).to_lowercase()"), NormTy::Str)),
        ("upcase", []) => Ok((format!("({recv}).to_uppercase()"), NormTy::Str)),
        ("chomp", []) => Ok((
            format!("{{ let _s = {recv}; _s.strip_suffix(\"\\r\\n\").or_else(|| _s.strip_suffix('\\n')).or_else(|| _s.strip_suffix('\\r')).unwrap_or(&_s).to_string() }}"),
            NormTy::Str,
        )),
        ("chomp", [arg]) => {
            let pat = prism_util::as_string(arg).ok_or("`chomp` argument must be a static string")?;
            Ok((format!("{{ let _s = {recv}; _s.strip_suffix({}).unwrap_or(&_s).to_string() }}", rust_str_lit(&pat)), NormTy::Str))
        }
        ("squeeze", []) => Ok((
            format!("{{ let _s = {recv}; let mut _out = String::with_capacity(_s.len()); let mut _prev: Option<char> = None; for _c in _s.chars() {{ if _prev != Some(_c) {{ _out.push(_c); _prev = Some(_c); }} }} _out }}"),
            NormTy::Str,
        )),
        ("squeeze", [arg]) => {
            let pat = prism_util::as_string(arg).ok_or("`squeeze` argument must be a static string")?;
            Ok((
                format!("{{ let _s = {recv}; let _set: &str = {}; let mut _out = String::with_capacity(_s.len()); let mut _prev: Option<char> = None; for _c in _s.chars() {{ if _prev == Some(_c) && _set.contains(_c) {{ continue; }} _out.push(_c); _prev = Some(_c); }} _out }}", rust_str_lit(&pat)),
                NormTy::Str,
            ))
        }
        ("gsub", [a, b]) => {
            let from = prism_util::as_string(a).ok_or("`gsub` first argument must be a static string")?;
            let to = prism_util::as_string(b).ok_or("`gsub` second argument must be a static string")?;
            Ok((format!("({recv}).replace({}, {})", rust_str_lit(&from), rust_str_lit(&to)), NormTy::Str))
        }
        ("tr", [a, b]) => {
            let from = expand_tr_spec(&prism_util::as_string(a).ok_or("`tr` first argument must be a static string")?);
            let to = expand_tr_spec(&prism_util::as_string(b).ok_or("`tr` second argument must be a static string")?);
            Ok((
                format!("{{ let _s = {recv}; let _from: Vec<char> = {}.chars().collect(); let _to: Vec<char> = {}.chars().collect(); let mut _out = String::with_capacity(_s.len()); for _c in _s.chars() {{ if let Some(_i) = _from.iter().position(|&_x| _x == _c) {{ if let Some(&_r) = _to.get(_i).or_else(|| _to.last()) {{ _out.push(_r); }} }} else {{ _out.push(_c); }} }} _out }}", rust_str_lit(&from), rust_str_lit(&to)),
                NormTy::Str,
            ))
        }
        ("delete", [arg]) => {
            let chars = prism_util::as_string(arg).ok_or("`delete` argument must be a static string")?;
            Ok((format!("{{ let _s = {recv}; let _del: &str = {}; _s.chars().filter(|&_c| !_del.contains(_c)).collect::<String>() }}", rust_str_lit(&chars)), NormTy::Str))
        }
        ("delete_prefix", [arg]) => {
            let pat = prism_util::as_string(arg).ok_or("`delete_prefix` argument must be a static string")?;
            Ok((format!("{{ let _s = {recv}; _s.strip_prefix({}).unwrap_or(&_s).to_string() }}", rust_str_lit(&pat)), NormTy::Str))
        }
        ("delete_suffix", [arg]) => {
            let pat = prism_util::as_string(arg).ok_or("`delete_suffix` argument must be a static string")?;
            Ok((format!("{{ let _s = {recv}; _s.strip_suffix({}).unwrap_or(&_s).to_string() }}", rust_str_lit(&pat)), NormTy::Str))
        }
        ("replace", [arg]) => {
            let lit = prism_util::as_string(arg).ok_or("`replace` argument must be a static string")?;
            Ok((format!("{{ let _ = &({recv}); {}.to_string() }}", rust_str_lit(&lit)), NormTy::Str))
        }
        ("to_s", []) => Ok((format!("({recv}).to_string()"), NormTy::Str)),
        ("to_i", []) => match rty {
            NormTy::Str => Ok((format!("({recv}).trim().parse::<i64>().unwrap_or(0)"), NormTy::Int)),
            NormTy::Int => Ok((format!("({recv}) as i64"), NormTy::Int)),
            NormTy::Other => Ok((format!("({recv}) as i64"), NormTy::Int)),
        },
        ("abs", []) => match rty {
            NormTy::Str => Err("`.abs` cannot be called on a string expression".to_string()),
            NormTy::Int | NormTy::Other => Ok((format!("({recv}).abs()"), rty)),
        },
        _ => Err(format!("unsupported normalizer operation `.{mname}` with {} argument(s)", args.len())),
    }
}

/// Lower a Ruby `normalizes` lambda body over `param` into a Rust expression over `_v`.
pub fn lower_normalize_expr(param: &str, expr_source: &str, is_string: bool) -> Result<String, String> {
    let parsed = ruby_prism::parse(expr_source.as_bytes());
    if let Some(e) = parsed.errors().next() {
        return Err(format!("parse error: {}", String::from_utf8_lossy(e.message())));
    }
    let prog = parsed.node().as_program_node().ok_or("expected program")?;
    let stmts: Vec<_> = prog.statements().body().iter().collect();
    if stmts.len() != 1 {
        return Err("normalizer lambda must contain a single expression".to_string());
    }
    let param_ty = if is_string { NormTy::Str } else { NormTy::Other };
    let (expr, _) = lower_node(&stmts[0], param, param_ty)?;
    Ok(expr)
}

fn coerce_result(expr: String, ty: ScalarType) -> String {
    match ty {
        ScalarType::I32 => format!("({expr}) as i32"),
        ScalarType::I64 => format!("({expr}) as i64"),
        _ => expr,
    }
}

/// Emit `normalize_<col>`, `normalize_<col>_str` (for string columns), and `normalize_all` on `impl <Model>`.
pub fn emit_model_normalizes(m: &ModelSpec, fields: &[RecordFieldSpec], out: &mut String) {
    if m.normalizes.is_empty() {
        return;
    }
    let model = m.rust_name();
    let mut col_norms: Vec<(&RecordFieldSpec, Vec<&NormalizeSpec>)> = Vec::new();
    for f in fields {
        let norms: Vec<&NormalizeSpec> = m
            .normalizes
            .iter()
            .filter(|n| n.columns.iter().any(|c| c == &f.name))
            .collect();
        if !norms.is_empty() {
            col_norms.push((f, norms));
        }
    }
    let _ = writeln!(out, "#[allow(dead_code, unused_variables)]\nimpl {model} {{");
    for (f, norms) in &col_norms {
        let slug = method_slug(&f.name);
        let rty = f.rust_type();
        let is_str = f.ty == ScalarType::String;
        if is_str {
            let _ = writeln!(out, "    pub fn normalize_{slug}_str(value: &str) -> String {{");
            let _ = writeln!(out, "        let mut _v: String = value.to_string();");
            for n in norms {
                if let Ok(expr) = lower_normalize_expr(&n.param_name, &n.expr_source, true) {
                    let _ = writeln!(out, "        _v = {expr};");
                }
            }
            let _ = writeln!(out, "        _v\n    }}");
        }
        if !f.optional && is_str {
            let _ = writeln!(out, "    pub fn normalize_{slug}(value: {rty}) -> {rty} {{ Self::normalize_{slug}_str(&value) }}");
        } else if !f.optional {
            let _ = writeln!(out, "    pub fn normalize_{slug}(mut _v: {rty}) -> {rty} {{");
            for n in norms {
                if let Ok(expr) = lower_normalize_expr(&n.param_name, &n.expr_source, false) {
                    let coerced = coerce_result(expr, f.ty);
                    let _ = writeln!(out, "        _v = {coerced};");
                }
            }
            let _ = writeln!(out, "        _v\n    }}");
        } else {
            let inner = f.ty.as_rust();
            let _ = writeln!(out, "    pub fn normalize_{slug}(mut value: {rty}) -> {rty} {{");
            for n in norms {
                if let Ok(expr) = lower_normalize_expr(&n.param_name, &n.expr_source, is_str) {
                    let coerced = coerce_result(expr, f.ty);
                    if n.apply_to_nil {
                        let _ = writeln!(out, "        let _v: {inner} = value.unwrap_or_default();");
                        let _ = writeln!(out, "        value = Some({coerced});");
                    } else {
                        let _ = writeln!(out, "        if let Some(_v) = value {{ value = Some({coerced}); }}");
                    }
                }
            }
            let _ = writeln!(out, "        value\n    }}");
        }
    }
    let _ = writeln!(out, "    pub fn normalize_all(&mut self) {{");
    for (f, _) in &col_norms {
        let rf = rust_field_ident(&f.name);
        let slug = method_slug(&f.name);
        let _ = writeln!(out, "        let _prev = std::mem::take(&mut self.{rf});");
        let _ = writeln!(out, "        self.{rf} = Self::normalize_{slug}(_prev);");
    }
    let _ = writeln!(out, "    }}\n}}\n");
}
