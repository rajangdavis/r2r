//! Pure Rails 8.1 callback lifecycle codegen on `<Model>Tracked`.
use crate::emit_dirty::method_slug;
use crate::emit_validate::sanitize_fn_suffix;
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::ModelSpec;
use crate::model_ext::{rust_field_ident, CallbackEvent, CallbackKind, CallbackSpec, ModelMethodSpec};
use crate::util::rust_str_lit;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

#[derive(Clone)]
enum ValKind { Scalar(ScalarType, bool), Nil }

#[derive(Clone)]
struct LoweredExpr { kind: ValKind, code: String, is_ref: bool }

struct Ctx<'a> {
    field_map: BTreeMap<&'a str, &'a RecordFieldSpec>,
    conds: BTreeSet<&'a str>,
}

struct LoweredCb<'a> { idx: usize, spec: &'a CallbackSpec, guard: Option<String> }

fn tracked_field_truthy(f: &RecordFieldSpec) -> String {
    let rf = rust_field_ident(&f.name);
    match (f.ty, f.optional) {
        (ScalarType::Bool, false) => format!("self.record.{rf}"),
        (ScalarType::Bool, true) => format!("self.record.{rf}.unwrap_or(false)"),
        (ScalarType::String, false) => format!("!self.record.{rf}.trim().is_empty()"),
        (ScalarType::String, true) => format!("self.record.{rf}.as_deref().is_some_and(|_s| !_s.trim().is_empty())"),
        (_, true) => format!("self.record.{rf}.is_some()"),
        (ScalarType::I64 | ScalarType::I32, false) => format!("self.record.{rf} != 0"),
        (ScalarType::F64, false) => format!("self.record.{rf} != 0.0"),
    }
}

fn tracked_cond_expr(cond: &str, fmap: &BTreeMap<&str, &RecordFieldSpec>, methods: &BTreeMap<&str, &ModelMethodSpec>) -> Option<String> {
    if cond == "changed?" { return Some("self.is_changed()".into()); }
    if let Some(col) = cond.strip_suffix("_changed?") {
        if fmap.contains_key(col) { return Some(format!("self.{}_changed()", method_slug(col))); }
    }
    if let Some(col) = cond.strip_prefix("saved_change_to_").and_then(|s| s.strip_suffix('?')) {
        if fmap.contains_key(col) { return Some(format!("self.saved_change_to_{}()", method_slug(col))); }
    }
    let base = cond.strip_suffix('?').unwrap_or(cond);
    if let Some(f) = fmap.get(base) { return Some(tracked_field_truthy(f)); }
    methods.contains_key(cond).then(|| format!("self.__r2r_cb_cond_{}()", sanitize_fn_suffix(cond)))
}

/// Build the Rust boolean guard expression for a callback on `<Model>Tracked`.
pub fn lower_tracked_callback_guard(cb: &CallbackSpec, fields: &[RecordFieldSpec], methods: &BTreeMap<&str, &ModelMethodSpec>) -> Option<String> {
    let fmap: BTreeMap<&str, &RecordFieldSpec> = fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let mut parts = Vec::new();
    if let Some(ref c) = cb.if_cond { if let Some(e) = tracked_cond_expr(c, &fmap, methods) { parts.push(e); } }
    if let Some(ref c) = cb.unless_cond { if let Some(e) = tracked_cond_expr(c, &fmap, methods) { parts.push(format!("!({e})")); } }
    (!parts.is_empty()).then(|| parts.join(" && "))
}

fn is_expr_call(node: &ruby_prism::Node<'_>) -> bool {
    node.as_call_node().is_some_and(|c| c.receiver().is_none() && c.name().as_slice() == b"expr")
}

fn expr_as_owned(e: &LoweredExpr) -> String {
    match (&e.kind, e.is_ref) {
        (ValKind::Scalar(ScalarType::String, false), true) | (ValKind::Scalar(_, true), true) => format!("{}.clone()", e.code),
        (ValKind::Scalar(_, false), true) => format!("*{}", e.code),
        _ => e.code.clone(),
    }
}

fn expr_as_str_ref(e: &LoweredExpr) -> Result<String, String> {
    match &e.kind {
        ValKind::Scalar(ScalarType::String, false) => Ok(if e.is_ref { format!("{}.as_str()", e.code) } else { format!("({}).as_str()", e.code) }),
        ValKind::Scalar(ScalarType::String, true) => Ok(format!("{}.as_deref().unwrap_or(\"\")", e.code)),
        _ => Err("expected string expression".into()),
    }
}

fn expr_as_display(e: &LoweredExpr) -> Result<String, String> {
    match &e.kind {
        ValKind::Nil => Ok("\"\"".into()),
        ValKind::Scalar(ScalarType::String, true) => Ok(format!("{}.as_deref().unwrap_or(\"\")", e.code)),
        ValKind::Scalar(_, true) => Ok(format!("{}.as_ref().map(|_v| _v.to_string()).unwrap_or_default()", e.code)),
        ValKind::Scalar(_, false) => Ok(e.code.clone()),
    }
}

fn lower_cb_expr(node: &ruby_prism::Node<'_>, ctx: &Ctx<'_>) -> Result<LoweredExpr, String> {
    if let Some(p) = node.as_parentheses_node() {
        if let Some(st) = p.body().and_then(|n| n.as_statements_node()) {
            if st.body().len() == 1 { return lower_cb_expr(&st.body().iter().next().unwrap(), ctx); }
        }
    }
    if node.as_true_node().is_some() { return Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::Bool, false), code: "true".into(), is_ref: false }); }
    if node.as_false_node().is_some() { return Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::Bool, false), code: "false".into(), is_ref: false }); }
    if node.as_nil_node().is_some() { return Ok(LoweredExpr { kind: ValKind::Nil, code: "None".into(), is_ref: false }); }
    if let Some(iv) = prism_util::as_i64(node) { return Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::I64, false), code: format!("{iv}i64"), is_ref: false }); }
    if let Some(fv) = prism_util::as_f64(node) { return Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::F64, false), code: format!("{fv:?}_f64"), is_ref: false }); }
    if let Some(s) = prism_util::as_string(node) { return Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::String, false), code: format!("{}.to_string()", rust_str_lit(&s)), is_ref: false }); }
    if let Some(interp) = node.as_interpolated_string_node() { return lower_interp_expr(&interp, ctx); }
    if let Some(call) = node.as_call_node() { return lower_cb_call_expr(&call, ctx); }
    Err("unsupported expression in pure callback".into())
}

fn lower_interp_expr(interp: &ruby_prism::InterpolatedStringNode<'_>, ctx: &Ctx<'_>) -> Result<LoweredExpr, String> {
    let (mut fmt, mut args) = (String::new(), Vec::new());
    for part in interp.parts().iter() {
        if let Some(sn) = part.as_string_node() {
            let text = std::str::from_utf8(sn.unescaped()).map_err(|_| "non-utf8 string")?;
            for ch in text.chars() {
                if ch == '{' { fmt.push_str("{{"); } else if ch == '}' { fmt.push_str("}}"); } else { fmt.push(ch); }
            }
        } else if let Some(emb) = part.as_embedded_statements_node() {
            let items: Vec<_> = emb.statements().ok_or("empty interpolation")?.body().iter().collect();
            if items.len() != 1 { return Err("interpolation expects one expr".into()); }
            fmt.push_str("{}");
            args.push(expr_as_display(&lower_cb_expr(&items[0], ctx)?)?);
        } else { return Err("unsupported interpolated string part".into()); }
    }
    let code = if args.is_empty() { format!("{}.to_string()", rust_str_lit(&fmt)) } else { format!("format!({}, {})", rust_str_lit(&fmt), args.join(", ")) };
    Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::String, false), code, is_ref: false })
}

fn lower_cb_call_expr(call: &ruby_prism::CallNode<'_>, ctx: &Ctx<'_>) -> Result<LoweredExpr, String> {
    let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
    let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
    if let Some(recv) = call.receiver().filter(|r| r.as_self_node().is_none()) {
        if args.is_empty() {
            let sub = lower_cb_expr(&recv, ctx)?;
            let code = match name.as_str() {
                "strip" => format!("{}.trim().to_string()", expr_as_str_ref(&sub)?),
                "downcase" => format!("{}.to_lowercase()", expr_as_str_ref(&sub)?),
                "upcase" => format!("{}.to_uppercase()", expr_as_str_ref(&sub)?),
                "to_s" => format!("format!(\"{{}}\", {})", expr_as_display(&sub)?),
                _ => return Err(format!("unsupported `.{name}`")),
            };
            return Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::String, false), code, is_ref: false });
        }
        if args.len() == 1 && matches!(name.as_str(), "+" | "-" | "*") {
            let (lhs, rhs) = (lower_cb_expr(&recv, ctx)?, lower_cb_expr(&args[0], ctx)?);
            if name == "+" && matches!(lhs.kind, ValKind::Scalar(ScalarType::String, _)) {
                let code = format!("format!(\"{{}}{{}}\", {}, {})", expr_as_display(&lhs)?, expr_as_display(&rhs)?);
                return Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::String, false), code, is_ref: false });
            }
            return lower_arith_expr(&lhs, &name, &rhs);
        }
        return Err(format!("unsupported receiver call `.{name}`"));
    }
    if args.is_empty() {
        if name == "changed?" { return Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::Bool, false), code: "self.is_changed()".into(), is_ref: false }); }
        if let Some(col) = name.strip_suffix("_changed?").filter(|c| ctx.field_map.contains_key(*c)) {
            return Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::Bool, false), code: format!("self.{}_changed()", method_slug(col)), is_ref: false });
        }
        if let Some(col) = name.strip_prefix("saved_change_to_").and_then(|s| s.strip_suffix('?')).filter(|c| ctx.field_map.contains_key(*c)) {
            return Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::Bool, false), code: format!("self.saved_change_to_{}()", method_slug(col)), is_ref: false });
        }
        if let Some(col) = name.strip_suffix("_was") {
            if let Some(f) = ctx.field_map.get(col) { return Ok(LoweredExpr { kind: ValKind::Scalar(f.ty, f.optional), code: format!("self.{}_was()", method_slug(col)), is_ref: true }); }
        }
        if let Some(f) = ctx.field_map.get(name.as_str()) {
            return Ok(LoweredExpr { kind: ValKind::Scalar(f.ty, f.optional), code: format!("(&self.record.{})", rust_field_ident(&f.name)), is_ref: true });
        }
        if ctx.conds.contains(name.as_str()) {
            return Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::Bool, false), code: format!("self.__r2r_cb_cond_{}()", sanitize_fn_suffix(&name)), is_ref: false });
        }
    }
    Err(format!("unsupported call `{name}` in pure callback"))
}

fn lower_arith_expr(lhs: &LoweredExpr, op: &str, rhs: &LoweredExpr) -> Result<LoweredExpr, String> {
    let (ValKind::Scalar(lt, false), ValKind::Scalar(rt, false)) = (&lhs.kind, &rhs.kind) else { return Err("numeric operands required".into()); };
    let (lo, ro) = (expr_as_owned(lhs), expr_as_owned(rhs));
    match (lt, rt) {
        (ScalarType::I64 | ScalarType::I32, ScalarType::I64 | ScalarType::I32) => Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::I64, false), code: format!("(({lo} as i64) {op} ({ro} as i64))"), is_ref: false }),
        (ScalarType::F64 | ScalarType::I64 | ScalarType::I32, ScalarType::F64 | ScalarType::I64 | ScalarType::I32) => Ok(LoweredExpr { kind: ValKind::Scalar(ScalarType::F64, false), code: format!("(({lo} as f64) {op} ({ro} as f64))"), is_ref: false }),
        _ => Err("unsupported arithmetic operands".into()),
    }
}

fn coerce_expr_to_field(expr: &LoweredExpr, target: &RecordFieldSpec) -> Result<String, String> {
    if target.optional {
        return match &expr.kind {
            ValKind::Nil => Ok("None".into()),
            ValKind::Scalar(st, true) if *st == target.ty => Ok(expr_as_owned(expr)),
            ValKind::Scalar(_, false) => Ok(format!("Some({})", coerce_non_opt(expr, target.ty)?)),
            _ => Err(format!("incompatible optional assignment to `{}`", target.name)),
        };
    }
    coerce_non_opt(expr, target.ty)
}

fn coerce_non_opt(expr: &LoweredExpr, ty: ScalarType) -> Result<String, String> {
    let owned = expr_as_owned(expr);
    match (&expr.kind, ty) {
        (ValKind::Scalar(ScalarType::String, false), ScalarType::String) => Ok(owned),
        (ValKind::Scalar(ScalarType::String, true), ScalarType::String) => Ok(format!("{owned}.unwrap_or_default()")),
        (ValKind::Scalar(ScalarType::Bool, false), ScalarType::Bool) => Ok(owned),
        (ValKind::Scalar(ScalarType::I64 | ScalarType::I32, false), ScalarType::I64) => Ok(format!("({owned}) as i64")),
        (ValKind::Scalar(ScalarType::I64 | ScalarType::I32, false), ScalarType::I32) => Ok(format!("({owned}) as i32")),
        (ValKind::Scalar(ScalarType::F64 | ScalarType::I64 | ScalarType::I32, false), ScalarType::F64) => Ok(format!("({owned}) as f64")),
        _ => Err("incompatible assignment type".into()),
    }
}

fn lower_tracked_cmp(lhs: &ruby_prism::Node<'_>, op: &str, rhs: &ruby_prism::Node<'_>, ctx: &Ctx<'_>) -> Result<String, String> {
    let (le, re) = (lower_cb_expr(lhs, ctx)?, lower_cb_expr(rhs, ctx)?);
    match (&le.kind, &re.kind) {
        (ValKind::Scalar(_, true), ValKind::Nil) | (ValKind::Nil, ValKind::Scalar(_, true)) => {
            let opt = if matches!(le.kind, ValKind::Nil) { &re } else { &le };
            match op { "==" => Ok(format!("{}.is_none()", opt.code)), "!=" => Ok(format!("{}.is_some()", opt.code)), _ => Err("nil order cmp".into()) }
        }
        (ValKind::Scalar(_, false), ValKind::Nil) | (ValKind::Nil, ValKind::Scalar(_, false)) => match op { "==" => Ok("false".into()), "!=" => Ok("true".into()), _ => Err("nil order cmp".into()) },
        (ValKind::Scalar(ScalarType::String, false), ValKind::Scalar(ScalarType::String, false)) => Ok(format!("{} {op} {}", expr_as_str_ref(&le)?, expr_as_str_ref(&re)?)),
        (ValKind::Scalar(ScalarType::String, true), ValKind::Scalar(ScalarType::String, false)) => {
            if matches!(op, "==" | "!=") { Ok(format!("{}.as_deref() {op} Some({})", le.code, expr_as_str_ref(&re)?)) }
            else { Ok(format!("{}.as_deref().is_some_and(|_v| _v {op} {})", le.code, expr_as_str_ref(&re)?)) }
        }
        (ValKind::Scalar(ScalarType::Bool, false), ValKind::Scalar(ScalarType::Bool, false)) if matches!(op, "==" | "!=") => Ok(format!("{} {op} {}", expr_as_owned(&le), expr_as_owned(&re))),
        (ValKind::Scalar(ScalarType::I64 | ScalarType::I32, false), ValKind::Scalar(ScalarType::I64 | ScalarType::I32, false)) => Ok(format!("({} as i64) {op} ({} as i64)", expr_as_owned(&le), expr_as_owned(&re))),
        (ValKind::Scalar(ScalarType::F64 | ScalarType::I64 | ScalarType::I32, false), ValKind::Scalar(ScalarType::F64 | ScalarType::I64 | ScalarType::I32, false)) => Ok(format!("({} as f64) {op} ({} as f64)", expr_as_owned(&le), expr_as_owned(&re))),
        _ => Err("unsupported comparison".into()),
    }
}

fn lower_tracked_bool_node(node: &ruby_prism::Node<'_>, ctx: &Ctx<'_>) -> Result<String, String> {
    if let Some(st) = node.as_statements_node() {
        let items: Vec<_> = st.body().iter().collect();
        if items.len() != 1 { return Err("predicate must be one expression".into()); }
        return lower_tracked_bool_node(&items[0], ctx);
    }
    if let Some(p) = node.as_parentheses_node() { return Ok(format!("({})", lower_tracked_bool_node(&p.body().ok_or("empty parens")?, ctx)?)); }
    if node.as_true_node().is_some() { return Ok("true".into()); }
    if node.as_false_node().is_some() { return Ok("false".into()); }
    if let Some(a) = node.as_and_node() { return Ok(format!("({} && {})", lower_tracked_bool_node(&a.left(), ctx)?, lower_tracked_bool_node(&a.right(), ctx)?)); }
    if let Some(o) = node.as_or_node() { return Ok(format!("({} || {})", lower_tracked_bool_node(&o.left(), ctx)?, lower_tracked_bool_node(&o.right(), ctx)?)); }
    if let Some(call) = node.as_call_node() {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if name == "!" && args.is_empty() { return Ok(format!("!({})", lower_tracked_bool_node(&call.receiver().ok_or("missing `!`")?, ctx)?)); }
        if matches!(name.as_str(), "==" | "!=" | "<" | "<=" | ">" | ">=") && args.len() == 1 {
            return lower_tracked_cmp(&call.receiver().ok_or("missing lhs")?, &name, &args[0], ctx);
        }
        if args.is_empty() {
            if let Some(recv) = call.receiver().filter(|r| r.as_self_node().is_none()) {
                let sub = lower_cb_expr(&recv, ctx)?;
                return match name.as_str() {
                    "nil?" => Ok(match sub.kind { ValKind::Scalar(_, true) => format!("{}.is_none()", sub.code), ValKind::Nil => "true".into(), _ => "false".into() }),
                    "blank?" | "empty?" => match sub.kind {
                        ValKind::Scalar(ScalarType::String, false) => Ok(format!("{}.trim().is_empty()", expr_as_str_ref(&sub)?)),
                        ValKind::Scalar(ScalarType::String, true) => Ok(format!("{}.as_deref().is_none_or(|_s| _s.trim().is_empty())", sub.code)),
                        ValKind::Scalar(_, true) => Ok(format!("{}.is_none()", sub.code)),
                        _ => Err(format!("unsupported `.{name}`")),
                    },
                    "present?" => match sub.kind {
                        ValKind::Scalar(ScalarType::String, false) => Ok(format!("!{}.trim().is_empty()", expr_as_str_ref(&sub)?)),
                        ValKind::Scalar(ScalarType::String, true) => Ok(format!("{}.as_deref().is_some_and(|_s| !_s.trim().is_empty())", sub.code)),
                        ValKind::Scalar(_, true) => Ok(format!("{}.is_some()", sub.code)),
                        _ => Err(format!("unsupported `.{name}`")),
                    },
                    _ => Err(format!("unsupported predicate `.{name}`")),
                };
            }
            if name == "changed?" { return Ok("self.is_changed()".into()); }
            if let Some(col) = name.strip_suffix("_changed?").filter(|c| ctx.field_map.contains_key(*c)) { return Ok(format!("self.{}_changed()", method_slug(col))); }
            if let Some(col) = name.strip_prefix("saved_change_to_").and_then(|s| s.strip_suffix('?')).filter(|c| ctx.field_map.contains_key(*c)) { return Ok(format!("self.saved_change_to_{}()", method_slug(col))); }
            let base = name.strip_suffix('?').unwrap_or(&name);
            if let Some(f) = ctx.field_map.get(base) { return Ok(tracked_field_truthy(f)); }
            if ctx.conds.contains(name.as_str()) { return Ok(format!("self.__r2r_cb_cond_{}()", sanitize_fn_suffix(&name))); }
        }
    }
    Err("unsupported boolean condition".into())
}

fn lower_cb_stmt(node: &ruby_prism::Node<'_>, ctx: &Ctx<'_>, ind: &str, out: &mut String) -> Result<(), String> {
    if let Some(st) = node.as_statements_node() {
        for s in st.body().iter() { lower_cb_stmt(&s, ctx, ind, out)?; }
        return Ok(());
    }
    if let Some(ret) = node.as_return_node() {
        if ret.arguments().is_some() { return Err("callback `return` takes no value".into()); }
        let _ = writeln!(out, "{ind}return Ok(());");
        return Ok(());
    }
    if let Some(ifn) = node.as_if_node() {
        let _ = writeln!(out, "{ind}if {} {{", lower_tracked_bool_node(&ifn.predicate(), ctx)?);
        if let Some(s) = ifn.statements() { lower_cb_stmt(&s.as_node(), ctx, &format!("{ind}    "), out)?; }
        if let Some(sub) = ifn.subsequent() {
            let _ = writeln!(out, "{ind}}} else {{");
            if let Some(el) = sub.as_else_node() { if let Some(s) = el.statements() { lower_cb_stmt(&s.as_node(), ctx, &format!("{ind}    "), out)?; } }
            else { lower_cb_stmt(&sub, ctx, &format!("{ind}    "), out)?; }
        }
        let _ = writeln!(out, "{ind}}}");
        return Ok(());
    }
    if let Some(un) = node.as_unless_node() {
        let _ = writeln!(out, "{ind}if !({}) {{", lower_tracked_bool_node(&un.predicate(), ctx)?);
        if let Some(s) = un.statements() { lower_cb_stmt(&s.as_node(), ctx, &format!("{ind}    "), out)?; }
        if let Some(el) = un.else_clause() {
            let _ = writeln!(out, "{ind}}} else {{");
            if let Some(s) = el.statements() { lower_cb_stmt(&s.as_node(), ctx, &format!("{ind}    "), out)?; }
        }
        let _ = writeln!(out, "{ind}}}");
        return Ok(());
    }
    if let Some(orw) = node.as_call_or_write_node() {
        if orw.receiver().is_some_and(|r| r.as_self_node().is_some()) {
            if is_expr_call(&orw.value()) { return Ok(()); }
            let col = String::from_utf8_lossy(orw.read_name().as_slice()).into_owned();
            let f = ctx.field_map.get(col.as_str()).ok_or("unknown column")?;
            let (rf, slug) = (rust_field_ident(&f.name), method_slug(&f.name));
            let val = coerce_expr_to_field(&lower_cb_expr(&orw.value(), ctx)?, f)?;
            let cond = if f.optional { format!("self.record.{rf}.is_none()") } else { match f.ty { ScalarType::String => format!("self.record.{rf}.is_empty()"), ScalarType::Bool => format!("!self.record.{rf}"), ScalarType::F64 => format!("self.record.{rf} == 0.0"), ScalarType::I64 | ScalarType::I32 => format!("self.record.{rf} == 0") } };
            let _ = writeln!(out, "{ind}if {cond} {{ let _val = {val}; self.set_{slug}(_val); }}");
            return Ok(());
        }
    }
    if let Some(opw) = node.as_call_operator_write_node() {
        if opw.receiver().is_some_and(|r| r.as_self_node().is_some()) && opw.binary_operator().as_slice() == b"+" {
            let col = String::from_utf8_lossy(opw.read_name().as_slice()).into_owned();
            let f = ctx.field_map.get(col.as_str()).ok_or("unknown column")?;
            let (rf, slug, rhs) = (rust_field_ident(&f.name), method_slug(&f.name), lower_cb_expr(&opw.value(), ctx)?);
            if !f.optional && f.ty == ScalarType::String {
                let _ = writeln!(out, "{ind}let _next = format!(\"{{}}{{}}\", self.record.{rf}, {}); self.set_{slug}(_next);", expr_as_display(&rhs)?);
                return Ok(());
            }
            if !f.optional && matches!(f.ty, ScalarType::I64 | ScalarType::I32 | ScalarType::F64) {
                let _ = writeln!(out, "{ind}let _next = self.record.{rf} + ({}); self.set_{slug}(_next);", coerce_non_opt(&rhs, f.ty)?);
                return Ok(());
            }
        }
    }
    if let Some(call) = node.as_call_node() {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if call.receiver().is_none() && name == "throw" && args.len() == 1 && prism_util::as_symbol(&args[0]).as_deref() == Some("abort") {
            let _ = writeln!(out, "{ind}return Err(LifecycleError::Halted);");
            return Ok(());
        }
        if call.receiver().is_some_and(|r| r.as_self_node().is_some()) && args.len() == 1 {
            if let Some(col) = name.strip_suffix('=') {
                if is_expr_call(&args[0]) { return Ok(()); }
                let f = ctx.field_map.get(col).ok_or("unknown column")?;
                let val = coerce_expr_to_field(&lower_cb_expr(&args[0], ctx)?, f)?;
                let _ = writeln!(out, "{ind}let _val = {val}; self.set_{}(_val);", method_slug(&f.name));
                return Ok(());
            }
        }
    }
    Err("unsupported statement in pure callback".into())
}

fn lower_cb_body(source: &str, ctx: &Ctx<'_>) -> Result<String, String> {
    let parsed = ruby_prism::parse(source.as_bytes());
    if parsed.errors().next().is_some() { return Err("parse error".into()); }
    let prog = parsed.node().as_program_node().ok_or("expected program")?;
    let mut out = String::new();
    lower_cb_stmt(&prog.statements().as_node(), ctx, "        ", &mut out)?;
    Ok(out)
}

fn lower_around_body(source: &str, ctx: &Ctx<'_>) -> Result<(String, String), String> {
    let wrapped = format!("def __r2r_around__\n{source}\nend\n");
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() { return Err("parse error".into()); }
    let prog = parsed.node().as_program_node().ok_or("expected program")?;
    let defn = prog.statements().body().iter().next().and_then(|n| n.as_def_node()).ok_or("expected def")?;
    let stmts = defn.body().and_then(|b| b.as_statements_node()).ok_or("expected statements")?;
    let (mut before, mut after, mut seen_yield) = (String::new(), String::new(), false);
    for stmt in stmts.body().iter() {
        if stmt.as_yield_node().is_some() { seen_yield = true; continue; }
        lower_cb_stmt(&stmt, ctx, "        ", if seen_yield { &mut after } else { &mut before })?;
    }
    Ok((before, after))
}

fn validation_on_cond(cb: &CallbackSpec) -> Option<&'static str> {
    match (cb.on.contains(&CallbackEvent::Create), cb.on.contains(&CallbackEvent::Update)) {
        (true, false) => Some("(ctx == ValidationContext::Any || ctx == ValidationContext::Create)"),
        (false, true) => Some("(ctx == ValidationContext::Any || ctx == ValidationContext::Update)"),
        _ => None,
    }
}

fn event_match_cond(cb: &CallbackSpec) -> Option<String> {
    match cb.kind {
        CallbackKind::AfterCreateCommit => Some("event == \"create\"".into()),
        CallbackKind::AfterUpdateCommit => Some("event == \"update\"".into()),
        CallbackKind::AfterSaveCommit => Some("matches!(event, \"create\" | \"update\")".into()),
        CallbackKind::AfterDestroyCommit => Some("event == \"destroy\"".into()),
        CallbackKind::AfterCommit | CallbackKind::AfterRollback if !cb.on.is_empty() => {
            let arms: Vec<String> = cb.on.iter().map(|e| rust_str_lit(e.as_dsl())).collect();
            Some(format!("matches!(event, {})", arms.join(" | ")))
        }
        _ => None,
    }
}

fn emit_cb_call(cb: &LoweredCb<'_>, ind: &str, out: &mut String) {
    if let Some(ref g) = cb.guard { let _ = writeln!(out, "{ind}if {g} {{ self.__r2r_cb_{}()?; }}", cb.idx); }
    else { let _ = writeln!(out, "{ind}self.__r2r_cb_{}()?;", cb.idx); }
}

fn emit_around_before_mask(cbs: &[&LoweredCb<'_>], bit_start: usize, ind: &str, out: &mut String) -> usize {
    let mut bit = bit_start;
    for cb in cbs {
        if let Some(ref g) = cb.guard {
            let _ = writeln!(out, "{ind}if {g} {{ __ar_mask |= 1u64 << {bit}; self.__r2r_cb_{}_before()?; }}", cb.idx);
            bit += 1;
        } else { let _ = writeln!(out, "{ind}self.__r2r_cb_{}_before()?;", cb.idx); }
    }
    bit
}

fn emit_around_after_mask(cbs: &[&LoweredCb<'_>], bit_start: usize, ind: &str, out: &mut String) {
    let mut bits = Vec::with_capacity(cbs.len());
    let mut bit = bit_start;
    for cb in cbs { if cb.guard.is_some() { bits.push(Some(bit)); bit += 1; } else { bits.push(None); } }
    for (cb, bi) in cbs.iter().zip(bits).rev() {
        if let Some(b) = bi { let _ = writeln!(out, "{ind}if (around_mask & (1u64 << {b})) != 0 {{ self.__r2r_cb_{}_after()?; }}", cb.idx); }
        else { let _ = writeln!(out, "{ind}self.__r2r_cb_{}_after()?;", cb.idx); }
    }
}

/// Emit Rails 8.1 callback lifecycle runners on `impl <Model>Tracked`.
pub fn emit_model_callbacks_pure(m: &ModelSpec, fields: &[RecordFieldSpec], ir: &SqlIr, out: &mut String) {
    let field_map: BTreeMap<&str, &RecordFieldSpec> = fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let mut methods: BTreeMap<&str, &ModelMethodSpec> = BTreeMap::new();
    for c in ir.concerns.iter().filter(|c| m.includes.contains(&c.name)) {
        for mm in &c.methods { if !mm.is_class && mm.params.is_empty() { methods.entry(mm.name.as_str()).or_insert(mm); } }
    }
    for mm in &m.methods { if !mm.is_class && mm.params.is_empty() { methods.insert(mm.name.as_str(), mm); } }
    let _ = writeln!(out, "#[allow(dead_code)]\nimpl {}Tracked {{", m.rust_name());
    let mut ctx = Ctx { field_map, conds: BTreeSet::new() };
    let mut cond_methods: BTreeMap<&str, &ModelMethodSpec> = BTreeMap::new();
    for cond in m.callbacks.iter().flat_map(|cb| cb.if_cond.iter().chain(cb.unless_cond.iter())).map(String::as_str).chain(methods.values().filter(|mm| mm.is_predicate()).map(|mm| mm.name.as_str())) {
        if tracked_cond_expr(cond, &ctx.field_map, &BTreeMap::new()).is_some() || ctx.conds.contains(cond) { continue; }
        if let Some(mm) = methods.get(cond) {
            let parsed = ruby_prism::parse(mm.body_source.as_bytes());
            if parsed.errors().next().is_none() {
                if let Some(prog) = parsed.node().as_program_node() {
                    if let Ok(expr) = lower_tracked_bool_node(&prog.statements().as_node(), &ctx) {
                        let _ = writeln!(out, "    fn __r2r_cb_cond_{}(&self) -> bool {{ {expr} }}", sanitize_fn_suffix(cond));
                        ctx.conds.insert(cond);
                        cond_methods.insert(cond, *mm);
                    }
                }
            }
        }
    }
    let mut lowered: Vec<LoweredCb<'_>> = Vec::new();
    for (idx, cb) in m.callbacks.iter().enumerate() {
        let ok_if = cb.if_cond.as_deref().is_none_or(|c| tracked_cond_expr(c, &ctx.field_map, &cond_methods).is_some());
        let ok_un = cb.unless_cond.as_deref().is_none_or(|c| tracked_cond_expr(c, &ctx.field_map, &cond_methods).is_some());
        if !ok_if || !ok_un { continue; }
        let src = match (&cb.body_source, &cb.target_name) {
            (Some(s), _) => s.as_str(),
            (None, Some(name)) => match methods.get(name.as_str()) { Some(mm) => mm.body_source.as_str(), None => continue },
            (None, None) => continue,
        };
        let guard = lower_tracked_callback_guard(cb, fields, &cond_methods);
        if cb.kind.is_around() {
            let Ok((before, after)) = lower_around_body(src, &ctx) else { continue };
            let _ = writeln!(out, "    #[allow(unreachable_code)]\n    fn __r2r_cb_{idx}_before(&mut self) -> Result<(), LifecycleError> {{\n{before}        Ok(())\n    }}");
            let _ = writeln!(out, "    #[allow(unreachable_code)]\n    fn __r2r_cb_{idx}_after(&mut self) -> Result<(), LifecycleError> {{\n{after}        Ok(())\n    }}");
            lowered.push(LoweredCb { idx, spec: cb, guard });
        } else {
            let Ok(body) = lower_cb_body(src, &ctx) else { continue };
            let _ = writeln!(out, "    #[allow(unreachable_code)]\n    fn __r2r_cb_{idx}(&mut self) -> Result<(), LifecycleError> {{\n{body}        Ok(())\n    }}");
            lowered.push(LoweredCb { idx, spec: cb, guard });
        }
    }
    emit_validation_runners(&lowered, !m.normalizes.is_empty(), out);
    emit_save_runners(&lowered, out);
    emit_destroy_runners(&lowered, out);
    emit_commit_rollback_runners(&lowered, out);
    let _ = writeln!(out, "}}\n");
}

fn emit_validation_runners(lowered: &[LoweredCb<'_>], has_normalizes: bool, out: &mut String) {
    for (fn_name, kind) in [("run_before_validation", CallbackKind::BeforeValidation), ("run_after_validation", CallbackKind::AfterValidation)] {
        let items: Vec<&LoweredCb<'_>> = lowered.iter().filter(|c| c.spec.kind == kind).collect();
        let ctx_arg = if items.iter().any(|c| validation_on_cond(c.spec).is_some()) { "ctx" } else { "_ctx" };
        let _ = writeln!(out, "    pub fn {fn_name}(&mut self, {ctx_arg}: ValidationContext) -> Result<(), LifecycleError> {{");
        if has_normalizes && kind == CallbackKind::BeforeValidation { let _ = writeln!(out, "        self.record.normalize_all();"); }
        for cb in items {
            if let Some(on_c) = validation_on_cond(cb.spec) { let _ = writeln!(out, "        if {on_c} {{"); emit_cb_call(cb, "            ", out); let _ = writeln!(out, "        }}"); }
            else { emit_cb_call(cb, "        ", out); }
        }
        let _ = writeln!(out, "        Ok(())\n    }}");
    }
    let _ = writeln!(out, "    pub fn run_validate_with_callbacks(&mut self, ctx: ValidationContext) -> Result<(), LifecycleError> {{\n        self.run_before_validation(ctx)?;\n        let val_res = self.record.validate_for(ctx);\n        self.run_after_validation(ctx)?;\n        match val_res {{ Ok(()) => Ok(()), Err(errs) => Err(LifecycleError::Invalid(errs)) }}\n    }}");
}

fn emit_save_runners(lowered: &[LoweredCb<'_>], out: &mut String) {
    let by = |k: CallbackKind| -> Vec<&LoweredCb<'_>> { lowered.iter().filter(|c| c.spec.kind == k).collect() };
    let (bs, ar_s, asv) = (by(CallbackKind::BeforeSave), by(CallbackKind::AroundSave), by(CallbackKind::AfterSave));
    let (bc, ar_c, ac) = (by(CallbackKind::BeforeCreate), by(CallbackKind::AroundCreate), by(CallbackKind::AfterCreate));
    let (bu, ar_u, au) = (by(CallbackKind::BeforeUpdate), by(CallbackKind::AroundUpdate), by(CallbackKind::AfterUpdate));
    let has_cu_before = !bc.is_empty() || !ar_c.is_empty() || !bu.is_empty() || !ar_u.is_empty();
    let has_cu_after = !ar_c.is_empty() || !ac.is_empty() || !ar_u.is_empty() || !au.is_empty();
    let any_guarded = ar_s.iter().chain(ar_c.iter()).chain(ar_u.iter()).any(|c| c.guard.is_some());
    let _ = writeln!(out, "    pub fn run_save_before_persist(&mut self, ctx: ValidationContext) -> Result<(bool, u64), LifecycleError> {{\n        self.run_validate_with_callbacks(ctx)?;\n        let is_create = match ctx {{ ValidationContext::Create => true, ValidationContext::Update => false, ValidationContext::Any => !self.persisted }};");
    if any_guarded { let _ = writeln!(out, "        let mut __ar_mask = 0u64;"); }
    for cb in &bs { emit_cb_call(cb, "        ", out); }
    let b1 = emit_around_before_mask(&ar_s, 0, "        ", out);
    let b2 = if has_cu_before {
        let _ = writeln!(out, "        if is_create {{");
        for cb in &bc { emit_cb_call(cb, "            ", out); }
        let b2 = emit_around_before_mask(&ar_c, b1, "            ", out);
        let _ = writeln!(out, "        }} else {{");
        for cb in &bu { emit_cb_call(cb, "            ", out); }
        let _ = emit_around_before_mask(&ar_u, b2, "            ", out);
        let _ = writeln!(out, "        }}");
        b2
    } else { b1 };
    let mask_ret = if any_guarded { "__ar_mask" } else { "0u64" };
    let _ = writeln!(out, "        Ok((is_create, {mask_ret}))\n    }}");
    let ic_arg = if has_cu_after { "is_create" } else { "_is_create" };
    let am_arg = if any_guarded { "around_mask" } else { "_around_mask" };
    let _ = writeln!(out, "    pub fn run_save_after_persist(&mut self, {ic_arg}: bool, {am_arg}: u64) -> Result<(), LifecycleError> {{");
    if has_cu_after {
        let _ = writeln!(out, "        if is_create {{");
        emit_around_after_mask(&ar_c, b1, "            ", out);
        for cb in &ac { emit_cb_call(cb, "            ", out); }
        let _ = writeln!(out, "        }} else {{");
        emit_around_after_mask(&ar_u, b2, "            ", out);
        for cb in &au { emit_cb_call(cb, "            ", out); }
        let _ = writeln!(out, "        }}");
    }
    emit_around_after_mask(&ar_s, 0, "        ", out);
    for cb in &asv { emit_cb_call(cb, "        ", out); }
    let _ = writeln!(out, "        Ok(())\n    }}");
    let _ = writeln!(out, "    pub fn run_save_lifecycle<F>(&mut self, ctx: ValidationContext, persist: F) -> Result<(), LifecycleError> where F: FnOnce(&mut Self) -> Result<(), String> {{\n        let (is_create, around_mask) = self.run_save_before_persist(ctx)?;\n        persist(self).map_err(LifecycleError::Failed)?;\n        self.run_save_after_persist(is_create, around_mask)\n    }}");
    let _ = writeln!(out, "    pub fn commit_and_run_after_commit(&mut self, event: &'static str) -> Result<(), LifecycleError> {{\n        self.commit_changes();\n        self.run_after_commit(event)\n    }}");
    let _ = writeln!(out, "    pub fn run_save_and_commit<F>(&mut self, ctx: ValidationContext, persist: F) -> Result<(), LifecycleError> where F: FnOnce(&mut Self) -> Result<(), String> {{\n        let ev = match ctx {{ ValidationContext::Create => \"create\", ValidationContext::Update => \"update\", ValidationContext::Any => if self.persisted {{ \"update\" }} else {{ \"create\" }} }};\n        match self.run_save_lifecycle(ctx, persist) {{\n            Ok(()) => self.commit_and_run_after_commit(ev),\n            Err(err @ LifecycleError::Invalid(_)) => Err(err),\n            Err(err) => {{ let _ = self.run_after_rollback(ev); Err(err) }}\n        }}\n    }}");
}

fn emit_destroy_runners(lowered: &[LoweredCb<'_>], out: &mut String) {
    let by = |k: CallbackKind| -> Vec<&LoweredCb<'_>> { lowered.iter().filter(|c| c.spec.kind == k).collect() };
    let (bd, ar_d, ad) = (by(CallbackKind::BeforeDestroy), by(CallbackKind::AroundDestroy), by(CallbackKind::AfterDestroy));
    let any_guarded = ar_d.iter().any(|c| c.guard.is_some());
    let _ = writeln!(out, "    pub fn run_destroy_before_persist(&mut self) -> Result<u64, LifecycleError> {{");
    if any_guarded { let _ = writeln!(out, "        let mut __ar_mask = 0u64;"); }
    for cb in &bd { emit_cb_call(cb, "        ", out); }
    let _ = emit_around_before_mask(&ar_d, 0, "        ", out);
    let mask_ret = if any_guarded { "__ar_mask" } else { "0u64" };
    let _ = writeln!(out, "        Ok({mask_ret})\n    }}");
    let am_arg = if any_guarded { "around_mask" } else { "_around_mask" };
    let _ = writeln!(out, "    pub fn run_destroy_after_persist(&mut self, {am_arg}: u64) -> Result<(), LifecycleError> {{");
    emit_around_after_mask(&ar_d, 0, "        ", out);
    for cb in &ad { emit_cb_call(cb, "        ", out); }
    let _ = writeln!(out, "        Ok(())\n    }}");
    let _ = writeln!(out, "    pub fn run_destroy_lifecycle<F>(&mut self, destroy: F) -> Result<(), LifecycleError> where F: FnOnce(&mut Self) -> Result<(), String> {{\n        let around_mask = self.run_destroy_before_persist()?;\n        destroy(self).map_err(LifecycleError::Failed)?;\n        self.run_destroy_after_persist(around_mask)\n    }}");
    let _ = writeln!(out, "    pub fn run_destroy_and_commit<F>(&mut self, destroy: F) -> Result<(), LifecycleError> where F: FnOnce(&mut Self) -> Result<(), String> {{\n        match self.run_destroy_lifecycle(destroy) {{\n            Ok(()) => self.commit_and_run_after_commit(\"destroy\"),\n            Err(err) => {{ let _ = self.run_after_rollback(\"destroy\"); Err(err) }}\n        }}\n    }}");
}

fn emit_commit_rollback_runners(lowered: &[LoweredCb<'_>], out: &mut String) {
    for (fn_name, items) in [
        ("run_after_commit", lowered.iter().filter(|c| c.spec.kind.is_post_commit()).collect::<Vec<_>>()),
        ("run_after_rollback", lowered.iter().filter(|c| c.spec.kind.is_post_rollback()).collect::<Vec<_>>()),
    ] {
        let ev_arg = if items.iter().any(|c| event_match_cond(c.spec).is_some()) { "event" } else { "_event" };
        let _ = writeln!(out, "    pub fn {fn_name}(&mut self, {ev_arg}: &'static str) -> Result<(), LifecycleError> {{");
        for cb in items {
            if let Some(cond) = event_match_cond(cb.spec) { let _ = writeln!(out, "        if {cond} {{"); emit_cb_call(cb, "            ", out); let _ = writeln!(out, "        }}"); }
            else { emit_cb_call(cb, "        ", out); }
        }
        let _ = writeln!(out, "        Ok(())\n    }}");
    }
}
