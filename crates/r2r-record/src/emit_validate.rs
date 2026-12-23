//! Codegen for Rails 8.1 ActiveRecord validations, custom validators, and uniqueness.
use crate::util::rust_str_lit;
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::ModelSpec;
use crate::model_ext::{rust_field_ident, ModelMethodSpec};
use crate::model_validation::{
    collect_model_validation_items, ComparisonOp, ComparisonTarget,
    ValidationContext, ValidationRule,
};
use crate::schema::is_sql_ident;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

pub fn sanitize_fn_suffix(name: &str) -> String {
    let suf: String = name.chars().filter_map(|c| match c { '?' => Some("_q"), '!' => Some("_b"), _ => None }).collect();
    if suf.is_empty() { name.to_string() } else { format!("{}{suf}", name.trim_end_matches(['?', '!'])) }
}

enum RubVal<'a> { Field(&'a RecordFieldSpec), Int(i64), Float(f64), Str(String), Bool(bool), Nil }

fn resolve_val<'a>(node: &ruby_prism::Node<'_>, fields: &'a [RecordFieldSpec]) -> Result<RubVal<'a>, String> {
    if let Some(p) = node.as_parentheses_node() {
        if let Some(b) = p.body().and_then(|n| n.as_statements_node()) {
            if b.body().len() == 1 { return resolve_val(&b.body().iter().next().unwrap(), fields); }
        }
    }
    if node.as_true_node().is_some() { return Ok(RubVal::Bool(true)); }
    if node.as_false_node().is_some() { return Ok(RubVal::Bool(false)); }
    if node.as_nil_node().is_some() { return Ok(RubVal::Nil); }
    if let Some(iv) = prism_util::as_i64(node) { return Ok(RubVal::Int(iv)); }
    if let Some(fv) = prism_util::as_f64(node) { return Ok(RubVal::Float(fv)); }
    if let Some(sv) = prism_util::as_symbol_or_string(node) { return Ok(RubVal::Str(sv)); }
    if let Some(call) = node.as_call_node() {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if call.arguments().is_none() && call.receiver().is_none_or(|r| r.as_self_node().is_some()) {
            let base = name.strip_suffix('?').unwrap_or(&name);
            if let Some(f) = fields.iter().find(|f| f.name == base) { return Ok(RubVal::Field(f)); }
        }
    }
    Err("unsupported operand in validation expression".to_string())
}

fn field_truthy_expr(f: &RecordFieldSpec) -> String {
    let rf = rust_field_ident(&f.name);
    match (f.ty, f.optional) {
        (ScalarType::Bool, false) => format!("self.{rf}"),
        (ScalarType::Bool, true) => format!("self.{rf}.unwrap_or(false)"),
        (ScalarType::String, false) => format!("!self.{rf}.trim().is_empty()"),
        (ScalarType::String, true) => format!("self.{rf}.as_deref().is_some_and(|_s| !_s.trim().is_empty())"),
        (_, true) => format!("self.{rf}.is_some()"),
        (ScalarType::I64 | ScalarType::I32, false) => format!("self.{rf} != 0"),
        (ScalarType::F64, false) => format!("self.{rf} != 0.0"),
    }
}

fn lower_cmp(lhs: &ruby_prism::Node<'_>, op: &str, rhs: &ruby_prism::Node<'_>, fields: &[RecordFieldSpec]) -> Result<String, String> {
    let (lv, rv) = (resolve_val(lhs, fields)?, resolve_val(rhs, fields)?);
    fn flip(o: &str) -> &str { match o { "<" => ">", "<=" => ">=", ">" => "<", ">=" => "<=", other => other } }
    match (lv, rv) {
        (RubVal::Field(f), RubVal::Nil) | (RubVal::Nil, RubVal::Field(f)) => match (f.optional, op) {
            (true, "==") => Ok(format!("self.{}.is_none()", rust_field_ident(&f.name))),
            (true, "!=") => Ok(format!("self.{}.is_some()", rust_field_ident(&f.name))),
            (false, "==") => Ok("false".to_string()),
            (false, "!=") => Ok("true".to_string()),
            _ => Err("cannot order-compare against nil".to_string()),
        },
        (RubVal::Field(f), RubVal::Str(s)) => lower_field_str_cmp(f, op, &s),
        (RubVal::Str(s), RubVal::Field(f)) => lower_field_str_cmp(f, flip(op), &s),
        (RubVal::Field(f), RubVal::Int(n)) => lower_field_num_cmp(f, op, n as f64, Some(n)),
        (RubVal::Int(n), RubVal::Field(f)) => lower_field_num_cmp(f, flip(op), n as f64, Some(n)),
        (RubVal::Field(f), RubVal::Float(v)) => lower_field_num_cmp(f, op, v, None),
        (RubVal::Float(v), RubVal::Field(f)) => lower_field_num_cmp(f, flip(op), v, None),
        (RubVal::Field(f), RubVal::Bool(b)) | (RubVal::Bool(b), RubVal::Field(f)) if f.ty == ScalarType::Bool && matches!(op, "==" | "!=") => {
            let rf = rust_field_ident(&f.name);
            Ok(if f.optional { format!("self.{rf} {op} Some({b})") } else { format!("self.{rf} {op} {b}") })
        }
        (RubVal::Field(a), RubVal::Field(b)) => lower_field_field_cmp(a, op, b),
        _ => Err("unsupported comparison in validation predicate".to_string()),
    }
}

fn lower_field_str_cmp(f: &RecordFieldSpec, op: &str, s: &str) -> Result<String, String> {
    if f.ty != ScalarType::String { return Err(format!("cannot compare non-string `{}` to string", f.name)); }
    let (rf, lit) = (rust_field_ident(&f.name), rust_str_lit(s));
    Ok(if !f.optional { format!("self.{rf}.as_str() {op} {lit}") }
       else if matches!(op, "==" | "!=") { format!("self.{rf}.as_deref() {op} Some({lit})") }
       else { format!("self.{rf}.as_deref().is_some_and(|_v| _v {op} {lit})") })
}

fn lower_field_num_cmp(f: &RecordFieldSpec, op: &str, fv: f64, iv: Option<i64>) -> Result<String, String> {
    let rf = rust_field_ident(&f.name);
    match (f.ty, f.optional, iv) {
        (ScalarType::I64 | ScalarType::I32, false, Some(n)) => Ok(format!("(self.{rf} as i64) {op} {n}")),
        (ScalarType::I64 | ScalarType::I32, true, Some(n)) => Ok(format!("self.{rf}.is_some_and(|_v| (_v as i64) {op} {n})")),
        (ScalarType::I64 | ScalarType::I32, false, None) => Ok(format!("(self.{rf} as f64) {op} {fv:?}_f64")),
        (ScalarType::I64 | ScalarType::I32, true, None) => Ok(format!("self.{rf}.is_some_and(|_v| (_v as f64) {op} {fv:?}_f64)")),
        (ScalarType::F64, false, _) => Ok(format!("self.{rf} {op} {fv:?}_f64")),
        (ScalarType::F64, true, _) => Ok(format!("self.{rf}.is_some_and(|_v| _v {op} {fv:?}_f64)")),
        (ScalarType::String, false, _) => Ok(format!("self.{rf}.trim().parse::<f64>().is_ok_and(|_v| _v.is_finite() && _v {op} {fv:?}_f64)")),
        (ScalarType::String, true, _) => Ok(format!("self.{rf}.as_deref().and_then(|_s| _s.trim().parse::<f64>().ok()).is_some_and(|_v| _v.is_finite() && _v {op} {fv:?}_f64)")),
        _ => Err(format!("cannot compare `{}` numerically", f.name)),
    }
}

fn lower_field_field_cmp(a: &RecordFieldSpec, op: &str, b: &RecordFieldSpec) -> Result<String, String> {
    let (ra, rb) = (rust_field_ident(&a.name), rust_field_ident(&b.name));
    let side = |f: &RecordFieldSpec, r: &str, v: &str| match (f.ty, f.optional) {
        (ScalarType::String, false) => Ok(format!("self.{r}.as_str()")),
        (ScalarType::String, true) => Ok(format!("{v}.as_str()")),
        (ScalarType::I32 | ScalarType::I64, false) => Ok(format!("(self.{r} as i64)")),
        (ScalarType::I32 | ScalarType::I64, true) => Ok(format!("({v} as i64)")),
        (ScalarType::F64, false) => Ok(format!("self.{r}")),
        (ScalarType::F64, true) => Ok(v.to_string()),
        _ => Err("unsupported field comparison".to_string()),
    };
    let (lhs, rhs) = (side(a, &ra, "_va")?, side(b, &rb, "_vb")?);
    let compat = matches!((a.ty, b.ty), (ScalarType::String, ScalarType::String) | (ScalarType::I32 | ScalarType::I64, ScalarType::I32 | ScalarType::I64) | (ScalarType::F64, ScalarType::F64));
    if !compat { return Err(format!("incompatible field comparison `{}` vs `{}`", a.name, b.name)); }
    let cond = if matches!((a.ty, b.ty), (ScalarType::String, ScalarType::String)) && matches!(op, "<" | "<=" | ">" | ">=") {
        format!("match ({lhs}.trim().parse::<f64>(), {rhs}.trim().parse::<f64>()) {{ (Ok(_la), Ok(_rb)) if _la.is_finite() && _rb.is_finite() => _la {op} _rb, _ => {lhs} {op} {rhs} }}")
    } else { format!("{lhs} {op} {rhs}") };
    Ok(match (a.optional, b.optional) {
        (false, false) => cond,
        (true, false) => format!("self.{ra}.as_ref().is_some_and(|_va| {cond})"),
        (false, true) => format!("self.{rb}.as_ref().is_some_and(|_vb| {cond})"),
        (true, true) => format!("matches!((self.{ra}.as_ref(), self.{rb}.as_ref()), (Some(_va), Some(_vb)) if {cond})"),
    })
}

fn lower_bool_node(node: &ruby_prism::Node<'_>, fields: &[RecordFieldSpec]) -> Result<String, String> {
    if let Some(st) = node.as_statements_node() {
        let items: Vec<_> = st.body().iter().collect();
        if items.len() != 1 { return Err("predicate must be a single boolean expression".to_string()); }
        return lower_bool_node(&items[0], fields);
    }
    if let Some(p) = node.as_parentheses_node() {
        return Ok(format!("({})", lower_bool_node(&p.body().ok_or("empty parentheses")?, fields)?));
    }
    if node.as_true_node().is_some() { return Ok("true".to_string()); }
    if node.as_false_node().is_some() { return Ok("false".to_string()); }
    if let Some(a) = node.as_and_node() { return Ok(format!("({} && {})", lower_bool_node(&a.left(), fields)?, lower_bool_node(&a.right(), fields)?)); }
    if let Some(o) = node.as_or_node() { return Ok(format!("({} || {})", lower_bool_node(&o.left(), fields)?, lower_bool_node(&o.right(), fields)?)); }
    if let Some(call) = node.as_call_node() {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if name == "!" && args.is_empty() { return Ok(format!("!({})", lower_bool_node(&call.receiver().ok_or("missing `!` operand")?, fields)?)); }
        if matches!(name.as_str(), "==" | "!=" | "<" | "<=" | ">" | ">=") && args.len() == 1 {
            return lower_cmp(&call.receiver().ok_or("missing receiver")?, &name, &args[0], fields);
        }
        if args.is_empty() {
            if let Some(recv) = call.receiver().filter(|r| r.as_self_node().is_none()) {
                let Ok(RubVal::Field(f)) = resolve_val(&recv, fields) else { return Err(format!("unsupported receiver method `.{name}`")); };
                let rf = rust_field_ident(&f.name);
                return match name.as_str() {
                    "present?" => Ok(field_truthy_expr(f)),
                    "blank?" | "empty?" => Ok(format!("!({})", field_truthy_expr(f))),
                    "nil?" => Ok(if f.optional { format!("self.{rf}.is_none()") } else { "false".to_string() }),
                    "zero?" => lower_field_num_cmp(f, "==", 0.0, Some(0)),
                    "positive?" => lower_field_num_cmp(f, ">", 0.0, Some(0)),
                    "negative?" => lower_field_num_cmp(f, "<", 0.0, Some(0)),
                    _ => Err(format!("unsupported predicate method `.{name}`")),
                };
            }
            let base = name.strip_suffix('?').unwrap_or(&name);
            if let Some(f) = fields.iter().find(|f| f.name == base) { return Ok(field_truthy_expr(f)); }
        }
    }
    Err("unsupported boolean expression in validation".to_string())
}

/// Lower a simple Ruby predicate `def` body to a Rust `bool` expression.
pub fn lower_ruby_predicate_body(body_source: &str, fields: &[RecordFieldSpec]) -> Result<String, String> {
    let parsed = ruby_prism::parse(body_source.as_bytes());
    if let Some(e) = parsed.errors().next() { return Err(format!("parse error: {}", String::from_utf8_lossy(e.message()))); }
    let prog = parsed.node().as_program_node().ok_or("expected program")?;
    lower_bool_node(&prog.statements().as_node(), fields)
}

fn lower_validator_stmt(node: &ruby_prism::Node<'_>, fields: &[RecordFieldSpec], ind: &str, out: &mut String) -> Result<(), String> {
    if let Some(st) = node.as_statements_node() {
        for s in st.body().iter() { lower_validator_stmt(&s, fields, ind, out)?; }
        return Ok(());
    }
    if let Some(ret) = node.as_return_node() {
        if ret.arguments().is_some() { return Err("custom validator `return` cannot return a value".to_string()); }
        let _ = writeln!(out, "{ind}return;");
        return Ok(());
    }
    if let Some(ifn) = node.as_if_node() {
        let _ = writeln!(out, "{ind}if {} {{", lower_bool_node(&ifn.predicate(), fields)?);
        if let Some(stmts) = ifn.statements() { lower_validator_stmt(&stmts.as_node(), fields, &format!("{ind}    "), out)?; }
        if let Some(sub) = ifn.subsequent() {
            let _ = writeln!(out, "{ind}}} else {{");
            if let Some(el) = sub.as_else_node() { if let Some(s) = el.statements() { lower_validator_stmt(&s.as_node(), fields, &format!("{ind}    "), out)?; } }
            else { lower_validator_stmt(&sub, fields, &format!("{ind}    "), out)?; }
        }
        let _ = writeln!(out, "{ind}}}");
        return Ok(());
    }
    if let Some(un) = node.as_unless_node() {
        let _ = writeln!(out, "{ind}if !({}) {{", lower_bool_node(&un.predicate(), fields)?);
        if let Some(stmts) = un.statements() { lower_validator_stmt(&stmts.as_node(), fields, &format!("{ind}    "), out)?; }
        if let Some(el) = un.else_clause() {
            let _ = writeln!(out, "{ind}}} else {{");
            if let Some(s) = el.statements() { lower_validator_stmt(&s.as_node(), fields, &format!("{ind}    "), out)?; }
        }
        let _ = writeln!(out, "{ind}}}");
        return Ok(());
    }
    if let Some(call) = node.as_call_node() {
        let is_errors = call.receiver().and_then(|r| r.as_call_node()).is_some_and(|rc| {
            rc.name().as_slice() == b"errors" && rc.arguments().is_none() && rc.receiver().is_none_or(|rr| rr.as_self_node().is_some())
        });
        if call.name().as_slice() == b"add" && is_errors {
            let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
            if args.len() == 2 {
                let field = prism_util::as_symbol_or_string(&args[0]).filter(|s| is_sql_ident(s)).ok_or("errors.add field must be symbol")?;
                let msg = prism_util::as_string(&args[1]).ok_or("errors.add message must be static string")?;
                let _ = writeln!(out, "{ind}errors.add({}, {});", rust_str_lit(&field), rust_str_lit(&msg));
                return Ok(());
            }
        }
    }
    Err("custom validator body supports `errors.add(:col, \"msg\")`, `if`/`unless`, and `return`".to_string())
}

/// Lower a custom validator `def` body into Rust statements appending to `errors`.
pub fn lower_custom_validator_body(body_source: &str, fields: &[RecordFieldSpec]) -> Result<String, String> {
    let parsed = ruby_prism::parse(body_source.as_bytes());
    if let Some(e) = parsed.errors().next() { return Err(format!("parse error: {}", String::from_utf8_lossy(e.message()))); }
    let prog = parsed.node().as_program_node().ok_or("expected program")?;
    let mut out = String::new();
    lower_validator_stmt(&prog.statements().as_node(), fields, "        ", &mut out)?;
    Ok(out)
}

fn cond_rust_expr(cond: &str, field_map: &BTreeMap<&str, &RecordFieldSpec>, methods: &BTreeMap<&str, &ModelMethodSpec>) -> Option<String> {
    let base = cond.strip_suffix('?').unwrap_or(cond);
    if let Some(f) = field_map.get(base) { return Some(field_truthy_expr(f)); }
    methods.contains_key(cond).then(|| format!("self.__r2r_cond_{}()", sanitize_fn_suffix(cond)))
}

pub fn build_guard(on: ValidationContext, if_cond: &Option<String>, unless_cond: &Option<String>, field_map: &BTreeMap<&str, &RecordFieldSpec>, methods: &BTreeMap<&str, &ModelMethodSpec>) -> Option<String> {
    let mut parts = Vec::new();
    match on {
        ValidationContext::Any => {}
        ValidationContext::Create => parts.push("(ctx == ValidationContext::Any || ctx == ValidationContext::Create)".to_string()),
        ValidationContext::Update => parts.push("(ctx == ValidationContext::Any || ctx == ValidationContext::Update)".to_string()),
    }
    if let Some(ref c) = if_cond { if let Some(e) = cond_rust_expr(c, field_map, methods) { parts.push(e); } }
    if let Some(ref c) = unless_cond { if let Some(e) = cond_rust_expr(c, field_map, methods) { parts.push(format!("!({e})")); } }
    if parts.is_empty() { None } else if parts.len() == 1 && parts[0].starts_with("(ctx == ") { Some(parts[0][1..parts[0].len() - 1].to_string()) } else { Some(parts.join(" && ")) }
}

fn msg_lit(rule: &ValidationRule, default_msg: &str) -> String { rust_str_lit(rule.message.as_deref().unwrap_or(default_msg)) }
fn emit_if_err(out: &mut String, ind: &str, cond: &str, col_lit: &str, rule: &ValidationRule, def_msg: &str) {
    let _ = writeln!(out, "{ind}if {cond} {{ errors.add({col_lit}, {}); }}", msg_lit(rule, def_msg));
}

fn has_non_presence_checks(rule: &ValidationRule) -> bool {
    rule.min_length.is_some() || rule.max_length.is_some() || rule.exact_length.is_some()
        || rule.inclusion.is_some() || rule.exclusion.is_some() || rule.format.is_some()
        || rule.numericality || rule.only_integer || rule.odd || rule.even
        || rule.min_i64.is_some() || rule.max_i64.is_some() || rule.gt_i64.is_some()
        || rule.lt_i64.is_some() || rule.eq_i64.is_some() || rule.ne_i64.is_some()
        || rule.min_f64.is_some() || rule.max_f64.is_some() || rule.gt_f64.is_some()
        || rule.lt_f64.is_some() || rule.eq_f64.is_some() || rule.ne_f64.is_some()
        || !rule.comparisons.is_empty()
}

/// Emit `validate`, `validate_for`, `validate_with_confirmations`,
/// `validate_uniqueness`, and helper methods on `impl <Model>`.
pub fn emit_model_validate_pure(m: &ModelSpec, fields: &[RecordFieldSpec], ir: &SqlIr, out: &mut String) {
    let field_map: BTreeMap<&str, &RecordFieldSpec> = fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let (rules, customs, methods) = collect_model_validation_items(ir, m);
    let _ = writeln!(out, "#[allow(dead_code)]\nimpl {} {{", m.rust_name());
    let mut emitted_conds = BTreeSet::new();
    for cond in rules.iter().flat_map(|r| r.if_cond.iter().chain(r.unless_cond.iter()))
        .chain(customs.iter().flat_map(|c| c.if_cond.iter().chain(c.unless_cond.iter())))
    {
        let base = cond.strip_suffix('?').unwrap_or(cond);
        if field_map.contains_key(base) || !emitted_conds.insert(cond.as_str()) { continue; }
        if let Some(mm) = methods.get(cond.as_str()) {
            if let Ok(expr) = lower_ruby_predicate_body(&mm.body_source, fields) {
                let _ = writeln!(out, "    fn __r2r_cond_{}(&self) -> bool {{ {expr} }}", sanitize_fn_suffix(cond));
            }
        }
    }
    let mut emitted_customs = BTreeSet::new();
    for cv in &customs {
        if emitted_customs.insert(cv.method.as_str()) {
            if let Some(mm) = methods.get(cv.method.as_str()) {
                if let Ok(body) = lower_custom_validator_body(&mm.body_source, fields) {
                    let _ = writeln!(out, "    fn __r2r_validate_{}(&self, errors: &mut ValidationErrors) {{\n{body}    }}", sanitize_fn_suffix(&cv.method));
                }
            }
        }
    }
    let uses_ctx = rules.iter().any(|r| r.on != ValidationContext::Any) || customs.iter().any(|c| c.on != ValidationContext::Any);
    let ctx_arg = if uses_ctx { "ctx" } else { "_ctx" };
    let _ = writeln!(out, "    pub fn validate(&self) -> Result<(), Vec<(String, String)>> {{ self.validate_for(ValidationContext::Any).map_err(|e| e.into_pairs()) }}");
    let _ = writeln!(out, "    pub fn validate_for(&self, {ctx_arg}: ValidationContext) -> Result<(), ValidationErrors> {{");
    if rules.is_empty() && customs.is_empty() {
        let _ = writeln!(out, "        Ok(())\n    }}");
    } else {
        let _ = writeln!(out, "        let mut errors = ValidationErrors::new();");
        for rule in &rules {
            if let Some(f) = field_map.get(rule.column.as_str()) {
                let guard = build_guard(rule.on, &rule.if_cond, &rule.unless_cond, &field_map, &methods);
                let ind = if guard.is_some() { "            " } else { "        " };
                if let Some(ref g) = guard { let _ = writeln!(out, "        if {g} {{"); }
                emit_validation_rule(rule, f, &field_map, ind, out);
                if guard.is_some() { let _ = writeln!(out, "        }}"); }
            }
        }
        for cv in &customs {
            if emitted_customs.contains(cv.method.as_str()) {
                let guard = build_guard(cv.on, &cv.if_cond, &cv.unless_cond, &field_map, &methods);
                let fn_s = sanitize_fn_suffix(&cv.method);
                if let Some(ref g) = guard { let _ = writeln!(out, "        if {g} {{ self.__r2r_validate_{fn_s}(&mut errors); }}"); }
                else { let _ = writeln!(out, "        self.__r2r_validate_{fn_s}(&mut errors);"); }
            }
        }
        let _ = writeln!(out, "        if errors.is_empty() {{ Ok(()) }} else {{ Err(errors) }}\n    }}");
    }
    let _ = writeln!(out, "    pub fn validate_errors(&self) -> ValidationErrors {{ self.validate_for(ValidationContext::Any).err().unwrap_or_default() }}");
    let _ = writeln!(out, "    pub fn is_valid(&self) -> bool {{ self.validate_for(ValidationContext::Any).is_ok() }}");
    let _ = writeln!(out, "    pub fn is_invalid(&self) -> bool {{ !self.is_valid() }}");
    emit_confirmations_fn(&rules, &field_map, &methods, out);

    let _ = writeln!(out, "}}\n");
}

fn emit_confirmations_fn(rules: &[&ValidationRule], field_map: &BTreeMap<&str, &RecordFieldSpec>, methods: &BTreeMap<&str, &ModelMethodSpec>, out: &mut String) {
    let confs: Vec<&ValidationRule> = rules.iter().copied().filter(|r| r.confirmation).collect();
    if confs.is_empty() {
        let _ = writeln!(out, "    pub fn validate_with_confirmations(&self, ctx: ValidationContext, _confirmations: &[(&str, &str)]) -> Result<(), ValidationErrors> {{ self.validate_for(ctx) }}");
        return;
    }
    let _ = writeln!(out, "    pub fn validate_with_confirmations(&self, ctx: ValidationContext, confirmations: &[(&str, &str)]) -> Result<(), ValidationErrors> {{");
    let _ = writeln!(out, "        let mut errors = match self.validate_for(ctx) {{ Ok(()) => ValidationErrors::new(), Err(e) => e }};");
    for rule in confs {
        if let Some(f) = field_map.get(rule.column.as_str()) {
            let (rf, col_lit, conf_col) = (rust_field_ident(&f.name), rust_str_lit(&f.name), rust_str_lit(&format!("{}_confirmation", f.name)));
            let guard = build_guard(rule.on, &rule.if_cond, &rule.unless_cond, field_map, methods);
            let ind = if guard.is_some() { "            " } else { "        " };
            if let Some(ref g) = guard { let _ = writeln!(out, "        if {g} {{"); }
            let neq = match (f.ty, f.optional) {
                (ScalarType::String, false) => format!("self.{rf} != *_conf"),
                (ScalarType::String, true) => format!("self.{rf}.as_deref() != Some(*_conf)"),
                (_, true) => format!("self.{rf}.map(|_v| _v.to_string()).as_deref() != Some(*_conf)"),
                (_, false) => format!("self.{rf}.to_string() != *_conf"),
            };
            let _ = writeln!(out, "{ind}if let Some((_, _conf)) = confirmations.iter().find(|(k, _)| *k == {col_lit}) {{");
            emit_if_err(out, &format!("{ind}    "), &neq, &conf_col, rule, &format!("doesn't match {}", f.name));
            let _ = writeln!(out, "{ind}}}");
            if guard.is_some() { let _ = writeln!(out, "        }}"); }
        }
    }
    let _ = writeln!(out, "        if errors.is_empty() {{ Ok(()) }} else {{ Err(errors) }}\n    }}");
}

fn emit_validation_rule(rule: &ValidationRule, f: &RecordFieldSpec, field_map: &BTreeMap<&str, &RecordFieldSpec>, ind: &str, out: &mut String) {
    let (rf, col_lit) = (rust_field_ident(&f.name), rust_str_lit(&f.name));
    if rule.presence {
        let cond = match (f.ty, f.optional) {
            (ScalarType::String, false) => format!("self.{rf}.trim().is_empty()"),
            (ScalarType::String, true) => format!("self.{rf}.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true)"),
            (_, true) => format!("self.{rf}.is_none()"),
            _ => String::new(),
        };
        if !cond.is_empty() { emit_if_err(out, ind, &cond, &col_lit, rule, "can't be blank"); }
    }
    if rule.acceptance {
        let cond = match (f.ty, f.optional) {
            (ScalarType::Bool, false) => Some(format!("!self.{rf}")),
            (ScalarType::Bool, true) if rule.allow_nil || rule.allow_blank => Some(format!("self.{rf} == Some(false)")),
            (ScalarType::Bool, true) => Some(format!("self.{rf} != Some(true)")),
            (ScalarType::String, false) if rule.allow_blank => Some(format!("!self.{rf}.trim().is_empty() && !matches!(self.{rf}.trim().to_ascii_lowercase().as_str(), \"1\" | \"true\" | \"yes\" | \"on\")")),
            (ScalarType::String, false) => Some(format!("!matches!(self.{rf}.trim().to_ascii_lowercase().as_str(), \"1\" | \"true\" | \"yes\" | \"on\")")),
            (ScalarType::String, true) if rule.allow_nil || rule.allow_blank => Some(format!("self.{rf}.as_deref().is_some_and(|s| !s.trim().is_empty() && !matches!(s.trim().to_ascii_lowercase().as_str(), \"1\" | \"true\" | \"yes\" | \"on\"))")),
            (ScalarType::String, true) => Some(format!("!self.{rf}.as_deref().is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), \"1\" | \"true\" | \"yes\" | \"on\"))")),
            _ => None,
        };
        if let Some(c) = cond { emit_if_err(out, ind, &c, &col_lit, rule, "must be accepted"); }
    }
    if !has_non_presence_checks(rule) { return; }
    match (f.ty, f.optional) {
        (ScalarType::String, false) if rule.allow_blank => {
            let _ = writeln!(out, "{ind}if !self.{rf}.trim().is_empty() {{");
            emit_str_checks(rule, f, field_map, &format!("self.{rf}.as_str()"), &col_lit, &format!("{ind}    "), out);
            let _ = writeln!(out, "{ind}}}");
        }
        (ScalarType::String, false) => emit_str_checks(rule, f, field_map, &format!("self.{rf}.as_str()"), &col_lit, ind, out),
        (ScalarType::String, true) => {
            let _ = writeln!(out, "{ind}if let Some(ref _v) = self.{rf} {{");
            let inner = if rule.allow_blank { let _ = writeln!(out, "{ind}    if !_v.trim().is_empty() {{"); format!("{ind}        ") } else { format!("{ind}    ") };
            emit_str_checks(rule, f, field_map, "_v.as_str()", &col_lit, &inner, out);
            if rule.allow_blank { let _ = writeln!(out, "{ind}    }}"); }
            let _ = writeln!(out, "{ind}}}");
        }
        (ScalarType::I64 | ScalarType::I32, false) => emit_int_checks(rule, f, field_map, &format!("(self.{rf} as i64)"), &col_lit, ind, out),
        (ScalarType::I64 | ScalarType::I32, true) => { let _ = writeln!(out, "{ind}if let Some(_v) = self.{rf} {{"); emit_int_checks(rule, f, field_map, "(_v as i64)", &col_lit, &format!("{ind}    "), out); let _ = writeln!(out, "{ind}}}"); }
        (ScalarType::F64, false) => emit_f64_checks(rule, f, field_map, &format!("self.{rf}"), &col_lit, ind, out),
        (ScalarType::F64, true) => { let _ = writeln!(out, "{ind}if let Some(_v) = self.{rf} {{"); emit_f64_checks(rule, f, field_map, "_v", &col_lit, &format!("{ind}    "), out); let _ = writeln!(out, "{ind}}}"); }
        (ScalarType::Bool, _) => {}
    }
}

fn emit_str_checks(rule: &ValidationRule, f: &RecordFieldSpec, field_map: &BTreeMap<&str, &RecordFieldSpec>, expr: &str, col_lit: &str, ind: &str, out: &mut String) {
    if let Some(ex) = rule.exact_length { emit_if_err(out, ind, &format!("{expr}.chars().count() != {ex}"), col_lit, rule, &format!("is the wrong length (should be {ex} characters)")); }
    if let Some(lo) = rule.min_length { emit_if_err(out, ind, &format!("{expr}.chars().count() < {lo}"), col_lit, rule, &format!("is too short (minimum is {lo} characters)")); }
    if let Some(hi) = rule.max_length { emit_if_err(out, ind, &format!("{expr}.chars().count() > {hi}"), col_lit, rule, &format!("is too long (maximum is {hi} characters)")); }
    if let Some(ref a) = rule.inclusion { emit_if_err(out, ind, &format!("![{}].contains(&{expr})", a.iter().map(|s| rust_str_lit(s)).collect::<Vec<_>>().join(", ")), col_lit, rule, "is not included in the list"); }
    if let Some(ref d) = rule.exclusion { emit_if_err(out, ind, &format!("[{}].contains(&{expr})", d.iter().map(|s| rust_str_lit(s)).collect::<Vec<_>>().join(", ")), col_lit, rule, "is reserved"); }
    if let Some(ref pat) = rule.format { emit_if_err(out, ind, &format!("!db_match_format({expr}, {})", rust_str_lit(pat)), col_lit, rule, "is invalid"); }
    if rule.numericality || rule.only_integer || rule.odd || rule.even || rule.min_f64.is_some() || rule.max_f64.is_some() || rule.gt_f64.is_some() || rule.lt_f64.is_some() || rule.eq_f64.is_some() || rule.ne_f64.is_some() {
        if rule.only_integer {
            let _ = writeln!(out, "{ind}match {expr}.trim().parse::<i64>() {{\n{ind}    Ok(_num) => {{");
            emit_int_bounds_only(rule, "_num", col_lit, &format!("{ind}        "), out);
            let _ = writeln!(out, "{ind}    }}\n{ind}    Err(_) => errors.add({col_lit}, {}),\n{ind}}}", msg_lit(rule, "must be an integer"));
        } else {
            let _ = writeln!(out, "{ind}match {expr}.trim().parse::<f64>() {{\n{ind}    Ok(_num) if _num.is_finite() => {{");
            emit_f64_bounds_only(rule, "_num", col_lit, &format!("{ind}        "), out);
            let _ = writeln!(out, "{ind}    }}\n{ind}    _ => errors.add({col_lit}, {}),\n{ind}}}", msg_lit(rule, "is not a number"));
        }
    }
    emit_comparisons(rule, f, field_map, expr, col_lit, ind, out);
}

fn emit_int_bounds_only(rule: &ValidationRule, expr: &str, col_lit: &str, ind: &str, out: &mut String) {
    for (val, fail_op, desc_op) in [(rule.min_i64, "<", ">="), (rule.max_i64, ">", "<="), (rule.gt_i64, "<=", ">"), (rule.lt_i64, ">=", "<"), (rule.eq_i64, "!=", "=="), (rule.ne_i64, "==", "!=")] {
        if let Some(v) = val { emit_if_err(out, ind, &format!("{expr} {fail_op} {v}"), col_lit, rule, &format!("must be {desc_op} {v}")); }
    }
    if rule.odd { emit_if_err(out, ind, &format!("({expr}) % 2 == 0"), col_lit, rule, "must be odd"); }
    if rule.even { emit_if_err(out, ind, &format!("({expr}) % 2 != 0"), col_lit, rule, "must be even"); }
}

fn emit_int_checks(rule: &ValidationRule, f: &RecordFieldSpec, field_map: &BTreeMap<&str, &RecordFieldSpec>, expr: &str, col_lit: &str, ind: &str, out: &mut String) {
    emit_int_bounds_only(rule, expr, col_lit, ind, out);
    emit_comparisons(rule, f, field_map, expr, col_lit, ind, out);
}

fn emit_f64_bounds_only(rule: &ValidationRule, expr: &str, col_lit: &str, ind: &str, out: &mut String) {
    if rule.numericality { emit_if_err(out, ind, &format!("!{expr}.is_finite()"), col_lit, rule, "is not a number"); }
    if rule.only_integer { emit_if_err(out, ind, &format!("{expr}.fract() != 0.0"), col_lit, rule, "must be an integer"); }
    for (val, fail_op, desc_op) in [(rule.min_f64, "<", ">="), (rule.max_f64, ">", "<="), (rule.gt_f64, "<=", ">"), (rule.lt_f64, ">=", "<"), (rule.eq_f64, "!=", "=="), (rule.ne_f64, "==", "!=")] {
        if let Some(v) = val { emit_if_err(out, ind, &format!("{expr} {fail_op} {v:?}_f64"), col_lit, rule, &format!("must be {desc_op} {v}")); }
    }
    if rule.odd { emit_if_err(out, ind, &format!("{expr}.fract() != 0.0 || ({expr} % 2.0) == 0.0"), col_lit, rule, "must be odd"); }
    if rule.even { emit_if_err(out, ind, &format!("{expr}.fract() != 0.0 || ({expr} % 2.0) != 0.0"), col_lit, rule, "must be even"); }
}

fn emit_f64_checks(rule: &ValidationRule, f: &RecordFieldSpec, field_map: &BTreeMap<&str, &RecordFieldSpec>, expr: &str, col_lit: &str, ind: &str, out: &mut String) {
    emit_f64_bounds_only(rule, expr, col_lit, ind, out);
    emit_comparisons(rule, f, field_map, expr, col_lit, ind, out);
}

fn cmp_op_parts(op: ComparisonOp) -> (&'static str, &'static str) {
    match op {
        ComparisonOp::GreaterThan => (">", "greater than"), ComparisonOp::GreaterThanOrEqualTo => (">=", "greater than or equal to"),
        ComparisonOp::LessThan => ("<", "less than"), ComparisonOp::LessThanOrEqualTo => ("<=", "less than or equal to"),
        ComparisonOp::EqualTo => ("==", "equal to"), ComparisonOp::OtherThan => ("!=", "other than"),
    }
}

fn emit_comparisons(rule: &ValidationRule, f: &RecordFieldSpec, field_map: &BTreeMap<&str, &RecordFieldSpec>, expr: &str, col_lit: &str, ind: &str, out: &mut String) {
    for cmp in &rule.comparisons {
        let (ok_op, label) = cmp_op_parts(cmp.op);
        match &cmp.target {
            ComparisonTarget::Int(n) => {
                let fail = if f.ty == ScalarType::String {
                    format!("!{expr}.trim().parse::<f64>().is_ok_and(|_lv| _lv.is_finite() && _lv {ok_op} {n}.0_f64)")
                } else if f.ty == ScalarType::F64 {
                    format!("!({expr} {ok_op} {n}.0_f64)")
                } else {
                    format!("!({expr} {ok_op} {n})")
                };
                emit_if_err(out, ind, &fail, col_lit, rule, &format!("must be {label} {n}"));
            }
            ComparisonTarget::Float(v) => {
                let fail = if f.ty == ScalarType::String {
                    format!("!{expr}.trim().parse::<f64>().is_ok_and(|_lv| _lv.is_finite() && _lv {ok_op} {v:?}_f64)")
                } else if matches!(f.ty, ScalarType::I32 | ScalarType::I64) {
                    format!("!(({expr} as f64) {ok_op} {v:?}_f64)")
                } else {
                    format!("!({expr} {ok_op} {v:?}_f64)")
                };
                emit_if_err(out, ind, &fail, col_lit, rule, &format!("must be {label} {v}"));
            }
            ComparisonTarget::Str(s) => {
                if f.ty == ScalarType::String {
                    emit_if_err(out, ind, &format!("!({expr} {ok_op} {})", rust_str_lit(s)), col_lit, rule, &format!("must be {label} {s}"));
                } else if let Ok(v) = s.trim().parse::<f64>() {
                    if v.is_finite() {
                        let lhs = if matches!(f.ty, ScalarType::I32 | ScalarType::I64) { format!("({expr} as f64)") } else { expr.to_string() };
                        emit_if_err(out, ind, &format!("!({lhs} {ok_op} {v:?}_f64)"), col_lit, rule, &format!("must be {label} {s}"));
                    }
                }
            }
            ComparisonTarget::Column(tcol) => {
                let Some(tf) = field_map.get(tcol.as_str()) else { continue };
                let trf = rust_field_ident(&tf.name);
                let rhs = match (tf.ty, tf.optional) {
                    (ScalarType::String, false) => format!("self.{trf}.as_str()"),
                    (ScalarType::String, true) => "_tv.as_str()".to_string(),
                    (ScalarType::I32 | ScalarType::I64, false) if matches!(f.ty, ScalarType::F64 | ScalarType::String) => format!("(self.{trf} as f64)"),
                    (ScalarType::I32 | ScalarType::I64, true) if matches!(f.ty, ScalarType::F64 | ScalarType::String) => "(*_tv as f64)".to_string(),
                    (ScalarType::I32 | ScalarType::I64, false) => format!("(self.{trf} as i64)"),
                    (ScalarType::I32 | ScalarType::I64, true) => "(*_tv as i64)".to_string(),
                    (ScalarType::F64, false) => format!("self.{trf}"),
                    (ScalarType::F64, true) => "*_tv".to_string(),
                    _ => continue,
                };
                let ok_expr = match (f.ty, tf.ty) {
                    (ScalarType::String, ScalarType::String) => format!("match ({expr}.trim().parse::<f64>(), {rhs}.trim().parse::<f64>()) {{ (Ok(_la), Ok(_rb)) if _la.is_finite() && _rb.is_finite() => _la {ok_op} _rb, _ => {expr} {ok_op} {rhs} }}"),
                    (ScalarType::String, ScalarType::I32 | ScalarType::I64 | ScalarType::F64) => format!("{expr}.trim().parse::<f64>().is_ok_and(|_la| _la.is_finite() && _la {ok_op} {rhs})"),
                    (ScalarType::I32 | ScalarType::I64 | ScalarType::F64, ScalarType::String) => format!("{rhs}.trim().parse::<f64>().is_ok_and(|_rb| _rb.is_finite() && ({expr} as f64) {ok_op} _rb)"),
                    _ => {
                        let lhs = if tf.ty == ScalarType::F64 && matches!(f.ty, ScalarType::I32 | ScalarType::I64) { format!("({expr} as f64)") } else { expr.to_string() };
                        format!("{lhs} {ok_op} {rhs}")
                    }
                };
                if tf.optional {
                    let _ = writeln!(out, "{ind}if let Some(ref _tv) = self.{trf} {{");
                    emit_if_err(out, &format!("{ind}    "), &format!("!({ok_expr})"), col_lit, rule, &format!("must be {label} {tcol}"));
                    let _ = writeln!(out, "{ind}}}");
                } else {
                    emit_if_err(out, ind, &format!("!({ok_expr})"), col_lit, rule, &format!("must be {label} {tcol}"));
                }
            }
        }
    }
}

