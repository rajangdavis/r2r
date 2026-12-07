#[path = "expr_calls.rs"]
mod expr_calls;

use crate::bindings::{BindingSpec, BindingTy};
use crate::emit::sanitize_ident;
use crate::emit::state::default_value_rust;
use crate::ir::{RecordSpec, UiIr};
use r2r_core::body::rust_string_literal;
use r2r_core::emit_util::escape_format_literal;
use r2r_core::prism_util::{as_f64, as_i64, as_string, as_symbol, as_symbol_or_string};
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Simplified static type used while lowering GPUI DSL expressions to Rust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprTy { I64, I32, F64, Bool, String, Record(String), StringList, Unit, Unknown }

impl ExprTy {
    pub fn from_type(ty: &Type) -> Self {
        match ty {
            Type::Scalar(ScalarType::I64) => Self::I64,
            Type::Scalar(ScalarType::I32) => Self::I32,
            Type::Scalar(ScalarType::F64) => Self::F64,
            Type::Scalar(ScalarType::Bool) => Self::Bool,
            Type::Scalar(ScalarType::String) => Self::String,
            Type::Struct(n) => Self::Record(n.clone()),
            Type::List(i) if matches!(i.as_ref(), Type::Scalar(ScalarType::String)) => Self::StringList,
            Type::Unit | Type::Nil => Self::Unit,
            _ => Self::Unknown,
        }
    }
    pub fn from_binding(ty: BindingTy) -> Self { Self::from_type(&ty.to_core_type()) }
    pub fn is_copy(&self) -> bool { matches!(self, Self::I64 | Self::I32 | Self::F64 | Self::Bool | Self::Unit) }
}

/// Configuration for lowering a Ruby* snippet in a specific GPUI context.
pub struct ExprEnv<'a> {
    pub ir: &'a UiIr,
    pub state_var: &'a str,
    pub comp_states: &'a [crate::ir::ComponentPropSpec],
    pub track_dirty: bool,
    pub allow_effects: bool,
    pub law_mode: bool,
    pub law_name: Option<&'a str>,
}

/// Lower a statement block (action/init/helper body) into indented Rust lines.
pub fn compile_stmts(env: &ExprEnv<'_>, src: &str, params: &[(String, Type)], indent: usize) -> String {
    compile_block_impl(env, src, params, indent, false)
}

/// Lower a law body: emits statements, and if the final node is a boolean predicate, asserts it.
pub fn compile_law_body(env: &ExprEnv<'_>, src: &str, params: &[(String, Type)], indent: usize) -> String {
    compile_block_impl(env, src, params, indent, true)
}

fn compile_block_impl(env: &ExprEnv<'_>, src: &str, params: &[(String, Type)], indent: usize, assert_last: bool) -> String {
    let trimmed = src.trim();
    if trimmed.is_empty() { return String::new(); }
    let parsed = ruby_prism::parse(trimmed.as_bytes());
    let Some(prog) = parsed.node().as_program_node() else { return String::new() };
    let stmts: Vec<ruby_prism::Node<'_>> = prog.statements().body().iter().collect();
    let mut c = Compiler::new(env, params, &prog.statements());
    let (mut out, last_idx) = (String::new(), stmts.len().saturating_sub(1));
    for (idx, stmt) in stmts.iter().enumerate() {
        if assert_last && idx == last_idx && c.is_final_predicate(stmt) {
            let pad = "    ".repeat(indent);
            let _ = writeln!(out, "{pad}assert!({}, \"law '{}' predicate failed\");", c.lower_expr(stmt).0, env.law_name.unwrap_or("law"));
        } else { c.emit_stmt(&mut out, stmt, indent); }
    }
    out
}

/// Lower a derive/expression body into a single Rust expression string.
pub fn compile_expr(env: &ExprEnv<'_>, src: &str, expected: Option<&Type>, params: &[(String, Type)]) -> String {
    let fallback = || expected.map_or_else(|| "()".into(), |t| default_value_rust(t, None));
    let trimmed = src.trim();
    if trimmed.is_empty() { return fallback(); }
    let parsed = ruby_prism::parse(trimmed.as_bytes());
    let Some(prog) = parsed.node().as_program_node() else { return fallback() };
    let stmts: Vec<ruby_prism::Node<'_>> = prog.statements().body().iter().collect();
    if stmts.is_empty() { return fallback(); }
    let mut c = Compiler::new(env, params, &prog.statements());
    let want = expected.map(ExprTy::from_type);
    if stmts.len() == 1 {
        let (code, ty) = c.lower_expr(&stmts[0]);
        return strip_outer_parens(&want.as_ref().map_or(code.clone(), |wt| coerce_expr(code, &ty, wt))).to_string();
    }
    let mut out = String::from("{\n");
    for s in &stmts[..stmts.len() - 1] { c.emit_stmt(&mut out, s, 1); }
    let (lc, lt) = c.lower_expr(&stmts[stmts.len() - 1]);
    let _ = writeln!(out, "    {}\n}}", want.as_ref().map_or(lc.clone(), |wt| coerce_expr(lc, &lt, wt)));
    out
}

/// Coerce a lowered Rust expression between known scalar types when needed.
pub fn coerce_expr(code: String, from: &ExprTy, to: &ExprTy) -> String {
    if from == to || matches!(to, ExprTy::Unknown | ExprTy::Unit) { return code; }
    match (from, to) {
        (ExprTy::I64, ExprTy::I32) => format!("(({code}) as i32)"),
        (ExprTy::I32, ExprTy::I64) => format!("(({code}) as i64)"),
        (ExprTy::I64 | ExprTy::I32, ExprTy::F64) => format!("(({code}) as f64)"),
        (ExprTy::F64, ExprTy::I64) => format!("(({code}) as i64)"),
        (ExprTy::F64, ExprTy::I32) => format!("(({code}) as i32)"),
        _ => code,
    }
}

pub(super) struct Compiler<'a> {
    pub(super) env: &'a ExprEnv<'a>,
    pub(super) locals: BTreeMap<String, ExprTy>,
    pub(super) declared: BTreeSet<String>,
    pub(super) mut_locals: BTreeSet<String>,
    pub(super) ref_locals: BTreeSet<String>,
    pub(super) records: BTreeMap<&'a str, &'a RecordSpec>,
    pub(super) server_specs: Vec<BindingSpec>,
}

impl<'a> Compiler<'a> {
    fn new(env: &'a ExprEnv<'a>, params: &[(String, Type)], root: &ruby_prism::StatementsNode<'_>) -> Self {
        let (mut locals, mut declared) = (BTreeMap::new(), BTreeSet::new());
        for (n, t) in params { locals.insert(n.clone(), ExprTy::from_type(t)); declared.insert(n.clone()); }
        let (mut counts, mut mut_locals) = (BTreeMap::new(), BTreeSet::new());
        scan_local_writes(&root.as_node(), &mut counts, &mut mut_locals);
        for (name, cnt) in counts { if cnt > 1 || declared.contains(&name) { mut_locals.insert(name); } }
        let records = env.ir.records.iter().map(|r| (r.name.as_str(), r)).collect();
        let server_specs = env.ir.servers.iter().enumerate().map(|(i, s)| s.to_binding_spec(i)).collect();
        Self { env, locals, declared, mut_locals, ref_locals: BTreeSet::new(), records, server_specs }
    }

    pub(super) fn slice(&self, loc: &ruby_prism::Location<'_>) -> String { String::from_utf8_lossy(loc.as_slice()).into_owned() }
    fn field_ty(&self, name: &str) -> Option<ExprTy> {
        if let Some(cs) = self.env.comp_states.iter().find(|s| s.name == name) {
            return Some(ExprTy::from_type(&cs.ty));
        }
        self.env.ir.state.fields.iter().find(|f| f.name == name).map(|f| ExprTy::from_type(&f.ty))
            .or_else(|| self.env.ir.state.derives.iter().find(|d| d.name == name).map(|d| ExprTy::from_type(&d.ty)))
    }
    pub(super) fn list_record(&self, list_name: &str) -> Option<&'a RecordSpec> {
        self.records.get(self.env.ir.state.lists.iter().find(|l| l.name == list_name)?.of.as_str()).copied()
    }
    pub(super) fn dirty_suffix(&self, slot: &str) -> String {
        if self.env.track_dirty && self.env.ir.state.slot_bit(slot).is_some() { format!(" dirty |= F_{};", sanitize_ident(slot).to_ascii_uppercase()) } else { String::new() }
    }

    fn is_final_predicate(&self, node: &ruby_prism::Node<'_>) -> bool {
        if node.as_instance_variable_write_node().is_some() || node.as_instance_variable_operator_write_node().is_some()
            || node.as_local_variable_write_node().is_some() || node.as_local_variable_operator_write_node().is_some()
            || node.as_if_node().is_some() || node.as_unless_node().is_some() || node.as_case_node().is_some() { return false; }
        if let Some(call) = node.as_call_node() {
            let name = String::from_utf8_lossy(call.name().as_slice());
            if call.receiver().is_none() && (matches!(name.as_ref(), "assert" | "assert_eq" | "send" | "dispatch" | "set_appearance" | "after")
                || self.env.ir.actions.iter().any(|a| a.name == name.as_ref())) { return false; }
            if (call.block().is_some() && matches!(name.as_ref(), "each" | "times"))
                || matches!(name.as_ref(), "<<" | "put" | "push" | "set" | "delete" | "clear" | "[]=")
                || (name.ends_with('=') && !matches!(name.as_ref(), "==" | "!=" | "<=" | ">=")) { return false; }
        }
        true
    }

    fn emit_stmt(&mut self, out: &mut String, node: &ruby_prism::Node<'_>, indent: usize) {
        let (pad, st) = ("    ".repeat(indent), self.env.state_var);
        if let Some(iv) = node.as_instance_variable_write_node() {
            let (name, (raw, ty)) = (strip_at(iv.name().as_slice()), self.lower_expr(&iv.value()));
            let (val, ds) = (self.field_ty(&name).map_or(raw.clone(), |ft| coerce_expr(raw, &ty, &ft)), self.dirty_suffix(&name));
            let val = strip_outer_parens(&val);
            if !ds.is_empty() { let _ = writeln!(out, "{pad}{{ let __v = {val}; if {st}.{name} != __v {{ {st}.{name} = __v;{ds} }} }}"); }
            else { let _ = writeln!(out, "{pad}{st}.{name} = {val};"); }
            return;
        }
        if let Some(iv) = node.as_instance_variable_operator_write_node() {
            let (name, op) = (strip_at(iv.name().as_slice()), String::from_utf8_lossy(iv.binary_operator().as_slice()).into_owned());
            let ((raw, ty), ft) = (self.lower_expr(&iv.value()), self.field_ty(&name).unwrap_or(ExprTy::Unknown));
            let val = coerce_expr(raw, &ty, &ft);
            let upd = if ft == ExprTy::String && op == "+" { format!("{st}.{name}.push_str(&({val}));") } else { format!("{st}.{name} {op}= {val};") };
            let _ = writeln!(out, "{pad}{upd}{}", self.dirty_suffix(&name));
            return;
        }
        if let Some(lv) = node.as_local_variable_write_node() {
            let (name, (val, ty)) = (String::from_utf8_lossy(lv.name().as_slice()).into_owned(), self.lower_expr(&lv.value()));
            self.locals.insert(name.clone(), ty);
            let val = strip_outer_parens(&val);
            if self.declared.insert(name.clone()) {
                let _ = writeln!(out, "{pad}{} {name} = {val};", if self.mut_locals.contains(&name) { "let mut" } else { "let" });
            } else { let _ = writeln!(out, "{pad}{name} = {val};"); }
            return;
        }
        if let Some(lv) = node.as_local_variable_operator_write_node() {
            let (name, op, val) = (String::from_utf8_lossy(lv.name().as_slice()).into_owned(), String::from_utf8_lossy(lv.binary_operator().as_slice()).into_owned(), self.lower_expr(&lv.value()).0);
            if self.locals.get(&name) == Some(&ExprTy::String) && op == "+" { let _ = writeln!(out, "{pad}{name}.push_str(&({val}));"); }
            else { let _ = writeln!(out, "{pad}{name} {op}= {val};"); }
            return;
        }
        if let Some(ifn) = node.as_if_node() { self.emit_if(out, &ifn, indent, false); return; }
        if let Some(un) = node.as_unless_node() {
            let _ = writeln!(out, "{pad}if !({}) {{", self.lower_expr(&un.predicate()).0);
            self.emit_opt_stmts(out, un.statements(), indent + 1);
            if let Some(e) = un.else_clause() { let _ = writeln!(out, "{pad}}} else {{"); self.emit_opt_stmts(out, e.statements(), indent + 1); }
            let _ = writeln!(out, "{pad}}}");
            return;
        }
        if let Some(cn) = node.as_case_node() { self.emit_case(out, &cn, indent); return; }
        if let Some(cw) = node.as_call_operator_write_node() {
            let (op, fld) = (String::from_utf8_lossy(cw.binary_operator().as_slice()).into_owned(), String::from_utf8_lossy(cw.read_name().as_slice()).into_owned());
            if self.try_emit_idx_field_write(out, cw.receiver(), &fld, Some(&op), &cw.value(), indent) { return; }
        }
        if let Some(call) = node.as_call_node() { if self.try_emit_call_stmt(out, &call, indent) { return; } }
        let (expr, ty) = self.lower_expr(node);
        if expr != "()" && ty != ExprTy::Unit { let _ = writeln!(out, "{pad}let _ = {expr};"); }
        else if !expr.is_empty() && expr != "()" { let _ = writeln!(out, "{pad}{expr};"); }
    }

    fn emit_opt_stmts(&mut self, out: &mut String, stmts: Option<ruby_prism::StatementsNode<'_>>, indent: usize) {
        if let Some(s) = stmts { for n in s.body().iter() { self.emit_stmt(out, &n, indent); } }
    }

    fn emit_if(&mut self, out: &mut String, ifn: &ruby_prism::IfNode<'_>, indent: usize, is_elsif: bool) {
        let pad = "    ".repeat(indent);
        let pred = self.lower_expr(&ifn.predicate()).0;
        let _ = writeln!(out, "{pad}{} {} {{", if is_elsif { "} else if" } else { "if" }, strip_outer_parens(&pred));
        self.emit_opt_stmts(out, ifn.statements(), indent + 1);
        if let Some(sub) = ifn.subsequent() {
            if let Some(elif) = sub.as_if_node() { self.emit_if(out, &elif, indent, true); return; }
            if let Some(els) = sub.as_else_node() { let _ = writeln!(out, "{pad}}} else {{"); self.emit_opt_stmts(out, els.statements(), indent + 1); }
        }
        let _ = writeln!(out, "{pad}}}");
    }

    fn emit_case(&mut self, out: &mut String, cn: &ruby_prism::CaseNode<'_>, indent: usize) {
        let (pad, pred) = ("    ".repeat(indent), cn.predicate().map(|p| self.lower_expr(&p).0));
        if let Some(ref pcode) = pred { let _ = writeln!(out, "{pad}let __case = {pcode};"); }
        let mut first = true;
        for wn in cn.conditions().iter().filter_map(|c| c.as_when_node()) {
            let checks: Vec<String> = wn.conditions().iter().map(|c| {
                let cv = self.lower_expr(&c).0;
                if pred.is_some() { format!("__case == ({cv})") } else { cv }
            }).collect();
            let _ = writeln!(out, "{pad}{} {} {{", if first { "if" } else { "} else if" }, checks.join(" || "));
            first = false;
            self.emit_opt_stmts(out, wn.statements(), indent + 1);
        }
        if let Some(els) = cn.else_clause() {
            if !first { let _ = writeln!(out, "{pad}}} else {{"); }
            self.emit_opt_stmts(out, els.statements(), if first { indent } else { indent + 1 });
        }
        if !first { let _ = writeln!(out, "{pad}}}"); }
    }

    pub(super) fn try_emit_idx_field_write(&mut self, out: &mut String, recv: Option<ruby_prism::Node<'_>>, field: &str, op: Option<&str>, val_node: &ruby_prism::Node<'_>, indent: usize) -> bool {
        let Some(rc) = recv.and_then(|r| r.as_call_node()).filter(|c| c.name().as_slice() == b"[]") else { return false };
        let Some(lname) = rc.receiver().and_then(|r| ivar_name(&r)) else { return false };
        let Some(knode) = rc.arguments().and_then(|a| a.arguments().iter().next()) else { return false };
        let (kcode, (raw, ty)) = (self.lower_expr(&knode).0, self.lower_expr(val_node));
        let vcode = self.list_record(&lname).and_then(|r| r.field(field)).map_or(raw.clone(), |f| coerce_expr(raw, &ty, &ExprTy::from_type(&f.ty)));
        let (st, pad, ds) = (self.env.state_var, "    ".repeat(indent), self.dirty_suffix(&lname));
        match op {
            Some(op) => { let _ = writeln!(out, "{pad}if let Some(__row) = {st}.{lname}.get_mut(&({kcode})) {{ __row.{field} {op}= {vcode};{ds} }}"); }
            None => { let _ = writeln!(out, "{pad}if let Some(__row) = {st}.{lname}.get_mut(&({kcode})) {{ let __v = {vcode}; if __row.{field} != __v {{ __row.{field} = __v;{ds} }} }}"); }
        }
        true
    }

    pub(super) fn emit_block_body(&mut self, out: &mut String, blk: &ruby_prism::BlockNode<'_>, var: String, ty: ExprTy, indent: usize) {
        let (prev, was_decl) = (self.locals.insert(var.clone(), ty), self.declared.insert(var.clone()));
        self.emit_opt_stmts(out, blk.body().and_then(|b| b.as_statements_node()), indent);
        if !was_decl { self.declared.remove(&var); }
        match prev { Some(old) => { self.locals.insert(var, old); } None => { self.locals.remove(&var); } }
    }

    pub(super) fn lower_expr(&mut self, node: &ruby_prism::Node<'_>) -> (String, ExprTy) {
        if let Some(i) = as_i64(node) { return (format!("{i}i64"), ExprTy::I64); }
        if let Some(f) = as_f64(node) { return (format!("{f:?}f64"), ExprTy::F64); }
        if node.as_true_node().is_some() { return ("true".into(), ExprTy::Bool); }
        if node.as_false_node().is_some() { return ("false".into(), ExprTy::Bool); }
        if node.as_nil_node().is_some() { return ("()".into(), ExprTy::Unit); }
        if let Some(s) = as_string(node).or_else(|| as_symbol(node)) { return (format!("String::from({})", rust_string_literal(&s)), ExprTy::String); }
        if let Some(interp) = node.as_interpolated_string_node() { return self.lower_interp(&interp); }
        if let Some(arr) = node.as_array_node() {
            let items: Vec<(String, ExprTy)> = arr.elements().iter().map(|e| self.lower_expr(&e)).collect();
            let all_str = items.iter().all(|(_, t)| *t == ExprTy::String);
            let code = format!("vec![{}]", items.into_iter().map(|(c, _)| c).collect::<Vec<_>>().join(", "));
            return (code, if all_str { ExprTy::StringList } else { ExprTy::Unknown });
        }
        if let Some(p) = node.as_parentheses_node() {
            return p.body().and_then(|b| b.as_statements_node()).and_then(|s| s.body().iter().next())
                .map_or_else(|| ("()".into(), ExprTy::Unit), |n| { let (c, t) = self.lower_expr(&n); (format!("({c})"), t) });
        }
        if let Some(iv) = node.as_instance_variable_read_node() {
            let name = strip_at(iv.name().as_slice());
            let (ty, st) = (self.field_ty(&name).unwrap_or(ExprTy::Unknown), self.env.state_var);
            return (if ty.is_copy() { format!("{st}.{name}") } else { format!("{st}.{name}.clone()") }, ty);
        }
        if let Some(lv) = node.as_local_variable_read_node() {
            let name = String::from_utf8_lossy(lv.name().as_slice()).into_owned();
            let ty = self.locals.get(&name).cloned().unwrap_or(ExprTy::Unknown);
            return (if ty.is_copy() || self.ref_locals.contains(&name) { name } else { format!("{name}.clone()") }, ty);
        }
        if let Some(a) = node.as_and_node() { return (format!("({} && {})", self.lower_expr(&a.left()).0, self.lower_expr(&a.right()).0), ExprTy::Bool); }
        if let Some(o) = node.as_or_node() { return (format!("({} || {})", self.lower_expr(&o.left()).0, self.lower_expr(&o.right()).0), ExprTy::Bool); }
        if let Some(ifn) = node.as_if_node() { return self.lower_cond_expr(&ifn.predicate(), ifn.statements(), ifn.subsequent(), false); }
        if let Some(un) = node.as_unless_node() { return self.lower_cond_expr(&un.predicate(), un.statements(), un.else_clause().map(|e| e.as_node()), true); }
        if let Some(call) = node.as_call_node() { return self.lower_call_expr(&call); }
        (format!("{{ /* unsupported: {} */ () }}", self.slice(&node.location()).replace("*/", "* /")), ExprTy::Unit)
    }

    fn lower_cond_expr(&mut self, pred: &ruby_prism::Node<'_>, then_s: Option<ruby_prism::StatementsNode<'_>>, else_n: Option<ruby_prism::Node<'_>>, negate: bool) -> (String, ExprTy) {
        let raw_cond = self.lower_expr(pred).0;
        let cond = strip_outer_parens(&raw_cond).to_string();
        let (tc, tt) = then_s.and_then(|s| s.body().iter().last()).map_or_else(|| ("()".into(), ExprTy::Unit), |n| self.lower_expr(&n));
        let ec = else_n.map_or_else(|| "()".into(), |sub| {
            if let Some(els) = sub.as_else_node() { els.statements().and_then(|s| s.body().iter().last()).map_or_else(|| "()".into(), |n| self.lower_expr(&n).0) }
            else { self.lower_expr(&sub).0 }
        });
        (format!("(if {} {{ {tc} }} else {{ {ec} }})", if negate { format!("!({cond})") } else { cond }), tt)
    }

    fn lower_interp(&mut self, interp: &ruby_prism::InterpolatedStringNode<'_>) -> (String, ExprTy) {
        let (mut fmt, mut args) = (String::new(), Vec::new());
        for part in interp.parts().iter() {
            if let Some(s) = as_string(&part) { fmt.push_str(&escape_format_literal(&s)); }
            else if let Some(emb) = part.as_embedded_statements_node() {
                if let Some(last) = emb.statements().and_then(|st| st.body().iter().last()) { fmt.push_str("{}"); args.push(self.lower_expr(&last).0); }
            } else if let Some(ev) = part.as_embedded_variable_node() { fmt.push_str("{}"); args.push(self.lower_expr(&ev.variable()).0); }
        }
        if args.is_empty() { (format!("String::from({})", rust_string_literal(&fmt)), ExprTy::String) }
        else { (format!("format!({}, {})", rust_string_literal(&fmt), args.join(", ")), ExprTy::String) }
    }
}

pub(super) fn strip_at(raw: &[u8]) -> String { let s = String::from_utf8_lossy(raw); s.strip_prefix('@').unwrap_or(&s).to_string() }
pub(super) fn ivar_name(node: &ruby_prism::Node<'_>) -> Option<String> { node.as_instance_variable_read_node().map(|iv| strip_at(iv.name().as_slice())) }
pub(super) fn as_range_node<'a>(node: &ruby_prism::Node<'a>) -> Option<ruby_prism::RangeNode<'a>> {
    if let Some(r) = node.as_range_node() { return Some(r); }
    node.as_parentheses_node()?.body()?.as_statements_node()?.body().iter().next()?.as_range_node()
}
pub(super) fn call_args<'a>(call: &ruby_prism::CallNode<'a>) -> Vec<ruby_prism::Node<'a>> { call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default() }
pub(super) fn split_pos_kw<'a>(args: &[ruby_prism::Node<'a>]) -> (Vec<usize>, BTreeMap<String, ruby_prism::Node<'a>>) {
    let (mut pos, mut kw) = (Vec::new(), BTreeMap::new());
    for (i, a) in args.iter().enumerate() {
        if let Some(kh) = a.as_keyword_hash_node() {
            for assoc in kh.elements().iter().filter_map(|e| e.as_assoc_node()) {
                if let Some(k) = as_symbol_or_string(&assoc.key()) { kw.insert(k, assoc.value()); }
            }
        } else { pos.push(i); }
    }
    (pos, kw)
}
pub(super) fn first_block_param(blk: &ruby_prism::BlockNode<'_>) -> Option<String> {
    let rp = blk.parameters()?.as_block_parameters_node()?.parameters()?.requireds().iter().next()?.as_required_parameter_node()?;
    Some(String::from_utf8_lossy(rp.name().as_slice()).into_owned())
}
fn scan_local_writes(node: &ruby_prism::Node<'_>, counts: &mut BTreeMap<String, usize>, op_written: &mut BTreeSet<String>) {
    if let Some(lv) = node.as_local_variable_write_node() {
        *counts.entry(String::from_utf8_lossy(lv.name().as_slice()).into_owned()).or_insert(0) += 1;
        scan_local_writes(&lv.value(), counts, op_written);
    } else if let Some(lv) = node.as_local_variable_operator_write_node() {
        op_written.insert(String::from_utf8_lossy(lv.name().as_slice()).into_owned());
        scan_local_writes(&lv.value(), counts, op_written);
    } else if let Some(stmts) = node.as_statements_node() { for s in stmts.body().iter() { scan_local_writes(&s, counts, op_written); } }
    else if let Some(ifn) = node.as_if_node() {
        if let Some(s) = ifn.statements() { scan_local_writes(&s.as_node(), counts, op_written); }
        if let Some(sub) = ifn.subsequent() { scan_local_writes(&sub, counts, op_written); }
    } else if let Some(els) = node.as_else_node() { if let Some(s) = els.statements() { scan_local_writes(&s.as_node(), counts, op_written); } }
    else if let Some(un) = node.as_unless_node() {
        if let Some(s) = un.statements() { scan_local_writes(&s.as_node(), counts, op_written); }
        if let Some(e) = un.else_clause() { scan_local_writes(&e.as_node(), counts, op_written); }
    } else if let Some(cn) = node.as_case_node() {
        for w in cn.conditions().iter() { scan_local_writes(&w, counts, op_written); }
        if let Some(e) = cn.else_clause() { scan_local_writes(&e.as_node(), counts, op_written); }
    } else if let Some(wn) = node.as_when_node() { if let Some(s) = wn.statements() { scan_local_writes(&s.as_node(), counts, op_written); } }
    else if let Some(body) = node.as_call_node().and_then(|c| c.block()).and_then(|b| b.as_block_node()).and_then(|b| b.body()) {
        scan_local_writes(&body, counts, op_written);
    }
}
pub(super) fn strip_outer_parens(s: &str) -> &str {
    let mut c = s.trim();
    while c.starts_with('(') && c.ends_with(')') {
        let (mut d, mut ok) = (0i32, true);
        for (i, ch) in c.char_indices() {
            if ch == '(' { d += 1; } else if ch == ')' { d -= 1; if d == 0 && i + 1 < c.len() { ok = false; break; } }
        }
        if ok && d == 0 { c = &c[1..c.len() - 1]; } else { break; }
    }
    c
}
