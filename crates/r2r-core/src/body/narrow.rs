use crate::body::control::{if_condition_code, strip_single_outer_parens};
use crate::body::iter_pipeline::typed_if_int_lit;
use crate::body::{default_int_lit, BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{rust_local_ident, ScalarType, Type};
use ruby_prism::{Node, Visit};
use std::collections::BTreeMap;

/// Unwrap nested single-statement parenthesized expressions.
pub fn unwrap_parens<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    let p = node.as_parentheses_node()?;
    let stmts = p.body()?.as_statements_node()?;
    let mut items = stmts.body().iter();
    let first = items.next()?;
    if items.next().is_some() { return None; }
    Some(unwrap_parens_owned(first))
}

fn unwrap_parens_owned<'a>(mut node: Node<'a>) -> Node<'a> {
    while let Some(p) = node.as_parentheses_node() {
        let Some(stmts) = p.body().and_then(|b| b.as_statements_node()) else { break };
        let mut items = stmts.body().iter();
        let Some(first) = items.next() else { break };
        if items.next().is_some() { break; }
        node = first;
    }
    node
}

fn extract_var_name(node: &Node<'_>) -> Option<String> {
    let unwrapped = unwrap_parens(node);
    let node = unwrapped.as_ref().unwrap_or(node);
    if let Some(lvar) = node.as_local_variable_read_node() {
        return std::str::from_utf8(lvar.name().as_slice()).ok().map(String::from);
    }
    let call = node.as_call_node()?;
    if call.receiver().is_none() && call.arguments().is_none() && call.block().is_none() {
        return std::str::from_utf8(call.name().as_slice()).ok().map(String::from);
    }
    None
}

/// Extract `(var_name, is_present)` from a nil-check condition.
pub fn extract_nil_check(node: &Node<'_>) -> Option<(String, bool)> {
    let unwrapped = unwrap_parens(node);
    let node = unwrapped.as_ref().unwrap_or(node);
    let call = node.as_call_node()?;
    if call.is_safe_navigation() || call.block().is_some() { return None; }
    let name = call.name().as_slice();
    if name == b"!" && call.arguments().is_none() {
        let (v, present) = extract_nil_check(&call.receiver()?)?;
        return Some((v, !present));
    }
    if (name == b"nil?" || name == b"present?") && call.arguments().is_none() {
        return extract_var_name(&call.receiver()?).map(|v| (v, name == b"present?"));
    }
    if name == b"==" || name == b"!=" {
        let lhs = call.receiver()?;
        let args: Vec<_> = call.arguments()?.arguments().iter().collect();
        if args.len() != 1 { return None; }
        let (lu, ru) = (unwrap_parens(&lhs), unwrap_parens(&args[0]));
        let (lhs_n, rhs_n) = (lu.as_ref().unwrap_or(&lhs), ru.as_ref().unwrap_or(&args[0]));
        let is_present = name == b"!=";
        if lhs_n.as_nil_node().is_some() { return extract_var_name(rhs_n).map(|v| (v, is_present)); }
        if rhs_n.as_nil_node().is_some() { return extract_var_name(lhs_n).map(|v| (v, is_present)); }
    }
    None
}

struct VarScan<'s> {
    target: &'s str,
    needs_narrow: bool,
    uses_opt_only: bool,
    written: bool,
}

impl<'s> VarScan<'s> {
    fn check_write(&mut self, name: &[u8]) {
        if name == self.target.as_bytes() { self.written = true; }
    }
}

fn block_shadows_var(block: &ruby_prism::BlockNode<'_>, target: &str) -> bool {
    let Some(plist) = block.parameters().and_then(|p| p.as_block_parameters_node()).and_then(|bp| bp.parameters()) else {
        return false;
    };
    plist.requireds().iter().any(|p| p.as_required_parameter_node().is_some_and(|r| r.name().as_slice() == target.as_bytes()))
}

impl<'s, 'pr> Visit<'pr> for VarScan<'s> {
    fn visit_block_node(&mut self, node: &ruby_prism::BlockNode<'pr>) {
        if !block_shadows_var(node, self.target) { ruby_prism::visit_block_node(self, node); }
    }
    fn visit_or_node(&mut self, node: &ruby_prism::OrNode<'pr>) {
        if extract_var_name(&node.left()).as_deref() == Some(self.target) {
            self.uses_opt_only = true;
            self.visit(&node.right());
            return;
        }
        ruby_prism::visit_or_node(self, node);
    }
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if node.receiver().is_none() && node.arguments().is_none() && node.block().is_none() {
            if node.name().as_slice() == self.target.as_bytes() { self.needs_narrow = true; }
            return;
        }
        if extract_nil_check(&node.as_node()).is_some_and(|(v, _)| v == self.target) {
            self.uses_opt_only = true;
            return;
        }
        if let Some(recv) = node.receiver() {
            if extract_var_name(&recv).as_deref() == Some(self.target) {
                let cname = node.name().as_slice();
                if node.is_safe_navigation() || matches!(cname, b"nil?" | b"present?" | b"unwrap_or" | b"and_then") {
                    self.uses_opt_only = true;
                    if let Some(a) = node.arguments() { self.visit_arguments_node(&a); }
                    if let Some(b) = node.block() { self.visit(&b); }
                    return;
                }
                if cname == b"to_s" && node.arguments().is_none() && node.block().is_none() {
                    return;
                }
                let s = String::from_utf8_lossy(cname);
                let setter = s.ends_with('=') && !matches!(s.as_ref(), "==" | "!=" | ">=" | "<=");
                if setter || matches!(s.as_ref(), "push" | "<<" | "pop" | "delete" | "add" | "add?" | "insert" | "remove" | "clear") { self.written = true; }
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
    fn visit_branch_node_enter(&mut self, node: Node<'pr>) {
        if let Some(w) = node.as_local_variable_write_node() { self.check_write(w.name().as_slice()); }
        else if let Some(w) = node.as_local_variable_operator_write_node() { self.check_write(w.name().as_slice()); }
        else if let Some(w) = node.as_local_variable_and_write_node() { self.check_write(w.name().as_slice()); }
        else if let Some(w) = node.as_local_variable_or_write_node() { self.check_write(w.name().as_slice()); }
        else if let Some(w) = node.as_call_operator_write_node() {
            if w.receiver().as_ref().and_then(extract_var_name).as_deref() == Some(self.target) { self.written = true; }
        }
        else if let Some(w) = node.as_index_operator_write_node() {
            if w.receiver().as_ref().and_then(extract_var_name).as_deref() == Some(self.target) { self.written = true; }
        }
    }
    fn visit_leaf_node_enter(&mut self, node: Node<'pr>) {
        if let Some(r) = node.as_local_variable_read_node() {
            if r.name().as_slice() == self.target.as_bytes() { self.needs_narrow = true; }
        }
    }
}

fn scan_var_usage(nodes: &[Node<'_>], target: &str) -> (bool, bool) {
    let mut scan = VarScan { target, needs_narrow: false, uses_opt_only: false, written: false };
    for n in nodes { scan.visit(n); }
    (scan.needs_narrow && !scan.uses_opt_only, scan.written)
}

fn node_unconditionally_exits(node: &Node<'_>) -> bool {
    if node.as_return_node().is_some() || node.as_break_node().is_some() || node.as_next_node().is_some() {
        return true;
    }
    if let Some(call) = node.as_call_node() {
        if call.receiver().is_none() && call.name().as_slice() == b"raise" { return true; }
    }
    if let Some(if_n) = node.as_if_node() {
        let then_exits = if_n.statements().is_some_and(|s| stmts_unconditionally_exit(&s));
        let else_exits = if_n.subsequent().is_some_and(|sub| {
            if let Some(el) = sub.as_else_node() { el.statements().is_some_and(|s| stmts_unconditionally_exit(&s)) }
            else { node_unconditionally_exits(&sub) }
        });
        return then_exits && else_exits;
    }
    false
}

fn stmts_unconditionally_exit(stmts: &ruby_prism::StatementsNode<'_>) -> bool {
    stmts.body().iter().any(|n| node_unconditionally_exits(&n))
}

fn is_str_ty(ty: &Type) -> bool {
    *ty == Type::string() || matches!(ty, Type::Enum { scalar: ScalarType::String, .. })
}

fn emit_narrow_let(var: &str, inner: &Type) -> String {
    let rvar = rust_local_ident(var);
    if inner.is_copy_value() { format!("let {rvar} = {rvar}.unwrap();") }
    else if is_str_ty(inner) { format!("let {rvar} = {rvar}.as_deref().unwrap().to_string();") }
    else if matches!(inner, Type::List(_)) { format!("let {rvar} = {rvar}.as_deref().unwrap().to_vec();") }
    else { format!("let {rvar} = {rvar}.as_ref().cloned().unwrap();") }
}

fn strip_all_outer_parens(mut s: &str) -> &str {
    loop {
        let next = strip_single_outer_parens(s);
        if next.len() == s.len() { return s; }
        s = next;
    }
}

fn emit_if_let_some(var: &str, inner: &Type, body: &str, else_val: &str) -> String {
    let rvar = rust_local_ident(var);
    let clean = strip_all_outer_parens(body);
    if inner.is_copy_value() { format!("if let Some({rvar}) = {rvar} {{ {clean} }} else {{ {else_val} }}") }
    else if is_str_ty(inner) { format!("if let Some(__v) = {rvar}.as_deref() {{ let {rvar} = __v.to_string(); {clean} }} else {{ {else_val} }}") }
    else if matches!(inner, Type::List(_)) { format!("if let Some(__v) = {rvar}.as_deref() {{ let {rvar} = __v.to_vec(); {clean} }} else {{ {else_val} }}") }
    else { format!("if let Some({rvar}) = {rvar}.as_ref().cloned() {{ {clean} }} else {{ {else_val} }}") }
}

fn opt_borrow_expr(recv: &LoweredExpr, inner: &Type) -> String {
    let r = recv.wrap();
    if inner.is_copy_value() { r }
    else if is_str_ty(inner) { format!("{r}.as_deref().map(str::to_string)") }
    else if matches!(inner, Type::List(_)) { format!("{r}.as_deref().map(|__s| __s.to_vec())") }
    else { format!("{r}.as_ref().cloned()") }
}

fn collect_bool_chain<'a>(node: Node<'a>, is_and: bool, out: &mut Vec<Node<'a>>) {
    let cur = unwrap_parens_owned(node);
    if is_and {
        if let Some(a) = cur.as_and_node() { collect_bool_chain(a.left(), true, out); out.push(a.right()); return; }
    } else if let Some(o) = cur.as_or_node() {
        collect_bool_chain(o.left(), false, out); out.push(o.right()); return;
    }
    out.push(cur);
}

pub(super) fn collect_narrowed_vars(node: &Node<'_>, want_true: bool, out: &mut Vec<String>) {
    let unwrapped = unwrap_parens(node);
    let cur = unwrapped.as_ref().unwrap_or(node);
    if let Some(c) = cur.as_call_node() {
        if !c.is_safe_navigation() && c.block().is_none() && c.arguments().is_none() && c.name().as_slice() == b"!" {
            if let Some(recv) = c.receiver() {
                collect_narrowed_vars(&recv, !want_true, out);
                return;
            }
        }
    }
    if want_true {
        if let Some(a) = cur.as_and_node() {
            collect_narrowed_vars(&a.left(), true, out);
            collect_narrowed_vars(&a.right(), true, out);
            return;
        }
    } else if let Some(o) = cur.as_or_node() {
        collect_narrowed_vars(&o.left(), false, out);
        collect_narrowed_vars(&o.right(), false, out);
        return;
    }
    if let Some((var, is_present)) = extract_nil_check(cur) {
        if is_present == want_true && !out.contains(&var) {
            out.push(var);
        }
    }
}

pub(super) fn extract_guard_narrow_vars(stmt: &Node<'_>) -> Vec<String> {
    let mut vars = Vec::new();
    if let Some(if_n) = stmt.as_if_node() {
        if if_n.subsequent().is_none() && if_n.statements().is_some_and(|s| stmts_unconditionally_exit(&s)) {
            collect_narrowed_vars(&if_n.predicate(), false, &mut vars);
        }
    } else if let Some(un_n) = stmt.as_unless_node() {
        if un_n.else_clause().is_none() && un_n.statements().is_some_and(|s| stmts_unconditionally_exit(&s)) {
            collect_narrowed_vars(&un_n.predicate(), true, &mut vars);
        }
    }
    vars
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn narrow_branch_env(
        &mut self,
        pred: &Node<'a>,
        is_unless: bool,
        for_then: bool,
        branch_nodes: &[Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> (BTreeMap<String, Type>, Option<String>) {
        let mut out_env = env.clone();
        let want_true = if is_unless { !for_then } else { for_then };
        let mut vars = Vec::new();
        collect_narrowed_vars(pred, want_true, &mut vars);
        let mut binds = Vec::new();
        for var in vars {
            let Some(Type::Opt(inner)) = env.get(&var) else { continue; };
            let (mentioned, written) = scan_var_usage(branch_nodes, &var);
            if !mentioned || written { continue; }
            self.read_vars.insert(var.clone());
            binds.push(emit_narrow_let(&var, inner));
            out_env.insert(var, (**inner).clone());
        }
        let bind = (!binds.is_empty()).then(|| binds.join(" "));
        (out_env, bind)
    }

    pub(super) fn narrow_sub_env(
        &mut self,
        pred: &Node<'a>,
        sub: &Node<'a>,
        env: &BTreeMap<String, Type>,
    ) -> (BTreeMap<String, Type>, Option<String>) {
        self.narrow_branch_env(pred, false, false, std::slice::from_ref(sub), env)
    }

    pub(super) fn try_guard_narrow(
        &mut self,
        stmt: &Node<'a>,
        rest: &[Node<'a>],
        env: &mut BTreeMap<String, Type>,
    ) -> Option<String> {
        let vars = extract_guard_narrow_vars(stmt);
        let mut binds = Vec::new();
        for var in vars {
            let Some(Type::Opt(inner)) = env.get(&var).cloned() else { continue; };
            let (mentioned, written) = scan_var_usage(rest, &var);
            if !mentioned || written { continue; }
            self.read_vars.insert(var.clone());
            binds.push(emit_narrow_let(&var, &inner));
            env.insert(var, *inner);
        }
        (!binds.is_empty()).then(|| binds.join(" "))
    }

    fn lower_narrowed_void_stmts(
        &mut self,
        pred: &Node<'a>,
        is_unless: bool,
        for_then: bool,
        stmts: &ruby_prism::StatementsNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let nodes: Vec<_> = stmts.body().iter().collect();
        let (mut inner, bind) = self.narrow_branch_env(pred, is_unless, for_then, &nodes, env);
        let body = self.lower_void_block_stmts(stmts, &mut inner)?;
        Ok(match bind {
            Some(b) if body.is_empty() => b,
            Some(b) => format!("{b} {body}"),
            None => body,
        })
    }

    pub(super) fn lower_if_stmt(
        &mut self,
        node: &ruby_prism::IfNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env, Some(&Type::bool()))?;
        self.check_secret_cond(&node.predicate().location(), &pred.ty, "if")?;
        if pred.ty != Type::bool() {
            return Err(self.bad(&node.predicate().location(), format!("condition must be bool, got `{}`", pred.ty.rust_type())));
        }
        let Some(stmts) = node.statements() else {
            return Err(self.bad(&node.location(), "empty `if` body"));
        };
        let body = self.lower_narrowed_void_stmts(&node.predicate(), false, true, &stmts, env)?;
        let head = format!("if {} {{ {body} }}", if_condition_code(&pred.code));
        let Some(sub) = node.subsequent() else { return Ok(head); };
        if let Some(elsif) = sub.as_if_node() {
            let (elsif_env, sub_bind) = self.narrow_sub_env(&node.predicate(), &sub, env);
            let elsif_code = self.lower_if_stmt(&elsif, &elsif_env)?;
            return Ok(match sub_bind {
                Some(b) => format!("{head} else {{ {b} {elsif_code} }}"),
                None => format!("{head} else {elsif_code}"),
            });
        }
        let Some(else_node) = sub.as_else_node() else {
            return Err(self.bad(&sub.location(), "unsupported `if` subsequent clause"));
        };
        let else_body = match else_node.statements() {
            Some(es) => self.lower_narrowed_void_stmts(&node.predicate(), false, false, &es, env)?,
            None => String::new(),
        };
        Ok(format!("{head} else {{ {else_body} }}"))
    }

    pub(super) fn lower_unless_stmt(
        &mut self,
        node: &ruby_prism::UnlessNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env, Some(&Type::bool()))?;
        self.check_secret_cond(&node.predicate().location(), &pred.ty, "unless")?;
        if pred.ty != Type::bool() {
            return Err(self.bad(&node.predicate().location(), format!("condition must be bool, got `{}`", pred.ty.rust_type())));
        }
        let Some(stmts) = node.statements() else {
            return Err(self.bad(&node.location(), "empty `unless` body"));
        };
        let body = self.lower_narrowed_void_stmts(&node.predicate(), true, true, &stmts, env)?;
        let head = format!("if !({}) {{ {body} }}", if_condition_code(&pred.code));
        let Some(else_node) = node.else_clause() else { return Ok(head); };
        let else_body = match else_node.statements() {
            Some(es) => self.lower_narrowed_void_stmts(&node.predicate(), true, false, &es, env)?,
            None => String::new(),
        };
        Ok(format!("{head} else {{ {else_body} }}"))
    }

    pub(super) fn lower_and(
        &mut self,
        node: &ruby_prism::AndNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let mut items = Vec::new();
        collect_bool_chain(node.left(), true, &mut items);
        items.push(node.right());
        let has_nil_guard = items[..items.len() - 1].iter().any(|item| {
            extract_nil_check(item).is_some_and(|(v, p)| p && matches!(env.get(&v), Some(Type::Opt(_))))
        });
        if has_nil_guard {
            return self.lower_bool_chain(&items, true, env);
        }
        let l = self.lower_expr(&node.left(), env, Some(&Type::bool()))?;
        self.check_secret_cond(&node.left().location(), &l.ty, "&&")?;
        let r = self.lower_expr(&node.right(), env, Some(&Type::bool()))?;
        self.check_secret_cond(&node.right().location(), &r.ty, "&&")?;
        if l.ty != Type::bool() {
            return Err(self.bad(&node.left().location(), format!("`&&` left operand must be bool, got `{}`", l.ty.rust_type())));
        }
        if r.ty != Type::bool() {
            return Err(self.bad(&node.right().location(), format!("`&&` right operand must be bool, got `{}`", r.ty.rust_type())));
        }
        Ok(LoweredExpr::new(format!("({} && {})", l.wrap(), r.wrap()), Type::bool(), true))
    }

    pub(super) fn try_lower_or_narrow(
        &mut self,
        node: &ruby_prism::OrNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        let mut items = Vec::new();
        collect_bool_chain(node.left(), false, &mut items);
        items.push(node.right());
        let has_nil_guard = items[..items.len() - 1].iter().any(|item| {
            extract_nil_check(item).is_some_and(|(v, p)| !p && matches!(env.get(&v), Some(Type::Opt(_))))
        });
        if !has_nil_guard { return Ok(None); }
        self.lower_bool_chain(&items, false, env).map(Some)
    }

    fn lower_bool_chain(
        &mut self,
        items: &[Node<'a>],
        is_and: bool,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let (op, else_val) = if is_and { ("&&", "false") } else { ("||", "true") };
        if items.len() == 1 {
            let expr = self.lower_expr(&items[0], env, Some(&Type::bool()))?;
            self.check_secret_cond(&items[0].location(), &expr.ty, op)?;
            if expr.ty != Type::bool() {
                return Err(self.bad(&items[0].location(), format!("`{op}` right operand must be bool, got `{}`", expr.ty.rust_type())));
            }
            return Ok(expr);
        }
        let (first, rest) = (&items[0], &items[1..]);
        if let Some((var, is_present)) = extract_nil_check(first) {
            if is_present == is_and {
                if let Some(Type::Opt(inner)) = env.get(&var).cloned() {
                    let (mentioned, written) = scan_var_usage(rest, &var);
                    if mentioned && !written {
                        self.read_vars.insert(var.clone());
                        let mut next_env = env.clone();
                        next_env.insert(var.clone(), (*inner).clone());
                        let rhs = self.lower_bool_chain(rest, is_and, &next_env)?;
                        let code = emit_if_let_some(&var, &inner, &rhs.code, else_val);
                        return Ok(LoweredExpr::new(code, Type::bool(), false));
                    }
                }
            }
        }
        let l = self.lower_expr(first, env, Some(&Type::bool()))?;
        self.check_secret_cond(&first.location(), &l.ty, op)?;
        if l.ty != Type::bool() {
            let expect = if is_and { "bool" } else { "bool or optional" };
            return Err(self.bad(&first.location(), format!("`{op}` left operand must be {expect}, got `{}`", l.ty.rust_type())));
        }
        let r = self.lower_bool_chain(rest, is_and, env)?;
        Ok(LoweredExpr::new(format!("({} {op} {})", l.wrap(), r.wrap()), Type::bool(), true))
    }

    pub(super) fn lower_safe_nav(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let recv = self.lower_expr(&call.receiver().expect("safe navigation receiver"), env, None)?;
        let Type::Opt(inner) = recv.ty.clone() else {
            return Err(self.bad(&loc, format!("safe navigation '&.' requires an optional receiver, got `{}`", recv.ty.rust_type())));
        };
        let tmp = format!("__nav_{}", self.nav_counter);
        self.nav_counter += 1;
        let mut nav_env = env.clone();
        nav_env.insert(tmp.clone(), (*inner).clone());
        let tmp_recv = LoweredExpr::new(tmp.clone(), (*inner).clone(), true);
        let raw_args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        let esc_before = self.escape_count;
        let inner_res = if call.block().is_none() {
            if let Some(res) = self.try_ext_receiver_call(call, name, &tmp_recv, &raw_args, &nav_env)? { res }
            else { self.lower_receiver_builtin(call, name, tmp_recv, &raw_args, &nav_env)? }
        } else {
            self.lower_receiver_builtin(call, name, tmp_recv, &raw_args, &nav_env)?
        };
        let has_escape = self.escape_count > esc_before;
        let recv_opt = opt_borrow_expr(&recv, &inner);
        if inner_res.ty == Type::Unit && !inner_res.is_never {
            let stmt = if inner_res.code.starts_with("for ") || inner_res.code.starts_with("if let ") { inner_res.code } else { format!("{};", inner_res.code) };
            return Ok(LoweredExpr::new(format!("if let Some({tmp}) = {recv_opt} {{ {stmt} }}"), Type::Unit, false));
        }
        let inner_code = if inner_res.ty == Type::IntLit { typed_if_int_lit(&inner_res) } else { self.own_value(&inner_res) };
        let clean_inner = strip_single_outer_parens(&inner_code);
        let is_opt = matches!(inner_res.ty, Type::Opt(_)) || inner_res.ty == Type::Nil;
        let out_ty = match inner_res.ty.clone() {
            Type::Opt(u) => Type::opt(default_int_lit(*u)),
            Type::Nil => Type::Nil,
            other => Type::opt(default_int_lit(other)),
        };
        let code = if !has_escape {
            if is_opt { format!("{recv_opt}.and_then(|{tmp}| {clean_inner})") }
            else { format!("{recv_opt}.map(|{tmp}| {clean_inner})") }
        } else if is_opt || inner_res.is_never {
            format!("match {recv_opt} {{ Some({tmp}) => {clean_inner}, None => None }}")
        } else {
            format!("match {recv_opt} {{ Some({tmp}) => Some({clean_inner}), None => None }}")
        };
        Ok(LoweredExpr::new(code, out_ty, !has_escape))
    }
}
