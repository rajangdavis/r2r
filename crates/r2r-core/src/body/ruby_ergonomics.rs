use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::Type;
use ruby_prism::{Node, Visit};
use std::collections::{BTreeMap, BTreeSet};

/// Escape an arbitrary UTF-8 string into a Rust string literal (including quotes).
pub fn rust_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Default)]
struct MutScan {
    scoped: bool,
    params: BTreeSet<String>,
    counts: BTreeMap<String, u32>,
    forced: BTreeSet<String>,
    receiver_mutating: BTreeSet<String>,
    arg_mutating: BTreeMap<String, BTreeSet<usize>>,
}

fn node_name(node: &Node<'_>) -> Option<String> {
    node.as_local_variable_read_node()
        .map(|lv| String::from_utf8_lossy(lv.name().as_slice()).into_owned())
}

fn receiver_base(node: &Node<'_>) -> Option<String> {
    if let Some(name) = node_name(node) {
        return Some(name);
    }
    let call = node.as_call_node()?;
    if call.arguments().is_some() || call.block().is_some() {
        return None;
    }
    node_name(&call.receiver()?)
}

impl MutScan {
    fn write(&mut self, name: &str) {
        *self.counts.entry(name.to_string()).or_insert(0) += 1;
    }

    fn force(&mut self, name: &str) {
        self.write(name);
        self.forced.insert(name.to_string());
    }

    fn observe(&mut self, node: &Node<'_>) {
        if let Some(w) = node.as_local_variable_write_node() {
            self.write(&String::from_utf8_lossy(w.name().as_slice()));
        } else if let Some(w) = node.as_local_variable_operator_write_node() {
            self.force(&String::from_utf8_lossy(w.name().as_slice()));
        } else if let Some(w) = node.as_local_variable_and_write_node() {
            self.force(&String::from_utf8_lossy(w.name().as_slice()));
        } else if let Some(w) = node.as_local_variable_or_write_node() {
            self.force(&String::from_utf8_lossy(w.name().as_slice()));
        } else if let Some(w) = node.as_call_operator_write_node() {
            if let Some(base) = w.receiver().as_ref().and_then(receiver_base) {
                self.force(&base);
            }
        } else if let Some(w) = node.as_index_operator_write_node() {
            if let Some(base) = w.receiver().as_ref().and_then(receiver_base) {
                self.force(&base);
            }
        } else if let Some(c) = node.as_call_node() {
            let name = String::from_utf8_lossy(c.name().as_slice()).into_owned();
            let setter = name.ends_with('=') && !matches!(name.as_str(), "==" | "!=" | ">=" | "<=");
            let mutating = setter || matches!(name.as_str(), "push" | "<<" | "pop" | "delete" | "add" | "add?" | "insert" | "remove" | "clear");
            if mutating {
                if let Some(base) = c.receiver().as_ref().and_then(receiver_base) {
                    self.force(&base);
                }
            }
            if self.receiver_mutating.contains(&name) {
                if let Some(base) = c.receiver().as_ref().and_then(receiver_base) {
                    self.force(&base);
                }
            }
            if let Some(positions) = self.arg_mutating.get(&name).cloned() {
                let args: Vec<Node<'_>> = c.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
                for pos in positions {
                    if let Some(arg) = args.get(pos) {
                        if let Some(base) = node_name(arg) {
                            self.force(&base);
                        }
                    }
                }
            }
        }
    }

    fn finish(self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for (name, count) in self.counts {
            if count >= 2 || self.forced.contains(&name) || self.params.contains(&name) {
                out.insert(name);
            }
        }
        out
    }
}

impl MutScan {
    fn spawn_child(&self) -> Self {
        let mut outer = self.params.clone();
        outer.extend(self.counts.keys().cloned());
        Self {
            scoped: true,
            params: outer,
            receiver_mutating: self.receiver_mutating.clone(),
            arg_mutating: self.arg_mutating.clone(),
            ..Self::default()
        }
    }

    fn merge_child(&mut self, child: Self) {
        for (name, c) in child.counts {
            if self.counts.contains_key(&name) || self.params.contains(&name) {
                *self.counts.entry(name).or_insert(0) += c;
            }
        }
        for name in child.forced {
            if self.counts.contains_key(&name) || self.params.contains(&name) {
                self.forced.insert(name);
            }
        }
    }
}

impl<'pr> Visit<'pr> for MutScan {
    fn visit_statements_node(&mut self, node: &ruby_prism::StatementsNode<'pr>) {
        for stmt in node.body().iter() {
            if let Some(c) = stmt.as_call_node() {
                if c.name().as_slice() == b"append" {
                    if let Some(base) = c.receiver().as_ref().and_then(receiver_base) { self.force(&base); }
                }
            }
        }
        ruby_prism::visit_statements_node(self, node);
    }
    fn visit_block_node(&mut self, node: &ruby_prism::BlockNode<'pr>) {
        if !self.scoped { ruby_prism::visit_block_node(self, node); return; }
        if let Some(body) = node.body() { let mut c = self.spawn_child(); c.visit(&body); self.merge_child(c); }
    }
    fn visit_if_node(&mut self, node: &ruby_prism::IfNode<'pr>) {
        if !self.scoped { ruby_prism::visit_if_node(self, node); return; }
        self.visit(&node.predicate());
        if let Some(st) = node.statements() { let mut c = self.spawn_child(); c.visit(&st.as_node()); self.merge_child(c); }
        if let Some(sub) = node.subsequent() { let mut c = self.spawn_child(); c.visit(&sub); self.merge_child(c); }
    }
    fn visit_unless_node(&mut self, node: &ruby_prism::UnlessNode<'pr>) {
        if !self.scoped { ruby_prism::visit_unless_node(self, node); return; }
        self.visit(&node.predicate());
        if let Some(st) = node.statements() { let mut c = self.spawn_child(); c.visit(&st.as_node()); self.merge_child(c); }
        if let Some(ec) = node.else_clause() { let mut c = self.spawn_child(); c.visit(&ec.as_node()); self.merge_child(c); }
    }
    fn visit_case_node(&mut self, node: &ruby_prism::CaseNode<'pr>) {
        if !self.scoped { ruby_prism::visit_case_node(self, node); return; }
        if let Some(pred) = node.predicate() { self.visit(&pred); }
        for cond in node.conditions().iter() { let mut c = self.spawn_child(); c.visit(&cond); self.merge_child(c); }
        if let Some(ec) = node.else_clause() { let mut c = self.spawn_child(); c.visit(&ec.as_node()); self.merge_child(c); }
    }
    fn visit_case_match_node(&mut self, node: &ruby_prism::CaseMatchNode<'pr>) {
        if !self.scoped { ruby_prism::visit_case_match_node(self, node); return; }
        if let Some(pred) = node.predicate() { self.visit(&pred); }
        for cond in node.conditions().iter() { let mut c = self.spawn_child(); c.visit(&cond); self.merge_child(c); }
        if let Some(ec) = node.else_clause() { let mut c = self.spawn_child(); c.visit(&ec.as_node()); self.merge_child(c); }
    }
    fn visit_branch_node_enter(&mut self, node: Node<'pr>) {
        self.observe(&node);
    }
    fn visit_leaf_node_enter(&mut self, node: Node<'pr>) {
        self.observe(&node);
    }
}

pub(super) fn scan_mut_locals_with_methods(
    stmts: &ruby_prism::StatementsNode<'_>,
    params: &BTreeSet<String>,
    receiver_mutating: &BTreeSet<String>,
    arg_mutating: &BTreeMap<String, BTreeSet<usize>>,
) -> BTreeSet<String> {
    let mut scan = MutScan {
        scoped: true,
        params: params.clone(),
        receiver_mutating: receiver_mutating.clone(),
        arg_mutating: arg_mutating.clone(),
        ..MutScan::default()
    };
    scan.visit_statements_node(stmts);
    scan.finish()
}

pub(super) fn scan_written_names(stmts: &ruby_prism::StatementsNode<'_>) -> BTreeSet<String> {
    let mut scan = MutScan::default();
    scan.visit_statements_node(stmts);
    scan.counts.keys().cloned().chain(scan.forced).collect()
}

pub(super) fn first_ident(code: &str) -> Option<&str> {
    let s = code.trim_start_matches('(');
    let end = s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(s.len());
    (end > 0).then(|| &s[..end])
}

fn int_code(expr: &LoweredExpr) -> String {
    match expr.ty {
        Type::IntLit => match expr.int_lit {
            Some(v) => format!("{v}_i64"),
            None => format!("({} as i64)", expr.code),
        },
        Type::Scalar(crate::types::ScalarType::I32) => format!("({} as i64)", expr.wrap()),
        _ => expr.code.clone(),
    }
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn lower_ruby_list_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: &LoweredExpr,
        elem: &Type,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        let loc = call.location();
        let r = recv.wrap();
        let list_ty = Type::list(elem.clone());
        match name {
            "take" | "drop" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let n = self.lower_expr(&args[0], env, Some(&Type::i64()))?;
                if !n.ty.is_int() {
                    return Err(self.bad(&args[0].location(), format!("`{name}` expects an integer count, got `{}`", n.ty.rust_type())));
                }
                let method = if name == "take" { "take" } else { "skip" };
                let code = format!("{r}.iter().{method}(usize::try_from({}).unwrap_or(0)).cloned().collect::<Vec<{}>>()", int_code(&n), elem.rust_type());
                Ok(Some(LoweredExpr::new(code, list_ty, true)))
            }
            "uniq" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                let code = format!("{{ let mut __out: Vec<{}> = Vec::new(); for __x in {r}.iter().cloned() {{ if !__out.contains(&__x) {{ __out.push(__x); }} }} __out }}", elem.rust_type());
                Ok(Some(LoweredExpr::new(code, list_ty, true)))
            }
            "compact" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                let Some(inner) = elem.unwrap_opt().cloned() else {
                    return Err(self.bad(&loc, format!("`compact` requires a list of optional values, got list of `{}`", elem.rust_type())));
                };
                let code = format!("{r}.iter().filter_map(|__x| (*__x).clone()).collect::<Vec<{}>>()", inner.rust_type());
                Ok(Some(LoweredExpr::new(code, Type::list(inner), true)))
            }
            "flat_map" => {
                self.require_arity(&loc, name, args, 0)?;
                let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
                    return Err(self.bad(&loc, "method `flat_map` requires a block"));
                };
                let param = self.extract_single_block_param(&blk, "flat_map")?;
                let Some(body_stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
                    return Err(self.bad(&blk.location(), "empty `flat_map` block"));
                };
                let mut inner_env = env.clone();
                inner_env.insert(param.clone(), elem.clone());
                let esc_before = self.escape_count;
                let (lets, tail) = self.lower_stmts_in_scope(&body_stmts, &mut inner_env, None)?;
                if self.escape_count > esc_before {
                    return Err(self.bad(&blk.location(), "`flat_map` block cannot use `?`/`return`"));
                }
                let Type::List(out_elem) = tail.ty.clone() else {
                    return Err(self.bad(&blk.location(), format!("`flat_map` block must return a list, got `{}`", tail.ty.rust_type())));
                };
                let inner_ty = *out_elem;
                let body = if lets.is_empty() { tail.code } else { format!("{{ {} {} }}", lets.join(" "), tail.code) };
                let code = format!("{r}.iter().cloned().flat_map(|{param}| {body}).collect::<Vec<{}>>()", inner_ty.rust_type());
                Ok(Some(LoweredExpr::new(code, Type::list(inner_ty), true)))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn lower_ruby_string_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: &LoweredExpr,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        let loc = call.location();
        match name {
            "bytesize" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                let rw = recv.wrap();
                let r = crate::body::control::strip_single_outer_parens(&rw);
                Ok(Some(LoweredExpr::new(format!("(AsRef::<str>::as_ref(&{r}).len() as i64)"), Type::i64(), true)))
            }
            "tr" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 2)?;
                let from = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &from.ty, name)?;
                let to = self.lower_expr(&args[1], env, Some(&Type::string()))?;
                self.expect_string(&args[1].location(), &to.ty, name)?;
                let rw = recv.wrap();
                let r = crate::body::control::strip_single_outer_parens(&rw);
                let bind_s = |v: &LoweredExpr, pfx: &str| {
                    if v.str_lit.is_some() {
                        format!("let __{pfx}_s: &str = {};", v.as_str_ref())
                    } else {
                        let vw = v.wrap();
                        let w = crate::body::control::strip_single_outer_parens(&vw);
                        format!("let __{pfx}_ref = &{w}; let __{pfx}_s: &str = AsRef::<str>::as_ref(__{pfx}_ref);")
                    }
                };
                let code = format!(
                    "{{ let __src_ref = &{r}; let __src: &str = AsRef::<str>::as_ref(__src_ref); {} {} let __expand = |__spec: &str| -> Vec<char> {{ let __cs: Vec<char> = __spec.chars().collect(); let mut __v = Vec::with_capacity(__cs.len()); let mut __i = 0usize; while __i < __cs.len() {{ if __i + 2 < __cs.len() && __cs[__i + 1] == '-' {{ for __ch in __cs[__i]..=__cs[__i + 2] {{ __v.push(__ch); }} __i += 3; }} else {{ __v.push(__cs[__i]); __i += 1; }} }} __v }}; let __from = __expand(__from_s); let __to = __expand(__to_s); let mut __out = String::with_capacity(__src.len()); for __c in __src.chars() {{ if __to.is_empty() {{ if !__from.contains(&__c) {{ __out.push(__c); }} }} else if let Some(__idx) = __from.iter().rposition(|&__fc| __fc == __c) {{ __out.push(__to[__idx.min(__to.len() - 1)]); }} else {{ __out.push(__c); }} }} __out }}",
                    bind_s(&from, "from"), bind_s(&to, "to")
                );
                Ok(Some(LoweredExpr::new(code, Type::string(), true)))
            }
            "delete_prefix" | "delete_suffix" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let arg = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &arg.ty, name)?;
                let method = if name == "delete_prefix" { "strip_prefix" } else { "strip_suffix" };
                let owned = self.own_value(recv);
                let code = format!("{{ let __owned = {owned}; let __s: &str = &*__owned; __s.{method}({}).unwrap_or(__s).to_string() }}", arg.as_str_ref());
                Ok(Some(LoweredExpr::new(code, Type::string(), true)))
            }
            _ => Ok(None),
        }
    }

    fn probe_expr_type(&mut self, node: &Node<'a>, env: &BTreeMap<String, Type>) -> Option<Type> {
        let saved = (
            self.checked_ops.clone(), self.fallible, self.uses_async, self.async_reason.clone(),
            self.uses_context, self.regexes.len(), self.used_helpers.clone(), self.used_externs.clone(),
            self.declared_locals.clone(), self.read_vars.clone(), self.inferred_effects,
            self.stdlib_runtime.clone(), self.uses_sqlite_runtime, self.escape_count,
            self.mut_locals.clone(), self.nav_counter,
        );
        let res = self.lower_expr(node, env, None).ok().map(|e| crate::body::default_int_lit(e.ty));
        self.checked_ops = saved.0; self.fallible = saved.1; self.uses_async = saved.2;
        self.async_reason = saved.3; self.uses_context = saved.4; self.regexes.truncate(saved.5);
        self.used_helpers = saved.6; self.used_externs = saved.7; self.declared_locals = saved.8;
        self.read_vars = saved.9; self.inferred_effects = saved.10; self.stdlib_runtime = saved.11;
        self.uses_sqlite_runtime = saved.12; self.escape_count = saved.13;
        self.mut_locals = saved.14; self.nav_counter = saved.15;
        res.filter(|t| !matches!(t, Type::Nil | Type::Unit))
    }

    pub(super) fn try_infer_empty_collection_hint(
        &mut self,
        assign: &ruby_prism::LocalVariableWriteNode<'a>,
        raw: &str,
        rest: &[Node<'a>],
        env: &BTreeMap<String, Type>,
        tail_expected: Option<&Type>,
    ) -> Result<Option<Option<Type>>, CompileError> {
        use crate::body::set_ops::EmptyCollKind;
        let kind = if assign.value().as_array_node().is_some_and(|a| a.elements().is_empty()) { Some(EmptyCollKind::List) }
            else if crate::body::hash_ops::is_empty_hash_node(&assign.value()) { Some(EmptyCollKind::Map) }
            else if crate::body::set_ops::is_empty_set_node(&assign.value()) { Some(EmptyCollKind::Set) } else { None };
        let Some(kind) = kind else { return Ok(None); };
        if env.contains_key(raw) { return Ok(None); }
        let hint = self.infer_empty_hint(raw, rest, env, kind).or_else(|| {
            rest.last().and_then(|n| n.as_local_variable_read_node()).is_some_and(|lv| lv.name().as_slice() == raw.as_bytes()).then(|| tail_expected.cloned()).flatten()
        });
        if hint.is_none() && self.config.method_ctx.infer_probe {
            let msg = match kind { EmptyCollKind::List => "pending []", EmptyCollKind::Map => "pending {}", EmptyCollKind::Set => "pending Set.new" };
            return Err(self.diag_code(&assign.value().location(), crate::body::infer::PENDING_INFER_CODE, msg));
        }
        Ok(Some(hint))
    }
    pub(super) fn infer_empty_array_hint(&mut self, var: &str, nodes: &[Node<'a>], env: &BTreeMap<String, Type>) -> Option<Type> {
        self.infer_empty_hint(var, nodes, env, crate::body::set_ops::EmptyCollKind::List)
    }
    fn infer_empty_hint(&mut self, var: &str, nodes: &[Node<'a>], env: &BTreeMap<String, Type>, kind: crate::body::set_ops::EmptyCollKind) -> Option<Type> {
        let mut probe_env = env.clone();
        for node in nodes {
            if let Some(found) = self.scan_node_for_push(var, node, &mut probe_env, kind) { return Some(found); }
            for narrowed in crate::body::narrow::extract_guard_narrow_vars(node) {
                if let Some(Type::Opt(inner)) = probe_env.get(&narrowed).cloned() {
                    probe_env.insert(narrowed, *inner);
                }
            }
        }
        None
    }

    fn scan_node_for_push(&mut self, var: &str, node: &Node<'a>, env: &mut BTreeMap<String, Type>, kind: crate::body::set_ops::EmptyCollKind) -> Option<Type> {
        use crate::body::set_ops::{is_set_binary_op_method, is_set_infer_method, EmptyCollKind};
        if let Some(w) = node.as_local_variable_write_node() {
            let wname = String::from_utf8_lossy(w.name().as_slice()).into_owned();
            if let Some(found) = self.scan_node_for_push(var, &w.value(), env, kind) { return Some(found); }
            if wname != var { if let Some(ty) = self.probe_expr_type(&w.value(), env) { env.insert(wname, ty); } }
            return None;
        }
        if let Some(idx_op) = node.as_index_operator_write_node() {
            if kind == EmptyCollKind::Map && idx_op.block().is_none() && idx_op.receiver().as_ref().and_then(receiver_base).as_deref() == Some(var) {
                return self.probe_expr_type(&idx_op.value(), env).map(Type::map);
            }
            return None;
        }
        if let Some(and_n) = node.as_and_node() {
            return self.scan_node_for_push(var, &and_n.left(), env, kind).or_else(|| self.scan_node_for_push(var, &and_n.right(), env, kind));
        }
        if let Some(or_n) = node.as_or_node() {
            return self.scan_node_for_push(var, &or_n.left(), env, kind).or_else(|| self.scan_node_for_push(var, &or_n.right(), env, kind));
        }
        if let Some(c) = node.as_call_node() {
            let cname = String::from_utf8_lossy(c.name().as_slice()).into_owned();
            if c.block().is_none() {
                if let Some(recv) = c.receiver() {
                    if cname == "!" && c.arguments().is_none() { return self.scan_node_for_push(var, &recv, env, kind); }
                    let rname = node_name(&recv).or_else(|| {
                        let rc = recv.as_call_node()?;
                        (rc.receiver().is_none() && rc.arguments().is_none() && rc.block().is_none()).then(|| String::from_utf8_lossy(rc.name().as_slice()).into_owned())
                    });
                    if rname.as_deref() == Some(var) {
                        let args: Vec<_> = c.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
                        match kind {
                            EmptyCollKind::Map if cname == "[]=" && args.len() == 2 => return self.probe_expr_type(&args[1], env).map(Type::map),
                            EmptyCollKind::Set if args.len() == 1 && is_set_infer_method(&cname) => return self.probe_expr_type(&args[0], env).map(Type::set),
                            EmptyCollKind::Set if args.len() == 1 && is_set_binary_op_method(&cname) => {
                                if let Some(Type::Set(el)) = self.probe_expr_type(&args[0], env) { return Some(Type::set(*el)); }
                            }
                            EmptyCollKind::List if args.len() == 1 => {
                                if cname == "<<" || cname == "push" || cname == "append" { return self.probe_expr_type(&args[0], env).map(Type::list); }
                                if cname == "concat" { if let Some(Type::List(el)) = self.probe_expr_type(&args[0], env) { return Some(Type::list(*el)); } }
                            }
                            _ => {}
                        }
                    }
                }
            } else if let Some(blk) = c.block().and_then(|b| b.as_block_node()) {
                if let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) {
                    let mut blk_env = env.clone();
                    let params: Vec<String> = blk.parameters().and_then(|p| p.as_block_parameters_node()).and_then(|bp| bp.parameters())
                        .map(|pl| pl.requireds().iter().filter_map(|r| r.as_required_parameter_node().map(|rn| String::from_utf8_lossy(rn.name().as_slice()).into_owned())).collect()).unwrap_or_default();
                    if let Some(recv) = c.receiver() {
                        if recv.as_range_node().is_some() && params.len() == 1 { blk_env.insert(params[0].clone(), Type::i64()); }
                        else if let Some(rty) = self.probe_expr_type(&recv, env) {
                            match rty {
                                Type::List(el) | Type::Set(el) if params.len() == 1 => { blk_env.insert(params[0].clone(), *el); }
                                Type::List(el) if params.len() == 2 && cname == "each_with_index" => { blk_env.insert(params[0].clone(), *el); blk_env.insert(params[1].clone(), Type::i64()); }
                                Type::Map(v) if params.len() == 2 && cname == "each" => { blk_env.insert(params[0].clone(), Type::string()); blk_env.insert(params[1].clone(), *v); }
                                _ => {}
                            }
                        }
                    }
                    let child_nodes: Vec<_> = stmts.body().iter().collect();
                    if let Some(found) = self.infer_empty_hint(var, &child_nodes, &blk_env, kind) { return Some(found); }
                }
            }
            return None;
        }
        if let Some(if_n) = node.as_if_node() {
            if let Some(t) = self.scan_node_for_push(var, &if_n.predicate(), env, kind) { return Some(t); }
            let then_env = narrow_probe_env(&if_n.predicate(), true, env);
            if let Some(s) = if_n.statements() { let ns: Vec<_> = s.body().iter().collect(); if let Some(t) = self.infer_empty_hint(var, &ns, &then_env, kind) { return Some(t); } }
            if let Some(sub) = if_n.subsequent() {
                let mut else_env = narrow_probe_env(&if_n.predicate(), false, env);
                if let Some(el) = sub.as_else_node() { if let Some(s) = el.statements() { let ns: Vec<_> = s.body().iter().collect(); if let Some(t) = self.infer_empty_hint(var, &ns, &else_env, kind) { return Some(t); } } }
                else if let Some(t) = self.scan_node_for_push(var, &sub, &mut else_env, kind) { return Some(t); }
            }
        } else if let Some(un_n) = node.as_unless_node() {
            if let Some(t) = self.scan_node_for_push(var, &un_n.predicate(), env, kind) { return Some(t); }
            let then_env = narrow_probe_env(&un_n.predicate(), false, env);
            if let Some(s) = un_n.statements() { let ns: Vec<_> = s.body().iter().collect(); if let Some(t) = self.infer_empty_hint(var, &ns, &then_env, kind) { return Some(t); } }
            if let Some(el) = un_n.else_clause() {
                let else_env = narrow_probe_env(&un_n.predicate(), true, env);
                if let Some(s) = el.statements() { let ns: Vec<_> = s.body().iter().collect(); if let Some(t) = self.infer_empty_hint(var, &ns, &else_env, kind) { return Some(t); } }
            }
        } else if let Some(wh_n) = node.as_while_node() {
            if let Some(t) = self.scan_node_for_push(var, &wh_n.predicate(), env, kind) { return Some(t); }
            if let Some(s) = wh_n.statements() { let ns: Vec<_> = s.body().iter().collect(); if let Some(t) = self.infer_empty_hint(var, &ns, env, kind) { return Some(t); } }
        } else if let Some(ut_n) = node.as_until_node() {
            if let Some(t) = self.scan_node_for_push(var, &ut_n.predicate(), env, kind) { return Some(t); }
            if let Some(s) = ut_n.statements() { let ns: Vec<_> = s.body().iter().collect(); if let Some(t) = self.infer_empty_hint(var, &ns, env, kind) { return Some(t); } }
        } else if let Some(cs_n) = node.as_case_node() {
            for cond in cs_n.conditions().iter() { if let Some(s) = cond.as_when_node().and_then(|w| w.statements()) { let ns: Vec<_> = s.body().iter().collect(); if let Some(t) = self.infer_empty_hint(var, &ns, env, kind) { return Some(t); } } }
            if let Some(s) = cs_n.else_clause().and_then(|e| e.statements()) { let ns: Vec<_> = s.body().iter().collect(); if let Some(t) = self.infer_empty_hint(var, &ns, env, kind) { return Some(t); } }
        } else if let Some(cm_n) = node.as_case_match_node() {
            let subj_ty = cm_n.predicate().and_then(|p| self.probe_expr_type(&p, env));
            for cond in cm_n.conditions().iter() {
                if let Some(in_n) = cond.as_in_node() { if let Some(s) = in_n.statements() {
                    let arm_env = subj_ty.as_ref().map(|t| self.probe_in_arm_env(t, in_n.pattern(), env));
                    let ns: Vec<_> = s.body().iter().collect();
                    if let Some(t) = self.infer_empty_hint(var, &ns, arm_env.as_ref().unwrap_or(env), kind) { return Some(t); }
                } }
            }
            if let Some(s) = cm_n.else_clause().and_then(|e| e.statements()) { let ns: Vec<_> = s.body().iter().collect(); if let Some(t) = self.infer_empty_hint(var, &ns, env, kind) { return Some(t); } }
        }
        None
    }

    pub(super) fn infer_reduce_empty_array(
        &mut self,
        acc_param: &str,
        item_param: &str,
        item_ty: &Type,
        body_stmts: &ruby_prism::StatementsNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Option<Type> {
        let mut probe_env = env.clone();
        probe_env.insert(item_param.to_string(), item_ty.clone());
        let nodes: Vec<_> = body_stmts.body().iter().collect();
        self.infer_empty_array_hint(acc_param, &nodes, &probe_env)
    }
}

fn narrow_probe_env(pred: &Node<'_>, want_true: bool, env: &BTreeMap<String, Type>) -> BTreeMap<String, Type> {
    let mut out = env.clone();
    let mut vars = Vec::new();
    crate::body::narrow::collect_narrowed_vars(pred, want_true, &mut vars);
    for v in vars {
        if let Some(Type::Opt(inner)) = out.get(&v).cloned() {
            out.insert(v, *inner);
        }
    }
    out
}
