//! AST-aware controller/concern `def` parameter extraction, cycle collection, and hygienic expansion.

use crate::ir::{AxumIr, ControllerDefSpec, LayoutLocalSpec};
use crate::reader::decl::bad_loc;
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::loc_byte_range;
use ruby_prism::Visit;
use std::collections::{BTreeMap, BTreeSet};

const MAX_EXPAND_DEPTH: usize = 12;

/// Extract required positional parameter names from a controller/concern `def` node.
pub fn extract_def_params(path: &str, source: &str, def_node: &ruby_prism::DefNode<'_>) -> Result<Vec<String>, CompileError> {
    let Some(params) = def_node.parameters() else { return Ok(Vec::new()); };
    let dname = std::str::from_utf8(def_node.name().as_slice()).unwrap_or("");
    if !params.optionals().is_empty() || params.rest().is_some() || !params.posts().is_empty() || !params.keywords().is_empty() || params.keyword_rest().is_some() || params.block().is_some() {
        return Err(bad_loc(path, source, &params.location(), "E-AXUM-CTRL", format!("`def {dname}` only supports required positional parameters")));
    }
    params.requireds().iter().map(|req| {
        let rp = req.as_required_parameter_node().ok_or_else(|| bad_loc(path, source, &req.location(), "E-AXUM-CTRL", format!("`def {dname}` only supports simple positional parameters")))?;
        Ok(std::str::from_utf8(rp.name().as_slice()).unwrap_or("").to_string())
    }).collect()
}

fn match_def_call<'a, 'b>(call: &ruby_prism::CallNode<'a>, defs: &BTreeMap<String, &'b ControllerDefSpec>, exclude: &[String]) -> Option<(&'b ControllerDefSpec, Vec<ruby_prism::Node<'a>>)> {
    if call.receiver().is_some() || call.block().is_some() { return None; }
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    if exclude.iter().any(|p| p == name) { return None; }
    let spec = *defs.get(name)?;
    match call.arguments() {
        None => spec.params.is_empty().then_some((spec, Vec::new())),
        Some(args) => {
            let items: Vec<_> = args.arguments().iter().collect();
            let ok = items.len() == spec.params.len() && items.iter().all(|a| a.as_keyword_hash_node().is_none() && a.as_splat_node().is_none() && a.as_block_argument_node().is_none());
            ok.then_some((spec, items))
        }
    }
}

/// Collect all controller `def` names called (0-arg or parameterized) within `body`.
pub fn collect_def_calls(body: &str, own_params: &[String], defs: &BTreeMap<String, &ControllerDefSpec>) -> Vec<String> {
    struct Finder<'a, 'b> { defs: &'a BTreeMap<String, &'b ControllerDefSpec>, exclude: &'a [String], calls: BTreeSet<String> }
    impl<'pr> Visit<'pr> for Finder<'_, 'pr> {
        fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
            if let Some((spec, _)) = match_def_call(node, self.defs, self.exclude) { self.calls.insert(spec.name.clone()); }
            ruby_prism::visit_call_node(self, node);
        }
    }
    let parsed = ruby_prism::parse(body.as_bytes());
    let mut finder = Finder { defs, exclude: own_params, calls: BTreeSet::new() };
    finder.visit(&parsed.node());
    finder.calls.into_iter().collect()
}

/// Expand controller/concern `def` calls in expression, assignment/return, and statement positions.
pub fn expand_controller_defs(body: &str, defs: &BTreeMap<String, &ControllerDefSpec>, depth: usize) -> String {
    let mut next_id = 0usize;
    expand_inner(body, defs, depth, &mut next_id)
}
fn expand_inner(body: &str, defs: &BTreeMap<String, &ControllerDefSpec>, depth: usize, next_id: &mut usize) -> String {
    if depth >= MAX_EXPAND_DEPTH || defs.is_empty() || body.trim().is_empty() { return body.to_string(); }
    let parsed = ruby_prism::parse(body.as_bytes());
    if parsed.errors().next().is_some() { return body.to_string(); }
    let mut exp = Expander { src: body, defs, next_id, need_parens: false, edits: Vec::new() };
    exp.visit(&parsed.node());
    if exp.edits.is_empty() { return body.to_string(); }
    expand_inner(&apply_edits(body, exp.edits), defs, depth + 1, next_id)
}
fn apply_edits(src: &str, mut edits: Vec<(usize, usize, String)>) -> String {
    edits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut out = src.to_string();
    for (s, e, repl) in edits { if s <= e && e <= out.len() { out.replace_range(s..e, &repl); } }
    out
}
fn slice_loc<'a>(src: &'a str, loc: &ruby_prism::Location<'_>) -> &'a str { let (s, e) = loc_byte_range(src, loc); src.get(s..e).unwrap_or("") }
fn is_single_expr_def(def: &ControllerDefSpec) -> bool {
    let parsed = ruby_prism::parse(def.body_source.as_bytes());
    let Some(prog) = parsed.node().as_program_node() else { return false; };
    let stmts: Vec<_> = prog.statements().body().iter().collect();
    parsed.errors().next().is_none() && stmts.len() == 1 && collect_local_writes(&def.body_source).is_empty() && {
        let s = &stmts[0];
        s.as_if_node().is_none() && s.as_unless_node().is_none() && s.as_return_node().is_none()
            && s.as_instance_variable_write_node().is_none() && s.as_multi_write_node().is_none()
    }
}
fn is_inlineable_literal(n: &ruby_prism::Node<'_>) -> bool {
    n.as_integer_node().is_some() || n.as_float_node().is_some() || n.as_symbol_node().is_some()
        || n.as_true_node().is_some() || n.as_false_node().is_some() || n.as_nil_node().is_some()
}
fn is_pure_arg(n: &ruby_prism::Node<'_>) -> bool {
    is_inlineable_literal(n) || n.as_string_node().is_some() || n.as_local_variable_read_node().is_some() || n.as_instance_variable_read_node().is_some()
}
fn param_use_counts(body: &str, params: &[String]) -> BTreeMap<String, usize> {
    struct Cf<'a> { params: &'a [String], sh: Vec<BTreeSet<String>>, counts: BTreeMap<String, usize> }
    impl Cf<'_> {
        fn hit(&mut self, b: &[u8]) { if let Ok(s) = std::str::from_utf8(b) { if !self.sh.iter().any(|m| m.contains(s)) && self.params.iter().any(|p| p == s) { *self.counts.entry(s.to_string()).or_default() += 1; } } }
    }
    impl<'pr> Visit<'pr> for Cf<'_> {
        fn visit_block_node(&mut self, n: &ruby_prism::BlockNode<'pr>) { self.sh.push(collect_block_params(n)); if let Some(b) = n.body() { self.visit(&b); } self.sh.pop(); }
        fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) { self.hit(n.name().as_slice()); }
        fn visit_call_node(&mut self, n: &ruby_prism::CallNode<'pr>) {
            if n.receiver().is_none() && n.arguments().is_none() && n.block().is_none() && n.opening_loc().is_none() { self.hit(n.name().as_slice()); }
            ruby_prism::visit_call_node(self, n);
        }
    }
    let parsed = ruby_prism::parse(body.as_bytes());
    let mut cf = Cf { params, sh: Vec::new(), counts: BTreeMap::new() };
    cf.visit(&parsed.node());
    cf.counts
}
fn can_inline_expr_directly(def: &ControllerDefSpec, args: &[ruby_prism::Node<'_>]) -> bool {
    if !is_single_expr_def(def) { return false; }
    if def.params.is_empty() { return true; }
    let counts = param_use_counts(&def.body_source, &def.params);
    def.params.iter().zip(args.iter()).all(|(p, a)| is_pure_arg(a) || counts.get(p).copied().unwrap_or(0) <= 1)
}
fn is_op_name(name: &[u8]) -> bool {
    matches!(name, b"+" | b"-" | b"*" | b"/" | b"%" | b"==" | b"!=" | b"<" | b"<=" | b">" | b">=" | b"<=>" | b"|" | b"&" | b"^")
}
fn is_simple_atom(n: &ruby_prism::Node<'_>) -> bool {
    is_inlineable_literal(n) || n.as_string_node().is_some() || n.as_interpolated_string_node().is_some()
        || n.as_local_variable_read_node().is_some() || n.as_instance_variable_read_node().is_some()
        || n.as_hash_node().is_some() || n.as_array_node().is_some() || n.as_parentheses_node().is_some()
        || n.as_call_node().is_some_and(|c| !is_op_name(c.name().as_slice()) && (c.arguments().is_none() || c.opening_loc().is_some() || c.name().as_slice() == b"[]"))
}
fn expr_needs_parens(src: &str) -> bool {
    let parsed = ruby_prism::parse(src.as_bytes());
    let Some(prog) = parsed.node().as_program_node() else { return true; };
    let stmts: Vec<_> = prog.statements().body().iter().collect();
    stmts.len() != 1 || !is_simple_atom(&stmts[0])
}
fn collect_block_params(block: &ruby_prism::BlockNode<'_>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(ps) = block.parameters().and_then(|p| p.as_block_parameters_node()).and_then(|bp| bp.parameters()) else { return out; };
    for n in ps.requireds().iter().chain(ps.posts().iter()) {
        if let Some(r) = n.as_required_parameter_node() { if let Ok(s) = std::str::from_utf8(r.name().as_slice()) { out.insert(s.to_string()); } }
    }
    for n in ps.optionals().iter() {
        if let Some(o) = n.as_optional_parameter_node() { if let Ok(s) = std::str::from_utf8(o.name().as_slice()) { out.insert(s.to_string()); } }
    }
    out
}
fn collect_local_writes(body: &str) -> BTreeSet<String> {
    struct Wf { sh: Vec<BTreeSet<String>>, w: BTreeSet<String> }
    impl Wf { fn rec(&mut self, b: &[u8]) { if let Ok(s) = std::str::from_utf8(b) { if !self.sh.iter().any(|m| m.contains(s)) { self.w.insert(s.to_string()); } } } }
    impl<'pr> Visit<'pr> for Wf {
        fn visit_block_node(&mut self, n: &ruby_prism::BlockNode<'pr>) { self.sh.push(collect_block_params(n)); if let Some(b) = n.body() { self.visit(&b); } self.sh.pop(); }
        fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) { self.rec(n.name().as_slice()); self.visit(&n.value()); }
        fn visit_local_variable_or_write_node(&mut self, n: &ruby_prism::LocalVariableOrWriteNode<'pr>) { self.rec(n.name().as_slice()); self.visit(&n.value()); }
        fn visit_local_variable_and_write_node(&mut self, n: &ruby_prism::LocalVariableAndWriteNode<'pr>) { self.rec(n.name().as_slice()); self.visit(&n.value()); }
        fn visit_local_variable_operator_write_node(&mut self, n: &ruby_prism::LocalVariableOperatorWriteNode<'pr>) { self.rec(n.name().as_slice()); self.visit(&n.value()); }
        fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) { self.rec(n.name().as_slice()); }
    }
    let parsed = ruby_prism::parse(body.as_bytes());
    let mut wf = Wf { sh: Vec::new(), w: BTreeSet::new() };
    wf.visit(&parsed.node());
    wf.w
}
fn rename_identifiers(body: &str, map: &BTreeMap<String, String>, rw: bool) -> String {
    if map.is_empty() { return body.to_string(); }
    struct Ren<'a> { src: &'a str, map: &'a BTreeMap<String, String>, rw: bool, sh: Vec<BTreeSet<String>>, edits: Vec<(usize, usize, String)> }
    impl Ren<'_> {
        fn get(&self, b: &[u8]) -> Option<&str> { let s = std::str::from_utf8(b).ok()?; (!self.sh.iter().any(|m| m.contains(s))).then(|| self.map.get(s).map(String::as_str)).flatten() }
        fn push(&mut self, loc: &ruby_prism::Location<'_>, r: &str) { let (s, e) = loc_byte_range(self.src, loc); self.edits.push((s, e, r.to_string())); }
        fn pw(&mut self, name: &[u8], loc: &ruby_prism::Location<'_>) { if self.rw { if let Some(r) = self.get(name).map(str::to_string) { self.push(loc, &r); } } }
    }
    impl<'pr> Visit<'pr> for Ren<'_> {
        fn visit_block_node(&mut self, n: &ruby_prism::BlockNode<'pr>) { self.sh.push(collect_block_params(n)); if let Some(b) = n.body() { self.visit(&b); } self.sh.pop(); }
        fn visit_assoc_node(&mut self, n: &ruby_prism::AssocNode<'pr>) {
            if let Some(imp) = n.value().as_implicit_node() {
                let hit = imp.value().as_local_variable_read_node().and_then(|l| self.get(l.name().as_slice()))
                    .or_else(|| imp.value().as_call_node().filter(|c| c.receiver().is_none() && c.arguments().is_none()).and_then(|c| self.get(c.name().as_slice())));
                if let Some(r) = hit { let (_, e) = loc_byte_range(self.src, &n.location()); self.edits.push((e, e, format!(" {r}"))); }
                return;
            }
            ruby_prism::visit_assoc_node(self, n);
        }
        fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) { if let Some(r) = self.get(n.name().as_slice()).map(str::to_string) { self.push(&n.location(), &r); } }
        fn visit_call_node(&mut self, n: &ruby_prism::CallNode<'pr>) {
            if n.receiver().is_none() && n.arguments().is_none() && n.block().is_none() && n.opening_loc().is_none() {
                if let Some(r) = self.get(n.name().as_slice()).map(str::to_string) { self.push(&n.location(), &r); return; }
            }
            ruby_prism::visit_call_node(self, n);
        }
        fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) { self.pw(n.name().as_slice(), &n.name_loc()); self.visit(&n.value()); }
        fn visit_local_variable_or_write_node(&mut self, n: &ruby_prism::LocalVariableOrWriteNode<'pr>) { self.pw(n.name().as_slice(), &n.name_loc()); self.visit(&n.value()); }
        fn visit_local_variable_and_write_node(&mut self, n: &ruby_prism::LocalVariableAndWriteNode<'pr>) { self.pw(n.name().as_slice(), &n.name_loc()); self.visit(&n.value()); }
        fn visit_local_variable_operator_write_node(&mut self, n: &ruby_prism::LocalVariableOperatorWriteNode<'pr>) { self.pw(n.name().as_slice(), &n.name_loc()); self.visit(&n.value()); }
        fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) { self.pw(n.name().as_slice(), &n.location()); }
    }
    let parsed = ruby_prism::parse(body.as_bytes());
    let mut r = Ren { src: body, map, rw, sh: Vec::new(), edits: Vec::new() };
    r.visit(&parsed.node());
    apply_edits(body, r.edits)
}
fn substitute_expr_def(def: &ControllerDefSpec, args: &[ruby_prism::Node<'_>], caller_src: &str) -> String {
    let map: BTreeMap<_, _> = def.params.iter().zip(args.iter()).map(|(p, a)| {
        let raw = slice_loc(caller_src, &a.location()).trim();
        (p.clone(), if is_simple_atom(a) { raw.to_string() } else { format!("({raw})") })
    }).collect();
    rename_identifiers(&def.body_source, &map, false).trim().to_string()
}
fn expand_hygienic_def(def: &ControllerDefSpec, args: &[ruby_prism::Node<'_>], caller_src: &str, next_id: &mut usize) -> (Vec<String>, String) {
    *next_id += 1; let id = *next_id;
    let writes = collect_local_writes(&def.body_source);
    let (mut map, mut prefix) = (BTreeMap::new(), Vec::new());
    for (p, a) in def.params.iter().zip(args.iter()) {
        let raw = slice_loc(caller_src, &a.location()).trim();
        if !writes.contains(p) && is_inlineable_literal(a) { map.insert(p.clone(), raw.to_string()); }
        else { let h = format!("__in_{id}_{p}"); prefix.push(format!("{h} = {raw}")); map.insert(p.clone(), h); }
    }
    for w in &writes { map.entry(w.clone()).or_insert_with(|| format!("__in_{id}_{w}")); }
    let renamed = rename_identifiers(&def.body_source, &map, true);
    let parsed = ruby_prism::parse(renamed.as_bytes());
    let Some(prog) = parsed.node().as_program_node() else { return (prefix, renamed.trim().to_string()); };
    let stmts: Vec<_> = prog.statements().body().iter().collect();
    if stmts.len() <= 1 { return (prefix, renamed.trim().to_string()); }
    let ((s0, _), (_, ep)) = (loc_byte_range(&renamed, &stmts[0].location()), loc_byte_range(&renamed, &stmts[stmts.len() - 2].location()));
    if !renamed[s0..ep].trim().is_empty() { prefix.push(renamed[s0..ep].trim().to_string()); }
    let (ls, le) = loc_byte_range(&renamed, &stmts[stmts.len() - 1].location());
    (prefix, renamed[ls..le].trim().to_string())
}
struct Expander<'a, 'b> { src: &'a str, defs: &'a BTreeMap<String, &'b ControllerDefSpec>, next_id: &'a mut usize, need_parens: bool, edits: Vec<(usize, usize, String)> }
impl Expander<'_, '_> {
    fn push(&mut self, loc: &ruby_prism::Location<'_>, text: String) { let (s, e) = loc_byte_range(self.src, loc); self.edits.push((s, e, text)); }
    fn expand_any(&mut self, spec: &ControllerDefSpec, args: &[ruby_prism::Node<'_>]) -> (Vec<String>, String) {
        if can_inline_expr_directly(spec, args) { (Vec::new(), substitute_expr_def(spec, args, self.src)) } else { expand_hygienic_def(spec, args, self.src, self.next_id) }
    }
    fn expand_assign(&mut self, lhs: &str, val: &ruby_prism::Node<'_>) -> Option<(Vec<String>, String)> {
        let (spec, args) = match_def_call(&val.as_call_node()?, self.defs, &[])?;
        let (prefix, tail) = self.expand_any(spec, &args);
        Some((prefix, format!("{lhs} = {tail}")))
    }
    fn expand_stmt_core(&mut self, stmt: &ruby_prism::Node<'_>) -> Option<(Vec<String>, String)> {
        if let Some(call) = stmt.as_call_node() { let (s, a) = match_def_call(&call, self.defs, &[])?; return Some(self.expand_any(s, &a)); }
        if let Some(w) = stmt.as_local_variable_write_node() { return self.expand_assign(slice_loc(self.src, &w.name_loc()), &w.value()); }
        if let Some(w) = stmt.as_instance_variable_write_node() { return self.expand_assign(slice_loc(self.src, &w.name_loc()), &w.value()); }
        if let Some(ret) = stmt.as_return_node() {
            let mut it = ret.arguments()?.arguments().iter();
            let first = it.next()?; if it.next().is_some() { return None; }
            let (spec, args) = match_def_call(&first.as_call_node()?, self.defs, &[])?;
            let (prefix, tail) = self.expand_any(spec, &args);
            return Some((prefix, if tail.trim_start().starts_with("return ") { tail } else { format!("return {tail}") }));
        }
        None
    }
    fn join_stmt(mut p: Vec<String>, m: String) -> String { if !m.is_empty() { p.push(m); } p.join("\n") }
    fn try_mod(&mut self, kw: &str, pred: &ruby_prism::Node<'_>, stmts: Option<ruby_prism::StatementsNode<'_>>, full: &ruby_prism::Location<'_>) -> bool {
        let Some(body) = stmts.map(|s| s.body().iter().collect::<Vec<_>>()).filter(|v| v.len() == 1) else { return false; };
        let Some((prefix, main)) = self.expand_stmt_core(&body[0]) else { return false; };
        if prefix.is_empty() { self.push(&body[0].location(), main); self.need_parens = false; self.visit(pred); }
        else { let cond = slice_loc(self.src, &pred.location()).trim(); self.push(full, format!("{kw} {cond}\n{}\nend", Self::join_stmt(prefix, main))); }
        true
    }
}
impl<'pr> Visit<'pr> for Expander<'_, '_> {
    fn visit_statements_node(&mut self, node: &ruby_prism::StatementsNode<'pr>) {
        for stmt in node.body().iter() {
            if let Some(if_n) = stmt.as_if_node() {
                if if_n.if_keyword_loc().is_some() && if_n.end_keyword_loc().is_none() && if_n.subsequent().is_none()
                    && self.try_mod("if", &if_n.predicate(), if_n.statements(), &stmt.location()) { continue; }
            } else if let Some(un_n) = stmt.as_unless_node() {
                if un_n.end_keyword_loc().is_none() && un_n.else_clause().is_none()
                    && self.try_mod("unless", &un_n.predicate(), un_n.statements(), &stmt.location()) { continue; }
            }
            if let Some((prefix, main)) = self.expand_stmt_core(&stmt) { self.push(&stmt.location(), Self::join_stmt(prefix, main)); continue; }
            self.need_parens = false; self.visit(&stmt);
        }
    }
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if let Some((spec, args)) = match_def_call(node, self.defs, &[]) {
            if can_inline_expr_directly(spec, &args) {
                let exp = substitute_expr_def(spec, &args, self.src);
                let repl = if self.need_parens && expr_needs_parens(&exp) { format!("({exp})") } else { exp };
                self.push(&node.location(), repl); return;
            }
        }
        let (saved, op) = (self.need_parens, is_op_name(node.name().as_slice()));
        if let Some(r) = node.receiver() { self.need_parens = true; self.visit(&r); }
        if let Some(a) = node.arguments() { self.need_parens = op; self.visit_arguments_node(&a); }
        if let Some(b) = node.block() { self.need_parens = false; self.visit(&b); }
        self.need_parens = saved;
    }
}

struct RenderSite { view: String, layout: Option<String>, frame_opt_out: bool, span: (usize, usize) }
fn parse_render_call(src: &str, call: &ruby_prism::CallNode<'_>) -> Option<RenderSite> {
    if call.receiver().is_some() || call.name().as_slice() != b"render" { return None; }
    let args: Vec<_> = call.arguments()?.arguments().iter().collect();
    let mut view: Option<String> = None;
    let mut layout: Option<String> = None;
    let mut frame_opt_out = false;
    for arg in &args {
        if let Some(kh) = arg.as_keyword_hash_node() {
            for elem in kh.elements().iter() {
                let Some(a) = elem.as_assoc_node() else { continue; };
                let Some(k) = r2r_core::prism_util::as_symbol_or_string(&a.key()) else { continue; };
                match k.as_str() {
                    "partial" | "html" => { view = r2r_core::prism_util::as_symbol_or_string(&a.value()); if k == "partial" { layout = Some(String::new()); } }
                    "layout" => {
                        if r2r_core::prism_util::as_bool(&a.value()) == Some(false) { layout = Some(String::new()); }
                        else if let Some(s) = r2r_core::prism_util::as_symbol_or_string(&a.value()) { layout = Some(s); }
                    }
                    "frame_layout" => { if r2r_core::prism_util::as_bool(&a.value()) == Some(false) { frame_opt_out = true; } }
                    "json" | "plain" | "turbo_stream" => return None,
                    _ => {}
                }
            }
        } else if view.is_none() {
            view = r2r_core::prism_util::as_symbol_or_string(arg);
        }
    }
    Some(RenderSite { view: view?, layout, frame_opt_out, span: loc_byte_range(src, &call.location()) })
}

fn collect_render_sites(body: &str) -> Vec<RenderSite> {
    struct Rv<'a> { src: &'a str, sites: Vec<RenderSite> }
    impl<'pr> Visit<'pr> for Rv<'_> {
        fn visit_call_node(&mut self, n: &ruby_prism::CallNode<'pr>) {
            if let Some(s) = parse_render_call(self.src, n) { self.sites.push(s); }
            ruby_prism::visit_call_node(self, n);
        }
    }
    let parsed = ruby_prism::parse(body.as_bytes());
    let mut rv = Rv { src: body, sites: Vec::new() };
    rv.visit(&parsed.node());
    rv.sites
}

fn needed_locals_for_site(ir: &AxumIr, s: &RenderSite, locals: &[LayoutLocalSpec]) -> Option<Vec<LayoutLocalSpec>> {
    let tfl = if s.frame_opt_out { None } else { ir.turbo_frame_layout.as_deref() };
    let vars = ir.html.view_referenced_vars(&s.view, s.layout.as_deref(), tfl)?;
    Some(locals.iter().filter(|l| vars.contains(&l.name)).cloned().collect())
}

/// Prune `layout_locals` to variables actually referenced by rendered views/layouts (or the action),
/// and hoist layout locals inside early `return render(...) if cond` guards when the main render is `layout: false`.
pub fn prune_and_scope_layout_locals(
    ir: &AxumIr,
    action: &str,
    locals: &[LayoutLocalSpec],
    defs: &BTreeMap<String, &ControllerDefSpec>,
) -> (String, Vec<LayoutLocalSpec>) {
    if !ir.has_views() || locals.is_empty() { return (action.to_string(), locals.to_vec()); }
    let sites = collect_render_sites(action);
    if sites.is_empty() { return (action.to_string(), locals.to_vec()); }
    let parsed = ruby_prism::parse(action.as_bytes());
    let mut rewritten = action.to_string();
    let mut scoped_spans: Vec<(usize, usize)> = Vec::new();
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let main_has_layout = sites.iter().any(|s| s.layout.as_deref() != Some("") && !is_early_return_guard(action, s.span));
    if !main_has_layout {
        if let Some(prog) = parsed.node().as_program_node() {
            for st in prog.statements().body().iter() {
                let guard = if let Some(if_n) = st.as_if_node().filter(|n| n.subsequent().is_none()) {
                    if_n.statements().map(|s| ("if", if_n.predicate(), s, if_n.location()))
                } else if let Some(un_n) = st.as_unless_node().filter(|n| n.else_clause().is_none()) {
                    un_n.statements().map(|s| ("unless", un_n.predicate(), s, un_n.location()))
                } else { None };
                let Some((kw, pred, body_stmts, full_loc)) = guard else { continue; };
                let items: Vec<_> = body_stmts.body().iter().collect();
                if items.len() != 1 { continue; }
                let Some(ret) = items[0].as_return_node() else { continue; };
                let Some(args) = ret.arguments() else { continue; };
                let rargs: Vec<_> = args.arguments().iter().collect();
                if rargs.len() != 1 { continue; }
                let Some(rc) = rargs[0].as_call_node() else { continue; };
                let Some(site) = parse_render_call(action, &rc) else { continue; };
                let Some(glocals) = needed_locals_for_site(ir, &site, locals) else { continue; };
                let cond_src = slice_loc(action, &pred.location());
                let ret_src = slice_loc(action, &ret.location());
                let glocals: Vec<LayoutLocalSpec> = glocals.into_iter().filter(|l| !ret_src.contains(&format!("{}:", l.name))).collect();
                let raw = glocals.iter().map(|l| format!("{} = {}", l.name, l.expr)).collect::<Vec<_>>().join("\n");
                let expanded = expand_controller_defs(&raw, defs, 0);
                let names: Vec<String> = glocals.iter().map(|l| l.name.clone()).collect();
                let merged_ret = super::controllers_rails::merge_locals(ret_src, &names);
                let repl = if expanded.trim().is_empty() {
                    format!("{kw} {cond_src}\n  {merged_ret}\nend")
                } else {
                    format!("{kw} {cond_src}\n{expanded}\n  {merged_ret}\nend")
                };
                let (s, e) = loc_byte_range(action, &full_loc);
                edits.push((s, e, repl));
                scoped_spans.push(site.span);
            }
        }
        if !edits.is_empty() { rewritten = apply_edits(action, edits); }
    }
    let mut needed = BTreeSet::new();
    for site in &sites {
        if scoped_spans.contains(&site.span) { continue; }
        let Some(site_locals) = needed_locals_for_site(ir, site, locals) else {
            return (action.to_string(), locals.to_vec());
        };
        for l in site_locals { needed.insert(l.name); }
    }
    if scoped_spans.len() == sites.len() {
        return (rewritten, Vec::new());
    }
    let kept: Vec<LayoutLocalSpec> = locals.iter().filter(|l| needed.contains(&l.name) || action.contains(&l.name)).cloned().collect();
    (rewritten, kept)
}

fn is_early_return_guard(action: &str, span: (usize, usize)) -> bool {
    let prefix = action.get(..span.0).unwrap_or("");
    let line_start = prefix.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_before = action.get(line_start..span.0).unwrap_or("").trim_start();
    line_before.starts_with("return ")
}
