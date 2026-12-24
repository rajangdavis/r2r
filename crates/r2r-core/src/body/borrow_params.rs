//! Conservative AST escape analysis for borrow-only function/method parameters.
use crate::body::narrow::unwrap_parens;
use crate::body::struct_methods::{MethodCompileCtx, MethodKind};
use crate::body::{ExternSig, HelperSig};
use crate::types::{is_rust_kw, ScalarType, Type};
use ruby_prism::{Node, Visit};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Copy)]
enum BorrowCtx<'a> { None, OwnValue, Borrow, Exact(&'a Type) }
impl<'a> BorrowCtx<'a> {
    fn allows_param(&self, param_ty: &Type) -> bool {
        match self { BorrowCtx::None | BorrowCtx::OwnValue => false, BorrowCtx::Borrow => true, BorrowCtx::Exact(t) => *t == param_ty }
    }
    fn allows_struct_field(&self, fty: &Type, blocked_own: bool) -> bool {
        match self {
            BorrowCtx::None => false,
            BorrowCtx::OwnValue => !blocked_own,
            BorrowCtx::Borrow => true,
            BorrowCtx::Exact(t) => *t == fty,
        }
    }
}
#[allow(clippy::too_many_arguments)]
pub(super) fn find_borrow_only_params(
    stmts: &ruby_prism::StatementsNode<'_>, params: &[(String, Type)],
    mut_locals: &BTreeSet<String>, mutated_params: &BTreeSet<String>,
    helpers: &BTreeMap<String, HelperSig>, externs: &BTreeMap<String, ExternSig>,
    structs: &BTreeMap<String, Vec<(String, Type)>>, method_ctx: &MethodCompileCtx,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (name, ty) in params {
        let ok_ty = matches!(ty, Type::Scalar(ScalarType::String) | Type::List(_) | Type::Struct(_) | Type::Map(_) | Type::Set(_)) || matches!(ty, Type::Opaque(n) if matches!(n.as_str(), "R2rRegex" | "R2rFsStat" | "R2rFsEntry" | "Vec<u8>" | "R2rStringMatcher"));
        if name == "_" || !ok_ty || mut_locals.contains(name) || mutated_params.contains(name) { continue; }
        let mut scan = ParamBorrowScan {
            param: name, param_ty: ty, all_params: params, helpers, externs, structs, method_ctx,
            shadowed: BTreeSet::new(), escapes: false,
        };
        scan.visit_stmts(stmts);
        if !scan.escapes { out.insert(name.clone()); }
    }
    out
}
struct ParamBorrowScan<'a> {
    param: &'a str, param_ty: &'a Type, all_params: &'a [(String, Type)],
    helpers: &'a BTreeMap<String, HelperSig>, externs: &'a BTreeMap<String, ExternSig>,
    structs: &'a BTreeMap<String, Vec<(String, Type)>>, method_ctx: &'a MethodCompileCtx,
    shadowed: BTreeSet<String>, escapes: bool,
}
impl<'a> ParamBorrowScan<'a> {
    fn visit_stmts(&mut self, stmts: &ruby_prism::StatementsNode<'_>) {
        for node in stmts.body().iter() { self.visit(&node, BorrowCtx::None); if self.escapes { return; } }
    }
    fn is_param_read(&self, node: &Node<'_>) -> bool { named_read(node).is_some_and(|n| n == self.param) }
    fn unshadowed_param_ty(&self, name: &str) -> Option<&'a Type> {
        if self.shadowed.contains(name) { return None; }
        self.all_params.iter().find(|(p, _)| p == name).map(|(_, t)| t)
    }
    fn is_definite_non_opt_string(&self, node: &Node<'_>) -> bool {
        let unwrapped = unwrap_parens(node);
        let n = unwrapped.as_ref().unwrap_or(node);
        if n.as_string_node().is_some() || n.as_interpolated_string_node().is_some() || n.as_symbol_node().is_some() { return true; }
        if let Some(name) = named_read(n) {
            return self.unshadowed_param_ty(&name).is_some_and(|t| matches!(t, Type::Scalar(ScalarType::String) | Type::Enum { scalar: ScalarType::String, .. }));
        }
        n.as_call_node().is_some_and(|c| {
            if c.receiver().is_none() || c.block().is_some() { return false; }
            let cname = String::from_utf8_lossy(c.name().as_slice());
            if self.method_ctx.struct_method_sigs.keys().any(|(_, m)| m == cname.as_ref()) { return false; }
            matches!(
                cname.as_ref(),
                "to_s" | "strip" | "lstrip" | "rstrip" | "chomp" | "upcase" | "downcase" | "sub" | "gsub" | "replace" | "tr" | "delete_prefix" | "delete_suffix" | "join"
            )
        })
    }
    fn is_definite_str_or_map_recv(&self, node: &Node<'_>) -> bool {
        if self.is_definite_non_opt_string(node) || node.as_hash_node().is_some() { return true; }
        let unwrapped = unwrap_parens(node);
        named_read(unwrapped.as_ref().unwrap_or(node)).is_some_and(|name| {
            self.unshadowed_param_ty(&name).is_some_and(|t| matches!(t, Type::Scalar(ScalarType::String) | Type::Enum { scalar: ScalarType::String, .. } | Type::Map(_) | Type::Set(_)))
        })
    }
    fn is_definite_bytes_recv(&self, node: &Node<'_>) -> bool {
        let unwrapped = unwrap_parens(node);
        let n = unwrapped.as_ref().unwrap_or(node);
        if let Some(name) = named_read(n) {
            return self.unshadowed_param_ty(&name).is_some_and(|t| matches!(t, Type::Opaque(o) if o == "Vec<u8>"));
        }
        n.as_call_node().is_some_and(|c| {
            if c.block().is_some() { return false; }
            let cname = String::from_utf8_lossy(c.name().as_slice());
            if let Some(cr) = c.receiver().and_then(|r| r.as_constant_read_node()) {
                let k = String::from_utf8_lossy(cr.name().as_slice());
                return matches!((k.as_ref(), cname.as_ref()), ("Bytes", "new" | "empty" | "from_string") | ("File", "read_bytes" | "read_bytes!") | ("Base64", "decode" | "decode!"));
            }
            cname.as_ref() == "to_bytes" || (cname.as_ref() == "slice" && c.receiver().is_some_and(|r| self.is_definite_bytes_recv(&r)))
        })
    }
    fn direct_param_field_ty(&self, node: &Node<'_>) -> Option<&'a Type> {
        let Type::Struct(sname) = self.param_ty else { return None };
        let c = node.as_call_node()?;
        if c.arguments().is_some() || c.block().is_some() { return None; }
        let r = c.receiver()?;
        let unwrapped = unwrap_parens(&r);
        if !self.is_param_read(unwrapped.as_ref().unwrap_or(&r)) { return None; }
        let fname = String::from_utf8_lossy(c.name().as_slice());
        self.structs.get(sname)?.iter().find(|(f, _)| f == fname.as_ref()).map(|(_, t)| t)
    }
    fn ro_method_ok_for_ty(&self, ty: &Type, mname: &str, pos_args: &[Node<'_>], has_blk: bool, allow_non_copy_field: bool) -> bool {
        match ty {
            Type::Scalar(ScalarType::String) => !has_blk && match mname {
                "empty?" | "length" | "size" | "bytesize" | "start_with?" | "end_with?" | "include?"
                | "strip" | "lstrip" | "rstrip" | "chomp" | "upcase" | "downcase" | "chars" | "lines"
                | "split" | "sub" | "gsub" | "replace" | "index" | "[]" | "to_i" | "to_f" | "to_s" | "tr" | "match?"
                | "getbyte" | "to_bytes" | "find_byte" | "find_byte2" | "find_byte3" | "count_byte" | "memmem" | "nth_field" | "split_upto" => true,
                "==" | "!=" | "<" | "<=" | ">" | ">=" => pos_args.len() == 1 && self.is_definite_non_opt_string(&pos_args[0]),
                _ => false,
            },
            Type::List(_) => is_ro_list_method(mname),
            Type::Struct(sname) => !has_blk && {
                let is_field = pos_args.is_empty() && self.structs.get(sname).is_some_and(|fs| {
                    fs.iter().any(|(f, fty)| f == mname && (allow_non_copy_field || fty.is_copy_value()))
                });
                let is_ro = self.method_ctx.struct_method_sigs.get(&(sname.clone(), mname.to_string())).is_some_and(|s| !s.mutates_self);
                is_field || is_ro
            },
            Type::Map(_) => (!has_blk || mname == "each") && matches!(mname, "[]" | "fetch" | "key?" | "include?" | "has_key?" | "length" | "size" | "empty?" | "keys" | "values" | "each"),
            Type::Set(_) => (!has_blk || mname == "each") && matches!(mname, "include?" | "contains?" | "member?" | "length" | "size" | "empty?" | "to_a" | "each" | "union" | "intersection" | "difference" | "|" | "&" | "-"),
            Type::Opaque(n) if n == "R2rRegex" => !has_blk && matches!(mname, "match?" | "find" | "find_span" | "find_all" | "captures" | "sub" | "gsub" | "split" | "source"),
            Type::Opaque(n) if n == "R2rStringMatcher" => !has_blk && matches!(mname, "match?" | "find" | "count"),
            Type::Opaque(n) if n == "Vec<u8>" => !has_blk && match mname {
                "length" | "size" | "bytesize" | "empty?" | "getbyte" | "[]" | "slice" | "to_s_lossy" | "to_utf8!" | "to_utf8"
                | "start_with?" | "end_with?" | "contains_byte?" | "count_byte" | "find_byte" | "find_byte2" | "find_byte3" | "find" | "include?" => true,
                "==" | "!=" => pos_args.len() == 1 && self.is_definite_bytes_recv(&pos_args[0]),
                _ => false,
            },
            Type::Opaque(n) if n == "R2rFsStat" => !has_blk && matches!(mname, "size" | "disk_bytes" | "dev" | "ino" | "nlink" | "mtime_ms" | "is_dir?" | "is_file?" | "is_symlink?"),
            Type::Opaque(n) if n == "R2rFsEntry" => !has_blk && matches!(mname, "path" | "name" | "depth" | "is_dir?" | "is_file?" | "is_symlink?" | "size" | "disk_bytes" | "dev" | "ino" | "nlink" | "mtime_ms"),
            _ => false,
        }
    }
    fn struct_method_arg_ctx(&self, recv: Option<&Node<'_>>, mname: &str, idx: usize) -> Option<BorrowCtx<'a>> {
        if let Some(r) = recv {
            let unwrapped = unwrap_parens(r);
            if let Some(rname) = named_read(unwrapped.as_ref().unwrap_or(r)) {
                if let Some(Type::Struct(sname)) = self.unshadowed_param_ty(&rname) {
                    return self.method_ctx.struct_method_sigs.get(&(sname.clone(), mname.to_string())).and_then(|s| s.params.get(idx)).map(|(_, t)| BorrowCtx::Exact(t));
                }
            }
        }
        if is_builtin_method_name(mname) { return None; }
        let mut found = false;
        for ((_, sm_name), sig) in &self.method_ctx.struct_method_sigs {
            if sm_name == mname { found = true; if sig.params.get(idx).is_none_or(|(_, t)| t != self.param_ty) { return None; } }
        }
        found.then_some(BorrowCtx::Exact(self.param_ty))
    }
    fn recv_ctx(&self, recv: &Node<'_>, mname: &str, pos_args: &[Node<'_>], has_kw: bool, has_blk: bool) -> BorrowCtx<'a> {
        if has_kw { return BorrowCtx::None; }
        let unwrapped = unwrap_parens(recv);
        let rnode = unwrapped.as_ref().unwrap_or(recv);
        if !self.is_param_read(rnode) {
            return match self.direct_param_field_ty(rnode) {
                Some(fty) if self.ro_method_ok_for_ty(fty, mname, pos_args, has_blk, false) => BorrowCtx::Borrow,
                _ => BorrowCtx::None,
            };
        }
        if self.ro_method_ok_for_ty(self.param_ty, mname, pos_args, has_blk, true) { BorrowCtx::Borrow } else { BorrowCtx::None }
    }
    fn kind_arg_ctx(&self, mname: &str, idx: usize) -> Option<BorrowCtx<'a>> {
        match &self.method_ctx.kind {
            MethodKind::Struct(s) if self.method_ctx.known_struct_methods.contains(&(s.clone(), mname.to_string())) => {
                self.method_ctx.struct_method_sigs.get(&(s.clone(), mname.to_string())).and_then(|s| s.params.get(idx)).map(|(_, t)| BorrowCtx::Exact(t))
            }
            MethodKind::Module(m) if self.method_ctx.known_module_fns.contains(&(m.clone(), mname.to_string())) => {
                self.method_ctx.module_fns.get(&(m.clone(), mname.to_string())).and_then(|s| s.params.get(idx)).map(|(_, t)| BorrowCtx::Exact(t))
            }
            _ => None,
        }
    }
    fn pos_arg_ctx(&self, c: &ruby_prism::CallNode<'_>, mname: &str, pos_len: usize, idx: usize) -> BorrowCtx<'a> {
        let Some(recv) = c.receiver() else {
            if let Some(ctx) = self.kind_arg_ctx(mname, idx) { return ctx; }
            if let Some(sig) = self.helpers.get(mname) { return sig.args.get(idx).map_or(BorrowCtx::None, BorrowCtx::Exact); }
            if let Some(sig) = self.externs.get(mname) { return sig.args.get(idx).map_or(BorrowCtx::None, BorrowCtx::Exact); }
            return BorrowCtx::None;
        };
        if recv.as_self_node().is_some() { return self.kind_arg_ctx(mname, idx).unwrap_or(BorrowCtx::None); }
        if let Some(cr) = recv.as_constant_read_node() {
            let cname = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
            if self.method_ctx.known_module_fns.contains(&(cname.clone(), mname.to_string())) {
                return self.method_ctx.module_fns.get(&(cname, mname.to_string())).and_then(|s| s.params.get(idx)).map_or(BorrowCtx::None, |(_, t)| BorrowCtx::Exact(t));
            }
            return if stdlib_arg_borrow_ok(&cname, mname, idx, self.param_ty) { BorrowCtx::Borrow } else { BorrowCtx::None };
        }
        if let Some(ctx) = self.struct_method_arg_ctx(Some(&recv), mname, idx) { return ctx; }
        match mname {
            "==" | "!=" => if self.is_definite_non_opt_string(&recv) || (matches!(self.param_ty, Type::Opaque(n) if n == "Vec<u8>") && self.is_definite_bytes_recv(&recv)) { BorrowCtx::Borrow } else { BorrowCtx::None },
            "<" | "<=" | ">" | ">=" => if self.is_definite_non_opt_string(&recv) { BorrowCtx::Borrow } else { BorrowCtx::None },
            "include?" => if (*self.param_ty == Type::Scalar(ScalarType::String) && (self.is_definite_str_or_map_recv(&recv) || self.is_definite_bytes_recv(&recv))) || (matches!(self.param_ty, Type::Opaque(n) if n == "Vec<u8>") && self.is_definite_bytes_recv(&recv)) { BorrowCtx::Borrow } else { BorrowCtx::None },
            "start_with?" | "end_with?" | "split" | "sub" | "gsub" | "replace" | "index"
            | "delete_prefix" | "delete_suffix" | "chomp" | "tr" | "join" | "key?" | "has_key?"
            | "match?" | "find_span" | "find_all" | "captures" | "memmem" | "nth_field" | "split_upto" => BorrowCtx::Borrow,
            "count" if c.block().is_none() && pos_len == 1 => BorrowCtx::Borrow,
            "delete" | "contains?" | "member?" | "remove" => if *self.param_ty == Type::Scalar(ScalarType::String) { BorrowCtx::Borrow } else { BorrowCtx::None },
            "union" | "intersection" | "difference" | "|" | "&" | "-" => if matches!(self.param_ty, Type::Set(_)) { BorrowCtx::Borrow } else { BorrowCtx::None },
            "find" if c.block().is_none() => BorrowCtx::Borrow,
            "[]" if pos_len == 1 => BorrowCtx::Borrow,
            "fetch" | "str_eq?" | "str_cmp" if (mname == "fetch" && idx == 0) || (mname != "fetch" && idx == 1) => BorrowCtx::Borrow,
            "push" | "<<" => BorrowCtx::OwnValue,
            _ => BorrowCtx::None,
        }
    }
    fn visit_call(&mut self, c: &ruby_prism::CallNode<'_>, ctx: BorrowCtx<'_>) {
        if self.is_param_read(&c.as_node()) { if !ctx.allows_param(self.param_ty) { self.escapes = true; } return; }
        if c.block().is_some_and(|b| b.as_block_node().is_none()) { self.escapes = true; return; }
        let mname = String::from_utf8_lossy(c.name().as_slice()).into_owned();
        let (mut pos_args, mut kw_args) = (Vec::new(), Vec::new());
        if let Some(args) = c.arguments() {
            for arg in args.arguments().iter() {
                if let Some(kwh) = arg.as_keyword_hash_node() {
                    for el in kwh.elements().iter() {
                        let Some(assoc) = el.as_assoc_node() else { self.escapes = true; return; };
                        let Some(k) = crate::prism_util::as_symbol_or_string(&assoc.key()) else { self.escapes = true; return; };
                        kw_args.push((k, assoc.value()));
                    }
                } else { pos_args.push(arg); }
            }
        }
        if let Some(r) = c.receiver() {
            if let Type::Struct(sname) = self.param_ty {
                let has_parens = r.as_parentheses_node().is_some();
                let unwrapped = unwrap_parens(&r);
                if self.is_param_read(unwrapped.as_ref().unwrap_or(&r)) && pos_args.is_empty() && kw_args.is_empty() && c.block().is_none() {
                    if let Some((_, fty)) = self.structs.get(sname).and_then(|fs| fs.iter().find(|(f, _)| f == &mname)) {
                        if !fty.is_copy_value() && !ctx.allows_struct_field(fty, is_rust_kw(self.param) || has_parens) { self.escapes = true; }
                        return;
                    }
                }
            }
            let r_ctx = self.recv_ctx(&r, &mname, &pos_args, !kw_args.is_empty(), c.block().is_some());
            self.visit(&r, r_ctx); if self.escapes { return; }
        }
        let bare_known = match &self.method_ctx.kind {
            MethodKind::Struct(s) => self.method_ctx.known_struct_methods.contains(&(s.clone(), mname.clone())),
            MethodKind::Module(m) => self.method_ctx.known_module_fns.contains(&(m.clone(), mname.clone())),
            MethodKind::None => false,
        };
        let helper_sig = (c.receiver().is_none() && !bare_known).then(|| self.helpers.get(&mname)).flatten();
        let is_const_call = c.receiver().and_then(|r| r.as_constant_read_node()).is_some();
        let is_struct_new = is_const_call && mname == "new";
        for (idx, a) in pos_args.iter().enumerate() {
            let a_ctx = if kw_args.is_empty() || helper_sig.is_some() || is_const_call { self.pos_arg_ctx(c, &mname, pos_args.len(), idx) } else { BorrowCtx::None };
            self.visit(a, a_ctx); if self.escapes { return; }
        }
        for (kname, val) in kw_args {
            let k_ctx = if is_struct_new { BorrowCtx::OwnValue } else if let Some(sig) = helper_sig {
                sig.kw.iter().find(|k| k.name == kname).map_or(BorrowCtx::None, |k| BorrowCtx::Exact(&k.ty))
            } else { BorrowCtx::None };
            self.visit(&val, k_ctx); if self.escapes { return; }
        }
        if let Some(blk) = c.block().and_then(|b| b.as_block_node()) {
            let shadows = collect_block_shadows(&blk);
            if !shadows.iter().any(|s| s == self.param) {
                if let Some(b) = blk.body() {
                    let prev = self.shadowed.clone();
                    self.shadowed.extend(shadows);
                    self.visit(&b, BorrowCtx::None);
                    self.shadowed = prev;
                }
            }
        }
    }
    fn visit(&mut self, node: &Node<'_>, ctx: BorrowCtx<'_>) {
        if self.escapes { return; }
        if self.is_param_read(node) { if !ctx.allows_param(self.param_ty) { self.escapes = true; } return; }
        if let Some(s) = node.as_statements_node() { self.visit_stmts(&s); return; }
        if let Some(p) = node.as_parentheses_node() {
            if let Some(s) = p.body().and_then(|b| b.as_statements_node()) {
                let mut it = s.body().iter();
                if let Some(first) = it.next() {
                    if it.next().is_none() {
                        let inner_ctx = if matches!(ctx, BorrowCtx::OwnValue) { BorrowCtx::None } else { ctx };
                        self.visit(&first, inner_ctx);
                        return;
                    }
                }
                self.visit_stmts(&s);
            }
            return;
        }
        if let Some(c) = node.as_call_node() { self.visit_call(&c, ctx); return; }
        if let Some(n) = node.as_if_node() {
            self.visit(&n.predicate(), BorrowCtx::None);
            if let Some(s) = n.statements() { self.visit_stmts(&s); }
            if let Some(sub) = n.subsequent() { self.visit(&sub, BorrowCtx::None); } return;
        }
        if let Some(n) = node.as_unless_node() {
            self.visit(&n.predicate(), BorrowCtx::None);
            if let Some(s) = n.statements() { self.visit_stmts(&s); }
            if let Some(el) = n.else_clause() { if let Some(s) = el.statements() { self.visit_stmts(&s); } } return;
        }
        if let Some(n) = node.as_else_node() { if let Some(s) = n.statements() { self.visit_stmts(&s); } return; }
        if let Some(n) = node.as_and_node() { self.visit(&n.left(), BorrowCtx::None); self.visit(&n.right(), BorrowCtx::None); return; }
        if let Some(n) = node.as_or_node() { self.visit(&n.left(), BorrowCtx::None); self.visit(&n.right(), BorrowCtx::None); return; }
        if let Some(n) = node.as_while_node() { self.visit(&n.predicate(), BorrowCtx::None); if let Some(s) = n.statements() { self.visit_stmts(&s); } return; }
        if let Some(n) = node.as_until_node() { self.visit(&n.predicate(), BorrowCtx::None); if let Some(s) = n.statements() { self.visit_stmts(&s); } return; }
        if let Some(n) = node.as_case_node() {
            let p_ctx = if *self.param_ty == Type::Scalar(ScalarType::String) { BorrowCtx::Borrow } else { BorrowCtx::None };
            if let Some(p) = n.predicate() { self.visit(&p, p_ctx); }
            for cond in n.conditions().iter() {
                let Some(w) = cond.as_when_node() else { self.escapes = true; return; };
                for c in w.conditions().iter() { self.visit(&c, BorrowCtx::None); }
                if let Some(s) = w.statements() { self.visit_stmts(&s); }
            }
            if let Some(el) = n.else_clause() { self.visit(&el.as_node(), BorrowCtx::None); } return;
        }
        if let Some(n) = node.as_case_match_node() {
            let p_ctx = if *self.param_ty == Type::Scalar(ScalarType::String) { BorrowCtx::Borrow } else { BorrowCtx::None };
            if let Some(p) = n.predicate() { self.visit(&p, p_ctx); }
            for cond in n.conditions().iter() {
                let Some(in_n) = cond.as_in_node() else { self.escapes = true; return; };
                let (pat, guard) = split_guard(in_n.pattern());
                let mut pscan = PatternScan { bound: Vec::new(), pinned: false };
                pscan.visit(&pat); if pscan.pinned { self.escapes = true; return; }
                if !pscan.bound.iter().any(|b| b == self.param) {
                    let prev = self.shadowed.clone();
                    self.shadowed.extend(pscan.bound);
                    if let Some(g) = guard { self.visit(&g, BorrowCtx::None); }
                    if let Some(s) = in_n.statements() { self.visit_stmts(&s); }
                    self.shadowed = prev;
                }
            }
            if let Some(el) = n.else_clause() { self.visit(&el.as_node(), BorrowCtx::None); } return;
        }
        if let Some((wname, val)) = local_write_parts(node) {
            if wname == self.param.as_bytes() { self.escapes = true; return; }
            self.visit(&val, if node.as_local_variable_write_node().is_some() { BorrowCtx::OwnValue } else { BorrowCtx::None }); return;
        }
        if let Some(n) = node.as_call_operator_write_node() { if let Some(r) = n.receiver() { self.visit(&r, BorrowCtx::None); } self.visit(&n.value(), BorrowCtx::None); return; }
        if let Some(n) = node.as_index_operator_write_node() {
            if let Some(r) = n.receiver() { self.visit(&r, BorrowCtx::None); }
            let op = n.binary_operator().as_slice();
            let key_ok = *self.param_ty == Type::Scalar(ScalarType::String) && (op == b"+" || op == b"-") && n.arguments().as_ref().is_some_and(|a| a.arguments().len() == 1);
            if let Some(args) = n.arguments() { for a in args.arguments().iter() { self.visit(&a, if key_ok { BorrowCtx::Borrow } else { BorrowCtx::None }); } }
            self.visit(&n.value(), BorrowCtx::None); return;
        }
        if let Some(n) = node.as_interpolated_string_node() {
            let str_ty = Type::Scalar(ScalarType::String);
            for part in n.parts().iter() {
                if part.as_string_node().is_some() { continue; }
                let Some(emb) = part.as_embedded_statements_node() else { self.escapes = true; return; };
                if let Some(s) = emb.statements() {
                    let body: Vec<_> = s.body().iter().collect();
                    if body.len() == 1 { self.visit(&body[0], BorrowCtx::Exact(&str_ty)); } else { self.visit_stmts(&s); }
                }
            }
            return;
        }
        if let Some(n) = node.as_array_node() { for e in n.elements().iter() { self.visit(&e, BorrowCtx::OwnValue); } return; }
        if let Some(n) = node.as_hash_node() {
            for el in n.elements().iter() { let Some(a) = el.as_assoc_node() else { self.escapes = true; return; }; self.visit(&a.key(), BorrowCtx::OwnValue); self.visit(&a.value(), BorrowCtx::OwnValue); }
            return;
        }
        if let Some(n) = node.as_range_node() { if let Some(l) = n.left() { self.visit(&l, BorrowCtx::None); } if let Some(r) = n.right() { self.visit(&r, BorrowCtx::None); } return; }
        if let Some(n) = node.as_return_node() { if let Some(args) = n.arguments() { for a in args.arguments().iter() { self.visit(&a, BorrowCtx::None); } } return; }
        if node.as_string_node().is_some() || node.as_integer_node().is_some() || node.as_float_node().is_some()
            || node.as_true_node().is_some() || node.as_false_node().is_some() || node.as_nil_node().is_some()
            || node.as_symbol_node().is_some() || node.as_constant_read_node().is_some()
            || node.as_constant_path_node().is_some() || node.as_self_node().is_some()
            || node.as_next_node().is_some() || node.as_break_node().is_some()
            || node.as_regular_expression_node().is_some() || node.as_local_variable_read_node().is_some() { return; }
        self.escapes = true;
    }
}
fn collect_block_shadows(blk: &ruby_prism::BlockNode<'_>) -> Vec<String> {
    let Some(pnode) = blk.parameters() else { return Vec::new() };
    if pnode.as_it_parameters_node().is_some() { return vec!["it".to_string()]; }
    let Some(bp) = pnode.as_block_parameters_node() else { return Vec::new() };
    let mut out = Vec::new();
    for l in bp.locals().iter() {
        if let Some(v) = l.as_block_local_variable_node() { out.push(String::from_utf8_lossy(v.name().as_slice()).into_owned()); }
    }
    if let Some(pl) = bp.parameters() {
        for p in pl.requireds().iter() {
            if let Some(rp) = p.as_required_parameter_node() { out.push(String::from_utf8_lossy(rp.name().as_slice()).into_owned()); }
        }
        for p in pl.optionals().iter() {
            if let Some(op) = p.as_optional_parameter_node() { out.push(String::from_utf8_lossy(op.name().as_slice()).into_owned()); }
        }
        for p in pl.posts().iter() {
            if let Some(rp) = p.as_required_parameter_node() { out.push(String::from_utf8_lossy(rp.name().as_slice()).into_owned()); }
        }
    }
    out
}
fn is_ro_list_method(m: &str) -> bool {
    matches!(m, "length" | "size" | "empty?" | "[]" | "at" | "first" | "last" | "each" | "each_with_index" | "each_cons" | "zip" | "map" | "select" | "filter" | "reject" | "find" | "any?" | "all?" | "none?" | "one?" | "count" | "sum" | "min" | "max" | "join" | "take" | "drop" | "uniq" | "compact" | "flat_map" | "reverse" | "concat" | "append" | "sort" | "dedup" | "to_a")
}
fn local_write_parts<'a>(node: &Node<'a>) -> Option<(&'a [u8], Node<'a>)> {
    if let Some(n) = node.as_local_variable_write_node() { return Some((n.name().as_slice(), n.value())); }
    if let Some(n) = node.as_local_variable_operator_write_node() { return Some((n.name().as_slice(), n.value())); }
    if let Some(n) = node.as_local_variable_or_write_node() { return Some((n.name().as_slice(), n.value())); }
    node.as_local_variable_and_write_node().map(|n| (n.name().as_slice(), n.value()))
}
fn named_read(node: &Node<'_>) -> Option<String> {
    if let Some(lv) = node.as_local_variable_read_node() { return Some(String::from_utf8_lossy(lv.name().as_slice()).into_owned()); }
    let c = node.as_call_node()?;
    (c.receiver().is_none() && c.arguments().is_none() && c.block().is_none()).then(|| String::from_utf8_lossy(c.name().as_slice()).into_owned())
}
fn split_guard<'a>(pat: Node<'a>) -> (Node<'a>, Option<Node<'a>>) {
    if let Some(if_n) = pat.as_if_node() { if let Some(inner) = if_n.statements().and_then(|s| s.body().iter().next()) { return (inner, Some(if_n.predicate())); } }
    else if let Some(un_n) = pat.as_unless_node() { if let Some(inner) = un_n.statements().and_then(|s| s.body().iter().next()) { return (inner, Some(un_n.predicate())); } }
    (pat, None)
}
struct PatternScan { bound: Vec<String>, pinned: bool }
impl<'pr> Visit<'pr> for PatternScan {
    fn visit_local_variable_target_node(&mut self, node: &ruby_prism::LocalVariableTargetNode<'pr>) {
        self.bound.push(String::from_utf8_lossy(node.name().as_slice()).into_owned());
    }
    fn visit_pinned_variable_node(&mut self, _n: &ruby_prism::PinnedVariableNode<'pr>) { self.pinned = true; }
    fn visit_pinned_expression_node(&mut self, _n: &ruby_prism::PinnedExpressionNode<'pr>) { self.pinned = true; }
}
fn stdlib_arg_borrow_ok(cname: &str, mname: &str, idx: usize, param_ty: &Type) -> bool {
    if *param_ty == Type::Scalar(ScalarType::String) {
        return match cname {
            "Io" | "Fs" | "File" | "Dir" | "Path" | "Env" | "Crypto" | "Base64" | "Par" | "Proc" => true,
            "JSON" | "Json" => matches!(mname, "escape" | "str" | "kv" | "valid?" | "parse" | "compact" | "compact!" | "extract_path" | "extract_path!" | "extract_paths" | "extract_paths!" | "extract_length" | "extract_length!" | "scan_paths!" | "fast_parse" | "scan" | "each_element!" | "write_compact_raw!" | "write_escaped!"),
            "Regexp" => matches!(mname, "new" | "new!" | "compile" | "compile!" | "escape"),
            "Bytes" => matches!(mname, "from_string"),
            "StringMatcher" => matches!(mname, "new" | "new!"),
            _ => false,
        };
    }
    if matches!(param_ty, Type::Opaque(n) if n == "Vec<u8>") && cname == "Fs" && matches!(mname, "write_bytes" | "write_bytes!") && idx == 1 { return true; }
    if matches!(param_ty, Type::List(_)) && cname == "Set" && mname == "new" && idx == 0 { return true; }
    *param_ty == Type::list(Type::string()) && matches!((cname, mname, idx),
        ("Fs", "walk_files", 3) | ("JSON" | "Json", "array" | "object", 0) | ("JSON" | "Json", "extract_path" | "extract_path!", 1)
        | ("StringMatcher", "new" | "new!", 0)
        | ("Proc", "exec" | "exec!" | "run" | "run!" | "capture" | "capture!", 1)
        | ("Proc", "exec_in" | "exec_in!" | "run_in" | "run_in!" | "capture_in" | "capture_in!", 2)
    )
}
fn is_builtin_method_name(m: &str) -> bool {
    is_ro_list_method(m) || matches!(
        m,
        "bytesize" | "start_with?" | "end_with?" | "include?" | "strip" | "lstrip" | "rstrip" | "chomp"
        | "upcase" | "downcase" | "chars" | "lines" | "split" | "sub" | "gsub" | "replace" | "index"
        | "to_i" | "to_f" | "to_s" | "tr" | "match?" | "delete_prefix" | "delete_suffix"
        | "fetch" | "key?" | "has_key?" | "keys" | "values" | "delete"
        | "nil?" | "present?" | "unwrap_or" | "unwrap_or_else" | "and_then" | "map_err" | "ok?" | "err?"
        | "ok" | "err" | "try!" | "pop" | "push" | "<<" | "[]=" | "==" | "!=" | "<" | "<=" | ">" | ">="
        | "get" | "value" | "as_str" | "dig" | "str" | "int" | "as_i64" | "as_f64" | "bool" | "as_bool"
        | "array" | "type_name" | "string?" | "int?" | "float?" | "bool?" | "null?" | "array?" | "object?"
        | "valid?" | "to_json" | "to_json_sorted" | "to_pretty" | "str?" | "str_eq?" | "str_cmp" | "raw"
        | "write_object!" | "format_object" | "write_compact!" | "write_pretty!" | "write_compact_raw!" | "write_escaped!" | "each_element!" | "status" | "stdout" | "stderr"
        | "add" | "add?" | "insert" | "remove" | "contains?" | "member?" | "clear"
        | "union" | "intersection" | "difference" | "|" | "&" | "-"
        | "find_span" | "find_all" | "captures" | "source"
        | "disk_bytes" | "dev" | "ino" | "nlink" | "mtime_ms" | "is_dir?" | "is_file?" | "is_symlink?" | "path" | "name" | "depth"
        | "getbyte" | "to_bytes" | "find_byte" | "find_byte2" | "find_byte3" | "count_byte" | "memmem" | "nth_field" | "split_upto" | "slice" | "to_s_lossy" | "to_utf8!" | "to_utf8" | "contains_byte?" | "append"
    )
}
