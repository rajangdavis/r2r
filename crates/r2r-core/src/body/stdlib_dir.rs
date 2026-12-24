//! Lowering for `FsStat`, `FsEntry`, `Fs` metadata ops, `Dir.entries!`, `Dir.walk!`, `Par.walk!`, and `Par.walk_entries!`.

use crate::body::calls::split_call_args;
use crate::body::control::strip_single_outer_parens;
use crate::body::narrow::unwrap_parens;
use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{rust_local_ident, ScalarType, Type};
use r2r_zero::EffectMask;
use std::collections::{BTreeMap, BTreeSet};

const FS_STAT_METHODS: &[&str] = &[
    "size", "disk_bytes", "dev", "ino", "nlink", "mtime_ms",
    "is_dir?", "is_file?", "is_symlink?",
];

const FS_ENTRY_METHODS: &[&str] = &[
    "path", "name", "depth", "is_dir?", "is_file?", "is_symlink?",
    "size", "disk_bytes", "dev", "ino", "nlink", "mtime_ms",
];

const DIR_METHODS: &[&str] = &["entries", "entries!", "walk!"];
const DIR_ENTRIES_KWS: &[&str] = &["stat"];
const WALK_KWS: &[&str] = &["max_depth", "hidden", "follow_symlinks", "stat"];

pub(super) fn fs_stat_ty() -> Type { Type::Opaque("R2rFsStat".to_string()) }
pub(super) fn fs_entry_ty() -> Type { Type::Opaque("R2rFsEntry".to_string()) }

struct WalkOpts { max_depth: String, hidden: String, follow_symlinks: String, stat: String }

fn entry_var_name(node: &ruby_prism::Node<'_>) -> Option<String> {
    let unw = unwrap_parens(node);
    let n = unw.as_ref().unwrap_or(node);
    if let Some(lv) = n.as_local_variable_read_node() {
        return Some(String::from_utf8_lossy(lv.name().as_slice()).into_owned());
    }
    let c = n.as_call_node()?;
    (c.receiver().is_none() && c.arguments().is_none() && c.block().is_none())
        .then(|| String::from_utf8_lossy(c.name().as_slice()).into_owned())
}

fn block_shadows_name(blk: &ruby_prism::BlockNode<'_>, name: &str) -> bool {
    let Some(pnode) = blk.parameters() else { return false; };
    if pnode.as_it_parameters_node().is_some() { return name == "it"; }
    let Some(bp) = pnode.as_block_parameters_node() else { return false; };
    if bp.locals().iter().any(|l| l.as_block_local_variable_node().is_some_and(|v| v.name().as_slice() == name.as_bytes())) { return true; }
    let Some(pl) = bp.parameters() else { return false; };
    pl.requireds().iter().any(|p| p.as_required_parameter_node().is_some_and(|r| r.name().as_slice() == name.as_bytes()))
        || pl.optionals().iter().any(|p| p.as_optional_parameter_node().is_some_and(|o| o.name().as_slice() == name.as_bytes()))
        || pl.posts().iter().any(|p| p.as_required_parameter_node().is_some_and(|r| r.name().as_slice() == name.as_bytes()))
}

struct EntryPathScan<'a> { param: &'a str, needs_path: bool }

impl<'a> EntryPathScan<'a> {
    fn visit_stmts(&mut self, stmts: &ruby_prism::StatementsNode<'_>) {
        for n in stmts.body().iter() { self.visit(&n); if self.needs_path { return; } }
    }
    fn visit(&mut self, node: &ruby_prism::Node<'_>) {
        if self.needs_path { return; }
        if entry_var_name(node).is_some_and(|v| v == self.param) { self.needs_path = true; return; }
        if let Some(s) = node.as_statements_node() { self.visit_stmts(&s); return; }
        if let Some(p) = node.as_parentheses_node() { if let Some(b) = p.body() { self.visit(&b); } return; }
        if let Some(c) = node.as_call_node() {
            let m = c.name().as_slice();
            if c.block().is_none() && c.arguments().is_none_or(|a| a.arguments().is_empty()) {
                if let Some(r) = c.receiver() {
                    if entry_var_name(&r).is_some_and(|v| v == self.param) {
                        if !matches!(m, b"depth" | b"is_dir?" | b"is_file?" | b"is_symlink?" | b"size" | b"disk_bytes" | b"dev" | b"ino" | b"nlink" | b"mtime_ms") {
                            self.needs_path = true;
                        }
                        return;
                    }
                }
            }
            if let Some(r) = c.receiver() { self.visit(&r); }
            if let Some(args) = c.arguments() { for a in args.arguments().iter() { self.visit(&a); } }
            if let Some(blk) = c.block() {
                let Some(bn) = blk.as_block_node() else { self.needs_path = true; return; };
                if !block_shadows_name(&bn, self.param) { if let Some(b) = bn.body() { self.visit(&b); } }
            }
            return;
        }
        if let Some(n) = node.as_if_node() {
            self.visit(&n.predicate());
            if let Some(s) = n.statements() { self.visit_stmts(&s); }
            if let Some(sub) = n.subsequent() { self.visit(&sub); } return;
        }
        if let Some(n) = node.as_unless_node() {
            self.visit(&n.predicate());
            if let Some(s) = n.statements() { self.visit_stmts(&s); }
            if let Some(el) = n.else_clause() { if let Some(s) = el.statements() { self.visit_stmts(&s); } } return;
        }
        if let Some(n) = node.as_else_node() { if let Some(s) = n.statements() { self.visit_stmts(&s); } return; }
        if let Some(n) = node.as_and_node() { self.visit(&n.left()); self.visit(&n.right()); return; }
        if let Some(n) = node.as_or_node() { self.visit(&n.left()); self.visit(&n.right()); return; }
        if let Some(n) = node.as_while_node() { self.visit(&n.predicate()); if let Some(s) = n.statements() { self.visit_stmts(&s); } return; }
        if let Some(n) = node.as_until_node() { self.visit(&n.predicate()); if let Some(s) = n.statements() { self.visit_stmts(&s); } return; }
        if let Some(n) = node.as_local_variable_write_node() { if n.name().as_slice() == self.param.as_bytes() { self.needs_path = true; return; } self.visit(&n.value()); return; }
        if let Some(n) = node.as_local_variable_operator_write_node() { self.visit(&n.value()); return; }
        if let Some(n) = node.as_local_variable_or_write_node() { self.visit(&n.value()); return; }
        if let Some(n) = node.as_local_variable_and_write_node() { self.visit(&n.value()); return; }
        if let Some(n) = node.as_call_operator_write_node() { if let Some(r) = n.receiver() { self.visit(&r); } self.visit(&n.value()); return; }
        if let Some(n) = node.as_index_operator_write_node() {
            if let Some(r) = n.receiver() { self.visit(&r); }
            if let Some(args) = n.arguments() { for a in args.arguments().iter() { self.visit(&a); } }
            self.visit(&n.value()); return;
        }
        if let Some(n) = node.as_interpolated_string_node() {
            for part in n.parts().iter() {
                if part.as_string_node().is_some() { continue; }
                let Some(emb) = part.as_embedded_statements_node() else { self.needs_path = true; return; };
                if let Some(s) = emb.statements() { self.visit_stmts(&s); }
            }
            return;
        }
        if let Some(n) = node.as_array_node() { for e in n.elements().iter() { self.visit(&e); } return; }
        if let Some(n) = node.as_keyword_hash_node() { for e in n.elements().iter() { self.visit(&e); } return; }
        if let Some(n) = node.as_hash_node() { for e in n.elements().iter() { self.visit(&e); } return; }
        if let Some(n) = node.as_assoc_node() { self.visit(&n.key()); self.visit(&n.value()); return; }
        if let Some(n) = node.as_range_node() { if let Some(l) = n.left() { self.visit(&l); } if let Some(r) = n.right() { self.visit(&r); } return; }
        if let Some(n) = node.as_return_node() { if let Some(a) = n.arguments() { for x in a.arguments().iter() { self.visit(&x); } } return; }
        if node.as_string_node().is_some() || node.as_integer_node().is_some() || node.as_float_node().is_some()
            || node.as_true_node().is_some() || node.as_false_node().is_some() || node.as_nil_node().is_some()
            || node.as_symbol_node().is_some() || node.as_constant_read_node().is_some()
            || node.as_constant_path_node().is_some() || node.as_self_node().is_some()
            || node.as_next_node().is_some() || node.as_break_node().is_some()
            || node.as_regular_expression_node().is_some() || node.as_local_variable_read_node().is_some() { return; }
        self.needs_path = true;
    }
}

fn fs_entry_block_needs_path(stmts: &ruby_prism::StatementsNode<'_>, param: &str) -> bool {
    if param == "_" { return false; }
    let mut scan = EntryPathScan { param, needs_path: false };
    scan.visit_stmts(stmts);
    scan.needs_path
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    fn entry_param_bind_code(&self, stmts: &ruby_prism::StatementsNode<'a>, param: &str, written: &BTreeSet<String>) -> (bool, String) {
        if param == "_" { return (true, String::new()); }
        let p_list = vec![(param.to_string(), fs_entry_ty())];
        let bo = crate::body::borrow_params::find_borrow_only_params(
            stmts, &p_list, written, &BTreeSet::new(),
            &self.config.helpers, &self.config.externs, &self.config.structs, &self.config.method_ctx,
        );
        let borrow_only = bo.contains(param);
        let ident = rust_local_ident(param);
        let bind = if borrow_only {
            format!("let {ident}: &R2rFsEntry = __r2r_entry; ")
        } else {
            let mut_kw = if written.contains(param) { "mut " } else { "" };
            format!("let {mut_kw}{ident} = __r2r_entry.clone(); ")
        };
        (borrow_only, bind)
    }

    pub(super) fn try_lower_fs_entry_str_ref(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<String>, CompileError> {
        let unw = unwrap_parens(node);
        let n = unw.as_ref().unwrap_or(node);
        let Some(call) = n.as_call_node() else { return Ok(None); };
        if call.block().is_some() || call.arguments().is_some_and(|a| !a.arguments().is_empty()) { return Ok(None); }
        let m = call.name().as_slice();
        if m != b"path" && m != b"name" { return Ok(None); }
        let Some(recv_node) = call.receiver() else { return Ok(None); };
        let Some(vname) = entry_var_name(&recv_node) else { return Ok(None); };
        if env.get(&vname) != Some(&fs_entry_ty()) { return Ok(None); }
        let recv = self.lower_var_read(&recv_node.location(), &vname, env)?;
        self.require_runtime("fs_dir");
        let r = recv.wrap();
        Ok(Some(if m == b"path" { format!("&*{r}.path") } else { format!("{r}.name_str()") }))
    }

    fn lower_bool_arg(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
        label: &str,
    ) -> Result<String, CompileError> {
        let expr = self.lower_expr(node, env, Some(&Type::bool()))?;
        if expr.ty != Type::Scalar(ScalarType::Bool) {
            return Err(self.bad(
                &node.location(),
                format!("`{label}` expects a bool argument, got `{}`", expr.ty.rust_type()),
            ));
        }
        Ok(expr.code)
    }

    fn lower_walk_kws(
        &mut self,
        kw_nodes: Vec<(String, ruby_prism::Location<'a>, ruby_prism::Node<'a>)>,
        env: &BTreeMap<String, Type>,
        label: &str,
        default_stat: bool,
    ) -> Result<WalkOpts, CompileError> {
        let mut max_depth: Option<String> = None;
        let mut hidden: Option<String> = None;
        let mut follow_symlinks: Option<String> = None;
        let mut stat: Option<String> = None;
        for (kname, kloc, knode) in kw_nodes {
            match kname.as_str() {
                "max_depth" => {
                    if max_depth.is_some() { return Err(self.bad(&kloc, format!("duplicate keyword `max_depth` in `{label}`"))); }
                    max_depth = Some(self.lower_int_as_i64_arg(&knode, env, label)?);
                }
                "hidden" => {
                    if hidden.is_some() { return Err(self.bad(&kloc, format!("duplicate keyword `hidden` in `{label}`"))); }
                    hidden = Some(self.lower_bool_arg(&knode, env, label)?);
                }
                "follow_symlinks" => {
                    if follow_symlinks.is_some() { return Err(self.bad(&kloc, format!("duplicate keyword `follow_symlinks` in `{label}`"))); }
                    follow_symlinks = Some(self.lower_bool_arg(&knode, env, label)?);
                }
                "stat" => {
                    if stat.is_some() { return Err(self.bad(&kloc, format!("duplicate keyword `stat` in `{label}`"))); }
                    stat = Some(self.lower_bool_arg(&knode, env, label)?);
                }
                _ => return Err(self.bad_suggest(&kloc, format!("unknown keyword argument `{kname}` for `{label}`"), &kname, WALK_KWS.iter().copied())),
            }
        }
        Ok(WalkOpts {
            max_depth: max_depth.unwrap_or_else(|| "-1i64".to_string()),
            hidden: hidden.unwrap_or_else(|| "false".to_string()),
            follow_symlinks: follow_symlinks.unwrap_or_else(|| "false".to_string()),
            stat: stat.unwrap_or_else(|| if default_stat { "true" } else { "false" }.to_string()),
        })
    }

    pub(super) fn lower_fs_stat_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        pos_args: &[ruby_prism::Node<'a>],
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let label = format!("FsStat.{name}");
        self.require_no_block(call, &label)?;
        if !pos_args.is_empty() { return Err(self.bad(&loc, format!("`{label}` takes no arguments"))); }
        self.require_runtime("fs_dir");
        let r = recv.wrap();
        match name {
            "size" | "disk_bytes" | "dev" | "ino" | "nlink" | "mtime_ms" => Ok(LoweredExpr::new(format!("{r}.{name}"), Type::i64(), true)),
            "is_dir?" => Ok(LoweredExpr::new(format!("{r}.is_dir"), Type::bool(), true)),
            "is_file?" => Ok(LoweredExpr::new(format!("{r}.is_file"), Type::bool(), true)),
            "is_symlink?" => Ok(LoweredExpr::new(format!("{r}.is_symlink"), Type::bool(), true)),
            _ => Err(self.bad_suggest(&loc, format!("unknown method `{name}` on `FsStat`"), name, FS_STAT_METHODS.iter().copied())),
        }
    }

    pub(super) fn lower_fs_entry_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        pos_args: &[ruby_prism::Node<'a>],
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let label = format!("FsEntry.{name}");
        self.require_no_block(call, &label)?;
        if !pos_args.is_empty() { return Err(self.bad(&loc, format!("`{label}` takes no arguments"))); }
        self.require_runtime("fs_dir");
        let r = recv.wrap();
        match name {
            "path" => Ok(LoweredExpr::new(format!("{r}.path.clone()"), Type::string(), true)),
            "name" => Ok(LoweredExpr::new(format!("{r}.name_str().to_string()"), Type::string(), true)),
            "depth" | "size" | "disk_bytes" | "dev" | "ino" | "nlink" | "mtime_ms" => Ok(LoweredExpr::new(format!("{r}.{name}"), Type::i64(), true)),
            "is_dir?" => Ok(LoweredExpr::new(format!("{r}.is_dir"), Type::bool(), true)),
            "is_file?" => Ok(LoweredExpr::new(format!("{r}.is_file"), Type::bool(), true)),
            "is_symlink?" => Ok(LoweredExpr::new(format!("{r}.is_symlink"), Type::bool(), true)),
            _ => Err(self.bad_suggest(&loc, format!("unknown method `{name}` on `FsEntry`"), name, FS_ENTRY_METHODS.iter().copied())),
        }
    }

    pub(super) fn lower_fs_meta_op(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        base: &str,
        is_bang: bool,
        label: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        match base {
            "copy" => {
                let args = self.stdlib_pos_args(call, label, 2)?;
                let src = self.lower_str_arg(&args[0], env, label)?;
                let dst = self.lower_str_arg(&args[1], env, label)?;
                self.mark_effect(EffectMask::IO);
                let code = format!("std::fs::copy({src}, {dst}).map(|__n| i64::try_from(__n).unwrap_or(i64::MAX)).map_err(|__e| __e.to_string())");
                Ok(self.finish_stdlib_fallible(is_bang, code, Type::i64()))
            }
            "read_link" => {
                let args = self.stdlib_pos_args(call, label, 1)?;
                let p = self.lower_str_arg(&args[0], env, label)?;
                self.mark_effect(EffectMask::IO);
                let code = format!("std::fs::read_link({p}).map(|__p| __p.to_string_lossy().into_owned()).map_err(|__e| __e.to_string())");
                Ok(self.finish_stdlib_fallible(is_bang, code, Type::string()))
            }
            "stat" | "lstat" => {
                let args = self.stdlib_pos_args(call, label, 1)?;
                let p = self.lower_str_arg(&args[0], env, label)?;
                let follow = if base == "stat" { "true" } else { "false" };
                self.mark_effect(EffectMask::IO);
                self.require_runtime("fs_dir");
                Ok(self.finish_stdlib_fallible(is_bang, format!("r2r_fs_stat({p}, {follow})"), fs_stat_ty()))
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn lower_dir_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        match name {
            "entries" | "entries!" => self.lower_dir_entries(call, name, env),
            "walk!" => self.lower_dir_walk(call, env),
            _ => Err(self.bad_suggest(&call.location(), format!("unknown method `{name}` on `Dir`"), name, DIR_METHODS.iter().copied())),
        }
    }

    fn lower_dir_entries(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let label = format!("Dir.{name}");
        let is_bang = name.ends_with('!');
        self.require_no_block(call, &label)?;
        let (pos, kw) = split_call_args(self, call)?;
        if pos.len() != 1 { return Err(self.bad(&loc, format!("`{label}` expects 1 positional argument, got {}", pos.len()))); }
        let path_code = self.lower_str_arg(&pos[0], env, &label)?;
        let mut stat: Option<String> = None;
        for (kname, kloc, knode) in kw {
            if kname != "stat" { return Err(self.bad_suggest(&kloc, format!("unknown keyword argument `{kname}` for `{label}`"), &kname, DIR_ENTRIES_KWS.iter().copied())); }
            if stat.is_some() { return Err(self.bad(&kloc, format!("duplicate keyword `stat` in `{label}`"))); }
            stat = Some(self.lower_bool_arg(&knode, env, &label)?);
        }
        let stat_code = stat.unwrap_or_else(|| "false".to_string());
        self.mark_effect(EffectMask::IO);
        self.require_runtime("fs_dir");
        Ok(self.finish_stdlib_fallible(is_bang, format!("r2r_dir_entries({path_code}, {stat_code})"), Type::list(fs_entry_ty())))
    }

    fn lower_dir_walk(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let label = "Dir.walk!";
        let (pos, kw) = split_call_args(self, call)?;
        if pos.len() != 1 { return Err(self.bad(&loc, format!("`{label}` expects 1 positional argument (root), got {}", pos.len()))); }
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&loc, "`Dir.walk!` requires a block, e.g. `|entry|`"));
        };
        let param = self.extract_single_block_param(&blk, label)?;
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.bad(&blk.location(), "empty `Dir.walk!` block"));
        };
        let root_code = self.lower_str_arg(&pos[0], env, label)?;
        let opts = self.lower_walk_kws(kw, env, label, false)?;
        let written = crate::body::ruby_ergonomics::scan_written_names(&stmts);
        let (_borrow_only, bind_code) = self.entry_param_bind_code(&stmts, &param, &written);
        let mut inner_env = env.clone();
        if param != "_" { inner_env.insert(param.clone(), fs_entry_ty()); }
        self.mark_effect(EffectMask::IO);
        self.mark_effect(EffectMask::FALLIBLE);
        self.fallible = true;
        self.escape_count += 1;
        self.require_runtime("fs_dir");
        self.loop_depth += 1;
        let body_res = self.lower_void_block_stmts(&stmts, &mut inner_env);
        self.loop_depth -= 1;
        let body_code = body_res?;
        let code = format!(
            "{{ let mut __r2r_walker = R2rDirWalker::new({root_code}, {}, {}, {}, {})?; while let Some(__r2r_entry) = __r2r_walker.next_entry_ref()? {{ {bind_code}{body_code} }} }}",
            opts.max_depth, opts.hidden, opts.follow_symlinks, opts.stat
        );
        Ok(LoweredExpr::new(code, Type::Unit, true))
    }

    pub(super) fn lower_par_walk(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let label = "Par.walk!";
        let (pos, kw) = split_call_args(self, call)?;
        if pos.len() != 2 { return Err(self.bad(&loc, format!("`{label}` expects 2 positional arguments (root, threads), got {}", pos.len()))); }
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&loc, "`Par.walk!` requires a block, e.g. `|entry|`"));
        };
        let param = self.extract_single_block_param(&blk, label)?;
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.bad(&blk.location(), "empty `Par.walk!` block"));
        };
        let written = crate::body::ruby_ergonomics::scan_written_names(&stmts);
        for v in &written {
            if v != &param && env.contains_key(v) {
                return Err(self.bad(&blk.location(), format!("cannot mutate outer variable `{v}` inside `Par.walk!`")));
            }
        }
        let root_code = self.lower_str_arg(&pos[0], env, label)?;
        let threads_code = self.lower_int_as_i64_arg(&pos[1], env, label)?;
        let opts = self.lower_walk_kws(kw, env, label, false)?;
        let (_borrow_only, bind_code) = self.entry_param_bind_code(&stmts, &param, &written);
        let mut inner_env = env.clone();
        if param != "_" { inner_env.insert(param.clone(), fs_entry_ty()); }
        self.mark_effect(EffectMask::IO);
        self.mark_effect(EffectMask::FALLIBLE);
        self.fallible = true;
        self.escape_count += 1;
        self.require_runtime("fs_dir");
        self.require_runtime("par_walk");
        self.require_runtime("io_buffered");
        self.loop_depth += 1;
        let body_res = self.lower_void_block_stmts(&stmts, &mut inner_env);
        self.loop_depth -= 1;
        let body_code = body_res?;
        let threads_arg = strip_single_outer_parens(&threads_code);
        let max_depth_arg = strip_single_outer_parens(&opts.max_depth);
        let code = format!(
            "r2r_par_walk({root_code}, {threads_arg}, {max_depth_arg}, {}, {}, {}, |__r2r_entry: &R2rFsEntry| -> Result<(), String> {{ for _ in 0..1 {{ {bind_code}{body_code} }} Ok(()) }})?",
            opts.hidden, opts.follow_symlinks, opts.stat
        );
        Ok(LoweredExpr::new(code, Type::Unit, true))
    }

    pub(super) fn lower_par_walk_entries(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let label = "Par.walk_entries!";
        let (pos, kw) = split_call_args(self, call)?;
        if pos.len() != 2 { return Err(self.bad(&loc, format!("`{label}` expects 2 positional arguments (root, threads), got {}", pos.len()))); }
        let root_code = self.lower_str_arg(&pos[0], env, label)?;
        let threads_code = self.lower_int_as_i64_arg(&pos[1], env, label)?;
        let opts = self.lower_walk_kws(kw, env, label, true)?;
        self.mark_effect(EffectMask::IO);
        self.mark_effect(EffectMask::FALLIBLE);
        self.fallible = true;
        self.escape_count += 1;
        self.require_runtime("fs_dir");
        self.require_runtime("par_walk");
        if let Some(blk_node) = call.block() {
            let Some(blk) = blk_node.as_block_node() else {
                return Err(self.bad(&blk_node.location(), "`Par.walk_entries!` requires an inline block, e.g. `|entry|`"));
            };
            let param = self.extract_single_block_param(&blk, label)?;
            let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
                return Err(self.bad(&blk.location(), "empty `Par.walk_entries!` block"));
            };
            let written = crate::body::ruby_ergonomics::scan_written_names(&stmts);
            let (_borrow_only, bind_code) = self.entry_param_bind_code(&stmts, &param, &written);
            let need_path = fs_entry_block_needs_path(&stmts, &param);
            let mut inner_env = env.clone();
            if param != "_" { inner_env.insert(param.clone(), fs_entry_ty()); }
            self.loop_depth += 1;
            let body_res = self.lower_void_block_stmts(&stmts, &mut inner_env);
            self.loop_depth -= 1;
            let body_code = body_res?;
            let threads_arg = strip_single_outer_parens(&threads_code);
            let max_depth_arg = strip_single_outer_parens(&opts.max_depth);
            let code = format!(
                "{{ let mut __r2r_stream = R2rParWalkEntriesStream::new({root_code}, {threads_arg}, {max_depth_arg}, {}, {}, {}, {need_path})?; let mut __r2r_batch: Vec<R2rFsEntry> = Vec::new(); let mut __r2r_idx: usize = 0; loop {{ if __r2r_idx >= __r2r_batch.len() {{ match __r2r_stream.next_batch() {{ Some(__b) => {{ __r2r_batch = __b; __r2r_idx = 0; continue; }} None => break, }} }} let __r2r_entry = &__r2r_batch[__r2r_idx]; __r2r_idx += 1; {bind_code}{body_code} }} __r2r_stream.finish()?; }}",
                opts.hidden, opts.follow_symlinks, opts.stat
            );
            return Ok(LoweredExpr::new(code, Type::Unit, true));
        }
        let threads_arg = strip_single_outer_parens(&threads_code);
        let max_depth_arg = strip_single_outer_parens(&opts.max_depth);
        let code = format!(
            "r2r_par_walk_entries({root_code}, {threads_arg}, {max_depth_arg}, {}, {}, {})?",
            opts.hidden, opts.follow_symlinks, opts.stat
        );
        Ok(LoweredExpr::new(code, Type::list(fs_entry_ty()), true))
    }
}
