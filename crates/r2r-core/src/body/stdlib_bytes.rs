//! Lowering for `Bytes`, `String` byte-scanning/field-splitting, and `StringMatcher`.

use crate::body::calls::split_call_args;
use crate::body::control::strip_single_outer_parens;
use crate::body::narrow::unwrap_parens;
use crate::body::struct_methods::MethodKind;
use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{rust_local_ident, ScalarType, Type};
use ruby_prism::Node;
use std::collections::BTreeMap;

const BYTES_CONST_METHODS: &[&str] = &["new", "empty", "from_string"];
const BYTES_VALUE_METHODS: &[&str] = &[
    "length", "size", "bytesize", "empty?", "getbyte", "[]", "slice", "to_s_lossy",
    "to_utf8!", "to_utf8", "start_with?", "end_with?", "contains_byte?", "count_byte",
    "find_byte", "find_byte2", "find_byte3", "find", "include?", "push", "append",
];
const STRING_MATCHER_CONST_METHODS: &[&str] = &["new", "new!"];
const STRING_MATCHER_VALUE_METHODS: &[&str] = &["match?", "find", "count"];

pub(super) fn r2r_bytes_ty() -> Type { Type::Opaque("Vec<u8>".to_string()) }
pub(super) fn r2r_string_matcher_ty() -> Type { Type::Opaque("R2rStringMatcher".to_string()) }
pub(super) fn is_bytes_ty(ty: &Type) -> bool { matches!(ty, Type::Opaque(n) if n == "Vec<u8>") }

fn local_var_name(node: &Node<'_>) -> Option<String> {
    if let Some(lv) = node.as_local_variable_read_node() {
        return Some(String::from_utf8_lossy(lv.name().as_slice()).into_owned());
    }
    let c = node.as_call_node()?;
    (c.receiver().is_none() && c.arguments().is_none() && c.block().is_none())
        .then(|| String::from_utf8_lossy(c.name().as_slice()).into_owned())
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn lower_bytes_arg(
        &mut self,
        node: &Node<'a>,
        env: &BTreeMap<String, Type>,
        label: &str,
    ) -> Result<String, CompileError> {
        let expr = self.lower_expr(node, env, Some(&r2r_bytes_ty()))?;
        if is_bytes_ty(&expr.ty) {
            Ok(format!("&*{}", expr.wrap()))
        } else {
            Err(self.bad(&node.location(), format!("`{label}` expects a `Bytes` argument, got `{}`", expr.ty.rust_type())))
        }
    }

    fn lower_bytes_or_str_arg(
        &mut self,
        node: &Node<'a>,
        env: &BTreeMap<String, Type>,
        label: &str,
    ) -> Result<String, CompileError> {
        let expr = self.lower_expr(node, env, None)?;
        if is_bytes_ty(&expr.ty) {
            Ok(format!("&*{}", expr.wrap()))
        } else if expr.ty == Type::string() || matches!(expr.ty, Type::Enum { scalar: ScalarType::String, .. }) {
            Ok(format!("({}).as_bytes()", expr.as_str_ref()))
        } else {
            Err(self.bad(
                &node.location(),
                format!("`{label}` expects `String` or `Bytes`, got `{}`", expr.ty.rust_type()),
            ))
        }
    }

    fn bytes_place_expr(&self, node: &Node<'a>, env: &BTreeMap<String, Type>) -> Option<(String, Type)> {
        if let Some(name) = local_var_name(node) {
            if let Some(ty) = env.get(&name) { return Some((rust_local_ident(&name), ty.clone())); }
            if let Some(Type::Struct(sname)) = env.get("self") {
                let (_, fty) = self.config.structs.get(sname)?.iter().find(|(f, _)| f == &name)?;
                return Some((format!("self.{name}"), fty.clone()));
            }
            return None;
        }
        let call = node.as_call_node()?;
        if call.arguments().is_some() || call.block().is_some() { return None; }
        let recv = call.receiver()?;
        let field = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if recv.as_self_node().is_some() {
            let Type::Struct(sname) = env.get("self")?.clone() else { return None };
            let (_, fty) = self.config.structs.get(&sname)?.iter().find(|(f, _)| f == &field)?;
            return Some((format!("self.{field}"), fty.clone()));
        }
        let base = local_var_name(&recv)?;
        let Type::Struct(sname) = env.get(&base)?.clone() else { return None };
        let (_, fty) = self.config.structs.get(&sname)?.iter().find(|(f, _)| f == &field)?;
        Some((format!("{}.{field}", rust_local_ident(&base)), fty.clone()))
    }

    fn check_bytes_mutation_allowed(&mut self, loc: &ruby_prism::Location<'_>, target: &str) -> Result<(), CompileError> {
        let is_unshadowed_param = matches!(self.config.method_ctx.kind, MethodKind::None)
            && self.config.params.iter().any(|(p, _)| rust_local_ident(p) == target)
            && !self.declared_locals.contains(target);
        if is_unshadowed_param {
            return Err(self.bad(loc, format!("cannot mutate parameter `{target}`; copy to a local variable first")));
        }
        self.note_place_mutation(target);
        Ok(())
    }

    pub(super) fn lower_bytes_const_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = format!("Bytes.{name}");
        match name {
            "new" | "empty" => {
                let _ = self.stdlib_pos_args(call, &label, 0)?;
                Ok(LoweredExpr::new("Vec::<u8>::new()".to_string(), r2r_bytes_ty(), true))
            }
            "from_string" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let s = self.lower_str_arg(&args[0], env, &label)?;
                Ok(LoweredExpr::new(format!("({s}).as_bytes().to_vec()"), r2r_bytes_ty(), true))
            }
            _ => Err(self.bad_suggest(&call.location(), format!("unknown method `{name}` on `Bytes`"), name, BYTES_CONST_METHODS.iter().copied())),
        }
    }

    pub(super) fn lower_bytes_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        args: &[Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        let b_ref = format!("&*{}", recv.wrap());
        match name {
            "length" | "size" | "bytesize" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("({b_ref}).len() as i64"), Type::i64(), false))
            }
            "empty?" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("({b_ref}).is_empty()"), Type::bool(), true))
            }
            "getbyte" | "[]" => {
                self.require_arity(&loc, name, args, 1)?;
                let idx = self.lower_i64_arg(&args[0], env, name)?;
                self.require_runtime("bytes_helpers");
                Ok(LoweredExpr::new(format!("r2r_bytes_getbyte({b_ref}, {idx})"), Type::opt(Type::i64()), true))
            }
            "slice" => {
                self.require_arity(&loc, name, args, 2)?;
                let st = self.lower_i64_arg(&args[0], env, "slice")?;
                let ln = self.lower_i64_arg(&args[1], env, "slice")?;
                self.require_runtime("bytes_helpers");
                Ok(LoweredExpr::new(format!("r2r_bytes_slice({b_ref}, {st}, {ln})"), r2r_bytes_ty(), true))
            }
            "to_s_lossy" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("String::from_utf8_lossy({b_ref}).into_owned()"), Type::string(), true))
            }
            "to_utf8!" | "to_utf8" => {
                self.require_arity(&loc, name, args, 0)?;
                let code = format!("std::str::from_utf8({b_ref}).map(str::to_string).map_err(|__e| __e.to_string())");
                Ok(self.finish_stdlib_fallible(name == "to_utf8!", code, Type::string()))
            }
            "start_with?" | "end_with?" => {
                self.require_arity(&loc, name, args, 1)?;
                let p = self.lower_bytes_or_str_arg(&args[0], env, name)?;
                let rm = if name == "start_with?" { "starts_with" } else { "ends_with" };
                Ok(LoweredExpr::new(format!("({b_ref}).{rm}({p})"), Type::bool(), true))
            }
            "contains_byte?" | "count_byte" | "find_byte" | "find_byte2" | "find_byte3" | "find" | "include?" => {
                self.lower_byte_scan_ops(&loc, name, &b_ref, args, env)
            }
            "push" => {
                self.require_arity(&loc, name, args, 1)?;
                let Some((target, ty)) = call.receiver().and_then(|rn| self.bytes_place_expr(&rn, env)) else {
                    return Err(self.bad(&loc, "`Bytes#push` requires a mutable `Bytes` variable or field"));
                };
                if !is_bytes_ty(&ty) { return Err(self.bad(&loc, "`Bytes#push` expects `Bytes` receiver")); }
                self.check_bytes_mutation_allowed(&loc, &target)?;
                let b = self.lower_i64_arg(&args[0], env, "push")?;
                Ok(LoweredExpr::new(format!("{{ {target}.push((({b}) & 0xff) as u8); }}"), Type::Unit, true))
            }
            "append" => {
                self.require_arity(&loc, name, args, 1)?;
                let Some((target, ty)) = call.receiver().and_then(|rn| self.bytes_place_expr(&rn, env)) else {
                    return Err(self.bad(&loc, "`Bytes#append` requires a mutable `Bytes` variable or field"));
                };
                if !is_bytes_ty(&ty) { return Err(self.bad(&loc, "`Bytes#append` expects `Bytes` receiver")); }
                self.check_bytes_mutation_allowed(&loc, &target)?;
                let other = self.lower_bytes_or_str_arg(&args[0], env, "append")?;
                Ok(LoweredExpr::new(format!("{{ {target}.extend_from_slice({other}); }}"), Type::Unit, true))
            }
            _ => Err(self.bad_suggest(&loc, format!("unknown method `{name}` on `Bytes`"), name, BYTES_VALUE_METHODS.iter().copied())),
        }
    }

    fn lower_byte_scan_ops(
        &mut self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
        bytes_ref: &str,
        args: &[Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        self.require_runtime("bytes_scan");
        match name {
            "contains_byte?" => {
                self.require_arity(loc, name, args, 1)?;
                let b = self.lower_i64_arg(&args[0], env, name)?;
                Ok(LoweredExpr::new(format!("r2r_bytes_contains_byte({bytes_ref}, {b})"), Type::bool(), true))
            }
            "count_byte" => {
                self.require_arity(loc, name, args, 1)?;
                let b = self.lower_i64_arg(&args[0], env, name)?;
                Ok(LoweredExpr::new(format!("r2r_bytes_count_byte({bytes_ref}, {b})"), Type::i64(), true))
            }
            "find_byte" => {
                if args.len() != 1 && args.len() != 2 {
                    return Err(self.bad(loc, format!("method `find_byte` expects 1 or 2 arguments, got {}", args.len())));
                }
                let b = self.lower_i64_arg(&args[0], env, name)?;
                let from = if args.len() == 2 { self.lower_i64_arg(&args[1], env, name)? } else { "0".to_string() };
                Ok(LoweredExpr::new(format!("r2r_bytes_find_byte({bytes_ref}, {b}, {from})"), Type::opt(Type::i64()), true))
            }
            "find_byte2" => {
                if args.len() != 2 && args.len() != 3 {
                    return Err(self.bad(loc, format!("method `find_byte2` expects 2 or 3 arguments, got {}", args.len())));
                }
                let b1 = self.lower_i64_arg(&args[0], env, name)?;
                let b2 = self.lower_i64_arg(&args[1], env, name)?;
                let from = if args.len() == 3 { self.lower_i64_arg(&args[2], env, name)? } else { "0".to_string() };
                Ok(LoweredExpr::new(format!("r2r_bytes_find_byte2({bytes_ref}, {b1}, {b2}, {from})"), Type::opt(Type::i64()), true))
            }
            "find_byte3" => {
                if args.len() != 3 && args.len() != 4 {
                    return Err(self.bad(loc, format!("method `find_byte3` expects 3 or 4 arguments, got {}", args.len())));
                }
                let b1 = self.lower_i64_arg(&args[0], env, name)?;
                let b2 = self.lower_i64_arg(&args[1], env, name)?;
                let b3 = self.lower_i64_arg(&args[2], env, name)?;
                let from = if args.len() == 4 { self.lower_i64_arg(&args[3], env, name)? } else { "0".to_string() };
                Ok(LoweredExpr::new(format!("r2r_bytes_find_byte3({bytes_ref}, {b1}, {b2}, {b3}, {from})"), Type::opt(Type::i64()), true))
            }
            "find" | "memmem" => {
                if args.len() != 1 && args.len() != 2 {
                    return Err(self.bad(loc, format!("method `{name}` expects 1 or 2 arguments, got {}", args.len())));
                }
                let needle = self.lower_bytes_or_str_arg(&args[0], env, name)?;
                let from = if args.len() == 2 { self.lower_i64_arg(&args[1], env, name)? } else { "0".to_string() };
                Ok(LoweredExpr::new(format!("r2r_bytes_find({bytes_ref}, {needle}, {from})"), Type::opt(Type::i64()), true))
            }
            "include?" => {
                self.require_arity(loc, name, args, 1)?;
                let needle = self.lower_bytes_or_str_arg(&args[0], env, name)?;
                Ok(LoweredExpr::new(format!("r2r_memmem({bytes_ref}, {needle}).is_some()"), Type::bool(), true))
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn lower_string_scan_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: &LoweredExpr,
        args: &[Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        let s_ref = recv.as_str_ref();
        match name {
            "to_bytes" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("({s_ref}).as_bytes().to_vec()"), r2r_bytes_ty(), true))
            }
            "getbyte" => {
                self.require_arity(&loc, name, args, 1)?;
                let idx = self.lower_i64_arg(&args[0], env, name)?;
                self.require_runtime("bytes_helpers");
                Ok(LoweredExpr::new(format!("r2r_bytes_getbyte(({s_ref}).as_bytes(), {idx})"), Type::opt(Type::i64()), true))
            }
            "find_byte" | "find_byte2" | "find_byte3" | "count_byte" | "memmem" => {
                self.lower_byte_scan_ops(&loc, name, &format!("({s_ref}).as_bytes()"), args, env)
            }
            "nth_field" => {
                let (idx_code, sep_opt) = self.lower_field_args(&loc, "nth_field", args, env)?;
                self.require_runtime("str_fields");
                Ok(LoweredExpr::new(
                    format!("r2r_str_nth_field({s_ref}, {idx_code}, {sep_opt}).map(str::to_string)"),
                    Type::opt(Type::string()),
                    true,
                ))
            }
            "split_upto" => {
                let (max_code, sep_opt) = self.lower_field_args(&loc, "split_upto", args, env)?;
                self.require_runtime("str_fields");
                Ok(LoweredExpr::new(
                    format!("r2r_str_split_upto({s_ref}, {max_code}, {sep_opt})"),
                    Type::list(Type::string()),
                    true,
                ))
            }
            _ => unreachable!(),
        }
    }

    fn lower_field_args(
        &mut self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
        args: &[Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<(String, String), CompileError> {
        if args.len() != 1 && args.len() != 2 {
            return Err(self.bad(loc, format!("method `{name}` expects 1 or 2 arguments, got {}", args.len())));
        }
        let first = self.lower_i64_arg(&args[0], env, name)?;
        let sep_opt = if args.len() == 2 {
            let sep = self.lower_str_arg(&args[1], env, name)?;
            format!("Some({sep})")
        } else {
            "None".to_string()
        };
        Ok((first, sep_opt))
    }

    pub(super) fn try_lower_nth_field_borrowed(
        &mut self,
        node: &Node<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<String>, CompileError> {
        let unwrapped = unwrap_parens(node);
        let n = unwrapped.as_ref().unwrap_or(node);
        let (nf_call, def_node) = if let Some(or_n) = n.as_or_node() {
            let l_unw = unwrap_parens(&or_n.left());
            let Some(c) = l_unw.as_ref().unwrap_or(&or_n.left()).as_call_node() else { return Ok(None); };
            (c, or_n.right())
        } else if let Some(c) = n.as_call_node() {
            if c.name().as_slice() != b"unwrap_or" || c.block().is_some() { return Ok(None); }
            let (pos, kw) = split_call_args(self, &c)?;
            if !kw.is_empty() || pos.len() != 1 { return Ok(None); }
            let Some(recv_n) = c.receiver() else { return Ok(None); };
            let r_unw = unwrap_parens(&recv_n);
            let Some(nf) = r_unw.as_ref().unwrap_or(&recv_n).as_call_node() else { return Ok(None); };
            (nf, pos.into_iter().next().expect("checked len"))
        } else {
            return Ok(None);
        };
        if nf_call.name().as_slice() != b"nth_field" || nf_call.block().is_some() { return Ok(None); }
        let Some(s_node) = nf_call.receiver() else { return Ok(None); };
        if s_node.as_constant_read_node().is_some() { return Ok(None); }
        let (nf_pos, nf_kw) = split_call_args(self, &nf_call)?;
        if !nf_kw.is_empty() || (nf_pos.len() != 1 && nf_pos.len() != 2) { return Ok(None); }
        let def_unw = unwrap_parens(&def_node);
        let def_actual = def_unw.as_ref().unwrap_or(&def_node);
        let def_expr = self.lower_expr(def_actual, env, Some(&Type::string()))?;
        if (def_expr.ty != Type::string() && !matches!(def_expr.ty, Type::Enum { scalar: ScalarType::String, .. }))
            || (def_expr.str_lit.is_none() && def_expr.source_var.is_none())
        {
            return Ok(None);
        }
        let recv_expr = self.lower_expr(&s_node, env, None)?;
        if recv_expr.ty != Type::string() && !matches!(recv_expr.ty, Type::Enum { scalar: ScalarType::String, .. }) {
            return Ok(None);
        }
        let (idx_code, sep_opt) = self.lower_field_args(&nf_call.location(), "nth_field", &nf_pos, env)?;
        self.require_runtime("str_fields");
        Ok(Some(format!(
            "r2r_str_nth_field({}, {idx_code}, {sep_opt}).unwrap_or({})",
            recv_expr.as_str_ref(),
            def_expr.as_str_ref(),
        )))
    }

    pub(super) fn lower_string_matcher_const_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let label = format!("StringMatcher.{name}");
        self.require_no_block(call, &label)?;
        let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
        if !matches!(name, "new" | "new!") {
            return Err(self.bad_suggest(&loc, format!("unknown method `{name}` on `StringMatcher`"), name, STRING_MATCHER_CONST_METHODS.iter().copied()));
        }
        let is_bang = name.ends_with('!');
        if pos_nodes.len() != 1 {
            return Err(self.bad(&loc, format!("`{label}` expects 1 pattern argument, got {}", pos_nodes.len())));
        }
        let hint = pos_nodes[0].as_array_node().map(|_| Type::list(Type::string()));
        let pats = self.lower_expr(&pos_nodes[0], env, hint.as_ref())?;
        let pats_code = if pats.ty == Type::list(Type::string()) {
            format!("&*({})", strip_single_outer_parens(&pats.code))
        } else if pats.ty == Type::string() || matches!(pats.ty, Type::Enum { scalar: ScalarType::String, .. }) {
            format!("&[({}).to_string()]", pats.as_str_ref())
        } else {
            return Err(self.bad(&pos_nodes[0].location(), format!("`{label}` expects `Array[String]` or `String`, got `{}`", pats.ty.rust_type())));
        };
        let mut ignore_case: Option<String> = None;
        for (kname, kloc, knode) in kw_nodes {
            if kname != "ignore_case" {
                return Err(self.bad_suggest(&kloc, format!("unknown keyword argument `{kname}` for `{label}`"), &kname, ["ignore_case"]));
            }
            if ignore_case.is_some() {
                return Err(self.bad(&kloc, format!("duplicate keyword argument `ignore_case` in `{label}`")));
            }
            let val = self.lower_expr(&knode, env, Some(&Type::bool()))?;
            if val.ty != Type::bool() {
                return Err(self.bad(&knode.location(), format!("`{label}` keyword `ignore_case:` expects `bool`, got `{}`", val.ty.rust_type())));
            }
            ignore_case = Some(val.code);
        }
        let ic_code = ignore_case.unwrap_or_else(|| "false".to_string());
        self.require_runtime("aho_corasick");
        Ok(self.finish_stdlib_fallible(is_bang, format!("r2r_string_matcher_new({pats_code}, {ic_code})"), r2r_string_matcher_ty()))
    }

    pub(super) fn lower_string_matcher_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        args: &[Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        if !matches!(name, "match?" | "find" | "count") {
            return Err(self.bad_suggest(&loc, format!("unknown method `{name}` on `StringMatcher`"), name, STRING_MATCHER_VALUE_METHODS.iter().copied()));
        }
        self.require_arity(&loc, name, args, 1)?;
        let hay = self.lower_bytes_or_str_arg(&args[0], env, name)?;
        self.require_runtime("aho_corasick");
        let r = recv.wrap();
        match name {
            "match?" => Ok(LoweredExpr::new(format!("{r}.is_match({hay})"), Type::bool(), true)),
            "find" => Ok(LoweredExpr::new(format!("{r}.find({hay}).map(|__m| __m.start() as i64)"), Type::opt(Type::i64()), true)),
            _ => Ok(LoweredExpr::new(format!("{r}.find_iter({hay}).count() as i64"), Type::i64(), false)),
        }
    }
}
