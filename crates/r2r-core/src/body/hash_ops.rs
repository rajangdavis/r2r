use crate::body::ruby_ergonomics::{first_ident, scan_written_names};
use crate::body::struct_methods::MethodKind;
use crate::body::{default_int_lit, BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::prism_util;
use crate::types::{rust_local_ident, ScalarType, Type};
use ruby_prism::Node;
use std::collections::BTreeMap;

const MAP_METHODS: &[&str] = &[
    "[]", "fetch", "key?", "include?", "has_key?", "delete", "keys", "values", "length", "size",
    "empty?", "each",
];

fn local_var_name(node: &Node<'_>) -> Option<String> {
    if let Some(lv) = node.as_local_variable_read_node() {
        return Some(String::from_utf8_lossy(lv.name().as_slice()).into_owned());
    }
    let c = node.as_call_node()?;
    (c.receiver().is_none() && c.arguments().is_none() && c.block().is_none())
        .then(|| String::from_utf8_lossy(c.name().as_slice()).into_owned())
}


pub(super) fn is_empty_hash_node(node: &Node<'_>) -> bool {
    if node.as_hash_node().is_some_and(|h| h.elements().is_empty()) {
        return true;
    }
    let Some(call) = node.as_call_node() else { return false };
    if call.name().as_slice() != b"new" || call.block().is_some() {
        return false;
    }
    let is_hash = call
        .receiver()
        .and_then(|r| r.as_constant_read_node())
        .is_some_and(|c| c.name().as_slice() == b"Hash");
    is_hash && call.arguments().is_none_or(|a| a.arguments().is_empty())
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn try_lower_hash_new(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv_node: &Node<'a>,
        expected: Option<&Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        let Some(cr) = recv_node.as_constant_read_node() else { return Ok(None) };
        if cr.name().as_slice() != b"Hash" {
            return Ok(None);
        }
        let loc = call.location();
        if name != "new" {
            return Err(self.bad(&loc, format!("unknown method `{name}` on `Hash`")));
        }
        self.require_no_block(call, "Hash.new")?;
        let (pos_nodes, kw_nodes) = crate::body::calls::split_call_args(self, call)?;
        if !kw_nodes.is_empty() {
            return Err(self.bad(&loc, "`Hash.new` does not accept keyword arguments"));
        }
        if pos_nodes.is_empty() {
            if let Some(Type::Map(val_ty)) = expected {
                return Ok(Some(LoweredExpr::new(
                    format!("std::collections::BTreeMap::<String, {}>::new()", val_ty.rust_type()),
                    Type::map((**val_ty).clone()),
                    true,
                )));
            }
            return Err(self.bad(
                &loc,
                "`Hash.new` requires an expected map type (e.g. from `m[k] = v` or a `map<...>` signature)",
            ));
        }
        if pos_nodes.len() == 1 {
            if let Some(sym) = prism_util::as_symbol(&pos_nodes[0]) {
                if let Some(val_ty) = Type::from_dsl(&sym) {
                    return Ok(Some(LoweredExpr::new(
                        format!("std::collections::BTreeMap::<String, {}>::new()", val_ty.rust_type()),
                        Type::map(val_ty),
                        true,
                    )));
                }
            }
            return Err(self.bad(
                &pos_nodes[0].location(),
                "`Hash.new` expects 0 arguments (or a type symbol like `Hash.new(:i64)`); use `.fetch(key, default)` for default values",
            ));
        }
        Err(self.bad(&loc, format!("`Hash.new` expects 0 or 1 argument, got {}", pos_nodes.len())))
    }

    pub(super) fn lower_hash(
        &mut self,
        hash: &ruby_prism::HashNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let elems: Vec<_> = hash.elements().iter().collect();
        let expected_val = expected.and_then(|t| match t {
            Type::Map(v) => Some(v.as_ref()),
            _ => None,
        });
        if elems.is_empty() {
            if let Some(vt) = expected_val {
                return Ok(LoweredExpr::new(
                    format!("std::collections::BTreeMap::<String, {}>::new()", vt.rust_type()),
                    Type::map(vt.clone()),
                    true,
                ));
            }
            return Err(self.bad(&hash.location(), "empty hash literal `{}` requires an expected map type"));
        }
        let mut lowered = Vec::with_capacity(elems.len());
        for el in &elems {
            let Some(assoc) = el.as_assoc_node() else {
                return Err(self.bad(&el.location(), "hash splats (`**`) are not supported"));
            };
            let key_expr = self.lower_expr(&assoc.key(), env, Some(&Type::string()))?;
            if key_expr.ty != Type::string() {
                return Err(self.bad(
                    &assoc.key().location(),
                    format!("hash keys must be `string`, got `{}`", key_expr.ty.rust_type()),
                ));
            }
            let val_expr = self.lower_expr(&assoc.value(), env, expected_val)?;
            lowered.push((key_expr, assoc.value().location(), val_expr));
        }
        let has_int_val = lowered.iter().any(|(_, _, e)| e.ty.unwrap_opt().unwrap_or(&e.ty).is_int());
        let has_float_val = lowered.iter().any(|(_, _, e)| matches!(e.ty.unwrap_opt().unwrap_or(&e.ty), Type::Scalar(ScalarType::F64)));
        if has_int_val && has_float_val {
            return Err(self.bad(
                &hash.location(),
                "mixed integer and float values in hash literal are not allowed; use float literals or explicit `.to_f`",
            ));
        }
        let mut val_ty = expected_val.cloned().unwrap_or_else(|| lowered[0].2.ty.clone());
        for (_, v_loc, v_expr) in &lowered {
            val_ty = self.unify_types(v_loc, &val_ty, &v_expr.ty)?;
        }
        val_ty = default_int_lit(val_ty);
        let mut inserts = Vec::with_capacity(lowered.len());
        for (k_expr, v_loc, v_expr) in lowered {
            let v_coerced = self.coerce_expr(&v_loc, v_expr, &val_ty)?;
            inserts.push(format!("__m.insert({}, {});", self.own_value(&k_expr), self.own_value(&v_coerced)));
        }
        let code = format!(
            "{{ let mut __m: std::collections::BTreeMap<String, {}> = std::collections::BTreeMap::new(); {} __m }}",
            val_ty.rust_type(),
            inserts.join(" ")
        );
        Ok(LoweredExpr::new(code, Type::map(val_ty), true))
    }

    fn hash_place_expr(&self, node: &Node<'a>, env: &BTreeMap<String, Type>) -> Option<(String, Type)> {
        if let Some(name) = local_var_name(node) {
            if let Some(ty) = env.get(&name) {
                return Some((rust_local_ident(&name), ty.clone()));
            }
            if let Some(Type::Struct(sname)) = env.get("self") {
                let (_, fty) = self.config.structs.get(sname)?.iter().find(|(f, _)| f == &name)?;
                return Some((format!("self.{name}"), fty.clone()));
            }
            return None;
        }
        let call = node.as_call_node()?;
        if call.arguments().is_some() || call.block().is_some() {
            return None;
        }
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
        Some((format!("{}.{}", rust_local_ident(&base), field), fty.clone()))
    }

    fn check_map_mutation_allowed(&mut self, loc: &ruby_prism::Location<'_>, target: &str) -> Result<(), CompileError> {
        let is_unshadowed_param = matches!(self.config.method_ctx.kind, MethodKind::None)
            && self.config.params.iter().any(|(p, _)| rust_local_ident(p) == target)
            && !self.declared_locals.contains(target);
        if is_unshadowed_param {
            return Err(self.bad(loc, format!("cannot mutate parameter `{target}`; copy to a local variable first")));
        }
        self.note_place_mutation(target);
        Ok(())
    }

    pub(super) fn try_lower_hash_index_write(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<String>, CompileError> {
        if call.name().as_slice() != b"[]=" {
            return Ok(None);
        }
        let Some(recv_node) = call.receiver() else { return Ok(None) };
        let Some((target, ty)) = self.hash_place_expr(&recv_node, env) else { return Ok(None) };
        let Type::Map(val_ty) = ty else { return Ok(None) };
        self.require_no_block(call, "[]=")?;
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if args.len() != 2 {
            return Err(self.bad(&call.location(), format!("map index assignment `[]=` expects 2 arguments, got {}", args.len())));
        }
        self.check_map_mutation_allowed(&call.location(), &target)?;
        let k_expr = self.lower_expr(&args[0], env, Some(&Type::string()))?;
        if k_expr.ty != Type::string() {
            return Err(self.bad(&args[0].location(), format!("hash keys must be `string`, got `{}`", k_expr.ty.rust_type())));
        }
        let v_expr = self.lower_expr(&args[1], env, Some(&val_ty))?;
        let v_coerced = self.coerce_expr(&args[1].location(), v_expr, &val_ty)?;
        Ok(Some(format!("{target}.insert({}, {});", self.own_value(&k_expr), self.own_value(&v_coerced))))
    }

    pub(super) fn try_lower_hash_index_op_write(
        &mut self,
        node: &ruby_prism::IndexOperatorWriteNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<String>, CompileError> {
        let Some(recv_node) = node.receiver() else { return Ok(None) };
        let Some((target, ty)) = self.hash_place_expr(&recv_node, env) else { return Ok(None) };
        let Type::Map(val_ty) = ty else { return Ok(None) };
        if let Some(blk) = node.block() {
            return Err(self.bad(&blk.location(), "map index operator assignment does not accept a block"));
        }
        let args: Vec<_> = node.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if args.len() != 1 {
            return Err(self.bad(&node.location(), format!("map index operator assignment expects 1 key argument, got {}", args.len())));
        }
        self.check_map_mutation_allowed(&node.location(), &target)?;
        let k_expr = self.lower_expr(&args[0], env, Some(&Type::string()))?;
        if k_expr.ty != Type::string() {
            return Err(self.bad(&args[0].location(), format!("hash keys must be `string`, got `{}`", k_expr.ty.rust_type())));
        }
        let v_expr = self.lower_expr(&node.value(), env, Some(&val_ty))?;
        let v_coerced = self.coerce_expr(&node.value().location(), v_expr, &val_ty)?;
        let op = node.binary_operator().as_slice();
        let (d_ty, d_code, hit, miss) = match (op, val_ty.as_ref()) {
            (b"+", Type::Scalar(ScalarType::I64)) => {
                self.record_checked_op("add:i64");
                ("i64", v_coerced.code, "*__v = checked_add_i64(*__v, __d)?;", "__d".to_string())
            }
            (b"+", Type::Scalar(ScalarType::I32)) => {
                self.record_checked_op("add:i32");
                ("i32", v_coerced.code, "*__v = checked_add_i32(*__v, __d)?;", "__d".to_string())
            }
            (b"+", Type::Scalar(ScalarType::F64)) => ("f64", v_coerced.code, "*__v += __d;", "__d".to_string()),
            (b"+", Type::Scalar(ScalarType::String)) => ("String", self.own_value(&v_coerced), "__v.push_str(&*__d);", "__d".to_string()),
            (b"-", Type::Scalar(ScalarType::I64)) => {
                self.record_checked_op("sub:i64");
                ("i64", v_coerced.code, "*__v = checked_sub_i64(*__v, __d)?;", "checked_sub_i64(0i64, __d)?".to_string())
            }
            (b"-", Type::Scalar(ScalarType::I32)) => {
                self.record_checked_op("sub:i32");
                ("i32", v_coerced.code, "*__v = checked_sub_i32(*__v, __d)?;", "checked_sub_i32(0i32, __d)?".to_string())
            }
            (b"-", Type::Scalar(ScalarType::F64)) => ("f64", v_coerced.code, "*__v -= __d;", "-__d".to_string()),
            (b"+", other) | (b"-", other) => {
                let op_s = String::from_utf8_lossy(op);
                return Err(self.bad(&node.location(), format!("operator `{op_s}=` is not supported on map value type `{}`", other.rust_type())));
            }
            _ => {
                let op_s = String::from_utf8_lossy(op);
                return Err(self.bad(&node.location(), format!("operator `{op_s}=` is not supported on map index")));
            }
        };
        let k_is_place = k_expr.source_var.is_some() || k_expr.code.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '#');
        let k_borrowed = k_expr.str_lit.is_some() || k_is_place;
        let stmt = if k_borrowed {
            format!("{{ let __k = {}; let __d: {d_ty} = {d_code}; if let Some(__v) = {target}.get_mut(__k) {{ {hit} }} else {{ {target}.insert(__k.to_string(), {miss}); }} }}", k_expr.as_str_ref())
        } else {
            format!("{{ let __k = {}; let __d: {d_ty} = {d_code}; if let Some(__v) = {target}.get_mut(__k.as_str()) {{ {hit} }} else {{ {target}.insert(__k, {miss}); }} }}", k_expr.code)
        };
        Ok(Some(stmt))
    }


    pub(super) fn lower_map_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        val_ty: Type,
        args: &[Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let r = recv.wrap();
        match name {
            "[]" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let k = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &k.ty, name)?;
                Ok(LoweredExpr::new(format!("{r}.get({}).cloned()", k.as_str_ref()), Type::opt(val_ty), true))
            }
            "fetch" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 2)?;
                let k = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &k.ty, name)?;
                let def = self.lower_expr(&args[1], env, Some(&val_ty))?;
                let def_c = self.coerce_expr(&args[1].location(), def, &val_ty)?;
                let def_owned = self.own_value(&def_c);
                Ok(LoweredExpr::new(
                    format!("{r}.get({}).cloned().unwrap_or_else(|| {def_owned})", k.as_str_ref()),
                    val_ty,
                    true,
                ))
            }
            "key?" | "include?" | "has_key?" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let k = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &k.ty, name)?;
                Ok(LoweredExpr::new(format!("{r}.contains_key({})", k.as_str_ref()), Type::bool(), true))
            }
            "delete" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let k = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &k.ty, name)?;
                self.check_map_mutation_allowed(&loc, &recv.code)?;
                Ok(LoweredExpr::new(format!("{r}.remove({})", k.as_str_ref()), Type::opt(val_ty), true))
            }
            "keys" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.keys().cloned().collect::<Vec<String>>()"), Type::list(Type::string()), true))
            }
            "values" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.values().cloned().collect::<Vec<{}>>()", val_ty.rust_type()), Type::list(val_ty), true))
            }
            "length" | "size" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("({r}.len() as i64)"), Type::i64(), true))
            }
            "empty?" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.is_empty()"), Type::bool(), true))
            }
            "each" => {
                self.require_arity(&loc, name, args, 0)?;
                let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
                    return Err(self.bad(&loc, "method `each` on map requires a block `|k, v|`"));
                };
                let params = self.extract_block_params(&blk, name, 2)?;
                let (k_p, v_p) = (params[0].clone(), params[1].clone());
                let Some(body_stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
                    return Err(self.bad(&blk.location(), "empty `each` block"));
                };
                let written = scan_written_names(&body_stmts);
                let iter_src = if first_ident(&r).is_some_and(|b| written.contains(b)) {
                    format!("{r}.clone()")
                } else {
                    r
                };
                let mut inner_env = env.clone();
                if k_p != "_" { inner_env.insert(k_p.clone(), Type::string()); }
                if v_p != "_" { inner_env.insert(v_p.clone(), val_ty.clone()); }
                self.loop_depth += 1;
                let stmts_res = self.lower_void_block_stmts(&body_stmts, &mut inner_env);
                self.loop_depth -= 1;
                let stmts_code = stmts_res?;
                let mut binds = String::new();
                let k_pat = if k_p == "_" { "_" } else {
                    let m = if written.contains(&k_p) { "mut " } else { "" };
                    binds.push_str(&format!("let {m}{}: String = __k.clone(); ", rust_local_ident(&k_p)));
                    "__k"
                };
                let v_pat = if v_p == "_" { "_" } else {
                    let m = if written.contains(&v_p) { "mut " } else { "" };
                    binds.push_str(&format!("let {m}{}: {} = __v.clone(); ", rust_local_ident(&v_p), val_ty.rust_type()));
                    "__v"
                };
                let code = format!("for ({k_pat}, {v_pat}) in {iter_src}.iter() {{ {binds}{stmts_code} }}");
                Ok(LoweredExpr::new(code, Type::Unit, false))
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on map"),
                name,
                MAP_METHODS.iter().copied(),
            )),
        }
    }
}
