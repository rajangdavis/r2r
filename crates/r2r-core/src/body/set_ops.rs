use crate::body::calls::split_call_args;
use crate::body::result_enum::is_ident;
use crate::body::ruby_ergonomics::{first_ident, scan_written_names};
use crate::body::struct_methods::MethodKind;
use crate::body::types::typed_int_lit_code;
use crate::body::{default_int_lit, BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::prism_util;
use crate::types::{rust_local_ident, ScalarType, Type};
use ruby_prism::Node;
use std::collections::BTreeMap;

const SET_METHODS: &[&str] = &[
    "add", "add?", "insert", "<<", "delete", "remove", "include?", "contains?", "member?",
    "length", "size", "empty?", "clear", "to_a", "each", "union", "intersection", "difference",
    "|", "&", "-",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EmptyCollKind {
    List,
    Map,
    Set,
}

fn local_var_name(node: &Node<'_>) -> Option<String> {
    if let Some(lv) = node.as_local_variable_read_node() {
        return Some(String::from_utf8_lossy(lv.name().as_slice()).into_owned());
    }
    let c = node.as_call_node()?;
    (c.receiver().is_none() && c.arguments().is_none() && c.block().is_none())
        .then(|| String::from_utf8_lossy(c.name().as_slice()).into_owned())
}

pub(super) fn is_empty_set_node(node: &Node<'_>) -> bool {
    let Some(call) = node.as_call_node() else { return false };
    if call.name().as_slice() != b"new" || call.block().is_some() {
        return false;
    }
    let is_set = call
        .receiver()
        .and_then(|r| r.as_constant_read_node())
        .is_some_and(|c| c.name().as_slice() == b"Set");
    is_set && call.arguments().is_none_or(|a| a.arguments().is_empty())
}

pub(super) fn is_set_infer_method(name: &str) -> bool {
    matches!(
        name,
        "add" | "add?" | "insert" | "<<" | "include?" | "contains?" | "member?" | "delete" | "remove"
    )
}

pub(super) fn is_set_binary_op_method(name: &str) -> bool {
    matches!(name, "union" | "intersection" | "difference" | "|" | "&" | "-")
}

fn set_elem_ref(orig_ty: &Type, expr: &LoweredExpr, elem_ty: &Type) -> String {
    if *elem_ty == Type::string()
        || matches!(elem_ty, Type::Enum { scalar: ScalarType::String, .. })
    {
        return expr.as_str_ref();
    }
    if *orig_ty == Type::IntLit {
        return format!("&{}", typed_int_lit_code(expr, elem_ty));
    }
    format!("&{}", expr.wrap())
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    fn set_place_expr(&self, node: &Node<'a>, env: &BTreeMap<String, Type>) -> Option<(String, Type)> {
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

    fn check_set_mutation_allowed(
        &mut self,
        loc: &ruby_prism::Location<'_>,
        target: &str,
    ) -> Result<(), CompileError> {
        let is_unshadowed_param = matches!(self.config.method_ctx.kind, MethodKind::None)
            && self.config.params.iter().any(|(p, _)| rust_local_ident(p) == target)
            && !self.declared_locals.contains(target);
        if is_unshadowed_param {
            return Err(self.bad(
                loc,
                format!("cannot mutate parameter `{target}`; copy to a local variable first"),
            ));
        }
        self.note_place_mutation(target);
        Ok(())
    }

    pub(super) fn try_lower_set_new(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv_node: &Node<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        let Some(cr) = recv_node.as_constant_read_node() else { return Ok(None) };
        if cr.name().as_slice() != b"Set" {
            return Ok(None);
        }
        let loc = call.location();
        if name != "new" {
            return Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `Set`"),
                name,
                ["new"],
            ));
        }
        self.require_no_block(call, "Set.new")?;
        let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
        if !kw_nodes.is_empty() {
            return Err(self.bad(&loc, "`Set.new` does not accept keyword arguments"));
        }
        if pos_nodes.is_empty() {
            if let Some(Type::Set(elem_ty)) = expected {
                return Ok(Some(LoweredExpr::new(
                    format!("std::collections::BTreeSet::<{}>::new()", elem_ty.rust_type()),
                    Type::set((**elem_ty).clone()),
                    true,
                )));
            }
            return Err(self.bad(
                &loc,
                "`Set.new` requires an expected set type (e.g. from `.add`/`.add?`/`.include?`, `Set.new(:string)`, or a `set<...>` signature)",
            ));
        }
        if pos_nodes.len() == 1 {
            if let Some(sym) = prism_util::as_symbol(&pos_nodes[0]) {
                if let Some(elem_ty) = Type::from_dsl(&sym) {
                    return Ok(Some(LoweredExpr::new(
                        format!("std::collections::BTreeSet::<{}>::new()", elem_ty.rust_type()),
                        Type::set(elem_ty),
                        true,
                    )));
                }
            }
            let expected_list = expected.and_then(|t| match t {
                Type::Set(el) => Some(Type::list((**el).clone())),
                _ => None,
            });
            let arr = self.lower_expr(&pos_nodes[0], env, expected_list.as_ref())?;
            let Type::List(elem_ty) = arr.ty.clone() else {
                return Err(self.bad(
                    &pos_nodes[0].location(),
                    format!(
                        "`Set.new` expects a list or type symbol like `Set.new(:string)`, got `{}`",
                        arr.ty.rust_type()
                    ),
                ));
            };
            let elem_c = default_int_lit(*elem_ty);
            let code = if arr.source_var.is_some() || is_ident(&arr.code) {
                format!(
                    "{}.iter().cloned().collect::<std::collections::BTreeSet<{}>>()",
                    arr.wrap(),
                    elem_c.rust_type()
                )
            } else {
                format!(
                    "{}.into_iter().collect::<std::collections::BTreeSet<{}>>()",
                    arr.wrap(),
                    elem_c.rust_type()
                )
            };
            return Ok(Some(LoweredExpr::new(code, Type::set(elem_c), true)));
        }
        Err(self.bad(&loc, format!("`Set.new` expects 0 or 1 argument, got {}", pos_nodes.len())))
    }

    pub(super) fn try_lower_set_add_stmt(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<String>, CompileError> {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if name != "add" && name != "<<" {
            return Ok(None);
        }
        if call.block().is_some() {
            return Ok(None);
        }
        let Some(recv_node) = call.receiver() else { return Ok(None) };
        let Some((target, ty)) = self.set_place_expr(&recv_node, env) else { return Ok(None) };
        let Type::Set(elem_ty) = ty else { return Ok(None) };
        let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
        if !kw_nodes.is_empty() {
            return Err(self.bad(&call.location(), format!("method `{name}` does not accept keyword arguments")));
        }
        self.require_arity(&call.location(), &name, &pos_nodes, 1)?;
        self.check_set_mutation_allowed(&call.location(), &target)?;
        let item = self.lower_expr(&pos_nodes[0], env, Some(&elem_ty))?;
        let coerced = self.coerce_expr(&pos_nodes[0].location(), item, &elem_ty)?;
        Ok(Some(format!("{target}.insert({});", self.own_value(&coerced))))
    }

    pub(super) fn lower_set_binary_op(
        &self,
        loc: &ruby_prism::Location<'_>,
        op: &str,
        lhs: LoweredExpr,
        rhs: LoweredExpr,
        elem_ty: &Type,
    ) -> Result<LoweredExpr, CompileError> {
        let unified = self.unify_types(loc, &Type::set(elem_ty.clone()), &rhs.ty)?;
        let Type::Set(out_elem) = unified else { unreachable!() };
        let rust_method = match op {
            "|" | "union" => "union",
            "&" | "intersection" => "intersection",
            "-" | "difference" => "difference",
            _ => unreachable!(),
        };
        let code = format!(
            "{}.{rust_method}(&{}).cloned().collect::<std::collections::BTreeSet<{}>>()",
            lhs.wrap(),
            rhs.wrap(),
            out_elem.rust_type(),
        );
        Ok(LoweredExpr::new(code, Type::set(*out_elem), true))
    }

    pub(super) fn lower_set_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        elem_ty: Type,
        args: &[Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let place = call.receiver().and_then(|rn| self.set_place_expr(&rn, env)).map(|(t, _)| t);
        let target = place.clone().unwrap_or_else(|| recv.code.clone());
        let r = place.unwrap_or_else(|| recv.wrap());
        match name {
            "add" | "<<" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                self.check_set_mutation_allowed(&loc, &target)?;
                let v = self.lower_expr(&args[0], env, Some(&elem_ty))?;
                let vc = self.coerce_expr(&args[0].location(), v, &elem_ty)?;
                Ok(LoweredExpr::new(
                    format!("{{ {r}.insert({}); }}", self.own_value(&vc)),
                    Type::Unit,
                    true,
                ))
            }
            "add?" | "insert" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                self.check_set_mutation_allowed(&loc, &target)?;
                let v = self.lower_expr(&args[0], env, Some(&elem_ty))?;
                let vc = self.coerce_expr(&args[0].location(), v, &elem_ty)?;
                Ok(LoweredExpr::new(
                    format!("{r}.insert({})", self.own_value(&vc)),
                    Type::bool(),
                    true,
                ))
            }
            "delete" | "remove" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                self.check_set_mutation_allowed(&loc, &target)?;
                let v = self.lower_expr(&args[0], env, Some(&elem_ty))?;
                let orig_ty = v.ty.clone();
                let vc = self.coerce_expr(&args[0].location(), v, &elem_ty)?;
                let arg_ref = set_elem_ref(&orig_ty, &vc, &elem_ty);
                Ok(LoweredExpr::new(format!("{r}.remove({arg_ref})"), Type::bool(), true))
            }
            "include?" | "contains?" | "member?" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let v = self.lower_expr(&args[0], env, Some(&elem_ty))?;
                let orig_ty = v.ty.clone();
                let vc = self.coerce_expr(&args[0].location(), v, &elem_ty)?;
                let arg_ref = set_elem_ref(&orig_ty, &vc, &elem_ty);
                Ok(LoweredExpr::new(format!("{r}.contains({arg_ref})"), Type::bool(), true))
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
            "clear" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                self.check_set_mutation_allowed(&loc, &target)?;
                Ok(LoweredExpr::new(format!("{r}.clear()"), Type::Unit, true))
            }
            "to_a" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{r}.iter().cloned().collect::<Vec<{}>>()", elem_ty.rust_type()),
                    Type::list(elem_ty),
                    true,
                ))
            }
            "union" | "intersection" | "difference" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let expected_set = Type::set(elem_ty.clone());
                let other = self.lower_expr(&args[0], env, Some(&expected_set))?;
                self.lower_set_binary_op(&loc, name, recv, other, &elem_ty)
            }
            "each" => {
                self.require_arity(&loc, name, args, 0)?;
                let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
                    return Err(self.bad(&loc, "method `each` on set requires a block `|x|`"));
                };
                let param = self.extract_single_block_param(&blk, name)?;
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
                if param != "_" {
                    inner_env.insert(param.clone(), elem_ty.clone());
                }
                self.loop_depth += 1;
                let stmts_res = self.lower_void_block_stmts(&body_stmts, &mut inner_env);
                self.loop_depth -= 1;
                let stmts_code = stmts_res?;
                let mut bind = String::new();
                let x_pat = if param == "_" {
                    "_"
                } else {
                    let m = if written.contains(&param) { "mut " } else { "" };
                    bind.push_str(&format!(
                        "let {m}{}: {} = __x.clone(); ",
                        rust_local_ident(&param),
                        elem_ty.rust_type()
                    ));
                    "__x"
                };
                let code = format!("for {x_pat} in {iter_src}.iter() {{ {bind}{stmts_code} }}");
                Ok(LoweredExpr::new(code, Type::Unit, false))
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on set"),
                name,
                SET_METHODS.iter().copied(),
            )),
        }
    }
}
