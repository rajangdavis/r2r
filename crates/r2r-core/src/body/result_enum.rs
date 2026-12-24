use crate::body::calls::split_call_args;
use crate::body::control::strip_single_outer_parens;
use crate::body::types::f64_recv_code;
use crate::body::iter_pipeline::typed_if_int_lit;
use crate::body::{default_int_lit, BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::type_defs::EnumPayload;
use crate::types::{ScalarType, Type};
use std::collections::BTreeMap;

const RESULT_METHODS: &[&str] = &[
    "ok?", "err?", "ok", "err", "try!", "unwrap_or", "unwrap_or_else", "map", "map_err", "and_then",
];
const NEWTYPE_METHODS: &[&str] = &["get", "value", "to_s"];
const STRING_NEWTYPE_METHODS: &[&str] = &["get", "value", "as_str", "to_s"];

pub(crate) fn is_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else { return false; };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !matches!(s, "true" | "false" | "None")
}

pub(crate) fn owned_expr(expr: &LoweredExpr) -> String {
    if is_ident(&expr.code) { format!("{}.clone()", expr.code) } else { expr.wrap() }
}

fn format_body(lets: &[String], tail: &str) -> String {
    if lets.is_empty() { tail.to_string() } else { format!("{{ {} {tail} }}", lets.join(" ")) }
}

fn closure_param(param: &str, ty: &Type) -> String {
    if param == "_" { "_".to_string() } else { format!("{param}: {}", ty.rust_type()) }
}

fn typed_result_call(recv: &LoweredExpr, ok_c: &Type, err_c: &Type, need_ty: bool, suffix: &str) -> String {
    let r = owned_expr(recv);
    if need_ty {
        format!("{{ let __r: Result<{}, {}> = {r}; __r{suffix} }}", ok_c.rust_type(), err_c.rust_type())
    } else {
        format!("{r}{suffix}")
    }
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    fn lower_result_block(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        param_ty: &Type,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<(String, Vec<String>, LoweredExpr, bool, ruby_prism::Location<'a>), CompileError> {
        let loc = call.location();
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&loc, format!("method `{name}` on Result requires a block")));
        };
        let param = self.extract_single_block_param(&blk, name)?;
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.bad(&blk.location(), format!("empty `{name}` block")));
        };
        let mut inner_env = env.clone();
        inner_env.insert(param.clone(), param_ty.clone());
        let esc_before = self.escape_count;
        let (lets, tail) = self.lower_stmts_in_scope(&stmts, &mut inner_env, expected)?;
        let has_escape = self.escape_count > esc_before;
        Ok((param, lets, tail, has_escape, blk.location()))
    }

    pub(super) fn lower_result_bare_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), format!("`{name}` does not accept a block")));
        }
        let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
        if !kw_nodes.is_empty() {
            return Err(self.bad(&loc, format!("`{name}` does not accept keyword arguments")));
        }
        if pos_nodes.len() != 1 {
            return Err(self.bad(&loc, format!("`{name}` expects 1 argument, got {}", pos_nodes.len())));
        }
        let arg_node = &pos_nodes[0];
        match name {
            "ok" | "err" => {
                let is_ok = name == "ok";
                let ctor = if is_ok { "Ok" } else { "Err" };
                let exp_slot = expected.and_then(|t| t.unwrap_result().map(|(o, e)| if is_ok { o } else { e }));
                let val = self.lower_expr(arg_node, env, exp_slot)?;
                if let Some(Type::Result(ok_t, err_t)) = expected {
                    let target_slot = if is_ok { ok_t } else { err_t };
                    let coerced = self.coerce_expr(&arg_node.location(), val, target_slot)?;
                    let inner = strip_single_outer_parens(&coerced.code);
                    Ok(LoweredExpr::new(format!("{ctor}({inner})"), Type::result((**ok_t).clone(), (**err_t).clone()), true))
                } else {
                    let inner = strip_single_outer_parens(&val.code);
                    let res_ty = if is_ok { Type::result(val.ty, Type::Nil) } else { Type::result(Type::Nil, val.ty) };
                    Ok(LoweredExpr::new(format!("{ctor}({inner})"), res_ty, true))
                }
            }
            "fail" => {
                let exp_ret = self.config.expected_return.clone();
                if let Some(Type::Result(_, exp_err)) = exp_ret {
                    let val = self.lower_expr(arg_node, env, Some(&exp_err))?;
                    let coerced = self.coerce_expr(&arg_node.location(), val, &exp_err)?;
                    let inner = strip_single_outer_parens(&coerced.code);
                    self.escape_count += 1;
                    Ok(LoweredExpr::never(format!("return Err({inner})")))
                } else {
                    let val = self.lower_expr(arg_node, env, Some(&Type::string()))?;
                    if val.ty != Type::string() && !matches!(val.ty, Type::Enum { scalar: ScalarType::String, .. }) {
                        return Err(self.bad(&arg_node.location(), format!(
                            "`fail` with non-string error type `{}` requires an enclosing `Result<_, E>` return type",
                            val.ty.rust_type()
                        )));
                    }
                    let coerced = self.coerce_expr(&arg_node.location(), val, &Type::string())?;
                    let inner = strip_single_outer_parens(&coerced.code);
                    self.fallible = true;
                    self.escape_count += 1;
                    Ok(LoweredExpr::never(format!("return Err({inner})")))
                }
            }
            "try!" => {
                let expr = self.lower_expr(arg_node, env, None)?;
                self.lower_try_expr(&loc, expr)
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn lower_try_expr(
        &mut self,
        loc: &ruby_prism::Location<'_>,
        expr: LoweredExpr,
    ) -> Result<LoweredExpr, CompileError> {
        let Type::Result(ok_ty, err_ty) = expr.ty.clone() else {
            return Err(self.bad(loc, format!("`try!` requires a `Result<T, E>` expression, got `{}`", expr.ty.rust_type())));
        };
        let err_c = default_int_lit(*err_ty);
        match self.config.expected_return.clone() {
            Some(Type::Result(_, exp_err)) => {
                if err_c != Type::Nil && err_c != *exp_err {
                    return Err(self.bad(loc, format!(
                        "`try!` error type `{}` does not match enclosing return error type `{}`",
                        err_c.rust_type(), exp_err.rust_type()
                    )));
                }
            }
            _ => {
                if err_c != Type::Nil && err_c != Type::string() {
                    return Err(self.bad(loc, format!(
                        "`try!` error type `{}` cannot propagate into a non-Result body; declare a `Result<_, {}>` return type",
                        err_c.rust_type(), err_c.rust_type()
                    )));
                }
                self.fallible = true;
            }
        }
        self.escape_count += 1;
        let code = if is_ident(&expr.code) {
            format!("{}.clone()?", expr.code)
        } else if expr.atomic {
            format!("{}?", expr.code)
        } else {
            format!("({})?", expr.code)
        };
        let out_ty = if *ok_ty == Type::Nil { Type::Unit } else { default_int_lit(*ok_ty) };
        Ok(LoweredExpr::new(code, out_ty, true))
    }

    pub(super) fn lower_result_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        ok_ty: Type,
        err_ty: Type,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        if name == "try!" {
            self.require_no_block(call, name)?;
            self.require_arity(&loc, name, args, 0)?;
            return self.lower_try_expr(&loc, recv);
        }
        let ok_res = default_int_lit(ok_ty);
        let err_res = default_int_lit(err_ty);
        let (ok_nil, err_nil) = (ok_res == Type::Nil, err_res == Type::Nil);
        let concrete_ok = if ok_nil { Type::Unit } else { ok_res.clone() };
        let concrete_err = if err_nil { Type::string() } else { err_res.clone() };
        let need_ty = ok_nil || err_nil;

        match name {
            "ok?" | "err?" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                let m = if name == "ok?" { "is_ok" } else { "is_err" };
                let code = if need_ty {
                    typed_result_call(&recv, &concrete_ok, &concrete_err, true, &format!(".{m}()"))
                } else {
                    format!("{}.{m}()", recv.wrap())
                };
                Ok(LoweredExpr::new(code, Type::bool(), true))
            }
            "ok" | "err" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                let code = typed_result_call(&recv, &concrete_ok, &concrete_err, need_ty, &format!(".{name}()"));
                let inner = if name == "ok" { concrete_ok } else { concrete_err };
                Ok(LoweredExpr::new(code, Type::opt(inner), true))
            }
            "unwrap_or" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let def = self.lower_expr(&args[0], env, (!ok_nil).then_some(&concrete_ok))?;
                let target_ok = if ok_nil { default_int_lit(def.ty.clone()) } else { concrete_ok.clone() };
                let coerced = self.coerce_expr(&args[0].location(), def, &target_ok)?;
                let def_clean = strip_single_outer_parens(&coerced.code);
                let code = typed_result_call(&recv, &target_ok, &concrete_err, need_ty, &format!(".unwrap_or({def_clean})"));
                Ok(LoweredExpr::new(code, target_ok, true))
            }
            "unwrap_or_else" => {
                self.require_arity(&loc, name, args, 0)?;
                let (param, lets, tail, has_escape, blk_loc) =
                    self.lower_result_block(call, name, &concrete_err, env, (!ok_nil).then_some(&concrete_ok))?;
                let target_ok = if ok_nil {
                    if tail.is_never { Type::Unit } else { default_int_lit(tail.ty.clone()) }
                } else {
                    concrete_ok.clone()
                };
                let tail_c = if tail.is_never { tail } else { self.coerce_expr(&blk_loc, tail, &target_ok)? };
                let tail_clean = strip_single_outer_parens(&tail_c.code);
                let body = format_body(&lets, tail_clean);
                let code = if !has_escape {
                    typed_result_call(&recv, &target_ok, &concrete_err, need_ty, &format!(".unwrap_or_else(|{param}| {body})"))
                } else if need_ty {
                    format!("{{ let __r: Result<{}, {}> = {}; match __r {{ Ok(__ok) => __ok, Err({param}) => {body} }} }}",
                        target_ok.rust_type(), concrete_err.rust_type(), owned_expr(&recv))
                } else {
                    format!("match {} {{ Ok(__ok) => __ok, Err({param}) => {body} }}", owned_expr(&recv))
                };
                Ok(LoweredExpr::new(code, target_ok, true))
            }
            "map" => {
                self.require_arity(&loc, name, args, 0)?;
                if ok_nil { return Err(self.bad(&loc, "`map` on Result requires a known `Ok` type")); }
                let (param, lets, tail, has_escape, _) =
                    self.lower_result_block(call, name, &concrete_ok, env, None)?;
                let out_ok = if tail.is_never { Type::Unit } else { default_int_lit(tail.ty.clone()) };
                let tail_raw = typed_if_int_lit(&tail);
                let tail_clean = strip_single_outer_parens(&tail_raw);
                let r = owned_expr(&recv);
                let code = if !has_escape {
                    format!("{r}.map(|{}| {})", closure_param(&param, &concrete_ok), format_body(&lets, tail_clean))
                } else {
                    let arm = if tail.is_never { format_body(&lets, tail_clean) } else { format_body(&lets, &format!("Ok({tail_clean})")) };
                    format!("match {r} {{ Ok({param}) => {arm}, Err(__e) => Err(__e) }}")
                };
                Ok(LoweredExpr::new(code, Type::result(out_ok, err_res), true))
            }
            "map_err" => {
                self.require_arity(&loc, name, args, 0)?;
                let (param, lets, tail, has_escape, _) =
                    self.lower_result_block(call, name, &concrete_err, env, None)?;
                let out_err = if tail.is_never { Type::Unit } else { default_int_lit(tail.ty.clone()) };
                let tail_raw = typed_if_int_lit(&tail);
                let tail_clean = strip_single_outer_parens(&tail_raw);
                let r = owned_expr(&recv);
                let code = if !has_escape {
                    format!("{r}.map_err(|{}| {})", closure_param(&param, &concrete_err), format_body(&lets, tail_clean))
                } else {
                    let arm = if tail.is_never { format_body(&lets, tail_clean) } else { format_body(&lets, &format!("Err({tail_clean})")) };
                    format!("match {r} {{ Ok(__ok) => Ok(__ok), Err({param}) => {arm} }}")
                };
                Ok(LoweredExpr::new(code, Type::result(ok_res, out_err), true))
            }
            "and_then" => {
                self.require_arity(&loc, name, args, 0)?;
                if ok_nil { return Err(self.bad(&loc, "`and_then` on Result requires a known `Ok` type")); }
                let (param, lets, tail, has_escape, blk_loc) =
                    self.lower_result_block(call, name, &concrete_ok, env, None)?;
                let (out_ok, out_err) = if tail.is_never {
                    (Type::Unit, err_res.clone())
                } else if let Type::Result(blk_ok, blk_err) = tail.ty.clone() {
                    let blk_err_c = default_int_lit(*blk_err);
                    let merged_err = match (&err_res, &blk_err_c) {
                        (Type::Nil, e) | (e, Type::Nil) => e.clone(),
                        (a, b) if a == b => a.clone(),
                        (a, b) => return Err(self.bad(&blk_loc, format!(
                            "`and_then` block error type `{}` does not match receiver error type `{}`",
                            b.rust_type(), a.rust_type()
                        ))),
                    };
                    (default_int_lit(*blk_ok), merged_err)
                } else {
                    return Err(self.bad(&blk_loc, format!(
                        "`and_then` block on Result must return `Result<U, E>`, got `{}`", tail.ty.rust_type()
                    )));
                };
                let body = format_body(&lets, strip_single_outer_parens(&tail.code));
                let r = owned_expr(&recv);
                let code = if !has_escape {
                    format!("{r}.and_then(|{}| {body})", closure_param(&param, &concrete_ok))
                } else {
                    format!("match {r} {{ Ok({param}) => {body}, Err(__e) => Err(__e) }}")
                };
                Ok(LoweredExpr::new(code, Type::result(out_ok, out_err), true))
            }
            _ => Err(self.bad_suggest(&loc, format!("unknown method `{name}` on `Result`"), name, RESULT_METHODS.iter().copied())),
        }
    }

    pub(super) fn try_lower_const_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv_node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        let Some(cr) = recv_node.as_constant_read_node() else { return Ok(None); };
        let loc = call.location();
        let const_name = String::from_utf8_lossy(cr.name().as_slice()).into_owned();

        if matches!(const_name.as_str(), "Fs" | "File" | "Path" | "Env" | "Crypto" | "Time" | "Base64" | "Stdin" | "Io" | "Par") {
            return self.lower_stdlib_call(call, &const_name, name, env).map(Some);
        }
        if matches!(const_name.as_str(), "Proc" | "Json" | "JSON") {
            return self.lower_proc_json_call(call, &const_name, name, env).map(Some);
        }
        if const_name == "Sqlite" {
            return self.lower_sqlite_call(call, name, env).map(Some);
        }
        if matches!(const_name.as_str(), "SecretString" | "SecretBytes") {
            return self.lower_secret_const_call(call, &const_name, name, env).map(Some);
        }
        if const_name == "Regexp" {
            return self.lower_regexp_const_call(call, name, env).map(Some);
        }
        if const_name == "Bytes" {
            return self.lower_bytes_const_call(call, name, env).map(Some);
        }
        if const_name == "StringMatcher" {
            return self.lower_string_matcher_const_call(call, name, env).map(Some);
        }

        if const_name == "Dir" {
            return self.lower_dir_call(call, name, env).map(Some);
        }

        if const_name == "Math" {
            if let Some(blk) = call.block() {
                return Err(self.bad(&blk.location(), format!("`Math.{name}` does not accept a block")));
            }
            let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
            if !kw_nodes.is_empty() {
                return Err(self.bad(&loc, format!("`Math.{name}` does not accept keyword arguments")));
            }
            match name {
                "sin" | "cos" | "sqrt" => {
                    if pos_nodes.len() != 1 {
                        return Err(self.bad(&loc, format!("`Math.{name}` expects 1 argument, got {}", pos_nodes.len())));
                    }
                    let arg = self.lower_expr(&pos_nodes[0], env, Some(&Type::f64()))?;
                    let coerced = self.coerce_expr(&pos_nodes[0].location(), arg, &Type::f64())?;
                    return Ok(Some(LoweredExpr::new(
                        format!("{}.{name}()", f64_recv_code(&coerced)),
                        Type::f64(),
                        true,
                    )));
                }
                "atan2" => {
                    if pos_nodes.len() != 2 {
                        return Err(self.bad(&loc, format!("`Math.atan2` expects 2 arguments, got {}", pos_nodes.len())));
                    }
                    let y = self.lower_expr(&pos_nodes[0], env, Some(&Type::f64()))?;
                    let yc = self.coerce_expr(&pos_nodes[0].location(), y, &Type::f64())?;
                    let x = self.lower_expr(&pos_nodes[1], env, Some(&Type::f64()))?;
                    let xc = self.coerce_expr(&pos_nodes[1].location(), x, &Type::f64())?;
                    return Ok(Some(LoweredExpr::new(
                        format!("{}.atan2({})", f64_recv_code(&yc), strip_single_outer_parens(&xc.code)),
                        Type::f64(),
                        true,
                    )));
                }
                _ => {
                    return Err(self.bad_suggest(
                        &loc,
                        format!("unknown method `{name}` on `Math`"),
                        name,
                        ["sin", "cos", "sqrt", "atan2"],
                    ));
                }
            }
        }

        if name == "new" {
            if let Some(spec) = self.config.newtypes.get(&const_name).cloned() {
                if let Some(blk) = call.block() {
                    return Err(self.bad(&blk.location(), format!("`{const_name}.new` does not accept a block")));
                }
                let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
                if !kw_nodes.is_empty() {
                    return Err(self.bad(&loc, format!("`{const_name}.new` does not accept keyword arguments")));
                }
                if pos_nodes.len() != 1 {
                    return Err(self.bad(&loc, format!("`{const_name}.new` expects 1 argument, got {}", pos_nodes.len())));
                }
                let inner_ty = Type::Scalar(spec.inner);
                let val = self.lower_expr(&pos_nodes[0], env, Some(&inner_ty))?;
                let coerced = self.coerce_expr(&pos_nodes[0].location(), val, &inner_ty)?;
                let arg_code = strip_single_outer_parens(&coerced.code);
                return Ok(Some(LoweredExpr::new(
                    format!("{const_name}::new({arg_code})"),
                    Type::result(spec.ty(), Type::string()),
                    true,
                )));
            }
        }

        if name == "new" {
            if let Some(fields) = self.config.structs.get(&const_name).cloned() {
                return self.lower_struct_new(&loc, &const_name, &fields, call, env).map(Some);
            }
        }

        if let Some(spec) = self.config.tagged_enums.get(&const_name).cloned() {
            if let Some(blk) = call.block() {
                return Err(self.bad(&blk.location(), format!("enum constructor `{const_name}::{name}` does not accept a block")));
            }
            let Some(variant) = spec.find_variant(name) else {
                return Err(self.bad_suggest(&loc, format!("unknown variant `{name}` on enum `{const_name}`"), name, spec.variant_names()));
            };
            let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
            match &variant.payload {
                EnumPayload::Unit => {
                    if !pos_nodes.is_empty() || !kw_nodes.is_empty() {
                        return Err(self.bad(&loc, format!("unit variant `{const_name}::{name}` takes no arguments")));
                    }
                    return Ok(Some(LoweredExpr::new(format!("{const_name}::{name}"), Type::tagged_enum(&const_name), true)));
                }
                EnumPayload::Tuple(field_tys) => {
                    if !kw_nodes.is_empty() {
                        return Err(self.bad(&loc, format!("tuple variant `{const_name}::{name}` does not accept keyword arguments")));
                    }
                    if pos_nodes.len() != field_tys.len() {
                        return Err(self.bad(&loc, format!(
                            "tuple variant `{const_name}::{name}` expects {} argument(s), got {}", field_tys.len(), pos_nodes.len()
                        )));
                    }
                    let mut parts = Vec::with_capacity(field_tys.len());
                    for (arg_node, fty) in pos_nodes.iter().zip(field_tys.iter()) {
                        let expr = self.lower_expr(arg_node, env, Some(fty))?;
                        let coerced = self.coerce_expr(&arg_node.location(), expr, fty)?;
                        parts.push(strip_single_outer_parens(&coerced.code).to_string());
                    }
                    return Ok(Some(LoweredExpr::new(format!("{const_name}::{name}({})", parts.join(", ")), Type::tagged_enum(&const_name), true)));
                }
                EnumPayload::Struct(fields) => {
                    if !pos_nodes.is_empty() {
                        return Err(self.bad(&loc, format!("struct variant `{const_name}::{name}` requires keyword arguments")));
                    }
                    let field_names: Vec<&str> = fields.iter().map(|(f, _)| f.as_str()).collect();
                    let mut given: BTreeMap<String, ruby_prism::Node<'a>> = BTreeMap::new();
                    for (kname, kloc, kval) in kw_nodes {
                        if !fields.iter().any(|(f, _)| f == &kname) {
                            return Err(self.bad_suggest(&kloc, format!("unknown field `{kname}` on variant `{const_name}::{name}`"), &kname, field_names.iter().copied()));
                        }
                        if given.insert(kname.clone(), kval).is_some() {
                            return Err(self.bad(&kloc, format!("duplicate field `{kname}` in `{const_name}::{name}`")));
                        }
                    }
                    let missing: Vec<&str> = fields.iter().filter(|(f, _)| !given.contains_key(f)).map(|(f, _)| f.as_str()).collect();
                    if !missing.is_empty() {
                        return Err(self.bad(&loc, format!("variant `{const_name}::{name}` is missing required field(s): {}", missing.join(", "))));
                    }
                    let mut parts = Vec::with_capacity(fields.len());
                    for (fname, fty) in fields {
                        let val_node = given.get(fname).expect("checked missing");
                        let expr = self.lower_expr(val_node, env, Some(fty))?;
                        let coerced = self.coerce_expr(&val_node.location(), expr, fty)?;
                        parts.push(format!("{fname}: {}", strip_single_outer_parens(&coerced.code)));
                    }
                    let code = if parts.is_empty() { format!("{const_name}::{name} {{}}") } else { format!("{const_name}::{name} {{ {} }}", parts.join(", ")) };
                    return Ok(Some(LoweredExpr::new(code, Type::tagged_enum(&const_name), true)));
                }
            }
        }

        if let Some(res) = self.try_lower_module_call(call, &const_name, name, env)? {
            return Ok(Some(res));
        }

        let mut candidates: Vec<&str> = self.config.tagged_enums.keys().map(String::as_str).collect();
        candidates.extend(self.config.newtypes.keys().map(String::as_str));
        candidates.extend(self.config.structs.keys().map(String::as_str));
        Err(self.bad_suggest(&cr.location(), format!("unknown enum, newtype, or struct `{const_name}`"), &const_name, candidates))
    }

    pub(super) fn lower_tagged_enum_unit(&self, cp: &ruby_prism::ConstantPathNode<'a>) -> Result<LoweredExpr, CompileError> {
        let loc = cp.location();
        let Some(parent) = cp.parent() else { return Err(self.bad(&loc, "top-level constant path is not supported in body")); };
        let Some(cr) = parent.as_constant_read_node() else { return Err(self.bad(&loc, "nested constant path is not supported in body")); };
        let enum_name = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
        let Some(vname_id) = cp.name() else { return Err(self.bad(&loc, "missing variant name in constant path")); };
        let vname = String::from_utf8_lossy(vname_id.as_slice()).into_owned();
        if enum_name == "Math" {
            return match vname.as_str() {
                "PI" => Ok(LoweredExpr::new("std::f64::consts::PI".to_string(), Type::f64(), true)),
                "TAU" => Ok(LoweredExpr::new("std::f64::consts::TAU".to_string(), Type::f64(), true)),
                _ => Err(self.bad_suggest(&loc, format!("unknown constant `Math::{vname}`"), &vname, ["PI", "TAU"])),
            };
        }
        let Some(spec) = self.config.tagged_enums.get(&enum_name) else {
            return Err(self.bad_suggest(&cr.location(), format!("unknown tagged enum `{enum_name}`"), &enum_name, self.config.tagged_enums.keys().map(String::as_str)));
        };
        let Some(variant) = spec.find_variant(&vname) else {
            return Err(self.bad_suggest(&loc, format!("unknown variant `{vname}` on enum `{enum_name}`"), &vname, spec.variant_names()));
        };
        match &variant.payload {
            EnumPayload::Unit => Ok(LoweredExpr::new(format!("{enum_name}::{vname}"), Type::tagged_enum(&enum_name), true)),
            EnumPayload::Tuple(fields) => Err(self.bad(&loc, format!("variant `{enum_name}::{vname}` requires {} tuple argument(s)", fields.len()))),
            EnumPayload::Struct(fields) => {
                let fnames: Vec<&str> = fields.iter().map(|(f, _)| f.as_str()).collect();
                Err(self.bad(&loc, format!("variant `{enum_name}::{vname}` requires keyword arguments: {}", fnames.join(", "))))
            }
        }
    }

    pub(super) fn lower_newtype_method(
        &self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        nt_name: String,
        inner: ScalarType,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        let r = recv.wrap();
        match name {
            "get" | "value" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.get()"), Type::Scalar(inner), true))
            }
            "as_str" => {
                self.require_arity(&loc, name, args, 0)?;
                if inner != ScalarType::String {
                    return Err(self.bad(&loc, format!("method `as_str` is only supported on string newtypes, not `{nt_name}`")));
                }
                Ok(LoweredExpr::new(format!("{r}.as_str().to_string()"), Type::string(), true))
            }
            "to_s" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.to_string()"), Type::string(), true))
            }
            _ => {
                let candidates = if inner == ScalarType::String { STRING_NEWTYPE_METHODS } else { NEWTYPE_METHODS };
                Err(self.bad_suggest(&loc, format!("unknown method `{name}` on newtype `{nt_name}`"), name, candidates.iter().copied()))
            }
        }
    }
}
