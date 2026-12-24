use crate::reader::body_ext::{
    block_param_names, intern_body_regex, rewrite_regex_refs, to_pascal_case, to_snake_case,
    RmcpBodyExt,
};
use crate::reader::commands::{
    lower_command_call_mcp, lower_command_output_method, COMMAND_OUTPUT_TY,
};
use crate::reader::body_lower::{
    format_braced, LExpr, McpBodyLowerer, ELICIT_ANSWER_TY, ELICIT_CONTENT_TY,
    UNRESOLVED_BINDING_TY,
};
use crate::reader::decl::bad_suggest;
use crate::reader::secret_check::contains_secret_type;
use r2r_core::diagnostic::CompileError;
use r2r_core::reflect::Effect;
use r2r_core::types::{helper_rust_ident, ScalarType, Type};
use std::collections::BTreeMap;

impl<'a> McpBodyLowerer<'a> {
    pub(super) fn lower_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LExpr, CompileError> {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        let loc = call.location();

        if let Some(recv) = call.receiver() {
            if let Some(rc) = recv.as_call_node() {
                if rc.receiver().is_none()
                    && rc.name().as_slice() == b"db"
                    && rc.arguments().is_none()
                    && rc.block().is_none()
                {
                    return self.lower_db_call(call, &name, env);
                }
            }
        }

        if call.receiver().is_none() {
            return self.lower_bare_call(call, &name, env, expected);
        }
        let recv_node = call.receiver().expect("checked");
        if let Some(cr) = recv_node.as_constant_read_node() {
            let cname = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
            return self.lower_const_call(call, &cname, &name, env);
        }

        let raw_args: Vec<_> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        let recv = self.lower_expr(&recv_node, env, None)?;

        if raw_args.is_empty() && call.block().is_none() {
            match name.as_str() {
                "-@" => return Ok(LExpr::new(format!("(-{})", recv.wrap()), recv.ty, true)),
                "+@" => return Ok(recv),
                "!" => { self.reject_secret_cond(&loc, &recv.ty, "!")?; return Ok(LExpr::new(format!("(!{})", recv.wrap()), Type::bool(), true)); }
                _ => {}
            }
        }
        if raw_args.len() == 1
            && call.block().is_none()
            && matches!(
                name.as_str(),
                "+" | "-" | "*" | "/" | "%" | "==" | "!=" | "<" | "<=" | ">" | ">="
            )
        {
            let rhs = self.lower_expr(&raw_args[0], env, Some(&recv.ty))?;
            self.check_secret_binary_op(&loc, &name, &recv.ty, &rhs.ty)?;
            return Ok(self.lower_binary_op(&name, recv, rhs));
        }
        self.lower_method_call(call, &name, recv, &raw_args, env, &loc)
    }

    fn lower_bare_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
        _expected: Option<&Type>,
    ) -> Result<LExpr, CompileError> {
        let loc = call.location();
        let raw_args: Vec<_> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        if raw_args.is_empty() && call.block().is_none() && env.contains_key(name) {
            return self.lower_var(&loc, name, env);
        }
        match name {
            "raise" => {
                self.fallible = true;
                self.effects.push(Effect::Fallible);
                let msg = if let Some(first) = raw_args.first() {
                    let e = self.lower_expr(first, env, Some(&Type::string()))?;
                    self.reject_secret_expr(&first.location(), &e.ty, "raise")?;
                    e.as_owned_string()
                } else {
                    "\"error\".to_string()".to_string()
                };
                Ok(LExpr::never(format!("return Err({msg})")))
            }
            "setting" | "env" | "secret" => self.lower_setting_call(call, name, &raw_args),
            "rust" => self.lower_rust_call(call, &raw_args, env),
            "command" => lower_command_call_mcp(self, call, &raw_args, env),
            "emit_event" => self.lower_emit_event(call, &raw_args, env),
            "latest_event_seq" => self.lower_latest_event_seq(call, &raw_args),
            "elicit" => self.lower_elicit_call(&raw_args, env),
            "json" => self.lower_json_call(call, &raw_args, env),
            "progress" => self.lower_progress(call, env),
            "notify" | "log" => self.lower_mcp_log_or_notify(name, &raw_args, env),
            "write_file" => self.lower_mcp_write_file(call, &raw_args, env),
            "cancelled?" => {
                self.uses_context = true;
                Ok(LExpr::new("__ctx.ct.is_cancelled()".to_string(), Type::bool(), true))
            }
            "client_name" | "client_version" | "protocol_version" | "request_id" | "progress_token" => {
                self.uses_context = true;
                let (code, ty) = match name {
                    "client_name" => ("__ctx.client_info().map(|i| i.name.clone())", Type::opt(Type::string())),
                    "client_version" => ("__ctx.client_info().map(|i| i.version.clone())", Type::opt(Type::string())),
                    "protocol_version" => ("__ctx.protocol_version().map(|v| v.to_string())", Type::opt(Type::string())),
                    "request_id" => ("__ctx.id.to_string()", Type::string()),
                    _ => ("__ctx.meta.get_progress_token().map(|t| t.0.to_string())", Type::opt(Type::string())),
                };
                Ok(LExpr::new(code.to_string(), ty, true))
            }
            "result" => self.lower_result_ctor(&raw_args, env),
            "text" | "text_content" | "image" | "blob" | "embedded_text" => {
                let first = if let Some(n) = raw_args.first() {
                    let e = self.lower_expr(n, env, Some(&Type::string()))?;
                    self.reject_secret_expr(&n.location(), &e.ty, name)?;
                    e.as_owned_string()
                } else { "String::new()".to_string() };
                Ok(LExpr::new(first, Type::string(), true))
            }
            "http_get" | "http_post" | "fetch" => {
                self.uses_async = true;
                self.fallible = true;
                self.effects.push(Effect::Net);
                let arg = if let Some(n) = raw_args.first() {
                    let e = self.lower_expr(n, env, Some(&Type::string()))?;
                    self.reject_secret_expr(&n.location(), &e.ty, name)?;
                    e.as_str_ref()
                } else { "\"\"".to_string() };
                Ok(LExpr::new(format!("mcp_http_fetch({arg}).await?"), Type::string(), true))
            }
            "read_file" => {
                self.fallible = true;
                self.effects.push(Effect::Io);
                let arg = if let Some(n) = raw_args.first() {
                    let e = self.lower_expr(n, env, Some(&Type::string()))?;
                    self.reject_secret_expr(&n.location(), &e.ty, name)?;
                    e.as_str_ref()
                } else { "\"\"".to_string() };
                Ok(LExpr::new(
                    format!("std::fs::read_to_string({arg}).map_err(|e| e.to_string())?"),
                    Type::string(),
                    true,
                ))
            }
            _ => {
                if let Some(sig) = self.ctx.helpers.get(name).cloned() {
                    if raw_args.len() != sig.args.len() {
                        return Err(self.bad(
                            &loc,
                            "E-HELPER",
                            format!("helper `{name}` expects {} argument(s), got {}", sig.args.len(), raw_args.len()),
                        ));
                    }
                    let mut parts = Vec::with_capacity(sig.args.len());
                    for (arg_node, expected_ty) in raw_args.iter().zip(sig.args.iter()) {
                        let e = self.lower_expr(arg_node, env, Some(expected_ty))?;
                        if !contains_secret_type(expected_ty) { self.reject_secret_expr(&arg_node.location(), &e.ty, name)?; }
                        parts.push(pass_arg(&e, expected_ty));
                    }
                    self.used_helpers.insert(name.to_string());
                    let mut code = format!("helper_{}({})", helper_rust_ident(&name), parts.join(", "));
                    if sig.is_async {
                        self.uses_async = true;
                        code.push_str(".await");
                    }
                    if sig.fallible {
                        self.fallible = true;
                        code.push('?');
                    }
                    return Ok(LExpr::new(code, sig.returns, true));
                }
                if self.ctx.extern_specs.contains_key(name) {
                    return self.lower_direct_extern_call(&loc, name, &raw_args, env);
                }
                if matches!(name, "puts" | "print" | "p") {
                    self.check_mcp_bare_puts(name, &raw_args, env)?;
                }
                let mut candidates: Vec<&str> = env.keys().map(String::as_str).collect();
                candidates.extend(self.ctx.helpers.keys().map(String::as_str));
                candidates.extend(self.ctx.extern_specs.keys().map(String::as_str));
                Err(bad_suggest(
                    self.ctx.path,
                    self.ctx.source,
                    &loc,
                    "E-BODY",
                    format!("unknown variable or helper `{name}`"),
                    name,
                    candidates,
                ))
            }
        }
    }

    fn lower_const_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        cname: &str,
        method: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        let loc = call.location();
        let raw_args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if cname == "Rust" {
            let first = raw_args
                .first()
                .ok_or_else(|| self.bad(&loc, "E-BODY", format!("`Rust::{method}` expects 1 argument")))?;
            let target_ty = match method {
                "Int32" => Type::i32(),
                "Int64" => Type::i64(),
                "Float64" => Type::f64(),
                "Str" => Type::string(),
                _ => return Err(self.bad(&loc, "E-BODY", format!("unknown `Rust::{method}`"))),
            };
            let val = self.lower_expr(first, env, Some(&target_ty))?;
            return Ok(LExpr::new(val.code, target_ty, true));
        }
        if let Some(binding) = self.ctx.binding_specs.get(cname) {
            let Some(bfn) = binding.fns.iter().find(|f| f.name == method) else {
                return Err(bad_suggest(
                    self.ctx.path,
                    self.ctx.source,
                    &loc,
                    "E-RMCP-BINDING",
                    format!("binding `{cname}` has no method `{method}`"),
                    method,
                    binding.fns.iter().map(|f| f.name.as_str()),
                ));
            };
            if raw_args.len() != bfn.arg_types.len() {
                return Err(self.bad(
                    &loc,
                    "E-RMCP-BINDING",
                    format!("`{cname}.{method}` expects {} argument(s), got {}", bfn.arg_types.len(), raw_args.len()),
                ));
            }
            let mut parts = Vec::with_capacity(raw_args.len());
            for (arg_node, expected_ty) in raw_args.iter().zip(bfn.arg_types.iter()) {
                let e = self.lower_expr(arg_node, env, Some(expected_ty))?;
                parts.push(pass_arg(&e, expected_ty));
            }
            self.used_bindings.insert(format!("{cname}.{method}"));
            let mut code = format!("binding_{}_{}({})", to_snake_case(cname), to_snake_case(method), parts.join(", "));
            if bfn.is_async {
                self.uses_async = true;
                code.push_str(".await");
            }
            if bfn.fallible {
                self.fallible = true;
                code.push('?');
            }
            return Ok(LExpr::new(code, bfn.return_ty.clone(), true));
        }
        if self.ctx.bindings.iter().any(|b| to_pascal_case(b) == cname) {
            let mut parts = Vec::with_capacity(raw_args.len());
            for arg_node in &raw_args {
                let e = self.lower_expr(arg_node, env, None)?;
                parts.push(pass_arg(&e, &e.ty));
            }
            self.used_bindings.insert(format!("{cname}.{method}"));
            return Ok(LExpr::new(
                format!("binding_{}_{}({})", to_snake_case(cname), to_snake_case(method), parts.join(", ")),
                Type::Opaque(UNRESOLVED_BINDING_TY.to_string()),
                true,
            ));
        }
        if matches!(cname, "JSON" | "Json") {
            return self.lower_mcp_json_const_call(call, cname, method, &raw_args, env);
        }
        if cname == "Base64" {
            return self.lower_mcp_base64_const_call(call, method, &raw_args, env);
        }
        if cname == "Time" {
            return self.lower_mcp_time_const_call(call, method, &raw_args, env);
        }
        if matches!(cname, "SecretString" | "SecretBytes") {
            return self.lower_mcp_secret_ctor(call, cname, method, &raw_args, env);
        }
        if cname == "Crypto" {
            return self.lower_mcp_crypto_const_call(call, method, &raw_args, env);
        }
        if matches!(cname, "Path" | "Fs" | "Env" | "Proc" | "Sqlite") {
            return self.lower_stdlib_const_call(call, env);
        }
        Err(bad_suggest(
            self.ctx.path,
            self.ctx.source,
            &loc,
            "E-RMCP-BINDING",
            format!("unknown constant `{cname}`; declare `use_bindings`"),
            cname,
            self.ctx.binding_specs.keys().map(String::as_str),
        ))
    }

    pub(super) fn lower_binary_op(&self, op: &str, l: LExpr, r: LExpr) -> LExpr {
        if op == "+" && l.ty == Type::string() && r.ty == Type::string() {
            return LExpr::new(format!("format!(\"{{}}{{}}\", {}, {})", l.code, r.code), Type::string(), true);
        }
        if matches!(op, "==" | "!=") && l.ty == Type::string() && r.ty == Type::string() {
            return LExpr::new(format!("({} {op} {})", l.as_str_ref(), r.as_str_ref()), Type::bool(), true);
        }
        if matches!(op, "==" | "!=") && matches!(l.ty, Type::Opt(_)) && r.ty == Type::Nil {
            let m = if op == "==" { "is_none" } else { "is_some" };
            return LExpr::new(format!("{}.{m}()", l.wrap()), Type::bool(), true);
        }
        if matches!(op, "==" | "!=") && l.ty == Type::Nil && matches!(r.ty, Type::Opt(_)) {
            let m = if op == "==" { "is_none" } else { "is_some" };
            return LExpr::new(format!("{}.{m}()", r.wrap()), Type::bool(), true);
        }
        let ty = if matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=") {
            Type::bool()
        } else if l.ty == Type::f64() || r.ty == Type::f64() {
            Type::f64()
        } else if l.ty == Type::i32() || r.ty == Type::i32() {
            Type::i32()
        } else {
            Type::i64()
        };
        LExpr::new(format!("({} {op} {})", l.wrap(), r.wrap()), ty, true)
    }

    fn lower_method_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LExpr,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
        loc: &ruby_prism::Location<'_>,
    ) -> Result<LExpr, CompileError> {
        let r = recv.wrap();
        if let Type::Struct(ref sname) = recv.ty {
            if sname == ELICIT_ANSWER_TY && args.is_empty() {
                return match name {
                    "action" => Ok(LExpr::new(format!("{r}.action.clone()"), Type::string(), true)),
                    "content" => Ok(LExpr::new(format!("{r}.content.clone()"), Type::Opaque(ELICIT_CONTENT_TY.to_string()), true)),
                    _ => Err(self.bad(loc, "E-BODY", format!("elicit answer has `action` and `content`, not `{name}`"))),
                };
            }
            if let Some(fields) = self.ctx.structs.get(sname) {
                if let Some((_, fty)) = fields.iter().find(|(f, _)| f == name) {
                    return Ok(LExpr::new(format!("{r}.{name}"), fty.clone(), true));
                }
            }
        }
        if matches!(&recv.ty, Type::Opaque(n) if n == "R2rJson") {
            return self.lower_mcp_json_value_method(call, name, recv, args, env, loc);
        }
        if matches!(&recv.ty, Type::Opaque(n) if n == COMMAND_OUTPUT_TY) {
            if !args.is_empty() || call.block().is_some() {
                return Err(self.bad(loc, "E-BODY", format!("`{COMMAND_OUTPUT_TY}.{name}` takes no arguments or block")));
            }
            if let Some((code, ty)) = lower_command_output_method(&r, name) {
                return Ok(LExpr::new(code, ty, true));
            }
            return Err(self.bad(loc, "E-BODY", format!("`{COMMAND_OUTPUT_TY}` has `status`, `stdout`, `stderr`, `ok?`, and `truncated?`, not `{name}`")));
        }
        if matches!(&recv.ty, Type::Opaque(n) if n == ELICIT_CONTENT_TY) && name == "to_s" {
            return Ok(LExpr::new(
                format!("{r}.as_ref().map(|__v| serde_json::to_string(__v).unwrap_or_default()).unwrap_or_default()"),
                Type::string(),
                true,
            ));
        }
        if matches!(&recv.ty, Type::Opaque(n) if n == UNRESOLVED_BINDING_TY) {
            let mut arg_codes = Vec::new();
            for a in args {
                arg_codes.push(self.lower_expr(a, env, None)?.code);
            }
            let out_ty = match name {
                "to_s" | "join" => Type::string(),
                "to_i" | "length" | "size" => Type::i64(),
                "empty?" | "nil?" | "present?" => Type::bool(),
                _ => Type::Opaque(UNRESOLVED_BINDING_TY.to_string()),
            };
            return Ok(LExpr::new(format!("{r}.{name}({})", arg_codes.join(", ")), out_ty, true));
        }
        match &recv.ty {
            Type::Scalar(ScalarType::String) => match name {
                "to_s" => Ok(LExpr::new(format!("{r}.to_string()"), Type::string(), true)),
                "to_i" => Ok(LExpr::new(format!("{r}.trim().parse::<i64>().unwrap_or(0)"), Type::i64(), true)),
                "to_f" => Ok(LExpr::new(format!("{r}.trim().parse::<f64>().unwrap_or(0.0)"), Type::f64(), true)),
                "empty?" => Ok(LExpr::new(format!("{r}.is_empty()"), Type::bool(), true)),
                "length" | "size" => Ok(LExpr::new(format!("({r}.chars().count() as i64)"), Type::i64(), true)),
                "strip" => Ok(LExpr::new(format!("{r}.trim().to_string()"), Type::string(), true)),
                "chomp" => Ok(LExpr::new(format!("{r}.trim_end_matches(['\\r', '\\n']).to_string()"), Type::string(), true)),
                "upcase" => Ok(LExpr::new(format!("{r}.to_uppercase()"), Type::string(), true)),
                "downcase" => Ok(LExpr::new(format!("{r}.to_lowercase()"), Type::string(), true)),
                "start_with?" | "end_with?" | "include?" => {
                    let arg0 = args.first().ok_or_else(|| self.bad(loc, "E-BODY", format!("`{name}` expects 1 argument")))?;
                    let a = self.lower_expr(arg0, env, Some(&Type::string()))?;
                    let rm = match name { "start_with?" => "starts_with", "end_with?" => "ends_with", _ => "contains" };
                    Ok(LExpr::new(format!("{r}.{rm}({})", a.as_str_ref()), Type::bool(), true))
                }
                "split" => {
                    if let Some(arg) = args.first() {
                        let sep = self.lower_expr(arg, env, Some(&Type::string()))?;
                        Ok(LExpr::new(format!("{r}.split({}).map(|__s| __s.to_string()).collect::<Vec<String>>()", sep.as_str_ref()), Type::list(Type::string()), true))
                    } else {
                        Ok(LExpr::new(format!("{r}.split_whitespace().map(|__s| __s.to_string()).collect::<Vec<String>>()"), Type::list(Type::string()), true))
                    }
                }
                "replace" => {
                    if args.len() != 2 { return Err(self.bad(loc, "E-BODY", format!("`{name}` expects 2 arguments"))); }
                    let a = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                    let b = self.lower_expr(&args[1], env, Some(&Type::string()))?;
                    Ok(LExpr::new(format!("{r}.replace({}, {})", a.as_str_ref(), b.as_str_ref()), Type::string(), true))
                }
                "gsub" | "sub" => {
                    if args.len() != 2 { return Err(self.bad(loc, "E-BODY", format!("`{name}` expects 2 arguments"))); }
                    let b = self.lower_expr(&args[1], env, Some(&Type::string()))?;
                    if let Some(re) = args[0].as_regular_expression_node() {
                        let re_id = self.register_regex(&re)?;
                        let f = if name == "sub" { "replace" } else { "replace_all" };
                        return Ok(LExpr::new(
                            format!("{re_id}.{f}({}, {}).into_owned()", recv.as_str_ref(), b.as_str_ref()),
                            Type::string(),
                            true,
                        ));
                    }
                    let a = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                    let code = if name == "sub" {
                        format!("{r}.replacen({}, {}, 1)", a.as_str_ref(), b.as_str_ref())
                    } else {
                        format!("{r}.replace({}, {})", a.as_str_ref(), b.as_str_ref())
                    };
                    Ok(LExpr::new(code, Type::string(), true))
                }
                "match?" => {
                    let arg0 = args.first().ok_or_else(|| self.bad(loc, "E-BODY", "`match?` expects 1 regex argument"))?;
                    let Some(re) = arg0.as_regular_expression_node() else {
                        return Err(self.bad(&arg0.location(), "E-BODY", "`match?` expects a regex literal"));
                    };
                    let re_id = self.register_regex(&re)?;
                    Ok(LExpr::new(format!("{re_id}.is_match({})", recv.as_str_ref()), Type::bool(), true))
                }
                "delete_prefix" | "delete_suffix" => {
                    let arg0 = args.first().ok_or_else(|| self.bad(loc, "E-BODY", format!("`{name}` expects 1 argument")))?;
                    let a = self.lower_expr(arg0, env, Some(&Type::string()))?;
                    let m = if name == "delete_prefix" { "strip_prefix" } else { "strip_suffix" };
                    Ok(LExpr::new(
                        format!(
                            "{{ let __s = {}.to_string(); __s.{m}({}).unwrap_or(&*__s).to_string() }}",
                            recv.wrap(),
                            a.as_str_ref()
                        ),
                        Type::string(),
                        false,
                    ))
                }
                _ => Err(self.bad(loc, "E-BODY", format!("unsupported string method `{name}`"))),
            },
            Type::Scalar(ScalarType::I32 | ScalarType::I64 | ScalarType::F64) | Type::IntLit => match name {
                "to_s" => Ok(LExpr::new(format!("{r}.to_string()"), Type::string(), true)),
                "to_i" => Ok(LExpr::new(format!("({r} as i64)"), Type::i64(), true)),
                "to_f" => Ok(LExpr::new(format!("({r} as f64)"), Type::f64(), true)),
                "abs" => Ok(LExpr::new(format!("{r}.abs()"), recv.ty.clone(), true)),
                _ => Err(self.bad(loc, "E-BODY", format!("unsupported numeric method `{name}`"))),
            },
            Type::Scalar(ScalarType::Bool) => match name {
                "to_s" => Ok(LExpr::new(format!("{r}.to_string()"), Type::string(), true)),
                _ => Err(self.bad(loc, "E-BODY", format!("unsupported bool method `{name}`"))),
            },
            Type::List(elem) => match name {
                "join" => {
                    self.reject_secret_expr(loc, &recv.ty, "join")?;
                    let sep = if let Some(arg) = args.first() {
                        self.lower_expr(arg, env, Some(&Type::string()))?.as_str_ref()
                    } else {
                        "\"\"".to_string()
                    };
                    Ok(LExpr::new(format!("{r}.join({sep})"), Type::string(), true))
                }
                "empty?" => Ok(LExpr::new(format!("{r}.is_empty()"), Type::bool(), true)),
                "length" | "size" => Ok(LExpr::new(format!("({r}.len() as i64)"), Type::i64(), true)),
                "first" => Ok(LExpr::new(format!("{r}.first().cloned()"), Type::opt((**elem).clone()), true)),
                "last" => Ok(LExpr::new(format!("{r}.last().cloned()"), Type::opt((**elem).clone()), true)),
                "concat" => {
                    if args.len() != 1 || call.block().is_some() {
                        return Err(self.bad(loc, "E-BODY", "`concat` expects 1 list argument"));
                    }
                    let other = self.lower_expr(&args[0], env, Some(&recv.ty))?;
                    if other.ty != recv.ty {
                        return Err(self.bad(
                            &args[0].location(),
                            "E-BODY",
                            format!("`concat` expects `{}`, got `{}`", recv.ty.rust_type(), other.ty.rust_type()),
                        ));
                    }
                    Ok(LExpr::new(
                        format!("{{ let mut __v = ({r}).clone(); __v.extend(({}).iter().cloned()); __v }}", other.wrap()),
                        recv.ty.clone(),
                        true,
                    ))
                }
                "take" | "drop" => {
                    if args.len() != 1 || call.block().is_some() {
                        return Err(self.bad(loc, "E-BODY", format!("`{name}` expects 1 integer argument")));
                    }
                    let n = self.lower_expr(&args[0], env, Some(&Type::i64()))?;
                    if !n.ty.is_int() {
                        return Err(self.bad(
                            &args[0].location(),
                            "E-BODY",
                            format!("`{name}` expects an integer argument, got `{}`", n.ty.rust_type()),
                        ));
                    }
                    let op = if name == "take" { "take" } else { "skip" };
                    Ok(LExpr::new(
                        format!("({r}).iter().{op}((({}) as i64).max(0) as usize).cloned().collect::<Vec<_>>()", n.wrap()),
                        recv.ty.clone(),
                        true,
                    ))
                }
                "any?" | "all?" => {
                    let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
                        return Err(self.bad(loc, "E-BODY", format!("`{name}` requires a block")));
                    };
                    let pname = block_param_names(&blk).into_iter().next().unwrap_or_else(|| "_".to_string());
                    let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
                        return Err(self.bad(loc, "E-BODY", "empty predicate block"));
                    };
                    let mut inner = env.clone();
                    if pname != "_" {
                        inner.insert(pname.clone(), (**elem).clone());
                    }
                    let (lets, pred) = self.lower_stmts(&stmts, &mut inner, Some(&Type::bool()))?;
                    let rm = if name == "any?" { "any" } else { "all" };
                    Ok(LExpr::new(format!("{r}.iter().{rm}(|{pname}| {})", format_braced(&lets, &pred.code)), Type::bool(), true))
                }
                _ => Err(self.bad(loc, "E-BODY", format!("unsupported list method `{name}`"))),
            },
            Type::Opt(inner) => match name {
                "nil?" => Ok(LExpr::new(format!("{r}.is_none()"), Type::bool(), true)),
                "present?" => Ok(LExpr::new(format!("{r}.is_some()"), Type::bool(), true)),
                "to_s" | "inspect" if contains_secret_type(inner) => Err(self.secret_leak_err(loc, format!("cannot convert secret value with `.{name}`"))),
                "to_s" => Ok(LExpr::new(format!("{r}.as_ref().map(|__v| __v.to_string()).unwrap_or_default()"), Type::string(), true)),
                "unwrap_or" => {
                    let arg0 = args.first().ok_or_else(|| self.bad(loc, "E-BODY", "`unwrap_or` expects 1 argument"))?;
                    let d = self.lower_expr(arg0, env, Some(inner))?;
                    Ok(LExpr::new(format!("{r}.clone().unwrap_or({})", d.code), (**inner).clone(), true))
                }
                _ => Err(self.bad(loc, "E-BODY", format!("unsupported optional method `{name}`"))),
            },
            Type::Secret(_) => self.lower_mcp_secret_method(call, name, recv, args),
            _ => Err(self.bad(loc, "E-BODY", format!("unsupported method `{name}` on type `{}`", recv.ty.rust_type()))),
        }
    }
}

impl<'a> McpBodyLowerer<'a> {
    fn lower_stdlib_const_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        let (s, e) = r2r_core::prism_util::loc_byte_range(self.ctx.source, &call.location());
        let snippet = &self.ctx.source[s..e];
        let ext = RmcpBodyExt { commands: self.ctx.commands, has_event_stream: self.ctx.has_event_stream };
        let config = r2r_core::body::BodyConfig::new(self.ctx.path, snippet, &ext)
            .with_params(env.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .with_helpers(self.ctx.helpers.clone())
            .with_externs(self.ctx.externs.clone())
            .with_structs(self.ctx.structs.clone())
            .with_tagged_enums(self.ctx.tagged_enums.clone())
            .with_newtypes(self.ctx.newtypes.clone())
            .with_embedded_files(self.ctx.embedded_files.clone())
            .with_method_ctx(self.ctx.method_ctx.clone());
        let lowered = r2r_core::body::BodyCompiler::compile_source(config)?;
        if !lowered.stdlib_runtime.is_empty() {
            self.ctx.stdlib_runtime.borrow_mut().extend(lowered.stdlib_runtime);
        }
        if !lowered.checked_ops.is_empty() {
            self.ctx.checked_ops.borrow_mut().extend(lowered.checked_ops);
        }
        if lowered.uses_sqlite_runtime {
            self.ctx.uses_sqlite_runtime.set(true);
        }
        self.fallible |= lowered.fallible;
        self.uses_async |= lowered.uses_async;
        self.uses_context |= lowered.uses_context;
        self.used_helpers.extend(lowered.used_helpers);
        self.used_externs.extend(lowered.used_externs);
        self.effects.extend(r2r_core::mask_to_effects(lowered.inferred_effects));
        let mut rust_code = lowered.code;
        if !lowered.regexes.is_empty() {
            let mut map = Vec::with_capacity(lowered.regexes.len());
            for (old, pat) in &lowered.regexes {
                map.push((old.clone(), intern_body_regex(self.ctx.body_regexes, pat.clone())));
            }
            rust_code = rewrite_regex_refs(&rust_code, &map);
        }
        Ok(LExpr::new(rust_code, lowered.ty, true))
    }

}

pub(super) fn pass_arg(expr: &LExpr, expected_ty: &Type) -> String {
    match expected_ty {
        Type::Scalar(ScalarType::String) if expr.ty.is_secret() => format!("{}.as_str()", expr.wrap()),
        Type::Scalar(ScalarType::String) => expr.as_str_ref(),
        Type::List(_) => format!("&*{}", expr.wrap()),
        Type::Struct(_) | Type::Opaque(_) | Type::Map(_) | Type::Set(_) | Type::Secret(_) => format!("&{}", expr.wrap()),
        Type::Opt(inner) => match inner.as_ref() {
            Type::Scalar(ScalarType::String) | Type::List(_) => format!("{}.as_deref()", expr.wrap()),
            Type::Secret(_) => format!("{}.as_ref()", expr.wrap()),
            _ => expr.code.clone(),
        },
        _ => expr.code.clone(),
    }
}
