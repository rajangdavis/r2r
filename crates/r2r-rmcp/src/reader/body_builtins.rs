use crate::reader::body_calls::pass_arg;
use crate::reader::body_ext::lower_json_literal;
use crate::reader::body_lower::{LExpr, McpBodyLowerer, ELICIT_ANSWER_TY};
use crate::reader::decl::bad_suggest;
use crate::reader::secret_check::contains_secret_type;
use r2r_core::body::rust_string_literal;
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util;
use r2r_core::reflect::Effect;
use r2r_core::types::Type;
use std::collections::BTreeMap;

impl<'a> McpBodyLowerer<'a> {
    pub(super) fn lower_setting_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        kind: &str,
        raw_args: &[ruby_prism::Node<'a>],
    ) -> Result<LExpr, CompileError> {
        let Some(first) = raw_args.first() else {
            return Err(self.bad(&call.location(), "E-SETTING", format!("`{kind}(:name)` requires a setting name")));
        };
        let Some(sname) = prism_util::as_symbol_or_string(first) else {
            return Err(self.bad(&first.location(), "E-SETTING", format!("`{kind}` expects a symbol or string name")));
        };
        self.effects.push(Effect::Io);
        if let Some(spec) = self.ctx.settings.get(&sname) {
            self.used_settings.insert(sname.clone());
            if contains_secret_type(&spec.ty) {
                self.effects.push(Effect::Secret);
                self.ctx.stdlib_runtime.borrow_mut().insert("secret_types".to_string());
            } else if kind == "secret" {
                self.effects.push(Effect::Secret);
                self.ctx.stdlib_runtime.borrow_mut().insert("secret_types".to_string());
                let (ty, code) = if spec.optional {
                    (Type::opt(Type::secret_string()), format!("settings().{sname}.as_ref().map(|__s| R2rSecretString::new(__s.clone()))"))
                } else {
                    (Type::secret_string(), format!("R2rSecretString::new(settings().{sname}.clone())"))
                };
                return Ok(LExpr::new(code, ty, true));
            }
            let (ty, code) = if spec.optional && !spec.ty.is_opt() {
                let opt_ty = Type::opt(spec.ty.clone());
                let expr = if spec.ty.is_copy_value() { format!("settings().{sname}") } else { format!("settings().{sname}.clone()") };
                (opt_ty, expr)
            } else if spec.ty.is_copy_value() {
                (spec.ty.clone(), format!("settings().{sname}"))
            } else {
                (spec.ty.clone(), format!("settings().{sname}.clone()"))
            };
            return Ok(LExpr::new(code, ty, true));
        }
        if kind == "setting" {
            return Err(bad_suggest(
                self.ctx.path,
                self.ctx.source,
                &first.location(),
                "E-SETTING",
                format!("unknown setting `{sname}`"),
                &sname,
                self.ctx.settings.keys().map(String::as_str),
            ));
        }
        if kind == "secret" {
            self.effects.push(Effect::Secret);
            self.ctx.stdlib_runtime.borrow_mut().insert("secret_types".to_string());
            return Ok(LExpr::new(
                format!("R2rSecretString::new(std::env::var({}).unwrap_or_default())", rust_string_literal(&sname)),
                Type::secret_string(),
                true,
            ));
        }
        Ok(LExpr::new(
            format!("std::env::var({}).unwrap_or_default()", rust_string_literal(&sname)),
            Type::string(),
            true,
        ))
    }

    pub(super) fn lower_rust_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        raw_args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        let Some(head) = raw_args.first() else {
            return Err(self.bad(&call.location(), "E-EXTERN", "`rust(:fn_name, ...)` requires a function name symbol"));
        };
        let Some(fname) = prism_util::as_symbol_or_string(head) else {
            return Err(self.bad(&head.location(), "E-EXTERN", "`rust()` first argument must be a symbol or string"));
        };
        self.lower_direct_extern_call(&call.location(), &fname, &raw_args[1..], env)
    }

    pub(super) fn lower_direct_extern_call(
        &mut self,
        loc: &ruby_prism::Location<'_>,
        fname: &str,
        arg_nodes: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        let Some(spec) = self.ctx.extern_specs.get(fname).cloned() else {
            return Err(bad_suggest(
                self.ctx.path,
                self.ctx.source,
                loc,
                "E-EXTERN",
                format!("unknown `rust_fn` extern `{fname}`"),
                fname,
                self.ctx.extern_specs.keys().map(String::as_str),
            ));
        };
        if arg_nodes.len() != spec.arg_types.len() {
            return Err(self.bad(
                loc,
                "E-EXTERN",
                format!("`rust_fn :{fname}` expects {} argument(s), got {}", spec.arg_types.len(), arg_nodes.len()),
            ));
        }
        let mut parts = Vec::with_capacity(arg_nodes.len());
        for (node, expected_ty) in arg_nodes.iter().zip(spec.arg_types.iter()) {
            let e = self.lower_expr(node, env, Some(expected_ty))?;
            parts.push(pass_arg(&e, expected_ty));
        }
        self.used_externs.insert(fname.to_string());
        self.effects.push(Effect::Extern);
        let prefix = match &spec.from_module {
            Some(m) => format!("{m}::"),
            None => String::new(),
        };
        let mut code = format!("{prefix}{fname}({})", parts.join(", "));
        if spec.is_async {
            self.uses_async = true;
            code.push_str(".await");
        }
        if spec.fallible {
            self.fallible = true;
            code.push('?');
        }
        Ok(LExpr::new(code, spec.return_ty, true))
    }

    pub(super) fn lower_elicit_call(
        &mut self,
        raw_args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        self.uses_elicit = true;
        self.uses_async = true;
        self.uses_context = true;
        self.fallible = true;
        self.effects.push(Effect::Elicit);
        self.effects.push(Effect::Async);
        self.effects.push(Effect::Fallible);

        let mut msg_code = "String::new()".to_string();
        let mut schema_json = "{}".to_string();
        for arg in raw_args {
            if let Some(kwh) = arg.as_keyword_hash_node() {
                for el in kwh.elements().iter() {
                    if let Some(assoc) = el.as_assoc_node() {
                        if prism_util::as_symbol_or_string(&assoc.key()).as_deref() == Some("schema") {
                            schema_json = lower_json_literal(self.ctx.path, self.ctx.source, &assoc.value())?;
                        }
                    }
                }
            } else {
                let e = self.lower_expr(arg, env, Some(&Type::string()))?;
                self.reject_secret_expr(&arg.location(), &e.ty, "elicit")?;
                msg_code = e.as_owned_string();
            }
        }
        let code = format!(
            "elicit_call(&__ctx, &mut __elicit_idx, {msg_code}, serde_json::json!({schema_json})).await?"
        );
        Ok(LExpr::new(code, Type::Struct(ELICIT_ANSWER_TY.to_string()), true))
    }

    pub(super) fn lower_progress(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        self.uses_context = true;
        self.uses_async = true;
        self.fallible = true;
        let raw_args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        let mut val_code = "0.0_f64".to_string();
        let mut total_code = "None".to_string();
        let mut msg_code = "None".to_string();
        for arg in &raw_args {
            if let Some(kwh) = arg.as_keyword_hash_node() {
                for el in kwh.elements().iter() {
                    if let Some(assoc) = el.as_assoc_node() {
                        match prism_util::as_symbol_or_string(&assoc.key()).as_deref() {
                            Some("total") => {
                                let e = self.lower_expr(&assoc.value(), env, Some(&Type::f64()))?;
                                self.reject_secret_expr(&assoc.value().location(), &e.ty, "progress")?;
                                total_code = format!("Some(({}) as f64)", e.code);
                            }
                            Some("message") => {
                                let e = self.lower_expr(&assoc.value(), env, Some(&Type::string()))?;
                                self.reject_secret_expr(&assoc.value().location(), &e.ty, "progress")?;
                                msg_code = format!("Some({})", e.as_owned_string());
                            }
                            _ => {}
                        }
                    }
                }
            } else {
                let e = self.lower_expr(arg, env, Some(&Type::f64()))?;
                self.reject_secret_expr(&arg.location(), &e.ty, "progress")?;
                val_code = format!("({}) as f64", e.code);
            }
        }
        Ok(LExpr::new(
            format!("mcp_progress(&__ctx, {val_code}, {total_code}, {msg_code}).await?"),
            Type::Unit,
            true,
        ))
    }

    pub(super) fn lower_result_ctor(
        &mut self,
        raw_args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        let mut struct_name: Option<String> = None;
        let mut fields = Vec::new();
        for arg in raw_args {
            if let Some(kwh) = arg.as_keyword_hash_node() {
                for el in kwh.elements().iter() {
                    if let Some(assoc) = el.as_assoc_node() {
                        if let Some(k) = prism_util::as_symbol_or_string(&assoc.key()) {
                            let v = self.lower_expr(&assoc.value(), env, None)?;
                            self.reject_secret_expr(&assoc.value().location(), &v.ty, "result")?;
                            fields.push((k, v.code));
                        }
                    }
                }
            } else if struct_name.is_none() {
                struct_name = prism_util::as_symbol_or_string(arg);
            }
        }
        if let Some(sname) = struct_name {
            let pairs: Vec<String> = fields.iter().map(|(k, v)| format!("{k}: {v}")).collect();
            return Ok(LExpr::new(
                format!("serde_json::to_string(&{sname} {{ {} }}).unwrap_or_default()", pairs.join(", ")),
                Type::string(),
                true,
            ));
        }
        let pairs: Vec<String> = fields
            .iter()
            .map(|(k, v)| format!("{}: {v}", rust_string_literal(k)))
            .collect();
        Ok(LExpr::new(format!("serde_json::json!({{ {} }}).to_string()", pairs.join(", ")), Type::string(), true))
    }

    pub(super) fn lower_emit_event(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        raw_args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        if !self.ctx.has_event_stream {
            return Err(self.bad(
                &call.location(),
                "E-EVENT-STREAM",
                "`emit_event` requires an `event_stream` declaration on this MCP server",
            ));
        }
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), "E-EVENT-STREAM", "`emit_event` does not accept a block"));
        }
        if raw_args.len() != 2 || raw_args.iter().any(|n| n.as_keyword_hash_node().is_some()) {
            return Err(self.bad(
                &call.location(),
                "E-EVENT-STREAM",
                "`emit_event` expects 2 positional string arguments (kind, payload)",
            ));
        }
        let kind = self.lower_expr(&raw_args[0], env, Some(&Type::string()))?;
        self.reject_secret_expr(&raw_args[0].location(), &kind.ty, "emit_event")?;
        if kind.ty != Type::string() {
            return Err(self.bad(
                &raw_args[0].location(),
                "E-EVENT-STREAM",
                format!("`emit_event` kind must be a string, got `{}`", kind.ty.rust_type()),
            ));
        }
        let payload = self.lower_expr(&raw_args[1], env, Some(&Type::string()))?;
        self.reject_secret_expr(&raw_args[1].location(), &payload.ty, "emit_event")?;
        if payload.ty != Type::string() {
            return Err(self.bad(
                &raw_args[1].location(),
                "E-EVENT-STREAM",
                format!("`emit_event` payload must be a string, got `{}`", payload.ty.rust_type()),
            ));
        }
        self.effects.push(Effect::Io);
        let kind_code = match &kind.str_lit {
            Some(raw) => rust_string_literal(raw),
            None => format!("({}).to_string()", kind.as_str_ref()),
        };
        let payload_code = match &payload.str_lit {
            Some(raw) => format!("{}.to_string()", rust_string_literal(raw)),
            None => format!("({}).to_string()", payload.as_str_ref()),
        };
        Ok(LExpr::new(
            format!("(events::emit_raw({kind_code}, {payload_code}) as i64)"),
            Type::i64(),
            true,
        ))
    }

    pub(super) fn lower_latest_event_seq(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        raw_args: &[ruby_prism::Node<'a>],
    ) -> Result<LExpr, CompileError> {
        if !self.ctx.has_event_stream {
            return Err(self.bad(
                &call.location(),
                "E-EVENT-STREAM",
                "`latest_event_seq` requires an `event_stream` declaration on this MCP server",
            ));
        }
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), "E-EVENT-STREAM", "`latest_event_seq` does not accept a block"));
        }
        if !raw_args.is_empty() {
            return Err(self.bad(
                &call.location(),
                "E-EVENT-STREAM",
                "`latest_event_seq` takes no arguments",
            ));
        }
        self.effects.push(Effect::Io);
        Ok(LExpr::new("(events::latest_seq() as i64)".to_string(), Type::i64(), true))
    }
}
