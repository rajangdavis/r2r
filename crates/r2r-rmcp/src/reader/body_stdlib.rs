//! MCP body-lowerer stdlib lowering (`JSON`, `Base64`, `Time`, `Crypto`).

use crate::reader::body_lower::{LExpr, McpBodyLowerer};
use crate::reader::decl::bad_suggest;
use r2r_core::diagnostic::CompileError;
use r2r_core::reflect::Effect;
use r2r_core::types::{ScalarType, Type};
use std::collections::BTreeMap;

impl<'a> McpBodyLowerer<'a> {
    fn require_stdlib_runtime(&self, tag: &str) {
        self.ctx.stdlib_runtime.borrow_mut().insert(tag.to_string());
    }

    fn require_stdlib_arity(
        &self,
        call: &ruby_prism::CallNode<'a>,
        raw_args: &[ruby_prism::Node<'a>],
        label: &str,
        expected: usize,
    ) -> Result<(), CompileError> {
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), "E-BODY", format!("`{label}` does not accept a block")));
        }
        if raw_args.iter().any(|n| n.as_keyword_hash_node().is_some()) {
            return Err(self.bad(&call.location(), "E-BODY", format!("`{label}` does not accept keyword arguments")));
        }
        if raw_args.len() != expected {
            return Err(self.bad(
                &call.location(),
                "E-BODY",
                format!("`{label}` expects {expected} argument(s), got {}", raw_args.len()),
            ));
        }
        Ok(())
    }

    fn lower_mcp_str_arg(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
        label: &str,
    ) -> Result<String, CompileError> {
        let e = self.lower_expr(node, env, Some(&Type::string()))?;
        self.reject_secret_expr(&node.location(), &e.ty, label)?;
        if e.ty == Type::string() || matches!(e.ty, Type::Enum { scalar: ScalarType::String, .. }) {
            Ok(e.as_str_ref())
        } else {
            Err(self.bad(
                &node.location(),
                "E-BODY",
                format!("`{label}` expects a string argument, got `{}`", e.ty.rust_type()),
            ))
        }
    }

    fn lower_mcp_str_list_arg(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
        label: &str,
    ) -> Result<String, CompileError> {
        let want = Type::list(Type::string());
        let e = self.lower_expr(node, env, Some(&want))?;
        self.reject_secret_expr(&node.location(), &e.ty, label)?;
        if matches!(&e.ty, Type::List(inner) if **inner == Type::string()) {
            Ok(format!("&*({})", e.wrap()))
        } else {
            Err(self.bad(
                &node.location(),
                "E-BODY",
                format!("`{label}` expects `Vec<String>`, got `{}`", e.ty.rust_type()),
            ))
        }
    }

    fn lower_mcp_i64_arg(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
        label: &str,
    ) -> Result<String, CompileError> {
        let e = self.lower_expr(node, env, Some(&Type::i64()))?;
        if !e.ty.is_int() {
            return Err(self.bad(
                &node.location(),
                "E-BODY",
                format!("`{label}` expects an integer argument, got `{}`", e.ty.rust_type()),
            ));
        }
        Ok(match e.ty {
            Type::IntLit | Type::Scalar(ScalarType::I32) => format!("(({}) as i64)", e.wrap()),
            _ => e.code,
        })
    }

    pub(super) fn lower_mcp_json_const_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        cname: &str,
        method: &str,
        raw_args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        const JSON_METHODS: &[&str] = &[
            "escape", "str", "int", "bool", "opt_str", "kv", "array", "object", "valid?", "parse",
        ];
        let label = format!("{cname}.{method}");
        match method {
            "escape" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let s = self.lower_mcp_str_arg(&raw_args[0], env, &label)?;
                self.require_stdlib_runtime("json_helpers");
                Ok(LExpr::new(format!("r2r_json_escape({s})"), Type::string(), true))
            }
            "str" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let s = self.lower_mcp_str_arg(&raw_args[0], env, &label)?;
                self.require_stdlib_runtime("json_helpers");
                Ok(LExpr::new(format!("r2r_json_str({s})"), Type::string(), true))
            }
            "int" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let e = self.lower_expr(&raw_args[0], env, None)?;
                let code = match e.ty {
                    Type::IntLit => format!("(({}) as i64).to_string()", e.code),
                    Type::Scalar(ScalarType::I64 | ScalarType::I32) => format!("{}.to_string()", e.wrap()),
                    _ => {
                        return Err(self.bad(
                            &raw_args[0].location(),
                            "E-BODY",
                            format!("`{label}` expects an integer (`i32` or `i64`), got `{}`", e.ty.rust_type()),
                        ));
                    }
                };
                self.require_stdlib_runtime("json_helpers");
                Ok(LExpr::new(code, Type::string(), true))
            }
            "bool" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let e = self.lower_expr(&raw_args[0], env, Some(&Type::bool()))?;
                if e.ty != Type::bool() {
                    return Err(self.bad(
                        &raw_args[0].location(),
                        "E-BODY",
                        format!("`{label}` expects `bool`, got `{}`", e.ty.rust_type()),
                    ));
                }
                self.require_stdlib_runtime("json_helpers");
                Ok(LExpr::new(
                    format!("(if {} {{ \"true\" }} else {{ \"false\" }}).to_string()", e.wrap()),
                    Type::string(),
                    true,
                ))
            }
            "opt_str" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let want = Type::opt(Type::string());
                let e = self.lower_expr(&raw_args[0], env, Some(&want))?;
                self.require_stdlib_runtime("json_helpers");
                match &e.ty {
                    Type::Nil => Ok(LExpr::new("\"null\".to_string()".to_string(), Type::string(), true)),
                    Type::Opt(inner) if **inner == Type::string() => Ok(LExpr::new(
                        format!("r2r_json_opt_str({}.as_deref())", e.wrap()),
                        Type::string(),
                        true,
                    )),
                    Type::Scalar(ScalarType::String) => Ok(LExpr::new(
                        format!("r2r_json_str({})", e.as_str_ref()),
                        Type::string(),
                        true,
                    )),
                    other => Err(self.bad(
                        &raw_args[0].location(),
                        "E-BODY",
                        format!("`{label}` expects `Option<String>`, got `{}`", other.rust_type()),
                    )),
                }
            }
            "kv" => {
                self.require_stdlib_arity(call, raw_args, &label, 2)?;
                let k = self.lower_mcp_str_arg(&raw_args[0], env, &label)?;
                let v = self.lower_mcp_str_arg(&raw_args[1], env, &label)?;
                self.require_stdlib_runtime("json_helpers");
                Ok(LExpr::new(format!("r2r_json_kv({k}, {v})"), Type::string(), true))
            }
            "array" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let items = self.lower_mcp_str_list_arg(&raw_args[0], env, &label)?;
                self.require_stdlib_runtime("json_helpers");
                Ok(LExpr::new(format!("r2r_json_array({items})"), Type::string(), true))
            }
            "object" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let pairs = self.lower_mcp_str_list_arg(&raw_args[0], env, &label)?;
                self.require_stdlib_runtime("json_helpers");
                Ok(LExpr::new(format!("r2r_json_object({pairs})"), Type::string(), true))
            }
            "valid?" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let raw = self.lower_mcp_str_arg(&raw_args[0], env, &label)?;
                self.require_stdlib_runtime("json_read");
                Ok(LExpr::new(format!("r2r_json_valid({raw})"), Type::bool(), true))
            }
            "parse" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let raw = self.lower_mcp_str_arg(&raw_args[0], env, &label)?;
                self.require_stdlib_runtime("json_read");
                Ok(LExpr::new(
                    format!("R2rJson::parse({raw})"),
                    Type::Opaque("R2rJson".to_string()),
                    true,
                ))
            }
            _ => Err(bad_suggest(
                self.ctx.path,
                self.ctx.source,
                &call.location(),
                "E-BODY",
                format!("unknown method `{method}` on `{cname}`"),
                method,
                JSON_METHODS.iter().copied(),
            )),
        }
    }

    pub(super) fn lower_mcp_json_value_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LExpr,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
        loc: &ruby_prism::Location<'_>,
    ) -> Result<LExpr, CompileError> {
        const JSON_VALUE_METHODS: &[&str] = &[
            "get", "at", "[]", "str", "as_str", "int", "as_i64", "bool", "as_bool",
            "array", "keys", "present?", "valid?", "empty?", "to_s",
        ];
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), "E-BODY", format!("`R2rJson#{name}` does not accept a block")));
        }
        self.require_stdlib_runtime("json_read");
        let r = recv.wrap();
        let json_ty = || Type::Opaque("R2rJson".to_string());
        match name {
            "get" => {
                if args.len() != 1 { return Err(self.bad(loc, "E-BODY", "`R2rJson#get` expects 1 argument")); }
                let k = self.lower_mcp_str_arg(&args[0], env, "R2rJson#get")?;
                Ok(LExpr::new(format!("{r}.get({k})"), json_ty(), true))
            }
            "at" => {
                if args.len() != 1 { return Err(self.bad(loc, "E-BODY", "`R2rJson#at` expects 1 argument")); }
                let i = self.lower_mcp_i64_arg(&args[0], env, "R2rJson#at")?;
                Ok(LExpr::new(format!("{r}.at({i})"), json_ty(), true))
            }
            "[]" => {
                if args.len() != 1 { return Err(self.bad(loc, "E-BODY", "`R2rJson#[]` expects 1 argument")); }
                let idx = self.lower_expr(&args[0], env, None)?;
                if idx.ty == Type::string() || matches!(idx.ty, Type::Enum { scalar: ScalarType::String, .. }) {
                    Ok(LExpr::new(format!("{r}.get({})", idx.as_str_ref()), json_ty(), true))
                } else if idx.ty.is_int() {
                    let i = match idx.ty {
                        Type::IntLit | Type::Scalar(ScalarType::I32) => format!("(({}) as i64)", idx.wrap()),
                        _ => idx.code,
                    };
                    Ok(LExpr::new(format!("{r}.at({i})"), json_ty(), true))
                } else {
                    Err(self.bad(
                        &args[0].location(),
                        "E-BODY",
                        format!("`R2rJson#[]` expects a string key or integer index, got `{}`", idx.ty.rust_type()),
                    ))
                }
            }
            "str" => {
                if args.len() != 1 { return Err(self.bad(loc, "E-BODY", "`R2rJson#str` expects 1 argument")); }
                let k = self.lower_mcp_str_arg(&args[0], env, "R2rJson#str")?;
                Ok(LExpr::new(format!("{r}.str_field({k})"), Type::string(), true))
            }
            "as_str" => {
                if !args.is_empty() { return Err(self.bad(loc, "E-BODY", "`R2rJson#as_str` takes no arguments")); }
                Ok(LExpr::new(format!("{r}.as_str_val()"), Type::string(), true))
            }
            "int" => {
                if args.len() != 1 { return Err(self.bad(loc, "E-BODY", "`R2rJson#int` expects 1 argument")); }
                let k = self.lower_mcp_str_arg(&args[0], env, "R2rJson#int")?;
                Ok(LExpr::new(format!("{r}.int_field({k})"), Type::i64(), true))
            }
            "as_i64" => {
                if !args.is_empty() { return Err(self.bad(loc, "E-BODY", "`R2rJson#as_i64` takes no arguments")); }
                Ok(LExpr::new(format!("{r}.as_i64_val()"), Type::i64(), true))
            }
            "bool" => {
                if args.len() != 1 { return Err(self.bad(loc, "E-BODY", "`R2rJson#bool` expects 1 argument")); }
                let k = self.lower_mcp_str_arg(&args[0], env, "R2rJson#bool")?;
                Ok(LExpr::new(format!("{r}.bool_field({k})"), Type::bool(), true))
            }
            "as_bool" => {
                if !args.is_empty() { return Err(self.bad(loc, "E-BODY", "`R2rJson#as_bool` takes no arguments")); }
                Ok(LExpr::new(format!("{r}.as_bool_val()"), Type::bool(), true))
            }
            "array" => {
                if !args.is_empty() { return Err(self.bad(loc, "E-BODY", "`R2rJson#array` takes no arguments")); }
                Ok(LExpr::new(format!("{r}.array()"), Type::list(json_ty()), true))
            }
            "keys" => {
                if !args.is_empty() { return Err(self.bad(loc, "E-BODY", "`R2rJson#keys` takes no arguments")); }
                Ok(LExpr::new(format!("{r}.keys()"), Type::list(Type::string()), true))
            }
            "present?" => {
                if !args.is_empty() { return Err(self.bad(loc, "E-BODY", "`R2rJson#present?` takes no arguments")); }
                Ok(LExpr::new(format!("{r}.is_present()"), Type::bool(), true))
            }
            "valid?" => {
                if !args.is_empty() { return Err(self.bad(loc, "E-BODY", "`R2rJson#valid?` takes no arguments")); }
                Ok(LExpr::new(format!("{r}.is_valid()"), Type::bool(), true))
            }
            "empty?" => {
                if !args.is_empty() { return Err(self.bad(loc, "E-BODY", "`R2rJson#empty?` takes no arguments")); }
                Ok(LExpr::new(format!("{r}.is_empty()"), Type::bool(), true))
            }
            "to_s" => {
                if !args.is_empty() { return Err(self.bad(loc, "E-BODY", "`R2rJson#to_s` takes no arguments")); }
                Ok(LExpr::new(format!("{r}.to_json_string()"), Type::string(), true))
            }
            _ => Err(bad_suggest(
                self.ctx.path,
                self.ctx.source,
                loc,
                "E-BODY",
                format!("unknown method `{name}` on `R2rJson`"),
                name,
                JSON_VALUE_METHODS.iter().copied(),
            )),
        }
    }

    pub(super) fn lower_mcp_base64_const_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        method: &str,
        raw_args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        let label = format!("Base64.{method}");
        match method {
            "encode" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let s = self.lower_mcp_str_arg(&raw_args[0], env, &label)?;
                self.require_stdlib_runtime("base64_helpers");
                Ok(LExpr::new(format!("r2r_base64_encode({s})"), Type::string(), true))
            }
            _ => Err(bad_suggest(
                self.ctx.path,
                self.ctx.source,
                &call.location(),
                "E-BODY",
                format!("unknown method `{method}` on `Base64`"),
                method,
                ["encode"],
            )),
        }
    }

    pub(super) fn lower_mcp_time_const_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        method: &str,
        raw_args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        let label = format!("Time.{method}");
        match method {
            "now_ms" => {
                self.require_stdlib_arity(call, raw_args, &label, 0)?;
                self.effects.push(Effect::Clock);
                self.require_stdlib_runtime("time_helpers");
                Ok(LExpr::new("r2r_time_now_ms()".to_string(), Type::i64(), true))
            }
            "elapsed_ms" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let start = self.lower_mcp_i64_arg(&raw_args[0], env, &label)?;
                self.effects.push(Effect::Clock);
                self.require_stdlib_runtime("time_helpers");
                Ok(LExpr::new(format!("r2r_time_elapsed_ms({start})"), Type::i64(), true))
            }
            "sleep_ms" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let ms = self.lower_mcp_i64_arg(&raw_args[0], env, &label)?;
                self.effects.push(Effect::Clock);
                self.require_stdlib_runtime("time_helpers");
                Ok(LExpr::new(format!("r2r_time_sleep_ms({ms})"), Type::Unit, true))
            }
            _ => Err(bad_suggest(
                self.ctx.path,
                self.ctx.source,
                &call.location(),
                "E-BODY",
                format!("unknown method `{method}` on `Time`"),
                method,
                ["now_ms", "elapsed_ms", "sleep_ms"],
            )),
        }
    }

    pub(super) fn lower_mcp_crypto_const_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        method: &str,
        raw_args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        let label = format!("Crypto.{method}");
        match method {
            "sha256_hex" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let s = self.lower_mcp_str_arg(&raw_args[0], env, &label)?;
                self.effects.push(Effect::Crypto);
                self.require_stdlib_runtime("crypto_sha256");
                Ok(LExpr::new(format!("r2r_crypto_sha256_hex({s})"), Type::string(), true))
            }
            "hex_encode" => {
                self.require_stdlib_arity(call, raw_args, &label, 1)?;
                let s = self.lower_mcp_str_arg(&raw_args[0], env, &label)?;
                self.require_stdlib_runtime("crypto_hex");
                Ok(LExpr::new(format!("r2r_crypto_hex_encode({s})"), Type::string(), true))
            }
            "ct_eq" => self.lower_mcp_crypto_ct_eq(call, raw_args, env),
            _ => Err(bad_suggest(
                self.ctx.path,
                self.ctx.source,
                &call.location(),
                "E-BODY",
                format!("unknown method `{method}` on `Crypto`"),
                method,
                ["sha256_hex", "hex_encode", "ct_eq"],
            )),
        }
    }
}
