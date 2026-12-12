use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{ScalarType, Type};
use r2r_zero::EffectMask;
use std::collections::BTreeMap;

const PROC_METHODS: &[&str] = &[
    "run", "run!", "status", "status!", "run_in", "run_in!", "run_with_env", "run_with_env!",
    "status_with_env", "status_with_env!",
];
const PROC_OUTPUT_METHODS: &[&str] = &["status", "stdout", "stderr", "ok?"];
const JSON_METHODS: &[&str] = &[
    "escape", "str", "int", "bool", "opt_str", "kv", "array", "object", "parse", "valid?",
];
const JSON_VALUE_METHODS: &[&str] = &[
    "get", "at", "[]", "str", "as_str", "int", "as_i64", "bool", "as_bool",
    "array", "keys", "present?", "valid?", "empty?", "to_s",
];

fn proc_output_ty() -> Type {
    Type::Opaque("R2rProcOutput".to_string())
}

fn json_value_ty() -> Type {
    Type::Opaque("R2rJson".to_string())
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn lower_proc_json_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        const_name: &str,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        match const_name {
            "Proc" => self.lower_proc_call(call, name, env),
            "Json" | "JSON" => self.lower_json_call(call, const_name, name, env),
            _ => unreachable!(),
        }
    }

    fn lower_proc_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = format!("Proc.{name}");
        let (base, is_bang) = match name.strip_suffix('!') {
            Some(b) => (b, true),
            None => (name, false),
        };
        match base {
            "run" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let cmd = self.lower_str_arg(&args[0], env, &label)?;
                let argv = self.lower_str_list_arg(&args[1], env, &label)?;
                self.mark_effect(EffectMask::PROC);
                self.require_runtime("proc_output");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_proc_run({cmd}, {argv})"),
                    proc_output_ty(),
                ))
            }
            "status" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let cmd = self.lower_str_arg(&args[0], env, &label)?;
                let argv = self.lower_str_list_arg(&args[1], env, &label)?;
                self.mark_effect(EffectMask::PROC);
                self.require_runtime("proc_output");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_proc_status({cmd}, {argv})"),
                    Type::i32(),
                ))
            }
            "run_in" => {
                let args = self.stdlib_pos_args(call, &label, 3)?;
                let dir = self.lower_str_arg(&args[0], env, &label)?;
                let cmd = self.lower_str_arg(&args[1], env, &label)?;
                let argv = self.lower_str_list_arg(&args[2], env, &label)?;
                self.mark_effect(EffectMask::PROC);
                self.require_runtime("proc_output");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_proc_run_in({dir}, {cmd}, {argv})"),
                    proc_output_ty(),
                ))
            }
            "run_with_env" => {
                let args = self.stdlib_pos_args(call, &label, 3)?;
                let cmd = self.lower_str_arg(&args[0], env, &label)?;
                let argv = self.lower_str_list_arg(&args[1], env, &label)?;
                let pairs = self.lower_str_list_arg(&args[2], env, &label)?;
                self.mark_effect(EffectMask::PROC);
                self.require_runtime("proc_output");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_proc_run_with_env({cmd}, {argv}, {pairs})"),
                    proc_output_ty(),
                ))
            }
            "status_with_env" => {
                let args = self.stdlib_pos_args(call, &label, 3)?;
                let cmd = self.lower_str_arg(&args[0], env, &label)?;
                let argv = self.lower_str_list_arg(&args[1], env, &label)?;
                let pairs = self.lower_str_list_arg(&args[2], env, &label)?;
                self.mark_effect(EffectMask::PROC);
                self.require_runtime("proc_output");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_proc_status_with_env({cmd}, {argv}, {pairs})"),
                    Type::i32(),
                ))
            }
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `Proc`"),
                name,
                PROC_METHODS.iter().copied(),
            )),
        }
    }

    pub(super) fn lower_proc_output_method(
        &self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        self.require_arity(&loc, name, args, 0)?;
        let r = recv.wrap();
        match name {
            "status" => Ok(LoweredExpr::new(format!("{r}.status"), Type::i32(), true)),
            "stdout" => Ok(LoweredExpr::new(format!("{r}.stdout.clone()"), Type::string(), true)),
            "stderr" => Ok(LoweredExpr::new(format!("{r}.stderr.clone()"), Type::string(), true)),
            "ok?" => Ok(LoweredExpr::new(format!("({r}.status == 0)"), Type::bool(), true)),
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `R2rProcOutput`"),
                name,
                PROC_OUTPUT_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_json_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        const_name: &str,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = format!("{const_name}.{name}");
        match name {
            "escape" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let s = self.lower_str_arg(&args[0], env, &label)?;
                self.require_runtime("json_helpers");
                Ok(LoweredExpr::new(format!("r2r_json_escape({s})"), Type::string(), true))
            }
            "str" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let s = self.lower_str_arg(&args[0], env, &label)?;
                self.require_runtime("json_helpers");
                Ok(LoweredExpr::new(format!("r2r_json_str({s})"), Type::string(), true))
            }
            "int" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let expr = self.lower_expr(&args[0], env, None)?;
                let code = match expr.ty {
                    Type::IntLit => format!("({} as i64).to_string()", expr.code),
                    Type::Scalar(ScalarType::I64 | ScalarType::I32) => format!("{}.to_string()", expr.wrap()),
                    _ => {
                        return Err(self.bad(
                            &args[0].location(),
                            format!("`Json.int` expects an integer (`i32` or `i64`), got `{}`", expr.ty.rust_type()),
                        ));
                    }
                };
                self.require_runtime("json_helpers");
                Ok(LoweredExpr::new(code, Type::string(), true))
            }
            "bool" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let expr = self.lower_expr(&args[0], env, Some(&Type::bool()))?;
                if expr.ty != Type::bool() {
                    return Err(self.bad(
                        &args[0].location(),
                        format!("`Json.bool` expects `bool`, got `{}`", expr.ty.rust_type()),
                    ));
                }
                self.require_runtime("json_helpers");
                Ok(LoweredExpr::new(
                    format!("(if {} {{ \"true\" }} else {{ \"false\" }}).to_string()", expr.wrap()),
                    Type::string(),
                    true,
                ))
            }
            "opt_str" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let want = Type::opt(Type::string());
                let expr = self.lower_expr(&args[0], env, Some(&want))?;
                self.require_runtime("json_helpers");
                if expr.ty == Type::Nil {
                    return Ok(LoweredExpr::new("\"null\".to_string()".to_string(), Type::string(), true));
                }
                let coerced = self.coerce_expr(&args[0].location(), expr, &want).map_err(|_| {
                    self.bad(&args[0].location(), "`Json.opt_str` expects `Option<String>`")
                })?;
                Ok(LoweredExpr::new(
                    format!("r2r_json_opt_str({}.as_deref())", coerced.wrap()),
                    Type::string(),
                    true,
                ))
            }
            "kv" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let k = self.lower_str_arg(&args[0], env, &label)?;
                let v = self.lower_str_arg(&args[1], env, &label)?;
                self.require_runtime("json_helpers");
                Ok(LoweredExpr::new(format!("r2r_json_kv({k}, {v})"), Type::string(), true))
            }
            "array" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let items = self.lower_str_list_arg(&args[0], env, &label)?;
                self.require_runtime("json_helpers");
                Ok(LoweredExpr::new(format!("r2r_json_array({items})"), Type::string(), true))
            }
            "object" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let pairs = self.lower_str_list_arg(&args[0], env, &label)?;
                self.require_runtime("json_helpers");
                Ok(LoweredExpr::new(format!("r2r_json_object({pairs})"), Type::string(), true))
            }
            "valid?" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let raw = self.lower_str_arg(&args[0], env, &label)?;
                self.require_runtime("json_read");
                Ok(LoweredExpr::new(format!("r2r_json_valid({raw})"), Type::bool(), true))
            }
            "parse" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let raw = self.lower_str_arg(&args[0], env, &label)?;
                self.require_runtime("json_read");
                Ok(LoweredExpr::new(format!("R2rJson::parse({raw})"), json_value_ty(), true))
            }
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `{const_name}`"),
                name,
                JSON_METHODS.iter().copied(),
            )),
        }
    }

    pub(super) fn lower_json_value_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        self.require_runtime("json_read");
        let r = recv.wrap();
        match name {
            "get" => {
                self.require_arity(&loc, name, args, 1)?;
                let k = self.lower_str_arg(&args[0], env, "R2rJson#get")?;
                Ok(LoweredExpr::new(format!("{r}.get({k})"), json_value_ty(), true))
            }
            "at" => {
                self.require_arity(&loc, name, args, 1)?;
                let i = self.lower_int_as_i64_arg(&args[0], env, "R2rJson#at")?;
                Ok(LoweredExpr::new(format!("{r}.at({i})"), json_value_ty(), true))
            }
            "[]" => {
                self.require_arity(&loc, name, args, 1)?;
                let idx = self.lower_expr(&args[0], env, None)?;
                if idx.ty == Type::string()
                    || matches!(idx.ty, Type::Enum { scalar: ScalarType::String, .. })
                {
                    let k = idx.as_str_ref();
                    Ok(LoweredExpr::new(format!("{r}.get({k})"), json_value_ty(), true))
                } else if idx.ty.is_int() {
                    let i = match idx.ty {
                        Type::IntLit => format!("({} as i64)", idx.code),
                        Type::Scalar(ScalarType::I32) => format!("({} as i64)", idx.wrap()),
                        _ => idx.code,
                    };
                    Ok(LoweredExpr::new(format!("{r}.at({i})"), json_value_ty(), true))
                } else {
                    Err(self.bad(
                        &args[0].location(),
                        format!(
                            "`R2rJson#[]` expects a string key or integer index, got `{}`",
                            idx.ty.rust_type()
                        ),
                    ))
                }
            }
            "str" => {
                self.require_arity(&loc, name, args, 1)?;
                let k = self.lower_str_arg(&args[0], env, "R2rJson#str")?;
                Ok(LoweredExpr::new(format!("{r}.str_field({k})"), Type::string(), true))
            }
            "as_str" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.as_str_val()"), Type::string(), true))
            }
            "int" => {
                self.require_arity(&loc, name, args, 1)?;
                let k = self.lower_str_arg(&args[0], env, "R2rJson#int")?;
                Ok(LoweredExpr::new(format!("{r}.int_field({k})"), Type::i64(), true))
            }
            "as_i64" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.as_i64_val()"), Type::i64(), true))
            }
            "bool" => {
                self.require_arity(&loc, name, args, 1)?;
                let k = self.lower_str_arg(&args[0], env, "R2rJson#bool")?;
                Ok(LoweredExpr::new(format!("{r}.bool_field({k})"), Type::bool(), true))
            }
            "as_bool" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.as_bool_val()"), Type::bool(), true))
            }
            "array" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.array()"), Type::list(json_value_ty()), true))
            }
            "keys" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.keys()"), Type::list(Type::string()), true))
            }
            "present?" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.is_present()"), Type::bool(), true))
            }
            "valid?" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.is_valid()"), Type::bool(), true))
            }
            "empty?" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.is_empty()"), Type::bool(), true))
            }
            "to_s" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.to_json_string()"), Type::string(), true))
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `R2rJson`"),
                name,
                JSON_VALUE_METHODS.iter().copied(),
            )),
        }
    }
}
