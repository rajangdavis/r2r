use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{ScalarType, Type};
use r2r_zero::EffectMask;
use std::collections::BTreeMap;

const PROC_METHODS: &[&str] = &[
    "run", "run!", "status", "status!", "run_in", "run_in!", "run_with_env", "run_with_env!",
    "run_with_clean_env", "run_with_clean_env!",
    "status_with_env", "status_with_env!", "exec_interactive", "exec_interactive!",
    "run_stdin", "run_stdin!",
];
const PROC_OUTPUT_METHODS: &[&str] = &["status", "stdout", "stderr", "ok?"];
const JSON_METHODS: &[&str] = &[
    "escape", "str", "int", "bool", "opt_str", "kv", "array", "object", "parse", "valid?",
    "compact", "compact!", "extract_path", "extract_path!", "extract_paths", "extract_paths!",
    "extract_length", "extract_length!", "scan_paths!",
    "each_element!", "write_compact!", "write_pretty!", "write_compact_raw!", "write_escaped!",
];
const JSON_VALUE_METHODS: &[&str] = &[
    "get", "at", "[]", "dig", "str", "as_str", "int", "as_i64", "as_f64", "bool", "as_bool",
    "array", "keys", "length", "type_name", "string?", "int?", "float?", "bool?", "null?",
    "array?", "object?", "present?", "valid?", "empty?", "each", "to_s", "to_json", "to_json_sorted", "to_pretty",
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
            "run_with_clean_env" => {
                let args = self.stdlib_pos_args(call, &label, 3)?;
                let cmd = self.lower_str_arg(&args[0], env, &label)?;
                let argv = self.lower_str_list_arg(&args[1], env, &label)?;
                let pairs = self.lower_str_list_arg(&args[2], env, &label)?;
                self.mark_effect(EffectMask::PROC);
                self.require_runtime("proc_output");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_proc_run_with_clean_env({cmd}, {argv}, {pairs})"),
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
            "exec_interactive" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let cmd = self.lower_str_arg(&args[0], env, &label)?;
                let argv = self.lower_str_list_arg(&args[1], env, &label)?;
                self.mark_effect(EffectMask::PROC);
                self.require_runtime("proc_cli");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_proc_exec_interactive({cmd}, {argv})"),
                    Type::i64(),
                ))
            }
            "run_stdin" => {
                let args = self.stdlib_pos_args(call, &label, 3)?;
                let cmd = self.lower_str_arg(&args[0], env, &label)?;
                let argv = self.lower_str_list_arg(&args[1], env, &label)?;
                let stdin_data = self.lower_str_arg(&args[2], env, &label)?;
                self.mark_effect(EffectMask::PROC);
                self.require_runtime("proc_cli");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_proc_run_stdin({cmd}, {argv}, {stdin_data})"),
                    Type::string(),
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
            "compact" | "compact!" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let raw = self.lower_str_arg(&args[0], env, &label)?;
                self.require_runtime("json_read");
                self.require_runtime("json_fast");
                Ok(self.finish_stdlib_fallible(name.ends_with('!'), format!("r2r_json_compact({raw})"), Type::string()))
            }
            "extract_path" | "extract_path!" => {
                let loc = call.location();
                if let Some(blk) = call.block() {
                    return Err(self.bad(&blk.location(), format!("`{label}` does not accept a block")));
                }
                let (args, kw) = crate::body::calls::split_call_args(self, call)?;
                if !kw.is_empty() {
                    return Err(self.bad(&loc, format!("`{label}` does not accept keyword arguments")));
                }
                if args.len() != 3 && args.len() != 5 {
                    return Err(self.bad(&loc, format!("`{label}` expects 3 or 5 argument(s), got {}", args.len())));
                }
                let raw = self.lower_str_arg(&args[0], env, &label)?;
                let keys = self.lower_str_list_arg(&args[1], env, &label)?;
                let raw_flag = self.lower_expr(&args[2], env, Some(&Type::bool()))?;
                if raw_flag.ty != Type::bool() {
                    return Err(self.bad(&args[2].location(), format!("`{label}` expects `bool` for 3rd argument, got `{}`", raw_flag.ty.rust_type())));
                }
                self.require_runtime("json_read");
                self.require_runtime("json_fast");
                let code = if args.len() == 5 {
                    let cmp = self.lower_expr(&args[3], env, Some(&Type::bool()))?;
                    if cmp.ty != Type::bool() {
                        return Err(self.bad(&args[3].location(), format!("`{label}` expects `bool` for 4th argument, got `{}`", cmp.ty.rust_type())));
                    }
                    let sk = self.lower_expr(&args[4], env, Some(&Type::bool()))?;
                    if sk.ty != Type::bool() {
                        return Err(self.bad(&args[4].location(), format!("`{label}` expects `bool` for 5th argument, got `{}`", sk.ty.rust_type())));
                    }
                    format!("r2r_json_extract_path_fmt({raw}, {keys}, {}, {}, {})", raw_flag.wrap(), cmp.wrap(), sk.wrap())
                } else {
                    format!("r2r_json_extract_path({raw}, {keys}, {})", raw_flag.wrap())
                };
                Ok(self.finish_stdlib_fallible(name.ends_with('!'), code, Type::string()))
            }
            "extract_length" | "extract_length!" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let raw = self.lower_str_arg(&args[0], env, &label)?;
                let keys = self.lower_str_list_arg(&args[1], env, &label)?;
                self.require_runtime("json_read");
                self.require_runtime("json_fast");
                self.require_runtime("json_scan");
                Ok(self.finish_stdlib_fallible(name.ends_with('!'), format!("r2r_json_extract_length({raw}, {keys})"), Type::i64()))
            }
            "scan_paths!" => self.lower_json_scan_paths(call, env),
            "each_element!" => self.lower_json_each_element(call, env),
            "write_compact!" => self.lower_json_write_val(call, env, false),
            "write_pretty!" => self.lower_json_write_val(call, env, true),
            "write_compact_raw!" => self.lower_json_write_compact_raw(call, env),
            "write_escaped!" => self.lower_json_write_escaped(call, env),
            "extract_paths" | "extract_paths!" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let raw = self.lower_str_arg(&args[0], env, &label)?;
                let paths = self.lower_str_list_arg(&args[1], env, &label)?;
                self.require_runtime("json_read");
                self.require_runtime("json_fast");
                Ok(self.finish_stdlib_fallible(name.ends_with('!'), format!("r2r_json_extract_paths({raw}, {paths})"), Type::list(Type::string())))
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
        if name == "each" {
            self.require_runtime("json_read");
            return self.lower_json_each(call, recv, args, env);
        }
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
            "dig" => {
                self.require_arity(&loc, name, args, 1)?;
                let keys = self.lower_str_list_arg(&args[0], env, "R2rJson#dig")?;
                Ok(LoweredExpr::new(format!("{r}.dig({keys})"), json_value_ty(), true))
            }
            "as_f64" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.as_f64_val()"), Type::f64(), true))
            }
            "length" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.len()"), Type::i64(), true))
            }
            "type_name" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.type_name()"), Type::string(), true))
            }
            "string?" => { self.require_arity(&loc, name, args, 0)?; Ok(LoweredExpr::new(format!("{r}.is_string()"), Type::bool(), true)) }
            "int?" => { self.require_arity(&loc, name, args, 0)?; Ok(LoweredExpr::new(format!("{r}.is_int()"), Type::bool(), true)) }
            "float?" => { self.require_arity(&loc, name, args, 0)?; Ok(LoweredExpr::new(format!("{r}.is_float()"), Type::bool(), true)) }
            "bool?" => { self.require_arity(&loc, name, args, 0)?; Ok(LoweredExpr::new(format!("{r}.is_bool()"), Type::bool(), true)) }
            "null?" => { self.require_arity(&loc, name, args, 0)?; Ok(LoweredExpr::new(format!("{r}.is_null()"), Type::bool(), true)) }
            "array?" => { self.require_arity(&loc, name, args, 0)?; Ok(LoweredExpr::new(format!("{r}.is_array()"), Type::bool(), true)) }
            "object?" => { self.require_arity(&loc, name, args, 0)?; Ok(LoweredExpr::new(format!("{r}.is_object()"), Type::bool(), true)) }
            "to_s" => { self.require_arity(&loc, name, args, 0)?; Ok(LoweredExpr::new(format!("{r}.to_json_string()"), Type::string(), true)) }
            "to_json" => { self.require_arity(&loc, name, args, 0)?; Ok(LoweredExpr::new(format!("{r}.to_json_literal()"), Type::string(), true)) }
            "to_json_sorted" => { self.require_arity(&loc, name, args, 0)?; Ok(LoweredExpr::new(format!("{r}.to_json_sorted()"), Type::string(), true)) }
            "to_pretty" => {
                if args.is_empty() {
                    Ok(LoweredExpr::new(format!("{r}.to_pretty_json(false)"), Type::string(), true))
                } else if args.len() == 1 {
                    let sk = self.lower_expr(&args[0], env, Some(&Type::bool()))?;
                    if sk.ty != Type::bool() {
                        return Err(self.bad(&args[0].location(), format!("`R2rJson#to_pretty` expects `bool`, got `{}`", sk.ty.rust_type())));
                    }
                    Ok(LoweredExpr::new(format!("{r}.to_pretty_json({})", sk.wrap()), Type::string(), true))
                } else {
                    Err(self.bad(&loc, format!("`R2rJson#to_pretty` expects 0 or 1 argument(s), got {}", args.len())))
                }
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `R2rJson`"),
                name,
                JSON_VALUE_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_json_each(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        recv: LoweredExpr,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_arity(&loc, "each", args, 0)?;
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&loc, "`R2rJson#each` requires a block, e.g. `|item|`"));
        };
        let param = self.extract_single_block_param(&blk, "R2rJson#each")?;
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.bad(&blk.location(), "empty `R2rJson#each` block"));
        };
        let written = crate::body::ruby_ergonomics::scan_written_names(&stmts);
        let mut inner_env = env.clone();
        if param != "_" {
            inner_env.insert(param.clone(), json_value_ty());
        }
        self.loop_depth += 1;
        let body_res = self.lower_void_block_stmts(&stmts, &mut inner_env);
        self.loop_depth -= 1;
        let body_code = body_res?;
        let (el_var, bind_code) = if param == "_" {
            ("_", String::new())
        } else {
            let ident = crate::types::rust_local_ident(&param);
            let mut_kw = if written.contains(&param) { "mut " } else { "" };
            ("__r2r_el", format!("let {mut_kw}{ident} = R2rJson::from_val(__r2r_el.clone()); "))
        };
        let code = format!(
            "{{ let __r2r_json_arr = &({}); for {el_var} in __r2r_json_arr.each_slice() {{ {bind_code}{body_code} }} }}",
            recv.wrap()
        );
        Ok(LoweredExpr::new(code, Type::Unit, true))
    }
}
