use crate::body::control::strip_single_outer_parens;
use crate::body::types::{f64_recv_code, typed_int_lit_code};
use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{ScalarType, Type};
use std::collections::BTreeMap;

const STRING_METHODS: &[&str] = &[
    "to_s", "length", "size", "empty?", "upcase", "downcase", "strip", "lstrip", "rstrip",
    "chomp", "start_with?", "end_with?", "include?", "split", "chars", "lines", "replace",
    "gsub", "sub", "match?", "to_i", "to_f", "[]", "index", "delete_prefix", "delete_suffix",
    "bytesize", "tr", "getbyte", "to_bytes", "find_byte", "find_byte2", "find_byte3", "count_byte", "memmem", "nth_field", "split_upto",
];

const NUM_METHODS: &[&str] = &[
    "to_s", "abs", "to_f", "to_i", "min", "max", "clamp", "sin", "cos", "sqrt", "atan2",
    "count_ones", "zero?", "positive?", "negative?", "between?", "even?", "odd?", "finite?",
    "nan?", "infinite?", "floor", "ceil", "round",
];

const BOOL_METHODS: &[&str] = &["to_s"];
const DURATION_METHODS: &[&str] = &[
    "in_seconds", "to_i", "in_milliseconds", "in_minutes", "in_hours", "in_days", "zero?", "to_s",
];

const RUBY_STRIP_PRED: &str =
    "|c: char| matches!(c, '\\u{0}' | '\\t' | '\\n' | '\\u{b}' | '\\u{c}' | '\\r' | ' ')";
const RUBY_SPLIT_WS_PRED: &str =
    "|c: char| matches!(c, ' ' | '\\t' | '\\n' | '\\u{b}' | '\\u{c}' | '\\r')";

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(crate) fn lower_receiver_builtin(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        pos_args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();

        if let Type::Struct(struct_name) = recv.ty.clone() {
            if pos_args.is_empty() && call.block().is_none() {
                if let Some(fields) = self.config.structs.get(&struct_name) {
                    if let Some((_, fty)) = fields.iter().find(|(fname, _)| fname == name) {
                        let code = self.struct_field_read_code(&recv, name, fty);
                        return Ok(LoweredExpr::new(code, fty.clone(), true));
                    }
                }
            }
            if let Some(res) = self.try_lower_struct_method_call(call, name, &struct_name, &recv, env)? {
                return Ok(res);
            }
            if pos_args.is_empty() && call.block().is_none() {
                if let Some(fields) = self.config.structs.get(&struct_name) {
                    let field_names: Vec<&str> = fields.iter().map(|(f, _)| f.as_str()).collect();
                    return Err(self.bad_suggest(
                        &loc,
                        format!("unknown field `{name}` on struct `{struct_name}`"),
                        name,
                        field_names,
                    ));
                }
            }
        }

        let dispatch_ty = match &recv.ty {
            Type::Enum { scalar, .. } => Type::Scalar(*scalar),
            other => other.clone(),
        };

        match dispatch_ty {
            Type::Scalar(ScalarType::String) => {
                self.lower_string_method(call, name, recv, pos_args, env)
            }
            Type::Scalar(ScalarType::I32 | ScalarType::I64 | ScalarType::F64) | Type::IntLit => {
                self.lower_num_method(call, name, recv, pos_args, env)
            }
            Type::Scalar(ScalarType::Bool) => self.lower_bool_method(call, name, recv, pos_args),
            Type::List(elem) => self.lower_list_method(call, name, recv, *elem, pos_args, env),
            Type::Map(val) => self.lower_map_method(call, name, recv, *val, pos_args, env),
            Type::Set(elem) => self.lower_set_method(call, name, recv, *elem, pos_args, env),
            Type::Opt(inner) => self.lower_opt_method(call, name, recv, *inner, pos_args, env),
            Type::Result(ok, err) => self.lower_result_method(call, name, recv, *ok, *err, pos_args, env),
            Type::Newtype { name: nt, inner } => self.lower_newtype_method(call, name, recv, nt, inner, pos_args),
            Type::Secret(_) => self.lower_secret_method(call, name, recv, pos_args),
            Type::Opaque(ref n) if n == "R2rProcOutput" => self.lower_proc_output_method(call, name, recv, pos_args),
            Type::Opaque(ref n) if n == "R2rJson" => self.lower_json_value_method(call, name, recv, pos_args, env),
            Type::Opaque(ref n) if n == "R2rRegex" => self.lower_regexp_method(call, name, recv, pos_args, env),
            Type::Opaque(ref n) if n == "Vec<u8>" => self.lower_bytes_method(call, name, recv, pos_args, env),
            Type::Opaque(ref n) if n == "R2rStringMatcher" => self.lower_string_matcher_method(call, name, recv, pos_args, env),
            Type::Opaque(ref n) if n == "R2rFsStat" => self.lower_fs_stat_method(call, name, recv, pos_args),
            Type::Opaque(ref n) if n == "R2rFsEntry" => self.lower_fs_entry_method(call, name, recv, pos_args),
            Type::Opaque(ref n) if n == "R2rJsonSlots" => self.lower_json_slots_method(call, name, recv, pos_args, env),
            Type::Opaque(ref n) if n == crate::duration::DURATION_TYPE => {
                self.lower_duration_method(call, name, recv, pos_args)
            }
            other => Err(self.bad(
                &loc,
                format!("method `{name}` is not supported on type `{}`", other.rust_type()),
            )),
        }
    }

    pub(super) fn require_no_block(&self, call: &ruby_prism::CallNode<'a>, name: &str) -> Result<(), CompileError> {
        if let Some(blk) = call.block() {
            return Err(self.bad(
                &blk.location(),
                format!("method `{name}` does not accept a block"),
            ));
        }
        Ok(())
    }

    pub(super) fn require_arity(
        &self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
        args: &[ruby_prism::Node<'a>],
        expected: usize,
    ) -> Result<(), CompileError> {
        if args.len() != expected {
            return Err(self.bad(
                loc,
                format!(
                    "method `{name}` expects {expected} argument(s), got {}",
                    args.len()
                ),
            ));
        }
        Ok(())
    }

    fn lower_string_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        if let Some(res) = self.lower_ruby_string_method(call, name, &recv, args, env)? {
            return Ok(res);
        }
        self.require_no_block(call, name)?;
        let r = recv.wrap();

        match name {
            "getbyte" | "to_bytes" | "find_byte" | "find_byte2" | "find_byte3" | "count_byte" | "memmem" | "nth_field" | "split_upto" => self.lower_string_scan_method(call, name, &recv, args, env),
            "to_s" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.to_string()"), Type::string(), true))
            }
            "length" | "size" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("({r}.chars().count() as i64)"),
                    Type::i64(),
                    true,
                ))
            }
            "empty?" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.is_empty()"), Type::bool(), true))
            }
            "upcase" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.to_uppercase()"), Type::string(), true))
            }
            "downcase" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.to_lowercase()"), Type::string(), true))
            }
            "strip" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{r}.trim_matches({RUBY_STRIP_PRED}).to_string()"),
                    Type::string(),
                    true,
                ))
            }
            "lstrip" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{r}.trim_start_matches({RUBY_STRIP_PRED}).to_string()"),
                    Type::string(),
                    true,
                ))
            }
            "rstrip" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{r}.trim_end_matches({RUBY_STRIP_PRED}).to_string()"),
                    Type::string(),
                    true,
                ))
            }
            "chomp" => {
                if args.is_empty() {
                    Ok(LoweredExpr::new(
                        format!(
                            "{{ let __r = &({r}); let __s: &str = AsRef::<str>::as_ref(__r); __s.strip_suffix(\"\\r\\n\").or_else(|| __s.strip_suffix('\\n')).unwrap_or(__s).to_string() }}"
                        ),
                        Type::string(),
                        true,
                    ))
                } else if args.len() == 1 {
                    let suf = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                    self.expect_string(&args[0].location(), &suf.ty, "chomp")?;
                    let sref = suf.as_str_ref();
                    Ok(LoweredExpr::new(
                        format!("{{ let __r = &({r}); let __s: &str = AsRef::<str>::as_ref(__r); __s.strip_suffix({sref}).unwrap_or(__s).to_string() }}"),
                        Type::string(),
                        true,
                    ))
                } else {
                    Err(self.bad(&loc, format!("method `chomp` expects 0 or 1 argument, got {}", args.len())))
                }
            }
            "start_with?" | "end_with?" | "include?" => {
                self.require_arity(&loc, name, args, 1)?;
                let arg = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &arg.ty, name)?;
                let rust_m = match name {
                    "start_with?" => "starts_with",
                    "end_with?" => "ends_with",
                    _ => "contains",
                };
                Ok(LoweredExpr::new(
                    format!("{r}.{rust_m}({})", arg.as_str_ref()),
                    Type::bool(),
                    true,
                ))
            }
            "split" => {
                if args.is_empty() {
                    Ok(LoweredExpr::new(
                        format!(
                            "{r}.split({RUBY_SPLIT_WS_PRED}).filter(|__p| !__p.is_empty()).map(|__p| __p.to_string()).collect::<Vec<String>>()"
                        ),
                        Type::list(Type::string()),
                        true,
                    ))
                } else if args.len() == 1 {
                    let sep = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                    self.expect_string(&args[0].location(), &sep.ty, "split")?;
                    Ok(LoweredExpr::new(
                        format!(
                            "{r}.split({}).map(|__p| __p.to_string()).collect::<Vec<String>>()",
                            sep.as_str_ref()
                        ),
                        Type::list(Type::string()),
                        true,
                    ))
                } else {
                    Err(self.bad(&loc, format!("method `split` expects 0 or 1 argument, got {}", args.len())))
                }
            }
            "chars" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.chars().map(|__c| __c.to_string()).collect::<Vec<String>>()"), Type::list(Type::string()), true))
            }
            "lines" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.lines().map(|__l| __l.to_string()).collect::<Vec<String>>()"), Type::list(Type::string()), true))
            }
            "replace" | "gsub" | "sub" => {
                self.require_arity(&loc, name, args, 2)?;
                let repl = self.lower_expr(&args[1], env, Some(&Type::string()))?;
                self.expect_string(&args[1].location(), &repl.ty, name)?;
                if let Some(re) = args[0].as_regular_expression_node() {
                    let re_id = self.register_regex(&re)?;
                    let fn_name = if name == "sub" { "replace" } else { "replace_all" };
                    Ok(LoweredExpr::new(
                        format!("{re_id}.{fn_name}(&*{r}, {}).into_owned()", repl.as_str_ref()),
                        Type::string(),
                        true,
                    ))
                } else {
                    let pat = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                    self.expect_string(&args[0].location(), &pat.ty, name)?;
                    if name == "sub" {
                        Ok(LoweredExpr::new(
                            format!("{r}.replacen({}, {}, 1)", pat.as_str_ref(), repl.as_str_ref()),
                            Type::string(),
                            true,
                        ))
                    } else {
                        Ok(LoweredExpr::new(
                            format!("{r}.replace({}, {})", pat.as_str_ref(), repl.as_str_ref()),
                            Type::string(),
                            true,
                        ))
                    }
                }
            }
            "match?" => {
                self.require_arity(&loc, name, args, 1)?;
                if let Some(re) = args[0].as_regular_expression_node() {
                    let re_id = self.register_regex(&re)?;
                    return Ok(LoweredExpr::new(format!("{re_id}.is_match(&*{r})"), Type::bool(), true));
                }
                let arg = self.lower_expr(&args[0], env, None)?;
                if matches!(&arg.ty, Type::Opaque(n) if n == "R2rRegex") {
                    self.require_runtime("runtime_regex");
                    return Ok(LoweredExpr::new(
                        format!("{}.is_match({})", arg.wrap(), recv.as_str_ref()),
                        Type::bool(),
                        true,
                    ));
                }
                Err(self.bad(&args[0].location(), "`match?` expects a regex literal or `Regexp` value"))
            }
            "to_i" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{r}.trim().parse::<i64>().unwrap_or(0)"),
                    Type::i64(),
                    true,
                ))
            }
            "to_f" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{r}.trim().parse::<f64>().unwrap_or(0.0)"),
                    Type::f64(),
                    true,
                ))
            }
            "[]" => {
                if args.first().is_some_and(|a| a.as_regular_expression_node().is_some() || a.as_range_node().is_some()) {
                    return self.lower_string_nicety_index(call, &recv, args, env);
                }
                if args.len() == 1 {
                    let idx = self.lower_expr(&args[0], env, Some(&Type::i64()))?;
                    if !idx.ty.is_int() {
                        return Err(self.bad(
                            &args[0].location(),
                            format!(
                                "string index must be an integer, got `{}`",
                                idx.ty.rust_type()
                            ),
                        ));
                    }
                    let idx_code = int_as_i64(&idx);
                    Ok(LoweredExpr::new(
                        format!(
                            "{{ let __s_ref = &{r}; let __s: &str = __s_ref; let __i: i64 = {idx_code}; usize::try_from(__i).ok().and_then(|__u| __s.chars().nth(__u)).map(|__c| __c.to_string()) }}"
                        ),
                        Type::opt(Type::string()),
                        true,
                    ))
                } else if args.len() == 2 {
                    let start = self.lower_expr(&args[0], env, Some(&Type::i64()))?;
                    if !start.ty.is_int() {
                        return Err(self.bad(
                            &args[0].location(),
                            format!(
                                "string slice start must be an integer, got `{}`",
                                start.ty.rust_type()
                            ),
                        ));
                    }
                    let len = self.lower_expr(&args[1], env, Some(&Type::i64()))?;
                    if !len.ty.is_int() {
                        return Err(self.bad(
                            &args[1].location(),
                            format!(
                                "string slice length must be an integer, got `{}`",
                                len.ty.rust_type()
                            ),
                        ));
                    }
                    let start_code = int_as_i64(&start);
                    let len_code = int_as_i64(&len);
                    Ok(LoweredExpr::new(
                        format!(
                            "{{ let __s_ref = &{r}; let __s: &str = __s_ref; let __st: i64 = {start_code}; let __ln: i64 = {len_code}; match (usize::try_from(__st), usize::try_from(__ln)) {{ (Ok(__u_st), Ok(__u_ln)) if __u_st <= __s.chars().count() => Some(__s.chars().skip(__u_st).take(__u_ln).collect::<String>()), _ => None }} }}"
                        ),
                        Type::opt(Type::string()),
                        true,
                    ))
                } else {
                    Err(self.bad(
                        &loc,
                        format!("method `[]` expects 1 or 2 arguments, got {}", args.len()),
                    ))
                }
            }
            "index" => {
                self.require_arity(&loc, name, args, 1)?;
                let needle = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &needle.ty, name)?;
                let bind_needle = if needle.str_lit.is_some() {
                    format!("let __n: &str = {};", needle.as_str_ref())
                } else {
                    format!("let __n_ref = &{}; let __n: &str = __n_ref;", needle.wrap())
                };
                Ok(LoweredExpr::new(
                    format!(
                        "{{ let __s_ref = &{r}; let __s: &str = __s_ref; {bind_needle} __s.find(__n).map(|__b| __s[..__b].chars().count() as i64) }}"
                    ),
                    Type::opt(Type::i64()),
                    true,
                ))
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `string`"),
                name,
                STRING_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_num_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        let is_int_lit = recv.ty == Type::IntLit;
        let recv_ty = if is_int_lit {
            Type::i64()
        } else {
            recv.ty.clone()
        };
        if let Some(unit) = crate::duration::DurationUnit::from_method_name(name) {
            self.require_arity(&loc, name, args, 0)?;
            if recv_ty == Type::f64() {
                return Err(self.bad(
                    &loc,
                    format!("duration unit `.{name}` requires an integer receiver"),
                ));
            }
            let dur_ty = Type::Opaque(crate::duration::DURATION_TYPE.to_string());
            if is_int_lit {
                if let Some(v) = recv.int_lit {
                    if v < 0 {
                        return Err(self.bad(
                            &loc,
                            format!("duration literal `.{name}` must not be negative"),
                        ));
                    }
                    let amount = i64::try_from(v).map_err(|_| {
                        self.bad(&loc, format!("duration literal `.{name}` overflows supported range"))
                    })?;
                    let millis = amount.checked_mul(unit.millis_multiplier()).ok_or_else(|| {
                        self.bad(&loc, format!("duration literal `.{name}` overflows supported range"))
                    })?;
                    let lit = crate::duration::DurationLiteral { amount, unit, millis };
                    return Ok(LoweredExpr::new(lit.rust_duration_expr(), dur_ty, true));
                }
            }
            let r = recv.wrap();
            let code = match unit.secs_multiplier() {
                None => format!("std::time::Duration::from_millis({r}.max(0) as u64)"),
                Some(mult) => format!(
                    "std::time::Duration::from_secs(({r}.max(0) as u64).saturating_mul({mult}_u64))"
                ),
            };
            return Ok(LoweredExpr::new(code, dur_ty, true));
        }
        if let Some(res) = self.lower_num_nicety(call, name, &recv, &recv_ty, is_int_lit, args, env)? {
            return Ok(res);
        }
        let r = recv.wrap();

        match name {
            "to_s" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.to_string()"), Type::string(), true))
            }
            "abs" => {
                self.require_arity(&loc, name, args, 0)?;
                let lhs = if is_int_lit {
                    format!("({} as i64)", recv.code)
                } else {
                    r
                };
                Ok(LoweredExpr::new(format!("{lhs}.abs()"), recv_ty, true))
            }
            "to_f" => {
                self.require_arity(&loc, name, args, 0)?;
                let lhs = if is_int_lit {
                    match recv.int_lit {
                        Some(v) if v == i128::from(i64::MIN) => "i64::MIN".to_string(),
                        Some(v) => format!("{v}_i64"),
                        None => format!("({} as i64)", recv.code),
                    }
                } else {
                    r
                };
                Ok(LoweredExpr::new(format!("({lhs} as f64)"), Type::f64(), true))
            }
            "to_i" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("({r} as i64)"), Type::i64(), true))
            }
            "min" | "max" => {
                self.require_arity(&loc, name, args, 1)?;
                let other = self.lower_expr(&args[0], env, Some(&recv_ty))?;
                let ty = self.unify_types(&loc, &recv_ty, &other.ty)?;
                let lhs = self.coerce_expr(&loc, recv, &ty)?;
                let rhs = self.coerce_expr(&args[0].location(), other, &ty)?;
                let lhs_code = if is_int_lit && ty.is_int() {
                    format!("({} as {})", lhs.code, ty.rust_type())
                } else {
                    lhs.wrap()
                };
                Ok(LoweredExpr::new(
                    format!("{lhs_code}.{name}({})", rhs.code),
                    ty,
                    true,
                ))
            }
            "clamp" => {
                self.require_arity(&loc, name, args, 2)?;
                let lo = self.lower_expr(&args[0], env, Some(&recv_ty))?;
                let hi = self.lower_expr(&args[1], env, Some(&recv_ty))?;
                let ty1 = self.unify_types(&loc, &recv_ty, &lo.ty)?;
                let ty = self.unify_types(&loc, &ty1, &hi.ty)?;
                let lhs = self.coerce_expr(&loc, recv, &ty)?;
                let lo_c = self.coerce_expr(&args[0].location(), lo, &ty)?;
                let hi_c = self.coerce_expr(&args[1].location(), hi, &ty)?;
                let lhs_code = if is_int_lit && ty.is_int() {
                    format!("({} as {})", lhs.code, ty.rust_type())
                } else {
                    lhs.wrap()
                };
                Ok(LoweredExpr::new(
                    format!("{lhs_code}.clamp({}, {})", lo_c.code, hi_c.code),
                    ty,
                    true,
                ))
            }
            "sin" | "cos" | "sqrt" | "atan2" => {
                let want_arity = usize::from(name == "atan2");
                self.require_arity(&loc, name, args, want_arity)?;
                if recv_ty != Type::f64() {
                    return Err(self.bad(&loc, format!(
                        "method `{name}` requires `f64` receiver, got `{}`; convert explicitly with `.to_f`",
                        recv_ty.rust_type()
                    )));
                }
                let lhs = f64_recv_code(&recv);
                let code = if name == "atan2" {
                    let other = self.lower_expr(&args[0], env, Some(&Type::f64()))?;
                    let other_c = self.coerce_expr(&args[0].location(), other, &Type::f64())?;
                    format!("{lhs}.atan2({})", strip_single_outer_parens(&other_c.code))
                } else {
                    format!("{lhs}.{name}()")
                };
                Ok(LoweredExpr::new(code, Type::f64(), true))
            }
            "count_ones" => {
                self.require_arity(&loc, name, args, 0)?;
                if recv_ty == Type::f64() {
                    return Err(self.bad(
                        &loc,
                        "method `count_ones` requires an integer receiver (`i32` or `i64`), got `f64`; convert explicitly with `.to_i`",
                    ));
                }
                let lhs = if is_int_lit { typed_int_lit_code(&recv, &Type::i64()) } else { r };
                Ok(LoweredExpr::new(format!("({lhs}.count_ones() as i64)"), Type::i64(), true))
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `{}`", recv_ty.rust_type()),
                name,
                NUM_METHODS.iter().chain(crate::duration::DURATION_UNIT_METHODS.iter()).copied(),
            )),
        }
    }

    fn lower_bool_method(
        &self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        match name {
            "to_s" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{}.to_string()", recv.wrap()),
                    Type::string(),
                    true,
                ))
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `bool`"),
                name,
                BOOL_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_duration_method(
        &self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        let r = recv.wrap();
        match name {
            "in_seconds" | "to_i" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("({r}.as_secs() as i64)"), Type::i64(), true))
            }
            "in_milliseconds" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("({r}.as_millis() as i64)"), Type::i64(), true))
            }
            "in_minutes" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("(({r}.as_secs() / 60) as i64)"), Type::i64(), true))
            }
            "in_hours" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("(({r}.as_secs() / 3_600) as i64)"), Type::i64(), true))
            }
            "in_days" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("(({r}.as_secs() / 86_400) as i64)"), Type::i64(), true))
            }
            "zero?" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.is_zero()"), Type::bool(), true))
            }
            "to_s" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("format!(\"{{}}s\", {r}.as_secs())"),
                    Type::string(),
                    true,
                ))
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `Duration`"),
                name,
                DURATION_METHODS.iter().copied(),
            )),
        }
    }

    pub(super) fn expect_string(
        &self,
        loc: &ruby_prism::Location<'_>,
        ty: &Type,
        method: &str,
    ) -> Result<(), CompileError> {
        if *ty == Type::string() || matches!(ty, Type::Enum { scalar: ScalarType::String, .. }) {
            Ok(())
        } else {
            Err(self.bad(
                loc,
                format!("method `{method}` expects a string argument, got `{}`", ty.rust_type()),
            ))
        }
    }
}

fn int_as_i64(expr: &LoweredExpr) -> String {
    match expr.ty {
        Type::Scalar(ScalarType::I32) => format!("({} as i64)", expr.wrap()),
        _ => expr.code.clone(),
    }
}

pub(crate) fn format_block_parts(lets: &[String], tail: &str) -> String {
    if lets.is_empty() {
        tail.to_string()
    } else {
        format!("{{ {} {tail} }}", lets.join(" "))
    }
}

pub(crate) fn escape_format_literal(raw: &str) -> String {
    crate::emit_util::escape_format_literal(raw)
}
