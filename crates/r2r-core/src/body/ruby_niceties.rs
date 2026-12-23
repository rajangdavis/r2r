use crate::body::collections::unwrap_single_parens;
use crate::body::control::{negate_bool_expr, strip_single_outer_parens, var_read_name};
use crate::body::iter_pipeline::{format_cond_for_if, format_negated_block};
use crate::body::methods::format_block_parts;
use crate::body::ruby_ergonomics::{first_ident, scan_written_names};
use crate::body::types::{f64_recv_code, is_string_like, typed_int_lit_code};
use crate::body::{default_int_lit, BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::prism_util;
use crate::types::{rust_local_ident, ScalarType, Type};
use std::collections::BTreeMap;

fn int_as_i64(expr: &LoweredExpr) -> String {
    match expr.ty {
        Type::IntLit => match expr.int_lit {
            Some(v) if v == i128::from(i64::MIN) => "i64::MIN".to_string(),
            Some(v) => format!("{v}_i64"),
            None => format!("({} as i64)", expr.code),
        },
        Type::Scalar(ScalarType::I32) => format!("({} as i64)", expr.wrap()),
        _ => expr.code.clone(),
    }
}

fn clone_suffix(ty: &Type) -> &'static str {
    if ty.is_copy_value() { "" } else { ".clone()" }
}

fn pair_bind_line(param: &str, rhs: &str) -> Option<String> {
    if param == "_" {
        None
    } else {
        Some(format!("let {} = {rhs};", rust_local_ident(param)))
    }
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn lower_while_stmt(
        &mut self,
        node: &ruby_prism::WhileNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env, Some(&Type::bool()))?;
        self.check_secret_cond(&node.predicate().location(), &pred.ty, "while")?;
        if pred.ty != Type::bool() {
            return Err(self.bad(
                &node.predicate().location(),
                format!("condition must be bool, got `{}`", pred.ty.rust_type()),
            ));
        }
        let Some(stmts) = node.statements() else {
            return Err(self.bad(&node.location(), "empty `while` body"));
        };
        let mut inner = env.clone();
        self.loop_depth += 1;
        let body_res = self.lower_void_block_stmts(&stmts, &mut inner);
        self.loop_depth -= 1;
        let body = body_res?;
        let cond = strip_single_outer_parens(&pred.code);
        Ok(format!("while {cond} {{ {body} }}"))
    }

    pub(super) fn lower_until_stmt(
        &mut self,
        node: &ruby_prism::UntilNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env, Some(&Type::bool()))?;
        self.check_secret_cond(&node.predicate().location(), &pred.ty, "until")?;
        if pred.ty != Type::bool() {
            return Err(self.bad(
                &node.predicate().location(),
                format!("condition must be bool, got `{}`", pred.ty.rust_type()),
            ));
        }
        let Some(stmts) = node.statements() else {
            return Err(self.bad(&node.location(), "empty `until` body"));
        };
        let mut inner = env.clone();
        self.loop_depth += 1;
        let body_res = self.lower_void_block_stmts(&stmts, &mut inner);
        self.loop_depth -= 1;
        let body = body_res?;
        let cond = negate_bool_expr(strip_single_outer_parens(&pred.code));
        Ok(format!("while {cond} {{ {body} }}"))
    }

    pub(super) fn lower_case_stmt(
        &mut self,
        node: &ruby_prism::CaseNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let Some(pred_node) = node.predicate() else {
            return Err(self.bad(&node.location(), "`case` requires a subject expression"));
        };
        let pred_var = var_read_name(&pred_node, env);
        let subj = self.lower_expr(&pred_node, env, None)?;
        let is_str = is_string_like(&subj.ty);
        if !is_str && !subj.ty.is_int() && subj.ty != Type::bool() {
            return Err(self.bad(
                &pred_node.location(),
                format!("`case` subject must be string, integer, or bool, got `{}`", subj.ty.rust_type()),
            ));
        }
        let mut chain = Vec::new();
        for cond_node in node.conditions().iter() {
            let Some(when_node) = cond_node.as_when_node() else {
                return Err(self.bad(&cond_node.location(), "expected `when` clause in `case`"));
            };
            let mut tests = Vec::new();
            for c in when_node.conditions().iter() {
                tests.push(self.lower_when_condition(&c, &subj.ty)?);
            }
            let Some(wst) = when_node.statements() else {
                return Err(self.bad(&when_node.location(), "empty `when` branch"));
            };
            let mut arm_env = env.clone();
            let body = self.lower_void_block_stmts(&wst, &mut arm_env)?;
            chain.push(format!("if {} {{ {body} }}", tests.join(" || ")));
        }
        if chain.is_empty() {
            return Err(self.bad(&node.location(), "`case` requires at least one `when` branch"));
        }
        let else_part = if let Some(else_node) = node.else_clause() {
            let eb = match else_node.statements() {
                Some(est) => {
                    let mut else_env = env.clone();
                    self.lower_void_block_stmts(&est, &mut else_env)?
                }
                None => String::new(),
            };
            format!(" else {{ {eb} }}")
        } else {
            String::new()
        };
        let bind_subj = if is_str {
            if subj.str_lit.is_some() {
                format!("let __k: &str = {};", subj.as_str_ref())
            } else if pred_var.is_some() {
                format!("let __k_owned = (&*{}).to_owned(); let __k: &str = &*__k_owned;", subj.wrap())
            } else {
                format!("let __k_owned = {}; let __k: &str = &*__k_owned;", subj.code)
            }
        } else {
            format!("let __k = {};", subj.code)
        };
        Ok(format!("{{ {bind_subj} {}{else_part} }}", chain.join(" else ")))
    }

    pub(super) fn lower_string_nicety_index(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        recv: &LoweredExpr,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        if let Some(re) = args[0].as_regular_expression_node() {
            let re_id = self.register_regex(&re)?;
            let s_ref = recv.as_str_ref();
            if args.len() == 1 {
                return Ok(LoweredExpr::new(
                    format!("{re_id}.find({s_ref}).map(|__m| __m.as_str().to_string())"),
                    Type::opt(Type::string()),
                    true,
                ));
            }
            if args.len() == 2 {
                let idx = self.lower_expr(&args[1], env, Some(&Type::i64()))?;
                if !idx.ty.is_int() {
                    return Err(self.bad(
                        &args[1].location(),
                        format!("regex capture index must be an integer, got `{}`", idx.ty.rust_type()),
                    ));
                }
                if idx.int_lit.is_some_and(|v| v < 0) {
                    return Err(self.bad(&args[1].location(), "regex capture index must be non-negative"));
                }
                let code = if let Some(v) = idx.int_lit {
                    format!("{re_id}.captures({s_ref}).and_then(|__c| __c.get({v}usize)).map(|__m| __m.as_str().to_string())")
                } else {
                    let k_i64 = int_as_i64(&idx);
                    format!("{re_id}.captures({s_ref}).and_then(|__c| usize::try_from({k_i64}).ok().and_then(|__k| __c.get(__k))).map(|__m| __m.as_str().to_string())")
                };
                return Ok(LoweredExpr::new(code, Type::opt(Type::string()), true));
            }
            return Err(self.bad(&loc, format!("method `[]` with regex expects 1 or 2 arguments, got {}", args.len())));
        }
        if let Some(range) = args[0].as_range_node() {
            if args.len() != 1 {
                return Err(self.bad(&loc, format!("method `[]` with range expects 1 argument, got {}", args.len())));
            }
            let rng = self.lower_range_expr(&range, env)?;
            let r = recv.wrap();
            let inc = if rng.inclusive { 1 } else { 0 };
            let code = format!(
                "{{ let __s_ref = &{r}; let __s: &str = __s_ref; let __st: i64 = {}; let __en: i64 = {}; match usize::try_from(__st) {{ Ok(__u_st) if __u_st <= __s.chars().count() => {{ let __len: usize = usize::try_from(i128::from(__en) - i128::from(__st) + {inc}).unwrap_or(0); Some(__s.chars().skip(__u_st).take(__len).collect::<String>()) }} _ => None }} }}",
                rng.start_code, rng.end_code
            );
            return Ok(LoweredExpr::new(code, Type::opt(Type::string()), true));
        }
        Err(self.bad(&loc, "unsupported string `[]` argument"))
    }

    pub(super) fn lower_num_nicety(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: &LoweredExpr,
        recv_ty: &Type,
        is_int_lit: bool,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        let loc = call.location();
        let is_float = *recv_ty == Type::f64();
        let lhs = if is_int_lit {
            typed_int_lit_code(recv, &Type::i64())
        } else if is_float {
            f64_recv_code(recv)
        } else {
            recv.wrap()
        };
        match name {
            "zero?" | "positive?" | "negative?" => {
                self.require_arity(&loc, name, args, 0)?;
                let op = match name { "zero?" => "==", "positive?" => ">", _ => "<" };
                let z = if is_float { "0.0" } else { "0" };
                Ok(Some(LoweredExpr::new(format!("({lhs} {op} {z})"), Type::bool(), true)))
            }
            "between?" => {
                self.require_arity(&loc, name, args, 2)?;
                let lo = self.lower_expr(&args[0], env, Some(recv_ty))?;
                let hi = self.lower_expr(&args[1], env, Some(recv_ty))?;
                let ty1 = self.unify_types(&loc, &recv.ty, &lo.ty)?;
                let ty = default_int_lit(self.unify_types(&loc, &ty1, &hi.ty)?);
                let v_c = self.coerce_expr(&loc, recv.clone(), &ty)?;
                let lo_c = self.coerce_expr(&args[0].location(), lo, &ty)?;
                let hi_c = self.coerce_expr(&args[1].location(), hi, &ty)?;
                let code = format!(
                    "{{ let __v: {} = {}; __v >= {} && __v <= {} }}",
                    ty.rust_type(), v_c.code, lo_c.wrap(), hi_c.wrap()
                );
                Ok(Some(LoweredExpr::new(code, Type::bool(), true)))
            }
            "even?" | "odd?" => {
                self.require_arity(&loc, name, args, 0)?;
                if is_float {
                    return Err(self.bad(
                        &loc,
                        format!("method `{name}` requires an integer receiver (`i32` or `i64`), got `f64`"),
                    ));
                }
                let cmp = if name == "even?" { "== 0" } else { "!= 0" };
                Ok(Some(LoweredExpr::new(format!("({lhs} % 2 {cmp})"), Type::bool(), true)))
            }
            "finite?" | "nan?" | "infinite?" => {
                self.require_arity(&loc, name, args, 0)?;
                if !is_float {
                    return Err(self.bad(
                        &loc,
                        format!("method `{name}` requires `f64` receiver, got `{}`; convert explicitly with `.to_f`", recv_ty.rust_type()),
                    ));
                }
                let rust_m = match name {
                    "finite?" => "is_finite",
                    "nan?" => "is_nan",
                    _ => "is_infinite",
                };
                Ok(Some(LoweredExpr::new(format!("{lhs}.{rust_m}()"), Type::bool(), true)))
            }
            "floor" | "ceil" | "round" => {
                self.require_arity(&loc, name, args, 0)?;
                if !is_float {
                    return Err(self.bad(
                        &loc,
                        format!("method `{name}` requires `f64` receiver, got `{}`; convert explicitly with `.to_f`", recv_ty.rust_type()),
                    ));
                }
                Ok(Some(LoweredExpr::new(format!("{lhs}.{name}()"), Type::f64(), true)))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn lower_list_nicety(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: &LoweredExpr,
        elem: &Type,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        let loc = call.location();
        let r = recv.wrap();
        match name {
            "[]" if args.len() == 1 && args[0].as_range_node().is_some() => {
                self.require_no_block(call, name)?;
                let range = args[0].as_range_node().expect("range checked");
                let rng = self.lower_range_expr(&range, env)?;
                let inc = if rng.inclusive { 1 } else { 0 };
                let code = format!(
                    "{{ let __v = &{r}; let __st: i64 = {}; let __en: i64 = {}; match usize::try_from(__st) {{ Ok(__u_st) if __u_st <= __v.len() => {{ let __len: usize = usize::try_from(i128::from(__en) - i128::from(__st) + {inc}).unwrap_or(0); let __u_en = __u_st.saturating_add(__len).min(__v.len()); Some(__v[__u_st..__u_en].to_vec()) }} _ => None }} }}",
                    rng.start_code, rng.end_code
                );
                Ok(Some(LoweredExpr::new(code, Type::opt(Type::list(elem.clone())), true)))
            }
            "sum" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                let rust_t = match elem {
                    Type::Scalar(ScalarType::I32) => "i32",
                    Type::Scalar(ScalarType::I64) => "i64",
                    Type::Scalar(ScalarType::F64) => "f64",
                    _ => return Err(self.bad(&loc, format!("`sum` requires a numeric list (`i32`, `i64`, or `f64`), got list of `{}`", elem.rust_type()))),
                };
                Ok(Some(LoweredExpr::new(format!("{r}.iter().copied().sum::<{rust_t}>()"), elem.clone(), true)))
            }
            "min" | "max" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                let code = match elem {
                    Type::Scalar(ScalarType::I32 | ScalarType::I64) => format!("{r}.iter().copied().{name}()"),
                    Type::Scalar(ScalarType::F64) => format!("{r}.iter().copied().reduce(f64::{name})"),
                    _ => return Err(self.bad(&loc, format!("`{name}` requires a numeric list (`i32`, `i64`, or `f64`), got list of `{}`", elem.rust_type()))),
                };
                Ok(Some(LoweredExpr::new(code, Type::opt(elem.clone()), true)))
            }
            "each_with_index" => {
                self.require_arity(&loc, name, args, 0)?;
                let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
                    return Err(self.bad(&loc, "method `each_with_index` requires a block `|item, idx|`"));
                };
                let params = self.extract_block_params(&blk, name, 2)?;
                let (item_p, idx_p) = (params[0].clone(), params[1].clone());
                let Some(body_stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
                    return Err(self.bad(&blk.location(), "empty `each_with_index` block"));
                };
                let written = scan_written_names(&body_stmts);
                let iter_src = if first_ident(&r).is_some_and(|b| written.contains(b)) {
                    format!("({r}).clone()")
                } else {
                    r
                };
                let mut inner_env = env.clone();
                if item_p != "_" { inner_env.insert(item_p.clone(), elem.clone()); }
                if idx_p != "_" { inner_env.insert(idx_p.clone(), Type::i64()); }
                self.loop_depth += 1;
                let stmts_res = self.lower_void_block_stmts(&body_stmts, &mut inner_env);
                self.loop_depth -= 1;
                let stmts_code = stmts_res?;
                let item_pat = if item_p == "_" {
                    "_".to_string()
                } else if written.contains(&item_p) {
                    format!("mut {}", rust_local_ident(&item_p))
                } else {
                    rust_local_ident(&item_p)
                };
                let (idx_pat, idx_let) = if idx_p == "_" {
                    ("_", String::new())
                } else if written.contains(&idx_p) {
                    ("__idx", format!("let mut {} = __idx as i64; ", rust_local_ident(&idx_p)))
                } else {
                    ("__idx", format!("let {} = __idx as i64; ", rust_local_ident(&idx_p)))
                };
                let code = format!("for ({idx_pat}, {item_pat}) in {iter_src}.iter().cloned().enumerate() {{ {idx_let}{stmts_code} }}");
                Ok(Some(LoweredExpr::new(code, Type::Unit, false)))
            }
            "each_cons" | "zip" => Err(self.bad(
                &loc,
                format!("`{name}` must be chained with `.all?`, `.any?`, `.none?`, `.count`, or `.each`"),
            )),
            _ => Ok(None),
        }
    }

    pub(super) fn try_lower_pair_pipeline(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        if !matches!(name, "all?" | "any?" | "none?" | "count" | "each") {
            return Ok(None);
        }
        let recv_raw = unwrap_single_parens(call.receiver().expect("receiver checked"));
        let Some(prev) = recv_raw.as_call_node() else {
            return Ok(None);
        };
        let Some(src_node) = prev.receiver() else {
            return Ok(None);
        };
        let prev_name = String::from_utf8_lossy(prev.name().as_slice()).into_owned();
        if prev_name != "each_cons" && prev_name != "zip" {
            return Ok(None);
        }
        self.require_no_block(&prev, &prev_name)?;
        let prev_args: Vec<_> = prev.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        self.require_arity(&prev.location(), &prev_name, &prev_args, 1)?;
        let outer_args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        self.require_arity(&call.location(), name, &outer_args, 0)?;
        let src_expr = self.lower_expr(&src_node, env, None)?;
        let Type::List(ea) = src_expr.ty.clone() else {
            return Err(self.bad(&src_node.location(), format!("`{prev_name}` requires a list receiver, got `{}`", src_expr.ty.rust_type())));
        };
        let (iter_code, eb, is_zip, other_code) = if prev_name == "each_cons" {
            if prism_util::as_i64(&prev_args[0]) != Some(2) {
                return Err(self.bad(&prev_args[0].location(), "`each_cons` currently supports window size `2`"));
            }
            (format!("{}.windows(2)", src_expr.wrap()), (*ea).clone(), false, String::new())
        } else {
            let rhs_expr = self.lower_expr(&prev_args[0], env, None)?;
            let Type::List(eb) = rhs_expr.ty.clone() else {
                return Err(self.bad(&prev_args[0].location(), format!("`zip` argument must be a list, got `{}`", rhs_expr.ty.rust_type())));
            };
            let rc = rhs_expr.wrap();
            (format!("{}.iter().zip({rc}.iter())", src_expr.wrap()), *eb, true, rc)
        };
        if name == "count" && call.block().is_none() {
            return Ok(Some(LoweredExpr::new(format!("({iter_code}.count() as i64)"), Type::i64(), true)));
        }
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&call.location(), format!("method `{name}` requires a block `|a, b|`")));
        };
        let params = self.extract_block_params(&blk, name, 2)?;
        let (pa, pb) = (params[0].clone(), params[1].clone());
        let Some(body_stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.bad(&blk.location(), format!("empty `{name}` block")));
        };
        let mut inner_env = env.clone();
        if pa != "_" { inner_env.insert(pa.clone(), (*ea).clone()); }
        if pb != "_" { inner_env.insert(pb.clone(), eb.clone()); }
        let (pat, filter_pat, binds) = if is_zip {
            let sa = if pa == "_" { "_" } else { "__a" };
            let sb = if pb == "_" { "_" } else { "__b" };
            let mut bs = Vec::new();
            let ra = if ea.is_copy_value() { "*__a" } else { "__a.clone()" };
            let rb = if eb.is_copy_value() { "*__b" } else { "__b.clone()" };
            if let Some(l) = pair_bind_line(&pa, ra) { bs.push(l); }
            if let Some(l) = pair_bind_line(&pb, rb) { bs.push(l); }
            (format!("({sa}, {sb})"), format!("&({sa}, {sb})"), bs.join(" "))
        } else {
            let w = if pa == "_" && pb == "_" { "_" } else { "__w" };
            let mut bs = Vec::new();
            let ra = format!("__w[0]{}", clone_suffix(&ea));
            let rb = format!("__w[1]{}", clone_suffix(&ea));
            if let Some(l) = pair_bind_line(&pa, &ra) { bs.push(l); }
            if let Some(l) = pair_bind_line(&pb, &rb) { bs.push(l); }
            (w.to_string(), w.to_string(), bs.join(" "))
        };
        if name == "each" {
            let written = scan_written_names(&body_stmts);
            let loop_iter = if is_zip {
                let sa = if first_ident(&src_expr.wrap()).is_some_and(|b| written.contains(b)) { format!("({}).clone()", src_expr.wrap()) } else { src_expr.wrap() };
                let sb = if first_ident(&other_code).is_some_and(|b| written.contains(b)) { format!("({other_code}).clone()") } else { other_code };
                format!("{sa}.iter().zip({sb}.iter())")
            } else if first_ident(&src_expr.wrap()).is_some_and(|b| written.contains(b)) {
                format!("({}).clone().windows(2)", src_expr.wrap())
            } else {
                iter_code
            };
            self.loop_depth += 1;
            let stmts_res = self.lower_void_block_stmts(&body_stmts, &mut inner_env);
            self.loop_depth -= 1;
            let stmts_code = stmts_res?;
            let prefix = if binds.is_empty() { String::new() } else { format!("{binds} ") };
            return Ok(Some(LoweredExpr::new(format!("for {pat} in {loop_iter} {{ {prefix}{stmts_code} }}"), Type::Unit, false)));
        }
        let esc_before = self.escape_count;
        let (lets, tail) = self.lower_stmts_in_scope(&body_stmts, &mut inner_env, Some(&Type::bool()))?;
        let has_escape = self.escape_count > esc_before;
        if !tail.is_never && tail.ty != Type::bool() {
            return Err(self.bad(&blk.location(), format!("`{name}` block must return bool, got `{}`", tail.ty.rust_type())));
        }
        let body_expr = format_block_parts(&lets, strip_single_outer_parens(&tail.code));
        let closure_body = if binds.is_empty() { body_expr.clone() } else { format!("{{ {binds} {body_expr} }}") };
        if !has_escape {
            let out = match name {
                "all?" => LoweredExpr::new(format!("{iter_code}.all(|{pat}| {closure_body})"), Type::bool(), true),
                "any?" => LoweredExpr::new(format!("{iter_code}.any(|{pat}| {closure_body})"), Type::bool(), true),
                "none?" => LoweredExpr::new(format!("!{iter_code}.any(|{pat}| {closure_body})"), Type::bool(), true),
                _ => LoweredExpr::new(format!("({iter_code}.filter(|{filter_pat}| {closure_body}).count() as i64)"), Type::i64(), true),
            };
            return Ok(Some(out));
        }
        let prefix = if binds.is_empty() { String::new() } else { format!("{binds} ") };
        let cond = format_cond_for_if(&lets, &tail.code);
        let neg = format_negated_block(&lets, &tail.code);
        let out = match name {
            "all?" => LoweredExpr::new(format!("{{ let mut __all = true; for {pat} in {iter_code} {{ {prefix}if {neg} {{ __all = false; break; }} }} __all }}"), Type::bool(), true),
            "any?" => LoweredExpr::new(format!("{{ let mut __found = false; for {pat} in {iter_code} {{ {prefix}if {cond} {{ __found = true; break; }} }} __found }}"), Type::bool(), true),
            "none?" => LoweredExpr::new(format!("{{ let mut __none = true; for {pat} in {iter_code} {{ {prefix}if {cond} {{ __none = false; break; }} }} __none }}"), Type::bool(), true),
            _ => LoweredExpr::new(format!("{{ let mut __count: i64 = 0; for {pat} in {iter_code} {{ {prefix}if {cond} {{ __count += 1; }} }} __count }}"), Type::i64(), true),
        };
        Ok(Some(out))
    }
}
