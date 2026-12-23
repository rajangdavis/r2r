use crate::body::control::strip_single_outer_parens;
use crate::body::result_enum::owned_expr;
use crate::body::iter_pipeline::{typed_if_int_lit, IterRoot};
use crate::body::{default_int_lit, BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{ScalarType, Type};
use std::collections::BTreeMap;

const LIST_METHODS: &[&str] = &[
    "length",
    "size",
    "empty?",
    "first",
    "last",
    "pop",
    "join",
    "include?",
    "reverse",
    "[]",
    "at",
    "concat",
    "append",
    "sort",
    "dedup",
    "each",
    "map",
    "select",
    "filter",
    "reject",
    "find",
    "any?",
    "all?",
    "reduce",
    "fold",
    "count",
    "to_a",
    "take",
    "drop",
    "uniq", "compact", "flat_map", "none?", "one?", "sum", "min", "max", "each_with_index", "each_cons", "zip",
];

const OPT_METHODS: &[&str] = &["nil?", "present?", "unwrap_or", "to_s", "map", "and_then"];

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn lower_opt_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        inner: Type,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let r = recv.wrap();

        match name {
            "nil?" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.is_none()"), Type::bool(), true))
            }
            "present?" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.is_some()"), Type::bool(), true))
            }
            "unwrap_or" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let def = self.lower_expr(&args[0], env, Some(&inner))?;
                let coerced = self.coerce_expr(&args[0].location(), def, &inner)?;
                let def_clean = strip_single_outer_parens(&coerced.code);
                let owned = self.own_value(&coerced);
                if inner == Type::string() {
                    Ok(LoweredExpr::new(
                        format!("{r}.as_deref().map(str::to_string).unwrap_or({owned})"),
                        inner,
                        true,
                    ))
                } else if inner.is_copy_value() {
                    Ok(LoweredExpr::new(format!("{r}.unwrap_or({def_clean})"), inner, true))
                } else {
                    Ok(LoweredExpr::new(
                        format!("{r}.as_ref().cloned().unwrap_or({owned})"),
                        inner,
                        true,
                    ))
                }
            }
            "to_s" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{r}.as_ref().map(|__v| __v.to_string()).unwrap_or_default()"),
                    Type::string(),
                    true,
                ))
            }
            "map" => {
                self.require_arity(&loc, name, args, 0)?;
                let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
                    return Err(self.bad(&loc, "method `map` on optional requires a block"));
                };
                let param = self.extract_single_block_param(&blk, "map")?;
                let Some(body_stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
                    return Err(self.bad(&blk.location(), "empty `map` block"));
                };
                let mut inner_env = env.clone();
                inner_env.insert(param.clone(), inner);
                let esc_before = self.escape_count;
                let (lets, tail) = self.lower_stmts_in_scope(&body_stmts, &mut inner_env, None)?;
                let has_escape = self.escape_count > esc_before;

                if !tail.is_never && tail.ty == Type::Unit {
                    return Err(self.bad(
                        &blk.location(),
                        "`map` block on optional must return a value, got `()`",
                    ));
                }
                if !tail.is_never && tail.ty == Type::Nil {
                    return Err(self.bad(
                        &blk.location(),
                        "`map` block on optional cannot return `nil` directly; use `and_then` instead",
                    ));
                }
                if !tail.is_never && matches!(tail.ty, Type::Opt(_)) {
                    return Err(self.bad(
                        &blk.location(),
                        format!(
                            "`map` block on optional cannot return an optional type `{}`; use `and_then` to flatten",
                            tail.ty.rust_type()
                        ),
                    ));
                }
                let out_ty = default_int_lit(tail.ty.clone());
                let tail_raw = typed_if_int_lit(&tail);
                let tail_code = strip_single_outer_parens(&tail_raw);
                let code = if !has_escape {
                    let body = if lets.is_empty() {
                        format!("let {param} = __v.clone(); {tail_code}")
                    } else {
                        format!("let {param} = __v.clone(); {} {tail_code}", lets.join(" "))
                    };
                    format!("{r}.as_ref().map(|__v| {{ {body} }})")
                } else {
                    let some_body = if tail.is_never {
                        if lets.is_empty() {
                            format!("let {param} = __v.clone(); {tail_code}")
                        } else {
                            format!("let {param} = __v.clone(); {} {tail_code}", lets.join(" "))
                        }
                    } else if lets.is_empty() {
                        format!("let {param} = __v.clone(); Some({tail_code})")
                    } else {
                        format!("let {param} = __v.clone(); {} Some({tail_code})", lets.join(" "))
                    };
                    format!("match {r}.as_ref() {{ Some(__v) => {{ {some_body} }}, None => None }}")
                };
                Ok(LoweredExpr::new(code, Type::opt(out_ty), true))
            }
            "and_then" => {
                self.require_arity(&loc, name, args, 0)?;
                let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
                    return Err(self.bad(&loc, "method `and_then` on optional requires a block"));
                };
                let param = self.extract_single_block_param(&blk, "and_then")?;
                let Some(body_stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
                    return Err(self.bad(&blk.location(), "empty `and_then` block"));
                };
                let mut inner_env = env.clone();
                inner_env.insert(param.clone(), inner);
                let esc_before = self.escape_count;
                let (lets, tail) = self.lower_stmts_in_scope(&body_stmts, &mut inner_env, None)?;
                let has_escape = self.escape_count > esc_before;

                let ret_ty = if tail.is_never {
                    Type::Nil
                } else if tail.ty == Type::Nil {
                    Type::Nil
                } else if let Type::Opt(out_inner) = tail.ty.clone() {
                    Type::opt(default_int_lit(*out_inner))
                } else {
                    return Err(self.bad(
                        &blk.location(),
                        format!(
                            "`and_then` block must return an optional type or `nil`, got `{}`",
                            tail.ty.rust_type()
                        ),
                    ));
                };
                let tail_clean = strip_single_outer_parens(&tail.code);
                let body = if lets.is_empty() {
                    format!("let {param} = __v.clone(); {tail_clean}")
                } else {
                    format!("let {param} = __v.clone(); {} {tail_clean}", lets.join(" "))
                };
                let code = if !has_escape {
                    format!("{r}.as_ref().and_then(|__v| {{ {body} }})")
                } else {
                    format!("match {r}.as_ref() {{ Some(__v) => {{ {body} }}, None => None }}")
                };
                Ok(LoweredExpr::new(code, ret_ty, true))
            }
            _ => {
                let mut err = self.bad_suggest(
                    &loc,
                    format!("unknown method `{name}` on optional `{}?`", inner.rust_type()),
                    name,
                    OPT_METHODS.iter().copied(),
                );
                let related = self.nil_origin_related(recv.source_var.as_deref());
                let safe_fix = call.call_operator_loc().and_then(|op_loc| {
                    (op_loc.as_slice() == b".").then(|| crate::diagnostic::Fix {
                        span: crate::prism_util::node_span(&self.index, self.config.source, &op_loc),
                        replacement: "&.".to_string(),
                        label: format!("use safe navigation `&.{name}`"),
                    })
                });
                if let Some(diag) = err.diagnostics.first_mut() {
                    if let Some(fix) = safe_fix {
                        diag.fixes.insert(0, fix);
                    }
                    diag.related.extend(related);
                }
                Err(err)
            }
        }
    }

    pub(super) fn lower_list_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        elem: Type,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        if let Some(res) = self.lower_ruby_list_method(call, name, &recv, &elem, args, env)? {
            return Ok(res);
        }
        if let Some(res) = self.lower_list_nicety(call, name, &recv, &elem, args, env)? {
            return Ok(res);
        }
        let r = recv.wrap();

        match name {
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
            "first" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{r}.first().cloned()"),
                    Type::opt(elem),
                    true,
                ))
            }
            "last" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{r}.last().cloned()"),
                    Type::opt(elem),
                    true,
                ))
            }
            "pop" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                self.note_place_mutation(&recv.code);
                Ok(LoweredExpr::new(format!("{r}.pop()"), Type::opt(elem), true))
            }
            "join" => {
                self.require_no_block(call, name)?;
                if elem != Type::string() {
                    return Err(self.bad(
                        &loc,
                        format!("`join` requires a list of strings, got list of `{}`", elem.rust_type()),
                    ));
                }
                let sep_code = if args.is_empty() {
                    "\"\"".to_string()
                } else if args.len() == 1 {
                    let sep = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                    self.expect_string(&args[0].location(), &sep.ty, "join")?;
                    sep.as_str_ref()
                } else {
                    return Err(self.bad(&loc, format!("method `join` expects 0 or 1 argument, got {}", args.len())));
                };
                Ok(LoweredExpr::new(
                    format!("{r}.join({sep_code})"),
                    Type::string(),
                    true,
                ))
            }
            "include?" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let item = self.lower_expr(&args[0], env, Some(&elem))?;
                let coerced = self.coerce_expr(&args[0].location(), item, &elem)?;
                Ok(LoweredExpr::new(
                    format!("{r}.contains(&({}))", coerced.code),
                    Type::bool(),
                    true,
                ))
            }
            "reverse" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{{ let mut __v = {r}.to_vec(); __v.reverse(); __v }}"),
                    Type::list(elem),
                    true,
                ))
            }
            "[]" | "at" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let idx = self.lower_expr(&args[0], env, Some(&Type::i64()))?;
                if !idx.ty.is_int() {
                    return Err(self.bad(
                        &args[0].location(),
                        format!("list index must be an integer, got `{}`", idx.ty.rust_type()),
                    ));
                }
                let idx_code = match idx.ty {
                    Type::IntLit => format!("{} as i64", idx.code),
                    _ => idx.code,
                };
                Ok(LoweredExpr::new(
                    format!("{r}.get(usize::try_from({idx_code}).unwrap_or(usize::MAX)).cloned()"),
                    Type::opt(elem),
                    true,
                ))
            }
            "concat" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let list_ty = Type::list(elem.clone());
                let other = self.lower_expr(&args[0], env, Some(&list_ty))?;
                let coerced = self.coerce_expr(&args[0].location(), other, &list_ty)?;
                Ok(LoweredExpr::new(
                    format!("{{ let mut __v = {r}.to_vec(); __v.extend(({}).iter().cloned()); __v }}", coerced.code),
                    list_ty,
                    true,
                ))
            }
            "append" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 1)?;
                let item = self.lower_expr(&args[0], env, Some(&elem))?;
                let coerced = self.coerce_expr(&args[0].location(), item, &elem)?;
                Ok(LoweredExpr::new(
                    format!("{{ let mut __v = {r}.to_vec(); __v.push({}); __v }}", owned_expr(&coerced)),
                    Type::list(elem),
                    true,
                ))
            }
            "sort" | "dedup" => {
                self.require_no_block(call, name)?;
                self.require_arity(&loc, name, args, 0)?;
                if elem != Type::string() && !elem.is_int() {
                    return Err(self.bad(
                        &loc,
                        format!("`{name}` requires a list of strings or integers, got list of `{}`", elem.rust_type()),
                    ));
                }
                Ok(LoweredExpr::new(
                    format!("{{ let mut __v = {r}.to_vec(); __v.{name}(); __v }}"),
                    Type::list(elem),
                    true,
                ))
            }
            "each" | "map" | "select" | "filter" | "reject" | "find" | "any?" | "all?" | "none?"
            | "one?" | "reduce" | "fold" | "count" | "to_a" => {
                self.lower_iter_pipeline(
                    IterRoot::List {
                        code: r,
                        elem,
                    },
                    Vec::new(),
                    call,
                    name,
                    env,
                )
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on list"),
                name,
                LIST_METHODS.iter().copied(),
            )),
        }
    }

    pub(crate) fn lower_range_expr(
        &mut self,
        range: &ruby_prism::RangeNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<RangeExpr, CompileError> {
        let Some(left_node) = range.left() else {
            return Err(self.bad(
                &range.location(),
                "beginless range is not supported; specify both start and end bounds",
            ));
        };
        let Some(right_node) = range.right() else {
            return Err(self.bad(
                &range.location(),
                "endless range is not supported; specify both start and end bounds",
            ));
        };
        let left = self.lower_expr(&left_node, env, Some(&Type::i64()))?;
        if !left.ty.is_int() {
            return Err(self.bad(
                &left_node.location(),
                format!("range start must be an integer, got `{}`", left.ty.rust_type()),
            ));
        }
        let right = self.lower_expr(&right_node, env, Some(&Type::i64()))?;
        if !right.ty.is_int() {
            return Err(self.bad(
                &right_node.location(),
                format!("range end must be an integer, got `{}`", right.ty.rust_type()),
            ));
        }
        let inclusive = range.operator_loc().as_slice() != b"...";
        Ok(RangeExpr {
            start_code: range_bound_i64(&left),
            end_code: range_bound_i64(&right),
            inclusive,
        })
    }

    pub(crate) fn lower_range_value(
        &mut self,
        range: &ruby_prism::RangeNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let r = self.lower_range_expr(range, env)?;
        Ok(LoweredExpr::new(
            format!("{}.collect::<Vec<i64>>()", r.iter_expr()),
            Type::list(Type::i64()),
            true,
        ))
    }
}

pub(crate) struct RangeExpr {
    pub start_code: String,
    pub end_code: String,
    pub inclusive: bool,
}

impl RangeExpr {
    fn op(&self) -> &'static str {
        if self.inclusive {
            "..="
        } else {
            ".."
        }
    }

    pub(super) fn iter_expr(&self) -> String {
        format!("({}{}{})", self.start_code, self.op(), self.end_code)
    }

    pub(super) fn for_expr(&self) -> String {
        format!("{}{}{}", self.start_code, self.op(), self.end_code)
    }
}

pub(super) fn unwrap_single_parens<'a>(mut node: ruby_prism::Node<'a>) -> ruby_prism::Node<'a> {
    while let Some(parens) = node.as_parentheses_node() {
        let Some(stmts) = parens.body().and_then(|b| b.as_statements_node()) else {
            break;
        };
        let mut iter = stmts.body().iter();
        let Some(first) = iter.next() else {
            break;
        };
        if iter.next().is_some() {
            break;
        }
        node = first;
    }
    node
}

fn range_bound_i64(expr: &LoweredExpr) -> String {
    match expr.ty {
        Type::IntLit => match expr.int_lit {
            Some(v) if v == i128::from(i64::MIN) => "i64::MIN".to_string(),
            Some(v) => format!("{v}_i64"),
            None => format!("({} as i64)", expr.code),
        },
        Type::Scalar(ScalarType::I32) => format!("{} as i64", expr.wrap()),
        _ => strip_single_outer_parens(&expr.code).to_string(),
    }
}
