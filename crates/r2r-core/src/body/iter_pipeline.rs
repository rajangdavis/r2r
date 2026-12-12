use crate::body::collections::{unwrap_single_parens, RangeExpr};
use crate::body::control::{negate_bool_expr, strip_single_outer_parens};
use crate::body::iter_emit::{emit_fused_loop_pipeline, emit_fused_pure_pipeline};
use crate::body::methods::format_block_parts;
use crate::body::{default_int_lit, BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::Type;
use std::collections::BTreeMap;

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(crate) fn try_lower_iter_pipeline(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        if let Some(res) = self.try_lower_pair_pipeline(call, name, env)? {
            return Ok(Some(res));
        }
        if !is_iter_pipeline_method(name) {
            return Ok(None);
        }

        // Peel off chained lazy transforms from outermost call inward.
        let mut inner_calls: Vec<(ruby_prism::CallNode<'a>, String)> = Vec::new();
        let mut cur_root = call.receiver().expect("receiver checked");
        loop {
            let unwrapped = unwrap_single_parens(cur_root);
            if let Some(prev_call) = unwrapped.as_call_node() {
                if let Some(prev_recv) = prev_call.receiver() {
                    let prev_name =
                        String::from_utf8_lossy(prev_call.name().as_slice()).into_owned();
                    let prev_has_args = prev_call
                        .arguments()
                        .is_some_and(|a| !a.arguments().is_empty());
                    if is_lazy_iter_method(&prev_name)
                        && !prev_has_args
                        && prev_call.block().is_some()
                    {
                        inner_calls.push((prev_call, prev_name));
                        cur_root = prev_recv;
                        continue;
                    }
                }
            }
            cur_root = unwrapped;
            break;
        }
        inner_calls.reverse();

        // Direct bounded range root: zero-allocation without intermediate Vec<i64>.
        if let Some(range) = cur_root.as_range_node() {
            let range_expr = self.lower_range_expr(&range, env)?;
            return self
                .lower_iter_pipeline(IterRoot::Range(range_expr), inner_calls, call, name, env)
                .map(Some);
        }

        // Lower root expression once.
        let root_expr = self.lower_expr(&cur_root, env, None)?;
        if let Type::List(elem) = root_expr.ty.clone() {
            return self
                .lower_iter_pipeline(
                    IterRoot::List {
                        code: root_expr.wrap(),
                        elem: *elem,
                    },
                    inner_calls,
                    call,
                    name,
                    env,
                )
                .map(Some);
        }

        // Non-list receiver (e.g. Option#map chained or domain extension): dispatch sequentially.
        let mut cur = root_expr;
        for (step_call, step_name) in inner_calls {
            cur = self.dispatch_non_list_call(&step_call, &step_name, cur, env)?;
        }
        cur = self.dispatch_non_list_call(call, name, cur, env)?;
        Ok(Some(cur))
    }

    fn dispatch_non_list_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let raw_args: Vec<_> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        if call.block().is_none() {
            if let Some(res) = self.try_ext_receiver_call(call, name, &recv, &raw_args, env)? {
                return Ok(res);
            }
        }
        self.lower_receiver_builtin(call, name, recv, &raw_args, env)
    }

    pub(super) fn lower_iter_pipeline(
        &mut self,
        mut root: IterRoot,
        lazy_calls: Vec<(ruby_prism::CallNode<'a>, String)>,
        outer_call: &ruby_prism::CallNode<'a>,
        outer_name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let mut cur_elem = root.elem_ty();
        let mut stages: Vec<LoweredLazyStage> = Vec::with_capacity(lazy_calls.len() + 1);
        let mut any_escape = false;

        for (step_call, step_name) in lazy_calls {
            let (stage, next_elem) = self.lower_lazy_stage(&step_call, &step_name, cur_elem, env)?;
            any_escape |= stage.has_escape;
            stages.push(stage);
            cur_elem = next_elem;
        }

        let outer_loc = outer_call.location();
        let outer_args: Vec<_> = outer_call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();

        // If outermost call is itself a lazy transform, append it and materialize with Collect.
        let terminal = if is_lazy_iter_method(outer_name) {
            let (stage, next_elem) = self.lower_lazy_stage(outer_call, outer_name, cur_elem, env)?;
            any_escape |= stage.has_escape;
            stages.push(stage);
            cur_elem = next_elem;
            IterTerminal::Collect(cur_elem.clone())
        } else {
            match outer_name {
                "to_a" => {
                    self.require_no_block(outer_call, "to_a")?;
                    self.require_arity(&outer_loc, "to_a", &outer_args, 0)?;
                    IterTerminal::Collect(cur_elem.clone())
                }
                "count" => {
                    self.require_arity(&outer_loc, "count", &outer_args, 0)?;
                    if let Some(blk_raw) = outer_call.block() {
                        let Some(blk) = blk_raw.as_block_node() else {
                            return Err(self.bad(&blk_raw.location(), "unsupported block argument on `count`"));
                        };
                        let (param, lets, tail_code, has_escape) =
                            self.lower_pred_block(&blk, "count", &cur_elem, env)?;
                        any_escape |= has_escape;
                        IterTerminal::CountPred {
                            param,
                            lets,
                            tail_code,
                        }
                    } else {
                        IterTerminal::CountAll
                    }
                }
                "none?" => {
                    self.require_arity(&outer_loc, "none?", &outer_args, 0)?;
                    if let Some(blk_raw) = outer_call.block() {
                        let Some(blk) = blk_raw.as_block_node() else {
                            return Err(self.bad(&blk_raw.location(), "unsupported block argument on `none?`"));
                        };
                        let (param, lets, tail_code, has_escape) = self.lower_pred_block(&blk, "none?", &cur_elem, env)?;
                        any_escape |= has_escape;
                        IterTerminal::NonePred { param, lets, tail_code }
                    } else {
                        IterTerminal::NoneNoBlock
                    }
                }
                "any?" | "all?" | "one?" | "find" => {
                    self.require_arity(&outer_loc, outer_name, &outer_args, 0)?;
                    let Some(blk) = outer_call.block().and_then(|b| b.as_block_node()) else {
                        return Err(self.bad(&outer_loc, format!("method `{outer_name}` requires a block")));
                    };
                    let (param, lets, tail_code, has_escape) =
                        self.lower_pred_block(&blk, outer_name, &cur_elem, env)?;
                    any_escape |= has_escape;
                    match outer_name {
                        "any?" => IterTerminal::Any {
                            param,
                            lets,
                            tail_code,
                        },
                        "all?" => IterTerminal::All { param, lets, tail_code },
                        "one?" => IterTerminal::OnePred { param, lets, tail_code },
                        "find" => IterTerminal::Find {
                            param,
                            lets,
                            tail_code,
                            elem_ty: cur_elem.clone(),
                        },
                        _ => unreachable!(),
                    }
                }
                "reduce" | "fold" => {
                    if outer_args.len() != 1 || outer_args[0].as_keyword_hash_node().is_some() {
                        return Err(self.bad(
                            &outer_loc,
                            format!(
                                "method `{outer_name}` expects 1 positional initial value argument, got {}",
                                outer_args.len()
                            ),
                        ));
                    }
                    let Some(blk) = outer_call.block().and_then(|b| b.as_block_node()) else {
                        return Err(self.bad(
                            &outer_loc,
                            format!("method `{outer_name}` requires a block `|acc, x|`"),
                        ));
                    };
                    let params = self.extract_block_params(&blk, outer_name, 2)?;
                    let (acc_param, item_param) = (params[0].clone(), params[1].clone());
                    let Some(body_stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
                        return Err(self.bad(&blk.location(), format!("empty `{outer_name}` block")));
                    };
                    let init_hint = if outer_args[0].as_array_node().is_some_and(|a| a.elements().is_empty()) {
                        self.infer_reduce_empty_array(&acc_param, &item_param, &cur_elem, &body_stmts, env)
                    } else { None };
                    let init_raw = self.lower_expr(&outer_args[0], env, init_hint.as_ref())?;
                    let acc_ty = default_int_lit(init_raw.ty.clone());
                    if matches!(acc_ty, Type::Nil | Type::Unit) {
                        return Err(self.bad(&outer_args[0].location(), format!("`{outer_name}` initial value must have a concrete type")));
                    }
                    let init_code = typed_if_int_lit(&init_raw);
                    let mut inner_env = env.clone();
                    inner_env.insert(acc_param.clone(), acc_ty.clone());
                    inner_env.insert(item_param.clone(), cur_elem.clone());
                    let esc_before = self.escape_count;
                    let (lets, tail) =
                        self.lower_stmts_in_scope(&body_stmts, &mut inner_env, Some(&acc_ty))?;
                    let has_escape = self.escape_count > esc_before;
                    any_escape |= has_escape;
                    let tail_code = if tail.is_never {
                        tail.code
                    } else {
                        let coerced = self.coerce_expr(&blk.location(), tail, &acc_ty)?;
                        coerced.code
                    };
                    IterTerminal::Reduce {
                        init_code,
                        acc_ty,
                        acc_param,
                        item_param,
                        lets,
                        tail_code,
                    }
                }
                "each" => {
                    self.require_arity(&outer_loc, "each", &outer_args, 0)?;
                    let Some(blk) = outer_call.block().and_then(|b| b.as_block_node()) else {
                        return Err(self.bad(&outer_loc, "method `each` requires a block"));
                    };
                    let param = self.extract_single_block_param(&blk, "each")?;
                    let Some(body_stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
                        return Err(self.bad(&blk.location(), "empty `each` block"));
                    };
                    let written = crate::body::ruby_ergonomics::scan_written_names(&body_stmts);
                    if let IterRoot::List { code, .. } = &mut root {
                        if let Some(base) = crate::body::ruby_ergonomics::first_ident(code) {
                            if written.contains(base) {
                                *code = format!("({code}).clone()");
                            }
                        }
                    }
                    let mut inner_env = env.clone();
                    inner_env.insert(param.clone(), cur_elem.clone());
                    self.loop_depth += 1;
                    let stmts_code = self.lower_void_block_stmts(&body_stmts, &mut inner_env);
                    self.loop_depth -= 1;
                    let stmts_code = stmts_code?;
                    IterTerminal::Each { param, stmts_code }
                }
                _ => unreachable!(),
            }
        };

        // Preserve single-stage `list.find { ... }` zero-alloc loop format for existing
        // snapshot & core test expectations while fusing all multi-stage & range pipelines.
        if let (
            IterRoot::List { code: ref recv_code, .. },
            true,
            IterTerminal::Find {
                ref param,
                ref lets,
                ref tail_code,
                ref elem_ty,
            },
        ) = (&root, stages.is_empty(), &terminal)
        {
            let pred = format_block_parts(lets, tail_code);
            return Ok(LoweredExpr::new(
                format!(
                    "{{ let mut __found = None; for __item in {recv_code}.iter() {{ let {param} = __item.clone(); if {pred} {{ __found = Some(__item.clone()); break; }} }} __found }}"
                ),
                Type::opt(elem_ty.clone()),
                true,
            ));
        }

        // Fast-path plain `list.count` with no stages/block -> O(1) `.len() as i64`.
        if let (IterRoot::List { code: ref recv_code, .. }, true, IterTerminal::CountAll) =
            (&root, stages.is_empty(), &terminal)
        {
            return Ok(LoweredExpr::new(format!("({recv_code}.len() as i64)"), Type::i64(), true));
        }
        if let (IterRoot::List { code: ref recv_code, .. }, true, IterTerminal::NoneNoBlock) =
            (&root, stages.is_empty(), &terminal)
        {
            return Ok(LoweredExpr::new(format!("{recv_code}.is_empty()"), Type::bool(), true));
        }

        if !any_escape {
            Ok(emit_fused_pure_pipeline(root, stages, terminal))
        } else {
            Ok(emit_fused_loop_pipeline(root, stages, terminal))
        }
    }

    fn lower_lazy_stage(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        elem: Type,
        env: &BTreeMap<String, Type>,
    ) -> Result<(LoweredLazyStage, Type), CompileError> {
        let loc = call.location();
        let args: Vec<_> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        self.require_arity(&loc, name, &args, 0)?;
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&loc, format!("method `{name}` requires a block")));
        };

        match name {
            "map" => {
                let param = self.extract_single_block_param(&blk, "map")?;
                let Some(body_stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
                    return Err(self.bad(&blk.location(), "empty `map` block"));
                };
                let mut inner_env = env.clone();
                inner_env.insert(param.clone(), elem);
                let esc_before = self.escape_count;
                let (lets, tail) = self.lower_stmts_in_scope(&body_stmts, &mut inner_env, None)?;
                let has_escape = self.escape_count > esc_before;
                if !tail.is_never && tail.ty == Type::Unit {
                    return Err(self.bad(
                        &blk.location(),
                        "`map` block must return a value, got `()`",
                    ));
                }
                if !tail.is_never && tail.ty == Type::Nil {
                    return Err(self.bad(
                        &blk.location(),
                        "`map` block cannot return bare `nil` without a concrete optional type",
                    ));
                }
                let next_elem = default_int_lit(tail.ty.clone());
                let tail_code = typed_if_int_lit(&tail);
                Ok((
                    LoweredLazyStage {
                        kind: LazyStageKind::Map,
                        param,
                        lets,
                        tail_code,
                        has_escape,
                    },
                    next_elem,
                ))
            }
            "select" | "filter" | "reject" => {
                let (param, lets, tail_code, has_escape) =
                    self.lower_pred_block(&blk, name, &elem, env)?;
                let kind = if name == "reject" {
                    LazyStageKind::Reject
                } else {
                    LazyStageKind::Filter
                };
                Ok((
                    LoweredLazyStage {
                        kind,
                        param,
                        lets,
                        tail_code,
                        has_escape,
                    },
                    elem,
                ))
            }
            _ => unreachable!(),
        }
    }

    fn lower_pred_block(
        &mut self,
        block: &ruby_prism::BlockNode<'a>,
        name: &str,
        elem: &Type,
        env: &BTreeMap<String, Type>,
    ) -> Result<(String, Vec<String>, String, bool), CompileError> {
        let param = self.extract_single_block_param(block, name)?;
        let Some(body_stmts) = block.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.bad(&block.location(), format!("empty `{name}` block")));
        };
        let mut inner_env = env.clone();
        inner_env.insert(param.clone(), elem.clone());
        let esc_before = self.escape_count;
        let (lets, tail) =
            self.lower_stmts_in_scope(&body_stmts, &mut inner_env, Some(&Type::bool()))?;
        let has_escape = self.escape_count > esc_before;
        if !tail.is_never && tail.ty != Type::bool() {
            return Err(self.bad(
                &block.location(),
                format!("`{name}` block must return bool, got `{}`", tail.ty.rust_type()),
            ));
        }
        Ok((param, lets, tail.code, has_escape))
    }
}

pub(super) enum IterRoot {
    Range(RangeExpr),
    List { code: String, elem: Type },
}

impl IterRoot {
    pub(super) fn elem_ty(&self) -> Type {
        match self {
            IterRoot::Range(_) => Type::i64(),
            IterRoot::List { elem, .. } => elem.clone(),
        }
    }

    pub(super) fn iter_expr(&self) -> String {
        match self {
            IterRoot::Range(r) => r.iter_expr(),
            IterRoot::List { code, .. } => format!("{code}.iter().cloned()"),
        }
    }

    pub(super) fn for_expr(&self) -> String {
        match self {
            IterRoot::Range(r) => r.for_expr(),
            IterRoot::List { code, .. } => format!("{code}.iter().cloned()"),
        }
    }
}

pub(super) enum LazyStageKind {
    Map,
    Filter,
    Reject,
}

pub(super) struct LoweredLazyStage {
    pub(super) kind: LazyStageKind,
    pub(super) param: String,
    pub(super) lets: Vec<String>,
    pub(super) tail_code: String,
    pub(super) has_escape: bool,
}

pub(super) enum IterTerminal {
    Collect(Type),
    Any {
        param: String,
        lets: Vec<String>,
        tail_code: String,
    },
    All { param: String, lets: Vec<String>, tail_code: String },
    NoneNoBlock,
    NonePred { param: String, lets: Vec<String>, tail_code: String },
    OnePred { param: String, lets: Vec<String>, tail_code: String },
    Find {
        param: String,
        lets: Vec<String>,
        tail_code: String,
        elem_ty: Type,
    },
    Reduce {
        init_code: String,
        acc_ty: Type,
        acc_param: String,
        item_param: String,
        lets: Vec<String>,
        tail_code: String,
    },
    CountAll,
    CountPred {
        param: String,
        lets: Vec<String>,
        tail_code: String,
    },
    Each {
        param: String,
        stmts_code: String,
    },
}

fn is_lazy_iter_method(name: &str) -> bool {
    matches!(name, "map" | "select" | "filter" | "reject")
}

fn is_iter_pipeline_method(name: &str) -> bool {
    matches!(
        name,
        "map"
            | "select"
            | "filter"
            | "reject"
            | "any?" | "all?" | "none?" | "one?" | "find"
            | "reduce"
            | "fold"
            | "count"
            | "each"
            | "to_a"
    )
}

pub(super) fn typed_if_int_lit(expr: &LoweredExpr) -> String {
    if expr.ty == Type::IntLit {
        match expr.int_lit {
            Some(v) if v == i128::from(i64::MIN) => "i64::MIN".to_string(),
            Some(v) if v < 0 => format!("({v}_i64)"),
            Some(v) => format!("{v}_i64"),
            None => format!("({} as i64)", expr.code),
        }
    } else {
        expr.code.clone()
    }
}

pub(super) fn format_negated_block(lets: &[String], tail_code: &str) -> String {
    if lets.is_empty() {
        negate_bool_expr(tail_code)
    } else {
        format!("!{{ {} {tail_code} }}", lets.join(" "))
    }
}

pub(super) fn format_cond_for_if(lets: &[String], tail_code: &str) -> String {
    if lets.is_empty() {
        strip_single_outer_parens(tail_code).to_string()
    } else {
        format!("{{ {} {tail_code} }}", lets.join(" "))
    }
}
