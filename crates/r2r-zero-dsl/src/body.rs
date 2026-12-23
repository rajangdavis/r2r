use crate::ir::{ZeroCoreIr, ZeroType};
use crate::secret_check::{check_secret_cond, type_bytes_info, BodyEnv, VarInfo};
use r2r_core::prism_util::node_span;
use r2r_core::r2r_zero::EffectMask;
use r2r_core::{CompileError, Diagnostic, LineIndex};
use std::collections::BTreeSet;

pub(crate) use r2r_core::emit_util::strip_outer_parens;

pub(crate) const BINARY_OPS: &[&str] = &[
    "+", "-", "*", "/", "%", "==", "!=", "<", "<=", ">", ">=", "&", "|", "^", "<<", ">>",
];

/// Parse a Ruby integer literal (including `_`, `0x`, `0b`, `0o`, and unary `-`/`+`) into `i128`.
pub fn parse_i128_node(node: &ruby_prism::Node<'_>) -> Option<i128> {
    if let Some(int_node) = node.as_integer_node() {
        let raw = std::str::from_utf8(int_node.location().as_slice()).ok()?;
        return parse_ruby_int_i128(raw);
    }
    if let Some(call) = node.as_call_node() {
        if call.arguments().is_none() && call.block().is_none() {
            let name = call.name().as_slice();
            if let Some(recv) = call.receiver() {
                if name == b"-@" {
                    return parse_i128_node(&recv)?.checked_neg();
                } else if name == b"+@" {
                    return parse_i128_node(&recv);
                }
            }
        }
    }
    None
}

fn parse_ruby_int_i128(raw: &str) -> Option<i128> {
    let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
    let (neg, rest) = if let Some(r) = cleaned.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = cleaned.strip_prefix('+') {
        (false, r)
    } else {
        (false, cleaned.as_str())
    };
    let (radix, digits) = if let Some(r) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        (16, r)
    } else if let Some(r) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B")) {
        (2, r)
    } else if let Some(r) = rest.strip_prefix("0o").or_else(|| rest.strip_prefix("0O")) {
        (8, r)
    } else if let Some(r) = rest.strip_prefix("0d").or_else(|| rest.strip_prefix("0D")) {
        (10, r)
    } else if rest.len() > 1 && rest.starts_with('0') {
        (8, &rest[1..])
    } else {
        (10, rest)
    };
    if digits.is_empty() {
        return None;
    }
    let mag = u128::from_str_radix(digits, radix).ok()?;
    let val = i128::try_from(mag).ok()?;
    if neg { val.checked_neg() } else { Some(val) }
}

/// Parse a Ruby floating-point literal (including `_ ` and unary `-`/`+`) into `f64`.
pub fn parse_f64_node(node: &ruby_prism::Node<'_>) -> Option<f64> {
    if let Some(fnode) = node.as_float_node() {
        let raw = std::str::from_utf8(fnode.location().as_slice()).ok()?;
        let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
        return cleaned.parse::<f64>().ok();
    }
    if let Some(call) = node.as_call_node() {
        if call.arguments().is_none() && call.block().is_none() {
            let name = call.name().as_slice();
            if let Some(recv) = call.receiver() {
                if name == b"-@" {
                    return parse_f64_node(&recv).map(|v| -v);
                } else if name == b"+@" {
                    return parse_f64_node(&recv);
                }
            }
        }
    }
    None
}

/// Extract plain required block parameter names (`do |a, b|`) from a Prism `BlockNode`.
pub fn extract_block_param_names(
    path: &str,
    source: &str,
    index: &LineIndex,
    block: &ruby_prism::BlockNode<'_>,
) -> Result<Vec<String>, CompileError> {
    let Some(params_node) = block.parameters() else {
        return Ok(Vec::new());
    };
    let Some(bp) = params_node.as_block_parameters_node() else {
        return Err(body_err(path, source, index, &params_node.location(), "unsupported block parameter syntax"));
    };
    let Some(plist) = bp.parameters() else {
        return Ok(Vec::new());
    };
    if !plist.optionals().is_empty()
        || plist.rest().is_some()
        || !plist.posts().is_empty()
        || !plist.keywords().is_empty()
        || plist.keyword_rest().is_some()
        || plist.block().is_some()
    {
        return Err(body_err(
            path,
            source,
            index,
            &plist.location(),
            "only plain required block parameters are supported in Zero-Core bodies",
        ));
    }
    let mut out = Vec::new();
    for p in plist.requireds().iter() {
        let Some(req) = p.as_required_parameter_node() else {
            return Err(body_err(path, source, index, &p.location(), "unsupported block parameter"));
        };
        out.push(String::from_utf8_lossy(req.name().as_slice()).into_owned());
    }
    Ok(out)
}

/// Configuration for lowering one `invariant`, `step`, `fn`, or `law` body.
pub struct ZeroBodyCtx<'a> {
    pub path: &'a str,
    pub source: &'a str,
    pub index: &'a LineIndex,
    pub ir: &'a ZeroCoreIr,
    /// Optional `(dsl_param_name, state_name, allow_mutation)` mapped to Rust `self`.
    pub state_self: Option<(String, String, bool)>,
    /// Named parameters in scope: `(param_name, ZeroType)`.
    pub params: Vec<(String, ZeroType)>,
    /// Whether this body is an `invariant` (disallows state mutation and step calls).
    pub is_invariant: bool,
    /// Optional block label for early `return` lowering (`break 'label ...`) so post-checks run.
    pub return_label: Option<&'static str>,
}

pub(crate) struct LoweredBlock {
    pub(crate) code: String,
    pub(crate) uses_math: bool,
    pub(crate) uses_crypto: bool,
    pub(crate) uses_secret: bool,
    pub(crate) effect_mask: u16,
    pub(crate) callees: Vec<String>,
}

/// Lower a Ruby Prism `BlockNode` into deterministic, zero-alloc Rust code.
pub fn lower_block(
    ctx: &ZeroBodyCtx<'_>,
    block: &ruby_prism::BlockNode<'_>,
) -> Result<String, CompileError> {
    lower_block_ex(ctx, block).map(|b| b.code)
}

/// Lower a Ruby Prism `BlockNode`, returning lowered code plus detected flags/effects.
pub(crate) fn lower_block_ex(
    ctx: &ZeroBodyCtx<'_>,
    block: &ruby_prism::BlockNode<'_>,
) -> Result<LoweredBlock, CompileError> {
    let Some(body) = block.body() else {
        return Err(body_err(ctx.path, ctx.source, ctx.index, &block.location(), "empty body block"));
    };
    let Some(stmts) = body.as_statements_node() else {
        return Err(body_err(ctx.path, ctx.source, ctx.index, &body.location(), "expected statements in body"));
    };

    let step_names: BTreeSet<&str> = ctx.ir.steps.iter().map(|s| s.name.as_str()).collect();
    let mut mutated = BTreeSet::new();
    let mut seen_locals = BTreeSet::new();
    scan_mutated_stmts(&stmts, &step_names, &mut seen_locals, &mut mutated);

    let mut env = BodyEnv::new();
    let mut init_secret = false;
    let mut init_mask = 0u16;
    for (pname, pty) in &ctx.params {
        let state_ty = match pty {
            ZeroType::Named(n) if ctx.ir.states.iter().any(|s| s.name == *n) => Some(n.clone()),
            _ => None,
        };
        let (is_secret, bytes_len) = type_bytes_info(pty);
        if is_secret {
            init_secret = true;
            init_mask |= EffectMask::SECRET.bits();
        }
        env.insert(pname.clone(), VarInfo { state_ty, is_secret, bytes_len });
    }
    if let Some((ref self_name, ref state_name, _)) = ctx.state_self {
        env.insert(self_name.clone(), VarInfo { state_ty: Some(state_name.clone()), is_secret: false, bytes_len: None });
    }

    let mut lowerer = Lowerer {
        ctx,
        mutated,
        declared_locals: BTreeSet::new(),
        uses_math: false,
        uses_crypto: init_secret,
        uses_secret: init_secret,
        effect_mask: init_mask,
        callees: Vec::new(),
    };
    let code = lowerer.lower_stmts_value(&stmts, &mut env)?;
    Ok(LoweredBlock {
        code,
        uses_math: lowerer.uses_math,
        uses_crypto: lowerer.uses_crypto,
        uses_secret: lowerer.uses_secret,
        effect_mask: lowerer.effect_mask,
        callees: lowerer.callees,
    })
}

fn scan_mutated_stmts(
    stmts: &ruby_prism::StatementsNode<'_>,
    step_names: &BTreeSet<&str>,
    seen_locals: &mut BTreeSet<String>,
    mutated: &mut BTreeSet<String>,
) {
    for node in stmts.body().iter() {
        scan_mutated_node(&node, step_names, seen_locals, mutated);
    }
}

fn scan_mutated_node(
    node: &ruby_prism::Node<'_>,
    step_names: &BTreeSet<&str>,
    seen_locals: &mut BTreeSet<String>,
    mutated: &mut BTreeSet<String>,
) {
    if let Some(assign) = node.as_local_variable_write_node() {
        let name = String::from_utf8_lossy(assign.name().as_slice()).into_owned();
        if !seen_locals.insert(name.clone()) {
            mutated.insert(name);
        }
        scan_mutated_node(&assign.value(), step_names, seen_locals, mutated);
        return;
    }
    if let Some(op_write) = node.as_local_variable_operator_write_node() {
        let name = String::from_utf8_lossy(op_write.name().as_slice()).into_owned();
        mutated.insert(name);
        scan_mutated_node(&op_write.value(), step_names, seen_locals, mutated);
        return;
    }
    if let Some(call) = node.as_call_node() {
        let mname = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if let Some(recv) = call.receiver() {
            if let Some(lvar) = recv.as_local_variable_read_node() {
                let vname = String::from_utf8_lossy(lvar.name().as_slice()).into_owned();
                if (mname.ends_with('=') && !matches!(mname.as_str(), "==" | "!=" | "<=" | ">=")) || step_names.contains(mname.as_str()) {
                    mutated.insert(vname);
                }
            }
            scan_mutated_node(&recv, step_names, seen_locals, mutated);
        }
        if let Some(args) = call.arguments() {
            for arg in args.arguments().iter() {
                scan_mutated_node(&arg, step_names, seen_locals, mutated);
            }
        }
        if let Some(blk) = call.block().and_then(|b| b.as_block_node()) {
            if let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) {
                let mut blk_seen = seen_locals.clone();
                scan_mutated_stmts(&stmts, step_names, &mut blk_seen, mutated);
            }
        }
        return;
    }
    if let Some(if_node) = node.as_if_node() {
        scan_mutated_node(&if_node.predicate(), step_names, seen_locals, mutated);
        let saved = seen_locals.clone();
        if let Some(s) = if_node.statements() {
            let mut then_seen = saved.clone();
            scan_mutated_stmts(&s, step_names, &mut then_seen, mutated);
        }
        if let Some(sub) = if_node.subsequent() {
            let mut else_seen = saved;
            if let Some(else_node) = sub.as_else_node() {
                if let Some(s) = else_node.statements() {
                    scan_mutated_stmts(&s, step_names, &mut else_seen, mutated);
                }
            } else {
                scan_mutated_node(&sub, step_names, &mut else_seen, mutated);
            }
        }
        return;
    }
    if let Some(unless_node) = node.as_unless_node() {
        scan_mutated_node(&unless_node.predicate(), step_names, seen_locals, mutated);
        let saved = seen_locals.clone();
        if let Some(s) = unless_node.statements() {
            let mut then_seen = saved.clone();
            scan_mutated_stmts(&s, step_names, &mut then_seen, mutated);
        }
        if let Some(ec) = unless_node.else_clause() {
            let mut else_seen = saved;
            if let Some(s) = ec.statements() {
                scan_mutated_stmts(&s, step_names, &mut else_seen, mutated);
            }
        }
    }
    if let Some(case_node) = node.as_case_node() {
        if let Some(pred) = case_node.predicate() {
            scan_mutated_node(&pred, step_names, seen_locals, mutated);
        }
        let saved = seen_locals.clone();
        for cond in case_node.conditions().iter() {
            let Some(when_node) = cond.as_when_node() else { continue };
            let mut arm_seen = saved.clone();
            if let Some(s) = when_node.statements() {
                scan_mutated_stmts(&s, step_names, &mut arm_seen, mutated);
            }
        }
        if let Some(ec) = case_node.else_clause() {
            let mut else_seen = saved;
            if let Some(s) = ec.statements() {
                scan_mutated_stmts(&s, step_names, &mut else_seen, mutated);
            }
        }
    }
}

pub(crate) struct Lowerer<'a> {
    pub(crate) ctx: &'a ZeroBodyCtx<'a>,
    pub(crate) mutated: BTreeSet<String>,
    pub(crate) declared_locals: BTreeSet<String>,
    pub(crate) uses_math: bool,
    pub(crate) uses_crypto: bool,
    pub(crate) uses_secret: bool,
    pub(crate) effect_mask: u16,
    pub(crate) callees: Vec<String>,
}

impl<'a> Lowerer<'a> {
    pub(crate) fn err(&self, loc: &ruby_prism::Location<'_>, msg: impl Into<String>) -> CompileError {
        body_err(self.ctx.path, self.ctx.source, self.ctx.index, loc, msg)
    }

    pub(crate) fn lower_stmts_value(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'_>,
        env: &mut BodyEnv,
    ) -> Result<String, CompileError> {
        self.lower_stmts_value_meta(stmts, env).map(|(c, _, _)| c)
    }

    pub(crate) fn lower_stmts_value_meta(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'_>,
        env: &mut BodyEnv,
    ) -> Result<(String, bool, Option<usize>), CompileError> {
        let nodes: Vec<_> = stmts.body().iter().collect();
        if nodes.is_empty() {
            return Err(self.err(&stmts.location(), "empty body"));
        }
        let mut lines = Vec::new();
        for node in &nodes[..nodes.len() - 1] {
            lines.push(self.lower_stmt(node, env)?);
        }
        let last = &nodes[nodes.len() - 1];
        if last.as_local_variable_write_node().is_some()
            || last.as_local_variable_operator_write_node().is_some()
            || is_field_setter_call(last)
        {
            lines.push(self.lower_stmt(last, env)?);
            return Ok((lines.join("\n"), false, None));
        }
        let tail = self.lower_expr(last, env)?;
        let tail_clean = strip_outer_parens(&tail.code).to_string();
        let code = if lines.is_empty() {
            tail_clean
        } else {
            lines.push(tail_clean);
            lines.join("\n")
        };
        Ok((code, tail.is_secret, tail.bytes_len))
    }

    fn lower_stmt(
        &mut self,
        node: &ruby_prism::Node<'_>,
        env: &mut BodyEnv,
    ) -> Result<String, CompileError> {
        if let Some(assign) = node.as_local_variable_write_node() {
            let name = String::from_utf8_lossy(assign.name().as_slice()).into_owned();
            let val = self.lower_expr(&assign.value(), env)?;
            if val.is_secret {
                self.uses_secret = true;
                self.uses_crypto = true;
                self.effect_mask |= EffectMask::SECRET.bits();
            }
            env.insert(name.clone(), VarInfo { state_ty: val.state_ty, is_secret: val.is_secret, bytes_len: val.bytes_len });
            if self.declared_locals.contains(&name) {
                return Ok(format!("{name} = {};", strip_outer_parens(&val.code)));
            }
            self.declared_locals.insert(name.clone());
            return if self.mutated.contains(&name) {
                Ok(format!("let mut {name} = {};", strip_outer_parens(&val.code)))
            } else {
                Ok(format!("let {name} = {};", strip_outer_parens(&val.code)))
            };
        }

        if let Some(op_write) = node.as_local_variable_operator_write_node() {
            let name = String::from_utf8_lossy(op_write.name().as_slice()).into_owned();
            if !env.contains_key(&name) {
                return Err(self.err(&op_write.location(), format!("unknown local variable `{name}`")));
            }
            let op = String::from_utf8_lossy(op_write.binary_operator().as_slice()).into_owned();
            if !BINARY_OPS.contains(&op.as_str()) {
                return Err(self.err(&op_write.location(), format!("unsupported compound operator `{op}=`")));
            }
            let val = self.lower_expr(&op_write.value(), env)?;
            if self.declared_locals.contains(&name) && self.mutated.contains(&name) {
                return Ok(format!("{name} = ({name} {op} {});", val.wrap()));
            }
            self.declared_locals.insert(name.clone());
            return if self.mutated.contains(&name) {
                Ok(format!("let mut {name} = ({name} {op} {});", val.wrap()))
            } else {
                Ok(format!("let {name} = ({name} {op} {});", val.wrap()))
            };
        }

        if let Some(ret) = node.as_return_node() {
            if self.ctx.is_invariant {
                return Err(self.err(&ret.location(), "`return` is forbidden inside a pure `invariant`"));
            }
            let args: Vec<_> = ret.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
            if args.is_empty() {
                return Ok(match self.ctx.return_label {
                    Some(lbl) => format!("break {lbl};"),
                    None => "return;".to_string(),
                });
            }
            if args.len() != 1 {
                return Err(self.err(&ret.location(), "`return` expects at most 1 value"));
            }
            let val = self.lower_expr(&args[0], env)?;
            let clean = strip_outer_parens(&val.code);
            return Ok(match self.ctx.return_label {
                Some(lbl) => format!("break {lbl} {clean};"),
                None => format!("return {clean};"),
            });
        }

        if let Some(if_node) = node.as_if_node() {
            if if_node.subsequent().is_none() {
                let pred = self.lower_expr(&if_node.predicate(), env)?;
                check_secret_cond(self.ctx, &if_node.predicate().location(), pred.is_secret, "if")?;
                let Some(stmts) = if_node.statements() else {
                    return Err(self.err(&if_node.location(), "empty `if` body"));
                };
                let mut inner = env.clone();
                let saved_locals = self.declared_locals.clone();
                let mut body_lines = Vec::new();
                for s in stmts.body().iter() {
                    body_lines.push(self.lower_stmt(&s, &mut inner)?);
                }
                self.declared_locals = saved_locals;
                return Ok(format!("if {} {{ {} }}", strip_outer_parens(&pred.code), body_lines.join(" ")));
            }
        }

        if let Some(unless_node) = node.as_unless_node() {
            if unless_node.else_clause().is_none() {
                let pred = self.lower_expr(&unless_node.predicate(), env)?;
                check_secret_cond(self.ctx, &unless_node.predicate().location(), pred.is_secret, "unless")?;
                let Some(stmts) = unless_node.statements() else {
                    return Err(self.err(&unless_node.location(), "empty `unless` body"));
                };
                let mut inner = env.clone();
                let saved_locals = self.declared_locals.clone();
                let mut body_lines = Vec::new();
                for s in stmts.body().iter() {
                    body_lines.push(self.lower_stmt(&s, &mut inner)?);
                }
                self.declared_locals = saved_locals;
                return Ok(format!("if !({}) {{ {} }}", pred.code, body_lines.join(" ")));
            }
        }

        if let Some(call) = node.as_call_node() {
            let mname = String::from_utf8_lossy(call.name().as_slice()).into_owned();
            if mname == "[]=" {
                return self.lower_index_write(&call, env);
            }
            if let Some(field_name) = mname.strip_suffix('=') {
                if !matches!(mname.as_str(), "==" | "!=" | "<=" | ">=") {
                    return self.lower_field_write(&call, field_name, env);
                }
            }
        }

        let expr = self.lower_expr(node, env)?;
        Ok(format!("{};", expr.code))
    }

    fn lower_field_write(
        &mut self,
        call: &ruby_prism::CallNode<'_>,
        field_name: &str,
        env: &BodyEnv,
    ) -> Result<String, CompileError> {
        if self.ctx.is_invariant {
            return Err(self.err(&call.location(), "cannot mutate state fields inside a pure `invariant`"));
        }
        let Some(recv_node) = call.receiver() else {
            return Err(self.err(&call.location(), "field assignment requires a state receiver"));
        };
        let recv = self.lower_expr(&recv_node, env)?;
        let Some(ref state_name) = recv.state_ty else {
            return Err(self.err(&call.location(), format!("cannot assign field `{field_name}` on non-state receiver `{}`", recv.code)));
        };
        let Some(st) = self.ctx.ir.states.iter().find(|s| s.name == *state_name) else {
            return Err(self.err(&call.location(), format!("unknown state `{state_name}`")));
        };
        let Some(field) = st.fields.iter().find(|f| f.name == field_name) else {
            return Err(self.err(&call.location(), format!("unknown field `{field_name}` on state `{state_name}`")));
        };
        if field.ty.is_secret() {
            self.uses_secret = true;
            self.uses_crypto = true;
            self.effect_mask |= EffectMask::SECRET.bits();
        }
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if args.len() != 1 {
            return Err(self.err(&call.location(), "field assignment expects 1 value"));
        }
        let rhs = self.lower_expr(&args[0], env)?;
        Ok(format!("{}.{field_name} = {};", recv.code, strip_outer_parens(&rhs.code)))
    }

    fn lower_index_write(
        &mut self,
        call: &ruby_prism::CallNode<'_>,
        env: &BodyEnv,
    ) -> Result<String, CompileError> {
        if self.ctx.is_invariant {
            return Err(self.err(&call.location(), "cannot mutate array elements inside a pure `invariant`"));
        }
        let Some(recv_node) = call.receiver() else {
            return Err(self.err(&call.location(), "index assignment requires an array receiver"));
        };
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if args.len() != 2 {
            return Err(self.err(&call.location(), "index assignment expects an index and a value"));
        }
        let recv = self.lower_expr(&recv_node, env)?;
        let idx = self.lower_expr(&args[0], env)?;
        let rhs = self.lower_expr(&args[1], env)?;
        Ok(format!(
            "{}[{}] = {};",
            recv.wrap(),
            crate::body_ext::format_cast_code(&idx, "usize"),
            strip_outer_parens(&rhs.code)
        ))
    }
}

fn is_field_setter_call(node: &ruby_prism::Node<'_>) -> bool {
    let Some(call) = node.as_call_node() else { return false };
    let name = String::from_utf8_lossy(call.name().as_slice());
    name.ends_with('=') && !matches!(name.as_ref(), "==" | "!=" | "<=" | ">=")
}

pub(crate) fn body_err(
    path: &str,
    source: &str,
    index: &LineIndex,
    loc: &ruby_prism::Location<'_>,
    msg: impl Into<String>,
) -> CompileError {
    body_err_code(path, source, index, loc, "E-ZERO-BODY", msg)
}

pub(crate) fn body_err_code(
    path: &str,
    source: &str,
    index: &LineIndex,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    let span = node_span(index, source, loc);
    CompileError::from_diagnostic(Diagnostic::at(path, span, code, msg))
}

