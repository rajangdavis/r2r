use crate::body::{
    body_err_code, parse_f64_node, parse_i128_node, strip_outer_parens, Lowerer, BINARY_OPS,
};
use crate::body_ext::{format_cast_code, BITFLAGS_BINARY_METHODS, CAST_METHODS};
use crate::ir::{to_pascal_case, ZeroType};
use r2r_core::prism_util::as_bool;
use r2r_core::CompileError;
use std::collections::BTreeMap;

const BINARY_ARITH_INT_METHODS: &[&str] = &[
    "saturating_add",
    "saturating_sub",
    "saturating_mul",
    "saturating_div",
    "wrapping_add",
    "wrapping_sub",
    "wrapping_mul",
    "min",
    "max",
];

const CHECKED_INT_METHODS: &[&str] = &[
    "checked_add",
    "checked_sub",
    "checked_mul",
    "checked_div",
];

const UNARY_INT_METHODS: &[&str] = &[
    "abs",
    "wrapping_neg",
    "count_ones",
    "leading_zeros",
    "trailing_zeros",
];

#[derive(Debug, Clone)]
pub(crate) struct ExprOut {
    pub(crate) code: String,
    pub(crate) state_ty: Option<String>,
    pub(crate) is_option: bool,
    pub(crate) atomic: bool,
}

impl ExprOut {
    pub(crate) fn plain(code: String, atomic: bool) -> Self {
        Self { code, state_ty: None, is_option: false, atomic }
    }

    pub(crate) fn state(code: String, state_name: String, atomic: bool) -> Self {
        Self { code, state_ty: Some(state_name), is_option: false, atomic }
    }

    pub(crate) fn option(code: String) -> Self {
        Self { code, state_ty: None, is_option: true, atomic: true }
    }

    pub(crate) fn wrap(&self) -> String {
        if self.atomic { self.code.clone() } else { format!("({})", self.code) }
    }
}

impl<'a> Lowerer<'a> {
    pub(crate) fn lower_expr(
        &mut self,
        node: &ruby_prism::Node<'_>,
        env: &BTreeMap<String, Option<String>>,
    ) -> Result<ExprOut, CompileError> {
        if let Some(n) = parse_i128_node(node) {
            let code = if n < 0 { format!("({n})") } else { n.to_string() };
            return Ok(ExprOut::plain(code, true));
        }
        if let Some(v) = parse_f64_node(node) {
            if !self.ctx.ir.allow_float {
                return Err(body_err_code(
                    self.ctx.path,
                    self.ctx.source,
                    self.ctx.index,
                    &node.location(),
                    "E-ZERO-NO-FLOAT",
                    "floating-point literals are forbidden in Zero-Core bodies",
                ));
            }
            if !v.is_finite() {
                return Err(body_err_code(
                    self.ctx.path,
                    self.ctx.source,
                    self.ctx.index,
                    &node.location(),
                    "E-ZERO-BAD-BOUNDS",
                    "non-finite floating-point literal is forbidden",
                ));
            }
            let mut s = format!("{v}");
            if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                s.push_str(".0");
            }
            let code = if s.starts_with('-') { format!("({s})") } else { s };
            return Ok(ExprOut::plain(code, true));
        }
        if let Some(b) = as_bool(node) {
            return Ok(ExprOut::plain(b.to_string(), true));
        }
        if let Some(arr) = node.as_array_node() {
            let elems: Vec<_> = arr.elements().iter().collect();
            if elems.is_empty() {
                return Err(self.err(&arr.location(), "empty array literal is forbidden in Zero-Core bodies"));
            }
            if elems.len() > 4096 {
                return Err(body_err_code(
                    self.ctx.path,
                    self.ctx.source,
                    self.ctx.index,
                    &arr.location(),
                    "E-ZERO-BAD-BOUNDS",
                    "fixed array literal exceeds maximum length of 4096",
                ));
            }
            let mut lowered = Vec::with_capacity(elems.len());
            for e in &elems {
                let out = self.lower_expr(e, env)?;
                lowered.push(strip_outer_parens(&out.code).to_string());
            }
            return Ok(ExprOut::plain(format!("[{}]", lowered.join(", ")), true));
        }
        if node.as_string_node().is_some() || node.as_interpolated_string_node().is_some() {
            return Err(self.err(&node.location(), "string literals are forbidden in Zero-Core bodies"));
        }
        if let Some(lvar) = node.as_local_variable_read_node() {
            let name = String::from_utf8_lossy(lvar.name().as_slice()).into_owned();
            return self.resolve_var(&lvar.location(), &name, env);
        }
        if let Some(cr) = node.as_constant_read_node() {
            let name = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
            if self.ctx.ir.consts.iter().any(|c| c.name == name) {
                return Ok(ExprOut::plain(name, true));
            }
            return Err(self.err(&cr.location(), format!("unknown constant `{name}`")));
        }
        if let Some(cp) = node.as_constant_path_node() {
            return self.lower_const_path(&cp);
        }
        if let Some(parens) = node.as_parentheses_node() {
            let Some(stmts) = parens.body().and_then(|b| b.as_statements_node()) else {
                return Err(self.err(&parens.location(), "empty or unsupported parentheses"));
            };
            let items: Vec<_> = stmts.body().iter().collect();
            if items.len() != 1 {
                return Err(self.err(&parens.location(), "parentheses must contain a single expression"));
            }
            let inner = self.lower_expr(&items[0], env)?;
            return Ok(ExprOut {
                code: format!("({})", inner.code),
                state_ty: inner.state_ty,
                is_option: inner.is_option,
                atomic: true,
            });
        }
        if let Some(and_node) = node.as_and_node() {
            let l = self.lower_expr(&and_node.left(), env)?;
            let r = self.lower_expr(&and_node.right(), env)?;
            return Ok(ExprOut::plain(format!("({} && {})", l.wrap(), r.wrap()), true));
        }
        if let Some(or_node) = node.as_or_node() {
            let l = self.lower_expr(&or_node.left(), env)?;
            let r = self.lower_expr(&or_node.right(), env)?;
            return Ok(ExprOut::plain(format!("({} || {})", l.wrap(), r.wrap()), true));
        }
        if let Some(if_node) = node.as_if_node() {
            return self.lower_if_expr(&if_node, env);
        }
        if let Some(unless_node) = node.as_unless_node() {
            return self.lower_unless_expr(&unless_node, env);
        }
        if let Some(case_node) = node.as_case_node() {
            return self.lower_case_expr(&case_node, env);
        }
        if let Some(call) = node.as_call_node() {
            return self.lower_call(&call, env);
        }
        Err(self.err(&node.location(), "unsupported expression or unbounded construct in Zero-Core body"))
    }

    fn resolve_var(
        &self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
        env: &BTreeMap<String, Option<String>>,
    ) -> Result<ExprOut, CompileError> {
        if let Some((ref self_name, ref state_name, _)) = self.ctx.state_self {
            if name == self_name {
                return Ok(ExprOut::state("self".to_string(), state_name.clone(), true));
            }
        }
        if let Some(state_opt) = env.get(name) {
            return Ok(ExprOut {
                code: name.to_string(),
                state_ty: state_opt.clone(),
                is_option: false,
                atomic: true,
            });
        }
        Err(self.err(loc, format!("unknown variable `{name}`")))
    }

    fn lower_const_path(&self, cp: &ruby_prism::ConstantPathNode<'_>) -> Result<ExprOut, CompileError> {
        let Some(parent) = cp.parent().and_then(|p| p.as_constant_read_node()) else {
            return Err(self.err(&cp.location(), "only flat `EnumName::Variant` constant paths are supported"));
        };
        let Some(cname) = cp.name() else {
            return Err(self.err(&cp.location(), "missing enum variant name"));
        };
        let enum_name = String::from_utf8_lossy(parent.name().as_slice()).into_owned();
        let variant_raw = String::from_utf8_lossy(cname.as_slice()).into_owned();
        if enum_name == "Math" {
            if !self.ctx.ir.allow_float {
                return Err(body_err_code(
                    self.ctx.path,
                    self.ctx.source,
                    self.ctx.index,
                    &cp.location(),
                    "E-ZERO-NO-FLOAT",
                    "floating-point math constants require `set :float, :allow`",
                ));
            }
            return match variant_raw.as_str() {
                "PI" => Ok(ExprOut::plain("core::f64::consts::PI".to_string(), true)),
                "TAU" => Ok(ExprOut::plain("core::f64::consts::TAU".to_string(), true)),
                _ => Err(self.err(&cp.location(), format!("unknown `Math::{variant_raw}` constant"))),
            };
        }
        if let Some(res) = self.lower_bitflags_const_path(cp, &enum_name, &variant_raw) {
            return res;
        }
        let variant_pascal = to_pascal_case(&variant_raw);
        let Some(en) = self.ctx.ir.enums.iter().find(|e| e.name == enum_name) else {
            return Err(self.err(&cp.location(), format!("unknown enum `{enum_name}`")));
        };
        if !en.variants.iter().any(|v| v == &variant_raw || to_pascal_case(v) == variant_pascal) {
            return Err(self.err(&cp.location(), format!("unknown variant `{variant_raw}` on enum `{enum_name}`")));
        }
        Ok(ExprOut::plain(format!("{enum_name}::{variant_pascal}"), true))
    }

    fn lower_if_expr(
        &mut self,
        node: &ruby_prism::IfNode<'_>,
        env: &BTreeMap<String, Option<String>>,
    ) -> Result<ExprOut, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env)?;
        let Some(then_stmts) = node.statements() else {
            return Err(self.err(&node.location(), "empty `if` branch"));
        };
        let saved_locals = self.declared_locals.clone();
        let mut then_env = env.clone();
        let then_code = self.lower_stmts_value(&then_stmts, &mut then_env)?;
        self.declared_locals = saved_locals.clone();
        let Some(sub) = node.subsequent() else {
            return Err(self.err(&node.location(), "`if` expression requires an `else` branch"));
        };
        let else_part = if let Some(elsif) = sub.as_if_node() {
            let code = self.lower_if_expr(&elsif, env)?.code;
            self.declared_locals = saved_locals;
            code
        } else if let Some(else_node) = sub.as_else_node() {
            let Some(else_stmts) = else_node.statements() else {
                return Err(self.err(&else_node.location(), "empty `else` branch"));
            };
            let mut else_env = env.clone();
            let else_code = self.lower_stmts_value(&else_stmts, &mut else_env)?;
            self.declared_locals = saved_locals;
            format!("{{ {else_code} }}")
        } else {
            return Err(self.err(&sub.location(), "unsupported `if` subsequent branch"));
        };
        Ok(ExprOut::plain(format!("if {} {{ {then_code} }} else {else_part}", strip_outer_parens(&pred.code)), false))
    }

    fn lower_unless_expr(
        &mut self,
        node: &ruby_prism::UnlessNode<'_>,
        env: &BTreeMap<String, Option<String>>,
    ) -> Result<ExprOut, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env)?;
        let Some(then_stmts) = node.statements() else {
            return Err(self.err(&node.location(), "empty `unless` branch"));
        };
        let Some(else_clause) = node.else_clause() else {
            return Err(self.err(&node.location(), "`unless` expression requires an `else` branch"));
        };
        let Some(else_stmts) = else_clause.statements() else {
            return Err(self.err(&else_clause.location(), "empty `else` branch"));
        };
        let saved_locals = self.declared_locals.clone();
        let mut t_env = env.clone();
        let then_code = self.lower_stmts_value(&then_stmts, &mut t_env)?;
        self.declared_locals = saved_locals.clone();
        let mut e_env = env.clone();
        let else_code = self.lower_stmts_value(&else_stmts, &mut e_env)?;
        self.declared_locals = saved_locals;
        Ok(ExprOut::plain(format!("if !({}) {{ {then_code} }} else {{ {else_code} }}", strip_outer_parens(&pred.code)), false))
    }

    fn lower_call(
        &mut self,
        call: &ruby_prism::CallNode<'_>,
        env: &BTreeMap<String, Option<String>>,
    ) -> Result<ExprOut, CompileError> {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if call.block().is_some() {
            if name == "fold" {
                return self.lower_fold(call, env);
            }
            return Err(self.err(&call.location(), "blocks and unbounded loops are forbidden in Zero-Core bodies"));
        }
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();

        if call.receiver().is_none() {
            return self.lower_bare_call(call, &name, &args, env);
        }

        let recv_node = call.receiver().expect("receiver checked");
        if let Some(cr) = recv_node.as_constant_read_node() {
            let cname = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
            if cname == "Math" {
                return self.lower_math_call(call, &name, &args, env);
            }
            if cname == "Crypto" {
                return self.lower_crypto_call(call, &name, &args, env);
            }
            if name == "from_bits" && args.len() == 1 && self.ctx.ir.bitflags.iter().any(|b| b.name == cname) {
                let bits = self.lower_expr(&args[0], env)?;
                return Ok(ExprOut::plain(format!("{cname}::from_bits({})", strip_outer_parens(&bits.code)), true));
            }
            if name == "new" && args.is_empty() && self.ctx.ir.states.iter().any(|s| s.name == cname) {
                return Ok(ExprOut::state(format!("{cname}::new()"), cname, true));
            }
        }

        let recv = self.lower_expr(&recv_node, env)?;

        if args.is_empty() {
            match name.as_str() {
                "!" | "~" => return Ok(ExprOut::plain(format!("(!{})", recv.wrap()), true)),
                "-@" => return Ok(ExprOut::plain(format!("(-{})", recv.wrap()), true)),
                "+@" => return Ok(recv),
                "len" => return Ok(ExprOut::plain(format!("{}.len()", recv.wrap()), true)),
                "bits" => return Ok(ExprOut::plain(format!("{}.bits()", recv.wrap()), true)),
                _ => {}
            }
            if let Some((_, target, needs_float)) = CAST_METHODS.iter().find(|(m, _, _)| *m == name) {
                if *needs_float && !self.ctx.ir.allow_float {
                    return Err(body_err_code(
                        self.ctx.path,
                        self.ctx.source,
                        self.ctx.index,
                        &call.location(),
                        "E-ZERO-NO-FLOAT",
                        format!("floating-point cast `.{name}` requires `set :float, :allow`"),
                    ));
                }
                return Ok(ExprOut::plain(format_cast_code(&recv, target), false));
            }
            if matches!(name.as_str(), "sin" | "cos" | "sqrt") {
                if !self.ctx.ir.allow_float {
                    return Err(body_err_code(
                        self.ctx.path,
                        self.ctx.source,
                        self.ctx.index,
                        &call.location(),
                        "E-ZERO-NO-FLOAT",
                        format!("floating-point math `.{name}` requires `set :float, :allow`"),
                    ));
                }
                self.uses_math = true;
                return Ok(ExprOut::plain(format!("__r2r_math::{name}({})", format_cast_code(&recv, "f64")), true));
            }
            if name == "abs" && self.ctx.ir.allow_float {
                self.uses_math = true;
                return Ok(ExprOut::plain(
                    format!("__r2r_math::ZeroAbs::zero_abs({})", strip_outer_parens(&recv.code)),
                    true,
                ));
            }
        }
        if name == "[]" && args.len() == 1 {
            let idx = self.lower_expr(&args[0], env)?;
            return Ok(ExprOut::plain(
                format!("{}[{}]", recv.wrap(), format_cast_code(&idx, "usize")),
                true,
            ));
        }
        if name == "atan2" && args.len() == 1 {
            if !self.ctx.ir.allow_float {
                return Err(body_err_code(
                    self.ctx.path,
                    self.ctx.source,
                    self.ctx.index,
                    &call.location(),
                    "E-ZERO-NO-FLOAT",
                    "floating-point math `.atan2` requires `set :float, :allow`",
                ));
            }
            self.uses_math = true;
            let other = self.lower_expr(&args[0], env)?;
            return Ok(ExprOut::plain(
                format!(
                    "__r2r_math::atan2({}, {})",
                    format_cast_code(&recv, "f64"),
                    format_cast_code(&other, "f64")
                ),
                true,
            ));
        }
        if args.len() == 1 && BINARY_OPS.contains(&name.as_str()) {
            let rhs = self.lower_expr(&args[0], env)?;
            return Ok(ExprOut::plain(format!("({} {name} {})", recv.wrap(), rhs.wrap()), true));
        }
        if let Some(ref state_name) = recv.state_ty {
            return self.lower_state_member(call, &recv, state_name, &name, &args, env);
        }
        if recv.is_option && name == "unwrap_or" && args.len() == 1 {
            let fallback = self.lower_expr(&args[0], env)?;
            return Ok(ExprOut::plain(format!("{}.unwrap_or({})", recv.wrap(), fallback.code), true));
        }
        if args.len() == 1 && BINARY_ARITH_INT_METHODS.contains(&name.as_str()) {
            let rhs = self.lower_expr(&args[0], env)?;
            return Ok(ExprOut::plain(format!("{}.{name}({})", recv.wrap(), rhs.code), true));
        }
        if args.len() == 1 && BITFLAGS_BINARY_METHODS.contains(&name.as_str()) {
            let rhs = self.lower_expr(&args[0], env)?;
            return Ok(ExprOut::plain(format!("{}.{name}({})", recv.wrap(), strip_outer_parens(&rhs.code)), true));
        }
        if args.len() == 1 && CHECKED_INT_METHODS.contains(&name.as_str()) {
            let rhs = self.lower_expr(&args[0], env)?;
            return Ok(ExprOut::option(format!("{}.{name}({})", recv.wrap(), rhs.code)));
        }
        if args.is_empty() && UNARY_INT_METHODS.contains(&name.as_str()) {
            return Ok(ExprOut::plain(format!("{}.{name}()", recv.wrap()), true));
        }
        Err(self.err(&call.location(), format!("unsupported method call `{name}` in Zero-Core body")))
    }

    fn lower_bare_call(
        &mut self,
        call: &ruby_prism::CallNode<'_>,
        name: &str,
        args: &[ruby_prism::Node<'_>],
        env: &BTreeMap<String, Option<String>>,
    ) -> Result<ExprOut, CompileError> {
        if args.is_empty() && env.contains_key(name) {
            return self.resolve_var(&call.location(), name, env);
        }
        if let Some(func) = self.ctx.ir.fns.iter().find(|f| f.name == name) {
            if args.len() != func.params.len() {
                return Err(self.err(
                    &call.location(),
                    format!("function `{name}` expects {} arg(s), got {}", func.params.len(), args.len()),
                ));
            }
            let mut lowered = Vec::with_capacity(args.len());
            for a in args {
                lowered.push(self.lower_expr(a, env)?.code);
            }
            let state_ty = match &func.returns {
                Some(ZeroType::Named(n)) if self.ctx.ir.states.iter().any(|s| s.name == *n) => Some(n.clone()),
                _ => None,
            };
            return Ok(ExprOut {
                code: format!("{name}({})", lowered.join(", ")),
                state_ty,
                is_option: false,
                atomic: true,
            });
        }
        Err(self.err(&call.location(), format!("unknown variable or function `{name}` in Zero-Core body")))
    }

    fn lower_state_member(
        &mut self,
        call: &ruby_prism::CallNode<'_>,
        recv: &ExprOut,
        state_name: &str,
        name: &str,
        args: &[ruby_prism::Node<'_>],
        env: &BTreeMap<String, Option<String>>,
    ) -> Result<ExprOut, CompileError> {
        if args.is_empty() {
            if let Some(st) = self.ctx.ir.states.iter().find(|s| s.name == state_name) {
                if let Some(f) = st.fields.iter().find(|f| f.name == name) {
                    let f_state = match &f.ty {
                        ZeroType::Named(n) if self.ctx.ir.states.iter().any(|s| s.name == *n) => Some(n.clone()),
                        _ => None,
                    };
                    return Ok(ExprOut {
                        code: format!("{}.{name}", recv.code),
                        state_ty: f_state,
                        is_option: false,
                        atomic: true,
                    });
                }
            }
        }
        if let Some(step) = self.ctx.ir.steps.iter().find(|s| s.state == state_name && s.name == name) {
            if self.ctx.is_invariant {
                return Err(self.err(&call.location(), format!("cannot invoke mutating step `{name}` inside a pure `invariant`")));
            }
            if args.len() != step.params.len() {
                return Err(self.err(
                    &call.location(),
                    format!("step `{state_name}::{name}` expects {} arg(s), got {}", step.params.len(), args.len()),
                ));
            }
            let mut lowered = Vec::with_capacity(args.len());
            for a in args {
                lowered.push(self.lower_expr(a, env)?.code);
            }
            let ret_state = match &step.returns {
                Some(ZeroType::Named(n)) if self.ctx.ir.states.iter().any(|s| s.name == *n) => Some(n.clone()),
                _ => None,
            };
            return Ok(ExprOut {
                code: format!("{}.{name}({})", recv.code, lowered.join(", ")),
                state_ty: ret_state,
                is_option: false,
                atomic: true,
            });
        }
        Err(self.err(&call.location(), format!("unknown field or step `{name}` on state `{state_name}`")))
    }
}
