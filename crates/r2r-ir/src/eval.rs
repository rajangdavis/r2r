//! Deterministic, fuel-bounded Tier-0 IR evaluator with exact Rust scalar & state semantics.

use std::collections::BTreeMap;

use crate::cap::EffectMask;
use crate::eval_ops::{eval_binary, eval_builtin_method, eval_cast, eval_unary, EvalError, IrValue};
use crate::sim::CapHost;
use crate::expr::{BinOp, IrExpr, IrPattern, IrStmt};
use crate::module::{IrFn, IrLaw, IrModule, IrState};
use crate::types::{IrEnum, IrNewtype, IrStruct, IrType, VariantPayload};

/// Execution limits for deterministic Tier-0 evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalConfig {
    pub fuel: u64,
    pub max_call_depth: usize,
}

impl Default for EvalConfig {
    fn default() -> Self {
        Self { fuel: 1_000_000, max_call_depth: 64 }
    }
}

enum EvalControl {
    Error(EvalError),
    Return(IrValue),
}

impl From<EvalError> for EvalControl {
    fn from(e: EvalError) -> Self { Self::Error(e) }
}

struct Env {
    scopes: Vec<BTreeMap<String, IrValue>>,
}

impl Env {
    fn new() -> Self { Self { scopes: vec![BTreeMap::new()] } }
    fn push_scope(&mut self) { self.scopes.push(BTreeMap::new()); }
    fn pop_scope(&mut self) { if self.scopes.len() > 1 { self.scopes.pop(); } }
    fn define(&mut self, name: String, val: IrValue) {
        if let Some(top) = self.scopes.last_mut() { top.insert(name, val); }
    }
    fn get(&self, name: &str) -> Option<&IrValue> {
        self.scopes.iter().rev().find_map(|s| s.get(name))
    }
    fn get_mut(&mut self, name: &str) -> Option<&mut IrValue> {
        self.scopes.iter_mut().rev().find_map(|s| s.get_mut(name))
    }
    fn assign(&mut self, name: &str, val: IrValue) -> Result<(), EvalError> {
        let slot = self.get_mut(name).ok_or_else(|| EvalError::UnknownVariable(name.to_string()))?;
        *slot = val;
        Ok(())
    }
    fn assign_field(&mut self, target: &str, field: &str, val: IrValue) -> Result<(), EvalError> {
        let slot = self.get_mut(target).ok_or_else(|| EvalError::UnknownVariable(target.to_string()))?;
        match slot {
            IrValue::Struct { name, fields } => {
                if !fields.contains_key(field) {
                    return Err(EvalError::UnknownField { struct_name: name.clone(), field: field.to_string() });
                }
                fields.insert(field.to_string(), val);
                Ok(())
            }
            other => Err(EvalError::TypeMismatch(format!("cannot assign field `{field}` on {}", other.type_name()))),
        }
    }
    fn assign_index(&mut self, target: &str, index: i128, val: IrValue) -> Result<(), EvalError> {
        let slot = self.get_mut(target).ok_or_else(|| EvalError::UnknownVariable(target.to_string()))?;
        match slot {
            IrValue::Array(items) => {
                let len = items.len();
                let idx = usize::try_from(index).ok().filter(|&i| i < len)
                    .ok_or(EvalError::IndexOutOfBounds { index, len })?;
                items[idx] = val;
                Ok(())
            }
            IrValue::Bytes(bytes) => {
                let len = bytes.len();
                let idx = usize::try_from(index).ok().filter(|&i| i < len)
                    .ok_or(EvalError::IndexOutOfBounds { index, len })?;
                match val {
                    IrValue::U8(b) => { bytes[idx] = b; Ok(()) }
                    other => Err(EvalError::TypeMismatch(format!("expected u8 for bytes element, got {other}"))),
                }
            }
            other => Err(EvalError::TypeMismatch(format!("cannot index-assign into {}", other.type_name()))),
        }
    }
}

struct Evaluator<'a, 'h> {
    module: &'a IrModule,
    config: EvalConfig,
    fuel_remaining: u64,
    call_depth: usize,
    current_effects: EffectMask,
    host: Option<&'h mut dyn CapHost>,
    fn_index: BTreeMap<&'a str, &'a IrFn>,
    state_index: BTreeMap<&'a str, &'a IrState>,
    struct_index: BTreeMap<&'a str, &'a IrStruct>,
    enum_index: BTreeMap<&'a str, &'a IrEnum>,
    newtype_index: BTreeMap<&'a str, &'a IrNewtype>,
    consts: BTreeMap<&'a str, IrValue>,
}

impl<'a, 'h> Evaluator<'a, 'h> {
    fn new(module: &'a IrModule, config: EvalConfig) -> Self { Self::with_host(module, config, None) }
    fn with_host(module: &'a IrModule, config: EvalConfig, host: Option<&'h mut dyn CapHost>) -> Self {
        Self {
            module, config, fuel_remaining: config.fuel, call_depth: 0,
            current_effects: EffectMask::EMPTY, host,
            fn_index: module.functions.iter().map(|f| (f.name.as_str(), f)).collect(),
            state_index: module.states.iter().map(|s| (s.name.as_str(), s)).collect(),
            struct_index: module.structs.iter().map(|s| (s.name.as_str(), s)).collect(),
            enum_index: module.enums.iter().map(|e| (e.name.as_str(), e)).collect(),
            newtype_index: module.newtypes.iter().map(|n| (n.name.as_str(), n)).collect(),
            consts: module.consts.iter().map(|c| (c.name.as_str(), IrValue::from_lit(&c.value))).collect(),
        }
    }

    fn tick(&mut self) -> Result<(), EvalControl> {
        if self.fuel_remaining == 0 {
            return Err(EvalControl::Error(EvalError::FuelExhausted { limit: self.config.fuel }));
        }
        self.fuel_remaining -= 1;
        Ok(())
    }

    fn resolve_state_step(&self, state_name: &str, method: &str) -> Option<&'a IrFn> {
        let sep_dunder = format!("{state_name}__{method}");
        let sep_colon = format!("{state_name}::{method}");
        for f in &self.module.functions {
            if f.mut_self_state.as_deref() == Some(state_name)
                && (f.name == method || f.name == sep_dunder || f.name == sep_colon)
            {
                return Some(f);
            }
        }
        self.fn_index.get(sep_dunder.as_str()).or_else(|| self.fn_index.get(sep_colon.as_str())).copied()
    }

    fn default_value_for_type(&mut self, ty: &IrType) -> Result<IrValue, EvalError> {
        match ty {
            IrType::Unit => Ok(IrValue::Unit),
            IrType::Bool => Ok(IrValue::Bool(false)),
            IrType::U8 => Ok(IrValue::U8(0)),
            IrType::U16 => Ok(IrValue::U16(0)),
            IrType::U32 => Ok(IrValue::U32(0)),
            IrType::U64 => Ok(IrValue::U64(0)),
            IrType::Usize => Ok(IrValue::Usize(0)),
            IrType::I32 => Ok(IrValue::I32(0)),
            IrType::I64 => Ok(IrValue::I64(0)),
            IrType::F32 => Ok(IrValue::F32(0.0)),
            IrType::F64 => Ok(IrValue::F64(0.0)),
            IrType::Str => Ok(IrValue::Str(String::new())),
            IrType::Bytes => Ok(IrValue::Bytes(Vec::new())),
            IrType::FixedArray(inner, n) => {
                let mut items = Vec::with_capacity(*n);
                for _ in 0..*n { items.push(self.default_value_for_type(inner)?); }
                Ok(IrValue::Array(items))
            }
            IrType::Vec(_) | IrType::Map(_, _) => Ok(IrValue::Array(Vec::new())),
            IrType::Option(_) => Ok(IrValue::Option(None)),
            IrType::Result { ok, .. } => Ok(IrValue::Result(Ok(Box::new(self.default_value_for_type(ok)?)))),
            IrType::Named(name) => self.default_named_type(name),
        }
    }

    fn default_named_type(&mut self, name: &str) -> Result<IrValue, EvalError> {
        if self.state_index.contains_key(name) {
            return self.construct_state(name);
        }
        if let Some(en) = self.enum_index.get(name).copied() {
            let first = en.variants.first()
                .ok_or_else(|| EvalError::InvalidOperation(format!("enum `{name}` has no variants")))?;
            let fields = match &first.payload {
                VariantPayload::Unit => Vec::new(),
                VariantPayload::Tuple(tys) => tys.iter().map(|t| self.default_value_for_type(t)).collect::<Result<_, _>>()?,
                VariantPayload::Struct(fs) => fs.iter().map(|f| self.default_value_for_type(&f.ty)).collect::<Result<_, _>>()?,
            };
            return Ok(IrValue::Enum { enum_name: en.name.clone(), variant: first.name.clone(), fields });
        }
        if let Some(st) = self.struct_index.get(name).copied() {
            let mut fields = BTreeMap::new();
            for f in &st.fields { fields.insert(f.name.clone(), self.default_value_for_type(&f.ty)?); }
            return Ok(IrValue::Struct { name: st.name.clone(), fields });
        }
        if let Some(nt) = self.newtype_index.get(name).copied() {
            return self.default_value_for_type(&nt.inner);
        }
        Err(EvalError::InvalidOperation(format!("cannot construct default for unknown type `{name}`")))
    }

    fn construct_state(&mut self, state_name: &str) -> Result<IrValue, EvalError> {
        let state = self.state_index.get(state_name).copied()
            .ok_or_else(|| EvalError::InvalidOperation(format!("unknown state `{state_name}`")))?;
        let mut fields = BTreeMap::new();
        let mut empty_env = Env::new();
        for f in &state.fields {
            let val = if let Some((_, expr)) = state.field_defaults.iter().find(|(n, _)| n == &f.name) {
                match self.eval_expr(expr, &mut empty_env) {
                    Ok(v) | Err(EvalControl::Return(v)) => v,
                    Err(EvalControl::Error(e)) => return Err(e),
                }
            } else {
                self.default_value_for_type(&f.ty)?
            };
            fields.insert(f.name.clone(), val);
        }
        Ok(IrValue::Struct { name: state.name.clone(), fields })
    }

    fn check_state_invariants(&mut self, state_name: &str, state_val: &IrValue) -> Result<bool, EvalError> {
        let state = self.state_index.get(state_name).copied()
            .ok_or_else(|| EvalError::InvalidOperation(format!("unknown state `{state_name}`")))?;
        let Some(inv_name) = state.invariant_fn.as_deref() else { return Ok(true); };
        let func = self.fn_index.get(inv_name).copied()
            .ok_or_else(|| EvalError::UnknownFunction(inv_name.to_string()))?;
        let (val, _) = self.call_fn(func, vec![state_val.clone()])?;
        val.as_bool()
    }

    fn call_fn(&mut self, func: &IrFn, args: Vec<IrValue>) -> Result<(IrValue, Option<IrValue>), EvalError> {
        if self.call_depth >= self.config.max_call_depth {
            return Err(EvalError::CallDepthExceeded { limit: self.config.max_call_depth });
        }
        if args.len() != func.params.len() {
            return Err(EvalError::TypeMismatch(format!(
                "function `{}` expects {} arg(s), got {}", func.name, func.params.len(), args.len()
            )));
        }
        if let Err(EvalControl::Error(e)) = self.tick() { return Err(e); }
        self.call_depth += 1;
        let prev_effects = self.current_effects;
        self.current_effects = func.effects;
        let mut env = Env::new();
        for (param, arg) in func.params.iter().zip(args) { env.define(param.name.clone(), arg); }
        let body_res = self.eval_stmts(&func.body, &mut env);
        self.current_effects = prev_effects;
        self.call_depth -= 1;

        let ret_val = match body_res {
            Ok(v) | Err(EvalControl::Return(v)) => v,
            Err(EvalControl::Error(e)) => return Err(e),
        };
        let updated_self = func.mut_self_state.as_ref()
            .and_then(|_| func.params.first())
            .and_then(|p| env.get(&p.name).cloned());
        Ok((ret_val, updated_self))
    }

    fn eval_stmts(&mut self, stmts: &[IrStmt], env: &mut Env) -> Result<IrValue, EvalControl> {
        let mut last = IrValue::Unit;
        for stmt in stmts {
            self.tick()?;
            last = self.eval_stmt(stmt, env)?;
        }
        Ok(last)
    }

    fn eval_stmt(&mut self, stmt: &IrStmt, env: &mut Env) -> Result<IrValue, EvalControl> {
        match stmt {
            IrStmt::Let { name, value, .. } => {
                let val = self.eval_expr(value, env)?;
                env.define(name.clone(), val);
                Ok(IrValue::Unit)
            }
            IrStmt::Assign { target, value } => {
                let val = self.eval_expr(value, env)?;
                env.assign(target, val)?;
                Ok(IrValue::Unit)
            }
            IrStmt::AssignField { target, field, value } => {
                let val = self.eval_expr(value, env)?;
                env.assign_field(target, field, val)?;
                Ok(IrValue::Unit)
            }
            IrStmt::AssignIndex { target, index, value } => {
                let idx = self.eval_expr(index, env)?.as_i128()?;
                let val = self.eval_expr(value, env)?;
                env.assign_index(target, idx, val)?;
                Ok(IrValue::Unit)
            }
            IrStmt::If { cond, then_body, else_body } => {
                let branch = if self.eval_expr(cond, env)?.as_bool()? { then_body } else { else_body };
                env.push_scope();
                let res = self.eval_stmts(branch, env);
                env.pop_scope();
                res
            }
            IrStmt::Match { scrutinee, arms } => {
                let val = self.eval_expr(scrutinee, env)?;
                for arm in arms {
                    if let Some(bindings) = match_pattern(&arm.pattern, &val) {
                        env.push_scope();
                        for (k, v) in bindings { env.define(k, v); }
                        let res = self.eval_stmts(&arm.body, env);
                        env.pop_scope();
                        return res;
                    }
                }
                Err(EvalControl::Error(EvalError::NonExhaustiveMatch))
            }
            IrStmt::ForBounded { var, start, end_exclusive, max_iters, body } => {
                if *max_iters == 0 {
                    return Err(EvalControl::Error(EvalError::InvalidOperation("for_bounded requires max_iters > 0".into())));
                }
                let mut iters = 0u64;
                let mut cur = *start;
                while cur < *end_exclusive {
                    iters += 1;
                    if iters > *max_iters {
                        return Err(EvalControl::Error(EvalError::InvalidOperation(format!("for_bounded exceeded max_iters ({max_iters})"))));
                    }
                    self.tick()?;
                    env.push_scope();
                    env.define(var.clone(), IrValue::I64(cur));
                    let res = self.eval_stmts(body, env);
                    env.pop_scope();
                    res?;
                    cur = cur.checked_add(1).ok_or(EvalError::ArithmeticOverflow { op: "for_step" })?;
                }
                Ok(IrValue::Unit)
            }
            IrStmt::Return(opt_expr) => {
                let val = match opt_expr { Some(e) => self.eval_expr(e, env)?, None => IrValue::Unit };
                Err(EvalControl::Return(val))
            }
            IrStmt::Expr(expr) => self.eval_expr(expr, env),
        }
    }

    fn eval_expr(&mut self, expr: &IrExpr, env: &mut Env) -> Result<IrValue, EvalControl> {
        match expr {
            IrExpr::Lit(lit) => Ok(IrValue::from_lit(lit)),
            IrExpr::Var(name) => env.get(name).or_else(|| self.consts.get(name.as_str())).cloned()
                .ok_or_else(|| EvalControl::Error(EvalError::UnknownVariable(name.clone()))),
            IrExpr::Unary { op, expr } => eval_unary(*op, self.eval_expr(expr, env)?).map_err(EvalControl::Error),
            IrExpr::Binary { op: BinOp::And, lhs, rhs } => {
                if !self.eval_expr(lhs, env)?.as_bool()? { return Ok(IrValue::Bool(false)); }
                Ok(IrValue::Bool(self.eval_expr(rhs, env)?.as_bool()?))
            }
            IrExpr::Binary { op: BinOp::Or, lhs, rhs } => {
                if self.eval_expr(lhs, env)?.as_bool()? { return Ok(IrValue::Bool(true)); }
                Ok(IrValue::Bool(self.eval_expr(rhs, env)?.as_bool()?))
            }
            IrExpr::Binary { op, lhs, rhs } => {
                let l = self.eval_expr(lhs, env)?;
                let r = self.eval_expr(rhs, env)?;
                eval_binary(*op, l, r).map_err(EvalControl::Error)
            }
            IrExpr::Call { func, args } => {
                if let Some(st) = func.strip_suffix("::new") {
                    if args.is_empty() && self.state_index.contains_key(st) {
                        return self.construct_state(st).map_err(EvalControl::Error);
                    }
                }
                let arg_vals: Vec<_> = args.iter().map(|a| self.eval_expr(a, env)).collect::<Result<_, _>>()?;
                let target = self.fn_index.get(func.as_str()).copied()
                    .ok_or_else(|| EvalError::UnknownFunction(func.clone()))?;
                let (ret, _) = self.call_fn(target, arg_vals)?;
                Ok(ret)
            }
            IrExpr::CapCall { cap, args } => {
                let vals: Vec<_> = args.iter().map(|a| self.eval_expr(a, env)).collect::<Result<_, _>>()?;
                crate::sim::dispatch_cap_call(self.module, self.current_effects, &self.config, &mut self.host, cap, vals).map_err(EvalControl::Error)
            }
            IrExpr::Field { base, field } => match self.eval_expr(base, env)? {
                IrValue::Struct { name, mut fields } => fields.remove(field)
                    .ok_or_else(|| EvalControl::Error(EvalError::UnknownField { struct_name: name, field: field.clone() })),
                other => Err(EvalControl::Error(EvalError::TypeMismatch(format!("cannot access field `{field}` on {}", other.type_name())))),
            },
            IrExpr::Index { base, index } => self.eval_index(base, index, env),
            IrExpr::StructLit { name, fields } => {
                let mut map = BTreeMap::new();
                for (k, v) in fields { map.insert(k.clone(), self.eval_expr(v, env)?); }
                Ok(IrValue::Struct { name: name.clone(), fields: map })
            }
            IrExpr::EnumLit { enum_name, variant, args } => {
                let fields = args.iter().map(|a| self.eval_expr(a, env)).collect::<Result<_, _>>()?;
                Ok(IrValue::Enum { enum_name: enum_name.clone(), variant: variant.clone(), fields })
            }
            IrExpr::ArrayLit(items) => Ok(IrValue::Array(items.iter().map(|i| self.eval_expr(i, env)).collect::<Result<_, _>>()?)),
            IrExpr::ArrayRepeat { value, len } => Ok(IrValue::Array(vec![self.eval_expr(value, env)?; *len])),
            IrExpr::OptionLit(inner) => match inner {
                None => Ok(IrValue::Option(None)),
                Some(e) => Ok(IrValue::Option(Some(Box::new(self.eval_expr(e, env)?)))),
            },
            IrExpr::IfExpr { cond, then_expr, else_expr } => {
                if self.eval_expr(cond, env)?.as_bool()? { self.eval_expr(then_expr, env) }
                else { self.eval_expr(else_expr, env) }
            }
            IrExpr::Try(inner) => match self.eval_expr(inner, env)? {
                IrValue::Option(Some(v)) => Ok(*v),
                IrValue::Option(None) => Err(EvalControl::Return(IrValue::Option(None))),
                IrValue::Result(Ok(v)) => Ok(*v),
                IrValue::Result(Err(e)) => Err(EvalControl::Return(IrValue::Result(Err(e)))),
                other => Err(EvalControl::Error(EvalError::TypeMismatch(format!("`?` requires Option or Result, got {}", other.type_name())))),
            },
            IrExpr::Cast { expr, ty } => eval_cast(self.eval_expr(expr, env)?, ty).map_err(EvalControl::Error),
            IrExpr::Block(stmts) => {
                env.push_scope();
                let res = self.eval_stmts(stmts, env);
                env.pop_scope();
                res
            }
            IrExpr::Fold { start, end, inclusive, max_iters, init, acc_var, item_var, body } => {
                self.eval_fold(start, end, *inclusive, *max_iters, init, acc_var, item_var, body, env)
            }
            IrExpr::MethodCall { receiver, method, args } => self.eval_method_call(receiver, method, args, env),
        }
    }

    fn eval_index(&mut self, base: &IrExpr, index: &IrExpr, env: &mut Env) -> Result<IrValue, EvalControl> {
        let b = self.eval_expr(base, env)?;
        let idx_i128 = self.eval_expr(index, env)?.as_i128()?;
        match b {
            IrValue::Array(mut items) => {
                let len = items.len();
                let idx = usize::try_from(idx_i128).ok().filter(|&i| i < len)
                    .ok_or(EvalError::IndexOutOfBounds { index: idx_i128, len })?;
                Ok(items.swap_remove(idx))
            }
            IrValue::Bytes(bytes) => {
                let len = bytes.len();
                let idx = usize::try_from(idx_i128).ok().filter(|&i| i < len)
                    .ok_or(EvalError::IndexOutOfBounds { index: idx_i128, len })?;
                Ok(IrValue::U8(bytes[idx]))
            }
            other => Err(EvalControl::Error(EvalError::TypeMismatch(format!("cannot index into {}", other.type_name())))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_fold(
        &mut self,
        start: &IrExpr,
        end: &IrExpr,
        inclusive: bool,
        max_iters: u64,
        init: &IrExpr,
        acc_var: &str,
        item_var: &str,
        body: &[IrStmt],
        env: &mut Env,
    ) -> Result<IrValue, EvalControl> {
        if max_iters == 0 {
            return Err(EvalControl::Error(EvalError::InvalidOperation("fold requires max_iters > 0".into())));
        }
        let start_val = self.eval_expr(start, env)?;
        let mut cur = start_val.as_i128()?;
        let end_i = self.eval_expr(end, env)?.as_i128()?;
        let mut acc = self.eval_expr(init, env)?;
        let mut iters = 0u64;
        while if inclusive { cur <= end_i } else { cur < end_i } {
            iters += 1;
            if iters > max_iters {
                return Err(EvalControl::Error(EvalError::InvalidOperation(format!("fold exceeded max_iters ({max_iters})"))));
            }
            self.tick()?;
            let item_v = start_val.from_i128_like(cur)?;
            env.push_scope();
            env.define(acc_var.to_string(), acc);
            env.define(item_var.to_string(), item_v);
            let next = self.eval_stmts(body, env);
            env.pop_scope();
            acc = next?;
            cur += 1;
        }
        Ok(acc)
    }

    fn eval_method_call(
        &mut self,
        receiver: &IrExpr,
        method: &str,
        args: &[IrExpr],
        env: &mut Env,
    ) -> Result<IrValue, EvalControl> {
        if let IrExpr::Var(type_name) = receiver {
            if method == "new" && args.is_empty() && env.get(type_name).is_none()
                && self.state_index.contains_key(type_name.as_str())
            {
                return self.construct_state(type_name).map_err(EvalControl::Error);
            }
        }
        let recv_val = self.eval_expr(receiver, env)?;
        let arg_vals: Vec<_> = args.iter().map(|a| self.eval_expr(a, env)).collect::<Result<_, _>>()?;
        if let IrValue::Struct { name: state_name, .. } = &recv_val {
            if method == "check_invariants" && arg_vals.is_empty() {
                return Ok(IrValue::Bool(self.check_state_invariants(state_name, &recv_val)?));
            }
            if let Some(step_fn) = self.resolve_state_step(state_name, method) {
                let mut full_args = Vec::with_capacity(arg_vals.len() + 1);
                full_args.push(recv_val);
                full_args.extend(arg_vals);
                let (ret, updated_self) = self.call_fn(step_fn, full_args)?;
                if let Some(new_state) = updated_self {
                    match receiver {
                        IrExpr::Var(vname) => env.assign(vname, new_state)?,
                        IrExpr::Field { base, field } => {
                            if let IrExpr::Var(vname) = base.as_ref() {
                                env.assign_field(vname, field, new_state)?;
                            }
                        }
                        _ => {}
                    }
                }
                return Ok(ret);
            }
        }
        if let Some(res) = eval_builtin_method(&recv_val, method, &arg_vals) {
            return res.map_err(EvalControl::Error);
        }
        Err(EvalControl::Error(EvalError::InvalidOperation(format!("unknown method `{method}` on {}", recv_val.type_name()))))
    }
}

fn match_pattern(pat: &IrPattern, val: &IrValue) -> Option<Vec<(String, IrValue)>> {
    match pat {
        IrPattern::Wildcard => Some(Vec::new()),
        IrPattern::Binding(name) => Some(vec![(name.clone(), val.clone())]),
        IrPattern::Lit(lit) => (IrValue::from_lit(lit) == *val).then(Vec::new),
        IrPattern::EnumVariant { enum_name, variant, bindings } => match val {
            IrValue::Enum { enum_name: en, variant: v, fields }
                if en == enum_name && v == variant && bindings.len() == fields.len() =>
            {
                Some(bindings.iter().cloned().zip(fields.iter().cloned()).collect())
            }
            _ => None,
        },
    }
}

/// Evaluates a named function in `module` with `args` under deterministic fuel & depth bounds.
pub fn eval_fn(module: &IrModule, fn_name: &str, args: Vec<IrValue>, config: &EvalConfig) -> Result<IrValue, EvalError> {
    eval_fn_inner(module, fn_name, args, config, None)
}

pub(crate) fn eval_fn_inner(module: &IrModule, fn_name: &str, args: Vec<IrValue>, config: &EvalConfig, host: Option<&mut dyn CapHost>) -> Result<IrValue, EvalError> {
    let mut ev = Evaluator::with_host(module, *config, host);
    let func = ev.fn_index.get(fn_name).copied().ok_or_else(|| EvalError::UnknownFunction(fn_name.to_string()))?;
    let (ret, _) = ev.call_fn(func, args)?;
    Ok(ret)
}

/// Constructs the initial value of an `IrState` using its declared defaults (or zero defaults).
pub fn eval_state_new(module: &IrModule, state_name: &str, config: &EvalConfig) -> Result<IrValue, EvalError> {
    let mut ev = Evaluator::new(module, *config);
    ev.construct_state(state_name)
}

/// Evaluates the declared invariant function (if any) on `state_val`.
pub fn eval_state_invariants(module: &IrModule, state_name: &str, state_val: &IrValue, config: &EvalConfig) -> Result<bool, EvalError> {
    let mut ev = Evaluator::new(module, *config);
    ev.check_state_invariants(state_name, state_val)
}

/// Executes a mutating state step function on `state_val`, writing updated fields back in place.
pub fn eval_state_step(module: &IrModule, state_val: &mut IrValue, step_fn: &str, args: Vec<IrValue>, config: &EvalConfig) -> Result<IrValue, EvalError> {
    eval_state_step_inner(module, state_val, step_fn, args, config, None)
}

pub(crate) fn eval_state_step_inner(module: &IrModule, state_val: &mut IrValue, step_fn: &str, args: Vec<IrValue>, config: &EvalConfig, host: Option<&mut dyn CapHost>) -> Result<IrValue, EvalError> {
    let mut ev = Evaluator::with_host(module, *config, host);
    let state_name = match state_val {
        IrValue::Struct { name, .. } => name.clone(),
        other => return Err(EvalError::TypeMismatch(format!("eval_state_step requires Struct state, got {}", other.type_name()))),
    };
    let func = ev.fn_index.get(step_fn).copied().or_else(|| ev.resolve_state_step(&state_name, step_fn))
        .ok_or_else(|| EvalError::UnknownFunction(step_fn.to_string()))?;
    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push(state_val.clone());
    full_args.extend(args);
    let (ret, updated) = ev.call_fn(func, full_args)?;
    if let Some(next_state) = updated { *state_val = next_state; }
    Ok(ret)
}

pub(crate) fn eval_law_once(module: &IrModule, law: &IrLaw, args: &[IrValue], config: &EvalConfig) -> Result<bool, EvalError> {
    if args.len() != law.params.len() {
        return Err(EvalError::TypeMismatch(format!("law `{}` expects {} arg(s), got {}", law.name, law.params.len(), args.len())));
    }
    let mut ev = Evaluator::new(module, *config);
    let mut env = Env::new();
    for (p, a) in law.params.iter().zip(args.iter()) { env.define(p.name.clone(), a.clone()); }
    let val = match ev.eval_stmts(&law.body, &mut env) {
        Ok(v) | Err(EvalControl::Return(v)) => v,
        Err(EvalControl::Error(e)) => return Err(e),
    };
    val.as_bool()
}
