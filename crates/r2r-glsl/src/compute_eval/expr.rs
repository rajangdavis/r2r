use super::{
    eval_swizzle, exec_assign, for_cond, from_elems, index_value, to_elems, write_swizzle,
    write_vec_index, Builtins, Elems, SharedState, Value,
};
use crate::ir::{
    AssignOp, BinOp, CallKind, Expr, ExprKind, LiteralVal, Stmt, StorageAccess, UnaryOp, VarKind,
};
use crate::types::GlslType;
use std::collections::BTreeMap;

pub(crate) enum LRoot { Local(String), Workgroup(String), Storage(String) }
pub(crate) enum LStep { Index(usize), Field(String), Swizzle(String) }
pub(crate) struct ResolvedLValue { root: LRoot, steps: Vec<LStep> }

pub(crate) fn pack_vec_values(target: &GlslType, vals: &[Value]) -> Result<Value, String> {
    eval_ctor(target.dsl_name().as_str(), target, vals)
}

pub(crate) fn is_barrier_call(expr: &Expr) -> bool {
    matches!(&expr.kind, ExprKind::Call { name, kind: CallKind::Builtin, .. }
        if name == "workgroup_barrier" || name == "storage_barrier")
}

pub(crate) fn assign_to_bin(op: AssignOp) -> Option<BinOp> {
    Some(match op {
        AssignOp::Assign => return None,
        AssignOp::AddAssign => BinOp::Add, AssignOp::SubAssign => BinOp::Sub,
        AssignOp::MulAssign => BinOp::Mul, AssignOp::DivAssign => BinOp::Div,
        AssignOp::RemAssign => BinOp::Rem, AssignOp::BitAndAssign => BinOp::BitAnd,
        AssignOp::BitOrAssign => BinOp::BitOr, AssignOp::BitXorAssign => BinOp::BitXor,
        AssignOp::ShlAssign => BinOp::Shl, AssignOp::ShrAssign => BinOp::Shr,
    })
}

pub(crate) fn resolve_lvalue<'a>(
    expr: &Expr, scopes: &mut Vec<BTreeMap<String, Value>>, builtins: Builtins, shared: &mut SharedState<'a>,
) -> Result<ResolvedLValue, String> {
    let mut steps = Vec::new();
    let mut cur = expr;
    loop {
        match &cur.kind {
            ExprKind::Var { name, kind } => {
                let root = match *kind {
                    VarKind::Local | VarKind::Param | VarKind::InoutParam => LRoot::Local(name.clone()),
                    VarKind::Workgroup => LRoot::Workgroup(name.clone()),
                    VarKind::Storage => {
                        if shared.storage_access.get(name) != Some(&StorageAccess::ReadWrite) {
                            return Err(format!("cannot write to read-only storage buffer `{name}`"));
                        }
                        LRoot::Storage(name.clone())
                    }
                    other => return Err(format!("cannot assign to {other:?} variable `{name}`")),
                };
                steps.reverse();
                return Ok(ResolvedLValue { root, steps });
            }
            ExprKind::Index { receiver, index } => { steps.push(LStep::Index(eval_index(index, scopes, builtins, shared)?)); cur = receiver; }
            ExprKind::FieldAccess { receiver, field } => { steps.push(LStep::Field(field.clone())); cur = receiver; }
            ExprKind::Swizzle { receiver, components } => { steps.push(LStep::Swizzle(components.clone())); cur = receiver; }
            _ => return Err("invalid assignment target in compute_eval".into()),
        }
    }
}

pub(crate) fn read_lvalue(lv: &ResolvedLValue, scopes: &[BTreeMap<String, Value>], shared: &SharedState<'_>) -> Result<Value, String> {
    let (mut v, rest) = match &lv.root {
        LRoot::Storage(name) => {
            let buf = shared.buffers.get(name).ok_or_else(|| format!("missing storage `{name}`"))?;
            let is_arr = shared.storage_is_array.get(name).copied().unwrap_or(false);
            if is_arr {
                if let Some(LStep::Index(idx)) = lv.steps.first() { (buf.get(name, *idx)?, &lv.steps[1..]) }
                else { (buf.get(name, 0)?, lv.steps.as_slice()) }
            } else {
                (buf.get(name, 0)?, lv.steps.as_slice())
            }
        }
        LRoot::Workgroup(name) => (shared.workgroups.get(name).ok_or_else(|| format!("missing workgroup `{name}`"))?.clone(), lv.steps.as_slice()),
        LRoot::Local(name) => (lookup_local(scopes, name)?, lv.steps.as_slice()),
    };
    for step in rest { v = read_step(&v, step)?; }
    Ok(v)
}

pub(crate) fn write_lvalue(lv: &ResolvedLValue, val: Value, scopes: &mut [BTreeMap<String, Value>], shared: &mut SharedState<'_>) -> Result<(), String> {
    match &lv.root {
        LRoot::Storage(name) => {
            if shared.storage_access.get(name) != Some(&StorageAccess::ReadWrite) {
                return Err(format!("cannot write to read-only storage buffer `{name}`"));
            }
            let is_arr = shared.storage_is_array.get(name).copied().unwrap_or(false);
            let buf = shared.buffers.get_mut(name).ok_or_else(|| format!("missing storage `{name}`"))?;
            let (idx, rest) = if is_arr {
                match lv.steps.first() { Some(LStep::Index(i)) => (*i, &lv.steps[1..]), _ => (0, lv.steps.as_slice()) }
            } else {
                (0, lv.steps.as_slice())
            };
            if rest.is_empty() { return buf.set(name, idx, val); }
            let mut elem = buf.get(name, idx)?;
            mutate_value(&mut elem, rest, val)?;
            buf.set(name, idx, elem)
        }
        LRoot::Workgroup(name) => mutate_value(shared.workgroups.get_mut(name).ok_or_else(|| format!("missing workgroup `{name}`"))?, &lv.steps, val),
        LRoot::Local(name) => {
            for s in scopes.iter_mut().rev() { if let Some(slot) = s.get_mut(name) { return mutate_value(slot, &lv.steps, val); } }
            Err(format!("undefined local variable `{name}`"))
        }
    }
}

fn read_step(v: &Value, step: &LStep) -> Result<Value, String> {
    match step {
        LStep::Index(i) => index_value(v, *i),
        LStep::Field(f) => match v { Value::Struct(m) => m.get(f).cloned().ok_or_else(|| format!("unknown field `{f}`")), _ => Err(format!("field access `.{f}` on non-struct")) },
        LStep::Swizzle(s) => eval_swizzle(v, s),
    }
}

fn mutate_value(slot: &mut Value, steps: &[LStep], val: Value) -> Result<(), String> {
    let Some((first, rest)) = steps.split_first() else { *slot = val; return Ok(()); };
    match first {
        LStep::Index(idx) => match slot {
            Value::Array(elems) => {
                let len = elems.len();
                mutate_value(elems.get_mut(*idx).ok_or_else(|| format!("array index {idx} oob (len {len})"))?, rest, val)
            }
            vec_val if rest.is_empty() => write_vec_index(vec_val, *idx, val),
            _ => Err("nested mutation through vector index unsupported".into()),
        },
        LStep::Field(f) => match slot {
            Value::Struct(m) => mutate_value(m.get_mut(f).ok_or_else(|| format!("unknown field `{f}`"))?, rest, val),
            _ => Err(format!("field mutation `.{f}` on non-struct")),
        },
        LStep::Swizzle(s) => if rest.is_empty() { write_swizzle(slot, s, val) } else { Err("nested mutation after swizzle unsupported".into()) },
    }
}

fn lookup_local(scopes: &[BTreeMap<String, Value>], name: &str) -> Result<Value, String> {
    scopes.iter().rev().find_map(|s| s.get(name).cloned()).ok_or_else(|| format!("undefined local variable `{name}`"))
}

fn eval_index<'a>(expr: &Expr, scopes: &mut Vec<BTreeMap<String, Value>>, builtins: Builtins, shared: &mut SharedState<'a>) -> Result<usize, String> {
    match eval_expr(expr, scopes, builtins, shared)? {
        Value::Int(i) if i >= 0 => Ok(i as usize),
        Value::Int(i) => Err(format!("negative array index {i}")),
        Value::Uint(u) => Ok(u as usize),
        other => Err(format!("array index must be int or uint, got {other:?}")),
    }
}

pub(crate) fn eval_expr<'a>(
    expr: &Expr, scopes: &mut Vec<BTreeMap<String, Value>>, builtins: Builtins, shared: &mut SharedState<'a>,
) -> Result<Value, String> {
    match &expr.kind {
        ExprKind::Literal(lit) => Ok(match lit {
            LiteralVal::Float(f) => Value::Float(*f as f32),
            LiteralVal::Int(i) => if expr.ty == GlslType::Uint { Value::Uint(*i as u32) } else { Value::Int(*i as i32) },
            LiteralVal::Bool(b) => Value::Bool(*b),
        }),
        ExprKind::Var { name, kind } => match *kind {
            VarKind::Local | VarKind::Param | VarKind::InoutParam => lookup_local(scopes, name),
            VarKind::Uniform => shared.uniforms.get(name).cloned().ok_or_else(|| format!("missing uniform `{name}`")),
            VarKind::Const => shared.consts.get(name).cloned().ok_or_else(|| format!("missing const `{name}`")),
            VarKind::Workgroup => shared.workgroups.get(name).cloned().ok_or_else(|| format!("missing workgroup `{name}`")),
            VarKind::Storage => {
                let buf = shared.buffers.get(name).ok_or_else(|| format!("missing storage `{name}`"))?;
                if matches!(expr.ty, GlslType::Array(_, _) | GlslType::RuntimeArray(_)) {
                    (0..buf.len()).map(|i| buf.get(name, i)).collect::<Result<Vec<_>, _>>().map(Value::Array)
                } else { buf.get(name, 0) }
            }
            VarKind::Builtin => match name.as_str() {
                "global_invocation_id" => Ok(Value::UVec3(builtins.global_invocation_id)),
                "local_invocation_id" => Ok(Value::UVec3(builtins.local_invocation_id)),
                "local_invocation_index" => Ok(Value::Uint(builtins.local_invocation_index)),
                "workgroup_id" => Ok(Value::UVec3(builtins.workgroup_id)),
                "num_workgroups" => Ok(Value::UVec3(builtins.num_workgroups)),
                other => Err(format!("unsupported compute builtin `{other}`")),
            },
            VarKind::Varying => Err(format!("varying `{name}` is not valid in compute")),
        },
        ExprKind::Unary { op, operand } => eval_unary(*op, eval_expr(operand, scopes, builtins, shared)?),
        ExprKind::Binary { op, left, right } => {
            if *op == BinOp::And {
                if !eval_expr(left, scopes, builtins, shared)?.as_bool().ok_or("&& expects bool")? { return Ok(Value::Bool(false)); }
                return Ok(Value::Bool(eval_expr(right, scopes, builtins, shared)?.as_bool().ok_or("&& expects bool")?));
            }
            if *op == BinOp::Or {
                if eval_expr(left, scopes, builtins, shared)?.as_bool().ok_or("|| expects bool")? { return Ok(Value::Bool(true)); }
                return Ok(Value::Bool(eval_expr(right, scopes, builtins, shared)?.as_bool().ok_or("|| expects bool")?));
            }
            let (l, r) = (eval_expr(left, scopes, builtins, shared)?, eval_expr(right, scopes, builtins, shared)?);
            eval_binary_values(*op, l, r)
        }
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            let c = eval_expr(cond, scopes, builtins, shared)?.as_bool().ok_or("ternary expects bool")?;
            eval_expr(if c { then_expr } else { else_expr }, scopes, builtins, shared)
        }
        ExprKind::Swizzle { receiver, components } => eval_swizzle(&eval_expr(receiver, scopes, builtins, shared)?, components),
        ExprKind::FieldAccess { receiver, field } => read_step(&eval_expr(receiver, scopes, builtins, shared)?, &LStep::Field(field.clone())),
        ExprKind::Index { receiver, index } => {
            let idx = eval_index(index, scopes, builtins, shared)?;
            if let ExprKind::Var { name, kind: VarKind::Storage } = &receiver.kind {
                if matches!(receiver.ty, GlslType::Array(_, _) | GlslType::RuntimeArray(_)) {
                    return shared.buffers.get(name).ok_or_else(|| format!("missing storage `{name}`"))?.get(name, idx);
                }
            }
            index_value(&eval_expr(receiver, scopes, builtins, shared)?, idx)
        }
        ExprKind::ArrayLiteral { elements } => elements.iter().map(|e| eval_expr(e, scopes, builtins, shared)).collect::<Result<Vec<_>, _>>().map(Value::Array),
        ExprKind::Call { name, args, kind } => eval_call(name, args, *kind, &expr.ty, scopes, builtins, shared),
    }
}

fn eval_call<'a>(
    name: &str, args: &[Expr], kind: CallKind, ret_ty: &GlslType,
    scopes: &mut Vec<BTreeMap<String, Value>>, builtins: Builtins, shared: &mut SharedState<'a>,
) -> Result<Value, String> {
    if kind == CallKind::Builtin && name == "array_length" {
        if let Some(Expr { kind: ExprKind::Var { name: s, kind: VarKind::Storage }, .. }) = args.first() {
            return Ok(Value::Uint(shared.buffers.get(s).ok_or_else(|| format!("missing storage `{s}`"))?.len() as u32));
        }
        return Err("array_length expects a storage buffer".into());
    }
    if kind == CallKind::UserFn { return eval_user_fn(name, args, scopes, builtins, shared); }
    let vals: Vec<Value> = args.iter().map(|a| eval_expr(a, scopes, builtins, shared)).collect::<Result<_, _>>()?;
    match kind {
        CallKind::StructCtor => {
            let spec = shared.structs.get(name).ok_or_else(|| format!("unknown struct `{name}`"))?;
            Ok(Value::Struct(spec.fields.iter().zip(vals).map(|(f, v)| (f.name.clone(), v)).collect()))
        }
        CallKind::Ctor => eval_ctor(name, ret_ty, &vals),
        CallKind::SafePow => map_f2(&vals[0], &vals[1], |a, b| a.max(1e-6).powf(b)),
        CallKind::SafeAtan => map_f2(&vals[0], &vals[1], |y, x| if x.abs() + y.abs() < 1e-6 { 0.0 } else { y.atan2(x) }),
        CallKind::Builtin => eval_builtin(name, &vals),
        CallKind::UserFn => unreachable!(),
    }
}

fn eval_user_fn<'a>(
    name: &str, args: &[Expr], scopes: &mut Vec<BTreeMap<String, Value>>, builtins: Builtins, shared: &mut SharedState<'a>,
) -> Result<Value, String> {
    let spec = *shared.fns.get(name).ok_or_else(|| format!("unknown function `{name}`"))?;
    let mut fn_scope = BTreeMap::new();
    let mut inouts = Vec::new();
    for (p, arg) in spec.params.iter().zip(args) {
        if p.inout {
            let lv = resolve_lvalue(arg, scopes, builtins, shared)?;
            fn_scope.insert(p.name.clone(), read_lvalue(&lv, scopes, shared)?);
            inouts.push((p.name.clone(), lv));
        } else { fn_scope.insert(p.name.clone(), eval_expr(arg, scopes, builtins, shared)?); }
    }
    let mut fn_scopes = vec![fn_scope];
    let ret = match exec_fn_stmts(&spec.body, &mut fn_scopes, builtins, shared)? {
        FnFlow::Return(v) => v, FnFlow::None => Value::Void,
        FnFlow::Break | FnFlow::Continue => return Err("break/continue escaped function".into()),
    };
    for (pname, lv) in inouts {
        let updated = fn_scopes[0].remove(&pname).ok_or_else(|| format!("missing inout `{pname}`"))?;
        write_lvalue(&lv, updated, scopes, shared)?;
    }
    Ok(ret)
}

enum FnFlow { None, Break, Continue, Return(Value) }

fn exec_fn_stmts<'a>(stmts: &[Stmt], scopes: &mut Vec<BTreeMap<String, Value>>, builtins: Builtins, shared: &mut SharedState<'a>) -> Result<FnFlow, String> {
    for stmt in stmts {
        match stmt {
            Stmt::VarDecl { name, init, .. } => { let v = eval_expr(init, scopes, builtins, shared)?; scopes.last_mut().unwrap().insert(name.clone(), v); }
            Stmt::Assign { target, op, value } => exec_assign(target, *op, value, scopes, builtins, shared)?,
            Stmt::If { cond, then_body, else_body } => {
                let c = eval_expr(cond, scopes, builtins, shared)?.as_bool().ok_or("if expects bool")?;
                scopes.push(BTreeMap::new());
                let flow = exec_fn_stmts(if c { then_body } else { else_body }, scopes, builtins, shared)?;
                scopes.pop();
                if !matches!(flow, FnFlow::None) { return Ok(flow); }
            }
            Stmt::For { var, start_int, stop_int, inclusive, step, body } => {
                let mut cur = *start_int;
                while for_cond(cur, *stop_int, *inclusive, *step)? {
                    let mut s = BTreeMap::new();
                    s.insert(var.clone(), Value::Int(cur as i32));
                    scopes.push(s);
                    let flow = exec_fn_stmts(body, scopes, builtins, shared)?;
                    scopes.pop();
                    match flow { FnFlow::None | FnFlow::Continue => {} FnFlow::Break => break, FnFlow::Return(v) => return Ok(FnFlow::Return(v)) }
                    cur += *step;
                }
            }
            Stmt::Break => return Ok(FnFlow::Break),
            Stmt::Continue => return Ok(FnFlow::Continue),
            Stmt::Return { expr } => return Ok(FnFlow::Return(match expr { Some(e) => eval_expr(e, scopes, builtins, shared)?, None => Value::Void })),
            Stmt::ExprStmt { expr } => {
                if is_barrier_call(expr) { return Err("barrier is not allowed inside helper fn".into()); }
                let _ = eval_expr(expr, scopes, builtins, shared)?;
            }
            Stmt::Discard => return Err("discard is not valid in compute".into()),
        }
    }
    Ok(FnFlow::None)
}

fn eval_unary(op: UnaryOp, v: Value) -> Result<Value, String> {
    match (op, to_elems(&v)) {
        (UnaryOp::Neg, Some(Elems::F(a))) => from_elems(Elems::F(a.into_iter().map(|x| -x).collect())),
        (UnaryOp::Neg, Some(Elems::I(a))) => from_elems(Elems::I(a.into_iter().map(i32::wrapping_neg).collect())),
        (UnaryOp::Not, Some(Elems::B(a))) => from_elems(Elems::B(a.into_iter().map(|x| !x).collect())),
        (UnaryOp::BitNot, Some(Elems::I(a))) => from_elems(Elems::I(a.into_iter().map(|x| !x).collect())),
        (UnaryOp::BitNot, Some(Elems::U(a))) => from_elems(Elems::U(a.into_iter().map(|x| !x).collect())),
        _ => Err(format!("unary {op:?} unsupported on {v:?}")),
    }
}

pub(crate) fn eval_binary_values(op: BinOp, l: Value, r: Value) -> Result<Value, String> {
    if op == BinOp::Eq { return Ok(Value::Bool(l == r)); }
    if op == BinOp::Ne { return Ok(Value::Bool(l != r)); }
    if matches!(op, BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge) {
        return Ok(Value::Bool(match (l, r) {
            (Value::Float(a), Value::Float(b)) => match op { BinOp::Lt => a < b, BinOp::Le => a <= b, BinOp::Gt => a > b, _ => a >= b },
            (Value::Int(a), Value::Int(b)) => match op { BinOp::Lt => a < b, BinOp::Le => a <= b, BinOp::Gt => a > b, _ => a >= b },
            (Value::Uint(a), Value::Uint(b)) => match op { BinOp::Lt => a < b, BinOp::Le => a <= b, BinOp::Gt => a > b, _ => a >= b },
            (a, b) => return Err(format!("cannot compare {a:?} and {b:?}")),
        }));
    }
    match (to_elems(&l), to_elems(&r)) {
        (Some(Elems::F(a)), Some(Elems::F(b))) => zip_f(&a, &b, |x, y| match op {
            BinOp::Add => Ok(x + y), BinOp::Sub => Ok(x - y), BinOp::Mul => Ok(x * y),
            BinOp::Div => Ok(x / y), BinOp::Rem => Ok(x - y * (x / y).trunc()),
            _ => Err(format!("unsupported float op {op:?}")),
        }),
        (Some(Elems::I(a)), Some(Elems::I(b))) => zip_i(&a, &b, |x, y| match op {
            BinOp::Add => Ok(x.wrapping_add(y)), BinOp::Sub => Ok(x.wrapping_sub(y)), BinOp::Mul => Ok(x.wrapping_mul(y)),
            BinOp::Div => if y == 0 { Err("int div by zero".into()) } else { Ok(x.wrapping_div(y)) },
            BinOp::Rem => if y == 0 { Err("int rem by zero".into()) } else { Ok(x.wrapping_rem(y)) },
            BinOp::BitAnd => Ok(x & y), BinOp::BitOr => Ok(x | y), BinOp::BitXor => Ok(x ^ y),
            BinOp::Shl => Ok(x.wrapping_shl(y as u32)), BinOp::Shr => Ok(x.wrapping_shr(y as u32)),
            _ => Err(format!("unsupported int op {op:?}")),
        }),
        (Some(Elems::U(a)), Some(Elems::U(b))) => zip_u(&a, &b, |x, y| match op {
            BinOp::Add => Ok(x.wrapping_add(y)), BinOp::Sub => Ok(x.wrapping_sub(y)), BinOp::Mul => Ok(x.wrapping_mul(y)),
            BinOp::Div => if y == 0 { Err("uint div by zero".into()) } else { Ok(x / y) },
            BinOp::Rem => if y == 0 { Err("uint rem by zero".into()) } else { Ok(x % y) },
            BinOp::BitAnd => Ok(x & y), BinOp::BitOr => Ok(x | y), BinOp::BitXor => Ok(x ^ y),
            BinOp::Shl => Ok(x.wrapping_shl(y)), BinOp::Shr => Ok(x.wrapping_shr(y)),
            _ => Err(format!("unsupported uint op {op:?}")),
        }),
        _ => Err(format!("unsupported binary op {op:?} on {l:?} and {r:?}")),
    }
}

fn eval_ctor(name: &str, target: &GlslType, vals: &[Value]) -> Result<Value, String> {
    match name {
        "float" => Ok(Value::Float(match vals[0] { Value::Float(x) => x, Value::Int(x) => x as f32, Value::Uint(x) => x as f32, Value::Bool(b) => f32::from(b), _ => return Err("bad float cast".into()) })),
        "int" => Ok(Value::Int(match vals[0] { Value::Float(x) => x as i32, Value::Int(x) => x, Value::Uint(x) => x as i32, Value::Bool(b) => i32::from(b), _ => return Err("bad int cast".into()) })),
        "uint" => Ok(Value::Uint(match vals[0] { Value::Float(x) => x as u32, Value::Int(x) => x as u32, Value::Uint(x) => x, Value::Bool(b) => u32::from(b), _ => return Err("bad uint cast".into()) })),
        "bool" => Ok(Value::Bool(match vals[0] { Value::Float(x) => x != 0.0, Value::Int(x) => x != 0, Value::Uint(x) => x != 0, Value::Bool(b) => b, _ => return Err("bad bool cast".into()) })),
        _ => {
            let (elem, dim) = target.vec_info().ok_or_else(|| format!("unsupported ctor `{name}`"))?;
            match elem {
                GlslType::Float => { let mut o = Vec::with_capacity(dim); if vals.len() == 1 && matches!(vals[0], Value::Float(_)) { o.resize(dim, vals[0].as_f32().unwrap()); } else { for v in vals { match to_elems(v) { Some(Elems::F(a)) => o.extend(a), _ => return Err("vec ctor".into()) } } } from_elems(Elems::F(o)) }
                GlslType::Int => { let mut o = Vec::with_capacity(dim); if vals.len() == 1 && matches!(vals[0], Value::Int(_)) { o.resize(dim, vals[0].as_i32().unwrap()); } else { for v in vals { match to_elems(v) { Some(Elems::I(a)) => o.extend(a), _ => return Err("ivec ctor".into()) } } } from_elems(Elems::I(o)) }
                GlslType::Uint => { let mut o = Vec::with_capacity(dim); if vals.len() == 1 && matches!(vals[0], Value::Uint(_)) { o.resize(dim, vals[0].as_u32().unwrap()); } else { for v in vals { match to_elems(v) { Some(Elems::U(a)) => o.extend(a), _ => return Err("uvec ctor".into()) } } } from_elems(Elems::U(o)) }
                GlslType::Bool => { let mut o = Vec::with_capacity(dim); if vals.len() == 1 && matches!(vals[0], Value::Bool(_)) { o.resize(dim, vals[0].as_bool().unwrap()); } else { for v in vals { match to_elems(v) { Some(Elems::B(a)) => o.extend(a), _ => return Err("bvec ctor".into()) } } } from_elems(Elems::B(o)) }
                _ => Err(format!("unsupported ctor `{name}`")),
            }
        }
    }
}

fn eval_builtin(name: &str, v: &[Value]) -> Result<Value, String> {
    match name {
        "abs" => match to_elems(&v[0]) { Some(Elems::F(a)) => from_elems(Elems::F(a.into_iter().map(f32::abs).collect())), Some(Elems::I(a)) => from_elems(Elems::I(a.into_iter().map(i32::wrapping_abs).collect())), _ => Err("abs".into()) },
        "sign" => match to_elems(&v[0]) { Some(Elems::F(a)) => from_elems(Elems::F(a.into_iter().map(|x| if x > 0.0 { 1.0 } else if x < 0.0 { -1.0 } else { 0.0 }).collect())), Some(Elems::I(a)) => from_elems(Elems::I(a.into_iter().map(i32::signum).collect())), _ => Err("sign".into()) },
        "floor" => map_f1(&v[0], f32::floor), "ceil" => map_f1(&v[0], f32::ceil),
        "trunc" => map_f1(&v[0], f32::trunc), "round" => map_f1(&v[0], f32::round_ties_even),
        "fract" => map_f1(&v[0], |x| x - x.floor()), "sqrt" => map_f1(&v[0], f32::sqrt),
        "inversesqrt" => map_f1(&v[0], |x| 1.0 / x.sqrt()), "exp" => map_f1(&v[0], f32::exp),
        "log" => map_f1(&v[0], f32::ln), "exp2" => map_f1(&v[0], f32::exp2), "log2" => map_f1(&v[0], f32::log2),
        "sin" => map_f1(&v[0], f32::sin), "cos" => map_f1(&v[0], f32::cos), "tan" => map_f1(&v[0], f32::tan),
        "asin" => map_f1(&v[0], f32::asin), "acos" => map_f1(&v[0], f32::acos),
        "sinh" => map_f1(&v[0], f32::sinh), "cosh" => map_f1(&v[0], f32::cosh), "tanh" => map_f1(&v[0], f32::tanh),
        "radians" => map_f1(&v[0], f32::to_radians), "degrees" => map_f1(&v[0], f32::to_degrees),
        "pow" => map_f2(&v[0], &v[1], f32::powf),
        "atan" => if v.len() == 1 { map_f1(&v[0], f32::atan) } else { map_f2(&v[0], &v[1], f32::atan2) },
        "mod" => map_f2(&v[0], &v[1], |x, y| x - y * (x / y).floor()),
        "min" | "max" => {
            let is_min = name == "min";
            match (to_elems(&v[0]), to_elems(&v[1])) {
                (Some(Elems::F(a)), Some(Elems::F(b))) => zip_f(&a, &b, |x, y| Ok(if is_min { x.min(y) } else { x.max(y) })),
                (Some(Elems::I(a)), Some(Elems::I(b))) => zip_i(&a, &b, |x, y| Ok(if is_min { x.min(y) } else { x.max(y) })),
                (Some(Elems::U(a)), Some(Elems::U(b))) => zip_u(&a, &b, |x, y| Ok(if is_min { x.min(y) } else { x.max(y) })),
                _ => Err(format!("{name} type mismatch")),
            }
        }
        "clamp" => match (to_elems(&v[0]), to_elems(&v[1]), to_elems(&v[2])) {
            (Some(Elems::F(x)), Some(Elems::F(lo)), Some(Elems::F(hi))) => zip_f3(&x, &lo, &hi, |a, b, c| a.max(b).min(c)),
            (Some(Elems::I(x)), Some(Elems::I(lo)), Some(Elems::I(hi))) => from_elems(Elems::I((0..x.len()).map(|i| x[i].max(lo[i % lo.len()]).min(hi[i % hi.len()])).collect())),
            (Some(Elems::U(x)), Some(Elems::U(lo)), Some(Elems::U(hi))) => from_elems(Elems::U((0..x.len()).map(|i| x[i].max(lo[i % lo.len()]).min(hi[i % hi.len()])).collect())),
            _ => Err("clamp type mismatch".into()),
        },
        "mix" => match (to_elems(&v[0]), to_elems(&v[1]), to_elems(&v[2])) {
            (Some(Elems::F(x)), Some(Elems::F(y)), Some(Elems::B(b))) => {
                let n = x.len().max(y.len()).max(b.len());
                from_elems(Elems::F((0..n).map(|i| if b[i % b.len()] { y[i % y.len()] } else { x[i % x.len()] }).collect()))
            }
            (Some(Elems::I(x)), Some(Elems::I(y)), Some(Elems::B(b))) => {
                let n = x.len().max(y.len()).max(b.len());
                from_elems(Elems::I((0..n).map(|i| if b[i % b.len()] { y[i % y.len()] } else { x[i % x.len()] }).collect()))
            }
            (Some(Elems::U(x)), Some(Elems::U(y)), Some(Elems::B(b))) => {
                let n = x.len().max(y.len()).max(b.len());
                from_elems(Elems::U((0..n).map(|i| if b[i % b.len()] { y[i % y.len()] } else { x[i % x.len()] }).collect()))
            }
            _ => map_f3(&v[0], &v[1], &v[2], |p, q, t| p * (1.0 - t) + q * t),
        },
        "step" => map_f2(&v[0], &v[1], |edge, x| if x < edge { 0.0 } else { 1.0 }),
        "smoothstep" => map_f3(&v[0], &v[1], &v[2], |a, b, c| { let t = ((c - a) / (b - a)).clamp(0.0, 1.0); t * t * (3.0 - 2.0 * t) }),
        "dot" => match (to_elems(&v[0]), to_elems(&v[1])) { (Some(Elems::F(a)), Some(Elems::F(b))) => Ok(Value::Float(a.iter().zip(&b).map(|(x, y)| x * y).sum())), _ => Err("dot".into()) },
        "length" => match to_elems(&v[0]) { Some(Elems::F(a)) => Ok(Value::Float(a.iter().map(|x| x * x).sum::<f32>().sqrt())), _ => Err("length".into()) },
        "distance" => match (to_elems(&v[0]), to_elems(&v[1])) { (Some(Elems::F(a)), Some(Elems::F(b))) => Ok(Value::Float(a.iter().zip(&b).map(|(x, y)| (x - y) * (x - y)).sum::<f32>().sqrt())), _ => Err("distance".into()) },
        "normalize" => match to_elems(&v[0]) { Some(Elems::F(a)) => { let l = a.iter().map(|x| x * x).sum::<f32>().sqrt(); from_elems(Elems::F(a.into_iter().map(|x| x / l).collect())) } _ => Err("normalize".into()) },
        "cross" => match (&v[0], &v[1]) { (Value::Vec3(a), Value::Vec3(b)) => Ok(Value::Vec3([a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0]])), _ => Err("cross expects vec3".into()) },
        "bitCount" => match to_elems(&v[0]) {
            Some(Elems::I(a)) => from_elems(Elems::I(a.into_iter().map(|x| x.count_ones() as i32).collect())),
            Some(Elems::U(a)) => from_elems(Elems::I(a.into_iter().map(|x| x.count_ones() as i32).collect())),
            _ => Err("bitCount expects int/uint".into()),
        },
        other => Err(format!("unsupported compute builtin `{other}`")),
    }
}

fn map_f1(v: &Value, f: impl Fn(f32) -> f32) -> Result<Value, String> {
    match to_elems(v) { Some(Elems::F(a)) => from_elems(Elems::F(a.into_iter().map(f).collect())), _ => Err("expected float".into()) }
}
fn map_f2(a: &Value, b: &Value, f: impl Fn(f32, f32) -> f32) -> Result<Value, String> {
    match (to_elems(a), to_elems(b)) { (Some(Elems::F(x)), Some(Elems::F(y))) => zip_f(&x, &y, |p, q| Ok(f(p, q))), _ => Err("expected float".into()) }
}
fn map_f3(a: &Value, b: &Value, c: &Value, f: impl Fn(f32, f32, f32) -> f32) -> Result<Value, String> {
    match (to_elems(a), to_elems(b), to_elems(c)) { (Some(Elems::F(x)), Some(Elems::F(y)), Some(Elems::F(z))) => zip_f3(&x, &y, &z, f), _ => Err("expected float".into()) }
}
fn zip_f(a: &[f32], b: &[f32], f: impl Fn(f32, f32) -> Result<f32, String>) -> Result<Value, String> {
    let n = a.len().max(b.len());
    from_elems(Elems::F((0..n).map(|i| f(a[i % a.len()], b[i % b.len()])).collect::<Result<_, _>>()?))
}
fn zip_f3(a: &[f32], b: &[f32], c: &[f32], f: impl Fn(f32, f32, f32) -> f32) -> Result<Value, String> {
    let n = a.len().max(b.len()).max(c.len());
    from_elems(Elems::F((0..n).map(|i| f(a[i % a.len()], b[i % b.len()], c[i % c.len()])).collect()))
}
fn zip_i(a: &[i32], b: &[i32], f: impl Fn(i32, i32) -> Result<i32, String>) -> Result<Value, String> {
    let n = a.len().max(b.len());
    from_elems(Elems::I((0..n).map(|i| f(a[i % a.len()], b[i % b.len()])).collect::<Result<_, _>>()?))
}
fn zip_u(a: &[u32], b: &[u32], f: impl Fn(u32, u32) -> Result<u32, String>) -> Result<Value, String> {
    let n = a.len().max(b.len());
    from_elems(Elems::U((0..n).map(|i| f(a[i % a.len()], b[i % b.len()])).collect::<Result<_, _>>()?))
}
