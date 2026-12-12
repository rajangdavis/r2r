//! Exact-semantics IR optimization pass: constant folding, dead-branch/stmt pruning, and DCE.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::expr::{BinOp, IrExpr, IrLit, IrStmt, UnaryOp};
use crate::module::IrModule;
use crate::types::ArithMode;

/// Summary counters produced by [`optimize_module`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OptStats {
    pub constants_folded: usize,
    pub dead_stmts_removed: usize,
    pub dead_fns_removed: usize,
}

/// Runs exact `ArithMode`-preserving constant folding, dead branch & post-return
/// statement elimination, and unreachable private function removal.
pub fn optimize_module(module: &mut IrModule) -> OptStats {
    let mut stats = OptStats::default();

    for func in &mut module.functions {
        opt_stmts(&mut func.body, &mut stats);
    }
    for law in &mut module.laws {
        opt_stmts(&mut law.body, &mut stats);
    }

    eliminate_dead_private_fns(module, &mut stats);
    stats
}

/// Optimizes `module` in place and runs deterministic static IR performance & hygiene
/// analysis using the resulting [`OptStats`].
pub fn optimize_and_analyze(module: &mut IrModule) -> (OptStats, Vec<crate::perf::IrPerfNotice>) {
    let stats = optimize_module(module);
    let notices = crate::perf::analyze_ir_perf(module, Some(&stats));
    (stats, notices)
}

fn opt_stmts(stmts: &mut Vec<IrStmt>, stats: &mut OptStats) {
    let mut out = Vec::with_capacity(stmts.len());
    let mut drained = std::mem::take(stmts).into_iter();

    while let Some(stmt) = drained.next() {
        match stmt {
            IrStmt::Let {
                name,
                mutable,
                ty,
                mut value,
            } => {
                opt_expr(&mut value, stats);
                out.push(IrStmt::Let {
                    name,
                    mutable,
                    ty,
                    value,
                });
            }
            IrStmt::Assign { target, mut value } => {
                opt_expr(&mut value, stats);
                out.push(IrStmt::Assign { target, value });
            }
            IrStmt::AssignField { target, field, mut value } => {
                opt_expr(&mut value, stats);
                out.push(IrStmt::AssignField { target, field, value });
            }
            IrStmt::AssignIndex { target, mut index, mut value } => {
                opt_expr(&mut index, stats);
                opt_expr(&mut value, stats);
                out.push(IrStmt::AssignIndex { target, index, value });
            }
            IrStmt::If {
                mut cond,
                mut then_body,
                mut else_body,
            } => {
                opt_expr(&mut cond, stats);
                opt_stmts(&mut then_body, stats);
                opt_stmts(&mut else_body, stats);
                match cond {
                    IrExpr::Lit(IrLit::Bool(cond_val)) => {
                        stats.constants_folded += 1;
                        let (chosen, dropped_len) = if cond_val {
                            (then_body, else_body.len().max(1))
                        } else {
                            (else_body, then_body.len().max(1))
                        };
                        stats.dead_stmts_removed += dropped_len;
                        let has_let = chosen.iter().any(|s| matches!(s, IrStmt::Let { .. }));
                        let ends_with_ret = chosen.last().is_some_and(|s| matches!(s, IrStmt::Return(_)));
                        if has_let {
                            out.push(IrStmt::Expr(IrExpr::Block(chosen)));
                            if ends_with_ret {
                                stats.dead_stmts_removed += drained.count();
                                break;
                            }
                        } else {
                            let mut returned = false;
                            for s in chosen {
                                let is_ret = matches!(s, IrStmt::Return(_));
                                out.push(s);
                                if is_ret { returned = true; break; }
                            }
                            if returned {
                                stats.dead_stmts_removed += drained.count();
                                break;
                            }
                        }
                    }
                    other => out.push(IrStmt::If {
                        cond: other,
                        then_body,
                        else_body,
                    }),
                }
            }
            IrStmt::Match {
                mut scrutinee,
                mut arms,
            } => {
                opt_expr(&mut scrutinee, stats);
                for arm in &mut arms {
                    opt_stmts(&mut arm.body, stats);
                }
                out.push(IrStmt::Match { scrutinee, arms });
            }
            IrStmt::ForBounded {
                var,
                start,
                end_exclusive,
                max_iters,
                mut body,
            } => {
                opt_stmts(&mut body, stats);
                out.push(IrStmt::ForBounded {
                    var,
                    start,
                    end_exclusive,
                    max_iters,
                    body,
                });
            }
            IrStmt::Return(mut expr) => {
                if let Some(ref mut e) = expr {
                    opt_expr(e, stats);
                }
                out.push(IrStmt::Return(expr));
                stats.dead_stmts_removed += drained.count();
                break;
            }
            IrStmt::Expr(mut expr) => {
                opt_expr(&mut expr, stats);
                out.push(IrStmt::Expr(expr));
            }
        }
    }

    *stmts = out;
}

fn opt_expr(expr: &mut IrExpr, stats: &mut OptStats) {
    match expr {
        IrExpr::Lit(_) | IrExpr::Var(_) => {}
        IrExpr::Unary { op, expr: inner } => {
            opt_expr(inner, stats);
            if let IrExpr::Lit(lit) = inner.as_ref() {
                if let Some(folded) = fold_unary(*op, lit) {
                    *expr = IrExpr::Lit(folded);
                    stats.constants_folded += 1;
                }
            }
        }
        IrExpr::Binary { op, lhs, rhs } => {
            opt_expr(lhs, stats);
            opt_expr(rhs, stats);
            if let (IrExpr::Lit(l), IrExpr::Lit(r)) = (lhs.as_ref(), rhs.as_ref()) {
                if let Some(folded) = fold_binary(*op, l, r) {
                    *expr = IrExpr::Lit(folded);
                    stats.constants_folded += 1;
                }
            }
        }
        IrExpr::Call { args, .. } | IrExpr::CapCall { args, .. } | IrExpr::EnumLit { args, .. }
        | IrExpr::ArrayLit(args) => {
            for arg in args {
                opt_expr(arg, stats);
            }
        }
        IrExpr::Field { base, .. }
        | IrExpr::Try(base)
        | IrExpr::Cast { expr: base, .. }
        | IrExpr::ArrayRepeat { value: base, .. } => opt_expr(base, stats),
        IrExpr::OptionLit(inner) => { if let Some(e) = inner { opt_expr(e, stats); } }
        IrExpr::MethodCall { receiver, args, .. } => {
            opt_expr(receiver, stats);
            for arg in args { opt_expr(arg, stats); }
        }
        IrExpr::Fold { start, end, init, body, .. } => {
            opt_expr(start, stats);
            opt_expr(end, stats);
            opt_expr(init, stats);
            opt_stmts(body, stats);
        }
        IrExpr::Block(stmts) => opt_stmts(stmts, stats),
        IrExpr::Index { base, index } => {
            opt_expr(base, stats);
            opt_expr(index, stats);
        }
        IrExpr::StructLit { fields, .. } => {
            for (_, val) in fields {
                opt_expr(val, stats);
            }
        }
        IrExpr::IfExpr {
            cond,
            then_expr,
            else_expr,
        } => {
            opt_expr(cond, stats);
            opt_expr(then_expr, stats);
            opt_expr(else_expr, stats);
            match cond.as_ref() {
                IrExpr::Lit(IrLit::Bool(true)) => {
                    let chosen = std::mem::replace(then_expr.as_mut(), IrExpr::Lit(IrLit::Unit));
                    *expr = chosen;
                    stats.constants_folded += 1;
                }
                IrExpr::Lit(IrLit::Bool(false)) => {
                    let chosen = std::mem::replace(else_expr.as_mut(), IrExpr::Lit(IrLit::Unit));
                    *expr = chosen;
                    stats.constants_folded += 1;
                }
                _ => {}
            }
        }
    }
}

fn fold_unary(op: UnaryOp, lit: &IrLit) -> Option<IrLit> {
    match (op, lit) {
        (UnaryOp::Not, IrLit::Bool(b)) => Some(IrLit::Bool(!b)),
        (UnaryOp::BitNot, IrLit::U8(v)) => Some(IrLit::U8(!v)),
        (UnaryOp::BitNot, IrLit::U16(v)) => Some(IrLit::U16(!v)),
        (UnaryOp::BitNot, IrLit::U32(v)) => Some(IrLit::U32(!v)),
        (UnaryOp::BitNot, IrLit::U64(v)) => Some(IrLit::U64(!v)),
        (UnaryOp::BitNot, IrLit::Usize(v)) => Some(IrLit::Usize(!v)),
        (UnaryOp::BitNot, IrLit::I32(v)) => Some(IrLit::I32(!v)),
        (UnaryOp::BitNot, IrLit::I64(v)) => Some(IrLit::I64(!v)),
        (UnaryOp::Neg(mode), IrLit::I32(v)) => match mode {
            ArithMode::Checked => v.checked_neg().map(IrLit::I32),
            ArithMode::Saturating => Some(IrLit::I32(v.saturating_neg())),
            ArithMode::Wrapping => Some(IrLit::I32(v.wrapping_neg())),
        },
        (UnaryOp::Neg(mode), IrLit::I64(v)) => match mode {
            ArithMode::Checked => v.checked_neg().map(IrLit::I64),
            ArithMode::Saturating => Some(IrLit::I64(v.saturating_neg())),
            ArithMode::Wrapping => Some(IrLit::I64(v.wrapping_neg())),
        },
        (UnaryOp::Neg(_), IrLit::F32(v)) if v.is_finite() => Some(IrLit::F32(-v)),
        (UnaryOp::Neg(_), IrLit::F64(v)) if v.is_finite() => Some(IrLit::F64(-v)),
        _ => None,
    }
}

macro_rules! fold_int_bin {
    ($op:expr, $a:expr, $b:expr, $ctor:path, $bits:expr) => {{
        let a = $a;
        let b = $b;
        match $op {
            BinOp::Add(ArithMode::Checked) => a.checked_add(b).map($ctor),
            BinOp::Add(ArithMode::Saturating) => Some($ctor(a.saturating_add(b))),
            BinOp::Add(ArithMode::Wrapping) => Some($ctor(a.wrapping_add(b))),
            BinOp::Sub(ArithMode::Checked) => a.checked_sub(b).map($ctor),
            BinOp::Sub(ArithMode::Saturating) => Some($ctor(a.saturating_sub(b))),
            BinOp::Sub(ArithMode::Wrapping) => Some($ctor(a.wrapping_sub(b))),
            BinOp::Mul(ArithMode::Checked) => a.checked_mul(b).map($ctor),
            BinOp::Mul(ArithMode::Saturating) => Some($ctor(a.saturating_mul(b))),
            BinOp::Mul(ArithMode::Wrapping) => Some($ctor(a.wrapping_mul(b))),
            BinOp::Div(ArithMode::Checked) => a.checked_div(b).map($ctor),
            BinOp::Div(ArithMode::Saturating) => {
                if b == 0 {
                    None
                } else {
                    Some($ctor(a.saturating_div(b)))
                }
            }
            BinOp::Div(ArithMode::Wrapping) => {
                if b == 0 {
                    None
                } else {
                    Some($ctor(a.wrapping_div(b)))
                }
            }
            BinOp::Rem(ArithMode::Checked) => a.checked_rem(b).map($ctor),
            BinOp::Rem(ArithMode::Saturating) => a.checked_rem(b).map($ctor),
            BinOp::Rem(ArithMode::Wrapping) => {
                if b == 0 {
                    None
                } else {
                    Some($ctor(a.wrapping_rem(b)))
                }
            }
            BinOp::Shl(ArithMode::Checked) => {
                u32::try_from(b).ok().and_then(|s| a.checked_shl(s)).map($ctor)
            }
            BinOp::Shl(ArithMode::Saturating) => {
                u32::try_from(b).ok().filter(|&s| s < $bits).map(|s| $ctor(a.wrapping_shl(s)))
            }
            BinOp::Shl(ArithMode::Wrapping) => Some($ctor(a.wrapping_shl(b as u32))),
            BinOp::Shr(ArithMode::Checked) => {
                u32::try_from(b).ok().and_then(|s| a.checked_shr(s)).map($ctor)
            }
            BinOp::Shr(ArithMode::Saturating) => {
                u32::try_from(b).ok().filter(|&s| s < $bits).map(|s| $ctor(a.wrapping_shr(s)))
            }
            BinOp::Shr(ArithMode::Wrapping) => Some($ctor(a.wrapping_shr(b as u32))),
            BinOp::BitAnd => Some($ctor(a & b)),
            BinOp::BitOr => Some($ctor(a | b)),
            BinOp::BitXor => Some($ctor(a ^ b)),
            BinOp::Eq => Some(IrLit::Bool(a == b)),
            BinOp::Ne => Some(IrLit::Bool(a != b)),
            BinOp::Lt => Some(IrLit::Bool(a < b)),
            BinOp::Le => Some(IrLit::Bool(a <= b)),
            BinOp::Gt => Some(IrLit::Bool(a > b)),
            BinOp::Ge => Some(IrLit::Bool(a >= b)),
            BinOp::And | BinOp::Or => None,
        }
    }};
}

fn fold_binary(op: BinOp, lhs: &IrLit, rhs: &IrLit) -> Option<IrLit> {
    match (lhs, rhs) {
        (IrLit::U8(a), IrLit::U8(b)) => fold_int_bin!(op, *a, *b, IrLit::U8, 8),
        (IrLit::U16(a), IrLit::U16(b)) => fold_int_bin!(op, *a, *b, IrLit::U16, 16),
        (IrLit::U32(a), IrLit::U32(b)) => fold_int_bin!(op, *a, *b, IrLit::U32, 32),
        (IrLit::U64(a), IrLit::U64(b)) => fold_int_bin!(op, *a, *b, IrLit::U64, 64),
        (IrLit::Usize(a), IrLit::Usize(b)) => fold_int_bin!(op, *a, *b, IrLit::Usize, usize::BITS),
        (IrLit::I32(a), IrLit::I32(b)) => fold_int_bin!(op, *a, *b, IrLit::I32, 32),
        (IrLit::I64(a), IrLit::I64(b)) => fold_int_bin!(op, *a, *b, IrLit::I64, 64),
        (IrLit::F32(a), IrLit::F32(b)) if a.is_finite() && b.is_finite() => match op {
            BinOp::Add(_) => (a + b).is_finite().then_some(IrLit::F32(a + b)),
            BinOp::Sub(_) => (a - b).is_finite().then_some(IrLit::F32(a - b)),
            BinOp::Mul(_) => (a * b).is_finite().then_some(IrLit::F32(a * b)),
            BinOp::Div(_) => (a / b).is_finite().then_some(IrLit::F32(a / b)),
            BinOp::Rem(_) => (a % b).is_finite().then_some(IrLit::F32(a % b)),
            BinOp::Eq => Some(IrLit::Bool(a == b)),
            BinOp::Ne => Some(IrLit::Bool(a != b)),
            BinOp::Lt => Some(IrLit::Bool(a < b)),
            BinOp::Le => Some(IrLit::Bool(a <= b)),
            BinOp::Gt => Some(IrLit::Bool(a > b)),
            BinOp::Ge => Some(IrLit::Bool(a >= b)),
            _ => None,
        },
        (IrLit::F64(a), IrLit::F64(b)) if a.is_finite() && b.is_finite() => match op {
            BinOp::Add(_) => finite_f64(a + b),
            BinOp::Sub(_) => finite_f64(a - b),
            BinOp::Mul(_) => finite_f64(a * b),
            BinOp::Div(_) => finite_f64(a / b),
            BinOp::Rem(_) => finite_f64(a % b),
            BinOp::Eq => Some(IrLit::Bool(a == b)),
            BinOp::Ne => Some(IrLit::Bool(a != b)),
            BinOp::Lt => Some(IrLit::Bool(a < b)),
            BinOp::Le => Some(IrLit::Bool(a <= b)),
            BinOp::Gt => Some(IrLit::Bool(a > b)),
            BinOp::Ge => Some(IrLit::Bool(a >= b)),
            _ => None,
        },
        (IrLit::Bool(a), IrLit::Bool(b)) => match op {
            BinOp::And => Some(IrLit::Bool(*a && *b)),
            BinOp::Or => Some(IrLit::Bool(*a || *b)),
            BinOp::Eq => Some(IrLit::Bool(a == b)),
            BinOp::Ne => Some(IrLit::Bool(a != b)),
            _ => None,
        },
        (IrLit::Str(a), IrLit::Str(b)) => match op {
            BinOp::Eq => Some(IrLit::Bool(a == b)),
            BinOp::Ne => Some(IrLit::Bool(a != b)),
            BinOp::Lt => Some(IrLit::Bool(a < b)),
            BinOp::Le => Some(IrLit::Bool(a <= b)),
            BinOp::Gt => Some(IrLit::Bool(a > b)),
            BinOp::Ge => Some(IrLit::Bool(a >= b)),
            _ => None,
        },
        _ => None,
    }
}

fn finite_f64(v: f64) -> Option<IrLit> {
    if v.is_finite() {
        Some(IrLit::F64(v))
    } else {
        None
    }
}

fn eliminate_dead_private_fns(module: &mut IrModule, stats: &mut OptStats) {
    let mut fn_callees: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for func in &module.functions {
        let mut calls = BTreeSet::new();
        collect_calls_stmts(&func.body, &mut calls);
        fn_callees.insert(func.name.clone(), calls);
    }

    let mut reachable = BTreeSet::new();
    let mut queue = VecDeque::new();

    for func in &module.functions {
        if (func.public || func.mut_self_state.is_some()) && reachable.insert(func.name.clone()) {
            queue.push_back(func.name.clone());
        }
    }
    for st in &module.states {
        if let Some(inv) = &st.invariant_fn {
            if reachable.insert(inv.clone()) {
                queue.push_back(inv.clone());
            }
        }
    }
    for law in &module.laws {
        let mut law_calls = BTreeSet::new();
        collect_calls_stmts(&law.body, &mut law_calls);
        for name in law_calls {
            if reachable.insert(name.clone()) {
                queue.push_back(name);
            }
        }
    }

    while let Some(name) = queue.pop_front() {
        if let Some(callees) = fn_callees.get(&name) {
            for callee in callees {
                if reachable.insert(callee.clone()) {
                    queue.push_back(callee.clone());
                }
            }
        }
    }

    let before = module.functions.len();
    module
        .functions
        .retain(|f| f.public || reachable.contains(&f.name));
    stats.dead_fns_removed += before.saturating_sub(module.functions.len());
}

fn collect_calls_stmts(stmts: &[IrStmt], out: &mut BTreeSet<String>) {
    for stmt in stmts {
        match stmt {
            IrStmt::Let { value, .. }
            | IrStmt::Assign { value, .. }
            | IrStmt::AssignField { value, .. }
            | IrStmt::Expr(value) => collect_calls_expr(value, out),
            IrStmt::AssignIndex { index, value, .. } => {
                collect_calls_expr(index, out);
                collect_calls_expr(value, out);
            }
            IrStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                collect_calls_expr(cond, out);
                collect_calls_stmts(then_body, out);
                collect_calls_stmts(else_body, out);
            }
            IrStmt::Match { scrutinee, arms } => {
                collect_calls_expr(scrutinee, out);
                for arm in arms {
                    collect_calls_stmts(&arm.body, out);
                }
            }
            IrStmt::ForBounded { body, .. } => collect_calls_stmts(body, out),
            IrStmt::Return(Some(expr)) => collect_calls_expr(expr, out),
            IrStmt::Return(None) => {}
        }
    }
}

fn collect_calls_expr(expr: &IrExpr, out: &mut BTreeSet<String>) {
    match expr {
        IrExpr::Lit(_) | IrExpr::Var(_) => {}
        IrExpr::Unary { expr, .. }
        | IrExpr::Field { base: expr, .. }
        | IrExpr::Try(expr)
        | IrExpr::Cast { expr, .. }
        | IrExpr::ArrayRepeat { value: expr, .. } => collect_calls_expr(expr, out),
        IrExpr::OptionLit(inner) => { if let Some(e) = inner { collect_calls_expr(e, out); } }
        IrExpr::MethodCall { receiver, args, .. } => {
            collect_calls_expr(receiver, out);
            for arg in args { collect_calls_expr(arg, out); }
        }
        IrExpr::Fold { start, end, init, body, .. } => {
            collect_calls_expr(start, out);
            collect_calls_expr(end, out);
            collect_calls_expr(init, out);
            collect_calls_stmts(body, out);
        }
        IrExpr::Block(stmts) => collect_calls_stmts(stmts, out),
        IrExpr::Binary { lhs, rhs, .. }
        | IrExpr::Index {
            base: lhs,
            index: rhs,
        } => {
            collect_calls_expr(lhs, out);
            collect_calls_expr(rhs, out);
        }
        IrExpr::Call { func, args } => {
            out.insert(func.clone());
            for arg in args {
                collect_calls_expr(arg, out);
            }
        }
        IrExpr::CapCall { args, .. } | IrExpr::EnumLit { args, .. } | IrExpr::ArrayLit(args) => {
            for arg in args {
                collect_calls_expr(arg, out);
            }
        }
        IrExpr::StructLit { fields, .. } => {
            for (_, val) in fields {
                collect_calls_expr(val, out);
            }
        }
        IrExpr::IfExpr {
            cond,
            then_expr,
            else_expr,
        } => {
            collect_calls_expr(cond, out);
            collect_calls_expr(then_expr, out);
            collect_calls_expr(else_expr, out);
        }
    }
}
