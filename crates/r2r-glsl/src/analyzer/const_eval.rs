use super::*;
use crate::ir::{BinOp, CallKind, Expr, ExprKind, LiteralVal, Stmt, UnaryOp};
use crate::reader::RawExpr;
use crate::types::SWIZZLE_SETS;

impl<'a> Analyzer<'a> {
    // --- Compile-Time UB & Metal Safety Lints ---

    pub(super) fn check_smoothstep_order(
        &self,
        loc: &RawLoc,
        edge0: &Expr,
        edge1: &Expr,
    ) -> Result<(), CompileError> {
        let (Some(v0), Some(v1)) = (self.const_eval(edge0), self.const_eval(edge1)) else {
            return Ok(());
        };
        let pairs: Vec<(f64, f64)> = match (v0, v1) {
            (ConstVal::Float(a), ConstVal::Float(b)) => vec![(a, b)],
            (ConstVal::VecFloat(a), ConstVal::VecFloat(b)) if a.len() == b.len() => {
                a.into_iter().zip(b).collect()
            }
            (ConstVal::Float(a), ConstVal::VecFloat(b)) => b.into_iter().map(|y| (a, y)).collect(),
            (ConstVal::VecFloat(a), ConstVal::Float(b)) => a.into_iter().map(|x| (x, b)).collect(),
            _ => Vec::new(),
        };
        for (a, b) in pairs {
            if a >= b {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-SMOOTHSTEP-ORDER",
                    format!(
                        "smoothstep(edge0, edge1, x) has edge0 ({a}) >= edge1 ({b}), which is UB in GLSL ES 3.00 and Metal; swap edges and invert (`1.0 - smoothstep({b}, {a}, x)`)"
                    ),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn check_pow_positive(&self, loc: &RawLoc, base: &Expr) -> Result<(), CompileError> {
        if self.provably_positive(base) {
            return Ok(());
        }
        Err(self.raw.bad(
            loc,
            "E-GLSL-POW-NEGATIVE",
            "pow() base is not statically provably positive (> 0.0), which is UB in GLSL/WGSL/Metal; use `safe_pow(base, exp)` or `max(1e-4, base)`",
        ))
    }

    pub(super) fn check_atan_zero(&self, loc: &RawLoc, y: &Expr, x: &Expr) -> Result<(), CompileError> {
        if self.provably_nonzero(y) || self.provably_nonzero(x) {
            return Ok(());
        }
        Err(self.raw.bad(
            loc,
            "E-GLSL-ATAN-ZERO",
            "2-arg atan(y, x) is UB when both arguments are 0.0; use `safe_atan(y, x)`",
        ))
    }

    pub(super) fn check_div_zero(&self, loc: &RawLoc, denom: &Expr) -> Result<(), CompileError> {
        let Some(v) = self.const_eval(denom) else {
            return Ok(());
        };
        let has_zero = match v {
            ConstVal::Float(f) => f == 0.0,
            ConstVal::Int(i) => i == 0,
            ConstVal::Uint(u) => u == 0,
            ConstVal::VecFloat(vf) => vf.iter().any(|&f| f == 0.0),
            ConstVal::VecInt(vi) => vi.iter().any(|&i| i == 0),
            ConstVal::VecUint(vu) => vu.iter().any(|&u| u == 0),
            ConstVal::Bool(_) => false,
        };
        if has_zero {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-DIV-ZERO",
                "division or modulo by zero constant",
            ));
        }
        Ok(())
    }

    pub(super) fn check_normalize_zero(&self, loc: &RawLoc, vec: &Expr) -> Result<(), CompileError> {
        let Some(v) = self.const_eval(vec) else {
            return Ok(());
        };
        let all_zero = match v {
            ConstVal::Float(f) => f == 0.0,
            ConstVal::Int(i) => i == 0,
            ConstVal::Uint(u) => u == 0,
            ConstVal::VecFloat(vf) => !vf.is_empty() && vf.iter().all(|&f| f == 0.0),
            ConstVal::VecInt(vi) => !vi.is_empty() && vi.iter().all(|&i| i == 0),
            ConstVal::VecUint(vu) => !vu.is_empty() && vu.iter().all(|&u| u == 0),
            ConstVal::Bool(_) => false,
        };
        if all_zero {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-DIV-ZERO",
                "normalize() of a constant zero vector divides by zero",
            ));
        }
        Ok(())
    }

    // --- Static Value Properties ---

    pub(super) fn const_eval(&self, expr: &Expr) -> Option<ConstVal> {
        match &expr.kind {
            ExprKind::Literal(LiteralVal::Float(f)) => Some(ConstVal::Float(*f)),
            ExprKind::Literal(LiteralVal::Int(i)) => Some(ConstVal::Int(*i)),
            ExprKind::Literal(LiteralVal::Bool(b)) => Some(ConstVal::Bool(*b)),
            ExprKind::Var {
                name,
                kind: VarKind::Const,
            } => self.const_values.get(name).cloned(),
            ExprKind::Unary { op, operand } => {
                super::bitwise::eval_const_unary(*op, self.const_eval(operand)?)
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.const_eval(left)?;
                let r = self.const_eval(right)?;
                eval_const_binary(*op, l, r)
            }
            ExprKind::Call { name, args, kind: CallKind::Builtin } if name == "bitCount" => {
                super::bitwise::eval_const_bit_count(self.const_eval(args.first()?)?)
            }
            ExprKind::Call {
                name,
                args,
                kind: CallKind::Ctor,
            } => {
                if SCALAR_CASTS.contains(&name.as_str()) {
                    let v = self.const_eval(args.first()?)?;
                    return super::bitwise::eval_const_scalar_cast(name, v);
                }
                let ty = GlslType::from_builtin(name)?;
                let (elem, dim) = ty.vec_info()?;
                let vals: Vec<ConstVal> = args
                    .iter()
                    .map(|a| self.const_eval(a))
                    .collect::<Option<Vec<_>>>()?;
                match elem {
                    GlslType::Float => {
                        if vals.len() == 1 {
                            if let ConstVal::Float(f) = vals[0] {
                                return Some(ConstVal::VecFloat(vec![f; dim]));
                            }
                        }
                        let mut flat = Vec::with_capacity(dim);
                        for v in vals {
                            match v {
                                ConstVal::Float(f) => flat.push(f),
                                ConstVal::VecFloat(vf) => flat.extend(vf),
                                _ => return None,
                            }
                        }
                        if flat.len() == dim {
                            Some(ConstVal::VecFloat(flat))
                        } else {
                            None
                        }
                    }
                    GlslType::Uint => super::bitwise::eval_const_uvec_ctor(vals, dim),
                    GlslType::Int => {
                        if vals.len() == 1 {
                            if let ConstVal::Int(i) = vals[0] {
                                return Some(ConstVal::VecInt(vec![i; dim]));
                            }
                        }
                        let mut flat = Vec::with_capacity(dim);
                        for v in vals {
                            match v {
                                ConstVal::Int(i) => flat.push(i),
                                ConstVal::VecInt(vi) => flat.extend(vi),
                                _ => return None,
                            }
                        }
                        if flat.len() == dim {
                            Some(ConstVal::VecInt(flat))
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
            ExprKind::Swizzle {
                receiver,
                components,
            } => {
                let v = self.const_eval(receiver)?;
                let first = components.chars().next()?;
                let set = SWIZZLE_SETS.iter().copied().find(|s| s.contains(first))?;
                match v {
                    ConstVal::VecFloat(vf) => {
                        let picked: Option<Vec<f64>> = components
                            .chars()
                            .map(|ch| set.find(ch).and_then(|idx| vf.get(idx).copied()))
                            .collect();
                        let picked = picked?;
                        if picked.len() == 1 {
                            Some(ConstVal::Float(picked[0]))
                        } else {
                            Some(ConstVal::VecFloat(picked))
                        }
                    }
                    ConstVal::VecInt(vi) => {
                        let picked: Vec<i64> = components
                            .chars()
                            .map(|ch| set.find(ch).and_then(|idx| vi.get(idx).copied()))
                            .collect::<Option<Vec<_>>>()?;
                        if picked.len() == 1 { Some(ConstVal::Int(picked[0])) } else { Some(ConstVal::VecInt(picked)) }
                    }
                    ConstVal::VecUint(vu) => {
                        let picked: Vec<u64> = components
                            .chars()
                            .map(|ch| set.find(ch).and_then(|idx| vu.get(idx).copied()))
                            .collect::<Option<Vec<_>>>()?;
                        if picked.len() == 1 { Some(ConstVal::Uint(picked[0])) } else { Some(ConstVal::VecUint(picked)) }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    pub(super) fn provably_positive(&self, expr: &Expr) -> bool {
        if let Some(v) = self.const_eval(expr) {
            return match v {
                ConstVal::Float(f) => f > 0.0,
                ConstVal::Int(i) => i > 0,
                ConstVal::Uint(u) => u > 0,
                ConstVal::VecFloat(vf) => !vf.is_empty() && vf.iter().all(|&f| f > 0.0),
                ConstVal::VecInt(vi) => !vi.is_empty() && vi.iter().all(|&i| i > 0),
                ConstVal::VecUint(vu) => !vu.is_empty() && vu.iter().all(|&u| u > 0),
                ConstVal::Bool(_) => false,
            };
        }
        match &expr.kind {
            ExprKind::Var {
                name,
                kind: VarKind::Local,
            } => self
                .lookup_scope_var(name)
                .is_some_and(|e| e.positivity == Positivity::Positive),
            ExprKind::Swizzle { receiver, .. } => self.provably_positive(receiver),
            ExprKind::Binary { op, left, right } => match op {
                BinOp::Add => {
                    (self.provably_positive(left) && self.provably_non_negative(right))
                        || (self.provably_non_negative(left) && self.provably_positive(right))
                }
                BinOp::Mul | BinOp::Div => {
                    self.provably_positive(left) && self.provably_positive(right)
                }
                _ => false,
            },
            ExprKind::Call { name, args, .. } => match name.as_str() {
                "exp" | "exp2" => true,
                "max" => {
                    args.len() >= 2
                        && (self.provably_positive(&args[0]) || self.provably_positive(&args[1]))
                }
                "clamp" => args.len() >= 2 && self.provably_positive(&args[1]),
                "vec2" | "vec3" | "vec4" => args.iter().all(|a| self.provably_positive(a)),
                "sqrt" | "inversesqrt" => {
                    !args.is_empty() && self.provably_positive(&args[0])
                }
                _ => false,
            },
            _ => false,
        }
    }

    pub(super) fn provably_non_negative(&self, expr: &Expr) -> bool {
        if self.provably_positive(expr) {
            return true;
        }
        if let Some(v) = self.const_eval(expr) {
            return match v {
                ConstVal::Float(f) => f >= 0.0,
                ConstVal::Int(i) => i >= 0,
                ConstVal::Uint(_) => true,
                ConstVal::VecFloat(vf) => !vf.is_empty() && vf.iter().all(|&f| f >= 0.0),
                ConstVal::VecInt(vi) => !vi.is_empty() && vi.iter().all(|&i| i >= 0),
                ConstVal::VecUint(vu) => !vu.is_empty(),
                ConstVal::Bool(_) => false,
            };
        }
        match &expr.kind {
            ExprKind::Var {
                name,
                kind: VarKind::Local,
            } => self.lookup_scope_var(name).is_some_and(|e| {
                matches!(e.positivity, Positivity::Positive | Positivity::NonNegative)
            }),
            ExprKind::Swizzle { receiver, .. } => self.provably_non_negative(receiver),
            ExprKind::Binary { op, left, right } => match op {
                BinOp::Add => {
                    self.provably_non_negative(left) && self.provably_non_negative(right)
                }
                BinOp::Mul => {
                    (self.provably_non_negative(left) && self.provably_non_negative(right))
                        || matches!(
                            (&left.kind, &right.kind),
                            (
                                ExprKind::Var { name: a, .. },
                                ExprKind::Var { name: b, .. }
                            ) if a == b
                        )
                }
                BinOp::Div => self.provably_non_negative(left) && self.provably_positive(right),
                _ => false,
            },
            ExprKind::Call { name, args, .. } => match name.as_str() {
                "abs" | "length" | "distance" | "fract" | "smoothstep" | "step" | "sqrt"
                | "inversesqrt" | "exp" | "exp2" => true,
                "max" => {
                    args.len() >= 2
                        && (self.provably_non_negative(&args[0])
                            || self.provably_non_negative(&args[1]))
                }
                "clamp" => args.len() >= 2 && self.provably_non_negative(&args[1]),
                "vec2" | "vec3" | "vec4" => args.iter().all(|a| self.provably_non_negative(a)),
                _ => false,
            },
            _ => false,
        }
    }

    pub(super) fn provably_nonzero(&self, expr: &Expr) -> bool {
        if self.provably_positive(expr) {
            return true;
        }
        if let Some(v) = self.const_eval(expr) {
            return match v {
                ConstVal::Float(f) => f != 0.0,
                ConstVal::Int(i) => i != 0,
                ConstVal::Uint(u) => u != 0,
                ConstVal::VecFloat(vf) => !vf.is_empty() && vf.iter().all(|&f| f != 0.0),
                ConstVal::VecInt(vi) => !vi.is_empty() && vi.iter().all(|&i| i != 0),
                ConstVal::VecUint(vu) => !vu.is_empty() && vu.iter().all(|&u| u != 0),
                ConstVal::Bool(_) => false,
            };
        }
        match &expr.kind {
            ExprKind::Unary {
                op: UnaryOp::Neg,
                operand,
            } => self.provably_nonzero(operand),
            ExprKind::Var {
                name,
                kind: VarKind::Local,
            } => self
                .lookup_scope_var(name)
                .is_some_and(|e| matches!(e.positivity, Positivity::Positive | Positivity::NonZero)),
            _ => false,
        }
    }

    pub(super) fn classify_positivity(&self, expr: &Expr) -> Positivity {
        if self.provably_positive(expr) {
            Positivity::Positive
        } else if self.provably_non_negative(expr) {
            Positivity::NonNegative
        } else if self.provably_nonzero(expr) {
            Positivity::NonZero
        } else {
            Positivity::Unknown
        }
    }

    pub(super) fn is_uniform_expr(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Literal(_) => true,
            ExprKind::Var { name, kind } => match kind {
                VarKind::Uniform | VarKind::Const => true,
                VarKind::Local => self.lookup_scope_var(name).is_some_and(|e| e.uniform),
                _ => false,
            },
            ExprKind::Unary { operand, .. } => self.is_uniform_expr(operand),
            ExprKind::Binary { left, right, .. } => {
                self.is_uniform_expr(left) && self.is_uniform_expr(right)
            }
            ExprKind::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.is_uniform_expr(cond)
                    && self.is_uniform_expr(then_expr)
                    && self.is_uniform_expr(else_expr)
            }
            ExprKind::Swizzle { receiver, .. } | ExprKind::FieldAccess { receiver, .. } => {
                self.is_uniform_expr(receiver)
            }
            ExprKind::Index { receiver, index } => {
                self.is_uniform_expr(receiver) && self.is_uniform_expr(index)
            }
            ExprKind::Call { name, args, kind } => {
                if DERIV_BUILTINS.contains(&name.as_str()) || *kind == CallKind::UserFn {
                    return false;
                }
                args.iter().all(|a| self.is_uniform_expr(a))
            }
            ExprKind::ArrayLiteral { elements } => elements.iter().all(|e| self.is_uniform_expr(e)),
        }
    }

    // --- Helpers ---

    pub(super) fn expect_arity(
        &self,
        loc: &RawLoc,
        name: &str,
        got: usize,
        expected: usize,
    ) -> Result<(), CompileError> {
        if got == expected {
            Ok(())
        } else {
            Err(self.raw.bad(
                loc,
                "E-GLSL-ARITY",
                format!("`{name}` expects {expected} argument(s), got {got}"),
            ))
        }
    }

    pub(super) fn check_float_like(
        &self,
        raw: &RawExpr,
        ty: &GlslType,
        name: &str,
    ) -> Result<(), CompileError> {
        if ty.is_float_like() {
            return Ok(());
        }
        if int_float_mix(&GlslType::Float, ty) {
            return Err(self.raw.bad(
                raw.loc(),
                "E-GLSL-TYPE-MIX",
                format!(
                    "`{name}` expects float or vec2/vec3/vec4, got `{ty}`{}",
                    mix_hint(raw, &GlslType::Float, ty)
                ),
            ));
        }
        Err(self.raw.bad(
            raw.loc(),
            "E-GLSL-TYPE-MISMATCH",
            format!("`{name}` expects float or vec2/vec3/vec4, got `{ty}`"),
        ))
    }

    pub(super) fn check_type_match(
        &self,
        raw: &RawExpr,
        loc: &RawLoc,
        expected: &GlslType,
        actual: &GlslType,
        context: &str,
    ) -> Result<(), CompileError> {
        if expected == actual {
            return Ok(());
        }
        if int_float_mix(expected, actual) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE-MIX",
                format!(
                    "{context}: cannot mix `{actual}` with `{expected}`{}",
                    mix_hint(raw, expected, actual)
                ),
            ));
        }
        Err(self.raw.bad(
            loc,
            "E-GLSL-TYPE-MISMATCH",
            format!("{context}: expected `{expected}`, got `{actual}`"),
        ))
    }

    pub(super) fn lookup_scope_var(&self, name: &str) -> Option<&ScopeVar> {
        for s in self.scopes.iter().rev() {
            if let Some(v) = s.get(name) {
                return Some(v);
            }
        }
        None
    }

    pub(super) fn lookup_scope_idx(&self, name: &str) -> Option<usize> {
        for (idx, s) in self.scopes.iter().enumerate().rev() {
            if s.contains_key(name) {
                return Some(idx);
            }
        }
        None
    }

    pub(super) fn lookup_scope_var_info(&self, name: &str) -> Option<(usize, VarKind, GlslType)> {
        for (idx, s) in self.scopes.iter().enumerate().rev() {
            if let Some(v) = s.get(name) {
                return Some((idx, v.kind, v.ty.clone()));
            }
        }
        None
    }

    pub(super) fn identifier_in_scope(&self, name: &str) -> bool {
        self.lookup_scope_var(name).is_some()
            || self.visible_consts.contains_key(name)
            || self.uniforms.contains_key(name)
            || self.varyings.contains_key(name)
            || canonical_stage_builtin(name).is_some()
    }

    pub(super) fn visible_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for s in &self.scopes {
            for k in s.keys() {
                names.insert(k.clone());
            }
        }
        for k in self
            .visible_consts
            .keys()
            .chain(self.uniforms.keys())
            .chain(self.varyings.keys())
            .chain(self.fns.keys())
            .chain(self.structs.keys())
        {
            names.insert(k.clone());
        }
        for b in all_builtin_candidates() {
            names.insert(b);
        }
        if self.stage == Stage::Fragment {
            names.insert("frag_coord".to_string());
            names.insert("front_facing".to_string());
        } else if self.stage == Stage::Vertex {
            names.insert("vertex_id".to_string());
        }
        names.into_iter().collect()
    }

    pub(super) fn snapshot_outer_vars(&mut self) -> Vec<OuterSnap> {
        let mut out = Vec::new();
        for (scope_idx, scope) in self.scopes.iter_mut().enumerate() {
            for (name, var) in scope.iter_mut() {
                out.push(OuterSnap {
                    scope_idx,
                    name: name.clone(),
                    was_mutated: var.mutated,
                    then_mutated: false,
                    positivity: var.positivity,
                    uniform: var.uniform,
                });
                var.mutated = false;
            }
        }
        out
    }

    pub(super) fn restore_outer_vars_for_else(&mut self, snap: &mut [OuterSnap]) {
        for info in snap.iter_mut() {
            if let Some(entry) = self.scopes[info.scope_idx].get_mut(&info.name) {
                info.then_mutated = entry.mutated;
                entry.positivity = info.positivity;
                entry.uniform = info.uniform;
                entry.mutated = false;
            }
        }
    }

    pub(super) fn reconcile_mutated_outer_vars(&mut self, snap: &[OuterSnap]) {
        for info in snap {
            if let Some(entry) = self.scopes[info.scope_idx].get_mut(&info.name) {
                let mutated = info.then_mutated || entry.mutated;
                if mutated {
                    entry.positivity = Positivity::Unknown;
                    entry.uniform = false;
                }
                entry.mutated = info.was_mutated || mutated;
            }
        }
    }
}

pub(super) fn stmts_always_return(stmts: &[Stmt]) -> bool {
    stmts.iter().any(|s| match s {
        Stmt::Return { .. } => true,
        Stmt::If {
            then_body,
            else_body,
            ..
        } => {
            !else_body.is_empty()
                && stmts_always_return(then_body)
                && stmts_always_return(else_body)
        }
        _ => false,
    })
}

pub(super) fn int_float_mix(a: &GlslType, b: &GlslType) -> bool {
    let (Some(sa), Some(sb)) = (a.scalar_of(), b.scalar_of()) else {
        return false;
    };
    sa.is_numeric_scalar() && sb.is_numeric_scalar() && sa != sb
}

pub(super) fn mix_hint(raw: &RawExpr, expected: &GlslType, actual: &GlslType) -> String {
    if let RawExpr::Int(v, _) = raw {
        if expected.scalar_of() == Some(GlslType::Float) {
            return format!(" (write `{v}.0` or `float({v})`)");
        }
    }
    match (expected.scalar_of(), actual.scalar_of()) {
        (Some(GlslType::Float), Some(GlslType::Int)) => " (use `float(...)`)".to_string(),
        (Some(GlslType::Int), Some(GlslType::Float)) => " (use `int(...)`)".to_string(),
        _ => String::new(),
    }
}

pub(super) fn eval_const_float_op(op: BinOp, a: f64, b: f64) -> Option<f64> {
    match op {
        BinOp::Add => Some(a + b),
        BinOp::Sub => Some(a - b),
        BinOp::Mul => Some(a * b),
        BinOp::Div => {
            if b == 0.0 {
                None
            } else {
                Some(a / b)
            }
        }
        _ => None,
    }
}

pub(super) fn eval_const_int_op(op: BinOp, a: i64, b: i64) -> Option<i64> {
    match op {
        BinOp::Add => a.checked_add(b),
        BinOp::Sub => a.checked_sub(b),
        BinOp::Mul => a.checked_mul(b),
        BinOp::Div => {
            if b == 0 {
                None
            } else {
                a.checked_div(b)
            }
        }
        BinOp::Rem => (b != 0).then(|| a.checked_rem(b)).flatten(),
        op if op.is_bitwise() => super::bitwise::eval_const_int_bitwise(op, a, b),
        _ => None,
    }
}

pub(super) fn eval_const_binary(op: BinOp, l: ConstVal, r: ConstVal) -> Option<ConstVal> {
    match (l, r) {
        (ConstVal::Float(a), ConstVal::Float(b)) => {
            eval_const_float_op(op, a, b).map(ConstVal::Float)
        }
        (ConstVal::Int(a), ConstVal::Int(b)) => eval_const_int_op(op, a, b).map(ConstVal::Int),
        (ConstVal::VecFloat(a), ConstVal::VecFloat(b)) if a.len() == b.len() => a
            .into_iter()
            .zip(b)
            .map(|(x, y)| eval_const_float_op(op, x, y))
            .collect::<Option<Vec<_>>>()
            .map(ConstVal::VecFloat),
        (ConstVal::VecFloat(a), ConstVal::Float(b)) => a
            .into_iter()
            .map(|x| eval_const_float_op(op, x, b))
            .collect::<Option<Vec<_>>>()
            .map(ConstVal::VecFloat),
        (ConstVal::Float(a), ConstVal::VecFloat(b)) => b
            .into_iter()
            .map(|y| eval_const_float_op(op, a, y))
            .collect::<Option<Vec<_>>>()
            .map(ConstVal::VecFloat),
        (ConstVal::VecInt(a), ConstVal::VecInt(b)) if a.len() == b.len() => a
            .into_iter()
            .zip(b)
            .map(|(x, y)| eval_const_int_op(op, x, y))
            .collect::<Option<Vec<_>>>()
            .map(ConstVal::VecInt),
        (ConstVal::VecInt(a), ConstVal::Int(b)) => a
            .into_iter()
            .map(|x| eval_const_int_op(op, x, b))
            .collect::<Option<Vec<_>>>()
            .map(ConstVal::VecInt),
        (ConstVal::Int(a), ConstVal::VecInt(b)) if !matches!(op, BinOp::Shl | BinOp::Shr) => b
            .into_iter()
            .map(|y| eval_const_int_op(op, a, y))
            .collect::<Option<Vec<_>>>()
            .map(ConstVal::VecInt),
        (l, r) => super::bitwise::eval_const_bitwise_binary(op, l, r),
    }
}
