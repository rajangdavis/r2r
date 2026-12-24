use crate::body::control::strip_single_outer_parens;
use crate::body::result_enum::owned_expr;
use crate::body::{BodyCompiler, LoweredExpr, MAX_EXACT_F64_INT};
use crate::diagnostic::{CompileError, Fix};
use crate::domain::BodyExtension;
use crate::types::{ScalarType, Type};

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(crate) fn unify_branches(
        &self,
        loc: &ruby_prism::Location<'_>,
        a: LoweredExpr,
        b: LoweredExpr,
    ) -> Result<(Type, LoweredExpr, LoweredExpr, bool), CompileError> {
        if a.is_never && b.is_never {
            return Ok((Type::Unit, a, b, true));
        }
        if a.is_never {
            let ty = if b.ty == Type::IntLit { Type::i64() } else { b.ty.clone() };
            let bc = self.coerce_expr(loc, b, &ty)?;
            return Ok((ty, a, bc, false));
        }
        if b.is_never {
            let ty = if a.ty == Type::IntLit { Type::i64() } else { a.ty.clone() };
            let ac = self.coerce_expr(loc, a, &ty)?;
            return Ok((ty, ac, b, false));
        }
        let ty = self.unify_types(loc, &a.ty, &b.ty)?;
        let ac = self.coerce_expr(loc, a, &ty)?;
        let bc = self.coerce_expr(loc, b, &ty)?;
        let plain = |c: &str| !c.is_empty() && c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        let (ac, bc) = if plain(&ac.code) && plain(&bc.code) {
            (LoweredExpr { code: self.own_value(&ac), ..ac }, LoweredExpr { code: self.own_value(&bc), ..bc })
        } else {
            (ac, bc)
        };
        Ok((ty, ac, bc, false))
    }

    pub(crate) fn unify_numeric(
        &self,
        loc: &ruby_prism::Location<'_>,
        a: &Type,
        b: &Type,
        op: &str,
    ) -> Result<Type, CompileError> {
        match (a, b) {
            (Type::IntLit, Type::IntLit) => Ok(Type::i64()),
            (Type::Scalar(ScalarType::I32), Type::Scalar(ScalarType::I32) | Type::IntLit)
            | (Type::IntLit, Type::Scalar(ScalarType::I32)) => Ok(Type::i32()),
            (Type::Scalar(ScalarType::I64), Type::Scalar(ScalarType::I64) | Type::IntLit)
            | (Type::IntLit, Type::Scalar(ScalarType::I64)) => Ok(Type::i64()),
            (Type::Scalar(ScalarType::F64), Type::Scalar(ScalarType::F64) | Type::IntLit)
            | (Type::IntLit, Type::Scalar(ScalarType::F64)) => Ok(Type::f64()),
            (Type::Scalar(ScalarType::I32 | ScalarType::I64), Type::Scalar(ScalarType::F64))
            | (Type::Scalar(ScalarType::F64), Type::Scalar(ScalarType::I32 | ScalarType::I64)) => {
                Err(self.bad(
                    loc,
                    format!(
                        "operator `{op}` cannot combine `{}` and `{}` implicitly; convert explicitly with `.to_f` or `.to_i`",
                        a.rust_type(),
                        b.rust_type()
                    ),
                ))
            }
            _ => Err(self.bad(
                loc,
                format!(
                    "operator `{op}` cannot combine `{}` and `{}`",
                    a.rust_type(),
                    b.rust_type()
                ),
            )),
        }
    }

    pub(crate) fn unify_types(
        &self,
        loc: &ruby_prism::Location<'_>,
        a: &Type,
        b: &Type,
    ) -> Result<Type, CompileError> {
        if a == b {
            return Ok(a.clone());
        }
        match (a, b) {
            (Type::IntLit, Type::Scalar(ScalarType::I32))
            | (Type::Scalar(ScalarType::I32), Type::IntLit) => Ok(Type::i32()),
            (Type::IntLit, Type::Scalar(ScalarType::I64))
            | (Type::Scalar(ScalarType::I64), Type::IntLit) => Ok(Type::i64()),
            (Type::IntLit, Type::Scalar(ScalarType::F64))
            | (Type::Scalar(ScalarType::F64), Type::IntLit) => Ok(Type::f64()),
            (Type::Enum { scalar, .. }, Type::Scalar(s))
            | (Type::Scalar(s), Type::Enum { scalar, .. })
                if scalar == s =>
            {
                Ok(Type::Scalar(*s))
            }
            (Type::Nil, Type::Opt(inner)) | (Type::Opt(inner), Type::Nil) => {
                Ok(Type::Opt(inner.clone()))
            }
            (Type::Nil, other) | (other, Type::Nil) => Ok(Type::opt(other.clone())),
            (Type::Opt(a_in), Type::Opt(b_in)) => {
                let u = self.unify_types(loc, a_in, b_in)?;
                Ok(Type::opt(u))
            }
            (Type::Opt(inner), other) | (other, Type::Opt(inner)) => {
                let u = self.unify_types(loc, inner, other)?;
                Ok(Type::opt(u))
            }
            (Type::Map(av), Type::Map(bv)) => Ok(Type::map(self.unify_types(loc, av, bv)?)),
            (Type::Set(ae), Type::Set(be)) => Ok(Type::set(self.unify_types(loc, ae, be)?)),
            (Type::Result(ok1, err1), Type::Result(ok2, err2)) => {
                let ok = self.unify_result_slot(loc, ok1, ok2)?;
                let err = self.unify_result_slot(loc, err1, err2)?;
                Ok(Type::result(ok, err))
            }
            (Type::Scalar(ScalarType::I32 | ScalarType::I64), Type::Scalar(ScalarType::F64))
            | (Type::Scalar(ScalarType::F64), Type::Scalar(ScalarType::I32 | ScalarType::I64)) => {
                Err(self.bad(
                    loc,
                    format!(
                        "incompatible types `{}` and `{}`; convert explicitly with `.to_f` or `.to_i`",
                        a.rust_type(),
                        b.rust_type()
                    ),
                ))
            }
            _ => Err(self.bad(
                loc,
                format!(
                    "incompatible types `{}` and `{}`",
                    a.rust_type(),
                    b.rust_type()
                ),
            )),
        }
    }

    pub(crate) fn coerce_expr(
        &self,
        loc: &ruby_prism::Location<'_>,
        mut expr: LoweredExpr,
        target: &Type,
    ) -> Result<LoweredExpr, CompileError> {
        if &expr.ty == target {
            return Ok(expr);
        }
        match (&expr.ty, target) {
            (Type::IntLit, Type::Scalar(ScalarType::I32 | ScalarType::I64)) => {
                expr.ty = target.clone();
                Ok(expr)
            }
            (Type::IntLit, Type::Scalar(ScalarType::F64)) => match expr.int_lit {
                Some(v) if v.abs() <= MAX_EXACT_F64_INT => Ok(LoweredExpr::new(
                    format!("({v}_i64 as f64)"),
                    Type::f64(),
                    true,
                )),
                Some(v) => Err(self.bad(
                    loc,
                    format!(
                        "integer literal `{v}` exceeds exact IEEE-754 f64 integer range (|n| <= 2^53 = {MAX_EXACT_F64_INT}) and would lose precision; use an explicit float literal or `.to_f`"
                    ),
                )),
                None => Err(self.bad(
                    loc,
                    "cannot implicitly coerce non-literal integer expression to `f64`; use `.to_f`",
                )),
            },
            (Type::Scalar(ScalarType::I32 | ScalarType::I64), Type::Scalar(ScalarType::F64))
            | (Type::Scalar(ScalarType::F64), Type::Scalar(ScalarType::I32 | ScalarType::I64)) => {
                Err(self.bad(
                    loc,
                    format!(
                        "type mismatch: expected `{}`, got `{}`; convert explicitly with `.to_f` or `.to_i`",
                        target.rust_type(),
                        expr.ty.rust_type()
                    ),
                ))
            }
            (Type::Enum { scalar, .. }, Type::Scalar(s))
            | (Type::Scalar(s), Type::Enum { scalar, .. })
                if scalar == s =>
            {
                expr.ty = target.clone();
                Ok(expr)
            }
            (Type::Nil, Type::Opt(_)) => Ok(LoweredExpr::new(
                "None".to_string(),
                target.clone(),
                true,
            )),
            (Type::Opt(src_in), Type::Opt(dst_in)) => {
                let probe = LoweredExpr::new("__v".to_string(), (**src_in).clone(), true);
                let coerced = self.coerce_expr(loc, probe, dst_in)?;
                if coerced.code == "__v" {
                    expr.ty = target.clone();
                    Ok(expr)
                } else {
                    Ok(LoweredExpr::new(
                        format!("{}.map(|__v| {})", expr.wrap(), coerced.code),
                        target.clone(),
                        true,
                    ))
                }
            }
            (Type::Result(src_ok, src_err), Type::Result(dst_ok, dst_err)) => {
                let ok_c = if **src_ok == Type::Nil || **dst_ok == Type::Nil || src_ok == dst_ok {
                    None
                } else {
                    let probe = LoweredExpr::new("__v".to_string(), (**src_ok).clone(), true);
                    let c = self.coerce_expr(loc, probe, dst_ok)?;
                    (c.code != "__v").then_some(c.code)
                };
                let err_c = if **src_err == Type::Nil || **dst_err == Type::Nil || src_err == dst_err {
                    None
                } else {
                    let probe = LoweredExpr::new("__e".to_string(), (**src_err).clone(), true);
                    let c = self.coerce_expr(loc, probe, dst_err)?;
                    (c.code != "__e").then_some(c.code)
                };
                let mut code = expr.code;
                if let Some(oc) = ok_c {
                    code = format!("{code}.map(|__v| {oc})");
                }
                if let Some(ec) = err_c {
                    code = format!("{code}.map_err(|__e| {ec})");
                }
                Ok(LoweredExpr::new(code, target.clone(), true))
            }
            (_, Type::Opt(inner)) => {
                let inner_c = self.coerce_expr(loc, expr, inner)?;
                Ok(LoweredExpr::new(
                    format!("Some({})", self.own_value(&inner_c)),
                    target.clone(),
                    true,
                ))
            }
            _ if matches!(expr.ty, Type::Opt(_) | Type::Nil) && !matches!(target, Type::Opt(_)) => {
                let related = self.nil_origin_related(expr.source_var.as_deref());
                let fixes = self.nil_default_fixes(loc, &expr.ty, target);
                Err(self.bad_with_context(
                    loc,
                    format!("type mismatch: expected `{}`, got `{}`", target.rust_type(), expr.ty.rust_type()),
                    related,
                    fixes,
                ))
            }
            _ => Err(self.bad(
                loc,
                format!("type mismatch: expected `{}`, got `{}`", target.rust_type(), expr.ty.rust_type()),
            )),
        }
    }

    pub(super) fn lower_unary_neg(
        &mut self,
        loc: &ruby_prism::Location<'_>,
        recv: LoweredExpr,
    ) -> Result<LoweredExpr, CompileError> {
        match recv.ty {
            Type::Scalar(ScalarType::I32) => {
                self.record_checked_op("neg:i32");
                Ok(LoweredExpr::new(
                    format!("checked_neg_i32({})?", recv.code),
                    Type::i32(),
                    true,
                ))
            }
            Type::IntLit => {
                if let Some(neg) = recv.int_lit.and_then(|v| v.checked_neg()) {
                    if i64::try_from(neg).is_ok() {
                        return Ok(LoweredExpr::int_lit(format!("({neg})"), neg));
                    }
                }
                self.record_checked_op("neg:i64");
                Ok(LoweredExpr::new(
                    format!("checked_neg_i64({})?", recv.code),
                    Type::i64(),
                    true,
                ))
            }
            Type::Scalar(ScalarType::I64) => {
                self.record_checked_op("neg:i64");
                Ok(LoweredExpr::new(
                    format!("checked_neg_i64({})?", recv.code),
                    Type::i64(),
                    true,
                ))
            }
            Type::Scalar(ScalarType::F64) => Ok(LoweredExpr::new(
                format!("(-{})", recv.wrap()),
                Type::f64(),
                true,
            )),
            other => Err(self.bad(
                loc,
                format!("unary `-` requires a numeric operand, got `{}`", other.rust_type()),
            )),
        }
    }

    pub(super) fn lower_unary_bitnot(
        &self,
        loc: &ruby_prism::Location<'_>,
        recv: LoweredExpr,
    ) -> Result<LoweredExpr, CompileError> {
        match recv.ty {
            Type::Scalar(ScalarType::I32) => Ok(LoweredExpr::new(
                format!("(!{})", recv.wrap()),
                Type::i32(),
                true,
            )),
            Type::Scalar(ScalarType::I64) => Ok(LoweredExpr::new(
                format!("(!{})", recv.wrap()),
                Type::i64(),
                true,
            )),
            Type::IntLit => Ok(LoweredExpr::new(
                format!("(!{})", typed_int_lit_code(&recv, &Type::i64())),
                Type::i64(),
                true,
            )),
            Type::Scalar(ScalarType::F64) => Err(self.bad(
                loc,
                "unary `~` requires an integer operand (`i32` or `i64`), got `f64`; convert explicitly with `.to_i`",
            )),
            other => Err(self.bad(
                loc,
                format!(
                    "unary `~` requires an integer operand (`i32` or `i64`), got `{}`",
                    other.rust_type()
                ),
            )),
        }
    }

    fn unify_int_op(
        &self,
        loc: &ruby_prism::Location<'_>,
        a: &Type,
        b: &Type,
        op: &str,
    ) -> Result<Type, CompileError> {
        match (a, b) {
            (Type::IntLit, Type::IntLit) => Ok(Type::i64()),
            (Type::Scalar(ScalarType::I32), Type::Scalar(ScalarType::I32) | Type::IntLit)
            | (Type::IntLit, Type::Scalar(ScalarType::I32)) => Ok(Type::i32()),
            (Type::Scalar(ScalarType::I64), Type::Scalar(ScalarType::I64) | Type::IntLit)
            | (Type::IntLit, Type::Scalar(ScalarType::I64)) => Ok(Type::i64()),
            _ if *a == Type::f64() || *b == Type::f64() => Err(self.bad(
                loc,
                format!(
                    "bitwise operator `{op}` requires integer operands (`i32` or `i64`), got `{}` and `{}`; convert explicitly with `.to_i`",
                    a.rust_type(),
                    b.rust_type()
                ),
            )),
            _ => Err(self.bad(
                loc,
                format!(
                    "bitwise operator `{op}` requires matching integer operands (`i32` or `i64`), got `{}` and `{}`",
                    a.rust_type(),
                    b.rust_type()
                ),
            )),
        }
    }

    fn require_shift_int(&self, loc: &ruby_prism::Location<'_>, ty: &Type, op: &str, role: &str) -> Result<Type, CompileError> {
        match ty {
            Type::Scalar(ScalarType::I32) => Ok(Type::i32()),
            Type::Scalar(ScalarType::I64) | Type::IntLit => Ok(Type::i64()),
            Type::Scalar(ScalarType::F64) => Err(self.bad(
                loc,
                format!("bitwise operator `{op}` requires an integer {role} (`i32` or `i64`), got `f64`; convert explicitly with `.to_i`"),
            )),
            other => Err(self.bad(
                loc,
                format!("bitwise operator `{op}` requires an integer {role} (`i32` or `i64`), got `{}`", other.rust_type()),
            )),
        }
    }

    pub(crate) fn lower_binary_op(
        &mut self,
        loc: &ruby_prism::Location<'_>,
        op: &str,
        lhs: LoweredExpr,
        rhs: LoweredExpr,
    ) -> Result<LoweredExpr, CompileError> {
        self.check_secret_binary_op(loc, op, &lhs.ty, &rhs.ty)?;
        if is_duration(&lhs.ty) && is_duration(&rhs.ty) {
            match op {
                "+" => return Ok(LoweredExpr::new(format!("{}.saturating_add({})", lhs.wrap(), rhs.wrap()), duration_type(), true)),
                "-" => return Ok(LoweredExpr::new(format!("{}.saturating_sub({})", lhs.wrap(), rhs.wrap()), duration_type(), true)),
                "==" | "!=" | "<" | "<=" | ">" | ">=" => return Ok(LoweredExpr::new(format!("({} {op} {})", lhs.wrap(), rhs.wrap()), Type::bool(), true)),
                _ => {}
            }
        }
        if op == "*" && is_duration(&lhs.ty) && matches!(rhs.ty, Type::Scalar(ScalarType::I32 | ScalarType::I64) | Type::IntLit) {
            let rc = if rhs.ty == Type::IntLit { typed_int_lit_code(&rhs, &Type::i64()) } else { rhs.wrap() };
            return Ok(LoweredExpr::new(format!("{}.saturating_mul(u32::try_from({rc}.max(0)).unwrap_or(u32::MAX))", lhs.wrap()), duration_type(), true));
        }

        // Set algebra operators (|, &, -)
        if matches!(op, "|" | "&" | "-") {
            if let Type::Set(elem) = lhs.ty.clone() {
                return self.lower_set_binary_op(loc, op, lhs, rhs, &elem);
            }
        }

        // String concatenation
        if op == "+" && is_string_like(&lhs.ty) && is_string_like(&rhs.ty) {
            return Ok(LoweredExpr::new(
                format!("format!(\"{{}}{{}}\", {}, {})", lhs.code, rhs.code),
                Type::string(),
                true,
            ));
        }

        // Arithmetic operators
        if matches!(op, "+" | "-" | "*" | "/" | "%") {
            let ty = self.unify_numeric(loc, &lhs.ty, &rhs.ty, op)?;
            let l = self.coerce_expr(loc, lhs, &ty)?;
            let r = self.coerce_expr(loc, rhs, &ty)?;
            match ty {
                Type::Scalar(ScalarType::I32) | Type::Scalar(ScalarType::I64) => {
                    let suffix = if ty == Type::i32() { "i32" } else { "i64" };
                    let kind = match op {
                        "+" => "add",
                        "-" => "sub",
                        "*" => "mul",
                        "/" => "div",
                        "%" => "rem",
                        _ => unreachable!(),
                    };
                    self.record_checked_op(&format!("{kind}:{suffix}"));
                    return Ok(LoweredExpr::new(
                        format!("checked_{kind}_{suffix}({}, {})?", l.code, r.code),
                        ty,
                        true,
                    ));
                }
                Type::Scalar(ScalarType::F64) => {
                    return Ok(LoweredExpr::new(
                        format!("({} {op} {})", l.wrap(), r.wrap()),
                        Type::f64(),
                        true,
                    ));
                }
                _ => unreachable!(),
            }
        }

        // Bitwise operators (&, |, ^)
        if matches!(op, "&" | "|" | "^") {
            let both_lit = lhs.ty == Type::IntLit && rhs.ty == Type::IntLit;
            let ty = self.unify_int_op(loc, &lhs.ty, &rhs.ty, op)?;
            let l = self.coerce_expr(loc, lhs, &ty)?;
            let r = self.coerce_expr(loc, rhs, &ty)?;
            let lc = if both_lit { typed_int_lit_code(&l, &ty) } else { l.wrap() };
            return Ok(LoweredExpr::new(
                format!("({lc} {op} {})", r.wrap()),
                ty,
                true,
            ));
        }

        // Checked bit shifts (<<, >>): inline self-contained checks (no extra checked_ops key)
        if matches!(op, "<<" | ">>") {
            let lhs_ty = self.require_shift_int(loc, &lhs.ty, op, "left operand")?;
            let rhs_ty = self.require_shift_int(loc, &rhs.ty, op, "shift count")?;
            let method = if op == "<<" { "checked_shl" } else { "checked_shr" };
            let lc = strip_single_outer_parens(&lhs.code);
            let rc = strip_single_outer_parens(&rhs.code);
            self.fallible = true;
            self.escape_count += 1;
            return Ok(LoweredExpr::new(
                format!(
                    "{{ let __lhs: {} = {lc}; let __rhs: {} = {rc}; let __s = u32::try_from(__rhs).map_err(|_| \"error: shift count out of range in `{op}`\".to_string())?; __lhs.{method}(__s).ok_or_else(|| \"error: shift overflow in `{op}`\".to_string())? }}",
                    lhs_ty.rust_type(),
                    rhs_ty.rust_type(),
                ),
                lhs_ty,
                true,
            ));
        }

        // Equality comparisons
        if matches!(op, "==" | "!=") {
            if matches!(lhs.ty, Type::Opt(_)) && rhs.ty == Type::Nil {
                let m = if op == "==" { "is_none" } else { "is_some" };
                return Ok(LoweredExpr::new(format!("{}.{m}()", lhs.wrap()), Type::bool(), true));
            }
            if lhs.ty == Type::Nil && matches!(rhs.ty, Type::Opt(_)) {
                let m = if op == "==" { "is_none" } else { "is_some" };
                return Ok(LoweredExpr::new(format!("{}.{m}()", rhs.wrap()), Type::bool(), true));
            }
            if is_string_like(&lhs.ty) && is_string_like(&rhs.ty) {
                return Ok(LoweredExpr::new(
                    format!("({} {op} {})", lhs.as_str_ref(), rhs.as_str_ref()),
                    Type::bool(),
                    true,
                ));
            }
            if lhs.ty == rhs.ty && matches!(&lhs.ty, Type::Opaque(n) if n == "Vec<u8>") {
                return Ok(LoweredExpr::new(format!("(&*{} {op} &*{})", lhs.wrap(), rhs.wrap()), Type::bool(), true));
            }
            if lhs.ty == rhs.ty && matches!(lhs.ty, Type::Newtype { inner: ScalarType::String, .. }) {
                return Ok(LoweredExpr::new(
                    format!("({}.as_str() {op} {}.as_str())", lhs.wrap(), rhs.wrap()),
                    Type::bool(),
                    true,
                ));
            }
            let ty = self.unify_types(loc, &lhs.ty, &rhs.ty)?;
            let l = self.coerce_expr(loc, lhs, &ty)?;
            let r = self.coerce_expr(loc, rhs, &ty)?;
            let (lc, rc) = if matches!(ty, Type::TaggedEnum(_) | Type::Result(_, _) | Type::Map(_) | Type::Set(_)) {
                (owned_expr(&l), owned_expr(&r))
            } else {
                (l.wrap(), r.wrap())
            };
            return Ok(LoweredExpr::new(
                format!("({lc} {op} {rc})"),
                Type::bool(),
                true,
            ));
        }

        // Ordering comparisons
        if is_string_like(&lhs.ty) && is_string_like(&rhs.ty) {
            return Ok(LoweredExpr::new(
                format!("({} {op} {})", lhs.as_str_ref(), rhs.as_str_ref()),
                Type::bool(),
                true,
            ));
        }
        if lhs.ty == rhs.ty {
            match lhs.ty {
                Type::Newtype { inner: ScalarType::I32 | ScalarType::I64 | ScalarType::F64, .. } => {
                    return Ok(LoweredExpr::new(format!("({} {op} {})", lhs.wrap(), rhs.wrap()), Type::bool(), true));
                }
                Type::Newtype { inner: ScalarType::String, .. } => {
                    return Ok(LoweredExpr::new(format!("({}.as_str() {op} {}.as_str())", lhs.wrap(), rhs.wrap()), Type::bool(), true));
                }
                _ => {}
            }
        }
        let ty = self.unify_numeric(loc, &lhs.ty, &rhs.ty, op)?;
        let l = self.coerce_expr(loc, lhs, &ty)?;
        let r = self.coerce_expr(loc, rhs, &ty)?;
        Ok(LoweredExpr::new(
            format!("({} {op} {})", l.wrap(), r.wrap()),
            Type::bool(),
            true,
        ))
    }

    fn nil_default_fixes(&self, loc: &ruby_prism::Location<'_>, src_ty: &Type, target: &Type) -> Vec<Fix> {
        let Type::Opt(inner) = src_ty else { return Vec::new(); };
        if **inner != *target { return Vec::new(); }
        let (start, end) = crate::prism_util::loc_byte_range(self.config.source, loc);
        let slice = self.config.source.get(start..end).unwrap_or("").trim();
        if slice.is_empty() || slice.contains('\n') { return Vec::new(); }
        let (def, label) = match target {
            Type::Scalar(ScalarType::String) => ("\"\"", "provide default empty string with `|| \"\"`"),
            Type::Scalar(ScalarType::I32 | ScalarType::I64) => ("0", "provide default `0` with `|| 0`"),
            Type::Scalar(ScalarType::F64) => ("0.0", "provide default `0.0` with `|| 0.0`"),
            Type::Scalar(ScalarType::Bool) => ("false", "provide default `false` with `|| false`"),
            _ => return Vec::new(),
        };
        let lhs = if slice.chars().any(char::is_whitespace) { format!("({slice})") } else { slice.to_string() };
        let span = crate::prism_util::node_span(&self.index, self.config.source, loc);
        vec![Fix { span, replacement: format!("{lhs} || {def}"), label: label.to_string() }]
    }

    fn unify_result_slot(
        &self,
        loc: &ruby_prism::Location<'_>,
        a: &Type,
        b: &Type,
    ) -> Result<Type, CompileError> {
        match (a, b) {
            (Type::Nil, other) | (other, Type::Nil) => Ok(other.clone()),
            _ => self.unify_types(loc, a, b),
        }
    }
}

pub(crate) fn default_int_lit(ty: Type) -> Type {
    match ty {
        Type::IntLit => Type::i64(),
        Type::Opt(inner) => Type::opt(default_int_lit(*inner)),
        Type::List(inner) => Type::list(default_int_lit(*inner)),
        Type::Map(val) => Type::map(default_int_lit(*val)),
        Type::Set(elem) => Type::set(default_int_lit(*elem)),
        Type::Result(ok, err) => Type::result(default_int_lit(*ok), default_int_lit(*err)),
        other => other,
    }
}

pub(crate) fn finalize_inferred_type(ty: Type) -> Type {
    match ty {
        Type::Result(ok, err) => {
            let o = if *ok == Type::Nil { Type::Unit } else { finalize_inferred_type(*ok) };
            let e = if *err == Type::Nil { Type::string() } else { finalize_inferred_type(*err) };
            Type::result(o, e)
        }
        Type::Opt(inner) => Type::opt(finalize_inferred_type(*inner)),
        Type::List(inner) => Type::list(finalize_inferred_type(*inner)),
        Type::Map(val) => Type::map(finalize_inferred_type(*val)),
        Type::Set(elem) => Type::set(finalize_inferred_type(*elem)),
        other => other,
    }
}


fn duration_type() -> Type {
    Type::Opaque("std::time::Duration".to_string())
}

fn is_duration(ty: &Type) -> bool {
    matches!(ty, Type::Opaque(n) if n == "std::time::Duration")
}

pub(super) fn is_string_like(ty: &Type) -> bool {
    *ty == Type::string() || matches!(ty, Type::Enum { scalar: ScalarType::String, .. })
}

pub(super) fn typed_int_lit_code(expr: &LoweredExpr, ty: &Type) -> String {
    let suffix = if *ty == Type::i32() { "i32" } else { "i64" };
    match expr.int_lit {
        Some(v) if *ty == Type::i64() && v == i128::from(i64::MIN) => "i64::MIN".to_string(),
        Some(v) if *ty == Type::i32() && v == i128::from(i32::MIN) => "i32::MIN".to_string(),
        Some(v) if v < 0 => format!("({v}_{suffix})"),
        Some(v) => format!("{v}_{suffix}"),
        None => format!("({} as {suffix})", expr.code),
    }
}

pub(super) fn f64_recv_code(expr: &LoweredExpr) -> String {
    let inner = strip_single_outer_parens(&expr.code);
    let looks_lit = inner.bytes().next().is_some_and(|b| b.is_ascii_digit() || b == b'-');
    if looks_lit && !inner.ends_with("f64") && inner.parse::<f64>().is_ok() {
        if inner.starts_with('-') {
            format!("({inner}_f64)")
        } else {
            format!("{inner}_f64")
        }
    } else {
        expr.wrap()
    }
}
