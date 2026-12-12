use super::const_eval::{int_float_mix, mix_hint};
use super::*;
use crate::ir::{BinOp, Expr, ExprKind, LiteralVal, UnaryOp};
use crate::reader::{LogicalOp, RawExpr};
use crate::types::resolve_swizzle;

impl<'a> Analyzer<'a> {
    pub(super) fn eval_const_int_expr(&mut self, expr: &RawExpr) -> Option<i64> {
        let ir = self.analyze_expr(expr).ok()?;
        if ir.ty != GlslType::Int {
            return None;
        }
        match self.const_eval(&ir) {
            Some(ConstVal::Int(v)) => Some(v),
            _ => None,
        }
    }

    pub(super) fn analyze_expr(&mut self, expr: &RawExpr) -> Result<Expr, CompileError> {
        match expr {
            RawExpr::Float(v, _) => Ok(Expr::new(
                GlslType::Float,
                ExprKind::Literal(LiteralVal::Float(*v)),
            )),
            RawExpr::Int(v, _) => Ok(Expr::new(
                GlslType::Int,
                ExprKind::Literal(LiteralVal::Int(*v)),
            )),
            RawExpr::Bool(b, _) => Ok(Expr::new(
                GlslType::Bool,
                ExprKind::Literal(LiteralVal::Bool(*b)),
            )),
            RawExpr::Array(elems, loc) => self.analyze_array_literal(elems, loc),
            RawExpr::LocalVar(name, loc) => self.resolve_identifier(loc, name),
            RawExpr::Const(name, loc) => self.resolve_constant(loc, name),
            RawExpr::Logical {
                op,
                left,
                right,
                loc: _,
            } => {
                let l = self.analyze_expr(left)?;
                let r = self.analyze_expr(right)?;
                let bin = match op {
                    LogicalOp::And => BinOp::And,
                    LogicalOp::Or => BinOp::Or,
                };
                self.check_type_match(
                    left,
                    left.loc(),
                    &GlslType::Bool,
                    &l.ty,
                    &format!("left operand of `{}`", bin.as_str()),
                )?;
                self.check_type_match(
                    right,
                    right.loc(),
                    &GlslType::Bool,
                    &r.ty,
                    &format!("right operand of `{}`", bin.as_str()),
                )?;
                Ok(Expr::new(
                    GlslType::Bool,
                    ExprKind::Binary {
                        op: bin,
                        left: Box::new(l),
                        right: Box::new(r),
                    },
                ))
            }
            RawExpr::Ternary {
                cond,
                then_expr,
                else_expr,
                loc,
            } => {
                let c = self.analyze_expr(cond)?;
                self.check_type_match(cond, cond.loc(), &GlslType::Bool, &c.ty, "ternary condition")?;
                let t = self.analyze_expr(then_expr)?;
                let e = self.analyze_expr(else_expr)?;
                self.check_non_shader_op(loc, &t.ty, "?:")?;
                self.check_type_match(
                    else_expr,
                    else_expr.loc(),
                    &t.ty,
                    &e.ty,
                    "ternary branches",
                )?;
                let ty = t.ty.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Ternary {
                        cond: Box::new(c),
                        then_expr: Box::new(t),
                        else_expr: Box::new(e),
                    },
                ))
            }
            RawExpr::Range { loc, .. } => Err(self.raw.bad(
                loc,
                "E-GLSL-EXPR",
                "range literal is only valid on bounded `.each` loops",
            )),
            RawExpr::Call {
                receiver,
                name,
                args,
                kw_args,
                has_parens,
                has_block,
                loc,
            } => self.analyze_call(
                receiver.as_deref(),
                name,
                args,
                kw_args.as_deref(),
                *has_parens,
                *has_block,
                loc,
            ),
        }
    }

    pub(super) fn analyze_array_literal(
        &mut self,
        elems: &[RawExpr],
        loc: &RawLoc,
    ) -> Result<Expr, CompileError> {
        if elems.is_empty() {
            return Err(self.raw.bad(loc, "E-GLSL-TYPE", "array literal cannot be empty"));
        }
        let mut typed = Vec::with_capacity(elems.len());
        for el in elems {
            typed.push(self.analyze_expr(el)?);
        }
        let first_ty = typed[0].ty.clone();
        self.check_array_elem_type(loc, &first_ty)?;
        for (i, (raw_el, ir_el)) in elems.iter().zip(&typed).enumerate() {
            self.check_type_match(
                raw_el,
                raw_el.loc(),
                &first_ty,
                &ir_el.ty,
                &format!("array literal element {i}"),
            )?;
        }
        let arr_ty = GlslType::Array(Box::new(first_ty), typed.len());
        Ok(Expr::new(arr_ty, ExprKind::ArrayLiteral { elements: typed }))
    }

    pub(super) fn resolve_constant(&self, loc: &RawLoc, name: &str) -> Result<Expr, CompileError> {
        if let Some(c) = self.visible_consts.get(name) {
            return Ok(Expr::new(
                c.ty.clone(),
                ExprKind::Var {
                    name: name.to_string(),
                    kind: VarKind::Const,
                },
            ));
        }
        let cands: Vec<&str> = self.visible_consts.keys().map(String::as_str).collect();
        Err(self.raw.bad_suggest(
            loc,
            "E-GLSL-UNDEF",
            format!("undefined constant `{name}`"),
            name,
            cands,
        ))
    }

    pub(super) fn resolve_identifier(&self, loc: &RawLoc, name: &str) -> Result<Expr, CompileError> {
        if let Some((_, kind, ty)) = self.lookup_scope_var_info(name) {
            return Ok(Expr::new(
                ty,
                ExprKind::Var {
                    name: name.to_string(),
                    kind,
                },
            ));
        }
        if let Some(c) = self.visible_consts.get(name) {
            return Ok(Expr::new(
                c.ty.clone(),
                ExprKind::Var {
                    name: name.to_string(),
                    kind: VarKind::Const,
                },
            ));
        }
        if let Some(u) = self.uniforms.get(name) {
            if self.stage == Stage::Const {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-CONST",
                    format!("cannot reference uniform `{name}` in a `const` initializer"),
                ));
            }
            return Ok(Expr::new(
                u.ty.clone(),
                ExprKind::Var {
                    name: name.to_string(),
                    kind: VarKind::Uniform,
                },
            ));
        }
        if let Some(res) = self.try_resolve_compute_ident(loc, name) { return res; }
        if let Some(v) = self.varyings.get(name) {
            if matches!(self.stage, Stage::Fragment | Stage::Vertex) {
                return Ok(Expr::new(
                    v.ty.clone(),
                    ExprKind::Var {
                        name: name.to_string(),
                        kind: VarKind::Varying,
                    },
                ));
            }
            return Err(self.raw.bad(
                loc,
                "E-GLSL-STAGE",
                format!(
                    "varying `{name}` cannot be accessed directly in {}; pass it as a parameter",
                    self.stage.as_str()
                ),
            ));
        }
        if let Some(canon) = canonical_stage_builtin(name) {
            match (self.stage, canon) {
                (Stage::Fragment, "frag_coord") => {
                    return Ok(Expr::new(
                        GlslType::Vec4,
                        ExprKind::Var {
                            name: "frag_coord".to_string(),
                            kind: VarKind::Builtin,
                        },
                    ));
                }
                (Stage::Fragment, "front_facing") => {
                    return Ok(Expr::new(
                        GlslType::Bool,
                        ExprKind::Var {
                            name: "front_facing".to_string(),
                            kind: VarKind::Builtin,
                        },
                    ));
                }
                (Stage::Vertex, "vertex_id") => {
                    return Ok(Expr::new(
                        GlslType::Int,
                        ExprKind::Var {
                            name: "vertex_id".to_string(),
                            kind: VarKind::Builtin,
                        },
                    ));
                }
                (Stage::Compute, c) => return self.resolve_compute_stage_builtin(loc, name, c),
                _ => {
                    return Err(self.raw.bad(
                        loc,
                        "E-GLSL-STAGE",
                        format!(
                            "stage builtin `{name}` is not available in {}; pass it as a parameter",
                            self.stage.as_str()
                        ),
                    ));
                }
            }
        }
        Err(self.raw.bad_suggest(
            loc,
            "E-GLSL-UNDEF",
            format!("undefined variable `{name}`"),
            name,
            self.visible_names(),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn analyze_call(
        &mut self,
        receiver: Option<&RawExpr>,
        name: &str,
        args: &[RawExpr],
        kw_args: Option<&[(String, RawLoc, RawExpr)]>,
        has_parens: bool,
        has_block: bool,
        loc: &RawLoc,
    ) -> Result<Expr, CompileError> {
        if let Some(RawExpr::Const(sname, _)) = receiver {
            if name == "new" && self.structs.contains_key(sname) {
                return self.analyze_struct_ctor(loc, sname, args, kw_args);
            }
        }

        if let Some(recv) = receiver {
            if args.is_empty() && kw_args.is_none() && matches!(name, "-@" | "+@" | "!" | "~") {
                return self.analyze_unary(loc, recv, name);
            }
            if args.len() == 1 && kw_args.is_none() {
                if let Some(bin_op) = super::bitwise::map_binary_op(name) {
                    let l = self.analyze_expr(recv)?;
                    let r = self.analyze_expr(&args[0])?;
                    let ty = self.check_binary_op(loc, bin_op, &l, &r, &args[0])?;
                    return Ok(Expr::new(
                        ty,
                        ExprKind::Binary {
                            op: bin_op,
                            left: Box::new(l),
                            right: Box::new(r),
                        },
                    ));
                }
            }
            if name == "[]" {
                return self.analyze_index(loc, recv, args);
            }
            if args.is_empty() && kw_args.is_none() && !has_block {
                return self.analyze_member_access(loc, recv, name);
            }
            return Err(self.raw.bad(
                loc,
                "E-GLSL-EXPR",
                format!("unsupported method call `.{name}` in shader"),
            ));
        }

        if name == "discard" && !self.identifier_in_scope("discard") {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-EXPR",
                "`discard` is a statement and cannot be used as an expression",
            ));
        }

        if args.is_empty() && kw_args.is_none() && !has_parens && !has_block {
            if self.identifier_in_scope(name) {
                return self.resolve_identifier(loc, name);
            }
            if let Some(res) = self.try_resolve_bare_compute_call(loc, name) { return res; }
            if self.fns.contains_key(name) {
                return self.analyze_user_fn_call(loc, name, &[]);
            }
            return Err(self.raw.bad_suggest(
                loc,
                "E-GLSL-UNDEF",
                format!("undefined variable or function `{name}`"),
                name,
                self.visible_names(),
            ));
        }

        if self.structs.contains_key(name) {
            return self.analyze_struct_ctor(loc, name, args, kw_args);
        }

        if SCALAR_CASTS.contains(&name) {
            return self.analyze_scalar_cast(loc, name, args);
        }
        if let Some(ty) = GlslType::from_builtin(name) {
            if ty.is_vector() {
                return self.analyze_vec_ctor(loc, name, ty, args);
            }
            if ty.is_matrix() {
                return self.analyze_mat_ctor(loc, name, ty, args);
            }
        }

        if name == "safe_pow" {
            return self.analyze_safe_pow(loc, args);
        }
        if name == "safe_atan" {
            return self.analyze_safe_atan(loc, args);
        }
        if name == "sample" {
            return self.analyze_sample_call(loc, args);
        }

        let canonical = canonical_builtin(name);
        if is_all_builtin_name(canonical) {
            return self.analyze_builtin_call(loc, canonical, args);
        }

        if self.fns.contains_key(name) {
            return self.analyze_user_fn_call(loc, name, args);
        }

        Err(self.raw.bad_suggest(
            loc,
            "E-GLSL-UNDEF",
            format!("unknown function `{name}`"),
            name,
            self.visible_names(),
        ))
    }

    pub(super) fn analyze_unary(
        &mut self,
        loc: &RawLoc,
        recv: &RawExpr,
        op: &str,
    ) -> Result<Expr, CompileError> {
        let operand = self.analyze_expr(recv)?;
        match op {
            "-@" => {
                if operand.ty == GlslType::Bool
                    || operand.ty.is_bool_like()
                    || operand.ty.is_uint_like()
                    || !operand.ty.is_numeric()
                {
                    return Err(self.raw.bad(
                        loc,
                        "E-GLSL-TYPE-MISMATCH",
                        format!("unary `-` cannot be applied to type `{}`", operand.ty),
                    ));
                }
                let ty = operand.ty.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Unary {
                        op: UnaryOp::Neg,
                        operand: Box::new(operand),
                    },
                ))
            }
            "+@" => {
                if !operand.ty.is_numeric() {
                    return Err(self.raw.bad(
                        loc,
                        "E-GLSL-TYPE-MISMATCH",
                        format!("unary `+` cannot be applied to type `{}`", operand.ty),
                    ));
                }
                Ok(operand)
            }
            "!" => {
                self.check_type_match(recv, recv.loc(), &GlslType::Bool, &operand.ty, "unary `!`")?;
                Ok(Expr::new(
                    GlslType::Bool,
                    ExprKind::Unary {
                        op: UnaryOp::Not,
                        operand: Box::new(operand),
                    },
                ))
            }
            "~" => self.analyze_bit_not(loc, operand),
            _ => unreachable!(),
        }
    }

    pub(super) fn check_binary_op(
        &self,
        loc: &RawLoc,
        op: BinOp,
        left: &Expr,
        right: &Expr,
        right_raw: &RawExpr,
    ) -> Result<GlslType, CompileError> {
        let lt = &left.ty;
        let rt = &right.ty;
        let op_s = op.as_str();

        if matches!(op, BinOp::Eq | BinOp::Ne) {
            self.check_non_shader_op(loc, lt, op_s)?;
            self.check_type_match(
                right_raw,
                right_raw.loc(),
                lt,
                rt,
                &format!("operator `{op_s}`"),
            )?;
            return Ok(GlslType::Bool);
        }

        if matches!(op, BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge) {
            if !lt.is_numeric_scalar() || !rt.is_numeric_scalar() {
                if int_float_mix(lt, rt) {
                    return Err(self.raw.bad(
                        loc,
                        "E-GLSL-TYPE-MIX",
                        format!(
                            "cannot mix `{lt}` and `{rt}` in `{op_s}`{}",
                            mix_hint(right_raw, lt, rt)
                        ),
                    ));
                }
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-TYPE-MISMATCH",
                    format!("comparison `{op_s}` requires numeric scalars, got `{lt}` and `{rt}`"),
                ));
            }
            self.check_type_match(
                right_raw,
                right_raw.loc(),
                lt,
                rt,
                &format!("comparison `{op_s}`"),
            )?;
            return Ok(GlslType::Bool);
        }

        if op.is_bitwise() {
            return self.check_bitwise_binary(loc, op, left, right);
        }

        if int_float_mix(lt, rt) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE-MIX",
                format!(
                    "cannot mix `{lt}` and `{rt}` in `{op_s}`{}",
                    mix_hint(right_raw, lt, rt)
                ),
            ));
        }

        if op == BinOp::Rem {
            if !((lt.is_int_like() && rt.is_int_like()) || (lt.is_uint_like() && rt.is_uint_like())) {
                let hint = if lt.is_float_like() || rt.is_float_like() {
                    "; use `mod(a, b)` for floats"
                } else {
                    ""
                };
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-TYPE-MISMATCH",
                    format!("operator `%` requires integer operands, got `{lt}` and `{rt}`{hint}"),
                ));
            }
            self.check_div_zero(loc, right)?;
            if lt == rt {
                return Ok(lt.clone());
            }
            if lt.is_vector() && lt.vec_elem().as_ref() == Some(rt) {
                return Ok(lt.clone());
            }
            if rt.is_vector() && rt.vec_elem().as_ref() == Some(lt) {
                return Ok(rt.clone());
            }
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE-MISMATCH",
                format!("incompatible operands `{lt}` and `{rt}` for `%`"),
            ));
        }

        if op == BinOp::Div {
            self.check_div_zero(loc, right)?;
        }

        if !lt.is_numeric() || !rt.is_numeric() {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE-MISMATCH",
                format!("operator `{op_s}` requires numeric operands, got `{lt}` and `{rt}`"),
            ));
        }

        if op == BinOp::Mul {
            if lt == rt && (lt.is_scalar() || lt.is_vector() || lt.is_matrix()) {
                return Ok(lt.clone());
            }
            if lt.is_vector() && lt.vec_elem().as_ref() == Some(rt) {
                return Ok(lt.clone());
            }
            if rt.is_vector() && rt.vec_elem().as_ref() == Some(lt) {
                return Ok(rt.clone());
            }
            if lt.is_matrix() && *rt == GlslType::Float {
                return Ok(lt.clone());
            }
            if *lt == GlslType::Float && rt.is_matrix() {
                return Ok(rt.clone());
            }
            if lt.is_matrix() && rt.is_float_like() && rt.is_vector() && lt.mat_dim() == rt.vec_dim()
            {
                return Ok(rt.clone());
            }
            if lt.is_float_like() && lt.is_vector() && rt.is_matrix() && lt.vec_dim() == rt.mat_dim()
            {
                return Ok(lt.clone());
            }
        } else {
            if lt == rt
                && (lt.is_scalar() || lt.is_vector() || (op != BinOp::Div && lt.is_matrix()))
            {
                return Ok(lt.clone());
            }
            if lt.is_vector() && lt.vec_elem().as_ref() == Some(rt) {
                return Ok(lt.clone());
            }
            if rt.is_vector() && rt.vec_elem().as_ref() == Some(lt) {
                return Ok(rt.clone());
            }
            if lt.is_matrix() && *rt == GlslType::Float {
                return Ok(lt.clone());
            }
        }

        Err(self.raw.bad(
            loc,
            "E-GLSL-TYPE-MISMATCH",
            format!("incompatible operands `{lt}` and `{rt}` for `{op_s}`"),
        ))
    }

    pub(super) fn analyze_index(
        &mut self,
        loc: &RawLoc,
        recv: &RawExpr,
        args: &[RawExpr],
    ) -> Result<Expr, CompileError> {
        if args.len() != 1 {
            return Err(self.raw.bad(loc, "E-GLSL-EXPR", "indexing expects 1 argument"));
        }
        let recv_ir = self.analyze_expr(recv)?;
        let idx_ir = self.analyze_expr(&args[0])?;
        let elem_ty = self.check_index_type(loc, &recv_ir, &idx_ir, args[0].loc())?;
        Ok(Expr::new(
            elem_ty,
            ExprKind::Index {
                receiver: Box::new(recv_ir),
                index: Box::new(idx_ir),
            },
        ))
    }

    pub(super) fn check_index_type(
        &self,
        loc: &RawLoc,
        recv_ir: &Expr,
        idx_ir: &Expr,
        idx_loc: &RawLoc,
    ) -> Result<GlslType, CompileError> {
        if !matches!(idx_ir.ty, GlslType::Int | GlslType::Uint) {
            return Err(self.raw.bad(
                idx_loc,
                "E-GLSL-TYPE-MISMATCH",
                format!("index must be `:int` or `:uint`, got `{}`", idx_ir.ty),
            ));
        }
        let const_idx = match self.const_eval(idx_ir) {
            Some(ConstVal::Int(i)) => Some(i),
            Some(ConstVal::Uint(u)) => Some(u as i64),
            _ => None,
        };
        match &recv_ir.ty {
            GlslType::Array(elem, size) => {
                if let Some(i) = const_idx {
                    if i < 0 || (i as usize) >= *size {
                        return Err(self.raw.bad(
                            idx_loc,
                            "E-GLSL-INDEX-OOB",
                            format!("array index {i} out of bounds for `{}`", recv_ir.ty),
                        ));
                    }
                }
                Ok((**elem).clone())
            }
            GlslType::RuntimeArray(elem) => self.check_runtime_array_index(idx_loc, &recv_ir.ty, elem, const_idx),
            t if t.is_vector() => {
                let dim = t.vec_dim().unwrap();
                if let Some(i) = const_idx {
                    if i < 0 || (i as usize) >= dim {
                        return Err(self.raw.bad(
                            idx_loc,
                            "E-GLSL-INDEX-OOB",
                            format!("vector index {i} out of bounds for `{t}`"),
                        ));
                    }
                }
                Ok(t.vec_elem().unwrap())
            }
            t if t.is_matrix() => {
                let dim = t.mat_dim().unwrap();
                if let Some(i) = const_idx {
                    if i < 0 || (i as usize) >= dim {
                        return Err(self.raw.bad(
                            idx_loc,
                            "E-GLSL-INDEX-OOB",
                            format!("matrix column index {i} out of bounds for `{t}`"),
                        ));
                    }
                }
                Ok(t.mat_col_type().unwrap())
            }
            other => Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE-MISMATCH",
                format!("cannot index into type `{other}`"),
            )),
        }
    }

    pub(super) fn analyze_member_access(
        &mut self,
        loc: &RawLoc,
        recv: &RawExpr,
        name: &str,
    ) -> Result<Expr, CompileError> {
        let recv_ir = self.analyze_expr(recv)?;
        if let GlslType::Struct(ref sname) = recv_ir.ty {
            if let Some(s) = self.structs.get(sname) {
                if let Some(field) = s.fields.iter().find(|f| f.name == name) {
                    return Ok(Expr::new(
                        field.ty.clone(),
                        ExprKind::FieldAccess {
                            receiver: Box::new(recv_ir),
                            field: field.name.clone(),
                        },
                    ));
                }
                let fnames: Vec<&str> = s.fields.iter().map(|f| f.name.as_str()).collect();
                return Err(self.raw.bad_suggest(
                    loc,
                    "E-GLSL-FIELD",
                    format!("struct `{sname}` has no field `{name}`"),
                    name,
                    fnames,
                ));
            }
        }
        if recv_ir.ty.is_vector() {
            let swz_ty = resolve_swizzle(&recv_ir.ty, name, false)
                .map_err(|msg| self.raw.bad(loc, "E-GLSL-SWIZZLE", msg))?;
            return Ok(Expr::new(
                swz_ty,
                ExprKind::Swizzle {
                    receiver: Box::new(recv_ir),
                    components: name.to_string(),
                },
            ));
        }
        Err(self.raw.bad(
            loc,
            "E-GLSL-FIELD",
            format!("type `{}` has no field or swizzle `.{name}`", recv_ir.ty),
        ))
    }
}
