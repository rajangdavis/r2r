use super::const_eval::{int_float_mix, mix_hint};
use super::*;
use crate::ir::{CallKind, Expr, ExprKind};
use crate::reader::RawExpr;
use crate::types::resolve_swizzle;

impl<'a> Analyzer<'a> {
    pub(super) fn analyze_struct_ctor(
        &mut self,
        loc: &RawLoc,
        struct_name: &str,
        args: &[RawExpr],
        kw_args: Option<&[(String, RawLoc, RawExpr)]>,
    ) -> Result<Expr, CompileError> {
        let s = self.structs[struct_name].clone();
        let ordered = if let Some(kws) = kw_args {
            let mut kw_map: BTreeMap<&str, &RawExpr> = BTreeMap::new();
            let fnames: Vec<&str> = s.fields.iter().map(|f| f.name.as_str()).collect();
            for (k, kloc, v) in kws {
                if !s.fields.iter().any(|f| f.name == *k) {
                    return Err(self.raw.bad_suggest(
                        kloc,
                        "E-GLSL-FIELD",
                        format!("unknown field `{k}` for struct `{struct_name}`"),
                        k,
                        fnames.iter().copied(),
                    ));
                }
                kw_map.insert(k.as_str(), v);
            }
            let mut out = Vec::with_capacity(s.fields.len());
            for f in &s.fields {
                let Some(val_raw) = kw_map.get(f.name.as_str()) else {
                    return Err(self.raw.bad(
                        loc,
                        "E-GLSL-STRUCT",
                        format!(
                            "missing field `{}` when constructing struct `{struct_name}`",
                            f.name
                        ),
                    ));
                };
                let val_ir = self.analyze_expr(val_raw)?;
                self.check_type_match(
                    val_raw,
                    val_raw.loc(),
                    &f.ty,
                    &val_ir.ty,
                    &format!("struct `{struct_name}.{}`", f.name),
                )?;
                out.push(val_ir);
            }
            out
        } else {
            if args.len() != s.fields.len() {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-STRUCT",
                    format!(
                        "struct `{struct_name}` expects {} arguments, got {}",
                        s.fields.len(),
                        args.len()
                    ),
                ));
            }
            let mut out = Vec::with_capacity(s.fields.len());
            for (f, a) in s.fields.iter().zip(args) {
                let val_ir = self.analyze_expr(a)?;
                self.check_type_match(
                    a,
                    a.loc(),
                    &f.ty,
                    &val_ir.ty,
                    &format!("struct `{struct_name}.{}`", f.name),
                )?;
                out.push(val_ir);
            }
            out
        };
        Ok(Expr::new(
            GlslType::Struct(struct_name.to_string()),
            ExprKind::Call {
                name: struct_name.to_string(),
                args: ordered,
                kind: CallKind::StructCtor,
            },
        ))
    }

    pub(super) fn analyze_scalar_cast(
        &mut self,
        loc: &RawLoc,
        name: &str,
        args: &[RawExpr],
    ) -> Result<Expr, CompileError> {
        if args.len() != 1 {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-CTOR",
                format!("`{name}()` expects 1 argument, got {}", args.len()),
            ));
        }
        let arg_ir = self.analyze_expr(&args[0])?;
        if !arg_ir.ty.is_non_void_scalar() {
            return Err(self.raw.bad(
                args[0].loc(),
                "E-GLSL-TYPE-MISMATCH",
                format!(
                    "`{name}()` expects a scalar argument, got `{}`",
                    arg_ir.ty
                ),
            ));
        }
        let target = GlslType::from_builtin(name).unwrap();
        Ok(Expr::new(
            target,
            ExprKind::Call {
                name: name.to_string(),
                args: vec![arg_ir],
                kind: CallKind::Ctor,
            },
        ))
    }

    pub(super) fn analyze_vec_ctor(
        &mut self,
        loc: &RawLoc,
        name: &str,
        target: GlslType,
        args: &[RawExpr],
    ) -> Result<Expr, CompileError> {
        if args.is_empty() {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-CTOR",
                format!("`{name}()` expects at least 1 argument"),
            ));
        }
        let (elem, dim) = target.vec_info().unwrap();
        let mut args_ir = Vec::with_capacity(args.len());
        for a in args {
            args_ir.push(self.analyze_expr(a)?);
        }
        if args_ir.len() == 1 && args_ir[0].ty.is_non_void_scalar() {
            self.check_type_match(
                &args[0],
                args[0].loc(),
                &elem,
                &args_ir[0].ty,
                &format!("`{name}()` scalar argument"),
            )?;
            return Ok(Expr::new(
                target,
                ExprKind::Call {
                    name: name.to_string(),
                    args: args_ir,
                    kind: CallKind::Ctor,
                },
            ));
        }
        let mut total = 0;
        for (raw_a, ir_a) in args.iter().zip(&args_ir) {
            let Some(a_scalar) = ir_a.ty.scalar_of() else {
                return Err(self.raw.bad(
                    raw_a.loc(),
                    "E-GLSL-CTOR",
                    format!("invalid argument type `{}` for `{name}()`", ir_a.ty),
                ));
            };
            if ir_a.ty.is_matrix() {
                return Err(self.raw.bad(
                    raw_a.loc(),
                    "E-GLSL-CTOR",
                    format!("invalid argument type `{}` for `{name}()`", ir_a.ty),
                ));
            }
            if a_scalar != elem {
                if int_float_mix(&elem, &ir_a.ty) {
                    return Err(self.raw.bad(
                        raw_a.loc(),
                        "E-GLSL-TYPE-MIX",
                        format!(
                            "`{name}()` expects `{elem}` components, got `{}`{}",
                            ir_a.ty,
                            mix_hint(raw_a, &elem, &ir_a.ty)
                        ),
                    ));
                }
                return Err(self.raw.bad(
                    raw_a.loc(),
                    "E-GLSL-TYPE-MISMATCH",
                    format!(
                        "`{name}()` expects `{elem}` components, got `{}`",
                        ir_a.ty
                    ),
                ));
            }
            total += ir_a.ty.component_count().unwrap_or(0);
        }
        if total != dim {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-CTOR",
                format!(
                    "`{name}()` expects {dim} components total (or 1 scalar), got {total}"
                ),
            ));
        }
        Ok(Expr::new(
            target,
            ExprKind::Call {
                name: name.to_string(),
                args: args_ir,
                kind: CallKind::Ctor,
            },
        ))
    }

    pub(super) fn analyze_mat_ctor(
        &mut self,
        loc: &RawLoc,
        name: &str,
        target: GlslType,
        args: &[RawExpr],
    ) -> Result<Expr, CompileError> {
        if args.is_empty() {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-CTOR",
                format!("`{name}()` expects at least 1 argument"),
            ));
        }
        let dim = target.mat_dim().unwrap();
        let mut args_ir = Vec::with_capacity(args.len());
        for a in args {
            args_ir.push(self.analyze_expr(a)?);
        }
        if args_ir.len() == 1 && (args_ir[0].ty == GlslType::Float || args_ir[0].ty.is_matrix()) {
            return Ok(Expr::new(
                target,
                ExprKind::Call {
                    name: name.to_string(),
                    args: args_ir,
                    kind: CallKind::Ctor,
                },
            ));
        }
        let mut total = 0;
        for (raw_a, ir_a) in args.iter().zip(&args_ir) {
            if !ir_a.ty.is_float_like() {
                if int_float_mix(&GlslType::Float, &ir_a.ty) {
                    return Err(self.raw.bad(
                        raw_a.loc(),
                        "E-GLSL-TYPE-MIX",
                        format!(
                            "`{name}()` expects float components, got `{}`{}",
                            ir_a.ty,
                            mix_hint(raw_a, &GlslType::Float, &ir_a.ty)
                        ),
                    ));
                }
                return Err(self.raw.bad(
                    raw_a.loc(),
                    "E-GLSL-TYPE-MISMATCH",
                    format!(
                        "`{name}()` expects float/vec components, got `{}`",
                        ir_a.ty
                    ),
                ));
            }
            total += ir_a.ty.component_count().unwrap_or(0);
        }
        let expected = dim * dim;
        if total != expected {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-CTOR",
                format!(
                    "`{name}()` expects {expected} float components (or 1 diagonal float), got {total}"
                ),
            ));
        }
        Ok(Expr::new(
            target,
            ExprKind::Call {
                name: name.to_string(),
                args: args_ir,
                kind: CallKind::Ctor,
            },
        ))
    }

    pub(super) fn analyze_safe_pow(&mut self, loc: &RawLoc, args: &[RawExpr]) -> Result<Expr, CompileError> {
        if args.len() != 2 {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-ARITY",
                "`safe_pow` expects 2 arguments (base, exp)",
            ));
        }
        let a0 = self.analyze_expr(&args[0])?;
        let a1 = self.analyze_expr(&args[1])?;
        self.check_float_like(&args[0], &a0.ty, "safe_pow")?;
        self.check_type_match(&args[1], args[1].loc(), &a0.ty, &a1.ty, "`safe_pow` exponent")?;
        self.uses_safe_pow = true;
        let ty = a0.ty.clone();
        Ok(Expr::new(
            ty,
            ExprKind::Call {
                name: "safe_pow".to_string(),
                args: vec![a0, a1],
                kind: CallKind::SafePow,
            },
        ))
    }

    pub(super) fn analyze_safe_atan(&mut self, loc: &RawLoc, args: &[RawExpr]) -> Result<Expr, CompileError> {
        if args.len() != 2 {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-ARITY",
                "`safe_atan` expects 2 arguments (y, x)",
            ));
        }
        let a0 = self.analyze_expr(&args[0])?;
        let a1 = self.analyze_expr(&args[1])?;
        self.check_float_like(&args[0], &a0.ty, "safe_atan")?;
        self.check_type_match(
            &args[1],
            args[1].loc(),
            &a0.ty,
            &a1.ty,
            "`safe_atan` second argument",
        )?;
        self.uses_safe_atan = true;
        let ty = a0.ty.clone();
        Ok(Expr::new(
            ty,
            ExprKind::Call {
                name: "safe_atan".to_string(),
                args: vec![a0, a1],
                kind: CallKind::SafeAtan,
            },
        ))
    }

    pub(super) fn analyze_builtin_call(
        &mut self,
        loc: &RawLoc,
        name: &str,
        args: &[RawExpr],
    ) -> Result<Expr, CompileError> {
        if let Some(res) = self.try_analyze_compute_builtin(loc, name, args) { return res; }
        let mut args_ir = Vec::with_capacity(args.len());
        for a in args {
            args_ir.push(self.analyze_expr(a)?);
        }

        if UNARY_FLOAT_BUILTINS.contains(&name) {
            self.expect_arity(loc, name, args.len(), 1)?;
            self.check_float_like(&args[0], &args_ir[0].ty, name)?;
            let ty = args_ir[0].ty.clone();
            return Ok(Expr::new(
                ty,
                ExprKind::Call {
                    name: name.to_string(),
                    args: args_ir,
                    kind: CallKind::Builtin,
                },
            ));
        }

        if UNARY_SIGNED_BUILTINS.contains(&name) {
            self.expect_arity(loc, name, args.len(), 1)?;
            let t = &args_ir[0].ty;
            if !t.is_float_like() && !t.is_int_like() {
                return Err(self.raw.bad(
                    args[0].loc(),
                    "E-GLSL-TYPE-MISMATCH",
                    format!("`{name}` expects float or signed int type, got `{t}`"),
                ));
            }
            let ty = t.clone();
            return Ok(Expr::new(
                ty,
                ExprKind::Call {
                    name: name.to_string(),
                    args: args_ir,
                    kind: CallKind::Builtin,
                },
            ));
        }

        if DERIV_BUILTINS.contains(&name) {
            self.expect_arity(loc, name, args.len(), 1)?;
            self.check_float_like(&args[0], &args_ir[0].ty, name)?;
            if matches!(self.stage, Stage::Vertex | Stage::Const | Stage::Compute) {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-DERIV-CONTROL",
                    format!("derivative `{name}` is only valid in fragment shaders"),
                ));
            }
            if self.is_non_uniform_control_flow() {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-DERIV-CONTROL",
                    format!(
                        "derivative `{name}` cannot be called inside non-uniform control flow (UB in GLSL/WGSL/Metal)"
                    ),
                ));
            }
            if let Some(ref fn_name) = self.current_fn {
                self.fn_uses_deriv.insert(fn_name.clone());
            }
            let ty = args_ir[0].ty.clone();
            return Ok(Expr::new(
                ty,
                ExprKind::Call {
                    name: name.to_string(),
                    args: args_ir,
                    kind: CallKind::Builtin,
                },
            ));
        }

        match name {
            "atan" => {
                if args.len() != 1 && args.len() != 2 {
                    return Err(self.raw.bad(
                        loc,
                        "E-GLSL-ARITY",
                        format!("`atan` expects 1 or 2 arguments, got {}", args.len()),
                    ));
                }
                self.check_float_like(&args[0], &args_ir[0].ty, "atan")?;
                if args.len() == 2 {
                    self.check_type_match(
                        &args[1],
                        args[1].loc(),
                        &args_ir[0].ty,
                        &args_ir[1].ty,
                        "`atan` second argument",
                    )?;
                    self.check_atan_zero(loc, &args_ir[0], &args_ir[1])?;
                }
                let ty = args_ir[0].ty.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: "atan".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "pow" => {
                self.expect_arity(loc, "pow", args.len(), 2)?;
                self.check_float_like(&args[0], &args_ir[0].ty, "pow")?;
                self.check_type_match(
                    &args[1],
                    args[1].loc(),
                    &args_ir[0].ty,
                    &args_ir[1].ty,
                    "`pow` exponent",
                )?;
                self.check_pow_positive(loc, &args_ir[0])?;
                let ty = args_ir[0].ty.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: "pow".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "mod" => {
                self.expect_arity(loc, "mod", args.len(), 2)?;
                self.check_float_like(&args[0], &args_ir[0].ty, "mod")?;
                if args_ir[1].ty != args_ir[0].ty && args_ir[1].ty != GlslType::Float {
                    self.check_type_match(
                        &args[1],
                        args[1].loc(),
                        &args_ir[0].ty,
                        &args_ir[1].ty,
                        "`mod` divisor",
                    )?;
                }
                self.check_div_zero(loc, &args_ir[1])?;
                let ty = args_ir[0].ty.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: "mod".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "min" | "max" => {
                self.expect_arity(loc, name, args.len(), 2)?;
                let t0 = &args_ir[0].ty;
                let t1 = &args_ir[1].ty;
                if !t0.is_numeric() || t0.is_matrix() {
                    return Err(self.raw.bad(
                        args[0].loc(),
                        "E-GLSL-TYPE-MISMATCH",
                        format!("`{name}` expects numeric scalar or vector, got `{t0}`"),
                    ));
                }
                if t0 != t1 && !(t0.is_vector() && t0.vec_elem().as_ref() == Some(t1)) {
                    self.check_type_match(
                        &args[1],
                        args[1].loc(),
                        t0,
                        t1,
                        &format!("`{name}` second argument"),
                    )?;
                }
                let ty = t0.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: name.to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "clamp" => {
                self.expect_arity(loc, "clamp", args.len(), 3)?;
                let t0 = &args_ir[0].ty;
                let t1 = &args_ir[1].ty;
                let t2 = &args_ir[2].ty;
                if !t0.is_numeric() || t0.is_matrix() {
                    return Err(self.raw.bad(
                        args[0].loc(),
                        "E-GLSL-TYPE-MISMATCH",
                        format!("`clamp` expects numeric scalar or vector, got `{t0}`"),
                    ));
                }
                if !(t0.is_vector()
                    && t0.vec_elem().as_ref() == Some(t1)
                    && t0.vec_elem().as_ref() == Some(t2))
                {
                    self.check_type_match(&args[1], args[1].loc(), t0, t1, "`clamp` min bound")?;
                    self.check_type_match(&args[2], args[2].loc(), t0, t2, "`clamp` max bound")?;
                }
                let ty = t0.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: "clamp".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "mix" => {
                self.expect_arity(loc, "mix", args.len(), 3)?;
                let t0 = &args_ir[0].ty;
                let t1 = &args_ir[1].ty;
                let t2 = &args_ir[2].ty;
                self.check_float_like(&args[0], t0, "mix")?;
                self.check_type_match(&args[1], args[1].loc(), t0, t1, "`mix` second argument")?;
                let valid_t2 = t2 == t0
                    || *t2 == GlslType::Float
                    || (t0.is_vector()
                        && t0
                            .vec_dim()
                            .and_then(|d| GlslType::vec_of(&GlslType::Bool, d))
                            .as_ref()
                            == Some(t2))
                    || (*t0 == GlslType::Float && *t2 == GlslType::Bool);
                if !valid_t2 {
                    self.check_type_match(&args[2], args[2].loc(), t0, t2, "`mix` blend factor")?;
                }
                let ty = t0.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: "mix".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "step" => {
                self.expect_arity(loc, "step", args.len(), 2)?;
                let t0 = &args_ir[0].ty;
                let t1 = &args_ir[1].ty;
                self.check_float_like(&args[1], t1, "step")?;
                if t0 != t1 && *t0 != GlslType::Float {
                    self.check_type_match(&args[0], args[0].loc(), t1, t0, "`step` edge")?;
                }
                let ty = t1.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: "step".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "smoothstep" => {
                self.expect_arity(loc, "smoothstep", args.len(), 3)?;
                let t0 = &args_ir[0].ty;
                let t1 = &args_ir[1].ty;
                let t2 = &args_ir[2].ty;
                self.check_float_like(&args[2], t2, "smoothstep")?;
                if !(*t0 == GlslType::Float && *t1 == GlslType::Float) {
                    self.check_type_match(&args[0], args[0].loc(), t2, t0, "`smoothstep` edge0")?;
                    self.check_type_match(&args[1], args[1].loc(), t2, t1, "`smoothstep` edge1")?;
                }
                self.check_smoothstep_order(loc, &args_ir[0], &args_ir[1])?;
                let ty = t2.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: "smoothstep".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "length" => {
                self.expect_arity(loc, "length", args.len(), 1)?;
                self.check_float_like(&args[0], &args_ir[0].ty, "length")?;
                Ok(Expr::new(
                    GlslType::Float,
                    ExprKind::Call {
                        name: "length".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "distance" | "dot" => {
                self.expect_arity(loc, name, args.len(), 2)?;
                self.check_float_like(&args[0], &args_ir[0].ty, name)?;
                self.check_type_match(
                    &args[1],
                    args[1].loc(),
                    &args_ir[0].ty,
                    &args_ir[1].ty,
                    &format!("`{name}` second argument"),
                )?;
                Ok(Expr::new(
                    GlslType::Float,
                    ExprKind::Call {
                        name: name.to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "cross" => {
                self.expect_arity(loc, "cross", args.len(), 2)?;
                self.check_type_match(
                    &args[0],
                    args[0].loc(),
                    &GlslType::Vec3,
                    &args_ir[0].ty,
                    "`cross` first argument",
                )?;
                self.check_type_match(
                    &args[1],
                    args[1].loc(),
                    &GlslType::Vec3,
                    &args_ir[1].ty,
                    "`cross` second argument",
                )?;
                Ok(Expr::new(
                    GlslType::Vec3,
                    ExprKind::Call {
                        name: "cross".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "normalize" => {
                self.expect_arity(loc, "normalize", args.len(), 1)?;
                self.check_float_like(&args[0], &args_ir[0].ty, "normalize")?;
                self.check_normalize_zero(loc, &args_ir[0])?;
                let ty = args_ir[0].ty.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: "normalize".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "reflect" => {
                self.expect_arity(loc, "reflect", args.len(), 2)?;
                self.check_float_like(&args[0], &args_ir[0].ty, "reflect")?;
                self.check_type_match(
                    &args[1],
                    args[1].loc(),
                    &args_ir[0].ty,
                    &args_ir[1].ty,
                    "`reflect` normal",
                )?;
                let ty = args_ir[0].ty.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: "reflect".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "refract" => {
                self.expect_arity(loc, "refract", args.len(), 3)?;
                self.check_float_like(&args[0], &args_ir[0].ty, "refract")?;
                self.check_type_match(
                    &args[1],
                    args[1].loc(),
                    &args_ir[0].ty,
                    &args_ir[1].ty,
                    "`refract` normal",
                )?;
                self.check_type_match(
                    &args[2],
                    args[2].loc(),
                    &GlslType::Float,
                    &args_ir[2].ty,
                    "`refract` eta",
                )?;
                let ty = args_ir[0].ty.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: "refract".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "faceforward" => {
                self.expect_arity(loc, "faceforward", args.len(), 3)?;
                self.check_float_like(&args[0], &args_ir[0].ty, "faceforward")?;
                self.check_type_match(
                    &args[1],
                    args[1].loc(),
                    &args_ir[0].ty,
                    &args_ir[1].ty,
                    "`faceforward` I",
                )?;
                self.check_type_match(
                    &args[2],
                    args[2].loc(),
                    &args_ir[0].ty,
                    &args_ir[2].ty,
                    "`faceforward` Nref",
                )?;
                let ty = args_ir[0].ty.clone();
                Ok(Expr::new(
                    ty,
                    ExprKind::Call {
                        name: "faceforward".to_string(),
                        args: args_ir,
                        kind: CallKind::Builtin,
                    },
                ))
            }
            "bitCount" => self.analyze_bit_count(loc, args, args_ir),
            other => Err(self.raw.bad(loc, "E-GLSL-UNDEF", format!("unknown builtin `{other}`"))),
        }
    }

    pub(super) fn analyze_user_fn_call(
        &mut self,
        loc: &RawLoc,
        name: &str,
        args: &[RawExpr],
    ) -> Result<Expr, CompileError> {
        let f = self.fns[name];
        if self.stage == Stage::Const {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-CONST",
                format!("cannot call user function `{name}` in a `const` initializer"),
            ));
        }
        if args.len() != f.params.len() {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-ARITY",
                format!(
                    "function `{name}` expects {} argument(s), got {}",
                    f.params.len(),
                    args.len()
                ),
            ));
        }
        let params = f.params.clone();
        let ret_ty = f.return_type.clone();
        let mut args_ir = Vec::with_capacity(args.len());
        for (param, raw_arg) in params.iter().zip(args) {
            let arg_ir = self.analyze_expr(raw_arg)?;
            self.check_type_match(
                raw_arg,
                raw_arg.loc(),
                &param.ty,
                &arg_ir.ty,
                &format!("argument `{}` of `{name}`", param.name),
            )?;
            if param.inout {
                self.ensure_inout_lvalue(raw_arg.loc(), &arg_ir, &param.name)?;
                self.invalidate_lvalue_root(&arg_ir);
            }
            args_ir.push(arg_ir);
        }
        if let Some(ref cur) = self.current_fn {
            self.call_graph
                .entry(cur.clone())
                .or_default()
                .insert(name.to_string());
        }
        if self.is_non_uniform_control_flow() {
            self.non_uniform_calls.push((loc.clone(), name.to_string()));
        }
        if self.stage == Stage::Vertex {
            self.vertex_calls.push((loc.clone(), name.to_string()));
        } else if self.stage == Stage::Compute { self.compute_calls.push((loc.clone(), name.to_string())); }
        Ok(Expr::new(
            ret_ty,
            ExprKind::Call {
                name: name.to_string(),
                args: args_ir,
                kind: CallKind::UserFn,
            },
        ))
    }

    pub(super) fn ensure_inout_lvalue(
        &self,
        loc: &RawLoc,
        ir: &Expr,
        param_name: &str,
    ) -> Result<(), CompileError> {
        match &ir.kind {
            ExprKind::Var {
                kind: VarKind::Local | VarKind::InoutParam,
                ..
            } => Ok(()),
            ExprKind::Swizzle {
                receiver,
                components,
            } => {
                if let Err(msg) = resolve_swizzle(&receiver.ty, components, true) {
                    return Err(self.raw.bad(
                        loc,
                        "E-GLSL-INOUT-LVALUE",
                        format!(
                            "argument for `inout` parameter `{param_name}` has invalid l-value swizzle: {msg}"
                        ),
                    ));
                }
                self.ensure_inout_lvalue(loc, receiver, param_name)
            }
            ExprKind::FieldAccess { receiver, .. } | ExprKind::Index { receiver, .. } => {
                self.ensure_inout_lvalue(loc, receiver, param_name)
            }
            _ => Err(self.raw.bad(
                loc,
                "E-GLSL-INOUT-LVALUE",
                format!(
                    "argument for `inout` parameter `{param_name}` must be an assignable variable"
                ),
            )),
        }
    }
}
