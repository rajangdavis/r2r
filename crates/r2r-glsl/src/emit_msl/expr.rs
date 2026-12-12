use super::*;
use crate::ir::{BinOp, CallKind, Expr, ExprKind, LiteralVal, UnaryOp, VarKind};

impl<'a> MslEmitter<'a> {
    pub(super) fn emit_expr(
        &mut self,
        expr: &Expr,
        parent_prec: u8,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
    ) -> String {
        match &expr.kind {
            ExprKind::Literal(lit) => match lit {
                LiteralVal::Float(v) => format_float_msl(*v),
                LiteralVal::Int(v) => format!("{v}"),
                LiteralVal::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            },
            ExprKind::Var { name, kind } => self.emit_var(name, *kind, &expr.ty),
            ExprKind::Unary { op, operand } => {
                let mut inner = self.emit_expr(operand, BinOp::UNARY_PREC, pre, post);
                if matches!(&operand.kind, ExprKind::Unary { op: inner_op, .. } if inner_op == op)
                    || (*op == UnaryOp::Neg && inner.starts_with('-'))
                {
                    inner = format!("({inner})");
                }
                format!("{}{inner}", op.as_str())
            }
            ExprKind::Binary { op, left, right } => {
                self.emit_binary(*op, left, right, parent_prec, pre, post)
            }
            ExprKind::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let c = self.emit_expr(cond, 0, pre, post);
                let t = self.emit_expr(then_expr, 0, pre, post);
                let e = self.emit_expr(else_expr, 0, pre, post);
                format!("(({c}) ? ({t}) : ({e}))")
            }
            ExprKind::Call { name, args, kind } => {
                self.emit_call(name, args, *kind, &expr.ty, pre, post)
            }
            ExprKind::Swizzle {
                receiver,
                components,
            } => {
                let recv = self.wrap_postfix(receiver, pre, post);
                let comps = msl_swizzle(components);
                format!("{recv}.{comps}")
            }
            ExprKind::FieldAccess { receiver, field } => {
                let recv = self.wrap_postfix(receiver, pre, post);
                format!("{recv}.{field}")
            }
            ExprKind::Index { receiver, index } => {
                let recv = self.wrap_postfix(receiver, pre, post);
                let idx = self.emit_expr(index, 0, pre, post);
                format!("{recv}[{idx}]")
            }
            ExprKind::ArrayLiteral { elements } => {
                let elems: Vec<String> = elements
                    .iter()
                    .map(|e| self.emit_expr(e, 0, pre, post))
                    .collect();
                format!("{}{{ {} }}", msl_type(&expr.ty), elems.join(", "))
            }
        }
    }

    fn emit_var(&self, name: &str, kind: VarKind, ty: &GlslType) -> String {
        match kind {
            VarKind::Uniform => match ty {
                GlslType::Bool => format!("({}.{name} != 0u)", self.u_var),
                GlslType::Vec3 => format!("float3({}.{name})", self.u_var),
                GlslType::IVec3 => format!("int3({}.{name})", self.u_var),
                GlslType::UVec3 => format!("uint3({}.{name})", self.u_var),
                _ => format!("{}.{name}", self.u_var),
            },
            _ => name.to_string(),
        }
    }

    fn emit_binary(
        &mut self,
        op: BinOp,
        left: &Expr,
        right: &Expr,
        parent_prec: u8,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
    ) -> String {
        let lt = &left.ty;
        let rt = &right.ty;
        let prec = op.precedence();

        if op == BinOp::Div && lt.is_matrix() && *rt == GlslType::Float {
            let l = self.emit_expr(left, BinOp::Mul.precedence(), pre, post);
            let r = self.emit_expr(right, BinOp::UNARY_PREC, pre, post);
            let out = format!("{l} * (1.0f / {r})");
            return if prec < parent_prec {
                format!("({out})")
            } else {
                out
            };
        }

        if matches!(op, BinOp::Eq | BinOp::Ne) && lt.is_vector() && rt.is_vector() {
            let l = self.emit_expr(left, prec, pre, post);
            let r = self.emit_expr(right, prec + 1, pre, post);
            let func = if op == BinOp::Eq { "all" } else { "any" };
            return format!("{func}({l} {} {r})", op.as_str());
        }

        if op.is_bitwise() {
            let l = self.emit_expr(left, BinOp::UNARY_PREC, pre, post);
            let r = self.emit_expr(right, BinOp::UNARY_PREC, pre, post);
            let out = format!("{l} {} {r}", op.as_str());
            return if parent_prec > 0 { format!("({out})") } else { out };
        }

        let l = self.emit_expr(left, prec, pre, post);
        let r = self.emit_expr(right, prec + 1, pre, post);
        let out = format!("{l} {} {r}", op.as_str());
        if prec < parent_prec {
            format!("({out})")
        } else {
            out
        }
    }

    fn emit_call(
        &mut self,
        name: &str,
        args: &[Expr],
        kind: CallKind,
        ret_ty: &GlslType,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
    ) -> String {
        match kind {
            CallKind::SafePow => {
                let rendered: Vec<String> = args
                    .iter()
                    .map(|a| self.emit_expr(a, 0, pre, post))
                    .collect();
                format!(
                    "glsl_dsl_safe_pow_{}({})",
                    ret_ty.wgsl_helper_suffix(),
                    rendered.join(", ")
                )
            }
            CallKind::SafeAtan => {
                let rendered: Vec<String> = args
                    .iter()
                    .map(|a| self.emit_expr(a, 0, pre, post))
                    .collect();
                let func = if *ret_ty == GlslType::Float {
                    "glsl_dsl_safe_atan".to_string()
                } else {
                    format!("glsl_dsl_safe_atan_{}", ret_ty.wgsl_helper_suffix())
                };
                format!("{func}({})", rendered.join(", "))
            }
            CallKind::Ctor => self.emit_ctor(name, args, ret_ty, pre, post),
            CallKind::StructCtor => {
                let rendered: Vec<String> = args
                    .iter()
                    .map(|a| self.emit_expr(a, 0, pre, post))
                    .collect();
                format!("{name}{{ {} }}", rendered.join(", "))
            }
            CallKind::UserFn => self.emit_user_fn_call(name, args, pre, post),
            CallKind::Builtin => self.emit_builtin_call(name, args, pre, post),
        }
    }

    fn emit_ctor(
        &mut self,
        name: &str,
        args: &[Expr],
        target: &GlslType,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
    ) -> String {
        if name == "uint" && args.len() == 1 {
            if let ExprKind::Literal(LiteralVal::Int(v)) = args[0].kind {
                if v >= 0 {
                    return format!("{v}u");
                }
            }
        }
        if matches!(name, "float" | "int" | "uint" | "bool") {
            let arg = self.emit_expr(&args[0], 0, pre, post);
            return format!("{name}({arg})");
        }
        if target.is_matrix() && args.len() == 1 && args[0].ty.is_matrix() {
            let src = &args[0].ty;
            let s = self.emit_expr(&args[0], 0, pre, post);
            if src == target {
                return s;
            }
            return format!(
                "glsl_dsl_{}_from_{}({s})",
                target.glsl_name(),
                src.glsl_name()
            );
        }
        let rendered: Vec<String> = args
            .iter()
            .map(|a| self.emit_expr(a, 0, pre, post))
            .collect();
        format!("{}({})", msl_type(target), rendered.join(", "))
    }

    fn emit_builtin_call(
        &mut self,
        name: &str,
        args_ir: &[Expr],
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
    ) -> String {
        let args: Vec<String> = args_ir
            .iter()
            .map(|a| self.emit_expr(a, 0, pre, post))
            .collect();
        match name {
            "workgroup_barrier" => "threadgroup_barrier(mem_flags::mem_threadgroup)".to_string(),
            "storage_barrier" => "threadgroup_barrier(mem_flags::mem_device)".to_string(),
            "array_length" => format!("_r2r_lengths.{}", args[0]),
            "inversesqrt" => format!("rsqrt({})", args[0]),
            "radians" => format!("(({}) * 0.017453292519943295f)", args[0]),
            "degrees" => format!("(({}) * 57.29577951308232f)", args[0]),
            "atan" => {
                let func = if args.len() == 2 { "atan2" } else { "atan" };
                format!("{func}({})", args.join(", "))
            }
            "mod" => {
                let a1 = msl_splat(&args[1], &args_ir[1].ty, &args_ir[0].ty);
                format!(
                    "glsl_dsl_mod_{}({}, {a1})",
                    args_ir[0].ty.wgsl_helper_suffix(),
                    args[0]
                )
            }
            "min" | "max" => {
                let a1 = msl_splat(&args[1], &args_ir[1].ty, &args_ir[0].ty);
                format!("{name}({}, {a1})", args[0])
            }
            "clamp" => {
                let t0 = &args_ir[0].ty;
                let a1 = msl_splat(&args[1], &args_ir[1].ty, t0);
                let a2 = msl_splat(&args[2], &args_ir[2].ty, t0);
                format!("clamp({}, {a1}, {a2})", args[0])
            }
            "step" => {
                let a0 = msl_splat(&args[0], &args_ir[0].ty, &args_ir[1].ty);
                format!("step({a0}, {})", args[1])
            }
            "smoothstep" => {
                let t2 = &args_ir[2].ty;
                let a0 = msl_splat(&args[0], &args_ir[0].ty, t2);
                let a1 = msl_splat(&args[1], &args_ir[1].ty, t2);
                format!("smoothstep({a0}, {a1}, {})", args[2])
            }
            "mix" => {
                if args_ir[2].ty.is_bool_like() {
                    let cond = if args_ir[2].ty == GlslType::Bool {
                        if let Some(dim) = args_ir[0].ty.vec_dim() {
                            format!("bool{dim}({})", args[2])
                        } else {
                            args[2].clone()
                        }
                    } else {
                        args[2].clone()
                    };
                    format!("select({}, {}, {cond})", args[0], args[1])
                } else {
                    let a2 = msl_splat(&args[2], &args_ir[2].ty, &args_ir[0].ty);
                    format!("mix({}, {}, {a2})", args[0], args[1])
                }
            }
            "sign" if args_ir[0].ty.is_int_like() => {
                let t = msl_type(&args_ir[0].ty);
                let x = &args[0];
                format!("select(select({t}(0), {t}(1), ({x}) > 0), {t}(-1), ({x}) < 0)")
            }
            "bitCount" => {
                let call = format!("popcount({})", args[0]);
                match &args_ir[0].ty {
                    GlslType::Uint => format!("int({call})"),
                    GlslType::UVec2 => format!("int2({call})"),
                    GlslType::UVec3 => format!("int3({call})"),
                    GlslType::UVec4 => format!("int4({call})"),
                    _ => call,
                }
            }
            other => format!("{other}({})", args.join(", ")),
        }
    }

    fn emit_user_fn_call(
        &mut self,
        name: &str,
        args: &[Expr],
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
    ) -> String {
        let fn_def = self.fn_map.get(name).copied();
        let mut rendered = Vec::with_capacity(args.len() + 1);
        for (idx, a) in args.iter().enumerate() {
            let is_inout = fn_def
                .and_then(|f| f.params.get(idx))
                .is_some_and(|p| p.inout);
            if is_inout {
                rendered.push(self.emit_inout_arg(a, pre, post));
            } else {
                rendered.push(self.emit_expr(a, 0, pre, post));
            }
        }
        if self.fn_uses_uniforms.contains(name) {
            rendered.push(self.u_var.to_string());
        }
        format!("{name}({})", rendered.join(", "))
    }

    fn emit_inout_arg(
        &mut self,
        arg_ir: &Expr,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
    ) -> String {
        if matches!(&arg_ir.kind, ExprKind::Swizzle { components, .. } if components.len() > 1) {
            let tmp = self.next_tmp("io");
            let val = self.emit_expr(arg_ir, 0, pre, post);
            pre.push(format!("{} {tmp} = {val};", msl_type(&arg_ir.ty)));
            post.push((arg_ir.clone(), tmp.clone()));
            return tmp;
        }
        let mut p1 = Vec::new();
        let mut p2 = Vec::new();
        self.emit_expr(arg_ir, 0, &mut p1, &mut p2)
    }

    pub(super) fn wrap_postfix(
        &mut self,
        expr: &Expr,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
    ) -> String {
        let s = self.emit_expr(expr, 0, pre, post);
        match &expr.kind {
            ExprKind::Binary { .. } | ExprKind::Unary { .. } | ExprKind::Ternary { .. } => {
                format!("({s})")
            }
            _ => s,
        }
    }
}

pub(super) fn msl_swizzle(comps: &str) -> String {
    comps
        .chars()
        .map(|c| match c {
            's' => 'x',
            't' => 'y',
            'p' => 'z',
            'q' => 'w',
            other => other,
        })
        .collect()
}

fn msl_splat(expr_str: &str, actual: &GlslType, target: &GlslType) -> String {
    if actual == target {
        return expr_str.to_string();
    }
    if target.is_vector() && actual.is_scalar() {
        return format!("{}({expr_str})", msl_type(target));
    }
    expr_str.to_string()
}
