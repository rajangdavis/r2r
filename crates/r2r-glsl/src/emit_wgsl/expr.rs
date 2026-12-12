use super::usage::{addressable_chain, simple_const_expr, splat_if_needed};
use super::*;
use crate::emit_glsl::format_float;
use crate::ir::{BinOp, CallKind, Expr, ExprKind, LiteralVal, UnaryOp, VarKind};

impl<'a> WgslEmitter<'a> {
    pub(super) fn emit_expr(
        &mut self,
        expr: &Expr,
        stage: WgslStage,
        parent_prec: u8,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
        in_const: bool,
    ) -> String {
        match &expr.kind {
            ExprKind::Literal(lit) => match lit {
                LiteralVal::Float(v) => format_float(*v),
                LiteralVal::Int(v) => format!("{v}i"),
                LiteralVal::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            },
            ExprKind::Var { name, kind } => self.emit_var(name, *kind, &expr.ty, stage, in_const),
            ExprKind::Unary { op, operand } => {
                let mut inner = self.emit_expr(operand, stage, BinOp::UNARY_PREC, pre, post, in_const);
                if *op == UnaryOp::Neg && expr.ty.is_matrix() {
                    format!("({inner} * -1.0)")
                } else {
                    if matches!(&operand.kind, ExprKind::Unary { op: inner_op, .. } if inner_op == op)
                        || (*op == UnaryOp::Neg && inner.starts_with('-'))
                    {
                        inner = format!("({inner})");
                    }
                    format!("{}{inner}", op.as_str())
                }
            }
            ExprKind::Binary { op, left, right } => {
                self.emit_binary(*op, left, right, stage, parent_prec, pre, post, in_const)
            }
            ExprKind::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let c = self.emit_expr(cond, stage, 0, pre, post, in_const);
                let t = self.emit_expr(then_expr, stage, 0, pre, post, in_const);
                let e = self.emit_expr(else_expr, stage, 0, pre, post, in_const);
                format!("select({e}, {t}, {c})")
            }
            ExprKind::Call { name, args, kind } => {
                self.emit_call(name, args, *kind, &expr.ty, stage, pre, post, in_const)
            }
            ExprKind::Swizzle {
                receiver,
                components,
            } => {
                let recv = self.wrap_postfix(receiver, stage, pre, post, in_const);
                format!("{recv}.{components}")
            }
            ExprKind::FieldAccess { receiver, field } => {
                let recv = self.wrap_postfix(receiver, stage, pre, post, in_const);
                format!("{recv}.{field}")
            }
            ExprKind::Index { receiver, index } => {
                let recv = self.wrap_postfix(receiver, stage, pre, post, in_const);
                let idx = self.emit_expr(index, stage, 0, pre, post, in_const);
                format!("{recv}[{idx}]")
            }
            ExprKind::ArrayLiteral { elements } => {
                let elems: Vec<String> = elements
                    .iter()
                    .map(|e| self.emit_expr(e, stage, 0, pre, post, in_const))
                    .collect();
                format!("{}({})", expr.ty.wgsl_name(), elems.join(", "))
            }
        }
    }

    pub(super) fn emit_var(
        &self,
        name: &str,
        kind: VarKind,
        ty: &GlslType,
        stage: WgslStage,
        in_const: bool,
    ) -> String {
        match kind {
            VarKind::Const => {
                if in_const && self.dual_consts.contains(name) {
                    format!("_const_{name}")
                } else {
                    name.to_string()
                }
            }
            VarKind::Uniform => {
                if *ty == GlslType::Bool {
                    format!("({}.{name} != 0u)", self.u_var)
                } else {
                    format!("{}.{name}", self.u_var)
                }
            }
            VarKind::Varying => {
                if stage == WgslStage::Vertex {
                    format!("{}.{name}", self.out_var)
                } else {
                    format!("{}.{name}", self.in_var)
                }
            }
            VarKind::InoutParam => format!("(*{name})"),
            VarKind::Builtin => match name {
                "frag_coord" => format!("{}.pos", self.in_var),
                "front_facing" => "_front_facing".to_string(),
                "vertex_id" => "i32(_vid)".to_string(),
                other => other.to_string(),
            },
            VarKind::Local | VarKind::Param | VarKind::Storage | VarKind::Workgroup => {
                name.to_string()
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn emit_binary(
        &mut self,
        op: BinOp,
        left: &Expr,
        right: &Expr,
        stage: WgslStage,
        parent_prec: u8,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
        in_const: bool,
    ) -> String {
        let lt = &left.ty;
        let rt = &right.ty;
        let prec = op.precedence();

        if op == BinOp::Div && lt.is_matrix() && *rt == GlslType::Float {
            let l = self.emit_expr(left, stage, BinOp::Mul.precedence(), pre, post, in_const);
            let r = self.emit_expr(right, stage, BinOp::UNARY_PREC, pre, post, in_const);
            let out = format!("{l} * (1.0 / {r})");
            return if prec < parent_prec {
                format!("({out})")
            } else {
                out
            };
        }

        if matches!(op, BinOp::Shl | BinOp::Shr) {
            let l = self.emit_expr(left, stage, BinOp::UNARY_PREC, pre, post, in_const);
            let r_prec = if wgsl_shift_rhs_wraps(lt, rt) { 0 } else { BinOp::UNARY_PREC };
            let r_raw = self.emit_expr(right, stage, r_prec, pre, post, in_const);
            let r = wgsl_shift_rhs(&r_raw, lt, rt);
            let out = format!("{l} {} {r}", op.as_str());
            return if parent_prec > 0 { format!("({out})") } else { out };
        }

        if matches!(op, BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor) {
            let (l, r) = if (lt.is_vector() && rt.is_scalar()) || (lt.is_scalar() && rt.is_vector()) {
                let vec_t = if lt.is_vector() { lt } else { rt };
                let l_raw = self.emit_expr(left, stage, if lt.is_scalar() { 0 } else { BinOp::UNARY_PREC }, pre, post, in_const);
                let r_raw = self.emit_expr(right, stage, if rt.is_scalar() { 0 } else { BinOp::UNARY_PREC }, pre, post, in_const);
                let l = if lt.is_scalar() { format!("{}({l_raw})", vec_t.wgsl_name()) } else { l_raw };
                let r = if rt.is_scalar() { format!("{}({r_raw})", vec_t.wgsl_name()) } else { r_raw };
                (l, r)
            } else {
                let l = self.emit_expr(left, stage, BinOp::UNARY_PREC, pre, post, in_const);
                let r = self.emit_expr(right, stage, BinOp::UNARY_PREC, pre, post, in_const);
                (l, r)
            };
            let out = format!("{l} {} {r}", op.as_str());
            return if parent_prec > 0 { format!("({out})") } else { out };
        }

        if matches!(op, BinOp::Eq | BinOp::Ne) && lt.is_vector() && rt.is_vector() {
            let l = self.emit_expr(left, stage, prec, pre, post, in_const);
            let r = self.emit_expr(right, stage, prec + 1, pre, post, in_const);
            let func = if op == BinOp::Eq { "all" } else { "any" };
            return format!("{func}({l} {} {r})", op.as_str());
        }

        if matches!(op, BinOp::Add | BinOp::Sub | BinOp::Div | BinOp::Rem)
            && ((lt.is_vector() && rt.is_scalar()) || (lt.is_scalar() && rt.is_vector()))
        {
            let vec_t = if lt.is_vector() { lt } else { rt };
            let l_prec = if lt.is_scalar() { 0 } else { prec };
            let r_prec = if rt.is_scalar() { 0 } else { prec + 1 };
            let l_raw = self.emit_expr(left, stage, l_prec, pre, post, in_const);
            let r_raw = self.emit_expr(right, stage, r_prec, pre, post, in_const);
            let l = if lt.is_scalar() {
                format!("{}({l_raw})", vec_t.wgsl_name())
            } else {
                l_raw
            };
            let r = if rt.is_scalar() {
                format!("{}({r_raw})", vec_t.wgsl_name())
            } else {
                r_raw
            };
            let out = format!("{l} {} {r}", op.as_str());
            return if prec < parent_prec {
                format!("({out})")
            } else {
                out
            };
        }

        let l = self.emit_expr(left, stage, prec, pre, post, in_const);
        let r = self.emit_expr(right, stage, prec + 1, pre, post, in_const);
        let out = format!("{l} {} {r}", op.as_str());
        if prec < parent_prec {
            format!("({out})")
        } else {
            out
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn emit_call(
        &mut self,
        name: &str,
        args: &[Expr],
        kind: CallKind,
        ret_ty: &GlslType,
        stage: WgslStage,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
        in_const: bool,
    ) -> String {
        match kind {
            CallKind::SafePow => {
                let rendered: Vec<String> = args
                    .iter()
                    .map(|a| self.emit_expr(a, stage, 0, pre, post, in_const))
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
                    .map(|a| self.emit_expr(a, stage, 0, pre, post, in_const))
                    .collect();
                let func = if *ret_ty == GlslType::Float {
                    "glsl_dsl_safe_atan".to_string()
                } else {
                    format!("glsl_dsl_safe_atan_{}", ret_ty.wgsl_helper_suffix())
                };
                format!("{func}({})", rendered.join(", "))
            }
            CallKind::Ctor => self.emit_ctor(name, args, ret_ty, stage, pre, post, in_const),
            CallKind::StructCtor => {
                let rendered: Vec<String> = args
                    .iter()
                    .map(|a| self.emit_expr(a, stage, 0, pre, post, in_const))
                    .collect();
                format!("{name}({})", rendered.join(", "))
            }
            CallKind::UserFn => self.emit_user_fn_call(name, args, stage, pre, post, in_const),
            CallKind::Builtin => self.emit_builtin_call(name, args, stage, pre, post, in_const),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn emit_ctor(
        &mut self,
        name: &str,
        args: &[Expr],
        target: &GlslType,
        stage: WgslStage,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
        in_const: bool,
    ) -> String {
        if let Some(cast) = match name {
            "float" => Some("f32"),
            "int" => Some("i32"),
            "uint" => Some("u32"),
            "bool" => Some("bool"),
            _ => None,
        } {
            let arg = self.emit_expr(&args[0], stage, 0, pre, post, in_const);
            return format!("{cast}({arg})");
        }

        if target.is_matrix() {
            if args.len() == 1 && args[0].ty == GlslType::Float {
                let s = self.emit_expr(&args[0], stage, 0, pre, post, in_const);
                if in_const || simple_const_expr(&args[0]) {
                    let dim = target.mat_dim().unwrap_or(2);
                    let mut elems = Vec::with_capacity(dim * dim);
                    for c in 0..dim {
                        for r in 0..dim {
                            elems.push(if c == r { s.as_str() } else { "0.0" });
                        }
                    }
                    return format!("{}({})", target.wgsl_name(), elems.join(", "));
                }
                return format!("glsl_dsl_{}_diag({s})", target.glsl_name());
            } else if args.len() == 1 && args[0].ty.is_matrix() {
                let src = &args[0].ty;
                let s = self.emit_expr(&args[0], stage, 0, pre, post, in_const);
                if src == target {
                    return s;
                }
                return format!(
                    "glsl_dsl_{}_from_{}({s})",
                    target.glsl_name(),
                    src.glsl_name()
                );
            }
        }

        let rendered: Vec<String> = args
            .iter()
            .map(|a| self.emit_expr(a, stage, 0, pre, post, in_const))
            .collect();
        format!("{}({})", target.wgsl_name(), rendered.join(", "))
    }

    pub(super) fn emit_builtin_call(
        &mut self,
        name: &str,
        args_ir: &[Expr],
        stage: WgslStage,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
        in_const: bool,
    ) -> String {
        let args: Vec<String> = args_ir
            .iter()
            .map(|a| self.emit_expr(a, stage, 0, pre, post, in_const))
            .collect();

        match name {
            "atan" => {
                let func = if args.len() == 2 { "atan2" } else { "atan" };
                format!("{func}({})", args.join(", "))
            }
            "mod" => {
                let a0_t = &args_ir[0].ty;
                let a1 = splat_if_needed(&args[1], &args_ir[1].ty, a0_t);
                format!(
                    "glsl_dsl_mod_{}({}, {a1})",
                    a0_t.wgsl_helper_suffix(),
                    args[0]
                )
            }
            "min" | "max" => {
                let t0 = &args_ir[0].ty;
                let a1 = splat_if_needed(&args[1], &args_ir[1].ty, t0);
                format!("{name}({}, {a1})", args[0])
            }
            "clamp" => {
                let t0 = &args_ir[0].ty;
                let a1 = splat_if_needed(&args[1], &args_ir[1].ty, t0);
                let a2 = splat_if_needed(&args[2], &args_ir[2].ty, t0);
                format!("clamp({}, {a1}, {a2})", args[0])
            }
            "step" => {
                let t1 = &args_ir[1].ty;
                let a0 = splat_if_needed(&args[0], &args_ir[0].ty, t1);
                format!("step({a0}, {})", args[1])
            }
            "smoothstep" => {
                let t2 = &args_ir[2].ty;
                let a0 = splat_if_needed(&args[0], &args_ir[0].ty, t2);
                let a1 = splat_if_needed(&args[1], &args_ir[1].ty, t2);
                format!("smoothstep({a0}, {a1}, {})", args[2])
            }
            "mix" => {
                if args_ir[2].ty == GlslType::Bool || args_ir[2].ty.is_bool_like() {
                    format!("select({}, {}, {})", args[0], args[1], args[2])
                } else {
                    format!("mix({}, {}, {})", args[0], args[1], args[2])
                }
            }
            "bitCount" => {
                let call = format!("countOneBits({})", args[0]);
                match &args_ir[0].ty {
                    GlslType::Uint => format!("i32({call})"),
                    GlslType::UVec2 => format!("vec2<i32>({call})"),
                    GlslType::UVec3 => format!("vec3<i32>({call})"),
                    GlslType::UVec4 => format!("vec4<i32>({call})"),
                    _ => call,
                }
            }
            "workgroup_barrier" => "workgroupBarrier()".to_string(),
            "storage_barrier" => "storageBarrier()".to_string(),
            "array_length" => format!("arrayLength(&{})", args[0]),
            other => {
                let callee = match other {
                    "inversesqrt" => "inverseSqrt",
                    "dFdx" | "dfdx" => "dpdx",
                    "dFdy" | "dfdy" => "dpdy",
                    "faceforward" => "faceForward",
                    s => s,
                };
                format!("{callee}({})", args.join(", "))
            }
        }
    }

    pub(super) fn emit_user_fn_call(
        &mut self,
        name: &str,
        args: &[Expr],
        stage: WgslStage,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
        in_const: bool,
    ) -> String {
        let fn_def = self.fn_map.get(name).copied();
        let mut rendered = Vec::with_capacity(args.len());
        for (idx, a) in args.iter().enumerate() {
            let is_inout = fn_def
                .and_then(|f| f.params.get(idx))
                .is_some_and(|p| p.inout);
            if is_inout {
                rendered.push(self.emit_inout_arg(a, stage, pre, post));
            } else {
                rendered.push(self.emit_expr(a, stage, 0, pre, post, in_const));
            }
        }
        format!("{name}({})", rendered.join(", "))
    }

    pub(super) fn emit_inout_arg(
        &mut self,
        arg_ir: &Expr,
        stage: WgslStage,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
    ) -> String {
        match &arg_ir.kind {
            ExprKind::Var { name, kind } => {
                if *kind == VarKind::InoutParam {
                    name.clone()
                } else {
                    format!("&{name}")
                }
            }
            ExprKind::FieldAccess { .. } if addressable_chain(arg_ir) => {
                let mut p1 = Vec::new();
                let mut p2 = Vec::new();
                format!("&{}", self.emit_expr(arg_ir, stage, 0, &mut p1, &mut p2, false))
            }
            ExprKind::Index { receiver, .. }
                if receiver.ty.is_array() && addressable_chain(receiver) =>
            {
                let mut p1 = Vec::new();
                let mut p2 = Vec::new();
                format!("&{}", self.emit_expr(arg_ir, stage, 0, &mut p1, &mut p2, false))
            }
            _ => self.copy_in_out_temp(arg_ir, stage, pre, post),
        }
    }

    pub(super) fn copy_in_out_temp(
        &mut self,
        arg_ir: &Expr,
        stage: WgslStage,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
    ) -> String {
        let tmp = self.next_tmp("io");
        let mut p1 = Vec::new();
        let mut p2 = Vec::new();
        let val = self.emit_expr(arg_ir, stage, 0, &mut p1, &mut p2, false);
        pre.push(format!("var {tmp}: {} = {val};", arg_ir.ty.wgsl_name()));
        post.push((arg_ir.clone(), tmp.clone()));
        format!("&{tmp}")
    }

    pub(super) fn wrap_postfix(
        &mut self,
        expr: &Expr,
        stage: WgslStage,
        pre: &mut Vec<String>,
        post: &mut Vec<(Expr, String)>,
        in_const: bool,
    ) -> String {
        let s = self.emit_expr(expr, stage, 0, pre, post, in_const);
        match &expr.kind {
            ExprKind::Binary { .. } | ExprKind::Unary { .. } | ExprKind::Ternary { .. } => {
                format!("({s})")
            }
            _ => s,
        }
    }

    pub(super) fn next_tmp(&mut self, prefix: &str) -> String {
        let id = self.tmp_counter;
        self.tmp_counter += 1;
        format!("_{prefix}_{id}")
    }
}

pub(super) fn wgsl_shift_rhs_wraps(lhs_ty: &GlslType, rhs_ty: &GlslType) -> bool {
    if lhs_ty.is_vector() {
        !(rhs_ty.is_vector() && rhs_ty.is_uint_like())
    } else {
        *rhs_ty != GlslType::Uint
    }
}

pub(super) fn wgsl_shift_rhs(rhs_s: &str, lhs_ty: &GlslType, rhs_ty: &GlslType) -> String {
    if let Some(dim) = lhs_ty.vec_dim() {
        let uvec = GlslType::vec_of(&GlslType::Uint, dim).unwrap().wgsl_name();
        if rhs_ty.is_vector() && rhs_ty.is_uint_like() {
            rhs_s.to_string()
        } else if *rhs_ty == GlslType::Int {
            format!("{uvec}(u32({rhs_s}))")
        } else {
            format!("{uvec}({rhs_s})")
        }
    } else if *rhs_ty == GlslType::Uint {
        rhs_s.to_string()
    } else {
        format!("u32({rhs_s})")
    }
}
