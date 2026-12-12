use super::*;
use crate::ir::{CallKind, Expr, ExprKind, Stmt, VarKind};

impl<'a> WgslEmitter<'a> {
    pub(super) fn analyze_usage(&mut self) {
        for c in &self.shader.consts {
            self.declared_names.insert(c.name.clone());
        }
        for v in &self.shader.varyings {
            self.declared_names.insert(v.name.clone());
        }
        for s in &self.shader.storages {
            self.declared_names.insert(s.name.clone());
        }
        for w in &self.shader.workgroups {
            self.declared_names.insert(w.name.clone());
        }
        for s in &self.shader.structs {
            self.declared_names.insert(s.name.clone());
        }
        for f in &self.shader.fns {
            self.declared_names.insert(f.name.clone());
            for p in &f.params {
                self.declared_names.insert(p.name.clone());
            }
        }

        let shader = self.shader;
        for c in &shader.consts {
            self.walk_expr_usage(&c.expr, true);
        }
        for f in &shader.fns {
            self.walk_stmts_usage(&f.body);
        }
        if let Some(ref vb) = shader.vertex_body {
            self.walk_stmts_usage(vb);
        }
        if let Some(ref fb) = shader.fragment_body {
            self.walk_stmts_usage(fb);
        }
        if let Some(ref c) = shader.compute {
            self.walk_stmts_usage(&c.body);
        }
        for c in &shader.consts {
            if c.ty.is_array()
                && self.const_referenced_consts.contains(&c.name)
                && self.dynamic_indexed_consts.contains(&c.name)
            {
                self.dual_consts.insert(c.name.clone());
            }
        }
    }

    pub(super) fn walk_stmts_usage(&mut self, stmts: &[Stmt]) {
        for st in stmts {
            match st {
                Stmt::VarDecl { name, init, .. } => {
                    self.declared_names.insert(name.clone());
                    self.walk_expr_usage(init, false);
                }
                Stmt::Assign { target, value, .. } => {
                    self.walk_expr_usage(target, false);
                    self.walk_expr_usage(value, false);
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                } => {
                    self.walk_expr_usage(cond, false);
                    self.walk_stmts_usage(then_body);
                    self.walk_stmts_usage(else_body);
                }
                Stmt::For { var, body, .. } => {
                    self.declared_names.insert(var.clone());
                    self.walk_stmts_usage(body);
                }
                Stmt::Return { expr: Some(e) } | Stmt::ExprStmt { expr: e } => {
                    self.walk_expr_usage(e, false);
                }
                Stmt::Return { expr: None } | Stmt::Break | Stmt::Continue | Stmt::Discard => {}
            }
        }
    }

    pub(super) fn walk_expr_usage(&mut self, expr: &Expr, in_const: bool) {
        match &expr.kind {
            ExprKind::Var { name, kind } => {
                if in_const && *kind == VarKind::Const {
                    self.const_referenced_consts.insert(name.clone());
                }
                if *kind == VarKind::Builtin {
                    match name.as_str() {
                        "front_facing" => self.uses_front_facing = true,
                        "vertex_id" => self.uses_vertex_id = true,
                        "global_invocation_id" => self.uses_global_invocation_id = true,
                        "local_invocation_id" => self.uses_local_invocation_id = true,
                        "local_invocation_index" => self.uses_local_invocation_index = true,
                        "workgroup_id" => self.uses_workgroup_id = true,
                        "num_workgroups" => self.uses_num_workgroups = true,
                        _ => {}
                    }
                }
            }
            ExprKind::Call { name, args, kind } => {
                if *kind == CallKind::SafePow {
                    if !self.safe_pow_types.contains(&expr.ty) {
                        self.safe_pow_types.push(expr.ty.clone());
                    }
                } else if *kind == CallKind::SafeAtan {
                    if !self.safe_atan_types.contains(&expr.ty) {
                        self.safe_atan_types.push(expr.ty.clone());
                    }
                } else if *kind == CallKind::Builtin && name == "mod" {
                    if !self.mod_types.contains(&expr.ty) {
                        self.mod_types.push(expr.ty.clone());
                    }
                } else if *kind == CallKind::Ctor && expr.ty.is_matrix() && args.len() == 1 {
                    if args[0].ty == GlslType::Float && !in_const && !simple_const_expr(&args[0]) {
                        if !self.mat_diag_types.contains(&expr.ty) {
                            self.mat_diag_types.push(expr.ty.clone());
                        }
                    } else if args[0].ty.is_matrix() && args[0].ty != expr.ty {
                        let pair = (expr.ty.clone(), args[0].ty.clone());
                        if !self.mat_conv_pairs.contains(&pair) {
                            self.mat_conv_pairs.push(pair);
                        }
                    }
                }
                for a in args {
                    self.walk_expr_usage(a, in_const);
                }
            }
            ExprKind::Unary { operand, .. } => self.walk_expr_usage(operand, in_const),
            ExprKind::Binary { left, right, .. } => {
                self.walk_expr_usage(left, in_const);
                self.walk_expr_usage(right, in_const);
            }
            ExprKind::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.walk_expr_usage(cond, in_const);
                self.walk_expr_usage(then_expr, in_const);
                self.walk_expr_usage(else_expr, in_const);
            }
            ExprKind::Swizzle { receiver, .. } | ExprKind::FieldAccess { receiver, .. } => {
                self.walk_expr_usage(receiver, in_const);
            }
            ExprKind::Index { receiver, index } => {
                if !in_const && !matches!(index.kind, ExprKind::Literal(_)) {
                    let mut root = receiver.as_ref();
                    loop {
                        match &root.kind {
                            ExprKind::Index { receiver: r, .. }
                            | ExprKind::FieldAccess { receiver: r, .. } => root = r,
                            _ => break,
                        }
                    }
                    if let ExprKind::Var {
                        name,
                        kind: VarKind::Const,
                    } = &root.kind
                    {
                        self.dynamic_indexed_consts.insert(name.clone());
                    }
                }
                self.walk_expr_usage(receiver, in_const);
                self.walk_expr_usage(index, in_const);
            }
            ExprKind::ArrayLiteral { elements } => {
                for el in elements {
                    self.walk_expr_usage(el, in_const);
                }
            }
            ExprKind::Literal(_) => {}
        }
    }
}

pub(super) fn emit_pre(pre: &[String], lines: &mut Vec<String>, pad: &str) {
    for l in pre {
        lines.push(format!("{pad}{l}"));
    }
}

pub(super) fn emit_mat_conv_helper(dst: &GlslType, src: &GlslType) -> String {
    let d_dim = dst.mat_dim().unwrap_or(2);
    let s_dim = src.mat_dim().unwrap_or(2);
    let d_wt = dst.wgsl_name();
    let s_wt = src.wgsl_name();
    let mut cols = Vec::with_capacity(d_dim);
    for c in 0..d_dim {
        let mut elems = Vec::with_capacity(d_dim);
        for r in 0..d_dim {
            if c < s_dim && r < s_dim {
                elems.push(format!("m[{c}][{r}]"));
            } else if c == r {
                elems.push("1.0".to_string());
            } else {
                elems.push("0.0".to_string());
            }
        }
        cols.push(format!("vec{d_dim}<f32>({})", elems.join(", ")));
    }
    format!(
        "fn glsl_dsl_{}_from_{}(m: {s_wt}) -> {d_wt} {{\n  return {d_wt}({});\n}}",
        dst.glsl_name(),
        src.glsl_name(),
        cols.join(", ")
    )
}

pub(super) fn addressable_chain(ir: &Expr) -> bool {
    match &ir.kind {
        ExprKind::Var {
            kind: VarKind::Local | VarKind::InoutParam,
            ..
        } => true,
        ExprKind::FieldAccess { receiver, .. } => addressable_chain(receiver),
        ExprKind::Index { receiver, .. } => receiver.ty.is_array() && addressable_chain(receiver),
        _ => false,
    }
}

pub(super) fn splat_if_needed(expr_str: &str, actual_type: &GlslType, target_type: &GlslType) -> String {
    if actual_type == target_type {
        return expr_str.to_string();
    }
    if target_type.is_vector() && actual_type.is_scalar() {
        return format!("{}({expr_str})", target_type.wgsl_name());
    }
    expr_str.to_string()
}

pub(super) fn simple_const_expr(ir: &Expr) -> bool {
    match &ir.kind {
        ExprKind::Literal(_) => true,
        ExprKind::Var {
            kind: VarKind::Const,
            ..
        } => true,
        ExprKind::Unary { operand, .. } => simple_const_expr(operand),
        _ => false,
    }
}

pub(super) fn zero_expr(ty: &GlslType) -> String {
    match ty {
        GlslType::Float => "0.0".to_string(),
        GlslType::Int => "0i".to_string(),
        GlslType::Uint => "0u".to_string(),
        GlslType::Bool => "false".to_string(),
        other => format!("{}()", other.wgsl_name()),
    }
}
