use super::usage::emit_pre;
use super::*;
use crate::ir::{AssignOp, Expr, ExprKind, Stmt};

impl<'a> WgslEmitter<'a> {
    pub(super) fn emit_stmts(&mut self, stmts: &[Stmt], lines: &mut Vec<String>, indent: usize, stage: WgslStage) {
        for stmt in stmts {
            self.emit_stmt(stmt, lines, indent, stage);
        }
    }

    pub(super) fn emit_stmt(&mut self, stmt: &Stmt, lines: &mut Vec<String>, indent: usize, stage: WgslStage) {
        let pad = "  ".repeat(indent);
        let mut pre = Vec::new();
        let mut post: Vec<(Expr, String)> = Vec::new();

        match stmt {
            Stmt::VarDecl { name, ty, init } => {
                let val = self.emit_expr(init, stage, 0, &mut pre, &mut post, false);
                emit_pre(&pre, lines, &pad);
                lines.push(format!("{pad}var {name}: {} = {val};", ty.wgsl_name()));
                self.emit_post(&post, lines, &pad, stage);
            }
            Stmt::Assign { target, op, value } => {
                self.emit_assign_stmt(target, *op, value, lines, &pad, stage);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.emit_if(cond, then_body, else_body, lines, indent, stage, false);
            }
            Stmt::For {
                var,
                start_int,
                stop_int,
                inclusive,
                step,
                body,
            } => {
                let op = if *inclusive { "<=" } else { "<" };
                lines.push(format!(
                    "{pad}for (var {var}: i32 = {start_int}i; {var} {op} {stop_int}i; {var} += {step}i) {{"
                ));
                self.emit_stmts(body, lines, indent + 1, stage);
                lines.push(format!("{pad}}}"));
            }
            Stmt::Return { expr } => {
                if stage == WgslStage::Vertex {
                    if let Some(e) = expr {
                        let val = self.emit_expr(e, stage, 0, &mut pre, &mut post, false);
                        emit_pre(&pre, lines, &pad);
                        lines.push(format!("{pad}{}.pos = {val};", self.out_var));
                        self.emit_post(&post, lines, &pad, stage);
                    }
                    lines.push(format!("{pad}return {};", self.out_var));
                } else if let Some(e) = expr {
                    let val = self.emit_expr(e, stage, 0, &mut pre, &mut post, false);
                    emit_pre(&pre, lines, &pad);
                    if post.is_empty() {
                        lines.push(format!("{pad}return {val};"));
                    } else {
                        let tmp = self.next_tmp("ret");
                        lines.push(format!("{pad}let {tmp}: {} = {val};", e.ty.wgsl_name()));
                        self.emit_post(&post, lines, &pad, stage);
                        lines.push(format!("{pad}return {tmp};"));
                    }
                } else {
                    lines.push(format!("{pad}return;"));
                }
            }
            Stmt::ExprStmt { expr } => {
                let val = self.emit_expr(expr, stage, 0, &mut pre, &mut post, false);
                emit_pre(&pre, lines, &pad);
                lines.push(format!("{pad}{val};"));
                self.emit_post(&post, lines, &pad, stage);
            }
            Stmt::Break => lines.push(format!("{pad}break;")),
            Stmt::Continue => lines.push(format!("{pad}continue;")),
            Stmt::Discard => lines.push(format!("{pad}discard;")),
        }
    }

    pub(super) fn emit_assign_stmt(
        &mut self,
        target: &Expr,
        op: AssignOp,
        val_ir: &Expr,
        lines: &mut Vec<String>,
        pad: &str,
        stage: WgslStage,
    ) {
        let mut pre = Vec::new();
        let mut post = Vec::new();

        // Lower multi-component swizzle assignments (e.g. p.xz = v; p.xy += v;)
        if let ExprKind::Swizzle {
            receiver,
            components,
        } = &target.kind
        {
            if components.len() > 1 {
                let rhs = self.emit_expr(val_ir, stage, 0, &mut pre, &mut post, false);
                let recv = self.emit_lvalue_base(receiver, stage);
                emit_pre(&pre, lines, pad);
                let tmp = self.next_tmp("swz");
                lines.push(format!("{pad}let {tmp}: {} = {rhs};", val_ir.ty.wgsl_name()));
                let scalar_rhs = val_ir.ty.is_scalar();
                for (idx, ch) in components.chars().enumerate() {
                    let mut rhs_comp = if scalar_rhs {
                        tmp.clone()
                    } else {
                        format!("{tmp}.{}", COMP_CHARS[idx])
                    };
                    if matches!(op, AssignOp::ShlAssign | AssignOp::ShrAssign)
                        && val_ir.ty.is_int_like()
                    {
                        rhs_comp = format!("u32({rhs_comp})");
                    }
                    lines.push(format!("{pad}{recv}.{ch} {} {rhs_comp};", op.as_str()));
                }
                self.emit_post(&post, lines, pad, stage);
                return;
            }
        }

        let mut dummy_pre = Vec::new();
        let mut dummy_post = Vec::new();
        let lhs = self.emit_expr(target, stage, 0, &mut dummy_pre, &mut dummy_post, false);
        let rhs = self.emit_expr(val_ir, stage, 0, &mut pre, &mut post, false);
        emit_pre(&pre, lines, pad);

        if op == AssignOp::DivAssign && target.ty.is_matrix() && val_ir.ty == GlslType::Float {
            lines.push(format!("{pad}{lhs} *= (1.0 / ({rhs}));"));
        } else if matches!(op, AssignOp::ShlAssign | AssignOp::ShrAssign) {
            let shifted = super::expr::wgsl_shift_rhs(&rhs, &target.ty, &val_ir.ty);
            lines.push(format!("{pad}{lhs} {} {shifted};", op.as_str()));
        } else if matches!(
            op,
            AssignOp::AddAssign
                | AssignOp::SubAssign
                | AssignOp::DivAssign
                | AssignOp::RemAssign
                | AssignOp::BitAndAssign
                | AssignOp::BitOrAssign
                | AssignOp::BitXorAssign
        ) && target.ty.is_vector()
            && val_ir.ty.is_scalar()
        {
            lines.push(format!(
                "{pad}{lhs} {} {}({rhs});",
                op.as_str(),
                target.ty.wgsl_name()
            ));
        } else {
            lines.push(format!("{pad}{lhs} {} {rhs};", op.as_str()));
        }
        self.emit_post(&post, lines, pad, stage);
    }

    pub(super) fn emit_lvalue_base(&mut self, expr: &Expr, stage: WgslStage) -> String {
        let mut pre = Vec::new();
        let mut post = Vec::new();
        let s = self.emit_expr(expr, stage, 0, &mut pre, &mut post, false);
        match &expr.kind {
            ExprKind::Binary { .. } | ExprKind::Unary { .. } | ExprKind::Ternary { .. } => {
                format!("({s})")
            }
            _ => s,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn emit_if(
        &mut self,
        cond: &Expr,
        then_body: &[Stmt],
        else_body: &[Stmt],
        lines: &mut Vec<String>,
        indent: usize,
        stage: WgslStage,
        else_if: bool,
    ) {
        let pad = "  ".repeat(indent);
        let mut pre = Vec::new();
        let mut post = Vec::new();
        let cond_s = self.emit_expr(cond, stage, 0, &mut pre, &mut post, false);
        if else_if && pre.is_empty() && post.is_empty() {
            lines.push(format!("{pad}}} else if ({cond_s}) {{"));
        } else {
            if else_if {
                lines.push(format!("{pad}}} else {{"));
                self.emit_if(cond, then_body, else_body, lines, indent + 1, stage, false);
                lines.push(format!("{pad}}}"));
                return;
            }
            emit_pre(&pre, lines, &pad);
            if post.is_empty() {
                lines.push(format!("{pad}if ({cond_s}) {{"));
            } else {
                let cond_tmp = self.next_tmp("cond");
                lines.push(format!("{pad}let {cond_tmp}: bool = {cond_s};"));
                self.emit_post(&post, lines, &pad, stage);
                lines.push(format!("{pad}if ({cond_tmp}) {{"));
            }
        }
        self.emit_stmts(then_body, lines, indent + 1, stage);
        if !else_body.is_empty() {
            if else_body.len() == 1 {
                if let Stmt::If {
                    cond: ec,
                    then_body: et,
                    else_body: ee,
                } = &else_body[0]
                {
                    self.emit_if(ec, et, ee, lines, indent, stage, true);
                    return;
                }
            }
            lines.push(format!("{pad}}} else {{"));
            self.emit_stmts(else_body, lines, indent + 1, stage);
            lines.push(format!("{pad}}}"));
        } else {
            lines.push(format!("{pad}}}"));
        }
    }

    pub(super) fn emit_post(
        &mut self,
        post: &[(Expr, String)],
        lines: &mut Vec<String>,
        pad: &str,
        stage: WgslStage,
    ) {
        for (target_ir, tmp_name) in post {
            if let ExprKind::Swizzle {
                receiver,
                components,
            } = &target_ir.kind
            {
                if components.len() > 1 {
                    let recv = self.emit_lvalue_base(receiver, stage);
                    for (idx, ch) in components.chars().enumerate() {
                        lines.push(format!(
                            "{pad}{recv}.{ch} = {tmp_name}.{};",
                            COMP_CHARS[idx]
                        ));
                    }
                    continue;
                }
            }
            let mut p1 = Vec::new();
            let mut p2 = Vec::new();
            let lhs = self.emit_expr(target_ir, stage, 0, &mut p1, &mut p2, false);
            lines.push(format!("{pad}{lhs} = {tmp_name};"));
        }
    }
}
