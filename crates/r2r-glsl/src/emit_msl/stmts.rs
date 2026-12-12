use super::*;
use super::expr::msl_swizzle;
const COMP_CHARS: [char; 4] = ['x', 'y', 'z', 'w'];
use crate::ir::{AssignOp, CallKind, Expr, ExprKind, Stmt, VarKind};

impl<'a> MslEmitter<'a> {
    pub(super) fn analyze_usage(&mut self) {
        let shader = self.shader;
        for c in &shader.consts {
            self.declared_names.insert(c.name.clone());
        }
        for s in &shader.structs {
            self.declared_names.insert(s.name.clone());
        }
        for s in &shader.storages {
            self.declared_names.insert(s.name.clone());
        }
        for w in &shader.workgroups {
            self.declared_names.insert(w.name.clone());
        }
        for f in &shader.fns {
            self.declared_names.insert(f.name.clone());
            for p in &f.params {
                self.declared_names.insert(p.name.clone());
            }
        }
        for c in &shader.consts {
            self.walk_expr(&c.expr, None);
        }
        for f in &shader.fns {
            self.walk_stmts(&f.body, Some(&f.name));
        }
        if let Some(ref comp) = shader.compute {
            self.walk_stmts(&comp.body, None);
        }
        // Propagate transitive uniform usage through helper call graph.
        loop {
            let mut changed = false;
            let callers: Vec<(String, BTreeSet<String>)> = self
                .fn_calls
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (caller, callees) in callers {
                if !self.fn_uses_uniforms.contains(&caller)
                    && callees.iter().any(|c| self.fn_uses_uniforms.contains(c))
                {
                    self.fn_uses_uniforms.insert(caller);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn walk_stmts(&mut self, stmts: &[Stmt], cur_fn: Option<&str>) {
        for st in stmts {
            match st {
                Stmt::VarDecl { name, init, .. } => {
                    self.declared_names.insert(name.clone());
                    self.walk_expr(init, cur_fn);
                }
                Stmt::Assign { target, value, .. } => {
                    self.walk_expr(target, cur_fn);
                    self.walk_expr(value, cur_fn);
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                } => {
                    self.walk_expr(cond, cur_fn);
                    self.walk_stmts(then_body, cur_fn);
                    self.walk_stmts(else_body, cur_fn);
                }
                Stmt::For { var, body, .. } => {
                    self.declared_names.insert(var.clone());
                    self.walk_stmts(body, cur_fn);
                }
                Stmt::Return { expr: Some(e) } | Stmt::ExprStmt { expr: e } => {
                    self.walk_expr(e, cur_fn);
                }
                Stmt::Return { expr: None } | Stmt::Break | Stmt::Continue | Stmt::Discard => {}
            }
        }
    }

    fn walk_expr(&mut self, expr: &Expr, cur_fn: Option<&str>) {
        match &expr.kind {
            ExprKind::Var { name, kind } => match *kind {
                VarKind::Uniform => {
                    if let Some(f) = cur_fn {
                        self.fn_uses_uniforms.insert(f.to_string());
                    }
                }
                VarKind::Builtin => match name.as_str() {
                    "global_invocation_id" => self.uses_global_invocation_id = true,
                    "local_invocation_id" => self.uses_local_invocation_id = true,
                    "local_invocation_index" => self.uses_local_invocation_index = true,
                    "workgroup_id" => self.uses_workgroup_id = true,
                    "num_workgroups" => self.uses_num_workgroups = true,
                    _ => {}
                },
                _ => {}
            },
            ExprKind::Call { name, args, kind } => {
                if *kind == CallKind::SafePow && !self.safe_pow_types.contains(&expr.ty) {
                    self.safe_pow_types.push(expr.ty.clone());
                } else if *kind == CallKind::SafeAtan && !self.safe_atan_types.contains(&expr.ty) {
                    self.safe_atan_types.push(expr.ty.clone());
                } else if *kind == CallKind::Ctor
                    && expr.ty.is_matrix()
                    && args.len() == 1
                    && args[0].ty.is_matrix()
                    && args[0].ty != expr.ty
                {
                    let pair = (expr.ty.clone(), args[0].ty.clone());
                    if !self.mat_conv_pairs.contains(&pair) {
                        self.mat_conv_pairs.push(pair);
                    }
                } else if *kind == CallKind::Builtin && name == "mod" {
                    if !self.mod_types.contains(&expr.ty) {
                        self.mod_types.push(expr.ty.clone());
                    }
                } else if *kind == CallKind::UserFn {
                    if let Some(f) = cur_fn {
                        self.fn_calls
                            .entry(f.to_string())
                            .or_default()
                            .insert(name.clone());
                    }
                }
                for a in args {
                    self.walk_expr(a, cur_fn);
                }
            }
            ExprKind::Unary { operand, .. } => self.walk_expr(operand, cur_fn),
            ExprKind::Binary { left, right, .. } => {
                self.walk_expr(left, cur_fn);
                self.walk_expr(right, cur_fn);
            }
            ExprKind::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.walk_expr(cond, cur_fn);
                self.walk_expr(then_expr, cur_fn);
                self.walk_expr(else_expr, cur_fn);
            }
            ExprKind::Swizzle { receiver, .. } | ExprKind::FieldAccess { receiver, .. } => {
                self.walk_expr(receiver, cur_fn);
            }
            ExprKind::Index { receiver, index } => {
                self.walk_expr(receiver, cur_fn);
                self.walk_expr(index, cur_fn);
            }
            ExprKind::ArrayLiteral { elements } => {
                for el in elements {
                    self.walk_expr(el, cur_fn);
                }
            }
            ExprKind::Literal(_) => {}
        }
    }

    pub(super) fn emit_stmts(&mut self, stmts: &[Stmt], lines: &mut Vec<String>, indent: usize) {
        for st in stmts {
            self.emit_stmt(st, lines, indent);
        }
    }

    fn emit_stmt(&mut self, stmt: &Stmt, lines: &mut Vec<String>, indent: usize) {
        let pad = "  ".repeat(indent);
        let mut pre = Vec::new();
        let mut post: Vec<(Expr, String)> = Vec::new();
        match stmt {
            Stmt::VarDecl { name, ty, init } => {
                let val = self.emit_expr(init, 0, &mut pre, &mut post);
                emit_pre(&pre, lines, &pad);
                lines.push(format!("{pad}{} {name} = {val};", msl_type(ty)));
                self.emit_post(&post, lines, &pad);
            }
            Stmt::Assign { target, op, value } => {
                self.emit_assign(target, *op, value, lines, &pad);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.emit_if(cond, then_body, else_body, lines, indent, false);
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
                    "{pad}for (int {var} = {start_int}; {var} {op} {stop_int}; {var} += {step}) {{"
                ));
                self.emit_stmts(body, lines, indent + 1);
                lines.push(format!("{pad}}}"));
            }
            Stmt::Return { expr } => {
                if let Some(e) = expr {
                    let val = self.emit_expr(e, 0, &mut pre, &mut post);
                    emit_pre(&pre, lines, &pad);
                    if post.is_empty() {
                        lines.push(format!("{pad}return {val};"));
                    } else {
                        let tmp = self.next_tmp("ret");
                        lines.push(format!("{pad}{} {tmp} = {val};", msl_type(&e.ty)));
                        self.emit_post(&post, lines, &pad);
                        lines.push(format!("{pad}return {tmp};"));
                    }
                } else {
                    lines.push(format!("{pad}return;"));
                }
            }
            Stmt::ExprStmt { expr } => {
                let val = self.emit_expr(expr, 0, &mut pre, &mut post);
                emit_pre(&pre, lines, &pad);
                lines.push(format!("{pad}{val};"));
                self.emit_post(&post, lines, &pad);
            }
            Stmt::Break => lines.push(format!("{pad}break;")),
            Stmt::Continue => lines.push(format!("{pad}continue;")),
            Stmt::Discard => lines.push(format!("{pad}discard_fragment();")),
        }
    }

    fn emit_assign(
        &mut self,
        target: &Expr,
        op: AssignOp,
        val_ir: &Expr,
        lines: &mut Vec<String>,
        pad: &str,
    ) {
        let mut pre = Vec::new();
        let mut post = Vec::new();
        if let ExprKind::Swizzle {
            receiver,
            components,
        } = &target.kind
        {
            if components.len() > 1 {
                let rhs = self.emit_expr(val_ir, 0, &mut pre, &mut post);
                let mut p1 = Vec::new();
                let mut p2 = Vec::new();
                let recv = self.wrap_postfix(receiver, &mut p1, &mut p2);
                emit_pre(&pre, lines, pad);
                let tmp = self.next_tmp("swz");
                lines.push(format!("{pad}{} {tmp} = {rhs};", msl_type(&val_ir.ty)));
                let scalar_rhs = val_ir.ty.is_scalar();
                let comps = msl_swizzle(components);
                for (idx, ch) in comps.chars().enumerate() {
                    let rhs_comp = if scalar_rhs {
                        tmp.clone()
                    } else {
                        format!("{tmp}.{}", COMP_CHARS[idx])
                    };
                    lines.push(format!("{pad}{recv}.{ch} {} {rhs_comp};", op.as_str()));
                }
                self.emit_post(&post, lines, pad);
                return;
            }
        }
        let lhs = self.emit_expr(target, 0, &mut pre, &mut post);
        let rhs = self.emit_expr(val_ir, 0, &mut pre, &mut post);
        emit_pre(&pre, lines, pad);
        if op == AssignOp::DivAssign && target.ty.is_matrix() && val_ir.ty == GlslType::Float {
            lines.push(format!("{pad}{lhs} *= (1.0f / ({rhs}));"));
        } else {
            lines.push(format!("{pad}{lhs} {} {rhs};", op.as_str()));
        }
        self.emit_post(&post, lines, pad);
    }

    fn emit_if(
        &mut self,
        cond: &Expr,
        then_body: &[Stmt],
        else_body: &[Stmt],
        lines: &mut Vec<String>,
        indent: usize,
        else_if: bool,
    ) {
        let pad = "  ".repeat(indent);
        let mut pre = Vec::new();
        let mut post = Vec::new();
        let cond_s = self.emit_expr(cond, 0, &mut pre, &mut post);
        if else_if && pre.is_empty() && post.is_empty() {
            lines.push(format!("{pad}}} else if ({cond_s}) {{"));
        } else {
            if else_if {
                lines.push(format!("{pad}}} else {{"));
                self.emit_if(cond, then_body, else_body, lines, indent + 1, false);
                lines.push(format!("{pad}}}"));
                return;
            }
            emit_pre(&pre, lines, &pad);
            if post.is_empty() {
                lines.push(format!("{pad}if ({cond_s}) {{"));
            } else {
                let tmp = self.next_tmp("cond");
                lines.push(format!("{pad}bool {tmp} = {cond_s};"));
                self.emit_post(&post, lines, &pad);
                lines.push(format!("{pad}if ({tmp}) {{"));
            }
        }
        self.emit_stmts(then_body, lines, indent + 1);
        if !else_body.is_empty() {
            if else_body.len() == 1 {
                if let Stmt::If {
                    cond: ec,
                    then_body: et,
                    else_body: ee,
                } = &else_body[0]
                {
                    self.emit_if(ec, et, ee, lines, indent, true);
                    return;
                }
            }
            lines.push(format!("{pad}}} else {{"));
            self.emit_stmts(else_body, lines, indent + 1);
            lines.push(format!("{pad}}}"));
        } else {
            lines.push(format!("{pad}}}"));
        }
    }

    fn emit_post(&mut self, post: &[(Expr, String)], lines: &mut Vec<String>, pad: &str) {
        for (target_ir, tmp_name) in post {
            if let ExprKind::Swizzle {
                receiver,
                components,
            } = &target_ir.kind
            {
                if components.len() > 1 {
                    let mut p1 = Vec::new();
                    let mut p2 = Vec::new();
                    let recv = self.wrap_postfix(receiver, &mut p1, &mut p2);
                    let comps = msl_swizzle(components);
                    for (idx, ch) in comps.chars().enumerate() {
                        lines.push(format!("{pad}{recv}.{ch} = {tmp_name}.{};", COMP_CHARS[idx]));
                    }
                    continue;
                }
            }
            let mut p1 = Vec::new();
            let mut p2 = Vec::new();
            let lhs = self.emit_expr(target_ir, 0, &mut p1, &mut p2);
            lines.push(format!("{pad}{lhs} = {tmp_name};"));
        }
    }
}

pub(super) fn collect_array_length_stmts(stmts: &[Stmt], out: &mut BTreeSet<String>) {
    for st in stmts {
        match st {
            Stmt::VarDecl { init, .. } => collect_array_length_expr(init, out),
            Stmt::Assign { target, value, .. } => {
                collect_array_length_expr(target, out);
                collect_array_length_expr(value, out);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                collect_array_length_expr(cond, out);
                collect_array_length_stmts(then_body, out);
                collect_array_length_stmts(else_body, out);
            }
            Stmt::For { body, .. } => collect_array_length_stmts(body, out),
            Stmt::Return { expr: Some(e) } | Stmt::ExprStmt { expr: e } => {
                collect_array_length_expr(e, out);
            }
            Stmt::Return { expr: None } | Stmt::Break | Stmt::Continue | Stmt::Discard => {}
        }
    }
}

fn collect_array_length_expr(expr: &Expr, out: &mut BTreeSet<String>) {
    match &expr.kind {
        ExprKind::Call { name, args, kind } => {
            if *kind == CallKind::Builtin && name == "array_length" {
                if let Some(Expr {
                    kind: ExprKind::Var { name: buf, kind: VarKind::Storage },
                    ..
                }) = args.first()
                {
                    out.insert(buf.clone());
                }
            }
            for a in args {
                collect_array_length_expr(a, out);
            }
        }
        ExprKind::Unary { operand, .. } => collect_array_length_expr(operand, out),
        ExprKind::Binary { left, right, .. } => {
            collect_array_length_expr(left, out);
            collect_array_length_expr(right, out);
        }
        ExprKind::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            collect_array_length_expr(cond, out);
            collect_array_length_expr(then_expr, out);
            collect_array_length_expr(else_expr, out);
        }
        ExprKind::Swizzle { receiver, .. } | ExprKind::FieldAccess { receiver, .. } => {
            collect_array_length_expr(receiver, out);
        }
        ExprKind::Index { receiver, index } => {
            collect_array_length_expr(receiver, out);
            collect_array_length_expr(index, out);
        }
        ExprKind::ArrayLiteral { elements } => {
            for e in elements {
                collect_array_length_expr(e, out);
            }
        }
        ExprKind::Literal(_) | ExprKind::Var { .. } => {}
    }
}

fn emit_pre(pre: &[String], lines: &mut Vec<String>, pad: &str) {
    for l in pre {
        lines.push(format!("{pad}{l}"));
    }
}

pub(super) fn emit_msl_mat_conv(dst: &GlslType, src: &GlslType) -> String {
    let d_dim = dst.mat_dim().unwrap_or(2);
    let s_dim = src.mat_dim().unwrap_or(2);
    let d_mt = msl_type(dst);
    let s_mt = msl_type(src);
    let mut cols = Vec::with_capacity(d_dim);
    for c in 0..d_dim {
        let mut elems = Vec::with_capacity(d_dim);
        for r in 0..d_dim {
            if c < s_dim && r < s_dim {
                elems.push(format!("m[{c}][{r}]"));
            } else if c == r {
                elems.push("1.0f".to_string());
            } else {
                elems.push("0.0f".to_string());
            }
        }
        cols.push(format!("float{d_dim}({})", elems.join(", ")));
    }
    format!(
        "static inline {d_mt} glsl_dsl_{}_from_{}({s_mt} m) {{\n  return {d_mt}({});\n}}",
        dst.glsl_name(),
        src.glsl_name(),
        cols.join(", ")
    )
}
