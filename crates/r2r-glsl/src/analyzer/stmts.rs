use super::const_eval::stmts_always_return;
use super::*;
use crate::ir::{AssignOp, BinOp, Expr, ExprKind, Stmt, UnaryOp};
use crate::reader::{RawElse, RawExpr, RawStmt};
use crate::types::resolve_swizzle;

impl<'a> Analyzer<'a> {
    pub(super) fn analyze_body(
        &mut self,
        nodes: &[RawStmt],
        owner_loc: &RawLoc,
        require_return: bool,
    ) -> Result<Vec<Stmt>, CompileError> {
        if nodes.is_empty() {
            if require_return {
                let exp = self
                    .expected_return
                    .as_ref()
                    .map_or_else(|| "void".to_string(), ToString::to_string);
                return Err(self.raw.bad(
                    owner_loc,
                    "E-GLSL-RETURN",
                    format!("expected a return value of type `{exp}`, got empty body"),
                ));
            }
            return Ok(Vec::new());
        }
        let stmts = self.analyze_stmt_list(nodes, require_return)?;
        if require_return && !stmts_always_return(&stmts) {
            let exp = self
                .expected_return
                .as_ref()
                .map_or_else(|| "void".to_string(), ToString::to_string);
            return Err(self.raw.bad(
                nodes.last().unwrap().loc(),
                "E-GLSL-RETURN",
                format!("not all code paths return a value of type `{exp}`"),
            ));
        }
        Ok(stmts)
    }

    pub(super) fn analyze_stmt_list(
        &mut self,
        nodes: &[RawStmt],
        tail_return: bool,
    ) -> Result<Vec<Stmt>, CompileError> {
        let mut out = Vec::with_capacity(nodes.len());
        for (idx, node) in nodes.iter().enumerate() {
            let is_last = idx + 1 == nodes.len();
            out.push(self.analyze_stmt(node, tail_return && is_last)?);
        }
        Ok(out)
    }

    pub(super) fn analyze_stmt(&mut self, stmt: &RawStmt, tail_return: bool) -> Result<Stmt, CompileError> {
        match stmt {
            RawStmt::LocalVarWrite { name, value, loc } => {
                self.analyze_local_write(name, value, loc)
            }
            RawStmt::LocalVarOpWrite {
                name,
                op,
                value,
                loc,
            } => self.analyze_local_op_write(name, op, value, loc),
            RawStmt::CallOpWrite {
                receiver,
                attr,
                op,
                value,
                loc,
            } => self.analyze_call_op_write(receiver, attr, op, value, loc),
            RawStmt::IndexOpWrite {
                receiver,
                args,
                op,
                value,
                loc,
            } => self.analyze_index_op_write(receiver, args, op, value, loc),
            RawStmt::If {
                cond,
                then_body,
                else_clause,
                loc,
            } => self.analyze_if_stmt(cond, then_body, else_clause.as_ref(), loc, tail_return),
            RawStmt::Unless {
                cond,
                then_body,
                else_body,
                has_else,
                loc,
            } => self.analyze_unless_stmt(cond, then_body, else_body, *has_else, loc, tail_return),
            RawStmt::While { loc } => Err(self.raw.bad(
                loc,
                "E-GLSL-LOOP-UNBOUNDED",
                "unbounded `while` loops are forbidden in shaders; use a statically bounded `(0...N).each` or `N.times` loop",
            )),
            RawStmt::Until { loc } => Err(self.raw.bad(
                loc,
                "E-GLSL-LOOP-UNBOUNDED",
                "unbounded `until` loops are forbidden in shaders; use a statically bounded `(0...N).each` or `N.times` loop",
            )),
            RawStmt::Break { loc } => {
                if self.loop_depth == 0 {
                    return Err(self.raw.bad(
                        loc,
                        "E-GLSL-CONTROL",
                        "`break` is only valid inside a loop",
                    ));
                }
                Ok(Stmt::Break)
            }
            RawStmt::Next { loc } => {
                if self.loop_depth == 0 {
                    return Err(self.raw.bad(
                        loc,
                        "E-GLSL-CONTROL",
                        "`next` is only valid inside a loop",
                    ));
                }
                Ok(Stmt::Continue)
            }
            RawStmt::Return { args, loc } => self.analyze_return(args, loc),
            RawStmt::BlockCall {
                receiver,
                name,
                args,
                loop_var,
                bad_params,
                params_loc,
                body,
                loc,
            } => {
                if receiver.is_none() && name == "loop" {
                    return Err(self.raw.bad(
                        loc,
                        "E-GLSL-LOOP-UNBOUNDED",
                        "unbounded `loop` is forbidden in shaders; use a statically bounded `(0...N).each` or `N.times` loop",
                    ));
                }
                if receiver.is_none() && name == "discard" {
                    return Err(self.raw.bad(
                        loc,
                        "E-GLSL-CONTROL",
                        "`discard` takes no arguments or block",
                    ));
                }
                if let Some(recv) = receiver {
                    if (name == "each" || name == "times") && args.is_empty() {
                        return self.analyze_for_loop(
                            recv,
                            name,
                            loop_var.as_deref(),
                            *bad_params,
                            params_loc.as_ref(),
                            body,
                            loc,
                        );
                    }
                }
                Err(self.raw.bad(
                    loc,
                    "E-GLSL-EXPR",
                    format!("unsupported block call `{name}` in shader"),
                ))
            }
            RawStmt::SetterCall {
                receiver,
                name,
                args,
                loc,
            } => self.analyze_setter_call(receiver, name, args, loc),
            RawStmt::Expr(expr) => {
                if let RawExpr::Call {
                    receiver: None,
                    name,
                    args,
                    kw_args,
                    has_block,
                    loc,
                    ..
                } = expr
                {
                    if name == "discard" {
                        return self.analyze_discard(args, kw_args.is_some(), *has_block, loc);
                    }
                }
                let ir = self.analyze_expr(expr)?;
                if tail_return && self.expected_return.as_ref() != Some(&GlslType::Void) {
                    let expected = self.expected_return.clone().unwrap();
                    self.check_type_match(expr, expr.loc(), &expected, &ir.ty, "return value")?;
                    Ok(Stmt::Return { expr: Some(ir) })
                } else {
                    Ok(Stmt::ExprStmt { expr: ir })
                }
            }
        }
    }

    pub(super) fn analyze_discard(
        &mut self,
        args: &[RawExpr],
        has_kw: bool,
        has_block: bool,
        loc: &RawLoc,
    ) -> Result<Stmt, CompileError> {
        if !args.is_empty() || has_kw || has_block {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-CONTROL",
                "`discard` takes no arguments or block",
            ));
        }
        if self.stage == Stage::Compute { return Err(self.raw.bad(loc, "E-GLSL-STAGE", "`discard` is not valid in compute shaders")); }
        if matches!(self.stage, Stage::Vertex | Stage::Const) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-DISCARD-VERTEX",
                "`discard` is only valid in fragment shaders",
            ));
        }
        if let Some(ref fn_name) = self.current_fn {
            self.fn_uses_discard.insert(fn_name.clone());
        }
        if self.non_uniform_depth > 0 {
            self.post_non_uniform_discard = true;
        }
        Ok(Stmt::Discard)
    }

    pub(super) fn analyze_return(&mut self, args: &[RawExpr], loc: &RawLoc) -> Result<Stmt, CompileError> {
        let expected = self.expected_return.clone().unwrap_or(GlslType::Void);
        if expected == GlslType::Void {
            if !args.is_empty() {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-TYPE-MISMATCH",
                    "void function cannot return a value",
                ));
            }
            return Ok(Stmt::Return { expr: None });
        }
        if args.len() != 1 {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE-MISMATCH",
                format!("expected return value of type `{expected}`"),
            ));
        }
        let ir = self.analyze_expr(&args[0])?;
        self.check_type_match(&args[0], args[0].loc(), &expected, &ir.ty, "return value")?;
        Ok(Stmt::Return { expr: Some(ir) })
    }

    pub(super) fn analyze_local_write(
        &mut self,
        name: &str,
        value: &RawExpr,
        loc: &RawLoc,
    ) -> Result<Stmt, CompileError> {
        let val_ir = self.analyze_expr(value)?;
        self.check_assignable_local(name, value.loc(), &val_ir.ty)?;
        if self.uniforms.contains_key(name) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-IMMUTABLE",
                format!("cannot assign to immutable uniform `{name}`"),
            ));
        }
        if self.visible_consts.contains_key(name) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-IMMUTABLE",
                format!("cannot assign to immutable const `{name}`"),
            ));
        }
        if let Some(res) = self.try_analyze_compute_local_write(name, value, &val_ir, loc) { return res; }
        if let Some(v) = self.varyings.get(name).cloned() {
            if self.stage == Stage::Vertex {
                self.check_type_match(
                    value,
                    value.loc(),
                    &v.ty,
                    &val_ir.ty,
                    &format!("assignment to varying `{name}`"),
                )?;
                let target = Expr::new(
                    v.ty,
                    ExprKind::Var {
                        name: name.to_string(),
                        kind: VarKind::Varying,
                    },
                );
                return Ok(Stmt::Assign {
                    target,
                    op: AssignOp::Assign,
                    value: val_ir,
                });
            }
            return Err(self.raw.bad(
                loc,
                "E-GLSL-IMMUTABLE",
                format!(
                    "cannot assign to immutable varying `{name}` in {} stage",
                    self.stage.as_str()
                ),
            ));
        }

        if let Some((scope_idx, existing_kind, existing_ty)) = self.lookup_scope_var_info(name) {
            if existing_kind == VarKind::Param {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-IMMUTABLE",
                    format!("cannot assign to non-`inout` parameter `{name}`"),
                ));
            }
            self.check_type_match(
                value,
                value.loc(),
                &existing_ty,
                &val_ir.ty,
                &format!("assignment to `{name}`"),
            )?;
            let pos = self.classify_positivity(&val_ir);
            let unif = self.non_uniform_depth == 0 && self.is_uniform_expr(&val_ir);
            if let Some(entry) = self.scopes[scope_idx].get_mut(name) {
                entry.positivity = pos;
                entry.uniform = unif;
                entry.mutated = true;
            }
            let target = Expr::new(
                existing_ty,
                ExprKind::Var {
                    name: name.to_string(),
                    kind: existing_kind,
                },
            );
            Ok(Stmt::Assign {
                target,
                op: AssignOp::Assign,
                value: val_ir,
            })
        } else {
            let pos = self.classify_positivity(&val_ir);
            let unif = self.non_uniform_depth == 0 && self.is_uniform_expr(&val_ir);
            let ty = val_ir.ty.clone();
            self.scopes.last_mut().unwrap().insert(
                name.to_string(),
                ScopeVar {
                    kind: VarKind::Local,
                    ty: ty.clone(),
                    positivity: pos,
                    uniform: unif,
                    mutated: false,
                },
            );
            Ok(Stmt::VarDecl {
                name: name.to_string(),
                ty,
                init: val_ir,
            })
        }
    }

    pub(super) fn analyze_local_op_write(
        &mut self,
        name: &str,
        op_str: &str,
        value: &RawExpr,
        loc: &RawLoc,
    ) -> Result<Stmt, CompileError> {
        let Some((bin_op, assign_op)) = BinOp::from_compound_str(op_str) else {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-EXPR",
                format!("unsupported compound assignment operator `{op_str}=` in shader"),
            ));
        };
        let lhs = self.resolve_assignable_var(loc, name)?;
        let rhs = self.analyze_expr(value)?;
        let res_ty = self.check_binary_op(loc, bin_op, &lhs, &rhs, value)?;
        self.check_type_match(
            value,
            value.loc(),
            &lhs.ty,
            &res_ty,
            &format!("compound assignment `{name} {op_str}=`"),
        )?;

        if let Some(scope_idx) = self.lookup_scope_idx(name) {
            let rhs_non_neg = self.provably_non_negative(&rhs);
            let rhs_unif = self.is_uniform_expr(&rhs);
            let non_unif_depth = self.non_uniform_depth;
            if let Some(entry) = self.scopes[scope_idx].get_mut(name) {
                entry.positivity =
                    if bin_op == BinOp::Add && entry.positivity == Positivity::Positive && rhs_non_neg {
                        Positivity::Positive
                    } else {
                        Positivity::Unknown
                    };
                entry.uniform = entry.uniform && non_unif_depth == 0 && rhs_unif;
                entry.mutated = true;
            }
        }
        Ok(Stmt::Assign {
            target: lhs,
            op: assign_op,
            value: rhs,
        })
    }

    pub(super) fn analyze_setter_call(
        &mut self,
        receiver: &RawExpr,
        name: &str,
        args: &[RawExpr],
        loc: &RawLoc,
    ) -> Result<Stmt, CompileError> {
        if name == "[]=" {
            if args.len() != 2 {
                return Err(self.raw.bad(loc, "E-GLSL-ASSIGN", "invalid index assignment"));
            }
            let target = self.analyze_lvalue_index(loc, receiver, &args[0])?;
            let val_ir = self.analyze_expr(&args[1])?;
            self.check_type_match(
                &args[1],
                args[1].loc(),
                &target.ty,
                &val_ir.ty,
                "index assignment",
            )?;
            self.invalidate_lvalue_root(&target);
            Ok(Stmt::Assign {
                target,
                op: AssignOp::Assign,
                value: val_ir,
            })
        } else {
            if args.len() != 1 {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-ASSIGN",
                    "invalid field/swizzle assignment",
                ));
            }
            let attr = name.strip_suffix('=').unwrap_or(name);
            let target = self.analyze_lvalue_attr(loc, receiver, attr)?;
            let val_ir = self.analyze_expr(&args[0])?;
            self.check_type_match(
                &args[0],
                args[0].loc(),
                &target.ty,
                &val_ir.ty,
                &format!("assignment to `.{attr}`"),
            )?;
            self.invalidate_lvalue_root(&target);
            Ok(Stmt::Assign {
                target,
                op: AssignOp::Assign,
                value: val_ir,
            })
        }
    }

    pub(super) fn analyze_call_op_write(
        &mut self,
        receiver: &RawExpr,
        attr: &str,
        op_str: &str,
        value: &RawExpr,
        loc: &RawLoc,
    ) -> Result<Stmt, CompileError> {
        let Some((bin_op, assign_op)) = BinOp::from_compound_str(op_str) else {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-EXPR",
                format!("unsupported compound assignment operator `{op_str}=` in shader"),
            ));
        };
        let target = self.analyze_lvalue_attr(loc, receiver, attr)?;
        let rhs = self.analyze_expr(value)?;
        let res_ty = self.check_binary_op(loc, bin_op, &target, &rhs, value)?;
        self.check_type_match(
            value,
            value.loc(),
            &target.ty,
            &res_ty,
            &format!("compound assignment `.{attr} {op_str}=`"),
        )?;
        self.invalidate_lvalue_root(&target);
        Ok(Stmt::Assign {
            target,
            op: assign_op,
            value: rhs,
        })
    }

    pub(super) fn analyze_index_op_write(
        &mut self,
        receiver: &RawExpr,
        args: &[RawExpr],
        op_str: &str,
        value: &RawExpr,
        loc: &RawLoc,
    ) -> Result<Stmt, CompileError> {
        let Some((bin_op, assign_op)) = BinOp::from_compound_str(op_str) else {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-EXPR",
                format!("unsupported compound assignment operator `{op_str}=` in shader"),
            ));
        };
        if args.len() != 1 {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-ASSIGN",
                "invalid index compound assignment",
            ));
        }
        let target = self.analyze_lvalue_index(loc, receiver, &args[0])?;
        let rhs = self.analyze_expr(value)?;
        let res_ty = self.check_binary_op(loc, bin_op, &target, &rhs, value)?;
        self.check_type_match(
            value,
            value.loc(),
            &target.ty,
            &res_ty,
            &format!("index compound assignment `{op_str}=`"),
        )?;
        self.invalidate_lvalue_root(&target);
        Ok(Stmt::Assign {
            target,
            op: assign_op,
            value: rhs,
        })
    }

    pub(super) fn analyze_lvalue_attr(
        &mut self,
        loc: &RawLoc,
        receiver: &RawExpr,
        attr: &str,
    ) -> Result<Expr, CompileError> {
        let recv_ir = self.analyze_expr(receiver)?;
        self.ensure_mutable_lvalue(receiver.loc(), &recv_ir)?;
        if let GlslType::Struct(ref sname) = recv_ir.ty {
            if let Some(s) = self.structs.get(sname) {
                if let Some(field) = s.fields.iter().find(|f| f.name == attr) {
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
                    format!("struct `{sname}` has no field `{attr}`"),
                    attr,
                    fnames,
                ));
            }
        }
        if recv_ir.ty.is_vector() {
            let swz_ty = resolve_swizzle(&recv_ir.ty, attr, true)
                .map_err(|msg| self.raw.bad(loc, "E-GLSL-SWIZZLE", msg))?;
            return Ok(Expr::new(
                swz_ty,
                ExprKind::Swizzle {
                    receiver: Box::new(recv_ir),
                    components: attr.to_string(),
                },
            ));
        }
        Err(self.raw.bad(
            loc,
            "E-GLSL-FIELD",
            format!("cannot assign to `.{attr}` on type `{}`", recv_ir.ty),
        ))
    }

    pub(super) fn analyze_lvalue_index(
        &mut self,
        loc: &RawLoc,
        receiver: &RawExpr,
        index: &RawExpr,
    ) -> Result<Expr, CompileError> {
        let recv_ir = self.analyze_expr(receiver)?;
        self.ensure_mutable_lvalue(receiver.loc(), &recv_ir)?;
        let idx_ir = self.analyze_expr(index)?;
        let elem_ty = self.check_index_type(loc, &recv_ir, &idx_ir, index.loc())?;
        Ok(Expr::new(
            elem_ty,
            ExprKind::Index {
                receiver: Box::new(recv_ir),
                index: Box::new(idx_ir),
            },
        ))
    }

    pub(super) fn ensure_mutable_lvalue(&self, loc: &RawLoc, ir: &Expr) -> Result<(), CompileError> {
        match &ir.kind {
            ExprKind::Var { name, kind } => {
                if matches!(kind, VarKind::Storage | VarKind::Workgroup) { return self.ensure_mutable_compute_lvalue(loc, name, *kind); }
                if matches!(kind, VarKind::Local | VarKind::InoutParam)
                    || (*kind == VarKind::Varying && self.stage == Stage::Vertex)
                {
                    Ok(())
                } else {
                    Err(self.raw.bad(
                        loc,
                        "E-GLSL-IMMUTABLE",
                        format!("cannot mutate immutable `{name}`"),
                    ))
                }
            }
            ExprKind::Swizzle {
                receiver,
                components,
            } => {
                resolve_swizzle(&receiver.ty, components, true)
                    .map_err(|msg| self.raw.bad(loc, "E-GLSL-SWIZZLE", msg))?;
                self.ensure_mutable_lvalue(loc, receiver)
            }
            ExprKind::FieldAccess { receiver, .. } | ExprKind::Index { receiver, .. } => {
                self.ensure_mutable_lvalue(loc, receiver)
            }
            _ => Err(self.raw.bad(
                loc,
                "E-GLSL-IMMUTABLE",
                "expression is not an assignable l-value",
            )),
        }
    }

    pub(super) fn invalidate_lvalue_root(&mut self, ir: &Expr) {
        let mut cur = ir;
        loop {
            match &cur.kind {
                ExprKind::Swizzle { receiver, .. }
                | ExprKind::FieldAccess { receiver, .. }
                | ExprKind::Index { receiver, .. } => cur = receiver,
                ExprKind::Var { name, .. } => {
                    if let Some(scope_idx) = self.lookup_scope_idx(name) {
                        if let Some(entry) = self.scopes[scope_idx].get_mut(name) {
                            entry.positivity = Positivity::Unknown;
                            if self.non_uniform_depth > 0 {
                                entry.uniform = false;
                            }
                            entry.mutated = true;
                        }
                    }
                    break;
                }
                _ => break,
            }
        }
    }

    pub(super) fn resolve_assignable_var(&self, loc: &RawLoc, name: &str) -> Result<Expr, CompileError> {
        if self.uniforms.contains_key(name) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-IMMUTABLE",
                format!("cannot assign to immutable uniform `{name}`"),
            ));
        }
        if self.visible_consts.contains_key(name) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-IMMUTABLE",
                format!("cannot assign to immutable const `{name}`"),
            ));
        }
        if let Some(res) = self.try_resolve_assignable_compute_var(loc, name) { return res; }
        if let Some(v) = self.varyings.get(name) {
            if self.stage == Stage::Vertex {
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
                "E-GLSL-IMMUTABLE",
                format!(
                    "cannot assign to immutable varying `{name}` in {} stage",
                    self.stage.as_str()
                ),
            ));
        }
        if let Some((_, kind, ty)) = self.lookup_scope_var_info(name) {
            if kind == VarKind::Param {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-IMMUTABLE",
                    format!("cannot assign to non-`inout` parameter `{name}`"),
                ));
            }
            return Ok(Expr::new(
                ty,
                ExprKind::Var {
                    name: name.to_string(),
                    kind,
                },
            ));
        }
        Err(self.raw.bad_suggest(
            loc,
            "E-GLSL-UNDEF",
            format!("undefined variable `{name}`"),
            name,
            self.visible_names(),
        ))
    }

    pub(super) fn analyze_if_stmt(
        &mut self,
        cond: &RawExpr,
        then_nodes: &[RawStmt],
        else_clause: Option<&RawElse>,
        _loc: &RawLoc,
        tail_return: bool,
    ) -> Result<Stmt, CompileError> {
        let cond_ir = self.analyze_expr(cond)?;
        self.check_type_match(cond, cond.loc(), &GlslType::Bool, &cond_ir.ty, "`if` condition")?;
        let is_non_uniform = !self.is_uniform_expr(&cond_ir);

        let mut snap = self.snapshot_outer_vars();
        if is_non_uniform {
            self.non_uniform_depth += 1;
        }
        let has_else = else_clause.is_some();
        let branch_tail = tail_return && has_else;

        self.scopes.push(BTreeMap::new());
        let then_res = self.analyze_stmt_list(then_nodes, branch_tail);
        self.scopes.pop();
        let then_body = match then_res {
            Ok(b) => b,
            Err(e) => {
                if is_non_uniform {
                    self.non_uniform_depth -= 1;
                }
                return Err(e);
            }
        };

        self.restore_outer_vars_for_else(&mut snap);

        let else_res: Result<Vec<Stmt>, CompileError> = match else_clause {
            Some(RawElse::Else(nodes)) => {
                self.scopes.push(BTreeMap::new());
                let r = self.analyze_stmt_list(nodes, branch_tail);
                self.scopes.pop();
                r
            }
            Some(RawElse::Elsif(elsif_stmt)) => self.analyze_stmt(elsif_stmt, branch_tail).map(|s| vec![s]),
            None => Ok(Vec::new()),
        };
        if is_non_uniform {
            self.non_uniform_depth -= 1;
        }
        let else_body = else_res?;
        self.reconcile_mutated_outer_vars(&snap);

        Ok(Stmt::If {
            cond: cond_ir,
            then_body,
            else_body,
        })
    }

    pub(super) fn analyze_unless_stmt(
        &mut self,
        cond: &RawExpr,
        then_nodes: &[RawStmt],
        else_nodes: &[RawStmt],
        has_else: bool,
        _loc: &RawLoc,
        tail_return: bool,
    ) -> Result<Stmt, CompileError> {
        let raw_cond = self.analyze_expr(cond)?;
        self.check_type_match(
            cond,
            cond.loc(),
            &GlslType::Bool,
            &raw_cond.ty,
            "`unless` condition",
        )?;
        let is_non_uniform = !self.is_uniform_expr(&raw_cond);
        let cond_ir = Expr::new(
            GlslType::Bool,
            ExprKind::Unary {
                op: UnaryOp::Not,
                operand: Box::new(raw_cond),
            },
        );

        let mut snap = self.snapshot_outer_vars();
        if is_non_uniform {
            self.non_uniform_depth += 1;
        }
        let branch_tail = tail_return && has_else;

        self.scopes.push(BTreeMap::new());
        let then_res = self.analyze_stmt_list(then_nodes, branch_tail);
        self.scopes.pop();
        let then_body = match then_res {
            Ok(b) => b,
            Err(e) => {
                if is_non_uniform {
                    self.non_uniform_depth -= 1;
                }
                return Err(e);
            }
        };

        self.restore_outer_vars_for_else(&mut snap);

        let else_res = if has_else {
            self.scopes.push(BTreeMap::new());
            let r = self.analyze_stmt_list(else_nodes, branch_tail);
            self.scopes.pop();
            r
        } else {
            Ok(Vec::new())
        };
        if is_non_uniform {
            self.non_uniform_depth -= 1;
        }
        let else_body = else_res?;
        self.reconcile_mutated_outer_vars(&snap);

        Ok(Stmt::If {
            cond: cond_ir,
            then_body,
            else_body,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn analyze_for_loop(
        &mut self,
        receiver: &RawExpr,
        method: &str,
        loop_var: Option<&str>,
        bad_params: bool,
        params_loc: Option<&RawLoc>,
        body_nodes: &[RawStmt],
        loc: &RawLoc,
    ) -> Result<Stmt, CompileError> {
        if bad_params {
            return Err(self.raw.bad(
                params_loc.unwrap_or(loc),
                "E-GLSL-LOOP-UNBOUNDED",
                "shader loop accepts at most 1 simple loop variable",
            ));
        }
        let var_name = loop_var.unwrap_or("_i").to_string();

        let (start_int, stop_int, inclusive) = if method == "times" {
            let Some(stop_val) = self.eval_const_int_expr(receiver) else {
                return Err(self.raw.bad(
                    receiver.loc(),
                    "E-GLSL-LOOP-UNBOUNDED",
                    "`.times` count must be a compile-time integer constant",
                ));
            };
            if !(0..=MAX_LOOP_ITERS).contains(&stop_val) {
                return Err(self.raw.bad(
                    receiver.loc(),
                    "E-GLSL-LOOP-UNBOUNDED",
                    format!(
                        "`.times` count {stop_val} out of safe static range (0..{MAX_LOOP_ITERS})"
                    ),
                ));
            }
            (0, stop_val, false)
        } else {
            let RawExpr::Range {
                left: Some(left),
                right: Some(right),
                exclude_end,
                loc: rloc,
            } = receiver
            else {
                return Err(self.raw.bad(
                    receiver.loc(),
                    "E-GLSL-LOOP-UNBOUNDED",
                    "`.each` loop requires a statically bounded integer range (e.g. `(0...16).each`)",
                ));
            };
            let (Some(start), Some(stop)) = (
                self.eval_const_int_expr(left),
                self.eval_const_int_expr(right),
            ) else {
                return Err(self.raw.bad(
                    rloc,
                    "E-GLSL-LOOP-UNBOUNDED",
                    "range loop bounds must be compile-time integer constants",
                ));
            };
            let inclusive = !exclude_end;
            let count = if inclusive {
                stop - start + 1
            } else {
                stop - start
            };
            if !(0..=MAX_LOOP_ITERS).contains(&count) {
                return Err(self.raw.bad(
                    rloc,
                    "E-GLSL-LOOP-UNBOUNDED",
                    format!(
                        "loop iteration count {count} out of safe static range (0..{MAX_LOOP_ITERS})"
                    ),
                ));
            }
            (start, stop, inclusive)
        };

        let snap = self.snapshot_outer_vars();
        self.loop_depth += 1;
        self.scopes.push(BTreeMap::new());
        self.scopes.last_mut().unwrap().insert(
            var_name.clone(),
            ScopeVar {
                kind: VarKind::Param,
                ty: GlslType::Int,
                positivity: if start_int > 0 {
                    Positivity::Positive
                } else {
                    Positivity::Unknown
                },
                uniform: true,
                mutated: false,
            },
        );
        let body_res = self.analyze_stmt_list(body_nodes, false);
        self.scopes.pop();
        self.loop_depth -= 1;
        let body = body_res?;
        self.reconcile_mutated_outer_vars(&snap);

        Ok(Stmt::For {
            var: var_name,
            start_int,
            stop_int,
            inclusive,
            step: 1,
            body,
        })
    }
}
