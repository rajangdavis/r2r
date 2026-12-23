//! Expression and statement lowering from Ruby Prism AST to `r2r_ir::{IrExpr, IrStmt}`
//! with bidirectional literal type propagation for strict Tier-0 scalar matching.

use std::collections::{BTreeMap, BTreeSet};

use r2r_core::prism_util::{as_bool, node_span};
use r2r_core::{CompileError, Diagnostic, LineIndex};
use r2r_ir::{ArithMode, BinOp, IrExpr, IrLit, IrStmt, IrType, UnaryOp};

use crate::body::{extract_block_param_names, parse_f64_node, parse_i128_node};
use crate::ir::{to_pascal_case, ZeroCoreIr, ZeroType, ZeroValue};
use crate::lower_ir::{
    bin_expr, bitflags_flag_mask, bitflags_lit, cast_target_type, index_elem_type,
    int_lit_for_type, is_statement_only, is_untyped_literal, lower_bitflags_method, map_bin_op,
    map_mode_arith_method, mcall_expr, stmts_into_expr, un_expr, unwrap_range_node,
    zero_type_to_ir, zero_value_to_ir_expr,
};

pub(crate) struct ExprLowerer<'a> {
    path: &'a str,
    source: &'a str,
    index: &'a LineIndex,
    pub(crate) ir: &'a ZeroCoreIr,
    state_alias: Option<(String, String)>,
    expected_ret: Option<IrType>,
    pub(crate) var_types: BTreeMap<String, IrType>,
    pub(crate) declared: BTreeSet<String>,
    tmp_counter: usize,
}

impl<'a> ExprLowerer<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        path: &'a str, source: &'a str, index: &'a LineIndex, ir: &'a ZeroCoreIr,
        state_alias: Option<(String, String)>, expected_ret: Option<IrType>,
        var_types: BTreeMap<String, IrType>, declared: BTreeSet<String>,
    ) -> Self {
        Self { path, source, index, ir, state_alias, expected_ret, var_types, declared, tmp_counter: 0 }
    }

    pub(crate) fn err(&self, loc: &ruby_prism::Location<'_>, msg: impl Into<String>) -> CompileError {
        CompileError::from_diagnostic(Diagnostic::at(self.path, node_span(self.index, self.source, loc), "E-IR-LOWER", msg))
    }

    fn map_var(&self, name: &str) -> String {
        match &self.state_alias { Some((from, to)) if name == from => to.clone(), _ => name.to_string() }
    }

    pub(crate) fn lower_block_stmts(&mut self, block: &ruby_prism::BlockNode<'_>, expected_tail: Option<&IrType>) -> Result<Vec<IrStmt>, CompileError> {
        let stmts = block.body().and_then(|b| b.as_statements_node()).ok_or_else(|| self.err(&block.location(), "empty body block"))?;
        self.lower_stmts(&stmts, expected_tail)
    }

    pub(crate) fn lower_stmts(&mut self, stmts: &ruby_prism::StatementsNode<'_>, expected_tail: Option<&IrType>) -> Result<Vec<IrStmt>, CompileError> {
        let nodes: Vec<_> = stmts.body().iter().collect();
        if nodes.is_empty() { return Err(self.err(&stmts.location(), "empty statement list")); }
        let mut out = Vec::with_capacity(nodes.len());
        for node in &nodes[..nodes.len() - 1] {
            self.lower_stmt(node, &mut out)?;
        }
        let last = &nodes[nodes.len() - 1];
        if is_statement_only(last) { self.lower_stmt(last, &mut out)?; }
        else { out.push(IrStmt::Expr(self.lower_expr(last, expected_tail)?.0)); }
        Ok(out)
    }

    fn lower_stmt(&mut self, node: &ruby_prism::Node<'_>, out: &mut Vec<IrStmt>) -> Result<(), CompileError> {
        if let Some(assign) = node.as_local_variable_write_node() {
            let mapped = self.map_var(&String::from_utf8_lossy(assign.name().as_slice()));
            let existing = self.var_types.get(&mapped).cloned();
            let (val, inferred) = self.lower_expr(&assign.value(), existing.as_ref())?;
            if let Some(t) = inferred.clone() { self.var_types.entry(mapped.clone()).or_insert(t); }
            if self.declared.insert(mapped.clone()) {
                out.push(IrStmt::Let { name: mapped, mutable: true, ty: inferred, value: val });
            } else {
                out.push(IrStmt::Assign { target: mapped, value: val });
            }
            return Ok(());
        }
        if let Some(op_write) = node.as_local_variable_operator_write_node() {
            let mapped = self.map_var(&String::from_utf8_lossy(op_write.name().as_slice()));
            let op_s = String::from_utf8_lossy(op_write.binary_operator().as_slice()).into_owned();
            let op = map_bin_op(&op_s).ok_or_else(|| self.err(&op_write.location(), format!("unsupported compound op `{op_s}=`")))?;
            let ty = self.var_types.get(&mapped).cloned();
            let (rhs, _) = self.lower_expr(&op_write.value(), ty.as_ref())?;
            out.push(IrStmt::Assign { target: mapped.clone(), value: bin_expr(op, IrExpr::Var(mapped), rhs) });
            return Ok(());
        }
        if let Some(ret) = node.as_return_node() {
            let args: Vec<_> = ret.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
            let expr = if args.is_empty() { None } else {
                let rty = self.expected_ret.clone();
                Some(self.lower_expr(&args[0], rty.as_ref())?.0)
            };
            out.push(IrStmt::Return(expr));
            return Ok(());
        }
        if let Some(if_n) = node.as_if_node().filter(|n| n.subsequent().is_none()) {
            let (cond, _) = self.lower_expr(&if_n.predicate(), Some(&IrType::Bool))?;
            let stmts = if_n.statements().ok_or_else(|| self.err(&if_n.location(), "empty `if` body"))?;
            let then_body = self.lower_scoped_stmts(&stmts)?;
            out.push(IrStmt::If { cond, then_body, else_body: Vec::new() });
            return Ok(());
        }
        if let Some(un_n) = node.as_unless_node().filter(|n| n.else_clause().is_none()) {
            let (pred, _) = self.lower_expr(&un_n.predicate(), Some(&IrType::Bool))?;
            let stmts = un_n.statements().ok_or_else(|| self.err(&un_n.location(), "empty `unless` body"))?;
            let then_body = self.lower_scoped_stmts(&stmts)?;
            out.push(IrStmt::If { cond: un_expr(UnaryOp::Not, pred), then_body, else_body: Vec::new() });
            return Ok(());
        }
        if let Some(case_n) = node.as_case_node() {
            out.push(self.lower_case_stmt(&case_n)?);
            return Ok(());
        }
        if let Some(call) = node.as_call_node() {
            let mname = String::from_utf8_lossy(call.name().as_slice()).into_owned();
            if mname == "[]=" { return self.lower_index_write(&call, out); }
            if let Some(field) = mname.strip_suffix('=').filter(|_| !matches!(mname.as_str(), "==" | "!=" | "<=" | ">=")) {
                return self.lower_field_write(&call, field, out);
            }
        }
        out.push(IrStmt::Expr(self.lower_expr(node, None)?.0));
        Ok(())
    }

    pub(crate) fn lower_scoped_stmts(&mut self, stmts: &ruby_prism::StatementsNode<'_>) -> Result<Vec<IrStmt>, CompileError> {
        let (saved_t, saved_d) = (self.var_types.clone(), self.declared.clone());
        let mut body = Vec::new();
        for s in stmts.body().iter() { self.lower_stmt(&s, &mut body)?; }
        self.var_types = saved_t;
        self.declared = saved_d;
        Ok(body)
    }

    fn lower_field_write(&mut self, call: &ruby_prism::CallNode<'_>, field: &str, out: &mut Vec<IrStmt>) -> Result<(), CompileError> {
        let recv_node = call.receiver().ok_or_else(|| self.err(&call.location(), "field assignment missing receiver"))?;
        let (recv_expr, recv_ty) = self.lower_expr(&recv_node, None)?;
        let IrExpr::Var(target) = recv_expr else {
            return Err(self.err(&call.location(), "nested field assignment is unsupported in IR"));
        };
        let field_ty = recv_ty.as_ref().and_then(|t| self.lookup_state_field_type(t, field));
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if args.len() != 1 { return Err(self.err(&call.location(), "field assignment expects 1 value")); }
        let (rhs, _) = self.lower_expr(&args[0], field_ty.as_ref())?;
        out.push(IrStmt::AssignField { target, field: field.to_string(), value: rhs });
        Ok(())
    }

    fn lower_index_write(&mut self, call: &ruby_prism::CallNode<'_>, out: &mut Vec<IrStmt>) -> Result<(), CompileError> {
        let recv_node = call.receiver().ok_or_else(|| self.err(&call.location(), "index assignment missing receiver"))?;
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if args.len() != 2 { return Err(self.err(&call.location(), "index assignment expects index and value")); }
        let (recv_expr, recv_ty) = self.lower_expr(&recv_node, None)?;
        let elem_ty = recv_ty.as_ref().and_then(index_elem_type);
        let (idx, _) = self.lower_expr(&args[0], Some(&IrType::Usize))?;
        let (rhs, _) = self.lower_expr(&args[1], elem_ty.as_ref())?;
        match recv_expr {
            IrExpr::Var(target) => out.push(IrStmt::AssignIndex { target, index: idx, value: rhs }),
            IrExpr::Field { base, field } => {
                let IrExpr::Var(state_var) = *base else {
                    return Err(self.err(&call.location(), "nested index assignment receiver is unsupported"));
                };
                let tmp = format!("__arr_tmp_{}", self.tmp_counter);
                self.tmp_counter += 1;
                let init = IrExpr::Field { base: Box::new(IrExpr::Var(state_var.clone())), field: field.clone() };
                out.push(IrStmt::Let { name: tmp.clone(), mutable: true, ty: recv_ty, value: init });
                out.push(IrStmt::AssignIndex { target: tmp.clone(), index: idx, value: rhs });
                out.push(IrStmt::AssignField { target: state_var, field, value: IrExpr::Var(tmp) });
            }
            _ => return Err(self.err(&call.location(), "unsupported index assignment target")),
        }
        Ok(())
    }

    pub(crate) fn lower_expr(&mut self, node: &ruby_prism::Node<'_>, expected: Option<&IrType>) -> Result<(IrExpr, Option<IrType>), CompileError> {
        if let Some(n) = parse_i128_node(node) {
            if let Some(ty) = expected {
                if let Some(lit) = int_lit_for_type(n, ty) { return Ok((IrExpr::Lit(lit), Some(ty.clone()))); }
            }
            return if let Ok(v) = i64::try_from(n) { Ok((IrExpr::Lit(IrLit::I64(v)), Some(IrType::I64))) }
            else if let Ok(v) = u64::try_from(n) { Ok((IrExpr::Lit(IrLit::U64(v)), Some(IrType::U64))) }
            else { Err(self.err(&node.location(), format!("integer literal {n} out of 64-bit range"))) };
        }
        if let Some(v) = parse_f64_node(node) {
            return Ok(match expected {
                Some(IrType::F32) => (IrExpr::Lit(IrLit::F32(v as f32)), Some(IrType::F32)),
                _ => (IrExpr::Lit(IrLit::F64(v)), Some(IrType::F64)),
            });
        }
        if let Some(b) = as_bool(node) { return Ok((IrExpr::Lit(IrLit::Bool(b)), Some(IrType::Bool))); }
        if let Some(arr) = node.as_array_node() { return self.lower_array_lit(&arr, expected); }
        if let Some(lvar) = node.as_local_variable_read_node() {
            let mapped = self.map_var(&String::from_utf8_lossy(lvar.name().as_slice()));
            return Ok((IrExpr::Var(mapped.clone()), self.var_types.get(&mapped).cloned()));
        }
        if let Some(cr) = node.as_constant_read_node() { return self.lower_const_read(&cr, expected); }
        if let Some(cp) = node.as_constant_path_node() { return self.lower_const_path(&cp); }
        if let Some(parens) = node.as_parentheses_node() {
            let items: Vec<_> = parens.body().and_then(|b| b.as_statements_node()).map(|s| s.body().iter().collect()).unwrap_or_default();
            if items.len() != 1 { return Err(self.err(&parens.location(), "parentheses must contain a single expression")); }
            return self.lower_expr(&items[0], expected);
        }
        if let Some(and_n) = node.as_and_node() {
            let (l, _) = self.lower_expr(&and_n.left(), Some(&IrType::Bool))?;
            let (r, _) = self.lower_expr(&and_n.right(), Some(&IrType::Bool))?;
            return Ok((bin_expr(BinOp::And, l, r), Some(IrType::Bool)));
        }
        if let Some(or_n) = node.as_or_node() {
            let (l, _) = self.lower_expr(&or_n.left(), Some(&IrType::Bool))?;
            let (r, _) = self.lower_expr(&or_n.right(), Some(&IrType::Bool))?;
            return Ok((bin_expr(BinOp::Or, l, r), Some(IrType::Bool)));
        }
        if let Some(if_n) = node.as_if_node() { return self.lower_if_expr(&if_n, expected); }
        if let Some(un_n) = node.as_unless_node() {
            let (pred, _) = self.lower_expr(&un_n.predicate(), Some(&IrType::Bool))?;
            let then_s = un_n.statements().ok_or_else(|| self.err(&un_n.location(), "empty `unless` branch"))?;
            let else_s = un_n.else_clause().and_then(|e| e.statements()).ok_or_else(|| self.err(&un_n.location(), "`unless` requires `else`"))?;
            return self.lower_cond_branches(un_expr(UnaryOp::Not, pred), &then_s, &else_s, expected);
        }
        if let Some(case_n) = node.as_case_node() { return self.lower_case_expr(&case_n, expected); }
        if let Some(call) = node.as_call_node() { return self.lower_call(&call, expected); }
        Err(self.err(&node.location(), "unsupported expression in Zero-Core IR lowering"))
    }

    fn lower_array_lit(&mut self, arr: &ruby_prism::ArrayNode<'_>, expected: Option<&IrType>) -> Result<(IrExpr, Option<IrType>), CompileError> {
        let elems: Vec<_> = arr.elements().iter().collect();
        let elem_exp = expected.and_then(index_elem_type).or_else(|| {
            elems.iter().find(|e| !is_untyped_literal(e)).and_then(|e| self.peek_node_type(e))
        });
        let mut lowered = Vec::with_capacity(elems.len());
        let mut inferred = elem_exp.clone();
        for e in &elems {
            let (expr, ty) = self.lower_expr(e, elem_exp.as_ref())?;
            if inferred.is_none() { inferred = ty; }
            lowered.push(expr);
        }
        Ok((IrExpr::ArrayLit(lowered), inferred.map(|t| IrType::FixedArray(Box::new(t), elems.len()))))
    }

    fn lower_const_read(&self, cr: &ruby_prism::ConstantReadNode<'_>, expected: Option<&IrType>) -> Result<(IrExpr, Option<IrType>), CompileError> {
        let name = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
        if name == "None" { return Ok((IrExpr::OptionLit(None), expected.cloned())); }
        let c = self.ir.consts.iter().find(|c| c.name == name).ok_or_else(|| self.err(&cr.location(), format!("unknown constant `{name}`")))?;
        let direct = matches!((&c.ty, &c.value), (ZeroType::Bool, ZeroValue::Bool(_)) | (_, ZeroValue::Int(_)) | (ZeroType::F32 | ZeroType::F64, ZeroValue::FloatBits(_)) | (ZeroType::Bytes(_) | ZeroType::SecretBytes(_), ZeroValue::ZeroBytes(_) | ZeroValue::Array(_)));
        Ok((if direct { IrExpr::Var(name) } else { zero_value_to_ir_expr(&c.value, &c.ty, &self.ir.bitflags) }, Some(zero_type_to_ir(&c.ty))))
    }

    fn lower_const_path(&self, cp: &ruby_prism::ConstantPathNode<'_>) -> Result<(IrExpr, Option<IrType>), CompileError> {
        let parent = cp.parent().and_then(|p| p.as_constant_read_node())
            .ok_or_else(|| self.err(&cp.location(), "only flat EnumName::Variant paths are supported"))?;
        let cname = cp.name().ok_or_else(|| self.err(&cp.location(), "missing variant name"))?;
        let enum_name = String::from_utf8_lossy(parent.name().as_slice()).into_owned();
        let variant_raw = String::from_utf8_lossy(cname.as_slice()).into_owned();
        if enum_name == "Math" {
            return match variant_raw.as_str() {
                "PI" => Ok((IrExpr::Lit(IrLit::F64(std::f64::consts::PI)), Some(IrType::F64))),
                "TAU" => Ok((IrExpr::Lit(IrLit::F64(std::f64::consts::TAU)), Some(IrType::F64))),
                _ => Err(self.err(&cp.location(), format!("unknown Math::{variant_raw}"))),
            };
        }
        if let Some(bf) = self.ir.bitflags.iter().find(|b| b.name == enum_name) {
            let mask = bitflags_flag_mask(bf, &variant_raw).ok_or_else(|| self.err(&cp.location(), format!("unknown flag `{variant_raw}` on `{enum_name}`")))?;
            return Ok((bitflags_lit(&enum_name, IrExpr::Lit(IrLit::U64(mask))), Some(IrType::Named(enum_name))));
        }
        let variant = to_pascal_case(&variant_raw);
        let ty = IrType::Named(enum_name.clone());
        Ok((IrExpr::EnumLit { enum_name, variant, args: Vec::new() }, Some(ty)))
    }

    fn lower_if_expr(&mut self, node: &ruby_prism::IfNode<'_>, expected: Option<&IrType>) -> Result<(IrExpr, Option<IrType>), CompileError> {
        let (cond, _) = self.lower_expr(&node.predicate(), Some(&IrType::Bool))?;
        let then_s = node.statements().ok_or_else(|| self.err(&node.location(), "empty `if` branch"))?;
        let sub = node.subsequent().ok_or_else(|| self.err(&node.location(), "`if` expression requires `else`"))?;
        if let Some(else_n) = sub.as_else_node() {
            let else_s = else_n.statements().ok_or_else(|| self.err(&else_n.location(), "empty `else` branch"))?;
            return self.lower_cond_branches(cond, &then_s, &else_s, expected);
        }
        let Some(elsif) = sub.as_if_node() else {
            return Err(self.err(&sub.location(), "unsupported `if` subsequent branch"));
        };
        let branch_ty = expected.cloned().or_else(|| self.peek_stmts_tail_type(&then_s)).or_else(|| self.peek_node_type(&sub));
        let (st, sd) = (self.var_types.clone(), self.declared.clone());
        let then_body = self.lower_stmts(&then_s, branch_ty.as_ref())?;
        self.var_types = st.clone();
        self.declared = sd.clone();
        let (else_expr, else_ty) = self.lower_if_expr(&elsif, branch_ty.as_ref())?;
        self.var_types = st;
        self.declared = sd;
        Ok((IrExpr::IfExpr { cond: Box::new(cond), then_expr: Box::new(stmts_into_expr(then_body)), else_expr: Box::new(else_expr) }, branch_ty.or(else_ty)))
    }

    fn lower_cond_branches(
        &mut self, cond: IrExpr, then_s: &ruby_prism::StatementsNode<'_>,
        else_s: &ruby_prism::StatementsNode<'_>, expected: Option<&IrType>,
    ) -> Result<(IrExpr, Option<IrType>), CompileError> {
        let branch_ty = expected.cloned().or_else(|| self.peek_stmts_tail_type(then_s)).or_else(|| self.peek_stmts_tail_type(else_s));
        let (st, sd) = (self.var_types.clone(), self.declared.clone());
        let then_b = self.lower_stmts(then_s, branch_ty.as_ref())?;
        self.var_types = st.clone();
        self.declared = sd.clone();
        let else_b = self.lower_stmts(else_s, branch_ty.as_ref())?;
        self.var_types = st;
        self.declared = sd;
        Ok((IrExpr::IfExpr { cond: Box::new(cond), then_expr: Box::new(stmts_into_expr(then_b)), else_expr: Box::new(stmts_into_expr(else_b)) }, branch_ty))
    }

    fn lower_call(&mut self, call: &ruby_prism::CallNode<'_>, expected: Option<&IrType>) -> Result<(IrExpr, Option<IrType>), CompileError> {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if call.block().is_some() {
            return if name == "fold" { self.lower_fold(call, expected) }
            else { Err(self.err(&call.location(), format!("unsupported block call `{name}`"))) };
        }
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        let Some(recv_node) = call.receiver() else { return self.lower_bare_call(call, &name, &args, expected); };
        if let Some(cr) = recv_node.as_constant_read_node() {
            let cname = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
            if cname == "Math" && args.len() == 1 && matches!(name.as_str(), "sin" | "cos" | "sqrt" | "abs" | "floor" | "ceil" | "round" | "ln" | "exp") {
                let (a, _) = self.lower_expr(&args[0], Some(&IrType::F64))?;
                return Ok((mcall_expr(IrExpr::Cast { expr: Box::new(a), ty: IrType::F64 }, name, Vec::new()), Some(IrType::F64)));
            }
            if cname == "Crypto" {
                return self.lower_crypto_call(call, &name, &args);
            }
            if cname == "SecretBytes" && name == "new" && args.len() == 1 {
                let u8_arr = IrType::FixedArray(Box::new(IrType::U8), 0);
                return self.lower_expr(&args[0], expected.or(Some(&u8_arr)));
            }
            if name == "from_bits" && args.len() == 1 && self.ir.bitflags.iter().any(|b| b.name == cname) {
                let (bits, _) = self.lower_expr(&args[0], Some(&IrType::U64))?;
                return Ok((bitflags_lit(&cname, bits), Some(IrType::Named(cname))));
            }
            if name == "new" && args.is_empty() && self.ir.states.iter().any(|s| s.name == cname) {
                return Ok((IrExpr::Call { func: format!("{cname}::new"), args: Vec::new() }, Some(IrType::Named(cname))));
            }
        }
        if args.len() == 1 {
            if let Some(op) = map_bin_op(&name) { return self.lower_binary_call(&recv_node, op, &args[0], expected); }
        }
        let (recv, recv_ty) = self.lower_expr(&recv_node, None)?;
        if args.is_empty() {
            if let Some(res) = self.lower_unary_or_nullary(&recv_node, &recv, &recv_ty, &name, expected)? { return Ok(res); }
        }
        if name == "[]" && args.len() == 1 {
            let (idx, _) = self.lower_expr(&args[0], Some(&IrType::Usize))?;
            return Ok((IrExpr::Index { base: Box::new(recv), index: Box::new(idx) }, recv_ty.as_ref().and_then(index_elem_type)));
        }
        if let Some(IrType::Named(ref tname)) = recv_ty {
            if self.ir.states.iter().any(|s| s.name == *tname) {
                return self.lower_state_member(call, recv, tname, &name, &args);
            }
            if self.ir.bitflags.iter().any(|b| b.name == *tname) {
                let arg = if args.len() == 1 { Some(self.lower_expr(&args[0], recv_ty.as_ref())?.0) } else { None };
                if args.len() <= 1 {
                    if let Some(res) = lower_bitflags_method(tname, recv.clone(), &name, arg) { return Ok(res); }
                }
            }
        }
        if name == "unwrap_or" && args.len() == 1 {
            let inner = match &recv_ty { Some(IrType::Option(i)) => Some(i.as_ref().clone()), _ => expected.cloned() };
            let (fb, fb_ty) = self.lower_expr(&args[0], inner.as_ref())?;
            return Ok((mcall_expr(recv, name, vec![fb]), inner.or(fb_ty)));
        }
        if args.len() == 1 {
            if let Some(op) = map_mode_arith_method(&name) {
                let (rhs, _) = self.lower_expr(&args[0], recv_ty.as_ref())?;
                return Ok((bin_expr(op, recv, rhs), recv_ty));
            }
            if matches!(name.as_str(), "checked_add" | "checked_sub" | "checked_mul" | "checked_div" | "checked_rem") {
                let (rhs, _) = self.lower_expr(&args[0], recv_ty.as_ref())?;
                return Ok((mcall_expr(recv, name, vec![rhs]), recv_ty.map(|t| IrType::Option(Box::new(t)))));
            }
            if matches!(name.as_str(), "min" | "max" | "powf") {
                let (rhs, _) = self.lower_expr(&args[0], recv_ty.as_ref())?;
                return Ok((mcall_expr(recv, name, vec![rhs]), recv_ty));
            }
            if name == "powi" {
                let (rhs, _) = self.lower_expr(&args[0], Some(&IrType::I32))?;
                return Ok((mcall_expr(recv, name, vec![rhs]), recv_ty));
            }
        }
        if name == "clamp" && args.len() == 2 {
            let (lo, _) = self.lower_expr(&args[0], recv_ty.as_ref())?;
            let (hi, _) = self.lower_expr(&args[1], recv_ty.as_ref())?;
            return Ok((mcall_expr(recv, name, vec![lo, hi]), recv_ty));
        }
        Err(self.err(&call.location(), format!("unsupported method call `{name}` in IR lowering")))
    }

    fn lower_unary_or_nullary(
        &mut self, recv_node: &ruby_prism::Node<'_>, recv: &IrExpr, recv_ty: &Option<IrType>,
        name: &str, expected: Option<&IrType>,
    ) -> Result<Option<(IrExpr, Option<IrType>)>, CompileError> {
        let out = match name {
            "!" => (un_expr(UnaryOp::Not, self.lower_expr(recv_node, Some(&IrType::Bool))?.0), Some(IrType::Bool)),
            "~" => { let (e, t) = self.lower_expr(recv_node, expected)?; (un_expr(UnaryOp::BitNot, e), t) }
            "-@" => { let (e, t) = self.lower_expr(recv_node, expected)?; (un_expr(UnaryOp::Neg(ArithMode::Checked), e), t) }
            "+@" => (recv.clone(), recv_ty.clone()),
            "wrapping_neg" => (un_expr(UnaryOp::Neg(ArithMode::Wrapping), recv.clone()), recv_ty.clone()),
            "len" => (mcall_expr(recv.clone(), "len", Vec::new()), Some(IrType::Usize)),
            "is_empty" | "empty?" | "is_some" | "is_none" | "is_finite" | "is_nan" => (mcall_expr(recv.clone(), name, Vec::new()), Some(IrType::Bool)),
            "count_ones" | "leading_zeros" | "trailing_zeros" => (mcall_expr(recv.clone(), name, Vec::new()), Some(IrType::U32)),
            "abs" => (mcall_expr(recv.clone(), "abs", Vec::new()), recv_ty.clone()),
            "sin" | "cos" | "sqrt" | "tan" | "floor" | "ceil" | "round" | "trunc" | "ln" | "exp" => {
                let (r, ty) = if matches!(recv_ty, Some(IrType::F32)) && !matches!(name, "sin" | "cos" | "sqrt") {
                    (recv.clone(), IrType::F32)
                } else { (IrExpr::Cast { expr: Box::new(recv.clone()), ty: IrType::F64 }, IrType::F64) };
                (mcall_expr(r, name, Vec::new()), Some(ty))
            }
            _ => match cast_target_type(name) {
                Some(ty) => (IrExpr::Cast { expr: Box::new(recv.clone()), ty: ty.clone() }, Some(ty)),
                None => return Ok(None),
            },
        };
        Ok(Some(out))
    }

    fn lower_binary_call(&mut self, lhs_n: &ruby_prism::Node<'_>, op: BinOp, rhs_n: &ruby_prism::Node<'_>, expected: Option<&IrType>) -> Result<(IrExpr, Option<IrType>), CompileError> {
        let is_cmp = matches!(op, BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge);
        let op_exp = if is_cmp { None } else { expected };
        if matches!(op, BinOp::Shl(_) | BinOp::Shr(_)) {
            let (l, lt) = self.lower_expr(lhs_n, op_exp)?;
            let (r, _) = self.lower_expr(rhs_n, Some(&IrType::U32))?;
            return Ok((bin_expr(op, l, r), lt));
        }
        let (l, r, ty) = if is_untyped_literal(lhs_n) && !is_untyped_literal(rhs_n) {
            let (r, rt) = self.lower_expr(rhs_n, op_exp)?;
            let (l, lt) = self.lower_expr(lhs_n, rt.as_ref().or(op_exp))?;
            (l, r, rt.or(lt))
        } else {
            let (l, lt) = self.lower_expr(lhs_n, op_exp)?;
            let (r, rt) = self.lower_expr(rhs_n, lt.as_ref().or(op_exp))?;
            (l, r, lt.or(rt))
        };
        Ok((bin_expr(op, l, r), if is_cmp { Some(IrType::Bool) } else { ty }))
    }

    fn lower_crypto_call(&mut self, call: &ruby_prism::CallNode<'_>, name: &str, args: &[ruby_prism::Node<'_>]) -> Result<(IrExpr, Option<IrType>), CompileError> {
        let bytes32 = IrType::FixedArray(Box::new(IrType::U8), 32);
        match (name, args.len()) {
            ("ct_eq", 2) => Ok((IrExpr::Call { func: "crypto::ct_eq".into(), args: vec![self.lower_expr(&args[0], None)?.0, self.lower_expr(&args[1], None)?.0] }, Some(IrType::Bool))),
            ("sha256", 1) => Ok((IrExpr::Call { func: "crypto::sha256".into(), args: vec![self.lower_expr(&args[0], None)?.0] }, Some(bytes32))),
            ("hmac_sha256", 2) => Ok((IrExpr::Call { func: "crypto::hmac_sha256".into(), args: vec![self.lower_expr(&args[0], None)?.0, self.lower_expr(&args[1], None)?.0] }, Some(bytes32))),
            _ => Err(self.err(&call.location(), format!("unsupported `Crypto.{name}` call in IR lowering"))),
        }
    }

    fn lower_bare_call(&mut self, call: &ruby_prism::CallNode<'_>, name: &str, args: &[ruby_prism::Node<'_>], expected: Option<&IrType>) -> Result<(IrExpr, Option<IrType>), CompileError> {
        if name == "Some" && args.len() == 1 {
            let inner = match expected { Some(IrType::Option(i)) => Some(i.as_ref()), _ => None };
            let (v, ty) = self.lower_expr(&args[0], inner)?;
            return Ok((IrExpr::OptionLit(Some(Box::new(v))), ty.map(|t| IrType::Option(Box::new(t)))));
        }
        if name == "None" && args.is_empty() { return Ok((IrExpr::OptionLit(None), expected.cloned())); }
        if args.is_empty() {
            let mapped = self.map_var(name);
            if let Some(ty) = self.var_types.get(&mapped).cloned() { return Ok((IrExpr::Var(mapped), Some(ty))); }
        }
        if let Some(func) = self.ir.fns.iter().find(|f| f.name == name) {
            let mut lowered = Vec::with_capacity(args.len());
            for (arg, param) in args.iter().zip(func.params.iter()) {
                lowered.push(self.lower_expr(arg, Some(&zero_type_to_ir(&param.ty)))?.0);
            }
            return Ok((IrExpr::Call { func: name.to_string(), args: lowered }, func.returns.as_ref().map(zero_type_to_ir)));
        }
        Err(self.err(&call.location(), format!("unknown bare call `{name}` in IR lowering")))
    }

    fn lower_state_member(&mut self, call: &ruby_prism::CallNode<'_>, recv: IrExpr, state_name: &str, name: &str, args: &[ruby_prism::Node<'_>]) -> Result<(IrExpr, Option<IrType>), CompileError> {
        if name == "check_invariants" && args.is_empty() {
            return Ok((mcall_expr(recv, "check_invariants", Vec::new()), Some(IrType::Bool)));
        }
        if args.is_empty() {
            if let Some(f) = self.ir.states.iter().find(|s| s.name == state_name).and_then(|s| s.fields.iter().find(|f| f.name == name)) {
                return Ok((IrExpr::Field { base: Box::new(recv), field: name.to_string() }, Some(zero_type_to_ir(&f.ty))));
            }
        }
        if let Some(step) = self.ir.steps.iter().find(|s| s.state == state_name && s.name == name) {
            let mut lowered = Vec::with_capacity(args.len());
            for (arg, param) in args.iter().zip(step.params.iter()) {
                lowered.push(self.lower_expr(arg, Some(&zero_type_to_ir(&param.ty)))?.0);
            }
            return Ok((mcall_expr(recv, name, lowered), step.returns.as_ref().map(zero_type_to_ir)));
        }
        Err(self.err(&call.location(), format!("unknown member `{name}` on state `{state_name}`")))
    }

    fn lower_fold(&mut self, call: &ruby_prism::CallNode<'_>, expected: Option<&IrType>) -> Result<(IrExpr, Option<IrType>), CompileError> {
        let blk = call.block().and_then(|b| b.as_block_node()).ok_or_else(|| self.err(&call.location(), "`fold` requires a block"))?;
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        let recv_n = call.receiver().ok_or_else(|| self.err(&call.location(), "`fold` requires range receiver"))?;
        let range = unwrap_range_node(&recv_n).ok_or_else(|| self.err(&recv_n.location(), "`fold` requires integer range receiver"))?;
        let lo = range.left().and_then(|n| parse_i128_node(&n)).ok_or_else(|| self.err(&range.location(), "`fold` requires literal start"))?;
        let hi = range.right().and_then(|n| parse_i128_node(&n)).ok_or_else(|| self.err(&range.location(), "`fold` requires literal end"))?;
        let excl = range.operator_loc().as_slice() == b"...";
        let count = if excl { hi - lo } else { hi - lo + 1 };
        let bp = extract_block_param_names(self.path, self.source, self.index, &blk)?;
        let (acc_var, item_var) = (bp[0].clone(), bp[1].clone());
        let init_exp = expected.cloned().or_else(|| {
            if is_untyped_literal(&args[0]) { blk.body().and_then(|b| b.as_statements_node()).and_then(|s| self.peek_stmts_tail_type(&s)) } else { None }
        });
        let (init_expr, acc_ty) = self.lower_expr(&args[0], init_exp.as_ref())?;
        let (st, sd) = (self.var_types.clone(), self.declared.clone());
        if let Some(ref t) = acc_ty { self.var_types.insert(acc_var.clone(), t.clone()); }
        self.var_types.insert(item_var.clone(), IrType::Usize);
        self.declared.insert(acc_var.clone());
        self.declared.insert(item_var.clone());
        let body = self.lower_block_stmts(&blk, acc_ty.as_ref())?;
        self.var_types = st;
        self.declared = sd;
        Ok((IrExpr::Fold {
            start: Box::new(IrExpr::Lit(IrLit::Usize(lo as usize))),
            end: Box::new(IrExpr::Lit(IrLit::Usize(hi as usize))),
            inclusive: !excl, max_iters: u64::try_from(count.max(1)).unwrap_or(4096),
            init: Box::new(init_expr), acc_var, item_var, body,
        }, acc_ty))
    }

    fn lookup_state_field_type(&self, recv_ty: &IrType, field: &str) -> Option<IrType> {
        let IrType::Named(st) = recv_ty else { return None };
        let f = self.ir.states.iter().find(|s| s.name == *st)?.fields.iter().find(|f| f.name == field)?;
        Some(zero_type_to_ir(&f.ty))
    }

    pub(crate) fn peek_stmts_tail_type(&self, stmts: &ruby_prism::StatementsNode<'_>) -> Option<IrType> {
        let nodes: Vec<_> = stmts.body().iter().collect();
        let last = nodes.last()?;
        let mut locals = BTreeMap::new();
        for n in &nodes[..nodes.len() - 1] {
            if let Some(a) = n.as_local_variable_write_node() {
                if let Some(t) = self.peek_node_type_with(&a.value(), &locals) {
                    locals.insert(self.map_var(&String::from_utf8_lossy(a.name().as_slice())), t);
                }
            }
        }
        self.peek_node_type_with(last, &locals)
    }

    fn peek_node_type(&self, node: &ruby_prism::Node<'_>) -> Option<IrType> {
        self.peek_node_type_with(node, &BTreeMap::new())
    }

    fn peek_node_type_with(&self, node: &ruby_prism::Node<'_>, locals: &BTreeMap<String, IrType>) -> Option<IrType> {
        if let Some(lv) = node.as_local_variable_read_node() {
            let k = self.map_var(&String::from_utf8_lossy(lv.name().as_slice()));
            return locals.get(&k).or_else(|| self.var_types.get(&k)).cloned();
        }
        if let Some(cr) = node.as_constant_read_node() {
            let name = String::from_utf8_lossy(cr.name().as_slice());
            return self.ir.consts.iter().find(|c| c.name == name.as_ref()).map(|c| zero_type_to_ir(&c.ty));
        }
        if let Some(cp) = node.as_constant_path_node() {
            let ename = String::from_utf8_lossy(cp.parent()?.as_constant_read_node()?.name().as_slice()).into_owned();
            return Some(if ename == "Math" { IrType::F64 } else { IrType::Named(ename) });
        }
        if let Some(if_n) = node.as_if_node() {
            return if_n.statements().and_then(|s| self.peek_stmts_tail_type(&s))
                .or_else(|| if_n.subsequent().and_then(|sub| self.peek_node_type_with(&sub, locals)));
        }
        if let Some(el_n) = node.as_else_node() {
            return el_n.statements().and_then(|s| self.peek_stmts_tail_type(&s));
        }
        if let Some(call) = node.as_call_node() {
            let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
            if let Some(t) = cast_target_type(&name) { return Some(t); }
            let Some(recv) = call.receiver() else {
                let k = self.map_var(&name);
                return locals.get(&k).or_else(|| self.var_types.get(&k)).cloned()
                    .or_else(|| self.ir.fns.iter().find(|f| f.name == name).and_then(|f| f.returns.as_ref()).map(zero_type_to_ir));
            };
            if let Some(cr) = recv.as_constant_read_node() {
                let cn = String::from_utf8_lossy(cr.name().as_slice());
                if cn == "Crypto" {
                    return match name.as_str() { "ct_eq" => Some(IrType::Bool), "sha256" | "hmac_sha256" => Some(IrType::FixedArray(Box::new(IrType::U8), 32)), _ => None };
                }
                if name == "from_bits" && self.ir.bitflags.iter().any(|b| b.name == cn.as_ref()) { return Some(IrType::Named(cn.into_owned())); }
            }
            let rty = self.peek_node_type_with(&recv, locals);
            if name == "bits" { return Some(IrType::U64); }
            if matches!(name.as_str(), "contains" | "intersects") { return Some(IrType::Bool); }
            if matches!(name.as_str(), "union" | "intersect") { return rty; }
            if name == "[]" { return rty.as_ref().and_then(index_elem_type); }
            if let Some(ft) = rty.as_ref().and_then(|rt| self.lookup_state_field_type(rt, &name)) { return Some(ft); }
            if map_bin_op(&name).is_some() || map_mode_arith_method(&name).is_some() || matches!(name.as_str(), "min" | "max" | "clamp") {
                return rty.or_else(|| call.arguments()?.arguments().iter().next().and_then(|a| self.peek_node_type_with(&a, locals)));
            }
        }
        None
    }
}
