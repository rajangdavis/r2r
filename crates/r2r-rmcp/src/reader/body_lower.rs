use crate::ir::LoweredSnippet;
use crate::reader::body_ext::{block_param_names, unwrap_parens, LowerCtx};
use crate::reader::decl::{bad_loc, bad_suggest};
use crate::reader::secret_check::contains_secret_type;
use r2r_core::body::rust_string_literal;
use r2r_core::diagnostic::CompileError;
use r2r_core::effects::normalize_effects;
use r2r_core::prism_util;
use r2r_core::reflect::Effect;
use r2r_core::types::Type;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const RET_MARKER: &str = "__MCP_RET_START__";
pub(super) const RET_END: &str = "__MCP_RET_END__";
pub(super) const ELICIT_ANSWER_TY: &str = "__ElicitAnswer";
pub(super) const ELICIT_CONTENT_TY: &str = "__ElicitContent";
pub(super) const UNRESOLVED_BINDING_TY: &str = "__UnresolvedBinding";

#[derive(Debug, Clone)]
pub(super) struct LExpr {
    pub(super) code: String,
    pub(super) ty: Type,
    pub(super) str_lit: Option<String>,
    pub(super) is_never: bool,
    pub(super) atomic: bool,
}

impl LExpr {
    pub(super) fn new(code: String, ty: Type, atomic: bool) -> Self {
        Self { code, ty, str_lit: None, is_never: false, atomic }
    }

    pub(super) fn str_lit(raw: String) -> Self {
        let code = format!("{}.to_string()", rust_string_literal(&raw));
        Self { code, ty: Type::string(), str_lit: Some(raw), is_never: false, atomic: true }
    }

    pub(super) fn never(code: String) -> Self {
        Self { code, ty: Type::Unit, str_lit: None, is_never: true, atomic: false }
    }

    pub(super) fn wrap(&self) -> String { if self.atomic { self.code.clone() } else { format!("({})", self.code) } }

    pub(super) fn as_str_ref(&self) -> String { if let Some(ref raw) = self.str_lit { rust_string_literal(raw) } else { format!("&*{}", self.wrap()) } }

    pub(super) fn as_owned_string(&self) -> String { if let Some(ref raw) = self.str_lit { format!("{}.to_string()", rust_string_literal(raw)) } else { self.code.clone() } }
}

pub(super) struct McpBodyLowerer<'a> {
    pub(super) ctx: &'a LowerCtx<'a>,
    pub(super) expected_return: Option<Type>,
    pub(super) fallible: bool,
    pub(super) uses_async: bool,
    pub(super) uses_context: bool,
    pub(super) uses_elicit: bool,
    pub(super) effects: Vec<Effect>,
    pub(super) used_helpers: BTreeSet<String>,
    pub(super) used_externs: BTreeSet<String>,
    pub(super) used_settings: BTreeSet<String>,
    pub(super) used_bindings: BTreeSet<String>,
}

/// Lower an MCP body block that uses MCP-specific idioms into real, typed Rust code.
pub fn compile_mcp_body(
    ctx: &LowerCtx<'_>,
    block: &ruby_prism::BlockNode<'_>,
    params: Vec<(String, Type)>,
    expected_return: Option<Type>,
) -> Result<LoweredSnippet, CompileError> {
    let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) else {
        return Err(bad_loc(ctx.path, ctx.source, &block.location(), "E-BODY", "empty MCP body"));
    };
    let mut env: BTreeMap<String, Type> = params.into_iter().collect();
    let mut lowerer = McpBodyLowerer {
        ctx,
        expected_return: expected_return.clone(),
        fallible: false,
        uses_async: false,
        uses_context: false,
        uses_elicit: false,
        effects: Vec::new(),
        used_helpers: BTreeSet::new(),
        used_externs: BTreeSet::new(),
        used_settings: BTreeSet::new(),
        used_bindings: BTreeSet::new(),
    };
    let (lets, tail) = lowerer.lower_stmts(&stmts, &mut env, expected_return.as_ref())?;
    if ctx.db_access && contains_secret_type(&tail.ty) {
        return Err(lowerer.secret_leak_err(&stmts.location(), "cannot return secret value to MCP client"));
    }
    let tail = crate::reader::body_sql::coerce_serialized_tail(tail);
    let raw_code = if lets.is_empty() {
        tail.code
    } else {
        format!("{{ {} {} }}", lets.join(" "), tail.code)
    };
    let rust_code = finalize_returns(raw_code, lowerer.fallible);

    if lowerer.fallible {
        lowerer.effects.push(Effect::Fallible);
    }
    if lowerer.uses_async {
        lowerer.effects.push(Effect::Async);
    }
    if lowerer.uses_elicit {
        lowerer.effects.push(Effect::Elicit);
    }
    if !lowerer.used_externs.is_empty() {
        lowerer.effects.push(Effect::Extern);
    }
    let return_ty = expected_return.unwrap_or(tail.ty);
    Ok(LoweredSnippet {
        rust_code,
        return_ty,
        fallible: lowerer.fallible,
        uses_async: lowerer.uses_async,
        uses_context: lowerer.uses_context,
        uses_elicit: lowerer.uses_elicit,
        inferred_effects: normalize_effects(lowerer.effects),
        used_helpers: lowerer.used_helpers,
        used_externs: lowerer.used_externs,
        used_settings: lowerer.used_settings,
        used_bindings: lowerer.used_bindings,
    })
}

fn finalize_returns(mut code: String, fallible: bool) -> String {
    while let Some(start) = code.find(RET_MARKER) {
        let after = start + RET_MARKER.len();
        let Some(rel_end) = code[after..].find(RET_END) else {
            break;
        };
        let end = after + rel_end;
        let inner = code[after..end].to_string();
        let repl = if fallible {
            format!("return Ok({inner})")
        } else {
            format!("return {inner}")
        };
        code.replace_range(start..end + RET_END.len(), &repl);
    }
    code
}

impl<'a> McpBodyLowerer<'a> {
    pub(super) fn bad(
        &self,
        loc: &ruby_prism::Location<'_>,
        code: &str,
        msg: impl Into<String>,
    ) -> CompileError {
        bad_loc(self.ctx.path, self.ctx.source, loc, code, msg)
    }

    pub(super) fn lower_stmts(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'a>,
        env: &mut BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<(Vec<String>, LExpr), CompileError> {
        let raw_empty = stmts.body().is_empty();
        let nodes: Vec<_> = stmts
            .body()
            .iter()
            .filter(|n| !crate::reader::packs::is_pack_annotation_node(n))
            .collect();
        if nodes.is_empty() {
            if !raw_empty {
                return Ok((Vec::new(), LExpr::str_lit(String::new())));
            }
            return Err(self.bad(&stmts.location(), "E-BODY", "empty MCP body"));
        }
        let mut lets = Vec::new();
        for node in &nodes[..nodes.len() - 1] {
            lets.push(self.lower_stmt(node, env)?);
        }
        let last = &nodes[nodes.len() - 1];
        if let Some(assign) = last.as_local_variable_write_node() {
            let name = String::from_utf8_lossy(assign.name().as_slice()).into_owned();
            let val = self.lower_expr(&assign.value(), env, expected)?;
            let ty = normalize_int(val.ty);
            lets.push(format!("let {name} = {};", val.code));
            env.insert(name.clone(), ty.clone());
            return Ok((lets, LExpr::new(name, ty, true)));
        }
        let tail = self.lower_expr(last, env, expected)?;
        Ok((lets, tail))
    }

    fn lower_void_stmts(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'a>,
        env: &mut BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let mut out = Vec::new();
        for node in stmts.body().iter() {
            out.push(self.lower_stmt(&node, env)?);
        }
        Ok(out.join(" "))
    }

    fn lower_stmt(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &mut BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        if let Some(assign) = node.as_local_variable_write_node() {
            let name = String::from_utf8_lossy(assign.name().as_slice()).into_owned();
            let val = self.lower_expr(&assign.value(), env, None)?;
            let ty = normalize_int(val.ty);
            env.insert(name.clone(), ty);
            return Ok(format!("let {name} = {};", val.code));
        }
        if let Some(op_write) = node.as_local_variable_operator_write_node() {
            let name = String::from_utf8_lossy(op_write.name().as_slice()).into_owned();
            let lhs_ty = env.get(&name).cloned().unwrap_or_else(Type::i64);
            let op = String::from_utf8_lossy(op_write.binary_operator().as_slice()).into_owned();
            let rhs = self.lower_expr(&op_write.value(), env, Some(&lhs_ty))?;
            self.check_secret_binary_op(&op_write.location(), &op, &lhs_ty, &rhs.ty)?;
            let res = self.lower_binary_op(&op, LExpr::new(name.clone(), lhs_ty, true), rhs);
            env.insert(name.clone(), res.ty);
            return Ok(format!("let {name} = {};", res.code));
        }
        if let Some(ret) = node.as_return_node() {
            let expr = self.lower_return(&ret, env)?;
            return Ok(format!("{};", expr.code));
        }
        if let Some(if_node) = node.as_if_node() {
            if if_node.subsequent().is_none() {
                let pred = self.lower_expr(&if_node.predicate(), env, Some(&Type::bool()))?;
                self.reject_secret_cond(&if_node.predicate().location(), &pred.ty, "if")?;
                let Some(stmts) = if_node.statements() else {
                    return Ok(String::new());
                };
                let mut inner = env.clone();
                let body = self.lower_void_stmts(&stmts, &mut inner)?;
                return Ok(format!("if {} {{ {body} }}", pred.code));
            }
        }
        if let Some(unless_node) = node.as_unless_node() {
            if unless_node.else_clause().is_none() {
                let pred = self.lower_expr(&unless_node.predicate(), env, Some(&Type::bool()))?;
                self.reject_secret_cond(&unless_node.predicate().location(), &pred.ty, "unless")?;
                let Some(stmts) = unless_node.statements() else {
                    return Ok(String::new());
                };
                let mut inner = env.clone();
                let body = self.lower_void_stmts(&stmts, &mut inner)?;
                return Ok(format!("if !({}) {{ {body} }}", pred.code));
            }
        }
        if let Some(wh) = node.as_while_node() {
            let pred = self.lower_expr(&wh.predicate(), env, Some(&Type::bool()))?;
            self.reject_secret_cond(&wh.predicate().location(), &pred.ty, "while")?;
        }
        if let Some(call) = node.as_call_node() {
            let cname = String::from_utf8_lossy(call.name().as_slice());
            if call.receiver().is_none() && cname == "progress" {
                let expr = self.lower_progress(&call, env)?;
                return Ok(format!("{};", expr.code));
            }
            if cname == "each" && call.receiver().is_some() && call.block().is_some() {
                return self.lower_each_stmt(&call, env);
            }
        }
        let expr = self.lower_expr(node, env, None)?;
        if expr.code.starts_with("for ") {
            Ok(expr.code)
        } else {
            Ok(format!("{};", expr.code))
        }
    }

    fn lower_each_stmt(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let recv_node = unwrap_parens(call.receiver().expect("checked"));
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&call.location(), "E-BODY", "`each` requires a block"));
        };
        let pnames = block_param_names(&blk);
        let var = pnames.first().cloned().unwrap_or_else(|| "_".to_string());
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Ok(String::new());
        };
        if let Some(range) = recv_node.as_range_node() {
            let left = range
                .left()
                .map(|n| self.lower_expr(&n, env, Some(&Type::i64())))
                .transpose()?
                .map(|e| e.code)
                .unwrap_or_else(|| "0".to_string());
            let right = range
                .right()
                .map(|n| self.lower_expr(&n, env, Some(&Type::i64())))
                .transpose()?
                .map(|e| e.code)
                .unwrap_or_else(|| "0".to_string());
            let op = if range.is_exclude_end() { ".." } else { "..=" };
            let mut inner = env.clone();
            if var != "_" {
                inner.insert(var.clone(), Type::i64());
            }
            let body = self.lower_void_stmts(&stmts, &mut inner)?;
            return Ok(format!("for {var} in ({left}{op}{right}) {{ {body} }}"));
        }
        let recv = self.lower_expr(&recv_node, env, None)?;
        let elem_ty = recv.ty.elem_type().cloned().unwrap_or_else(Type::string);
        let mut inner = env.clone();
        if var != "_" {
            inner.insert(var.clone(), elem_ty);
        }
        let body = self.lower_void_stmts(&stmts, &mut inner)?;
        Ok(format!("for {var} in {}.iter().cloned() {{ {body} }}", recv.wrap()))
    }

    fn lower_return(
        &mut self,
        ret: &ruby_prism::ReturnNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        let args: Vec<_> = ret
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        if args.is_empty() {
            return Ok(LExpr::never(format!("{RET_MARKER}(){RET_END}")));
        }
        let exp = self.expected_return.clone();
        let val = self.lower_expr(&args[0], env, exp.as_ref())?;
        if self.ctx.db_access && contains_secret_type(&val.ty) {
            return Err(self.secret_leak_err(&args[0].location(), "cannot return secret value to MCP client"));
        }
        Ok(LExpr::never(format!("{RET_MARKER}{}{RET_END}", val.code)))
    }

    pub(super) fn lower_expr(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LExpr, CompileError> {
        if let Some(n) = prism_util::as_i64(node) {
            let code = if n < 0 { format!("({n})") } else { n.to_string() };
            return Ok(LExpr::new(code, Type::IntLit, true));
        }
        if let Some(f) = prism_util::as_f64(node) {
            let mut s = f.to_string();
            if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                s.push_str(".0");
            }
            let code = if f < 0.0 { format!("({s})") } else { s };
            return Ok(LExpr::new(code, Type::f64(), true));
        }
        if let Some(s) = prism_util::as_string(node) {
            return Ok(LExpr::str_lit(s));
        }
        if let Some(b) = prism_util::as_bool(node) {
            return Ok(LExpr::new(b.to_string(), Type::bool(), true));
        }
        if node.as_nil_node().is_some() {
            return Ok(LExpr::new("None".to_string(), Type::Nil, true));
        }
        if let Some(interp) = node.as_interpolated_string_node() {
            return self.lower_interp(&interp, env);
        }
        if let Some(lvar) = node.as_local_variable_read_node() {
            let name = String::from_utf8_lossy(lvar.name().as_slice()).into_owned();
            return self.lower_var(&lvar.location(), &name, env);
        }
        if let Some(parens) = node.as_parentheses_node() {
            let inner_node = parens
                .body()
                .and_then(|b| b.as_statements_node())
                .and_then(|s| s.body().iter().next())
                .ok_or_else(|| self.bad(&parens.location(), "E-BODY", "empty parentheses"))?;
            let inner = self.lower_expr(&inner_node, env, expected)?;
            return Ok(LExpr {
                code: format!("({})", inner.code),
                ty: inner.ty,
                str_lit: None,
                is_never: inner.is_never,
                atomic: true,
            });
        }
        if let Some(and_node) = node.as_and_node() {
            let l = self.lower_expr(&and_node.left(), env, Some(&Type::bool()))?;
            self.reject_secret_cond(&and_node.left().location(), &l.ty, "&&")?;
            let r = self.lower_expr(&and_node.right(), env, Some(&Type::bool()))?;
            self.reject_secret_cond(&and_node.right().location(), &r.ty, "&&")?;
            return Ok(LExpr::new(
                format!("({} && {})", l.wrap(), r.wrap()),
                Type::bool(),
                true,
            ));
        }
        if let Some(or_node) = node.as_or_node() {
            return self.lower_or(&or_node, env, expected);
        }
        if let Some(if_node) = node.as_if_node() {
            return self.lower_if_expr(&if_node, env, expected);
        }
        if let Some(unless_node) = node.as_unless_node() {
            return self.lower_unless_expr(&unless_node, env, expected);
        }
        if let Some(case_node) = node.as_case_node() {
            return self.lower_case_expr(&case_node, env, expected);
        }
        if let Some(arr) = node.as_array_node() {
            return self.lower_array(&arr, env, expected);
        }
        if let Some(ret) = node.as_return_node() {
            return self.lower_return(&ret, env);
        }
        if let Some(call) = node.as_call_node() {
            return self.lower_call(&call, env, expected);
        }
        Err(self.bad(&node.location(), "E-BODY", "unsupported expression in MCP body"))
    }

    pub(super) fn lower_var(
        &self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        if let Some(ty) = env.get(name) {
            Ok(LExpr::new(name.to_string(), ty.clone(), true))
        } else {
            Err(bad_suggest(
                self.ctx.path,
                self.ctx.source,
                loc,
                "E-BODY",
                format!("unknown variable `{name}`"),
                name,
                env.keys().map(String::as_str),
            ))
        }
    }

    pub(super) fn register_regex(
        &self,
        re: &ruby_prism::RegularExpressionNode<'a>,
    ) -> Result<String, CompileError> {
        let raw = std::str::from_utf8(re.unescaped())
            .map_err(|_| self.bad(&re.location(), "E-REGEX", "regex literal is not valid UTF-8"))?;
        let flags = r2r_core::regex_translate::RegexFlags::from_closing_slice(re.closing_loc().as_slice());
        let index = r2r_core::diagnostic::LineIndex::new(self.ctx.source);
        let span = prism_util::node_span(&index, self.ctx.source, &re.location());
        let translated = r2r_core::regex_translate::translate_with_span(raw, flags, self.ctx.path, span)?;
        Ok(crate::reader::body_ext::intern_body_regex(self.ctx.body_regexes, translated))
    }

}

pub(super) fn normalize_int(ty: Type) -> Type {
    if ty == Type::IntLit { Type::i64() } else { ty }
}

pub(super) fn format_braced(lets: &[String], tail: &str) -> String {
    if lets.is_empty() { format!("{{ {tail} }}") } else { format!("{{ {} {tail} }}", lets.join(" ")) }
}

