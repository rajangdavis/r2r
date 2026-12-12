use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::{self, block_children, ParsedFile};
use r2r_core::types::{ScalarType, Type};
use r2r_ir::{
    validate_module, ArithMode, BinOp, CapabilityDecl, CapabilityId, EffectMask, IrExpr, IrFn,
    IrLit, IrModule, IrParam, IrStmt, IrType, UnaryOp,
};
use ruby_prism::{CallNode, CaseNode, IfNode, LocalVariableReadNode, Node, StatementsNode};
use crate::ir::{McpIr, ToolSpec};
use crate::ir_auth::ToolAuthGuard;
use crate::reader::body_ext::unwrap_body_block;
const CAP_RESPOND: &str = "mcp::respond";
const CAP_ERROR: &str = "mcp::error";
const CAP_AUTH: &str = "http::auth_authenticated";
const CAP_ROLE: &str = "http::auth_has_role";
const CAP_SCOPE: &str = "http::auth_has_scope_bit";
const CAP_PACK: &str = "http::auth_in_pack";
const CAP_CONCAT: &str = "html::concat";
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredToolMeta {
    pub name: String,
    pub fn_name: String,
    pub params: Vec<String>,
    pub has_auth_guard: bool,
}
#[derive(Debug, Clone, PartialEq)]
pub struct McpLoweredIr {
    pub module: IrModule,
    pub tools: Vec<LoweredToolMeta>,
}
pub fn lower_mcp_ir(ir: &McpIr) -> Result<McpLoweredIr, CompileError> {
    build(ir, None, &ir.source)
}
pub fn lower_to_ir(path: &Path, source: &str) -> Result<McpLoweredIr, CompileError> {
    let path_str = path.to_str().unwrap_or("<mcp>");
    let ir = crate::reader::read(path_str, source)?;
    let parsed = ParsedFile::parse(path_str, source)?;
    let mut bodies: BTreeMap<String, Vec<IrStmt>> = BTreeMap::new();
    if let Some(mcp) = parsed
        .top_level_calls()?
        .into_iter()
        .find(|call| call.name == "mcp")
    {
        if let Some(block) = mcp.block {
            for child in block_children(&block, &parsed.index, path_str, source)? {
                if child.name != "tool" {
                    continue;
                }
                let Some(name) = child
                    .pos
                    .first()
                    .and_then(|n| prism_util::as_symbol_or_string(n))
                else {
                    continue;
                };
                let Some(tool_block) = child.block else { continue };
                let body_block = match unwrap_body_block(&tool_block) {
                    Some(b) => b,
                    None => tool_block,
                };
                let stmts: Vec<Node<'_>> = body_block
                    .body()
                    .and_then(|b| b.as_statements_node())
                    .map(|s| s.body().iter().collect())
                    .unwrap_or_default();
                let lowerer = BodyLowerer::new(path_str);
                bodies.insert(name, lowerer.lower_stmts(&stmts, true)?);
            }
        }
    }
    build(&ir, Some(&bodies), path_str)
}
fn build(
    ir: &McpIr,
    bodies: Option<&BTreeMap<String, Vec<IrStmt>>>,
    path: &str,
) -> Result<McpLoweredIr, CompileError> {
    let mut module = IrModule::new(ir.name.clone(), "mcp");
    add_capabilities(&mut module, ir);
    let mut tools = Vec::with_capacity(ir.tools.len());
    for tool in &ir.tools {
        let (params, param_names) = tool_params(ir, tool);
        let mut body = Vec::new();
        push_guard(&mut body, tool, ir);
        let lowered = match bodies.and_then(|b| b.get(&tool.name)) {
            Some(stmts) if !stmts.is_empty() => stmts.clone(),
            _ => fallback_body(tool, &param_names),
        };
        body.extend(lowered);
        let fn_name = format!("tool_{}", tool.name);
        module.functions.push(IrFn {
            name: fn_name.clone(),
            public: true,
            params,
            ret: IrType::Str,
            effects: EffectMask::IO,
            body,
            doc: Some(format!("Lowered MCP tool {}.", tool.name)),
            mut_self_state: None,
        });
        tools.push(LoweredToolMeta {
            name: tool.name.clone(),
            fn_name,
            params: param_names,
            has_auth_guard: !tool.auth_guard.is_empty(),
        });
    }
    if let Err(errs) = validate_module(&module) {
        let detail = errs.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ");
        return Err(CompileError::new(format!(
            "lowered {path} produced an invalid IrModule: {detail}"
        )));
    }
    Ok(McpLoweredIr { module, tools })
}
fn cap(id: &str, op: &str, takes: Vec<IrType>, gives: IrType) -> CapabilityDecl {
    CapabilityDecl {
        id: CapabilityId::new(id),
        provider: id.split("::").next().unwrap_or("mcp").to_string(),
        op: op.to_string(),
        takes,
        gives,
        effects: EffectMask::IO,
        doc: None,
    }
}
fn add_capabilities(module: &mut IrModule, ir: &McpIr) {
    let mut specs: Vec<(&str, &str, Vec<IrType>, IrType)> = vec![
        (CAP_RESPOND, "respond", vec![IrType::Str], IrType::Str),
        (CAP_ERROR, "error", vec![IrType::Str, IrType::Str], IrType::Str),
        (CAP_CONCAT, "concat", vec![IrType::Str, IrType::Str], IrType::Str),
    ];
    if ir.auth.is_some() || ir.tools.iter().any(|t| !t.auth_guard.is_empty()) {
        specs.push((CAP_AUTH, "auth_authenticated", vec![], IrType::Bool));
        specs.push((CAP_ROLE, "auth_has_role", vec![IrType::Str], IrType::Bool));
        specs.push((CAP_SCOPE, "auth_has_scope_bit", vec![IrType::U64], IrType::Bool));
        specs.push((CAP_PACK, "auth_in_pack", vec![IrType::Str], IrType::Bool));
    }
    for (id, op, takes, gives) in specs {
        module.capabilities.push(cap(id, op, takes, gives));
    }
}

fn map_type(ty: &Type) -> IrType {
    match ty {
        Type::Scalar(ScalarType::String) => IrType::Str,
        Type::Scalar(ScalarType::Bool) => IrType::Bool,
        Type::Scalar(ScalarType::F64) => IrType::F64,
        Type::Scalar(ScalarType::I32 | ScalarType::I64) => IrType::I64,
        Type::Opt(inner) => IrType::Option(Box::new(map_type(inner))),
        _ => IrType::Str,
    }
}
fn tool_params(ir: &McpIr, tool: &ToolSpec) -> (Vec<IrParam>, Vec<String>) {
    let spec = tool
        .params
        .as_deref()
        .and_then(|name| ir.params.iter().find(|p| p.name == name));
    let fields = spec.map(|p| p.fields.as_slice()).unwrap_or(&[]);
    let params = fields
        .iter()
        .map(|f| IrParam::new(f.name.clone(), map_type(&f.ty)))
        .collect();
    let names = fields.iter().map(|f| f.name.clone()).collect();
    (params, names)
}
fn fallback_body(tool: &ToolSpec, param_names: &[String]) -> Vec<IrStmt> {
    let expr = if param_names.len() == 1 {
        IrExpr::Var(param_names[0].clone())
    } else {
        lit_str(&format!("{}: ok", tool.name))
    };
    vec![IrStmt::Return(Some(respond(expr)))]
}
fn lit_str(s: &str) -> IrExpr {
    IrExpr::Lit(IrLit::Str(s.to_string()))
}

fn concat_call(lhs: IrExpr, rhs: IrExpr) -> IrExpr {
    IrExpr::CapCall { cap: CapabilityId::from(CAP_CONCAT), args: vec![lhs, rhs] }
}
fn respond(expr: IrExpr) -> IrExpr {
    IrExpr::CapCall {
        cap: CapabilityId::from(CAP_RESPOND),
        args: vec![expr],
    }
}
fn error_call(code: &str, message: &str) -> IrExpr {
    IrExpr::CapCall {
        cap: CapabilityId::from(CAP_ERROR),
        args: vec![lit_str(code), lit_str(message)],
    }
}
fn guard_if(cond: IrExpr, code: &str, message: &str) -> IrStmt {
    IrStmt::If {
        cond: IrExpr::Unary {
            op: UnaryOp::Not,
            expr: Box::new(cond),
        },
        then_body: vec![IrStmt::Return(Some(error_call(code, message)))],
        else_body: Vec::new(),
    }
}
fn push_guard(body: &mut Vec<IrStmt>, tool: &ToolSpec, ir: &McpIr) {
    let guard = &tool.auth_guard;
    if guard.is_empty() {
        return;
    }
    let mut checks: Vec<(IrExpr, &str, &str)> = vec![(
        IrExpr::CapCall { cap: CAP_AUTH.into(), args: vec![] },
        "unauthorized",
        "authentication required",
    )];
    for role in &guard.require_roles {
        checks.push((IrExpr::CapCall { cap: CAP_ROLE.into(), args: vec![lit_str(role)] }, "forbidden", "missing required role"));
    }
    for bit in scope_bits(ir, guard) {
        checks.push((IrExpr::CapCall { cap: CAP_SCOPE.into(), args: vec![IrExpr::Lit(IrLit::U64(bit))] }, "insufficient_scope", "missing required scope"));
    }
    if let Some(pack) = &guard.pack {
        checks.push((IrExpr::CapCall { cap: CAP_PACK.into(), args: vec![lit_str(pack)] }, "forbidden", "pack mismatch"));
    }
    for (cond, code, message) in checks {
        body.push(guard_if(cond, code, message));
    }
}

fn scope_bits(ir: &McpIr, guard: &ToolAuthGuard) -> BTreeSet<u64> {
    let mut mask = guard.required_scope_mask;
    if mask == 0 && !guard.require_scopes.is_empty() {
        if let Some(auth) = &ir.auth {
            for name in &guard.require_scopes {
                if let Some(bit) = auth.scope_bit(name) {
                    mask |= 1u64 << bit;
                }
            }
        }
    }
    (0..64).filter(|b| mask & (1u64 << b) != 0).collect()
}
struct BodyLowerer<'a> {
    path: &'a str,
}
impl<'a> BodyLowerer<'a> {
    fn new(path: &'a str) -> Self {
        Self { path }
    }
    fn err(&self, message: impl Into<String>) -> CompileError {
        CompileError::new(format!("{}: {}", self.path, message.into()))
    }
    fn lower_stmts(&self, stmts: &[Node<'a>], tail: bool) -> Result<Vec<IrStmt>, CompileError> {
        let mut out = Vec::new();
        let last = stmts.len();
        for (i, node) in stmts.iter().enumerate() {
            out.extend(self.lower_stmt(node, tail && i + 1 == last)?);
        }
        Ok(out)
    }
    fn lower_stmt(&self, node: &Node<'a>, tail: bool) -> Result<Vec<IrStmt>, CompileError> {
        if let Some(ifn) = node.as_if_node() {
            return Ok(vec![self.lower_if(&ifn, tail)?]);
        }
        if let Some(case) = node.as_case_node() {
            return self.lower_case(&case, tail);
        }
        if let Some(ret) = node.as_return_node() {
            let expr = match ret.arguments().and_then(|a| a.arguments().iter().next()) {
                Some(n) => Some(self.lower_expr(&n)?),
                None => None,
            };
            return Ok(vec![IrStmt::Return(expr)]);
        }
        if let Some(call) = node.as_call_node() {
            if call.receiver().is_none() {
                let name = call_name(&call);
                if name == "error" || name == "fail" {
                    let args = self.lower_args(&call)?;
                    return Ok(vec![IrStmt::Return(Some(self.error_expr(args)))]);
                }
            }
        }
        let expr = self.lower_expr(node)?;
        if tail {
            Ok(vec![IrStmt::Return(Some(respond(expr)))])
        } else {
            Ok(vec![IrStmt::Expr(expr)])
        }
    }
    fn lower_if(&self, ifn: &IfNode<'a>, tail: bool) -> Result<IrStmt, CompileError> {
        let cond = self.lower_expr(&ifn.predicate())?;
        let then_body = self.lower_stmts(&stmt_nodes(ifn.statements()), tail)?;
        let else_body = match ifn.subsequent() {
            None => Vec::new(),
            Some(sub) => {
                if sub.as_if_node().is_some() {
                    self.lower_stmt(&sub, tail)?
                } else if let Some(els) = sub.as_else_node() {
                    self.lower_stmts(&stmt_nodes(els.statements()), tail)?
                } else {
                    return Err(self.err("unsupported if branch"));
                }
            }
        };
        Ok(IrStmt::If {
            cond,
            then_body,
            else_body,
        })
    }
    fn lower_case(&self, case: &CaseNode<'a>, tail: bool) -> Result<Vec<IrStmt>, CompileError> {
    let pred = self.lower_expr(&case.predicate().ok_or_else(|| self.err("case requires a subject expression"))?)?;
    let mut arms: Vec<(Vec<IrExpr>, Vec<Node<'a>>)> = Vec::new();
    for cond in case.conditions().iter() {
        let when = cond.as_when_node().ok_or_else(|| self.err("unsupported case arm"))?;
        let conds = when.conditions().iter().map(|n| self.lower_expr(&n)).collect::<Result<Vec<_>, _>>()?;
        arms.push((conds, stmt_nodes(when.statements())));
    }
    let else_stmts = case.else_clause().map(|e| stmt_nodes(e.statements())).unwrap_or_default();
    let mut out = vec![IrStmt::Let { name: "__case".to_string(), mutable: false, ty: None, value: pred }];
    out.extend(self.case_chain(&arms, &else_stmts, tail)?);
    Ok(out)
}
fn case_chain(&self, arms: &[(Vec<IrExpr>, Vec<Node<'a>>)], else_stmts: &[Node<'a>], tail: bool) -> Result<Vec<IrStmt>, CompileError> {
    let Some(((conds, stmts), rest)) = arms.split_first() else {
        return self.lower_stmts(else_stmts, tail);
    };
    let test = IrExpr::Var("__case".to_string());
    let mut cond: Option<IrExpr> = None;
    for value in conds {
        let eq = IrExpr::Binary { op: BinOp::Eq, lhs: Box::new(test.clone()), rhs: Box::new(value.clone()) };
        cond = Some(match cond {
            None => eq,
            Some(prev) => IrExpr::Binary { op: BinOp::Or, lhs: Box::new(prev), rhs: Box::new(eq) },
        });
    }
    let cond = cond.ok_or_else(|| self.err("when requires at least one value"))?;
    Ok(vec![IrStmt::If { cond, then_body: self.lower_stmts(stmts, tail)?, else_body: self.case_chain(rest, else_stmts, tail)? }])
}

fn lower_args(&self, call: &CallNode<'a>) -> Result<Vec<IrExpr>, CompileError> {
        let nodes: Vec<Node<'a>> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        nodes.iter().map(|n| self.lower_expr(n)).collect()
    }
    fn error_expr(&self, mut args: Vec<IrExpr>) -> IrExpr {
        if args.is_empty() {
            return error_call("tool_error", "tool failed");
        }
        if args.len() == 1 {
            let message = args.remove(0);
            return IrExpr::CapCall {
                cap: CapabilityId::from(CAP_ERROR),
                args: vec![lit_str("tool_error"), message],
            };
        }
        IrExpr::CapCall {
            cap: CapabilityId::from(CAP_ERROR),
            args,
        }
    }
    fn lower_expr(&self, node: &Node<'a>) -> Result<IrExpr, CompileError> {
        if let Some(s) = prism_util::as_string(node) {
            return Ok(lit_str(&s));
        }
        if let Some(i) = prism_util::as_i64(node) {
            return Ok(IrExpr::Lit(IrLit::I64(i)));
        }
        if let Some(f) = prism_util::as_f64(node) {
            return Ok(IrExpr::Lit(IrLit::F64(f)));
        }
        if node.as_true_node().is_some() {
            return Ok(IrExpr::Lit(IrLit::Bool(true)));
        }
        if node.as_false_node().is_some() {
            return Ok(IrExpr::Lit(IrLit::Bool(false)));
        }
        if node.as_nil_node().is_some() {
            return Ok(IrExpr::Lit(IrLit::Unit));
        }
        if let Some(interp) = node.as_interpolated_string_node() {
            return self.lower_interp(&interp);
        }
        if let Some(local) = node.as_local_variable_read_node() {
            return Ok(IrExpr::Var(local_name(&local)));
        }
        if let Some(and) = node.as_and_node() {
            return Ok(IrExpr::Binary {
                op: BinOp::And,
                lhs: Box::new(self.lower_expr(&and.left())?),
                rhs: Box::new(self.lower_expr(&and.right())?),
            });
        }
        if let Some(or) = node.as_or_node() {
            return Ok(IrExpr::Binary {
                op: BinOp::Or,
                lhs: Box::new(self.lower_expr(&or.left())?),
                rhs: Box::new(self.lower_expr(&or.right())?),
            });
        }
        if let Some(paren) = node.as_parentheses_node() {
            let Some(body) = paren.body() else {
                return Ok(IrExpr::Lit(IrLit::Unit));
            };
            let Some(stmts) = body.as_statements_node() else {
                return self.lower_expr(&body);
            };
            let items: Vec<Node<'a>> = stmts.body().iter().collect();
            if items.len() == 1 {
                return self.lower_expr(&items[0]);
            }
            return Ok(IrExpr::Block(self.lower_stmts(&items, true)?));
        }
        if let Some(arr) = node.as_array_node() {
            let items = arr
                .elements()
                .iter()
                .map(|n| self.lower_expr(&n))
                .collect::<Result<Vec<_>, _>>()?;
            return Ok(IrExpr::ArrayLit(items));
        }
        if let Some(call) = node.as_call_node() {
            return self.lower_call(&call);
        }
        Err(self.err("unsupported expression in MCP tool body"))
    }
    fn lower_interp(&self, interp: &ruby_prism::InterpolatedStringNode<'a>) -> Result<IrExpr, CompileError> {
    let mut folded = String::new();
    let mut parts = Vec::new();
    let mut all_literal = true;
    for part in interp.parts().iter() {
        if let Some(s) = prism_util::as_string(&part) {
            folded.push_str(&s);
            parts.push(lit_str(&s));
        } else if let Some(emb) = part.as_embedded_statements_node() {
            all_literal = false;
            parts.push(match emb.statements().and_then(|s| s.body().iter().next()) {
                Some(n) => self.lower_expr(&n)?,
                None => lit_str(""),
            });
        } else {
            return Err(self.err("unsupported interpolation segment"));
        }
    }
    if all_literal {
        return Ok(lit_str(&folded));
    }
    if parts.len() == 1 {
        return Ok(parts.remove(0));
    }
    let mut iter = parts.into_iter();
    let mut acc = iter.next().unwrap_or_else(|| lit_str(""));
    for part in iter {
        acc = concat_call(acc, part);
    }
    Ok(acc)
}

fn lower_call(&self, call: &CallNode<'a>) -> Result<IrExpr, CompileError> {
        let name = call_name(call);
        let raw_args: Vec<Node<'a>> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        if let Some(recv) = call.receiver() {
            if let Some(rc) = recv.as_call_node() {
                if rc.receiver().is_none() && rc.arguments().is_none() {
                    let base = call_name(&rc);
                    if base == "params" || base == "args" {
                        return Ok(IrExpr::Var(name));
                    }
                }
            }
            if raw_args.len() == 1 && call.block().is_none() {
                if let Some(op) = bin_op(&name) {
                    return Ok(IrExpr::Binary {
                        op,
                        lhs: Box::new(self.lower_expr(&recv)?),
                        rhs: Box::new(self.lower_expr(&raw_args[0])?),
                    });
                }
            }
            if (name == "to_s" || name == "to_str") && raw_args.is_empty() {
                return self.lower_expr(&recv);
            }
            let receiver = self.lower_expr(&recv)?;
            let args = raw_args
                .iter()
                .map(|n| self.lower_expr(n))
                .collect::<Result<Vec<_>, _>>()?;
            return Ok(IrExpr::MethodCall {
                receiver: Box::new(receiver),
                method: name,
                args,
            });
        }
        if name == "error" || name == "fail" {
            let args = raw_args
                .iter()
                .map(|n| self.lower_expr(n))
                .collect::<Result<Vec<_>, _>>()?;
            return Ok(self.error_expr(args));
        }
        if name == "respond" && raw_args.len() == 1 {
            return Ok(respond(self.lower_expr(&raw_args[0])?));
        }
        if raw_args.is_empty() {
            return Ok(IrExpr::Var(name));
        }
        let args = raw_args
            .iter()
            .map(|n| self.lower_expr(n))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(IrExpr::Call { func: name, args })
    }
}
fn stmt_nodes<'a>(stmts: Option<StatementsNode<'a>>) -> Vec<Node<'a>> {
    stmts
        .map(|s| s.body().iter().collect())
        .unwrap_or_default()
}
fn call_name(call: &CallNode<'_>) -> String {
    String::from_utf8_lossy(call.name().as_slice()).into_owned()
}
fn local_name(local: &LocalVariableReadNode<'_>) -> String {
    String::from_utf8_lossy(local.name().as_slice()).into_owned()
}
fn bin_op(name: &str) -> Option<BinOp> {
    Some(match name {
        "+" => BinOp::Add(ArithMode::Checked),
        "-" => BinOp::Sub(ArithMode::Checked),
        "*" => BinOp::Mul(ArithMode::Checked),
        "/" => BinOp::Div(ArithMode::Checked),
        "%" => BinOp::Rem(ArithMode::Checked),
        "==" => BinOp::Eq,
        "!=" => BinOp::Ne,
        "<" => BinOp::Lt,
        "<=" => BinOp::Le,
        ">" => BinOp::Gt,
        ">=" => BinOp::Ge,
        _ => return None,
    })
}
