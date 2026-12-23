//! Prism AST response and value expression lowering for `r2r-axum` routes into `r2r-ir`.

use std::collections::{BTreeMap, BTreeSet};

use r2r_core::prism_util;
use r2r_ir::{
    ArithMode, BinOp, CapabilityId, IrExpr, IrLit, IrStmt, UnaryOp, CAP_HTML_CONCAT, CAP_HTML_RENDER,
    CAP_HTTP_BODY, CAP_HTTP_FILE_TEXT, CAP_HTTP_HEADER, CAP_HTTP_METHOD, CAP_HTTP_PARAM,
    CAP_HTTP_PATH, CAP_HTTP_QUERY, CAP_HTTP_REDIRECT, CAP_HTTP_RESPOND,
};

use crate::emit::body::parse_status_code;
use crate::ir::AxumIr;

pub(crate) const CT_TEXT: &str = "text/plain; charset=utf-8";
const CT_HTML: &str = "text/html; charset=utf-8";
const CT_JSON: &str = "application/json";

pub(crate) struct BodyLowerCtx<'a> {
    pub ir: &'a AxumIr,
    pub has_not_found: bool,
    pub inferred_view: Option<String>,
    pub vars: BTreeSet<String>,
    pub const_str: BTreeMap<String, String>,
    tmp_counter: usize,
}

impl<'a> BodyLowerCtx<'a> {
    pub(crate) fn new(ir: &'a AxumIr, has_not_found: bool) -> Self {
        Self {
            ir,
            has_not_found,
            inferred_view: None,
            vars: BTreeSet::new(),
            const_str: BTreeMap::new(),
            tmp_counter: 0,
        }
    }

    fn next_tmp(&mut self, prefix: &str) -> String {
        let id = self.tmp_counter;
        self.tmp_counter += 1;
        format!("__{prefix}_{id}")
    }
}

pub(crate) fn cap_call(id: &str, args: Vec<IrExpr>) -> IrExpr {
    IrExpr::CapCall { cap: CapabilityId::new(id), args }
}

pub(crate) fn respond_expr(status: u64, content_type: IrExpr, body: IrExpr) -> IrExpr {
    cap_call(CAP_HTTP_RESPOND, vec![IrExpr::Lit(IrLit::U64(status)), content_type, body])
}

pub(crate) fn str_lit(s: impl Into<String>) -> IrExpr {
    IrExpr::Lit(IrLit::Str(s.into()))
}

pub(crate) fn not_found_expr(ctx: &BodyLowerCtx<'_>) -> IrExpr {
    if ctx.has_not_found {
        IrExpr::Call { func: "not_found_handler".to_string(), args: Vec::new() }
    } else {
        respond_expr(404, str_lit(CT_TEXT), str_lit("Not Found"))
    }
}

pub(crate) fn stmts_vec<'a>(s: Option<ruby_prism::StatementsNode<'a>>) -> Vec<ruby_prism::Node<'a>> {
    s.map(|n| n.body().iter().collect()).unwrap_or_default()
}

pub(crate) fn lower_resp_expr(ctx: &mut BodyLowerCtx<'_>, node: &ruby_prism::Node<'_>) -> IrExpr {
    if let Some(call) = node.as_call_node() {
        if call.receiver().is_none() && call.block().is_none() {
            if let Ok(name) = std::str::from_utf8(call.name().as_slice()) {
                let (pos, kw) = split_args_ordered(&call);
                match name {
                    "render" => return lower_render_resp(ctx, &pos, &kw),
                    "redirect_to" | "redirect" => {
                        let st = u64::from(kw_status(&kw, 302));
                        let loc = pos.first().map(|n| lower_val_expr(ctx, n)).unwrap_or_else(|| str_lit("/"));
                        return cap_call(CAP_HTTP_REDIRECT, vec![IrExpr::Lit(IrLit::U64(st)), loc]);
                    }
                    "text" => return lower_typed_resp(ctx, &pos, &kw, CT_TEXT),
                    "html" => return lower_typed_resp(ctx, &pos, &kw, CT_HTML),
                    "json" => return lower_json_resp(ctx, &pos, &kw),
                    "not_found" => {
                        return pos.first()
                            .map(|n| respond_expr(404, str_lit(CT_TEXT), lower_val_expr(ctx, n)))
                            .unwrap_or_else(|| not_found_expr(ctx));
                    }
                    "file_text" => {
                        let p = resolve_file_text_arg(ctx, pos.first());
                        return respond_expr(200, str_lit(CT_TEXT), cap_call(CAP_HTTP_FILE_TEXT, vec![p]));
                    }
                    "head" => {
                        let st = u64::from(pos.first().and_then(parse_status_code).unwrap_or(204));
                        return respond_expr(st, str_lit(CT_TEXT), str_lit(""));
                    }
                    _ => {}
                }
            }
        }
    }
    respond_expr(200, str_lit(CT_TEXT), lower_val_expr(ctx, node))
}

fn lower_render_resp(ctx: &mut BodyLowerCtx<'_>, pos: &[ruby_prism::Node<'_>], kw: &[(String, ruby_prism::Node<'_>)]) -> IrExpr {
    let status = u64::from(kw_status(kw, 200));
    if let Some(n) = kw_get(kw, "plain").or_else(|| kw_get(kw, "text")) {
        return respond_expr(status, str_lit(CT_TEXT), lower_val_expr(ctx, n));
    }
    if let Some(n) = kw_get(kw, "html") { return respond_expr(status, str_lit(CT_HTML), lower_val_expr(ctx, n)); }
    if let Some(n) = kw_get(kw, "json") { return respond_expr(status, str_lit(CT_JSON), lower_json_val(ctx, n)); }
    let Some(view_node) = pos.first() else { return respond_expr(status, str_lit(CT_HTML), str_lit("")); };

    let view_name = prism_util::as_symbol_or_string(view_node).unwrap_or_default();
    if ctx.inferred_view.is_none() && !view_name.is_empty() { ctx.inferred_view = Some(view_name.clone()); }

    let mut kv_args = Vec::new();
    if let Some(loc) = kw_get(kw, "locals") { collect_hash_kv(ctx, loc, &mut kv_args); }
    for (k, v) in kw {
        if !matches!(k.as_str(), "status" | "layout" | "locals" | "content_type") {
            kv_args.push((k.clone(), lower_val_expr(ctx, v)));
        }
    }
    let extra_pos: Vec<IrExpr> = pos.iter().skip(1).map(|n| lower_val_expr(ctx, n)).collect();
    let ordered = order_view_args(ctx.ir, &view_name, &extra_pos, &kv_args);
    let second = match ordered.len() {
        0 => IrExpr::ArrayLit(Vec::new()),
        1 => ordered.into_iter().next().unwrap_or_else(|| str_lit("")),
        _ => IrExpr::ArrayLit(ordered),
    };
    respond_expr(status, str_lit(CT_HTML), cap_call(CAP_HTML_RENDER, vec![str_lit(view_name), second]))
}

fn order_view_args(ir: &AxumIr, view_name: &str, extra_pos: &[IrExpr], kv_args: &[(String, IrExpr)]) -> Vec<IrExpr> {
    if let Some(view) = ir.html.find_view(view_name).filter(|v| !v.locals.is_empty()) {
        return view.locals.iter().enumerate().map(|(i, local)| {
            kv_args.iter().find(|(k, _)| k == &local.name).map(|(_, v)| v.clone())
                .or_else(|| extra_pos.get(i).cloned())
                .unwrap_or_else(|| str_lit(""))
        }).collect();
    }
    let mut args = extra_pos.to_vec();
    args.extend(kv_args.iter().map(|(_, v)| v.clone()));
    args
}

fn lower_typed_resp(ctx: &mut BodyLowerCtx<'_>, pos: &[ruby_prism::Node<'_>], kw: &[(String, ruby_prism::Node<'_>)], default_ct: &str) -> IrExpr {
    let status = u64::from(kw_status(kw, 200));
    let ct = kw_get(kw, "content_type").map(|n| lower_val_expr(ctx, n)).unwrap_or_else(|| str_lit(default_ct));
    let body = pos.first().map(|n| lower_val_expr(ctx, n)).unwrap_or_else(|| str_lit(""));
    respond_expr(status, ct, body)
}

fn lower_json_resp(ctx: &mut BodyLowerCtx<'_>, pos: &[ruby_prism::Node<'_>], kw: &[(String, ruby_prism::Node<'_>)]) -> IrExpr {
    let status = u64::from(kw_status(kw, 200));
    let body = if let Some(first) = pos.first() {
        lower_json_val(ctx, first)
    } else {
        let map: serde_json::Map<String, serde_json::Value> = kw.iter()
            .filter(|(k, _)| k != "status")
            .map(|(k, v)| (k.clone(), node_to_json(ctx, v)))
            .collect();
        str_lit(serde_json::Value::Object(map).to_string())
    };
    respond_expr(status, str_lit(CT_JSON), body)
}

fn lower_json_val(ctx: &mut BodyLowerCtx<'_>, node: &ruby_prism::Node<'_>) -> IrExpr {
    if node.as_hash_node().is_some() || node.as_keyword_hash_node().is_some() {
        return str_lit(node_to_json(ctx, node).to_string());
    }
    lower_val_expr(ctx, node)
}

fn node_to_json(ctx: &BodyLowerCtx<'_>, node: &ruby_prism::Node<'_>) -> serde_json::Value {
    if let Some(s) = prism_util::as_string(node).or_else(|| prism_util::as_symbol(node)) { return s.into(); }
    if let Some(b) = prism_util::as_bool(node) { return b.into(); }
    if let Some(i) = prism_util::as_i64(node) { return i.into(); }
    if node.as_nil_node().is_some() { return serde_json::Value::Null; }
    if let Some(lv) = node.as_local_variable_read_node() {
        if let Some(s) = std::str::from_utf8(lv.name().as_slice()).ok().and_then(|n| ctx.const_str.get(n)) {
            return s.clone().into();
        }
    }
    if let Some(arr) = node.as_array_node() {
        return serde_json::Value::Array(arr.elements().iter().map(|e| node_to_json(ctx, &e)).collect());
    }
    let elems: Option<Vec<_>> = node.as_hash_node().map(|h| h.elements().iter().collect())
        .or_else(|| node.as_keyword_hash_node().map(|kh| kh.elements().iter().collect()));
    if let Some(elems) = elems {
        let mut map = serde_json::Map::new();
        for elem in elems {
            if let Some(a) = elem.as_assoc_node() {
                if let Some(k) = prism_util::as_symbol_or_string(&a.key()) { map.insert(k, node_to_json(ctx, &a.value())); }
            }
        }
        return serde_json::Value::Object(map);
    }
    serde_json::Value::String(String::new())
}

pub(crate) fn lower_cond_expr(ctx: &mut BodyLowerCtx<'_>, node: &ruby_prism::Node<'_>) -> IrExpr {
    let expr = lower_val_expr(ctx, node);
    if is_bool_expr(&expr) { expr } else { IrExpr::Binary { op: BinOp::Ne, lhs: Box::new(expr), rhs: Box::new(str_lit("")) } }
}

fn is_str_expr(expr: &IrExpr) -> bool {
    matches!(expr, IrExpr::Lit(IrLit::Str(_)) | IrExpr::CapCall { .. })
}

fn is_bool_expr(expr: &IrExpr) -> bool {
    match expr {
        IrExpr::Lit(IrLit::Bool(_)) | IrExpr::Unary { op: UnaryOp::Not, .. } => true,
        IrExpr::Binary { op, .. } => matches!(op, BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::And | BinOp::Or),
        IrExpr::MethodCall { method, .. } => matches!(method.as_str(), "is_empty" | "is_some" | "is_none" | "is_ok" | "is_err"),
        IrExpr::CapCall { cap, .. } => cap.as_str().starts_with("http::auth_"),
        _ => false,
    }
}

pub(crate) fn lower_val_expr(ctx: &mut BodyLowerCtx<'_>, node: &ruby_prism::Node<'_>) -> IrExpr {
    if let Some(p) = node.as_parentheses_node() {
        if let Some(inner) = p.body().and_then(|b| b.as_statements_node()).and_then(|s| s.body().iter().next()) {
            return lower_val_expr(ctx, &inner);
        }
    }
    if let Some(s) = prism_util::as_string(node) { return str_lit(s); }
    if let Some(interp) = node.as_interpolated_string_node() { return lower_interp_string(ctx, &interp); }
    if let Some(sym) = prism_util::as_symbol(node) { return str_lit(sym); }
    if let Some(b) = prism_util::as_bool(node) { return IrExpr::Lit(IrLit::Bool(b)); }
    if let Some(i) = prism_util::as_i64(node) { return IrExpr::Lit(IrLit::I64(i)); }
    if node.as_nil_node().is_some() { return str_lit(""); }
    if let Some(lv) = node.as_local_variable_read_node() {
        if let Ok(name) = std::str::from_utf8(lv.name().as_slice()) { return IrExpr::Var(name.to_string()); }
    }
    if let Some(and_n) = node.as_and_node() {
        return IrExpr::Binary {
            op: BinOp::And,
            lhs: Box::new(lower_cond_expr(ctx, &and_n.left())),
            rhs: Box::new(lower_cond_expr(ctx, &and_n.right())),
        };
    }
    if let Some(or_n) = node.as_or_node() {
        let (lhs, rhs) = (lower_val_expr(ctx, &or_n.left()), lower_val_expr(ctx, &or_n.right()));
        if is_bool_expr(&lhs) && is_bool_expr(&rhs) {
            return IrExpr::Binary { op: BinOp::Or, lhs: Box::new(lhs), rhs: Box::new(rhs) };
        }
        let tmp = ctx.next_tmp("or");
        return IrExpr::Block(vec![
            IrStmt::Let { name: tmp.clone(), mutable: false, ty: None, value: lhs },
            IrStmt::If {
                cond: IrExpr::Binary { op: BinOp::Ne, lhs: Box::new(IrExpr::Var(tmp.clone())), rhs: Box::new(str_lit("")) },
                then_body: vec![IrStmt::Expr(IrExpr::Var(tmp))],
                else_body: vec![IrStmt::Expr(rhs)],
            },
        ]);
    }
    if let Some(if_n) = node.as_if_node() {
        let cond = lower_cond_expr(ctx, &if_n.predicate());
        let then_e = stmts_vec(if_n.statements()).first().map(|n| lower_val_expr(ctx, n)).unwrap_or_else(|| str_lit(""));
        let else_e = if_n.subsequent().and_then(|s| s.as_else_node())
            .and_then(|e| stmts_vec(e.statements()).into_iter().next())
            .map(|n| lower_val_expr(ctx, &n)).unwrap_or_else(|| str_lit(""));
        return IrExpr::IfExpr { cond: Box::new(cond), then_expr: Box::new(then_e), else_expr: Box::new(else_e) };
    }
    if node.as_hash_node().is_some() || node.as_keyword_hash_node().is_some() {
        return str_lit(node_to_json(ctx, node).to_string());
    }
    node.as_call_node().map(|c| lower_call_expr(ctx, &c)).unwrap_or_else(|| str_lit(""))
}

fn lower_call_expr(ctx: &mut BodyLowerCtx<'_>, call: &ruby_prism::CallNode<'_>) -> IrExpr {
    let Ok(name) = std::str::from_utf8(call.name().as_slice()) else { return str_lit(""); };
    let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();

    if let Some(recv) = call.receiver() {
        if let Some(cnst) = recv.as_constant_read_node() {
            match (cnst.name().as_slice(), name) {
                (b"Crypto", "ct_eq") if args.len() == 2 => {
                    return IrExpr::Binary { op: BinOp::Eq, lhs: Box::new(lower_val_expr(ctx, &args[0])), rhs: Box::new(lower_val_expr(ctx, &args[1])) };
                }
                (b"Crypto", "sha256_hex") if args.len() == 1 => {
                    return IrExpr::MethodCall {
                        receiver: Box::new(lower_val_expr(ctx, &args[0])),
                        method: "sha256_hex".to_string(),
                        args: Vec::new(),
                    };
                }
                (b"SecretString" | b"SecretBytes", "new") if args.len() == 1 => {
                    return lower_val_expr(ctx, &args[0]);
                }
                _ => {}
            }
        }
        if let Some(rcall) = recv.as_call_node().filter(|r| r.receiver().is_none() && r.arguments().is_none()) {
            if let Ok(rname) = std::str::from_utf8(rcall.name().as_slice()) {
                if name == "[]" && args.len() == 1 {
                    let key_expr = prism_util::as_symbol_or_string(&args[0]).map(str_lit).unwrap_or_else(|| lower_val_expr(ctx, &args[0]));
                    match rname {
                        "params" => return cap_call(CAP_HTTP_PARAM, vec![key_expr]),
                        "query" => return cap_call(CAP_HTTP_QUERY, vec![key_expr]),
                        "headers" => return cap_call(CAP_HTTP_HEADER, vec![key_expr]),
                        _ => {}
                    }
                } else if rname == "request" {
                    match name {
                        "method" => return cap_call(CAP_HTTP_METHOD, Vec::new()),
                        "path" => return cap_call(CAP_HTTP_PATH, Vec::new()),
                        "body" => return cap_call(CAP_HTTP_BODY, Vec::new()),
                        "remote_ip" => return cap_call(CAP_HTTP_HEADER, vec![str_lit("x-forwarded-for")]),
                        "get?" => return IrExpr::Binary { op: BinOp::Eq, lhs: Box::new(cap_call(CAP_HTTP_METHOD, Vec::new())), rhs: Box::new(str_lit("GET")) },
                        "head?" => return IrExpr::Binary { op: BinOp::Eq, lhs: Box::new(cap_call(CAP_HTTP_METHOD, Vec::new())), rhs: Box::new(str_lit("HEAD")) },
                        _ => {}
                    }
                }
            }
        }
        if name == "!" && args.is_empty() {
            return IrExpr::Unary { op: UnaryOp::Not, expr: Box::new(lower_cond_expr(ctx, &recv)) };
        }
        if args.len() == 1 {
            if let Some(bin_op) = parse_bin_op(name) {
                if matches!(bin_op, BinOp::Add(_)) {
                    let (ls, rs) = (try_eval_static_str(ctx, &recv), try_eval_static_str(ctx, &args[0]));
                    if let (Some(l), Some(r)) = (ls, rs) { return str_lit(format!("{l}{r}")); }
                    let (le, re) = (lower_val_expr(ctx, &recv), lower_val_expr(ctx, &args[0]));
                    if is_str_expr(&le) || is_str_expr(&re) { return cap_call(CAP_HTML_CONCAT, vec![le, re]); }
                    return IrExpr::Binary { op: bin_op, lhs: Box::new(le), rhs: Box::new(re) };
                }
                return IrExpr::Binary { op: bin_op, lhs: Box::new(lower_val_expr(ctx, &recv)), rhs: Box::new(lower_val_expr(ctx, &args[0])) };
            }
        }
        return match name {
            "empty?" | "blank?" if args.is_empty() => IrExpr::MethodCall {
                receiver: Box::new(lower_val_expr(ctx, &recv)), method: "is_empty".to_string(), args: Vec::new(),
            },
            "present?" if args.is_empty() => IrExpr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(IrExpr::MethodCall { receiver: Box::new(lower_val_expr(ctx, &recv)), method: "is_empty".to_string(), args: Vec::new() }),
            },
            "length" | "size" if args.is_empty() => IrExpr::MethodCall {
                receiver: Box::new(lower_val_expr(ctx, &recv)), method: "len".to_string(), args: Vec::new(),
            },
            _ => str_lit(""),
        };
    }

    match name {
        "file_text" => cap_call(CAP_HTTP_FILE_TEXT, vec![resolve_file_text_arg(ctx, args.first())]),
        "request_method" => cap_call(CAP_HTTP_METHOD, Vec::new()),
        "request_path" => cap_call(CAP_HTTP_PATH, Vec::new()),
        "request_body" => cap_call(CAP_HTTP_BODY, Vec::new()),
        "request_query" => cap_call(CAP_HTTP_QUERY, vec![str_lit("")]),
        _ => str_lit(""),
    }
}

fn parse_bin_op(name: &str) -> Option<BinOp> {
    match name {
        "==" => Some(BinOp::Eq), "!=" => Some(BinOp::Ne),
        "<" => Some(BinOp::Lt), "<=" => Some(BinOp::Le),
        ">" => Some(BinOp::Gt), ">=" => Some(BinOp::Ge),
        "+" => Some(BinOp::Add(ArithMode::Checked)), "-" => Some(BinOp::Sub(ArithMode::Checked)),
        "*" => Some(BinOp::Mul(ArithMode::Checked)), "/" => Some(BinOp::Div(ArithMode::Checked)),
        _ => None,
    }
}

fn lower_interp_string(ctx: &mut BodyLowerCtx<'_>, interp: &ruby_prism::InterpolatedStringNode<'_>) -> IrExpr {
    let mut parts = Vec::new();
    let mut pending = String::new();
    for part in interp.parts().iter() {
        if let Some(sn) = part.as_string_node() {
            if let Ok(s) = std::str::from_utf8(sn.unescaped()) { pending.push_str(s); }
        } else if let Some(inner) = part.as_embedded_statements_node().and_then(|e| e.statements()).and_then(|s| s.body().iter().next()) {
            if let Some(s) = try_eval_static_str(ctx, &inner) {
                pending.push_str(&s);
            } else {
                if !pending.is_empty() { parts.push(str_lit(std::mem::take(&mut pending))); }
                parts.push(lower_val_expr(ctx, &inner));
            }
        }
    }
    if !pending.is_empty() { parts.push(str_lit(pending)); }
    match parts.len() {
        0 => str_lit(""),
        1 => parts.into_iter().next().unwrap_or_else(|| str_lit("")),
        _ => parts.into_iter().reduce(|acc, next| cap_call(CAP_HTML_CONCAT, vec![acc, next]))
            .unwrap_or_else(|| str_lit("")),
    }
}

fn try_eval_static_str(ctx: &BodyLowerCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = prism_util::as_string(node).or_else(|| prism_util::as_symbol(node)) { return Some(s); }
    if let Some(i) = prism_util::as_i64(node) { return Some(i.to_string()); }
    if let Some(b) = prism_util::as_bool(node) { return Some(b.to_string()); }
    let lv = node.as_local_variable_read_node()?;
    ctx.const_str.get(std::str::from_utf8(lv.name().as_slice()).ok()?).cloned()
}

fn resolve_file_text_arg(ctx: &mut BodyLowerCtx<'_>, arg: Option<&ruby_prism::Node<'_>>) -> IrExpr {
    let Some(node) = arg else { return str_lit(""); };
    if let Some(sym) = prism_util::as_symbol(node) {
        if let Some(ef) = ctx.ir.embedded_files.iter().find(|f| f.as_name == sym) {
            return str_lit(ef.path.clone());
        }
        return str_lit(sym);
    }
    lower_val_expr(ctx, node)
}

pub(crate) fn node_to_ir_lit(node: &ruby_prism::Node<'_>) -> Option<IrLit> {
    if let Some(s) = prism_util::as_string(node).or_else(|| prism_util::as_symbol(node)) { return Some(IrLit::Str(s)); }
    if let Some(b) = prism_util::as_bool(node) { return Some(IrLit::Bool(b)); }
    prism_util::as_i64(node).map(IrLit::I64)
}

fn split_args_ordered<'a>(call: &ruby_prism::CallNode<'a>) -> (Vec<ruby_prism::Node<'a>>, Vec<(String, ruby_prism::Node<'a>)>) {
    let (mut pos, mut kw) = (Vec::new(), Vec::new());
    if let Some(args) = call.arguments() {
        for arg in args.arguments().iter() {
            if let Some(kh) = arg.as_keyword_hash_node() {
                for elem in kh.elements().iter() {
                    if let Some(a) = elem.as_assoc_node() {
                        if let Some(k) = prism_util::as_symbol_or_string(&a.key()) { kw.push((k, a.value())); }
                    }
                }
            } else {
                pos.push(arg);
            }
        }
    }
    (pos, kw)
}

fn kw_get<'a>(kw: &'a [(String, ruby_prism::Node<'a>)], key: &str) -> Option<&'a ruby_prism::Node<'a>> {
    kw.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn kw_status(kw: &[(String, ruby_prism::Node<'_>)], default: u16) -> u16 {
    kw_get(kw, "status").and_then(parse_status_code).unwrap_or(default)
}

fn collect_hash_kv(ctx: &mut BodyLowerCtx<'_>, node: &ruby_prism::Node<'_>, out: &mut Vec<(String, IrExpr)>) {
    let elems: Vec<_> = if let Some(h) = node.as_hash_node() {
        h.elements().iter().collect()
    } else if let Some(kh) = node.as_keyword_hash_node() {
        kh.elements().iter().collect()
    } else {
        return;
    };
    for elem in elems {
        if let Some(a) = elem.as_assoc_node() {
            if let Some(k) = prism_util::as_symbol_or_string(&a.key()) { out.push((k, lower_val_expr(ctx, &a.value()))); }
        }
    }
}
