//! Secret type checks, `E-SECRET-LEAK` enforcement, and `McpBodyLowerer` secret lowering.

use crate::ir::ParamsSpec;
use crate::reader::body_ext::LowerCtx;
use crate::reader::body_lower::{LExpr, McpBodyLowerer};
use crate::reader::decl::{bad_loc, bad_suggest};
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::domain::{BodyExtCtx, ExtCall};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::reflect::Effect;
use r2r_core::types::{ScalarType, Type};
use std::collections::BTreeMap;

const SECRET_METHODS: &[&str] = &["length", "size", "bytesize", "empty?", "clone", "dup"];

/// Returns `true` if `ty` is or recursively contains a secret type.
pub(crate) fn contains_secret_type(ty: &Type) -> bool {
    match ty {
        Type::Secret(_) => true,
        Type::Opt(inner) | Type::List(inner) | Type::Map(inner) | Type::Set(inner) => contains_secret_type(inner),
        Type::Result(ok, err) => contains_secret_type(ok) || contains_secret_type(err),
        _ => false,
    }
}

/// Returns `true` if any field on a `params` struct contains a secret type.
pub(crate) fn params_has_secret(spec: &ParamsSpec) -> bool {
    spec.fields.iter().any(|f| contains_secret_type(&f.ty))
}

/// Build an `E-SECRET-LEAK` compile error anchored to a Prism location.
pub(crate) fn secret_leak_loc(path: &str, source: &str, loc: &ruby_prism::Location<'_>, msg: impl Into<String>) -> CompileError {
    bad_loc(path, source, loc, "E-SECRET-LEAK", msg)
}

/// Build an `E-SECRET-LEAK` compile error anchored to a `BodyExtension` call.
pub(crate) fn secret_leak_ext(ctx: &BodyExtCtx<'_>, call: &ExtCall<'_>, msg: impl Into<String>) -> CompileError {
    Diagnostic::bad(ctx.path, ctx.source, call.byte_start, call.byte_end, "E-SECRET-LEAK", msg, None, std::iter::empty::<&str>())
}

/// Reject any secret positional or keyword argument passed to an MCP `BodyExtension` sink.
pub(crate) fn reject_ext_secret_args(ctx: &BodyExtCtx<'_>, call: &ExtCall<'_>) -> Result<(), CompileError> {
    for (_, ty) in &call.args {
        if contains_secret_type(ty) {
            return Err(secret_leak_ext(ctx, call, format!("cannot pass secret value to `{}`", call.name)));
        }
    }
    for (k, _, ty) in &call.kw {
        if contains_secret_type(ty) {
            return Err(secret_leak_ext(ctx, call, format!("cannot pass secret value to `{}({k}: ...)`", call.name)));
        }
    }
    Ok(())
}

/// Reject MCP tool declarations whose return type or output struct exposes a secret type.
pub(crate) fn validate_tool_secret_return(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    returns: &Type,
    output: Option<&str>,
    params_map: &BTreeMap<String, &ParamsSpec>,
) -> Result<(), CompileError> {
    if contains_secret_type(returns) {
        return Err(secret_leak_loc(path, source, &call.loc, "MCP tool cannot return a secret type to clients"));
    }
    if let Some(oname) = output {
        if params_map.get(oname).is_some_and(|p| params_has_secret(p)) {
            return Err(secret_leak_loc(path, source, &call.loc, format!("MCP tool output `{oname}` cannot contain secret fields")));
        }
    }
    Ok(())
}

fn is_opt_secret(ty: &Type) -> bool { matches!(ty, Type::Opt(inner) if contains_secret_type(inner)) }

fn strip_outer_parens(s: &str) -> &str {
    s.strip_prefix('(').and_then(|inner| inner.strip_suffix(')')).unwrap_or(s)
}

fn ct_eq_bytes_expr(expr: &LExpr) -> String {
    if expr.str_lit.is_some() { format!("({}).as_bytes()", expr.as_str_ref()) }
    else { format!("({}).as_bytes()", strip_outer_parens(&expr.code)) }
}

fn is_safe_secret_consumer(call: &ruby_prism::CallNode<'_>, cname: &str) -> bool {
    if let Some(recv) = call.receiver() {
        if let Some(cnst) = recv.as_constant_read_node() { return cnst.name().as_slice() == b"Crypto" && matches!(cname, "ct_eq" | "sha256_hex"); }
        return call.arguments().is_none() && call.block().is_none() && matches!(cname, "length" | "size" | "bytesize" | "len" | "empty?" | "is_empty" | "nil?" | "is_nil" | "present?" | "blank?" | "is_none" | "is_some");
    }
    matches!(cname, "password_hash" | "password_verify")
}
fn block_param_names(blk: &ruby_prism::BlockNode<'_>) -> Vec<String> {
    let Some(ps) = blk.parameters().and_then(|p| p.as_block_parameters_node()).and_then(|bp| bp.parameters()) else { return Vec::new(); };
    let mut out: Vec<String> = ps.requireds().iter().chain(ps.posts().iter()).filter_map(|n| n.as_required_parameter_node().map(|r| String::from_utf8_lossy(r.name().as_slice()).into_owned())).collect();
    out.extend(ps.optionals().iter().filter_map(|n| n.as_optional_parameter_node().map(|o| String::from_utf8_lossy(o.name().as_slice()).into_owned())));
    if let Some(rest) = ps.rest().and_then(|r| r.as_rest_parameter_node()).and_then(|r| r.name()) { out.push(String::from_utf8_lossy(rest.as_slice()).into_owned()); }
    out
}

fn is_mcp_sink_name(name: &str) -> bool {
    matches!(
        name,
        "raise" | "notify" | "log" | "progress" | "emit_event" | "write_file" | "json" | "text"
            | "text_content" | "image" | "blob" | "embedded_text" | "result" | "command"
            | "elicit" | "http_get" | "http_post" | "fetch" | "read_file" | "puts" | "print" | "p"
    )
}

/// Run an AST-level `E-SECRET-LEAK` pass over a block before `BodyCompiler` lowering.
pub(crate) fn check_block_secret_sinks(
    ctx: &LowerCtx<'_>,
    block: &ruby_prism::BlockNode<'_>,
    params: &[(String, Type)],
    client_boundary: bool,
) -> Result<(), CompileError> {
    let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) else { return Ok(()); };
    let mut env = BTreeMap::new();
    for (name, ty) in params {
        if contains_secret_type(ty) { env.insert(name.clone(), is_opt_secret(ty)); }
    }
    let mut checker = AstSecretCheck { ctx, client_boundary, env };
    let nodes: Vec<_> = stmts.body().iter().filter(|n| !crate::reader::packs::is_pack_annotation_node(n)).collect();
    for n in &nodes { checker.check_node(n)?; }
    if client_boundary {
        if let Some(last) = nodes.last() {
            let tail_sec = if let Some(lv) = last.as_local_variable_write_node() { checker.expr_secret(&lv.value()) } else { checker.expr_secret(last) };
            if tail_sec.is_some() {
                return Err(checker.leak(&last.location(), "cannot return secret value to MCP client"));
            }
        }
    }
    Ok(())
}

struct AstSecretCheck<'a> {
    ctx: &'a LowerCtx<'a>,
    client_boundary: bool,
    env: BTreeMap<String, bool>,
}

impl<'a> AstSecretCheck<'a> {
    fn leak(&self, loc: &ruby_prism::Location<'_>, msg: impl Into<String>) -> CompileError {
        secret_leak_loc(self.ctx.path, self.ctx.source, loc, msg)
    }

    fn merge_branch(t: Option<bool>, e: Option<bool>) -> Option<bool> {
        match (t, e) { (Some(a), Some(b)) => Some(a || b), (Some(_), None) | (None, Some(_)) => Some(true), (None, None) => None }
    }

    fn assoc_secret<'b>(&self, els: impl Iterator<Item = ruby_prism::Node<'b>>) -> Option<bool> {
        for el in els {
            if let Some(assoc) = el.as_assoc_node() {
                if self.expr_secret(&assoc.value()).is_some() { return Some(false); }
            }
        }
        None
    }

    fn expr_secret(&self, node: &ruby_prism::Node<'_>) -> Option<bool> {
        if let Some(p) = node.as_parentheses_node() {
            let mut it = p.body()?.as_statements_node()?.body().iter();
            let first = it.next()?;
            return if it.next().is_none() { self.expr_secret(&first) } else { None };
        }
        if let Some(lv) = node.as_local_variable_read_node() {
            return self.env.get(std::str::from_utf8(lv.name().as_slice()).ok()?).copied();
        }
        if let Some(arr) = node.as_array_node() {
            return arr.elements().iter().any(|el| self.expr_secret(&el).is_some()).then_some(false);
        }
        if let Some(h) = node.as_hash_node() { return self.assoc_secret(h.elements().iter()); }
        if let Some(k) = node.as_keyword_hash_node() { return self.assoc_secret(k.elements().iter()); }
        if let Some(if_n) = node.as_if_node() {
            let t = if_n.statements().and_then(|s| s.body().iter().last()).and_then(|n| self.expr_secret(&n));
            let e = if_n.subsequent().and_then(|sub| {
                if let Some(en) = sub.as_else_node() { en.statements().and_then(|s| s.body().iter().last()).and_then(|n| self.expr_secret(&n)) }
                else { self.expr_secret(&sub) }
            });
            return Self::merge_branch(t, e);
        }
        if let Some(un) = node.as_unless_node() {
            let t = un.statements().and_then(|s| s.body().iter().last()).and_then(|n| self.expr_secret(&n));
            let e = un.else_clause().and_then(|en| en.statements()).and_then(|s| s.body().iter().last()).and_then(|n| self.expr_secret(&n));
            return Self::merge_branch(t, e);
        }
        if let Some(or_n) = node.as_or_node() {
            return match (self.expr_secret(&or_n.left()), self.expr_secret(&or_n.right())) {
                (Some(a), Some(b)) => Some(a && b),
                (Some(_), None) | (None, Some(_)) => Some(true),
                (None, None) => None,
            };
        }
        let call = node.as_call_node()?;
        let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
        if is_safe_secret_consumer(&call, cname) { return None; }
        if let Some(recv) = call.receiver() {
            if let Some(cnst) = recv.as_constant_read_node() {
                return (matches!(cnst.name().as_slice(), b"SecretString" | b"SecretBytes") && cname == "new").then_some(false);
            }
            if matches!(cname, "==" | "!=" | "<" | "<=" | ">" | ">=") { return None; }
            if let Some(ba) = call.block().and_then(|b| b.as_block_argument_node()) {
                if ba.expression().and_then(|e| e.as_symbol_node()).is_some_and(|s| matches!(s.unescaped(), b"nil?" | b"empty?" | b"present?" | b"blank?" | b"length" | b"size" | b"bytesize")) {
                    return None;
                }
            }
            if cname == "+" {
                let a0 = call.arguments().and_then(|a| a.arguments().iter().next());
                if self.expr_secret(&recv).is_some() || a0.is_some_and(|a| self.expr_secret(&a).is_some()) { return Some(false); }
            }
            return self.expr_secret(&recv);
        }
        if matches!(cname, "secret" | "setting" | "env") {
            let sym = prism_util::as_symbol_or_string(&call.arguments()?.arguments().iter().next()?)?;
            if let Some(spec) = self.ctx.settings.get(&sym) {
                return (cname == "secret" || contains_secret_type(&spec.ty)).then_some(spec.optional || spec.ty.is_opt());
            }
            return (cname == "secret").then_some(false);
        }
        if call.arguments().is_none() && call.block().is_none() {
            if let Some(&opt) = self.env.get(cname) { return Some(opt); }
        }
        self.ctx.helpers.get(cname).filter(|sig| contains_secret_type(&sig.returns)).map(|sig| is_opt_secret(&sig.returns))
    }

    fn check_node(&mut self, node: &ruby_prism::Node<'_>) -> Result<(), CompileError> {
        if let Some(stmts) = node.as_statements_node() {
            for s in stmts.body().iter() { self.check_node(&s)?; }
            return Ok(());
        }
        if let Some(p) = node.as_parentheses_node() {
            if let Some(b) = p.body() { self.check_node(&b)?; }
            return Ok(());
        }
        if let Some(lv) = node.as_local_variable_write_node() {
            self.check_node(&lv.value())?;
            let name = String::from_utf8_lossy(lv.name().as_slice()).into_owned();
            if let Some(opt) = self.expr_secret(&lv.value()) { self.env.insert(name, opt); } else { self.env.remove(&name); }
            return Ok(());
        }
        if let Some(ow) = node.as_local_variable_operator_write_node() {
            self.check_node(&ow.value())?;
            let name = String::from_utf8_lossy(ow.name().as_slice());
            let op = String::from_utf8_lossy(ow.binary_operator().as_slice());
            if op == "+" && (self.env.contains_key(name.as_ref()) || self.expr_secret(&ow.value()).is_some()) {
                return Err(self.leak(&ow.location(), "cannot concatenate secret value with `+`"));
            }
            return Ok(());
        }
        if let Some(interp) = node.as_interpolated_string_node() {
            for part in interp.parts().iter() {
                if let Some(stmts) = part.as_embedded_statements_node().and_then(|e| e.statements()) {
                    self.check_node(&stmts.as_node())?;
                    if let Some(last) = stmts.body().iter().last() {
                        if self.expr_secret(&last).is_some() {
                            return Err(self.leak(&last.location(), "cannot interpolate secret value into a string"));
                        }
                    }
                }
            }
            return Ok(());
        }
        if let Some(if_n) = node.as_if_node() {
            self.check_node(&if_n.predicate())?;
            if self.expr_secret(&if_n.predicate()) == Some(false) {
                return Err(self.leak(&if_n.predicate().location(), "cannot branch on secret value in `if`"));
            }
            let saved = self.env.clone();
            if let Some(s) = if_n.statements() { self.check_node(&s.as_node())?; }
            self.env = saved.clone();
            if let Some(sub) = if_n.subsequent() { self.check_node(&sub)?; }
            self.env = saved;
            return Ok(());
        }
        if let Some(un) = node.as_unless_node() {
            self.check_node(&un.predicate())?;
            if self.expr_secret(&un.predicate()) == Some(false) {
                return Err(self.leak(&un.predicate().location(), "cannot branch on secret value in `unless`"));
            }
            let saved = self.env.clone();
            if let Some(s) = un.statements() { self.check_node(&s.as_node())?; }
            self.env = saved.clone();
            if let Some(s) = un.else_clause().and_then(|e| e.statements()) { self.check_node(&s.as_node())?; }
            self.env = saved;
            return Ok(());
        }
        if let Some(el) = node.as_else_node() {
            if let Some(s) = el.statements() { self.check_node(&s.as_node())?; }
            return Ok(());
        }
        if let Some(wh) = node.as_while_node() {
            self.check_node(&wh.predicate())?;
            if self.expr_secret(&wh.predicate()) == Some(false) {
                return Err(self.leak(&wh.predicate().location(), "cannot branch on secret value in `while`"));
            }
            if let Some(s) = wh.statements() { self.check_node(&s.as_node())?; }
            return Ok(());
        }
        if let Some(case_n) = node.as_case_node() {
            if let Some(pred) = case_n.predicate() {
                self.check_node(&pred)?;
                if self.expr_secret(&pred).is_some() {
                    return Err(self.leak(&pred.location(), "cannot branch on secret value in `case`"));
                }
            }
            for c in case_n.conditions().iter() {
                if let Some(s) = c.as_when_node().and_then(|w| w.statements()) { self.check_node(&s.as_node())?; }
            }
            if let Some(s) = case_n.else_clause().and_then(|e| e.statements()) { self.check_node(&s.as_node())?; }
            return Ok(());
        }
        if let Some(and_n) = node.as_and_node() {
            self.check_node(&and_n.left())?;
            self.check_node(&and_n.right())?;
            if self.expr_secret(&and_n.left()) == Some(false) || self.expr_secret(&and_n.right()) == Some(false) {
                return Err(self.leak(&and_n.location(), "cannot use secret value in boolean `&&`"));
            }
            return Ok(());
        }
        if let Some(or_n) = node.as_or_node() {
            self.check_node(&or_n.left())?;
            self.check_node(&or_n.right())?;
            if self.expr_secret(&or_n.left()) == Some(false) {
                return Err(self.leak(&or_n.location(), "cannot use secret value in boolean `||`"));
            }
            return Ok(());
        }
        if let Some(ret) = node.as_return_node() {
            if let Some(args) = ret.arguments() {
                for a in args.arguments().iter() {
                    self.check_node(&a)?;
                    if self.client_boundary && self.expr_secret(&a).is_some() {
                        return Err(self.leak(&a.location(), "cannot return secret value to MCP client"));
                    }
                }
            }
            return Ok(());
        }
        if let Some(arr) = node.as_array_node() {
            for el in arr.elements().iter() { self.check_node(&el)?; }
            return Ok(());
        }
        if let Some(hash) = node.as_hash_node() {
            for el in hash.elements().iter() { if let Some(a) = el.as_assoc_node() { self.check_node(&a.value())?; } }
            return Ok(());
        }
        if let Some(call) = node.as_call_node() { return self.check_call(&call); }
        Ok(())
    }

    fn check_call(&mut self, call: &ruby_prism::CallNode<'_>) -> Result<(), CompileError> {
        let cname = String::from_utf8_lossy(call.name().as_slice());
        if let Some(recv) = call.receiver() { self.check_node(&recv)?; }
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        for a in &args {
            if let Some(kwh) = a.as_keyword_hash_node() {
                for el in kwh.elements().iter() { if let Some(assoc) = el.as_assoc_node() { self.check_node(&assoc.value())?; } }
            } else {
                self.check_node(a)?;
            }
        }
        if let Some(ba) = call.block().and_then(|b| b.as_block_argument_node()) {
            if call.receiver().is_some_and(|r| self.expr_secret(&r).is_some()) {
                if let Some(sym) = ba.expression().and_then(|e| e.as_symbol_node()) {
                    if matches!(sym.unescaped(), b"to_s" | b"inspect") {
                        return Err(self.leak(&call.location(), "cannot convert secret value with `:to_s`/`:inspect`"));
                    }
                }
            }
        }
        if let Some(blk) = call.block().and_then(|b| b.as_block_node()) {
            let saved = self.env.clone();
            let bparams = block_param_names(&blk);
            if let Some(opt) = call.receiver().and_then(|r| self.expr_secret(&r)) {
                let lim = if matches!(cname.as_ref(), "each_with_index" | "each_with_object") { 1 } else { bparams.len() };
                for p in bparams.iter().take(lim) { self.env.insert(p.clone(), opt); }
            }
            if let Some(body) = blk.body() { self.check_node(&body)?; }
            let mut merged = saved.clone();
            for (k, v) in &self.env {
                if saved.contains_key(k) && !bparams.contains(k) {
                    merged.entry(k.clone()).and_modify(|cur| *cur = *cur || *v).or_insert(*v);
                }
            }
            self.env = merged;
        }
        if let Some(recv) = call.receiver() {
            let rsec = self.expr_secret(&recv);
            if cname == "!" && rsec == Some(false) {
                return Err(self.leak(&call.location(), "cannot negate secret value with `!`"));
            }
            if matches!(cname.as_ref(), "to_s" | "inspect") && rsec.is_some() {
                return Err(self.leak(&call.location(), format!("cannot convert secret value with `.{cname}`")));
            }
            if cname == "join" && rsec.is_some() {
                return Err(self.leak(&call.location(), "cannot join secret values into a string"));
            }
            if args.len() == 1 {
                let asec = self.expr_secret(&args[0]);
                if cname == "+" && (rsec.is_some() || asec.is_some()) {
                    return Err(self.leak(&call.location(), "cannot concatenate secret value with `+`"));
                }
                if matches!(cname.as_ref(), "==" | "!=" | "<" | "<=" | ">" | ">=") {
                    let bad = rsec == Some(false) || asec == Some(false)
                        || (rsec == Some(true) && args[0].as_nil_node().is_none())
                        || (asec == Some(true) && recv.as_nil_node().is_none());
                    if bad {
                        return Err(self.leak(&call.location(), format!("cannot compare secret value with `{cname}`; use `Crypto.ct_eq(a, b)` instead")));
                    }
                }
            }
            return Ok(());
        }
        if is_mcp_sink_name(cname.as_ref()) {
            for a in &args {
                if self.expr_secret(a).is_some() {
                    return Err(self.leak(&a.location(), format!("cannot pass secret value to `{cname}`")));
                }
            }
        }
        if let Some(sig) = self.ctx.helpers.get(cname.as_ref()) {
            for (arg, exp) in args.iter().zip(sig.args.iter()) {
                if !contains_secret_type(exp) && self.expr_secret(arg).is_some() {
                    return Err(self.leak(&arg.location(), format!("cannot pass secret value to non-secret parameter of `{cname}`")));
                }
            }
        }
        Ok(())
    }
}

impl<'a> McpBodyLowerer<'a> {
    pub(super) fn secret_leak_err(&self, loc: &ruby_prism::Location<'_>, msg: impl Into<String>) -> CompileError {
        secret_leak_loc(self.ctx.path, self.ctx.source, loc, msg)
    }

    pub(super) fn reject_secret_expr(&self, loc: &ruby_prism::Location<'_>, ty: &Type, sink: &str) -> Result<(), CompileError> {
        if contains_secret_type(ty) {
            return Err(self.secret_leak_err(loc, format!("cannot pass secret value to `{sink}`")));
        }
        Ok(())
    }

    pub(super) fn reject_secret_cond(&self, loc: &ruby_prism::Location<'_>, ty: &Type, op_label: &str) -> Result<(), CompileError> {
        if ty.is_secret() || is_opt_secret(ty) {
            return Err(self.secret_leak_err(loc, format!("cannot branch or take boolean condition on secret value in `{op_label}`")));
        }
        Ok(())
    }

    pub(super) fn check_secret_binary_op(&self, loc: &ruby_prism::Location<'_>, op: &str, lhs: &Type, rhs: &Type) -> Result<(), CompileError> {
        if op == "+" && (contains_secret_type(lhs) || contains_secret_type(rhs)) {
            return Err(self.secret_leak_err(loc, "cannot concatenate secret value with `+`"));
        }
        if matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=") {
            let opt_non_nil = (is_opt_secret(lhs) && *rhs != Type::Nil) || (is_opt_secret(rhs) && *lhs != Type::Nil);
            if lhs.is_secret() || rhs.is_secret() || opt_non_nil {
                return Err(self.secret_leak_err(loc, format!("cannot compare secret value with `{op}`; use `Crypto.ct_eq(a, b)` instead")));
            }
        }
        Ok(())
    }

    pub(super) fn lower_mcp_secret_ctor(&mut self, call: &ruby_prism::CallNode<'a>, cname: &str, method: &str, raw_args: &[ruby_prism::Node<'a>], env: &BTreeMap<String, Type>) -> Result<LExpr, CompileError> {
        let loc = call.location();
        if method != "new" {
            return Err(bad_suggest(self.ctx.path, self.ctx.source, &loc, "E-BODY", format!("unknown method `{method}` on `{cname}`"), method, ["new"]));
        }
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), "E-BODY", format!("`{cname}.new` does not accept a block")));
        }
        if raw_args.len() != 1 || raw_args[0].as_keyword_hash_node().is_some() {
            return Err(self.bad(&loc, "E-BODY", format!("`{cname}.new` expects 1 argument, got {}", raw_args.len())));
        }
        if cname == "SecretString" {
            let expr = self.lower_expr(&raw_args[0], env, Some(&Type::string()))?;
            if expr.ty == Type::string() || matches!(expr.ty, Type::Enum { scalar: ScalarType::String, .. }) {
                self.effects.push(Effect::Secret);
                self.ctx.stdlib_runtime.borrow_mut().insert("secret_types".to_string());
                return Ok(LExpr::new(format!("R2rSecretString::new({})", expr.as_str_ref()), Type::secret_string(), true));
            }
            return Err(self.bad(&raw_args[0].location(), "E-BODY", format!("`SecretString.new` expects `String`, got `{}`", expr.ty.rust_type())));
        }
        let hint = raw_args[0].as_array_node().map(|_| Type::list(Type::i64()));
        let expr = self.lower_expr(&raw_args[0], env, hint.as_ref())?;
        if expr.ty == Type::string() || matches!(expr.ty, Type::Enum { scalar: ScalarType::String, .. }) {
            self.effects.push(Effect::Secret);
            self.ctx.stdlib_runtime.borrow_mut().insert("secret_types".to_string());
            return Ok(LExpr::new(format!("R2rSecretBytes::from_str_bytes({})", expr.as_str_ref()), Type::secret_bytes(), true));
        }
        if expr.ty == Type::list(Type::i64()) {
            self.effects.push(Effect::Secret);
            self.ctx.stdlib_runtime.borrow_mut().insert("secret_types".to_string());
            let inner = strip_outer_parens(&expr.code);
            return Ok(LExpr::new(format!("R2rSecretBytes::new(({inner}).iter().map(|&__b| __b as u8).collect::<Vec<u8>>())"), Type::secret_bytes(), true));
        }
        Err(self.bad(&raw_args[0].location(), "E-BODY", format!("`SecretBytes.new` expects `String` or `Vec<i64>`, got `{}`", expr.ty.rust_type())))
    }

    pub(super) fn lower_mcp_crypto_ct_eq(&mut self, call: &ruby_prism::CallNode<'a>, raw_args: &[ruby_prism::Node<'a>], env: &BTreeMap<String, Type>) -> Result<LExpr, CompileError> {
        let loc = call.location();
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), "E-BODY", "`Crypto.ct_eq` does not accept a block"));
        }
        if raw_args.len() != 2 || raw_args.iter().any(|n| n.as_keyword_hash_node().is_some()) {
            return Err(self.bad(&loc, "E-BODY", format!("`Crypto.ct_eq` expects 2 arguments, got {}", raw_args.len())));
        }
        let a = self.lower_expr(&raw_args[0], env, None)?;
        if !a.ty.is_secret() && a.ty != Type::string() {
            return Err(self.bad(&raw_args[0].location(), "E-BODY", format!("`Crypto.ct_eq` expects `String` or secret type, got `{}`", a.ty.rust_type())));
        }
        let b = self.lower_expr(&raw_args[1], env, None)?;
        if !b.ty.is_secret() && b.ty != Type::string() {
            return Err(self.bad(&raw_args[1].location(), "E-BODY", format!("`Crypto.ct_eq` expects `String` or secret type, got `{}`", b.ty.rust_type())));
        }
        self.effects.extend([Effect::Crypto, Effect::Secret, Effect::ConstantTime]);
        self.ctx.stdlib_runtime.borrow_mut().insert("crypto_ct_eq".to_string());
        Ok(LExpr::new(format!("r2r_crypto_ct_eq({}, {})", ct_eq_bytes_expr(&a), ct_eq_bytes_expr(&b)), Type::bool(), true))
    }

    pub(super) fn lower_mcp_secret_method(&self, call: &ruby_prism::CallNode<'a>, name: &str, recv: LExpr, args: &[ruby_prism::Node<'a>]) -> Result<LExpr, CompileError> {
        let loc = call.location();
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), "E-BODY", format!("`{name}` does not accept a block")));
        }
        let r = recv.wrap();
        match name {
            "to_s" | "inspect" => Err(self.secret_leak_err(&loc, format!("cannot convert secret value with `.{name}`: secrets must not be formatted or serialized"))),
            "length" | "size" | "bytesize" if args.is_empty() => Ok(LExpr::new(format!("({r}.len() as i64)"), Type::i64(), true)),
            "empty?" if args.is_empty() => Ok(LExpr::new(format!("{r}.is_empty()"), Type::bool(), true)),
            "clone" | "dup" if args.is_empty() => Ok(LExpr::new(format!("{r}.clone()"), recv.ty, true)),
            _ => Err(bad_suggest(self.ctx.path, self.ctx.source, &loc, "E-BODY", format!("unknown method `{name}` on `{}`", recv.ty.rust_type()), name, SECRET_METHODS.iter().copied())),
        }
    }

    pub(super) fn lower_mcp_log_or_notify(&mut self, name: &str, raw_args: &[ruby_prism::Node<'a>], env: &BTreeMap<String, Type>) -> Result<LExpr, CompileError> {
        let mut lowered = Vec::with_capacity(raw_args.len());
        for arg in raw_args {
            if let Some(kwh) = arg.as_keyword_hash_node() {
                for el in kwh.elements().iter() {
                    if let Some(assoc) = el.as_assoc_node() {
                        let e = self.lower_expr(&assoc.value(), env, None)?;
                        self.reject_secret_expr(&assoc.value().location(), &e.ty, name)?;
                        lowered.push(e.code);
                    }
                }
            } else {
                let e = self.lower_expr(arg, env, None)?;
                self.reject_secret_expr(&arg.location(), &e.ty, name)?;
                lowered.push(e.code);
            }
        }
        self.uses_async = true;
        self.uses_context = true;
        Ok(LExpr::new(format!("mcp_{name}({}).await", lowered.join(", ")), Type::Unit, true))
    }

    pub(super) fn lower_mcp_write_file(&mut self, call: &ruby_prism::CallNode<'a>, raw_args: &[ruby_prism::Node<'a>], env: &BTreeMap<String, Type>) -> Result<LExpr, CompileError> {
        if raw_args.len() != 2 {
            return Err(self.bad(&call.location(), "E-BODY", "`write_file` expects 2 arguments (path, content)"));
        }
        let p = self.lower_expr(&raw_args[0], env, Some(&Type::string()))?;
        self.reject_secret_expr(&raw_args[0].location(), &p.ty, "write_file")?;
        let c = self.lower_expr(&raw_args[1], env, Some(&Type::string()))?;
        self.reject_secret_expr(&raw_args[1].location(), &c.ty, "write_file")?;
        self.fallible = true;
        self.effects.push(Effect::Io);
        Ok(LExpr::new(format!("std::fs::write(&{}, &{}).map_err(|e| e.to_string())?", p.code, c.code), Type::Unit, true))
    }

    pub(super) fn check_mcp_bare_puts(&mut self, name: &str, raw_args: &[ruby_prism::Node<'a>], env: &BTreeMap<String, Type>) -> Result<(), CompileError> {
        for arg in raw_args {
            let e = self.lower_expr(arg, env, None)?;
            self.reject_secret_expr(&arg.location(), &e.ty, name)?;
        }
        Ok(())
    }
}
