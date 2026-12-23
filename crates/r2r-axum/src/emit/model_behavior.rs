//! Emit src/model_methods.rs: secure-password verification, lowered model def methods, and lifecycle callbacks.
use crate::emit::body::{safe_local_ident, split_call_args};
use crate::emit::body_sql_expr::{
    coerce_to_scalar, lower_expr, strip_outer_parens, Expr, SqlLowerCtx, VarType,
};
use crate::ir::AxumIr;
use crate::reader::model::{find_model_query, to_pascal, to_snake};
use crate::reader::model_ext::{
    constant_path_name, find_model, password_query_name, synthesized_exists_kind,
};
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::{rust_field_ident, ModelMethodSpec, ModelQueryKind, ModelSpec, QueryArgSpec, SqlIr};
use std::collections::BTreeMap;
use std::fmt::Write as _;

const ERR_500: &str = "(axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({ \"error\": e }))).into_response()";

pub(crate) fn ir_has_model_behavior(ir: &AxumIr) -> bool {
    ir.sql.models.iter().any(|m| m.password.is_some() || !m.methods.is_empty() || !m.callbacks.is_empty())
        || r2r_sql::model_r2b::sql_has_token_generators(&ir.sql)
        || crate::emit::model_callbacks::ir_uses_tracked_persistence(ir)
}

pub(crate) fn model_index(sql: &SqlIr, name: &str) -> usize {
    sql.models.iter().position(|m| m.name == name).unwrap_or(0)
}

fn sanitize_method(name: &str) -> String {
    name.replace('?', "_q").replace('!', "_bang")
}

pub(crate) fn method_fn_name(model: &ModelSpec, method: &ModelMethodSpec) -> String {
    format!("{}_{}", to_snake(&model.rust_name()), sanitize_method(&method.name))
}

fn rust_type(ty: &VarType) -> String {
    match ty {
        VarType::Scalar(s) => s.as_rust().to_string(),
        VarType::OptScalar(s) => format!("Option<{}>", s.as_rust()),
        VarType::ListScalar(s) => format!("Vec<{}>", s.as_rust()),
        VarType::U64 => "u64".to_string(),
        VarType::Record(r) => format!("crate::db::{r}"),
        VarType::OptRecord(r) => format!("Option<crate::db::{r}>"),
        VarType::ListRecord(r) => format!("Vec<crate::db::{r}>"),
        VarType::GroupRow => "serde_json::Value".to_string(),
        VarType::ModelRow { model, .. } => format!("crate::db::{model}"),
        VarType::OptModelRow { model, .. } => format!("Option<crate::db::{model}>"),
        VarType::ListModelRow { model, .. } => format!("Vec<crate::db::{model}>"),
        VarType::TrackedModelRow { model } => format!("crate::db::{model}Tracked"),
        _ => "()".to_string(),
    }
}

fn lower_ctx<'a>(ir: &'a AxumIr) -> SqlLowerCtx<'a> {
    SqlLowerCtx {
        ir, route: None, pspec: None, path_params: Vec::new(), uses_db: false,
        used_path_params: Default::default(), uses_query_params: false, uses_form_params: false,
        uses_json_params: false, uses_headers: false, uses_session: false, session_dirty: false,
        uses_flash: false, uses_bag: false, in_tx: false, in_role_value_block: false, in_model_method: true,
    }
}

fn default_param_type(name: &str) -> ScalarType {
    if name == "id" || name.ends_with("_id") || matches!(name, "limit" | "offset" | "count" | "page" | "per_page") {
        ScalarType::I64
    } else {
        ScalarType::String
    }
}

struct ParamTy<'a> {
    sql: &'a SqlIr,
    model: &'a ModelSpec,
    params: &'a [String],
    tys: BTreeMap<String, ScalarType>,
}

impl ParamTy<'_> {
    fn record(&mut self, node: &ruby_prism::Node<'_>, ty: ScalarType) {
        let from_local = node.as_local_variable_read_node()
            .and_then(|lv| std::str::from_utf8(lv.name().as_slice()).ok().map(str::to_string));
        let from_call = node.as_call_node()
            .filter(|c| c.receiver().is_none() && c.arguments().is_none())
            .and_then(|c| std::str::from_utf8(c.name().as_slice()).ok().map(str::to_string));
        if let Some(name) = from_local.or(from_call) {
            if self.params.iter().any(|p| *p == name) { self.tys.insert(name, ty); }
        }
    }

    fn record_args(&mut self, node: &ruby_prism::CallNode<'_>, args: &[QueryArgSpec]) {
        let Some(list) = node.arguments() else { return; };
        let mut idx = 0usize;
        for arg in list.arguments().iter() {
            if let Some(kh) = arg.as_keyword_hash_node() {
                for elem in kh.elements().iter() {
                    let Some(assoc) = elem.as_assoc_node() else { continue; };
                    let Some(key) = prism_util::as_symbol_or_string(&assoc.key()) else { continue; };
                    if let Some(spec) = args.iter().find(|a| a.name == key) { self.record(&assoc.value(), spec.ty); }
                }
            } else {
                if let Some(spec) = args.get(idx) { self.record(&arg, spec.ty); }
                idx += 1;
            }
        }
    }
}

impl<'pr> ruby_prism::Visit<'pr> for ParamTy<'_> {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if let Ok(Some(chain)) = crate::reader::model::parse_model_chain(&node.as_node(), self.sql) {
            let m_opt = find_model(self.sql, &chain.model);
            let cmap = m_opt.and_then(|m| crate::reader::model::table_col_map(&m.table, self.sql));
            for f in &chain.filters {
                if let Some(ref vn) = f.value_node { self.record(vn, f.filter.ty); }
            }
            for cv in &chain.col_values {
                if let Some(&ty) = cmap.as_ref().and_then(|c| c.get(&cv.column)) { self.record(&cv.value_node, ty); }
            }
            if let Some(ref fid) = chain.find_id {
                if let Some((_, pk_ty)) = m_opt.and_then(|m| r2r_sql::model_table(m, self.sql.schema.as_ref())).map(r2r_sql::model_primary_key) {
                    self.record(fid, pk_ty);
                }
            }
            for opt in [&chain.limit, &chain.offset, &chain.page, &chain.per_page] {
                if let Some(n) = opt { self.record(n, ScalarType::I64); }
            }
        }
        if node.receiver().is_none() && node.block().is_none() {
            if let Ok(name) = std::str::from_utf8(node.name().as_slice()) {
                if name == "exists?" {
                    let mut pairs = Vec::new();
                    if let Some(list) = node.arguments() {
                        for arg in list.arguments().iter() {
                            let Some(kh) = arg.as_keyword_hash_node() else { continue; };
                            for elem in kh.elements().iter() {
                                let Some(assoc) = elem.as_assoc_node() else { continue; };
                                if let Some(key) = prism_util::as_symbol_or_string(&assoc.key()) {
                                    pairs.push((key, assoc.value()));
                                }
                            }
                        }
                    }
                    for (key, value) in pairs {
                        let kind = synthesized_exists_kind(&self.model.name, &[key.clone()], self.sql).ok();
                        let ty = kind.and_then(|k| match k {
                            ModelQueryKind::Exists { filters, .. } => filters.into_iter().find(|f| f.column == key).map(|f| f.ty),
                            _ => None,
                        });
                        if let Some(ty) = ty { self.record(&value, ty); }
                    }
                } else {
                    let specs = self.sql.queries.iter().find(|q| q.name == name).map(|q| q.args.clone())
                        .or_else(|| self.sql.executes.iter().find(|e| e.name == name).map(|e| e.args.clone()));
                    if let Some(args) = specs { self.record_args(node, &args); }
                }
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

pub(crate) fn method_param_types(ir: &AxumIr, model: &ModelSpec, method: &ModelMethodSpec) -> Vec<ScalarType> {
    let mut scan = ParamTy { sql: &ir.sql, model, params: &method.params, tys: BTreeMap::new() };
    let src = method_src(method);
    let parsed = ruby_prism::parse(src.as_bytes());
    if parsed.errors().next().is_none() { ruby_prism::Visit::visit(&mut scan, &parsed.node()); }
    method.params.iter().map(|p| scan.tys.get(p).copied().unwrap_or_else(|| default_param_type(p))).collect()
}

fn method_src(method: &ModelMethodSpec) -> String {
    let prelude: Vec<String> = method.params.iter().map(|p| format!("{p} = nil")).collect();
    if prelude.is_empty() { method.body_source.clone() } else { format!("{}\n{}", prelude.join("\n"), method.body_source) }
}

fn method_env(method: &ModelMethodSpec, types: &[ScalarType]) -> BTreeMap<String, VarType> {
    method.params.iter().zip(types.iter()).map(|(p, t)| (p.clone(), VarType::Scalar(*t))).collect()
}

fn lower_bare_call(
    ctx: &mut SqlLowerCtx<'_>, model: &ModelSpec, call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if call.block().is_some() { return None; }
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    if name == "exists?" {
        let keys: Vec<String> = kw.keys().cloned().collect();
        if keys.is_empty() { return None; }
        let kind = synthesized_exists_kind(&model.name, &keys, &ctx.ir.sql).ok()?;
        let spec = find_model_query(&ctx.ir.sql, &model.name, &kind)?;
        let qfn = spec.fn_name.clone();
        let filters = match &spec.kind { ModelQueryKind::Exists { filters, .. } => filters.clone(), _ => return None };
        let mut inits = Vec::new();
        for f in &filters {
            if f.op.binds_no_param() { continue; }
            let node = kw.get(&f.param_name)?;
            let v = lower_expr(ctx, node, env)?;
            inits.push(format!("{}: {}", f.param_name, coerce_to_scalar(&v, f.ty)));
        }
        let args = if inits.is_empty() { String::new() } else { format!(", &crate::db::{}Params {{ {} }}", to_pascal(&qfn), inits.join(", ")) };
        return Some(Expr {
            code: format!("crate::db::{qfn}(&db{args}).await?"),
            ty: VarType::Scalar(ScalarType::Bool),
            is_str_lit: false,
        });
    }
    let (specs, ret_ty) = if let Some(q) = ctx.ir.sql.queries.iter().find(|q| q.name == name) {
        (q.args.clone(), VarType::from_query_return(&q.returns))
    } else if let Some(e) = ctx.ir.sql.executes.iter().find(|e| e.name == name) {
        (e.args.clone(), VarType::U64)
    } else {
        return None;
    };
    let mut inits = Vec::new();
    for (i, a) in specs.iter().enumerate() {
        let node = kw.get(&a.name).or_else(|| pos.get(i))?;
        let v = lower_expr(ctx, node, env)?;
        inits.push(format!("{}: {}", a.name, coerce_to_scalar(&v, a.ty)));
    }
    let args = if specs.is_empty() { String::new() } else { format!(", &crate::db::{}Params {{ {} }}", to_pascal(&name), inits.join(", ")) };
    Some(Expr { code: format!("crate::db::{name}(&db{args}).await?"), ty: ret_ty, is_str_lit: false })
}

fn lower_value(
    ir: &AxumIr, model: &ModelSpec, node: &ruby_prism::Node<'_>, env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    let mut ctx = lower_ctx(ir);
    if let Some(call) = node.as_call_node() {
        if call.receiver().is_none() {
            if let Some(expr) = lower_bare_call(&mut ctx, model, &call, env) { return Some(expr); }
        }
    }
    lower_expr(&mut ctx, node, env)
}

fn lower_method_stmt(
    ir: &AxumIr, model: &ModelSpec, stmt: &ruby_prism::Node<'_>,
    env: &mut BTreeMap<String, VarType>, out: &mut String,
) -> Option<()> {
    if let Some(lv) = stmt.as_local_variable_write_node() {
        let name = String::from_utf8_lossy(lv.name().as_slice()).into_owned();
        let expr = lower_value(ir, model, &lv.value(), env)?;
        let _ = writeln!(out, "    let {} = {};", safe_local_ident(&name), strip_outer_parens(&expr.code));
        env.insert(name, expr.ty);
        return Some(());
    }
    let call = stmt.as_call_node()?;
    if call.receiver().is_none() && call.name().as_slice() == b"transaction" && call.block().is_some() {
        let block = call.block()?.as_block_node()?;
        let stmts: Vec<_> = block.body()?.as_statements_node()?.body().iter().collect();
        for inner in &stmts { lower_method_stmt(ir, model, inner, env, out)?; }
        return Some(());
    }
    let expr = lower_value(ir, model, stmt, env)?;
    let _ = writeln!(out, "    let _ = {};", strip_outer_parens(&expr.code));
    Some(())
}

fn lower_method_body(
    ir: &AxumIr, model: &ModelSpec, method: &ModelMethodSpec, env: &BTreeMap<String, VarType>,
) -> Option<(String, VarType)> {
    let src = method_src(method);
    let parsed = ruby_prism::parse(src.as_bytes());
    if parsed.errors().next().is_some() { return None; }
    let program = parsed.node().as_program_node()?;
    let stmts: Vec<_> = program.statements().body().iter().skip(method.params.len()).collect();
    let last = stmts.len().checked_sub(1)?;
    let mut out = String::new();
    let mut local = env.clone();
    for (idx, stmt) in stmts.iter().enumerate() {
        if idx == last {
            if let Some(call) = stmt.as_call_node() {
                if call.receiver().is_none() && call.name().as_slice() == b"transaction" && call.block().is_some() {
                    let block = call.block()?.as_block_node()?;
                    let inner: Vec<_> = block.body()?.as_statements_node()?.body().iter().collect();
                    let inner_last = inner.len().checked_sub(1)?;
                    for (i, inner_stmt) in inner.iter().enumerate() {
                        if i == inner_last {
                            let expr = lower_value(ir, model, inner_stmt, &local)?;
                            let _ = writeln!(out, "    Ok({})", strip_outer_parens(&expr.code));
                            return Some((out, expr.ty));
                        }
                        lower_method_stmt(ir, model, inner_stmt, &mut local, &mut out)?;
                    }
                    return None;
                }
            }
            let expr = lower_value(ir, model, stmt, &local)?;
            let _ = writeln!(out, "    Ok({})", strip_outer_parens(&expr.code));
            return Some((out, expr.ty));
        }
        lower_method_stmt(ir, model, stmt, &mut local, &mut out)?;
    }
    None
}

fn method_return_type(ir: &AxumIr, model: &ModelSpec, method: &ModelMethodSpec) -> VarType {
    let types = method_param_types(ir, model, method);
    let env = method_env(method, &types);
    lower_method_body(ir, model, method, &env).map(|(_, ty)| ty).unwrap_or(VarType::Unit)
}

fn emit_model_method(ir: &AxumIr, model: &ModelSpec, method: &ModelMethodSpec, out: &mut String) {
    let fn_name = method_fn_name(model, method);
    let types = method_param_types(ir, model, method);
    let env = method_env(method, &types);
    let body = lower_method_body(ir, model, method, &env).filter(|(code, _)| !code.contains(".into_response()"));
    let mut sig = String::from("db: &std::sync::Arc<crate::db::DbHandle>");
    for (name, ty) in method.params.iter().zip(types.iter()) {
        let _ = write!(sig, ", {name}: {}", ty.as_rust());
    }
    let ret = body.as_ref().map(|(_, ty)| rust_type(ty)).unwrap_or_else(|| "()".to_string());
    let _ = writeln!(out, "#[allow(dead_code, unused_variables)]");
    let _ = writeln!(out, "pub async fn {fn_name}({sig}) -> Result<{ret}, String> {{");
    match body {
        Some((code, _)) => out.push_str(&code),
        None => out.push_str("    Err(\"model method body is not supported by this compiler\".to_string())"),
    }
    let _ = writeln!(out, "\n}}\n");
}

fn emit_authenticate(model: &ModelSpec, sql: &SqlIr, out: &mut String) {
    let Some(ref pw) = model.password else { return; };
    let qfn = password_query_name(model);
    let Some(spec) = sql.model_queries.iter().find(|q| q.fn_name == qfn) else { return; };
    let filters = match &spec.kind { ModelQueryKind::First { filters, .. } => filters, _ => return };
    let Some(filter) = filters.first() else { return; };
    let auth = format!("authenticate_{}_by", to_snake(&model.rust_name()));
    let model_ty = model.rust_name();
    let digest = rust_field_ident(&pw.column);
    let digest_nullable = r2r_sql::model_table(model, sql.schema.as_ref()).and_then(|t| t.columns.iter().find(|c| c.name == pw.column)).is_some_and(|c| c.nullable);
    let digest_arg = if digest_nullable { format!("user.{digest}.as_deref().unwrap_or(\"\")") } else { format!("&user.{digest}") };
    let params_ty = format!("{}Params", to_pascal(&qfn));
    let column = filter.param_name.clone();
    let has_norm = model.normalizes.iter().any(|n| n.columns.iter().any(|c| c == &filter.column));
    let slug = crate::emit::body_model_dirty::method_slug(&filter.column);
    let lookup_expr = if has_norm {
        format!("crate::db::{model_ty}::normalize_{slug}_str(lookup_val)")
    } else {
        "lookup_val.to_string()".to_string()
    };
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub async fn {auth}(db: &std::sync::Arc<crate::db::DbHandle>, lookup_val: &str, password: &str) -> Result<Option<crate::db::{model_ty}>, String> {{");
    let _ = writeln!(out, "    let row = match crate::db::{qfn}(db, &crate::db::{params_ty} {{ {column}: {lookup_expr} }}).await {{");
    let _ = writeln!(out, "        Ok(v) => v,");
    let _ = writeln!(out, "        Err(e) => return Err(e),");
    let _ = writeln!(out, "    }};");
    let _ = writeln!(out, "    match row {{");
    let _ = writeln!(out, "        Some(user) => {{");
    let _ = writeln!(out, "            if crate::rails_crypto::bcrypt_verify(password, {digest_arg}).await {{ Ok(Some(user)) }} else {{ Ok(None) }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        None => {{");
    let _ = writeln!(out, "            let _ = crate::rails_crypto::bcrypt_verify(password, \"\").await;");
    let _ = writeln!(out, "            Ok(None)");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}\n");
}



/// Lower `hash_password`, `authenticate_<model>_by`, and model `def` calls in route bodies.
pub(crate) fn try_lower_behavior_call(
    ctx: &mut SqlLowerCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if call.block().is_some() || ctx.ir.sql.database.is_none() { return None; }
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    if name == "hash_password" && kw.is_empty() && pos.len() == 1 {
        if !ctx.ir.sql.models.iter().any(|m| m.password.is_some()) { return None; }
        let value = lower_expr(ctx, &pos[0], env)?;
        let arg = coerce_to_scalar(&value, ScalarType::String);
        return Some(Expr {
            code: format!("match crate::model_methods::hash_password(&({arg})) {{ Ok(v) => v, Err(e) => return {ERR_500} }}"),
            ty: VarType::Scalar(ScalarType::String),
            is_str_lit: false,
        });
    }
    for model in ctx.ir.sql.models.iter().filter(|m| m.password.is_some()) {
        let auth = format!("authenticate_{}_by", to_snake(&model.rust_name()));
        if name != auth { continue; }
        let lookup = kw.iter().find(|(k, _)| k.as_str() != "password")?.1;
        let pass = kw.get("password")?;
        let lookup = lower_expr(ctx, lookup, env)?;
        let pass = lower_expr(ctx, pass, env)?;
        ctx.uses_db = true;
        return Some(Expr {
            code: format!(
                "match crate::model_methods::{auth}(&db, &({}), &({})).await {{ Ok(v) => v, Err(e) => return {ERR_500} }}",
                coerce_to_scalar(&lookup, ScalarType::String), coerce_to_scalar(&pass, ScalarType::String)
            ),
            ty: VarType::OptModelRow { model: model.name.clone(), assoc: None },
            is_str_lit: false,
        });
    }
    let (fn_name, method, model) = resolve_method_call(ctx.ir, call, name)?;
    let types = method_param_types(ctx.ir, model, method);
    let mut args = Vec::new();
    for (i, ty) in types.iter().enumerate() {
        let param = &method.params[i];
        let node = kw.get(param).or_else(|| pos.get(i))?;
        let value = lower_expr(ctx, node, env)?;
        args.push(coerce_to_scalar(&value, *ty));
    }
    ctx.uses_db = true;
    let tail = if args.is_empty() { String::new() } else { format!(", {}", args.join(", ")) };
    Some(Expr {
        code: format!("match crate::model_methods::{fn_name}(&db{tail}).await {{ Ok(v) => v, Err(e) => return {ERR_500} }}"),
        ty: method_return_type(ctx.ir, model, method),
        is_str_lit: false,
    })
}

fn resolve_method_call<'a>(
    ir: &'a AxumIr, call: &ruby_prism::CallNode<'_>, name: &str,
) -> Option<(String, &'a ModelMethodSpec, &'a ModelSpec)> {
    if let Some(recv) = call.receiver() {
        let cname = constant_path_name(&recv)?;
        let model = find_model(&ir.sql, &cname)?;
        let method = model.methods.iter().find(|m| m.is_class && m.name == name)?;
        return Some((method_fn_name(model, method), method, model));
    }
    let mut found = None;
    for model in &ir.sql.models {
        for method in model.methods.iter().filter(|m| !m.is_class && m.name == name) {
            if found.is_some() { return None; }
            found = Some((method_fn_name(model, method), method, model));
        }
    }
    found
}

pub(crate) fn emit_model_methods_rs(ir: &AxumIr) -> String {
    let mut out = String::from("//! Generated model behaviour: secure passwords, model defs, and lifecycle callbacks.\n\n");
    let mut has_password = false;
    for model in &ir.sql.models {
        if model.password.is_some() {
            has_password = true;
            emit_authenticate(model, &ir.sql, &mut out);
        }
    }
    if has_password {
        out.push_str("#[allow(dead_code)]\npub fn hash_password(password: &str) -> Result<String, String> {\n    crate::rails_crypto::bcrypt_hash_sync(password)\n}\n\n");
    }
    for model in &ir.sql.models {
        for method in &model.methods {
            if !method.is_class && model.custom_validations.iter().any(|cv| cv.method == method.name) { continue; }
            if crate::emit::model_callbacks::should_skip_callback_def(ir, model, method) { continue; }
            emit_model_method(ir, model, method, &mut out);
        }
    }
    crate::emit::model_r2b::emit_r2b_model_methods(ir, &mut out);
    crate::emit::model_callbacks::emit_all_callbacks_and_tracked_persistence(ir, &mut out);
    out
}
