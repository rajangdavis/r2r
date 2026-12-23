//! Wave R2b emission & lowering: fail-closed `encrypts` startup, `generates_token_for`, and `Model.authenticate_by`.

use crate::emit::body::{rust_str, safe_local_ident, split_call_args};
use crate::emit::body_model_dirty::method_slug;
use crate::emit::body_sql_expr::{coerce_to_scalar, lower_expr, strip_outer_parens, Expr, SqlLowerCtx, VarType};
use crate::emit::body_sql_ext::{not_found_response_expr, with_route_meta};
use crate::emit::body_sql_web::lower_string_expr;
use crate::ir::AxumIr;
use crate::reader::model::{find_model_query, to_pascal, to_snake};
use crate::reader::model_ext::{constant_path_name, find_model};
use crate::reader::model_collect::parse_authenticate_by_call;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::{model_primary_key, model_table, rust_field_ident, ModelQueryKind, SqlIr};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const ERR_500: &str = "(axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({ \"error\": e }))).into_response()";

/// Emit fail-closed `record_crypto::init_from_env_fail_closed()` in `main()` when any model declares `encrypts`.
pub(crate) fn emit_encrypts_startup(ir: &AxumIr, out: &mut String) {
    if !r2r_sql::model_r2b::sql_has_encrypts(&ir.sql) {
        return;
    }
    out.push_str("    if let Err(e) = db::record_crypto::init_from_env_fail_closed() {\n");
    out.push_str("        eprintln!(\"record encryption init failed: {e}\");\n");
    out.push_str("        std::process::exit(2);\n");
    out.push_str("    }\n");
}

struct AuthByTarget {
    model_name: String,
    col_slug: String,
    cols: Vec<(String, ScalarType)>,
    kind: ModelQueryKind,
}

struct AuthByCollector<'a> {
    sql: &'a SqlIr,
    seen: BTreeSet<(String, String)>,
    targets: Vec<AuthByTarget>,
}

impl<'pr> ruby_prism::Visit<'pr> for AuthByCollector<'_> {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if let Ok(Some(parsed)) = parse_authenticate_by_call(node, self.sql) {
            let col_slug = parsed.col_slug();
            if self.seen.insert((parsed.model_name.clone(), col_slug.clone())) {
                let kind = parsed.query_kind();
                let cols = parsed.cols.iter().map(|(c, ty, _)| (c.clone(), *ty)).collect();
                self.targets.push(AuthByTarget { model_name: parsed.model_name, col_slug, cols, kind });
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

fn collect_auth_by_targets(ir: &AxumIr) -> Vec<AuthByTarget> {
    let mut collector = AuthByCollector { sql: &ir.sql, seen: BTreeSet::new(), targets: Vec::new() };
    for body in ir.routes.iter().map(|r| r.body_source.as_str()).chain(ir.not_found.iter().map(|n| n.body_source.as_str())) {
        let trimmed = body.trim();
        if trimmed.is_empty() || !trimmed.contains("authenticate_by") {
            continue;
        }
        let wrapped = format!("__r2r_route {trimmed}");
        let parsed = ruby_prism::parse(wrapped.as_bytes());
        if parsed.errors().next().is_none() {
            ruby_prism::Visit::visit(&mut collector, &parsed.node());
        }
    }
    collector.targets
}

fn emit_token_secret_fn(ir: &AxumIr, out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub fn token_signing_secret() -> Result<Vec<u8>, String> {{");
    if let Some(s) = ir.settings.iter().find(|s| matches!(s.name.as_str(), "secret_key_base" | "secret_key")) {
        let env_lit = rust_str(&s.env);
        let _ = writeln!(out, "    if let Ok(v) = std::env::var({env_lit}) {{");
        let _ = writeln!(out, "        if !v.is_empty() {{ return Ok(v.into_bytes()); }}");
        let _ = writeln!(out, "    }}");
        if let Some(ref def) = s.default {
            if !def.is_empty() {
                let _ = writeln!(out, "    return Ok({}.as_bytes().to_vec());", rust_str(def));
                let _ = writeln!(out, "}}\n");
                return;
            }
        }
        let _ = writeln!(out, "    Err(\"missing SECRET_KEY_BASE for generates_token_for\".to_string())");
        let _ = writeln!(out, "}}\n");
        return;
    }
    if ir.needs_web_crypto() {
        let _ = writeln!(out, "    if let Some(raw) = crate::web_runtime::web_secret_bytes() {{");
        let _ = writeln!(out, "        if !raw.is_empty() {{ return Ok(raw.to_vec()); }}");
        let _ = writeln!(out, "    }}");
        let (env_k, def) = ir.resolved_secret_env();
        let _ = writeln!(out, "    if let Ok(v) = std::env::var({}) {{", rust_str(env_k));
        let _ = writeln!(out, "        if !v.is_empty() {{ return Ok(v.into_bytes()); }}");
        let _ = writeln!(out, "    }}");
        if let Some(d) = def {
            if !d.is_empty() {
                let _ = writeln!(out, "    return Ok({}.as_bytes().to_vec());", rust_str(d));
                let _ = writeln!(out, "}}\n");
                return;
            }
        }
    }
    let _ = writeln!(out, "    let val = std::env::var(\"SECRET_KEY_BASE\").or_else(|_| std::env::var(\"SOKURYU_SECRET_KEY_BASE\")).unwrap_or_default();");
    let _ = writeln!(out, "    if val.is_empty() {{");
    let _ = writeln!(out, "        return Err(\"missing SECRET_KEY_BASE for generates_token_for\".to_string());");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    Ok(val.into_bytes())");
    let _ = writeln!(out, "}}\n");
}

fn emit_model_token_methods(ir: &AxumIr, out: &mut String) {
    if !r2r_sql::model_r2b::sql_has_token_generators(&ir.sql) {
        return;
    }
    emit_token_secret_fn(ir, out);
    let find_kind = ModelQueryKind::Find { eager_load: None };
    for model in &ir.sql.models {
        if model.token_generators.is_empty() {
            continue;
        }
        let Some(find_spec) = find_model_query(&ir.sql, &model.name, &find_kind) else {
            continue;
        };
        let find_fn = &find_spec.fn_name;
        let params_ty = format!("{}Params", to_pascal(find_fn));
        let pk_ty = model_table(model, ir.sql.schema.as_ref())
            .map(|t| model_primary_key(t).1)
            .unwrap_or(ScalarType::I64);
        let id_expr = match pk_ty {
            ScalarType::I32 => "id as i32",
            _ => "id",
        };
        let msnake = to_snake(&model.rust_name());
        let mty = model.rust_name();
        for tg in &model.token_generators {
            let psuf = r2r_sql::model_r2b::token_purpose_fn_suffix(&tg.purpose);
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn generate_token_for_{msnake}_{psuf}(record: &crate::db::{mty}, secret: &[u8]) -> Result<String, String> {{");
            let _ = writeln!(out, "    record.generate_token_for_{psuf}(secret)");
            let _ = writeln!(out, "}}\n");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub async fn find_{msnake}_by_token_for_{psuf}(db: &std::sync::Arc<crate::db::DbHandle>, secret: &[u8], token: &str) -> Result<Option<crate::db::{mty}>, String> {{");
            let _ = writeln!(out, "    let Some((id, expected_st)) = crate::db::{mty}::verify_token_for_{psuf}(secret, token) else {{");
            let _ = writeln!(out, "        return Ok(None);");
            let _ = writeln!(out, "    }};");
            let _ = writeln!(out, "    let Some(rec) = crate::db::{find_fn}(db, &crate::db::{params_ty} {{ id: {id_expr} }}).await? else {{");
            let _ = writeln!(out, "        return Ok(None);");
            let _ = writeln!(out, "    }};");
            let _ = writeln!(out, "    if !rec.token_state_matches_{psuf}(&expected_st) {{");
            let _ = writeln!(out, "        return Ok(None);");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "    Ok(Some(rec))");
            let _ = writeln!(out, "}}\n");
        }
    }
}

fn emit_auth_by_methods(ir: &AxumIr, out: &mut String) {
    for t in collect_auth_by_targets(ir) {
        let Some(model) = ir.sql.models.iter().find(|m| m.name == t.model_name) else { continue; };
        let Some(ref pw) = model.password else { continue; };
        let Some(spec) = find_model_query(&ir.sql, &model.name, &t.kind) else { continue; };
        let qfn = &spec.fn_name;
        let params_ty = format!("{}Params", to_pascal(qfn));
        let msnake = to_snake(&model.rust_name());
        let mty = model.rust_name();
        let tbl = model_table(model, ir.sql.schema.as_ref());
        let digest = rust_field_ident(&pw.column);
        let digest_nullable = tbl.and_then(|tb| tb.columns.iter().find(|c| c.name == pw.column)).is_some_and(|c| c.nullable);
        let digest_arg = if digest_nullable { format!("user.{digest}.as_deref().unwrap_or(\"\")") } else { format!("&user.{digest}") };
        let mut sig_params = Vec::with_capacity(t.cols.len());
        let mut inits = Vec::with_capacity(t.cols.len());
        for (col, ty) in &t.cols {
            let pname = safe_local_ident(col);
            let has_norm = model.normalizes.iter().any(|n| n.columns.iter().any(|c| c == col));
            let slug = method_slug(col);
            if *ty == ScalarType::String {
                sig_params.push(format!("{pname}: &str"));
                let expr = if has_norm { format!("crate::db::{mty}::normalize_{slug}_str({pname})") } else { format!("{pname}.to_string()") };
                inits.push(format!("{col}: {expr}"));
            } else {
                sig_params.push(format!("{pname}: {}", ty.as_rust()));
                let nullable = tbl.and_then(|tb| tb.columns.iter().find(|c| c.name == *col)).is_some_and(|c| c.nullable);
                let expr = if has_norm && nullable {
                    format!("crate::db::{mty}::normalize_{slug}(Some({pname})).unwrap_or({pname})")
                } else if has_norm {
                    format!("crate::db::{mty}::normalize_{slug}({pname})")
                } else {
                    pname
                };
                inits.push(format!("{col}: {expr}"));
            }
        }
        let fn_name = format!("authenticate_{msnake}_by_{}", t.col_slug);
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "pub async fn {fn_name}(db: &std::sync::Arc<crate::db::DbHandle>, {}, password: &str) -> Result<Option<crate::db::{mty}>, String> {{", sig_params.join(", "));
        let _ = writeln!(out, "    let row = match crate::db::{qfn}(db, &crate::db::{params_ty} {{ {} }}).await {{", inits.join(", "));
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
}

/// Emit `generates_token_for` and `Model.authenticate_by` helpers into `src/model_methods.rs`.
pub(crate) fn emit_r2b_model_methods(ir: &AxumIr, out: &mut String) {
    emit_model_token_methods(ir, out);
    emit_auth_by_methods(ir, out);
}

fn lower_token_secret_expr(
    ctx: &mut SqlLowerCtx<'_>,
    secret_node: Option<&ruby_prism::Node<'_>>,
    env: &BTreeMap<String, VarType>,
    ret_err: &str,
) -> Option<String> {
    let Some(node) = secret_node else {
        return Some(format!("match crate::model_methods::token_signing_secret() {{ Ok(v) => v, Err(e) => {ret_err} }}"));
    };
    if let Some(sym) = prism_util::as_symbol(node) {
        if let Some(s) = ctx.ir.settings.iter().find(|x| x.name == sym) {
            let env_lit = rust_str(&s.env);
            let def_branch = match s.default.as_deref() {
                Some(d) if !d.is_empty() => format!("{}.as_bytes().to_vec()", rust_str(d)),
                _ => format!("{{ let e = format!(\"missing secret `{}`\"); {ret_err} }}", s.env),
            };
            return Some(format!("match std::env::var({env_lit}).ok().filter(|v| !v.is_empty()) {{ Some(v) => v.into_bytes(), None => {def_branch} }}"));
        }
    }
    let s = lower_string_expr(ctx, node, env)?;
    Some(format!("({s}).into_bytes()"))
}

/// Lower `record.generate_token_for`, `Model.find_by_token_for[!]`, and `Model.authenticate_by`.
pub(crate) fn try_lower_r2b_call(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if call.block().is_some() {
        return None;
    }
    let recv_node = call.receiver()?;
    let op = std::str::from_utf8(call.name().as_slice()).ok()?;
    let in_rescue = with_route_meta(|m| m.in_rescue_unique);
    let ret_err = if in_rescue { "return Err(e)".to_string() } else { format!("return {ERR_500}") };
    if op == "authenticate_by" {
        if ctx.ir.sql.database.is_none() { return None; }
        let parsed = parse_authenticate_by_call(call, &ctx.ir.sql).ok()??;
        let fn_name = format!("authenticate_{}_by_{}", to_snake(&parsed.mrust_name), parsed.col_slug());
        let model_name = parsed.model_name;
        let mut args = Vec::with_capacity(parsed.cols.len());
        for (_, ty, vnode) in &parsed.cols {
            let val = lower_expr(ctx, vnode, env)?;
            let coerced = coerce_to_scalar(&val, *ty);
            args.push(if *ty == ScalarType::String { format!("&({coerced})") } else { coerced });
        }
        let pw_val = lower_expr(ctx, &parsed.password, env)?;
        let pw_str = coerce_to_scalar(&pw_val, ScalarType::String);
        ctx.uses_db = true;
        return Some(Expr {
            code: format!("match crate::model_methods::{fn_name}(&db, {}, &({pw_str})).await {{ Ok(v) => v, Err(e) => {ret_err} }}", args.join(", ")),
            ty: VarType::OptModelRow { model: model_name, assoc: None },
            is_str_lit: false,
        });
    }
    if matches!(op, "find_by_token_for" | "find_by_token_for!") {
        if ctx.ir.sql.database.is_none() { return None; }
        let cname = constant_path_name(&recv_node)?;
        let model = find_model(&ctx.ir.sql, &cname)?;
        let (pos, kw) = split_call_args(call)?;
        if pos.len() != 2 || kw.iter().any(|(k, _)| k != "secret") { return None; }
        let purpose = prism_util::as_symbol_or_string(&pos[0])?;
        let tg = r2r_sql::model_token_generator(model, &purpose)?;
        let tok = lower_string_expr(ctx, &pos[1], env)?;
        let sec = lower_token_secret_expr(ctx, kw.get("secret"), env, &ret_err)?;
        ctx.uses_db = true;
        let msnake = to_snake(&model.rust_name());
        let psuf = r2r_sql::model_r2b::token_purpose_fn_suffix(&tg.purpose);
        let raw_call = format!("match crate::model_methods::find_{msnake}_by_token_for_{psuf}(&db, &({sec}), &({tok})).await {{ Ok(v) => v, Err(e) => {ret_err} }}");
        if op == "find_by_token_for!" {
            let nf = not_found_response_expr();
            let ret_nf = if in_rescue { format!("return Ok({nf})") } else { format!("return {nf}") };
            return Some(Expr {
                code: format!("match {raw_call} {{ Some(__v) => __v, None => {ret_nf} }}"),
                ty: VarType::ModelRow { model: model.name.clone(), assoc: None },
                is_str_lit: false,
            });
        }
        return Some(Expr { code: raw_call, ty: VarType::OptModelRow { model: model.name.clone(), assoc: None }, is_str_lit: false });
    }
    if op == "generate_token_for" {
        let (pos, kw) = split_call_args(call)?;
        if pos.len() != 1 || kw.iter().any(|(k, _)| k != "secret") { return None; }
        let purpose = prism_util::as_symbol_or_string(&pos[0])?;
        let recv = lower_expr(ctx, &recv_node, env)?;
        let recv_clean = strip_outer_parens(&recv.code);
        let (model_name, rec_ref) = match &recv.ty {
            VarType::ModelRow { model, .. } => (model.as_str(), format!("&({recv_clean})")),
            VarType::TrackedModelRow { model } => (model.as_str(), format!("&(({recv_clean}).record)")),
            _ => return None,
        };
        let model = ctx.ir.sql.models.iter().find(|m| m.name == model_name)?;
        let tg = r2r_sql::model_token_generator(model, &purpose)?;
        let sec = lower_token_secret_expr(ctx, kw.get("secret"), env, &ret_err)?;
        let msnake = to_snake(&model.rust_name());
        let psuf = r2r_sql::model_r2b::token_purpose_fn_suffix(&tg.purpose);
        return Some(Expr {
            code: format!("match crate::model_methods::generate_token_for_{msnake}_{psuf}({rec_ref}, &({sec})) {{ Ok(v) => v, Err(e) => {ret_err} }}"),
            ty: VarType::Scalar(ScalarType::String),
            is_str_lit: false,
        });
    }
    None
}
