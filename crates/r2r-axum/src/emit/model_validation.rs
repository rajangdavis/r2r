//! Codegen lowering for Rails 8.1 model validations, `ValidationErrors`, and HTTP 422 JSON responses.

use crate::emit::body_http;
use crate::emit::body_sql_expr::{coerce_to_scalar, lower_expr, Expr, SqlLowerCtx, VarType};
use crate::emit::body_sql_web::lower_string_expr;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::{model_primary_key, model_table, SqlAdapter, SqlIr};
use std::collections::BTreeMap;

fn parse_validation_context(node: &ruby_prism::Node<'_>) -> Option<&'static str> {
    match prism_util::as_symbol_or_string(node)?.as_str() {
        "create" => Some("crate::db::ValidationContext::Create"),
        "update" => Some("crate::db::ValidationContext::Update"),
        "any" => Some("crate::db::ValidationContext::Any"),
        _ => None,
    }
}

fn model_has_uniqueness(sql: &SqlIr, model_name: &str) -> bool {
    let mut cur = Some(model_name);
    for _ in 0..16 {
        let Some(name) = cur else { break };
        let Some(m) = sql.models.iter().find(|m| m.name == name) else { break };
        if r2r_record::model_validation::collect_model_validation_items(sql, m).0.iter().any(|r| r.uniqueness.is_some()) {
            return true;
        }
        cur = m.inherits_from.as_deref();
    }
    false
}

fn lower_opt_exclude_id(
    ctx: &mut SqlLowerCtx<'_>,
    args: &[ruby_prism::Node<'_>],
    pk_ty: ScalarType,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    if args.is_empty() {
        return Some("None".to_string());
    }
    if args.len() != 1 {
        return None;
    }
    if args[0].as_nil_node().is_some() {
        return Some("None".to_string());
    }
    let id_expr = lower_expr(ctx, &args[0], env)?;
    if id_expr.ty == VarType::Nil {
        return Some("None".to_string());
    }
    match (pk_ty, &id_expr.ty) {
        (ScalarType::String, VarType::OptScalar(ScalarType::String)) => {
            Some(format!("({}).as_deref()", id_expr.code))
        }
        (ScalarType::String, VarType::Scalar(ScalarType::String)) if id_expr.is_str_lit => {
            Some(format!("Some({})", id_expr.code))
        }
        (ScalarType::String, VarType::Scalar(ScalarType::String)) => {
            Some(format!("Some(({}).as_str())", id_expr.code))
        }
        (ScalarType::String, VarType::OptScalar(_)) => None,
        (ScalarType::String, _) => Some(format!("Some(({}).to_string().as_str())", id_expr.code)),
        (ScalarType::I32, VarType::OptScalar(ScalarType::I32)) => Some(id_expr.code),
        (ScalarType::I32, VarType::OptScalar(ScalarType::I64)) => {
            Some(format!("({}).map(|v| v as i32)", id_expr.code))
        }
        (ScalarType::I64, VarType::OptScalar(ScalarType::I64)) => Some(id_expr.code),
        (ScalarType::I64, VarType::OptScalar(ScalarType::I32)) => {
            Some(format!("({}).map(|v| v as i64)", id_expr.code))
        }
        (_, VarType::Scalar(_) | VarType::U64) => {
            Some(format!("Some({})", coerce_to_scalar(&id_expr, pk_ty)))
        }
        _ => None,
    }
}

/// Lower validation and `ValidationErrors` method calls on models and error bags.
pub(crate) fn try_lower_validation_call(
    ctx: &mut SqlLowerCtx<'_>,
    recv: &Expr,
    op: &str,
    args: &[ruby_prism::Node<'_>],
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    match &recv.ty {
        VarType::ModelRow { model, assoc: None } | VarType::TrackedModelRow { model } => {
            let rcode = if matches!(recv.ty, VarType::TrackedModelRow { .. }) {
                format!("({}).record", recv.code)
            } else {
                recv.code.clone()
            };
            match op {
            "valid?" => {
                let code = if args.is_empty() {
                    format!("({rcode}).is_valid()")
                } else if args.len() == 1 {
                    let vc = parse_validation_context(&args[0])?;
                    format!("({rcode}).validate_for({vc}).is_ok()")
                } else {
                    return None;
                };
                Some(Expr { code, ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false })
            }
            "invalid?" => {
                let code = if args.is_empty() {
                    format!("({rcode}).is_invalid()")
                } else if args.len() == 1 {
                    let vc = parse_validation_context(&args[0])?;
                    format!("({rcode}).validate_for({vc}).is_err()")
                } else {
                    return None;
                };
                Some(Expr { code, ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false })
            }
            "errors" => {
                let code = if args.is_empty() {
                    format!("({rcode}).validate_errors()")
                } else if args.len() == 1 {
                    let vc = parse_validation_context(&args[0])?;
                    format!("({rcode}).validate_for({vc}).err().unwrap_or_default()")
                } else {
                    return None;
                };
                Some(Expr { code, ty: VarType::ValidationErrors, is_str_lit: false })
            }
            "unique?" | "uniqueness_errors" => {
                if args.len() > 1 || !model_has_uniqueness(&ctx.ir.sql, model) {
                    return None;
                }
                let adapter = ctx.ir.sql.database.as_ref()?.adapter;
                let m = ctx.ir.sql.models.iter().find(|m| m.name == *model)?;
                let (_, pk_ty) = model_table(m, ctx.ir.sql.schema.as_ref())
                    .map(model_primary_key)
                    .unwrap_or(("id", ScalarType::I64));
                let opt_id = lower_opt_exclude_id(ctx, args, pk_ty, env)?;
                ctx.uses_db = true;
                let res_call = match adapter {
                    SqlAdapter::Sqlite if ctx.in_tx => {
                        format!("({rcode}).validate_uniqueness(__tx, {opt_id})")
                    }
                    SqlAdapter::Sqlite => {
                        format!("({rcode}).validate_uniqueness_pool(&db, {opt_id})")
                    }
                    SqlAdapter::Mysql | SqlAdapter::Postgres if ctx.in_tx => {
                        format!("({rcode}).validate_uniqueness_on_tx(&mut *__tx, {opt_id}).await")
                    }
                    SqlAdapter::Mysql | SqlAdapter::Postgres => {
                        format!("({rcode}).validate_uniqueness(&db.pool, {opt_id}).await")
                    }
                };
                if op == "unique?" {
                    Some(Expr {
                        code: format!("{res_call}.is_ok()"),
                        ty: VarType::Scalar(ScalarType::Bool),
                        is_str_lit: false,
                    })
                } else {
                    Some(Expr {
                        code: format!("{res_call}.err().unwrap_or_default()"),
                        ty: VarType::ValidationErrors,
                        is_str_lit: false,
                    })
                }
            }
            _ => None,
        }
        },
        VarType::ValidationErrors if args.is_empty() => match op {
            "empty?" => Some(Expr {
                code: format!("({}).is_empty()", recv.code),
                ty: VarType::Scalar(ScalarType::Bool),
                is_str_lit: false,
            }),
            "any?" => Some(Expr {
                code: format!("!({}).is_empty()", recv.code),
                ty: VarType::Scalar(ScalarType::Bool),
                is_str_lit: false,
            }),
            "count" | "size" | "length" => Some(Expr {
                code: format!("(({}).len() as i64)", recv.code),
                ty: VarType::Scalar(ScalarType::I64),
                is_str_lit: false,
            }),
            "full_messages" => Some(Expr {
                code: format!("({}).full_messages()", recv.code),
                ty: VarType::ListScalar(ScalarType::String),
                is_str_lit: false,
            }),
            "to_json" => Some(Expr {
                code: format!("({}).to_json()", recv.code),
                ty: VarType::Scalar(ScalarType::String),
                is_str_lit: false,
            }),
            "to_s" => Some(Expr {
                code: format!("({}).to_string()", recv.code),
                ty: VarType::Scalar(ScalarType::String),
                is_str_lit: false,
            }),
            _ => None,
        },
        _ => None,
    }
}

/// Convert a `ValidationErrors` value into a `serde_json::Value` matching `to_json()`.
pub(crate) fn validation_errors_json_value(code: &str) -> String {
    format!("serde_json::from_str::<serde_json::Value>(&({code}).to_json()).unwrap_or(serde_json::Value::Null)")
}

fn is_potential_validation_errors(node: &ruby_prism::Node<'_>, env: &BTreeMap<String, VarType>) -> bool {
    if let Some(p) = node.as_parentheses_node() {
        return p.body().and_then(|b| b.as_statements_node()).is_some_and(|s| {
            s.body().len() == 1 && is_potential_validation_errors(&s.body().iter().next().unwrap(), env)
        });
    }
    if let Some(lv) = node.as_local_variable_read_node() {
        return std::str::from_utf8(lv.name().as_slice()).ok().is_some_and(|n| env.get(n) == Some(&VarType::ValidationErrors));
    }
    if let Some(iv) = node.as_instance_variable_read_node() {
        return std::str::from_utf8(iv.name().as_slice()).ok().is_some_and(|n| env.get(n) == Some(&VarType::ValidationErrors));
    }
    if let Some(c) = node.as_call_node() {
        return std::str::from_utf8(c.name().as_slice()).ok().is_some_and(|n| matches!(n, "errors" | "uniqueness_errors"));
    }
    if let Some(ifn) = node.as_if_node() {
        let t_ok = ifn.statements().is_some_and(|s| s.body().iter().any(|x| is_potential_validation_errors(&x, env)));
        let e_ok = ifn.subsequent().and_then(|s| s.as_else_node()).and_then(|e| e.statements()).is_some_and(|s| s.body().iter().any(|x| is_potential_validation_errors(&x, env)));
        return t_ok || e_ok;
    }
    false
}

/// Lower `render json: <ValidationErrors>, status: ...` using `to_json()` with `application/json`.
pub(crate) fn try_lower_validation_json_render(
    ctx: &mut SqlLowerCtx<'_>,
    json_node: &ruby_prism::Node<'_>,
    status_expr: &str,
    content_type: Option<&ruby_prism::Node<'_>>,
    headers: Option<&ruby_prism::Node<'_>>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    if !is_potential_validation_errors(json_node, env) {
        return None;
    }
    let expr = lower_expr(ctx, json_node, env)?;
    if expr.ty != VarType::ValidationErrors {
        return None;
    }
    let ct = match content_type {
        Some(ct_n) => lower_string_expr(ctx, ct_n, env)?,
        None => "\"application/json\"".to_string(),
    };
    let resp = format!(
        "(axum::http::StatusCode::from_u16({status_expr}).unwrap_or(axum::http::StatusCode::UNPROCESSABLE_ENTITY), [(axum::http::header::CONTENT_TYPE, {ct})], ({}).to_json()).into_response()",
        expr.code
    );
    match headers {
        Some(h) => body_http::lower_response_headers_wrap(&resp, h, &mut |n| lower_string_expr(ctx, n, env)),
        None => Some(resp),
    }
}
