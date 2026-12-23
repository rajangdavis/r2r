use crate::emit::body::split_call_args;
use crate::emit::body_sql_expr::{coerce_to_scalar, lower_expr, Expr, SqlLowerCtx, VarType};
use crate::ir::{AxumIr, RouteSpec};
use r2r_core::bindings::BindingTy;
use r2r_core::types::ScalarType;
use std::collections::BTreeMap;

/// True when `route` references any declared binding module name.
pub(crate) fn route_uses_bindings(ir: &AxumIr, route: &RouteSpec) -> bool {
    !ir.cp5c.bindings.is_empty()
        && ir
            .cp5c
            .bindings
            .iter()
            .any(|b| route.body_source.contains(&format!("{}.", b.module_name)))
}

fn binding_ty_to_var_type(binding_name: &str, ty: &BindingTy) -> VarType {
    match ty {
        BindingTy::String => VarType::Scalar(ScalarType::String),
        BindingTy::I64 => VarType::Scalar(ScalarType::I64),
        BindingTy::F64 => VarType::Scalar(ScalarType::F64),
        BindingTy::Bool => VarType::Scalar(ScalarType::Bool),
        BindingTy::Bytes => VarType::Bytes,
        BindingTy::StringList => VarType::ListScalar(ScalarType::String),
        BindingTy::List(inner) => match inner.as_ref() {
            BindingTy::String => VarType::ListScalar(ScalarType::String),
            BindingTy::I64 => VarType::ListScalar(ScalarType::I64),
            BindingTy::F64 => VarType::ListScalar(ScalarType::F64),
            BindingTy::Bool => VarType::ListScalar(ScalarType::Bool),
            _ => VarType::JsonValue,
        },
        BindingTy::Opt(inner) => match inner.as_ref() {
            BindingTy::String => VarType::OptScalar(ScalarType::String),
            BindingTy::I64 => VarType::OptScalar(ScalarType::I64),
            BindingTy::F64 => VarType::OptScalar(ScalarType::F64),
            BindingTy::Bool => VarType::OptScalar(ScalarType::Bool),
            _ => VarType::JsonValue,
        },
        BindingTy::Map(_) => VarType::Map,
        BindingTy::Result(inner) => binding_ty_to_var_type(binding_name, inner),
        BindingTy::Record(rec) => VarType::BindingRecord {
            binding: binding_name.to_string(),
            record: rec.clone(),
        },
        BindingTy::Opaque(name) => VarType::Opaque(name.clone()),
    }
}

fn coerce_binding_arg(expr: &Expr, target: &BindingTy) -> String {
    match target {
        BindingTy::String => {
            if expr.is_str_lit {
                expr.code.clone()
            } else {
                match expr.ty {
                    VarType::Scalar(ScalarType::String) => format!("&({})", expr.code),
                    _ => format!("&({})", coerce_to_scalar(expr, ScalarType::String)),
                }
            }
        }
        BindingTy::I64 => coerce_to_scalar(expr, ScalarType::I64),
        BindingTy::F64 => coerce_to_scalar(expr, ScalarType::F64),
        BindingTy::Bool => coerce_to_scalar(expr, ScalarType::Bool),
        BindingTy::Bytes => match expr.ty {
            VarType::Bytes => format!("({}).as_slice()", expr.code),
            VarType::Scalar(ScalarType::String) if expr.is_str_lit => format!("{}.as_bytes()", expr.code),
            VarType::Scalar(ScalarType::String) => format!("({}).as_bytes()", expr.code),
            _ => format!("({}).as_bytes()", coerce_to_scalar(expr, ScalarType::String)),
        },
        BindingTy::StringList | BindingTy::List(_) => format!("({}).as_slice()", expr.code),
        BindingTy::Opt(inner) => match inner.as_ref() {
            BindingTy::String => match expr.ty {
                VarType::OptScalar(ScalarType::String) => format!("({}).as_deref()", expr.code),
                VarType::Nil => "None".to_string(),
                _ if expr.is_str_lit => format!("Some({})", expr.code),
                VarType::Scalar(ScalarType::String) => format!("Some(({}).as_str())", expr.code),
                _ => format!("Some(&({}))", coerce_to_scalar(expr, ScalarType::String)),
            },
            _ => match expr.ty {
                VarType::OptScalar(_) => expr.code.clone(),
                VarType::Nil => "None".to_string(),
                _ => format!("Some({})", coerce_binding_arg(expr, inner)),
            },
        },
        BindingTy::Map(_) | BindingTy::Record(_) | BindingTy::Opaque(_) => format!("&({})", expr.code),
        BindingTy::Result(_) => expr.code.clone(),
    }
}

/// Lower `Module.method(arg0, ...)` calls against `ir.cp5c.bindings`.
pub(crate) fn try_lower_binding_call(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if ctx.ir.cp5c.bindings.is_empty() || call.block().is_some() {
        return None;
    }
    let recv = call.receiver()?.as_constant_read_node()?;
    let mod_name = std::str::from_utf8(recv.name().as_slice()).ok()?;
    let spec = ctx.ir.cp5c.bindings.iter().find(|b| b.module_name == mod_name)?;
    let mname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let bfn = spec.find_fn(mname)?;
    let (pos, kw) = split_call_args(call)?;
    if !kw.is_empty() || pos.len() != bfn.params.len() {
        return None;
    }
    let mut lowered_args = Vec::with_capacity(bfn.params.len());
    for (arg_node, param) in pos.iter().zip(bfn.params.iter()) {
        let arg_expr = lower_expr(ctx, arg_node, env)?;
        lowered_args.push(coerce_binding_arg(&arg_expr, &param.ty));
    }
    let fn_name = spec.wrapper_name(&bfn.name);
    let mut raw_call = format!("crate::bindings::{fn_name}({})", lowered_args.join(", "));
    if bfn.is_async {
        raw_call.push_str(".await");
    }
    let code = if bfn.fallible {
        if ctx.in_tx || ctx.in_model_method {
            format!("{raw_call}?")
        } else if ctx.in_role_value_block {
            format!(
                "match {raw_call} {{ Ok(v) => v, Err(e) => return Err((axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({{ \"error\": e }}))).into_response()) }}"
            )
        } else {
            format!(
                "match {raw_call} {{ Ok(v) => v, Err(e) => return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({{ \"error\": e }}))).into_response() }}"
            )
        }
    } else {
        raw_call
    };
    let ty = bfn
        .returns
        .as_ref()
        .map_or(VarType::Unit, |r| binding_ty_to_var_type(&spec.name, r));
    Some(Expr { code, ty, is_str_lit: false })
}

/// Lower 0-arg member reads on `BindingRecord` and `Bytes` / `String.bytes` values.
pub(crate) fn try_lower_binding_member(
    ctx: &SqlLowerCtx<'_>,
    recv: &Expr,
    field_name: &str,
) -> Option<Expr> {
    match &recv.ty {
        VarType::BindingRecord { binding, record } => {
            let spec = ctx.ir.cp5c.bindings.iter().find(|b| b.name == *binding)?;
            let rec = spec.find_record(record)?;
            let field = rec.fields.iter().find(|f| f.name == field_name)?;
            Some(Expr {
                code: format!("{}.{}", recv.code, field.name),
                ty: binding_ty_to_var_type(binding, &field.ty),
                is_str_lit: false,
            })
        }
        VarType::Bytes => match field_name {
            "length" | "size" | "bytesize" => Some(Expr {
                code: format!("({}.len() as i64)", recv.code),
                ty: VarType::Scalar(ScalarType::I64),
                is_str_lit: false,
            }),
            "empty?" => Some(Expr {
                code: format!("{}.is_empty()", recv.code),
                ty: VarType::Scalar(ScalarType::Bool),
                is_str_lit: false,
            }),
            "to_s" | "to_utf8" => Some(Expr {
                code: format!("String::from_utf8_lossy(&{}).into_owned()", recv.code),
                ty: VarType::Scalar(ScalarType::String),
                is_str_lit: false,
            }),
            _ => None,
        },
        VarType::Scalar(ScalarType::String) if matches!(field_name, "bytes" | "as_bytes") => Some(Expr {
            code: format!("({}).as_bytes().to_vec()", recv.code),
            ty: VarType::Bytes,
            is_str_lit: false,
        }),
        _ => None,
    }
}
