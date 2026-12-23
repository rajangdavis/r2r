use crate::emit::body::{extract_params_subscript, rust_str, safe_local_ident, split_call_args};
use crate::emit::body_http;
use crate::emit::body_sql_web::lower_string_expr;
use crate::ir::{AxumIr, ParamSource, ParamsSpec, RouteSpec};
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::{QueryReturn, SqlAdapter};
use std::collections::{BTreeMap, BTreeSet};
pub(crate) use r2r_core::body::{extract_nil_check, unwrap_parens};
pub(crate) use r2r_core::emit_util::strip_outer_parens;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VarType {
    Scalar(ScalarType),
    OptScalar(ScalarType),
    ListScalar(ScalarType),
    U64,
    Unit,
    Record(String),
    OptRecord(String),
    ListRecord(String),
    ModelRow { model: String, assoc: Option<String> },
    OptModelRow { model: String, assoc: Option<String> },
    ListModelRow { model: String, assoc: Option<String> },
    PageModelRow { model: String, assoc: Option<String> }, TrackedModelRow { model: String }, ListPreloadRow { model: String, fn_name: String, path: Vec<String> }, PreloadRow { model: String, fn_name: String, path: Vec<String> },
    GroupRow, JsonValue, Nil, Map, Bytes, BindingRecord { binding: String, record: String }, Opaque(String), Secret(r2r_core::types::SecretKind), OptSecret(r2r_core::types::SecretKind), Upload, SokuryuUpload, StoredUpload, Flash, UtcNow, ValidationErrors,
}

impl VarType {
    pub(crate) fn from_query_return(ret: &QueryReturn) -> Self {
        match ret {
            QueryReturn::Scalar(s) => Self::Scalar(*s),
            QueryReturn::OptionalScalar(s) => Self::OptScalar(*s),
            QueryReturn::Record(r) => Self::Record(r.clone()),
            QueryReturn::OptionalRecord(r) => Self::OptRecord(r.clone()),
            QueryReturn::ListRecord(r) => Self::ListRecord(r.clone()),
        }
    }

    pub(crate) fn unwrap_optional(&self) -> Option<Self> {
        match self {
            Self::OptRecord(r) => Some(Self::Record(r.clone())),
            Self::OptScalar(s) => Some(Self::Scalar(*s)),
            Self::OptSecret(k) => Some(Self::Secret(*k)),
            Self::OptModelRow { model, assoc } => {
                Some(Self::ModelRow { model: model.clone(), assoc: assoc.clone() })
            }
            _ => None,
        }
    }
}

pub(crate) struct Expr {
    pub(crate) code: String,
    pub(crate) ty: VarType,
    pub(crate) is_str_lit: bool,
}

pub(crate) struct SqlLowerCtx<'a> {
    pub(crate) ir: &'a AxumIr,
    pub(crate) route: Option<&'a RouteSpec>,
    pub(crate) pspec: Option<&'a ParamsSpec>,
    pub(crate) path_params: Vec<String>,
    pub(crate) uses_db: bool,
    pub(crate) used_path_params: BTreeSet<String>,
    pub(crate) uses_query_params: bool,
    pub(crate) uses_form_params: bool,
    pub(crate) uses_json_params: bool,
    pub(crate) uses_headers: bool,
    pub(crate) uses_session: bool,
    pub(crate) session_dirty: bool,
    pub(crate) uses_flash: bool,
    pub(crate) uses_bag: bool,
    pub(crate) in_tx: bool,
    pub(crate) in_role_value_block: bool,
    pub(crate) in_model_method: bool,
}

fn to_pascal(s: &str) -> String {
    s.split('_')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                None => String::new(),
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
            }
        })
        .collect()
}

fn single_stmt_from<'a>(stmts: Option<ruby_prism::StatementsNode<'a>>) -> Option<ruby_prism::Node<'a>> {
    let mut it = stmts?.body().iter();
    let first = it.next()?;
    it.next().is_none().then_some(first)
}

pub(crate) fn lower_json_expr(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    let unwrapped = unwrap_parens(node);
    let node = unwrapped.as_ref().unwrap_or(node);
    if node.as_nil_node().is_some() {
        return Some("serde_json::Value::Null".to_string());
    }
    if let Some(hash) = node.as_hash_node() {
        return lower_json_hash(ctx, hash.elements().iter(), env);
    }
    if let Some(kh) = node.as_keyword_hash_node() {
        return lower_json_hash(ctx, kh.elements().iter(), env);
    }
    if let Some(arr) = node.as_array_node() {
        let mut elems = Vec::new();
        for elem in arr.elements().iter() {
            elems.push(lower_json_expr(ctx, &elem, env)?);
        }
        return Some(format!("serde_json::json!([{}])", elems.join(", ")));
    }
    if let Some(if_node) = node.as_if_node() {
        let cond = lower_expr(ctx, &if_node.predicate(), env)?;
        let then_node = single_stmt_from(if_node.statements())?;
        let else_node = single_stmt_from(if_node.subsequent()?.as_else_node()?.statements())?;
        let then_val = lower_json_expr(ctx, &then_node, env)?;
        let else_val = lower_json_expr(ctx, &else_node, env)?;
        return Some(format!("(if {} {{ {then_val} }} else {{ {else_val} }})", strip_outer_parens(&cond.code)));
    }
    if let Some(call) = node.as_call_node() {
        if let Some(mapped) = try_lower_map_call(ctx, &call, env) {
            return Some(format!("serde_json::json!({mapped})"));
        }
    }
    let expr = lower_expr(ctx, node, env)?;
    if expr.ty == VarType::JsonValue {
        Some(expr.code)
    } else if expr.ty == VarType::Nil {
        Some("serde_json::Value::Null".to_string())
    } else if expr.ty == VarType::ValidationErrors { Some(crate::emit::model_validation::validation_errors_json_value(&expr.code))
    } else if matches!(expr.ty, VarType::TrackedModelRow { .. }) { Some(format!("serde_json::json!(&({}).record)", expr.code))
    } else if matches!(expr.ty, VarType::Secret(_) | VarType::OptSecret(_)) { None
    } else { Some(format!("serde_json::json!({})", expr.code)) }
}

fn lower_json_hash<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    elements: impl Iterator<Item = ruby_prism::Node<'a>>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    let mut pairs = Vec::new();
    for elem in elements {
        let assoc = elem.as_assoc_node()?;
        let key = prism_util::as_symbol_or_string(&assoc.key())?;
        let val = lower_json_expr(ctx, &assoc.value(), env)?;
        pairs.push(format!("{}: {val}", rust_str(&key)));
    }
    Some(format!("serde_json::json!({{ {} }})", pairs.join(", ")))
}

fn try_lower_map_call(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    if call.name().as_slice() != b"map" || call.arguments().is_some() {
        return None;
    }
    let recv = lower_expr(ctx, &call.receiver()?, env)?;
    let item_ty = match recv.ty {
        VarType::ListRecord(rec_name) => VarType::Record(rec_name),
        VarType::ListModelRow { model, assoc } => VarType::ModelRow { model, assoc },
        VarType::ListPreloadRow { model, fn_name, path } => VarType::PreloadRow { model, fn_name, path },
        VarType::ListScalar(sc) => VarType::Scalar(sc),
        _ => return None,
    };
    let block = call.block()?.as_block_node()?;
    let bparams = block.parameters()?.as_block_parameters_node()?.parameters()?;
    let mut reqs = bparams.requireds().iter();
    let param_node = reqs.next()?.as_required_parameter_node()?;
    if reqs.next().is_some() {
        return None;
    }
    let param_name = std::str::from_utf8(param_node.name().as_slice()).ok()?.to_string();
    let param_ident = safe_local_ident(&param_name);
    let stmts: Vec<_> = block.body()?.as_statements_node()?.body().iter().collect();
    let mut inner_env = env.clone();
    inner_env.insert(param_name, item_ty);
    let body_json = crate::emit::body_sql_web::lower_map_block_body(ctx, &stmts, &mut inner_env)?;
    Some(format!(
        "{}.iter().map(|{param_ident}| {body_json}).collect::<Vec<_>>()",
        recv.code
    ))
}

pub(crate) fn lower_expr(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    let unwrapped = unwrap_parens(node);
    let node = unwrapped.as_ref().unwrap_or(node);
    if let Some(n) = prism_util::as_i64(node) {
        return Some(Expr { code: format!("{n}_i64"), ty: VarType::Scalar(ScalarType::I64), is_str_lit: false });
    }
    if let Some(fl) = node.as_float_node() {
        return Some(Expr { code: format!("{:?}_f64", fl.value()), ty: VarType::Scalar(ScalarType::F64), is_str_lit: false });
    }
    if let Some(b) = prism_util::as_bool(node) {
        return Some(Expr { code: b.to_string(), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
    }
    if node.as_nil_node().is_some() {
        return Some(Expr { code: "serde_json::Value::Null".to_string(), ty: VarType::Nil, is_str_lit: false });
    }
    if let Some(s) = prism_util::as_string(node).or_else(|| prism_util::as_symbol(node)) {
        return Some(Expr { code: rust_str(&s), ty: VarType::Scalar(ScalarType::String), is_str_lit: true });
    }
    if let Some(interp) = node.as_interpolated_string_node() { return lower_interp_string(ctx, &interp, env); }
    if let Some(lvar) = node.as_local_variable_read_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?;
        return Some(Expr { code: safe_local_ident(name), ty: env.get(name)?.clone(), is_str_lit: false });
    }
    if let Some(ivar) = node.as_instance_variable_read_node() {
        let raw = std::str::from_utf8(ivar.name().as_slice()).ok()?;
        let bare = raw.strip_prefix('@').unwrap_or(raw);
        return Some(Expr { code: format!("__ivar_{}", safe_local_ident(bare)), ty: env.get(raw)?.clone(), is_str_lit: false });
    }
    if let Some(if_node) = node.as_if_node() {
        return crate::emit::body_sql_stmts::try_lower_if_value_expr(ctx, &if_node, env)
            .or_else(|| crate::emit::body_sql_web::try_lower_if_expr(ctx, &if_node, env));
    }
    if let Some(or_node) = node.as_or_node() {
        if let Some(r) = crate::emit::body_sql_rails::try_lower_or_expr(ctx, &or_node, env) { return Some(r); }
        let lhs = lower_expr(ctx, &or_node.left(), env)?;
        let rhs = lower_expr(ctx, &or_node.right(), env)?;
        if let VarType::OptScalar(sc) = lhs.ty {
            let code = if sc == ScalarType::String {
                let rhs_owned = coerce_to_scalar(&rhs, ScalarType::String);
                format!("{}.clone().unwrap_or_else(|| {rhs_owned})", lhs.code)
            } else {
                format!("{}.unwrap_or({})", lhs.code, coerce_to_scalar(&rhs, sc))
            };
            return Some(Expr { code, ty: VarType::Scalar(sc), is_str_lit: false });
        }
        return Some(Expr {
            code: format!("({} || {})", lhs.code, rhs.code),
            ty: VarType::Scalar(ScalarType::Bool),
            is_str_lit: false,
        });
    }
    if let Some(and_node) = node.as_and_node() {
        let lhs = lower_expr(ctx, &and_node.left(), env)?;
        let rhs = lower_expr(ctx, &and_node.right(), env)?;
        return Some(Expr {
            code: format!("({} && {})", lhs.code, rhs.code),
            ty: VarType::Scalar(ScalarType::Bool),
            is_str_lit: false,
        });
    }
    if let Some(arr) = node.as_array_node() {
        if let Some(sa) = crate::emit::body_sql_rails::try_lower_string_array(ctx, &arr, env) { return Some(sa); }
        let (mut items, mut model_name) = (Vec::new(), None::<String>);
        for elem in arr.elements().iter() {
            let e = lower_expr(ctx, &elem, env)?;
            let VarType::ModelRow { model, assoc: None } = e.ty else { return None; };
            if model_name.as_ref().is_some_and(|p| p != &model) { return None; }
            model_name = Some(model);
            items.push(e.code);
        }
        return model_name.map(|model| Expr { code: format!("vec![{}]", items.join(", ")), ty: VarType::ListModelRow { model, assoc: None }, is_str_lit: false });
    }
    if let Some(call) = node.as_call_node() {
        if let Ok(Some(lit)) = r2r_core::parse_duration_node(node) {
            if let Some(secs) = lit.secs_exact() {
                return Some(Expr {
                    code: format!("{secs}_i64"),
                    ty: VarType::Scalar(ScalarType::I64),
                    is_str_lit: false,
                });
            }
        }
        return lower_call_expr(ctx, &call, env);
    }
    None
}

fn lower_interp_string(
    ctx: &mut SqlLowerCtx<'_>,
    interp: &ruby_prism::InterpolatedStringNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    let mut fmt = String::new();
    let mut args = Vec::new();
    for part in interp.parts().iter() {
        if let Some(s) = part.as_string_node() {
            let text = std::str::from_utf8(s.unescaped()).ok()?;
            for ch in text.chars() {
                match ch {
                    '{' => fmt.push_str("{{"),
                    '}' => fmt.push_str("}}"),
                    other => fmt.push(other),
                }
            }
        } else if let Some(emb) = part.as_embedded_statements_node() {
            let inner = single_stmt_from(emb.statements())?;
            let expr = lower_expr(ctx, &inner, env)?;
            if expr.ty == VarType::Unit { continue; }
            fmt.push_str("{}");
            args.push(expr.code);
        } else {
            return None;
        }
    }
    let code = if args.is_empty() {
        format!("{}.to_string()", rust_str(&fmt))
    } else {
        format!("format!({}, {})", rust_str(&fmt), args.join(", "))
    };
    Some(Expr { code, ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
}

fn lower_call_expr(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if let Some(field) = extract_params_subscript(&call.as_node()) {
        return lower_params_read(ctx, &field);
    }
    if let Some((bag, key)) = crate::emit::body_sql_web::bag_subscript(&call.as_node()) {
        ctx.uses_headers = true;
        if bag == "session" {
            ctx.uses_session = true;
            return Some(Expr {
                code: format!("__session.get({}).map(str::to_string)", rust_str(&key)),
                ty: VarType::OptScalar(ScalarType::String),
                is_str_lit: false,
            });
        }
        ctx.uses_flash = true;
        ctx.uses_bag = true;
        return Some(Expr {
            code: format!("__flash.take({})", rust_str(&key)),
            ty: VarType::OptScalar(ScalarType::String),
            is_str_lit: false,
        });
    }
    if let Some(bind_expr) = crate::emit::body_bindings::try_lower_binding_call(ctx, call, env) { return Some(bind_expr); }
    if let Some(db_expr) = try_lower_db_call(ctx, call, env) { return Some(db_expr); }
    if let Some(tx_expr) = crate::emit::body_role::try_lower_role_expr(ctx, call, env)
        .or_else(|| crate::emit::body_sql_stmts::try_lower_rails_tx_expr(ctx, call, env))
        .or_else(|| crate::emit::body_tx::try_lower_tx_expr(ctx, call, env)) { return Some(tx_expr); }
    if let Some(model_expr) = crate::emit::body_model::try_lower_model_expr(ctx, call, env).or_else(|| crate::emit::body_model_r2::try_lower_r2_call(ctx, call, env)).or_else(|| crate::emit::model_r2b::try_lower_r2b_call(ctx, call, env)) { return Some(model_expr); }
    if let Some(inlined) = crate::emit::body_sql_stmts::try_lower_inlined_model_method(ctx, call, env) { return Some(inlined); }
    let prev_rh = crate::emit::body_sql_ext::set_in_route_handler(false);
    let beh_opt = crate::emit::model_behavior::try_lower_behavior_call(ctx, call, env);
    crate::emit::body_sql_ext::set_in_route_handler(prev_rh);
    if let Some(mut behavior) = beh_opt {
        if crate::emit::body_sql_ext::with_route_meta(|m| m.in_rescue_unique) { behavior.code = behavior.code.replace("Err(e) => return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({ \"error\": e }))).into_response()", "Err(e) => return Err(e)"); }
        return Some(behavior);
    }
    if let Some(mapped) = try_lower_map_call(ctx, call, env) { return Some(Expr { code: mapped, ty: VarType::JsonValue, is_str_lit: false }); }
    if let Some(sec) = crate::emit::secret_rt::try_lower_sql_secret_call(ctx, call, env) { return Some(sec); }
    if let Some(rails) = crate::emit::body_sql_rails::try_lower_rails_call(ctx, call, env) { return Some(rails); }
    if call.receiver().is_none() {
        let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
        if cname == "render_to_string" {
            let code = body_http::lower_render_to_string_call(ctx.ir, call, &mut |n| lower_string_expr(ctx, n, env))?;
            return Some(Expr { code, ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
        }
        if cname == "crc32" {
            let code = body_http::lower_http_builtin_i64(call, &mut |n| lower_string_expr(ctx, n, env))?;
            return Some(Expr { code, ty: VarType::Scalar(ScalarType::I64), is_str_lit: false });
        }
        if let Some((code, nh)) = body_http::lower_http_builtin_str(call, ctx.ir.cp5c.trust_forwarded_for, &mut |n| lower_string_expr(ctx, n, env)) {
            ctx.uses_headers |= nh;
            return Some(Expr { code, ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
        }
        if let Some((code, nh)) = body_http::lower_http_builtin_bool(call, &mut |n| lower_string_expr(ctx, n, env)) {
            ctx.uses_headers |= nh;
            return Some(Expr { code, ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
        }
        if cname == "turbo_frame_request?" && call.arguments().is_none() {
            ctx.uses_headers = true;
            return Some(Expr { code: "headers.contains_key(\"turbo-frame\")".to_string(), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
        }
        if cname == "turbo_stream_request?" && call.arguments().is_none() {
            ctx.uses_headers = true;
            return Some(Expr { code: "(crate::web_runtime::detect_request_format(\"\", &headers) == \"turbo_stream\")".to_string(), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
        }
        if let Some(h) = crate::emit::helpers::try_lower_helper_call(ctx, call, env) {
            return Some(h);
        }
    }
    let recv_node = call.receiver()?;
    let op = std::str::from_utf8(call.name().as_slice()).ok()?;
    let recv = lower_expr(ctx, &recv_node, env)?;
    if matches!(op, "replace" | "gsub") {
        let recv_str = if recv.is_str_lit { format!("({}).to_string()", recv.code) } else { format!("({}).to_string()", recv.code) };
        let code = body_http::lower_string_replace_call(&recv_str, call, &mut |n| lower_string_expr(ctx, n, env))?;
        return Some(Expr { code, ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
    }

    if call.block().is_none() {
        let vargs: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if let Some(ve) = crate::emit::model_validation::try_lower_validation_call(ctx, &recv, op, &vargs, env) { return Some(ve); }
        if let Some(de) = crate::emit::body_model_dirty::try_lower_dirty_expr(ctx, &recv, &recv_node, op, call, env) { return Some(de); }
    }
    if let Some(sm) = crate::emit::secret_rt::try_lower_sql_secret_method(&recv, op, call) { return Some(sm); }
    if call.arguments().is_none() {
        if let Some(bm) = crate::emit::body_bindings::try_lower_binding_member(ctx, &recv, op) { return Some(bm); }
        if let Some(nav) = crate::emit::body_sql_web::try_lower_list_or_safe_nav(ctx, &recv, op, call.is_safe_navigation()) { return Some(nav); }
        match op {
            "-@" => return Some(Expr { code: format!("(-({}))", recv.code), ty: recv.ty, is_str_lit: false }),
            "!" => return Some(Expr { code: format!("(!({}))", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            "nil?" => {
                if matches!(recv.ty, VarType::OptRecord(_) | VarType::OptScalar(_) | VarType::OptModelRow { .. }) {
                    return Some(Expr { code: format!("{}.is_none()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
                }
                return None;
            }
            "to_s" => {
                if matches!(recv.ty, VarType::OptScalar(ScalarType::String)) {
                    return Some(Expr { code: format!("({}).clone().unwrap_or_default()", recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
                }
                return Some(Expr { code: format!("({}).to_string()", recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
            }
            "length" | "size" | "count" if matches!(recv.ty, VarType::ListRecord(_) | VarType::ListModelRow { .. } | VarType::ListPreloadRow { .. } | VarType::ListScalar(_) | VarType::GroupRow) => {
                return Some(Expr { code: format!("({}.len() as i64)", recv.code), ty: VarType::Scalar(ScalarType::I64), is_str_lit: false });
            }
            "empty?" if matches!(recv.ty, VarType::ListRecord(_) | VarType::ListModelRow { .. } | VarType::ListPreloadRow { .. } | VarType::ListScalar(_) | VarType::GroupRow) => {
                return Some(Expr { code: format!("{}.is_empty()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
            }
            field_name => {
                if let Some(rec_member) = crate::emit::helpers::try_lower_record_member(ctx, &recv, field_name) {
                    return Some(rec_member);
                }
                return crate::emit::body_model_r2::try_lower_model_or_preload_member(ctx, &recv, field_name);
            }
        }
    }

    let args: Vec<ruby_prism::Node<'_>> = call.arguments()?.arguments().iter().collect();
    if args.len() != 1 {
        return None;
    }
    if op == "is_a?" {
        if let Some(name) = crate::reader::model_ext::constant_arg_name(&args[0]) {
            let target = crate::reader::model_ext::sti_type_name(&ctx.ir.sql, &name).unwrap_or(name);
            if let VarType::ModelRow { assoc: None, .. } = &recv.ty {
                return Some(Expr { code: format!("{}.is_a({})", recv.code, rust_str(&target)), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
            }
            if let VarType::OptModelRow { assoc: None, .. } = &recv.ty {
                return Some(Expr { code: format!("{}.as_ref().map(|r| r.is_a({})).unwrap_or(false)", recv.code, rust_str(&target)), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
            }
        }
    }
    let rhs = lower_expr(ctx, &args[0], env)?;
    match op {
        "+" | "-" | "*" | "/" | "%" => {
            let ty = match (&recv.ty, &rhs.ty) {
                (VarType::Scalar(ScalarType::F64), _) | (_, VarType::Scalar(ScalarType::F64)) => VarType::Scalar(ScalarType::F64),
                (VarType::Scalar(ScalarType::I32), VarType::Scalar(ScalarType::I32)) => VarType::Scalar(ScalarType::I32),
                _ => VarType::Scalar(ScalarType::I64),
            };
            Some(Expr { code: format!("({} {op} {})", recv.code, rhs.code), ty, is_str_lit: false })
        }
        "<" | "<=" | ">" | ">=" | "==" | "!=" => Some(crate::emit::body_sql_rails::lower_cmp_op(&recv, op, &rhs)),
        _ => None,
    }
}

fn lower_params_read(ctx: &mut SqlLowerCtx<'_>, field: &str) -> Option<Expr> {
    if let Some(ext) = crate::emit::body_sql_stmts::try_lower_params_read_ext(ctx, field) { return Some(ext); }
    if let Some(ps) = ctx.pspec {
        if let Some(f) = ps.fields.iter().find(|f| f.name == field) {
            let ty = if f.optional { VarType::OptScalar(f.ty) } else { VarType::Scalar(f.ty) };
            let code = match f.source {
                ParamSource::Path => { ctx.used_path_params.insert(field.to_string()); format!("path_{field}") }
                ParamSource::Query => { ctx.uses_query_params = true; format!("query_params.{field}") }
                ParamSource::Form => { ctx.uses_form_params = true; format!("form_params.{field}") }
                ParamSource::Json => { ctx.uses_json_params = true; format!("json_params.{field}") }
                ParamSource::Header => { ctx.uses_headers = true; format!("header_{field}") }
                ParamSource::Multipart => return None,
            };
            return Some(Expr { code, ty, is_str_lit: false });
        }
    }
    if ctx.path_params.iter().any(|p| p == field) {
        ctx.used_path_params.insert(field.to_string());
        let ty = crate::emit::body_sql_ext::effective_path_param_type(ctx, field);
        return Some(Expr { code: format!("path_{field}"), ty: VarType::Scalar(ty), is_str_lit: false });
    }
    None
}

pub(crate) fn try_lower_db_call(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    let recv = call.receiver()?.as_call_node()?;
    if recv.receiver().is_some() || recv.name().as_slice() != b"db" || recv.arguments().is_some() {
        return None;
    }
    if ctx.ir.sql.database.is_none() || call.block().is_some() {
        return None;
    }
    let fn_name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    if !pos.is_empty() {
        return None;
    }
    let (expected_args, ret_ty) = if let Some(q) = ctx.ir.sql.queries.iter().find(|q| q.name == fn_name) {
        (&q.args, VarType::from_query_return(&q.returns))
    } else if let Some(ex) = ctx.ir.sql.executes.iter().find(|e| e.name == fn_name) {
        (&ex.args, VarType::U64)
    } else {
        return None;
    };

    ctx.uses_db = true;
    let params_arg = if expected_args.is_empty() {
        if !kw.is_empty() {
            return None;
        }
        String::new()
    } else {
        if kw.len() != expected_args.len() {
            return None;
        }
        let mut field_inits = Vec::new();
        for arg in expected_args {
            let val_expr = lower_expr(ctx, kw.get(&arg.name)?, env)?;
            field_inits.push(format!("{}: {}", arg.name, coerce_to_scalar(&val_expr, arg.ty)));
        }
        let params_ty = format!("crate::db::{}Params", to_pascal(fn_name));
        format!(", &{params_ty} {{ {} }}", field_inits.join(", "))
    };
    let code = if ctx.in_tx {
        match ctx.ir.sql.database.as_ref()?.adapter {
            SqlAdapter::Sqlite => format!("crate::db::{fn_name}_on_conn(__tx{params_arg})?"),
            SqlAdapter::Mysql | SqlAdapter::Postgres => {
                format!("crate::db::{fn_name}_on_tx(&mut *__tx{params_arg}).await?")
            }
        }
    } else if ctx.in_model_method {
        format!("crate::db::{fn_name}(&db{params_arg}).await?")
    } else if ctx.in_role_value_block {
        format!(
            "match crate::db::{fn_name}(&db{params_arg}).await {{ Ok(v) => v, Err(e) => return Err((axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({{ \"error\": e }}))).into_response()) }}"
        )
    } else {
        format!(
            "match crate::db::{fn_name}(&db{params_arg}).await {{ Ok(v) => v, Err(e) => return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({{ \"error\": e }}))).into_response() }}"
        )
    };
    Some(Expr { code, ty: ret_ty, is_str_lit: false })
}

pub(crate) fn coerce_to_scalar(expr: &Expr, target: ScalarType) -> String {
    match target {
        ScalarType::String => match expr.ty {
            VarType::OptScalar(ScalarType::String) => format!("({}).clone().unwrap_or_default()", expr.code),
            VarType::OptScalar(_) => format!("({}).map(|v| v.to_string()).unwrap_or_default()", expr.code),
            VarType::Upload | VarType::SokuryuUpload => format!("({}).as_ref().map(|u| u.filename.clone()).unwrap_or_default()", expr.code),
            VarType::StoredUpload | VarType::Nil => "String::new()".to_string(),
            VarType::TrackedModelRow { .. } => format!("serde_json::to_string(&({}).record).unwrap_or_default()", expr.code),
            VarType::Record(_) | VarType::OptRecord(_) | VarType::ModelRow { .. } | VarType::ListRecord(_) => format!("serde_json::to_string(&({})).unwrap_or_default()", expr.code),
            _ => format!("({}).to_string()", expr.code),
        },
        ScalarType::I64 => match expr.ty {
            VarType::Scalar(ScalarType::I32) | VarType::U64 => format!("({}) as i64", expr.code),
            VarType::OptScalar(ScalarType::I64) => format!("({}).unwrap_or(0_i64)", expr.code),
            VarType::Nil => "0_i64".to_string(),
            VarType::Unit => format!("{{ let _ = ({}); 0_i64 }}", expr.code),
            _ => expr.code.clone(),
        },
        ScalarType::I32 => match expr.ty {
            VarType::Scalar(ScalarType::I64) | VarType::U64 => format!("({}) as i32", expr.code),
            VarType::OptScalar(ScalarType::I32) => format!("({}).unwrap_or(0_i32)", expr.code),
            VarType::Nil => "0_i32".to_string(),
            _ => expr.code.clone(),
        },
        ScalarType::F64 => match expr.ty {
            VarType::Scalar(ScalarType::I64 | ScalarType::I32) | VarType::U64 => format!("({}) as f64", expr.code),
            VarType::OptScalar(ScalarType::F64) => format!("({}).unwrap_or(0.0_f64)", expr.code),
            VarType::Nil => "0.0_f64".to_string(),
            _ => expr.code.clone(),
        },
        ScalarType::Bool => match expr.ty {
            VarType::OptScalar(ScalarType::Bool) => format!("({}).unwrap_or(false)", expr.code),
            VarType::Nil => "false".to_string(),
            _ => expr.code.clone(),
        },
    }
}
