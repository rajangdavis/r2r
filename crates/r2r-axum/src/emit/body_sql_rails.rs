//! CP6b unified SQL+Web expression lowering: bare SQL queries/executes + bang unwrap,
//! real `current` readers, Rails/Web/CP5c/ActiveStorage/Crypto/Upload builtins, and string/list ops.

use crate::emit::body::{rust_str, safe_local_ident, split_call_args};
use crate::emit::body_sql_expr::{coerce_to_scalar, lower_expr, lower_json_expr, strip_outer_parens, Expr, SqlLowerCtx, VarType};
use crate::emit::body_sql_ext::{not_found_response_expr, with_route_meta};
use crate::emit::body_sql_web::{lower_cond_expr, lower_string_expr};
use r2r_core::prism_util;
use r2r_core::type_defs::methods::method_rust_ident;
use r2r_core::types::{ScalarType, Type};
use r2r_sql::{rust_field_ident, SqlAdapter};
use std::collections::BTreeMap;

const ERR_500: &str = "(axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({ \"error\": e }))).into_response()";

fn to_pascal(s: &str) -> String { s.split('_').filter(|p| !p.is_empty()).map(|p| { let mut c = p.chars(); match c.next() { None => String::new(), Some(f) => f.to_ascii_uppercase().to_string() + c.as_str() } }).collect() }
fn normalize_cookie_format(raw: &str) -> &'static str { match raw.to_ascii_lowercase().as_str() { "rails7" | "rails" => "rails7", _ => "hmac" } }
pub(crate) fn lower_i64_val(ctx: &mut SqlLowerCtx<'_>, node: &ruby_prism::Node<'_>, env: &BTreeMap<String, VarType>) -> Option<String> {
    let e = lower_expr(ctx, node, env)?;
    Some(match e.ty {
        VarType::Scalar(ScalarType::I64) => e.code,
        VarType::Scalar(ScalarType::I32) | VarType::U64 => format!("({}) as i64", e.code),
        VarType::OptScalar(ScalarType::I64) => format!("({}).unwrap_or(0_i64)", e.code),
        VarType::Scalar(ScalarType::String) => format!("({}).trim().parse::<i64>().unwrap_or(0_i64)", e.code),
        VarType::OptScalar(ScalarType::String) => format!("({}).as_deref().and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(0_i64)", e.code),
        _ => return None,
    })
}
pub(crate) fn lower_secret_bytes(ctx: &mut SqlLowerCtx<'_>, node: Option<&ruby_prism::Node<'_>>, env: &BTreeMap<String, VarType>) -> Option<String> {
    if let Some(n) = node {
        if let Some(sym) = prism_util::as_symbol(n) {
            if let Some(s) = ctx.ir.settings.iter().find(|x| x.name == sym) {
                let def = match s.default.as_deref() { Some(d) => format!("Some({})", rust_str(d)), None => "None".to_string() };
                return Some(format!("crate::rails_crypto::setting_secret_bytes({}, {def})", rust_str(&s.env)));
            }
        }
        return Some(format!("({}).into_bytes()", lower_string_expr(ctx, n, env)?));
    }
    let (env_k, def) = ctx.ir.resolved_secret_env();
    let def_code = match def { Some(d) => format!("Some({})", rust_str(d)), None => "None".to_string() };
    Some(format!("crate::rails_crypto::setting_secret_bytes({}, {def_code})", rust_str(env_k)))
}

fn expect_spec_optional(kw: &BTreeMap<String, ruby_prism::Node<'_>>) -> Option<String> {
    let mut parents = Vec::new();
    for (parent, node) in kw {
        let elems: Vec<_> = node.as_array_node()?.elements().iter().collect();
        let mut leaves = Vec::new();
        for elem in elems {
            if let Some(sym) = prism_util::as_symbol(&elem).or_else(|| prism_util::as_string(&elem)) {
                leaves.push(format!("({}, false)", rust_str(&sym)));
                continue;
            }
            let pairs: Vec<ruby_prism::Node<'_>> = if let Some(h) = elem.as_hash_node() { h.elements().iter().collect() }
            else if let Some(kh) = elem.as_keyword_hash_node() { kh.elements().iter().collect() } else { return None; };
            for pair in pairs {
                let assoc = pair.as_assoc_node()?;
                let leaf = prism_util::as_symbol_or_string(&assoc.key())?;
                leaves.push(format!("({}, false)", rust_str(&leaf)));
            }
        }
        parents.push(format!("({}, &[{}])", rust_str(parent), leaves.join(", ")));
    }
    Some(format!("&[{}]", parents.join(", ")))
}

fn lower_locale_t_call(ctx: &mut SqlLowerCtx<'_>, key_node: &ruby_prism::Node<'_>, kw: &BTreeMap<String, ruby_prism::Node<'_>>, env: &BTreeMap<String, VarType>) -> Option<Expr> {
    crate::emit::i18n::lower_sql_t_call(ctx, key_node, kw, env)
}

fn translate_ruby_regex(raw: &str) -> String {
    raw.replace("\\A", "^").replace("\\z", "$").replace("\\Z", "$")
}

fn is_upload_expect_key(ctx: &SqlLowerCtx<'_>, k: &str) -> bool {
    ctx.ir.sql.models.iter().any(|m| m.attachments.iter().any(|a| a.name == k))
}

/// Lower a bare SQL query or execute call (with optional trailing `!` bang unwrap).
pub(crate) fn try_lower_bare_sql_call(ctx: &mut SqlLowerCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>) -> Option<Expr> {
    if call.receiver().is_some() || call.block().is_some() || ctx.ir.sql.database.is_none() { return None; }
    let raw_name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (fn_name, is_bang) = match raw_name.strip_suffix('!') { Some(b) => (b, true), None => (raw_name, false) };
    let (expected_args, ret_ty) = if let Some(q) = ctx.ir.sql.queries.iter().find(|q| q.name == fn_name) {
        (&q.args, VarType::from_query_return(&q.returns))
    } else if !is_bang {
        let ex = ctx.ir.sql.executes.iter().find(|e| e.name == fn_name)?;
        (&ex.args, VarType::U64)
    } else { return None; };
    let (pos, kw) = split_call_args(call)?;
    ctx.uses_db = true;
    let params_arg = if expected_args.is_empty() {
        if !kw.is_empty() || !pos.is_empty() { return None; }
        String::new()
    } else {
        let mut field_inits = Vec::new();
        for (i, arg) in expected_args.iter().enumerate() {
            let val_node = kw.get(&arg.name).or_else(|| pos.get(i))?;
            let val_expr = lower_expr(ctx, val_node, env)?;
            let coerced = if arg.ty == ScalarType::I64 && val_expr.ty == VarType::Scalar(ScalarType::String) {
                coerce_enum_str_to_i64(ctx, &val_expr.code)
            } else {
                coerce_to_scalar(&val_expr, arg.ty)
            };
            field_inits.push(format!("{}: {coerced}", arg.name));
        }
        let params_ty = format!("crate::db::{}Params", to_pascal(fn_name));
        format!(", &{params_ty} {{ {} }}", field_inits.join(", "))
    };
    let (in_rescue, in_route) = with_route_meta(|m| (m.in_rescue_unique, m.in_route_handler));
    let raw_call = if ctx.in_tx {
        match ctx.ir.sql.database.as_ref()?.adapter {
            SqlAdapter::Sqlite => format!("crate::db::{fn_name}_on_conn(__tx{params_arg})?"),
            SqlAdapter::Mysql | SqlAdapter::Postgres => format!("crate::db::{fn_name}_on_tx(&mut *__tx{params_arg}).await?"),
        }
    } else if !in_route {
        format!("crate::db::{fn_name}(&db{params_arg}).await?")
    } else if in_rescue {
        format!("match crate::db::{fn_name}(&db{params_arg}).await {{ Ok(v) => v, Err(e) => return Err(e) }}")
    } else {
        format!("match crate::db::{fn_name}(&db{params_arg}).await {{ Ok(v) => v, Err(e) => return {ERR_500} }}")
    };
    if is_bang {
        let inner_ty = ret_ty.unwrap_optional().unwrap_or(ret_ty);
        let nf = not_found_response_expr();
        let ret_nf = if in_rescue { format!("return Ok({nf})") } else { format!("return {nf}") };
        let code = format!("match {raw_call} {{ Some(__v) => __v, None => {ret_nf} }}");
        return Some(Expr { code, ty: inner_ty, is_str_lit: false });
    }
    Some(Expr { code: raw_call, ty: ret_ty, is_str_lit: false })
}

/// Lower `current_user`, `current_flags`, or `current(:name)` into `__cur_<name>`.
fn try_lower_current_reader(ctx: &SqlLowerCtx<'_>, cname: &str, pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>) -> Option<Expr> {
    if !kw.is_empty() { return None; }
    let spec = if cname == "current" && pos.len() == 1 {
        let sym = prism_util::as_symbol_or_string(&pos[0])?;
        ctx.ir.cp5c.currents.iter().find(|c| c.name == sym)?
    } else if pos.is_empty() {
        ctx.ir.cp5c.currents.iter().find(|c| c.reader == cname)?
    } else { return None; };
    let ty = match spec.returns.as_deref().map(|r| r.trim_end_matches('?')) {
        Some(r) if ctx.ir.sql.records.iter().any(|rec| rec.name == r) => VarType::OptRecord(r.to_string()),
        Some("i64") => VarType::OptScalar(ScalarType::I64),
        Some("bool") => VarType::OptScalar(ScalarType::Bool),
        _ => VarType::OptScalar(ScalarType::String),
    };
    Some(Expr { code: format!("__cur_{}.clone()", spec.name), ty, is_str_lit: false })
}

/// Lower receiverless CP6b/Rails/Web/ActiveStorage/Crypto builtin call expressions.
pub(crate) fn try_lower_rails_call(ctx: &mut SqlLowerCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>) -> Option<Expr> {
    if call.receiver().is_none() && call.block().is_none() && call.name().as_slice() == b"render_to_string" {
        if let Some((_, kw)) = split_call_args(call) {
            let from_val = match kw.get("from") {
                Some(fn_) => Some(format!("serde_json::to_value(&({})).unwrap_or(serde_json::Value::Null)", lower_expr(ctx, fn_, env)?.code)),
                None => None,
            };
            if let Some(code) = crate::emit::body_http::lower_render_to_string_with_from(ctx.ir, call, from_val, &mut |n| {
                let e = lower_expr(ctx, n, env)?;
                Some(match e.ty {
                    VarType::Flash => "String::new()".to_string(),
                    VarType::Scalar(ScalarType::Bool) => format!("if ({}) {{ \"true\".to_string() }} else {{ \"false\".to_string() }}", e.code),
                    VarType::Scalar(ScalarType::String) => format!("({}).to_string()", e.code),
                    VarType::OptScalar(ScalarType::String) => format!("({}).clone().unwrap_or_default()", e.code),
                    VarType::OptScalar(_) => format!("({}).map(|v| v.to_string()).unwrap_or_default()", e.code),
                    VarType::Scalar(_) | VarType::U64 => format!("({}).to_string()", e.code),
                    VarType::Nil => "String::new()".to_string(),
                    _ => return None,
                })
            }) {
                return Some(Expr { code, ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
            }
        }
    }
    if let Some(cp) = crate::emit::cp5c_body::try_lower_sql_call(ctx, call, env) {
        return Some(cp);
    }
    if call.receiver().is_some() {
        return try_lower_rails_recv_call(ctx, call, env);
    }
    if call.block().is_some() { return None; }
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    if let Some(cur) = try_lower_current_reader(ctx, cname, &pos, &kw) { return Some(cur); }
    match cname {
        "cookie" if pos.len() == 1 => {
            ctx.uses_headers = true;
            let name = prism_util::as_symbol_or_string(&pos[0])?;
            let signed = kw.get("signed").and_then(prism_util::as_bool).unwrap_or(true);
            let code = if let Some(fmt) = kw.get("format").and_then(prism_util::as_symbol_or_string) {
                format!("crate::web_runtime::read_cookie_with_format(&headers, {}, {signed}, {})", rust_str(&name), rust_str(normalize_cookie_format(&fmt)))
            } else {
                format!("crate::web_runtime::read_cookie(&headers, {}, {signed})", rust_str(&name))
            };
            return Some(Expr { code, ty: VarType::OptScalar(ScalarType::String), is_str_lit: false });
        }
        "encrypted_cookie" if pos.len() == 1 => {
            ctx.uses_headers = true;
            let name = prism_util::as_symbol_or_string(&pos[0])?;
            return Some(Expr { code: format!("crate::web_runtime::read_encrypted_cookie(&headers, {})", rust_str(&name)), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false });
        }
        "take_flash" if pos.is_empty() && kw.is_empty() => {
            ctx.uses_headers = true; ctx.uses_bag = true;
            let notices: Vec<String> = ctx.ir.cp5c.notice_map.iter().map(|(k, v)| format!("({}, {})", rust_str(k), rust_str(v))).collect();
            let alerts: Vec<String> = ctx.ir.cp5c.alert_map.iter().map(|(k, v)| format!("({}, {})", rust_str(k), rust_str(v))).collect();
            return Some(Expr { code: format!("crate::web_runtime::r2r_flash_take(&headers, &mut __web_bag, &[{}], &[{}])", notices.join(", "), alerts.join(", ")), ty: VarType::Flash, is_str_lit: false });
        }
        "take_flash" if pos.len() == 1 && kw.is_empty() => {
            ctx.uses_headers = true; ctx.uses_flash = true; ctx.uses_bag = true;
            let k = prism_util::as_symbol_or_string(&pos[0])?;
            return Some(Expr { code: format!("__flash.take({})", rust_str(&k)), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false });
        }
        "no_flash" if pos.is_empty() && kw.is_empty() => {
            return Some(Expr { code: "crate::web_runtime::R2rFlashMessage::empty()".to_string(), ty: VarType::Flash, is_str_lit: false });
        }
        "flash_now" => {
            let (k, v) = kw.iter().next()?;
            if kw.len() != 1 || (k != "notice" && k != "alert") { return None; }
            let msg = lower_string_expr(ctx, v, env)?;
            let is_alert = k == "alert";
            return Some(Expr { code: format!("crate::web_runtime::R2rFlashMessage::now({is_alert}, {msg})"), ty: VarType::Flash, is_str_lit: false });
        }
        "request_path" if pos.is_empty() && kw.is_empty() => return Some(Expr { code: "uri.path().to_string()".to_string(), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "request_referrer" if pos.is_empty() && kw.is_empty() => { ctx.uses_headers = true; return Some(Expr { code: "headers.get(axum::http::header::REFERER).and_then(|v| v.to_str().ok()).map(str::to_string).unwrap_or_default()".to_string(), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }); }
        "request_body" if pos.is_empty() && kw.is_empty() => return Some(Expr { code: "String::from_utf8_lossy(&__raw_body).into_owned()".to_string(), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "request_format" if pos.is_empty() && kw.is_empty() => { ctx.uses_headers = true; return Some(Expr { code: "__req_format.to_string()".to_string(), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }); }
        "request_upload" if pos.len() == 1 && kw.is_empty() => {
            ctx.uses_headers = true;
            let f = prism_util::as_symbol_or_string(&pos[0])?;
            return Some(Expr { code: format!("__multipart.as_ref().and_then(|m| m.files.get({}).cloned())", rust_str(&f)), ty: VarType::Upload, is_str_lit: false });
        }
        "urlsafe_decode64" if pos.len() == 1 && kw.is_empty() => return Some(Expr { code: format!("crate::web_runtime::r2r_urlsafe_decode64(&({}))", lower_string_expr(ctx, &pos[0], env)?), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "qr_code_svg" if pos.len() == 1 && kw.is_empty() => return Some(Expr { code: format!("crate::web_runtime::r2r_qr_code_svg(&({}))", lower_string_expr(ctx, &pos[0], env)?), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "random_token" if pos.is_empty() && kw.is_empty() => return Some(Expr { code: "crate::web_runtime::r2r_random_token()".to_string(), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "random_code" if pos.len() == 1 => {
            let len = lower_i64_val(ctx, &pos[0], env)?;
            let grp = match kw.get("group") { Some(g) => lower_i64_val(ctx, g, env)?, None => "0_i64".to_string() };
            return Some(Expr { code: format!("crate::web_runtime::r2r_random_code(({len}).max(1) as usize, ({grp}).max(0) as usize)"), ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
        }
        "random_uuid" if pos.is_empty() && kw.is_empty() => return Some(Expr { code: "crate::web_runtime::r2r_random_uuid()".to_string(), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "utc_now" if pos.is_empty() && kw.is_empty() => return Some(Expr { code: "crate::web_runtime::R2rUtcNow::now()".to_string(), ty: VarType::UtcNow, is_str_lit: false }),
        "utc_ago" if pos.len() == 1 && kw.is_empty() => return Some(Expr { code: format!("crate::web_runtime::r2r_utc_ago({})", lower_i64_val(ctx, &pos[0], env)?), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "url_encode" if pos.len() == 1 && kw.is_empty() => return Some(Expr { code: format!("crate::web_runtime::r2r_url_encode(&({}))", lower_string_expr(ctx, &pos[0], env)?), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "h" | "html_escape" if pos.len() == 1 && kw.is_empty() => return Some(Expr { code: format!("crate::web_runtime::r2r_html_escape(&({}))", lower_string_expr(ctx, &pos[0], env)?), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
        "rate_limited?" if pos.len() == 1 => {
            let k = lower_string_expr(ctx, &pos[0], env)?;
            let to = kw.get("to").and_then(prism_util::as_i64)?.max(1) as u64;
            let within = kw.get("within").and_then(prism_util::as_i64)?.max(1) as u64;
            ctx.uses_headers = true;
            return Some(Expr { code: format!("crate::cp5c_rt::rate_limited(&headers, &({k}), {to}, {within})"), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
        }
        "webhook_post" if pos.len() == 2 => return Some(Expr { code: format!("crate::cp5c_rt::webhook_post(&({}), &({})).await", lower_string_expr(ctx, &pos[0], env)?, lower_string_expr(ctx, &pos[1], env)?), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "web_push" if pos.len() == 7 => {
            let mut args = Vec::new();
            for n in &pos { args.push(format!("&({})", lower_string_expr(ctx, n, env)?)); }
            return Some(Expr { code: format!("crate::cp5c_rt::web_push_send({}).await", args.join(", ")), ty: VarType::Scalar(ScalarType::I64), is_str_lit: false });
        }
        "t" if pos.len() == 1 => {
            if let Some(res) = lower_locale_t_call(ctx, &pos[0], &kw, env) { return Some(res); }
        }
        "l" if pos.len() == 1 => {
            if let Some(res) = crate::emit::i18n::lower_sql_l_call(ctx, &pos[0], &kw, env) { return Some(res); }
        }
        "expect_params" if !kw.is_empty() => {
            let spec = expect_spec_optional(&kw)?;
            let in_rescue = with_route_meta(|m| m.in_rescue_unique);
            let ret_err = if in_rescue { "return Ok(resp)" } else { "return resp" };
            return Some(Expr { code: format!("match crate::cp5c_rt::expect_params(&__form_fields, uri.query(), {spec}) {{ Ok(map) => map, Err(resp) => {ret_err} }}"), ty: VarType::Map, is_str_lit: false });
        }
        _ => {}
    }
    if let Some(rc) = crate::emit::body_sql_rt::lower_rails_crypto_and_as(ctx, cname, &pos, &kw, env) { return Some(rc); }
    try_lower_bare_sql_call(ctx, call, env)
}

fn try_lower_rails_recv_call(ctx: &mut SqlLowerCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>) -> Option<Expr> {
    let recv_node = call.receiver()?;
    let op = std::str::from_utf8(call.name().as_slice()).ok()?;
    if let Some(cnst) = recv_node.as_constant_read_node() {
        let cname = std::str::from_utf8(cnst.name().as_slice()).ok()?;
        if cname == "I18n" && op == "t" && call.block().is_none() {
            let (pos, kw) = split_call_args(call)?;
            if pos.len() == 1 { return lower_locale_t_call(ctx, &pos[0], &kw, env); }
        }
        if cname == "I18n" && op == "l" && call.block().is_none() {
            let (pos, kw) = split_call_args(call)?;
            if pos.len() == 1 { return crate::emit::i18n::lower_sql_l_call(ctx, &pos[0], &kw, env); }
        }
        if cname == "Bcrypt" && call.block().is_none() {
            let (pos, _) = split_call_args(call)?;
            if op == "hash" && pos.len() == 1 { return Some(Expr { code: format!("crate::rails_crypto::bcrypt_hash(&({})).await.unwrap_or_default()", lower_string_expr(ctx, &pos[0], env)?), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }); }
            if op == "verify" && pos.len() == 2 { return Some(Expr { code: format!("crate::rails_crypto::bcrypt_verify(&({}), &({})).await", lower_string_expr(ctx, &pos[0], env)?, lower_string_expr(ctx, &pos[1], env)?), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }); }
        }
        if op == "new" && call.block().is_none() && with_route_meta(|m| m.in_route_handler) {
            if let Some(rec) = ctx.ir.sql.records.iter().find(|r| r.name == cname) {
                let (_, kw) = split_call_args(call)?;
                let mut inits = Vec::new();
                for f in &rec.fields {
                    let fid = rust_field_ident(&f.name);
                    let vcode = if let Some(n) = kw.get(&f.name) {
                        let e = lower_expr(ctx, n, env)?;
                        if f.optional && !matches!(e.ty, VarType::OptScalar(_)) { format!("Some({})", coerce_to_scalar(&e, f.ty)) } else { coerce_to_scalar(&e, f.ty) }
                    } else { "Default::default()".to_string() };
                    inits.push(format!("{fid}: {vcode}"));
                }
                for lf in &rec.hydrated_fields { inits.push(format!("{}: Default::default()", rust_field_ident(&lf.name))); }
                return Some(Expr { code: format!("crate::db::{cname} {{ {} }}", inits.join(", ")), ty: VarType::Record(cname.to_string()), is_str_lit: false });
            }
        }
    }
    // Special-case `expect_params(parent: [...])[:key]` directly so upload keys resolve from __multipart
    if op == "[]" && call.block().is_none() {
        let args: Vec<_> = call.arguments()?.arguments().iter().collect();
        if args.len() == 1 {
            if let Some(k) = prism_util::as_symbol_or_string(&args[0]) {
                if let Some(rc) = recv_node.as_call_node() {
                    if rc.receiver().is_none() && rc.name().as_slice() == b"expect_params" {
                        let (_, rkw) = split_call_args(&rc)?;
                        if let Some((parent, _)) = rkw.iter().next() {
                            if is_upload_expect_key(ctx, &k) {
                                ctx.uses_headers = true;
                                let flat = format!("{parent}[{k}]");
                                return Some(Expr { code: format!("__multipart.as_ref().and_then(|m| m.files.get({}).or_else(|| m.files.get({})).cloned())", rust_str(&flat), rust_str(&k)), ty: VarType::Upload, is_str_lit: false });
                            }
                        }
                    }
                }
            }
        }
    }
    let recv = lower_expr(ctx, &recv_node, env)?;
    try_lower_typed_recv_method(ctx, &recv, call, op, env)
}

/// Lower receiver methods for Map, Upload, SokuryuUpload, StoredUpload, OptRecord, String, OptScalar, List, and numeric comparisons.
pub(crate) fn try_lower_typed_recv_method(ctx: &mut SqlLowerCtx<'_>, recv: &Expr, call: &ruby_prism::CallNode<'_>, op: &str, env: &BTreeMap<String, VarType>) -> Option<Expr> {
    if let Some(block) = call.block().and_then(|b| b.as_block_node()) {
        if op == "select" && call.arguments().is_none() {
            let item_ty = match &recv.ty {
                VarType::ListRecord(r) => VarType::Record(r.clone()),
                VarType::ListModelRow { model, assoc } => VarType::ModelRow { model: model.clone(), assoc: assoc.clone() },
                VarType::ListScalar(s) => VarType::Scalar(*s),
                _ => return None,
            };
            let bparams = block.parameters()?.as_block_parameters_node()?.parameters()?;
            let pnode = bparams.requireds().iter().next()?.as_required_parameter_node()?;
            let pname = std::str::from_utf8(pnode.name().as_slice()).ok()?.to_string();
            let pident = safe_local_ident(&pname);
            let stmt = block.body()?.as_statements_node()?.body().iter().next()?;
            let mut inner_env = env.clone();
            inner_env.insert(pname, item_ty);
            let cond = lower_cond_expr(ctx, &stmt, &inner_env)?;
            return Some(Expr { code: format!("{}.iter().filter(|{pident}| {}).cloned().collect::<Vec<_>>()", recv.code, cond.code), ty: recv.ty.clone(), is_str_lit: false });
        }
        return None;
    }
    let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
    match &recv.ty {
        VarType::Map if op == "[]" && args.len() == 1 => {
            let k = prism_util::as_symbol_or_string(&args[0])?;
            if is_upload_expect_key(ctx, &k) {
                ctx.uses_headers = true;
                let bracketed = format!("[{k}]");
                return Some(Expr { code: format!("__multipart.as_ref().and_then(|m| m.files.get({}).or_else(|| m.files.iter().find(|(fk, _)| fk.ends_with({})).map(|(_, v)| v)).cloned())", rust_str(&k), rust_str(&bracketed)), ty: VarType::Upload, is_str_lit: false });
            }
            return Some(Expr { code: format!("{}.get({}).cloned()", recv.code, rust_str(&k)), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false });
        }
        VarType::Upload => return lower_upload_method(ctx, recv, op, &args, env),
        VarType::SokuryuUpload => return lower_sokuryu_upload_method(ctx, recv, op, &args, env),
        VarType::UtcNow if args.is_empty() => return match op {
            "to_s" => Some(Expr { code: format!("{}.to_s()", recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
            "to_ms" => Some(Expr { code: format!("{}.to_ms()", recv.code), ty: VarType::Scalar(ScalarType::I64), is_str_lit: false }),
            "iso8601" => Some(Expr { code: format!("{}.iso8601()", recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
            _ => None,
        },
        VarType::StoredUpload if args.is_empty() => return crate::emit::body_sql_rt::lower_stored_upload_method(recv, op),
        VarType::Record(rec_name) if args.is_empty() && op.ends_with('?') => {
            if let Some(pred) = lower_record_enum_pred(ctx, recv, rec_name, op.trim_end_matches('?')) { return Some(pred); }
        }
        VarType::OptRecord(rec_name) if args.is_empty() && !call.is_safe_navigation() && op != "nil?" => {
            if let Some(e) = lower_opt_record_field(ctx, recv, rec_name, op) { return Some(e); }
        }
        _ => {}
    }
    // String / OptScalar / List methods
    if args.is_empty() {
        match (&recv.ty, op) {
            (VarType::Scalar(ScalarType::String), "strip") => return Some(Expr { code: format!("{}.trim().to_string()", recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
            (VarType::Scalar(ScalarType::String), "downcase") => return Some(Expr { code: format!("{}.to_lowercase()", recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
            (VarType::Scalar(ScalarType::String), "empty?") => return Some(Expr { code: format!("{}.is_empty()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::Scalar(ScalarType::String), "present?") => return Some(Expr { code: format!("!{}.trim().is_empty()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::Scalar(ScalarType::String), "blank?") => return Some(Expr { code: format!("{}.trim().is_empty()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::OptScalar(ScalarType::String), "blank?") => return Some(Expr { code: format!("{}.as_deref().unwrap_or(\"\").trim().is_empty()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::U64, "positive?") => return Some(Expr { code: format!("(({}) > 0)", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::U64, "zero?") => return Some(Expr { code: format!("(({}) == 0)", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::Scalar(ScalarType::I64 | ScalarType::I32), "positive?") => return Some(Expr { code: format!("(({}) > 0)", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::Scalar(ScalarType::I64 | ScalarType::I32), "zero?") => return Some(Expr { code: format!("(({}) == 0)", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::Scalar(ScalarType::String), "length" | "size") => return Some(Expr { code: format!("({}.chars().count() as i64)", recv.code), ty: VarType::Scalar(ScalarType::I64), is_str_lit: false }),
            (VarType::Scalar(ScalarType::String), "to_i") => return Some(Expr { code: format!("{}.trim().parse::<i64>().unwrap_or(0)", recv.code), ty: VarType::Scalar(ScalarType::I64), is_str_lit: false }),
            (VarType::Scalar(_), "nil?") => return Some(Expr { code: "false".to_string(), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::OptScalar(ScalarType::String), "strip") => return Some(Expr { code: format!("{}.as_deref().unwrap_or(\"\").trim().to_string()", recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
            (VarType::OptScalar(ScalarType::String), "empty?") => return Some(Expr { code: format!("{}.as_deref().unwrap_or(\"\").is_empty()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::OptScalar(ScalarType::String), "present?") => return Some(Expr { code: format!("!{}.as_deref().unwrap_or(\"\").trim().is_empty()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::OptScalar(ScalarType::String), "to_i") => return Some(Expr { code: format!("{}.as_deref().and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(0)", recv.code), ty: VarType::Scalar(ScalarType::I64), is_str_lit: false }),
            (VarType::OptScalar(_) | VarType::OptRecord(_) | VarType::OptModelRow { .. }, "present?") => return Some(Expr { code: format!("{}.is_some()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            (VarType::Record(_) | VarType::ModelRow { .. }, "nil?") => return Some(Expr { code: "false".to_string(), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
            _ => {}
        }
    }
    // 1-arg or 2-arg string / array ops
    if op == "is_a?" && args.len() == 1 {
        if let (VarType::Record(rec_name), Some(name)) = (&recv.ty, crate::reader::model_ext::constant_arg_name(&args[0])) {
            if ctx.ir.sql.records.iter().find(|r| r.name == *rec_name).is_some_and(|r| r.fields.iter().any(|f| f.name == "class_name")) {
                let target = crate::reader::model_ext::sti_type_name(&ctx.ir.sql, &name).unwrap_or(name);
                return Some(Expr { code: format!("({}.class_name == {})", recv.code, rust_str(&target)), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
            }
        }
    }
    if op == "split" && args.len() == 1 && matches!(recv.ty, VarType::Scalar(ScalarType::String)) {
        let sep = lower_string_expr(ctx, &args[0], env)?;
        return Some(Expr { code: format!("{}.split(({sep}).as_str()).map(str::to_string).collect::<Vec<String>>()", recv.code), ty: VarType::ListScalar(ScalarType::String), is_str_lit: false });
    }
    if op == "include?" && args.len() == 1 && matches!(recv.ty, VarType::Scalar(ScalarType::String)) {
        let needle = lower_string_expr(ctx, &args[0], env)?;
        return Some(Expr { code: format!("{}.contains(({needle}).as_str())", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
    }
    if op == "match?" && args.len() == 1 && matches!(recv.ty, VarType::Scalar(ScalarType::String)) {
        let pat = args[0].as_regular_expression_node().and_then(|re| std::str::from_utf8(re.unescaped()).ok().map(translate_ruby_regex))?;
        return Some(Expr { code: format!("{{ static __RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new(); __RE.get_or_init(|| regex::Regex::new({}).unwrap()).is_match(AsRef::<str>::as_ref(&({}))) }}", rust_str(&pat), recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
    }
    if matches!(op, "gsub" | "sub") && args.len() == 2 && matches!(recv.ty, VarType::Scalar(ScalarType::String)) {
        if let Some(re) = args[0].as_regular_expression_node() {
            let pat = translate_ruby_regex(std::str::from_utf8(re.unescaped()).ok()?);
            let repl = lower_string_expr(ctx, &args[1], env)?;
            let meth = if op == "gsub" { "replace_all" } else { "replace" };
            return Some(Expr { code: format!("{{ static __RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new(); __RE.get_or_init(|| regex::Regex::new({}).unwrap()).{meth}(AsRef::<str>::as_ref(&({})), ({repl}).as_str()).into_owned() }}", rust_str(&pat), recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
        }
    }
    if op == "[]" && args.len() == 2 && matches!(recv.ty, VarType::Scalar(ScalarType::String)) {
        let a = lower_i64_val(ctx, &args[0], env)?;
        let b = lower_i64_val(ctx, &args[1], env)?;
        return Some(Expr { code: format!("{}.chars().skip(({a}).max(0) as usize).take(({b}).max(0) as usize).collect::<String>()", recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
    }
    if op == "[]" && args.len() == 1 {
        if let VarType::ListScalar(sc) = recv.ty {
            let idx = lower_i64_val(ctx, &args[0], env)?;
            return Some(Expr { code: format!("{}.get(({idx}).max(0) as usize).cloned()", recv.code), ty: VarType::OptScalar(sc), is_str_lit: false });
        }
    }
    if op == "join" && args.len() == 1 {
        let sep = lower_string_expr(ctx, &args[0], env)?;
        match recv.ty {
            VarType::ListScalar(ScalarType::String) => return Some(Expr { code: format!("{}.join(({sep}).as_str())", recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
            VarType::ListScalar(_) => return Some(Expr { code: format!("{}.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(({sep}).as_str())", recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false }),
            _ => {}
        }
    }
    None
}

fn lower_upload_method(ctx: &mut SqlLowerCtx<'_>, recv: &Expr, op: &str, args: &[ruby_prism::Node<'_>], env: &BTreeMap<String, VarType>) -> Option<Expr> {
    match op {
        "nil?" if args.is_empty() => Some(Expr { code: format!("{}.is_none()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
        "present?" if args.is_empty() => Some(Expr { code: format!("{}.is_some()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
        "filename" if args.is_empty() => Some(Expr { code: format!("{}.as_ref().map(|u| u.filename.clone())", recv.code), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "content_type" if args.is_empty() => Some(Expr { code: format!("{}.as_ref().map(|u| u.content_type.clone())", recv.code), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "size" | "byte_size" if args.is_empty() => Some(Expr { code: format!("{}.as_ref().map(|u| u.byte_size() as i64)", recv.code), ty: VarType::OptScalar(ScalarType::I64), is_str_lit: false }),
        "store_file" if args.len() == 1 => {
            let root = lower_string_expr(ctx, &args[0], env)?;
            Some(Expr { code: format!("{}.as_ref().map(|u| u.store_file(&({root})))", recv.code), ty: VarType::StoredUpload, is_str_lit: false })
        }
        _ => None,
    }
}

fn lower_sokuryu_upload_method(ctx: &mut SqlLowerCtx<'_>, recv: &Expr, op: &str, args: &[ruby_prism::Node<'_>], env: &BTreeMap<String, VarType>) -> Option<Expr> {
    match op {
        "nil?" if args.is_empty() => Some(Expr { code: format!("{}.is_none()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
        "present?" if args.is_empty() => Some(Expr { code: format!("{}.is_some()", recv.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
        "filename" if args.is_empty() => Some(Expr { code: format!("{}.as_ref().map(|u| u.filename.clone())", recv.code), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "content_type" if args.is_empty() => Some(Expr { code: format!("{}.as_ref().map(|u| u.content_type.clone())", recv.code), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "metadata" if args.is_empty() => Some(Expr { code: format!("{}.as_ref().map(|u| u.metadata.clone())", recv.code), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "checksum" if args.is_empty() => Some(Expr { code: format!("{}.as_ref().map(|u| u.checksum.clone())", recv.code), ty: VarType::OptScalar(ScalarType::String), is_str_lit: false }),
        "size" if args.is_empty() => Some(Expr { code: format!("{}.as_ref().map(|u| u.size)", recv.code), ty: VarType::OptScalar(ScalarType::I64), is_str_lit: false }),
        "store" if args.len() == 1 => {
            let root = lower_string_expr(ctx, &args[0], env)?;
            Some(Expr { code: format!("{}.as_ref().map(|u| u.store(&({root}))).unwrap_or_default()", recv.code), ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
        }
        _ => None,
    }
}

fn lower_opt_record_field(ctx: &SqlLowerCtx<'_>, recv: &Expr, rec_name: &str, op: &str) -> Option<Expr> {
    let rec = ctx.ir.sql.records.iter().find(|r| r.name == rec_name)?;
    if let Some(f) = rec.fields.iter().find(|f| f.name == op) {
        let fid = rust_field_ident(op);
        let code = if f.optional {
            if f.ty == ScalarType::String {
                format!("{}.as_ref().and_then(|__r| __r.{fid}.clone())", recv.code)
            } else {
                format!("{}.as_ref().and_then(|__r| __r.{fid})", recv.code)
            }
        } else if f.ty == ScalarType::String {
            format!("{}.as_ref().map(|__r| __r.{fid}.clone()).unwrap_or_default()", recv.code)
        } else {
            format!("{}.as_ref().map(|__r| __r.{fid}).unwrap_or_default()", recv.code)
        };
        let ty = if f.optional { VarType::OptScalar(f.ty) } else { VarType::Scalar(f.ty) };
        return Some(Expr { code, ty, is_str_lit: false });
    }
    if let Some(m) = rec.methods.iter().find(|m| m.name == op && m.params.is_empty()) {
        let ret = r2r_sql::record_method_return_type(rec, &m.name)?;
        let rident = method_rust_ident(&m.name);
        if let Type::Scalar(sc) = ret {
            return Some(Expr { code: format!("{}.as_ref().map(|__r| __r.{rident}()).unwrap_or_default()", recv.code), ty: VarType::Scalar(sc), is_str_lit: false });
        }
    }
    None
}

/// Lower `OptRecord || raise(...)`, `OptScalar || raise(...)`, and `Opt* || Opt*`.
pub(crate) fn try_lower_or_expr(ctx: &mut SqlLowerCtx<'_>, or_node: &ruby_prism::OrNode<'_>, env: &BTreeMap<String, VarType>) -> Option<Expr> {
    let lhs = lower_expr(ctx, &or_node.left(), env)?;
    if let Some(rc) = or_node.right().as_call_node() {
        if rc.receiver().is_none() && rc.name().as_slice() == b"raise" && rc.block().is_none() {
            let inner_ty = lhs.ty.unwrap_optional()?;
            let msg = rc.arguments().and_then(|a| a.arguments().iter().next())
                .and_then(|n| lower_string_expr(ctx, &n, env)).unwrap_or_else(|| "\"missing value\".to_string()".to_string());
            let code = if ctx.in_tx {
                format!("match {} {{ Some(__v) => __v, None => return Err({msg}) }}", strip_outer_parens(&lhs.code))
            } else if with_route_meta(|m| m.in_rescue_unique) {
                format!("match {} {{ Some(__v) => __v, None => return Ok((axum::http::StatusCode::INTERNAL_SERVER_ERROR, {msg}).into_response()) }}", strip_outer_parens(&lhs.code))
            } else {
                format!("match {} {{ Some(__v) => __v, None => return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, {msg}).into_response() }}", strip_outer_parens(&lhs.code))
            };
            return Some(Expr { code, ty: inner_ty, is_str_lit: false });
        }
    }
    let rhs = lower_expr(ctx, &or_node.right(), env)?;
    if let VarType::OptScalar(sc) = lhs.ty {
        if rhs.ty == VarType::OptScalar(sc) {
            let code = if sc == ScalarType::String { format!("{}.clone().or_else(|| ({}).clone())", lhs.code, rhs.code) } else { format!("{}.or({})", lhs.code, rhs.code) };
            return Some(Expr { code, ty: VarType::OptScalar(sc), is_str_lit: false });
        }
        if rhs.ty == VarType::Scalar(sc) {
            let code = if sc == ScalarType::String {
                let rv = if rhs.is_str_lit { format!("{}.to_string()", rhs.code) } else { format!("({}).clone()", rhs.code) };
                format!("{}.clone().unwrap_or_else(|| {rv})", lhs.code)
            } else {
                format!("{}.unwrap_or({})", lhs.code, rhs.code)
            };
            return Some(Expr { code, ty: VarType::Scalar(sc), is_str_lit: false });
        }
    }
    if let VarType::OptRecord(ref r) = lhs.ty {
        if rhs.ty == VarType::OptRecord(r.clone()) {
            return Some(Expr { code: format!("{}.clone().or_else(|| ({}).clone())", lhs.code, rhs.code), ty: VarType::OptRecord(r.clone()), is_str_lit: false });
        }
    }
    None
}

/// Lower binary comparison coercing U64 vs I64 and string literals cleanly.
pub(crate) fn lower_cmp_op(recv: &Expr, op: &str, rhs: &Expr) -> Expr {
    let (l, r) = match (&recv.ty, &rhs.ty) {
        (VarType::U64, VarType::Scalar(ScalarType::I64 | ScalarType::I32)) => (format!("({}) as i64", recv.code), format!("({}) as i64", rhs.code)),
        (VarType::Scalar(ScalarType::I64 | ScalarType::I32), VarType::U64) => (format!("({}) as i64", recv.code), format!("({}) as i64", rhs.code)),
        (VarType::Scalar(ScalarType::String), VarType::Scalar(ScalarType::String)) => (format!("AsRef::<str>::as_ref(&({}))", recv.code), format!("AsRef::<str>::as_ref(&({}))", rhs.code)),
        (VarType::OptScalar(ScalarType::String), VarType::Scalar(ScalarType::String)) => (format!("{}.as_deref().unwrap_or(\"\")", recv.code), format!("AsRef::<str>::as_ref(&({}))", rhs.code)),
        (VarType::Scalar(ScalarType::String), VarType::OptScalar(ScalarType::String)) => (format!("AsRef::<str>::as_ref(&({}))", recv.code), format!("{}.as_deref().unwrap_or(\"\")", rhs.code)),
        (VarType::Unit, VarType::Scalar(ScalarType::I64 | ScalarType::I32) | VarType::U64) => (format!("{{ let _ = ({}); 0_i64 }}", recv.code), format!("({}) as i64", rhs.code)),
        _ => (recv.code.clone(), rhs.code.clone()),
    };
    Expr { code: format!("({l} {op} {r})"), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }
}

/// Lower string array literals (`%w[...]`) into `Vec<String>`.
pub(crate) fn try_lower_string_array(ctx: &mut SqlLowerCtx<'_>, arr: &ruby_prism::ArrayNode<'_>, env: &BTreeMap<String, VarType>) -> Option<Expr> {
    let mut items = Vec::new();
    for elem in arr.elements().iter() {
        let e = lower_expr(ctx, &elem, env)?;
        if e.ty != VarType::Scalar(ScalarType::String) { return None; }
        items.push(if e.is_str_lit { format!("{}.to_string()", e.code) } else { e.code });
    }
    if items.is_empty() { return None; }
    Some(Expr { code: format!("vec![{}]", items.join(", ")), ty: VarType::ListScalar(ScalarType::String), is_str_lit: false })
}

/// Lower `json_object` / JSON hash payload for broadcasts.
pub(crate) fn lower_json_payload_str(ctx: &mut SqlLowerCtx<'_>, node: &ruby_prism::Node<'_>, env: &BTreeMap<String, VarType>) -> Option<String> {
    if node.as_hash_node().is_some() || node.as_keyword_hash_node().is_some() || node.as_array_node().is_some() {
        return Some(format!("({}).to_string()", lower_json_expr(ctx, node, env)?));
    }
    lower_string_expr(ctx, node, env)
}

fn coerce_enum_str_to_i64(ctx: &SqlLowerCtx<'_>, expr_code: &str) -> String {
    let mut arms = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for m in &ctx.ir.sql.models {
        for en in &m.enums {
            for ev in &en.variants {
                if let r2r_sql::EnumValue::Int(v) = ev.value {
                    if seen.insert(ev.name.clone()) { arms.push(format!("{} => {v}_i64", rust_str(&ev.name))); }
                }
            }
        }
    }
    if arms.is_empty() { return format!("AsRef::<str>::as_ref(&({expr_code})).trim().parse::<i64>().unwrap_or(0_i64)"); }
    format!("match AsRef::<str>::as_ref(&({expr_code})) {{ {}, __s => __s.trim().parse::<i64>().unwrap_or(0_i64) }}", arms.join(", "))
}

fn lower_record_enum_pred(ctx: &SqlLowerCtx<'_>, recv: &Expr, rec_name: &str, variant: &str) -> Option<Expr> {
    let rec = ctx.ir.sql.records.iter().find(|r| r.name == rec_name)?;
    for m in &ctx.ir.sql.models {
        for en in &m.enums {
            if !rec.fields.iter().any(|f| f.name == en.column) { continue; }
            if let Some(ev) = en.variants.iter().find(|v| v.name == variant) {
                if let r2r_sql::EnumValue::Int(n) = ev.value {
                    return Some(Expr { code: format!("({}.{} == {n}_i64)", recv.code, rust_field_ident(&en.column)), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
                }
            }
        }
    }
    None
}
