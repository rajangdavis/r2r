use crate::emit::body::{parse_status_code, rust_str, split_call_args};
use crate::emit::body_model_r2::{extract_hash_map, lower_preload_call, maybe_normalize_filter_val};
use crate::emit::body_model_writes::{
    build_ext_model_params_arg, coerce_col_value, coerce_filter_value_for_col, format_model_call,
    is_digested_filter_col, try_lower_ext_model_chain,
};
use crate::emit::body_sql::DeferredQuery;
use crate::emit::body_sql_expr::{coerce_to_scalar, lower_expr, lower_json_expr, strip_outer_parens, Expr, SqlLowerCtx, VarType};
use crate::reader::model::{find_model_query, parse_model_chain, to_pascal, to_snake, ParsedModelChain};
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::{model_primary_key, model_table, table_to_record_fields, ModelQueryKind, SerializerSpec};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const ERR_500: &str = "(axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({ \"error\": e }))).into_response()";

fn json_resp_expr(status: u16, body: &str) -> String {
    format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, \"application/json\")], {body}).into_response()")
}

fn rescue_not_found_none(ir: &crate::ir::AxumIr) -> Option<String> {
    let rescue = ir.cp5c.app_controller.rescues.iter()
        .chain(ir.cp5c.controller_extras.values().flat_map(|e| e.rescues.iter()))
        .find(|r| r.exception == "not_found" || r.exception.ends_with("RecordNotFound"))?;
    let mut src = rescue.body_source.trim();
    for (open, close) in [("do", "end"), ("{", "}")] {
        src = src.strip_prefix(open).unwrap_or(src).trim();
        src = src.strip_suffix(close).unwrap_or(src).trim();
    }
    let parsed = ruby_prism::parse(src.as_bytes());
    if parsed.errors().next().is_some() { return None; }
    let program = parsed.node().as_program_node()?;
    let stmt = program.statements().body().iter().next()?;
    let call = stmt.as_call_node()?;
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(&call)?;
    match name {
        "head" => Some(format!("axum::http::StatusCode::from_u16({}).unwrap_or(axum::http::StatusCode::NOT_FOUND).into_response()", parse_status_code(pos.first()?)?)),
        "redirect_to" => Some(format!("(axum::http::StatusCode::from_u16(302).unwrap_or(axum::http::StatusCode::FOUND), [(axum::http::header::LOCATION, {}), (axum::http::header::CONTENT_TYPE, \"text/html; charset=utf-8\")]).into_response()", rust_str(&prism_util::as_string(pos.first()?)?))),
        "text" | "render" => {
            let node = if name == "text" { pos.first()? } else { kw.get("plain")? };
            let body = rust_str(&prism_util::as_string(node)?);
            Some(format!("(axum::http::StatusCode::OK, [(axum::http::header::CONTENT_TYPE, \"text/plain; charset=utf-8\")], {body}).into_response()"))
        }
        _ => None,
    }
}

/// Build the optional `, &crate::db::<Fn>Params { ... }` argument snippet for a model chain.
pub(crate) fn build_model_params_arg(
    ctx: &mut SqlLowerCtx<'_>,
    fn_name: &str,
    chain: &ParsedModelChain<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    let (mut seen, mut inits) = (BTreeSet::new(), Vec::new());
    match &chain.kind {
        ModelQueryKind::Find { .. } => {
            let m = ctx.ir.sql.models.iter().find(|m| m.name == chain.model)?;
            let (_, pk_ty) = model_primary_key(model_table(m, ctx.ir.sql.schema.as_ref())?);
            let id_expr = lower_expr(ctx, chain.find_id.as_ref()?, env)?;
            inits.push(format!("id: {}", coerce_to_scalar(&id_expr, pk_ty)));
        }
        ModelQueryKind::UpsertAll { .. } => return Some(String::new()),
        ModelQueryKind::Insert { .. }
        | ModelQueryKind::InsertFrom { .. }
        | ModelQueryKind::UpdateAll { .. }
        | ModelQueryKind::Becomes { .. }
        | ModelQueryKind::Destroy => return build_ext_model_params_arg(ctx, fn_name, chain, env),
        _ => {
            for f in &chain.filters {
                if f.filter.op.binds_no_param() { continue; }
                if seen.insert(f.filter.param_name.clone()) {
                    let val = lower_expr(ctx, f.value_node.as_ref()?, env)?;
                    let dig = is_digested_filter_col(ctx, &chain.model, f.filter.table_alias.as_deref(), &f.filter.column);
                    let c = coerce_filter_value_for_col(&val, f.filter.op, f.filter.ty, dig);
                    let c = maybe_normalize_filter_val(ctx, &chain.model, f.filter.table_alias.as_deref(), &f.filter.column, f.filter.op, c, f.filter.ty);
                    inits.push(format!("{}: {c}", f.filter.param_name));
                }
            }
            for ea in &chain.expr_args {
                if seen.insert(ea.param_name.clone()) {
                    let val = lower_expr(ctx, &ea.value_node, env)?;
                    inits.push(format!("{}: {}", ea.param_name, coerce_to_scalar(&val, ea.ty)));
                }
            }
            if let ModelQueryKind::GroupHaving { having_param, .. } = &chain.kind {
                if seen.insert(having_param.clone()) {
                    let vc = match &chain.having_val {
                        Some(n) => coerce_to_scalar(&lower_expr(ctx, n, env)?, ScalarType::I64),
                        None => "0_i64".to_string(),
                    };
                    inits.push(format!("{having_param}: {vc}"));
                }
            }
            if let Some(v) = chain.limit_lit {
                if seen.insert("limit".to_string()) {
                    inits.push(format!("limit: {}_i64", v));
                }
            } else if let Some(ref lim) = chain.limit {
                if seen.insert("limit".to_string()) {
                    inits.push(format!("limit: {}", coerce_to_scalar(&lower_expr(ctx, lim, env)?, ScalarType::I64)));
                }
            }
            if let Some(v) = chain.offset_lit {
                if seen.insert("offset".to_string()) {
                    inits.push(format!("offset: {}_i64", v));
                }
            } else if let Some(ref off) = chain.offset {
                if seen.insert("offset".to_string()) {
                    inits.push(format!("offset: {}", coerce_to_scalar(&lower_expr(ctx, off, env)?, ScalarType::I64)));
                }
            }
        }
    }
    if inits.is_empty() {
        Some(String::new())
    } else {
        Some(format!(", &crate::db::{}Params {{ {} }}", to_pascal(fn_name), inits.join(", ")))
    }
}

fn lower_model_struct_literal(
    ctx: &mut SqlLowerCtx<'_>,
    model_name: &str,
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    let m = ctx.ir.sql.models.iter().find(|m| m.name == model_name)?;
    let fields = table_to_record_fields(model_table(m, ctx.ir.sql.schema.as_ref())?);
    let mut inits = Vec::with_capacity(fields.len());
    for f in &fields {
        if let Some(vnode) = kw.get(&f.name) {
            let val = coerce_col_value(ctx, model_name, vnode, f, env)?;
            inits.push(format!("{}: {val}", f.name));
        } else if f.optional {
            inits.push(format!("{}: None", f.name));
        } else {
            return None;
        }
    }
    Some(format!("crate::db::{model_name} {{ {} }}", inits.join(", ")))
}


fn lower_upsert_rows_arg(
    ctx: &mut SqlLowerCtx<'_>,
    model_name: &str,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    if let Some(arr) = node.as_array_node() {
        let mut items = Vec::new();
        for elem in arr.elements().iter() {
            if let Some(hmap) = extract_hash_map(&elem) {
                items.push(lower_model_struct_literal(ctx, model_name, &hmap, env)?);
            } else {
                let expr = lower_expr(ctx, &elem, env)?;
                if matches!(expr.ty, VarType::ModelRow { ref model, assoc: None } if model == model_name) {
                    items.push(expr.code);
                } else { return None; }
            }
        }
        return Some(format!("&[{}]", items.join(", ")));
    }
    let expr = lower_expr(ctx, node, env)?;
    if matches!(expr.ty, VarType::ListModelRow { ref model, assoc: None } if model == model_name) {
        Some(format!("&{}", expr.code))
    } else { None }
}

/// Lower `Model.new(col: val, ...)` or inline model relation chain into an `Expr`.
pub(crate) fn try_lower_model_expr(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if ctx.ir.sql.models.is_empty() { return None; }
    if call.name().as_slice() == b"new" {
        if let Some(cref) = call.receiver().and_then(|r| r.as_constant_read_node()) {
            let cname = std::str::from_utf8(cref.name().as_slice()).ok()?;
            if ctx.ir.sql.models.iter().any(|m| m.name == cname) {
                let (pos, kw) = split_call_args(call)?;
                if !pos.is_empty() { return None; }
                return Some(Expr {
                    code: lower_model_struct_literal(ctx, cname, &kw, env)?,
                    ty: VarType::ModelRow { model: cname.to_string(), assoc: None },
                    is_str_lit: false,
                });
            }
        }
    }
    if let Some(tr) = crate::emit::body_model_dirty::try_lower_model_track_class_call(ctx, call, env) { return Some(tr); }
    if ctx.ir.sql.database.is_none() { return None; }
    let chain = parse_model_chain(&call.as_node(), &ctx.ir.sql).ok()??;
    let fn_name = find_model_query(&ctx.ir.sql, &chain.model, &chain.kind)?.fn_name.clone();
    ctx.uses_db = true;
    let (tail, ty) = match &chain.kind {
        ModelQueryKind::Count { .. } => (
            build_model_params_arg(ctx, &fn_name, &chain, env)?,
            VarType::Scalar(ScalarType::I64),
        ),
        ModelQueryKind::Find { eager_load } => (
            build_model_params_arg(ctx, &fn_name, &chain, env)?,
            VarType::OptModelRow { model: chain.model.clone(), assoc: eager_load.clone() },
        ),
        ModelQueryKind::List { eager_load, .. } => (
            build_model_params_arg(ctx, &fn_name, &chain, env)?,
            VarType::ListModelRow { model: chain.model.clone(), assoc: eager_load.clone() },
        ),
        ModelQueryKind::Paginate { eager_load, .. } => {
            let p = build_model_params_arg(ctx, &fn_name, &chain, env)?;
            let pg = coerce_to_scalar(&lower_expr(ctx, chain.page.as_ref()?, env)?, ScalarType::I64);
            let pp = match &chain.per_page {
                Some(n) => coerce_to_scalar(&lower_expr(ctx, n, env)?, ScalarType::I64),
                None => "50_i64".to_string(),
            };
            (format!("{p}, {pg}, {pp}"), VarType::PageModelRow { model: chain.model.clone(), assoc: eager_load.clone() })
        }
        ModelQueryKind::Includes { assoc, .. } => (
            build_model_params_arg(ctx, &fn_name, &chain, env)?,
            VarType::ListModelRow { model: chain.model.clone(), assoc: Some(assoc.clone()) },
        ),
        ModelQueryKind::Preload { .. } => lower_preload_call(ctx, &fn_name, &chain, env)?,
        ModelQueryKind::GroupHaving { .. } => (
            build_model_params_arg(ctx, &fn_name, &chain, env)?,
            VarType::GroupRow,
        ),
        ModelQueryKind::UpsertAll { .. } => {
            let rows_code = lower_upsert_rows_arg(ctx, &chain.model, chain.upsert_rows.as_ref()?, env)?;
            (format!(", {rows_code}"), VarType::U64)
        }
        _ => return try_lower_ext_model_chain(ctx, &fn_name, &chain, env),
    };
    Some(Expr { code: format_model_call(ctx, &fn_name, &tail)?, ty, is_str_lit: false })
}

fn serializer_write_fn(ser: &SerializerSpec, assoc: Option<&str>, is_ref: bool) -> Option<String> {
    let base = format!("crate::db::write_{}", to_snake(&ser.name));
    let sfx = if is_ref { "_ref" } else { "" };
    match assoc {
        None => Some(format!("{base}{sfx}")),
        Some(aname) => {
            ser.associations.iter().find(|a| a.name == aname)?;
            Some(format!("{base}_with_{aname}{sfx}"))
        }
    }
}

/// Extract `(SerializerSpec, method_name, pos_args, kw_args)` if `node` is `<Serializer>.render_*`.
pub(crate) fn match_serializer_call<'a>(
    ir: &'a crate::ir::AxumIr,
    node: &ruby_prism::Node<'a>,
) -> Option<(&'a SerializerSpec, &'a str, Vec<ruby_prism::Node<'a>>, BTreeMap<String, ruby_prism::Node<'a>>)> {
    let call = node.as_call_node()?;
    if call.block().is_some() { return None; }
    let cref = call.receiver()?.as_constant_read_node()?;
    let sname = std::str::from_utf8(cref.name().as_slice()).ok()?;
    let ser = ir.sql.serializers.iter().find(|s| s.name == sname)?;
    let mname = std::str::from_utf8(call.name().as_slice()).ok()?;
    if !matches!(mname, "render_page" | "render_one" | "render_many") { return None; }
    let (pos, kw) = split_call_args(&call)?;
    Some((ser, mname, pos, kw))
}

fn resolve_deferred_chain<'a>(
    node: &ruby_prism::Node<'a>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    sql: &r2r_sql::SqlIr,
) -> Option<ParsedModelChain<'a>> {
    if let Some(lvar) = node.as_local_variable_read_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?;
        if let Some(DeferredQuery::ModelChain(rhs)) = deferred.get(name) {
            return parse_model_chain(rhs, sql).ok()?;
        }
    }
    parse_model_chain(node, sql).ok()?
}

fn emit_page_url_write(
    ctx: &mut SqlLowerCtx<'_>,
    bp_node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
    page_expr: &str,
    pad: &str,
    out: &mut String,
) -> Option<()> {
    if let Some(lit) = prism_util::as_string(bp_node) {
        let sep = if lit.contains('?') { "&page=" } else { "?page=" };
        let esc = rust_str(&format!("{lit}{sep}"));
        let inner = &esc[1..esc.len() - 1];
        let _ = writeln!(out, "{pad}buf.extend_from_slice(b\"\\\"{inner}\");");
        let _ = writeln!(out, "{pad}crate::db::write_json_i64(&mut buf, {page_expr});");
        let _ = writeln!(out, "{pad}buf.extend_from_slice(b\"\\\"\");");
        return Some(());
    }
    let expr = lower_expr(ctx, bp_node, env)?;
    let _ = writeln!(out, "{pad}let _bp = {};", strip_outer_parens(&expr.code));
    let _ = writeln!(out, "{pad}let _sep = if _bp.contains('?') {{ \"&page=\" }} else {{ \"?page=\" }};");
    let _ = writeln!(out, "{pad}crate::db::write_json_str(&mut buf, &format!(\"{{_bp}}{{_sep}}{{}}\", {page_expr}));");
    Some(())
}

fn emit_page_meta_footer(
    ctx: &mut SqlLowerCtx<'_>,
    bp_node: Option<&ruby_prism::Node<'_>>,
    env: &BTreeMap<String, VarType>,
    status: u16,
    pad: &str,
    out: &mut String,
) -> Option<()> {
    let _ = writeln!(out, "{pad}buf.extend_from_slice(b\"],\\\"current_page\\\":\");");
    let _ = writeln!(out, "{pad}crate::db::write_json_i64(&mut buf, meta.current_page);");
    let _ = writeln!(out, "{pad}buf.extend_from_slice(b\",\\\"total_pages\\\":\");");
    let _ = writeln!(out, "{pad}crate::db::write_json_i64(&mut buf, meta.total_pages);");
    let _ = writeln!(out, "{pad}buf.extend_from_slice(b\",\\\"total_count\\\":\");");
    let _ = writeln!(out, "{pad}crate::db::write_json_i64(&mut buf, meta.total_count);");
    for (key, cond, pexpr) in [
        ("next_page_url", "meta.current_page < meta.total_pages", "meta.current_page + 1"),
        ("prev_page_url", "meta.current_page > 1", "meta.current_page - 1"),
    ] {
        let _ = writeln!(out, "{pad}buf.extend_from_slice(b\",\\\"{key}\\\":\");");
        if let Some(bp) = bp_node {
            let _ = writeln!(out, "{pad}if {cond} {{");
            emit_page_url_write(ctx, bp, env, pexpr, &format!("{pad}    "), out)?;
            let _ = writeln!(out, "{pad}}} else {{ buf.extend_from_slice(b\"null\"); }}");
        } else {
            let _ = writeln!(out, "{pad}buf.extend_from_slice(b\"null\");");
        }
    }
    let _ = writeln!(out, "{pad}buf.extend_from_slice(b\"}}\");");
    let _ = writeln!(out, "{pad}{}", json_resp_expr(status, "buf.freeze()"));
    Some(())
}

/// Lower `render json: <Serializer>.render_page|render_one|render_many(...)` (or
/// `{ root: <Serializer>.render_many(...) }`) into a fused single-`BytesMut` response.
pub(crate) fn try_lower_serializer_render<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    json_node: &ruby_prism::Node<'a>,
    status: u16,
    env: &BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    if ctx.ir.sql.serializers.is_empty() { return None; }
    if let Some(hmap) = extract_hash_map(json_node) {
        if hmap.len() == 1 {
            let (root_k, val_n) = hmap.into_iter().next()?;
            if let Some((ser, "render_many", pos, kw)) = match_serializer_call(ctx.ir, &val_n) {
                if pos.len() == 1 && !kw.contains_key("root") {
                    return lower_render_many(ctx, ser, &pos[0], Some(&root_k), status, env, deferred, indent);
                }
            }
        }
        return None;
    }
    let (ser, mname, pos, kw) = match_serializer_call(ctx.ir, json_node)?;
    if pos.len() != 1 { return None; }
    match mname {
        "render_page" => lower_render_page(ctx, ser, &pos[0], kw.get("base_path"), status, env, deferred, indent),
        "render_one" => lower_render_one(ctx, ser, &pos[0], kw.get("not_found"), status, env, deferred, indent),
        "render_many" => {
            let root = kw.get("root").and_then(prism_util::as_symbol_or_string);
            lower_render_many(ctx, ser, &pos[0], root.as_deref(), status, env, deferred, indent)
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_render_page<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    ser: &SerializerSpec,
    arg: &ruby_prism::Node<'a>,
    bp_node: Option<&ruby_prism::Node<'a>>,
    status: u16,
    env: &BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    let pad = " ".repeat(indent);
    if let Some(chain) = resolve_deferred_chain(arg, deferred, &ctx.ir.sql) {
        let ModelQueryKind::Paginate { ref eager_load, .. } = chain.kind else { return None; };
        if chain.model != ser.model { return None; }
        let write_fn = serializer_write_fn(ser, eager_load.as_deref(), true)?;
        let fn_name = find_model_query(&ctx.ir.sql, &chain.model, &chain.kind)?.fn_name.clone();
        ctx.uses_db = true;
        let params_arg = build_model_params_arg(ctx, &fn_name, &chain, env)?;
        let pg = coerce_to_scalar(&lower_expr(ctx, chain.page.as_ref()?, env)?, ScalarType::I64);
        let pp = match &chain.per_page {
            Some(n) => coerce_to_scalar(&lower_expr(ctx, n, env)?, ScalarType::I64),
            None => "50_i64".to_string(),
        };
        let mut out = String::new();
        let _ = writeln!(out, "{pad}{{\n{pad}    let _page: i64 = {pg};\n{pad}    let _per_page: i64 = {pp};");
        let _ = writeln!(out, "{pad}    let mut buf = bytes::BytesMut::with_capacity(256 + (_per_page.max(1) as usize).min(200) * 256);");
        let _ = writeln!(out, "{pad}    buf.extend_from_slice(b\"{{\\\"data\\\":[\");\n{pad}    let mut _first = true;");
        let _ = writeln!(out, "{pad}    match crate::db::for_each_{fn_name}_ref(&db{params_arg}, _page, _per_page, |row| {{");
        let _ = writeln!(out, "{pad}        if _first {{ _first = false; }} else {{ buf.extend_from_slice(b\",\"); }}");
        let _ = writeln!(out, "{pad}        {write_fn}(&mut buf, row);\n{pad}        Ok(())\n{pad}    }}).await {{");
        let _ = writeln!(out, "{pad}        Ok(meta) => {{");
        emit_page_meta_footer(ctx, bp_node, env, status, &format!("{pad}            "), &mut out)?;
        let _ = writeln!(out, "{pad}        }}\n{pad}        Err(e) => {ERR_500},\n{pad}    }}");
        let _ = write!(out, "{pad}}}");
        return Some(out);
    }
    let expr = lower_expr(ctx, arg, env)?;
    let VarType::PageModelRow { ref model, ref assoc } = expr.ty else { return None; };
    if model != &ser.model { return None; }
    let write_fn = serializer_write_fn(ser, assoc.as_deref(), false)?;
    let mut out = String::new();
    let _ = writeln!(out, "{pad}{{\n{pad}    let _pg = {};\n{pad}    let meta = _pg.meta;", strip_outer_parens(&expr.code));
    let _ = writeln!(out, "{pad}    let mut buf = bytes::BytesMut::with_capacity(256 + _pg.items.len() * 256);");
    let _ = writeln!(out, "{pad}    buf.extend_from_slice(b\"{{\\\"data\\\":[\");");
    let _ = writeln!(out, "{pad}    for (i, row) in _pg.items.iter().enumerate() {{ if i > 0 {{ buf.extend_from_slice(b\",\"); }} {write_fn}(&mut buf, row); }}");
    emit_page_meta_footer(ctx, bp_node, env, status, &format!("{pad}    "), &mut out)?;
    let _ = write!(out, "{pad}}}");
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn lower_render_one<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    ser: &SerializerSpec,
    arg: &ruby_prism::Node<'a>,
    nf_node: Option<&ruby_prism::Node<'a>>,
    status: u16,
    env: &BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    let pad = " ".repeat(indent);
    if let Some(chain) = resolve_deferred_chain(arg, deferred, &ctx.ir.sql) {
        let nf_code = match rescue_not_found_none(ctx.ir) {
            Some(code) => format!("{pad}        {code}\n"),
            None => {
                let nf_payload = match nf_node {
                    Some(n) => lower_json_expr(ctx, n, env)?,
                    None => "serde_json::json!({ \"error\": \"not found\" })".to_string(),
                };
                format!("{pad}        (axum::http::StatusCode::NOT_FOUND, axum::Json({nf_payload})).into_response()\n")
            }
        };
        return emit_fused_find_with_ref(ctx, ser, &chain, status, &nf_code, env, indent);
    }
    let expr = lower_expr(ctx, arg, env)?;
    let resp = json_resp_expr(status, "buf.freeze()");
    match &expr.ty {
        VarType::ModelRow { model, assoc } if model == &ser.model => {
            let write_fn = serializer_write_fn(ser, assoc.as_deref(), false)?;
            Some(format!("{pad}{{\n{pad}    let mut buf = bytes::BytesMut::with_capacity(512);\n{pad}    {write_fn}(&mut buf, &{});\n{pad}    {resp}\n{pad}}}", strip_outer_parens(&expr.code)))
        }
        VarType::TrackedModelRow { model } if model == &ser.model => {
            let write_fn = serializer_write_fn(ser, None, false)?;
            Some(format!("{pad}{{\n{pad}    let mut buf = bytes::BytesMut::with_capacity(512);\n{pad}    {write_fn}(&mut buf, &({}).record);\n{pad}    {resp}\n{pad}}}", strip_outer_parens(&expr.code)))
        }
        VarType::OptModelRow { model, assoc } if model == &ser.model => {
            let write_fn = serializer_write_fn(ser, assoc.as_deref(), false)?;
            let nf_expr = match rescue_not_found_none(ctx.ir) {
                Some(code) => code,
                None => {
                    let nf_payload = match nf_node {
                        Some(n) => lower_json_expr(ctx, n, env)?,
                        None => "serde_json::json!({ \"error\": \"not found\" })".to_string(),
                    };
                    format!("(axum::http::StatusCode::NOT_FOUND, axum::Json({nf_payload})).into_response()")
                }
            };
            Some(format!("{pad}match {} {{\n{pad}    Some(ref row) => {{ let mut buf = bytes::BytesMut::with_capacity(512); {write_fn}(&mut buf, row); {resp} }}\n{pad}    None => {nf_expr},\n{pad}}}", strip_outer_parens(&expr.code)))
        }
        _ => None,
    }
}

/// Emit a zero-copy `with_<fn>_ref` handler given an arbitrary `None` branch response snippet.
pub(crate) fn emit_fused_find_with_ref(
    ctx: &mut SqlLowerCtx<'_>,
    ser: &SerializerSpec,
    chain: &ParsedModelChain<'_>,
    status: u16,
    none_branch_code: &str,
    env: &BTreeMap<String, VarType>,
    indent: usize,
) -> Option<String> {
    let ModelQueryKind::Find { ref eager_load } = chain.kind else { return None; };
    if chain.model != ser.model { return None; }
    let write_fn = serializer_write_fn(ser, eager_load.as_deref(), true)?;
    let fn_name = find_model_query(&ctx.ir.sql, &chain.model, &chain.kind)?.fn_name.clone();
    ctx.uses_db = true;
    let params_arg = build_model_params_arg(ctx, &fn_name, chain, env)?;
    let pad = " ".repeat(indent);
    let resp = json_resp_expr(status, "body");
    let mut out = String::new();
    let _ = writeln!(out, "{pad}match crate::db::with_{fn_name}_ref(&db{params_arg}, |row| {{");
    let _ = writeln!(out, "{pad}    let mut buf = bytes::BytesMut::with_capacity(512);");
    let _ = writeln!(out, "{pad}    {write_fn}(&mut buf, row);\n{pad}    Ok(buf.freeze())\n{pad}}}).await {{");
    let _ = writeln!(out, "{pad}    Ok(Some(body)) => {resp},");
    let _ = writeln!(out, "{pad}    Ok(None) => {{");
    out.push_str(none_branch_code);
    if !none_branch_code.ends_with('\n') { out.push('\n'); }
    let _ = writeln!(out, "{pad}    }}\n{pad}    Err(e) => {ERR_500},");
    let _ = write!(out, "{pad}}}");
    Some(out)
}

/// Check if a single response statement is `render json: <Ser>.render_one(<var_name>)`.
pub(crate) fn extract_render_one_of_var<'a>(
    ir: &'a crate::ir::AxumIr,
    stmt: &ruby_prism::Node<'a>,
    var_name: &str,
) -> Option<(&'a SerializerSpec, u16)> {
    let node = if let Some(ret) = stmt.as_return_node() {
        ret.arguments()?.arguments().iter().next()?
    } else { stmt.as_call_node()?.as_node() };
    let call = node.as_call_node()?;
    if call.receiver().is_some() || call.block().is_some() || call.name().as_slice() != b"render" { return None; }
    let (pos, kw) = split_call_args(&call)?;
    if !pos.is_empty() { return None; }
    let status = match kw.get("status") { Some(n) => parse_status_code(n)?, None => 200 };
    let (ser, mname, spos, _) = match_serializer_call(ir, kw.get("json")?)?;
    if mname != "render_one" || spos.len() != 1 { return None; }
    let lvar = spos[0].as_local_variable_read_node()?;
    if lvar.name().as_slice() != var_name.as_bytes() { return None; }
    Some((ser, status))
}

#[allow(clippy::too_many_arguments)]
fn lower_render_many<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    ser: &SerializerSpec,
    arg: &ruby_prism::Node<'a>,
    root_key: Option<&str>,
    status: u16,
    env: &BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    let pad = " ".repeat(indent);
    let (open_lit, close_lit) = match root_key {
        Some(k) => {
            let ek = rust_str(k);
            let inner = &ek[1..ek.len() - 1];
            (format!("b\"{{\\\"{inner}\\\":[\""), "b\"]}\"")
        }
        None => ("b\"[\"".to_string(), "b\"]\""),
    };
    let resp = json_resp_expr(status, "buf.freeze()");
    if let Some(chain) = resolve_deferred_chain(arg, deferred, &ctx.ir.sql) {
        if chain.model != ser.model { return None; }
        let fn_name = find_model_query(&ctx.ir.sql, &chain.model, &chain.kind)?.fn_name.clone();
        ctx.uses_db = true;
        let params_arg = build_model_params_arg(ctx, &fn_name, &chain, env)?;
        match &chain.kind {
            ModelQueryKind::List { eager_load, reverse_rows: true, .. } => {
                let write_fn = serializer_write_fn(ser, eager_load.as_deref(), false)?;
                return Some(format!(
                    "{pad}match crate::db::{fn_name}(&db{params_arg}).await {{\n{pad}    Ok(rows) => {{\n{pad}        let mut buf = bytes::BytesMut::with_capacity(256 + rows.len() * 256);\n{pad}        buf.extend_from_slice({open_lit});\n{pad}        for (i, row) in rows.iter().enumerate() {{ if i > 0 {{ buf.extend_from_slice(b\",\"); }} {write_fn}(&mut buf, row); }}\n{pad}        buf.extend_from_slice({close_lit});\n{pad}        {resp}\n{pad}    }}\n{pad}    Err(e) => {ERR_500},\n{pad}}}"
                ));
            }
            ModelQueryKind::List { eager_load, reverse_rows: false, .. } => {
                let write_fn = serializer_write_fn(ser, eager_load.as_deref(), true)?;
                return Some(format!(
                    "{pad}{{\n{pad}    let mut buf = bytes::BytesMut::with_capacity(4096);\n{pad}    buf.extend_from_slice({open_lit});\n{pad}    let mut _first = true;\n{pad}    match crate::db::for_each_{fn_name}_ref(&db{params_arg}, |row| {{\n{pad}        if _first {{ _first = false; }} else {{ buf.extend_from_slice(b\",\"); }}\n{pad}        {write_fn}(&mut buf, row);\n{pad}        Ok(())\n{pad}    }}).await {{\n{pad}        Ok(()) => {{ buf.extend_from_slice({close_lit}); {resp} }}\n{pad}        Err(e) => {ERR_500},\n{pad}    }}\n{pad}}}"
                ));
            }
            ModelQueryKind::Includes { assoc, .. } => {
                let write_fn = serializer_write_fn(ser, Some(assoc.as_str()), false)?;
                return Some(format!(
                    "{pad}match crate::db::{fn_name}(&db{params_arg}).await {{\n{pad}    Ok(rows) => {{\n{pad}        let mut buf = bytes::BytesMut::with_capacity(256 + rows.len() * 256);\n{pad}        buf.extend_from_slice({open_lit});\n{pad}        for (i, row) in rows.iter().enumerate() {{ if i > 0 {{ buf.extend_from_slice(b\",\"); }} {write_fn}(&mut buf, row); }}\n{pad}        buf.extend_from_slice({close_lit});\n{pad}        {resp}\n{pad}    }}\n{pad}    Err(e) => {ERR_500},\n{pad}}}"
                ));
            }
            _ => return None,
        }
    }
    let expr = lower_expr(ctx, arg, env)?;
    let VarType::ListModelRow { ref model, ref assoc } = expr.ty else { return None; };
    if model != &ser.model { return None; }
    let write_fn = serializer_write_fn(ser, assoc.as_deref(), false)?;
    Some(format!(
        "{pad}{{\n{pad}    let _rows = &{};\n{pad}    let mut buf = bytes::BytesMut::with_capacity(256 + _rows.len() * 256);\n{pad}    buf.extend_from_slice({open_lit});\n{pad}    for (i, row) in _rows.iter().enumerate() {{ if i > 0 {{ buf.extend_from_slice(b\",\"); }} {write_fn}(&mut buf, row); }}\n{pad}    buf.extend_from_slice({close_lit});\n{pad}    {resp}\n{pad}}}",
        strip_outer_parens(&expr.code)
    ))
}
