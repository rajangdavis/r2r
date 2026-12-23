use crate::emit::body::{rust_str, split_call_args};
use crate::emit::body_model::build_model_params_arg;
use crate::emit::body_sql::DeferredQuery;
use crate::emit::body_sql_expr::{coerce_to_scalar, lower_expr, strip_outer_parens, SqlLowerCtx, VarType};
use crate::ir::AxumIr;
use crate::reader::model::{find_model_query, parse_model_chain, to_pascal};
use r2r_core::prism_util;
use r2r_core::type_defs::methods::method_rust_ident;
use r2r_core::types::{ScalarType, Type};
use r2r_html::{analyze_linear_stream_loops, sanitize_ident, LinearStreamLoop};
use r2r_sql::{model_table, table_to_record_fields, ModelQueryKind, QueryReturn, RecordFieldSpec};
use std::collections::BTreeMap;
use std::fmt::Write as _;

fn extract_locals_map<'a>(
    kw: &BTreeMap<String, ruby_prism::Node<'a>>,
) -> Option<BTreeMap<String, ruby_prism::Node<'a>>> {
    let Some(node) = kw.get("locals") else { return Some(BTreeMap::new()); };
    let elems: Vec<ruby_prism::Node<'a>> = if let Some(h) = node.as_hash_node() {
        h.elements().iter().collect()
    } else if let Some(kh) = node.as_keyword_hash_node() {
        kh.elements().iter().collect()
    } else { return None; };
    let mut out = BTreeMap::new();
    for e in elems {
        let assoc = e.as_assoc_node()?;
        out.insert(prism_util::as_symbol_or_string(&assoc.key())?, assoc.value());
    }
    Some(out)
}

/// Extract `(view_name, kw_args)` if `call` is `render html: :view, ...` or `render :view, ...`.
pub(crate) fn match_html_render_call<'a>(
    call: &ruby_prism::CallNode<'a>,
) -> Option<(String, BTreeMap<String, ruby_prism::Node<'a>>)> {
    if call.receiver().is_some() || call.block().is_some() || call.name().as_slice() != b"render" {
        return None;
    }
    let (pos, kw) = split_call_args(call)?;
    if let Some(hnode) = kw.get("html") {
        if !pos.is_empty() { return None; }
        return Some((prism_util::as_symbol_or_string(hnode)?, kw));
    }
    if pos.len() == 1 && !kw.contains_key("json") && !kw.contains_key("plain") {
        return Some((prism_util::as_symbol_or_string(&pos[0])?, kw));
    }
    None
}

/// Check if `stmt` is an HTML render whose `LinearStreamLoop` list local is directly `var_name`
/// and no other local reads `var_name`.
pub(crate) fn is_fusible_html_render_for_var(
    ir: &AxumIr,
    stmt: &ruby_prism::Node<'_>,
    var_name: &str,
) -> bool {
    if !ir.has_views() { return false; }
    let node = if let Some(ret) = stmt.as_return_node() {
        let Some(a) = ret.arguments().and_then(|a| a.arguments().iter().next()) else { return false; };
        a
    } else {
        let Some(c) = stmt.as_call_node() else { return false; };
        c.as_node()
    };
    let Some(call) = node.as_call_node() else { return false; };
    let Some((view_name, kw)) = match_html_render_call(&call) else { return false; };
    if kw.contains_key("layout") { return false; }
    let streams = analyze_linear_stream_loops(&ir.html);
    let Some(sl) = streams.iter().find(|s| s.view_name == view_name) else { return false; };
    if sl.item_fields.is_empty() { return false; }
    let Some(locals) = extract_locals_map(&kw) else { return false; };
    let Some(list_node) = locals.get(&sl.list_var) else { return false; };
    let Some(lvar) = list_node.as_local_variable_read_node() else { return false; };
    if lvar.name().as_slice() != var_name.as_bytes() { return false; }
    // Ensure no other local references `var_name`
    for (k, v) in &locals {
        if k == &sl.list_var { continue; }
        if crate::emit::body_sql::node_reads_var(v, var_name) { return false; }
    }
    true
}

/// Check if `node` is a `db.<list_query>(...)` call returning `QueryReturn::ListRecord(_)`.
pub(crate) fn match_db_list_query<'a>(
    node: &ruby_prism::Node<'a>,
    ir: &AxumIr,
) -> Option<ruby_prism::CallNode<'a>> {
    let call = node.as_call_node()?;
    let recv = call.receiver()?.as_call_node()?;
    if recv.receiver().is_some() || recv.name().as_slice() != b"db" || recv.arguments().is_some() {
        return None;
    }
    if ir.sql.database.is_none() || call.block().is_some() { return None; }
    let qname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let q = ir.sql.queries.iter().find(|q| q.name == qname)?;
    matches!(q.returns, QueryReturn::ListRecord(_)).then_some(call)
}

struct ResolvedStreamQuery {
    fn_name: String,
    params_arg: String,
    limit_hint: String,
    own_fields: Vec<RecordFieldSpec>,
    assoc_fields: Option<(String, Vec<RecordFieldSpec>)>,
    record_name: Option<String>,
    owned_list_expr: Option<String>,
}

fn resolve_stream_source<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'a>,
    env: &BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
) -> Option<ResolvedStreamQuery> {
    if let Some(lvar) = node.as_local_variable_read_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?;
        match deferred.get(name) {
            Some(DeferredQuery::ModelChain(rhs)) => return resolve_model_list_source(ctx, rhs, env),
            Some(DeferredQuery::DbListQuery(call)) => return resolve_db_list_source(ctx, call, env),
            None => return None,
        }
    }
    if let Some(res) = resolve_model_list_source(ctx, node, env) {
        return Some(res);
    }
    if let Some(call) = match_db_list_query(node, ctx.ir) {
        return resolve_db_list_source(ctx, &call, env);
    }
    let expr = lower_expr(ctx, node, env)?;
    if let VarType::ListRecord(rec_name) = expr.ty {
        let rec = ctx.ir.sql.records.iter().find(|r| r.name == rec_name)?;
        return Some(ResolvedStreamQuery {
            fn_name: String::new(),
            params_arg: String::new(),
            limit_hint: "50usize".to_string(),
            own_fields: rec.fields.clone(),
            assoc_fields: None,
            record_name: Some(rec_name),
            owned_list_expr: Some(expr.code),
        });
    }
    None
}

fn resolve_model_list_source(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<ResolvedStreamQuery> {
    let chain = parse_model_chain(node, &ctx.ir.sql).ok()??;
    let ModelQueryKind::List { ref eager_load, .. } = chain.kind else { return None; };
    let fn_name = find_model_query(&ctx.ir.sql, &chain.model, &chain.kind)?.fn_name.clone();
    let m = ctx.ir.sql.models.iter().find(|m| m.name == chain.model)?;
    let own_fields = table_to_record_fields(model_table(m, ctx.ir.sql.schema.as_ref())?);
    let assoc_fields = match eager_load {
        Some(aname) => {
            let a = m.find_assoc(aname)?;
            let tm = ctx.ir.sql.models.iter().find(|m| m.name == a.target_model)?;
            Some((aname.clone(), table_to_record_fields(model_table(tm, ctx.ir.sql.schema.as_ref())?)))
        }
        None => None,
    };
    ctx.uses_db = true;
    let params_arg = build_model_params_arg(ctx, &fn_name, &chain, env)?;
    let limit_hint = match &chain.limit {
        Some(lim) => {
            let e = coerce_to_scalar(&lower_expr(ctx, lim, env)?, ScalarType::I64);
            format!("({e}).clamp(1, 500) as usize")
        }
        None => "50usize".to_string(),
    };
    Some(ResolvedStreamQuery { fn_name, params_arg, limit_hint, own_fields, assoc_fields, record_name: None, owned_list_expr: None })
}

fn resolve_db_list_source(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<ResolvedStreamQuery> {
    let qname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let q = ctx.ir.sql.queries.iter().find(|q| q.name == qname)?;
    let QueryReturn::ListRecord(ref rec_name) = q.returns else { return None; };
    let rec = ctx.ir.sql.records.iter().find(|r| r.name == *rec_name)?;
    let (pos, kw) = split_call_args(call)?;
    if !pos.is_empty() || kw.len() != q.args.len() { return None; }
    ctx.uses_db = true;
    let mut limit_hint = "50usize".to_string();
    let params_arg = if q.args.is_empty() {
        String::new()
    } else {
        let mut inits = Vec::with_capacity(q.args.len());
        for arg in &q.args {
            let val = lower_expr(ctx, kw.get(&arg.name)?, env)?;
            let coerced = coerce_to_scalar(&val, arg.ty);
            if arg.name == "limit" && matches!(arg.ty, ScalarType::I64 | ScalarType::I32) {
                limit_hint = format!("(({coerced}) as i64).clamp(1, 500) as usize");
            }
            inits.push(format!("{}: {coerced}", arg.name));
        }
        format!(", &crate::db::{}Params {{ {} }}", to_pascal(qname), inits.join(", "))
    };
    Some(ResolvedStreamQuery {
        fn_name: qname.to_string(),
        params_arg,
        limit_hint,
        own_fields: rec.fields.clone(),
        assoc_fields: None,
        record_name: Some(rec_name.clone()),
        owned_list_expr: None,
    })
}

fn lookup_item_field(ir: &AxumIr, src: &ResolvedStreamQuery, path: &str) -> Option<(String, ScalarType, bool, bool)> {
    if let Some((prefix, sub)) = path.split_once('.') {
        let (aname, afields) = src.assoc_fields.as_ref()?;
        if aname != prefix { return None; }
        let f = afields.iter().find(|f| f.name == sub)?;
        return Some((format!("row.{aname}.{}", f.name), f.ty, f.optional, false));
    }
    if let Some(f) = src.own_fields.iter().find(|f| f.name == path) {
        return Some((format!("row.{}", f.name), f.ty, f.optional, false));
    }
    let rec_name = src.record_name.as_deref()?;
    let rec = ir.sql.records.iter().find(|r| r.name == rec_name)?;
    let m = rec.methods.iter().find(|m| m.params.is_empty() && (m.name == path || method_rust_ident(&m.name) == path))?;
    let ret = r2r_sql::record_method_return_type(rec, &m.name)?;
    let call = format!("row.{}()", method_rust_ident(&m.name));
    match ret {
        Type::Scalar(s) => Some((call, s, false, true)),
        Type::Opt(inner) => match *inner {
            Type::Scalar(s) => Some((call, s, true, true)),
            _ => None,
        },
        _ => None,
    }
}

fn lower_scalar_local_as_str(
    ctx: &mut SqlLowerCtx<'_>,
    idx: usize,
    node: Option<&ruby_prism::Node<'_>>,
    env: &BTreeMap<String, VarType>,
    pad: &str,
    setup: &mut String,
) -> Option<String> {
    let Some(n) = node else { return Some("\"\"".to_string()); };
    let expr = lower_expr(ctx, n, env)?;
    if expr.is_str_lit { return Some(expr.code); }
    let inner = strip_outer_parens(&expr.code);
    match expr.ty {
        VarType::Scalar(ScalarType::String) => {
            let _ = writeln!(setup, "{pad}let _loc_{idx} = {inner};");
            Some(format!("AsRef::<str>::as_ref(&_loc_{idx})"))
        }
        VarType::OptScalar(ScalarType::String) => {
            let _ = writeln!(setup, "{pad}let _loc_{idx} = {inner};");
            Some(format!("_loc_{idx}.as_deref().unwrap_or(\"\")"))
        }
        VarType::Scalar(ScalarType::I64 | ScalarType::I32) | VarType::U64 => {
            let _ = writeln!(setup, "{pad}let mut _lbuf_{idx} = [0u8; 24];");
            let _ = writeln!(setup, "{pad}let _loc_{idx} = fmt_i64_stack(({inner}) as i64, &mut _lbuf_{idx});");
            Some(format!("_loc_{idx}"))
        }
        VarType::Scalar(ScalarType::F64) => {
            let _ = writeln!(setup, "{pad}let mut _lbuf_{idx} = [0u8; 64];");
            let _ = writeln!(setup, "{pad}let _loc_{idx} = fmt_f64_stack({inner}, &mut _lbuf_{idx});");
            Some(format!("_loc_{idx}"))
        }
        VarType::Scalar(ScalarType::Bool) => Some(format!("if {inner} {{ \"true\" }} else {{ \"false\" }}")),
        _ => None,
    }
}

fn try_lower_fused_html<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    sl: &LinearStreamLoop,
    locals: &BTreeMap<String, ruby_prism::Node<'a>>,
    status: u16,
    env: &BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    if sl.item_fields.is_empty() { return None; }
    let list_node = locals.get(&sl.list_var)?;
    let src = resolve_stream_source(ctx, list_node, env, deferred)?;
    let mut item_resolved = Vec::with_capacity(sl.item_fields.len());
    for fp in &sl.item_fields {
        item_resolved.push(lookup_item_field(ctx.ir, &src, fp)?);
    }
    let uses_owned_rows = src.owned_list_expr.is_some() || item_resolved.iter().any(|(_, _, _, is_m)| *is_m);

    let pad = " ".repeat(indent);
    let in_pad = format!("{pad}    ");
    let mut scalar_setup = String::new();
    let mut scalar_args = Vec::with_capacity(sl.scalar_locals.len());
    for (i, lname) in sl.scalar_locals.iter().enumerate() {
        scalar_args.push(lower_scalar_local_as_str(ctx, i, locals.get(lname), env, &in_pad, &mut scalar_setup)?);
    }
    let scalar_tail = if scalar_args.is_empty() { String::new() } else { format!(", {}", scalar_args.join(", ")) };

    let mut item_setup = String::new();
    let mut item_args = Vec::with_capacity(item_resolved.len());
    let row_pad = format!("{pad}        ");
    for (i, (access, ty, opt, is_m)) in item_resolved.iter().enumerate() {
        let arg_expr = match (ty, opt) {
            (ScalarType::String, false) if uses_owned_rows && *is_m => {
                let _ = writeln!(item_setup, "{row_pad}let _iv_{i} = {access};");
                format!("AsRef::<str>::as_ref(&_iv_{i})")
            }
            (ScalarType::String, false) if uses_owned_rows => format!("{access}.as_str()"),
            (ScalarType::String, false) => access.clone(),
            (ScalarType::String, true) if uses_owned_rows && *is_m => {
                let _ = writeln!(item_setup, "{row_pad}let _iv_{i} = {access};");
                format!("_iv_{i}.as_deref().unwrap_or(\"\")")
            }
            (ScalarType::String, true) if uses_owned_rows => format!("{access}.as_deref().unwrap_or(\"\")"),
            (ScalarType::String, true) => format!("{access}.unwrap_or(\"\")"),
            (ScalarType::Bool, false) => format!("if {access} {{ \"true\" }} else {{ \"false\" }}"),
            (ScalarType::Bool, true) => format!("match {access} {{ Some(true) => \"true\", Some(false) => \"false\", None => \"\" }}"),
            (ScalarType::I64, false) => {
                let _ = writeln!(item_setup, "{row_pad}let mut _ibuf_{i} = [0u8; 24];");
                format!("fmt_i64_stack({access}, &mut _ibuf_{i})")
            }
            (ScalarType::I64, true) => {
                let _ = writeln!(item_setup, "{row_pad}let mut _ibuf_{i} = [0u8; 24];");
                format!("match {access} {{ Some(v) => fmt_i64_stack(v, &mut _ibuf_{i}), None => \"\" }}")
            }
            (ScalarType::I32, false) => {
                let _ = writeln!(item_setup, "{row_pad}let mut _ibuf_{i} = [0u8; 24];");
                format!("fmt_i64_stack({access} as i64, &mut _ibuf_{i})")
            }
            (ScalarType::I32, true) => {
                let _ = writeln!(item_setup, "{row_pad}let mut _ibuf_{i} = [0u8; 24];");
                format!("match {access} {{ Some(v) => fmt_i64_stack(v as i64, &mut _ibuf_{i}), None => \"\" }}")
            }
            (ScalarType::F64, false) => {
                let _ = writeln!(item_setup, "{row_pad}let mut _ibuf_{i} = [0u8; 64];");
                format!("fmt_f64_stack({access}, &mut _ibuf_{i})")
            }
            (ScalarType::F64, true) => {
                let _ = writeln!(item_setup, "{row_pad}let mut _ibuf_{i} = [0u8; 64];");
                format!("match {access} {{ Some(v) => fmt_f64_stack(v, &mut _ibuf_{i}), None => \"\" }}")
            }
        };
        item_args.push(arg_expr);
    }

    let upper = sl.fn_ident.to_ascii_uppercase();
    let list_ident = sanitize_ident(&sl.list_var);
    let mut out = String::new();
    let _ = writeln!(out, "{pad}{{");
    out.push_str(&scalar_setup);
    let _ = writeln!(out, "{pad}    let _limit_hint: usize = {};", src.limit_hint);
    let _ = writeln!(out, "{pad}    let mut buf = bytes::BytesMut::with_capacity(crate::views::STREAM_{upper}_STATIC_EST + _limit_hint * crate::views::STREAM_{upper}_ITEM_EST);");
    let _ = writeln!(out, "{pad}    crate::views::write_{}_prefix(&mut buf{scalar_tail});", sl.fn_ident);
    if let Some(ref list_expr) = src.owned_list_expr {
        let _ = writeln!(out, "{pad}    for row in &({list_expr}) {{");
        out.push_str(&item_setup);
        let _ = writeln!(out, "{pad}        crate::views::write_{}_item_{list_ident}(&mut buf{scalar_tail}, {});", sl.fn_ident, item_args.join(", "));
        let _ = writeln!(out, "{pad}    }}");
        let _ = writeln!(out, "{pad}    crate::views::write_{}_suffix(&mut buf{scalar_tail});", sl.fn_ident);
        let _ = writeln!(out, "{pad}    (axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, \"text/html; charset=utf-8\")], buf.freeze()).into_response()");
    } else if uses_owned_rows {
        let _ = writeln!(out, "{pad}    match crate::db::{}(&db{}).await {{", src.fn_name, src.params_arg);
        let _ = writeln!(out, "{pad}        Ok(_rows) => {{");
        let _ = writeln!(out, "{pad}            for row in &_rows {{");
        out.push_str(&item_setup);
        let _ = writeln!(out, "{pad}                crate::views::write_{}_item_{list_ident}(&mut buf{scalar_tail}, {});", sl.fn_ident, item_args.join(", "));
        let _ = writeln!(out, "{pad}            }}");
        let _ = writeln!(out, "{pad}            crate::views::write_{}_suffix(&mut buf{scalar_tail});", sl.fn_ident);
        let _ = writeln!(out, "{pad}            (axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, \"text/html; charset=utf-8\")], buf.freeze()).into_response()");
        let _ = writeln!(out, "{pad}        }}");
        let _ = writeln!(out, "{pad}        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, [(axum::http::header::CONTENT_TYPE, \"text/plain; charset=utf-8\")], format!(\"database error: {{e}}\" )).into_response(),");
        let _ = writeln!(out, "{pad}    }}");
    } else {
        let _ = writeln!(out, "{pad}    match crate::db::for_each_{}_ref(&db{}, |row| {{", src.fn_name, src.params_arg);
        out.push_str(&item_setup);
        let _ = writeln!(out, "{pad}        crate::views::write_{}_item_{list_ident}(&mut buf{scalar_tail}, {});", sl.fn_ident, item_args.join(", "));
        let _ = writeln!(out, "{pad}        Ok(())");
        let _ = writeln!(out, "{pad}    }}).await {{");
        let _ = writeln!(out, "{pad}        Ok(()) => {{");
        let _ = writeln!(out, "{pad}            crate::views::write_{}_suffix(&mut buf{scalar_tail});", sl.fn_ident);
        let _ = writeln!(out, "{pad}            (axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, \"text/html; charset=utf-8\")], buf.freeze()).into_response()");
        let _ = writeln!(out, "{pad}        }}");
        let _ = writeln!(out, "{pad}        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, [(axum::http::header::CONTENT_TYPE, \"text/plain; charset=utf-8\")], format!(\"database error: {{e}}\" )).into_response(),");
        let _ = writeln!(out, "{pad}    }}");
    }
    let _ = write!(out, "{pad}}}");
    Some(out)
}

/// Lower `render html: :view, locals: { ... }` (or `render :view, ...`) inside a SQL handler.
/// Automatically applies the single-`BytesMut` fused DB->HTML streaming pass when eligible,
/// falling back to standard `crate::views::render_view_*` otherwise.
pub(crate) fn lower_html_render<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    view_name: &str,
    kw: &BTreeMap<String, ruby_prism::Node<'a>>,
    status: u16,
    env: &BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    if !ctx.ir.has_views() { return None; }
    let locals = extract_locals_map(kw)?;
    if !kw.contains_key("layout") && ctx.ir.sql.database.is_some() {
        let streams = analyze_linear_stream_loops(&ctx.ir.html);
        if let Some(sl) = streams.iter().find(|s| s.view_name == view_name) {
            if let Some(fused) = try_lower_fused_html(ctx, sl, &locals, status, env, deferred, indent) {
                return Some(fused);
            }
        }
    }

    let layout_opt = match kw.get("layout") {
        None => "None".to_string(),
        Some(n) if prism_util::as_bool(n) == Some(false) => "Some(\"\")".to_string(),
        Some(n) => format!("Some({})", rust_str(&prism_util::as_symbol_or_string(n)?)),
    };
    let mut record_binds: Vec<(String, String)> = Vec::new();
    let mut entries = Vec::with_capacity(locals.len());
    for (k, vnode) in &locals {
        let expr = lower_expr(ctx, vnode, env)?;
        match expr.ty {
            VarType::Scalar(ScalarType::String) => entries.push((k.clone(), format!("({}).to_string()", expr.code))),
            VarType::OptScalar(ScalarType::String) => entries.push((k.clone(), format!("({}).clone().unwrap_or_default()", expr.code))),
            VarType::Scalar(_) | VarType::U64 => entries.push((k.clone(), format!("({}).to_string()", expr.code))),
            VarType::OptScalar(_) => entries.push((k.clone(), format!("({}).map(|v| v.to_string()).unwrap_or_default()", expr.code))),
            VarType::Record(ref rec_name) => {
                let rec = ctx.ir.sql.records.iter().find(|r| r.name == *rec_name)?;
                let var = format!("_rec_{}", record_binds.len());
                record_binds.push((var.clone(), expr.code));
                for f in &rec.fields {
                    let fv = if f.optional { format!("{var}.{}.as_ref().map(|v| v.to_string()).unwrap_or_default()", f.name) } else { format!("{var}.{}.to_string()", f.name) };
                    entries.push((format!("{k}.{}", f.name), fv));
                }
                for m in &rec.methods {
                    if !m.params.is_empty() { continue; }
                    let Some(ret) = r2r_sql::record_method_return_type(rec, &m.name) else { continue; };
                    let rident = method_rust_ident(&m.name);
                    let mv = match ret {
                        Type::Scalar(_) => format!("{var}.{rident}().to_string()"),
                        Type::Opt(inner) if matches!(*inner, Type::Scalar(_)) => format!("{var}.{rident}().map(|v| v.to_string()).unwrap_or_default()"),
                        _ => continue,
                    };
                    entries.push((format!("{k}.{}", m.name), mv));
                }
            }
            _ => return None,
        }
    }
    let pad = " ".repeat(indent);
    let mut out = String::new();
    let mut_kw = if entries.is_empty() { "" } else { "mut " };
    let _ = writeln!(out, "{pad}{{");
    for (var, code) in &record_binds {
        let _ = writeln!(out, "{pad}    let {var} = {code};");
    }
    let _ = writeln!(out, "{pad}    let {mut_kw}locals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();");
    for (k, v) in &entries {
        let _ = writeln!(out, "{pad}    locals.insert({}, {v});", rust_str(k));
    }
    if ctx.ir.html.find_view(view_name).is_some() {
        let ident = sanitize_ident(view_name);
        let _ = writeln!(out, "{pad}    let html = crate::views::render_view_{ident}({layout_opt}, &locals);");
    } else {
        let _ = writeln!(out, "{pad}    let html = crate::views::render_view({}, {layout_opt}, &locals).unwrap_or_default();", rust_str(view_name));
    }
    let _ = writeln!(out, "{pad}    (axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), axum::response::Html(html)).into_response()");
    let _ = write!(out, "{pad}}}");
    Some(out)
}
