//! Sokuryu job options, `deliver_later`, `SokuryuBatch`, and R4a worker-loop emission.

use crate::emit::body::{rust_str, split_call_args};
use crate::emit::body_sql_expr::{lower_expr, SqlLowerCtx, VarType};
use crate::emit::body_sql_web::lower_string_expr;
use crate::emit::jobs_dispatch::EmitCtx;
use crate::ir::AxumIr;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_jobs::JobsBackend;
use std::collections::BTreeMap;
use std::fmt::Write as _;

fn constant_name(node: &ruby_prism::Node<'_>) -> Option<String> {
    let constant = node.as_constant_read_node()?;
    Some(String::from_utf8_lossy(constant.name().as_slice()).into_owned())
}

pub(crate) fn json_value_code(ctx: &mut SqlLowerCtx<'_>, node: &ruby_prism::Node<'_>, env: &BTreeMap<String, VarType>) -> Option<String> {
    let expr = lower_expr(ctx, node, env)?;
    Some(match expr.ty {
        VarType::Scalar(ScalarType::String) if expr.is_str_lit => expr.code,
        VarType::Scalar(ScalarType::String) => format!("({}).clone()", expr.code),
        VarType::Scalar(_) | VarType::U64 => expr.code,
        VarType::OptScalar(ScalarType::String) => format!("({}).clone()", expr.code),
        VarType::OptScalar(_) => expr.code,
        VarType::Nil => "serde_json::Value::Null".to_string(),
        _ => return None,
    })
}

pub(crate) fn payload_pairs(ctx: &mut SqlLowerCtx<'_>, args: &[(String, &ruby_prism::Node<'_>)], env: &BTreeMap<String, VarType>) -> Option<String> {
    let mut pairs = Vec::new();
    for (key, node) in args {
        pairs.push(format!("{}: {}", rust_str(key), json_value_code(ctx, node, env)?));
    }
    Some(pairs.join(", "))
}

pub(crate) fn payload_json(pairs: &str) -> String {
    if pairs.is_empty() { "String::from(\"{}\")".to_string() } else { format!("serde_json::json!({{ {pairs} }}).to_string()") }
}

fn duration_delay_secs(node: &ruby_prism::Node<'_>) -> Option<i64> {
    r2r_core::parse_duration_node(node)
        .ok()
        .flatten()
        .and_then(|d| d.secs_exact())
        .filter(|&s| s >= 0)
}

pub(crate) fn enqueue_with_opts_code(
    ec: &EmitCtx<'_>,
    job_name: &str,
    delay_node: Option<&ruby_prism::Node<'_>>,
    args: &[(String, ruby_prism::Node<'_>)],
    env: &BTreeMap<String, VarType>,
    ctx: &mut SqlLowerCtx<'_>,
) -> Option<String> {
    let mut wait_node: Option<&ruby_prism::Node<'_>> = None;
    let mut wait_until_node: Option<&ruby_prism::Node<'_>> = None;
    let mut priority_node: Option<&ruby_prism::Node<'_>> = None;
    let mut ck_node: Option<&ruby_prism::Node<'_>> = None;
    let mut batch_node: Option<&ruby_prism::Node<'_>> = None;
    let mut payload_args: Vec<(String, &ruby_prism::Node<'_>)> = Vec::new();
    for (k, v) in args {
        match k.as_str() {
            "wait" => wait_node = Some(v),
            "wait_until" => wait_until_node = Some(v),
            "priority" => priority_node = Some(v),
            "concurrency_key" => ck_node = Some(v),
            "batch_id" => batch_node = Some(v),
            _ => payload_args.push((k.clone(), v)),
        }
    }
    let payload = payload_json(&payload_pairs(ctx, &payload_args, env)?);
    let delay = if let Some(node) = delay_node {
        if let Some(secs) = duration_delay_secs(node) {
            format!("{secs}i64")
        } else {
            format!("({}) as i64", lower_expr(ctx, node, env)?.code)
        }
    } else if let Some(ref node) = wait_node {
        if let Some(secs) = duration_delay_secs(node) {
            format!("{secs}i64")
        } else {
            format!("({}) as i64", lower_expr(ctx, node, env)?.code)
        }
    } else if let Some(ref node) = wait_until_node {
        format!("((({}) as i64) - crate::jobs::now_unix_secs()).max(0)", lower_expr(ctx, node, env)?.code)
    } else {
        "0i64".to_string()
    };
    let literal = rust_str(job_name);
    let priority = match priority_node {
        Some(ref node) => format!("({}) as i32", lower_expr(ctx, node, env)?.code),
        None => format!("crate::jobs::job_priority({literal})"),
    };
    let batch_opt = match batch_node {
        Some(ref node) => format!("Some(({}).as_str())", lower_string_expr(ctx, node, env)?),
        None => "None".to_string(),
    };
    let ck_opt = match ck_node {
        Some(ref node) => format!("Some(({}).as_str())", lower_string_expr(ctx, node, env)?),
        None => "None".to_string(),
    };
    let aw = ec.jobs_await();
    Some(format!(
        "crate::routes::job_store().enqueue_with_options(crate::jobs::job_queue_name({literal}), {literal}, &({payload}), crate::jobs::job_max_retries({literal}), {delay}, {priority}, {batch_opt}, {ck_opt}, None){aw}.unwrap_or(0)"
    ))
}

fn interpolate_mail_template(
    tmpl: &str,
    kw_args: &[(String, String)],
) -> String {
    let mut expr = format!("String::from({})", rust_str(tmpl));
    for (k, val_expr) in kw_args {
        let placeholder = format!("{{{k}}}");
        if tmpl.contains(&placeholder) {
            expr = format!("{expr}.replace({}, &({val_expr}).to_string())", rust_str(&placeholder));
        }
    }
    expr
}

/// Lower `Mailer.action(...).deliver_later` / `.deliver_now` or `deliver_mail(...)`.
pub(crate) fn mail_delivery_expr(
    ec: &EmitCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
    ctx: &mut SqlLowerCtx<'_>,
) -> Option<(String, bool)> {
    if !ec.ir.has_jobs() {
        return None;
    }
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (mailer, mail, kw_map, pos_args, is_later) = if name == "deliver_later" || name == "deliver_now" {
        let recv = call.receiver()?.as_call_node()?;
        let mailer_name = constant_name(&recv.receiver()?)?;
        let action_name = std::str::from_utf8(recv.name().as_slice()).ok()?.to_string();
        let (_, outer_kw) = split_call_args(call)?;
        let (inner_pos, mut inner_kw) = split_call_args(&recv)?;
        for (k, v) in outer_kw {
            inner_kw.insert(k, v);
        }
        (mailer_name, action_name, inner_kw, inner_pos, name == "deliver_later")
    } else if name == "deliver_mail" && call.receiver().is_none() {
        let (pos, kw) = split_call_args(call)?;
        let mailer_name = prism_util::as_symbol_or_string(pos.first()?)?;
        let action_name = prism_util::as_symbol_or_string(pos.get(1)?)?;
        let later_flag = kw.get("later").and_then(prism_util::as_bool).unwrap_or(false);
        (mailer_name, action_name, kw, pos, later_flag)
    } else {
        return None;
    };
    let spec = ec.ir.jobs.mailers.iter().find(|m| m.name == mailer);
    let mail_spec = spec.and_then(|m| m.mails.iter().find(|x| x.name == mail));
    let from = spec.map(|m| m.from.clone()).unwrap_or_else(|| "noreply@sokuryu.local".to_string());
    let to_expr = if let Some(node) = kw_map.get("to") {
        lower_string_expr(ctx, node, env)?
    } else if name == "deliver_mail" {
        lower_string_expr(ctx, pos_args.get(2)?, env)?
    } else {
        "String::new()".to_string()
    };
    let mut interp_args: Vec<(String, String)> = Vec::new();
    let mut payload_pairs_vec: Vec<String> = vec![format!("\"to\": {to_expr}")];
    for (k, v) in &kw_map {
        if matches!(k.as_str(), "to" | "subject" | "body" | "text" | "html" | "later" | "wait" | "wait_until") {
            continue;
        }
        let val_code = json_value_code(ctx, v, env)?;
        interp_args.push((k.clone(), val_code.clone()));
        payload_pairs_vec.push(format!("{}: {}", rust_str(k), val_code));
    }
    let subject = match kw_map.get("subject") {
        Some(node) => lower_string_expr(ctx, node, env)?,
        None => interpolate_mail_template(mail_spec.map(|x| x.subject.as_str()).unwrap_or(&mail), &interp_args),
    };
    let text_body = match kw_map.get("body").or_else(|| kw_map.get("text")).or_else(|| if name == "deliver_mail" { pos_args.get(3) } else { None }) {
        Some(node) => lower_string_expr(ctx, node, env)?,
        None => interpolate_mail_template(mail_spec.map(|x| x.body.as_str()).unwrap_or(""), &interp_args),
    };
    let html_body = match kw_map.get("html") {
        Some(node) => lower_string_expr(ctx, node, env)?,
        None => match mail_spec.and_then(|x| x.html_body.as_deref()) {
            Some(tmpl) => interpolate_mail_template(tmpl, &interp_args),
            None => "String::new()".to_string(),
        },
    };
    let atts: Vec<String> = mail_spec
        .map(|m| m.attachments.iter().map(|a| format!(
            "crate::jobs::MailAttachment {{ filename: String::from({}), content_type: String::from({}), data: Vec::new() }}",
            rust_str(&a.filename), rust_str(&a.content_type)
        )).collect())
        .unwrap_or_default();
    let att_vec = if atts.is_empty() { "Vec::new()".to_string() } else { format!("vec![{}]", atts.join(", ")) };
    let msg_expr = format!(
        "crate::jobs::MailMessage {{ id: 0, mailer: String::from({}), mail: String::from({}), from: String::from({}), subject: {subject}, text_body: {text_body}, html_body: {html_body}, payload_json: serde_json::json!({{ {} }}).to_string(), sent_at_unix: 0, attachments: {att_vec} }}",
        rust_str(&mailer), rust_str(&mail), rust_str(&from), payload_pairs_vec.join(", ")
    );
    if is_later {
        let delay = if let Some(node) = kw_map.get("wait") {
            if let Some(secs) = duration_delay_secs(node) {
                format!("{secs}i64")
            } else {
                format!("({}) as i64", lower_expr(ctx, node, env)?.code)
            }
        } else if let Some(node) = kw_map.get("wait_until") {
            format!("((({}) as i64) - crate::jobs::now_unix_secs()).max(0)", lower_expr(ctx, node, env)?.code)
        } else {
            "0i64".to_string()
        };
        let aw = ec.jobs_await();
        let code = format!(
            "{{ let __msg = {msg_expr}; let __payload = serde_json::to_string(&__msg).unwrap_or_default(); crate::routes::job_store().enqueue_with_options(\"mailers\", \"__sokuryu_mail_delivery\", &__payload, 3, {delay}, 0, None, None, None){aw}.unwrap_or(0) }}"
        );
        Some((code, true))
    } else {
        Some((format!("crate::jobs::deliver_mail_async(crate::routes::mail_inbox(), {msg_expr}).await"), false))
    }
}

/// Lower `SokuryuBatch.create(...)` and `SokuryuBatch.enqueue(...)` calls.
pub(crate) fn sokuryu_batch_expr(
    ec: &EmitCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
    ctx: &mut SqlLowerCtx<'_>,
) -> Option<String> {
    if !ec.ir.has_jobs() {
        return None;
    }
    let recv = call.receiver()?;
    if constant_name(&recv).as_deref() != Some("SokuryuBatch") {
        return None;
    }
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    let aw = ec.jobs_await();
    if name == "create" {
        let id = lower_string_expr(ctx, kw.get("id").or_else(|| pos.first())?, env)?;
        let bname = match kw.get("name").or_else(|| pos.get(1)) {
            Some(n) => lower_string_expr(ctx, n, env)?,
            None => format!("({id}).clone()"),
        };
        let total = match kw.get("total").or_else(|| pos.get(2)) {
            Some(n) => format!("({}) as u64", lower_expr(ctx, n, env)?.code),
            None => "0u64".to_string(),
        };
        let on_complete = match kw.get("on_complete").and_then(prism_util::as_symbol_or_string) {
            Some(j) => format!("Some({})", rust_str(&j)),
            None => "None".to_string(),
        };
        let on_success = match kw.get("on_success").and_then(prism_util::as_symbol_or_string) {
            Some(j) => format!("Some({})", rust_str(&j)),
            None => "None".to_string(),
        };
        return Some(format!(
            "crate::routes::job_store().create_batch(&({id}), &({bname}), {total}, {on_complete}, {on_success}, \"{{}}\"){aw}",
        ));
    }
    if name == "enqueue" {
        let batch_id = lower_string_expr(ctx, pos.first()?, env)?;
        let job_name = prism_util::as_symbol_or_string(pos.get(1)?)?;
        let args_vec: Vec<(String, &ruby_prism::Node<'_>)> = kw.iter().map(|(k, v)| (k.clone(), v)).collect();
        let payload = payload_json(&payload_pairs(ctx, &args_vec, env)?);
        let jlit = rust_str(&job_name);
        return Some(format!(
            "crate::routes::job_store().enqueue_in_batch(&({batch_id}), crate::jobs::job_queue_name({jlit}), {jlit}, &({payload}), crate::jobs::job_max_retries({jlit}), 0i64){aw}.unwrap_or(0)"
        ));
    }
    None
}

pub(crate) fn emit_mail_handler_arm(ir: &AxumIr) -> String {
    let mut out = String::new();
    if !ir.jobs.mailers.is_empty() {
        out.push_str(&[
            "                \"__sokuryu_mail_delivery\" => {",
            "                    let msg: crate::jobs::MailMessage = job_payload(env)?;",
            "                    crate::jobs::deliver_mail_async(crate::routes::mail_inbox(), msg).await.map(|_| ())",
            "                },",
        ].join("\n"));
        out.push('\n');
    }
    if ir.t6.has_storage_analyzers() {
        out.push_str(&[
            "                \"__sokuryu_blob_analyze\" => {",
            "                    let payload: serde_json::Value = job_payload(env)?;",
            "                    let key = payload.get(\"key\").and_then(|v| v.as_str()).ok_or_else(|| \"missing key\".to_string())?;",
            "                    let ct = payload.get(\"content_type\").and_then(|v| v.as_str());",
            "                    crate::storage::global().analyze(key, ct).await.map(|_| ())",
            "                },",
        ].join("\n"));
        out.push('\n');
    }
    out
}

pub(crate) fn emit_sokuryu_worker_loop(ir: &AxumIr) -> String {
    let aw = if matches!(ir.jobs.backend, JobsBackend::Mysql | JobsBackend::Postgres) {
        ".await"
    } else {
        ""
    };
    let mut out = String::new();
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub fn spawn_sokuryu_worker_loop(");
    let _ = writeln!(out, "    store: crate::jobs::DurableJobStore,");
    let _ = writeln!(out, "    queues: Vec<String>,");
    let _ = writeln!(out, "    handler: std::sync::Arc<AppJobHandler>,");
    let _ = writeln!(out, "    mut shutdown: ::tokio::sync::watch::Receiver<bool>,");
    let _ = writeln!(out, ") -> ::tokio::task::JoinHandle<()> {{");
    let _ = writeln!(out, "    ::tokio::spawn(async move {{");
    let _ = writeln!(out, "        let poll = crate::jobs::worker_poll_interval();");
    let _ = writeln!(out, "        loop {{");
    let _ = writeln!(out, "            if *shutdown.borrow() {{ break; }}");
    let _ = writeln!(out, "            let q_refs: Vec<&str> = queues.iter().map(String::as_str).collect();");
    let _ = writeln!(out, "            let now = crate::jobs::now_unix_secs();");
    let _ = writeln!(out, "            match store.claim_next(&q_refs, now){aw} {{");
    let _ = writeln!(out, "                Ok(Some(env)) => {{");
    let _ = writeln!(out, "                    let lock_key = crate::jobs::job_concurrency_policy(&env.job_name).map(|pol| (crate::jobs::extract_concurrency_key(&env, pol.key), pol));");
    let _ = writeln!(out, "                    if let Some((ref k, pol)) = lock_key {{");
    let _ = writeln!(out, "                        if !store.acquire_concurrency_lock(k, pol.limit, pol.duration_secs, env.id, now){aw}.unwrap_or(false) {{");
    let _ = writeln!(out, "                            let _ = store.requeue_deferred(env.id, now.saturating_add(1)){aw};");
    let _ = writeln!(out, "                            continue;");
    let _ = writeln!(out, "                        }}");
    let _ = writeln!(out, "                    }}");
    let _ = writeln!(out, "                    let res = crate::jobs::AsyncJobHandler::handle(handler.as_ref(), &env).await;");
    let _ = writeln!(out, "                    if let Some((ref k, _)) = lock_key {{");
    let _ = writeln!(out, "                        let _ = store.release_concurrency_lock(k, env.id){aw};");
    let _ = writeln!(out, "                    }}");
    let _ = writeln!(out, "                    match res {{");
    let _ = writeln!(out, "                        Ok(()) => {{");
    let _ = writeln!(out, "                            let _ = store.ack(env.id){aw};");
    let _ = writeln!(out, "                            if let Some(ref bid) = env.batch_id {{");
    let _ = writeln!(out, "                                let _ = store.record_batch_job_outcome(bid, true){aw};");
    let _ = writeln!(out, "                            }}");
    let _ = writeln!(out, "                        }}");
    let _ = writeln!(out, "                        Err(err) => {{");
    let _ = writeln!(out, "                            let base = crate::jobs::job_backoff_secs(&env.job_name);");
    let _ = writeln!(out, "                            match crate::jobs::evaluate_failure(&env.job_name, &err, env.attempts, env.max_retries, base) {{");
    let _ = writeln!(out, "                                crate::jobs::FailureDecision::Discard {{ dlq }} => {{");
    let _ = writeln!(out, "                                    let _ = store.mark_discarded(env.id, &err, dlq, now){aw};");
    let _ = writeln!(out, "                                    if let Some(ref bid) = env.batch_id {{");
    let _ = writeln!(out, "                                        let _ = store.record_batch_job_outcome(bid, false){aw};");
    let _ = writeln!(out, "                                    }}");
    let _ = writeln!(out, "                                }}");
    let _ = writeln!(out, "                                crate::jobs::FailureDecision::Retry {{ wait_secs }} => {{");
    let _ = writeln!(out, "                                    let _ = store.retry_with_delay(env.id, &err, wait_secs, now){aw};");
    let _ = writeln!(out, "                                }}");
    let _ = writeln!(out, "                                crate::jobs::FailureDecision::Dead => {{");
    let _ = writeln!(out, "                                    let _ = store.mark_dead_with_dlq(env.id, &err, now){aw};");
    let _ = writeln!(out, "                                    if let Some(ref bid) = env.batch_id {{");
    let _ = writeln!(out, "                                        let _ = store.record_batch_job_outcome(bid, false){aw};");
    let _ = writeln!(out, "                                    }}");
    let _ = writeln!(out, "                                }}");
    let _ = writeln!(out, "                            }}");
    let _ = writeln!(out, "                        }}");
    let _ = writeln!(out, "                    }}");
    let _ = writeln!(out, "                    continue;");
    let _ = writeln!(out, "                }}");
    let _ = writeln!(out, "                Ok(None) | Err(_) => {{}}");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "            ::tokio::select! {{");
    let _ = writeln!(out, "                _ = ::tokio::time::sleep(poll) => {{}}");
    let _ = writeln!(out, "                changed = shutdown.changed() => {{");
    let _ = writeln!(out, "                    if changed.is_err() || *shutdown.borrow() {{ break; }}");
    let _ = writeln!(out, "                }}");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }})");
    let _ = writeln!(out, "}}");
    out
}
