//! Async job handler emission (`AsyncJobHandler`, `run_job_once_async`, async worker loop).

use crate::ir::JobsBackend;
use std::fmt::Write as _;

/// Emit `run_job_once_async` and `spawn_async_worker_loop` for the selected backend.
pub(crate) fn emit_async_worker_loop(backend: JobsBackend, enable_otel: bool, out: &mut String) {
    let aw = if matches!(backend, JobsBackend::Mysql | JobsBackend::Postgres) { ".await" } else { "" };
    emit_run_job_once_async(aw, out);
    emit_spawn_async_worker_loop(aw, enable_otel, out);
}

fn emit_run_job_once_async(aw: &str, out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub async fn run_job_once_async(");
    let _ = writeln!(out, "    store: &DurableJobStore,");
    let _ = writeln!(out, "    queues: &[&str],");
    let _ = writeln!(out, "    handler: &dyn AsyncJobHandler,");
    let _ = writeln!(out, "    backoff_secs: u64,");
    let _ = writeln!(out, ") -> Result<bool, String> {{");
    let _ = writeln!(out, "    match store.claim_next(queues, now_unix_secs()){aw}? {{");
    let _ = writeln!(out, "        Some(env) => {{");
    let _ = writeln!(out, "            match handler.handle(&env).await {{");
    let _ = writeln!(out, "                Ok(()) => {{ store.ack(env.id){aw}?; }}");
    let _ = writeln!(out, "                Err(err) => {{ store.fail_or_retry(env.id, &err, backoff_secs, now_unix_secs()){aw}?; }}");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "            Ok(true)");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        None => Ok(false),");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}\n");
}

fn emit_spawn_async_worker_loop(aw: &str, enable_otel: bool, out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub fn spawn_async_worker_loop(");
    let _ = writeln!(out, "    store: DurableJobStore,");
    let _ = writeln!(out, "    queues: Vec<String>,");
    let _ = writeln!(out, "    handler: std::sync::Arc<dyn AsyncJobHandler>,");
    let _ = writeln!(out, "    mut shutdown: ::tokio::sync::watch::Receiver<bool>,");
    let _ = writeln!(out, ") -> ::tokio::task::JoinHandle<()> {{");
    let _ = writeln!(out, "    ::tokio::spawn(async move {{");
    let _ = writeln!(out, "        let poll = worker_poll_interval();");
    let _ = writeln!(out, "        loop {{");
    let _ = writeln!(out, "            if *shutdown.borrow() {{ break; }}");
    let _ = writeln!(out, "            let q_refs: Vec<&str> = queues.iter().map(String::as_str).collect();");
    let _ = writeln!(out, "            match store.claim_next(&q_refs, now_unix_secs()){aw} {{");
    let _ = writeln!(out, "                Ok(Some(env)) => {{");
    if enable_otel {
        let _ = writeln!(out, "                    let __job_ctx = match env.traceparent.as_deref().and_then(crate::otel::parse_traceparent) {{");
        let _ = writeln!(out, "                        Some((tid, psid, flags)) => crate::otel::child_context(&crate::otel::TraceContext {{");
        let _ = writeln!(out, "                            trace_id: tid, span_id: psid, parent_span_id: None, trace_flags: flags,");
        let _ = writeln!(out, "                        }}),");
        let _ = writeln!(out, "                        None => crate::otel::new_root_context(),");
        let _ = writeln!(out, "                    }};");
        let _ = writeln!(out, "                    let __t0 = crate::otel::unix_time_nanos();");
        let _ = writeln!(out, "                    let __res = crate::otel::with_trace_context(__job_ctx.clone(), handler.handle(&env)).await;");
        let _ = writeln!(out, "                    let __t1 = crate::otel::unix_time_nanos();");
        let _ = writeln!(out, "                    let __ok = __res.is_ok();");
        let _ = writeln!(out, "                    let __err = __res.as_ref().err().cloned();");
        let _ = writeln!(out, "                    let __id_str = env.id.to_string();");
        let _ = writeln!(out, "                    let __att_str = env.attempts.to_string();");
        let _ = writeln!(out, "                    crate::otel::record_span_with_context(");
        let _ = writeln!(out, "                        &__job_ctx, \"job.process\", 5, __t0, __t1, __ok, __err.as_deref(),");
        let _ = writeln!(out, "                        &[");
        let _ = writeln!(out, "                            (\"messaging.system\", \"r2r-jobs\"),");
        let _ = writeln!(out, "                            (\"messaging.destination.name\", &env.queue),");
        let _ = writeln!(out, "                            (\"r2r.job.name\", &env.job_name),");
        let _ = writeln!(out, "                            (\"r2r.job.id\", &__id_str),");
        let _ = writeln!(out, "                            (\"r2r.job.attempt\", &__att_str),");
        let _ = writeln!(out, "                        ],");
        let _ = writeln!(out, "                    );");
        let _ = writeln!(out, "                    match __res {{");
    } else {
        let _ = writeln!(out, "                    match handler.handle(&env).await {{");
    }
    let _ = writeln!(out, "                        Ok(()) => {{ let _ = store.ack(env.id){aw}; }}");
    let _ = writeln!(out, "                        Err(err) => {{");
    let _ = writeln!(out, "                            let base = job_backoff_secs(&env.job_name);");
    let _ = writeln!(out, "                            let _ = store.fail_or_retry(env.id, &err, base, now_unix_secs()){aw};");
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
    let _ = writeln!(out);
}
