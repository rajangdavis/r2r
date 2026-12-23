pub(crate) fn emit_record_span_fns(out: &mut String, emit_collector_hook: bool) {
    out.push_str(
        r##"
fn otel_kind_label(kind: u8) -> &'static str {
    match kind {
        2 => "SERVER",
        3 => "CLIENT",
        4 => "PRODUCER",
        5 => "CONSUMER",
        _ => "INTERNAL",
    }
}

pub fn record_span_with_context(
    ctx: &TraceContext,
    name: &str,
    kind: u8,
    start_ns: u128,
    end_ns: u128,
    ok: bool,
    err_msg: Option<&str>,
    attrs: &[(&str, &str)],
) {
    let end_ns = end_ns.max(start_ns);
    let duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
    let svc = service_name();
    let status_code = if ok { 1u8 } else { 2u8 };
    let status_label = if ok { "OK" } else { "ERROR" };

    let mut attrs_obj = ::serde_json::Map::new();
    let mut otlp_attrs = Vec::with_capacity(attrs.len());
    for &(k, v) in attrs {
        attrs_obj.insert(k.to_string(), ::serde_json::Value::String(v.to_string()));
        otlp_attrs.push(::serde_json::json!({
            "key": k,
            "value": { "stringValue": v }
        }));
    }
    let attrs_val = ::serde_json::Value::Object(attrs_obj);

    if std::env::var("SOKURYU_OTEL_LOG").ok().as_deref() != Some("off") {
        let record = ::serde_json::json!({
            "otel": "1.0",
            "service": svc,
            "trace_id": ctx.trace_id,
            "span_id": ctx.span_id,
            "parent_span_id": ctx.parent_span_id,
            "name": name,
            "kind": otel_kind_label(kind),
            "start_time_unix_nano": start_ns,
            "end_time_unix_nano": end_ns,
            "duration_ms": duration_ms,
            "status": { "code": status_label, "message": err_msg },
            "attributes": attrs_val,
        });
        eprintln!("{record}");
    }

    if let Ok(endpoint) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") {
        if !endpoint.trim().is_empty() {
            let status_json = match err_msg.filter(|m| !m.is_empty()) {
                Some(m) => ::serde_json::json!({ "code": status_code, "message": m }),
                None => ::serde_json::json!({ "code": status_code }),
            };
            let otlp_payload = ::serde_json::json!({
                "resourceSpans": [{
                    "resource": {
                        "attributes": [{
                            "key": "service.name",
                            "value": { "stringValue": svc }
                        }]
                    },
                    "scopeSpans": [{
                        "scope": { "name": "r2r-otel", "version": "1.0" },
                        "spans": [{
                            "traceId": ctx.trace_id,
                            "spanId": ctx.span_id,
                            "parentSpanId": ctx.parent_span_id.as_deref().unwrap_or(""),
                            "name": name,
                            "kind": kind,
                            "startTimeUnixNano": start_ns.to_string(),
                            "endTimeUnixNano": end_ns.to_string(),
                            "attributes": otlp_attrs,
                            "status": status_json,
                        }]
                    }]
                }]
            })
            .to_string();
            if let Ok(handle) = ::tokio::runtime::Handle::try_current() {
                handle.spawn(export_otlp_span_http(endpoint, otlp_payload));
            }
        }
    }
"##,
    );

    if emit_collector_hook {
        out.push_str(
            r##"
    dispatch_span_sink(EmittedSpan {
        trace_id: ctx.trace_id.clone(),
        span_id: ctx.span_id.clone(),
        parent_span_id: ctx.parent_span_id.clone(),
        service_name: svc,
        name: name.to_string(),
        kind,
        start_time_unix_nano: start_ns,
        end_time_unix_nano: end_ns,
        status_code,
        status_message: err_msg.map(str::to_string),
        attributes_json: attrs_val.to_string(),
    });
"##,
        );
    }

    out.push_str(
        r##"}

pub fn record_child_span(
    name: &str,
    kind: u8,
    start_ns: u128,
    end_ns: u128,
    ok: bool,
    err_msg: Option<&str>,
    attrs: &[(&str, &str)],
) {
    let ctx = current_trace_context()
        .map(|parent| child_context(&parent))
        .unwrap_or_else(new_root_context);
    record_span_with_context(&ctx, name, kind, start_ns, end_ns, ok, err_msg, attrs);
}
"##,
    );
}

pub(crate) fn emit_request_id_middleware(out: &mut String) {
    out.push_str(
        r##"
pub async fn apply_request_id(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let rid = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_request_id)
        .unwrap_or_else(otel_random_hex::<16>);
    req.extensions_mut().insert(RequestId(rid.clone()));
    if let Ok(hv) = axum::http::header::HeaderValue::from_str(&rid) {
        req.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-request-id"),
            hv,
        );
    }
    let mut res = next.run(req).await;
    if let Ok(hv) = axum::http::header::HeaderValue::from_str(&rid) {
        res.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-request-id"),
            hv,
        );
    }
    res
}
"##,
    );
}

pub(crate) fn emit_axum_trace_middleware(
    out: &mut String,
    has_request_id: bool,
    emit_collector_hook: bool,
) {
    out.push_str(
        r##"
pub async fn apply_trace(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let start_nanos = unix_time_nanos();
    let started = std::time::Instant::now();

    let (trace_id, parent_span_id, trace_flags) = req
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_traceparent)
        .map(|(tid, pid, flags)| (tid, Some(pid), flags))
        .unwrap_or_else(|| (otel_random_hex::<16>(), None, "01".to_string()));
    let span_id = otel_random_hex::<8>();
"##,
    );

    if has_request_id {
        out.push_str(
            r##"    let request_id = req
        .extensions()
        .get::<RequestId>()
        .map(|r| r.0.clone())
        .or_else(|| {
            req.headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_request_id)
        });
"##,
        );
    } else {
        out.push_str(
            r##"    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_request_id);
"##,
        );
    }

    out.push_str(
        r##"
    let ctx = TraceContext {
        trace_id: trace_id.clone(),
        span_id: span_id.clone(),
        parent_span_id: parent_span_id.clone(),
        trace_flags: trace_flags.clone(),
    };
    req.extensions_mut().insert(ctx.clone());

    let mut res = with_trace_context(ctx.clone(), next.run(req)).await;
    let tp = format_traceparent(&trace_id, &span_id, &trace_flags);
    if let Ok(hv) = axum::http::header::HeaderValue::from_str(&tp) {
        res.headers_mut().insert(
            axum::http::header::HeaderName::from_static("traceparent"),
            hv,
        );
    }

    let end_nanos = unix_time_nanos().max(start_nanos);
    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    let status_code = res.status().as_u16();
    let status_label = if status_code >= 500 { "ERROR" } else { "OK" };
    let span_name = format!("HTTP {method} {path}");
    let svc = service_name();

    if std::env::var("SOKURYU_OTEL_LOG").ok().as_deref() != Some("off") {
        let record = ::serde_json::json!({
            "otel": "1.0",
            "service": svc,
            "trace_id": trace_id,
            "span_id": span_id,
            "parent_span_id": parent_span_id,
            "request_id": request_id,
            "name": span_name,
            "kind": "SERVER",
            "start_time_unix_nano": start_nanos,
            "end_time_unix_nano": end_nanos,
            "duration_ms": duration_ms,
            "status": { "code": status_label },
            "attributes": {
                "http.request.method": method,
                "url.path": path,
                "http.response.status_code": status_code,
            }
        });
        eprintln!("{record}");
    }

    if let Ok(endpoint) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") {
        if !endpoint.trim().is_empty() {
            let otlp_payload = ::serde_json::json!({
                "resourceSpans": [{
                    "resource": {
                        "attributes": [{
                            "key": "service.name",
                            "value": { "stringValue": svc }
                        }]
                    },
                    "scopeSpans": [{
                        "scope": { "name": "r2r-otel", "version": "1.0" },
                        "spans": [{
                            "traceId": trace_id,
                            "spanId": span_id,
                            "parentSpanId": parent_span_id.as_deref().unwrap_or(""),
                            "name": span_name,
                            "kind": 2,
                            "startTimeUnixNano": start_nanos.to_string(),
                            "endTimeUnixNano": end_nanos.to_string(),
                            "attributes": [
                                { "key": "http.request.method", "value": { "stringValue": method } },
                                { "key": "url.path", "value": { "stringValue": path } },
                                { "key": "http.response.status_code", "value": { "intValue": status_code.to_string() } }
                            ],
                            "status": { "code": if status_code >= 500 { 2 } else { 1 } }
                        }]
                    }]
                }]
            })
            .to_string();
            ::tokio::spawn(export_otlp_span_http(endpoint, otlp_payload));
        }
    }
"##,
    );

    if emit_collector_hook {
        out.push_str(
            r##"
    let attrs_json = ::serde_json::json!({
        "http.request.method": method,
        "url.path": path,
        "http.response.status_code": status_code,
    })
    .to_string();
    dispatch_span_sink(EmittedSpan {
        trace_id,
        span_id,
        parent_span_id,
        service_name: svc,
        name: span_name,
        kind: 2,
        start_time_unix_nano: start_nanos,
        end_time_unix_nano: end_nanos,
        status_code: if status_code >= 500 { 2 } else { 1 },
        status_message: None,
        attributes_json: attrs_json,
    });
"##,
        );
    }

    out.push_str("\n    res\n}\n");
}
