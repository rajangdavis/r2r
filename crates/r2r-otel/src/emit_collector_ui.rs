pub(crate) const COLLECTOR_UI_AND_ROUTES: &str = r##"
fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn percent_encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(byte as char),
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

fn kind_name(kind: i64) -> &'static str {
    match kind {
        2 => "SERVER",
        3 => "CLIENT",
        4 => "PRODUCER",
        5 => "CONSUMER",
        _ => "INTERNAL",
    }
}

fn status_name(code: i64) -> &'static str {
    match code {
        1 => "OK",
        2 => "ERROR",
        _ => "UNSET",
    }
}

impl OtelCollectorState {
    pub fn list_services(&self) -> Vec<String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut stmt) = conn.prepare("SELECT DISTINCT service_name FROM otel_spans ORDER BY service_name ASC") else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) else {
            return Vec::new();
        };
        rows.filter_map(Result::ok).collect()
    }

    pub fn list_traces(&self, service: Option<&str>, errors_only: bool, limit: usize) -> Vec<TraceSummary> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut sql = String::from(
            "SELECT trace_id, MIN(service_name), MIN(CASE WHEN parent_span_id IS NULL THEN name END), MIN(name), COUNT(*), SUM(CASE WHEN status_code = 2 THEN 1 ELSE 0 END), MIN(start_time_unix_nano), MAX(end_time_unix_nano) FROM otel_spans",
        );
        let mut conds: Vec<&str> = Vec::new();
        if service.is_some() {
            conds.push("service_name = ?1");
        }
        if !conds.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conds.join(" AND "));
        }
        sql.push_str(" GROUP BY trace_id");
        if errors_only {
            sql.push_str(" HAVING SUM(CASE WHEN status_code = 2 THEN 1 ELSE 0 END) > 0");
        }
        let _ = write!(sql, " ORDER BY MIN(start_time_unix_nano) DESC LIMIT {}", limit.min(200));

        let Ok(mut stmt) = conn.prepare(&sql) else {
            return Vec::new();
        };
        let map_row = |row: &::rusqlite::Row<'_>| -> ::rusqlite::Result<TraceSummary> {
            let trace_id: String = row.get(0)?;
            let service_name: String = row.get(1)?;
            let root_name: Option<String> = row.get(2)?;
            let fallback_name: String = row.get(3)?;
            let span_count: i64 = row.get(4)?;
            let error_count: i64 = row.get(5)?;
            let min_start: i64 = row.get(6)?;
            let max_end: i64 = row.get(7)?;
            Ok(TraceSummary {
                trace_id,
                service_name,
                root_name: root_name.unwrap_or(fallback_name),
                span_count,
                error_count,
                duration_us: max_end.saturating_sub(min_start) / 1_000,
                start_time_unix_nano: min_start,
            })
        };
        let rows = if let Some(svc) = service {
            stmt.query_map([svc], map_row).ok()
        } else {
            stmt.query_map([], map_row).ok()
        };
        rows.map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default()
    }

    pub fn trace_spans(&self, trace_id: &str) -> Vec<StoredSpan> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut stmt) = conn.prepare(
            "SELECT trace_id, span_id, parent_span_id, service_name, name, kind, start_time_unix_nano, end_time_unix_nano, duration_us, status_code, status_message, attributes_json FROM otel_spans WHERE trace_id = ?1 ORDER BY start_time_unix_nano ASC, id ASC",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([trace_id], |row| {
            Ok(StoredSpan {
                trace_id: row.get(0)?,
                span_id: row.get(1)?,
                parent_span_id: row.get(2)?,
                service_name: row.get(3)?,
                name: row.get(4)?,
                kind: row.get(5)?,
                start_time_unix_nano: row.get(6)?,
                end_time_unix_nano: row.get(7)?,
                duration_us: row.get(8)?,
                status_code: row.get(9)?,
                status_message: row.get(10)?,
                attributes_json: row.get(11)?,
            })
        }) else {
            return Vec::new();
        };
        rows.filter_map(Result::ok).collect()
    }
}

#[derive(Default, ::serde::Deserialize)]
struct TraceFilterQuery {
    service: Option<String>,
    status: Option<String>,
}

const COLLECTOR_CSS: &str = "body{font-family:system-ui,sans-serif;max-width:1100px;margin:1.5rem auto;padding:0 1rem;color:#111;background:#fafafa}\
header{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #111;padding-bottom:.6rem;margin-bottom:1rem}\
nav{display:flex;flex-wrap:wrap;gap:.5rem;margin-bottom:1rem;font-size:.875rem}\
nav a{padding:.25rem .6rem;border:1px solid #a1a1aa;border-radius:4px;text-decoration:none;color:#111;background:#fff}\
nav a.active{background:#111;color:#fff;border-color:#111}\
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #d4d4d8;font-size:.875rem}\
th,td{padding:.5rem .6rem;border-bottom:1px solid #e4e4e7;text-align:left;vertical-align:top}\
th{background:#f4f4f5;font-weight:600}\
.err{color:#b91c1c;font-weight:700}.ok{color:#15803d;font-weight:600}\
.bar-track{position:relative;height:14px;background:#f4f4f5;border-radius:3px;min-width:180px}\
.bar-fill{position:absolute;top:0;bottom:0;background:#2563eb;border-radius:3px;min-width:2px}\
.bar-fill.err{background:#dc2626}\
button{background:#111;color:#fff;border:0;padding:.4rem .85rem;border-radius:4px;cursor:pointer}\
code{font-family:ui-monospace,monospace;font-size:.82rem}";

fn render_traces_list_html(
    traces: &[TraceSummary],
    services: &[String],
    active_service: Option<&str>,
    errors_only: bool,
) -> String {
    let mut html = String::with_capacity(2048 + traces.len() * 256);
    let _ = write!(
        html,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sokuryu Traces</title><style>{COLLECTOR_CSS}</style></head><body>"
    );
    let _ = write!(
        html,
        "<header><h1>Sokuryu Traces ({})</h1><form method=\"post\" action=\"{COLLECTOR_MOUNT_PREFIX}/clear\"><button type=\"submit\">Clear Traces</button></form></header>",
        traces.len()
    );
    html.push_str("<nav>");
    let all_cls = if active_service.is_none() && !errors_only { " class=\"active\"" } else { "" };
    let _ = write!(html, "<a href=\"{COLLECTOR_MOUNT_PREFIX}\"{all_cls}>All</a>");
    let err_cls = if errors_only { " class=\"active\"" } else { "" };
    let _ = write!(html, "<a href=\"{COLLECTOR_MOUNT_PREFIX}?status=error\"{err_cls}>Errors Only</a>");
    for svc in services {
        let cls = if active_service == Some(svc.as_str()) { " class=\"active\"" } else { "" };
        let esc = escape_html(svc);
        let query = percent_encode_query_component(svc);
        let _ = write!(html, "<a href=\"{COLLECTOR_MOUNT_PREFIX}?service={query}\"{cls}>{esc}</a>");
    }
    html.push_str("</nav>");
    if traces.is_empty() {
        html.push_str("<p>No collected traces yet.</p>");
    } else {
        html.push_str("<table><thead><tr><th>Trace</th><th>Service</th><th>Root Span</th><th>Spans</th><th>Status</th><th>Duration</th></tr></thead><tbody>");
        for tr in traces {
            let short_tid: String = tr.trace_id.chars().take(12).collect();
            let status_html = if tr.error_count > 0 {
                format!("<span class=\"err\">ERROR ({})</span>", tr.error_count)
            } else {
                "<span class=\"ok\">OK</span>".to_string()
            };
            let _ = write!(
                html,
                "<tr><td><a href=\"{COLLECTOR_MOUNT_PREFIX}/{}\"><code>{}</code></a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{:.2} ms</td></tr>",
                escape_html(&tr.trace_id),
                escape_html(&short_tid),
                escape_html(&tr.service_name),
                escape_html(&tr.root_name),
                tr.span_count,
                status_html,
                tr.duration_us as f64 / 1000.0,
            );
        }
        html.push_str("</tbody></table>");
    }
    html.push_str("</body></html>");
    html
}

fn span_depths(spans: &[StoredSpan]) -> BTreeMap<String, usize> {
    let parent_map: BTreeMap<&str, Option<&str>> = spans
        .iter()
        .map(|s| (s.span_id.as_str(), s.parent_span_id.as_deref()))
        .collect();
    let mut depths = BTreeMap::new();
    for s in spans {
        let mut depth = 0usize;
        let mut cur = s.parent_span_id.as_deref();
        while let Some(pid) = cur {
            if depth >= 16 || !parent_map.contains_key(pid) {
                break;
            }
            depth += 1;
            cur = parent_map.get(pid).copied().flatten();
        }
        depths.insert(s.span_id.clone(), depth);
    }
    depths
}

fn render_trace_waterfall_html(trace_id: &str, spans: &[StoredSpan]) -> String {
    let mut html = String::with_capacity(2048 + spans.len() * 384);
    let min_start = spans.iter().map(|s| s.start_time_unix_nano).min().unwrap_or(0);
    let max_end = spans.iter().map(|s| s.end_time_unix_nano).max().unwrap_or(min_start);
    let total_ns = max_end.saturating_sub(min_start).max(1) as f64;
    let depths = span_depths(spans);
    let _ = write!(
        html,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Trace {}</title><style>{COLLECTOR_CSS}</style></head><body>",
        escape_html(trace_id)
    );
    let _ = write!(
        html,
        "<header><h1>Trace <code>{}</code> ({} spans, {:.2} ms)</h1><a href=\"{COLLECTOR_MOUNT_PREFIX}\">&larr; Back to Traces</a></header>",
        escape_html(trace_id),
        spans.len(),
        total_ns / 1_000_000.0,
    );
    html.push_str("<table><thead><tr><th>Span</th><th>Service</th><th>Kind</th><th>Waterfall</th><th>Duration</th><th>Status</th><th>Attributes</th></tr></thead><tbody>");
    for sp in spans {
        let depth = depths.get(&sp.span_id).copied().unwrap_or(0);
        let indent_px = depth * 16;
        let left_pct = ((sp.start_time_unix_nano.saturating_sub(min_start)) as f64 / total_ns * 100.0).clamp(0.0, 99.0);
        let width_pct = ((sp.end_time_unix_nano.saturating_sub(sp.start_time_unix_nano)) as f64 / total_ns * 100.0).clamp(1.0, 100.0 - left_pct);
        let bar_cls = if sp.status_code == 2 { "bar-fill err" } else { "bar-fill" };
        let st_cls = if sp.status_code == 2 { "err" } else { "ok" };
        let _ = write!(
            html,
            "<tr><td style=\"padding-left:{}px\"><strong>{}</strong></td><td>{}</td><td>{}</td><td><div class=\"bar-track\"><div class=\"{bar_cls}\" style=\"left:{left_pct:.2}%;width:{width_pct:.2}%\"></div></div></td><td>{:.2} ms</td><td><span class=\"{st_cls}\">{}</span></td><td><code>{}</code></td></tr>",
            indent_px + 8,
            escape_html(&sp.name),
            escape_html(&sp.service_name),
            kind_name(sp.kind),
            sp.duration_us as f64 / 1000.0,
            status_name(sp.status_code),
            escape_html(&sp.attributes_json),
        );
    }
    html.push_str("</tbody></table></body></html>");
    html
}

async fn handle_ingest(
    State(state): State<Arc<OtelCollectorState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !collector_allowed() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
        .unwrap_or_default();
    match media_type.as_str() {
        "application/x-protobuf" | "application/protobuf" => match state.ingest_otlp_protobuf(&body) {
            Ok(_accepted) => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/x-protobuf")],
                Vec::<u8>::new(),
            )
                .into_response(),
            Err(err) => (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                ::serde_json::json!({ "error": err }).to_string(),
            )
                .into_response(),
        },
        "application/x-r2r1-spans" => match state.ingest_r2r1_spool(&body) {
            Ok(accepted) => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                ::serde_json::json!({ "accepted": accepted }).to_string(),
            )
                .into_response(),
            Err(err) => (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                ::serde_json::json!({ "error": err }).to_string(),
            )
                .into_response(),
        },
        _ => match std::str::from_utf8(&body) {
            Ok(text) => match state.ingest_otlp_json(text) {
                Ok(accepted) => (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                    ::serde_json::json!({ "accepted": accepted }).to_string(),
                )
                    .into_response(),
                Err(err) => (
                    StatusCode::BAD_REQUEST,
                    [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                    ::serde_json::json!({ "error": err }).to_string(),
                )
                    .into_response(),
            },
            Err(err) => (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                ::serde_json::json!({ "error": format!("invalid UTF-8 OTLP JSON payload: {err}") })
                    .to_string(),
            )
                .into_response(),
        },
    }
}

async fn handle_traces_html(
    State(state): State<Arc<OtelCollectorState>>,
    Query(q): Query<TraceFilterQuery>,
) -> Response {
    if !collector_allowed() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let svc = q.service.as_deref().filter(|s| !s.trim().is_empty());
    let errors_only = q.status.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("error"));
    let traces = state.list_traces(svc, errors_only, 100);
    let services = state.list_services();
    let html = render_traces_list_html(&traces, &services, svc, errors_only);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response()
}

async fn handle_traces_json(
    State(state): State<Arc<OtelCollectorState>>,
    Query(q): Query<TraceFilterQuery>,
) -> Response {
    if !collector_allowed() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let svc = q.service.as_deref().filter(|s| !s.trim().is_empty());
    let errors_only = q.status.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("error"));
    let traces: Vec<::serde_json::Value> = state
        .list_traces(svc, errors_only, 100)
        .into_iter()
        .map(|t| {
            ::serde_json::json!({
                "trace_id": t.trace_id,
                "service_name": t.service_name,
                "root_name": t.root_name,
                "span_count": t.span_count,
                "error_count": t.error_count,
                "duration_us": t.duration_us,
                "start_time_unix_nano": t.start_time_unix_nano,
            })
        })
        .collect();
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        ::serde_json::json!({ "traces": traces }).to_string(),
    )
        .into_response()
}

async fn handle_trace_detail(
    State(state): State<Arc<OtelCollectorState>>,
    Path(raw_id): Path<String>,
) -> Response {
    if !collector_allowed() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (trace_id, as_json) = match raw_id.strip_suffix(".json") {
        Some(tid) => (tid, true),
        None => (raw_id.as_str(), false),
    };
    let spans = state.trace_spans(trace_id);
    if spans.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if as_json {
        let items: Vec<::serde_json::Value> = spans
            .into_iter()
            .map(|s| {
                ::serde_json::json!({
                    "trace_id": s.trace_id,
                    "span_id": s.span_id,
                    "parent_span_id": s.parent_span_id,
                    "service_name": s.service_name,
                    "name": s.name,
                    "kind": kind_name(s.kind),
                    "start_time_unix_nano": s.start_time_unix_nano,
                    "end_time_unix_nano": s.end_time_unix_nano,
                    "duration_us": s.duration_us,
                    "status": status_name(s.status_code),
                    "status_message": s.status_message,
                    "attributes_json": s.attributes_json,
                })
            })
            .collect();
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            ::serde_json::json!({ "trace_id": trace_id, "spans": items }).to_string(),
        )
            .into_response();
    }
    let html = render_trace_waterfall_html(trace_id, &spans);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response()
}

async fn handle_clear(State(state): State<Arc<OtelCollectorState>>, headers: HeaderMap) -> Response {
    if !collector_allowed() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let _ = state.clear();
    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"));
    if wants_json {
        return StatusCode::NO_CONTENT.into_response();
    }
    (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, COLLECTOR_MOUNT_PREFIX)],
    )
        .into_response()
}

/// Mount OTLP/HTTP ingest (POST /v1/traces and POST {mount_prefix}/v1/traces)
/// plus zero-JS trace list, JSON API, waterfall view, and clear endpoint.
pub fn otel_collector_router(state: Arc<OtelCollectorState>) -> Router {
    let prefixed_ingest = format!("{COLLECTOR_MOUNT_PREFIX}/v1/traces");
    let json_list = format!("{COLLECTOR_MOUNT_PREFIX}.json");
    let detail = format!("{COLLECTOR_MOUNT_PREFIX}/{{trace_id}}");
    let clear_path = format!("{COLLECTOR_MOUNT_PREFIX}/clear");
    let mut router = Router::new()
        .route("/v1/traces", post(handle_ingest))
        .route(COLLECTOR_MOUNT_PREFIX, get(handle_traces_html))
        .route(&json_list, get(handle_traces_json))
        .route(&detail, get(handle_trace_detail))
        .route(&clear_path, post(handle_clear));
    if prefixed_ingest != "/v1/traces" {
        router = router.route(&prefixed_ingest, post(handle_ingest));
    }
    router.with_state(state)
}
"##;

#[cfg(test)]
fn percent_encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(byte as char),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_component_percent_encodes_reserved_characters() {
        assert_eq!(
            percent_encode_query_component("svc&a=b%c d+e#f"),
            "svc%26a%3Db%25c%20d%2Be%23f"
        );
        assert_eq!(
            percent_encode_query_component("api-service.v1~beta"),
            "api-service.v1~beta"
        );
    }

    #[test]
    fn emitted_ui_percent_encodes_service_filter_links() {
        assert!(COLLECTOR_UI_AND_ROUTES.contains("fn percent_encode_query_component"));
        assert!(COLLECTOR_UI_AND_ROUTES.contains("?service={query}"));
        assert!(!COLLECTOR_UI_AND_ROUTES.contains("?service={esc}"));
    }
}
