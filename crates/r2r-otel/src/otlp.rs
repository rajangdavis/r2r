use crate::otlp_json::{parse_json, JsonVal};
use crate::span::{SpanAttr, SpanAttrValue, SpanKind, SpanRecord, SpanStatus};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Escape a string for safe inclusion inside a JSON string literal.
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Format a `SpanRecord` as a single-line structured JSON log record.
pub fn format_structured_log_line(span: &SpanRecord) -> String {
    let mut out = String::with_capacity(256);
    out.push('{');
    let _ = write!(
        out,
        "\"otel\":\"1.0\",\"service.name\":\"{}\",\"trace_id\":\"{}\",\"span_id\":\"{}\"",
        json_escape(&span.service_name),
        json_escape(&span.trace_id),
        json_escape(&span.span_id),
    );
    match &span.parent_span_id {
        Some(pid) => {
            let _ = write!(out, ",\"parent_span_id\":\"{}\"", json_escape(pid));
        }
        None => out.push_str(",\"parent_span_id\":null"),
    }
    let _ = write!(
        out,
        ",\"name\":\"{}\",\"kind\":\"{}\",\"start_time_unix_nano\":{},\"end_time_unix_nano\":{},\"duration_ms\":{:.3},\"status\":\"{}\"",
        json_escape(&span.name),
        span.kind.as_str(),
        span.start_time_unix_nano,
        span.end_time_unix_nano,
        span.duration_ms(),
        span.status.as_str(),
    );
    if let Some(msg) = span.status.message().filter(|m| !m.is_empty()) {
        let _ = write!(out, ",\"status.message\":\"{}\"", json_escape(msg));
    }
    for attr in &span.attributes {
        if matches!(
            attr.key.as_str(),
            "otel"
                | "service.name"
                | "trace_id"
                | "span_id"
                | "parent_span_id"
                | "name"
                | "kind"
                | "start_time_unix_nano"
                | "end_time_unix_nano"
                | "duration_ms"
                | "status"
                | "status.message"
        ) {
            continue;
        }
        let _ = write!(out, ",\"{}\":", json_escape(&attr.key));
        match &attr.value {
            SpanAttrValue::String(s) => {
                let _ = write!(out, "\"{}\"", json_escape(s));
            }
            SpanAttrValue::Int(i) => {
                let _ = write!(out, "{i}");
            }
            SpanAttrValue::Bool(b) => {
                out.push_str(if *b { "true" } else { "false" });
            }
        }
    }
    out.push('}');
    out
}

/// Encode a slice of spans into OTLP/HTTP JSON (`ExportTraceServiceRequest`),
/// grouped deterministically by `service_name`.
pub fn encode_otlp_http_json(spans: &[SpanRecord]) -> String {
    let mut by_service: BTreeMap<&str, Vec<&SpanRecord>> = BTreeMap::new();
    for span in spans {
        by_service
            .entry(span.service_name.as_str())
            .or_default()
            .push(span);
    }
    let mut out = String::with_capacity(128 + spans.len() * 256);
    out.push_str("{\"resourceSpans\":[");
    for (rs_idx, (svc, svc_spans)) in by_service.into_iter().enumerate() {
        if rs_idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"resource\":{{\"attributes\":[{{\"key\":\"service.name\",\"value\":{{\"stringValue\":\"{}\"}}}}]}},\"scopeSpans\":[{{\"scope\":{{\"name\":\"r2r-otel\",\"version\":\"0.1.0\"}},\"spans\":[",
            json_escape(svc)
        );
        for (s_idx, span) in svc_spans.into_iter().enumerate() {
            if s_idx > 0 {
                out.push(',');
            }
            encode_otlp_span(&mut out, span);
        }
        out.push_str("]}]}");
    }
    out.push_str("]}");
    out
}

fn encode_otlp_span(out: &mut String, span: &SpanRecord) {
    let parent = span.parent_span_id.as_deref().unwrap_or("");
    let _ = write!(
        out,
        "{{\"traceId\":\"{}\",\"spanId\":\"{}\",\"parentSpanId\":\"{}\",\"name\":\"{}\",\"kind\":{},\"startTimeUnixNano\":\"{}\",\"endTimeUnixNano\":\"{}\",\"attributes\":[",
        json_escape(&span.trace_id),
        json_escape(&span.span_id),
        json_escape(parent),
        json_escape(&span.name),
        span.kind.otlp_code(),
        span.start_time_unix_nano,
        span.end_time_unix_nano,
    );
    for (idx, attr) in span.attributes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"key\":\"{}\",\"value\":", json_escape(&attr.key));
        match &attr.value {
            SpanAttrValue::String(s) => {
                let _ = write!(out, "{{\"stringValue\":\"{}\"}}}}", json_escape(s));
            }
            SpanAttrValue::Int(i) => {
                let _ = write!(out, "{{\"intValue\":\"{i}\"}}}}");
            }
            SpanAttrValue::Bool(b) => {
                let b_str = if *b { "true" } else { "false" };
                let _ = write!(out, "{{\"boolValue\":{b_str}}}}}");
            }
        }
    }
    out.push_str("],\"status\":{\"code\":");
    let _ = write!(out, "{}", span.status.otlp_code());
    if let Some(msg) = span.status.message().filter(|m| !m.is_empty()) {
        let _ = write!(out, ",\"message\":\"{}\"", json_escape(msg));
    }
    out.push_str("}}");
}

/// Parsed plain-HTTP OTLP endpoint target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Plain-HTTP OTLP default port (this exporter intentionally rejects TLS URLs).
const DEFAULT_OTLP_HTTP_PORT: u16 = 80;

/// Parse an `http://` OTLP endpoint URL (defaults to port `80` and path `/v1/traces`).
pub fn parse_otlp_http_endpoint(raw: &str) -> Option<OtlpEndpoint> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("http://")?;
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == b' ' || b == b'\t')
    {
        return None;
    }
    let (host_port, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/v1/traces"),
    };
    if host_port.is_empty() {
        return None;
    }
    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let close = after_open.find(']')?;
        let h = &after_open[..close];
        if h.is_empty() {
            return None;
        }
        let tail = &after_open[close + 1..];
        let p = if tail.is_empty() {
            DEFAULT_OTLP_HTTP_PORT
        } else if let Some(port_str) = tail.strip_prefix(':') {
            port_str.parse::<u16>().ok()?
        } else {
            return None;
        };
        (h.to_string(), p)
    } else if let Some((h, port_str)) = host_port.rsplit_once(':') {
        if h.is_empty() {
            return None;
        }
        let p = port_str.parse::<u16>().ok()?;
        (h.to_string(), p)
    } else {
        (host_port.to_string(), DEFAULT_OTLP_HTTP_PORT)
    };
    let path = if raw_path.is_empty() || raw_path == "/" {
        "/v1/traces".to_string()
    } else {
        raw_path.to_string()
    };
    Some(OtlpEndpoint { host, port, path })
}

fn post_otlp_http(endpoint: &str, content_type: &str, body: &[u8]) -> Result<(), String> {
    let parsed = parse_otlp_http_endpoint(endpoint)
        .ok_or_else(|| format!("invalid OTLP HTTP endpoint: {endpoint}"))?;
    let timeout = Duration::from_secs(2);
    let addr = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve {}:{}: {e}", parsed.host, parsed.port))?
        .next()
        .ok_or_else(|| format!("no address resolved for {}:{}", parsed.host, parsed.port))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("failed to connect to {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let host_hdr = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        parsed.path,
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|e| format!("failed to write OTLP request headers: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("failed to write OTLP request body: {e}"))?;
    }
    let _ = stream.flush();

    let mut resp = [0u8; 512];
    let n = stream
        .read(&mut resp)
        .map_err(|e| format!("failed to read OTLP response: {e}"))?;
    let resp_head = std::str::from_utf8(&resp[..n]).unwrap_or("");
    let status_line = resp_head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP response from OTLP collector: {status_line}"))?;
    if (200..=299).contains(&status_code) {
        Ok(())
    } else {
        Err(format!("OTLP collector returned HTTP {status_code}"))
    }
}

/// Synchronously export spans as OTLP/HTTP JSON over HTTP/1.1 POST using pure
/// `std::net::TcpStream` with 2-second connect/read/write timeouts.
pub fn export_otlp_http(endpoint: &str, spans: &[SpanRecord]) -> Result<(), String> {
    let body = encode_otlp_http_json(spans);
    post_otlp_http(endpoint, "application/json", body.as_bytes())
}

/// Synchronously export spans as OTLP/HTTP Protobuf (`application/x-protobuf`)
/// over HTTP/1.1 POST using pure `std::net::TcpStream` with 2-second timeouts.
pub fn export_otlp_http_protobuf(endpoint: &str, spans: &[SpanRecord]) -> Result<(), String> {
    let body = crate::otlp_proto::encode_otlp_protobuf(spans);
    post_otlp_http(endpoint, "application/x-protobuf", &body)
}

fn parse_otlp_attr(item: &JsonVal) -> Option<SpanAttr> {
    let key = item.field("key")?.as_str()?.to_string();
    let val = item.field("value")?;
    let attr_val = if let Some(s) = val.field("stringValue").and_then(JsonVal::as_str) {
        SpanAttrValue::String(s.to_string())
    } else if let Some(i) = val.field("intValue").and_then(JsonVal::as_i64) {
        SpanAttrValue::Int(i)
    } else if let Some(b) = val.field("boolValue").and_then(JsonVal::as_bool) {
        SpanAttrValue::Bool(b)
    } else if let Some(JsonVal::Num(n)) = val.field("doubleValue") {
        SpanAttrValue::String(n.clone())
    } else {
        return None;
    };
    Some(SpanAttr {
        key,
        value: attr_val,
    })
}

/// Parse an OTLP/HTTP JSON trace payload (`ExportTraceServiceRequest`) into `SpanRecord`s
/// using a pure-`std` JSON parser.
pub fn parse_otlp_http_json(body: &str) -> Result<Vec<SpanRecord>, String> {
    let root = parse_json(body)?;
    if root.as_obj().is_none() {
        return Err("OTLP payload root must be a JSON object".to_string());
    }
    let Some(resource_spans) = root.field("resourceSpans").and_then(JsonVal::as_arr) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for rs in resource_spans {
        let mut service_name = "unknown".to_string();
        if let Some(attrs) = rs
            .field("resource")
            .and_then(|r| r.field("attributes"))
            .and_then(JsonVal::as_arr)
        {
            for attr in attrs {
                if attr.field("key").and_then(JsonVal::as_str) == Some("service.name") {
                    if let Some(s) = attr
                        .field("value")
                        .and_then(|v| v.field("stringValue"))
                        .and_then(JsonVal::as_str)
                    {
                        if !s.is_empty() {
                            service_name = s.to_string();
                        }
                    }
                }
            }
        }
        let Some(scope_spans) = rs.field("scopeSpans").and_then(JsonVal::as_arr) else {
            continue;
        };
        for ss in scope_spans {
            let Some(spans) = ss.field("spans").and_then(JsonVal::as_arr) else {
                continue;
            };
            for sp in spans {
                let trace_id = sp
                    .field("traceId")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("")
                    .to_string();
                let span_id = sp
                    .field("spanId")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("")
                    .to_string();
                if trace_id.is_empty() || span_id.is_empty() {
                    continue;
                }
                let parent_span_id = sp
                    .field("parentSpanId")
                    .and_then(JsonVal::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let name = sp
                    .field("name")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("span")
                    .to_string();
                let kind = sp
                    .field("kind")
                    .and_then(JsonVal::as_i64)
                    .map(|k| SpanKind::from_otlp_code(u8::try_from(k).unwrap_or(1)))
                    .unwrap_or(SpanKind::Internal);
                let start_time_unix_nano = sp
                    .field("startTimeUnixNano")
                    .and_then(JsonVal::as_u128)
                    .unwrap_or(0);
                let end_time_unix_nano = sp
                    .field("endTimeUnixNano")
                    .and_then(JsonVal::as_u128)
                    .unwrap_or(start_time_unix_nano)
                    .max(start_time_unix_nano);
                let status = match sp.field("status") {
                    Some(st) => {
                        let code = st.field("code").and_then(JsonVal::as_i64).unwrap_or(0);
                        let msg = st
                            .field("message")
                            .and_then(JsonVal::as_str)
                            .unwrap_or("")
                            .to_string();
                        match code {
                            1 => SpanStatus::Ok,
                            2 => SpanStatus::Error(msg),
                            _ => SpanStatus::Unset,
                        }
                    }
                    None => SpanStatus::Unset,
                };
                let attributes = sp
                    .field("attributes")
                    .and_then(JsonVal::as_arr)
                    .map(|arr| arr.iter().filter_map(parse_otlp_attr).collect())
                    .unwrap_or_default();
                out.push(SpanRecord {
                    trace_id,
                    span_id,
                    parent_span_id,
                    service_name: service_name.clone(),
                    name,
                    kind,
                    start_time_unix_nano,
                    end_time_unix_nano,
                    status,
                    attributes,
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_otlp_endpoint_bracketed_ipv6_defaults_and_ports() {
        let ep = parse_otlp_http_endpoint("http://[::1]/v1/traces").expect("ipv6 default port");
        assert_eq!(ep.host, "::1");
        assert_eq!(ep.port, 80);
        assert_eq!(ep.path, "/v1/traces");

        let ep = parse_otlp_http_endpoint("http://[::1]").expect("ipv6 no path");
        assert_eq!(ep.port, 80);
        assert_eq!(ep.path, "/v1/traces");

        let ep = parse_otlp_http_endpoint("http://[::1]:4318/v1/traces").expect("ipv6 explicit port");
        assert_eq!(ep.port, 4318);
        assert_eq!(ep.path, "/v1/traces");

        // Only plain HTTP is supported by this exporter; malformed tails are rejected.
        assert_eq!(parse_otlp_http_endpoint("https://[::1]/v1/traces"), None);
        assert_eq!(parse_otlp_http_endpoint("http://[::1]suffix"), None);
        assert_eq!(parse_otlp_http_endpoint("http://[::1]:"), None);
    }
}
