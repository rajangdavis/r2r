//! Generated reverse-proxy fallback template source (kept out of the LOC-limited module).

pub(crate) const BODY: &str = r###"
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

enum Fail {
    Timeout,
    Bad(String),
}

struct Upstream {
    https: bool,
    host: String,
    port: u16,
    base_path: String,
}

fn has_forbidden_byte(value: &str) -> bool {
    value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn hop_by_hop(headers: &HeaderMap) -> Vec<String> {
    let mut set: Vec<String> = HOP_BY_HOP.iter().map(|s| (*s).to_string()).collect();
    for conn in headers.get_all("connection").iter().filter_map(|v| v.to_str().ok()) {
        for tok in conn.split(',') {
            let t = tok.trim().to_ascii_lowercase();
            if !t.is_empty() && !set.contains(&t) {
                set.push(t);
            }
        }
    }
    set
}

fn resolve_upstream() -> Result<Upstream, String> {
    let raw = if !UPSTREAM_LITERAL.is_empty() {
        UPSTREAM_LITERAL.to_string()
    } else if !UPSTREAM_ENV.is_empty() {
        std::env::var(UPSTREAM_ENV)
            .map_err(|_| format!("upstream env {UPSTREAM_ENV} is not set"))?
    } else {
        return Err("no upstream configured".to_string());
    };
    parse_base(&raw)
}

fn parse_base(url: &str) -> Result<Upstream, String> {
    if url.is_empty() {
        return Err("empty upstream URL".to_string());
    }
    if has_forbidden_byte(url) {
        return Err("upstream URL contains control bytes".to_string());
    }
    let sep = url
        .find("://")
        .ok_or_else(|| "upstream URL is missing a scheme".to_string())?;
    let scheme = &url[..sep];
    let https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err("upstream URL must use http:// or https://".to_string());
    };
    let rest = &url[sep + 3..];
    let auth_end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() {
        return Err("upstream URL is missing a host".to_string());
    }
    let mut base_path = rest[auth_end..].to_string();
    if let Some(hash) = base_path.find('#') {
        base_path.truncate(hash);
    }
    if base_path == "/" || base_path == "?" {
        base_path.clear();
    }
    if base_path.starts_with('?') {
        base_path.insert(0, '/');
    }
    if base_path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("upstream URL path contains control bytes".to_string());
    }
    let (host, port_text) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| "unterminated IPv6 host".to_string())?;
        let tail = &bracketed[end + 1..];
        let port = if tail.is_empty() {
            None
        } else {
            Some(
                tail.strip_prefix(':')
                    .ok_or_else(|| "invalid authority suffix".to_string())?,
            )
        };
        (&bracketed[..end], port)
    } else {
        if authority.matches(':').count() > 1 {
            return Err("IPv6 host must be bracketed".to_string());
        }
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'));
    if !host_ok {
        return Err("invalid upstream host".to_string());
    }
    let port = match port_text {
        Some(t) => t
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| "invalid upstream port".to_string())?,
        None if https => 443,
        None => 80,
    };
    if !https && !(ALLOW_HTTP_LOCAL && is_loopback_host(host)) {
        return Err("plain http:// upstream requires allow_http_local and a loopback host".to_string());
    }
    Ok(Upstream {
        https,
        host: host.to_string(),
        port,
        base_path,
    })
}

fn socket_host(up: &Upstream) -> String {
    let default_port = (up.https && up.port == 443) || (!up.https && up.port == 80);
    if up.host.contains(':') {
        if default_port {
            format!("[{}]", up.host)
        } else {
            format!("[{}]:{}", up.host, up.port)
        }
    } else if default_port {
        up.host.clone()
    } else {
        format!("{}:{}", up.host, up.port)
    }
}

fn build_wire(
    up: &Upstream,
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    if !path_and_query.starts_with('/') {
        return Err("request path must be absolute".to_string());
    }
    if path_and_query.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("request path contains illegal bytes".to_string());
    }
    let target = if up.base_path.is_empty() {
        path_and_query.to_string()
    } else {
        format!("{}{}", up.base_path.trim_end_matches('/'), path_and_query)
    };
    if target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("upstream target contains illegal bytes".to_string());
    }
    let incoming_host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let host_header = if PRESERVE_HOST {
        incoming_host.clone().unwrap_or_else(|| socket_host(up))
    } else {
        socket_host(up)
    };
    if has_forbidden_byte(&host_header) {
        return Err("invalid host header".to_string());
    }
    let xff_in = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter(|v| !has_forbidden_byte(v))
        .collect::<Vec<_>>()
        .join(", ");
    let peer_ip = peer
        .map(|p| p.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let xff = if xff_in.is_empty() {
        peer_ip
    } else {
        format!("{xff_in}, {peer_ip}")
    };
    let xfp = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !has_forbidden_byte(v))
        .unwrap_or("http")
        .to_string();
    let traceparent = current_traceparent_opt().or_else(|| {
        headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    });
    let dropped = hop_by_hop(headers);
    let mut wire = Vec::with_capacity(body.len() + 640);
    let head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
        method.as_str(),
        target,
        host_header,
        body.len()
    );
    wire.extend_from_slice(head.as_bytes());
    for (name, value) in headers.iter() {
        let lname = name.as_str();
        if lname.eq_ignore_ascii_case("host")
            || lname.eq_ignore_ascii_case("content-length")
            || lname.eq_ignore_ascii_case("x-forwarded-for")
            || lname.eq_ignore_ascii_case("x-forwarded-proto")
            || lname.eq_ignore_ascii_case("x-forwarded-host")
            || lname.eq_ignore_ascii_case("traceparent")
            || dropped.iter().any(|d| d.as_str() == lname)
        {
            continue;
        }
        let v = match value.to_str() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if has_forbidden_byte(v) {
            continue;
        }
        wire.extend_from_slice(name.as_str().as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(v.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    if PRESERVE_HOST {
        if let Some(ref h) = incoming_host {
            if !has_forbidden_byte(h) {
                wire.extend_from_slice(b"X-Forwarded-Host: ");
                wire.extend_from_slice(h.as_bytes());
                wire.extend_from_slice(b"\r\n");
            }
        }
    }
    wire.extend_from_slice(b"X-Forwarded-Proto: ");
    wire.extend_from_slice(xfp.as_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(b"X-Forwarded-For: ");
    wire.extend_from_slice(xff.as_bytes());
    wire.extend_from_slice(b"\r\n");
    if let Some(tp) = traceparent {
        if !has_forbidden_byte(&tp) {
            wire.extend_from_slice(b"traceparent: ");
            wire.extend_from_slice(tp.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
    }
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(body);
    Ok(wire)
}

fn map_io(e: std::io::Error) -> Fail {
    if matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        Fail::Timeout
    } else {
        Fail::Bad(format!("io error: {e}"))
    }
}

fn forward(
    up: Upstream,
    wire: Vec<u8>,
    is_head: bool,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), Fail> {
    let timeout = Duration::from_secs(TIMEOUT_SECS.max(1));
    let addrs: Vec<_> = (up.host.as_str(), up.port)
        .to_socket_addrs()
        .map_err(|e| Fail::Bad(format!("dns resolve failed: {e}")))?
        .collect();
    let mut last_err = String::from("no address for upstream host");
    let mut stream = None;
    for addr in addrs {
        if !up.https && !addr.ip().is_loopback() {
            continue;
        }
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut) => return Err(Fail::Timeout),
            Err(e) => last_err = format!("connect failed: {e}"),
        }
    }
    let tcp = stream.ok_or_else(|| Fail::Bad(last_err))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let _ = tcp.set_nodelay(true);
    let raw = if up.https {
        tls_exchange(&up.host, tcp, &wire)?
    } else {
        let mut tcp = tcp;
        tcp.write_all(&wire).map_err(map_io)?;
        tcp.flush().map_err(map_io)?;
        read_bounded(&mut tcp)?
    };
    parse_response(&raw, is_head)
}

fn tls_exchange(host: &str, tcp: TcpStream, wire: &[u8]) -> Result<Vec<u8>, Fail> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| Fail::Bad(e.to_string()))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let server_name = rustls_pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| Fail::Bad("invalid TLS server name".to_string()))?;
    let conn = rustls::ClientConnection::new(std::sync::Arc::new(cfg), server_name)
        .map_err(|e| Fail::Bad(e.to_string()))?;
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    stream.write_all(wire).map_err(map_io)?;
    stream.flush().map_err(map_io)?;
    read_bounded(&mut stream)
}

fn read_bounded<R: Read>(reader: &mut R) -> Result<Vec<u8>, Fail> {
    let limit = MAX_BODY_BYTES.saturating_add(64 * 1024);
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > limit {
                    return Err(Fail::Bad("upstream response exceeds max_body_bytes".to_string()));
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => return Err(Fail::Timeout),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(Fail::Bad(format!("read failed: {e}"))),
        }
    }
    Ok(out)
}

fn parse_response(raw: &[u8], is_head: bool) -> Result<(u16, Vec<(String, String)>, Vec<u8>), Fail> {
    let header_end = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| Fail::Bad("response headers incomplete".to_string()))?;
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| Fail::Bad("response headers are not UTF-8".to_string()))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| Fail::Bad("missing status line".to_string()))?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(Fail::Bad("unsupported response protocol".to_string()));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| Fail::Bad("invalid response status".to_string()))?;
    let mut headers = Vec::new();
    let mut chunked = false;
    let mut content_length = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b > 0x20 && b < 0x7f && b != b':')
        {
            continue;
        }
        if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse::<usize>().ok();
        }
        headers.push((name.to_string(), value.to_string()));
    }
    if is_head {
        return Ok((status, headers, Vec::new()));
    }
    let body_raw = &raw[header_end + 4..];
    let body = if chunked {
        decode_chunked(body_raw)?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(Fail::Bad(
                "upstream response exceeds max_body_bytes".to_string(),
            ));
        }
        if body_raw.len() < len {
            return Err(Fail::Bad("response body truncated".to_string()));
        }
        body_raw[..len].to_vec()
    } else {
        if body_raw.len() > MAX_BODY_BYTES {
            return Err(Fail::Bad("upstream response exceeds max_body_bytes".to_string()));
        }
        body_raw.to_vec()
    };
    Ok((status, headers, body))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_crlf(input: &[u8], from: usize) -> Option<usize> {
    find_subslice(&input[from..], b"\r\n").map(|i| i + from)
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>, Fail> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let line_end =
            find_crlf(input, pos).ok_or_else(|| Fail::Bad("chunk size line missing".to_string()))?;
        let line = std::str::from_utf8(&input[pos..line_end])
            .map_err(|_| Fail::Bad("invalid chunk size line".to_string()))?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| Fail::Bad("invalid chunk size".to_string()))?;
        pos = line_end + 2;
        if size == 0 {
            break;
        }
        if size > MAX_BODY_BYTES.saturating_sub(out.len()) {
            return Err(Fail::Bad("chunked body exceeds max_body_bytes".to_string()));
        }
        if size > input.len().saturating_sub(pos) {
            return Err(Fail::Bad("truncated chunked body".to_string()));
        }
        out.extend_from_slice(&input[pos..pos + size]);
        pos += size;
        if input.len() >= pos + 2 && &input[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

fn build_response(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> Response {
    let mut dropped: Vec<String> = HOP_BY_HOP.iter().map(|s| (*s).to_string()).collect();
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case("connection") {
            for tok in value.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() && !dropped.contains(&t) { dropped.push(t); }
            }
        }
    }
    let mut out_headers = HeaderMap::new();
    for (name, value) in headers {
        let lname = name.to_ascii_lowercase();
        if dropped.iter().any(|d| d.as_str() == lname) {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            out_headers.append(n, v);
        }
    }
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = code;
    *resp.headers_mut() = out_headers;
    resp
}

fn err_response(code: StatusCode, msg: &str) -> Response {
    Response::builder()
        .status(code)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Body::from(msg.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Axum fallback handler: proxy unhandled requests to the legacy upstream.
pub async fn handle_proxy_fallback(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let method = parts.method.clone();
    if !matches!(
        method,
        Method::GET
            | Method::HEAD
            | Method::POST
            | Method::PUT
            | Method::PATCH
            | Method::DELETE
            | Method::OPTIONS
    ) {
        return err_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let up = match resolve_upstream() {
        Ok(u) => u,
        Err(e) => return err_response(StatusCode::BAD_GATEWAY, &e),
    };
    let body_bytes = match to_bytes(body, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return err_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
    };
    let peer = parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0);
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();
    let is_head = method == Method::HEAD;
    let wire = match build_wire(
        &up,
        &method,
        &path_and_query,
        &parts.headers,
        peer,
        body_bytes.as_ref(),
    ) {
        Ok(w) => w,
        Err(e) => return err_response(StatusCode::BAD_GATEWAY, &e),
    };
    match tokio::task::spawn_blocking(move || forward(up, wire, is_head)).await {
        Ok(Ok((status, headers, body))) => build_response(status, headers, body),
        Ok(Err(Fail::Timeout)) => err_response(StatusCode::GATEWAY_TIMEOUT, "upstream timed out"),
        Ok(Err(Fail::Bad(e))) => err_response(StatusCode::BAD_GATEWAY, &e),
        Err(_) => err_response(StatusCode::BAD_GATEWAY, "proxy worker failed"),
    }
}
"###;
