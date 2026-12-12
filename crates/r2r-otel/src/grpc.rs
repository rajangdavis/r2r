#![forbid(unsafe_code)]

//! Zero-external-dependency OTLP/gRPC h2c exporter and Envoy ext_authz v3
//! protobuf wire codec for r2r-otel.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use r2r_zero::h2;
use r2r_zero::proto::{tag_len, varint_len, ProtoError, ProtoReader, ProtoWriter, WireType};

use crate::otlp_proto::encode_otlp_protobuf;
use crate::span::SpanRecord;

/// OTLP trace service export path.
pub const OTLP_TRACE_EXPORT_PATH: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";

/// Result of one OTLP/gRPC h2c export attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcExportResult { pub grpc_status: u32, pub grpc_message: Option<String>, pub response_bytes: usize }

impl GrpcExportResult {
    pub fn status(&self) -> Option<h2::GrpcStatus> { h2::GrpcStatus::from_u32(self.grpc_status) }
}

fn write_all(stream: &mut TcpStream, bytes: &[u8]) -> Result<(), String> {
    stream.write_all(bytes).map_err(|e| format!("h2c write failed: {e}"))
}

fn send_frame(stream: &mut TcpStream, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Result<(), String> {
    let length = u32::try_from(payload.len()).map_err(|_| "h2 frame payload too large".to_string())?;
    let header = h2::H2FrameHeader { length, frame_type, flags, stream_id };
    let mut hbuf = [0u8; h2::H2_FRAME_HEADER_LEN];
    h2::encode_frame_header(&header, &mut hbuf).map_err(|e| format!("h2 frame header encode failed: {e:?}"))?;
    write_all(stream, &hbuf)?;
    write_all(stream, payload)
}

fn read_frame(stream: &mut TcpStream) -> Result<(h2::H2FrameHeader, Vec<u8>), String> {
    let mut hbuf = [0u8; h2::H2_FRAME_HEADER_LEN];
    stream.read_exact(&mut hbuf).map_err(|e| format!("h2c read header failed: {e}"))?;
    let (header, _) = h2::decode_frame_header(&hbuf).map_err(|e| format!("h2 frame header decode failed: {e:?}"))?;
    let len = header.length as usize;
    if len > h2::MAX_H2_FRAME_PAYLOAD_HARD { return Err("h2 frame payload exceeds hard cap".to_string()); }
    let mut payload = vec![0u8; len];
    if len > 0 { stream.read_exact(&mut payload).map_err(|e| format!("h2c read payload failed: {e}"))?; }
    Ok((header, payload))
}

const MAX_RESPONSE_FRAMES: usize = 1024;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

fn strip_payload(frame_type: u8, flags: u8, payload: &[u8]) -> Result<&[u8], String> {
    h2::strip_h2_frame_payload(frame_type, flags, payload).map_err(|e| format!("invalid h2 frame payload: {e:?}"))
}

fn build_export_header_block(addr: &str) -> Result<Vec<u8>, String> {
    let pairs: [(&[u8], &[u8]); 6] = [
        (b":method", b"POST"), (b":scheme", b"http"), (b":path", OTLP_TRACE_EXPORT_PATH.as_bytes()),
        (b":authority", addr.as_bytes()), (b"content-type", b"application/grpc"), (b"te", b"trailers"),
    ];
    let mut block = vec![0u8; 256 + addr.len().saturating_mul(2)];
    let mut n = 0usize;
    for (name, value) in pairs {
        n += h2::hpack_encode_header(&mut block[n..], name, value).map_err(|e| format!("h2 header encode failed: {e:?}"))?;
    }
    block.truncate(n);
    Ok(block)
}

#[derive(Default)]
struct ParsedHeaders { grpc_status: Option<u32>, grpc_message: Option<String>, http_status: Option<u32> }

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_u32(bytes: &[u8]) -> Result<u32, String> {
    std::str::from_utf8(bytes).map_err(|e| format!("invalid grpc-status UTF-8: {e}"))?.trim()
        .parse::<u32>().map_err(|e| format!("invalid grpc-status value: {e}"))
}

fn parse_response_headers(block: &[u8]) -> Result<ParsedHeaders, String> {
    let mut fields = [h2::H2HeaderField { name: b"", value: b"" }; h2::MAX_H2_HEADERS];
    let count = h2::hpack_decode_headers(block, &mut fields).map_err(|e| format!("h2 response header decode failed: {e:?}"))?;
    let mut parsed = ParsedHeaders::default();
    for field in &fields[..count] {
        if field.name == &b"grpc-status"[..] {
            parsed.grpc_status = Some(parse_u32(field.value)?);
        } else if field.name == &b"grpc-message"[..] {
            parsed.grpc_message = Some(percent_decode(field.value));
        } else if field.name == &b":status"[..] {
            parsed.http_status = Some(parse_u32(field.value)?);
        }
    }
    Ok(parsed)
}

/// Exports spans to an OTLP/gRPC h2c endpoint over plain TCP.
pub fn export_otlp_grpc_h2c(addr: &str, spans: &[SpanRecord], service_name: &str, timeout: Duration) -> Result<GrpcExportResult, String> {
    let _ = service_name;
    let message = encode_otlp_protobuf(spans);
    let mut framed = vec![0u8; message.len() + h2::GRPC_FRAME_HEADER_LEN];
    let framed_len = h2::encode_grpc_frame(&mut framed, &message).map_err(|e| format!("gRPC frame encode failed: {e:?}"))?;
    framed.truncate(framed_len);
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("h2c connect to {addr} failed: {e}"))?;
    stream.set_read_timeout(Some(timeout)).map_err(|e| format!("h2c read timeout setup failed: {e}"))?;
    stream.set_write_timeout(Some(timeout)).map_err(|e| format!("h2c write timeout setup failed: {e}"))?;
    write_all(&mut stream, h2::H2_CLIENT_PREFACE)?;
    send_frame(&mut stream, h2::FRAME_SETTINGS, 0, 0, &[])?;
    let header_block = build_export_header_block(addr)?;
    send_frame(&mut stream, h2::FRAME_HEADERS, h2::FLAG_END_HEADERS, 1, &header_block)?;
    if framed.is_empty() {
        send_frame(&mut stream, h2::FRAME_DATA, h2::FLAG_END_STREAM, 1, &[])?;
    } else {
        let total = framed.len();
        let mut offset = 0usize;
        while offset < total {
            let end = (offset + h2::MAX_H2_FRAME_PAYLOAD).min(total);
            let flags = if end == total { h2::FLAG_END_STREAM } else { 0 };
            send_frame(&mut stream, h2::FRAME_DATA, flags, 1, &framed[offset..end])?;
            offset = end;
        }
    }
    let deadline = Instant::now() + timeout;
    let mut grpc_status: Option<u32> = None;
    let mut grpc_message: Option<String> = None;
    let mut response_bytes = 0usize;
    let mut frames_seen = 0usize;
    loop {
        if Instant::now() > deadline { return Err("h2c response exceeded deadline".to_string()); }
        frames_seen += 1;
        if frames_seen > MAX_RESPONSE_FRAMES { return Err("h2c response frame limit exceeded".to_string()); }
        let (header, payload) = match read_frame(&mut stream) {
            Ok(frame) => frame,
            Err(err) => { if grpc_status.is_some() { break; } return Err(err); }
        };
        match header.frame_type {
            h2::FRAME_SETTINGS => {
                if header.stream_id != 0 { return Err("SETTINGS frame on non-zero stream".to_string()); }
                if header.flags & h2::FLAG_ACK != 0 {
                    if !payload.is_empty() { return Err("SETTINGS ACK with non-empty payload".to_string()); }
                } else {
                    if payload.len() % 6 != 0 { return Err("SETTINGS payload length not multiple of 6".to_string()); }
                    let _ = send_frame(&mut stream, h2::FRAME_SETTINGS, h2::FLAG_ACK, 0, &[]);
                }
            }
            h2::FRAME_PING => {
                if header.stream_id != 0 || payload.len() != 8 { return Err("invalid HTTP/2 PING frame".to_string()); }
                if header.flags & h2::FLAG_ACK == 0 { let _ = send_frame(&mut stream, h2::FRAME_PING, h2::FLAG_ACK, 0, &payload); }
            }
            h2::FRAME_WINDOW_UPDATE => {}
            h2::FRAME_HEADERS => {
                if header.stream_id != 1 { continue; }
                let block = strip_payload(header.frame_type, header.flags, &payload)?;
                let parsed = parse_response_headers(block)?;
                if let Some(status) = parsed.grpc_status { grpc_status = Some(status); }
                if let Some(message) = parsed.grpc_message { grpc_message = Some(message); }
                let _ = parsed.http_status;
                if header.flags & h2::FLAG_END_STREAM != 0 { break; }
            }
            h2::FRAME_DATA => {
                if header.stream_id != 1 { continue; }
                let chunk = strip_payload(header.frame_type, header.flags, &payload)?;
                response_bytes = response_bytes.checked_add(chunk.len()).ok_or_else(|| "response size overflow".to_string())?;
                if response_bytes > MAX_RESPONSE_BYTES { return Err("h2c response exceeded size cap".to_string()); }
                if header.flags & h2::FLAG_END_STREAM != 0 { break; }
            }
            h2::FRAME_GOAWAY => return Err("server sent HTTP/2 GOAWAY".to_string()),
            h2::FRAME_RST_STREAM if header.stream_id == 1 => return Err("server reset the gRPC stream".to_string()),
            _ => {}
        }
    }
    let grpc_status = grpc_status.ok_or_else(|| "h2c response ended without grpc-status".to_string())?;
    Ok(GrpcExportResult { grpc_status, grpc_message, response_bytes })
}

/// Envoy HttpRequest subset carried in AttributeContext.Request.http.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtAuthzHttpRequest { pub id: String, pub method: String, pub headers: Vec<(String, String)>, pub path: String, pub host: String }
/// Envoy AttributeContext.Request subset.
#[derive(Debug, Clone, Default, PartialEq, Eq)] pub struct ExtAuthzRequest { pub http: Option<ExtAuthzHttpRequest> }
/// Envoy AttributeContext subset.
#[derive(Debug, Clone, Default, PartialEq, Eq)] pub struct ExtAuthzAttributeContext { pub request: Option<ExtAuthzRequest> }
/// Envoy CheckRequest subset.
#[derive(Debug, Clone, Default, PartialEq, Eq)] pub struct ExtAuthzCheckRequest { pub attributes: Option<ExtAuthzAttributeContext> }
/// google.rpc.Status subset.
#[derive(Debug, Clone, Default, PartialEq, Eq)] pub struct ExtAuthzStatus { pub code: i32, pub message: String }
/// Envoy DeniedHttpResponse subset.
#[derive(Debug, Clone, Default, PartialEq, Eq)] pub struct ExtAuthzDeniedResponse { pub code: i32, pub body: String }
/// Envoy OkHttpResponse subset (empty for now).
#[derive(Debug, Clone, Default, PartialEq, Eq)] pub struct ExtAuthzOkResponse {}
/// Envoy CheckResponse subset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtAuthzCheckResponse { pub status: Option<ExtAuthzStatus>, pub denied_response: Option<ExtAuthzDeniedResponse>, pub ok_response: Option<ExtAuthzOkResponse> }

fn bytes_field_len(field: u32, payload_len: usize) -> usize { tag_len(field) + varint_len(payload_len as u64) + payload_len }
fn varint_field_len(field: u32, value: u64) -> usize { tag_len(field) + varint_len(value) }

fn encode_msg<F>(len: usize, f: F) -> Vec<u8>
where F: FnOnce(&mut ProtoWriter<'_>) -> Result<(), ProtoError> {
    let mut buf = vec![0u8; len];
    let mut writer = ProtoWriter::new(&mut buf);
    let _ = f(&mut writer);
    let written = writer.written();
    buf.truncate(written);
    buf
}

fn proto_err(err: ProtoError) -> String { format!("ext_authz protobuf decode error: {err}") }

fn expect_wire(field: &str, got: WireType, want: WireType) -> Result<(), String> {
    if got == want { Ok(()) } else { Err(format!("invalid wire type {got:?} for {field}: expected {want:?}")) }
}

fn encode_http_request(http: &ExtAuthzHttpRequest) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = http.headers.iter().map(|(key, value)| {
        encode_msg(bytes_field_len(1, key.len()) + bytes_field_len(2, value.len()), |w| { w.write_str(1, key)?; w.write_str(2, value) })
    }).collect();
    let len = (if http.id.is_empty() { 0 } else { bytes_field_len(1, http.id.len()) })
        + (if http.method.is_empty() { 0 } else { bytes_field_len(2, http.method.len()) })
        + entries.iter().map(|e| bytes_field_len(3, e.len())).sum::<usize>()
        + (if http.path.is_empty() { 0 } else { bytes_field_len(4, http.path.len()) })
        + (if http.host.is_empty() { 0 } else { bytes_field_len(5, http.host.len()) });
    encode_msg(len, |w| {
        if !http.id.is_empty() { w.write_str(1, &http.id)?; }
        if !http.method.is_empty() { w.write_str(2, &http.method)?; }
        for entry in &entries { w.write_bytes(3, entry)?; }
        if !http.path.is_empty() { w.write_str(4, &http.path)?; }
        if !http.host.is_empty() { w.write_str(5, &http.host)?; }
        Ok(())
    })
}

fn encode_request(request: &ExtAuthzRequest) -> Vec<u8> {
    let http = request.http.as_ref().map(encode_http_request);
    let len = http.as_ref().map_or(0, |h| bytes_field_len(2, h.len()));
    encode_msg(len, |w| { if let Some(ref http) = http { w.write_bytes(2, http)?; } Ok(()) })
}

fn encode_attribute_context(context: &ExtAuthzAttributeContext) -> Vec<u8> {
    let request = context.request.as_ref().map(encode_request);
    let len = request.as_ref().map_or(0, |r| bytes_field_len(4, r.len()));
    encode_msg(len, |w| { if let Some(ref request) = request { w.write_bytes(4, request)?; } Ok(()) })
}

/// Encodes an Envoy CheckRequest for Authorization/Check.
pub fn encode_ext_authz_check_request(request: &ExtAuthzCheckRequest) -> Vec<u8> {
    let attributes = request.attributes.as_ref().map(encode_attribute_context);
    let len = attributes.as_ref().map_or(0, |a| bytes_field_len(1, a.len()));
    encode_msg(len, |w| { if let Some(ref attributes) = attributes { w.write_bytes(1, attributes)?; } Ok(()) })
}

fn encode_status(status: &ExtAuthzStatus) -> Vec<u8> {
    let code = (status.code as i64) as u64;
    let len = (if status.code == 0 { 0 } else { varint_field_len(1, code) })
        + (if status.message.is_empty() { 0 } else { bytes_field_len(2, status.message.len()) });
    encode_msg(len, |w| {
        if status.code != 0 { w.write_varint(1, code)?; }
        if !status.message.is_empty() { w.write_str(2, &status.message)?; }
        Ok(())
    })
}

fn encode_http_status(code: i32) -> Vec<u8> {
    let c = (code as i64) as u64;
    encode_msg(varint_field_len(1, c), |w| w.write_varint(1, c))
}

fn encode_denied_response(denied: &ExtAuthzDeniedResponse) -> Vec<u8> {
    let status = if denied.code == 0 { None } else { Some(encode_http_status(denied.code)) };
    let len = status.as_ref().map_or(0, |s| bytes_field_len(1, s.len()))
        + (if denied.body.is_empty() { 0 } else { bytes_field_len(3, denied.body.len()) });
    encode_msg(len, |w| {
        if let Some(ref s) = status { w.write_bytes(1, s)?; }
        if !denied.body.is_empty() { w.write_str(3, &denied.body)?; }
        Ok(())
    })
}

/// Encodes an Envoy CheckResponse for Authorization/Check.
pub fn encode_ext_authz_check_response(response: &ExtAuthzCheckResponse) -> Vec<u8> {
    let status = response.status.as_ref().map(encode_status);
    let denied = response.denied_response.as_ref().map(encode_denied_response);
    let len = status.as_ref().map_or(0, |s| bytes_field_len(1, s.len()))
        + denied.as_ref().map_or(0, |d| bytes_field_len(2, d.len()))
        + (if response.ok_response.is_some() { bytes_field_len(3, 0) } else { 0 });
    encode_msg(len, |w| {
        if let Some(ref status) = status { w.write_bytes(1, status)?; }
        if let Some(ref denied) = denied { w.write_bytes(2, denied)?; }
        if response.ok_response.is_some() { w.write_bytes(3, &[])?; }
        Ok(())
    })
}

fn decode_http_request(mut reader: ProtoReader<'_>) -> Result<ExtAuthzHttpRequest, String> {
    let mut http = ExtAuthzHttpRequest::default();
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => { expect_wire("HttpRequest.id", wt, WireType::Bytes)?; http.id = reader.read_str().map_err(proto_err)?.to_string(); }
            2 => { expect_wire("HttpRequest.method", wt, WireType::Bytes)?; http.method = reader.read_str().map_err(proto_err)?.to_string(); }
            3 => { expect_wire("HttpRequest.headers", wt, WireType::Bytes)?; if let Some(entry) = decode_header_entry(reader.read_submessage().map_err(proto_err)?)? { http.headers.push(entry); } }
            4 => { expect_wire("HttpRequest.path", wt, WireType::Bytes)?; http.path = reader.read_str().map_err(proto_err)?.to_string(); }
            5 => { expect_wire("HttpRequest.host", wt, WireType::Bytes)?; http.host = reader.read_str().map_err(proto_err)?.to_string(); }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(http)
}

fn decode_header_entry(mut reader: ProtoReader<'_>) -> Result<Option<(String, String)>, String> {
    let mut key = String::new();
    let mut value = String::new();
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => { expect_wire("HttpRequest.headers.key", wt, WireType::Bytes)?; key = reader.read_str().map_err(proto_err)?.to_string(); }
            2 => { expect_wire("HttpRequest.headers.value", wt, WireType::Bytes)?; value = reader.read_str().map_err(proto_err)?.to_string(); }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(if key.is_empty() { None } else { Some((key, value)) })
}

fn decode_request(mut reader: ProtoReader<'_>) -> Result<ExtAuthzRequest, String> {
    let mut request = ExtAuthzRequest::default();
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            2 => { expect_wire("Request.http", wt, WireType::Bytes)?; request.http = Some(decode_http_request(reader.read_submessage().map_err(proto_err)?)?); }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(request)
}

fn decode_attribute_context(mut reader: ProtoReader<'_>) -> Result<ExtAuthzAttributeContext, String> {
    let mut context = ExtAuthzAttributeContext::default();
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            4 => { expect_wire("AttributeContext.request", wt, WireType::Bytes)?; context.request = Some(decode_request(reader.read_submessage().map_err(proto_err)?)?); }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(context)
}

/// Decodes an Envoy CheckRequest for Authorization/Check.
pub fn decode_ext_authz_check_request(bytes: &[u8]) -> Result<ExtAuthzCheckRequest, String> {
    let mut reader = ProtoReader::new(bytes);
    let mut request = ExtAuthzCheckRequest::default();
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => { expect_wire("CheckRequest.attributes", wt, WireType::Bytes)?; request.attributes = Some(decode_attribute_context(reader.read_submessage().map_err(proto_err)?)?); }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(request)
}

fn decode_status(mut reader: ProtoReader<'_>) -> Result<ExtAuthzStatus, String> {
    let mut status = ExtAuthzStatus::default();
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => { expect_wire("Status.code", wt, WireType::Varint)?; status.code = reader.read_varint().map_err(proto_err)? as i32; }
            2 => { expect_wire("Status.message", wt, WireType::Bytes)?; status.message = reader.read_str().map_err(proto_err)?.to_string(); }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(status)
}

fn decode_http_status(mut reader: ProtoReader<'_>) -> Result<i32, String> {
    let mut code = 0i32;
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => { expect_wire("HttpStatus.code", wt, WireType::Varint)?; code = reader.read_varint().map_err(proto_err)? as i32; }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(code)
}

fn decode_denied_response(mut reader: ProtoReader<'_>) -> Result<ExtAuthzDeniedResponse, String> {
    let mut denied = ExtAuthzDeniedResponse::default();
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => { expect_wire("DeniedHttpResponse.status", wt, WireType::Bytes)?; denied.code = decode_http_status(reader.read_submessage().map_err(proto_err)?)?; }
            3 => { expect_wire("DeniedHttpResponse.body", wt, WireType::Bytes)?; denied.body = reader.read_str().map_err(proto_err)?.to_string(); }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(denied)
}

/// Decodes an Envoy CheckResponse for Authorization/Check.
pub fn decode_ext_authz_check_response(bytes: &[u8]) -> Result<ExtAuthzCheckResponse, String> {
    let mut reader = ProtoReader::new(bytes);
    let mut response = ExtAuthzCheckResponse::default();
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => { expect_wire("CheckResponse.status", wt, WireType::Bytes)?; response.status = Some(decode_status(reader.read_submessage().map_err(proto_err)?)?); }
            2 => { expect_wire("CheckResponse.denied_response", wt, WireType::Bytes)?; response.denied_response = Some(decode_denied_response(reader.read_submessage().map_err(proto_err)?)?); }
            3 => { expect_wire("CheckResponse.ok_response", wt, WireType::Bytes)?; let _ = reader.read_submessage().map_err(proto_err)?; response.ok_response = Some(ExtAuthzOkResponse {}); }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::span::{SpanKind, SpanStatus};
    use std::net::TcpListener;

    fn sample_span() -> SpanRecord {
        SpanRecord {
            trace_id: "00112233445566778899aabbccddeeff".to_string(), span_id: "0011223344556677".to_string(),
            parent_span_id: None, service_name: "test-svc".to_string(), name: "op".to_string(),
            kind: SpanKind::Internal, start_time_unix_nano: 1, end_time_unix_nano: 2,
            status: SpanStatus::Unset, attributes: Vec::new(),
        }
    }

    fn sample_check_request() -> ExtAuthzCheckRequest {
        ExtAuthzCheckRequest { attributes: Some(ExtAuthzAttributeContext { request: Some(ExtAuthzRequest {
            http: Some(ExtAuthzHttpRequest {
                id: "req-1".to_string(), method: "GET".to_string(),
                headers: vec![("host".to_string(), "example.test".to_string()), ("x-trace".to_string(), "abc".to_string())],
                path: "/private".to_string(), host: "example.test".to_string(),
            }),
        }) }) }
    }

    #[test]
    fn check_request_round_trip() {
        let encoded = encode_ext_authz_check_request(&sample_check_request());
        assert_eq!(decode_ext_authz_check_request(&encoded).unwrap(), sample_check_request());
    }

    #[test]
    fn check_response_status_round_trip() {
        let response = ExtAuthzCheckResponse {
            status: Some(ExtAuthzStatus { code: 0, message: "ok".to_string() }),
            denied_response: None, ok_response: Some(ExtAuthzOkResponse {}),
        };
        let encoded = encode_ext_authz_check_response(&response);
        assert_eq!(decode_ext_authz_check_response(&encoded).unwrap(), response);
    }

    #[test]
    fn check_response_denied_round_trip() {
        let response = ExtAuthzCheckResponse {
            status: Some(ExtAuthzStatus { code: 7, message: "denied".to_string() }),
            denied_response: Some(ExtAuthzDeniedResponse { code: 403, body: "forbidden".to_string() }),
            ok_response: None,
        };
        let encoded = encode_ext_authz_check_response(&response);
        // Envoy v3 DeniedHttpResponse.status(1) is a length-delimited HttpStatus { code(1) = 403 } submessage.
        assert!(encoded.windows(5).any(|w| w == [0x0A, 0x03, 0x08, 0x93, 0x03]));
        assert_eq!(decode_ext_authz_check_response(&encoded).unwrap(), response);
        // Legacy raw-varint field 1 inside DeniedHttpResponse must be rejected.
        assert!(decode_ext_authz_check_response(&[0x12, 0x03, 0x08, 0x93, 0x03]).is_err());
    }

    #[test]
    fn corrupt_payloads_rejected() {
        assert!(decode_ext_authz_check_request(&[0x0F]).is_err());
        assert!(decode_ext_authz_check_request(&[0x0A, 0x05, 0x00]).is_err());
        assert!(decode_ext_authz_check_response(&[0x0B]).is_err());
        assert!(decode_ext_authz_check_response(&[0x0A, 0x08, 0x00]).is_err());
    }

    #[test]
    fn h2c_loopback_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut preface = [0u8; 24];
            stream.read_exact(&mut preface).unwrap();
            assert_eq!(&preface, h2::H2_CLIENT_PREFACE);
            let (settings, _) = read_frame(&mut stream).unwrap();
            assert_eq!(settings.frame_type, h2::FRAME_SETTINGS);
            let (headers, block) = read_frame(&mut stream).unwrap();
            assert_eq!(headers.frame_type, h2::FRAME_HEADERS);
            let mut fields = [h2::H2HeaderField { name: b"", value: b"" }; h2::MAX_H2_HEADERS];
            assert!(h2::hpack_decode_headers(&block, &mut fields).unwrap() > 0);
            let (data, payload) = read_frame(&mut stream).unwrap();
            assert_eq!(data.frame_type, h2::FRAME_DATA);
            assert_eq!(data.flags & h2::FLAG_END_STREAM, h2::FLAG_END_STREAM);
            assert!(payload.len() >= h2::GRPC_FRAME_HEADER_LEN);
            send_frame(&mut stream, h2::FRAME_SETTINGS, 0, 0, &[]).unwrap();
            let mut hb = [0u8; 256];
            let mut n = h2::hpack_encode_header(&mut hb, b":status", b"200").unwrap();
            n += h2::hpack_encode_header(&mut hb[n..], b"content-type", b"application/grpc").unwrap();
            send_frame(&mut stream, h2::FRAME_HEADERS, h2::FLAG_END_HEADERS, 1, &hb[..n]).unwrap();
            send_frame(&mut stream, h2::FRAME_DATA, 0, 1, &[0, 0, 0, 0, 0]).unwrap();
            let mut tb = [0u8; 64];
            let tn = h2::hpack_encode_header(&mut tb, b"grpc-status", b"0").unwrap();
            send_frame(&mut stream, h2::FRAME_HEADERS, h2::FLAG_END_STREAM | h2::FLAG_END_HEADERS, 1, &tb[..tn]).unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            while let Ok(n) = stream.read(&mut drain) { if n == 0 { break; } }
        });
        let result = export_otlp_grpc_h2c(&addr, &[sample_span()], "test-svc", Duration::from_secs(5)).unwrap();
        assert_eq!(result.grpc_status, 0);
        assert_eq!(result.grpc_message, None);
        assert_eq!(result.response_bytes, 5);
        assert_eq!(result.status(), Some(h2::GrpcStatus::Ok));
        handle.join().unwrap();
    }

    #[test]
    fn export_connect_failure_is_err() {
        assert!(export_otlp_grpc_h2c("127.0.0.1:1", &[sample_span()], "test-svc", Duration::from_millis(100)).is_err());
    }

    #[test]
    fn percent_decode_handles_escapes() {
        assert_eq!(percent_decode(b"hello%20world"), "hello world");
        assert_eq!(percent_decode(b"bad%zz"), "bad%zz");
    }

    #[test]
    fn h2c_chunks_large_payload_and_echoes_ping() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut pre = [0u8; 24]; s.read_exact(&mut pre).unwrap();
            let _ = read_frame(&mut s).unwrap(); // SETTINGS
            let _ = read_frame(&mut s).unwrap(); // HEADERS
            let mut data_frames = 0usize;
            loop {
                let (h, p) = read_frame(&mut s).unwrap();
                assert_eq!(h.frame_type, h2::FRAME_DATA);
                assert!(p.len() <= h2::MAX_H2_FRAME_PAYLOAD);
                data_frames += 1;
                if h.flags & h2::FLAG_END_STREAM != 0 { break; }
            }
            assert!(data_frames >= 2, "expected chunked DATA frames");
            send_frame(&mut s, h2::FRAME_PING, 0, 0, b"12345678").unwrap();
            let (ack, ap) = read_frame(&mut s).unwrap();
            assert_eq!((ack.frame_type, ack.flags, ap.as_slice()), (h2::FRAME_PING, h2::FLAG_ACK, &b"12345678"[..]));
            let mut tb = [0u8; 64];
            let tn = h2::hpack_encode_header(&mut tb, b"grpc-status", b"0").unwrap();
            send_frame(&mut s, h2::FRAME_HEADERS, h2::FLAG_END_STREAM | h2::FLAG_END_HEADERS, 1, &tb[..tn]).unwrap();
            let _ = s.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            while let Ok(n) = s.read(&mut drain) { if n == 0 { break; } }
        });
        let mut big = sample_span();
        big.name = "x".repeat(20_000);
        let res = export_otlp_grpc_h2c(&addr, &[big], "test-svc", Duration::from_secs(5)).unwrap();
        assert_eq!(res.grpc_status, 0);
        handle.join().unwrap();
    }
}
