#![forbid(unsafe_code)]

//! Pure-Rust OTLP/HTTP Protobuf v1 trace codec (`ExportTraceServiceRequest` /
//! `ExportTraceServiceResponse`) and `R2R1` authenticated span spool framing,
//! built strictly over `r2r-zero` (`proto` + `wire`) with zero external crates.

use std::collections::BTreeMap;

use r2r_zero::proto::{tag_len, varint_len, ProtoError, ProtoReader, ProtoWriter, WireType};
use r2r_zero::wire::{decode_r2r1_frame, encode_r2r1_frame, R2R1_MAX_PAYLOAD};

use crate::context::to_lower_hex;
use crate::span::{SpanAttr, SpanAttrValue, SpanKind, SpanRecord, SpanStatus};

/// `R2R1` frame flag identifying an OTLP Protobuf v1 `ExportTraceServiceRequest` payload.
pub const R2R1_FLAG_OTLP_TRACES_PROTO: u8 = 0x01;

const SCOPE_NAME: &str = "r2r-otel";
const R2R1_OVERHEAD_MAX: usize = 6 + 10 + 4;

/// Encodes [`SpanRecord`]s as an OTLP v1 `ExportTraceServiceRequest` Protobuf message,
/// grouping spans deterministically by `service_name`.
pub fn encode_otlp_protobuf(spans: &[SpanRecord]) -> Vec<u8> {
    if spans.is_empty() {
        return Vec::new();
    }
    let mut by_service: BTreeMap<&str, Vec<&SpanRecord>> = BTreeMap::new();
    for span in spans {
        by_service.entry(span.service_name.as_str()).or_default().push(span);
    }
    let resource_spans: Vec<Vec<u8>> = by_service
        .into_iter()
        .map(|(service, list)| encode_resource_spans(service, &list))
        .collect();
    let total_len: usize = resource_spans.iter().map(|rs| bytes_field_len(1, rs.len())).sum();
    encode_msg(total_len, |w| {
        for rs in &resource_spans {
            w.write_bytes(1, rs)?;
        }
        Ok(())
    })
}

/// Parses an OTLP v1 `ExportTraceServiceRequest` Protobuf payload into [`SpanRecord`]s.
pub fn parse_otlp_protobuf(bytes: &[u8]) -> Result<Vec<SpanRecord>, String> {
    let mut reader = ProtoReader::new(bytes);
    let mut out = Vec::new();
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => {
                expect_wire("ExportTraceServiceRequest.resource_spans", wt, WireType::Bytes)?;
                parse_resource_spans(reader.read_submessage().map_err(proto_err)?, &mut out)?;
            }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(out)
}

/// Encodes a canonical empty OTLP v1 `ExportTraceServiceResponse`.
pub fn encode_otlp_export_response() -> Vec<u8> {
    Vec::new()
}

/// Encodes spans into a single CRC32-authenticated `R2R1` spool frame with
/// `flags = R2R1_FLAG_OTLP_TRACES_PROTO`.
pub fn encode_r2r1_span_spool(spans: &[SpanRecord]) -> Result<Vec<u8>, String> {
    let payload = encode_otlp_protobuf(spans);
    if payload.len() > R2R1_MAX_PAYLOAD {
        return Err(format!(
            "OTLP protobuf payload too large for R2R1 frame: {} > {R2R1_MAX_PAYLOAD}",
            payload.len()
        ));
    }
    let cap = payload
        .len()
        .checked_add(R2R1_OVERHEAD_MAX)
        .ok_or_else(|| "R2R1 frame buffer length overflow".to_string())?;
    let mut out = vec![0u8; cap];
    let written = encode_r2r1_frame(R2R1_FLAG_OTLP_TRACES_PROTO, &payload, &mut out)
        .map_err(|e| format!("failed to encode R2R1 span spool frame: {e}"))?;
    out.truncate(written);
    Ok(out)
}

/// Decodes one or more concatenated `R2R1` OTLP span spool frames.
///
/// Rejects malformed framing, bad magic/version/CRC32, unexpected flags, or trailing garbage.
pub fn decode_r2r1_span_spool(bytes: &[u8]) -> Result<Vec<SpanRecord>, String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let (flags, payload, consumed) = decode_r2r1_frame(&bytes[offset..])
            .map_err(|e| format!("failed to decode R2R1 spool frame at byte {offset}: {e}"))?;
        if consumed == 0 {
            return Err(format!("R2R1 frame decoder made no progress at byte {offset}"));
        }
        if flags != R2R1_FLAG_OTLP_TRACES_PROTO {
            return Err(format!(
                "unexpected R2R1 spool flags 0x{flags:02x} at byte {offset}: expected 0x{R2R1_FLAG_OTLP_TRACES_PROTO:02x}"
            ));
        }
        out.append(&mut parse_otlp_protobuf(payload)?);
        offset += consumed;
    }
    Ok(out)
}

fn encode_resource_spans(service_name: &str, spans: &[&SpanRecord]) -> Vec<u8> {
    let resource = encode_resource(service_name);
    let scope_spans = encode_scope_spans(spans);
    let len = bytes_field_len(1, resource.len()) + bytes_field_len(2, scope_spans.len());
    encode_msg(len, |w| {
        w.write_bytes(1, &resource)?;
        w.write_bytes(2, &scope_spans)
    })
}

fn encode_resource(service_name: &str) -> Vec<u8> {
    let attr = encode_key_value("service.name", &SpanAttrValue::String(service_name.to_string()));
    encode_msg(bytes_field_len(1, attr.len()), |w| w.write_bytes(1, &attr))
}

fn encode_scope_spans(spans: &[&SpanRecord]) -> Vec<u8> {
    let scope = encode_msg(bytes_field_len(1, SCOPE_NAME.len()), |w| w.write_str(1, SCOPE_NAME));
    let encoded_spans: Vec<Vec<u8>> = spans.iter().map(|s| encode_span(s)).collect();
    let len = bytes_field_len(1, scope.len())
        + encoded_spans.iter().map(|sp| bytes_field_len(2, sp.len())).sum::<usize>();
    encode_msg(len, |w| {
        w.write_bytes(1, &scope)?;
        for sp in &encoded_spans {
            w.write_bytes(2, sp)?;
        }
        Ok(())
    })
}

fn encode_span(span: &SpanRecord) -> Vec<u8> {
    let trace_id = decode_hex_n::<16>(&span.trace_id);
    let span_id = decode_hex_n::<8>(&span.span_id);
    let parent_span_id = span.parent_span_id.as_deref().and_then(decode_hex_n::<8>);
    let kind_code = u64::from(span.kind.otlp_code());
    let start_ns = u64::try_from(span.start_time_unix_nano).unwrap_or(u64::MAX);
    let end_ns = u64::try_from(span.end_time_unix_nano).unwrap_or(u64::MAX);
    let attrs: Vec<Vec<u8>> = span.attributes.iter().map(|a| encode_key_value(&a.key, &a.value)).collect();
    let status_bytes = encode_status(&span.status);

    let len = trace_id.map_or(0, |_| bytes_field_len(1, 16))
        + span_id.map_or(0, |_| bytes_field_len(2, 8))
        + parent_span_id.map_or(0, |_| bytes_field_len(4, 8))
        + if span.name.is_empty() { 0 } else { bytes_field_len(5, span.name.len()) }
        + if kind_code == 0 { 0 } else { varint_field_len(6, kind_code) }
        + if start_ns == 0 { 0 } else { fixed64_field_len(7) }
        + if end_ns == 0 { 0 } else { fixed64_field_len(8) }
        + attrs.iter().map(|a| bytes_field_len(9, a.len())).sum::<usize>()
        + status_bytes.as_ref().map_or(0, |st| bytes_field_len(15, st.len()));

    encode_msg(len, |w| {
        if let Some(tid) = trace_id { w.write_bytes(1, &tid)?; }
        if let Some(sid) = span_id { w.write_bytes(2, &sid)?; }
        if let Some(pid) = parent_span_id { w.write_bytes(4, &pid)?; }
        if !span.name.is_empty() { w.write_str(5, &span.name)?; }
        if kind_code != 0 { w.write_varint(6, kind_code)?; }
        if start_ns != 0 { w.write_fixed64(7, start_ns)?; }
        if end_ns != 0 { w.write_fixed64(8, end_ns)?; }
        for attr in &attrs { w.write_bytes(9, attr)?; }
        if let Some(ref st) = status_bytes { w.write_bytes(15, st)?; }
        Ok(())
    })
}

fn encode_status(status: &SpanStatus) -> Option<Vec<u8>> {
    match status {
        SpanStatus::Unset => None,
        SpanStatus::Ok => Some(encode_msg(varint_field_len(3, 1), |w| w.write_varint(3, 1))),
        SpanStatus::Error(msg) => {
            let len = varint_field_len(3, 2) + if msg.is_empty() { 0 } else { bytes_field_len(2, msg.len()) };
            Some(encode_msg(len, |w| {
                if !msg.is_empty() { w.write_str(2, msg)?; }
                w.write_varint(3, 2)
            }))
        }
    }
}

fn encode_key_value(key: &str, value: &SpanAttrValue) -> Vec<u8> {
    let val_bytes = encode_any_value(value);
    let len = bytes_field_len(2, val_bytes.len()) + if key.is_empty() { 0 } else { bytes_field_len(1, key.len()) };
    encode_msg(len, |w| {
        if !key.is_empty() { w.write_str(1, key)?; }
        w.write_bytes(2, &val_bytes)
    })
}

fn encode_any_value(value: &SpanAttrValue) -> Vec<u8> {
    match value {
        SpanAttrValue::String(s) => encode_msg(bytes_field_len(1, s.len()), |w| w.write_str(1, s)),
        SpanAttrValue::Bool(b) => encode_msg(varint_field_len(2, u64::from(*b)), |w| w.write_bool(2, *b)),
        SpanAttrValue::Int(i) => {
            let bits = *i as u64;
            encode_msg(varint_field_len(3, bits), |w| w.write_varint(3, bits))
        }
    }
}

fn parse_resource_spans(mut reader: ProtoReader<'_>, out: &mut Vec<SpanRecord>) -> Result<(), String> {
    let mut service_name: Option<String> = None;
    let mut batch: Vec<SpanRecord> = Vec::new();
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => {
                expect_wire("ResourceSpans.resource", wt, WireType::Bytes)?;
                if let Some(svc) = parse_resource(reader.read_submessage().map_err(proto_err)?)? {
                    service_name = Some(svc);
                }
            }
            2 => {
                expect_wire("ResourceSpans.scope_spans", wt, WireType::Bytes)?;
                parse_scope_spans(reader.read_submessage().map_err(proto_err)?, &mut batch)?;
            }
            3 => {
                expect_wire("ResourceSpans.schema_url", wt, WireType::Bytes)?;
                let _ = reader.read_str().map_err(proto_err)?;
            }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    let svc = service_name.unwrap_or_else(|| "unknown".to_string());
    for span in &mut batch {
        span.service_name.clone_from(&svc);
    }
    out.append(&mut batch);
    Ok(())
}

fn parse_resource(mut reader: ProtoReader<'_>) -> Result<Option<String>, String> {
    let mut service_name = None;
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => {
                expect_wire("Resource.attributes", wt, WireType::Bytes)?;
                if let Some(attr) = parse_key_value(reader.read_submessage().map_err(proto_err)?)? {
                    if attr.key == "service.name" {
                        if let SpanAttrValue::String(s) = attr.value {
                            service_name = Some(s);
                        }
                    }
                }
            }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(service_name)
}

fn parse_scope_spans(mut reader: ProtoReader<'_>, out: &mut Vec<SpanRecord>) -> Result<(), String> {
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => {
                expect_wire("ScopeSpans.scope", wt, WireType::Bytes)?;
                parse_instrumentation_scope(reader.read_submessage().map_err(proto_err)?)?;
            }
            2 => {
                expect_wire("ScopeSpans.spans", wt, WireType::Bytes)?;
                if let Some(span) = parse_span(reader.read_submessage().map_err(proto_err)?)? {
                    out.push(span);
                }
            }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(())
}

fn parse_instrumentation_scope(mut reader: ProtoReader<'_>) -> Result<(), String> {
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => { expect_wire("InstrumentationScope.name", wt, WireType::Bytes)?; let _ = reader.read_str().map_err(proto_err)?; }
            2 => { expect_wire("InstrumentationScope.version", wt, WireType::Bytes)?; let _ = reader.read_str().map_err(proto_err)?; }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(())
}

fn parse_span(mut reader: ProtoReader<'_>) -> Result<Option<SpanRecord>, String> {
    let mut trace_id = String::new();
    let mut span_id = String::new();
    let mut parent_span_id: Option<String> = None;
    let mut name = String::new();
    let mut kind = SpanKind::Internal;
    let mut start_time_unix_nano: u128 = 0;
    let mut end_time_unix_nano: u128 = 0;
    let mut status = SpanStatus::Unset;
    let mut attributes: Vec<SpanAttr> = Vec::new();

    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => {
                expect_wire("Span.trace_id", wt, WireType::Bytes)?;
                if let Some(hex) = parse_id_bytes("Span.trace_id", reader.read_bytes().map_err(proto_err)?, 16)? {
                    trace_id = hex;
                }
            }
            2 => {
                expect_wire("Span.span_id", wt, WireType::Bytes)?;
                if let Some(hex) = parse_id_bytes("Span.span_id", reader.read_bytes().map_err(proto_err)?, 8)? {
                    span_id = hex;
                }
            }
            3 => { expect_wire("Span.trace_state", wt, WireType::Bytes)?; let _ = reader.read_str().map_err(proto_err)?; }
            4 => {
                expect_wire("Span.parent_span_id", wt, WireType::Bytes)?;
                parent_span_id = parse_id_bytes("Span.parent_span_id", reader.read_bytes().map_err(proto_err)?, 8)?;
            }
            5 => { expect_wire("Span.name", wt, WireType::Bytes)?; name = reader.read_str().map_err(proto_err)?.to_string(); }
            6 => {
                expect_wire("Span.kind", wt, WireType::Varint)?;
                kind = SpanKind::from_otlp_code(u8::try_from(reader.read_varint().map_err(proto_err)?).unwrap_or(1));
            }
            7 => { expect_wire("Span.start_time_unix_nano", wt, WireType::Fixed64)?; start_time_unix_nano = u128::from(reader.read_fixed64().map_err(proto_err)?); }
            8 => { expect_wire("Span.end_time_unix_nano", wt, WireType::Fixed64)?; end_time_unix_nano = u128::from(reader.read_fixed64().map_err(proto_err)?); }
            9 => {
                expect_wire("Span.attributes", wt, WireType::Bytes)?;
                if let Some(attr) = parse_key_value(reader.read_submessage().map_err(proto_err)?)? {
                    attributes.push(attr);
                }
            }
            15 => {
                expect_wire("Span.status", wt, WireType::Bytes)?;
                status = parse_status(reader.read_submessage().map_err(proto_err)?)?;
            }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }

    if trace_id.is_empty() || span_id.is_empty() {
        return Ok(None);
    }
    if end_time_unix_nano < start_time_unix_nano {
        end_time_unix_nano = start_time_unix_nano;
    }
    Ok(Some(SpanRecord {
        trace_id, span_id, parent_span_id, service_name: String::new(), name, kind,
        start_time_unix_nano, end_time_unix_nano, status, attributes,
    }))
}

fn parse_status(mut reader: ProtoReader<'_>) -> Result<SpanStatus, String> {
    let mut message = String::new();
    let mut code: u64 = 0;
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            2 => { expect_wire("Status.message", wt, WireType::Bytes)?; message = reader.read_str().map_err(proto_err)?.to_string(); }
            3 => { expect_wire("Status.code", wt, WireType::Varint)?; code = reader.read_varint().map_err(proto_err)?; }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(match code {
        1 => SpanStatus::Ok,
        2 => SpanStatus::Error(message),
        _ => SpanStatus::Unset,
    })
}

fn parse_key_value(mut reader: ProtoReader<'_>) -> Result<Option<SpanAttr>, String> {
    let mut key = String::new();
    let mut value: Option<SpanAttrValue> = None;
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => { expect_wire("KeyValue.key", wt, WireType::Bytes)?; key = reader.read_str().map_err(proto_err)?.to_string(); }
            2 => { expect_wire("KeyValue.value", wt, WireType::Bytes)?; value = parse_any_value(reader.read_submessage().map_err(proto_err)?)?; }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    match value {
        Some(val) if !key.is_empty() => Ok(Some(SpanAttr { key, value: val })),
        _ => Ok(None),
    }
}

fn parse_any_value(mut reader: ProtoReader<'_>) -> Result<Option<SpanAttrValue>, String> {
    let mut value = None;
    while let Some((field, wt)) = reader.read_tag().map_err(proto_err)? {
        match field {
            1 => { expect_wire("AnyValue.string_value", wt, WireType::Bytes)?; value = Some(SpanAttrValue::String(reader.read_str().map_err(proto_err)?.to_string())); }
            2 => { expect_wire("AnyValue.bool_value", wt, WireType::Varint)?; value = Some(SpanAttrValue::Bool(reader.read_bool().map_err(proto_err)?)); }
            3 => { expect_wire("AnyValue.int_value", wt, WireType::Varint)?; value = Some(SpanAttrValue::Int(reader.read_varint().map_err(proto_err)? as i64)); }
            4 => { expect_wire("AnyValue.double_value", wt, WireType::Fixed64)?; value = Some(SpanAttrValue::String(reader.read_f64().map_err(proto_err)?.to_string())); }
            _ => reader.skip_field(wt).map_err(proto_err)?,
        }
    }
    Ok(value)
}

fn encode_msg<F>(len: usize, f: F) -> Vec<u8>
where
    F: FnOnce(&mut ProtoWriter<'_>) -> Result<(), ProtoError>,
{
    let mut buf = vec![0u8; len];
    let mut writer = ProtoWriter::new(&mut buf);
    let _ = f(&mut writer);
    let written = writer.written();
    debug_assert_eq!(written, len);
    buf.truncate(written);
    buf
}

const fn bytes_field_len(field: u32, payload_len: usize) -> usize {
    tag_len(field) + varint_len(payload_len as u64) + payload_len
}

const fn varint_field_len(field: u32, value: u64) -> usize {
    tag_len(field) + varint_len(value)
}

const fn fixed64_field_len(field: u32) -> usize {
    tag_len(field) + 8
}

fn decode_hex_n<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = (hex_nibble(bytes[i * 2])? << 4) | hex_nibble(bytes[i * 2 + 1])?;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_id_bytes(field: &str, raw: &[u8], expected: usize) -> Result<Option<String>, String> {
    if raw.is_empty() {
        Ok(None)
    } else if raw.len() == expected {
        Ok(Some(to_lower_hex(raw)))
    } else {
        Err(format!("invalid {field} length {}: expected {expected} bytes", raw.len()))
    }
}

fn expect_wire(field: &str, got: WireType, want: WireType) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("invalid wire type {got:?} for {field}: expected {want:?}"))
    }
}

fn proto_err(err: ProtoError) -> String {
    format!("OTLP protobuf decode error: {err}")
}
