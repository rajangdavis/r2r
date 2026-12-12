pub(crate) const COLLECTOR_PROTO_RUNTIME: &str = r##"
const MAX_PROTO_DEPTH: usize = 32;
const R2R1_MAGIC: [u8; 4] = *b"R2R1";
const R2R1_VERSION: u8 = 1;
const R2R1_FLAG_OTLP_PROTOBUF: u8 = 0x01;
const R2R1_MAX_PAYLOAD: usize = 16 * 1024 * 1024;
const R2R1_CRC32_POLY: u32 = 0xEDB8_8320;

const R2R1_CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if (crc & 1) != 0 { (crc >> 1) ^ R2R1_CRC32_POLY } else { crc >> 1 };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

struct DecodedProtoSpan {
    trace_id: String,
    span_id: String,
    parent_span_id: Option<String>,
    service_name: String,
    name: String,
    kind: i64,
    start_time_unix_nano: i64,
    end_time_unix_nano: i64,
    duration_us: i64,
    status_code: i64,
    status_message: Option<String>,
    attributes_json: String,
}

fn r2r1_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = (crc >> 8) ^ R2R1_CRC32_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize];
    }
    !crc
}

fn decode_r2r1_uleb128(input: &[u8]) -> Result<(u64, usize), String> {
    let mut value = 0u64;
    for i in 0..10usize {
        let byte = *input.get(i).ok_or_else(|| "truncated R2R1 length varint".to_string())?;
        if i == 9 {
            if (byte & 0x80) != 0 || byte > 0x01 {
                return Err("R2R1 length varint overflow".to_string());
            }
            if byte == 0x00 {
                return Err("non-canonical R2R1 length varint".to_string());
            }
            return Ok((value | (1u64 << 63), 10));
        }
        let low = u64::from(byte & 0x7F);
        if (byte & 0x80) == 0 {
            if i > 0 && byte == 0 {
                return Err("non-canonical R2R1 length varint".to_string());
            }
            return Ok((value | (low << (i * 7)), i + 1));
        }
        value |= low << (i * 7);
    }
    Err("R2R1 length varint overflow".to_string())
}

fn decode_r2r1_frame(input: &[u8]) -> Result<(u8, &[u8], usize), String> {
    if input.len() < 6 {
        return Err("truncated R2R1 frame header".to_string());
    }
    if input[0..4] != R2R1_MAGIC {
        return Err("invalid R2R1 magic header".to_string());
    }
    if input[4] != R2R1_VERSION {
        return Err(format!("unsupported R2R1 version {}", input[4]));
    }
    let flags = input[5];
    let (payload_len_u64, len_size) = decode_r2r1_uleb128(&input[6..])?;
    if payload_len_u64 > R2R1_MAX_PAYLOAD as u64 {
        return Err("R2R1 payload exceeds 16 MiB limit".to_string());
    }
    let header_len = 6 + len_size;
    let payload_end = header_len
        .checked_add(payload_len_u64 as usize)
        .ok_or_else(|| "R2R1 frame length overflow".to_string())?;
    let total_len = payload_end
        .checked_add(4)
        .ok_or_else(|| "R2R1 frame length overflow".to_string())?;
    if input.len() < total_len {
        return Err("truncated R2R1 frame payload or checksum".to_string());
    }
    let expected_crc = u32::from_be_bytes([
        input[payload_end],
        input[payload_end + 1],
        input[payload_end + 2],
        input[payload_end + 3],
    ]);
    if r2r1_crc32(&input[..payload_end]) != expected_crc {
        return Err("R2R1 CRC-32 checksum mismatch".to_string());
    }
    Ok((flags, &input[header_len..payload_end], total_len))
}

fn proto_bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn read_proto_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut value = 0u64;
    for i in 0..10usize {
        let byte = *buf.get(*pos).ok_or_else(|| "truncated protobuf varint".to_string())?;
        *pos += 1;
        if i == 9 {
            if (byte & 0x80) != 0 || byte > 0x01 {
                return Err("protobuf varint overflow".to_string());
            }
            return Ok(value | (u64::from(byte) << 63));
        }
        value |= u64::from(byte & 0x7F) << (i * 7);
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
    }
    Err("protobuf varint overflow".to_string())
}

fn read_proto_tag(buf: &[u8], pos: &mut usize) -> Result<(u32, u8), String> {
    let tag = read_proto_varint(buf, pos)?;
    let wt = (tag & 0x07) as u8;
    let field = tag >> 3;
    if field == 0 || field > u32::MAX as u64 {
        return Err("invalid protobuf field number".to_string());
    }
    if !matches!(wt, 0 | 1 | 2 | 5) {
        return Err(format!("unsupported protobuf wire type {wt}"));
    }
    Ok((field as u32, wt))
}

fn expect_wire_type(got: u8, want: u8, field: &str) -> Result<(), String> {
    if got == want { Ok(()) } else { Err(format!("invalid protobuf wire type {got} for {field}")) }
}

fn read_proto_fixed64(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let end = pos.checked_add(8).ok_or_else(|| "protobuf fixed64 overflow".to_string())?;
    let s = buf.get(*pos..end).ok_or_else(|| "truncated protobuf fixed64".to_string())?;
    *pos = end;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn read_proto_fixed32(buf: &[u8], pos: &mut usize) -> Result<u32, String> {
    let end = pos.checked_add(4).ok_or_else(|| "protobuf fixed32 overflow".to_string())?;
    let s = buf.get(*pos..end).ok_or_else(|| "truncated protobuf fixed32".to_string())?;
    *pos = end;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_proto_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    let len = usize::try_from(read_proto_varint(buf, pos)?)
        .map_err(|_| "protobuf length exceeds platform usize".to_string())?;
    let end = pos.checked_add(len).ok_or_else(|| "protobuf length overflow".to_string())?;
    let slice = buf.get(*pos..end).ok_or_else(|| "truncated protobuf bytes".to_string())?;
    *pos = end;
    Ok(slice)
}

fn read_proto_str<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a str, String> {
    std::str::from_utf8(read_proto_bytes(buf, pos)?)
        .map_err(|e| format!("invalid UTF-8 in protobuf string: {e}"))
}

fn skip_proto_field(buf: &[u8], pos: &mut usize, wt: u8) -> Result<(), String> {
    match wt {
        0 => { let _ = read_proto_varint(buf, pos)?; Ok(()) }
        1 => { let _ = read_proto_fixed64(buf, pos)?; Ok(()) }
        2 => { let _ = read_proto_bytes(buf, pos)?; Ok(()) }
        5 => { let _ = read_proto_fixed32(buf, pos)?; Ok(()) }
        _ => Err(format!("unsupported protobuf wire type {wt}")),
    }
}

fn parse_otlp_any_value(buf: &[u8], depth: usize) -> Result<Option<::serde_json::Value>, String> {
    if depth > MAX_PROTO_DEPTH { return Err("protobuf nesting depth exceeded".to_string()); }
    let (mut pos, mut out) = (0usize, None);
    while pos < buf.len() {
        let (field, wt) = read_proto_tag(buf, &mut pos)?;
        match field {
            1 => { expect_wire_type(wt, 2, "AnyValue.string")?; out = Some(::serde_json::Value::String(read_proto_str(buf, &mut pos)?.to_string())); }
            2 => { expect_wire_type(wt, 0, "AnyValue.bool")?; out = Some(::serde_json::Value::Bool(read_proto_varint(buf, &mut pos)? != 0)); }
            3 => { expect_wire_type(wt, 0, "AnyValue.int")?; out = Some(::serde_json::Value::from(read_proto_varint(buf, &mut pos)? as i64)); }
            4 => { expect_wire_type(wt, 1, "AnyValue.double")?; out = ::serde_json::Number::from_f64(f64::from_bits(read_proto_fixed64(buf, &mut pos)?)).map(::serde_json::Value::Number); }
            _ => skip_proto_field(buf, &mut pos, wt)?,
        }
    }
    Ok(out)
}

fn parse_otlp_key_value(buf: &[u8], depth: usize) -> Result<Option<(String, Option<::serde_json::Value>)>, String> {
    if depth > MAX_PROTO_DEPTH { return Err("protobuf nesting depth exceeded".to_string()); }
    let (mut pos, mut key, mut val) = (0usize, String::new(), None);
    while pos < buf.len() {
        let (field, wt) = read_proto_tag(buf, &mut pos)?;
        match field {
            1 => { expect_wire_type(wt, 2, "KeyValue.key")?; key = read_proto_str(buf, &mut pos)?.to_string(); }
            2 => { expect_wire_type(wt, 2, "KeyValue.value")?; val = parse_otlp_any_value(read_proto_bytes(buf, &mut pos)?, depth + 1)?; }
            _ => skip_proto_field(buf, &mut pos, wt)?,
        }
    }
    Ok(if key.is_empty() { None } else { Some((key, val)) })
}

fn parse_otlp_resource(buf: &[u8], depth: usize) -> Result<Option<String>, String> {
    if depth > MAX_PROTO_DEPTH { return Err("protobuf nesting depth exceeded".to_string()); }
    let (mut pos, mut svc) = (0usize, None);
    while pos < buf.len() {
        let (field, wt) = read_proto_tag(buf, &mut pos)?;
        if field == 1 {
            expect_wire_type(wt, 2, "Resource.attributes")?;
            if let Some((k, Some(::serde_json::Value::String(s)))) = parse_otlp_key_value(read_proto_bytes(buf, &mut pos)?, depth + 1)? {
                if k == "service.name" && !s.is_empty() { svc = Some(s); }
            }
        } else {
            skip_proto_field(buf, &mut pos, wt)?;
        }
    }
    Ok(svc)
}

fn parse_otlp_status(buf: &[u8], depth: usize) -> Result<(i64, Option<String>), String> {
    if depth > MAX_PROTO_DEPTH { return Err("protobuf nesting depth exceeded".to_string()); }
    let (mut pos, mut code, mut msg) = (0usize, 0i64, None);
    while pos < buf.len() {
        let (field, wt) = read_proto_tag(buf, &mut pos)?;
        match field {
            2 => { expect_wire_type(wt, 2, "Status.message")?; let s = read_proto_str(buf, &mut pos)?; if !s.is_empty() { msg = Some(s.to_string()); } }
            3 => { expect_wire_type(wt, 0, "Status.code")?; let v = read_proto_varint(buf, &mut pos)?; code = if v <= 2 { v as i64 } else { 0 }; }
            _ => skip_proto_field(buf, &mut pos, wt)?,
        }
    }
    Ok((code, msg))
}

fn parse_otlp_span(buf: &[u8], depth: usize) -> Result<Option<DecodedProtoSpan>, String> {
    if depth > MAX_PROTO_DEPTH { return Err("protobuf nesting depth exceeded".to_string()); }
    let mut pos = 0usize;
    let (mut trace_id, mut span_id, mut parent_span_id) = (String::new(), String::new(), None);
    let (mut name, mut kind, mut start_ns, mut end_ns) = ("span".to_string(), 1i64, 0i64, 0i64);
    let (mut status_code, mut status_message) = (0i64, None);
    let mut attrs = ::serde_json::Map::new();
    while pos < buf.len() {
        let (field, wt) = read_proto_tag(buf, &mut pos)?;
        match field {
            1 => {
                expect_wire_type(wt, 2, "Span.trace_id")?;
                let raw = read_proto_bytes(buf, &mut pos)?;
                if raw.len() == 16 { trace_id = proto_bytes_to_hex(raw); }
                else if raw.is_empty() { trace_id.clear(); }
                else { return Err(format!("invalid OTLP trace_id length {}", raw.len())); }
            }
            2 => {
                expect_wire_type(wt, 2, "Span.span_id")?;
                let raw = read_proto_bytes(buf, &mut pos)?;
                if raw.len() == 8 { span_id = proto_bytes_to_hex(raw); }
                else if raw.is_empty() { span_id.clear(); }
                else { return Err(format!("invalid OTLP span_id length {}", raw.len())); }
            }
            4 => {
                expect_wire_type(wt, 2, "Span.parent_span_id")?;
                let raw = read_proto_bytes(buf, &mut pos)?;
                if raw.is_empty() || (raw.len() == 8 && raw.iter().all(|&b| b == 0)) { parent_span_id = None; }
                else if raw.len() == 8 { parent_span_id = Some(proto_bytes_to_hex(raw)); }
                else { return Err(format!("invalid OTLP parent_span_id length {}", raw.len())); }
            }
            5 => { expect_wire_type(wt, 2, "Span.name")?; let s = read_proto_str(buf, &mut pos)?; if !s.is_empty() { name = s.to_string(); } }
            6 => { expect_wire_type(wt, 0, "Span.kind")?; let v = read_proto_varint(buf, &mut pos)?; kind = if (1..=5).contains(&v) { v as i64 } else { 1 }; }
            7 => { expect_wire_type(wt, 1, "Span.start")?; start_ns = i64::try_from(read_proto_fixed64(buf, &mut pos)?).unwrap_or(i64::MAX); }
            8 => { expect_wire_type(wt, 1, "Span.end")?; end_ns = i64::try_from(read_proto_fixed64(buf, &mut pos)?).unwrap_or(i64::MAX); }
            9 => { expect_wire_type(wt, 2, "Span.attributes")?; if let Some((k, Some(v))) = parse_otlp_key_value(read_proto_bytes(buf, &mut pos)?, depth + 1)? { attrs.insert(k, v); } }
            15 => { expect_wire_type(wt, 2, "Span.status")?; let (c, m) = parse_otlp_status(read_proto_bytes(buf, &mut pos)?, depth + 1)?; status_code = c; status_message = m; }
            _ => skip_proto_field(buf, &mut pos, wt)?,
        }
    }
    if trace_id.is_empty() || span_id.is_empty() { return Ok(None); }
    let end_ns = end_ns.max(start_ns);
    Ok(Some(DecodedProtoSpan {
        trace_id, span_id, parent_span_id, service_name: "unknown".to_string(),
        name, kind, start_time_unix_nano: start_ns, end_time_unix_nano: end_ns,
        duration_us: end_ns.saturating_sub(start_ns) / 1_000, status_code, status_message,
        attributes_json: ::serde_json::Value::Object(attrs).to_string(),
    }))
}

fn parse_otlp_scope_spans(buf: &[u8], depth: usize, out: &mut Vec<DecodedProtoSpan>) -> Result<(), String> {
    if depth > MAX_PROTO_DEPTH { return Err("protobuf nesting depth exceeded".to_string()); }
    let mut pos = 0usize;
    while pos < buf.len() {
        let (field, wt) = read_proto_tag(buf, &mut pos)?;
        if field == 2 {
            expect_wire_type(wt, 2, "ScopeSpans.spans")?;
            if let Some(sp) = parse_otlp_span(read_proto_bytes(buf, &mut pos)?, depth + 1)? { out.push(sp); }
        } else {
            skip_proto_field(buf, &mut pos, wt)?;
        }
    }
    Ok(())
}

fn parse_otlp_resource_spans(buf: &[u8], depth: usize, out: &mut Vec<DecodedProtoSpan>) -> Result<(), String> {
    if depth > MAX_PROTO_DEPTH { return Err("protobuf nesting depth exceeded".to_string()); }
    let (start_idx, mut svc, mut pos) = (out.len(), "unknown".to_string(), 0usize);
    while pos < buf.len() {
        let (field, wt) = read_proto_tag(buf, &mut pos)?;
        match field {
            1 => { expect_wire_type(wt, 2, "ResourceSpans.resource")?; if let Some(s) = parse_otlp_resource(read_proto_bytes(buf, &mut pos)?, depth + 1)? { svc = s; } }
            2 => { expect_wire_type(wt, 2, "ResourceSpans.scope_spans")?; parse_otlp_scope_spans(read_proto_bytes(buf, &mut pos)?, depth + 1, out)?; }
            _ => skip_proto_field(buf, &mut pos, wt)?,
        }
    }
    for sp in &mut out[start_idx..] { sp.service_name = svc.clone(); }
    Ok(())
}

fn parse_otlp_export_request(buf: &[u8], out: &mut Vec<DecodedProtoSpan>) -> Result<(), String> {
    let mut pos = 0usize;
    while pos < buf.len() {
        let (field, wt) = read_proto_tag(buf, &mut pos)?;
        if field == 1 {
            expect_wire_type(wt, 2, "ExportTraceServiceRequest.resource_spans")?;
            parse_otlp_resource_spans(read_proto_bytes(buf, &mut pos)?, 1, out)?;
        } else {
            skip_proto_field(buf, &mut pos, wt)?;
        }
    }
    Ok(())
}

impl OtelCollectorState {
    fn insert_decoded_spans(&self, spans: &[DecodedProtoSpan]) -> Result<usize, String> {
        if spans.is_empty() { return Ok(0); }
        let now_secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction().map_err(|e| format!("collector transaction error: {e}"))?;
        for sp in spans {
            tx.execute(
                "INSERT INTO otel_spans (trace_id, span_id, parent_span_id, service_name, name, kind, start_time_unix_nano, end_time_unix_nano, duration_us, status_code, status_message, attributes_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                ::rusqlite::params![sp.trace_id, sp.span_id, sp.parent_span_id, sp.service_name, sp.name, sp.kind, sp.start_time_unix_nano, sp.end_time_unix_nano, sp.duration_us, sp.status_code, sp.status_message, sp.attributes_json, now_secs],
            ).map_err(|e| format!("failed to insert span: {e}"))?;
        }
        tx.commit().map_err(|e| format!("failed to commit collector spans: {e}"))?;
        Ok(spans.len())
    }

    /// Parse an OTLP/HTTP protobuf payload atomically and persist all spans into SQLite.
    pub fn ingest_otlp_protobuf(&self, body: &[u8]) -> Result<usize, String> {
        let mut spans = Vec::new();
        parse_otlp_export_request(body, &mut spans)?;
        self.insert_decoded_spans(&spans)
    }

    /// Decode one or more R2R1 frames atomically and persist all OTLP protobuf spans.
    pub fn ingest_r2r1_spool(&self, body: &[u8]) -> Result<usize, String> {
        if body.is_empty() { return Err("empty R2R1 spool payload".to_string()); }
        let (mut spans, mut offset) = (Vec::new(), 0usize);
        while offset < body.len() {
            let (flags, payload, consumed) = decode_r2r1_frame(&body[offset..])?;
            if flags != R2R1_FLAG_OTLP_PROTOBUF { return Err(format!("unsupported R2R1 flags 0x{flags:02x}")); }
            parse_otlp_export_request(payload, &mut spans)?;
            offset += consumed;
        }
        self.insert_decoded_spans(&spans)
    }
}
"##;
