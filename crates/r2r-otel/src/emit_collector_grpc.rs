#![forbid(unsafe_code)]

//! Emitted pure-std HTTP/2 h2c + HPACK-lite + gRPC runtime for generated
//! SQLite collector modules. It is appended to src/otel_collector.rs and has
//! zero references to r2r-zero, r2r-otel, tokio, or any new crate.

pub const COLLECTOR_GRPC_RUNTIME: &str = r##"
/// Spawns the optional OTLP/gRPC h2c listener when OTLP_GRPC_PORT is set.
/// The runtime is completely inert when OTLP_GRPC_PORT is unset, empty, or 0.
pub fn spawn_grpc_server_from_env(state: Arc<OtelCollectorState>) {
    otlp_grpc_h2c::spawn(state);
}

mod otlp_grpc_h2c {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const FRAME_DATA: u8 = 0x0;
    const FRAME_HEADERS: u8 = 0x1;
    const FRAME_RST_STREAM: u8 = 0x3;
    const FRAME_SETTINGS: u8 = 0x4;
    const FRAME_PING: u8 = 0x6;
    const FRAME_GOAWAY: u8 = 0x7;
    const FRAME_WINDOW_UPDATE: u8 = 0x8;
    const FRAME_CONTINUATION: u8 = 0x9;
    const FLAG_END_STREAM: u8 = 0x1;
    const FLAG_ACK: u8 = 0x1;
    const FLAG_END_HEADERS: u8 = 0x4;
    const FLAG_PADDED: u8 = 0x8;
    const FLAG_PRIORITY: u8 = 0x20;
    const HEADER_LEN: usize = 9;
    const GRPC_HEADER_LEN: usize = 5;
    const MAX_FRAME: usize = 4 * 1024 * 1024;
    const MAX_REQUEST_BODY: usize = 4 * 1024 * 1024;
    const MAX_HEADER_BLOCK: usize = 64 * 1024;
    const MAX_FRAMES: usize = 512;
    const MAX_HEADERS: usize = 64;
    const MAX_CONNS: usize = 64;
    const CONN_TIMEOUT: Duration = Duration::from_secs(15);
    const EXPORT_PATH: &[u8] = b"/opentelemetry.proto.collector.trace.v1.TraceService/Export";

    static ACTIVE_CONNS: AtomicUsize = AtomicUsize::new(0);

    struct ConnGuard;
    impl ConnGuard {
        fn try_acquire() -> Option<Self> {
            let mut cur = ACTIVE_CONNS.load(Ordering::Relaxed);
            loop {
                if cur >= MAX_CONNS { return None; }
                match ACTIVE_CONNS.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                    Ok(_) => return Some(Self),
                    Err(next) => cur = next,
                }
            }
        }
    }
    impl Drop for ConnGuard {
        fn drop(&mut self) { ACTIVE_CONNS.fetch_sub(1, Ordering::AcqRel); }
    }

    const STATIC_TABLE: [(&[u8], &[u8]); 61] = [
        (b":authority", b""), (b":method", b"GET"), (b":method", b"POST"), (b":path", b"/"), (b":path", b"/index.html"),
        (b":scheme", b"http"), (b":scheme", b"https"), (b":status", b"200"), (b":status", b"204"), (b":status", b"206"),
        (b":status", b"304"), (b":status", b"400"), (b":status", b"404"), (b":status", b"500"), (b"accept-charset", b""),
        (b"accept-encoding", b"gzip, deflate"), (b"accept-language", b""), (b"accept-ranges", b""), (b"accept", b""), (b"access-control-allow-origin", b""),
        (b"age", b""), (b"allow", b""), (b"authorization", b""), (b"cache-control", b""), (b"content-disposition", b""),
        (b"content-encoding", b""), (b"content-language", b""), (b"content-length", b""), (b"content-location", b""), (b"content-range", b""),
        (b"content-type", b""), (b"cookie", b""), (b"date", b""), (b"etag", b""), (b"expect", b""),
        (b"expires", b""), (b"from", b""), (b"host", b""), (b"if-match", b""), (b"if-modified-since", b""),
        (b"if-none-match", b""), (b"if-range", b""), (b"if-unmodified-since", b""), (b"last-modified", b""), (b"link", b""),
        (b"location", b""), (b"max-forwards", b""), (b"proxy-authenticate", b""), (b"proxy-authorization", b""), (b"range", b""),
        (b"referer", b""), (b"refresh", b""), (b"retry-after", b""), (b"server", b""), (b"set-cookie", b""),
        (b"strict-transport-security", b""), (b"transfer-encoding", b""), (b"user-agent", b""), (b"vary", b""), (b"via", b""),
        (b"www-authenticate", b""),
    ];

    fn write_frame(stream: &mut TcpStream, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> std::io::Result<()> {
        if payload.len() > 0x00FF_FFFF {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "h2 response frame exceeds 24-bit length"));
        }
        let len = payload.len() as u32;
        let sid = stream_id & 0x7FFF_FFFF;
        let header = [
            ((len >> 16) & 0xFF) as u8, ((len >> 8) & 0xFF) as u8, (len & 0xFF) as u8,
            frame_type, flags,
            ((sid >> 24) & 0xFF) as u8, ((sid >> 16) & 0xFF) as u8, ((sid >> 8) & 0xFF) as u8, (sid & 0xFF) as u8,
        ];
        stream.write_all(&header)?;
        stream.write_all(payload)
    }

    fn read_frame(stream: &mut TcpStream) -> std::io::Result<([u8; HEADER_LEN], Vec<u8>)> {
        let mut header = [0u8; HEADER_LEN];
        stream.read_exact(&mut header)?;
        let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
        if len > MAX_FRAME {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "h2 frame exceeds hard cap"));
        }
        let mut payload = vec![0u8; len];
        if len > 0 { stream.read_exact(&mut payload)?; }
        Ok((header, payload))
    }

    fn frame_payload(frame_type: u8, flags: u8, payload: &[u8]) -> Result<&[u8], &'static str> {
        let (mut start, mut end) = (0usize, payload.len());
        if (frame_type == FRAME_DATA || frame_type == FRAME_HEADERS) && (flags & FLAG_PADDED != 0) {
            let pad = *payload.first().ok_or("padded frame missing pad length")? as usize;
            if pad >= payload.len() { return Err("invalid frame padding"); }
            start = 1;
            end = payload.len() - pad;
        }
        if frame_type == FRAME_HEADERS && (flags & FLAG_PRIORITY != 0) {
            let next = start.checked_add(5).ok_or("invalid frame priority bounds")?;
            if end < next { return Err("truncated frame priority field"); }
            start = next;
        }
        payload.get(start..end).ok_or("invalid frame payload bounds")
    }

    fn static_entry(index: usize) -> Option<(&'static [u8], &'static [u8])> {
        if index == 0 || index > STATIC_TABLE.len() { None } else { Some(STATIC_TABLE[index - 1]) }
    }

    fn encode_int(out: &mut Vec<u8>, first: u8, bits: u8, value: usize) {
        let max = (1usize << bits) - 1;
        if value < max { out.push(first | (value as u8)); return; }
        out.push(first | (max as u8));
        let mut rest = value - max;
        while rest >= 0x80 {
            out.push(((rest & 0x7F) as u8) | 0x80);
            rest >>= 7;
        }
        out.push(rest as u8);
    }

    fn decode_int(input: &[u8], bits: u8) -> Option<(usize, usize)> {
        if !(1..=8).contains(&bits) { return None; }
        let first = *input.first()?;
        let max = (1usize << bits) - 1;
        let masked = (first as usize) & max;
        if masked < max { return Some((masked, 1)); }
        let (mut value, mut shift, mut i) = (max, 0u32, 1usize);
        loop {
            let byte = *input.get(i)?;
            i += 1;
            let low = (byte & 0x7F) as usize;
            let mult = 1usize.checked_shl(shift)?;
            let add = low.checked_mul(mult)?;
            value = value.checked_add(add)?;
            if byte & 0x80 == 0 { return Some((value, i)); }
            shift += 7;
            if i > 10 { return None; }
        }
    }

    fn encode_string(out: &mut Vec<u8>, value: &[u8]) {
        encode_int(out, 0x00, 7, value.len());
        out.extend_from_slice(value);
    }

    fn decode_string(input: &[u8]) -> Option<(&[u8], usize)> {
        let first = *input.first()?;
        if first & 0x80 != 0 { return None; }
        let (len, n) = decode_int(input, 7)?;
        let end = n.checked_add(len)?;
        Some((input.get(n..end)?, end))
    }

    fn encode_header(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
        if let Some(pos) = STATIC_TABLE.iter().position(|(n, v)| *n == name && *v == value) {
            encode_int(out, 0x80, 7, pos + 1);
            return;
        }
        encode_int(out, 0x00, 4, 0);
        encode_string(out, name);
        encode_string(out, value);
    }

    fn decode_headers<'a>(block: &'a [u8]) -> Option<Vec<(&'a [u8], &'a [u8])>> {
        let mut out: Vec<(&'a [u8], &'a [u8])> = Vec::new();
        let mut pos = 0usize;
        while pos < block.len() {
            if out.len() >= MAX_HEADERS { return None; }
            let first = block[pos];
            if first & 0xE0 == 0x20 {
                if !out.is_empty() { return None; }
                let (size, used) = decode_int(&block[pos..], 5)?;
                if size != 0 { return None; }
                pos += used;
                continue;
            }
            if first & 0x80 != 0 {
                let (index, used) = decode_int(&block[pos..], 7)?;
                let (name, value) = static_entry(index)?;
                out.push((name, value));
                pos += used;
            } else if first & 0x40 != 0 {
                return None;
            } else {
                let (index, used) = decode_int(&block[pos..], 4)?;
                let mut cursor = pos + used;
                let name: &'a [u8] = if index == 0 {
                    let (name, consumed) = decode_string(block.get(cursor..)?)?;
                    cursor += consumed;
                    name
                } else {
                    static_entry(index)?.0
                };
                let (value, consumed) = decode_string(block.get(cursor..)?)?;
                cursor += consumed;
                out.push((name, value));
                pos = cursor;
            }
        }
        Some(out)
    }

    fn sanitize_header_value(value: &str) -> String {
        let mut out = String::new();
        for byte in value.bytes() {
            let need = if (0x20..0x7F).contains(&byte) && byte != b'%' { 1 } else { 3 };
            if out.len() + need > 256 { break; }
            if need == 1 {
                out.push(byte as char);
            } else {
                out.push('%');
                out.push_str(&format!("{:02X}", byte));
            }
        }
        out
    }

    fn respond_success(stream: &mut TcpStream, stream_id: u32, message: &[u8]) -> std::io::Result<()> {
        let mut block = Vec::with_capacity(64);
        encode_header(&mut block, b":status", b"200");
        encode_header(&mut block, b"content-type", b"application/grpc");
        write_frame(stream, FRAME_HEADERS, FLAG_END_HEADERS, stream_id, &block)?;
        let mut framed = vec![0u8; GRPC_HEADER_LEN + message.len()];
        let len = message.len() as u32;
        framed[1] = ((len >> 24) & 0xFF) as u8;
        framed[2] = ((len >> 16) & 0xFF) as u8;
        framed[3] = ((len >> 8) & 0xFF) as u8;
        framed[4] = (len & 0xFF) as u8;
        framed[GRPC_HEADER_LEN..].copy_from_slice(message);
        write_frame(stream, FRAME_DATA, 0, stream_id, &framed)?;
        let mut trailers = Vec::with_capacity(32);
        encode_header(&mut trailers, b"grpc-status", b"0");
        write_frame(stream, FRAME_HEADERS, FLAG_END_STREAM | FLAG_END_HEADERS, stream_id, &trailers)
    }

    fn respond_grpc(stream: &mut TcpStream, stream_id: u32, status: u32, message: &str) -> std::io::Result<()> {
        let mut block = Vec::with_capacity(128);
        encode_header(&mut block, b":status", b"200");
        encode_header(&mut block, b"content-type", b"application/grpc");
        let status_text = status.to_string();
        encode_header(&mut block, b"grpc-status", status_text.as_bytes());
        let clean = sanitize_header_value(message);
        if !clean.is_empty() { encode_header(&mut block, b"grpc-message", clean.as_bytes()); }
        write_frame(stream, FRAME_HEADERS, FLAG_END_STREAM | FLAG_END_HEADERS, stream_id, &block)
    }

    fn handle_export(state: &OtelCollectorState, data: &[u8]) -> Result<Vec<u8>, String> {
        if data.len() < GRPC_HEADER_LEN { return Err("truncated gRPC frame".to_string()); }
        if data[0] != 0 { return Err("unsupported gRPC compression".to_string()); }
        let len = ((data[1] as usize) << 24) | ((data[2] as usize) << 16) | ((data[3] as usize) << 8) | data[4] as usize;
        let end = GRPC_HEADER_LEN.checked_add(len).ok_or_else(|| "gRPC length overflow".to_string())?;
        if end != data.len() { return Err("truncated or trailing gRPC message bytes".to_string()); }
        let message = data.get(GRPC_HEADER_LEN..end).ok_or_else(|| "truncated gRPC message".to_string())?;
        state.ingest_otlp_protobuf(message).map(|_| Vec::new())
    }

    fn serve_connection(mut stream: TcpStream, state: Arc<OtelCollectorState>) -> Result<(), String> {
        stream.set_read_timeout(Some(CONN_TIMEOUT)).map_err(|e| format!("timeout setup failed: {e}"))?;
        stream.set_write_timeout(Some(CONN_TIMEOUT)).map_err(|e| format!("timeout setup failed: {e}"))?;
        let deadline = Instant::now() + CONN_TIMEOUT;
        let mut preface = [0u8; 24];
        stream.read_exact(&mut preface).map_err(|e| format!("client preface read failed: {e}"))?;
        if &preface != PREFACE { return Err("invalid h2 client preface".to_string()); }
        write_frame(&mut stream, FRAME_SETTINGS, 0, 0, &[]).map_err(|e| format!("server settings write failed: {e}"))?;

        let (mut header_block, mut data) = (Vec::new(), Vec::new());
        let (mut stream_id, mut headers_complete, mut end_stream, mut frames_seen) = (0u32, false, false, 0usize);
        let (mut path, mut content_type): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);

        while !(headers_complete && end_stream) {
            if Instant::now() > deadline { return Err("h2 connection deadline exceeded".to_string()); }
            frames_seen += 1;
            if frames_seen > MAX_FRAMES { return Err("h2 frame limit exceeded".to_string()); }
            let (raw_header, payload) = read_frame(&mut stream).map_err(|e| format!("frame read failed: {e}"))?;
            let (frame_type, flags) = (raw_header[3], raw_header[4]);
            let frame_stream = (((raw_header[5] as u32) << 24)
                | ((raw_header[6] as u32) << 16)
                | ((raw_header[7] as u32) << 8)
                | raw_header[8] as u32)
                & 0x7FFF_FFFF;
            match frame_type {
                FRAME_SETTINGS => {
                    if frame_stream != 0 { return Err("SETTINGS on non-zero stream".to_string()); }
                    if flags & FLAG_ACK != 0 {
                        if !payload.is_empty() { return Err("SETTINGS ACK with payload".to_string()); }
                    } else {
                        if payload.len() % 6 != 0 { return Err("invalid SETTINGS length".to_string()); }
                        let _ = write_frame(&mut stream, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                    }
                }
                FRAME_PING => {
                    if frame_stream != 0 || payload.len() != 8 { return Err("invalid PING frame".to_string()); }
                    if flags & FLAG_ACK == 0 { let _ = write_frame(&mut stream, FRAME_PING, FLAG_ACK, 0, &payload); }
                }
                FRAME_WINDOW_UPDATE => {}
                FRAME_HEADERS | FRAME_CONTINUATION => {
                    if frame_stream == 0 || (stream_id != 0 && frame_stream != stream_id) {
                        return Err("invalid HEADERS stream id".to_string());
                    }
                    if frame_type == FRAME_CONTINUATION && (stream_id == 0 || headers_complete) {
                        return Err("unexpected CONTINUATION frame".to_string());
                    }
                    stream_id = frame_stream;
                    let chunk = if frame_type == FRAME_HEADERS {
                        frame_payload(frame_type, flags, &payload).map_err(|e| e.to_string())?
                    } else {
                        &payload[..]
                    };
                    if header_block.len().saturating_add(chunk.len()) > MAX_HEADER_BLOCK {
                        return Err("header block exceeds cap".to_string());
                    }
                    header_block.extend_from_slice(chunk);
                    if flags & FLAG_END_HEADERS != 0 {
                        headers_complete = true;
                        match decode_headers(&header_block) {
                            Some(fields) => {
                                for (name, value) in fields {
                                    if name == &b":path"[..] { path = Some(value.to_vec()); }
                                    else if name == &b"content-type"[..] { content_type = Some(value.to_vec()); }
                                }
                            }
                            None => {
                                let _ = respond_grpc(&mut stream, stream_id, 3, "malformed request headers");
                                return Ok(());
                            }
                        }
                    }
                    if frame_type == FRAME_HEADERS && (flags & FLAG_END_STREAM != 0) { end_stream = true; }
                }
                FRAME_DATA => {
                    if frame_stream == 0 || (stream_id != 0 && frame_stream != stream_id) {
                        return Err("invalid DATA stream id".to_string());
                    }
                    if stream_id == 0 { stream_id = frame_stream; }
                    let chunk = frame_payload(frame_type, flags, &payload).map_err(|e| e.to_string())?;
                    if data.len().saturating_add(chunk.len()) > MAX_REQUEST_BODY {
                        let _ = respond_grpc(&mut stream, stream_id, 3, "gRPC payload exceeds 4 MiB limit");
                        return Ok(());
                    }
                    data.extend_from_slice(chunk);
                    if flags & FLAG_END_STREAM != 0 { end_stream = true; }
                }
                FRAME_GOAWAY | FRAME_RST_STREAM => return Ok(()),
                _ => {}
            }
        }

        let is_export = path.as_deref() == Some(EXPORT_PATH);
        let is_grpc = content_type.as_deref().map_or(false, |ct| ct.starts_with(b"application/grpc"));
        if !is_export {
            return respond_grpc(&mut stream, stream_id, 12, "unimplemented")
                .map_err(|e| format!("response write failed: {e}"));
        }
        if !is_grpc {
            return respond_grpc(&mut stream, stream_id, 3, "content-type must start with application/grpc")
                .map_err(|e| format!("response write failed: {e}"));
        }
        match handle_export(&state, &data) {
            Ok(message) => respond_success(&mut stream, stream_id, &message)
                .map_err(|e| format!("response write failed: {e}")),
            Err(err) => respond_grpc(&mut stream, stream_id, 3, &err)
                .map_err(|e| format!("response write failed: {e}")),
        }
    }

    pub(super) fn spawn(state: Arc<OtelCollectorState>) {
        let Ok(raw_port) = std::env::var("OTLP_GRPC_PORT") else { return; };
        let raw_port = raw_port.trim();
        if raw_port.is_empty() { return; }
        let port: u16 = match raw_port.parse() {
            Ok(port) => port,
            Err(_) => { eprintln!("OTLP_GRPC_PORT must be a valid u16: {raw_port}"); return; }
        };
        if port == 0 { return; }
        let bind = std::env::var("OTLP_GRPC_BIND")
            .ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let addr = if bind.contains(':') && !bind.starts_with('[') {
            format!("[{bind}]:{port}")
        } else {
            format!("{bind}:{port}")
        };
        std::thread::spawn(move || {
            let listener = match TcpListener::bind(&addr) {
                Ok(listener) => listener,
                Err(err) => { eprintln!("otlp grpc listener bind {addr} failed: {err}"); return; }
            };
            for incoming in listener.incoming() {
                match incoming {
                    Ok(stream) => {
                        let Some(guard) = ConnGuard::try_acquire() else { drop(stream); continue; };
                        let state = Arc::clone(&state);
                        std::thread::spawn(move || {
                            let _guard = guard;
                            if let Err(err) = serve_connection(stream, state) {
                                eprintln!("otlp grpc connection error: {err}");
                            }
                        });
                    }
                    Err(err) => eprintln!("otlp grpc accept error: {err}"),
                }
            }
        });
    }
}
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_is_inert_by_default() {
        assert!(COLLECTOR_GRPC_RUNTIME.contains("OTLP_GRPC_PORT"));
        assert!(COLLECTOR_GRPC_RUNTIME.contains("OTLP_GRPC_BIND"));
        assert!(COLLECTOR_GRPC_RUNTIME.contains("spawn_grpc_server_from_env"));
        assert!(COLLECTOR_GRPC_RUNTIME.contains("MAX_CONNS"));
        assert!(COLLECTOR_GRPC_RUNTIME.contains("MAX_REQUEST_BODY"));
        assert!(!COLLECTOR_GRPC_RUNTIME.contains("r2r_zero"));
        assert!(!COLLECTOR_GRPC_RUNTIME.contains("r2r_otel"));
        assert!(!COLLECTOR_GRPC_RUNTIME.contains("tokio"));
        assert_eq!(COLLECTOR_GRPC_RUNTIME.matches('{').count(), COLLECTOR_GRPC_RUNTIME.matches('}').count());
    }

    #[test]
    fn runtime_compiles_with_rustc() {
        let dir = std::env::temp_dir().join(format!("r2r_otlp_grpc_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("runtime.rs");
        let stub = String::from(concat!(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\nuse std::sync::Arc;\n",
            "pub struct OtelCollectorState;\nimpl OtelCollectorState {\n",
            "pub fn ingest_otlp_protobuf(&self, _body: &[u8]) -> Result<usize, String> { Ok(0) }\n}\n\n",
        )) + COLLECTOR_GRPC_RUNTIME;
        std::fs::write(&source, stub).unwrap();
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
        let output = std::process::Command::new(rustc)
            .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "r2r_otlp_grpc_runtime_test", "-D", "warnings", "-o"])
            .arg(dir.join("libr2r_otlp_grpc_runtime_test.rlib"))
            .arg(&source)
            .output()
            .expect("failed to run rustc");
        assert!(
            output.status.success(),
            "rustc rejected emitted runtime:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
