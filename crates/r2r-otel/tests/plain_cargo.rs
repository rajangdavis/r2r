use r2r_otel::{
    current_context, current_traceparent, decode_r2r1_span_spool, encode_otlp_export_response,
    encode_otlp_http_json, encode_otlp_protobuf, encode_r2r1_span_spool, export_otlp_http,
    export_otlp_http_protobuf, format_structured_log_line, format_traceparent, json_escape,
    parse_otlp_http_endpoint, parse_otlp_http_json, parse_otlp_protobuf, parse_traceparent,
    random_hex_16, random_hex_32, sanitize_request_id, to_lower_hex, unix_time_nanos,
    with_context, OtlpEndpoint, RingSpanStore, SpanAttr, SpanAttrValue, SpanBuilder, SpanKind,
    SpanRecord, SpanStatus, TraceContext, R2R1_FLAG_OTLP_TRACES_PROTO,
};
use std::io::{Read, Write};
use std::net::TcpListener;

#[test]
fn w3c_traceparent_and_request_id_helpers() {
    assert_eq!(to_lower_hex(&[0x00, 0xab, 0xff]), "00abff");
    assert_eq!(
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        Some((
            "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            "00f067aa0ba902b7".to_string(),
            "01".to_string()
        ))
    );
    assert_eq!(
        parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        None
    );
    assert_eq!(
        parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
        None
    );
    assert_eq!(
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"),
        None
    );
    assert_eq!(
        parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"),
        None
    );
    assert_eq!(
        format_traceparent("4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7", "01"),
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    );

    assert_eq!(sanitize_request_id("  req-123_abc  "), Some("req-123_abc".to_string()));
    assert_eq!(sanitize_request_id(""), None);
    assert_eq!(sanitize_request_id("bad\r\nid"), None);
    assert_eq!(sanitize_request_id(&"x".repeat(129)), None);

    let s1 = random_hex_16();
    let s2 = random_hex_16();
    let t1 = random_hex_32();
    assert_eq!(s1.len(), 16);
    assert_eq!(t1.len(), 32);
    assert_ne!(s1, "0000000000000000");
    assert_ne!(t1, "00000000000000000000000000000000");
    assert_ne!(s1, s2);
    assert!(unix_time_nanos() > 0);
}

#[test]
fn trace_context_propagation_and_thread_local_scoping() {
    assert!(current_context().is_none());
    let incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let ctx = TraceContext::from_traceparent(Some(incoming));
    assert_eq!(ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(ctx.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_ne!(ctx.span_id, "00f067aa0ba902b7");

    let child = ctx.child();
    assert_eq!(child.trace_id, ctx.trace_id);
    assert_eq!(child.parent_span_id.as_deref(), Some(ctx.span_id.as_str()));
    assert_eq!(
        parse_traceparent(&child.to_traceparent()),
        Some((child.trace_id.clone(), child.span_id.clone(), "01".to_string()))
    );

    let fallback = TraceContext::from_traceparent(Some("garbage"));
    assert!(fallback.parent_span_id.is_none());

    with_context(ctx.clone(), || {
        assert_eq!(current_context().as_ref(), Some(&ctx));
        assert_eq!(current_traceparent(), Some(ctx.to_traceparent()));
        with_context(child.clone(), || {
            assert_eq!(current_context().as_ref(), Some(&child));
        });
        assert_eq!(current_context().as_ref(), Some(&ctx));
    });
    assert!(current_context().is_none());

    let panic_res = std::panic::catch_unwind(|| {
        with_context(ctx.clone(), || {
            panic!("boom");
        });
    });
    assert!(panic_res.is_err());
    assert!(current_context().is_none());
}

#[test]
fn span_builder_ring_store_and_structured_log_line() {
    let root_ctx = TraceContext::new_root();
    let root_span = SpanBuilder::new("billing", "HTTP GET /orders")
        .kind(SpanKind::Server)
        .with_context(&root_ctx)
        .start_ns(1_000_000_000)
        .attr_str("http.request.method", "GET")
        .attr_int("http.response.status_code", 200)
        .attr_bool("cache.hit", true)
        .status_ok()
        .finish_at(1_002_500_000);

    assert_eq!(root_span.duration_us(), 2_500);
    assert!((root_span.duration_ms() - 2.5).abs() < 0.001);
    assert_eq!(root_span.kind.otlp_code(), 2);
    assert_eq!(SpanKind::from_otlp_code(2), SpanKind::Server);
    assert_eq!(root_span.status.otlp_code(), 1);
    assert_eq!(SpanStatus::Unset.otlp_code(), 0);
    assert_eq!(SpanStatus::Unset.as_str(), "UNSET");
    assert_eq!(SpanStatus::Unset.message(), None);

    let child_span = with_context(root_ctx.clone(), || {
        SpanBuilder::new("billing", "SELECT orders")
            .kind(SpanKind::Client)
            .start_ns(1_000_500_000)
            .attr_str("db.system", "sqlite")
            .status_error("busy \"locked\"")
            .finish_at(1_001_500_000)
    });
    assert_eq!(child_span.trace_id, root_ctx.trace_id);
    assert_eq!(child_span.parent_span_id.as_deref(), Some(root_ctx.span_id.as_str()));
    assert_eq!(child_span.status.otlp_code(), 2);
    assert_eq!(child_span.status.message(), Some("busy \"locked\""));

    let line = format_structured_log_line(&child_span);
    assert!(!line.contains('\n'));
    assert!(line.contains("\"service.name\":\"billing\""));
    assert!(line.contains(&format!("\"trace_id\":\"{}\"", root_ctx.trace_id)));
    assert!(line.contains("\"kind\":\"CLIENT\""));
    assert!(line.contains("\"status\":\"ERROR\""));
    assert!(line.contains("\"db.system\":\"sqlite\""));
    assert_eq!(json_escape("a\"b\nc"), "a\\\"b\\nc");

    let store = RingSpanStore::new(2);
    assert!(store.is_empty());
    store.push(root_span.clone());
    store.push(child_span.clone());
    assert_eq!(store.len(), 2);
    assert_eq!(store.by_trace(&root_ctx.trace_id).len(), 2);
    assert_eq!(store.recent(1)[0].span_id, child_span.span_id);

    let third = SpanBuilder::new("worker", "send_email").finish();
    store.push(third.clone());
    assert_eq!(store.len(), 2);
    assert_eq!(store.by_trace(&root_ctx.trace_id).len(), 1);
    store.clear();
    assert!(store.is_empty());
}

#[test]
fn otlp_http_json_codec_and_live_tcp_export_roundtrip() {
    assert_eq!(
        parse_otlp_http_endpoint("http://127.0.0.1:4318/v1/traces"),
        Some(OtlpEndpoint {
            host: "127.0.0.1".to_string(),
            port: 4318,
            path: "/v1/traces".to_string(),
        })
    );
    assert_eq!(
        parse_otlp_http_endpoint("http://collector.local"),
        Some(OtlpEndpoint {
            host: "collector.local".to_string(),
            port: 80,
            path: "/v1/traces".to_string(),
        })
    );
    assert_eq!(parse_otlp_http_endpoint("https://not-plain-http"), None);
    assert_eq!(parse_otlp_http_endpoint("http://bad host/v1/traces"), None);

    let root = TraceContext::new_root();
    let child = root.child();
    let s1 = SpanBuilder::new("web-app", "HTTP POST /checkout")
        .kind(SpanKind::Server)
        .with_context(&root)
        .start_ns(1_700_000_000_000_000_000)
        .attr_str("http.request.method", "POST")
        .attr_int("http.response.status_code", 201)
        .attr_bool("retry", false)
        .status_ok()
        .finish_at(1_700_000_000_005_000_000);
    let s2 = SpanBuilder::new("worker-svc", "job.send_receipt")
        .kind(SpanKind::Consumer)
        .with_context(&child)
        .start_ns(1_700_000_000_006_000_000)
        .attr_str("messaging.system", "r2r-jobs")
        .status_error("smtp timeout")
        .finish_at(1_700_000_000_010_000_000);

    let encoded = encode_otlp_http_json(&[s1.clone(), s2.clone()]);
    let decoded = parse_otlp_http_json(&encoded).expect("decode encoded OTLP JSON");
    assert_eq!(decoded.len(), 2);
    let dec_web = decoded.iter().find(|s| s.service_name == "web-app").unwrap();
    let dec_worker = decoded.iter().find(|s| s.service_name == "worker-svc").unwrap();
    assert_eq!(dec_web, &s1);
    assert_eq!(dec_worker, &s2);
    assert!(dec_web.attributes.contains(&SpanAttr {
        key: "http.response.status_code".to_string(),
        value: SpanAttrValue::Int(201),
    }));

    assert!(parse_otlp_http_json("not json").is_err());
    assert!(parse_otlp_http_json("[]").is_err());
    assert_eq!(parse_otlp_http_json("{}").unwrap().len(), 0);

    // Live localhost TCP round-trip of export_otlp_http -> parse_otlp_http_json.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept client");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut expected_len: Option<usize> = None;
        let mut header_end: Option<usize> = None;
        loop {
            let n = sock.read(&mut chunk).expect("read request");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    let hdr = std::str::from_utf8(&buf[..pos]).unwrap_or("");
                    for line in hdr.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                expected_len = v.trim().parse::<usize>().ok();
                            }
                        }
                    }
                }
            }
            if let (Some(he), Some(cl)) = (header_end, expected_len) {
                if buf.len() >= he + cl {
                    break;
                }
            }
        }
        let body = std::str::from_utf8(&buf[header_end.unwrap()..]).unwrap().to_string();
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"accepted\": 2}")
            .expect("write response");
        body
    });

    let endpoint = format!("http://{addr}/v1/traces");
    export_otlp_http(&endpoint, &[s1.clone(), s2.clone()]).expect("export_otlp_http succeeds");
    let received_body = server.join().expect("server thread");
    let received = parse_otlp_http_json(&received_body).expect("parse received OTLP JSON");
    assert_eq!(received.len(), 2);
    assert!(received.contains(&s1));
    assert!(received.contains(&s2));
}

#[test]
fn otlp_protobuf_roundtrip_and_golden_wire_bytes() {
    assert!(encode_otlp_export_response().is_empty());
    assert!(encode_otlp_protobuf(&[]).is_empty());
    assert!(parse_otlp_protobuf(&[]).expect("empty proto").is_empty());

    let root = TraceContext::new_root();
    let child = root.child();
    let s_beta = SpanBuilder::new("beta-svc", "job.notify")
        .kind(SpanKind::Consumer)
        .with_context(&child)
        .start_ns(1_700_000_000_006_000_000)
        .attr_str("empty", "")
        .attr_int("delta", -42)
        .attr_int("min_i64", i64::MIN)
        .attr_int("zero", 0)
        .attr_bool("ok", true)
        .status_error("smtp timeout")
        .finish_at(1_700_000_000_010_000_000);
    let s_alpha = SpanBuilder::new("alpha-svc", "POST /orders")
        .kind(SpanKind::Server)
        .with_context(&root)
        .start_ns(1_700_000_000_000_000_000)
        .attr_str("http.request.method", "POST")
        .attr_int("http.response.status_code", 201)
        .attr_bool("retry", false)
        .status_ok()
        .finish_at(1_700_000_000_005_000_000);
    let s_unset = SpanBuilder::new("alpha-svc", "db.query")
        .kind(SpanKind::Client)
        .with_context(&root.child())
        .start_ns(1_700_000_000_001_000_000)
        .finish_at(1_700_000_000_002_000_000);

    // Pass beta before alpha to verify deterministic BTreeMap service grouping.
    let encoded = encode_otlp_protobuf(&[s_beta.clone(), s_alpha.clone(), s_unset.clone()]);
    let decoded = parse_otlp_protobuf(&encoded).expect("parse encoded OTLP protobuf");
    assert_eq!(decoded, vec![s_alpha.clone(), s_unset.clone(), s_beta.clone()]);

    // Golden wire-byte verification against official OTLP v1 field numbers.
    let golden_span = SpanRecord {
        trace_id: "0102030405060708090a0b0c0d0e0f10".to_string(),
        span_id: "a1a2a3a4a5a6a7a8".to_string(),
        parent_span_id: None,
        service_name: "svc".to_string(),
        name: "op".to_string(),
        kind: SpanKind::Server,
        start_time_unix_nano: 1000,
        end_time_unix_nano: 2500,
        status: SpanStatus::Ok,
        attributes: vec![SpanAttr {
            key: "k".to_string(),
            value: SpanAttrValue::String("v".to_string()),
        }],
    };
    let mut expected_span = Vec::new();
    expected_span.extend_from_slice(&[0x0a, 16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    expected_span.extend_from_slice(&[0x12, 8, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8]);
    expected_span.extend_from_slice(&[0x2a, 2, b'o', b'p']);
    expected_span.extend_from_slice(&[0x30, 2]); // kind = SPAN_KIND_SERVER (2)
    expected_span.push(0x39);
    expected_span.extend_from_slice(&1000u64.to_le_bytes());
    expected_span.push(0x41);
    expected_span.extend_from_slice(&2500u64.to_le_bytes());
    // KeyValue { key: "k", value: AnyValue { string_value: "v" } }
    let kv_k_v = [0x0a, 1, b'k', 0x12, 3, 0x0a, 1, b'v'];
    expected_span.extend_from_slice(&[0x4a, kv_k_v.len() as u8]);
    expected_span.extend_from_slice(&kv_k_v);
    // Status { code: STATUS_CODE_OK (1) }
    expected_span.extend_from_slice(&[0x7a, 2, 0x18, 1]);

    // InstrumentationScope { name: "r2r-otel" }
    let scope = [0x0a, 8, b'r', b'2', b'r', b'-', b'o', b't', b'e', b'l'];
    let mut scope_spans = Vec::new();
    scope_spans.extend_from_slice(&[0x0a, scope.len() as u8]);
    scope_spans.extend_from_slice(&scope);
    scope_spans.extend_from_slice(&[0x12, expected_span.len() as u8]);
    scope_spans.extend_from_slice(&expected_span);

    // Resource { attributes: [KeyValue { key: "service.name", value: "svc" }] }
    let mut svc_kv = vec![0x0a, 12];
    svc_kv.extend_from_slice(b"service.name");
    svc_kv.extend_from_slice(&[0x12, 5, 0x0a, 3, b's', b'v', b'c']);
    let mut resource = vec![0x0a, svc_kv.len() as u8];
    resource.extend_from_slice(&svc_kv);

    let mut resource_spans = vec![0x0a, resource.len() as u8];
    resource_spans.extend_from_slice(&resource);
    resource_spans.extend_from_slice(&[0x12, scope_spans.len() as u8]);
    resource_spans.extend_from_slice(&scope_spans);

    let mut expected_wire = vec![0x0a, resource_spans.len() as u8];
    expected_wire.extend_from_slice(&resource_spans);

    let actual_wire = encode_otlp_protobuf(&[golden_span.clone()]);
    assert_eq!(actual_wire, expected_wire);
    assert_eq!(parse_otlp_protobuf(&actual_wire).unwrap(), vec![golden_span]);

    // Out-of-order ResourceSpans (scope_spans before resource), double_value attr, and unknown field.
    let mut dbl_attr = vec![0x0a, 3, b'l', b'a', b't', 0x12, 9, 0x21];
    dbl_attr.extend_from_slice(&3.5f64.to_bits().to_le_bytes());
    let mut raw_span = vec![0x0a, 16];
    raw_span.extend_from_slice(&[0x11u8; 16]);
    raw_span.extend_from_slice(&[0x12, 8]);
    raw_span.extend_from_slice(&[0x22u8; 8]);
    raw_span.extend_from_slice(&[0x4a, dbl_attr.len() as u8]);
    raw_span.extend_from_slice(&dbl_attr);
    raw_span.extend_from_slice(&[0xf8, 0x01, 0x01]); // unknown field 31 varint
    let mut raw_ss = vec![0x12, raw_span.len() as u8];
    raw_ss.extend_from_slice(&raw_span);
    let mut raw_rs = vec![0x12, raw_ss.len() as u8];
    raw_rs.extend_from_slice(&raw_ss);
    raw_rs.extend_from_slice(&[0x0a, resource.len() as u8]);
    raw_rs.extend_from_slice(&resource);
    let mut raw_req = vec![0x0a, raw_rs.len() as u8];
    raw_req.extend_from_slice(&raw_rs);
    let parsed_special = parse_otlp_protobuf(&raw_req).expect("out-of-order + double_value");
    assert_eq!(parsed_special.len(), 1);
    assert_eq!(parsed_special[0].service_name, "svc");
    assert_eq!(parsed_special[0].attributes[0], SpanAttr { key: "lat".to_string(), value: SpanAttrValue::String("3.5".to_string()) });
}

#[test]
fn otlp_http_protobuf_live_export() {
    let root = TraceContext::new_root();
    let span = SpanBuilder::new("proto-web", "GET /health")
        .kind(SpanKind::Server)
        .with_context(&root)
        .start_ns(1_700_000_001_000_000_000)
        .attr_str("http.route", "/health")
        .attr_int("http.status", 200)
        .status_ok()
        .finish_at(1_700_000_001_003_000_000);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept client");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut expected_len: Option<usize> = None;
        let mut header_end: Option<usize> = None;
        let mut content_type = String::new();
        loop {
            let n = sock.read(&mut chunk).expect("read request");
            if n == 0 { break; }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    let hdr = std::str::from_utf8(&buf[..pos]).unwrap_or("");
                    for line in hdr.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                expected_len = v.trim().parse::<usize>().ok();
                            } else if k.eq_ignore_ascii_case("content-type") {
                                content_type = v.trim().to_ascii_lowercase();
                            }
                        }
                    }
                }
            }
            if let (Some(he), Some(cl)) = (header_end, expected_len) {
                if buf.len() >= he + cl { break; }
            }
        }
        let body = buf[header_end.unwrap()..].to_vec();
        let resp_body = encode_otlp_export_response();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        );
        sock.write_all(resp.as_bytes()).expect("write status");
        sock.write_all(&resp_body).expect("write body");
        (content_type, body)
    });

    let endpoint = format!("http://{addr}/v1/traces");
    export_otlp_http_protobuf(&endpoint, &[span.clone()]).expect("protobuf export ok");
    let (ct, raw_body) = server.join().expect("server join");
    assert_eq!(ct, "application/x-protobuf");
    let decoded = parse_otlp_protobuf(&raw_body).expect("decode exported protobuf");
    assert_eq!(decoded, vec![span]);
}

#[test]
fn r2r1_span_spool_multi_frame_and_adversarial_rejections() {
    assert!(decode_r2r1_span_spool(&[]).expect("empty spool").is_empty());
    let empty_frame = encode_r2r1_span_spool(&[]).expect("encode empty spool");
    assert_eq!(&empty_frame[0..4], b"R2R1");
    assert_eq!(empty_frame[4], 1);
    assert_eq!(empty_frame[5], R2R1_FLAG_OTLP_TRACES_PROTO);
    assert!(decode_r2r1_span_spool(&empty_frame).expect("decode empty frame").is_empty());

    let ctx1 = TraceContext::new_root();
    let ctx2 = TraceContext::new_root();
    let s1 = SpanBuilder::new("web", "req.1").with_context(&ctx1).start_ns(10).finish_at(20);
    let s2 = SpanBuilder::new("worker", "job.2").with_context(&ctx2).start_ns(30).finish_at(40);
    let s3 = SpanBuilder::new("web", "req.3").with_context(&ctx1.child()).start_ns(50).finish_at(60);

    let f1 = encode_r2r1_span_spool(&[s1.clone()]).expect("frame 1");
    let f2 = encode_r2r1_span_spool(&[s2.clone()]).expect("frame 2");
    let f3 = encode_r2r1_span_spool(&[s3.clone()]).expect("frame 3");
    let mut stream = Vec::new();
    stream.extend_from_slice(&f1);
    stream.extend_from_slice(&f2);
    stream.extend_from_slice(&f3);
    let decoded = decode_r2r1_span_spool(&stream).expect("decode 3-frame spool");
    assert_eq!(decoded, vec![s1.clone(), s2.clone(), s3]);

    // Adversarial R2R1 inputs: bad magic, bad version, bad CRC, bad flags, truncation, trailing garbage.
    let mut bad_magic = f1.clone();
    bad_magic[0] ^= 0xff;
    assert!(decode_r2r1_span_spool(&bad_magic).is_err());

    let mut bad_ver = f1.clone();
    bad_ver[4] = 99;
    assert!(decode_r2r1_span_spool(&bad_ver).is_err());

    let mut bad_crc = f1.clone();
    *bad_crc.last_mut().unwrap() ^= 0x01;
    assert!(decode_r2r1_span_spool(&bad_crc).is_err());

    let mut bad_payload_byte = f1.clone();
    bad_payload_byte[8] ^= 0x80;
    assert!(decode_r2r1_span_spool(&bad_payload_byte).is_err());

    let payload = encode_otlp_protobuf(&[s1]);
    let mut wrong_flags_frame = vec![0u8; payload.len() + 20];
    let n = r2r_zero::wire::encode_r2r1_frame(0x02, &payload, &mut wrong_flags_frame).unwrap();
    wrong_flags_frame.truncate(n);
    assert!(decode_r2r1_span_spool(&wrong_flags_frame).is_err());

    assert!(decode_r2r1_span_spool(&f1[..f1.len() - 1]).is_err());
    let mut trailing = f1.clone();
    trailing.extend_from_slice(b"junk");
    assert!(decode_r2r1_span_spool(&trailing).is_err());

    // Adversarial OTLP protobuf inputs: truncated, wrong wire types, invalid UTF-8, bad ID lengths.
    assert!(parse_otlp_protobuf(&[0x00]).is_err()); // invalid field number 0
    assert!(parse_otlp_protobuf(&[0x0a, 0x10, 0x01]).is_err()); // truncated bytes
    assert!(parse_otlp_protobuf(&[0x08, 0x01]).is_err()); // resource_spans as Varint instead of Bytes
    // Invalid UTF-8 in Span.name inside valid outer wrappers.
    let bad_utf8_span = [0x0a, 16, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 0x12, 8, 2,2,2,2,2,2,2,2, 0x2a, 2, 0xff, 0xfe];
    let mut bad_utf8_ss = vec![0x12, bad_utf8_span.len() as u8];
    bad_utf8_ss.extend_from_slice(&bad_utf8_span);
    let mut bad_utf8_rs = vec![0x12, bad_utf8_ss.len() as u8];
    bad_utf8_rs.extend_from_slice(&bad_utf8_ss);
    let mut bad_utf8_req = vec![0x0a, bad_utf8_rs.len() as u8];
    bad_utf8_req.extend_from_slice(&bad_utf8_rs);
    assert!(parse_otlp_protobuf(&bad_utf8_req).is_err());

    // Invalid trace_id length (5 bytes instead of 16).
    let bad_tid_span = [0x0a, 5, 1, 2, 3, 4, 5, 0x12, 8, 1, 2, 3, 4, 5, 6, 7, 8];
    let mut bad_tid_ss = vec![0x12, bad_tid_span.len() as u8];
    bad_tid_ss.extend_from_slice(&bad_tid_span);
    let mut bad_tid_rs = vec![0x12, bad_tid_ss.len() as u8];
    bad_tid_rs.extend_from_slice(&bad_tid_ss);
    let mut bad_tid_req = vec![0x0a, bad_tid_rs.len() as u8];
    bad_tid_req.extend_from_slice(&bad_tid_rs);
    assert!(parse_otlp_protobuf(&bad_tid_req).is_err());
}

