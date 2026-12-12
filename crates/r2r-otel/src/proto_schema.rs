#![forbid(unsafe_code)]

//! Deterministic .proto emitters whose field numbers exactly match the
//! hand-written OTLP and Envoy ext_authz protobuf codecs in this crate.

/// Returns the OTLP trace collector service .proto definition.
pub fn emit_otlp_trace_service_proto() -> &'static str {
    r#"syntax = "proto3";

package opentelemetry.proto.collector.trace.v1;

import "opentelemetry/proto/trace/v1/trace.proto";

message ExportTraceServiceRequest {
  repeated opentelemetry.proto.trace.v1.ResourceSpans resource_spans = 1;
}

message ExportTraceServiceResponse {
  ExportTracePartialSuccess partial_success = 1;
}

message ExportTracePartialSuccess {
  int64 rejected_spans = 1;
  string error_message = 2;
}

service TraceService {
  rpc Export(ExportTraceServiceRequest) returns (ExportTraceServiceResponse);
}
"#
}

/// Returns the OTLP trace data model .proto definition.
pub fn emit_otlp_trace_proto() -> &'static str {
    r#"syntax = "proto3";

package opentelemetry.proto.trace.v1;

message ResourceSpans {
  opentelemetry.proto.resource.v1.Resource resource = 1;
  repeated ScopeSpans scope_spans = 2;
  string schema_url = 3;
}

message ScopeSpans {
  opentelemetry.proto.common.v1.InstrumentationScope scope = 1;
  repeated Span spans = 2;
  string schema_url = 3;
}

message Span {
  bytes trace_id = 1;
  bytes span_id = 2;
  string trace_state = 3;
  bytes parent_span_id = 4;
  string name = 5;
  SpanKind kind = 6;
  fixed64 start_time_unix_nano = 7;
  fixed64 end_time_unix_nano = 8;
  repeated opentelemetry.proto.common.v1.KeyValue attributes = 9;
  Status status = 15;
}

message Status {
  string message = 2;
  StatusCode code = 3;
}

enum SpanKind {
  SPAN_KIND_UNSPECIFIED = 0;
  SPAN_KIND_INTERNAL = 1;
  SPAN_KIND_SERVER = 2;
  SPAN_KIND_CLIENT = 3;
  SPAN_KIND_PRODUCER = 4;
  SPAN_KIND_CONSUMER = 5;
}

enum StatusCode {
  STATUS_CODE_UNSET = 0;
  STATUS_CODE_OK = 1;
  STATUS_CODE_ERROR = 2;
}
"#
}

/// Returns the Envoy ext_authz v3 authorization service .proto definition.
pub fn emit_envoy_ext_authz_proto() -> &'static str {
    r#"syntax = "proto3";

package envoy.service.auth.v3;

message CheckRequest {
  AttributeContext attributes = 1;
}

message CheckResponse {
  RpcStatus status = 1;
  DeniedHttpResponse denied_response = 2;
  OkHttpResponse ok_response = 3;
}

// Wire-compatible with google.rpc.Status.
message RpcStatus {
  int32 code = 1;
  string message = 2;
}

message AttributeContext {
  message Request {
    message HttpRequest {
      string id = 1;
      string method = 2;
      map<string, string> headers = 3;
      string path = 4;
      string host = 5;
    }
    HttpRequest http = 2;
  }
  Request request = 4;
}

// Wire-compatible with envoy.type.v3.HttpStatus.
message HttpStatus {
  int32 code = 1;
}

message DeniedHttpResponse {
  HttpStatus status = 1;
  string body = 3;
}

message OkHttpResponse {
}

service Authorization {
  rpc Check(CheckRequest) returns (CheckResponse);
}
"#
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_balanced(source: &str) {
        let opens = source.matches('{').count();
        let closes = source.matches('}').count();
        assert_eq!(opens, closes, "unbalanced braces in emitted proto");
        assert!(opens > 0, "emitted proto has no message bodies");
    }

    fn assert_syntax(source: &str) {
        let first = source.lines().find(|line| !line.trim().is_empty());
        assert_eq!(first, Some("syntax = \"proto3\";"));
        assert!(source.contains("syntax = \"proto3\";"));
        assert_balanced(source);
    }

    #[test]
    fn trace_service_proto_shape() {
        let source = emit_otlp_trace_service_proto();
        assert_syntax(source);
        assert!(source.contains("package opentelemetry.proto.collector.trace.v1;"));
        assert!(source.contains("service TraceService {"));
        assert!(source.contains(
            "rpc Export(ExportTraceServiceRequest) returns (ExportTraceServiceResponse);"
        ));
        assert!(source.contains("repeated opentelemetry.proto.trace.v1.ResourceSpans resource_spans = 1;"));
    }

    #[test]
    fn trace_model_proto_field_numbers() {
        let source = emit_otlp_trace_proto();
        assert_syntax(source);
        assert!(source.contains("opentelemetry.proto.resource.v1.Resource resource = 1;"));
        assert!(source.contains("repeated ScopeSpans scope_spans = 2;"));
        assert!(source.contains("repeated Span spans = 2;"));
        assert!(source.contains("bytes trace_id = 1;"));
        assert!(source.contains("bytes span_id = 2;"));
        assert!(source.contains("bytes parent_span_id = 4;"));
        assert!(source.contains("string name = 5;"));
        assert!(source.contains("SpanKind kind = 6;"));
        assert!(source.contains("fixed64 start_time_unix_nano = 7;"));
        assert!(source.contains("fixed64 end_time_unix_nano = 8;"));
        assert!(source.contains(
            "repeated opentelemetry.proto.common.v1.KeyValue attributes = 9;"
        ));
        assert!(source.contains("Status status = 15;"));
        assert!(source.contains("string message = 2;"));
        assert!(source.contains("StatusCode code = 3;"));
    }

    #[test]
    fn ext_authz_proto_field_numbers() {
        let source = emit_envoy_ext_authz_proto();
        assert_syntax(source);
        assert!(source.contains("package envoy.service.auth.v3;"));
        assert!(source.contains("service Authorization {"));
        assert!(source.contains("rpc Check(CheckRequest) returns (CheckResponse);"));
        assert!(source.contains("AttributeContext attributes = 1;"));
        assert!(source.contains("RpcStatus status = 1;"));
        assert!(source.contains("DeniedHttpResponse denied_response = 2;"));
        assert!(source.contains("OkHttpResponse ok_response = 3;"));
        assert!(source.contains("Request request = 4;"));
        assert!(source.contains("HttpRequest http = 2;"));
        assert!(source.contains("string id = 1;"));
        assert!(source.contains("string method = 2;"));
        assert!(source.contains("map<string, string> headers = 3;"));
        assert!(source.contains("string path = 4;"));
        assert!(source.contains("string host = 5;"));
        assert!(source.contains("HttpStatus status = 1;"));
        assert!(source.contains("int32 code = 1;"));
        assert!(source.contains("string body = 3;"));
    }

    #[test]
    fn emitters_are_deterministic() {
        assert_eq!(emit_otlp_trace_service_proto(), emit_otlp_trace_service_proto());
        assert_eq!(emit_otlp_trace_proto(), emit_otlp_trace_proto());
        assert_eq!(emit_envoy_ext_authz_proto(), emit_envoy_ext_authz_proto());
    }
}
