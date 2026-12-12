use crate::context::{current_context, unix_time_nanos, TraceContext};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// OpenTelemetry span kind matching OTLP numeric enum values (`1..=5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SpanKind {
    Internal,
    Server,
    Client,
    Producer,
    Consumer,
}

impl SpanKind {
    pub fn otlp_code(&self) -> u8 {
        match self {
            Self::Internal => 1,
            Self::Server => 2,
            Self::Client => 3,
            Self::Producer => 4,
            Self::Consumer => 5,
        }
    }

    pub fn from_otlp_code(code: u8) -> Self {
        match code {
            2 => Self::Server,
            3 => Self::Client,
            4 => Self::Producer,
            5 => Self::Consumer,
            _ => Self::Internal,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Internal => "INTERNAL",
            Self::Server => "SERVER",
            Self::Client => "CLIENT",
            Self::Producer => "PRODUCER",
            Self::Consumer => "CONSUMER",
        }
    }
}

/// OpenTelemetry span status matching OTLP numeric codes (`0`, `1`, `2`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SpanStatus {
    Unset,
    Ok,
    Error(String),
}

impl SpanStatus {
    pub fn otlp_code(&self) -> u8 {
        match self {
            Self::Unset => 0,
            Self::Ok => 1,
            Self::Error(_) => 2,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unset => "UNSET",
            Self::Ok => "OK",
            Self::Error(_) => "ERROR",
        }
    }

    pub fn message(&self) -> Option<&str> {
        match self {
            Self::Error(msg) => Some(msg.as_str()),
            _ => None,
        }
    }
}

/// Typed OpenTelemetry span attribute value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SpanAttrValue {
    String(String),
    Int(i64),
    Bool(bool),
}

/// Key/value OpenTelemetry span attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SpanAttr {
    pub key: String,
    pub value: SpanAttrValue,
}

/// Completed immutable OpenTelemetry span record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SpanRecord {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub service_name: String,
    pub name: String,
    pub kind: SpanKind,
    pub start_time_unix_nano: u128,
    pub end_time_unix_nano: u128,
    pub status: SpanStatus,
    pub attributes: Vec<SpanAttr>,
}

impl SpanRecord {
    /// Elapsed span duration in whole microseconds.
    pub fn duration_us(&self) -> u64 {
        let nanos = self
            .end_time_unix_nano
            .saturating_sub(self.start_time_unix_nano);
        u64::try_from(nanos / 1_000).unwrap_or(u64::MAX)
    }

    /// Elapsed span duration in floating-point milliseconds.
    pub fn duration_ms(&self) -> f64 {
        let nanos = self
            .end_time_unix_nano
            .saturating_sub(self.start_time_unix_nano);
        nanos as f64 / 1_000_000.0
    }
}

/// Ergonomic builder for constructing a `SpanRecord`.
#[derive(Debug, Clone)]
pub struct SpanBuilder {
    ctx: TraceContext,
    service_name: String,
    name: String,
    kind: SpanKind,
    start_ns: u128,
    status: SpanStatus,
    attributes: Vec<SpanAttr>,
}

impl SpanBuilder {
    /// Create a new span builder, automatically parenting to the active thread-local
    /// `TraceContext` (if present) or starting a new root context.
    pub fn new(service: impl Into<String>, name: impl Into<String>) -> Self {
        let ctx = current_context()
            .map(|parent| parent.child())
            .unwrap_or_else(TraceContext::new_root);
        Self {
            ctx,
            service_name: service.into(),
            name: name.into(),
            kind: SpanKind::Internal,
            start_ns: unix_time_nanos(),
            status: SpanStatus::Unset,
            attributes: Vec::new(),
        }
    }

    pub fn kind(mut self, kind: SpanKind) -> Self {
        self.kind = kind;
        self
    }

    pub fn with_context(mut self, ctx: &TraceContext) -> Self {
        self.ctx = ctx.clone();
        self
    }

    pub fn start_ns(mut self, start_ns: u128) -> Self {
        self.start_ns = start_ns;
        self
    }

    pub fn attr_str(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.attributes.push(SpanAttr {
            key: key.into(),
            value: SpanAttrValue::String(val.into()),
        });
        self
    }

    pub fn attr_int(mut self, key: impl Into<String>, val: i64) -> Self {
        self.attributes.push(SpanAttr {
            key: key.into(),
            value: SpanAttrValue::Int(val),
        });
        self
    }

    pub fn attr_bool(mut self, key: impl Into<String>, val: bool) -> Self {
        self.attributes.push(SpanAttr {
            key: key.into(),
            value: SpanAttrValue::Bool(val),
        });
        self
    }

    pub fn status_ok(mut self) -> Self {
        self.status = SpanStatus::Ok;
        self
    }

    pub fn status_error(mut self, msg: impl Into<String>) -> Self {
        self.status = SpanStatus::Error(msg.into());
        self
    }

    /// Complete the span at the current wall-clock timestamp.
    pub fn finish(self) -> SpanRecord {
        self.finish_at(unix_time_nanos())
    }

    /// Complete the span at an explicit nanosecond timestamp.
    pub fn finish_at(self, end_ns: u128) -> SpanRecord {
        let end_time_unix_nano = end_ns.max(self.start_ns);
        SpanRecord {
            trace_id: self.ctx.trace_id,
            span_id: self.ctx.span_id,
            parent_span_id: self.ctx.parent_span_id,
            service_name: self.service_name,
            name: self.name,
            kind: self.kind,
            start_time_unix_nano: self.start_ns,
            end_time_unix_nano,
            status: self.status,
            attributes: self.attributes,
        }
    }
}

/// Bounded thread-safe in-memory ring buffer for collected spans.
#[derive(Debug, Clone)]
pub struct RingSpanStore {
    capacity: usize,
    inner: Arc<Mutex<VecDeque<SpanRecord>>>,
}

impl RingSpanStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(capacity.min(1024)))),
        }
    }

    pub fn push(&self, span: SpanRecord) {
        if self.capacity == 0 {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        while guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(span);
    }

    /// Return up to `limit` most recently pushed spans (newest first).
    pub fn recent(&self, limit: usize) -> Vec<SpanRecord> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().rev().take(limit).cloned().collect()
    }

    /// Return all stored spans matching `trace_id`, ordered chronologically.
    pub fn by_trace(&self, trace_id: &str) -> Vec<SpanRecord> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut spans: Vec<SpanRecord> = guard
            .iter()
            .filter(|s| s.trace_id == trace_id)
            .cloned()
            .collect();
        spans.sort_by_key(|s| s.start_time_unix_nano);
        spans
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    pub fn len(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
