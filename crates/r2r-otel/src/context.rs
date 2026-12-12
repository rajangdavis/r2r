use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static CURRENT_CONTEXT: RefCell<Option<TraceContext>> = const { RefCell::new(None) };
}

/// W3C Trace Context propagated across HTTP, jobs, SQL, and MCP boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TraceContext {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub trace_flags: String,
}

impl TraceContext {
    /// Start a new sampled root trace context.
    pub fn new_root() -> Self {
        Self {
            trace_id: random_hex_32(),
            span_id: random_hex_16(),
            parent_span_id: None,
            trace_flags: "01".to_string(),
        }
    }

    /// Continue an incoming W3C `traceparent` header as a child span, or start a
    /// new root trace if the header is absent or malformed.
    pub fn from_traceparent(header: Option<&str>) -> Self {
        match header.and_then(parse_traceparent) {
            Some((trace_id, parent_span_id, trace_flags)) => Self {
                trace_id,
                span_id: random_hex_16(),
                parent_span_id: Some(parent_span_id),
                trace_flags,
            },
            None => Self::new_root(),
        }
    }

    /// Derive a child span context inheriting this context's `trace_id` and `trace_flags`.
    pub fn child(&self) -> Self {
        Self {
            trace_id: self.trace_id.clone(),
            span_id: random_hex_16(),
            parent_span_id: Some(self.span_id.clone()),
            trace_flags: self.trace_flags.clone(),
        }
    }

    /// Serialize this context as a W3C `traceparent` header value.
    pub fn to_traceparent(&self) -> String {
        format_traceparent(&self.trace_id, &self.span_id, &self.trace_flags)
    }
}

/// Encode bytes as lowercase ASCII hexadecimal.
pub fn to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Validate and trim an incoming `x-request-id` header (printable ASCII, 1..=128 bytes).
pub fn sanitize_request_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    if trimmed.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_all_zero_hex(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

/// Parse a W3C `traceparent` header (`00-<32hex non-zero>-<16hex non-zero>-<2hex>`).
pub fn parse_traceparent(header: &str) -> Option<(String, String, String)> {
    let mut parts = header.trim().split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version != "00"
        || trace_id.len() != 32
        || parent_span_id.len() != 16
        || flags.len() != 2
        || !is_lower_hex(trace_id)
        || !is_lower_hex(parent_span_id)
        || !is_lower_hex(flags)
        || is_all_zero_hex(trace_id)
        || is_all_zero_hex(parent_span_id)
    {
        return None;
    }
    Some((
        trace_id.to_string(),
        parent_span_id.to_string(),
        flags.to_string(),
    ))
}

/// Format a W3C `traceparent` header value.
pub fn format_traceparent(trace_id: &str, span_id: &str, trace_flags: &str) -> String {
    format!("00-{trace_id}-{span_id}-{trace_flags}")
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn fill_random_nonzero<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    let ok = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok();
    if !ok || buf.iter().all(|&b| b == 0) {
        let nanos = unix_time_nanos();
        let seq = FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut hasher = DefaultHasher::new();
        std::thread::current().id().hash(&mut hasher);
        let tid_hash = hasher.finish();
        let mut state = (nanos as u64)
            ^ ((nanos >> 64) as u64)
            ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ tid_hash;
        for chunk in buf.chunks_mut(8) {
            state = splitmix64(state);
            let bytes = state.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        if buf.iter().all(|&b| b == 0) {
            buf[N - 1] = 1;
        }
    }
    buf
}

/// Generate a non-zero 16-character lowercase hex span ID (8 random bytes).
pub fn random_hex_16() -> String {
    let bytes = fill_random_nonzero::<8>();
    to_lower_hex(&bytes)
}

/// Generate a non-zero 32-character lowercase hex trace ID (16 random bytes).
pub fn random_hex_32() -> String {
    let bytes = fill_random_nonzero::<16>();
    to_lower_hex(&bytes)
}

/// Current wall-clock timestamp in nanoseconds since the Unix epoch.
pub fn unix_time_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Read the active thread-local `TraceContext`, if any.
pub fn current_context() -> Option<TraceContext> {
    CURRENT_CONTEXT.with(|cell| cell.borrow().clone())
}

/// Format the active thread-local `TraceContext` as a W3C `traceparent`, if any.
pub fn current_traceparent() -> Option<String> {
    current_context().map(|ctx| ctx.to_traceparent())
}

struct ContextRestoreGuard {
    previous: Option<TraceContext>,
}

impl Drop for ContextRestoreGuard {
    fn drop(&mut self) {
        let prev = self.previous.take();
        let _ = CURRENT_CONTEXT.try_with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

/// Execute `f` with `ctx` installed as the thread-local `TraceContext`, restoring
/// the prior context even if `f` panics.
pub fn with_context<T>(ctx: TraceContext, f: impl FnOnce() -> T) -> T {
    let previous = CURRENT_CONTEXT.with(|cell| cell.borrow_mut().replace(ctx));
    let _guard = ContextRestoreGuard { previous };
    f()
}
