//! Runtime file and in-memory byte response helpers (`send_file` and `send_data`).

use crate::ir::AxumIr;

/// Returns `true` when any route or not-found body calls `send_file(...)`.
pub(crate) fn ir_uses_send_file(ir: &AxumIr) -> bool {
    ir.routes.iter().any(|r| r.body_source.contains("send_file("))
        || ir.not_found.as_ref().is_some_and(|r| r.body_source.contains("send_file("))
}

/// Returns `true` when any route or not-found body calls `send_data(...)`.
pub(crate) fn ir_uses_send_data(ir: &AxumIr) -> bool {
    ir.routes.iter().any(|r| r.body_source.contains("send_data("))
        || ir.not_found.as_ref().is_some_and(|r| r.body_source.contains("send_data("))
}

/// Emits `r2r_sanitize_filename`, `r2r_content_disposition`, and `r2r_send_data`.
pub(crate) fn emit_send_data_runtime(out: &mut String) {
    if !out.contains("fn r2r_sanitize_filename(") {
        out.push_str(SEND_SHARED_RS);
        out.push('\n');
    }
    out.push_str(SEND_DATA_RS);
    out.push('\n');
}

/// Emits `r2r_send_file` (plus shared disposition helpers if not yet emitted).
pub(crate) fn emit_send_file_runtime(out: &mut String) {
    if !out.contains("fn r2r_sanitize_filename(") {
        out.push_str(SEND_SHARED_RS);
        out.push('\n');
    }
    out.push_str(SEND_FILE_RS);
    out.push('\n');
}

const SEND_SHARED_RS: &str = r##"/// Strips control characters and path separators from a filename for `Content-Disposition`.
pub fn r2r_sanitize_filename(filename: &str) -> String {
    filename
        .chars()
        .filter(|&c| !c.is_control() && c != '"' && c != '\\' && c != '/' && c != ';')
        .map(|c| if c.is_ascii() { c } else { '?' })
        .collect()
}

/// Formats a safe `Content-Disposition` header value for `inline` or `attachment`.
pub fn r2r_content_disposition(disposition: &str, filename: Option<&str>) -> String {
    let kind = match disposition {
        "inline" => "inline",
        _ => "attachment",
    };
    match filename {
        Some(raw) => {
            let safe = r2r_sanitize_filename(raw);
            format!("{kind}; filename=\"{safe}\"")
        }
        None => kind.to_string(),
    }
}
"##;

const SEND_DATA_RS: &str = r##"/// Builds an Axum response from in-memory bytes with safe `Content-Disposition`.
pub fn r2r_send_data(
    data: impl Into<Vec<u8>>,
    content_type: &str,
    disposition: Option<&str>,
    filename: Option<&str>,
    status: u16,
) -> axum::response::Response {
    let bytes: Vec<u8> = data.into();
    let mut response = axum::response::Response::new(axum::body::Body::from(bytes));
    *response.status_mut() =
        axum::http::StatusCode::from_u16(status).unwrap_or(axum::http::StatusCode::OK);
    if let Ok(ct) = axum::http::HeaderValue::from_str(content_type) {
        response.headers_mut().insert(axum::http::header::CONTENT_TYPE, ct);
    }
    if disposition.is_some() || filename.is_some() {
        let header = r2r_content_disposition(disposition.unwrap_or("attachment"), filename);
        if let Ok(val) = axum::http::HeaderValue::from_str(&header) {
            response
                .headers_mut()
                .insert(axum::http::header::CONTENT_DISPOSITION, val);
        }
    }
    response
}
"##;

const SEND_FILE_RS: &str = r##"/// Reads `path` asynchronously and serves it with optional disposition, cache, and ETag headers.
pub async fn r2r_send_file(
    path: &str,
    content_type: &str,
    disposition: Option<&str>,
    filename: Option<&str>,
    cache_control: Option<&str>,
    etag: Option<&str>,
) -> axum::response::Response {
    let read_res = match tokio::fs::read(path).await {
        Ok(b) => Ok(b),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && !std::path::Path::new(path).is_absolute() => {
            tokio::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).await
        }
        Err(err) => Err(err),
    };
    match read_res {
        Ok(bytes) => {
            let mut response = axum::response::Response::new(axum::body::Body::from(bytes));
            *response.status_mut() = axum::http::StatusCode::OK;
            if let Ok(ct) = axum::http::HeaderValue::from_str(content_type) {
                response.headers_mut().insert(axum::http::header::CONTENT_TYPE, ct);
            }
            if disposition.is_some() || filename.is_some() {
                let kind = match disposition.unwrap_or("attachment") { "inline" => "inline", _ => "attachment" };
                let fname = filename.map(str::to_string).or_else(|| std::path::Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_default();
                let (mut plain, mut star) = (String::new(), String::new());
                for c in fname.chars() {
                    if c.is_ascii_alphanumeric() || " !#$+.^_`|~-".contains(c) { plain.push(c); }
                    else if !c.is_ascii() { plain.push('?'); }
                    else { plain.push_str(&format!("%{:02X}", c as u32)); }
                    let mut buf = [0u8; 4];
                    for b in c.encode_utf8(&mut buf).bytes() {
                        if b.is_ascii_alphanumeric() || b"!#$&+.^_`|~-".contains(&b) { star.push(b as char); }
                        else { star.push_str(&format!("%{:02X}", b)); }
                    }
                }
                let header = if fname.is_empty() { kind.to_string() } else { format!("{kind}; filename=\"{plain}\"; filename*=UTF-8''{star}") };
                if let Ok(val) = axum::http::HeaderValue::from_str(&header) {
                    response.headers_mut().insert(axum::http::header::CONTENT_DISPOSITION, val);
                }
                response.headers_mut().insert(axum::http::header::HeaderName::from_static("content-transfer-encoding"), axum::http::HeaderValue::from_static("binary"));
            }
            if let Some(cc) = cache_control {
                if let Ok(val) = axum::http::HeaderValue::from_str(cc) {
                    response
                        .headers_mut()
                        .insert(axum::http::header::CACHE_CONTROL, val);
                }
            }
            if let Some(tag) = etag {
                if let Ok(val) = axum::http::HeaderValue::from_str(tag) {
                    response.headers_mut().insert(axum::http::header::ETAG, val);
                }
            }
            response
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            axum::response::IntoResponse::into_response(axum::http::StatusCode::NOT_FOUND)
        }
        Err(_) => axum::response::IntoResponse::into_response(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}
"##;
