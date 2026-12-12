use crate::ir::{LayerKind, TowerLayerSpec};
use r2r_core::emit_util::escape_rust_str;
use std::collections::BTreeSet;
use std::fmt::Write as _;

const R2R_FORMATS: &[(&str, &str)] = &[
    ("html", "text/html"),
    ("turbo_stream", "text/vnd.turbo-stream.html"),
    ("json", "application/json"),
    ("js", "text/javascript"),
    ("xml", "application/xml"),
    ("text", "text/plain"),
    ("txt", "text/plain"),
    ("css", "text/css"),
    ("csv", "text/csv"),
    ("ics", "text/calendar"),
    ("atom", "application/atom+xml"),
    ("rss", "application/rss+xml"),
    ("svg", "image/svg+xml"),
    ("png", "image/png"),
    ("jpeg", "image/jpeg"),
    ("jpg", "image/jpeg"),
    ("gif", "image/gif"),
    ("webp", "image/webp"),
    ("pdf", "application/pdf"),
    ("zip", "application/zip"),
    ("yaml", "application/x-yaml"),
];

/// Returns `true` when the middleware stack enables `:format_extension`.
pub fn axum_layers_has_format_extension(layers: &[TowerLayerSpec]) -> bool {
    layers
        .iter()
        .any(|l| l.kind == LayerKind::FormatExtension)
}

fn format_unique_str_list(items: &[String], skip_root: bool) -> String {
    let mut seen = BTreeSet::new();
    let mut parts = Vec::new();
    for item in items {
        if skip_root && item == "/" {
            continue;
        }
        if seen.insert(item.as_str()) {
            parts.push(format!("\"{}\"", escape_rust_str(item)));
        }
    }
    parts.join(", ")
}

/// Emits the optional `(.:format)` pre-routing rewrite middleware (`r2r_format_extension`)
/// and outer router wrapper (`apply_format_extension`).
pub fn emit_axum_format_extension_fn(
    out: &mut String,
    routes: &[String],
    static_prefixes: &[String],
) {
    let routes_list = format_unique_str_list(routes, false);
    let mounts_list = format_unique_str_list(static_prefixes, true);
    let formats_list: Vec<String> = R2R_FORMATS
        .iter()
        .map(|(ext, mime)| {
            format!(
                "(\"{}\", \"{}\")",
                escape_rust_str(ext),
                escape_rust_str(mime)
            )
        })
        .collect();

    let _ = writeln!(
        out,
        "\nconst R2R_FORMAT_ROUTES: &[&str] = &[{routes_list}];"
    );
    let _ = writeln!(
        out,
        "const R2R_FORMAT_MOUNTS: &[&str] = &[{mounts_list}];"
    );
    let _ = writeln!(
        out,
        "const R2R_FORMATS: &[(&str, &str)] = &[{}];",
        formats_list.join(", ")
    );

    out.push_str(
        r##"
fn r2r_format_segment(segment: &str, pattern: &str) -> bool {
    match (pattern.find('{'), pattern.rfind('}')) {
        (Some(open), Some(close)) if open < close => {
            let (prefix, suffix) = (&pattern[..open], &pattern[close + 1..]);
            segment.len() > prefix.len() + suffix.len()
                && segment.starts_with(prefix)
                && segment.ends_with(suffix)
                && !segment[prefix.len()..segment.len() - suffix.len()].contains('.')
        }
        _ => segment == pattern,
    }
}

fn r2r_format_routed(path: &str) -> bool {
    if R2R_FORMAT_MOUNTS
        .iter()
        .any(|prefix| path == *prefix || path.starts_with(&format!("{prefix}/")))
    {
        return true;
    }
    let segments: Vec<&str> = path.split('/').collect();
    R2R_FORMAT_ROUTES.iter().any(|route| {
        let patterns: Vec<&str> = route.split('/').collect();
        if let Some(at) = patterns.iter().position(|p| p.starts_with("{*")) {
            return segments.len() > at
                && patterns[..at]
                    .iter()
                    .zip(&segments[..at])
                    .all(|(p, s)| r2r_format_segment(s, p));
        }
        patterns.len() == segments.len()
            && patterns
                .iter()
                .zip(&segments)
                .all(|(p, s)| r2r_format_segment(s, p))
    })
}

async fn r2r_format_extension(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::{header, HeaderValue, Uri};
    let rewrite = {
        let path = req.uri().path();
        let last = path.rsplit('/').next().unwrap_or("");
        last.rsplit_once('.')
            .filter(|(base, ext)| !base.is_empty() && !ext.is_empty() && ext.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            .and_then(|(_, ext)| {
                let stripped = &path[..path.len() - ext.len() - 1];
                if !r2r_format_routed(path) && r2r_format_routed(stripped) {
                    let mime = R2R_FORMATS
                        .iter()
                        .find(|(format, _)| *format == ext)
                        .map(|(_, mime)| *mime);
                    let uri_str = match req.uri().query() {
                        Some(query) if !query.is_empty() => format!("{stripped}?{query}&format={ext}"),
                        _ => format!("{stripped}?format={ext}"),
                    };
                    uri_str.parse::<Uri>().ok().map(|uri| (uri, mime))
                } else {
                    None
                }
            })
    };
    if let Some((uri, mime)) = rewrite {
        *req.uri_mut() = uri;
        if let Some(mime) = mime {
            req.headers_mut()
                .insert(header::ACCEPT, HeaderValue::from_static(mime));
        }
    }
    next.run(req).await
}

/// Wrap an `axum::Router` with pre-routing `(.:format)` extension rewriting.
pub fn apply_format_extension(router: axum::Router) -> axum::Router {
    axum::Router::new()
        .fallback_service(router)
        .layer(axum::middleware::from_fn(r2r_format_extension))
}
"##,
    );
}
