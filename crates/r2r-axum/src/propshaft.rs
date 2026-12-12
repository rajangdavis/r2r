use crate::ir::{AxumIr, StaticAssetEntry};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

const PROPSHAFT_VERSION: &[u8] = b"1.0";

fn static_err(path: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(
        path,
        Span { line: 1, col: 1, end_line: 1, end_col: 1 },
        "E-AXUM-STATIC",
        msg,
    ))
}

fn validate_rel_path(diag_path: &str, rel: &str, kind: &str) -> Result<PathBuf, CompileError> {
    if rel.is_empty() {
        return Err(static_err(diag_path, format!("{kind} path cannot be empty")));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(static_err(diag_path, format!("{kind} path `{rel}` must be relative")));
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return Err(static_err(
                diag_path,
                format!("{kind} path `{rel}` must not escape project root"),
            ));
        }
    }
    Ok(p.to_path_buf())
}

/// Pure-Rust FIPS 180-4 SHA-1 returning 40 lowercase hex characters.
pub fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let rem = (data.len() + 1) % 64;
    let pad_zeros = if rem <= 56 { 56 - rem } else { 120 - rem };
    let mut buf = Vec::with_capacity(data.len() + 1 + pad_zeros + 8);
    buf.extend_from_slice(data);
    buf.push(0x80);
    buf.resize(buf.len() + pad_zeros, 0u8);
    buf.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in buf.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let o = i * 4;
            *slot = u32::from_be_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    format!("{:08x}{:08x}{:08x}{:08x}{:08x}", h[0], h[1], h[2], h[3], h[4])
}

/// Content-Type header value for a static asset path.
pub fn mime_for_path(path: &str) -> &'static str {
    let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "json" => "application/json",
        "xml" => "application/xml; charset=utf-8",
        "txt" | "rbst" => "text/plain; charset=utf-8",
        "html" => "text/html; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn resolve_css_ref(rel: &str, name: &str) -> String {
    if let Some(stripped) = name.strip_prefix('/') {
        return stripped.to_string();
    }
    let base_dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let mut segs: Vec<&str> = base_dir.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => { segs.pop(); }
            other => segs.push(other),
        }
    }
    segs.join("/")
}

struct CssUrlMatch<'a> {
    start: usize,
    end: usize,
    name: &'a str,
    suffix: &'a str,
}

fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

fn scan_css_urls(text: &str) -> Vec<CssUrlMatch<'_>> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 < len {
        let Some(rel_idx) = text[pos..].find("url(") else { break; };
        let start = pos + rel_idx;
        let mut i = start + 4;
        while i < len && is_ascii_ws(bytes[i]) { i += 1; }
        if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') { i += 1; }
        let rest = &bytes[i..];
        if rest.starts_with(b"#") || rest.starts_with(b"%23") || rest.starts_with(b"data")
            || rest.starts_with(b"http") || rest.starts_with(b"//")
        {
            pos = start + 4;
            continue;
        }
        let name_start = i;
        while i < len && !matches!(bytes[i], b'"' | b'\'' | b'?' | b'#' | b')') && !is_ascii_ws(bytes[i]) {
            i += 1;
        }
        let name_end = i;
        if name_end == name_start {
            pos = start + 4;
            continue;
        }
        let suffix_start = i;
        if i < len && (bytes[i] == b'#' || bytes[i] == b'?') {
            while i < len && !matches!(bytes[i], b'"' | b'\'' | b')') { i += 1; }
        }
        let suffix_end = i;
        while i < len && is_ascii_ws(bytes[i]) { i += 1; }
        if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') { i += 1; }
        while i < len && is_ascii_ws(bytes[i]) { i += 1; }
        if i < len && bytes[i] == b')' {
            let end = i + 1;
            out.push(CssUrlMatch { start, end, name: &text[name_start..name_end], suffix: &text[suffix_start..suffix_end] });
            pos = end;
        } else {
            pos = start + 4;
        }
    }
    out
}

fn css_references(rel: &str, bytes: &[u8], texts: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    if !rel.ends_with(".css") {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(bytes) else { return Vec::new(); };
    scan_css_urls(text)
        .into_iter()
        .map(|m| resolve_css_ref(rel, m.name))
        .filter(|resolved| texts.contains_key(resolved))
        .collect()
}

/// Compute the 8-hex-digit Propshaft 1.x digest for `rel` within a mount.
pub fn digest_asset(rel: &str, texts: &BTreeMap<String, Vec<u8>>) -> String {
    fn walk(path: &str, texts: &BTreeMap<String, Vec<u8>>, order: &mut Vec<String>) {
        if order.iter().any(|p| p == path) { return; }
        order.push(path.to_string());
        if let Some(bytes) = texts.get(path) {
            for dep in css_references(path, bytes, texts) { walk(&dep, texts, order); }
        }
    }
    let mut order = Vec::new();
    walk(rel, texts, &mut order);
    let mut payload = Vec::new();
    for p in &order {
        if let Some(bytes) = texts.get(p) { payload.extend_from_slice(bytes); }
    }
    payload.extend_from_slice(PROPSHAFT_VERSION);
    sha1_hex(&payload)[..8].to_string()
}

/// Insert `-{digest}` before the file extension (matching Propshaft 1.x).
pub fn fingerprint_rel(rel: &str, digest: &str) -> String {
    let (dir, fname) = match rel.rsplit_once('/') {
        Some((d, f)) => (Some(d), f),
        None => (None, rel),
    };
    let stamped = match fname.rfind('.') {
        Some(dot) if dot > 0 => format!("{}-{digest}{}", &fname[..dot], &fname[dot..]),
        _ => format!("{fname}-{digest}"),
    };
    match dir {
        Some(d) => format!("{d}/{stamped}"),
        None => stamped,
    }
}

/// Rewrite CSS `url(...)` references to fingerprinted URLs under `prefix`.
pub fn compile_asset(rel: &str, bytes: &[u8], fingers: &BTreeMap<String, String>, prefix: &str) -> Vec<u8> {
    if !rel.ends_with(".css") {
        return bytes.to_vec();
    }
    let Ok(text) = std::str::from_utf8(bytes) else { return bytes.to_vec(); };
    let matches = scan_css_urls(text);
    if matches.is_empty() {
        return bytes.to_vec();
    }
    let mut out = String::with_capacity(text.len() + matches.len() * 16);
    let mut last = 0usize;
    for m in matches {
        out.push_str(&text[last..m.start]);
        let resolved = resolve_css_ref(rel, m.name);
        if let Some(finger) = fingers.get(&resolved) {
            out.push_str(&format!("url(\"{prefix}/{finger}{}\")", m.suffix));
        } else {
            out.push_str(&text[m.start..m.end]);
        }
        last = m.end;
    }
    out.push_str(&text[last..]);
    out.into_bytes()
}

fn collect_dir_files(
    diag_path: &str,
    canon_root: &Path,
    base_dir: &Path,
    cur_dir: &Path,
    visited_dirs: &mut BTreeSet<PathBuf>,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), CompileError> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(cur_dir)
        .map_err(|e| static_err(diag_path, format!("failed to read static directory `{}`: {e}", cur_dir.display())))?
        .filter_map(|res| res.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for entry in entries {
        let canon = std::fs::canonicalize(&entry)
            .map_err(|e| static_err(diag_path, format!("failed to resolve static asset `{}`: {e}", entry.display())))?;
        if !canon.starts_with(canon_root) {
            return Err(static_err(diag_path, format!("static asset `{}` escapes application root via symlink", entry.display())));
        }
        if canon.is_dir() {
            if visited_dirs.insert(canon) {
                collect_dir_files(diag_path, canon_root, base_dir, &entry, visited_dirs, out)?;
            }
        } else if canon.is_file() {
            let rel = entry.strip_prefix(base_dir).unwrap_or(&entry).components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>().join("/");
            let bytes = std::fs::read(&canon)
                .map_err(|e| static_err(diag_path, format!("failed to read static asset `{rel}`: {e}")))?;
            out.insert(rel, bytes);
        }
    }
    Ok(())
}

/// Hydrate Propshaft-fingerprinted `static` mounts and raw `serve_file` binary artifacts.
pub fn hydrate_assets(path: &str, app_root: Option<&Path>, ir: &mut AxumIr) -> Result<(), CompileError> {
    let Some(root) = app_root else { return Ok(()); };
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());

    for (mount_idx, spec) in ir.statics.iter().enumerate() {
        let dir_path = root.join(validate_rel_path(path, &spec.dir, "static directory")?);
        if dir_path.symlink_metadata().is_err() { continue; }
        let canon_dir = std::fs::canonicalize(&dir_path)
            .map_err(|e| static_err(path, format!("failed to resolve static directory `{}`: {e}", spec.dir)))?;
        if !canon_dir.starts_with(&canon_root) {
            return Err(static_err(path, format!("static directory `{}` escapes application root via symlink", spec.dir)));
        }
        if !canon_dir.is_dir() { continue; }
        let mut raw_files = BTreeMap::new();
        let mut visited_dirs = BTreeSet::new();
        visited_dirs.insert(canon_dir.clone());
        collect_dir_files(path, &canon_root, &dir_path, &dir_path, &mut visited_dirs, &mut raw_files)?;
        let prefix = spec.mount.trim_end_matches('/');
        let dir_trim = spec.dir.trim_end_matches('/');
        if spec.digest {
            let fingers: BTreeMap<String, String> = raw_files.keys()
                .map(|k| (k.clone(), fingerprint_rel(k, &digest_asset(k, &raw_files))))
                .collect();
            for (logical_rel, raw_bytes) in &raw_files {
                let fingerprinted = &fingers[logical_rel];
                let compiled = compile_asset(logical_rel, raw_bytes, &fingers, prefix);
                let disk_rel = format!("{dir_trim}/{fingerprinted}");
                let url_path = format!("{prefix}/{fingerprinted}");
                if let Some(slot) = ir.html.options.asset_digests.iter_mut().find(|(k, _)| k == logical_rel) {
                    slot.1 = url_path;
                } else {
                    ir.html.options.asset_digests.push((logical_rel.clone(), url_path));
                }
                let etag = format!("\"{}\"", &sha1_hex(&compiled)[..16]);
                ir.emitted_binaries.insert(disk_rel.clone(), compiled);
                ir.static_assets.push(StaticAssetEntry {
                    mount_idx, url_rel: fingerprinted.clone(), disk_rel, content_type: mime_for_path(logical_rel).to_string(), etag,
                });
            }
        } else {
            for (logical_rel, raw_bytes) in &raw_files {
                let disk_rel = format!("{dir_trim}/{logical_rel}");
                let etag = format!("\"{}\"", &sha1_hex(raw_bytes)[..16]);
                ir.emitted_binaries.insert(disk_rel.clone(), raw_bytes.clone());
                ir.static_assets.push(StaticAssetEntry {
                    mount_idx, url_rel: logical_rel.clone(), disk_rel, content_type: mime_for_path(logical_rel).to_string(), etag,
                });
            }
        }
    }

    for sf in &ir.serve_files {
        let full = root.join(validate_rel_path(path, &sf.from, "serve_file")?);
        if full.symlink_metadata().is_err() { continue; }
        let canon = std::fs::canonicalize(&full)
            .map_err(|e| static_err(path, format!("failed to resolve `serve_file` `{}`: {e}", sf.from)))?;
        if !canon.starts_with(&canon_root) {
            return Err(static_err(path, format!("`serve_file` `{}` escapes application root via symlink", sf.from)));
        }
        if canon.is_file() {
            let bytes = std::fs::read(&canon)
                .map_err(|e| static_err(path, format!("failed to read `serve_file` `{}`: {e}", sf.from)))?;
            ir.emitted_binaries.insert(sf.from.clone(), bytes);
        }
    }
    Ok(())
}

fn rust_str_lit(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// Emit `STATIC_ASSETS_{idx}` tables and ETag/304-aware `serve_static_{idx}` handlers.
pub(crate) fn emit_static_handlers(ir: &AxumIr, out: &mut String) {
    if ir.statics.is_empty() {
        return;
    }
    out.push_str("fn static_etag_matches(headers: &axum::http::HeaderMap, etag: &str) -> bool {\n");
    out.push_str("    let target = etag.strip_prefix(\"W/\").unwrap_or(etag);\n");
    out.push_str("    for val in headers.get_all(axum::http::header::IF_NONE_MATCH) {\n");
    out.push_str("        if let Ok(raw) = val.to_str() {\n");
    out.push_str("            for part in raw.split(',') {\n");
    out.push_str("                let tag = part.trim();\n");
    out.push_str("                if tag == \"*\" || tag.strip_prefix(\"W/\").unwrap_or(tag) == target {\n");
    out.push_str("                    return true;\n");
    out.push_str("                }\n");
    out.push_str("            }\n");
    out.push_str("        }\n");
    out.push_str("    }\n");
    out.push_str("    false\n");
    out.push_str("}\n\n");
    for (idx, spec) in ir.statics.iter().enumerate() {
        let _ = writeln!(out, "pub const STATIC_ASSETS_{idx}: &[(&str, &str, &str, &str)] = &[");
        for asset in ir.static_assets.iter().filter(|a| a.mount_idx == idx) {
            let _ = writeln!(
                out,
                "    ({}, {}, {}, {}),",
                rust_str_lit(&asset.url_rel),
                rust_str_lit(&asset.disk_rel),
                rust_str_lit(&asset.content_type),
                rust_str_lit(&asset.etag),
            );
        }
        out.push_str("];\n\n");
        let _ = writeln!(
            out,
            "pub async fn serve_static_{idx}(headers: axum::http::HeaderMap, axum::extract::Path(rest): axum::extract::Path<String>) -> axum::response::Response {{"
        );
        out.push_str("    let key = rest.trim_start_matches('/');\n");
        let _ = writeln!(out, "    for &(url_rel, disk_rel, content_type, etag) in STATIC_ASSETS_{idx} {{");
        out.push_str("        if url_rel == key {\n");
        let max_age = spec.max_age.unwrap_or(0);
        let cc = if max_age > 0 {
            if spec.digest {
                Some(format!("public, max-age={max_age}, immutable"))
            } else {
                Some(format!("public, max-age={max_age}"))
            }
        } else {
            None
        };
        out.push_str("            if !std::path::Path::new(disk_rel).is_file() {\n");
        out.push_str("                return axum::http::StatusCode::NOT_FOUND.into_response();\n");
        out.push_str("            }\n");
        out.push_str("            if !etag.is_empty() && static_etag_matches(&headers, etag) {\n");
        if let Some(ref cc_val) = cc {
            out.push_str("                return (\n");
            out.push_str("                    axum::http::StatusCode::NOT_MODIFIED,\n");
            out.push_str("                    [\n");
            out.push_str("                        (axum::http::header::ETAG, etag),\n");
            let _ = writeln!(out, "                        (axum::http::header::CACHE_CONTROL, {}),", rust_str_lit(cc_val));
            out.push_str("                    ],\n");
            out.push_str("                )\n");
            out.push_str("                    .into_response();\n");
        } else {
            out.push_str("                return (\n");
            out.push_str("                    axum::http::StatusCode::NOT_MODIFIED,\n");
            out.push_str("                    [(axum::http::header::ETAG, etag)],\n");
            out.push_str("                )\n");
            out.push_str("                    .into_response();\n");
        }
        out.push_str("            }\n");
        out.push_str("            if let Ok(bytes) = std::fs::read(disk_rel) {\n");
        if let Some(ref cc_val) = cc {
            out.push_str("                return (\n");
            out.push_str("                    axum::http::StatusCode::OK,\n");
            out.push_str("                    [\n");
            out.push_str("                        (axum::http::header::CONTENT_TYPE, content_type),\n");
            out.push_str("                        (axum::http::header::ETAG, etag),\n");
            let _ = writeln!(out, "                        (axum::http::header::CACHE_CONTROL, {}),", rust_str_lit(cc_val));
            out.push_str("                    ],\n");
            out.push_str("                    bytes,\n");
            out.push_str("                )\n");
            out.push_str("                    .into_response();\n");
        } else {
            out.push_str("                return (\n");
            out.push_str("                    axum::http::StatusCode::OK,\n");
            out.push_str("                    [\n");
            out.push_str("                        (axum::http::header::CONTENT_TYPE, content_type),\n");
            out.push_str("                        (axum::http::header::ETAG, etag),\n");
            out.push_str("                    ],\n");
            out.push_str("                    bytes,\n");
            out.push_str("                )\n");
            out.push_str("                    .into_response();\n");
        }
        out.push_str("            }\n");
        out.push_str("            return axum::http::StatusCode::NOT_FOUND.into_response();\n");
        out.push_str("        }\n");
        out.push_str("    }\n");
        out.push_str("    axum::http::StatusCode::NOT_FOUND.into_response()\n");
        out.push_str("}\n\n");
    }
}
