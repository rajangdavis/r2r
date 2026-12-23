use crate::ir::AxumIr;
use std::fmt::Write as _;

fn rust_str_lit(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// Rewrite CSV `preload` entries to digested asset URLs when present in `asset_digests`.
pub(crate) fn rewrite_preload_csv(raw: &str, digests: &[(String, String)]) -> String {
    raw.split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|entry| {
            let stripped = entry.strip_prefix("/assets/").unwrap_or(entry);
            digests.iter().find(|(k, _)| k == entry || k == stripped).map(|(_, v)| v.as_str()).unwrap_or(entry)
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn emit_etag_helper(out: &mut String) {
    out.push_str(
        "fn static_etag_matches(headers: &axum::http::HeaderMap, etag: &str) -> bool {\n\
         \x20   let target = etag.strip_prefix(\"W/\").unwrap_or(etag);\n\
         \x20   for val in headers.get_all(axum::http::header::IF_NONE_MATCH) {\n\
         \x20       if let Ok(raw) = val.to_str() {\n\
         \x20           for part in raw.split(',') {\n\
         \x20               let tag = part.trim();\n\
         \x20               if tag == \"*\" || tag.strip_prefix(\"W/\").unwrap_or(tag) == target {\n\
         \x20                   return true;\n\
         \x20               }\n\
         \x20           }\n\
         \x20       }\n\
         \x20   }\n\
         \x20   false\n\
         }\n\n",
    );
}

fn emit_http_date_helper(out: &mut String) {
    out.push_str("fn static_format_http_date(t: std::time::SystemTime) -> String {\n");
    out.push_str(r2r_jiff::http_date::HTTP_DATE_SYSTEM_TIME_BODY);
    out.push_str("}\n\n");
}

fn emit_byte_range_helper(out: &mut String) {
    out.push_str(
        "fn static_parse_byte_range(headers: &axum::http::HeaderMap, total: usize) -> Option<Result<(usize, usize), ()>> {\n\
         \x20   let raw = headers.get(axum::http::header::RANGE).and_then(|v| v.to_str().ok())?;\n\
         \x20   let spec = raw.trim();\n\
         \x20   if spec.len() < 6 || !spec[..6].eq_ignore_ascii_case(\"bytes=\") { return None; }\n\
         \x20   let spec = &spec[6..];\n\
         \x20   if spec.contains(',') { return None; }\n\
         \x20   let (start_s, end_s) = spec.split_once('-')?;\n\
         \x20   if start_s.is_empty() && end_s.is_empty() { return None; }\n\
         \x20   if start_s.is_empty() {\n\
         \x20       let suffix: usize = end_s.parse().ok()?;\n\
         \x20       if suffix == 0 || total == 0 { return Some(Err(())); }\n\
         \x20       return Some(Ok((total.saturating_sub(suffix), total - 1)));\n\
         \x20   }\n\
         \x20   let start: usize = start_s.parse().ok()?;\n\
         \x20   if end_s.is_empty() {\n\
         \x20       if total == 0 || start >= total { return Some(Err(())); }\n\
         \x20       return Some(Ok((start, total - 1)));\n\
         \x20   }\n\
         \x20   let end: usize = end_s.parse().ok()?;\n\
         \x20   if total == 0 || start >= total || start > end { return Some(Err(())); }\n\
         \x20   Some(Ok((start, end.min(total - 1))))\n\
         }\n\n",
    );
}

fn emit_resolve_disk_path_helper(out: &mut String) {
    out.push_str(
        "fn static_resolve_disk_path(disk_rel: &str) -> std::path::PathBuf {\n\
         \x20   let local = std::path::Path::new(disk_rel);\n\
         \x20   if local.is_file() {\n\
         \x20       return local.to_path_buf();\n\
         \x20   }\n\
         \x20   if let Some(emit_dir) = std::env::var_os(\"R2R_EMIT_DIR\") {\n\
         \x20       if !emit_dir.is_empty() {\n\
         \x20           let candidate = std::path::PathBuf::from(emit_dir).join(disk_rel);\n\
         \x20           if candidate.is_file() {\n\
         \x20               return candidate;\n\
         \x20           }\n\
         \x20       }\n\
         \x20   }\n\
         \x20   local.to_path_buf()\n\
         }\n\n",
    );
}

fn emit_dev_live_assets_helper(out: &mut String) {
    out.push_str(
        "fn static_dev_live_assets() -> bool {\n\
         \x20   std::env::var_os(\"R2R_DEV_LIVE_ASSETS\")\n\
         \x20       .is_some_and(|v| v == \"1\" || v.eq_ignore_ascii_case(\"true\"))\n\
         }\n\n",
    );
}

fn emit_static_read_and_range(out: &mut String, validator_hdr: &str, validator_expr: &str, cc: Option<&str>) {
    out.push_str("            if let Ok(bytes) = std::fs::read(&resolved_path) {\n");
    out.push_str("                match static_parse_byte_range(&headers, bytes.len()) {\n");
    out.push_str("                    Some(Ok((start, end))) => {\n");
    out.push_str("                        let content_range = format!(\"bytes {start}-{end}/{}\", bytes.len());\n");
    out.push_str("                        return (\n");
    out.push_str("                            axum::http::StatusCode::PARTIAL_CONTENT,\n");
    out.push_str("                            [\n");
    out.push_str("                                (axum::http::header::CONTENT_TYPE, content_type),\n");
    let _ = writeln!(out, "                                ({validator_hdr}, {validator_expr}),");
    out.push_str("                                (axum::http::header::CONTENT_RANGE, content_range.as_str()),\n");
    if let Some(cc_val) = cc {
        let _ = writeln!(out, "                                (axum::http::header::CACHE_CONTROL, {}),", rust_str_lit(cc_val));
    }
    out.push_str("                            ],\n");
    out.push_str("                            bytes[start..=end].to_vec(),\n");
    out.push_str("                        ).into_response();\n");
    out.push_str("                    }\n");
    out.push_str("                    Some(Err(())) => {\n");
    out.push_str("                        let content_range = format!(\"bytes */{}\", bytes.len());\n");
    out.push_str("                        return (\n");
    out.push_str("                            axum::http::StatusCode::RANGE_NOT_SATISFIABLE,\n");
    out.push_str("                            [(axum::http::header::CONTENT_RANGE, content_range.as_str())],\n");
    out.push_str("                        ).into_response();\n");
    out.push_str("                    }\n");
    out.push_str("                    None => {}\n");
    out.push_str("                }\n");
    out.push_str("                return (\n");
    out.push_str("                    axum::http::StatusCode::OK,\n");
    out.push_str("                    [\n");
    out.push_str("                        (axum::http::header::CONTENT_TYPE, content_type),\n");
    let _ = writeln!(out, "                        ({validator_hdr}, {validator_expr}),");
    if let Some(cc_val) = cc {
        let _ = writeln!(out, "                        (axum::http::header::CACHE_CONTROL, {}),", rust_str_lit(cc_val));
    }
    out.push_str("                    ],\n");
    out.push_str("                    bytes,\n");
    out.push_str("                ).into_response();\n");
    out.push_str("            }\n");
}

fn emit_last_modified_branch(out: &mut String, cc: Option<&str>) {
    out.push_str("            let Ok(mtime) = std::fs::metadata(&resolved_path).and_then(|m| m.modified()) else {\n");
    out.push_str("                return axum::http::StatusCode::NOT_FOUND.into_response();\n");
    out.push_str("            };\n");
    out.push_str("            let last_modified = static_format_http_date(mtime);\n");
    out.push_str("            if headers.get(axum::http::header::IF_MODIFIED_SINCE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim() == last_modified) {\n");
    out.push_str("                return (\n");
    out.push_str("                    axum::http::StatusCode::NOT_MODIFIED,\n");
    out.push_str("                    [\n");
    out.push_str("                        (axum::http::header::LAST_MODIFIED, last_modified.as_str()),\n");
    if let Some(cc_val) = cc {
        let _ = writeln!(out, "                        (axum::http::header::CACHE_CONTROL, {}),", rust_str_lit(cc_val));
    }
    out.push_str("                    ],\n");
    out.push_str("                ).into_response();\n");
    out.push_str("            }\n");
    emit_static_read_and_range(out, "axum::http::header::LAST_MODIFIED", "last_modified.as_str()", cc);
}

fn emit_etag_branch(out: &mut String, cc: Option<&str>) {
    out.push_str("            if !etag.is_empty() && static_etag_matches(&headers, etag) {\n");
    out.push_str("                return (\n");
    out.push_str("                    axum::http::StatusCode::NOT_MODIFIED,\n");
    out.push_str("                    [\n");
    out.push_str("                        (axum::http::header::ETAG, etag),\n");
    if let Some(cc_val) = cc {
        let _ = writeln!(out, "                        (axum::http::header::CACHE_CONTROL, {}),", rust_str_lit(cc_val));
    }
    out.push_str("                    ],\n");
    out.push_str("                ).into_response();\n");
    out.push_str("            }\n");
    emit_static_read_and_range(out, "axum::http::header::ETAG", "etag", cc);
}

/// Emit `STATIC_ASSETS_{idx}` tables and ETag/Last-Modified/304-aware `serve_static_{idx}` handlers.
pub(crate) fn emit_static_handlers(ir: &AxumIr, out: &mut String) {
    let rails_propshaft = crate::ir_cable::ir_uses_rails_cookies(ir);
    let any_last_modified = rails_propshaft && ir.statics.iter().any(|s| s.digest);
    if any_last_modified || !ir.serve_files.is_empty() {
        emit_http_date_helper(out);
    }
    if ir.statics.is_empty() {
        return;
    }
    let any_etag = ir.statics.iter().any(|s| !(rails_propshaft && s.digest));
    if any_etag {
        emit_etag_helper(out);
    }
    emit_byte_range_helper(out);
    emit_resolve_disk_path_helper(out);
    emit_dev_live_assets_helper(out);
    for (idx, spec) in ir.statics.iter().enumerate() {
        let _ = writeln!(out, "pub const STATIC_ASSETS_{idx}: &[(&str, &str, &str, &str, &str)] = &[");
        for asset in ir.static_assets.iter().filter(|a| a.mount_idx == idx) {
            let _ = writeln!(
                out,
                "    ({}, {}, {}, {}, {}),",
                rust_str_lit(&asset.url_rel),
                rust_str_lit(&asset.disk_rel),
                rust_str_lit(&asset.source_rel),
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
        out.push_str("    let live_assets = static_dev_live_assets();\n");
        let dir_trim = spec.dir.trim_end_matches('/');
        let dir_prefix = if dir_trim.is_empty() {
            String::new()
        } else {
            format!("{dir_trim}/")
        };
        let use_last_modified = rails_propshaft && spec.digest;
        let etag_bind = if use_last_modified { "_etag" } else { "etag" };
        let _ = writeln!(out, "    for &(url_rel, disk_rel, source_rel, content_type, {etag_bind}) in STATIC_ASSETS_{idx} {{");
        let _ = writeln!(
            out,
            "        let live_match = live_assets && source_rel.strip_prefix({}).is_some_and(|rel| rel == key);",
            rust_str_lit(&dir_prefix),
        );
        out.push_str("        if url_rel == key || live_match {\n");
        out.push_str("            if live_assets {\n");
        out.push_str("                if !source_rel.is_empty() {\n");
        out.push_str("                    if let Ok(bytes) = std::fs::read(source_rel) {\n");
        out.push_str("                        return (\n");
        out.push_str("                            axum::http::StatusCode::OK,\n");
        out.push_str("                            [\n");
        out.push_str("                                (axum::http::header::CONTENT_TYPE, content_type),\n");
        out.push_str("                                (axum::http::header::CACHE_CONTROL, \"no-store\"),\n");
        out.push_str("                            ],\n");
        out.push_str("                            bytes,\n");
        out.push_str("                        ).into_response();\n");
        out.push_str("                    }\n");
        out.push_str("                }\n");
        out.push_str("            }\n");
        let max_age = spec.max_age.unwrap_or(0);
        let cc = if max_age > 0 {
            if rails_propshaft { Some(format!("max-age={max_age}, public")) }
            else if spec.digest { Some(format!("public, max-age={max_age}, immutable")) }
            else { Some(format!("public, max-age={max_age}")) }
        } else { None };
        out.push_str("            let resolved_path = static_resolve_disk_path(disk_rel);\n");
        out.push_str("            if !resolved_path.is_file() {\n");
        out.push_str("                return axum::http::StatusCode::NOT_FOUND.into_response();\n");
        out.push_str("            }\n");
        if use_last_modified {
            emit_last_modified_branch(out, cc.as_deref());
        } else {
            emit_etag_branch(out, cc.as_deref());
        }
        out.push_str("            return axum::http::StatusCode::NOT_FOUND.into_response();\n");
        out.push_str("        }\n");
        out.push_str("    }\n");
        out.push_str("    axum::http::StatusCode::NOT_FOUND.into_response()\n");
        out.push_str("}\n\n");
    }
}

#[cfg(test)]
mod tests {
    use super::{emit_last_modified_branch, emit_static_handlers};
    use crate::ir::{StaticAssetEntry, StaticSpec};

    #[test]
    fn emit_static_handlers_emits_emit_dir_fallback() {
        let src = "application \"plain\", version: \"0.1.0\" do\n  set :rust, :none\n  get \"/health\" do\n    text \"ok\"\n  end\nend\n";
        let mut ir = crate::compile("app.rbst", src).expect("spec should compile");
        ir.statics.push(StaticSpec {
            mount: "/assets".to_string(),
            dir: "public".to_string(),
            digest: true,
            max_age: Some(3600),
            skip_actions: Vec::new(),
            line: 1,
        });
        ir.static_assets.push(StaticAssetEntry {
            mount_idx: 0,
            url_rel: "site-deadbeef.css".to_string(),
            disk_rel: "public/site-deadbeef.css".to_string(),
            source_rel: "public/site.css".to_string(),
            content_type: "text/css".to_string(),
            etag: "\"deadbeef\"".to_string(),
        });

        let mut out = String::new();
        emit_static_handlers(&ir, &mut out);

        assert!(out.contains("fn static_resolve_disk_path(disk_rel: &str) -> std::path::PathBuf"));
        assert!(out.contains("std::env::var_os(\"R2R_EMIT_DIR\")"));
        assert!(out.contains("let resolved_path = static_resolve_disk_path(disk_rel);"));
        assert!(out.contains("if !resolved_path.is_file()"));
        assert!(out.contains("std::fs::read(&resolved_path)"));
        assert!(!out.contains("std::fs::read(disk_rel)"));
        assert!(out.contains("pub const STATIC_ASSETS_0: &[(&str, &str, &str, &str, &str)] = &["));
        assert!(out.contains("fn static_dev_live_assets() -> bool"));
        assert!(out.contains("std::env::var_os(\"R2R_DEV_LIVE_ASSETS\")"));
        assert!(out.contains("\"public/site.css\""));
        assert!(out.contains("let live_assets = static_dev_live_assets();"));
        assert!(out.contains("let live_match = live_assets && source_rel.strip_prefix(\"public/\").is_some_and(|rel| rel == key);"));
        assert!(out.contains("if url_rel == key || live_match {"));
        assert!(out.contains("if live_assets {"));
        assert!(out.contains("std::fs::read(source_rel)"));
        assert!(out.contains("\"no-store\""));

        let mut lm = String::new();
        emit_last_modified_branch(&mut lm, None);
        assert!(lm.contains("std::fs::metadata(&resolved_path)"));
        assert!(lm.contains("std::fs::read(&resolved_path)"));
    }
}
