use crate::ir::{CrateSpec, McpIr, TlsProfile, TransportSpec};
use r2r_core::body::rust_string_literal;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

/// Pinned rmcp crate version matched by the embedded vetted Cargo.lock.
pub const RMCP_VERSION: &str = "3.10.0";

/// Returns true when the generated crate needs the regex dependency (either for
/// params pattern constraints or RFC 6570 resource template URI matching).
pub fn needs_regex(ir: &McpIr) -> bool {
    !ir.body_regexes.is_empty()
        || ir.params
            .iter()
            .any(|p| p.fields.iter().any(|f| f.constraints.pattern.is_some()))
        || ir.resources.iter().any(|r| r.is_template)
}

/// Collect the deterministic Cargo [dependencies] table for an analyzed McpIr.
pub fn collect_deps(ir: &McpIr) -> BTreeMap<String, String> {
    let is_http = matches!(ir.transport, TransportSpec::Http { .. });
    let mut rmcp_feats: Vec<&str> = if is_http {
        vec!["\"server\"", "\"transport-streamable-http-server\""]
    } else {
        vec!["\"server\"", "\"transport-io\""]
    };
    if ir.uses_elicit() {
        rmcp_feats.push("\"elicitation\"");
    }

    let mut deps: BTreeMap<String, String> = BTreeMap::new();
    deps.insert(
        "rmcp".to_string(),
        format!(
            r#"{{ version = "={RMCP_VERSION}", features = [{}] }}"#,
            rmcp_feats.join(", ")
        ),
    );
    deps.insert("rmcp-macros".to_string(), r#""=3.12.0""#.to_string());
    deps.insert(
        "serde".to_string(),
        r#"{ version = "1", features = ["derive"] }"#.to_string(),
    );
    deps.insert("serde_json".to_string(), r#""1""#.to_string());
    deps.insert("schemars".to_string(), r#""1""#.to_string());
    deps.insert(
        "tokio".to_string(),
        r#"{ version = "1", features = ["full"] }"#.to_string(),
    );
    deps.insert("anyhow".to_string(), r#""1""#.to_string());

    if is_http {
        deps.insert(
            "axum".to_string(),
            r#"{ version = "0.8", default-features = false, features = ["http1", "tokio"] }"#
                .to_string(),
        );
    }
    if ir.http_compression() {
        deps.insert(
            "flate2".to_string(),
            r#"{ version = "1.1", features = ["zlib-rs", "runtime_detection"] }"#.to_string(),
        );
    }
    if ir.event_stream.is_some() {
        deps.insert("futures".to_string(), r#""0.3""#.to_string());
    }
    if needs_regex(ir) {
        deps.insert("regex".to_string(), r#""1""#.to_string());
    }
    let has_http_bearer = ir.auth.is_none()
        && matches!(ir.transport, TransportSpec::Http { auth_setting: Some(_), .. });
    if ir.auth.is_some() || ir.has_telemetry() {
        deps.insert("ring".to_string(), r#""0.17""#.to_string());
    }
    if ir.auth.is_some() {
        deps.insert("base64".to_string(), r#""0.22""#.to_string());
    }
    if ir.auth.is_some() || crate::emit::secret_rt::ir_uses_secret_types(ir) {
        deps.insert("zeroize".to_string(), r#""1""#.to_string());
    }
    if has_http_bearer || crate::emit::secret_rt::ir_uses_ct_eq(ir) {
        deps.insert("subtle".to_string(), r#""2""#.to_string());
    }

    // D10 opt-in TLS dependencies — strictly zero banned FIPS/PQC crates.
    match ir.tls_profile() {
        TlsProfile::None => {}
        TlsProfile::RustlsStandard | TlsProfile::RustlsPqcHybrid => {
            deps.insert(
                "rustls".to_string(),
                r#"{ version = "0.23", default-features = false, features = ["aws-lc-rs", "logging", "std"] }"#
                    .to_string(),
            );
            deps.insert("aws-lc-rs".to_string(), r#""1""#.to_string());
        }
        TlsProfile::RustlsFips => {
            deps.insert(
                "rustls".to_string(),
                r#"{ version = "0.23", default-features = false, features = ["fips", "logging", "std", "tls12"] }"#
                    .to_string(),
            );
            deps.insert(
                "aws-lc-rs".to_string(),
                r#"{ version = "1", features = ["fips"] }"#.to_string(),
            );
        }
        TlsProfile::RustlsFipsPqcHybrid => {
            deps.insert(
                "rustls".to_string(),
                r#"{ version = "0.23", default-features = false, features = ["fips", "logging", "std"] }"#
                    .to_string(),
            );
            deps.insert(
                "aws-lc-rs".to_string(),
                r#"{ version = "1", features = ["fips"] }"#.to_string(),
            );
        }
    }

    if ir.sql.database.is_some() {
        for (name, spec) in r2r_sql::cargo_sql_deps(&ir.sql) {
            deps.insert(name.to_string(), spec.to_string());
        }
    }

    for c in &ir.crates {
        let base_file = crate_origin_file(ir, c);
        deps.entry(c.name.clone())
            .or_insert_with(|| format_crate_spec(c, base_file));
    }
    if ir.uses_sqlite_runtime {
        deps.entry("rusqlite".to_string()).or_insert_with(|| {
            r#"{ version = "0.42", features = ["bundled"] }"#.to_string()
        });
    }
    deps
}

/// Resolve a crate's relative `path:` against the parent directory of the file that
/// declared it (a binding file `<app_root>/bindings/<name>.rb` or the `.rbst` spec).
/// Uses `canonicalize` when the target exists on disk and falls back to lexical
/// normalization for synthetic/unit-test paths.
pub fn resolve_crate_path(base_file: &str, raw: &str) -> String {
    let raw_path = Path::new(raw);
    if raw_path.is_absolute() {
        return raw.to_string();
    }
    let joined = match Path::new(base_file).parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(raw_path),
        _ => raw_path.to_path_buf(),
    };
    if let Ok(canon) = std::fs::canonicalize(&joined) {
        return canon.to_string_lossy().into_owned();
    }
    normalize_lexical(&joined).to_string_lossy().into_owned()
}

fn crate_origin_file<'a>(ir: &'a McpIr, c: &CrateSpec) -> &'a str {
    for b in &ir.bindings_specs {
        if b.crates.iter().any(|bc| bc.name == c.name && bc.path == c.path) {
            return b.path.as_str();
        }
    }
    ir.source.as_str()
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut parts: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                Some(Component::RootDir) => {}
                _ => parts.push(comp),
            },
            other => parts.push(other),
        }
    }
    let mut out = PathBuf::new();
    for p in parts {
        out.push(p.as_os_str());
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn format_crate_spec(c: &CrateSpec, base_file: &str) -> String {
    if let Some(ref raw_p) = c.path {
        let p = resolve_crate_path(base_file, raw_p);
        if c.features.is_empty() {
            format!("{{ path = {} }}", rust_string_literal(&p))
        } else {
            let feats: Vec<String> = c.features.iter().map(|f| rust_string_literal(f)).collect();
            format!(
                "{{ path = {}, features = [{}] }}",
                rust_string_literal(&p),
                feats.join(", ")
            )
        }
    } else if !c.features.is_empty() {
        let feats: Vec<String> = c.features.iter().map(|f| rust_string_literal(f)).collect();
        format!(
            "{{ version = {}, features = [{}] }}",
            rust_string_literal(&c.version),
            feats.join(", ")
        )
    } else {
        rust_string_literal(&c.version)
    }
}

/// Emit a deterministic Cargo.toml for the generated MCP server crate.
pub fn emit_cargo_toml(ir: &McpIr) -> String {
    let mut out = String::new();
    let pkg_name = sanitize_crate_name(&ir.name);
    let _ = writeln!(out, "# Generated by r2r-rmcp — deterministic MCP server manifest.");
    let _ = writeln!(out, "[package]");
    let _ = writeln!(out, r#"name = "{pkg_name}""#);
    let _ = writeln!(out, r#"version = "{}""#, ir.version);
    let _ = writeln!(out, r#"edition = "2021""#);
    let _ = writeln!(out);
    let _ = writeln!(out, "[dependencies]");

    let deps = collect_deps(ir);
    for (name, spec) in &deps {
        let _ = writeln!(out, "{name} = {spec}");
    }
    out
}

/// Emit a pinned Cargo.lock when every dependency is covered by the embedded vetted lockfile
/// and no path or unvetted TLS crate breaks offline vetting.
pub fn emit_cargo_lock(ir: &McpIr) -> Option<String> {
    if ir.tls_profile().is_enabled() || ir.uses_sqlite_runtime {
        return None;
    }
    if ir.crates.iter().any(|c| c.path.is_some()) {
        return None;
    }
    let pkg_name = sanitize_crate_name(&ir.name);
    let deps = collect_deps(ir);
    let dep_names: Vec<&str> = deps.keys().map(String::as_str).collect();
    let is_http = matches!(ir.transport, TransportSpec::Http { .. });
    crate::lockfile::pin_for_rmcp(&pkg_name, &ir.version, &dep_names, is_http, ir.uses_elicit())
}

pub fn sanitize_crate_name(name: &str) -> String {
    let mut s = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            s.push(ch.to_ascii_lowercase());
        } else {
            s.push('_');
        }
    }
    let trimmed = s.trim_matches(|c| c == '_' || c == '-');
    if trimmed.is_empty() {
        "mcp_server".to_string()
    } else {
        trimmed.to_string()
    }
}
