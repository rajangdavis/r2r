//! Cargo dependency resolution for emitted Axum application crates.

use crate::emit::{active_storage, image_variant, opengraph, pg_wiring, send_file, web_runtime};
use crate::ir::AxumIr;
use crate::ir_t6::CacheBackend;
use r2r_hyper::cargo_tls_deps;
use r2r_jobs::cargo_jobs_deps;
use r2r_sql::cargo_sql_deps;
use r2r_tower::{
    axum_layers_needs_base64, axum_layers_needs_bytes, axum_layers_needs_gzip,
    axum_layers_needs_ring, axum_layers_needs_tower, otel_needs_ring_hex,
};
use std::collections::BTreeMap;

/// Collects the deterministic `Cargo.toml` dependency map for `ir`.
pub(crate) fn collect_cargo_deps(ir: &AxumIr) -> BTreeMap<String, String> {
    let mut deps: BTreeMap<String, String> = BTreeMap::new();
    let mut axum_feats = vec!["http1", "tokio", "query", "json"];
    if ir.needs_axum_form() {
        axum_feats.push("form");
    }
    if ir.has_cable() {
        axum_feats.push("ws");
    }
    let axum_feat_list: Vec<String> = axum_feats.iter().map(|f| format!("\"{f}\"")).collect();
    let axum_features = format!("[{}]", axum_feat_list.join(", "));
    deps.insert(
        "axum".to_string(),
        format!(r#"{{ version = "0.8", default-features = false, features = {axum_features} }}"#),
    );
    let mut tokio_feats = vec!["macros", "net", "rt-multi-thread", "signal"];
    let uses_active_storage = active_storage::ir_uses_active_storage(ir);
    let uses_image_variant = image_variant::ir_uses_image_variant(ir);
    let uses_opengraph = opengraph::ir_uses_opengraph(ir);
    if ir.has_jobs() || ir.has_cache() || ir.has_storage() || ir.has_telemetry() || ir.has_channels() || ir.has_cable() {
        tokio_feats.push("sync");
        tokio_feats.push("time");
    } else if uses_opengraph {
        tokio_feats.push("time");
    }
    if ir.has_storage() || send_file::ir_uses_send_file(ir) || uses_active_storage {
        tokio_feats.push("fs");
    }
    if ir.has_jobs() {
        tokio_feats.push("io-util");
    }
    let tokio_feat_list: Vec<String> = tokio_feats.iter().map(|f| format!("\"{f}\"")).collect();
    deps.insert(
        "tokio".to_string(),
        format!("{{ version = \"1\", features = [{}] }}", tokio_feat_list.join(", ")),
    );
    deps.insert("serde".to_string(), r#"{ version = "1", features = ["derive"] }"#.to_string());
    deps.insert("serde_json".to_string(), "\"1\"".to_string());
    if ir.has_layers() && axum_layers_needs_gzip(&ir.layers) {
        deps.insert(
            "flate2".to_string(),
            r#"{ version = "1", default-features = false, features = ["zlib-rs", "runtime_detection"] }"#.to_string(),
        );
    }
    for (crate_name, spec) in cargo_tls_deps(ir.hyper.tls_profile()) {
        deps.insert(crate_name.to_string(), spec.to_string());
    }
    if ir.needs_web_crypto()
        || ir.has_auth()
        || ir.has_credentials()
        || ir.has_telemetry()
        || ir.legacy_session.is_some()
        || ir.has_cable()
        || crate::ir_cable::ir_uses_rails_crypto(ir)
        || uses_active_storage
        || (ir.has_layers() && axum_layers_needs_ring(&ir.layers))
    {
        deps.insert("ring".to_string(), "\"0.17\"".to_string());
    }
    if ir.needs_web_crypto()
        || ir.has_auth()
        || ir.has_credentials()
        || ir.legacy_session.is_some()
        || ir.has_cable()
        || crate::ir_cable::ir_uses_rails_crypto(ir)
        || uses_active_storage
        || (ir.has_layers() && axum_layers_needs_base64(&ir.layers))
    {
        deps.insert("base64".to_string(), "\"0.22\"".to_string());
    }
    if ir.has_sql()
        || web_runtime::web_runtime_needs_bytes(ir)
        || (ir.has_layers() && axum_layers_needs_bytes(&ir.layers))
    {
        deps.insert("bytes".to_string(), "\"1\"".to_string());
    }
    if ir.has_layers() && axum_layers_needs_tower(&ir.layers) {
        deps.insert("tower".to_string(), r#"{ version = "0.5", features = ["util"] }"#.to_string());
    }
    if ir.has_sql() {
        for (crate_name, spec) in cargo_sql_deps(&ir.sql) {
            if crate_name != "sqlx" {
                deps.insert(crate_name.to_string(), spec.to_string());
            }
        }
    }
    if ir.has_jobs() {
        for (crate_name, spec) in cargo_jobs_deps(&ir.jobs) {
            if crate_name != "tokio" && crate_name != "sqlx" {
                deps.insert(crate_name.to_string(), spec.to_string());
            }
        }
    }
    if let Some(ref c) = ir.t6.cache {
        match c.backend {
            CacheBackend::Sqlite => {
                deps.entry("rusqlite".to_string()).or_insert_with(|| r#"{ version = "0.42", features = ["bundled"] }"#.to_string());
            }
            CacheBackend::Mysql | CacheBackend::Postgres | CacheBackend::Memory => {}
        }
    }
    if let Some(spec) = pg_wiring::sqlx_dep_spec(ir) {
        deps.insert("sqlx".to_string(), spec);
    }
    if ir.has_layers() && otel_needs_ring_hex(&ir.layers) {
        deps.insert("ring".to_string(), "\"0.17\"".to_string());
    }
    if ir.has_otel_collector() {
        deps.entry("rusqlite".to_string())
            .or_insert_with(|| r#"{ version = "0.42", features = ["bundled"] }"#.to_string());
    }
    if ir.has_storage() {
        deps.insert("sha2".to_string(), r#"{ version = "0.11", default-features = false }"#.to_string());
        deps.insert("hex".to_string(), "\"0.4\"".to_string());
        if ir.t6.storage.as_ref().is_some_and(|s| s.backend.is_sigv4()) {
            deps.insert("ring".to_string(), "\"0.17\"".to_string());
        }
    }
    if ir.has_channels() {
        deps.insert("futures-core".to_string(), "\"0.3\"".to_string());
        deps.insert("futures-util".to_string(), r#"{ version = "0.3", default-features = false, features = ["alloc"] }"#.to_string());
    }
    if ir.has_cable() {
        deps.insert("futures-util".to_string(), r#"{ version = "0.3", default-features = false, features = ["alloc", "sink"] }"#.to_string());
    }
    if crate::ir_cable::ir_uses_bcrypt(ir) {
        deps.insert("bcrypt".to_string(), "\"0.17\"".to_string());
    }
    if ir.needs_http_client() || ir.proxy_fallback.is_some() {
        deps.insert("rustls".to_string(), r#"{ version = "0.23", default-features = false, features = ["ring", "std", "tls12"] }"#.to_string());
        deps.insert("rustls-pki-types".to_string(), "\"1\"".to_string());
        deps.insert("webpki-roots".to_string(), "\"1.0\"".to_string());
        deps.insert("ring".to_string(), "\"0.17\"".to_string());
    }
    if ir.has_web_push() {
        deps.insert("base64".to_string(), "\"0.22\"".to_string());
    }
    if ir.has_webhooks() {
        deps.insert("ring".to_string(), "\"0.17\"".to_string());
    }
    if crate::ir_sanitizer::ir_needs_sanitizer(ir) {
        deps.insert("ammonia".to_string(), "\"4\"".to_string());
    }
    if crate::ir_sanitizer::ir_needs_scraper(ir) {
        deps.insert(
            "scraper".to_string(),
            r#"{ version = "0.20", features = ["deterministic"] }"#.to_string(),
        );
    }
    if crate::ir_sanitizer::ir_needs_emoji_regex(ir) {
        deps.insert("regex".to_string(), "\"1\"".to_string());
    }
    if crate::ir_sanitizer::ir_needs_base64_sanitizer(ir) {
        deps.entry("base64".to_string()).or_insert_with(|| "\"0.22\"".to_string());
    }
    if uses_active_storage || uses_image_variant {
        deps.insert("md-5".to_string(), "\"0.10\"".to_string());
    }
    if uses_image_variant {
        deps.insert("libloading".to_string(), "\"0.8\"".to_string());
    }
    if uses_opengraph {
        deps.insert(
            "reqwest".to_string(),
            r#"{ version = "0.12", default-features = false, features = ["rustls-tls-native-roots"] }"#.to_string(),
        );
        deps.insert(
            "scraper".to_string(),
            r#"{ version = "0.20", features = ["deterministic"] }"#.to_string(),
        );
    }
    for cr in &ir.rust_crates {
        let spec = if cr.default_features.is_none() && cr.features.is_empty() {
            format!("\"{}\"", cr.version)
        } else {
            let mut parts = vec![format!("version = \"{}\"", cr.version)];
            if let Some(df) = cr.default_features {
                parts.push(format!("default-features = {df}"));
            }
            if !cr.features.is_empty() {
                let fs: Vec<String> = cr.features.iter().map(|f| format!("\"{f}\"")).collect();
                parts.push(format!("features = [{}]", fs.join(", ")));
            }
            format!("{{ {} }}", parts.join(", "))
        };
        deps.insert(cr.name.clone(), spec);
    }
    deps
}
