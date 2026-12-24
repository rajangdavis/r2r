//! Cargo dependency resolution for emitted Axum application crates.

use crate::emit::{active_storage, image_variant, opengraph, pg_wiring, send_file, web_runtime};
use crate::ir::AxumIr;
use crate::ir_t6::CacheBackend;
use r2r_hyper::{cargo_tls_deps, cargo_tls_server_deps};
use r2r_jobs::cargo_jobs_deps;
use r2r_sql::cargo_sql_deps;
use r2r_tower::{
    axum_layers_needs_base64, axum_layers_needs_bytes, axum_layers_needs_gzip,
    axum_layers_needs_ring, axum_layers_needs_tower, otel_needs_ring_hex,
};
use std::collections::BTreeMap;
use std::fmt::Write;

fn dev_feature_superset_enabled() -> bool {
    std::env::var("R2R_DEV_FEATURE_SUPERSET")
        .ok()
        .is_some_and(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
}

/// Collects the deterministic `Cargo.toml` dependency map for `ir`.
pub(crate) fn collect_cargo_deps(ir: &AxumIr) -> BTreeMap<String, String> {
    collect_cargo_deps_with_superset(ir, dev_feature_superset_enabled())
}

/// Collects `Cargo.toml` dependencies with an explicit `superset` toggle for dev caching.
pub(crate) fn collect_cargo_deps_with_superset(ir: &AxumIr, superset: bool) -> BTreeMap<String, String> {
    let mut deps: BTreeMap<String, String> = BTreeMap::new();
    let axum_feats = if superset {
        vec!["http1", "tokio", "query", "json", "form", "ws"]
    } else {
        let mut feats = vec!["http1", "tokio", "query", "json"];
        if ir.needs_axum_form() {
            feats.push("form");
        }
        if ir.has_cable() {
            feats.push("ws");
        }
        feats
    };
    let axum_feat_list: Vec<String> = axum_feats.iter().map(|f| format!("\"{f}\"")).collect();
    let axum_features = format!("[{}]", axum_feat_list.join(", "));
    deps.insert(
        "axum".to_string(),
        format!(r#"{{ version = "0.8", default-features = false, features = {axum_features} }}"#),
    );
    let uses_active_storage = active_storage::ir_uses_active_storage(ir);
    let uses_image_variant = image_variant::ir_uses_image_variant(ir);
    let uses_opengraph = opengraph::ir_uses_opengraph(ir);
    let eff_layers = crate::emit::effective_layers(ir);
    let tokio_feats = if superset {
        vec!["macros", "net", "rt-multi-thread", "signal", "sync", "time", "fs", "io-util"]
    } else {
        let mut feats = vec!["macros", "net", "rt-multi-thread", "signal"];
        if ir.has_jobs() || ir.has_cache() || ir.has_storage() || ir.has_telemetry() || ir.has_channels() || ir.has_cable() || ir.has_tls() {
            feats.push("sync");
            feats.push("time");
        } else if uses_opengraph {
            feats.push("time");
        }
        if ir.has_storage() || send_file::ir_uses_send_file(ir) || uses_active_storage {
            feats.push("fs");
        }
        if ir.has_jobs() {
            feats.push("io-util");
        }
        feats
    };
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
    if ir.has_tls() {
        for (crate_name, spec) in cargo_tls_server_deps() {
            deps.insert(crate_name.to_string(), spec.to_string());
        }
    }
    let needs_r2b_crypto = r2r_sql::model_r2b::sql_has_encrypts(&ir.sql) || r2r_sql::model_r2b::sql_has_token_generators(&ir.sql);
    if ir.needs_web_crypto()
        || ir.has_auth()
        || ir.has_credentials()
        || ir.has_telemetry()
        || ir.legacy_session.is_some()
        || ir.has_cable()
        || crate::ir_cable::ir_uses_rails_crypto(ir)
        || uses_active_storage
        || needs_r2b_crypto
        || (ir.has_layers() && axum_layers_needs_ring(&eff_layers))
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
        || needs_r2b_crypto
        || (ir.has_layers() && axum_layers_needs_base64(&eff_layers))
    {
        deps.insert("base64".to_string(), "\"0.22\"".to_string());
    }
    let uses_ct_eq = crate::emit::secret_rt::ir_uses_ct_eq(ir);
    let uses_secret_types = crate::emit::secret_rt::ir_uses_secret_types(ir);
    let uses_sha256_hex = crate::emit::secret_rt::ir_uses_sha256_hex(ir);
    if uses_sha256_hex || r2r_sql::sql_has_digests(&ir.sql) {
        deps.insert("sha2".to_string(), r#"{ version = "0.11", default-features = false }"#.to_string());
    }
    if ir.has_auth() {
        deps.insert("argon2".to_string(), "\"0.5\"".to_string());
    }
    if ir.needs_web_runtime() {
        deps.insert("getrandom".to_string(), "\"0.3\"".to_string());
    }
    if ir.has_auth()
        || needs_r2b_crypto
        || uses_ct_eq
        || (ir.has_layers() && axum_layers_needs_ring(&eff_layers))
    {
        deps.insert("subtle".to_string(), "\"2\"".to_string());
    }
    if ir.needs_web_crypto()
        || ir.has_auth()
        || ir.has_credentials()
        || ir.legacy_session.is_some()
        || ir.has_cable()
        || crate::ir_cable::ir_uses_rails_crypto(ir)
        || crate::ir_cable::ir_uses_bcrypt(ir)
        || uses_active_storage
        || needs_r2b_crypto
        || uses_secret_types
        || (ir.has_layers() && axum_layers_needs_ring(&eff_layers))
        || ir.has_web_push()
        || ir.has_webhooks()
        || (ir.has_storage() && ir.t6.storage.as_ref().is_some_and(|s| s.has_sigv4_backend() || s.direct_uploads))
    {
        deps.insert("zeroize".to_string(), "\"1\"".to_string());
    }
    if ir.has_sql()
        || web_runtime::web_runtime_needs_bytes(ir)
        || (ir.has_layers() && axum_layers_needs_bytes(&eff_layers))
    {
        deps.insert("bytes".to_string(), "\"1\"".to_string());
    }
    if ir.has_layers() && axum_layers_needs_tower(&eff_layers) {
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
                if crate_name == "rusqlite" {
                    deps.entry(crate_name.to_string()).or_insert_with(|| spec.to_string());
                } else {
                    deps.insert(crate_name.to_string(), spec.to_string());
                }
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
    if ir.has_layers() && otel_needs_ring_hex(&eff_layers) {
        deps.insert("ring".to_string(), "\"0.17\"".to_string());
    }
    if ir.has_otel_collector() {
        deps.entry("rusqlite".to_string())
            .or_insert_with(|| r#"{ version = "0.42", features = ["bundled"] }"#.to_string());
    }
    if ir.has_storage() {
        deps.insert("sha2".to_string(), r#"{ version = "0.11", default-features = false }"#.to_string());
        deps.insert("hex".to_string(), "\"0.4\"".to_string());
        if ir.t6.storage.as_ref().is_some_and(|s| s.has_sigv4_backend() || s.direct_uploads) {
            deps.insert("ring".to_string(), "\"0.17\"".to_string());
            deps.insert("base64".to_string(), "\"0.22\"".to_string());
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
        deps.entry("rustls-pki-types".to_string()).or_insert_with(|| "\"1\"".to_string());
        deps.insert("webpki-roots".to_string(), "\"1.0\"".to_string());
        if ir.hyper.fips_strict {
            for (crate_name, spec) in r2r_core::emit_util::cargo_d10_tls_deps(
                r2r_core::emit_util::D10TlsProfile::RustlsFips,
            ) {
                deps.entry(crate_name.to_string())
                    .or_insert_with(|| spec.to_string());
            }
        } else {
            deps.insert("rustls".to_string(), r#"{ version = "0.23", default-features = false, features = ["ring", "std", "tls12"] }"#.to_string());
            deps.insert("ring".to_string(), "\"0.17\"".to_string());
        }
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
    let routes_need_regex = ir.routes.iter().any(|r| {
        r.body_source.contains(".match?(") || r.body_source.contains(".gsub(/") || r.body_source.contains(".sub(/")
    }) || ir.not_found.as_ref().is_some_and(|r| {
        r.body_source.contains(".match?(") || r.body_source.contains(".gsub(/") || r.body_source.contains(".sub(/")
    });
    if crate::ir_sanitizer::ir_needs_emoji_regex(ir) || crate::emit::helpers::helpers_need_regex(ir) || routes_need_regex || ir.cp5c.routing.needs_regex() {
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
    if ir.cp5c.bindings.iter().any(|b| !b.records.is_empty()) {
        deps.insert("serde".to_string(), r#"{ version = "1", features = ["derive"] }"#.to_string());
    }
    for b in &ir.cp5c.bindings {
        for c in &b.crates {
            deps.insert(c.name.clone(), c.cargo_toml_value());
        }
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

pub(crate) fn emit_cargo_toml(ir: &AxumIr, pkg: &str, deps: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Generated by r2r-axum — composed Axum web application manifest.");
    let _ = writeln!(out, "[package]");
    let _ = writeln!(out, "name = \"{pkg}\"");
    let _ = writeln!(out, "version = \"{}\"", ir.version);
    let _ = writeln!(out, "edition = \"2021\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "[dependencies]");
    for (name, spec) in deps {
        let _ = writeln!(out, "{name} = {spec}");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "[workspace]");
    let _ = writeln!(out);
    let _ = writeln!(out, "[profile.release]");
    let _ = writeln!(out, "lto = \"fat\"");
    let _ = writeln!(out, "codegen-units = 1");
    let _ = writeln!(out);
    let _ = writeln!(out, "[profile.dev]");
    let _ = writeln!(out, "debug = \"line-tables-only\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "[profile.dev.package.\"*\"]");
    let _ = writeln!(out, "debug = false");
    let _ = writeln!(out);
    let _ = writeln!(out, "[profile.fast-release]");
    let _ = writeln!(out, "inherits = \"release\"");
    let _ = writeln!(out, "opt-level = 2");
    let _ = writeln!(out, "lto = false");
    let _ = writeln!(out, "codegen-units = 256");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_ir() -> AxumIr {
        let src = "application \"plain\", version: \"0.1.0\" do\n  set :rust, :none\n  get \"/health\" do\n    text \"ok\"\n  end\nend\n";
        crate::compile("minimal.rbst", src).expect("minimal spec should compile")
    }

    #[test]
    fn default_collect_cargo_deps_keeps_minimal_features() {
        let ir = minimal_ir();
        let deps = collect_cargo_deps_with_superset(&ir, false);
        assert_eq!(
            deps.get("axum").map(String::as_str),
            Some(r#"{ version = "0.8", default-features = false, features = ["http1", "tokio", "query", "json"] }"#)
        );
        assert_eq!(
            deps.get("tokio").map(String::as_str),
            Some(r#"{ version = "1", features = ["macros", "net", "rt-multi-thread", "signal"] }"#)
        );
    }

    #[test]
    fn superset_collect_cargo_deps_emits_canonical_features_and_resolves_offline() {
        let ir = minimal_ir();
        let deps = collect_cargo_deps_with_superset(&ir, true);
        assert_eq!(
            deps.get("axum").map(String::as_str),
            Some(r#"{ version = "0.8", default-features = false, features = ["http1", "tokio", "query", "json", "form", "ws"] }"#)
        );
        assert_eq!(
            deps.get("tokio").map(String::as_str),
            Some(r#"{ version = "1", features = ["macros", "net", "rt-multi-thread", "signal", "sync", "time", "fs", "io-util"] }"#)
        );
        let specs: Vec<(&str, &str)> = deps.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let lock = crate::lockfile::pin_with_dep_specs("plain", "0.1.0", &specs, true);
        assert!(lock.is_some(), "VETTED_LOCK must resolve all superset features offline");
    }

    #[test]
    fn emit_cargo_toml_includes_release_and_dev_profiles() {
        let ir = minimal_ir();
        let deps = collect_cargo_deps_with_superset(&ir, false);
        let toml = emit_cargo_toml(&ir, "plain", &deps);
        assert!(toml.contains("[profile.release]\nlto = \"fat\"\ncodegen-units = 1"));
        assert!(toml.contains("[profile.dev]\ndebug = \"line-tables-only\""));
        assert!(toml.contains("[profile.dev.package.\"*\"]\ndebug = false"));
        assert!(toml.contains("[profile.fast-release]\ninherits = \"release\"\nopt-level = 2\nlto = false\ncodegen-units = 256"));
    }

    #[test]
    fn plain_app_omits_subtle_and_zeroize_while_auth_app_resolves_offline() {
        let min = minimal_ir();
        let min_deps = collect_cargo_deps_with_superset(&min, false);
        assert!(!min_deps.contains_key("subtle"), "plain app must omit subtle");
        assert!(!min_deps.contains_key("zeroize"), "plain app must omit zeroize");

        let auth_src = "application \"authed\", version: \"0.1.0\" do\n  set :rust, :none\n  auth do\n    key_epoch current: 1, secret_env: \"AUTH_SECRET\"\n    token_ttl 3600\n  end\n  get \"/health\" do\n    text \"ok\"\n  end\nend\n";
        let auth_ir = crate::compile("authed.rbst", auth_src).expect("auth spec should compile");
        for superset in [false, true] {
            let deps = collect_cargo_deps_with_superset(&auth_ir, superset);
            assert_eq!(deps.get("subtle").map(String::as_str), Some("\"2\""));
            assert_eq!(deps.get("zeroize").map(String::as_str), Some("\"1\""));
            let specs: Vec<(&str, &str)> = deps.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            let lock = crate::lockfile::pin_with_dep_specs("authed", "0.1.0", &specs, superset);
            assert!(lock.is_some(), "VETTED_LOCK must resolve auth+subtle+zeroize offline (superset={superset})");
        }
    }

    #[test]
    fn fips_strict_proxy_app_uses_aws_lc_rs_and_omits_ring_from_http_client_and_proxy() {
        let src = "application \"fips_proxy\", version: \"0.1.0\" do\n  set :rust, :none\n  set :fips, :strict\n  proxy_fallback env: \"UPSTREAM_URL\"\n  get \"/health\" do\n    text \"ok\"\n  end\nend\n";
        let ir = crate::compile("fips_proxy.rbst", src).expect("fips proxy spec should compile");
        assert!(ir.hyper.fips_strict);
        let deps = collect_cargo_deps_with_superset(&ir, false);
        assert!(deps.get("aws-lc-rs").is_some_and(|v| v.contains("fips")));
        assert!(deps.get("rustls").is_some_and(|v| v.contains("fips") && !v.contains("ring")));
        assert!(!deps.contains_key("ring"), "fips_strict proxy app must not depend on ring");
        for emitted in [
            crate::emit::http_client::emit_http_client_rs(&ir),
            crate::emit::proxy_fallback::emit_proxy_fallback_rs(&ir),
        ] {
            assert!(emitted.contains("aws_lc_rs::default_provider()"));
            assert!(emitted.contains("TLS13_AES_256_GCM_SHA384"));
            assert!(!emitted.contains("ring::default_provider"));
            assert!(!emitted.contains("#[allow(deprecated)]"));
            assert!(r2r_core::fips::scan_rust_source_for_banned_algos(&emitted).is_empty());
        }
    }
}
