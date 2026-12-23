pub mod active_storage;
pub mod auth_crypto;
mod auth_oauth2;
pub mod auth_runtime;
pub mod bindings;
pub mod body;
mod body_bindings;
mod body_http; mod view_bridge;
mod body_model; mod body_model_dirty; mod body_model_r2;
pub mod body_model_writes;
mod model_behavior; mod model_callbacks; pub(crate) mod model_r2b;
pub(crate) mod model_validation;
pub mod body_sql;
mod body_sql_expr; mod body_sql_ext; mod body_sql_rails; mod body_sql_rt; mod body_sql_stmts; mod body_sql_web;
mod body_stream;
pub mod body_t6;
pub mod body_t7c;
pub(crate) mod body_role; pub mod body_tx;
pub mod body_web;
pub mod body_web_rails;
pub mod cable; mod cable_connect;
mod cable_tpl;
pub mod cache;
mod cache_fetch;
pub mod cache_postgres;
mod cargo_deps;
mod crc32;
mod cp5c_body;
pub mod cp5c_runtime;
pub mod credentials;
pub mod helpers; pub mod http_client; pub mod i18n;
pub mod image_variant;
mod jobs_dispatch;
mod jobs_mail_dispatch;
pub mod mail_inbox;
pub mod opengraph;
pub mod otel;
mod pg_wiring;
pub mod proxy_fallback;
pub(crate) mod proxy_fallback_tpl;
pub mod legacy_session;
mod qr_code;
mod qr_code_tables;

#[cfg(test)]
mod controller_pack_tests;
#[cfg(test)]
mod packs_tests;
pub mod rails_crypto;
mod rails_crypto_tpl;
pub mod realtime;
pub mod routes;
pub mod sanitizer; pub(crate) mod secret_rt;
mod sanitizer_tpl;
mod send_file;
pub mod services;
mod services_route;
pub mod storage; mod storage_presign; mod storage_analyzer;
#[cfg(test)]
mod t7c_tests;
pub mod user_agent;
mod web_crypto;
pub mod web_push;
pub mod web_runtime;
pub mod webhooks;
pub(crate) mod legacy_session_tpl;

use crate::ir::AxumIr;
use crate::ir_t6::CacheBackend;
use r2r_html::emit_views_rs;
use r2r_hyper::{emit_listener_rs, emit_tls_rs};
use r2r_jobs::{emit_jobs_rs_with_otel, JobsBackend};
use r2r_sql::{emit_db_rs_with_otel, SqlAdapter};
use r2r_tower::{
    axum_layers_has_csrf, axum_layers_has_format_extension,
    axum_layers_needs_outer_method_override, emit_axum_format_extension_fn,
    emit_axum_layers_rs_with_otel, LayerKind, TowerLayerSpec,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Emit the complete composed Axum crate file tree by delegating directly to the 5 sibling crates.
pub fn files(ir: &AxumIr) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let pkg = sanitize_crate_name(&ir.name);
    let routes_rs = routes::emit_routes_rs(ir);
    let has_active_storage = active_storage::ir_uses_active_storage(ir);
    let has_image_variant = image_variant::ir_uses_image_variant(ir);
    let has_opengraph = opengraph::ir_uses_opengraph(ir);
    let has_rails_crypto = crate::ir_cable::ir_uses_rails_crypto(ir) || crate::ir_cable::ir_uses_bcrypt(ir) || has_active_storage;
    let body_uses_rt_helpers = user_agent::ir_uses_user_agent(ir) || ir.routes.iter().any(|r| {
        let b = &r.body_source;
        b.contains("fresh_when") || b.contains("stale?") || b.contains("set_header") || b.contains("response_header")
    });
    let has_web_rt = ir.needs_web_runtime()
        || routes_rs.contains("crate::web_runtime::")
        || body_uses_rt_helpers
        || !ir.cp5c.route_filters.is_empty()
        || (ir.has_cable() && ir.needs_web_crypto());
    let mut deps = cargo_deps::collect_cargo_deps(ir);
    cp5c_runtime::add_deps(ir, &mut deps);
    if has_web_rt { deps.entry("getrandom".to_string()).or_insert_with(|| "\"0.3\"".to_string()); }
    out.insert("Cargo.toml".to_string(), cargo_deps::emit_cargo_toml(ir, &pkg, &deps));
    let pg_lock_vetted = !pg_wiring::postgres_active(ir)
        || crate::lockfile::vetted_names().contains("sqlx-postgres");
    if ir.rust_crates.is_empty() && pg_lock_vetted {
        let dep_specs: Vec<(&str, &str)> = deps.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let tokio_io_util = ir.has_jobs();
        if let Some(lock) = crate::lockfile::pin_with_dep_specs(&pkg, &ir.version, &dep_specs, tokio_io_util) {
            out.insert("Cargo.lock".to_string(), lock);
        }
    }
    out.insert("src/listener.rs".to_string(), emit_listener_rs(&ir.hyper));
    if ir.has_tls() {
        out.insert("src/tls.rs".to_string(), emit_tls_rs(&ir.hyper));
    }
    if ir.has_telemetry() {
        out.insert("src/otel.rs".to_string(), otel::emit_otel_rs(ir));
    }
    if ir.has_otel_collector() {
        out.insert("src/otel_collector.rs".to_string(), otel::emit_otel_collector_rs(ir));
    }
    if ir.has_layers() {
        let eff_layers = effective_layers(ir);
        let svc_name = ir.has_telemetry().then(|| otel::resolve_service_name(ir));
        let mut layers_rs = emit_axum_layers_rs_with_otel(
            &eff_layers,
            ir.force_ssl,
            ir.has_telemetry(),
            svc_name.as_deref(),
        );
        if axum_layers_has_format_extension(&eff_layers) {
            let mut route_paths: Vec<String> = ir
                .routes
                .iter()
                .map(|r| routes::axum_route_path(&r.path))
                .collect();
            for sf in &ir.serve_files {
                route_paths.push(routes::axum_route_path(&sf.path));
            }
            for ch in &ir.t7c.channels {
                route_paths.push(routes::axum_route_path(&ch.path));
            }
            for wh in &ir.t7c.inbound_webhooks {
                route_paths.push(routes::axum_route_path(&wh.path));
            }
            if let Some(ref cable) = ir.cable {
                route_paths.push(routes::axum_route_path(&cable.path));
            }
            let static_prefixes: Vec<String> = ir
                .statics
                .iter()
                .map(|s| s.mount.trim_end_matches('/').to_string())
                .filter(|p| !p.is_empty() && p != "/")
                .collect();
            emit_axum_format_extension_fn(&mut layers_rs, &route_paths, &static_prefixes);
        }
        out.insert("src/layers.rs".to_string(), layers_rs);
    }
    if ir.has_sql() {
        out.insert("src/db.rs".to_string(), emit_db_rs_with_otel(&ir.sql, ir.has_telemetry()));
    }
    if model_behavior::ir_has_model_behavior(ir) {
        out.insert("src/model_methods.rs".to_string(), model_behavior::emit_model_methods_rs(ir));
    }
    if ir.html.has_locales() {
        out.insert("src/i18n.rs".to_string(), i18n::emit_i18n_rs(ir));
    }
    if ir.has_views() && !ir.cp5c.routing.api_only {
        let mut html_ir = ir.html.clone();
        html_ir.options.turbo_frame_layout = ir.turbo_frame_layout.clone();
        html_ir.options.secret_settings = ir
            .settings
            .iter()
            .map(|s| (s.name.clone(), (s.env.clone(), s.default.clone())))
            .collect();
        out.insert("src/views.rs".to_string(), emit_views_rs(&html_ir));
    }
    if crate::ir_sanitizer::ir_needs_sanitizer(ir) {
        out.insert("src/sanitizer.rs".to_string(), sanitizer::emit_sanitizer_rs(ir));
    }
    if ir.has_jobs() {
        out.insert("src/jobs.rs".to_string(), emit_jobs_rs_with_otel(&ir.jobs, ir.has_telemetry()));
    }
    if !ir.jobs.jobs.is_empty() || !ir.jobs.mailers.is_empty() || ir.t6.has_storage_analyzers() {
        out.insert("src/job_handlers.rs".to_string(), jobs_dispatch::emit_job_handlers_rs(ir));
    }
    if ir.has_dev_mail_inbox() {
        out.insert("src/mail_inbox.rs".to_string(), mail_inbox::emit_mail_inbox_rs(ir));
    }
    if ir.has_storage() {
        out.insert("src/storage.rs".to_string(), storage::emit_storage_rs(ir));
        if ir.t6.has_direct_uploads() { out.insert("src/storage_routes.rs".to_string(), storage_presign::emit_storage_routes_rs(ir)); }
    }
    if ir.has_cache() {
        out.insert("src/cache.rs".to_string(), cache::emit_cache_rs(ir));
    }
    if ir.proxy_fallback.is_some() {
        out.insert("src/proxy_fallback.rs".to_string(), proxy_fallback::emit_proxy_fallback_rs(ir));
    }
    if ir.legacy_session.is_some() {
        out.insert("src/legacy_session.rs".to_string(), legacy_session::emit_legacy_session_rs(ir));
    }
    if ir.needs_http_client() {
        out.insert("src/http_client.rs".to_string(), http_client::emit_http_client_rs(ir));
    }
    if ir.has_channels() {
        out.insert("src/realtime.rs".to_string(), realtime::emit_realtime_rs(ir));
    }
    if ir.has_web_push() {
        out.insert("src/web_push.rs".to_string(), web_push::emit_web_push_rs(ir));
    }
    if ir.has_webhooks() {
        out.insert("src/webhooks.rs".to_string(), webhooks::emit_webhooks_rs(ir));
    }
    if has_web_rt {
        out.insert("src/web_runtime.rs".to_string(), web_runtime::emit_web_runtime_rs(ir));
    }
    if credentials::needs_credentials_module(ir) {
        out.insert("src/credentials.rs".to_string(), credentials::emit_credentials_rs(ir));
    }
    if ir.has_auth() {
        out.insert("src/auth_crypto.rs".to_string(), auth_crypto::emit_auth_crypto_rs(ir));
        out.insert("src/auth.rs".to_string(), auth_runtime::emit_auth_rs(ir));
    }
    if has_rails_crypto {
        out.insert("src/rails_crypto.rs".to_string(), rails_crypto::emit_rails_crypto_rs(ir));
    }
    if has_active_storage {
        out.insert("src/active_storage.rs".to_string(), active_storage::emit_active_storage_rs());
    }
    if has_image_variant {
        out.insert("src/image_variant.rs".to_string(), image_variant::emit_image_variant_rs());
    }
    if has_opengraph {
        out.insert("src/opengraph.rs".to_string(), opengraph::emit_opengraph_rs());
    }
    if ir.has_cable() {
        out.insert("src/cable.rs".to_string(), cable::emit_cable_rs(ir));
    }
    if ir.has_services() {
        out.insert("src/services.rs".to_string(), services::emit_services_rs(ir));
    }
    let (uses_ct_eq, uses_secret, uses_sha256_hex) = (secret_rt::ir_uses_ct_eq(ir), secret_rt::ir_uses_secret_types(ir), secret_rt::ir_uses_sha256_hex(ir));
    let has_secret_rt = uses_ct_eq || uses_secret || uses_sha256_hex;
    if has_secret_rt { out.insert("src/secret_rt.rs".to_string(), secret_rt::emit_secret_rt(uses_ct_eq, uses_secret, uses_sha256_hex)); }
    if !ir.cp5c.helpers.is_empty() { out.insert("src/helpers.rs".to_string(), helpers::emit_helpers_rs(ir)); }
    if !ir.cp5c.bindings.is_empty() { out.insert("src/bindings.rs".to_string(), bindings::emit_bindings_rs(ir)); }
    out.insert("src/routes.rs".to_string(), routes_rs);
    cp5c_runtime::add_modules(ir, &mut out);
    out.insert("src/main.rs".to_string(), emit_main_rs(ir, has_web_rt, has_secret_rt));
    out
}

pub(crate) fn effective_layers(ir: &AxumIr) -> Vec<TowerLayerSpec> {
    let mut layers = ir.layers.clone();
    if ir.cp5c.routing.api_only { layers.retain(|l| l.kind != LayerKind::Csrf); }
    let (has_webhooks, has_digests) = (ir.has_inbound_webhooks(), !ir.html.options.asset_digests.is_empty());
    if !has_webhooks && !has_digests { return layers; }
    for layer in &mut layers {
        if has_webhooks && matches!(layer.kind, LayerKind::Csrf | LayerKind::FetchMetadata) {
            let mut existing: Vec<String> = layer.options.get("skip_paths")
                .map(|raw| raw.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect())
                .unwrap_or_default();
            for wh in &ir.t7c.inbound_webhooks {
                if !existing.iter().any(|p| p == &wh.path) { existing.push(wh.path.clone()); }
            }
            if !existing.is_empty() { layer.options.insert("skip_paths".to_string(), existing.join(",")); }
        }
        if has_digests && layer.kind == LayerKind::RackDefaults {
            if let Some(raw) = layer.options.get("preload").cloned() {
                let rewritten = crate::propshaft::rewrite_preload_csv(&raw, &ir.html.options.asset_digests);
                if !rewritten.is_empty() { layer.options.insert("preload".to_string(), rewritten); }
            }
        }
    }
    layers
}

fn emit_main_rs(ir: &AxumIr, has_web_rt: bool, has_secret_rt: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-axum for `{}` ({}).", ir.name, ir.version);
    out.push_str("mod listener;\n");
    if ir.has_telemetry() { out.push_str("#[allow(dead_code)]\npub mod otel;\n"); }
    if ir.has_otel_collector() { out.push_str("#[allow(dead_code)]\npub mod otel_collector;\n"); }
    if ir.has_tls() { out.push_str("mod tls;\n"); }
    if ir.has_layers() { out.push_str("mod layers;\n"); }
    if ir.has_sql() { out.push_str("mod db;\n"); }
    if model_behavior::ir_has_model_behavior(ir) { out.push_str("mod model_methods;\n"); }
    if ir.html.has_locales() { out.push_str("mod i18n;\n"); }
    if ir.has_views() && !ir.cp5c.routing.api_only { out.push_str("mod views;\n"); }
    if crate::ir_sanitizer::ir_needs_sanitizer(ir) { out.push_str("mod sanitizer;\n"); }
    if ir.has_jobs() { out.push_str("mod jobs;\n"); }
    if !ir.jobs.jobs.is_empty() || !ir.jobs.mailers.is_empty() || ir.t6.has_storage_analyzers() { out.push_str("mod job_handlers;\n"); }
    if ir.has_dev_mail_inbox() { out.push_str("mod mail_inbox;\n"); }
    if ir.has_storage() { out.push_str("mod storage;\n"); }
    if ir.t6.has_direct_uploads() { out.push_str("mod storage_routes;\n"); }
    if ir.has_cache() { out.push_str("mod cache;\n"); }
    if ir.proxy_fallback.is_some() { out.push_str("#[allow(dead_code)]\nmod proxy_fallback;\n"); }
    if ir.needs_http_client() { out.push_str("#[allow(dead_code)]\nmod http_client;\n"); }
    if ir.has_channels() { out.push_str("mod realtime;\n"); }
    if ir.has_web_push() { out.push_str("mod web_push;\n"); }
    if ir.has_webhooks() { out.push_str("mod webhooks;\n"); }
    if has_web_rt { out.push_str("mod web_runtime;\n"); }
    if credentials::needs_credentials_module(ir) { out.push_str("mod credentials;\n"); }
    if ir.has_auth() { out.push_str("mod auth_crypto;\nmod auth;\n"); }
    if ir.has_services() { out.push_str("mod services;\n"); }
    if !ir.cp5c.helpers.is_empty() { out.push_str("#[allow(dead_code)]\nmod helpers;\n"); }
    if !ir.cp5c.bindings.is_empty() { out.push_str("#[allow(dead_code)]\nmod bindings;\n"); }
    if ir.legacy_session.is_some() { out.push_str("#[allow(dead_code)]\nmod legacy_session;\n"); }
    if crate::ir_cable::ir_uses_rails_crypto(ir)
        || crate::ir_cable::ir_uses_bcrypt(ir)
        || active_storage::ir_uses_active_storage(ir)
    {
        out.push_str("#[allow(dead_code)]\nmod rails_crypto;\n");
    }
    if active_storage::ir_uses_active_storage(ir) {
        out.push_str("#[allow(dead_code)]\nmod active_storage;\n");
    }
    if image_variant::ir_uses_image_variant(ir) {
        out.push_str("#[allow(dead_code)]\nmod image_variant;\n");
    }
    if opengraph::ir_uses_opengraph(ir) {
        out.push_str("#[allow(dead_code)]\nmod opengraph;\n");
    }
    if ir.has_cable() {
        out.push_str("#[allow(dead_code)]\nmod cable;\n");
    }
    if has_secret_rt { out.push_str("mod secret_rt;\n"); }
    out.push_str("mod routes;\n\n");
    out.push_str(&cp5c_runtime::main_module_decls(ir));

    helpers::emit_tokio_runtime_helpers(&mut out);
    out.push_str("async fn run_inner() -> Result<(), Box<dyn std::error::Error>> {\n");
    if ir.sql.database.is_some() {
        out.push_str("    if std::env::args().nth(1).as_deref() == Some(\"--schema-check\") {\n");
        out.push_str("        match db::schema_check().await {\n");
        out.push_str("            Ok(n) => {\n");
        out.push_str("                println!(\"schema-check ok ({n} statements verified)\");\n");
        out.push_str("                return Ok(());\n");
        out.push_str("            }\n");
        out.push_str("            Err(e) => {\n");
        out.push_str("                eprintln!(\"schema-check failed: {e}\");\n");
        out.push_str("                std::process::exit(2);\n");
        out.push_str("            }\n");
        out.push_str("        }\n");
        out.push_str("    }\n");
    }
    if ir.has_tls() {
        out.push_str("    tls::init_crypto_provider().map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
    }
    if ir.has_layers() && !ir.cp5c.routing.api_only && axum_layers_has_csrf(&ir.layers) {
        out.push_str("    if let Err(e) = layers::init_csrf_key() {\n");
        out.push_str("        eprintln!(\"csrf init failed: {e}\");\n");
        out.push_str("        std::process::exit(2);\n");
        out.push_str("    }\n");
    }
    if ir.needs_web_crypto() {
        out.push_str("    if let Err(e) = web_runtime::init_web_keys() {\n");
        out.push_str("        eprintln!(\"web crypto init failed: {e}\");\n");
        out.push_str("        std::process::exit(2);\n");
        out.push_str("    }\n");
    }
    if !ir.settings.is_empty() {
        out.push_str("    if let Err(e) = credentials::init_settings_fail_closed() {\n");
        out.push_str("        eprintln!(\"settings init failed: {e}\");\n");
        out.push_str("        std::process::exit(2);\n");
        out.push_str("    }\n");
    }
    if ir.has_credentials() {
        out.push_str("    if let Err(e) = credentials::init_credentials() {\n");
        out.push_str("        eprintln!(\"credentials init failed: {e}\");\n");
        out.push_str("        std::process::exit(2);\n");
        out.push_str("    }\n");
    }
    if bindings::has_binding_states(ir) {
        out.push_str("    if let Err(e) = bindings::init_bindings() {\n        eprintln!(\"bindings init failed: {e}\");\n        std::process::exit(2);\n    }\n");
    }
    if ir.has_auth() {
        out.push_str("    if let Err(e) = auth::init_auth() {\n");
        out.push_str("        eprintln!(\"auth init failed: {e}\");\n");
        out.push_str("        std::process::exit(2);\n");
        out.push_str("    }\n");
    }
    model_r2b::emit_encrypts_startup(ir, &mut out);
    if ir.sql.database.is_some() {
        out.push_str("    let mut db_handle = db::open_db().await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
        out.push_str("    let _ = db::run_migrations(&mut db_handle).await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
        out.push_str("    let _ = db::prepare_all_queries(&mut db_handle).await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
        out.push_str("    let db = std::sync::Arc::new(db_handle);\n");
    } else if ir.has_sql() {
        out.push_str("    let mut db_handle = db::open_db().map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
        out.push_str("    let _ = db::run_migrations(&mut db_handle);\n");
    }
    let sql_adapter = ir.sql.database.as_ref().map(|d| d.adapter);
    if ir.has_response_cache() && sql_adapter == Some(SqlAdapter::Sqlite) {
        out.push_str("    crate::db::register_write_notifier(crate::response_cache::bump_write_gen);\n");
    }
    if ir.has_storage() {
        out.push_str("    if let Ok(svc) = storage::StorageService::from_env() { storage::init_storage(svc); }\n");
    }
    if let Some(ref c) = ir.t6.cache {
        match c.backend {
            CacheBackend::Memory => out.push_str("    cache::init_cache(cache::SokuryuCache::new(cache::CACHE_DEFAULT_TTL_SECS, cache::CACHE_MAX_ENTRIES));\n"),
            CacheBackend::Sqlite => {
                if sql_adapter == Some(SqlAdapter::Sqlite) {
                    out.push_str("    let t6_cache = cache::SokuryuCache::open(&db.target, cache::CACHE_DEFAULT_TTL_SECS).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
                } else {
                    out.push_str("    let cache_db_path = std::env::var(\"SOKURYU_CACHE_DB\").unwrap_or_else(|_| \":memory:\".to_string());\n");
                    out.push_str("    let t6_cache = cache::SokuryuCache::open(&cache_db_path, cache::CACHE_DEFAULT_TTL_SECS).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
                }
                out.push_str("    cache::init_cache(t6_cache);\n");
            }
            CacheBackend::Mysql => {
                if sql_adapter == Some(SqlAdapter::Mysql) {
                    out.push_str("    let t6_cache = cache::SokuryuCache::new(db.pool().clone(), cache::CACHE_DEFAULT_TTL_SECS);\n");
                } else {
                    out.push_str("    let cache_url = std::env::var(\"DATABASE_URL\").map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
                    out.push_str("    let cache_pool = ::sqlx::MySqlPool::connect(&cache_url).await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
                    out.push_str("    let t6_cache = cache::SokuryuCache::new(cache_pool, cache::CACHE_DEFAULT_TTL_SECS);\n");
                }
                out.push_str("    t6_cache.init_schema().await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
                out.push_str("    cache::init_cache(t6_cache);\n");
            }
            CacheBackend::Postgres => {
                pg_wiring::emit_cache_startup(&mut out, sql_adapter == Some(SqlAdapter::Postgres));
            }
        }
    }
    view_bridge::emit_fragment_cache_startup(&mut out, ir);
    let has_job_handlers = !ir.jobs.jobs.is_empty() || !ir.jobs.mailers.is_empty() || ir.t6.has_storage_analyzers();
    let has_bg_tasks = ir.has_jobs() && (has_job_handlers || !ir.jobs.crons.is_empty());
    if ir.has_jobs() {
        match ir.jobs.backend {
            JobsBackend::Memory => {
                out.push_str("    let job_store = jobs::DurableJobStore::new();\n");
                out.push_str("    job_store.init_schema().map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
            }
            JobsBackend::Sqlite => {
                if sql_adapter == Some(SqlAdapter::Sqlite) {
                    out.push_str("    let job_store = jobs::DurableJobStore::open(&db.target).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
                } else {
                    out.push_str("    let jobs_db_path = std::env::var(\"SOKURYU_JOBS_DB\").unwrap_or_else(|_| \":memory:\".to_string());\n");
                    out.push_str("    let job_store = jobs::DurableJobStore::open(&jobs_db_path).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
                }
                out.push_str("    job_store.init_schema().map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
            }
            JobsBackend::Mysql => {
                if sql_adapter == Some(SqlAdapter::Mysql) {
                    out.push_str("    let job_store = jobs::DurableJobStore::new(db.pool().clone());\n");
                } else {
                    out.push_str("    let jobs_url = std::env::var(\"DATABASE_URL\").map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
                    out.push_str("    let jobs_pool = ::sqlx::MySqlPool::connect(&jobs_url).await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
                    out.push_str("    let job_store = jobs::DurableJobStore::new(jobs_pool);\n");
                }
                out.push_str("    job_store.init_schema().await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
            }
            JobsBackend::Postgres => {
                pg_wiring::emit_jobs_startup(&mut out, sql_adapter == Some(SqlAdapter::Postgres));
            }
        }
        out.push_str("    routes::init_job_store(job_store.clone());\n");
        out.push_str("    let mail_inbox = jobs::SharedMailInbox::new();\n");
        out.push_str("    routes::init_mail_inbox(mail_inbox.clone());\n");
        if has_bg_tasks {
            out.push_str("    let (jobs_shutdown_tx, jobs_shutdown_rx) = ::tokio::sync::watch::channel(false);\n");
        }
        if has_job_handlers {
            let mut queues: Vec<String> = Vec::new();
            for j in &ir.jobs.jobs {
                if !queues.contains(&j.queue) {
                    queues.push(j.queue.clone());
                }
            }
            if !ir.jobs.mailers.is_empty() && !queues.contains(&"mailers".to_string()) {
                queues.push("mailers".to_string());
            }
            if ir.t6.has_storage_analyzers() && !queues.contains(&"analyzers".to_string()) { queues.push("analyzers".to_string()); }
            let q_lits: Vec<String> = queues.iter().map(|q| format!("String::from(\"{q}\")")).collect();
            let handler = if ir.sql.database.is_some() {
                "job_handlers::AppJobHandler::new(db.clone())"
            } else {
                "job_handlers::AppJobHandler::new()"
            };
            let use_sokuryu_worker = !ir.jobs.mailers.is_empty() || ir.t6.has_storage_analyzers()
                || ir.jobs.jobs.iter().any(|j| {
                    !j.retry_on.is_empty()
                        || !j.discard_on.is_empty()
                        || j.concurrency.is_some()
                        || !j.steps.is_empty()
                        || j.priority != 0
                });
            let worker_fn = if use_sokuryu_worker {
                "job_handlers::spawn_sokuryu_worker_loop"
            } else {
                "jobs::spawn_async_worker_loop"
            };
            let _ = writeln!(
                out,
                "    let worker_handle = {worker_fn}(job_store.clone(), vec![{}], std::sync::Arc::new({handler}), jobs_shutdown_rx.clone());",
                q_lits.join(", "),
            );
        }
        if !ir.jobs.crons.is_empty() {
            out.push_str("    let cron_handle = jobs::spawn_cron_loop(job_store.clone(), jobs_shutdown_rx.clone());\n");
        }
    }
    if ir.has_otel_collector() {
        otel::emit_main_collector_init(&mut out, ir);
    }
    let mut base_app = if ir.sql.database.is_some() {
        "routes::router(db)".to_string()
    } else {
        "routes::router()".to_string()
    };
    if ir.has_dev_mail_inbox() {
        base_app.push_str(".merge(mail_inbox::mail_inbox_router(mail_inbox))");
    }
    if ir.has_otel_collector() {
        base_app.push_str(".merge(otel_collector::otel_collector_router(__otel_collector))");
    }
    if ir.t6.has_direct_uploads() { base_app.push_str(".merge(storage_routes::direct_upload_router())"); }
    if ir.has_layers() {
        let _ = writeln!(out, "    let app = layers::apply_layers({base_app});");
        if ir.has_response_cache() {
            out.push_str("    let app = app.layer(axum::middleware::from_fn(crate::response_cache::cache_middleware));\n");
        }
    } else {
        let _ = writeln!(out, "    let app = {base_app};");
    }
    if ir.has_layers() && axum_layers_has_format_extension(&ir.layers) {
        out.push_str("    let app = layers::apply_format_extension(app);\n");
    }
    out.push_str("    let tcp = listener::bind_tcp_listener().await?;\n");
    if ir.has_layers() && axum_layers_needs_outer_method_override(&ir.layers) {
        out.push_str("    use axum::ServiceExt as _;\n");
        out.push_str("    let app = layers::apply_outer_layers(app);\n");
        out.push_str("    axum::serve(tcp, app.into_make_service())\n");
    } else {
        out.push_str("    axum::serve(tcp, app)\n");
    }
    if has_bg_tasks || ir.has_cable() {
        out.push_str("        .with_graceful_shutdown(async move {\n");
        out.push_str("            listener::shutdown_signal().await;\n");
        if has_bg_tasks {
            out.push_str("            let _ = jobs_shutdown_tx.send(true);\n");
        }
        if ir.has_cable() {
            out.push_str("            crate::cable::cable_stop();\n");
        }
        out.push_str("        })\n");
    } else {
        out.push_str("        .with_graceful_shutdown(listener::shutdown_signal())\n");
    }
    out.push_str("        .await?;\n");
    if ir.has_jobs() && has_job_handlers {
        out.push_str("    let _ = worker_handle.await;\n");
    }
    if ir.has_jobs() && !ir.jobs.crons.is_empty() {
        out.push_str("    let _ = cron_handle.await;\n");
    }
    out.push_str("    Ok(())\n}\n\n");
    helpers::emit_tokio_main_entry(&mut out);
    out.push_str(&cp5c_runtime::emit_law_tests(ir));
    out
}

fn sanitize_crate_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        format!("r2r_axum_{out}")
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::files;
    use crate::compile;

    #[test]
    fn emitted_cargo_toml_sets_release_lto_without_panic_abort() {
        let ir = compile("app.rbst", "application \"perf_app\" do\n  get \"/\" do\n    text \"ok\"\n  end\nend\n").unwrap();
        let emitted = files(&ir);
        let cargo = emitted.get("Cargo.toml").expect("Cargo.toml");
        assert!(cargo.contains("[profile.release]\nlto = \"thin\"\ncodegen-units = 1"), "cargo:\n{cargo}");
        assert!(!cargo.contains("panic = \"abort\""), "cargo:\n{cargo}");
    }
}