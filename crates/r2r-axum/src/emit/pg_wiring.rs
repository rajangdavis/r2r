//! Postgres wiring helpers shared by `emit/mod.rs`: sqlx feature merging,
//! startup pool sharing, and the unvetted-lockfile gate.

use crate::ir::AxumIr;
use crate::ir_t6::CacheBackend;
use r2r_jobs::JobsBackend;
use r2r_sql::SqlAdapter;

fn sqlx_features(ir: &AxumIr) -> Vec<&'static str> {
    let mut feats: Vec<&'static str> = Vec::new();
    if ir.has_sql() {
        if let Some(db) = ir.sql.database.as_ref() {
            match db.adapter {
                SqlAdapter::Mysql => feats.push("mysql"),
                SqlAdapter::Postgres => feats.push("postgres"),
                SqlAdapter::Sqlite => {}
            }
        }
    }
    if ir.has_jobs() {
        match ir.jobs.backend {
            JobsBackend::Mysql => feats.push("mysql"),
            JobsBackend::Postgres => feats.push("postgres"),
            JobsBackend::Memory | JobsBackend::Sqlite => {}
        }
    }
    if ir.has_cache() {
        if let Some(c) = ir.t6.cache.as_ref() {
            match c.backend {
                CacheBackend::Mysql => feats.push("mysql"),
                CacheBackend::Postgres => feats.push("postgres"),
                CacheBackend::Memory | CacheBackend::Sqlite => {}
            }
        }
    }
    feats
}

/// Merge every active sqlx consumer into one `sqlx` dependency spec. A plain /
/// SQLite app has no consumers and gets `None`; a MySQL app reproduces the exact
/// legacy feature list, while a MySQL+Postgres app retains both drivers.
pub(crate) fn sqlx_dep_spec(ir: &AxumIr) -> Option<String> {
    let mut feats = sqlx_features(ir);
    if feats.is_empty() {
        return None;
    }
    feats.push("runtime-tokio");
    feats.push("tls-rustls-ring-webpki");
    feats.sort_unstable();
    feats.dedup();
    let quoted: Vec<String> = feats.iter().map(|f| format!("\"{f}\"")).collect();
    Some(format!(
        "{{ version = \"0.9\", default-features = false, features = [{}] }}",
        quoted.join(", ")
    ))
}

/// True when any SQL adapter, jobs backend, or cache backend uses Postgres.
pub(crate) fn postgres_active(ir: &AxumIr) -> bool {
    sqlx_features(ir).contains(&"postgres")
}

/// Emit cache startup: share the pool when `sql_adapter` is Postgres, else connect.
pub(crate) fn emit_cache_startup(out: &mut String, shares_db: bool) {
    if shares_db {
        out.push_str("    let t6_cache = cache::SokuryuCache::new(db.pool().clone(), cache::CACHE_DEFAULT_TTL_SECS);\n");
    } else {
        out.push_str("    let cache_url = std::env::var(\"DATABASE_URL\").map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
        out.push_str("    let cache_pool = ::sqlx::PgPool::connect(&cache_url).await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
        out.push_str("    let t6_cache = cache::SokuryuCache::new(cache_pool, cache::CACHE_DEFAULT_TTL_SECS);\n");
    }
    out.push_str("    t6_cache.init_schema().await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
    out.push_str("    cache::init_cache(t6_cache);\n");
}

/// Emit jobs startup: share the pool when `sql_adapter` is Postgres, else connect.
pub(crate) fn emit_jobs_startup(out: &mut String, shares_db: bool) {
    if shares_db {
        out.push_str("    let job_store = jobs::DurableJobStore::new(db.pool().clone());\n");
    } else {
        out.push_str("    let jobs_url = std::env::var(\"DATABASE_URL\").map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
        out.push_str("    let jobs_pool = ::sqlx::PgPool::connect(&jobs_url).await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
        out.push_str("    let job_store = jobs::DurableJobStore::new(jobs_pool);\n");
    }
    out.push_str("    job_store.init_schema().await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;\n");
}
