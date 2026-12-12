//! PostgreSQL-backed `TraxCache` runtime emitted into the generated `src/cache.rs`
//! for `cache :postgres`. Kept in a sibling module so `emit/cache.rs` stays bounded.

pub(crate) const CACHE_POSTGRES_RUNTIME: &str = r##"
#[derive(Clone)]
pub struct TraxCache {
    pool: ::sqlx::PgPool,
    default_ttl_secs: u64,
}

impl TraxCache {
    pub fn new(pool: ::sqlx::PgPool, default_ttl_secs: u64) -> Self {
        Self { pool, default_ttl_secs: default_ttl_secs.max(1) }
    }

    pub async fn init_schema(&self) -> Result<(), String> {
        for stmt in R2R_CACHE_DDL.split(';') {
            let stmt = stmt.trim();
            if stmt.is_empty() {
                continue;
            }
            ::sqlx::query(::sqlx::AssertSqlSafe(stmt.to_string()))
                .execute(&self.pool)
                .await
                .map_err(|e| format!("cache postgres init: {e}"))?;
        }
        Ok(())
    }

    pub async fn read_raw(&self, key: &str) -> Option<String> {
        let now = now_unix_secs();
        ::sqlx::query_scalar::<_, String>("SELECT value_json FROM r2r_cache_entries WHERE cache_key = $1 AND expires_at > $2")
            .bind(key)
            .bind(now)
            .fetch_optional(&self.pool)
            .await
            .ok()?
    }

    pub async fn write_raw(&self, key: &str, value_json: String, ttl_secs: Option<u64>) -> Result<(), String> {
        let ttl = ttl_secs.unwrap_or(self.default_ttl_secs).max(1).min(i64::MAX as u64) as i64;
        let expires_at = now_unix_secs().saturating_add(ttl);
        ::sqlx::query("INSERT INTO r2r_cache_entries (cache_key, value_json, expires_at) VALUES ($1, $2, $3) ON CONFLICT (cache_key) DO UPDATE SET value_json = EXCLUDED.value_json, expires_at = EXCLUDED.expires_at")
            .bind(key)
            .bind(value_json)
            .bind(expires_at)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("cache postgres write `{key}`: {e}"))?;
        Ok(())
    }

    pub async fn delete(&self, key: &str) -> bool {
        ::sqlx::query("DELETE FROM r2r_cache_entries WHERE cache_key = $1")
            .bind(key)
            .execute(&self.pool)
            .await
            .is_ok_and(|r| r.rows_affected() > 0)
    }

    pub async fn sweep_expired(&self) -> usize {
        let now = now_unix_secs();
        ::sqlx::query("DELETE FROM r2r_cache_entries WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map(|r| r.rows_affected() as usize)
            .unwrap_or(0)
    }

    pub async fn read<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> {
        let raw = self.read_raw(key).await?;
        serde_json::from_str(&raw).ok()
    }

    pub async fn write<T: serde::Serialize>(&self, key: &str, value: &T, ttl_secs: Option<u64>) -> Result<(), String> {
        let json = serde_json::to_string(value).map_err(|e| format!("cache serialize `{key}`: {e}"))?;
        self.write_raw(key, json, ttl_secs).await
    }

    pub async fn fetch<T, F, Fut>(&self, key: &str, ttl_secs: Option<u64>, compute: F) -> Result<T, String>
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T, String>>,
    {
        if let Some(hit) = self.read::<T>(key).await {
            return Ok(hit);
        }
        let val = compute().await?;
        self.write(key, &val, ttl_secs).await?;
        Ok(val)
    }
}

pub fn global() -> &'static TraxCache {
    GLOBAL_CACHE.get().expect("TraxCache::init_cache must be called at startup for Postgres backend")
}
"##;
