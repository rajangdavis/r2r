//! PostgreSQL-backed `SokuryuCache` runtime emitted into the generated `src/cache.rs`
//! for `cache :postgres`. Kept in a sibling module so `emit/cache.rs` stays bounded.

pub(crate) const CACHE_POSTGRES_RUNTIME: &str = r##"
#[derive(Clone)]
pub struct SokuryuCache {
    pool: ::sqlx::PgPool,
    default_ttl_secs: u64,
    namespace: String,
    race_condition_ttl_secs: u64,
    flights: SingleFlight,
}

impl SokuryuCache {
    pub fn new(pool: ::sqlx::PgPool, default_ttl_secs: u64) -> Self {
        Self {
            pool,
            default_ttl_secs: default_ttl_secs.max(1),
            namespace: CACHE_NAMESPACE.to_string(),
            race_condition_ttl_secs: CACHE_RACE_CONDITION_TTL_SECS,
            flights: SingleFlight::new(),
        }
    }
    pub fn with_namespace(mut self, ns: impl Into<String>) -> Self { self.namespace = ns.into(); self }
    pub fn with_race_condition_ttl(mut self, secs: u64) -> Self { self.race_condition_ttl_secs = secs; self }
    pub async fn init_schema(&self) -> Result<(), String> {
        for stmt in R2R_CACHE_DDL.split(';') {
            let stmt = stmt.trim();
            if stmt.is_empty() { continue; }
            ::sqlx::query(::sqlx::AssertSqlSafe(stmt.to_string())).execute(&self.pool).await.map_err(|e| format!("cache postgres init: {e}"))?;
        }
        Ok(())
    }
    async fn read_raw_scoped(&self, full_key: &str) -> Option<String> {
        let now = now_unix_secs();
        ::sqlx::query_scalar::<_, String>("SELECT value_json FROM r2r_cache_entries WHERE cache_key = $1 AND expires_at > $2").bind(full_key).bind(now).fetch_optional(&self.pool).await.ok()?
    }
    async fn write_raw_scoped(&self, full_key: &str, value_json: String, ttl_secs: Option<u64>) -> Result<(), String> {
        let ttl = ttl_secs.unwrap_or(self.default_ttl_secs).max(1).min(i64::MAX as u64) as i64;
        let expires_at = now_unix_secs().saturating_add(ttl);
        ::sqlx::query("INSERT INTO r2r_cache_entries (cache_key, value_json, expires_at) VALUES ($1, $2, $3) ON CONFLICT (cache_key) DO UPDATE SET value_json = EXCLUDED.value_json, expires_at = EXCLUDED.expires_at")
            .bind(full_key).bind(value_json).bind(expires_at).execute(&self.pool).await.map_err(|e| format!("cache postgres write `{full_key}`: {e}"))?;
        Ok(())
    }
    pub async fn read_raw(&self, key: &str) -> Option<String> { self.read_raw_scoped(&scoped_cache_key(&self.namespace, None, key)).await }
    pub async fn write_raw(&self, key: &str, value_json: String, ttl_secs: Option<u64>) -> Result<(), String> { self.write_raw_scoped(&scoped_cache_key(&self.namespace, None, key), value_json, ttl_secs).await }
    pub async fn delete(&self, key: &str) -> bool {
        let full_key = scoped_cache_key(&self.namespace, None, key);
        ::sqlx::query("DELETE FROM r2r_cache_entries WHERE cache_key = $1").bind(full_key).execute(&self.pool).await.is_ok_and(|r| r.rows_affected() > 0)
    }
    pub async fn sweep_expired(&self) -> usize {
        let now = now_unix_secs();
        ::sqlx::query("DELETE FROM r2r_cache_entries WHERE expires_at <= $1").bind(now).execute(&self.pool).await.map(|r| r.rows_affected() as usize).unwrap_or(0)
    }
    pub async fn read_versioned<T: serde::de::DeserializeOwned>(&self, key: &str, version: Option<&str>) -> Option<T> {
        let raw = self.read_raw_scoped(&scoped_cache_key(&self.namespace, None, key)).await?;
        match decode_envelope::<T>(&raw, version, now_unix_secs()) { DecodedEntry::Fresh(v) => Some(v), _ => None }
    }
    pub async fn write_with_options<T: serde::Serialize>(&self, key: &str, value: &T, opts: &CacheFetchOptions) -> Result<(), String> {
        let full_key = scoped_cache_key(&self.namespace, opts.namespace.as_deref(), key);
        let ttl = opts.expires_in.unwrap_or(self.default_ttl_secs).max(1);
        let race_ttl = opts.race_condition_ttl.unwrap_or(self.race_condition_ttl_secs);
        let soft_exp = now_unix_secs().saturating_add(ttl.min(i64::MAX as u64) as i64);
        let payload = encode_envelope(value, opts.version.as_deref(), soft_exp)?;
        self.write_raw_scoped(&full_key, payload, Some(ttl.saturating_add(race_ttl))).await
    }
    pub async fn write_versioned<T: serde::Serialize>(&self, key: &str, value: &T, ttl_secs: Option<u64>, version: Option<&str>) -> Result<(), String> {
        self.write_with_options(key, value, &CacheFetchOptions { expires_in: ttl_secs, version: version.map(str::to_string), ..Default::default() }).await
    }
    pub async fn read<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> { self.read_versioned(key, None).await }
    pub async fn write<T: serde::Serialize>(&self, key: &str, value: &T, ttl_secs: Option<u64>) -> Result<(), String> { self.write_versioned(key, value, ttl_secs, None).await }
    pub async fn fetch_with_options<T, F, Fut>(&self, key: &str, opts: CacheFetchOptions, compute: F) -> Result<T, String>
    where T: serde::Serialize + serde::de::DeserializeOwned, F: FnOnce() -> Fut, Fut: std::future::Future<Output = Result<T, String>> {
        impl_sokuryu_cache_fetch_body!(async, self, key, opts, compute)
    }
    pub async fn fetch<T, F, Fut>(&self, key: &str, ttl_secs: Option<u64>, compute: F) -> Result<T, String>
    where T: serde::Serialize + serde::de::DeserializeOwned, F: FnOnce() -> Fut, Fut: std::future::Future<Output = Result<T, String>> {
        self.fetch_with_options(key, CacheFetchOptions { expires_in: ttl_secs, ..Default::default() }, compute).await
    }
}

pub fn global() -> &'static SokuryuCache {
    GLOBAL_CACHE.get().expect("SokuryuCache::init_cache must be called at startup for Postgres backend")
}
"##;
