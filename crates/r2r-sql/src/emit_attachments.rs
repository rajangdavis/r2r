use crate::emit::{rust_str_lit, to_snake};
use crate::ir::{SqlAdapter, SqlIr};
use crate::model::AttachmentKind;
use std::fmt::Write as _;

const SQLITE_ATTACHMENTS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS r2r_storage_blobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  storage_key TEXT NOT NULL UNIQUE,
  filename TEXT NOT NULL,
  content_type TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  checksum_sha256 TEXT NOT NULL,
  service_name TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS r2r_storage_attachments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  record_type TEXT NOT NULL,
  record_id INTEGER NOT NULL,
  blob_id INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (blob_id) REFERENCES r2r_storage_blobs(id)
);
CREATE INDEX IF NOT EXISTS idx_r2r_storage_attachments_record ON r2r_storage_attachments (record_type, record_id, name);
";

const MYSQL_ATTACHMENTS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS r2r_storage_blobs (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  storage_key VARCHAR(255) NOT NULL UNIQUE,
  filename VARCHAR(255) NOT NULL,
  content_type VARCHAR(255) NOT NULL,
  byte_size BIGINT NOT NULL,
  checksum_sha256 VARCHAR(128) NOT NULL,
  service_name VARCHAR(64) NOT NULL,
  created_at VARCHAR(64) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS r2r_storage_attachments (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  name VARCHAR(128) NOT NULL,
  record_type VARCHAR(128) NOT NULL,
  record_id BIGINT NOT NULL,
  blob_id BIGINT NOT NULL,
  created_at VARCHAR(64) NOT NULL,
  INDEX idx_r2r_storage_attachments_record (record_type, record_id, name),
  CONSTRAINT fk_r2r_storage_attachments_blob_id FOREIGN KEY (blob_id) REFERENCES r2r_storage_blobs(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
";

const POSTGRES_ATTACHMENTS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS r2r_storage_blobs (
  id BIGSERIAL PRIMARY KEY,
  storage_key VARCHAR(255) NOT NULL UNIQUE,
  filename VARCHAR(255) NOT NULL,
  content_type VARCHAR(255) NOT NULL,
  byte_size BIGINT NOT NULL,
  checksum_sha256 VARCHAR(128) NOT NULL,
  service_name VARCHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS r2r_storage_attachments (
  id BIGSERIAL PRIMARY KEY,
  name VARCHAR(128) NOT NULL,
  record_type VARCHAR(128) NOT NULL,
  record_id BIGINT NOT NULL,
  blob_id BIGINT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT fk_r2r_storage_attachments_blob_id FOREIGN KEY (blob_id) REFERENCES r2r_storage_blobs(id)
);
CREATE INDEX IF NOT EXISTS idx_r2r_storage_attachments_record ON r2r_storage_attachments (record_type, record_id, name);
";

/// Emit deterministic storage blob & attachment metadata DDL for adapter.
pub fn emit_attachments_ddl(adapter: SqlAdapter) -> &'static str {
    match adapter {
        SqlAdapter::Sqlite => SQLITE_ATTACHMENTS_DDL,
        SqlAdapter::Mysql => MYSQL_ATTACHMENTS_DDL,
        SqlAdapter::Postgres => POSTGRES_ATTACHMENTS_DDL,
    }
}

/// Emit StorageBlob, StorageAttachment, and typed per-model attachment helpers
/// when any model in ir declares has_one_attached or has_many_attached.
pub fn emit_model_attachments(ir: &SqlIr) -> String {
    if !ir.has_attachments() {
        return String::new();
    }
    let mut out = String::new();
    emit_attachment_types(&mut out);
    let adapter = ir.database.as_ref().map(|d| d.adapter);
    match adapter {
        Some(SqlAdapter::Sqlite) => emit_sqlite_attachment_runtime(&mut out),
        Some(SqlAdapter::Mysql) => emit_mysql_attachment_runtime(&mut out),
        Some(SqlAdapter::Postgres) => emit_postgres_attachment_runtime(&mut out),
        None => emit_none_attachment_runtime(&mut out),
    }
    for m in &ir.models {
        if m.attachments.is_empty() {
            continue;
        }
        let model_snake = to_snake(&m.name);
        let record_type = rust_str_lit(&m.name);
        for att in &m.attachments {
            emit_attachment_fns(&mut out, adapter, &m.name, &model_snake, &record_type, att);
        }
    }
    out
}

fn emit_attachment_fns(
    out: &mut String,
    adapter: Option<SqlAdapter>,
    model_name: &str,
    model_snake: &str,
    record_type: &str,
    att: &crate::model::AttachmentSpec,
) {
    let att_lit = rust_str_lit(&att.name);
    let label = rust_str_lit(&format!("{model_name}.{}", att.name));
    let allowed: Vec<String> = att.content_types.iter().map(|ct| rust_str_lit(ct)).collect();
    let allowed_slice = format!("&[{}]", allowed.join(", "));
    let max_expr = att.max_bytes.map_or_else(|| "None".to_string(), |n| format!("Some({n}usize)"));
    let replace = matches!(att.kind, AttachmentKind::HasOne);

    let _ = writeln!(out, "#[allow(clippy::too_many_arguments)]");
    let _ = writeln!(out, "pub async fn attach_{model_snake}_{}(handle: &DbHandle, record_id: i64, storage_key: &str, filename: &str, content_type: &str, byte_size: i64, checksum_sha256: &str, service_name: &str) -> Result<StorageBlob, String> {{", att.name);
    let _ = writeln!(out, "    validate_attachment_meta({label}, storage_key, content_type, byte_size, {allowed_slice}, {max_expr})?;");
    match adapter {
        Some(SqlAdapter::Sqlite) => { let _ = writeln!(out, "    sqlite_attach_blob(handle, {record_type}, {att_lit}, {replace}, record_id, storage_key, filename, content_type, byte_size, checksum_sha256, service_name)"); }
        Some(SqlAdapter::Mysql) => { let _ = writeln!(out, "    mysql_attach_blob(handle, {record_type}, {att_lit}, {replace}, record_id, storage_key, filename, content_type, byte_size, checksum_sha256, service_name).await"); }
        Some(SqlAdapter::Postgres) => { let _ = writeln!(out, "    pg_attach_blob(handle, {record_type}, {att_lit}, {replace}, record_id, storage_key, filename, content_type, byte_size, checksum_sha256, service_name).await"); }
        None => { let _ = writeln!(out, "    none_attach_blob(handle, {record_type}, {att_lit}, record_id, storage_key, filename, content_type, byte_size, checksum_sha256, service_name)"); }
    }
    let _ = writeln!(out, "}}\n");

    match att.kind {
        AttachmentKind::HasOne => {
            let _ = writeln!(out, "pub async fn find_{model_snake}_{}(handle: &DbHandle, record_id: i64) -> Result<Option<StorageBlob>, String> {{", att.name);
            match adapter {
                Some(SqlAdapter::Sqlite) => { let _ = writeln!(out, "    sqlite_find_blob(handle, {record_type}, {att_lit}, record_id)"); }
                Some(SqlAdapter::Mysql) => { let _ = writeln!(out, "    mysql_find_blob(handle, {record_type}, {att_lit}, record_id).await"); }
                Some(SqlAdapter::Postgres) => { let _ = writeln!(out, "    pg_find_blob(handle, {record_type}, {att_lit}, record_id).await"); }
                None => { let _ = writeln!(out, "    let _ = (handle, record_id); Err(\"no database adapter configured\".to_string())"); }
            }
            let _ = writeln!(out, "}}\n");
        }
        AttachmentKind::HasMany => {
            let _ = writeln!(out, "pub async fn list_{model_snake}_{}(handle: &DbHandle, record_id: i64) -> Result<Vec<StorageBlob>, String> {{", att.name);
            match adapter {
                Some(SqlAdapter::Sqlite) => { let _ = writeln!(out, "    sqlite_list_blobs(handle, {record_type}, {att_lit}, record_id)"); }
                Some(SqlAdapter::Mysql) => { let _ = writeln!(out, "    mysql_list_blobs(handle, {record_type}, {att_lit}, record_id).await"); }
                Some(SqlAdapter::Postgres) => { let _ = writeln!(out, "    pg_list_blobs(handle, {record_type}, {att_lit}, record_id).await"); }
                None => { let _ = writeln!(out, "    let _ = (handle, record_id); Err(\"no database adapter configured\".to_string())"); }
            }
            let _ = writeln!(out, "}}\n");
        }
    }

    let _ = writeln!(out, "pub async fn purge_{model_snake}_{}(handle: &DbHandle, record_id: i64) -> Result<Vec<String>, String> {{", att.name);
    match adapter {
        Some(SqlAdapter::Sqlite) => { let _ = writeln!(out, "    sqlite_purge_blobs(handle, {record_type}, {att_lit}, record_id)"); }
        Some(SqlAdapter::Mysql) => { let _ = writeln!(out, "    mysql_purge_blobs(handle, {record_type}, {att_lit}, record_id).await"); }
        Some(SqlAdapter::Postgres) => { let _ = writeln!(out, "    pg_purge_blobs(handle, {record_type}, {att_lit}, record_id).await"); }
        None => { let _ = writeln!(out, "    let _ = (handle, record_id); Err(\"no database adapter configured\".to_string())"); }
    }
    let _ = writeln!(out, "}}\n");
}

fn emit_attachment_types(out: &mut String) {
    out.push_str(r##"
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageBlob {
    pub id: i64,
    pub storage_key: String,
    pub filename: String,
    pub content_type: String,
    pub byte_size: i64,
    pub checksum_sha256: String,
    pub service_name: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageAttachment {
    pub id: i64,
    pub name: String,
    pub record_type: String,
    pub record_id: i64,
    pub blob_id: i64,
    pub created_at: String,
}

#[allow(dead_code)]
fn validate_attachment_meta(label: &str, storage_key: &str, content_type: &str, byte_size: i64, allowed_types: &[&str], max_bytes: Option<usize>) -> Result<(), String> {
    if storage_key.trim().is_empty() {
        return Err(format!("attachment '{label}' requires a non-empty storage_key"));
    }
    if byte_size < 0 {
        return Err(format!("attachment '{label}' byte_size must be >= 0"));
    }
    if let Some(limit) = max_bytes {
        if (byte_size as u64) > (limit as u64) {
            return Err(format!("attachment '{label}' exceeds max_bytes ({limit}): got {byte_size}"));
        }
    }
    if !allowed_types.is_empty() && !allowed_types.iter().any(|allowed| *allowed == content_type) {
        return Err(format!("attachment '{label}' content_type '{content_type}' is not allowed"));
    }
    Ok(())
}
"##);
}

fn emit_sqlite_attachment_runtime(out: &mut String) {
    out.push_str(r##"
#[allow(dead_code)]
fn decode_storage_blob(row: &::rusqlite::Row<'_>) -> ::rusqlite::Result<StorageBlob> {
    Ok(StorageBlob {
        id: row.get::<_, i64>(0)?,
        storage_key: row.get::<_, String>(1)?,
        filename: row.get::<_, String>(2)?,
        content_type: row.get::<_, String>(3)?,
        byte_size: row.get::<_, i64>(4)?,
        checksum_sha256: row.get::<_, String>(5)?,
        service_name: row.get::<_, String>(6)?,
        created_at: row.get::<_, String>(7)?,
    })
}

#[allow(dead_code, clippy::too_many_arguments)]
fn sqlite_attach_blob(handle: &DbHandle, record_type: &str, name: &str, replace_existing: bool, record_id: i64, storage_key: &str, filename: &str, content_type: &str, byte_size: i64, checksum_sha256: &str, service_name: &str) -> Result<StorageBlob, String> {
    let mut conn = handle.lock_writer()?;
    let tx = conn.transaction().map_err(|e| format!("attachment tx begin: {e}"))?;
    tx.execute("INSERT INTO r2r_storage_blobs (storage_key, filename, content_type, byte_size, checksum_sha256, service_name) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", (storage_key, filename, content_type, byte_size, checksum_sha256, service_name))
        .map_err(|e| format!("insert storage blob: {e}"))?;
    let blob = tx.query_row("SELECT id, storage_key, filename, content_type, byte_size, checksum_sha256, service_name, created_at FROM r2r_storage_blobs WHERE storage_key = ?1", (storage_key,), decode_storage_blob)
        .map_err(|e| format!("load storage blob: {e}"))?;
    if replace_existing {
        tx.execute("DELETE FROM r2r_storage_attachments WHERE record_type = ?1 AND record_id = ?2 AND name = ?3", (record_type, record_id, name))
            .map_err(|e| format!("replace storage attachment: {e}"))?;
    }
    tx.execute("INSERT INTO r2r_storage_attachments (name, record_type, record_id, blob_id) VALUES (?1, ?2, ?3, ?4)", (name, record_type, record_id, blob.id))
        .map_err(|e| format!("insert storage attachment: {e}"))?;
    tx.commit().map_err(|e| format!("attachment tx commit: {e}"))?;
    Ok(blob)
}

#[allow(dead_code)]
fn sqlite_find_blob(handle: &DbHandle, record_type: &str, name: &str, record_id: i64) -> Result<Option<StorageBlob>, String> {
    let conn = handle.lock_reader()?;
    let mut stmt = conn.prepare_cached("SELECT b.id, b.storage_key, b.filename, b.content_type, b.byte_size, b.checksum_sha256, b.service_name, b.created_at FROM r2r_storage_blobs b INNER JOIN r2r_storage_attachments a ON a.blob_id = b.id WHERE a.record_type = ?1 AND a.record_id = ?2 AND a.name = ?3 ORDER BY a.id DESC LIMIT 1")
        .map_err(|e| format!("prepare find attachment: {e}"))?;
    match stmt.query_row((record_type, record_id, name), decode_storage_blob) {
        Ok(blob) => Ok(Some(blob)),
        Err(::rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(format!("find attachment: {e}")),
    }
}

#[allow(dead_code)]
fn sqlite_list_blobs(handle: &DbHandle, record_type: &str, name: &str, record_id: i64) -> Result<Vec<StorageBlob>, String> {
    let conn = handle.lock_reader()?;
    let mut stmt = conn.prepare_cached("SELECT b.id, b.storage_key, b.filename, b.content_type, b.byte_size, b.checksum_sha256, b.service_name, b.created_at FROM r2r_storage_blobs b INNER JOIN r2r_storage_attachments a ON a.blob_id = b.id WHERE a.record_type = ?1 AND a.record_id = ?2 AND a.name = ?3 ORDER BY a.id ASC")
        .map_err(|e| format!("prepare list attachments: {e}"))?;
    let rows = stmt.query_map((record_type, record_id, name), decode_storage_blob).map_err(|e| format!("list attachments: {e}"))?;
    let mut out = Vec::new();
    for item in rows { out.push(item.map_err(|e| format!("list attachments row: {e}"))?); }
    Ok(out)
}

#[allow(dead_code)]
fn sqlite_purge_blobs(handle: &DbHandle, record_type: &str, name: &str, record_id: i64) -> Result<Vec<String>, String> {
    let mut conn = handle.lock_writer()?;
    let tx = conn.transaction().map_err(|e| format!("purge tx begin: {e}"))?;
    let mut candidates: Vec<(i64, String)> = Vec::new();
    {
        let mut stmt = tx.prepare_cached("SELECT b.id, b.storage_key FROM r2r_storage_blobs b INNER JOIN r2r_storage_attachments a ON a.blob_id = b.id WHERE a.record_type = ?1 AND a.record_id = ?2 AND a.name = ?3")
            .map_err(|e| format!("prepare purge lookup: {e}"))?;
        let rows = stmt.query_map((record_type, record_id, name), |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| format!("purge lookup: {e}"))?;
        for item in rows { candidates.push(item.map_err(|e| format!("purge lookup row: {e}"))?); }
    }
    tx.execute("DELETE FROM r2r_storage_attachments WHERE record_type = ?1 AND record_id = ?2 AND name = ?3", (record_type, record_id, name))
        .map_err(|e| format!("delete attachments: {e}"))?;
    let mut seen_ids: Vec<i64> = Vec::new();
    let mut orphaned: Vec<String> = Vec::new();
    for (blob_id, storage_key) in candidates {
        if seen_ids.contains(&blob_id) { continue; }
        seen_ids.push(blob_id);
        let refs: i64 = tx.query_row("SELECT COUNT(*) FROM r2r_storage_attachments WHERE blob_id = ?1", (blob_id,), |r| r.get(0))
            .map_err(|e| format!("count blob refs: {e}"))?;
        if refs == 0 {
            tx.execute("DELETE FROM r2r_storage_blobs WHERE id = ?1", (blob_id,)).map_err(|e| format!("delete orphaned blob: {e}"))?;
            orphaned.push(storage_key);
        }
    }
    tx.commit().map_err(|e| format!("purge tx commit: {e}"))?;
    Ok(orphaned)
}
"##);
}

fn emit_mysql_attachment_runtime(out: &mut String) {
    out.push_str(r##"
#[allow(dead_code)]
fn decode_storage_blob(row: &::sqlx::mysql::MySqlRow) -> Result<StorageBlob, ::sqlx::Error> {
    Ok(StorageBlob {
        id: ::sqlx::Row::try_get::<i64, _>(row, "id")?,
        storage_key: db_get_string(row, "storage_key")?,
        filename: db_get_string(row, "filename")?,
        content_type: db_get_string(row, "content_type")?,
        byte_size: ::sqlx::Row::try_get::<i64, _>(row, "byte_size")?,
        checksum_sha256: db_get_string(row, "checksum_sha256")?,
        service_name: db_get_string(row, "service_name")?,
        created_at: db_get_string(row, "created_at")?,
    })
}

#[allow(dead_code, clippy::too_many_arguments)]
async fn mysql_attach_blob(handle: &DbHandle, record_type: &str, name: &str, replace_existing: bool, record_id: i64, storage_key: &str, filename: &str, content_type: &str, byte_size: i64, checksum_sha256: &str, service_name: &str) -> Result<StorageBlob, String> {
    let mut tx = handle.pool().begin().await.map_err(|e| format!("attachment tx begin: {e}"))?;
    ::sqlx::query("INSERT INTO r2r_storage_blobs (storage_key, filename, content_type, byte_size, checksum_sha256, service_name, created_at) VALUES (?, ?, ?, ?, ?, ?, CAST(NOW() AS CHAR))")
        .bind(storage_key).bind(filename).bind(content_type).bind(byte_size).bind(checksum_sha256).bind(service_name)
        .execute(&mut *tx).await.map_err(|e| format!("insert storage blob: {e}"))?;
    let row = ::sqlx::query("SELECT id, storage_key, filename, content_type, byte_size, checksum_sha256, service_name, created_at FROM r2r_storage_blobs WHERE storage_key = ?")
        .bind(storage_key).fetch_one(&mut *tx).await.map_err(|e| format!("load storage blob: {e}"))?;
    let blob = decode_storage_blob(&row).map_err(|e| format!("decode storage blob: {e}"))?;
    if replace_existing {
        ::sqlx::query("DELETE FROM r2r_storage_attachments WHERE record_type = ? AND record_id = ? AND name = ?")
            .bind(record_type).bind(record_id).bind(name)
            .execute(&mut *tx).await.map_err(|e| format!("replace storage attachment: {e}"))?;
    }
    ::sqlx::query("INSERT INTO r2r_storage_attachments (name, record_type, record_id, blob_id, created_at) VALUES (?, ?, ?, ?, CAST(NOW() AS CHAR))")
        .bind(name).bind(record_type).bind(record_id).bind(blob.id)
        .execute(&mut *tx).await.map_err(|e| format!("insert storage attachment: {e}"))?;
    tx.commit().await.map_err(|e| format!("attachment tx commit: {e}"))?;
    Ok(blob)
}

#[allow(dead_code)]
async fn mysql_find_blob(handle: &DbHandle, record_type: &str, name: &str, record_id: i64) -> Result<Option<StorageBlob>, String> {
    let row = ::sqlx::query("SELECT b.id, b.storage_key, b.filename, b.content_type, b.byte_size, b.checksum_sha256, b.service_name, b.created_at FROM r2r_storage_blobs b INNER JOIN r2r_storage_attachments a ON a.blob_id = b.id WHERE a.record_type = ? AND a.record_id = ? AND a.name = ? ORDER BY a.id DESC LIMIT 1")
        .bind(record_type).bind(record_id).bind(name)
        .fetch_optional(handle.pool()).await.map_err(|e| format!("find attachment: {e}"))?;
    row.as_ref().map(decode_storage_blob).transpose().map_err(|e| format!("decode attachment: {e}"))
}

#[allow(dead_code)]
async fn mysql_list_blobs(handle: &DbHandle, record_type: &str, name: &str, record_id: i64) -> Result<Vec<StorageBlob>, String> {
    let rows = ::sqlx::query("SELECT b.id, b.storage_key, b.filename, b.content_type, b.byte_size, b.checksum_sha256, b.service_name, b.created_at FROM r2r_storage_blobs b INNER JOIN r2r_storage_attachments a ON a.blob_id = b.id WHERE a.record_type = ? AND a.record_id = ? AND a.name = ? ORDER BY a.id ASC")
        .bind(record_type).bind(record_id).bind(name)
        .fetch_all(handle.pool()).await.map_err(|e| format!("list attachments: {e}"))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows { out.push(decode_storage_blob(row).map_err(|e| format!("decode attachment: {e}"))?); }
    Ok(out)
}

#[allow(dead_code)]
async fn mysql_purge_blobs(handle: &DbHandle, record_type: &str, name: &str, record_id: i64) -> Result<Vec<String>, String> {
    let mut tx = handle.pool().begin().await.map_err(|e| format!("purge tx begin: {e}"))?;
    let rows = ::sqlx::query("SELECT b.id, b.storage_key FROM r2r_storage_blobs b INNER JOIN r2r_storage_attachments a ON a.blob_id = b.id WHERE a.record_type = ? AND a.record_id = ? AND a.name = ?")
        .bind(record_type).bind(record_id).bind(name)
        .fetch_all(&mut *tx).await.map_err(|e| format!("purge lookup: {e}"))?;
    let mut candidates: Vec<(i64, String)> = Vec::with_capacity(rows.len());
    for row in &rows {
        let blob_id: i64 = ::sqlx::Row::try_get(row, "id").map_err(|e| format!("purge blob id: {e}"))?;
        let key = db_get_string(row, "storage_key").map_err(|e| format!("purge blob key: {e}"))?;
        candidates.push((blob_id, key));
    }
    ::sqlx::query("DELETE FROM r2r_storage_attachments WHERE record_type = ? AND record_id = ? AND name = ?")
        .bind(record_type).bind(record_id).bind(name)
        .execute(&mut *tx).await.map_err(|e| format!("delete attachments: {e}"))?;
    let mut seen_ids: Vec<i64> = Vec::new();
    let mut orphaned: Vec<String> = Vec::new();
    for (blob_id, storage_key) in candidates {
        if seen_ids.contains(&blob_id) { continue; }
        seen_ids.push(blob_id);
        let row = ::sqlx::query("SELECT COUNT(*) FROM r2r_storage_attachments WHERE blob_id = ?")
            .bind(blob_id).fetch_one(&mut *tx).await.map_err(|e| format!("count blob refs: {e}"))?;
        let refs: i64 = ::sqlx::Row::try_get(&row, 0usize).map_err(|e| format!("decode blob refs: {e}"))?;
        if refs == 0 {
            ::sqlx::query("DELETE FROM r2r_storage_blobs WHERE id = ?").bind(blob_id).execute(&mut *tx).await.map_err(|e| format!("delete orphaned blob: {e}"))?;
            orphaned.push(storage_key);
        }
    }
    tx.commit().await.map_err(|e| format!("purge tx commit: {e}"))?;
    Ok(orphaned)
}
"##);
}

fn emit_postgres_attachment_runtime(out: &mut String) {
    out.push_str(r##"
#[allow(dead_code)]
fn decode_storage_blob(row: &::sqlx::postgres::PgRow) -> Result<StorageBlob, ::sqlx::Error> {
    Ok(StorageBlob {
        id: ::sqlx::Row::try_get::<i64, _>(row, "id")?,
        storage_key: pg_get_string(row, "storage_key")?,
        filename: pg_get_string(row, "filename")?,
        content_type: pg_get_string(row, "content_type")?,
        byte_size: ::sqlx::Row::try_get::<i64, _>(row, "byte_size")?,
        checksum_sha256: pg_get_string(row, "checksum_sha256")?,
        service_name: pg_get_string(row, "service_name")?,
        created_at: pg_get_string(row, "created_at")?,
    })
}

#[allow(dead_code, clippy::too_many_arguments)]
async fn pg_attach_blob(handle: &DbHandle, record_type: &str, name: &str, replace_existing: bool, record_id: i64, storage_key: &str, filename: &str, content_type: &str, byte_size: i64, checksum_sha256: &str, service_name: &str) -> Result<StorageBlob, String> {
    let mut tx = handle.pool().begin().await.map_err(|e| format!("attachment tx begin: {e}"))?;
    let row = ::sqlx::query("INSERT INTO r2r_storage_blobs (storage_key, filename, content_type, byte_size, checksum_sha256, service_name) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (storage_key) DO UPDATE SET filename = EXCLUDED.filename, content_type = EXCLUDED.content_type, byte_size = EXCLUDED.byte_size, checksum_sha256 = EXCLUDED.checksum_sha256, service_name = EXCLUDED.service_name RETURNING id, storage_key, filename, content_type, byte_size, checksum_sha256, service_name, created_at")
        .bind(storage_key).bind(filename).bind(content_type).bind(byte_size).bind(checksum_sha256).bind(service_name)
        .fetch_one(&mut *tx).await.map_err(|e| format!("insert storage blob: {e}"))?;
    let blob = decode_storage_blob(&row).map_err(|e| format!("decode storage blob: {e}"))?;
    if replace_existing {
        ::sqlx::query("DELETE FROM r2r_storage_attachments WHERE record_type = $1 AND record_id = $2 AND name = $3")
            .bind(record_type).bind(record_id).bind(name)
            .execute(&mut *tx).await.map_err(|e| format!("replace storage attachment: {e}"))?;
    }
    ::sqlx::query("INSERT INTO r2r_storage_attachments (name, record_type, record_id, blob_id) VALUES ($1, $2, $3, $4)")
        .bind(name).bind(record_type).bind(record_id).bind(blob.id)
        .execute(&mut *tx).await.map_err(|e| format!("insert storage attachment: {e}"))?;
    tx.commit().await.map_err(|e| format!("attachment tx commit: {e}"))?;
    Ok(blob)
}

#[allow(dead_code)]
async fn pg_find_blob(handle: &DbHandle, record_type: &str, name: &str, record_id: i64) -> Result<Option<StorageBlob>, String> {
    let row = ::sqlx::query("SELECT b.id, b.storage_key, b.filename, b.content_type, b.byte_size, b.checksum_sha256, b.service_name, b.created_at FROM r2r_storage_blobs b INNER JOIN r2r_storage_attachments a ON a.blob_id = b.id WHERE a.record_type = $1 AND a.record_id = $2 AND a.name = $3 ORDER BY a.id DESC LIMIT 1")
        .bind(record_type).bind(record_id).bind(name)
        .fetch_optional(handle.pool()).await.map_err(|e| format!("find attachment: {e}"))?;
    row.as_ref().map(decode_storage_blob).transpose().map_err(|e| format!("decode attachment: {e}"))
}

#[allow(dead_code)]
async fn pg_list_blobs(handle: &DbHandle, record_type: &str, name: &str, record_id: i64) -> Result<Vec<StorageBlob>, String> {
    let rows = ::sqlx::query("SELECT b.id, b.storage_key, b.filename, b.content_type, b.byte_size, b.checksum_sha256, b.service_name, b.created_at FROM r2r_storage_blobs b INNER JOIN r2r_storage_attachments a ON a.blob_id = b.id WHERE a.record_type = $1 AND a.record_id = $2 AND a.name = $3 ORDER BY a.id ASC")
        .bind(record_type).bind(record_id).bind(name)
        .fetch_all(handle.pool()).await.map_err(|e| format!("list attachments: {e}"))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows { out.push(decode_storage_blob(row).map_err(|e| format!("decode attachment: {e}"))?); }
    Ok(out)
}

#[allow(dead_code)]
async fn pg_purge_blobs(handle: &DbHandle, record_type: &str, name: &str, record_id: i64) -> Result<Vec<String>, String> {
    let mut tx = handle.pool().begin().await.map_err(|e| format!("purge tx begin: {e}"))?;
    let rows = ::sqlx::query("SELECT b.id, b.storage_key FROM r2r_storage_blobs b INNER JOIN r2r_storage_attachments a ON a.blob_id = b.id WHERE a.record_type = $1 AND a.record_id = $2 AND a.name = $3")
        .bind(record_type).bind(record_id).bind(name)
        .fetch_all(&mut *tx).await.map_err(|e| format!("purge lookup: {e}"))?;
    let mut candidates: Vec<(i64, String)> = Vec::with_capacity(rows.len());
    for row in &rows {
        let blob_id: i64 = ::sqlx::Row::try_get(row, "id").map_err(|e| format!("purge blob id: {e}"))?;
        let key = pg_get_string(row, "storage_key").map_err(|e| format!("purge blob key: {e}"))?;
        candidates.push((blob_id, key));
    }
    ::sqlx::query("DELETE FROM r2r_storage_attachments WHERE record_type = $1 AND record_id = $2 AND name = $3")
        .bind(record_type).bind(record_id).bind(name)
        .execute(&mut *tx).await.map_err(|e| format!("delete attachments: {e}"))?;
    let mut seen_ids: Vec<i64> = Vec::new();
    let mut orphaned: Vec<String> = Vec::new();
    for (blob_id, storage_key) in candidates {
        if seen_ids.contains(&blob_id) { continue; }
        seen_ids.push(blob_id);
        let row = ::sqlx::query("SELECT COUNT(*) FROM r2r_storage_attachments WHERE blob_id = $1")
            .bind(blob_id).fetch_one(&mut *tx).await.map_err(|e| format!("count blob refs: {e}"))?;
        let refs: i64 = ::sqlx::Row::try_get(&row, 0usize).map_err(|e| format!("decode blob refs: {e}"))?;
        if refs == 0 {
            ::sqlx::query("DELETE FROM r2r_storage_blobs WHERE id = $1").bind(blob_id).execute(&mut *tx).await.map_err(|e| format!("delete orphaned blob: {e}"))?;
            orphaned.push(storage_key);
        }
    }
    tx.commit().await.map_err(|e| format!("purge tx commit: {e}"))?;
    Ok(orphaned)
}
"##);
}

fn emit_none_attachment_runtime(out: &mut String) {
    out.push_str(r##"
#[allow(dead_code, clippy::too_many_arguments)]
fn none_attach_blob(_handle: &DbHandle, _record_type: &str, _name: &str, _record_id: i64, _storage_key: &str, _filename: &str, _content_type: &str, _byte_size: i64, _checksum_sha256: &str, _service_name: &str) -> Result<StorageBlob, String> {
    Err("no database adapter configured".to_string())
}
"##);
}
