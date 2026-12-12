//! Declarative SQL surface parsing for MCP servers (database, schema,
//! migrations, table, record, query, and execute), delegating the heavy
//! lifting to r2r-sql so generated servers adjust only their own IR.

use crate::reader::decl::bad_loc;
use crate::reader::fragments::DeclEntry;
use r2r_core::diagnostic::CompileError;
use r2r_core::packs::{PackRefKind, PackSymbol};
use r2r_core::prism_util::{self, ParsedFile};
use r2r_sql::{ExecuteSpec, QuerySpec, SchemaSpec, SqlIr};
use std::collections::BTreeMap;
use std::path::Path;

/// SQL-only declarations recognised inside an mcp block (or a pack block).
pub const SQL_DECLS: &[&str] = &["database", "schema", "migrations", "table", "query", "execute"];

/// Parsed SQL surface plus lookup maps handed to body lowering.
pub struct SqlSurface {
    pub ir: SqlIr,
    pub queries: BTreeMap<String, QuerySpec>,
    pub executes: BTreeMap<String, ExecuteSpec>,
    pub pack_symbols: Vec<PackSymbol>,
}

/// Returns true when any SQL declaration is present (enabling SQL-mode record parsing).
pub fn is_sql_mode(entries: &[DeclEntry<'_>]) -> bool {
    entries.iter().any(|e| SQL_DECLS.contains(&e.dsl.name.as_str()))
}

/// Parse the SQL surface (if any) and validate it with r2r-sql.
pub fn parse_sql_surface<'a>(
    path: &str,
    source: &str,
    name: &str,
    version: &str,
    pure_dsl: bool,
    entries: &[DeclEntry<'a>],
    parsed_units: &[ParsedFile<'a>],
) -> Result<Option<SqlSurface>, CompileError> {
    if !is_sql_mode(entries) {
        return Ok(None);
    }
    let mut ir = SqlIr::empty(name.to_string(), version.to_string(), path.to_string());
    ir.pure_dsl = pure_dsl;
    let mut database_seen = false;
    let mut pack_symbols = Vec::new();
    for entry in entries {
        let u = &parsed_units[entry.unit_idx];
        let up = u.path.as_str();
        let us = u.source;
        let dsl = &entry.dsl;
        match dsl.name.as_str() {
            "database" => {
                if database_seen {
                    return Err(bad_loc(up, us, &dsl.loc, "E-SQL-DUP", "duplicate database declaration"));
                }
                ir.database = Some(r2r_sql::parse_database_call(up, us, dsl, &u.index)?);
                database_seen = true;
            }
            "schema" => {
                if ir.schema_path.is_some() {
                    return Err(bad_loc(up, us, &dsl.loc, "E-SQL-DUP", "duplicate schema declaration"));
                }
                let rel = dsl
                    .pos
                    .first()
                    .and_then(prism_util::as_string)
                    .ok_or_else(|| bad_loc(up, us, &dsl.loc, "E-SYNTAX", "schema requires a file path string"))?;
                validate_rel_asset(up, us, &dsl.loc, &rel, "E-SQL-SCHEMA", "schema")?;
                ir.schema_path = Some(rel);
            }
            "migrations" => {
                if ir.migrations.is_some() {
                    return Err(bad_loc(up, us, &dsl.loc, "E-SQL-DUP", "duplicate migrations declaration"));
                }
                let rel = dsl
                    .pos
                    .first()
                    .and_then(prism_util::as_string)
                    .ok_or_else(|| bad_loc(up, us, &dsl.loc, "E-SYNTAX", "migrations requires a directory string"))?;
                validate_rel_asset(up, us, &dsl.loc, &rel, "E-SQL-MIGRATIONS", "migrations")?;
                ir.migrations = Some(rel);
            }
            "table" => {
                let table = r2r_sql::parse_table_call(up, us, dsl, &u.index)?;
                ir.schema
                    .get_or_insert_with(|| SchemaSpec::empty(path))
                    .tables
                    .push(table);
            }
            "record" => {
                let rec = r2r_sql::parse_record_call(up, us, dsl, &u.index)?;
                if let Some(p) = entry.pack.as_deref() {
                    pack_symbols.push(PackSymbol { pack: p.to_string(), name: rec.name.clone(), line: rec.line });
                }
                ir.records.push(rec);
            }
            "query" => {
                let q = r2r_sql::parse_query_call(up, us, dsl, &u.index)?;
                if let Some(p) = entry.pack.as_deref() {
                    pack_symbols.push(PackSymbol { pack: p.to_string(), name: q.name.clone(), line: q.line });
                }
                ir.queries.push(q);
            }
            "execute" => {
                let ex = r2r_sql::parse_execute_call(up, us, dsl, &u.index)?;
                if let Some(p) = entry.pack.as_deref() {
                    pack_symbols.push(PackSymbol { pack: p.to_string(), name: ex.name.clone(), line: ex.line });
                }
                ir.executes.push(ex);
            }
            _ => {}
        }
    }
    if (!ir.queries.is_empty() || !ir.executes.is_empty()) && ir.database.is_none() {
        let entry = entries
            .iter()
            .find(|e| matches!(e.dsl.name.as_str(), "query" | "execute"))
            .expect("query/execute entry present");
        let u = &parsed_units[entry.unit_idx];
        return Err(bad_loc(
            &u.path,
            u.source,
            &entry.dsl.loc,
            "E-SQL-NO-DB",
            "query/execute require a database :sqlite, :mysql, or :postgres declaration",
        ));
    }
    if ir.schema_path.is_some() || ir.migrations.is_some() {
        r2r_sql::hydrate_sql_ir(path, &mut ir)?;
    }
    r2r_sql::validate_sql_ir(path, source, &ir)?;
    let queries = ir.queries.iter().cloned().map(|q| (q.name.clone(), q)).collect();
    let executes = ir.executes.iter().cloned().map(|e| (e.name.clone(), e)).collect();
    Ok(Some(SqlSurface { ir, queries, executes, pack_symbols }))
}

fn validate_rel_asset(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    rel: &str,
    code: &str,
    label: &str,
) -> Result<(), CompileError> {
    if rel.trim().is_empty() || rel.contains("..") || Path::new(rel).is_absolute() {
        return Err(bad_loc(
            path,
            source,
            loc,
            code,
            format!("{label} path must be a non-empty relative path"),
        ));
    }
    Ok(())
}

/// Extract `(table_name, PackRefKind)` references from a raw SQL statement,
/// adapting the shared r2r-sql table-access extractor to pack semantics.
pub(crate) fn sql_table_accesses(sql: &str) -> Vec<(String, PackRefKind)> {
    let access = r2r_sql::extract_sql_table_accesses(sql);
    access
        .reads
        .into_iter()
        .map(|t| (t, PackRefKind::TableRead))
        .chain(access.writes.into_iter().map(|t| (t, PackRefKind::TableWrite)))
        .collect()
}
