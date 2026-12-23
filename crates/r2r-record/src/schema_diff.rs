//! Structural SQL schema diff analyzer and deterministic SQLite/MySQL/PostgreSQL migration DDL emitter.

use crate::ir::SqlAdapter;
use crate::schema::{
    parse_schema_file, parse_table_call, parse_virtual_table_call, resolved_index_name,
    validate_schema, ForeignKeySpec, SchemaSpec, TableColumnSpec, TableIndexSpec, TableSpec,
    VirtualTableSpec,
};
use crate::schema_ddl::{
    emit_column_def, emit_create_index_ddl, emit_create_table_ddl, emit_create_virtual_table_ddl,
    format_default_literal, sql_col_type,
};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::prism_util::{DslCall, ParsedFile};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Structural difference between two `SchemaSpec` snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDiff {
    pub added_tables: Vec<TableSpec>,
    pub dropped_tables: Vec<String>,
    pub table_diffs: Vec<TableDiff>,
    pub added_virtual_tables: Vec<VirtualTableSpec>,
    pub dropped_virtual_tables: Vec<String>,
}

impl SchemaDiff {
    /// Return `true` when both schemas are structurally identical.
    pub fn is_empty(&self) -> bool {
        self.added_tables.is_empty()
            && self.dropped_tables.is_empty()
            && self.table_diffs.is_empty()
            && self.added_virtual_tables.is_empty()
            && self.dropped_virtual_tables.is_empty()
    }
}

/// Structural difference for a single table present in both schemas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableDiff {
    pub table: String,
    pub added_columns: Vec<TableColumnSpec>,
    pub dropped_columns: Vec<String>,
    pub altered_columns: Vec<ColumnDiff>,
    pub added_indexes: Vec<TableIndexSpec>,
    pub dropped_indexes: Vec<String>,
    pub added_foreign_keys: Vec<ForeignKeySpec>,
    pub dropped_foreign_keys: Vec<ForeignKeySpec>,
}

impl TableDiff {
    /// Return `true` when no columns, indexes, or foreign keys changed on this table.
    pub fn is_empty(&self) -> bool {
        self.added_columns.is_empty()
            && self.dropped_columns.is_empty()
            && self.altered_columns.is_empty()
            && self.added_indexes.is_empty()
            && self.dropped_indexes.is_empty()
            && self.added_foreign_keys.is_empty()
            && self.dropped_foreign_keys.is_empty()
    }
}

/// Before/after pair for a column whose semantic definition changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDiff {
    pub name: String,
    pub old: TableColumnSpec,
    pub new: TableColumnSpec,
}

/// Deterministic, adapter-specific migration plan emitted from a `SchemaDiff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPlan {
    pub adapter: SqlAdapter,
    pub statements: Vec<String>,
    pub warnings: Vec<String>,
    pub destructive: bool,
    pub requires_table_rebuild: bool,
}

impl MigrationPlan {
    /// Return `true` when there are no SQL statements to execute and no table rebuild is needed.
    pub fn is_empty(&self) -> bool {
        self.statements.is_empty() && !self.requires_table_rebuild
    }
}

fn columns_semantically_equal(a: &TableColumnSpec, b: &TableColumnSpec) -> bool {
    a.col_type == b.col_type
        && a.primary_key == b.primary_key
        && a.nullable == b.nullable
        && a.limit == b.limit
        && a.precision == b.precision
        && a.scale == b.scale
        && a.array_of == b.array_of
        && a.default == b.default
}

fn fks_semantically_equal(a: &ForeignKeySpec, b: &ForeignKeySpec) -> bool {
    a.column == b.column
        && a.references_table == b.references_table
        && a.references_column == b.references_column
        && a.on_delete == b.on_delete
}

fn vtabs_semantically_equal(a: &VirtualTableSpec, b: &VirtualTableSpec) -> bool {
    a.name == b.name && a.module == b.module && a.args == b.args
}

fn diff_table(old: &TableSpec, new: &TableSpec) -> TableDiff {
    let old_cols: BTreeMap<&str, &TableColumnSpec> =
        old.columns.iter().map(|c| (c.name.as_str(), c)).collect();
    let new_cols: BTreeMap<&str, &TableColumnSpec> =
        new.columns.iter().map(|c| (c.name.as_str(), c)).collect();

    let mut added_columns = Vec::new();
    let mut altered_columns = Vec::new();
    for col in &new.columns {
        match old_cols.get(col.name.as_str()) {
            None => added_columns.push(col.clone()),
            Some(old_col) if !columns_semantically_equal(old_col, col) => {
                altered_columns.push(ColumnDiff {
                    name: col.name.clone(),
                    old: (*old_col).clone(),
                    new: col.clone(),
                });
            }
            Some(_) => {}
        }
    }
    let dropped_columns: Vec<String> = old
        .columns
        .iter()
        .filter(|c| !new_cols.contains_key(c.name.as_str()))
        .map(|c| c.name.clone())
        .collect();

    let old_idxs: BTreeMap<String, &TableIndexSpec> = old
        .indexes
        .iter()
        .map(|i| (resolved_index_name(&old.name, i), i))
        .collect();
    let new_idxs: BTreeMap<String, &TableIndexSpec> = new
        .indexes
        .iter()
        .map(|i| (resolved_index_name(&new.name, i), i))
        .collect();

    let mut dropped_indexes = Vec::new();
    for idx in &old.indexes {
        let name = resolved_index_name(&old.name, idx);
        match new_idxs.get(&name) {
            None => dropped_indexes.push(name),
            Some(new_idx) if idx.columns != new_idx.columns || idx.unique != new_idx.unique => {
                dropped_indexes.push(name);
            }
            Some(_) => {}
        }
    }
    let mut added_indexes = Vec::new();
    for idx in &new.indexes {
        let name = resolved_index_name(&new.name, idx);
        match old_idxs.get(&name) {
            None => added_indexes.push(idx.clone()),
            Some(old_idx) if old_idx.columns != idx.columns || old_idx.unique != idx.unique => {
                added_indexes.push(idx.clone());
            }
            Some(_) => {}
        }
    }

    let dropped_foreign_keys: Vec<ForeignKeySpec> = old
        .foreign_keys
        .iter()
        .filter(|fk| !new.foreign_keys.iter().any(|n| fks_semantically_equal(fk, n)))
        .cloned()
        .collect();
    let added_foreign_keys: Vec<ForeignKeySpec> = new
        .foreign_keys
        .iter()
        .filter(|fk| !old.foreign_keys.iter().any(|o| fks_semantically_equal(o, fk)))
        .cloned()
        .collect();

    TableDiff {
        table: new.name.clone(),
        added_columns,
        dropped_columns,
        altered_columns,
        added_indexes,
        dropped_indexes,
        added_foreign_keys,
        dropped_foreign_keys,
    }
}

/// Compute a deterministic structural diff between `old` and `new` schema specifications.
pub fn diff_schemas(old: &SchemaSpec, new: &SchemaSpec) -> SchemaDiff {
    let old_tables: BTreeMap<&str, &TableSpec> =
        old.tables.iter().map(|t| (t.name.as_str(), t)).collect();
    let new_tables: BTreeMap<&str, &TableSpec> =
        new.tables.iter().map(|t| (t.name.as_str(), t)).collect();

    let mut added_tables = Vec::new();
    let mut table_diffs = Vec::new();
    for table in &new.tables {
        match old_tables.get(table.name.as_str()) {
            None => added_tables.push(table.clone()),
            Some(old_table) => {
                let td = diff_table(old_table, table);
                if !td.is_empty() {
                    table_diffs.push(td);
                }
            }
        }
    }
    let dropped_tables: Vec<String> = old
        .tables
        .iter()
        .filter(|t| !new_tables.contains_key(t.name.as_str()))
        .map(|t| t.name.clone())
        .collect();

    let old_vtabs: BTreeMap<&str, &VirtualTableSpec> =
        old.virtual_tables.iter().map(|v| (v.name.as_str(), v)).collect();
    let new_vtabs: BTreeMap<&str, &VirtualTableSpec> =
        new.virtual_tables.iter().map(|v| (v.name.as_str(), v)).collect();

    let mut dropped_virtual_tables = Vec::new();
    for vt in &old.virtual_tables {
        match new_vtabs.get(vt.name.as_str()) {
            None => dropped_virtual_tables.push(vt.name.clone()),
            Some(new_vt) if !vtabs_semantically_equal(vt, new_vt) => {
                dropped_virtual_tables.push(vt.name.clone());
            }
            Some(_) => {}
        }
    }
    let mut added_virtual_tables = Vec::new();
    for vt in &new.virtual_tables {
        match old_vtabs.get(vt.name.as_str()) {
            None => added_virtual_tables.push(vt.clone()),
            Some(old_vt) if !vtabs_semantically_equal(old_vt, vt) => {
                added_virtual_tables.push(vt.clone());
            }
            Some(_) => {}
        }
    }

    SchemaDiff {
        added_tables,
        dropped_tables,
        table_diffs,
        added_virtual_tables,
        dropped_virtual_tables,
    }
}

fn emit_altered_column(
    table: &str,
    cd: &ColumnDiff,
    adapter: SqlAdapter,
    statements: &mut Vec<String>,
    warnings: &mut Vec<String>,
    requires_table_rebuild: &mut bool,
) {
    match adapter {
        SqlAdapter::Postgres => {
            let old_ty = sql_col_type(adapter, &cd.old);
            let new_ty = sql_col_type(adapter, &cd.new);
            if old_ty != new_ty {
                statements.push(format!("ALTER TABLE {table} ALTER COLUMN {} TYPE {new_ty} USING {}::{new_ty};", cd.name, cd.name));
            }
            if cd.old.nullable != cd.new.nullable {
                if !cd.new.nullable {
                    statements.push(format!("ALTER TABLE {table} ALTER COLUMN {} SET NOT NULL;", cd.name));
                } else {
                    statements.push(format!("ALTER TABLE {table} ALTER COLUMN {} DROP NOT NULL;", cd.name));
                }
            }
            let old_def = cd.old.default.as_deref().and_then(|d| format_default_literal(adapter, &cd.old, d));
            let new_def = cd.new.default.as_deref().and_then(|d| format_default_literal(adapter, &cd.new, d));
            if old_def != new_def {
                match new_def {
                    Some(lit) => statements.push(format!("ALTER TABLE {table} ALTER COLUMN {} SET DEFAULT {lit};", cd.name)),
                    None => statements.push(format!("ALTER TABLE {table} ALTER COLUMN {} DROP DEFAULT;", cd.name)),
                }
            }
            if cd.old.primary_key != cd.new.primary_key {
                warnings.push(format!("Changing primary_key on `{table}.{}` requires manual primary key constraint migration", cd.name));
            }
        }
        SqlAdapter::Mysql => {
            if cd.old.primary_key != cd.new.primary_key {
                warnings.push(format!("Changing primary_key on `{table}.{}` requires manual primary key constraint migration", cd.name));
            }
            statements.push(format!("ALTER TABLE {table} MODIFY COLUMN {};", emit_column_def(adapter, &cd.new, false)));
        }
        SqlAdapter::Sqlite => {
            *requires_table_rebuild = true;
            warnings.push(format!("SQLite table rebuild required to alter {table}.{}", cd.name));
        }
    }
}

/// Emit an ordered, adapter-specific `MigrationPlan` from a `SchemaDiff`.
pub fn emit_migration_ddl(diff: &SchemaDiff, adapter: SqlAdapter) -> MigrationPlan {
    let mut statements = Vec::new();
    let mut warnings = Vec::new();
    let mut destructive = false;
    let mut requires_table_rebuild = false;

    for td in &diff.table_diffs {
        for idx_name in &td.dropped_indexes {
            match adapter {
                SqlAdapter::Sqlite | SqlAdapter::Postgres => statements.push(format!("DROP INDEX IF EXISTS {idx_name};")),
                SqlAdapter::Mysql => statements.push(format!("DROP INDEX {idx_name} ON {};", td.table)),
            }
        }
        for fk in &td.dropped_foreign_keys {
            match adapter {
                SqlAdapter::Postgres => statements.push(format!("ALTER TABLE {} DROP CONSTRAINT IF EXISTS fk_{}_{};", td.table, td.table, fk.column)),
                SqlAdapter::Mysql => statements.push(format!("ALTER TABLE {} DROP FOREIGN KEY fk_{}_{};", td.table, td.table, fk.column)),
                SqlAdapter::Sqlite => {
                    requires_table_rebuild = true;
                    warnings.push(format!("SQLite table rebuild required to drop foreign key {}.{}", td.table, fk.column));
                }
            }
        }
    }

    for table in &diff.added_tables {
        statements.push(emit_create_table_ddl(table, adapter));
    }

    for td in &diff.table_diffs {
        for col in &td.added_columns {
            if !col.nullable && col.default.is_none() {
                warnings.push(format!("Adding NOT NULL column `{}.{}` without DEFAULT will fail on non-empty tables", td.table, col.name));
            }
            statements.push(format!("ALTER TABLE {} ADD COLUMN {};", td.table, emit_column_def(adapter, col, false)));
        }
        for cd in &td.altered_columns {
            emit_altered_column(&td.table, cd, adapter, &mut statements, &mut warnings, &mut requires_table_rebuild);
        }
        for col_name in &td.dropped_columns {
            destructive = true;
            warnings.push(format!("Dropping column `{}.{col_name}` permanently deletes column data", td.table));
            statements.push(format!("ALTER TABLE {} DROP COLUMN {col_name};", td.table));
        }
        for idx in &td.added_indexes {
            let if_not_exists = adapter != SqlAdapter::Mysql;
            statements.push(emit_create_index_ddl(&td.table, idx, adapter, if_not_exists));
        }
        for fk in &td.added_foreign_keys {
            let on_del = fk.on_delete.as_deref().map(|a| format!(" ON DELETE {a}")).unwrap_or_default();
            match adapter {
                SqlAdapter::Postgres | SqlAdapter::Mysql => {
                    statements.push(format!("ALTER TABLE {} ADD CONSTRAINT fk_{}_{} FOREIGN KEY ({}) REFERENCES {}({}){on_del};", td.table, td.table, fk.column, fk.column, fk.references_table, fk.references_column));
                }
                SqlAdapter::Sqlite => {
                    requires_table_rebuild = true;
                    warnings.push(format!("SQLite table rebuild required to add foreign key {}.{}", td.table, fk.column));
                }
            }
        }
    }

    for table_name in &diff.dropped_tables {
        destructive = true;
        warnings.push(format!("Dropping table `{table_name}` permanently deletes all table data"));
        statements.push(format!("DROP TABLE IF EXISTS {table_name};"));
    }

    if adapter == SqlAdapter::Sqlite {
        for vt_name in &diff.dropped_virtual_tables {
            destructive = true;
            warnings.push(format!("Dropping virtual table `{vt_name}` permanently deletes its data"));
            statements.push(format!("DROP TABLE IF EXISTS {vt_name};"));
        }
        for vt in &diff.added_virtual_tables {
            statements.push(emit_create_virtual_table_ddl(vt));
        }
    }

    MigrationPlan { adapter, statements, warnings, destructive, requires_table_rebuild }
}

/// Format a `MigrationPlan` as deterministic SQL text with leading `-- WARNING:` and `-- NOTE:` comments.
pub fn format_migration_sql(plan: &MigrationPlan) -> String {
    if plan.is_empty() && plan.warnings.is_empty() {
        return String::new();
    }
    let mut header_lines: Vec<String> = Vec::new();
    for w in &plan.warnings {
        header_lines.push(format!("-- WARNING: {w}"));
    }
    if plan.requires_table_rebuild {
        header_lines.push("-- NOTE: SQLite table rebuild required for one or more column/foreign-key changes".to_string());
    }
    let mut sections: Vec<String> = Vec::new();
    if !header_lines.is_empty() {
        sections.push(header_lines.join("\n"));
    }
    sections.extend(plan.statements.iter().cloned());
    let mut out = sections.join("\n\n");
    out.push('\n');
    out
}

fn is_root_container_call(name: &str) -> bool {
    matches!(
        name,
        "application" | "server" | "app" | "axum_app" | "service" | "sql" | "sokuryu" | "sokuryu_app" | "cli" | "mcp" | "mcp_server" | "gpui" | "ui" | "jobs" | "worker" | "pack" | "fragment" | "schema"
    )
}

fn collect_schema_calls_from_block(
    path: &str,
    source: &str,
    index: &LineIndex,
    block: &ruby_prism::BlockNode<'_>,
    tables: &mut Vec<TableSpec>,
    virtual_tables: &mut Vec<VirtualTableSpec>,
) -> Result<(), CompileError> {
    let Some(body) = block.body() else { return Ok(()); };
    let Some(stmts) = body.as_statements_node() else { return Ok(()); };
    for stmt in stmts.body().iter() {
        let Some(call) = stmt.as_call_node() else { continue };
        let name = String::from_utf8_lossy(call.name().as_slice());
        match name.as_ref() {
            "table" | "create_table" => {
                let dsl = DslCall::from_call(&call, index, path, source)?;
                tables.push(parse_table_call(path, source, &dsl, index)?);
            }
            "virtual_table" | "create_virtual_table" => {
                let dsl = DslCall::from_call(&call, index, path, source)?;
                virtual_tables.push(parse_virtual_table_call(path, source, &dsl, index)?);
            }
            "schema" => {
                if let Some(nested) = call.block().and_then(|b| b.as_block_node()) {
                    collect_schema_calls_from_block(path, source, index, &nested, tables, virtual_tables)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Extract and validate a `SchemaSpec` from either a standalone `schema.rbst` or a full `.rbst` app file.
pub fn extract_schema_from_rbst(path: &str, source: &str) -> Result<SchemaSpec, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let Some(program) = parsed.result().node().as_program_node() else {
        return Ok(SchemaSpec::empty(path));
    };
    let stmts: Vec<ruby_prism::Node<'_>> = program.statements().body().iter().collect();
    if stmts.len() == 1 {
        if let Some(call) = stmts[0].as_call_node() {
            if call.name().as_slice() == b"schema" && call.block().and_then(|b| b.as_block_node()).is_some() {
                return parse_schema_file(path, source);
            }
        }
    }
    let mut tables = Vec::new();
    let mut virtual_tables = Vec::new();
    for stmt in &stmts {
        let Some(call) = stmt.as_call_node() else { continue };
        let name = String::from_utf8_lossy(call.name().as_slice());
        match name.as_ref() {
            "table" | "create_table" => {
                let dsl = DslCall::from_call(&call, &parsed.index, path, source)?;
                tables.push(parse_table_call(path, source, &dsl, &parsed.index)?);
            }
            "virtual_table" | "create_virtual_table" => {
                let dsl = DslCall::from_call(&call, &parsed.index, path, source)?;
                virtual_tables.push(parse_virtual_table_call(path, source, &dsl, &parsed.index)?);
            }
            other if is_root_container_call(other) || stmts.len() == 1 => {
                if let Some(block) = call.block().and_then(|b| b.as_block_node()) {
                    collect_schema_calls_from_block(
                        path,
                        source,
                        &parsed.index,
                        &block,
                        &mut tables,
                        &mut virtual_tables,
                    )?;
                }
            }
            _ => {}
        }
    }
    let spec = SchemaSpec { version: None, tables, virtual_tables, source: path.to_string() };
    validate_schema(path, &spec)?;
    Ok(spec)
}
