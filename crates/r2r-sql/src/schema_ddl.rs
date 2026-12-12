//! Deterministic schema DDL emission for SQLite, MySQL, and PostgreSQL.

use crate::ir::SqlAdapter;
use crate::schema::{is_safe_vtab_arg, is_sql_ident, resolved_index_name, SchemaColType, SchemaSpec};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

/// Validate cross-table schema invariants (duplicates, index columns, foreign key targets).
pub fn validate_schema(path: &str, schema: &SchemaSpec) -> Result<(), CompileError> {
    let mut diags = Vec::new();
    let mut table_cols: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for table in &schema.tables {
        if !is_sql_ident(&table.name) {
            diags.push(diag_line(path, table.line, "E-SQL-SCHEMA", format!("invalid table name `{}`", table.name)));
            continue;
        }
        if table_cols.contains_key(table.name.as_str()) {
            diags.push(diag_line(path, table.line, "E-SQL-SCHEMA", format!("duplicate table `{}`", table.name)));
            continue;
        }
        let mut cols = BTreeSet::new();
        for c in &table.columns {
            if !is_sql_ident(&c.name) {
                diags.push(diag_line(path, c.line, "E-SQL-SCHEMA", format!("invalid column name `{}` in table `{}`", c.name, table.name)));
            } else if !cols.insert(c.name.as_str()) {
                diags.push(diag_line(path, c.line, "E-SQL-SCHEMA", format!("duplicate column `{}` in table `{}`", c.name, table.name)));
            }
        }
        table_cols.insert(table.name.as_str(), cols);
    }
    let mut seen_indexes = BTreeSet::new();
    for table in &schema.tables {
        let Some(cols) = table_cols.get(table.name.as_str()) else { continue };
        for idx in &table.indexes {
            let idx_name = resolved_index_name(&table.name, idx);
            if !is_sql_ident(&idx_name) {
                diags.push(diag_line(path, idx.line, "E-SQL-SCHEMA", format!("invalid index name `{idx_name}`")));
            } else if !seen_indexes.insert(idx_name.clone()) {
                diags.push(diag_line(path, idx.line, "E-SQL-SCHEMA", format!("duplicate index name `{idx_name}`")));
            }
            for col in &idx.columns {
                if !cols.contains(col.as_str()) {
                    diags.push(diag_line(path, idx.line, "E-SQL-SCHEMA", format!("index `{idx_name}` references unknown column `{col}` on `{}`", table.name)));
                }
            }
        }
        for fk in &table.foreign_keys {
            if !cols.contains(fk.column.as_str()) {
                diags.push(diag_line(path, fk.line, "E-SQL-SCHEMA", format!("foreign_key references unknown local column `{}` on `{}`", fk.column, table.name)));
            }
            match table_cols.get(fk.references_table.as_str()) {
                None => diags.push(diag_line(path, fk.line, "E-SQL-SCHEMA", format!("foreign_key on `{}.{}` references unknown table `{}`", table.name, fk.column, fk.references_table))),
                Some(ref_cols) if !ref_cols.contains(fk.references_column.as_str()) => diags.push(diag_line(path, fk.line, "E-SQL-SCHEMA", format!("foreign_key on `{}.{}` references unknown column `{}.{}`", table.name, fk.column, fk.references_table, fk.references_column))),
                Some(_) => {}
            }
        }
    }
    let mut seen_vtabs = BTreeSet::new();
    for vt in &schema.virtual_tables {
        if !is_sql_ident(&vt.name) {
            diags.push(diag_line(path, vt.line, "E-SQL-SCHEMA", format!("invalid virtual table name `{}`", vt.name)));
        } else if table_cols.contains_key(vt.name.as_str()) || !seen_vtabs.insert(vt.name.as_str()) {
            diags.push(diag_line(path, vt.line, "E-SQL-SCHEMA", format!("duplicate table/virtual_table `{}`", vt.name)));
        }
        if !is_sql_ident(&vt.module) {
            diags.push(diag_line(path, vt.line, "E-SQL-SCHEMA", format!("invalid virtual table module `{}` on `{}`", vt.module, vt.name)));
        }
        if vt.args.is_empty() || vt.args.iter().any(|a| !is_safe_vtab_arg(a)) {
            diags.push(diag_line(path, vt.line, "E-SQL-SCHEMA", format!("invalid virtual table arguments on `{}`", vt.name)));
        }
    }
    if diags.is_empty() { Ok(()) } else { Err(CompileError::from_diagnostics(diags)) }
}


/// Emit deterministic DDL SQL for the given `SchemaSpec` and `SqlAdapter`.
pub fn emit_ddl(schema: &SchemaSpec, adapter: SqlAdapter) -> String {
    let mut out = String::new();
    for table in &schema.tables {
        let pks: Vec<&str> = table.columns.iter().filter(|c| c.primary_key).map(|c| c.name.as_str()).collect();
        let single_pk = pks.len() == 1;
        let _ = writeln!(out, "CREATE TABLE IF NOT EXISTS {} (", table.name);
        let mut lines: Vec<String> = Vec::new();
        for col in &table.columns {
            let sql_ty = match (adapter, col.col_type) {
                (SqlAdapter::Sqlite, SchemaColType::BigInt | SchemaColType::Int | SchemaColType::Bool) => "INTEGER".to_string(),
                (SqlAdapter::Sqlite, SchemaColType::String | SchemaColType::Text | SchemaColType::Timestamp) => "TEXT".to_string(),
                (SqlAdapter::Sqlite, SchemaColType::Float) => "REAL".to_string(),
                (SqlAdapter::Sqlite, SchemaColType::Blob) => "BLOB".to_string(),
                (SqlAdapter::Sqlite, SchemaColType::Json) => "JSON".to_string(),
                (SqlAdapter::Mysql, SchemaColType::BigInt) => "BIGINT".to_string(),
                (SqlAdapter::Mysql, SchemaColType::Int) => "INT".to_string(),
                (SqlAdapter::Mysql, SchemaColType::String) => format!("VARCHAR({})", col.limit.unwrap_or(255)),
                (SqlAdapter::Mysql, SchemaColType::Text) => "TEXT".to_string(),
                (SqlAdapter::Mysql, SchemaColType::Float) => "DOUBLE".to_string(),
                (SqlAdapter::Mysql, SchemaColType::Bool) => "TINYINT(1)".to_string(),
                (SqlAdapter::Mysql, SchemaColType::Timestamp) => "DATETIME(6)".to_string(),
                (SqlAdapter::Mysql, SchemaColType::Blob) => "LONGBLOB".to_string(),
                (SqlAdapter::Mysql, SchemaColType::Json) => "JSON".to_string(),
                (SqlAdapter::Postgres, SchemaColType::BigInt) => "BIGINT".to_string(),
                (SqlAdapter::Postgres, SchemaColType::Int) => "INTEGER".to_string(),
                (SqlAdapter::Postgres, SchemaColType::String) => format!("VARCHAR({})", col.limit.unwrap_or(255)),
                (SqlAdapter::Postgres, SchemaColType::Text) => "TEXT".to_string(),
                (SqlAdapter::Postgres, SchemaColType::Float) => "DOUBLE PRECISION".to_string(),
                (SqlAdapter::Postgres, SchemaColType::Bool) => "BOOLEAN".to_string(),
                (SqlAdapter::Postgres, SchemaColType::Timestamp) => "TIMESTAMPTZ".to_string(),
                (SqlAdapter::Postgres, SchemaColType::Blob) => "BYTEA".to_string(),
                (SqlAdapter::Postgres, SchemaColType::Json) => "JSONB".to_string(),
            };
            let mut def = format!("  {} {sql_ty}", col.name);
            if col.primary_key && single_pk {
                let identity = matches!(col.col_type, SchemaColType::BigInt | SchemaColType::Int)
                    && col.default.is_none()
                    && matches!(adapter, SqlAdapter::Mysql | SqlAdapter::Postgres);
                if identity {
                    if adapter == SqlAdapter::Mysql {
                        def.push_str(" PRIMARY KEY AUTO_INCREMENT");
                    } else {
                        def.push_str(" PRIMARY KEY GENERATED BY DEFAULT AS IDENTITY");
                    }
                } else {
                    def.push_str(" PRIMARY KEY");
                }
            } else if !col.nullable {
                def.push_str(" NOT NULL");
            }
            if let Some(ref d) = col.default {
                if !(adapter == SqlAdapter::Mysql && matches!(col.col_type, SchemaColType::Blob | SchemaColType::Json)) {
                    let dval = if adapter == SqlAdapter::Postgres && col.col_type == SchemaColType::Bool {
                        match d.as_str() { "1" => "TRUE", "0" => "FALSE", other => other }.to_string()
                    } else {
                        d.clone()
                    };
                    let _ = write!(def, " DEFAULT {dval}");
                }
            }
            lines.push(def);
        }
        if pks.len() > 1 {
            lines.push(format!("  PRIMARY KEY ({})", pks.join(", ")));
        }
        if adapter == SqlAdapter::Mysql {
            for idx in &table.indexes {
                let idx_name = resolved_index_name(&table.name, idx);
                let kind = if idx.unique { "UNIQUE KEY" } else { "INDEX" };
                lines.push(format!("  {kind} {idx_name} ({})", idx.columns.join(", ")));
            }
        }
        for fk in &table.foreign_keys {
            let on_del = fk.on_delete.as_deref().map(|a| format!(" ON DELETE {a}")).unwrap_or_default();
            if matches!(adapter, SqlAdapter::Mysql | SqlAdapter::Postgres) {
                lines.push(format!("  CONSTRAINT fk_{}_{} FOREIGN KEY ({}) REFERENCES {}({}){on_del}", table.name, fk.column, fk.column, fk.references_table, fk.references_column));
            } else {
                lines.push(format!("  FOREIGN KEY ({}) REFERENCES {}({}){on_del}", fk.column, fk.references_table, fk.references_column));
            }
        }
        let _ = writeln!(out, "{}", lines.join(",\n"));
        match adapter {
            SqlAdapter::Sqlite | SqlAdapter::Postgres => {
                let _ = writeln!(out, ");");
                for idx in &table.indexes {
                    let idx_name = resolved_index_name(&table.name, idx);
                    let uniq = if idx.unique { "UNIQUE " } else { "" };
                    let _ = writeln!(out, "CREATE {uniq}INDEX IF NOT EXISTS {idx_name} ON {} ({});", table.name, idx.columns.join(", "));
                }
            }
            SqlAdapter::Mysql => {
                let _ = writeln!(out, ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;");
            }
        }
    }
    if adapter == SqlAdapter::Sqlite {
        for vt in &schema.virtual_tables {
            let _ = writeln!(out, "CREATE VIRTUAL TABLE IF NOT EXISTS {} USING {}({});", vt.name, vt.module, vt.args.join(", "));
        }
    }
    out
}
