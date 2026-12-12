//! Native r2r-sql emission for MCP servers that declare a database.

use crate::ir::McpIr;

/// Returns true when this MCP server emits a db.rs module.
pub fn emits_db(ir: &McpIr) -> bool {
    ir.sql.database.is_some()
}

/// Emit the complete db.rs module (records, query/execute functions, schema DDL,
/// migrations, and the SQLite/MySQL runtime) with optional OTel spans.
pub fn emit_db_rs(ir: &McpIr) -> String {
    r2r_sql::emit_db_rs_with_otel(&ir.sql, ir.has_telemetry())
}

/// Emit the async startup sequence that opens the configured database handle,
/// applies schema/migrations, and prepares every declared query.
pub fn emit_db_startup(out: &mut String) {
    out.push_str(
        "    let mut __db = match db::open_db().await {
        Ok(db) => db,
        Err(e) => { eprintln!(\"Database init error: {e}\"); return std::process::ExitCode::from(2); }
    };
",
    );
    out.push_str(
        "    if let Err(e) = db::run_migrations(&mut __db).await {
        eprintln!(\"Database migration error: {e}\");
        return std::process::ExitCode::from(2);
    }
",
    );
    out.push_str(
        "    if let Err(e) = db::prepare_all_queries(&mut __db).await {
        eprintln!(\"Database prepare error: {e}\");
        return std::process::ExitCode::from(2);
    }
",
    );
    out.push_str("    let __db = std::sync::Arc::new(__db);
");
}
