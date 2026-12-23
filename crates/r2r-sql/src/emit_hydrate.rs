//! Record sub-query hydration emitters for SQLite, MySQL, and PostgreSQL.

use crate::emit::{to_pascal, to_snake};
use crate::ir::{QueryReturn, QuerySpec, RecordSpec};
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

fn emit_hydrate_body(rec: &RecordSpec, query_map: &BTreeMap<&str, &QuerySpec>, is_sqlite: bool, out: &mut String) {
    for h in &rec.hydrated_fields {
        let Some(q) = query_map.get(h.from_query.as_str()) else { continue };
        let indent = if let Some(ref flag) = h.only_if { let _ = writeln!(out, "    if row.{flag} {{"); "        " } else { "    " };
        let call = if q.args.is_empty() {
            if is_sqlite { format!("{}_on_conn(conn)?", q.name) } else { format!("{}(handle).await?", q.name) }
        } else {
            let ps = format!("{}Params", to_pascal(&q.name));
            let args: Vec<String> = q.args.iter().map(|a| if a.ty == ScalarType::String { format!("{}: row.{}.clone()", a.name, a.name) } else { format!("{}: row.{}", a.name, a.name) }).collect();
            if is_sqlite { format!("{}_on_conn(conn, &{ps} {{ {} }})?", q.name, args.join(", ")) } else { format!("{}(handle, &{ps} {{ {} }}).await?", q.name, args.join(", ")) }
        };
        let _ = writeln!(out, "{indent}row.{} = {call};", h.name);
        if h.only_if.is_some() { let _ = writeln!(out, "    }}"); }
    }
}

/// Emit a synchronous SQLite hydration helper reusing an open `&rusqlite::Connection`.
pub fn emit_sqlite_hydrate_fn(rec: &RecordSpec, query_map: &BTreeMap<&str, &QuerySpec>, out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]\nfn hydrate_{}(conn: &::rusqlite::Connection, row: &mut {}) -> Result<(), String> {{", to_snake(&rec.name), rec.name);
    emit_hydrate_body(rec, query_map, true, out);
    let _ = writeln!(out, "    Ok(())\n}}\n");
}

/// Emit an async MySQL/PostgreSQL hydration helper running sub-queries through `&DbHandle`.
pub fn emit_async_hydrate_fn(rec: &RecordSpec, query_map: &BTreeMap<&str, &QuerySpec>, out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]\nasync fn hydrate_{}(handle: &DbHandle, row: &mut {}) -> Result<(), String> {{", to_snake(&rec.name), rec.name);
    emit_hydrate_body(rec, query_map, false, out);
    let _ = writeln!(out, "    Ok(())\n}}\n");
}

/// Emit the body of an async MySQL/PostgreSQL query wrapper, hydrating returned records when needed.
pub fn emit_async_query_dispatch(q: &QuerySpec, params_arg: &str, hydrated_recs: &BTreeSet<&str>, out: &mut String) {
    match &q.returns {
        QueryReturn::Record(rec) if hydrated_recs.contains(rec.as_str()) => {
            let _ = writeln!(out, "    let mut row = {}_on_tx(&handle.pool{params_arg}).await?;\n    hydrate_{}(handle, &mut row).await?;\n    Ok(row)", q.name, to_snake(rec));
        }
        QueryReturn::OptionalRecord(rec) if hydrated_recs.contains(rec.as_str()) => {
            let _ = writeln!(out, "    let mut opt = {}_on_tx(&handle.pool{params_arg}).await?;\n    if let Some(row) = opt.as_mut() {{ hydrate_{}(handle, row).await?; }}\n    Ok(opt)", q.name, to_snake(rec));
        }
        QueryReturn::ListRecord(rec) if hydrated_recs.contains(rec.as_str()) => {
            let _ = writeln!(out, "    let mut out = {}_on_tx(&handle.pool{params_arg}).await?;\n    for row in &mut out {{ hydrate_{}(handle, row).await?; }}\n    Ok(out)", q.name, to_snake(rec));
        }
        _ => { let _ = writeln!(out, "    {}_on_tx(&handle.pool{params_arg}).await", q.name); }
    }
}
