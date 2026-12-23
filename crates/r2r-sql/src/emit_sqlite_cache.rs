//! Generic compile-time SQLite per-table and column-aware query cache planner.
//! Resolves `CREATE VIEW` definitions transitively, tracks FK delete/update cascades, checks
//! query purity, and allocates up to 64 atomic generation bits per `DbHandle`.

use crate::emit_model_sql::ModelQueryPlan;
use crate::ir::{QueryReturn, QuerySpec, SqlIr};
use crate::model::{model_table, DestroyStep, ModelQueryKind};
use crate::table_access::extract_sql_table_accesses;
use r2r_core::reflect::Effect;
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};

/// Supported cache key shapes for pure read-only SQLite lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CacheKeyShape { StringArg, I64Arg, I64PairArg }

/// Resolved caching metadata for one eligible read-only SQLite query.
#[derive(Debug, Clone)]
pub(crate) struct CachedQueryPlan { pub read_mask: u64, pub key_shape: CacheKeyShape, pub arg_names: Vec<String>, pub val_rust_type: String }

/// Complete per-table and column-aware generation plan for a compiled SQLite schema.
#[derive(Debug, Clone, Default)]
pub(crate) struct SqliteCachePlan {
    pub slot_count: usize,
    pub query_write_masks: BTreeMap<String, u64>,
    pub execute_write_masks: BTreeMap<String, u64>,
    pub model_write_masks: BTreeMap<String, u64>,
    pub table_write_masks: BTreeMap<String, u64>,
    pub cached_queries: BTreeMap<String, CachedQueryPlan>,
    pub cached_model_queries: BTreeMap<String, CachedQueryPlan>,
}

impl SqliteCachePlan {
    /// True when at least one query or model lookup uses the in-memory cache.
    pub(crate) fn has_any_cache(&self) -> bool { !self.cached_queries.is_empty() || !self.cached_model_queries.is_empty() }
    /// Return the invalidation bitmask for direct writes to `table` (including FK cascades and column slots).
    pub(crate) fn table_bit(&self, table: &str) -> u64 { self.table_write_masks.get(&table.to_ascii_lowercase()).copied().unwrap_or(u64::MAX) }
}

#[derive(Debug, Clone)] enum WrittenCols { All, Cols(BTreeSet<String>) }
#[derive(Debug, Clone)] enum WriteEffect { AllTables, Tables(BTreeMap<String, WrittenCols>) }
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] enum WriteKey { Query(usize), Execute(usize), Model(usize) }
#[derive(Debug, Clone)] struct ViewExp { base_tables: BTreeSet<String>, clean_sql: String, comment_sql: String, cyclic: bool }

/// Analyze `SqlIr` and `ModelQueryPlan`s to compute write masks and cached read plans.
pub(crate) fn analyze_sqlite_cache(ir: &SqlIr, model_plans: &[ModelQueryPlan]) -> SqliteCachePlan {
    let (mut has_triggers, mut views, mut base_tables, mut fk_del, mut fk_upd) =
        (false, BTreeMap::<String, String>::new(), BTreeSet::<String>::new(), BTreeMap::<String, BTreeSet<String>>::new(), BTreeMap::<String, BTreeSet<String>>::new());
    if let Some(ref schema) = ir.schema {
        for t in &schema.tables {
            let tn = t.name.to_ascii_lowercase();
            base_tables.insert(tn.clone());
            for fk in &t.foreign_keys {
                if fk.on_delete.as_deref().is_some_and(|a| { let u = a.trim().to_ascii_uppercase(); u == "CASCADE" || u.starts_with("SET ") }) {
                    fk_del.entry(fk.references_table.to_ascii_lowercase()).or_default().insert(tn.clone());
                }
            }
        }
        for vt in &schema.virtual_tables { base_tables.insert(vt.name.to_ascii_lowercase()); }
    }
    for m in &ir.models {
        if let Some(t) = model_table(m, ir.schema.as_ref()) { base_tables.insert(t.name.to_ascii_lowercase()); }
        if !m.table.is_empty() { base_tables.insert(m.table.to_ascii_lowercase()); }
    }
    for mf in &ir.migration_files {
        if script_has_trigger(&mf.sql) { has_triggers = true; }
        for stmt in split_sql_statements(&mf.sql) {
            if let Some((vn, body)) = parse_create_view(&stmt) { views.insert(vn, body); }
            else if let Some(vn) = parse_drop_view(&stmt) { views.remove(&vn); }
            else if let Some((tn, del_parents, upd_parents)) = parse_create_table(&stmt) {
                for p in del_parents { fk_del.entry(p).or_default().insert(tn.clone()); }
                for p in upd_parents { fk_upd.entry(p).or_default().insert(tn.clone()); }
                base_tables.insert(tn);
            }
        }
    }
    let mut collect = |sql: &str| {
        let acc = extract_sql_table_accesses(sql);
        for t in acc.reads.into_iter().chain(acc.writes) { if !views.contains_key(&t) { base_tables.insert(t); } }
    };
    for q in &ir.queries { collect(&q.sql); }
    for ex in &ir.executes { collect(&ex.sql); }
    for p in model_plans {
        collect(&p.primary_sql.sqlite_sql);
        if let Some(ref s) = p.secondary_sql { collect(&s.sqlite_sql); }
        for ex in &p.extra_sqls { collect(&ex.sqlite_sql); }
    }
    for v in views.keys() { base_tables.remove(v); }
    let view_exp = build_view_expansions(&views);
    for exp in view_exp.values() { base_tables.extend(exp.base_tables.iter().cloned()); }
    let table_bits: BTreeMap<String, u32> = base_tables.iter().take(64).enumerate().map(|(i, t)| (t.clone(), i as u32)).collect();
    let mut next_slot = table_bits.len();
    let mut write_effects: BTreeMap<WriteKey, WriteEffect> = BTreeMap::new();
    for (i, q) in ir.queries.iter().enumerate() {
        if q.effects.contains(&Effect::DbWrite) { write_effects.insert(WriteKey::Query(i), analyze_write_sql(&q.sql, &views, &fk_del, &fk_upd)); }
    }
    for (i, ex) in ir.executes.iter().enumerate() { write_effects.insert(WriteKey::Execute(i), analyze_write_sql(&ex.sql, &views, &fk_del, &fk_upd)); }
    for (i, p) in model_plans.iter().enumerate() {
        if let Some(eff) = analyze_model_write(p, &views, &fk_del, &fk_upd) { write_effects.insert(WriteKey::Model(i), eff); }
    }
    let mut write_masks: BTreeMap<WriteKey, u64> = write_effects.iter()
        .map(|(wk, eff)| (*wk, if has_triggers { u64::MAX } else { effect_base_mask(eff, &table_bits) }))
        .collect();
    let hydrated: BTreeSet<&str> = ir.records.iter().filter(|r| !r.hydrated_fields.is_empty()).map(|r| r.name.as_str()).collect();
    let (mut cached_queries, mut table_col_slots) = (BTreeMap::new(), BTreeMap::<String, u64>::new());
    for q in &ir.queries {
        if q.effects.contains(&Effect::DbWrite) { continue; }
        if let Some((ks, args, vt)) = eligible_query_shape(q, &hydrated) {
            if let Some(cp) = plan_cached_read(&q.sql, ks, args, vt, has_triggers, &view_exp, &table_bits, &write_effects, &mut write_masks, &mut table_col_slots, &mut next_slot) { cached_queries.insert(q.name.clone(), cp); }
        }
    }
    let mut cached_model_queries = BTreeMap::new();
    for p in model_plans {
        if !matches!(p.spec.kind, ModelQueryKind::Exists { .. }) { continue; }
        let Some((_, ref args)) = p.params_struct else { continue; };
        if args.len() == 1 && args[0].ty == ScalarType::String && !args[0].optional {
            if let Some(cp) = plan_cached_read(&p.primary_sql.sqlite_sql, CacheKeyShape::StringArg, vec![args[0].name.clone()], "bool".to_string(), has_triggers, &view_exp, &table_bits, &write_effects, &mut write_masks, &mut table_col_slots, &mut next_slot) { cached_model_queries.insert(p.spec.fn_name.clone(), cp); }
        }
    }
    let mut table_write_masks = BTreeMap::new();
    for t in table_bits.keys() {
        let mask = if has_triggers { u64::MAX } else {
            let mut tgts = BTreeMap::from([(t.clone(), WrittenCols::All)]);
            add_fk_cascade_targets(t, &fk_del, &mut tgts);
            add_fk_cascade_targets(t, &fk_upd, &mut tgts);
            let mut m = effect_base_mask(&WriteEffect::Tables(tgts.clone()), &table_bits);
            if m != u64::MAX { for tgt in tgts.keys() { if let Some(&sb) = table_col_slots.get(tgt) { m |= sb; } } }
            m
        };
        table_write_masks.insert(t.clone(), mask);
    }
    let (mut query_write_masks, mut execute_write_masks, mut model_write_masks) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for (wk, m) in write_masks { match wk { WriteKey::Query(i) => { query_write_masks.insert(ir.queries[i].name.clone(), m); } WriteKey::Execute(i) => { execute_write_masks.insert(ir.executes[i].name.clone(), m); } WriteKey::Model(i) => { model_write_masks.insert(model_plans[i].spec.fn_name.clone(), m); } } }
    SqliteCachePlan { slot_count: next_slot.max(1), query_write_masks, execute_write_masks, model_write_masks, table_write_masks, cached_queries, cached_model_queries }
}
fn eligible_query_shape(q: &QuerySpec, hydrated: &BTreeSet<&str>) -> Option<(CacheKeyShape, Vec<String>, String)> {
    match &q.returns {
        QueryReturn::Scalar(ScalarType::Bool) if q.args.len() == 1 && q.args[0].ty == ScalarType::String =>
            Some((CacheKeyShape::StringArg, vec![q.args[0].name.clone()], "bool".to_string())),
        QueryReturn::OptionalRecord(rec) if !hydrated.contains(rec.as_str()) => {
            let v = format!("Option<{rec}>");
            match q.args.as_slice() {
                [a] if a.ty == ScalarType::String => Some((CacheKeyShape::StringArg, vec![a.name.clone()], v)),
                [a] if a.ty == ScalarType::I64 => Some((CacheKeyShape::I64Arg, vec![a.name.clone()], v)),
                [a, b] if a.ty == ScalarType::I64 && b.ty == ScalarType::I64 => Some((CacheKeyShape::I64PairArg, vec![a.name.clone(), b.name.clone()], v)),
                _ => None,
            }
        }
        _ => None,
    }
}
#[allow(clippy::too_many_arguments)]
fn plan_cached_read(
    raw_sql: &str, key_shape: CacheKeyShape, arg_names: Vec<String>, val_rust_type: String,
    has_triggers: bool, view_exp: &BTreeMap<String, ViewExp>, table_bits: &BTreeMap<String, u32>,
    write_effects: &BTreeMap<WriteKey, WriteEffect>, write_masks: &mut BTreeMap<WriteKey, u64>, table_col_slots: &mut BTreeMap<String, u64>, next_slot: &mut usize,
) -> Option<CachedQueryPlan> {
    if !is_pure_read_sql(&strip_sql(raw_sql, false)) { return None; }
    let acc = extract_sql_table_accesses(raw_sql);
    if !acc.writes.is_empty() || acc.reads.is_empty() { return None; }
    let (mut read_tables, mut clean) = (BTreeSet::new(), strip_sql(raw_sql, true));
    for tbl in acc.reads {
        if let Some(exp) = view_exp.get(&tbl) {
            if exp.cyclic || !is_pure_read_sql(&exp.comment_sql) { return None; }
            read_tables.extend(exp.base_tables.iter().cloned());
            clean.push('\n'); clean.push_str(&exp.clean_sql);
        } else { read_tables.insert(tbl); }
    }
    if read_tables.is_empty() { return None; }
    let mut base_mask = 0u64;
    for bt in &read_tables { base_mask |= 1u64 << *table_bits.get(bt)?; }
    let has_star = sql_has_select_star(&clean);
    let idents = extract_ident_set(&clean);
    let wants_col = !has_triggers && !has_star && *next_slot < 64 && write_effects.values().any(|e| write_touches_any(e, &read_tables) && !write_affects_query(e, &read_tables, &idents, has_star));
    let read_mask = if wants_col {
        let bit = 1u64 << *next_slot; *next_slot += 1;
        for rt in &read_tables { *table_col_slots.entry(rt.clone()).or_default() |= bit; }
        for (wk, eff) in write_effects { if write_affects_query(eff, &read_tables, &idents, has_star) { if let Some(m) = write_masks.get_mut(wk) { *m |= bit; } } }
        bit
    } else { base_mask };
    Some(CachedQueryPlan { read_mask, key_shape, arg_names, val_rust_type })
}
fn effect_base_mask(eff: &WriteEffect, table_bits: &BTreeMap<String, u32>) -> u64 {
    let WriteEffect::Tables(map) = eff else { return u64::MAX; };
    if map.is_empty() { return u64::MAX; }
    let mut mask = 0u64;
    for t in map.keys() { let Some(&b) = table_bits.get(t) else { return u64::MAX; }; mask |= 1u64 << b; }
    mask
}
fn write_touches_any(eff: &WriteEffect, read_tables: &BTreeSet<String>) -> bool {
    match eff { WriteEffect::AllTables => true, WriteEffect::Tables(m) => m.keys().any(|t| read_tables.contains(t)) }
}
fn write_affects_query(eff: &WriteEffect, read_tables: &BTreeSet<String>, idents: &BTreeSet<String>, has_star: bool) -> bool {
    let WriteEffect::Tables(map) = eff else { return true; };
    map.iter().filter(|(t, _)| read_tables.contains(*t)).any(|(_, wc)| match wc {
        _ if has_star => true,
        WrittenCols::All => true,
        WrittenCols::Cols(cols) => cols.iter().any(|c| idents.contains(c)),
    })
}
fn analyze_model_write(p: &ModelQueryPlan, views: &BTreeMap<String, String>, fk_del: &BTreeMap<String, BTreeSet<String>>, fk_upd: &BTreeMap<String, BTreeSet<String>>) -> Option<WriteEffect> {
    match &p.spec.kind {
        ModelQueryKind::Insert { .. } | ModelQueryKind::InsertFrom { .. } | ModelQueryKind::UpdateAll { .. }
        | ModelQueryKind::Becomes { .. } | ModelQueryKind::DeleteAll { .. } | ModelQueryKind::UpsertAll { .. } =>
            Some(analyze_write_sql(&p.primary_sql.sqlite_sql, views, fk_del, fk_upd)),
        ModelQueryKind::Destroy => {
            let mut acc = analyze_write_sql(&p.primary_sql.sqlite_sql, views, fk_del, fk_upd);
            for (step, ex) in p.destroy_steps.iter().zip(&p.extra_sqls) {
                if !matches!(step, DestroyStep::RestrictCheck { .. } | DestroyStep::CascadeSubqueryRestrict { .. }) {
                    acc = merge_write_effects(acc, analyze_write_sql(&ex.sqlite_sql, views, fk_del, fk_upd));
                }
            }
            Some(acc)
        }
        _ => None,
    }
}
fn merge_write_effects(a: WriteEffect, b: WriteEffect) -> WriteEffect {
    let (WriteEffect::Tables(mut ma), WriteEffect::Tables(mb)) = (a, b) else { return WriteEffect::AllTables; };
    for (tbl, wc) in mb { match (ma.get_mut(&tbl), wc) { (Some(WrittenCols::All), _) => {} (Some(s), WrittenCols::All) => *s = WrittenCols::All, (Some(WrittenCols::Cols(a)), WrittenCols::Cols(b)) => a.extend(b), (None, wc) => { ma.insert(tbl, wc); } } }
    WriteEffect::Tables(ma)
}
fn analyze_write_sql(sql: &str, views: &BTreeMap<String, String>, fk_del: &BTreeMap<String, BTreeSet<String>>, fk_upd: &BTreeMap<String, BTreeSet<String>>) -> WriteEffect {
    let stmts = split_sql_statements(sql);
    if stmts.is_empty() { return WriteEffect::AllTables; }
    stmts.into_iter().fold(WriteEffect::Tables(BTreeMap::new()), |acc, s| merge_write_effects(acc, analyze_single_write(&s, views, fk_del, fk_upd)))
}
fn analyze_single_write(stmt: &str, views: &BTreeMap<String, String>, fk_del: &BTreeMap<String, BTreeSet<String>>, fk_upd: &BTreeMap<String, BTreeSet<String>>) -> WriteEffect {
    let toks = lex_sql_tokens(&strip_sql(stmt, true));
    let Some(first) = toks.first() else { return WriteEffect::AllTables; };
    let verb = first.to_ascii_uppercase();
    let mut map: BTreeMap<String, WrittenCols> = BTreeMap::new();
    match verb.as_str() {
        "INSERT" | "REPLACE" => {
            let (mut i, mut is_rep) = (1usize, verb == "REPLACE");
            while i < toks.len() && matches!(toks[i].to_ascii_uppercase().as_str(), "OR" | "IGNORE" | "ABORT" | "FAIL" | "ROLLBACK" | "REPLACE" | "INTO") {
                is_rep |= toks[i].eq_ignore_ascii_case("REPLACE"); i += 1;
            }
            let Some((tbl, _)) = read_qualified_ident(&toks, i) else { return WriteEffect::AllTables; };
            if views.contains_key(&tbl) { return WriteEffect::AllTables; }
            map.insert(tbl.clone(), WrittenCols::All);
            if is_rep { add_fk_cascade_targets(&tbl, fk_del, &mut map); }
            if toks.iter().any(|t| t.eq_ignore_ascii_case("CONFLICT")) { add_fk_cascade_targets(&tbl, fk_upd, &mut map); }
            WriteEffect::Tables(map)
        }
        "DELETE" => {
            let i = if toks.get(1).is_some_and(|t| t.eq_ignore_ascii_case("FROM")) { 2 } else { 1 };
            let Some((tbl, _)) = read_qualified_ident(&toks, i) else { return WriteEffect::AllTables; };
            if views.contains_key(&tbl) { return WriteEffect::AllTables; }
            map.insert(tbl.clone(), WrittenCols::All);
            add_fk_cascade_targets(&tbl, fk_del, &mut map);
            WriteEffect::Tables(map)
        }
        "UPDATE" => {
            let (mut i, mut is_rep) = (1usize, false);
            while i < toks.len() && matches!(toks[i].to_ascii_uppercase().as_str(), "OR" | "IGNORE" | "ABORT" | "FAIL" | "ROLLBACK" | "REPLACE") {
                is_rep |= toks[i].eq_ignore_ascii_case("REPLACE"); i += 1;
            }
            let Some((tbl, next_i)) = read_qualified_ident(&toks, i) else { return WriteEffect::AllTables; };
            if views.contains_key(&tbl) { return WriteEffect::AllTables; }
            i = next_i;
            while i < toks.len() && !toks[i].eq_ignore_ascii_case("SET") { i += 1; }
            let wc = if is_rep { WrittenCols::All } else { toks.get(i + 1..).and_then(parse_update_set_cols).filter(|c| !c.is_empty()).map_or(WrittenCols::All, WrittenCols::Cols) };
            map.insert(tbl.clone(), wc);
            if is_rep { add_fk_cascade_targets(&tbl, fk_del, &mut map); }
            add_fk_cascade_targets(&tbl, fk_upd, &mut map);
            WriteEffect::Tables(map)
        }
        "WITH" => {
            let acc = extract_sql_table_accesses(stmt);
            if acc.writes.is_empty() { return WriteEffect::AllTables; }
            for tbl in acc.writes {
                if views.contains_key(&tbl) { return WriteEffect::AllTables; }
                map.insert(tbl.clone(), WrittenCols::All);
                add_fk_cascade_targets(&tbl, fk_del, &mut map);
                add_fk_cascade_targets(&tbl, fk_upd, &mut map);
            }
            WriteEffect::Tables(map)
        }
        _ => WriteEffect::AllTables,
    }
}
fn parse_update_set_cols(toks: &[String]) -> Option<BTreeSet<String>> {
    let (mut cols, mut i) = (BTreeSet::new(), 0usize);
    while i < toks.len() {
        if matches!(toks[i].to_ascii_uppercase().as_str(), "WHERE" | "FROM" | "RETURNING" | "ORDER" | "LIMIT" | ";") { break; }
        if toks[i] == "(" {
            i += 1;
            while i < toks.len() && toks[i] != ")" { if toks[i] != "," { cols.insert(normalize_sql_ident(&toks[i])?); } i += 1; }
            if toks.get(i).map(String::as_str) != Some(")") { return None; }
            i += 1;
        } else { cols.insert(normalize_sql_ident(&toks[i])?); i += 1; }
        if toks.get(i).map(String::as_str) != Some("=") { return None; }
        i += 1;
        let mut depth = 0usize;
        while i < toks.len() {
            match toks[i].as_str() {
                "(" => depth += 1,
                ")" => depth = depth.saturating_sub(1),
                "," if depth == 0 => { i += 1; break; }
                ";" if depth == 0 => return Some(cols),
                t if depth == 0 && matches!(t.to_ascii_uppercase().as_str(), "WHERE" | "FROM" | "RETURNING" | "ORDER" | "LIMIT") => return Some(cols),
                _ => {}
            }
            i += 1;
        }
    }
    Some(cols)
}
fn add_fk_cascade_targets(parent: &str, fk: &BTreeMap<String, BTreeSet<String>>, out: &mut BTreeMap<String, WrittenCols>) {
    let (mut stack, mut seen) = (vec![parent.to_string()], BTreeSet::from([parent.to_string()]));
    while let Some(cur) = stack.pop() { for ch in fk.get(&cur).into_iter().flatten() { out.insert(ch.clone(), WrittenCols::All); if seen.insert(ch.clone()) { stack.push(ch.clone()); } } }
}
fn build_view_expansions(views: &BTreeMap<String, String>) -> BTreeMap<String, ViewExp> {
    let mut memo = BTreeMap::new();
    for name in views.keys() { let mut visiting = BTreeSet::new(); let e = expand_view_rec(name, views, &mut visiting, &mut memo); memo.insert(name.clone(), e); }
    memo
}
fn expand_view_rec(name: &str, views: &BTreeMap<String, String>, visiting: &mut BTreeSet<String>, memo: &mut BTreeMap<String, ViewExp>) -> ViewExp {
    if let Some(ex) = memo.get(name) { return ex.clone(); }
    if !visiting.insert(name.to_string()) { return ViewExp { base_tables: BTreeSet::new(), clean_sql: String::new(), comment_sql: String::new(), cyclic: true }; }
    let raw = views.get(name).map(String::as_str).unwrap_or("");
    let (mut base_tables, mut clean_sql, mut comment_sql, mut cyclic) = (BTreeSet::new(), strip_sql(raw, true), strip_sql(raw, false), false);
    for r in extract_sql_table_accesses(raw).reads {
        if views.contains_key(&r) {
            let sub = expand_view_rec(&r, views, visiting, memo);
            cyclic |= sub.cyclic; base_tables.extend(sub.base_tables);
            clean_sql.push('\n'); clean_sql.push_str(&sub.clean_sql);
            comment_sql.push('\n'); comment_sql.push_str(&sub.comment_sql);
        } else { base_tables.insert(r); }
    }
    visiting.remove(name);
    let exp = ViewExp { base_tables, clean_sql, comment_sql, cyclic };
    memo.insert(name.to_string(), exp.clone());
    exp
}
fn script_has_trigger(sql: &str) -> bool {
    let toks = lex_sql_tokens(&strip_sql(sql, true));
    (0..toks.len()).any(|i| toks[i].eq_ignore_ascii_case("CREATE") && {
        let j = i + 1 + usize::from(toks.get(i + 1).is_some_and(|t| t.eq_ignore_ascii_case("TEMP") || t.eq_ignore_ascii_case("TEMPORARY")));
        toks.get(j).is_some_and(|t| t.eq_ignore_ascii_case("TRIGGER"))
    })
}
fn parse_create_view(stmt: &str) -> Option<(String, String)> {
    let cs = strip_sql(stmt, false);
    let toks = lex_sql_tokens_with_offsets(&cs);
    let words: Vec<String> = toks.iter().map(|(t, _)| t.clone()).collect();
    if words.len() < 4 || !words[0].eq_ignore_ascii_case("CREATE") { return None; }
    let mut i = 1 + usize::from(words.get(1).is_some_and(|t| t.eq_ignore_ascii_case("TEMP") || t.eq_ignore_ascii_case("TEMPORARY")));
    if !words.get(i).is_some_and(|t| t.eq_ignore_ascii_case("VIEW")) { return None; }
    let (vname, next_i) = read_qualified_ident(&words, skip_if_not_exists(&words, i + 1))?;
    i = next_i;
    if words.get(i).map(String::as_str) == Some("(") {
        let mut d = 0usize;
        while i < words.len() { if words[i] == "(" { d += 1; } else if words[i] == ")" { d -= 1; if d == 0 { i += 1; break; } } i += 1; }
    }
    if !words.get(i).is_some_and(|t| t.eq_ignore_ascii_case("AS")) { return None; }
    let body = cs.get(toks[i].1..)?.trim().to_string();
    (!body.is_empty()).then_some((vname, body))
}
fn parse_drop_view(stmt: &str) -> Option<String> {
    let toks = lex_sql_tokens(&strip_sql(stmt, true));
    if toks.len() < 3 || !toks[0].eq_ignore_ascii_case("DROP") || !toks[1].eq_ignore_ascii_case("VIEW") { return None; }
    let i = if toks.get(2).is_some_and(|t| t.eq_ignore_ascii_case("IF")) && toks.get(3).is_some_and(|t| t.eq_ignore_ascii_case("EXISTS")) { 4 } else { 2 };
    read_qualified_ident(&toks, i).map(|(n, _)| n)
}
fn parse_create_table(stmt: &str) -> Option<(String, Vec<String>, Vec<String>)> {
    let toks = lex_sql_tokens(&strip_sql(stmt, true));
    if toks.len() < 3 || !toks[0].eq_ignore_ascii_case("CREATE") { return None; }
    let mut i = 1usize;
    while i < toks.len() && matches!(toks[i].to_ascii_uppercase().as_str(), "TEMP" | "TEMPORARY" | "VIRTUAL") { i += 1; }
    if !toks.get(i).is_some_and(|t| t.eq_ignore_ascii_case("TABLE")) { return None; }
    let (tname, mut j) = read_qualified_ident(&toks, skip_if_not_exists(&toks, i + 1))?;
    let (mut del_parents, mut upd_parents) = (Vec::new(), Vec::new());
    while j < toks.len() {
        if toks[j].eq_ignore_ascii_case("REFERENCES") {
            if let Some((parent, mut k)) = read_qualified_ident(&toks, j + 1) {
                while k + 2 < toks.len() && toks[k] != "," && toks[k] != ";" {
                    if toks[k].eq_ignore_ascii_case("ON") {
                        let a = toks[k + 2].to_ascii_uppercase();
                        if a == "CASCADE" || a == "SET" {
                            if toks[k + 1].eq_ignore_ascii_case("DELETE") { del_parents.push(parent.clone()); }
                            else if toks[k + 1].eq_ignore_ascii_case("UPDATE") { upd_parents.push(parent.clone()); }
                        }
                    }
                    k += 1;
                }
            }
        }
        j += 1;
    }
    Some((tname, del_parents, upd_parents))
}
fn skip_if_not_exists(toks: &[String], i: usize) -> usize {
    if toks.get(i).is_some_and(|t| t.eq_ignore_ascii_case("IF")) && toks.get(i + 1).is_some_and(|t| t.eq_ignore_ascii_case("NOT")) && toks.get(i + 2).is_some_and(|t| t.eq_ignore_ascii_case("EXISTS")) { i + 3 } else { i }
}
fn is_pure_read_sql(comment_sql: &str) -> bool {
    let bad = extract_ident_set(&strip_sql(comment_sql, true)).iter().any(|w| matches!(w.as_str(),
        "insert" | "update" | "delete" | "replace" | "create" | "drop" | "alter" | "attach" | "detach"
        | "vacuum" | "reindex" | "pragma" | "current_timestamp" | "current_date" | "current_time"
        | "random" | "randomblob" | "changes" | "total_changes" | "last_insert_rowid"
    ));
    !bad && !has_nondeterministic_time_call(comment_sql)
}
fn has_nondeterministic_time_call(sql: &str) -> bool {
    let (b, mut i) = (sql.as_bytes(), 0usize);
    while i < b.len() {
        if b[i] == b'\'' { i = skip_sq(b, i); continue; }
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let s0 = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
            let name = sql[s0..i].to_ascii_lowercase();
            if matches!(name.as_str(), "strftime" | "datetime" | "date" | "time" | "julianday" | "unixepoch") {
                let mut j = i;
                while j < b.len() && b[j].is_ascii_whitespace() { j += 1; }
                if b.get(j) == Some(&b'(') {
                    let (mut k, mut depth, mut commas, mut has_arg) = (j + 1, 1usize, 0usize, false);
                    while k < b.len() && depth > 0 {
                        if b[k] == b'\'' {
                            has_arg = true; let end = skip_sq(b, k);
                            if matches!(sql.get(k + 1..end.saturating_sub(1)).unwrap_or("").trim().to_ascii_lowercase().as_str(), "now" | "localtime" | "utc") { return true; }
                            k = end; continue;
                        }
                        match b[k] { b'(' => { depth += 1; has_arg = true; } b')' => depth -= 1, b',' if depth == 1 => commas += 1, c if !c.is_ascii_whitespace() => has_arg = true, _ => {} }
                        k += 1;
                    }
                    let argc = if has_arg { commas + 1 } else { 0 };
                    if argc == 0 || (name == "strftime" && argc < 2) { return true; }
                }
            }
            continue;
        }
        i += 1;
    }
    false
}
fn sql_has_select_star(clean_sql: &str) -> bool {
    let toks = lex_sql_tokens(clean_sql);
    toks.iter().enumerate().any(|(i, t)| t == "*" && i > 0 && matches!(toks[i - 1].to_ascii_uppercase().as_str(), "." | "SELECT" | "DISTINCT" | "ALL" | ","))
}
fn extract_ident_set(clean_sql: &str) -> BTreeSet<String> {
    let (b, mut out, mut i) = (clean_sql.as_bytes(), BTreeSet::new(), 0usize);
    while i < b.len() {
        match b[i] {
            b'"' | b'`' | b'[' => {
                let (s0, c) = (i + 1, if b[i] == b'[' { b']' } else { b[i] });
                i += 1; while i < b.len() && b[i] != c { i += 1; }
                if let Some(s) = clean_sql.get(s0..i).and_then(normalize_sql_ident) { out.insert(s); }
                i = (i + 1).min(b.len());
            }
            c if c.is_ascii_alphanumeric() || c == b'_' => {
                let s0 = i; while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
                out.insert(clean_sql[s0..i].to_ascii_lowercase());
            }
            _ => { i += 1; }
        }
    }
    out
}
fn read_qualified_ident(toks: &[String], i: usize) -> Option<(String, usize)> {
    if toks.get(i + 1).map(String::as_str) == Some(".") { Some((normalize_sql_ident(toks.get(i + 2)?)?, i + 3)) }
    else { Some((normalize_sql_ident(toks.get(i)?)?, i + 1)) }
}
fn normalize_sql_ident(tok: &str) -> Option<String> {
    let last = tok.rsplit('.').next().unwrap_or(tok);
    let unq = if (last.starts_with('"') && last.ends_with('"')) || (last.starts_with('`') && last.ends_with('`')) || (last.starts_with('[') && last.ends_with(']')) { &last[1..last.len().saturating_sub(1)] } else { last };
    let low = unq.to_ascii_lowercase();
    (!low.is_empty() && low.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')).then_some(low)
}
fn split_sql_statements(script: &str) -> Vec<String> {
    let (b, mut out, mut start, mut i) = (script.as_bytes(), Vec::new(), 0usize, 0usize);
    while i < b.len() {
        match b[i] {
            b'-' if b.get(i + 1) == Some(&b'-') => while i < b.len() && b[i] != b'\n' { i += 1; },
            b'/' if b.get(i + 1) == Some(&b'*') => { i += 2; while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; } i = (i + 2).min(b.len()); }
            b'\'' => i = skip_sq(b, i),
            b'"' | b'`' | b'[' => { let c = if b[i] == b'[' { b']' } else { b[i] }; i += 1; while i < b.len() && b[i] != c { i += 1; } i = (i + 1).min(b.len()); }
            b';' => { let seg = script[start..i].trim(); if !seg.is_empty() { out.push(seg.to_string()); } i += 1; start = i; }
            _ => i += 1,
        }
    }
    let tail = script[start..].trim();
    if !tail.is_empty() { out.push(tail.to_string()); }
    out
}
fn strip_sql(sql: &str, drop_strings: bool) -> String {
    let (b, mut out, mut i) = (sql.as_bytes(), String::with_capacity(sql.len()), 0usize);
    while i < b.len() {
        match b[i] {
            b'-' if b.get(i + 1) == Some(&b'-') => { while i < b.len() && b[i] != b'\n' { i += 1; } out.push(' '); }
            b'/' if b.get(i + 1) == Some(&b'*') => { i += 2; while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; } i = (i + 2).min(b.len()); out.push(' '); }
            b'\'' => { let end = skip_sq(b, i); if drop_strings { out.push(' '); } else { out.push_str(&sql[i..end]); } i = end; }
            _ => { let ch = sql[i..].chars().next().unwrap(); out.push(ch); i += ch.len_utf8(); }
        }
    }
    out
}
fn skip_sq(b: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < b.len() { if b[i] == b'\'' { if b.get(i + 1) == Some(&b'\'') { i += 2; continue; } return i + 1; } i += 1; }
    b.len()
}
fn lex_sql_tokens(sql: &str) -> Vec<String> { lex_sql_tokens_with_offsets(sql).into_iter().map(|(t, _)| t).collect() }
fn lex_sql_tokens_with_offsets(sql: &str) -> Vec<(String, usize)> {
    let (b, mut out, mut i) = (sql.as_bytes(), Vec::new(), 0usize);
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' | b'\n' | b'\r' => { i += 1; }
            b'(' | b')' | b',' | b';' | b'=' | b'*' | b'.' => { out.push(((b[i] as char).to_string(), i + 1)); i += 1; }
            b'\'' => { i = skip_sq(b, i); }
            b'"' | b'`' | b'[' => {
                let (s0, c) = (i, if b[i] == b'[' { b']' } else { b[i] });
                i += 1; while i < b.len() && b[i] != c { i += 1; } i = (i + 1).min(b.len());
                out.push((sql[s0..i].to_string(), i));
            }
            _ => {
                let s0 = i;
                while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'(' | b')' | b',' | b';' | b'=' | b'*' | b'.' | b'\'' | b'"' | b'`' | b'[') { i += 1; }
                if i > s0 { out.push((sql[s0..i].to_string(), i)); }
            }
        }
    }
    out
}
