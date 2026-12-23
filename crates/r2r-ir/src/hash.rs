//! Deterministic canonical binary encoding, `R2R1` framing, and SHA-256 / SHA-384 receipts.

use std::collections::{BTreeMap, BTreeSet};

use r2r_zero::{
    encode_r2r1_frame, encode_uleb128, sha256_hex_bytes, sha384_hex_bytes, WireError,
    R2R1_MAX_PAYLOAD,
};
use serde::{Deserialize, Serialize};

use crate::cap::CapabilityDecl;
use crate::expr::{BinOp, IrExpr, IrLit, IrPattern, IrStmt, MatchArm, UnaryOp};
use crate::module::{IrConst, IrFn, IrLaw, IrModule, IrParam, IrState};
use crate::types::{ArithMode, IrEnum, IrField, IrNewtype, IrStruct, IrType, VariantPayload};

const CANON_MAGIC: &[u8] = b"R2R-IR-CANON-V1\0";
const LAW_CANON_MAGIC: &[u8] = b"R2R-IR-LAW-V1\0";
const CANON_QNAN_F32_BITS: u32 = 0x7fc0_0000;
const CANON_QNAN_BITS: u64 = 0x7ff8_0000_0000_0000;

/// Cryptographic digest receipt of a canonically encoded [`IrModule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrDigest {
    pub sha256: String,
    pub sha384: String,
    pub canonical_bytes: usize,
}

/// Encodes `module` into a deterministic canonical byte stream.
///
/// Top-level declaration tables are sorted canonically by name/ID so declaration
/// reordering produces identical bytes, while semantically meaningful field/parameter/
/// statement orders are preserved. Optional doc strings are excluded from the semantic hash.
pub fn canonical_encode(module: &IrModule) -> Vec<u8> {
    let mut buf = CanonBuf::new();
    buf.write_raw(CANON_MAGIC);
    buf.write_str(&module.name);
    buf.write_str(&module.domain);
    buf.write_bool(module.no_std);
    encode_module_decls(module, &mut buf);

    let mut fns: Vec<&IrFn> = module.functions.iter().collect();
    fns.sort_by(|a, b| a.name.cmp(&b.name));
    buf.write_uleb(fns.len() as u64);
    for func in fns { encode_fn(func, &mut buf); }

    let mut laws: Vec<&IrLaw> = module.laws.iter().collect();
    laws.sort_by(|a, b| a.name.cmp(&b.name));
    buf.write_uleb(laws.len() as u64);
    for law in laws { encode_law(law, &mut buf); }

    buf.out
}

/// Computes a deterministic per-law SHA-256 digest covering module metadata, type/state/cap
/// declarations, execution parameters (`seed`, `cases`, `fuel`), transitively reachable `IrFn`s,
/// and the target `IrLaw`. Unrelated laws or uncalled functions do not affect this digest.
pub fn law_digest(module: &IrModule, law: &IrLaw, seed: u64, cases: u32, fuel: u64) -> String {
    let mut buf = CanonBuf::new();
    buf.write_raw(LAW_CANON_MAGIC);
    buf.write_str(&module.name);
    buf.write_str(&module.domain);
    buf.write_bool(module.no_std);
    buf.write_u64(seed);
    buf.write_u32(cases);
    buf.write_u64(fuel);
    encode_module_decls(module, &mut buf);

    let reachable = collect_reachable_fns(module, law);
    let mut fns: Vec<&IrFn> = module.functions.iter().filter(|f| reachable.contains(f.name.as_str())).collect();
    fns.sort_by(|a, b| a.name.cmp(&b.name));
    buf.write_uleb(fns.len() as u64);
    for func in fns { encode_fn(func, &mut buf); }

    encode_law(law, &mut buf);
    let sha256_hex = sha256_hex_bytes(&buf.out);
    String::from_utf8(sha256_hex.to_vec()).expect("valid ascii hex")
}

fn encode_module_decls(module: &IrModule, buf: &mut CanonBuf) {
    let mut consts: Vec<&IrConst> = module.consts.iter().collect();
    consts.sort_by(|a, b| a.name.cmp(&b.name));
    buf.write_uleb(consts.len() as u64);
    for c in consts { buf.write_str(&c.name); encode_type(&c.ty, buf); encode_lit(&c.value, buf); }

    let mut newtypes: Vec<&IrNewtype> = module.newtypes.iter().collect();
    newtypes.sort_by(|a, b| a.name.cmp(&b.name));
    buf.write_uleb(newtypes.len() as u64);
    for nt in newtypes { buf.write_str(&nt.name); encode_type(&nt.inner, buf); buf.write_opt_i64(nt.min); buf.write_opt_i64(nt.max); }

    let mut structs: Vec<&IrStruct> = module.structs.iter().collect();
    structs.sort_by(|a, b| a.name.cmp(&b.name));
    buf.write_uleb(structs.len() as u64);
    for st in structs { buf.write_str(&st.name); buf.write_bool(st.repr_c); encode_fields(&st.fields, buf); }

    let mut enums: Vec<&IrEnum> = module.enums.iter().collect();
    enums.sort_by(|a, b| a.name.cmp(&b.name));
    buf.write_uleb(enums.len() as u64);
    for en in enums {
        buf.write_str(&en.name);
        buf.write_uleb(en.variants.len() as u64);
        for v in &en.variants {
            buf.write_str(&v.name);
            match &v.payload {
                VariantPayload::Unit => buf.write_u8(0),
                VariantPayload::Tuple(tys) => { buf.write_u8(1); buf.write_uleb(tys.len() as u64); for ty in tys { encode_type(ty, buf); } }
                VariantPayload::Struct(fields) => { buf.write_u8(2); encode_fields(fields, buf); }
            }
        }
    }

    let mut states: Vec<&IrState> = module.states.iter().collect();
    states.sort_by(|a, b| a.name.cmp(&b.name));
    buf.write_uleb(states.len() as u64);
    for st in states {
        buf.write_str(&st.name);
        encode_fields(&st.fields, buf);
        buf.write_uleb(st.field_defaults.len() as u64);
        for (fname, expr) in &st.field_defaults { buf.write_str(fname); encode_expr(expr, buf); }
        buf.write_opt_str(st.invariant_fn.as_deref());
    }

    let mut caps: Vec<&CapabilityDecl> = module.capabilities.iter().collect();
    caps.sort_by(|a, b| a.id.cmp(&b.id));
    buf.write_uleb(caps.len() as u64);
    for cap in caps {
        buf.write_str(cap.id.as_str()); buf.write_str(&cap.provider); buf.write_str(&cap.op);
        buf.write_uleb(cap.takes.len() as u64);
        for ty in &cap.takes { encode_type(ty, buf); }
        encode_type(&cap.gives, buf);
        buf.write_uleb(u64::from(cap.effects.bits()));
    }
}

fn encode_fn(func: &IrFn, buf: &mut CanonBuf) {
    buf.write_str(&func.name);
    buf.write_bool(func.public);
    encode_params(&func.params, buf);
    encode_type(&func.ret, buf);
    buf.write_uleb(u64::from(func.effects.bits()));
    buf.write_opt_str(func.mut_self_state.as_deref());
    encode_stmts(&func.body, buf);
}

fn encode_law(law: &IrLaw, buf: &mut CanonBuf) {
    buf.write_str(&law.name);
    buf.write_u32(law.cases);
    encode_params(&law.params, buf);
    encode_stmts(&law.body, buf);
}

fn collect_reachable_fns<'a>(module: &'a IrModule, law: &'a IrLaw) -> BTreeSet<&'a str> {
    let fn_map: BTreeMap<&'a str, &'a IrFn> = module.functions.iter().map(|f| (f.name.as_str(), f)).collect();
    let mut visited: BTreeSet<&'a str> = BTreeSet::new();
    let mut queue: Vec<&'a str> = Vec::new();
    for p in &law.params {
        collect_type_state_refs(module, &p.ty, &fn_map, &mut visited, &mut queue);
    }
    collect_stmts_calls(module, &law.body, &fn_map, &mut visited, &mut queue);
    while let Some(name) = queue.pop() {
        if let Some(func) = fn_map.get(name) {
            collect_stmts_calls(module, &func.body, &fn_map, &mut visited, &mut queue);
        }
    }
    visited
}

fn enqueue_fn<'a>(name: &str, fn_map: &BTreeMap<&'a str, &'a IrFn>, visited: &mut BTreeSet<&'a str>, queue: &mut Vec<&'a str>) {
    if let Some((&k, _)) = fn_map.get_key_value(name) {
        if visited.insert(k) { queue.push(k); }
    }
}

fn collect_state_refs<'a>(module: &'a IrModule, state_name: &str, fn_map: &BTreeMap<&'a str, &'a IrFn>, visited: &mut BTreeSet<&'a str>, queue: &mut Vec<&'a str>) {
    if let Some(st) = module.states.iter().find(|s| s.name == state_name) {
        if let Some(inv) = st.invariant_fn.as_deref() { enqueue_fn(inv, fn_map, visited, queue); }
        for (_, expr) in &st.field_defaults { collect_expr_calls(module, expr, fn_map, visited, queue); }
    }
}

fn collect_type_state_refs<'a>(module: &'a IrModule, ty: &IrType, fn_map: &BTreeMap<&'a str, &'a IrFn>, visited: &mut BTreeSet<&'a str>, queue: &mut Vec<&'a str>) {
    match ty {
        IrType::Named(name) => collect_state_refs(module, name, fn_map, visited, queue),
        IrType::FixedArray(inner, _) | IrType::Vec(inner) | IrType::Option(inner) => collect_type_state_refs(module, inner, fn_map, visited, queue),
        IrType::Map(k, v) => { collect_type_state_refs(module, k, fn_map, visited, queue); collect_type_state_refs(module, v, fn_map, visited, queue); }
        IrType::Result { ok, err } => { collect_type_state_refs(module, ok, fn_map, visited, queue); collect_type_state_refs(module, err, fn_map, visited, queue); }
        _ => {}
    }
}

fn method_matches_fn(func: &IrFn, method: &str, states: &[IrState]) -> bool {
    if func.name == method { return true; }
    if let Some(rest) = func.name.strip_suffix(method) {
        if let Some(prefix) = rest.strip_suffix("__").or_else(|| rest.strip_suffix("::")) {
            return func.mut_self_state.is_some() || states.iter().any(|st| st.name == prefix);
        }
    }
    false
}

fn collect_stmts_calls<'a>(module: &'a IrModule, stmts: &[IrStmt], fn_map: &BTreeMap<&'a str, &'a IrFn>, visited: &mut BTreeSet<&'a str>, queue: &mut Vec<&'a str>) {
    for stmt in stmts {
        match stmt {
            IrStmt::Let { value, .. } | IrStmt::Assign { value, .. } | IrStmt::AssignField { value, .. } | IrStmt::Expr(value) => collect_expr_calls(module, value, fn_map, visited, queue),
            IrStmt::AssignIndex { index, value, .. } => { collect_expr_calls(module, index, fn_map, visited, queue); collect_expr_calls(module, value, fn_map, visited, queue); }
            IrStmt::If { cond, then_body, else_body } => { collect_expr_calls(module, cond, fn_map, visited, queue); collect_stmts_calls(module, then_body, fn_map, visited, queue); collect_stmts_calls(module, else_body, fn_map, visited, queue); }
            IrStmt::Match { scrutinee, arms } => { collect_expr_calls(module, scrutinee, fn_map, visited, queue); for arm in arms { collect_stmts_calls(module, &arm.body, fn_map, visited, queue); } }
            IrStmt::ForBounded { body, .. } => collect_stmts_calls(module, body, fn_map, visited, queue),
            IrStmt::Return(Some(e)) => collect_expr_calls(module, e, fn_map, visited, queue),
            IrStmt::Return(None) => {}
        }
    }
}

fn collect_expr_calls<'a>(module: &'a IrModule, expr: &IrExpr, fn_map: &BTreeMap<&'a str, &'a IrFn>, visited: &mut BTreeSet<&'a str>, queue: &mut Vec<&'a str>) {
    match expr {
        IrExpr::Lit(_) | IrExpr::Var(_) => {}
        IrExpr::Unary { expr, .. } | IrExpr::Field { base: expr, .. } | IrExpr::Try(expr) | IrExpr::Cast { expr, .. } | IrExpr::ArrayRepeat { value: expr, .. } => collect_expr_calls(module, expr, fn_map, visited, queue),
        IrExpr::OptionLit(inner) => { if let Some(e) = inner { collect_expr_calls(module, e, fn_map, visited, queue); } }
        IrExpr::Binary { lhs, rhs, .. } | IrExpr::Index { base: lhs, index: rhs } => { collect_expr_calls(module, lhs, fn_map, visited, queue); collect_expr_calls(module, rhs, fn_map, visited, queue); }
        IrExpr::Call { func, args } => {
            enqueue_fn(func, fn_map, visited, queue);
            if let Some(st) = func.strip_suffix("::new") { collect_state_refs(module, st, fn_map, visited, queue); }
            for a in args { collect_expr_calls(module, a, fn_map, visited, queue); }
        }
        IrExpr::MethodCall { receiver, method, args } => {
            if method == "new" {
                if let IrExpr::Var(st) = receiver.as_ref() { collect_state_refs(module, st, fn_map, visited, queue); }
            }
            if method == "check_invariants" {
                for st in &module.states { if let Some(inv) = st.invariant_fn.as_deref() { enqueue_fn(inv, fn_map, visited, queue); } }
            }
            for func in &module.functions {
                if method_matches_fn(func, method, &module.states) {
                    enqueue_fn(&func.name, fn_map, visited, queue);
                    if let Some(st) = func.mut_self_state.as_deref() { collect_state_refs(module, st, fn_map, visited, queue); }
                }
            }
            collect_expr_calls(module, receiver, fn_map, visited, queue);
            for a in args { collect_expr_calls(module, a, fn_map, visited, queue); }
        }
        IrExpr::CapCall { args, .. } | IrExpr::EnumLit { args, .. } | IrExpr::ArrayLit(args) => { for a in args { collect_expr_calls(module, a, fn_map, visited, queue); } }
        IrExpr::StructLit { fields, .. } => { for (_, v) in fields { collect_expr_calls(module, v, fn_map, visited, queue); } }
        IrExpr::IfExpr { cond, then_expr, else_expr } => { collect_expr_calls(module, cond, fn_map, visited, queue); collect_expr_calls(module, then_expr, fn_map, visited, queue); collect_expr_calls(module, else_expr, fn_map, visited, queue); }
        IrExpr::Fold { start, end, init, body, .. } => { collect_expr_calls(module, start, fn_map, visited, queue); collect_expr_calls(module, end, fn_map, visited, queue); collect_expr_calls(module, init, fn_map, visited, queue); collect_stmts_calls(module, body, fn_map, visited, queue); }
        IrExpr::Block(stmts) => collect_stmts_calls(module, stmts, fn_map, visited, queue),
    }
}

/// Wraps [`canonical_encode`] inside an authenticated `R2R1` wire frame.
pub fn canonical_r2r1_frame(module: &IrModule) -> Result<Vec<u8>, WireError> {
    let payload = canonical_encode(module);
    if payload.len() > R2R1_MAX_PAYLOAD {
        return Err(WireError::PayloadTooLarge);
    }
    let mut out = vec![0u8; payload.len() + 20];
    let written = encode_r2r1_frame(0, &payload, &mut out)?;
    out.truncate(written);
    Ok(out)
}

/// Computes SHA-256 and SHA-384 receipts over the `R2R1`-framed canonical encoding
/// (falling back to the raw canonical byte stream when exceeding `R2R1_MAX_PAYLOAD`).
pub fn ir_digest(module: &IrModule) -> IrDigest {
    let bytes = canonical_r2r1_frame(module).unwrap_or_else(|_| canonical_encode(module));
    let sha256_hex = sha256_hex_bytes(&bytes);
    let sha384_hex = sha384_hex_bytes(&bytes);
    IrDigest {
        sha256: String::from_utf8(sha256_hex.to_vec()).expect("valid ascii hex"),
        sha384: String::from_utf8(sha384_hex.to_vec()).expect("valid ascii hex"),
        canonical_bytes: bytes.len(),
    }
}

struct CanonBuf {
    out: Vec<u8>,
}

impl CanonBuf {
    fn new() -> Self { Self { out: Vec::new() } }
    fn write_raw(&mut self, bytes: &[u8]) { self.out.extend_from_slice(bytes); }
    fn write_u8(&mut self, b: u8) { self.out.push(b); }
    fn write_bool(&mut self, b: bool) { self.out.push(u8::from(b)); }
    fn write_uleb(&mut self, value: u64) {
        let mut tmp = [0u8; 10];
        let n = encode_uleb128(value, &mut tmp).expect("10-byte uleb128 scratch");
        self.out.extend_from_slice(&tmp[..n]);
    }
    fn write_u16(&mut self, v: u16) { self.out.extend_from_slice(&v.to_le_bytes()); }
    fn write_i32(&mut self, v: i32) { self.out.extend_from_slice(&v.to_le_bytes()); }
    fn write_i64(&mut self, v: i64) { self.out.extend_from_slice(&v.to_le_bytes()); }
    fn write_i128(&mut self, v: i128) { self.out.extend_from_slice(&v.to_le_bytes()); }
    fn write_u32(&mut self, v: u32) { self.out.extend_from_slice(&v.to_le_bytes()); }
    fn write_u64(&mut self, v: u64) { self.out.extend_from_slice(&v.to_le_bytes()); }
    fn write_f32(&mut self, v: f32) {
        let bits = if v.is_nan() { CANON_QNAN_F32_BITS } else if v == 0.0 { 0.0f32.to_bits() } else { v.to_bits() };
        self.out.extend_from_slice(&bits.to_le_bytes());
    }
    fn write_f64(&mut self, v: f64) {
        let bits = if v.is_nan() {
            CANON_QNAN_BITS
        } else if v == 0.0 {
            0.0f64.to_bits()
        } else {
            v.to_bits()
        };
        self.out.extend_from_slice(&bits.to_le_bytes());
    }
    fn write_opt_i64(&mut self, v: Option<i64>) {
        match v {
            None => self.write_u8(0),
            Some(n) => { self.write_u8(1); self.write_i64(n); }
        }
    }
    fn write_opt_i128(&mut self, v: Option<i128>) {
        match v {
            None => self.write_u8(0),
            Some(n) => { self.write_u8(1); self.write_i128(n); }
        }
    }
    fn write_opt_str(&mut self, v: Option<&str>) {
        match v {
            None => self.write_u8(0),
            Some(s) => { self.write_u8(1); self.write_str(s); }
        }
    }
    fn write_str(&mut self, s: &str) {
        self.write_uleb(s.len() as u64);
        self.out.extend_from_slice(s.as_bytes());
    }
    fn write_bytes(&mut self, b: &[u8]) {
        self.write_uleb(b.len() as u64);
        self.out.extend_from_slice(b);
    }
}

fn encode_fields(fields: &[IrField], buf: &mut CanonBuf) {
    buf.write_uleb(fields.len() as u64);
    for f in fields { buf.write_str(&f.name); encode_type(&f.ty, buf); }
}

fn encode_params(params: &[IrParam], buf: &mut CanonBuf) {
    buf.write_uleb(params.len() as u64);
    for p in params {
        buf.write_str(&p.name);
        encode_type(&p.ty, buf);
        buf.write_opt_i128(p.min);
        buf.write_opt_i128(p.max);
    }
}

fn encode_arith_mode(mode: ArithMode, buf: &mut CanonBuf) {
    buf.write_u8(match mode {
        ArithMode::Checked => 0,
        ArithMode::Saturating => 1,
        ArithMode::Wrapping => 2,
    });
}

fn encode_type(ty: &IrType, buf: &mut CanonBuf) {
    match ty {
        IrType::Unit => buf.write_u8(0),
        IrType::Bool => buf.write_u8(1),
        IrType::I32 => buf.write_u8(2),
        IrType::I64 => buf.write_u8(3),
        IrType::U32 => buf.write_u8(4),
        IrType::U64 => buf.write_u8(5),
        IrType::F64 => buf.write_u8(6),
        IrType::Str => buf.write_u8(7),
        IrType::Bytes => buf.write_u8(8),
        IrType::FixedArray(inner, len) => { buf.write_u8(9); encode_type(inner, buf); buf.write_uleb(*len as u64); }
        IrType::Vec(inner) => { buf.write_u8(10); encode_type(inner, buf); }
        IrType::Map(k, v) => { buf.write_u8(11); encode_type(k, buf); encode_type(v, buf); }
        IrType::Option(inner) => { buf.write_u8(12); encode_type(inner, buf); }
        IrType::Result { ok, err } => { buf.write_u8(13); encode_type(ok, buf); encode_type(err, buf); }
        IrType::Named(name) => { buf.write_u8(14); buf.write_str(name); }
        IrType::U8 => buf.write_u8(15),
        IrType::U16 => buf.write_u8(16),
        IrType::Usize => buf.write_u8(17),
        IrType::F32 => buf.write_u8(18),
    }
}

fn encode_lit(lit: &IrLit, buf: &mut CanonBuf) {
    match lit {
        IrLit::Unit => buf.write_u8(0),
        IrLit::Bool(b) => { buf.write_u8(1); buf.write_bool(*b); }
        IrLit::I32(v) => { buf.write_u8(2); buf.write_i32(*v); }
        IrLit::I64(v) => { buf.write_u8(3); buf.write_i64(*v); }
        IrLit::U32(v) => { buf.write_u8(4); buf.write_u32(*v); }
        IrLit::U64(v) => { buf.write_u8(5); buf.write_u64(*v); }
        IrLit::F64(v) => { buf.write_u8(6); buf.write_f64(*v); }
        IrLit::Str(s) => { buf.write_u8(7); buf.write_str(s); }
        IrLit::Bytes(b) => { buf.write_u8(8); buf.write_bytes(b); }
        IrLit::U8(v) => { buf.write_u8(9); buf.write_u8(*v); }
        IrLit::U16(v) => { buf.write_u8(10); buf.write_u16(*v); }
        IrLit::Usize(v) => { buf.write_u8(11); buf.write_u64(*v as u64); }
        IrLit::F32(v) => { buf.write_u8(12); buf.write_f32(*v); }
    }
}

fn encode_stmts(stmts: &[IrStmt], buf: &mut CanonBuf) {
    buf.write_uleb(stmts.len() as u64);
    for stmt in stmts {
        match stmt {
            IrStmt::Let { name, mutable, ty, value } => {
                buf.write_u8(0);
                buf.write_str(name);
                buf.write_bool(*mutable);
                match ty {
                    None => buf.write_u8(0),
                    Some(t) => { buf.write_u8(1); encode_type(t, buf); }
                }
                encode_expr(value, buf);
            }
            IrStmt::Assign { target, value } => { buf.write_u8(1); buf.write_str(target); encode_expr(value, buf); }
            IrStmt::If { cond, then_body, else_body } => {
                buf.write_u8(2);
                encode_expr(cond, buf);
                encode_stmts(then_body, buf);
                encode_stmts(else_body, buf);
            }
            IrStmt::Match { scrutinee, arms } => {
                buf.write_u8(3);
                encode_expr(scrutinee, buf);
                buf.write_uleb(arms.len() as u64);
                for arm in arms { encode_arm(arm, buf); }
            }
            IrStmt::ForBounded { var, start, end_exclusive, max_iters, body } => {
                buf.write_u8(4);
                buf.write_str(var);
                buf.write_i64(*start);
                buf.write_i64(*end_exclusive);
                buf.write_u64(*max_iters);
                encode_stmts(body, buf);
            }
            IrStmt::Return(expr) => {
                buf.write_u8(5);
                match expr {
                    None => buf.write_u8(0),
                    Some(e) => { buf.write_u8(1); encode_expr(e, buf); }
                }
            }
            IrStmt::Expr(expr) => { buf.write_u8(6); encode_expr(expr, buf); }
            IrStmt::AssignField { target, field, value } => {
                buf.write_u8(7); buf.write_str(target); buf.write_str(field); encode_expr(value, buf);
            }
            IrStmt::AssignIndex { target, index, value } => {
                buf.write_u8(8); buf.write_str(target); encode_expr(index, buf); encode_expr(value, buf);
            }
        }
    }
}

fn encode_arm(arm: &MatchArm, buf: &mut CanonBuf) {
    match &arm.pattern {
        IrPattern::Wildcard => buf.write_u8(0),
        IrPattern::Lit(lit) => { buf.write_u8(1); encode_lit(lit, buf); }
        IrPattern::Binding(name) => { buf.write_u8(2); buf.write_str(name); }
        IrPattern::EnumVariant { enum_name, variant, bindings } => {
            buf.write_u8(3);
            buf.write_str(enum_name);
            buf.write_str(variant);
            buf.write_uleb(bindings.len() as u64);
            for b in bindings { buf.write_str(b); }
        }
    }
    encode_stmts(&arm.body, buf);
}

fn encode_expr(expr: &IrExpr, buf: &mut CanonBuf) {
    match expr {
        IrExpr::Lit(lit) => { buf.write_u8(0); encode_lit(lit, buf); }
        IrExpr::Var(name) => { buf.write_u8(1); buf.write_str(name); }
        IrExpr::Unary { op, expr } => {
            buf.write_u8(2);
            match op {
                UnaryOp::Neg(mode) => { buf.write_u8(0); encode_arith_mode(*mode, buf); }
                UnaryOp::Not => buf.write_u8(1),
                UnaryOp::BitNot => buf.write_u8(2),
            }
            encode_expr(expr, buf);
        }
        IrExpr::Binary { op, lhs, rhs } => {
            buf.write_u8(3);
            encode_binop(*op, buf);
            encode_expr(lhs, buf);
            encode_expr(rhs, buf);
        }
        IrExpr::Call { func, args } => { buf.write_u8(4); buf.write_str(func); encode_exprs(args, buf); }
        IrExpr::CapCall { cap, args } => { buf.write_u8(5); buf.write_str(cap.as_str()); encode_exprs(args, buf); }
        IrExpr::Field { base, field } => { buf.write_u8(6); encode_expr(base, buf); buf.write_str(field); }
        IrExpr::Index { base, index } => { buf.write_u8(7); encode_expr(base, buf); encode_expr(index, buf); }
        IrExpr::StructLit { name, fields } => {
            buf.write_u8(8);
            buf.write_str(name);
            buf.write_uleb(fields.len() as u64);
            for (f, v) in fields { buf.write_str(f); encode_expr(v, buf); }
        }
        IrExpr::EnumLit { enum_name, variant, args } => {
            buf.write_u8(9);
            buf.write_str(enum_name);
            buf.write_str(variant);
            encode_exprs(args, buf);
        }
        IrExpr::ArrayLit(items) => { buf.write_u8(10); encode_exprs(items, buf); }
        IrExpr::IfExpr { cond, then_expr, else_expr } => {
            buf.write_u8(11);
            encode_expr(cond, buf);
            encode_expr(then_expr, buf);
            encode_expr(else_expr, buf);
        }
        IrExpr::Try(inner) => { buf.write_u8(12); encode_expr(inner, buf); }
        IrExpr::Cast { expr, ty } => { buf.write_u8(13); encode_expr(expr, buf); encode_type(ty, buf); }
        IrExpr::MethodCall { receiver, method, args } => {
            buf.write_u8(14); encode_expr(receiver, buf); buf.write_str(method); encode_exprs(args, buf);
        }
        IrExpr::OptionLit(inner) => {
            buf.write_u8(15);
            match inner { None => buf.write_u8(0), Some(e) => { buf.write_u8(1); encode_expr(e, buf); } }
        }
        IrExpr::ArrayRepeat { value, len } => { buf.write_u8(16); encode_expr(value, buf); buf.write_uleb(*len as u64); }
        IrExpr::Fold { start, end, inclusive, max_iters, init, acc_var, item_var, body } => {
            buf.write_u8(17);
            encode_expr(start, buf); encode_expr(end, buf); buf.write_bool(*inclusive);
            buf.write_u64(*max_iters); encode_expr(init, buf);
            buf.write_str(acc_var); buf.write_str(item_var); encode_stmts(body, buf);
        }
        IrExpr::Block(stmts) => { buf.write_u8(18); encode_stmts(stmts, buf); }
    }
}

fn encode_exprs(exprs: &[IrExpr], buf: &mut CanonBuf) {
    buf.write_uleb(exprs.len() as u64);
    for e in exprs { encode_expr(e, buf); }
}

fn encode_binop(op: BinOp, buf: &mut CanonBuf) {
    match op {
        BinOp::Add(m) => { buf.write_u8(0); encode_arith_mode(m, buf); }
        BinOp::Sub(m) => { buf.write_u8(1); encode_arith_mode(m, buf); }
        BinOp::Mul(m) => { buf.write_u8(2); encode_arith_mode(m, buf); }
        BinOp::Div(m) => { buf.write_u8(3); encode_arith_mode(m, buf); }
        BinOp::Rem(m) => { buf.write_u8(4); encode_arith_mode(m, buf); }
        BinOp::Eq => buf.write_u8(5),
        BinOp::Ne => buf.write_u8(6),
        BinOp::Lt => buf.write_u8(7),
        BinOp::Le => buf.write_u8(8),
        BinOp::Gt => buf.write_u8(9),
        BinOp::Ge => buf.write_u8(10),
        BinOp::And => buf.write_u8(11),
        BinOp::Or => buf.write_u8(12),
        BinOp::BitAnd => buf.write_u8(13),
        BinOp::BitOr => buf.write_u8(14),
        BinOp::BitXor => buf.write_u8(15),
        BinOp::Shl(m) => { buf.write_u8(16); encode_arith_mode(m, buf); }
        BinOp::Shr(m) => { buf.write_u8(17); encode_arith_mode(m, buf); }
    }
}
