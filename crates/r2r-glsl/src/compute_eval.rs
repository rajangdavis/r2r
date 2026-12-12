//! Zero-dependency workgroup-grid compute shader evaluator for [`ShaderIr`].

mod expr;

use crate::ir::{
    AssignOp, FnSpec, ShaderIr, Stmt, StorageAccess, StructSpec, UniformSpec, UniformValue,
};
use crate::types::GlslType;
use std::collections::BTreeMap;

/// Runtime value produced and manipulated by the compute shader evaluator.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Float(f32), Int(i32), Uint(u32), Bool(bool),
    Vec2([f32; 2]), Vec3([f32; 3]), Vec4([f32; 4]),
    IVec2([i32; 2]), IVec3([i32; 3]), IVec4([i32; 4]),
    UVec2([u32; 2]), UVec3([u32; 3]), UVec4([u32; 4]),
    BVec2([bool; 2]), BVec3([bool; 3]), BVec4([bool; 4]),
    Array(Vec<Value>),
    Struct(BTreeMap<String, Value>),
    Void,
}

impl Value {
    pub fn as_f32(&self) -> Option<f32> { match *self { Value::Float(v) => Some(v), _ => None } }
    pub fn as_i32(&self) -> Option<i32> { match *self { Value::Int(v) => Some(v), _ => None } }
    pub fn as_u32(&self) -> Option<u32> { match *self { Value::Uint(v) => Some(v), _ => None } }
    pub fn as_bool(&self) -> Option<bool> { match *self { Value::Bool(v) => Some(v), _ => None } }

    pub(crate) fn zero_for(ty: &GlslType, structs: &BTreeMap<String, StructSpec>) -> Result<Value, String> {
        Ok(match ty {
            GlslType::Float => Value::Float(0.0), GlslType::Int => Value::Int(0),
            GlslType::Uint => Value::Uint(0), GlslType::Bool => Value::Bool(false), GlslType::Void => Value::Void,
            GlslType::Vec2 => Value::Vec2([0.0; 2]), GlslType::Vec3 => Value::Vec3([0.0; 3]), GlslType::Vec4 => Value::Vec4([0.0; 4]),
            GlslType::IVec2 => Value::IVec2([0; 2]), GlslType::IVec3 => Value::IVec3([0; 3]), GlslType::IVec4 => Value::IVec4([0; 4]),
            GlslType::UVec2 => Value::UVec2([0; 2]), GlslType::UVec3 => Value::UVec3([0; 3]), GlslType::UVec4 => Value::UVec4([0; 4]),
            GlslType::BVec2 => Value::BVec2([false; 2]), GlslType::BVec3 => Value::BVec3([false; 3]), GlslType::BVec4 => Value::BVec4([false; 4]),
            GlslType::Array(elem, n) => Value::Array(vec![Self::zero_for(elem, structs)?; *n]),
            GlslType::Struct(name) => {
                let spec = structs.get(name).ok_or_else(|| format!("unknown struct `{name}`"))?;
                let mut fields = BTreeMap::new();
                for f in &spec.fields { fields.insert(f.name.clone(), Self::zero_for(&f.ty, structs)?); }
                Value::Struct(fields)
            }
            other => return Err(format!("unsupported zero-init type `{other}` in compute_eval")),
        })
    }
}

/// Typed host storage buffer contents passed to and returned from [`dispatch`].
#[derive(Debug, Clone, PartialEq)]
pub enum BufferData { F32(Vec<f32>), U32(Vec<u32>), I32(Vec<i32>), Values(Vec<Value>) }

impl BufferData {
    pub fn f32(data: impl Into<Vec<f32>>) -> Self { Self::F32(data.into()) }
    pub fn u32(data: impl Into<Vec<u32>>) -> Self { Self::U32(data.into()) }
    pub fn i32(data: impl Into<Vec<i32>>) -> Self { Self::I32(data.into()) }
    pub fn values(data: impl Into<Vec<Value>>) -> Self { Self::Values(data.into()) }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn len(&self) -> usize {
        match self { BufferData::F32(v) => v.len(), BufferData::U32(v) => v.len(), BufferData::I32(v) => v.len(), BufferData::Values(v) => v.len() }
    }
    pub fn as_f32(&self) -> Option<&[f32]> { match self { BufferData::F32(v) => Some(v), _ => None } }
    pub fn as_u32(&self) -> Option<&[u32]> { match self { BufferData::U32(v) => Some(v), _ => None } }
    pub fn as_i32(&self) -> Option<&[i32]> { match self { BufferData::I32(v) => Some(v), _ => None } }

    pub(crate) fn get(&self, name: &str, idx: usize) -> Result<Value, String> {
        let len = self.len();
        if idx >= len { return Err(format!("storage buffer `{name}` index {idx} out of bounds (len {len})")); }
        Ok(match self {
            BufferData::F32(v) => Value::Float(v[idx]), BufferData::U32(v) => Value::Uint(v[idx]),
            BufferData::I32(v) => Value::Int(v[idx]), BufferData::Values(v) => v[idx].clone(),
        })
    }

    pub(crate) fn set(&mut self, name: &str, idx: usize, val: Value) -> Result<(), String> {
        let len = self.len();
        if idx >= len { return Err(format!("storage buffer `{name}` index {idx} out of bounds (len {len})")); }
        match self {
            BufferData::F32(v) => v[idx] = val.as_f32().ok_or_else(|| format!("type mismatch writing {val:?} into f32 storage `{name}`"))?,
            BufferData::U32(v) => v[idx] = val.as_u32().ok_or_else(|| format!("type mismatch writing {val:?} into u32 storage `{name}`"))?,
            BufferData::I32(v) => v[idx] = val.as_i32().ok_or_else(|| format!("type mismatch writing {val:?} into i32 storage `{name}`"))?,
            BufferData::Values(v) => v[idx] = val,
        }
        Ok(())
    }
}

/// Uniform values and storage buffers supplied to a compute [`dispatch`].
#[derive(Debug, Clone, Default)]
pub struct ComputeInputs {
    pub uniforms: BTreeMap<String, Value>,
    pub buffers: BTreeMap<String, BufferData>,
}

/// Output buffers and execution counters returned from [`dispatch`].
#[derive(Debug, Clone, PartialEq)]
pub struct ComputeResult {
    pub buffers: BTreeMap<String, BufferData>,
    pub invocations: usize,
    pub barriers_hit: usize,
}

pub(crate) struct SharedState<'a> {
    pub structs: BTreeMap<String, StructSpec>,
    pub fns: BTreeMap<String, &'a FnSpec>,
    pub consts: BTreeMap<String, Value>,
    pub uniforms: BTreeMap<String, Value>,
    pub storage_access: BTreeMap<String, StorageAccess>,
    pub storage_is_array: BTreeMap<String, bool>,
    pub buffers: BTreeMap<String, BufferData>,
    pub workgroups: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Builtins {
    pub global_invocation_id: [u32; 3],
    pub local_invocation_id: [u32; 3],
    pub local_invocation_index: u32,
    pub workgroup_id: [u32; 3],
    pub num_workgroups: [u32; 3],
}

enum Frame<'a> {
    Block { stmts: &'a [Stmt], pc: usize },
    For { var: &'a str, next_val: i64, stop: i64, inclusive: bool, step: i64, body: &'a [Stmt] },
}

struct Fiber<'a> {
    builtins: Builtins,
    scopes: Vec<BTreeMap<String, Value>>,
    frames: Vec<Frame<'a>>,
    done: bool,
}

enum Yield { Barrier(usize), Done }

/// Execute a compiled compute [`ShaderIr`] across a 3D workgroup grid.
pub fn dispatch(
    ir: &ShaderIr,
    num_workgroups: [u32; 3],
    inputs: ComputeInputs,
) -> Result<ComputeResult, String> {
    let comp = ir.compute.as_ref().ok_or_else(|| format!("shader `{}` is not a compute shader", ir.name))?;
    if num_workgroups[0] == 0 || num_workgroups[1] == 0 || num_workgroups[2] == 0 {
        return Err(format!("dispatch num_workgroups must have all dimensions >= 1, got {num_workgroups:?}"));
    }
    let [wx, wy, wz] = comp.workgroup_size;
    let wg_threads = (wx as usize).checked_mul(wy as usize).and_then(|v| v.checked_mul(wz as usize))
        .ok_or_else(|| "workgroup thread count overflow".to_string())?;
    let total_wgs = (num_workgroups[0] as usize).checked_mul(num_workgroups[1] as usize)
        .and_then(|v| v.checked_mul(num_workgroups[2] as usize))
        .ok_or_else(|| "num_workgroups count overflow".to_string())?;
    let total_invocations = wg_threads.checked_mul(total_wgs)
        .ok_or_else(|| "total invocation count overflow".to_string())?;

    let mut uniforms = inputs.uniforms;
    for u in &ir.uniforms {
        if !uniforms.contains_key(&u.name) {
            if let Some(ref def) = u.default { uniforms.insert(u.name.clone(), uniform_default_value(u, def)?); }
            else { return Err(format!("missing required uniform `{}`", u.name)); }
        }
    }

    let mut storage_access = BTreeMap::new();
    let mut storage_is_array = BTreeMap::new();
    for s in &ir.storages {
        let buf = inputs.buffers.get(&s.name)
            .ok_or_else(|| format!("missing required storage buffer `{}`", s.name))?;
        if let GlslType::Array(_, expected) = &s.ty {
            if buf.len() != *expected {
                return Err(format!("storage buffer `{}` expects fixed length {expected}, got {}", s.name, buf.len()));
            }
        }
        storage_access.insert(s.name.clone(), s.access);
        storage_is_array.insert(
            s.name.clone(),
            matches!(s.ty, GlslType::Array(_, _) | GlslType::RuntimeArray(_)),
        );
    }

    let mut shared = SharedState {
        structs: ir.struct_map(),
        fns: ir.fns.iter().map(|f| (f.name.clone(), f)).collect(),
        consts: BTreeMap::new(), uniforms, storage_access, storage_is_array,
        buffers: inputs.buffers, workgroups: BTreeMap::new(),
    };

    let dummy = Builtins {
        global_invocation_id: [0; 3], local_invocation_id: [0; 3],
        local_invocation_index: 0, workgroup_id: [0; 3], num_workgroups,
    };
    let mut empty_scopes = Vec::new();
    for c in &ir.consts {
        let v = expr::eval_expr(&c.expr, &mut empty_scopes, dummy, &mut shared)?;
        shared.consts.insert(c.name.clone(), v);
    }

    let mut barriers_hit = 0usize;
    for wg_z in 0..num_workgroups[2] {
        for wg_y in 0..num_workgroups[1] {
            for wg_x in 0..num_workgroups[0] {
                shared.workgroups.clear();
                for wg in &ir.workgroups {
                    shared.workgroups.insert(wg.name.clone(), Value::zero_for(&wg.ty, &shared.structs)?);
                }
                let mut fibers = Vec::with_capacity(wg_threads);
                for lz in 0..wz {
                    for ly in 0..wy {
                        for lx in 0..wx {
                            fibers.push(Fiber {
                                builtins: Builtins {
                                    global_invocation_id: [wg_x * wx + lx, wg_y * wy + ly, wg_z * wz + lz],
                                    local_invocation_id: [lx, ly, lz],
                                    local_invocation_index: lx + ly * wx + lz * wx * wy,
                                    workgroup_id: [wg_x, wg_y, wg_z], num_workgroups,
                                },
                                scopes: vec![BTreeMap::new()],
                                frames: vec![Frame::Block { stmts: &comp.body, pc: 0 }],
                                done: false,
                            });
                        }
                    }
                }
                loop {
                    let (mut barrier_site, mut at_barrier, mut done_count) = (None, 0usize, 0usize);
                    for fiber in &mut fibers {
                        if fiber.done { done_count += 1; continue; }
                        match step_until_yield(fiber, &mut shared)? {
                            Yield::Barrier(site) => {
                                if barrier_site.is_some_and(|prev| prev != site) {
                                    return Err("divergent workgroup_barrier: invocations reached different barrier sites".into());
                                }
                                barrier_site = Some(site);
                                at_barrier += 1;
                            }
                            Yield::Done => { fiber.done = true; done_count += 1; }
                        }
                    }
                    if done_count == wg_threads { break; }
                    if at_barrier == wg_threads { barriers_hit += 1; continue; }
                    return Err(format!("divergent workgroup_barrier: {at_barrier}/{wg_threads} invocations reached barrier while {done_count} exited"));
                }
            }
        }
    }
    Ok(ComputeResult { buffers: shared.buffers, invocations: total_invocations, barriers_hit })
}

pub(crate) fn for_cond(cur: i64, stop: i64, inclusive: bool, step: i64) -> Result<bool, String> {
    if step == 0 { return Err("for loop step cannot be 0".into()); }
    Ok(if step > 0 { if inclusive { cur <= stop } else { cur < stop } }
       else if inclusive { cur >= stop } else { cur > stop })
}

fn step_until_yield<'a>(fiber: &mut Fiber<'a>, shared: &mut SharedState<'a>) -> Result<Yield, String> {
    while let Some(top) = fiber.frames.last_mut() {
        match top {
            Frame::Block { stmts, pc } => {
                if *pc >= stmts.len() { fiber.frames.pop(); fiber.scopes.pop(); continue; }
                let stmt = &stmts[*pc];
                *pc += 1;
                match stmt {
                    Stmt::VarDecl { name, init, .. } => {
                        let v = expr::eval_expr(init, &mut fiber.scopes, fiber.builtins, shared)?;
                        fiber.scopes.last_mut().unwrap().insert(name.clone(), v);
                    }
                    Stmt::Assign { target, op, value } => exec_assign(target, *op, value, &mut fiber.scopes, fiber.builtins, shared)?,
                    Stmt::If { cond, then_body, else_body } => {
                        let c = expr::eval_expr(cond, &mut fiber.scopes, fiber.builtins, shared)?
                            .as_bool().ok_or("if condition must evaluate to bool")?;
                        let branch = if c { then_body } else { else_body };
                        if !branch.is_empty() {
                            fiber.scopes.push(BTreeMap::new());
                            fiber.frames.push(Frame::Block { stmts: branch, pc: 0 });
                        }
                    }
                    Stmt::For { var, start_int, stop_int, inclusive, step, body } => {
                        if for_cond(*start_int, *stop_int, *inclusive, *step)? {
                            let mut s = BTreeMap::new();
                            s.insert(var.clone(), Value::Int(*start_int as i32));
                            fiber.scopes.push(s);
                            fiber.frames.push(Frame::For {
                                var: var.as_str(), next_val: *start_int + *step,
                                stop: *stop_int, inclusive: *inclusive, step: *step, body,
                            });
                            fiber.scopes.push(BTreeMap::new());
                            fiber.frames.push(Frame::Block { stmts: body, pc: 0 });
                        }
                    }
                    Stmt::Break => while let Some(f) = fiber.frames.pop() {
                        fiber.scopes.pop();
                        if matches!(f, Frame::For { .. }) { break; }
                    },
                    Stmt::Continue => while !matches!(fiber.frames.last(), Some(Frame::For { .. }) | None) {
                        fiber.frames.pop(); fiber.scopes.pop();
                    },
                    Stmt::Return { .. } => { fiber.frames.clear(); fiber.scopes.clear(); return Ok(Yield::Done); }
                    Stmt::ExprStmt { expr: e } => {
                        if expr::is_barrier_call(e) { return Ok(Yield::Barrier(stmt as *const Stmt as usize)); }
                        let _ = expr::eval_expr(e, &mut fiber.scopes, fiber.builtins, shared)?;
                    }
                    Stmt::Discard => return Err("`discard` is not valid in compute stage".into()),
                }
            }
            Frame::For { var, next_val, stop, inclusive, step, body } => {
                if for_cond(*next_val, *stop, *inclusive, *step)? {
                    let cur = *next_val;
                    *next_val += *step;
                    let (vname, lbody) = (*var, *body);
                    fiber.scopes.last_mut().unwrap().insert(vname.to_string(), Value::Int(cur as i32));
                    fiber.scopes.push(BTreeMap::new());
                    fiber.frames.push(Frame::Block { stmts: lbody, pc: 0 });
                } else { fiber.frames.pop(); fiber.scopes.pop(); }
            }
        }
    }
    Ok(Yield::Done)
}

pub(crate) fn exec_assign<'a>(
    target: &crate::ir::Expr, op: AssignOp, value: &crate::ir::Expr,
    scopes: &mut Vec<BTreeMap<String, Value>>, builtins: Builtins, shared: &mut SharedState<'a>,
) -> Result<(), String> {
    let lv = expr::resolve_lvalue(target, scopes, builtins, shared)?;
    let rhs = expr::eval_expr(value, scopes, builtins, shared)?;
    let final_val = if let Some(bin) = expr::assign_to_bin(op) {
        let cur = expr::read_lvalue(&lv, scopes, shared)?;
        expr::eval_binary_values(bin, cur, rhs)?
    } else { rhs };
    expr::write_lvalue(&lv, final_val, scopes, shared)
}

fn uniform_default_value(spec: &UniformSpec, val: &UniformValue) -> Result<Value, String> {
    convert_uniform_value(&spec.ty, val)
}

fn convert_uniform_value(ty: &GlslType, val: &UniformValue) -> Result<Value, String> {
    match (ty, val) {
        (GlslType::Float, UniformValue::Float(v)) => Ok(Value::Float(*v as f32)),
        (GlslType::Int, UniformValue::Int(v)) => Ok(Value::Int(*v as i32)),
        (GlslType::Uint, UniformValue::Uint(v)) => Ok(Value::Uint(*v as u32)),
        (GlslType::Uint, UniformValue::Int(v)) if *v >= 0 => Ok(Value::Uint(*v as u32)),
        (GlslType::Bool, UniformValue::Bool(v)) => Ok(Value::Bool(*v)),
        (GlslType::Array(elem, _), UniformValue::Array(items)) => items
            .iter().map(|it| convert_uniform_value(elem, it)).collect::<Result<Vec<_>, _>>().map(Value::Array),
        (t, UniformValue::Array(items)) if t.is_vector() => {
            let (elem, dim) = t.vec_info().unwrap();
            if items.len() != dim { return Err(format!("uniform default len mismatch for `{t}`")); }
            let vals: Vec<Value> = items.iter().map(|it| convert_uniform_value(&elem, it)).collect::<Result<_, _>>()?;
            expr::pack_vec_values(t, &vals)
        }
        _ => Err(format!("cannot convert uniform default {val:?} to `{ty}`")),
    }
}

pub(crate) enum Elems { F(Vec<f32>), I(Vec<i32>), U(Vec<u32>), B(Vec<bool>) }

pub(crate) fn to_elems(v: &Value) -> Option<Elems> {
    Some(match *v {
        Value::Float(x) => Elems::F(vec![x]), Value::Vec2(a) => Elems::F(a.into()),
        Value::Vec3(a) => Elems::F(a.into()), Value::Vec4(a) => Elems::F(a.into()),
        Value::Int(x) => Elems::I(vec![x]), Value::IVec2(a) => Elems::I(a.into()),
        Value::IVec3(a) => Elems::I(a.into()), Value::IVec4(a) => Elems::I(a.into()),
        Value::Uint(x) => Elems::U(vec![x]), Value::UVec2(a) => Elems::U(a.into()),
        Value::UVec3(a) => Elems::U(a.into()), Value::UVec4(a) => Elems::U(a.into()),
        Value::Bool(x) => Elems::B(vec![x]), Value::BVec2(a) => Elems::B(a.into()),
        Value::BVec3(a) => Elems::B(a.into()), Value::BVec4(a) => Elems::B(a.into()),
        _ => return None,
    })
}

pub(crate) fn from_elems(e: Elems) -> Result<Value, String> {
    Ok(match e {
        Elems::F(a) => match a.len() { 1 => Value::Float(a[0]), 2 => Value::Vec2([a[0], a[1]]), 3 => Value::Vec3([a[0], a[1], a[2]]), 4 => Value::Vec4([a[0], a[1], a[2], a[3]]), n => return Err(format!("bad fvec len {n}")) },
        Elems::I(a) => match a.len() { 1 => Value::Int(a[0]), 2 => Value::IVec2([a[0], a[1]]), 3 => Value::IVec3([a[0], a[1], a[2]]), 4 => Value::IVec4([a[0], a[1], a[2], a[3]]), n => return Err(format!("bad ivec len {n}")) },
        Elems::U(a) => match a.len() { 1 => Value::Uint(a[0]), 2 => Value::UVec2([a[0], a[1]]), 3 => Value::UVec3([a[0], a[1], a[2]]), 4 => Value::UVec4([a[0], a[1], a[2], a[3]]), n => return Err(format!("bad uvec len {n}")) },
        Elems::B(a) => match a.len() { 1 => Value::Bool(a[0]), 2 => Value::BVec2([a[0], a[1]]), 3 => Value::BVec3([a[0], a[1], a[2]]), 4 => Value::BVec4([a[0], a[1], a[2], a[3]]), n => return Err(format!("bad bvec len {n}")) },
    })
}

fn swizzle_idx(c: char) -> Result<usize, String> {
    match c { 'x' | 'r' | 's' => Ok(0), 'y' | 'g' | 't' => Ok(1), 'z' | 'b' | 'p' => Ok(2), 'w' | 'a' | 'q' => Ok(3), _ => Err(format!("bad swizzle `{c}`")) }
}

pub(crate) fn eval_swizzle(v: &Value, comps: &str) -> Result<Value, String> {
    let idxs: Vec<usize> = comps.chars().map(swizzle_idx).collect::<Result<_, _>>()?;
    match to_elems(v).ok_or_else(|| format!("cannot swizzle {v:?}"))? {
        Elems::F(a) => from_elems(Elems::F(idxs.iter().map(|&i| a.get(i).copied().ok_or("swizzle oob")).collect::<Result<_, _>>()?)),
        Elems::I(a) => from_elems(Elems::I(idxs.iter().map(|&i| a.get(i).copied().ok_or("swizzle oob")).collect::<Result<_, _>>()?)),
        Elems::U(a) => from_elems(Elems::U(idxs.iter().map(|&i| a.get(i).copied().ok_or("swizzle oob")).collect::<Result<_, _>>()?)),
        Elems::B(a) => from_elems(Elems::B(idxs.iter().map(|&i| a.get(i).copied().ok_or("swizzle oob")).collect::<Result<_, _>>()?)),
    }
}

pub(crate) fn write_swizzle(slot: &mut Value, comps: &str, rhs: Value) -> Result<(), String> {
    let idxs: Vec<usize> = comps.chars().map(swizzle_idx).collect::<Result<_, _>>()?;
    *slot = match (to_elems(slot), to_elems(&rhs)) {
        (Some(Elems::F(mut a)), Some(Elems::F(b))) => { for (&i, &x) in idxs.iter().zip(&b) { *a.get_mut(i).ok_or("swizzle oob")? = x; } from_elems(Elems::F(a))? }
        (Some(Elems::I(mut a)), Some(Elems::I(b))) => { for (&i, &x) in idxs.iter().zip(&b) { *a.get_mut(i).ok_or("swizzle oob")? = x; } from_elems(Elems::I(a))? }
        (Some(Elems::U(mut a)), Some(Elems::U(b))) => { for (&i, &x) in idxs.iter().zip(&b) { *a.get_mut(i).ok_or("swizzle oob")? = x; } from_elems(Elems::U(a))? }
        (Some(Elems::B(mut a)), Some(Elems::B(b))) => { for (&i, &x) in idxs.iter().zip(&b) { *a.get_mut(i).ok_or("swizzle oob")? = x; } from_elems(Elems::B(a))? }
        _ => return Err(format!("cannot write swizzle `.{comps}`")),
    };
    Ok(())
}

pub(crate) fn index_value(v: &Value, idx: usize) -> Result<Value, String> {
    match v {
        Value::Array(e) => e.get(idx).cloned().ok_or_else(|| format!("array index {idx} out of bounds (len {})", e.len())),
        _ => match to_elems(v).ok_or_else(|| format!("cannot index {v:?}"))? {
            Elems::F(a) => a.get(idx).copied().map(Value::Float).ok_or_else(|| format!("vec index {idx} oob")),
            Elems::I(a) => a.get(idx).copied().map(Value::Int).ok_or_else(|| format!("ivec index {idx} oob")),
            Elems::U(a) => a.get(idx).copied().map(Value::Uint).ok_or_else(|| format!("uvec index {idx} oob")),
            Elems::B(a) => a.get(idx).copied().map(Value::Bool).ok_or_else(|| format!("bvec index {idx} oob")),
        },
    }
}

pub(crate) fn write_vec_index(slot: &mut Value, idx: usize, rhs: Value) -> Result<(), String> {
    *slot = match (to_elems(slot), rhs) {
        (Some(Elems::F(mut a)), Value::Float(x)) => { *a.get_mut(idx).ok_or("vec index oob")? = x; from_elems(Elems::F(a))? }
        (Some(Elems::I(mut a)), Value::Int(x)) => { *a.get_mut(idx).ok_or("ivec index oob")? = x; from_elems(Elems::I(a))? }
        (Some(Elems::U(mut a)), Value::Uint(x)) => { *a.get_mut(idx).ok_or("uvec index oob")? = x; from_elems(Elems::U(a))? }
        (Some(Elems::B(mut a)), Value::Bool(x)) => { *a.get_mut(idx).ok_or("bvec index oob")? = x; from_elems(Elems::B(a))? }
        _ => return Err(format!("cannot index-write {slot:?}")),
    };
    Ok(())
}
