mod bitwise;
mod builtins;
mod compute;
mod const_eval;
mod decls;
mod expr;
mod sksl;
mod stmts;

use crate::ir::{
    ComputeSpec, ShaderIr, StorageAccess, StorageSpec, StructSpec, UniformSpec, VarKind,
    VaryingSpec, WorkgroupSpec,
};
use crate::reader::{RawConst, RawFnDef, RawLoc, RawShader};
use crate::types::GlslType;
use r2r_core::diagnostic::CompileError;
use std::collections::{BTreeMap, BTreeSet};

const MAX_LOOP_ITERS: i64 = 4096;

const UNARY_FLOAT_BUILTINS: &[&str] = &[
    "sin",
    "cos",
    "tan",
    "asin",
    "acos",
    "sinh",
    "cosh",
    "tanh",
    "exp",
    "log",
    "exp2",
    "log2",
    "sqrt",
    "inversesqrt",
    "floor",
    "ceil",
    "trunc",
    "round",
    "fract",
    "radians",
    "degrees",
];

const UNARY_SIGNED_BUILTINS: &[&str] = &["abs", "sign"];
const DERIV_BUILTINS: &[&str] = &["dFdx", "dFdy", "fwidth"];
const SCALAR_CASTS: &[&str] = &["float", "int", "uint", "bool"];

const OTHER_BUILTINS: &[&str] = &[
    "atan",
    "pow",
    "mod",
    "min",
    "max",
    "clamp",
    "mix",
    "step",
    "smoothstep",
    "length",
    "distance",
    "dot",
    "cross",
    "normalize",
    "reflect",
    "refract",
    "faceforward",
    "safe_pow",
    "safe_atan",
    "sample",
    "bitCount",
    "workgroup_barrier",
    "storage_barrier",
    "array_length",
];

fn canonical_builtin(name: &str) -> &str {
    match name {
        "dfdx" => "dFdx",
        "dfdy" => "dFdy",
        "workgroupBarrier" => "workgroup_barrier",
        "storageBarrier" => "storage_barrier",
        "arrayLength" => "array_length",
        other => other,
    }
}

fn canonical_stage_builtin(name: &str) -> Option<&'static str> {
    match name {
        "frag_coord" | "gl_FragCoord" => Some("frag_coord"),
        "front_facing" | "gl_FrontFacing" => Some("front_facing"),
        "vertex_id" | "gl_VertexID" => Some("vertex_id"),
        "global_invocation_id" | "global_id" => Some("global_invocation_id"),
        "local_invocation_id" | "local_id" => Some("local_invocation_id"),
        "local_invocation_index" => Some("local_invocation_index"),
        "workgroup_id" => Some("workgroup_id"),
        "num_workgroups" => Some("num_workgroups"),
        _ => None,
    }
}

fn is_all_builtin_name(name: &str) -> bool {
    let c = canonical_builtin(name);
    UNARY_FLOAT_BUILTINS.contains(&c)
        || UNARY_SIGNED_BUILTINS.contains(&c)
        || DERIV_BUILTINS.contains(&c)
        || SCALAR_CASTS.contains(&c)
        || OTHER_BUILTINS.contains(&c)
        || GlslType::from_builtin(c).is_some_and(|t| t.is_vector() || t.is_matrix())
}

fn all_builtin_candidates() -> Vec<String> {
    let mut out = Vec::new();
    for s in UNARY_FLOAT_BUILTINS
        .iter()
        .chain(UNARY_SIGNED_BUILTINS.iter())
        .chain(DERIV_BUILTINS.iter())
        .chain(SCALAR_CASTS.iter())
        .chain(OTHER_BUILTINS.iter())
    {
        out.push((*s).to_string());
    }
    for s in [
        "dfdx", "dfdy", "workgroupBarrier", "storageBarrier", "arrayLength", "vec2", "vec3",
        "vec4", "ivec2", "ivec3", "ivec4", "uvec2", "uvec3", "uvec4", "bvec2", "bvec3", "bvec4",
        "mat2", "mat3", "mat4",
    ] {
        out.push(s.to_string());
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Const,
    Fn,
    Vertex,
    Fragment,
    Compute,
}

impl Stage {
    fn as_str(self) -> &'static str {
        match self {
            Stage::Const => "const",
            Stage::Fn => "fn",
            Stage::Vertex => "vertex",
            Stage::Fragment => "fragment",
            Stage::Compute => "compute",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Positivity {
    Positive,
    NonNegative,
    NonZero,
    Unknown,
}

#[derive(Debug, Clone)]
struct ScopeVar {
    kind: VarKind,
    ty: GlslType,
    positivity: Positivity,
    uniform: bool,
    mutated: bool,
}

#[derive(Debug, Clone)]
struct OuterSnap {
    scope_idx: usize,
    name: String,
    was_mutated: bool,
    then_mutated: bool,
    positivity: Positivity,
    uniform: bool,
}

#[derive(Debug, Clone)]
enum ConstVal {
    Float(f64),
    Int(i64),
    Uint(u64),
    Bool(bool),
    VecFloat(Vec<f64>),
    VecInt(Vec<i64>),
    VecUint(Vec<u64>),
}

/// Type-check and safety-lint a [`RawShader`] into a fully typed [`ShaderIr`].
pub fn analyze(raw: &RawShader) -> Result<ShaderIr, CompileError> {
    Analyzer::new(raw).run()
}

struct Analyzer<'a> {
    raw: &'a RawShader,
    structs: BTreeMap<String, StructSpec>,
    uniforms: BTreeMap<String, UniformSpec>,
    storages: BTreeMap<String, StorageSpec>,
    workgroups: BTreeMap<String, WorkgroupSpec>,
    varyings: BTreeMap<String, VaryingSpec>,
    consts: BTreeMap<String, &'a RawConst>,
    visible_consts: BTreeMap<String, &'a RawConst>,
    const_values: BTreeMap<String, ConstVal>,
    fns: BTreeMap<String, &'a RawFnDef>,
    call_graph: BTreeMap<String, BTreeSet<String>>,
    fn_uses_deriv: BTreeSet<String>,
    fn_uses_discard: BTreeSet<String>,
    non_uniform_calls: Vec<(RawLoc, String)>,
    vertex_calls: Vec<(RawLoc, String)>,
    compute_calls: Vec<(RawLoc, String)>,
    uses_safe_pow: bool,
    uses_safe_atan: bool,
    stage: Stage,
    current_fn: Option<String>,
    expected_return: Option<GlslType>,
    scopes: Vec<BTreeMap<String, ScopeVar>>,
    loop_depth: usize,
    non_uniform_depth: usize,
    post_non_uniform_discard: bool,
}

impl<'a> Analyzer<'a> {
    fn new(raw: &'a RawShader) -> Self {
        Self {
            raw,
            structs: BTreeMap::new(),
            uniforms: BTreeMap::new(),
            storages: BTreeMap::new(),
            workgroups: BTreeMap::new(),
            varyings: BTreeMap::new(),
            consts: BTreeMap::new(),
            visible_consts: BTreeMap::new(),
            const_values: BTreeMap::new(),
            fns: BTreeMap::new(),
            call_graph: BTreeMap::new(),
            fn_uses_deriv: BTreeSet::new(),
            fn_uses_discard: BTreeSet::new(),
            non_uniform_calls: Vec::new(),
            vertex_calls: Vec::new(),
            compute_calls: Vec::new(),
            uses_safe_pow: false,
            uses_safe_atan: false,
            stage: Stage::Const,
            current_fn: None,
            expected_return: None,
            scopes: vec![BTreeMap::new()],
            loop_depth: 0,
            non_uniform_depth: 0,
            post_non_uniform_discard: false,
        }
    }

    fn run(mut self) -> Result<ShaderIr, CompileError> {
        self.index_declarations()?;
        self.validate_sksl_targets()?;
        self.validate_structs()?;
        let resolved_storages = self.validate_compute_decls()?;
        self.validate_fn_signatures()?;
        let typed_consts = self.analyze_consts()?;
        let typed_fns = self.analyze_fns()?;
        self.check_recursion()?;

        let raw = self.raw;
        let vertex_body = match &raw.vertex {
            Some(v) => Some(self.analyze_stage(Stage::Vertex, &v.body, &v.loc, GlslType::Vec4)?),
            None => None,
        };
        let fragment_body = match &raw.fragment {
            Some(f) => {
                Some(self.analyze_stage(Stage::Fragment, &f.body, &f.loc, GlslType::Vec4)?)
            }
            None => None,
        };
        let compute = match &raw.compute {
            Some(c) => {
                let body = self.analyze_stage(Stage::Compute, &c.body, &c.loc, GlslType::Void)?;
                Some(ComputeSpec {
                    workgroup_size: c.workgroup_size,
                    body,
                    line: c.loc.span.line,
                })
            }
            None => None,
        };

        self.propagate_deriv_usage();
        self.propagate_discard_usage();
        self.check_non_uniform_deriv_calls()?;
        self.check_vertex_discard_calls()?;
        self.check_compute_forbidden_calls()?;

        Ok(ShaderIr {
            name: self.raw.name.clone(),
            version: self.raw.version.clone(),
            source: self.raw.path.clone(),
            is_fragment: self.raw.is_fragment,
            pure_dsl: self.raw.pure_dsl,
            fips_strict: self.raw.fips_strict,
            pqc_strict: self.raw.pqc_strict,
            precision: self.raw.precision,
            targets: self.raw.targets.clone(),
            uniforms: self.raw.uniforms.clone(),
            storages: resolved_storages,
            workgroups: self.raw.workgroups.clone(),
            consts: typed_consts,
            varyings: self.raw.varyings.clone(),
            structs: self.raw.structs.clone(),
            fns: typed_fns,
            vertex_body,
            vertex_line: self
                .raw
                .vertex
                .as_ref()
                .map_or(self.raw.root_loc.span.line, |v| v.loc.span.line),
            fragment_body,
            fragment_line: self
                .raw
                .fragment
                .as_ref()
                .map_or(self.raw.root_loc.span.line, |f| f.loc.span.line),
            compute,
            default_vertex: self.raw.default_vertex,
            uses_safe_pow: self.uses_safe_pow,
            uses_safe_atan: self.uses_safe_atan,
        })
    }
}
