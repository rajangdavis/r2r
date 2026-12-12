use crate::ir::{
    FieldSpec, ParamSpec, StructSpec, UniformRange, UniformSpec, UniformValue, VaryingSpec, WorkgroupSpec,
};
pub use crate::reader_compute::{RawCompute, RawStorage};
use crate::types::{GlslType, Precision, Target};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

const SHADER_DECLS: &[&str] = &[
    "set", "precision", "target", "use", "uniform", "storage", "workgroup",
    "const", "varying", "struct", "fn", "vertex", "fragment", "compute",
];
const FRAGMENT_DECLS: &[&str] = &[
    "set", "precision", "target", "use", "uniform", "const", "varying", "struct", "fn",
];
const UNIFORM_KWARGS: &[&str] = &["default", "range", "label"];
const VALID_PRECISIONS: &[&str] = &["highp", "mediump"];
const VALID_TARGETS: &[&str] = &["glsl_es300", "wgsl", "sksl", "msl"];

/// Source location attached to untyped reader AST nodes.
#[derive(Debug, Clone)]
pub struct RawLoc {
    pub file_idx: usize,
    pub span: Span,
    pub byte_start: usize,
    pub byte_end: usize,
}

#[derive(Debug, Clone)]
pub struct RawConst {
    pub name: String,
    pub ty: GlslType,
    pub expr: RawExpr,
    pub loc: RawLoc,
    pub expr_loc: RawLoc,
}

#[derive(Debug, Clone)]
pub struct RawFnDef {
    pub name: String,
    pub params: Vec<ParamSpec>,
    pub param_locs: Vec<RawLoc>,
    pub return_type: GlslType,
    pub body: Vec<RawStmt>,
    pub loc: RawLoc,
}

#[derive(Debug, Clone)]
pub struct RawStage {
    pub body: Vec<RawStmt>,
    pub loc: RawLoc,
}

#[derive(Debug, Clone)]
pub struct RawShader {
    pub name: String,
    pub version: String,
    pub path: String,
    pub sources: Vec<(String, String)>,
    pub is_fragment: bool,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub precision: Precision,
    pub targets: Vec<Target>,
    pub has_explicit_targets: bool,
    pub uniforms: Vec<UniformSpec>,
    pub uniform_locs: Vec<RawLoc>,
    pub storages: Vec<RawStorage>,
    pub workgroups: Vec<WorkgroupSpec>,
    pub workgroup_locs: Vec<RawLoc>,
    pub consts: Vec<RawConst>,
    pub varyings: Vec<VaryingSpec>,
    pub varying_locs: Vec<RawLoc>,
    pub structs: Vec<StructSpec>,
    pub struct_locs: Vec<RawLoc>,
    pub struct_field_locs: Vec<Vec<RawLoc>>,
    pub fns: Vec<RawFnDef>,
    pub vertex: Option<RawStage>,
    pub fragment: Option<RawStage>,
    pub compute: Option<RawCompute>,
    pub default_vertex: bool,
    pub root_loc: RawLoc,
}

impl RawShader {
    pub fn bad(&self, loc: &RawLoc, code: &str, message: impl Into<String>) -> CompileError {
        let (path, _src) = &self.sources[loc.file_idx];
        CompileError::from_diagnostic(Diagnostic::at(path, loc.span, code, message))
    }

    pub fn bad_suggest<I, S>(
        &self,
        loc: &RawLoc,
        code: &str,
        message: impl Into<String>,
        word: &str,
        candidates: I,
    ) -> CompileError
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (path, src) = &self.sources[loc.file_idx];
        Diagnostic::bad(
            path,
            src,
            loc.byte_start,
            loc.byte_end,
            code,
            message,
            Some(word),
            candidates,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogicalOp {
    And,
    Or,
}

#[derive(Debug, Clone)]
pub enum RawElse {
    Else(Vec<RawStmt>),
    Elsif(Box<RawStmt>),
}

#[derive(Debug, Clone)]
pub enum RawStmt {
    LocalVarWrite {
        name: String,
        value: RawExpr,
        loc: RawLoc,
    },
    LocalVarOpWrite {
        name: String,
        op: String,
        value: RawExpr,
        loc: RawLoc,
    },
    CallOpWrite {
        receiver: RawExpr,
        attr: String,
        op: String,
        value: RawExpr,
        loc: RawLoc,
    },
    IndexOpWrite {
        receiver: RawExpr,
        args: Vec<RawExpr>,
        op: String,
        value: RawExpr,
        loc: RawLoc,
    },
    If {
        cond: RawExpr,
        then_body: Vec<RawStmt>,
        else_clause: Option<RawElse>,
        loc: RawLoc,
    },
    Unless {
        cond: RawExpr,
        then_body: Vec<RawStmt>,
        else_body: Vec<RawStmt>,
        has_else: bool,
        loc: RawLoc,
    },
    While {
        loc: RawLoc,
    },
    Until {
        loc: RawLoc,
    },
    Break {
        loc: RawLoc,
    },
    Next {
        loc: RawLoc,
    },
    Return {
        args: Vec<RawExpr>,
        loc: RawLoc,
    },
    BlockCall {
        receiver: Option<RawExpr>,
        name: String,
        args: Vec<RawExpr>,
        loop_var: Option<String>,
        bad_params: bool,
        params_loc: Option<RawLoc>,
        body: Vec<RawStmt>,
        loc: RawLoc,
    },
    SetterCall {
        receiver: RawExpr,
        name: String,
        args: Vec<RawExpr>,
        loc: RawLoc,
    },
    Expr(RawExpr),
}

impl RawStmt {
    pub fn loc(&self) -> &RawLoc {
        match self {
            RawStmt::LocalVarWrite { loc, .. }
            | RawStmt::LocalVarOpWrite { loc, .. }
            | RawStmt::CallOpWrite { loc, .. }
            | RawStmt::IndexOpWrite { loc, .. }
            | RawStmt::If { loc, .. }
            | RawStmt::Unless { loc, .. }
            | RawStmt::While { loc }
            | RawStmt::Until { loc }
            | RawStmt::Break { loc }
            | RawStmt::Next { loc }
            | RawStmt::Return { loc, .. }
            | RawStmt::BlockCall { loc, .. }
            | RawStmt::SetterCall { loc, .. } => loc,
            RawStmt::Expr(e) => e.loc(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum RawExpr {
    Float(f64, RawLoc),
    Int(i64, RawLoc),
    Bool(bool, RawLoc),
    Array(Vec<RawExpr>, RawLoc),
    LocalVar(String, RawLoc),
    Const(String, RawLoc),
    Logical {
        op: LogicalOp,
        left: Box<RawExpr>,
        right: Box<RawExpr>,
        loc: RawLoc,
    },
    Ternary {
        cond: Box<RawExpr>,
        then_expr: Box<RawExpr>,
        else_expr: Box<RawExpr>,
        loc: RawLoc,
    },
    Range {
        left: Option<Box<RawExpr>>,
        right: Option<Box<RawExpr>>,
        exclude_end: bool,
        loc: RawLoc,
    },
    Call {
        receiver: Option<Box<RawExpr>>,
        name: String,
        args: Vec<RawExpr>,
        kw_args: Option<Vec<(String, RawLoc, RawExpr)>>,
        has_parens: bool,
        has_block: bool,
        loc: RawLoc,
    },
}

impl RawExpr {
    pub fn loc(&self) -> &RawLoc {
        match self {
            RawExpr::Float(_, loc)
            | RawExpr::Int(_, loc)
            | RawExpr::Bool(_, loc)
            | RawExpr::Array(_, loc)
            | RawExpr::LocalVar(_, loc)
            | RawExpr::Const(_, loc)
            | RawExpr::Logical { loc, .. }
            | RawExpr::Ternary { loc, .. }
            | RawExpr::Range { loc, .. }
            | RawExpr::Call { loc, .. } => loc,
        }
    }
}

/// Parse a `.rbst` shader or fragment source string into a [`RawShader`].
pub fn read_raw(path: &str, source: &str) -> Result<RawShader, CompileError> {
    let mut sources = Vec::new();
    let canonical = canonical_key(Path::new(path));
    let mut active_stack = vec![canonical.clone()];
    let mut loaded_paths = BTreeSet::new();
    loaded_paths.insert(canonical);
    read_file(
        path,
        source,
        &mut sources,
        &mut active_stack,
        &mut loaded_paths,
    )
}

fn canonical_key(p: &Path) -> PathBuf {
    if p.is_absolute() {
        normalize_path(p)
    } else if let Ok(cwd) = std::env::current_dir() {
        normalize_path(&cwd.join(p))
    } else {
        normalize_path(p)
    }
}

fn normalize_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

pub(crate) struct FileReader<'a> {
    path: &'a str,
    source: &'a str,
    index: LineIndex,
    file_idx: usize,
}

impl<'a> FileReader<'a> {
    pub(crate) fn loc(&self, loc: &ruby_prism::Location<'_>) -> RawLoc {
        let (byte_start, byte_end) = prism_util::loc_byte_range(self.source, loc);
        let span = prism_util::node_span(&self.index, self.source, loc);
        RawLoc {
            file_idx: self.file_idx,
            span,
            byte_start,
            byte_end,
        }
    }

    pub(crate) fn bad(
        &self,
        loc: &ruby_prism::Location<'_>,
        code: &str,
        message: impl Into<String>,
    ) -> CompileError {
        let span = prism_util::node_token_span(&self.index, self.source, loc);
        CompileError::from_diagnostic(Diagnostic::at(self.path, span, code, message))
    }

    pub(crate) fn bad_suggest<I, S>(
        &self,
        loc: &ruby_prism::Location<'_>,
        code: &str,
        message: impl Into<String>,
        word: &str,
        candidates: I,
    ) -> CompileError
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (byte_start, byte_end) = prism_util::loc_byte_range(self.source, loc);
        Diagnostic::bad(
            self.path,
            self.source,
            byte_start,
            byte_end,
            code,
            message,
            Some(word),
            candidates,
        )
    }
}

fn read_file(
    path: &str,
    source: &str,
    sources: &mut Vec<(String, String)>,
    active_stack: &mut Vec<PathBuf>,
    loaded_paths: &mut BTreeSet<PathBuf>,
) -> Result<RawShader, CompileError> {
    let file_idx = sources.len();
    sources.push((path.to_string(), source.to_string()));

    let result = ruby_prism::parse(source.as_bytes());
    let index = LineIndex::new(source);
    let syntax_diags: Vec<Diagnostic> = result
        .errors()
        .map(|err| {
            let loc = err.location();
            let span = prism_util::node_span(&index, source, &loc);
            let msg = String::from_utf8_lossy(err.message()).into_owned();
            Diagnostic::at(path, span, "E-GLSL-SYNTAX", msg)
        })
        .collect();
    if !syntax_diags.is_empty() {
        return Err(CompileError::from_diagnostics(syntax_diags));
    }

    let fr = FileReader {
        path,
        source,
        index,
        file_idx,
    };

    let Some(program) = result.node().as_program_node() else {
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            path,
            Span {
                line: 1,
                col: 1,
                end_line: 1,
                end_col: 1,
            },
            "E-GLSL-ROOT",
            "empty shader file; expected `shader \"name\" do ... end` or `fragment dsl: :shader do ... end`",
        )));
    };

    let stmts: Vec<ruby_prism::Node<'_>> = program.statements().body().iter().collect();
    if stmts.is_empty() {
        return Err(fr.bad(
            &program.location(),
            "E-GLSL-ROOT",
            "empty shader file; expected `shader \"name\" do ... end` or `fragment dsl: :shader do ... end`",
        ));
    }
    if stmts.len() > 1 {
        return Err(fr.bad(
            &stmts[1].location(),
            "E-GLSL-ROOT",
            "unexpected top-level statement; a shader file must contain a single `shader` or `fragment` block",
        ));
    }

    let Some(root) = stmts[0].as_call_node() else {
        return Err(fr.bad(
            &stmts[0].location(),
            "E-GLSL-ROOT",
            "expected `shader \"name\" do ... end` or `fragment dsl: :shader do ... end`",
        ));
    };
    if root.receiver().is_some() {
        return Err(fr.bad(
            &root.location(),
            "E-GLSL-ROOT",
            "expected `shader \"name\" do ... end` or `fragment dsl: :shader do ... end`",
        ));
    }

    let root_name = String::from_utf8_lossy(root.name().as_slice()).into_owned();
    let is_fragment = match root_name.as_str() {
        "shader" => false,
        "fragment" => true,
        other => {
            return Err(fr.bad_suggest(
                &root.location(),
                "E-GLSL-ROOT",
                format!(
                    "expected `shader \"name\" do ... end` or `fragment dsl: :shader do ... end`, got `{other}`"
                ),
                other,
                ["shader", "fragment"],
            ));
        }
    };

    let (name, version) = if is_fragment {
        (parse_fragment_header(&fr, &root)?, String::new())
    } else {
        parse_shader_header(&fr, &root)?
    };

    let Some(block_node) = root.block().and_then(|b| b.as_block_node()) else {
        return Err(fr.bad(
            &root.location(),
            "E-GLSL-ROOT",
            format!("`{root_name}` requires a `do ... end` block"),
        ));
    };
    if let Some(params) = block_node.parameters() {
        return Err(fr.bad(
            &params.location(),
            "E-GLSL-ROOT",
            format!("`{root_name}` block takes no parameters"),
        ));
    }

    let mut precision: Option<Precision> = None;
    let mut targets: Option<Vec<Target>> = None;
    let mut pure_dsl = false;
    let mut set_rust_seen = false;
    let mut fips_strict = false;
    let mut set_fips_seen = false;
    let mut pqc_strict = false;
    let mut set_pqc_seen = false;

    let mut uniforms: Vec<UniformSpec> = Vec::new();
    let mut uniform_locs: Vec<RawLoc> = Vec::new();
    let mut consts: Vec<RawConst> = Vec::new();
    let mut varyings: Vec<VaryingSpec> = Vec::new();
    let mut varying_locs: Vec<RawLoc> = Vec::new();
    let mut structs: Vec<StructSpec> = Vec::new();
    let mut struct_locs: Vec<RawLoc> = Vec::new();
    let mut struct_field_locs: Vec<Vec<RawLoc>> = Vec::new();
    let mut fns: Vec<RawFnDef> = Vec::new();
    let mut vertex: Option<RawStage> = None;
    let mut fragment: Option<RawStage> = None;
    let mut comp = crate::reader_compute::ComputeDecls::default();

    let mut seen_uniforms = BTreeSet::new();
    let mut seen_consts = BTreeSet::new();
    let mut seen_varyings = BTreeSet::new();
    let mut seen_structs = BTreeSet::new();
    let mut seen_fns = BTreeSet::new();

    let allowed = if is_fragment {
        FRAGMENT_DECLS
    } else {
        SHADER_DECLS
    };

    if let Some(body) = block_node.body().and_then(|b| b.as_statements_node()) {
        for stmt in body.body().iter() {
            let Some(call) = stmt.as_call_node() else {
                return Err(fr.bad(
                    &stmt.location(),
                    "E-GLSL-DECL",
                    format!("unexpected statement inside `{root_name}` block"),
                ));
            };
            if call.receiver().is_some() {
                return Err(fr.bad(
                    &stmt.location(),
                    "E-GLSL-DECL",
                    format!("unexpected receiver call inside `{root_name}` block"),
                ));
            }
            let decl_name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
            match decl_name.as_str() {
                "set" => parse_set(
                    &fr,
                    &call,
                    &mut pure_dsl,
                    &mut set_rust_seen,
                    &mut fips_strict,
                    &mut set_fips_seen,
                    &mut pqc_strict,
                    &mut set_pqc_seen,
                )?,
                "precision" => {
                    if precision.is_some() {
                        return Err(fr.bad(
                            &call.location(),
                            "E-GLSL-DUP",
                            "duplicate `precision` declaration",
                        ));
                    }
                    precision = Some(parse_precision(&fr, &call)?);
                }
                "target" => {
                    if targets.is_some() {
                        return Err(fr.bad(
                            &call.location(),
                            "E-GLSL-DUP",
                            "duplicate `target` declaration",
                        ));
                    }
                    targets = Some(parse_target(&fr, &call)?);
                }
                "use" => {
                    let sub = parse_use(&fr, &call, sources, active_stack, loaded_paths)?;
                    if let Some(sub) = sub {
                        let use_loc = call.location();
                        for (u, uloc) in sub.uniforms.into_iter().zip(sub.uniform_locs) {
                            if !seen_uniforms.insert(u.name.clone()) {
                                return Err(fr.bad(
                                    &use_loc,
                                    "E-GLSL-DUP",
                                    format!("duplicate uniform `{}`", u.name),
                                ));
                            }
                            uniforms.push(u);
                            uniform_locs.push(uloc);
                        }
                        for (v, vloc) in sub.varyings.into_iter().zip(sub.varying_locs) {
                            if !seen_varyings.insert(v.name.clone()) {
                                return Err(fr.bad(
                                    &use_loc,
                                    "E-GLSL-DUP",
                                    format!("duplicate varying `{}`", v.name),
                                ));
                            }
                            varyings.push(v);
                            varying_locs.push(vloc);
                        }
                        for ((s, sloc), flocs) in sub
                            .structs
                            .into_iter()
                            .zip(sub.struct_locs)
                            .zip(sub.struct_field_locs)
                        {
                            if !seen_structs.insert(s.name.clone()) {
                                return Err(fr.bad(
                                    &use_loc,
                                    "E-GLSL-DUP",
                                    format!("duplicate struct `{}`", s.name),
                                ));
                            }
                            structs.push(s);
                            struct_locs.push(sloc);
                            struct_field_locs.push(flocs);
                        }
                        for c in sub.consts {
                            if !seen_consts.insert(c.name.clone()) {
                                return Err(fr.bad(
                                    &use_loc,
                                    "E-GLSL-DUP",
                                    format!("duplicate const `{}`", c.name),
                                ));
                            }
                            consts.push(c);
                        }
                        for f in sub.fns {
                            if !seen_fns.insert(f.name.clone()) {
                                return Err(fr.bad(
                                    &use_loc,
                                    "E-GLSL-DUP",
                                    format!("duplicate fn `{}`", f.name),
                                ));
                            }
                            fns.push(f);
                        }
                    }
                }
                "uniform" => {
                    let (u, uloc) = parse_uniform(&fr, &call)?;
                    if !seen_uniforms.insert(u.name.clone()) {
                        return Err(fr.bad(
                            &call.location(),
                            "E-GLSL-DUP",
                            format!("duplicate uniform `{}`", u.name),
                        ));
                    }
                    uniforms.push(u);
                    uniform_locs.push(uloc);
                }
                "const" => {
                    let c = parse_const(&fr, &call)?;
                    if !seen_consts.insert(c.name.clone()) {
                        return Err(fr.bad(
                            &call.location(),
                            "E-GLSL-DUP",
                            format!("duplicate const `{}`", c.name),
                        ));
                    }
                    consts.push(c);
                }
                "varying" => {
                    let (v, vloc) = parse_varying(&fr, &call)?;
                    if !seen_varyings.insert(v.name.clone()) {
                        return Err(fr.bad(
                            &call.location(),
                            "E-GLSL-DUP",
                            format!("duplicate varying `{}`", v.name),
                        ));
                    }
                    varyings.push(v);
                    varying_locs.push(vloc);
                }
                "struct" => {
                    let (s, sloc, flocs) = parse_struct(&fr, &call)?;
                    if !seen_structs.insert(s.name.clone()) {
                        return Err(fr.bad(
                            &call.location(),
                            "E-GLSL-DUP",
                            format!("duplicate struct `{}`", s.name),
                        ));
                    }
                    structs.push(s);
                    struct_locs.push(sloc);
                    struct_field_locs.push(flocs);
                }
                "fn" => {
                    let f = parse_fn(&fr, &call)?;
                    if !seen_fns.insert(f.name.clone()) {
                        return Err(fr.bad(
                            &call.location(),
                            "E-GLSL-DUP",
                            format!("duplicate fn `{}`", f.name),
                        ));
                    }
                    fns.push(f);
                }
                "vertex" => {
                    if is_fragment {
                        return Err(fr.bad(
                            &call.location(),
                            "E-GLSL-FRAGMENT",
                            "`vertex` block is forbidden inside `fragment dsl: :shader`",
                        ));
                    }
                    if vertex.is_some() {
                        return Err(fr.bad(
                            &call.location(),
                            "E-GLSL-DUP",
                            "duplicate `vertex` block",
                        ));
                    }
                    vertex = Some(parse_stage(&fr, &call, "vertex")?);
                }
                "fragment" => {
                    if is_fragment {
                        return Err(fr.bad(
                            &call.location(),
                            "E-GLSL-FRAGMENT",
                            "`fragment` block is forbidden inside `fragment dsl: :shader`",
                        ));
                    }
                    if fragment.is_some() {
                        return Err(fr.bad(
                            &call.location(),
                            "E-GLSL-DUP",
                            "duplicate `fragment` block",
                        ));
                    }
                    fragment = Some(parse_stage(&fr, &call, "fragment")?);
                }
                "storage" | "workgroup" | "compute" => {
                    comp.handle_decl(&fr, &call, decl_name.as_str(), is_fragment)?;
                }
                other => {
                    return Err(fr.bad_suggest(
                        &call.location(),
                        "E-GLSL-DECL",
                        format!("unknown shader declaration `{other}`"),
                        other,
                        allowed.iter().copied(),
                    ));
                }
            }
        }
    }

    if !is_fragment && fragment.is_none() && comp.compute.is_none() {
        return Err(fr.bad(&root.location(), "E-GLSL-NO-FRAGMENT", format!("shader `{name}` must define a `fragment do ... end` or `compute` block")));
    }
    let root_loc = fr.loc(&root.location());
    let default_vertex = !is_fragment && comp.compute.is_none() && vertex.is_none();
    if default_vertex && varyings.is_empty() {
        varyings.push(VaryingSpec { name: "v_uv".to_string(), ty: GlslType::Vec2, line: root_loc.span.line });
        varying_locs.push(root_loc.clone());
    }
    let out_sources = if file_idx == 0 { std::mem::take(sources) } else { Vec::new() };
    let has_explicit_targets = targets.is_some();
    let targets = targets.unwrap_or_else(|| if comp.compute.is_some() { vec![Target::Wgsl] } else { vec![Target::GlslEs300, Target::Wgsl] });
    Ok(RawShader {
        name, version, path: path.to_string(), sources: out_sources, is_fragment, pure_dsl,
        fips_strict, pqc_strict, precision: precision.unwrap_or(Precision::Highp), targets,
        has_explicit_targets, uniforms, uniform_locs, storages: comp.storages,
        workgroups: comp.workgroups, workgroup_locs: comp.workgroup_locs, consts, varyings,
        varying_locs, structs, struct_locs, struct_field_locs, fns, vertex, fragment,
        compute: comp.compute, default_vertex, root_loc,
    })
}

fn call_args<'a>(call: &ruby_prism::CallNode<'a>) -> Vec<ruby_prism::Node<'a>> {
    call.arguments()
        .map(|a| a.arguments().iter().collect())
        .unwrap_or_default()
}

pub(crate) type SplitArgs<'a> = (
    Vec<ruby_prism::Node<'a>>,
    Vec<(String, ruby_prism::Location<'a>, ruby_prism::Node<'a>)>,
);

pub(crate) fn split_pos_kw<'a>(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'a>,
) -> Result<SplitArgs<'a>, CompileError> {
    let mut pos = Vec::new();
    let mut kw = Vec::new();
    let mut seen = BTreeSet::new();
    for arg in call_args(call) {
        if let Some(kw_hash) = arg.as_keyword_hash_node() {
            for el in kw_hash.elements().iter() {
                let Some(assoc) = el.as_assoc_node() else {
                    return Err(fr.bad(
                        &el.location(),
                        "E-GLSL-DECL",
                        "expected keyword argument",
                    ));
                };
                let key_node = assoc.key();
                let Some(k) = prism_util::as_symbol(&key_node) else {
                    return Err(fr.bad(
                        &key_node.location(),
                        "E-GLSL-DECL",
                        "keyword argument key must be a symbol",
                    ));
                };
                if !seen.insert(k.clone()) {
                    return Err(fr.bad(
                        &key_node.location(),
                        "E-GLSL-DUP",
                        format!("duplicate keyword argument `{k}:`"),
                    ));
                }
                kw.push((k, key_node.location(), assoc.value()));
            }
        } else {
            pos.push(arg);
        }
    }
    Ok((pos, kw))
}

fn is_valid_shader_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_shader_header(
    fr: &FileReader<'_>,
    root: &ruby_prism::CallNode<'_>,
) -> Result<(String, String), CompileError> {
    let (pos, kw) = split_pos_kw(fr, root)?;
    if pos.len() != 1 {
        return Err(fr.bad(
            &root.location(),
            "E-GLSL-ROOT",
            "`shader` expects 1 name argument (e.g. `shader \"plasma\" do ... end`)",
        ));
    }
    let Some(raw) = prism_util::as_symbol_or_string(&pos[0]) else {
        return Err(fr.bad(
            &pos[0].location(),
            "E-GLSL-ROOT",
            "`shader` name must be a String or Symbol",
        ));
    };
    if !is_valid_shader_name(&raw) {
        return Err(fr.bad(
            &pos[0].location(),
            "E-GLSL-ROOT",
            format!(
                "invalid shader name `{raw}` (must start with a letter and contain only letters, digits, `_`, or `-`)"
            ),
        ));
    }
    let mut version = String::new();
    for (k, kloc, v) in kw {
        if k == "version" {
            let Some(ver) = prism_util::as_string(&v) else {
                return Err(fr.bad(
                    &v.location(),
                    "E-GLSL-ROOT",
                    "`version:` on `shader` must be a String",
                ));
            };
            version = ver;
        } else {
            return Err(fr.bad(
                &kloc,
                "E-GLSL-ROOT",
                format!("unknown keyword `{k}:` on `shader`"),
            ));
        }
    }
    Ok((raw.replace('-', "_").to_ascii_lowercase(), version))
}

fn parse_fragment_header(
    fr: &FileReader<'_>,
    root: &ruby_prism::CallNode<'_>,
) -> Result<String, CompileError> {
    let (pos, kw) = split_pos_kw(fr, root)?;
    if !pos.is_empty() {
        return Err(fr.bad(
            &pos[0].location(),
            "E-GLSL-ROOT",
            "unexpected positional argument on `fragment`",
        ));
    }
    let mut found_dsl = false;
    for (k, kloc, v) in kw {
        if k == "dsl" {
            let Some(sym) = prism_util::as_symbol(&v) else {
                return Err(fr.bad(
                    &v.location(),
                    "E-GLSL-ROOT",
                    "`fragment` root must specify `dsl: :shader`",
                ));
            };
            if sym != "shader" {
                return Err(fr.bad(
                    &v.location(),
                    "E-GLSL-ROOT",
                    "`fragment` root must specify `dsl: :shader`",
                ));
            }
            found_dsl = true;
        } else {
            return Err(fr.bad(
                &kloc,
                "E-GLSL-ROOT",
                format!("unknown keyword `{k}:` on `fragment`"),
            ));
        }
    }
    if !found_dsl {
        return Err(fr.bad(
            &root.location(),
            "E-GLSL-ROOT",
            "`fragment` root must specify `dsl: :shader`",
        ));
    }
    let base = Path::new(fr.path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("fragment")
        .replace('-', "_")
        .to_ascii_lowercase();
    Ok(if base.is_empty() {
        "fragment".to_string()
    } else {
        base
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_set(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
    pure_dsl: &mut bool,
    set_rust_seen: &mut bool,
    fips_strict: &mut bool,
    set_fips_seen: &mut bool,
    pqc_strict: &mut bool,
    set_pqc_seen: &mut bool,
) -> Result<(), CompileError> {
    let args = call_args(call);
    if args.len() != 2 {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-DECL",
            "`set` expects 2 arguments: key and value (e.g. `set :rust, :none`)",
        ));
    }
    let Some(key) = prism_util::as_symbol(&args[0]) else {
        return Err(fr.bad(
            &args[0].location(),
            "E-GLSL-DECL",
            "`set` key must be a symbol (supported: :rust, :fips, :pqc)",
        ));
    };
    let Some(val) = prism_util::as_symbol(&args[1]) else {
        return Err(fr.bad(
            &args[1].location(),
            "E-GLSL-DECL",
            format!("`set :{key}` value must be a symbol"),
        ));
    };
    match key.as_str() {
        "rust" => {
            if *set_rust_seen {
                return Err(fr.bad(
                    &call.location(),
                    "E-GLSL-DUP",
                    "duplicate `set :rust` declaration",
                ));
            }
            *set_rust_seen = true;
            match val.as_str() {
                "none" => *pure_dsl = true,
                other => {
                    return Err(fr.bad(
                        &args[1].location(),
                        "E-GLSL-DECL",
                        format!(
                            "unsupported value `:{other}` for `set :rust` (only `:none` is supported)"
                        ),
                    ));
                }
            }
        }
        "fips" => {
            if *set_fips_seen {
                return Err(fr.bad(
                    &call.location(),
                    "E-GLSL-DUP",
                    "duplicate `set :fips` declaration",
                ));
            }
            *set_fips_seen = true;
            match val.as_str() {
                "strict" => *fips_strict = true,
                "off" => *fips_strict = false,
                other => {
                    return Err(fr.bad(
                        &args[1].location(),
                        "E-GLSL-DECL",
                        format!(
                            "unsupported value `:{other}` for `set :fips` (supported: :strict, :off)"
                        ),
                    ));
                }
            }
        }
        "pqc" => {
            if *set_pqc_seen {
                return Err(fr.bad(
                    &call.location(),
                    "E-GLSL-DUP",
                    "duplicate `set :pqc` declaration",
                ));
            }
            *set_pqc_seen = true;
            match val.as_str() {
                "strict" => *pqc_strict = true,
                "off" => *pqc_strict = false,
                other => {
                    return Err(fr.bad(
                        &args[1].location(),
                        "E-GLSL-DECL",
                        format!(
                            "unsupported value `:{other}` for `set :pqc` (supported: :strict, :off)"
                        ),
                    ));
                }
            }
        }
        other => {
            return Err(fr.bad_suggest(
                &args[0].location(),
                "E-GLSL-DECL",
                format!("unknown `set` key `:{other}` (supported: :rust, :fips, :pqc)"),
                other,
                ["rust", "fips", "pqc"],
            ));
        }
    }
    Ok(())
}

fn parse_precision(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
) -> Result<Precision, CompileError> {
    let args = call_args(call);
    if args.len() != 1 {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-PRECISION",
            "`precision` expects one symbol (:highp or :mediump)",
        ));
    }
    let Some(val) = prism_util::as_symbol(&args[0]) else {
        return Err(fr.bad(
            &args[0].location(),
            "E-GLSL-PRECISION",
            "`precision` expects one symbol (:highp or :mediump)",
        ));
    };
    Precision::from_name(&val).ok_or_else(|| {
        fr.bad_suggest(
            &args[0].location(),
            "E-GLSL-PRECISION",
            format!("invalid precision `:{val}` (expected :highp or :mediump)"),
            &val,
            VALID_PRECISIONS.iter().copied(),
        )
    })
}

fn parse_target(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
) -> Result<Vec<Target>, CompileError> {
    let args = call_args(call);
    if args.is_empty() {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-TARGET",
            "`target` expects at least one target (:glsl_es300, :wgsl)",
        ));
    }
    let mut out = Vec::new();
    for a in args {
        if let Some(arr) = a.as_array_node() {
            for el in arr.elements().iter() {
                let t = extract_target_sym(fr, &el)?;
                if !out.contains(&t) {
                    out.push(t);
                }
            }
        } else {
            let t = extract_target_sym(fr, &a)?;
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    if out.is_empty() {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-TARGET",
            "`target` list cannot be empty",
        ));
    }
    Ok(out)
}

fn extract_target_sym(
    fr: &FileReader<'_>,
    node: &ruby_prism::Node<'_>,
) -> Result<Target, CompileError> {
    let Some(val) = prism_util::as_symbol(node) else {
        return Err(fr.bad(
            &node.location(),
            "E-GLSL-TARGET",
            "`target` entries must be symbols (:glsl_es300, :wgsl, or :sksl)",
        ));
    };
    Target::from_name(&val).ok_or_else(|| {
        fr.bad_suggest(
            &node.location(),
            "E-GLSL-TARGET",
            format!("invalid target `:{val}` (expected :glsl_es300, :wgsl, or :sksl)"),
            &val,
            VALID_TARGETS.iter().copied(),
        )
    })
}

fn parse_use(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
    sources: &mut Vec<(String, String)>,
    active_stack: &mut Vec<PathBuf>,
    loaded_paths: &mut BTreeSet<PathBuf>,
) -> Result<Option<RawShader>, CompileError> {
    let args = call_args(call);
    if args.len() != 1 {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-USE",
            "`use` expects a relative path string (e.g. `use \"lib/noise.rbst\"`)",
        ));
    }
    let Some(mut rel) = prism_util::as_string(&args[0]) else {
        return Err(fr.bad(
            &args[0].location(),
            "E-GLSL-USE",
            "`use` expects a relative path string (e.g. `use \"lib/noise.rbst\"`)",
        ));
    };
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.split('/').any(|seg| seg == "..")
    {
        return Err(fr.bad(
            &args[0].location(),
            "E-GLSL-USE",
            format!("invalid `use` path `{rel}` (must be a relative path without `..`)"),
        ));
    }

    let base_dir = Path::new(fr.path).parent().unwrap_or_else(|| Path::new("."));
    let mut resolved = canonical_key(&base_dir.join(&rel));
    if !resolved.is_file() && !rel.ends_with(".rbst") {
        let alt_rel = format!("{rel}.rbst");
        let alt_resolved = canonical_key(&base_dir.join(&alt_rel));
        if alt_resolved.is_file() {
            rel = alt_rel;
            resolved = alt_resolved;
        }
    }

    if active_stack.contains(&resolved) {
        let cycle = active_stack
            .iter()
            .chain(std::iter::once(&resolved))
            .map(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("?")
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join(" -> ");
        return Err(fr.bad(
            &args[0].location(),
            "E-GLSL-USE",
            format!("cyclic `use` detected: {cycle}"),
        ));
    }

    if loaded_paths.contains(&resolved) {
        return Ok(None);
    }

    let text = std::fs::read_to_string(&resolved).map_err(|_| {
        fr.bad(
            &args[0].location(),
            "E-GLSL-USE",
            format!(
                "cannot find `use` file `{rel}` (resolved to {})",
                resolved.display()
            ),
        )
    })?;

    active_stack.push(resolved.clone());
    let sub = read_file(
        &resolved.display().to_string(),
        &text,
        sources,
        active_stack,
        loaded_paths,
    );
    active_stack.pop();
    let sub = sub?;

    if !sub.is_fragment {
        return Err(fr.bad(
            &args[0].location(),
            "E-GLSL-USE",
            format!("`use` target `{rel}` must be a `fragment dsl: :shader` file"),
        ));
    }
    loaded_paths.insert(resolved);
    Ok(Some(sub))
}

fn parse_uniform(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
) -> Result<(UniformSpec, RawLoc), CompileError> {
    let (pos, kw) = split_pos_kw(fr, call)?;
    if pos.len() != 2 {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-UNIFORM",
            "`uniform` expects name and type (e.g. `uniform :u_time, :float`)",
        ));
    }
    let name = extract_ident_sym(fr, &pos[0], "uniform name", "E-GLSL-UNIFORM")?;
    let ty = parse_type(fr, &pos[1])?;
    if !ty.is_uniform_type() {
        return Err(fr.bad(
            &pos[1].location(),
            "E-GLSL-UNIFORM",
            format!("unsupported uniform type `{ty}`"),
        ));
    }

    let mut default_val: Option<UniformValue> = None;
    let mut default_loc: Option<ruby_prism::Location<'_>> = None;
    let mut range_val: Option<UniformRange> = None;
    let mut label_val: Option<String> = None;

    for (k, kloc, v) in kw {
        match k.as_str() {
            "default" => {
                default_loc = Some(v.location());
                default_val = Some(parse_uniform_default(fr, &v, &ty)?);
            }
            "range" => {
                range_val = Some(parse_uniform_range(fr, &v, &ty)?);
            }
            "label" => {
                let Some(s) = prism_util::as_string(&v) else {
                    return Err(fr.bad(
                        &v.location(),
                        "E-GLSL-UNIFORM",
                        "uniform label must be a String",
                    ));
                };
                label_val = Some(s);
            }
            other => {
                return Err(fr.bad_suggest(
                    &kloc,
                    "E-GLSL-UNIFORM",
                    format!("unknown `uniform` option `{other}:`"),
                    other,
                    UNIFORM_KWARGS.iter().copied(),
                ));
            }
        }
    }

    if let (Some(def), Some(rng)) = (&default_val, &range_val) {
        if !rng.covers_value(def) {
            let loc = default_loc.unwrap_or_else(|| call.location());
            return Err(fr.bad(
                &loc,
                "E-GLSL-UNIFORM",
                format!("uniform `{name}` default is outside range"),
            ));
        }
    }

    let loc = fr.loc(&call.location());
    Ok((
        UniformSpec {
            name,
            ty,
            default: default_val,
            range: range_val,
            label: label_val,
            line: loc.span.line,
        },
        loc,
    ))
}

fn extract_literal_sequence<'a>(
    node: &ruby_prism::Node<'a>,
    ctor_name: &str,
) -> Option<Vec<ruby_prism::Node<'a>>> {
    if let Some(arr) = node.as_array_node() {
        return Some(arr.elements().iter().collect());
    }
    if let Some(call) = node.as_call_node() {
        if call.receiver().is_none() && call.name().as_slice() == ctor_name.as_bytes() {
            return Some(call_args(&call));
        }
    }
    None
}

fn parse_uniform_default(
    fr: &FileReader<'_>,
    node: &ruby_prism::Node<'_>,
    ty: &GlslType,
) -> Result<UniformValue, CompileError> {
    match ty {
        GlslType::Float => {
            let Some(v) = prism_util::as_f64(node) else {
                return Err(fr.bad(
                    &node.location(),
                    "E-GLSL-UNIFORM",
                    "uniform default for `:float` must be a float literal (e.g. 0.0)",
                ));
            };
            Ok(UniformValue::Float(v))
        }
        GlslType::Int => {
            let Some(v) = prism_util::as_i64(node) else {
                return Err(fr.bad(
                    &node.location(),
                    "E-GLSL-UNIFORM",
                    "uniform default for `:int` must be an integer literal",
                ));
            };
            Ok(UniformValue::Int(v))
        }
        GlslType::Uint => {
            let Some(v) = prism_util::as_i64(node) else {
                return Err(fr.bad(
                    &node.location(),
                    "E-GLSL-UNIFORM",
                    "uniform default for `:uint` must be a non-negative integer literal",
                ));
            };
            if v < 0 {
                return Err(fr.bad(
                    &node.location(),
                    "E-GLSL-UNIFORM",
                    "uniform default for `:uint` must be a non-negative integer literal",
                ));
            }
            Ok(UniformValue::Uint(v as u64))
        }
        GlslType::Bool => {
            let Some(b) = prism_util::as_bool(node) else {
                return Err(fr.bad(
                    &node.location(),
                    "E-GLSL-UNIFORM",
                    "uniform default for `:bool` must be true or false",
                ));
            };
            Ok(UniformValue::Bool(b))
        }
        _ => {
            if let Some((elem, dim)) = ty.vec_info() {
                let ctor = ty.glsl_name();
                let Some(elems) = extract_literal_sequence(node, &ctor) else {
                    return Err(fr.bad(
                        &node.location(),
                        "E-GLSL-UNIFORM",
                        format!(
                            "uniform default for `:{ty}` must be an array or `{ty}(...)` of {dim} {elem} literals"
                        ),
                    ));
                };
                if elems.len() != dim {
                    return Err(fr.bad(
                        &node.location(),
                        "E-GLSL-UNIFORM",
                        format!(
                            "uniform default for `:{ty}` must be an array or `{ty}(...)` of {dim} {elem} literals"
                        ),
                    ));
                }
                let mut out = Vec::with_capacity(dim);
                for el in elems {
                    out.push(parse_uniform_default(fr, &el, &elem)?);
                }
                Ok(UniformValue::Array(out))
            } else if let Some(dim) = ty.mat_dim() {
                let count = dim * dim;
                let ctor = ty.glsl_name();
                let Some(elems) = extract_literal_sequence(node, &ctor) else {
                    return Err(fr.bad(
                        &node.location(),
                        "E-GLSL-UNIFORM",
                        format!(
                            "uniform default for `:{ty}` must be an array or `{ty}(...)` of {count} float literals"
                        ),
                    ));
                };
                if elems.len() != count {
                    return Err(fr.bad(
                        &node.location(),
                        "E-GLSL-UNIFORM",
                        format!(
                            "uniform default for `:{ty}` must be an array or `{ty}(...)` of {count} float literals"
                        ),
                    ));
                }
                let mut out = Vec::with_capacity(count);
                for el in elems {
                    out.push(parse_uniform_default(fr, &el, &GlslType::Float)?);
                }
                Ok(UniformValue::Array(out))
            } else {
                Err(fr.bad(
                    &node.location(),
                    "E-GLSL-UNIFORM",
                    format!("cannot parse default for uniform type `{ty}`"),
                ))
            }
        }
    }
}

fn parse_uniform_range(
    fr: &FileReader<'_>,
    node: &ruby_prism::Node<'_>,
    ty: &GlslType,
) -> Result<UniformRange, CompileError> {
    let Some(range) = node.as_range_node() else {
        return Err(fr.bad(
            &node.location(),
            "E-GLSL-UNIFORM",
            "`range:` must be a bounded numeric range (e.g. 0.0..1.0)",
        ));
    };
    let (Some(left), Some(right)) = (range.left(), range.right()) else {
        return Err(fr.bad(
            &node.location(),
            "E-GLSL-UNIFORM",
            "`range:` must be a bounded numeric range (e.g. 0.0..1.0)",
        ));
    };
    let exclude_end = range.operator_loc().as_slice() == b"...";
    let scalar = ty.scalar_of();
    match scalar {
        Some(GlslType::Float) => {
            let UniformValue::Float(lo) = parse_uniform_default(fr, &left, &GlslType::Float)? else {
                unreachable!()
            };
            let UniformValue::Float(hi) = parse_uniform_default(fr, &right, &GlslType::Float)?
            else {
                unreachable!()
            };
            if lo > hi || (exclude_end && lo >= hi) {
                return Err(fr.bad(
                    &node.location(),
                    "E-GLSL-UNIFORM",
                    format!("uniform `range:` lower bound ({lo}) must be <= upper bound ({hi})"),
                ));
            }
            Ok(UniformRange::Float {
                lo,
                hi,
                exclude_end,
            })
        }
        Some(GlslType::Int) => {
            let UniformValue::Int(lo) = parse_uniform_default(fr, &left, &GlslType::Int)? else {
                unreachable!()
            };
            let UniformValue::Int(hi) = parse_uniform_default(fr, &right, &GlslType::Int)? else {
                unreachable!()
            };
            if lo > hi || (exclude_end && lo >= hi) {
                return Err(fr.bad(
                    &node.location(),
                    "E-GLSL-UNIFORM",
                    format!("uniform `range:` lower bound ({lo}) must be <= upper bound ({hi})"),
                ));
            }
            Ok(UniformRange::Int {
                lo,
                hi,
                exclude_end,
            })
        }
        Some(GlslType::Uint) => {
            let UniformValue::Uint(lo) = parse_uniform_default(fr, &left, &GlslType::Uint)? else {
                unreachable!()
            };
            let UniformValue::Uint(hi) = parse_uniform_default(fr, &right, &GlslType::Uint)? else {
                unreachable!()
            };
            if lo > hi || (exclude_end && lo >= hi) {
                return Err(fr.bad(
                    &node.location(),
                    "E-GLSL-UNIFORM",
                    format!("uniform `range:` lower bound ({lo}) must be <= upper bound ({hi})"),
                ));
            }
            Ok(UniformRange::Uint {
                lo,
                hi,
                exclude_end,
            })
        }
        _ => Err(fr.bad(
            &node.location(),
            "E-GLSL-UNIFORM",
            "`range:` is only supported for numeric uniforms",
        )),
    }
}

fn parse_const(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
) -> Result<RawConst, CompileError> {
    let args = call_args(call);
    if args.len() != 3 {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-CONST",
            "`const` expects 3 arguments: name, type, expression (e.g. `const :PI, :float, 3.14159`)",
        ));
    }
    let name = extract_ident_sym(fr, &args[0], "const name", "E-GLSL-CONST")?;
    let ty = parse_type(fr, &args[1])?;
    let expr = lower_expr(fr, &args[2])?;
    let expr_loc = fr.loc(&args[2].location());
    Ok(RawConst {
        name,
        ty,
        expr,
        loc: fr.loc(&call.location()),
        expr_loc,
    })
}

fn parse_varying(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
) -> Result<(VaryingSpec, RawLoc), CompileError> {
    let args = call_args(call);
    if args.len() != 2 {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-VARYING",
            "`varying` expects name and type (e.g. `varying :v_uv, :vec2`)",
        ));
    }
    let name = extract_ident_sym(fr, &args[0], "varying name", "E-GLSL-VARYING")?;
    let ty = parse_type(fr, &args[1])?;
    if !ty.is_varying_type() {
        return Err(fr.bad(
            &args[1].location(),
            "E-GLSL-VARYING",
            format!("unsupported varying type `{ty}`"),
        ));
    }
    let loc = fr.loc(&call.location());
    Ok((
        VaryingSpec {
            name,
            ty,
            line: loc.span.line,
        },
        loc,
    ))
}

fn parse_struct(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
) -> Result<(StructSpec, RawLoc, Vec<RawLoc>), CompileError> {
    let args = call_args(call);
    if args.len() != 1 {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-STRUCT",
            "`struct` expects a struct name symbol (e.g. `struct :Hit do ... end`)",
        ));
    }
    let name = extract_ident_sym(fr, &args[0], "struct name", "E-GLSL-STRUCT")?;
    let Some(block) = call.block().and_then(|b| b.as_block_node()) else {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-STRUCT",
            format!("`struct :{name}` requires a `do ... end` block"),
        ));
    };

    let mut fields = Vec::new();
    let mut field_locs = Vec::new();
    let mut seen_fields = BTreeSet::new();

    if let Some(body) = block.body().and_then(|b| b.as_statements_node()) {
        for fs in body.body().iter() {
            let Some(fcall) = fs.as_call_node() else {
                return Err(fr.bad(
                    &fs.location(),
                    "E-GLSL-STRUCT",
                    format!("expected `field :name, :type` inside `struct :{name}`"),
                ));
            };
            if fcall.receiver().is_some() || fcall.name().as_slice() != b"field" {
                return Err(fr.bad(
                    &fs.location(),
                    "E-GLSL-STRUCT",
                    format!("expected `field :name, :type` inside `struct :{name}`"),
                ));
            }
            let fargs = call_args(&fcall);
            if fargs.len() != 2 {
                return Err(fr.bad(
                    &fs.location(),
                    "E-GLSL-STRUCT",
                    "`field` expects name and type (e.g. `field :d, :float`)",
                ));
            }
            let fname = extract_ident_sym(fr, &fargs[0], "field name", "E-GLSL-STRUCT")?;
            if !seen_fields.insert(fname.clone()) {
                return Err(fr.bad(
                    &fargs[0].location(),
                    "E-GLSL-DUP",
                    format!("duplicate field `{fname}` in struct `{name}`"),
                ));
            }
            let ftype = parse_type(fr, &fargs[1])?;
            let floc = fr.loc(&fs.location());
            fields.push(FieldSpec {
                name: fname,
                ty: ftype,
                line: floc.span.line,
            });
            field_locs.push(floc);
        }
    }

    if fields.is_empty() {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-STRUCT",
            format!("struct `{name}` must declare at least one field"),
        ));
    }

    let loc = fr.loc(&call.location());
    Ok((
        StructSpec {
            name,
            fields,
            line: loc.span.line,
        },
        loc,
        field_locs,
    ))
}

fn parse_fn(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
) -> Result<RawFnDef, CompileError> {
    let (pos, kw) = split_pos_kw(fr, call)?;
    if pos.len() != 1 {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-FN",
            "`fn` expects a function name symbol followed by parameter keywords",
        ));
    }
    let name = extract_ident_sym(fr, &pos[0], "function name", "E-GLSL-FN")?;
    let Some(block) = call.block().and_then(|b| b.as_block_node()) else {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-FN",
            format!("`fn :{name}` requires a `do ... end` block"),
        ));
    };
    if let Some(params) = block.parameters() {
        return Err(fr.bad(
            &params.location(),
            "E-GLSL-FN",
            format!("`fn :{name}` parameters are declared on the `fn` header, not the block"),
        ));
    }

    let mut params = Vec::new();
    let mut param_locs = Vec::new();
    let mut return_type = GlslType::Void;

    for (k, kloc, v) in kw {
        if k == "returns" {
            return_type = parse_type(fr, &v)?;
        } else {
            let (pty, inout) = parse_param_type(fr, &v)?;
            let ploc = fr.loc(&kloc);
            params.push(ParamSpec {
                name: k,
                ty: pty,
                inout,
                line: ploc.span.line,
            });
            param_locs.push(ploc);
        }
    }

    let body = lower_block_body(fr, &block)?;
    Ok(RawFnDef {
        name,
        params,
        param_locs,
        return_type,
        body,
        loc: fr.loc(&call.location()),
    })
}

fn parse_param_type(
    fr: &FileReader<'_>,
    node: &ruby_prism::Node<'_>,
) -> Result<(GlslType, bool), CompileError> {
    if let Some(call) = node.as_call_node() {
        if call.receiver().is_none() && call.name().as_slice() == b"inout" {
            let iargs = call_args(&call);
            if iargs.len() != 1 {
                return Err(fr.bad(
                    &node.location(),
                    "E-GLSL-FN",
                    "`inout` expects a single type (e.g. `inout(:float)`)",
                ));
            }
            return Ok((parse_type(fr, &iargs[0])?, true));
        }
    }
    Ok((parse_type(fr, node)?, false))
}

fn parse_stage(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
    stage: &str,
) -> Result<RawStage, CompileError> {
    if !call_args(call).is_empty() {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-STAGE",
            format!("`{stage}` takes no arguments"),
        ));
    }
    let Some(block) = call.block().and_then(|b| b.as_block_node()) else {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-STAGE",
            format!("`{stage}` requires a `do ... end` block"),
        ));
    };
    if let Some(params) = block.parameters() {
        return Err(fr.bad(
            &params.location(),
            "E-GLSL-STAGE",
            format!("`{stage}` block takes no parameters"),
        ));
    }
    let body = lower_block_body(fr, &block)?;
    Ok(RawStage {
        body,
        loc: fr.loc(&call.location()),
    })
}

pub(crate) fn parse_type(fr: &FileReader<'_>, node: &ruby_prism::Node<'_>) -> Result<GlslType, CompileError> {
    if let Some(sym) = prism_util::as_symbol(node) {
        return Ok(GlslType::from_builtin(&sym).unwrap_or(GlslType::Struct(sym)));
    }
    if let Some(call) = node.as_call_node() {
        if call.receiver().is_none() && call.name().as_slice() == b"array" {
            let aargs = call_args(&call);
            if aargs.len() == 1 {
                return Ok(GlslType::RuntimeArray(Box::new(parse_type(fr, &aargs[0])?)));
            }
            if aargs.len() != 2 {
                return Err(fr.bad(&node.location(), "E-GLSL-TYPE", "`array` expects (element_type) or (element_type, positive_integer_size)"));
            }
            let Some(sz) = prism_util::as_i64(&aargs[1]) else {
                return Err(fr.bad(
                    &node.location(),
                    "E-GLSL-TYPE",
                    "`array` expects (element_type, positive_integer_size)",
                ));
            };
            if sz <= 0 {
                return Err(fr.bad(
                    &node.location(),
                    "E-GLSL-TYPE",
                    "`array` expects (element_type, positive_integer_size)",
                ));
            }
            let elem = parse_type(fr, &aargs[0])?;
            return Ok(GlslType::Array(Box::new(elem), sz as usize));
        }
        let cname = String::from_utf8_lossy(call.name().as_slice());
        return Err(fr.bad(
            &node.location(),
            "E-GLSL-TYPE",
            format!("expected type symbol or `array(type, size)`, got `{cname}`"),
        ));
    }
    Err(fr.bad(
        &node.location(),
        "E-GLSL-TYPE",
        "expected type symbol or `array(type, size)`",
    ))
}

pub(crate) fn extract_ident_sym(
    fr: &FileReader<'_>,
    node: &ruby_prism::Node<'_>,
    label: &str,
    code: &str,
) -> Result<String, CompileError> {
    let Some(name) = prism_util::as_symbol(node) else {
        return Err(fr.bad(&node.location(), code, format!("{label} must be a Symbol")));
    };
    if !is_valid_ident(&name) {
        return Err(fr.bad(
            &node.location(),
            code,
            format!("invalid {label} `{name}`"),
        ));
    }
    Ok(name)
}

pub(crate) fn lower_block_body(
    fr: &FileReader<'_>,
    block: &ruby_prism::BlockNode<'_>,
) -> Result<Vec<RawStmt>, CompileError> {
    let Some(body) = block.body() else {
        return Ok(Vec::new());
    };
    let Some(stmts) = body.as_statements_node() else {
        return Ok(vec![lower_stmt(fr, &body)?]);
    };
    lower_stmts(fr, &stmts)
}

fn lower_stmts(
    fr: &FileReader<'_>,
    stmts: &ruby_prism::StatementsNode<'_>,
) -> Result<Vec<RawStmt>, CompileError> {
    let mut out = Vec::new();
    for node in stmts.body().iter() {
        out.push(lower_stmt(fr, &node)?);
    }
    Ok(out)
}

fn is_setter_name(name: &str) -> bool {
    name == "[]=" || (name.ends_with('=') && !matches!(name, "==" | "!=" | "<=" | ">="))
}

fn lower_stmt(fr: &FileReader<'_>, node: &ruby_prism::Node<'_>) -> Result<RawStmt, CompileError> {
    if let Some(w) = node.as_local_variable_write_node() {
        let name = String::from_utf8_lossy(w.name().as_slice()).into_owned();
        let value = lower_expr(fr, &w.value())?;
        return Ok(RawStmt::LocalVarWrite {
            name,
            value,
            loc: fr.loc(&w.location()),
        });
    }
    if let Some(w) = node.as_local_variable_operator_write_node() {
        let name = String::from_utf8_lossy(w.name().as_slice()).into_owned();
        let op = String::from_utf8_lossy(w.binary_operator().as_slice()).into_owned();
        let value = lower_expr(fr, &w.value())?;
        return Ok(RawStmt::LocalVarOpWrite {
            name,
            op,
            value,
            loc: fr.loc(&w.location()),
        });
    }
    if let Some(w) = node.as_call_operator_write_node() {
        let Some(recv) = w.receiver() else {
            return Err(fr.bad(
                &w.location(),
                "E-GLSL-ASSIGN",
                "missing receiver in compound assignment",
            ));
        };
        let receiver = lower_expr(fr, &recv)?;
        let attr = String::from_utf8_lossy(w.read_name().as_slice()).into_owned();
        let op = String::from_utf8_lossy(w.binary_operator().as_slice()).into_owned();
        let value = lower_expr(fr, &w.value())?;
        return Ok(RawStmt::CallOpWrite {
            receiver,
            attr,
            op,
            value,
            loc: fr.loc(&w.location()),
        });
    }
    if let Some(w) = node.as_index_operator_write_node() {
        let Some(recv) = w.receiver() else {
            return Err(fr.bad(
                &w.location(),
                "E-GLSL-ASSIGN",
                "missing receiver in index compound assignment",
            ));
        };
        let receiver = lower_expr(fr, &recv)?;
        let mut args = Vec::new();
        if let Some(a) = w.arguments() {
            for arg in a.arguments().iter() {
                args.push(lower_expr(fr, &arg)?);
            }
        }
        let op = String::from_utf8_lossy(w.binary_operator().as_slice()).into_owned();
        let value = lower_expr(fr, &w.value())?;
        return Ok(RawStmt::IndexOpWrite {
            receiver,
            args,
            op,
            value,
            loc: fr.loc(&w.location()),
        });
    }
    if let Some(if_node) = node.as_if_node() {
        if if_node.if_keyword_loc().is_none() {
            return Ok(RawStmt::Expr(lower_ternary(fr, &if_node)?));
        }
        return lower_if_stmt(fr, &if_node);
    }
    if let Some(unless_node) = node.as_unless_node() {
        let cond = lower_expr(fr, &unless_node.predicate())?;
        let then_body = match unless_node.statements() {
            Some(s) => lower_stmts(fr, &s)?,
            None => Vec::new(),
        };
        let (has_else, else_body) = match unless_node.else_clause() {
            Some(el) => (
                true,
                match el.statements() {
                    Some(s) => lower_stmts(fr, &s)?,
                    None => Vec::new(),
                },
            ),
            None => (false, Vec::new()),
        };
        return Ok(RawStmt::Unless {
            cond,
            then_body,
            else_body,
            has_else,
            loc: fr.loc(&unless_node.location()),
        });
    }
    if node.as_while_node().is_some() {
        return Ok(RawStmt::While {
            loc: fr.loc(&node.location()),
        });
    }
    if node.as_until_node().is_some() {
        return Ok(RawStmt::Until {
            loc: fr.loc(&node.location()),
        });
    }
    if node.as_break_node().is_some() {
        return Ok(RawStmt::Break {
            loc: fr.loc(&node.location()),
        });
    }
    if node.as_next_node().is_some() {
        return Ok(RawStmt::Next {
            loc: fr.loc(&node.location()),
        });
    }
    if let Some(ret) = node.as_return_node() {
        let mut args = Vec::new();
        if let Some(a) = ret.arguments() {
            for arg in a.arguments().iter() {
                args.push(lower_expr(fr, &arg)?);
            }
        }
        return Ok(RawStmt::Return {
            args,
            loc: fr.loc(&ret.location()),
        });
    }
    if let Some(call) = node.as_call_node() {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if let Some(blk) = call.block().and_then(|b| b.as_block_node()) {
            let receiver = match call.receiver() {
                Some(r) => Some(lower_expr(fr, &r)?),
                None => None,
            };
            let mut args = Vec::new();
            for a in call_args(&call) {
                args.push(lower_expr(fr, &a)?);
            }
            let (loop_var, bad_params, params_loc) = extract_block_loop_param(fr, &blk);
            let body = lower_block_body(fr, &blk)?;
            return Ok(RawStmt::BlockCall {
                receiver,
                name,
                args,
                loop_var,
                bad_params,
                params_loc,
                body,
                loc: fr.loc(&call.location()),
            });
        }
        if let Some(recv) = call.receiver() {
            if is_setter_name(&name) {
                let receiver = lower_expr(fr, &recv)?;
                let mut args = Vec::new();
                for a in call_args(&call) {
                    args.push(lower_expr(fr, &a)?);
                }
                return Ok(RawStmt::SetterCall {
                    receiver,
                    name,
                    args,
                    loc: fr.loc(&call.location()),
                });
            }
        }
    }
    Ok(RawStmt::Expr(lower_expr(fr, node)?))
}

fn lower_if_stmt(
    fr: &FileReader<'_>,
    if_node: &ruby_prism::IfNode<'_>,
) -> Result<RawStmt, CompileError> {
    let cond = lower_expr(fr, &if_node.predicate())?;
    let then_body = match if_node.statements() {
        Some(s) => lower_stmts(fr, &s)?,
        None => Vec::new(),
    };
    let else_clause = match if_node.subsequent() {
        None => None,
        Some(sub) => {
            if let Some(else_node) = sub.as_else_node() {
                let body = match else_node.statements() {
                    Some(s) => lower_stmts(fr, &s)?,
                    None => Vec::new(),
                };
                Some(RawElse::Else(body))
            } else if let Some(elsif_node) = sub.as_if_node() {
                Some(RawElse::Elsif(Box::new(lower_if_stmt(fr, &elsif_node)?)))
            } else {
                None
            }
        }
    };
    Ok(RawStmt::If {
        cond,
        then_body,
        else_clause,
        loc: fr.loc(&if_node.location()),
    })
}

fn extract_block_loop_param(
    fr: &FileReader<'_>,
    block: &ruby_prism::BlockNode<'_>,
) -> (Option<String>, bool, Option<RawLoc>) {
    let Some(pnode) = block.parameters() else {
        return (None, false, None);
    };
    let ploc = fr.loc(&pnode.location());
    let Some(bp) = pnode.as_block_parameters_node() else {
        return (None, true, Some(ploc));
    };
    let Some(plist) = bp.parameters() else {
        return (None, false, Some(ploc));
    };
    let reqs: Vec<_> = plist.requireds().iter().collect();
    if reqs.len() > 1 {
        return (None, true, Some(ploc));
    }
    if reqs.is_empty() {
        return (None, false, Some(ploc));
    }
    let Some(req) = reqs[0].as_required_parameter_node() else {
        return (None, true, Some(ploc));
    };
    let name = String::from_utf8_lossy(req.name().as_slice()).into_owned();
    (Some(name), false, Some(ploc))
}

fn lower_ternary(
    fr: &FileReader<'_>,
    if_node: &ruby_prism::IfNode<'_>,
) -> Result<RawExpr, CompileError> {
    let cond = lower_expr(fr, &if_node.predicate())?;
    let then_nodes: Vec<_> = if_node
        .statements()
        .map(|s| s.body().iter().collect())
        .unwrap_or_default();
    let else_nodes: Vec<_> = if_node
        .subsequent()
        .and_then(|s| s.as_else_node())
        .and_then(|e| e.statements())
        .map(|s| s.body().iter().collect())
        .unwrap_or_default();
    if then_nodes.len() != 1 || else_nodes.len() != 1 {
        return Err(fr.bad(
            &if_node.location(),
            "E-GLSL-EXPR",
            "malformed ternary expression",
        ));
    }
    let then_expr = lower_expr(fr, &then_nodes[0])?;
    let else_expr = lower_expr(fr, &else_nodes[0])?;
    Ok(RawExpr::Ternary {
        cond: Box::new(cond),
        then_expr: Box::new(then_expr),
        else_expr: Box::new(else_expr),
        loc: fr.loc(&if_node.location()),
    })
}

fn lower_expr(fr: &FileReader<'_>, node: &ruby_prism::Node<'_>) -> Result<RawExpr, CompileError> {
    if let Some(parens) = node.as_parentheses_node() {
        let stmts: Vec<_> = parens
            .body()
            .and_then(|b| b.as_statements_node())
            .map(|s| s.body().iter().collect())
            .unwrap_or_default();
        if stmts.len() != 1 {
            return Err(fr.bad(&parens.location(), "E-GLSL-EXPR", "empty parentheses"));
        }
        return lower_expr(fr, &stmts[0]);
    }
    if node.as_float_node().is_some() {
        let Some(v) = prism_util::as_f64(node) else {
            return Err(fr.bad(&node.location(), "E-GLSL-EXPR", "invalid float literal"));
        };
        return Ok(RawExpr::Float(v, fr.loc(&node.location())));
    }
    if node.as_integer_node().is_some() {
        let Some(v) = prism_util::as_i64(node) else {
            return Err(fr.bad(&node.location(), "E-GLSL-EXPR", "invalid integer literal"));
        };
        return Ok(RawExpr::Int(v, fr.loc(&node.location())));
    }
    if node.as_true_node().is_some() {
        return Ok(RawExpr::Bool(true, fr.loc(&node.location())));
    }
    if node.as_false_node().is_some() {
        return Ok(RawExpr::Bool(false, fr.loc(&node.location())));
    }
    if let Some(arr) = node.as_array_node() {
        let mut elems = Vec::new();
        for el in arr.elements().iter() {
            elems.push(lower_expr(fr, &el)?);
        }
        return Ok(RawExpr::Array(elems, fr.loc(&arr.location())));
    }
    if let Some(lv) = node.as_local_variable_read_node() {
        let name = String::from_utf8_lossy(lv.name().as_slice()).into_owned();
        return Ok(RawExpr::LocalVar(name, fr.loc(&lv.location())));
    }
    if let Some(c) = node.as_constant_read_node() {
        let name = String::from_utf8_lossy(c.name().as_slice()).into_owned();
        return Ok(RawExpr::Const(name, fr.loc(&c.location())));
    }
    if let Some(and) = node.as_and_node() {
        let left = lower_expr(fr, &and.left())?;
        let right = lower_expr(fr, &and.right())?;
        return Ok(RawExpr::Logical {
            op: LogicalOp::And,
            left: Box::new(left),
            right: Box::new(right),
            loc: fr.loc(&and.location()),
        });
    }
    if let Some(or) = node.as_or_node() {
        let left = lower_expr(fr, &or.left())?;
        let right = lower_expr(fr, &or.right())?;
        return Ok(RawExpr::Logical {
            op: LogicalOp::Or,
            left: Box::new(left),
            right: Box::new(right),
            loc: fr.loc(&or.location()),
        });
    }
    if let Some(if_node) = node.as_if_node() {
        if if_node.if_keyword_loc().is_none() {
            return lower_ternary(fr, &if_node);
        }
        return Err(fr.bad(
            &if_node.location(),
            "E-GLSL-EXPR",
            "`if` expression cannot be used as a value; use ternary `cond ? a : b`",
        ));
    }
    if let Some(range) = node.as_range_node() {
        let left = match range.left() {
            Some(l) => Some(Box::new(lower_expr(fr, &l)?)),
            None => None,
        };
        let right = match range.right() {
            Some(r) => Some(Box::new(lower_expr(fr, &r)?)),
            None => None,
        };
        let exclude_end = range.operator_loc().as_slice() == b"...";
        return Ok(RawExpr::Range {
            left,
            right,
            exclude_end,
            loc: fr.loc(&range.location()),
        });
    }
    if let Some(call) = node.as_call_node() {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        let receiver = match call.receiver() {
            Some(r) => Some(Box::new(lower_expr(fr, &r)?)),
            None => None,
        };
        let raw_args = call_args(&call);
        let mut args = Vec::new();
        let mut kw_args: Option<Vec<(String, RawLoc, RawExpr)>> = None;
        if raw_args.len() == 1 && raw_args[0].as_keyword_hash_node().is_some() {
            let kw_hash = raw_args[0].as_keyword_hash_node().unwrap();
            let mut kws = Vec::new();
            for el in kw_hash.elements().iter() {
                let Some(assoc) = el.as_assoc_node() else {
                    return Err(fr.bad(
                        &el.location(),
                        "E-GLSL-STRUCT",
                        "invalid keyword argument",
                    ));
                };
                let key_node = assoc.key();
                let Some(k) = prism_util::as_symbol(&key_node) else {
                    return Err(fr.bad(
                        &key_node.location(),
                        "E-GLSL-STRUCT",
                        "keyword argument key must be a symbol",
                    ));
                };
                let v = lower_expr(fr, &assoc.value())?;
                kws.push((k, fr.loc(&key_node.location()), v));
            }
            kw_args = Some(kws);
        } else {
            for a in raw_args {
                args.push(lower_expr(fr, &a)?);
            }
        }
        return Ok(RawExpr::Call {
            receiver,
            name,
            args,
            kw_args,
            has_parens: call.opening_loc().is_some(),
            has_block: call.block().is_some(),
            loc: fr.loc(&call.location()),
        });
    }
    Err(fr.bad(
        &node.location(),
        "E-GLSL-EXPR",
        "unsupported expression in shader",
    ))
}
