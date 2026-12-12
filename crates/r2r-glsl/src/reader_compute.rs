use crate::ir::{StorageAccess, WorkgroupSpec};
use crate::reader::{
    extract_ident_sym, lower_block_body, parse_type, split_pos_kw, FileReader, RawLoc, RawStmt,
};
use crate::types::GlslType;
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util;
use std::collections::BTreeSet;

const STORAGE_KWARGS: &[&str] = &["access", "group", "binding"];
const VALID_ACCESS: &[&str] = &["read", "read_write"];

/// Untyped storage buffer (`SSBO`) declaration parsed by the reader.
#[derive(Debug, Clone)]
pub struct RawStorage {
    pub name: String,
    pub ty: GlslType,
    pub access: StorageAccess,
    pub group: u32,
    pub binding: Option<u32>,
    pub line: usize,
    pub loc: RawLoc,
}

/// Untyped `compute` stage declaration parsed by the reader.
#[derive(Debug, Clone)]
pub struct RawCompute {
    pub workgroup_size: [u32; 3],
    pub body: Vec<RawStmt>,
    pub loc: RawLoc,
}

#[derive(Default)]
pub(crate) struct ComputeDecls {
    pub storages: Vec<RawStorage>,
    pub workgroups: Vec<WorkgroupSpec>,
    pub workgroup_locs: Vec<RawLoc>,
    pub compute: Option<RawCompute>,
    seen_storages: BTreeSet<String>,
    seen_workgroups: BTreeSet<String>,
}

impl ComputeDecls {
    pub(crate) fn handle_decl(
        &mut self,
        fr: &FileReader<'_>,
        call: &ruby_prism::CallNode<'_>,
        decl_name: &str,
        is_fragment: bool,
    ) -> Result<(), CompileError> {
        if is_fragment {
            return Err(fr.bad(
                &call.location(),
                "E-GLSL-FRAGMENT",
                format!("`{decl_name}` is forbidden inside `fragment dsl: :shader`"),
            ));
        }
        match decl_name {
            "storage" => {
                let st = parse_storage(fr, call)?;
                if !self.seen_storages.insert(st.name.clone()) {
                    return Err(fr.bad(&call.location(), "E-GLSL-DUP", format!("duplicate storage `{}`", st.name)));
                }
                self.storages.push(st);
            }
            "workgroup" => {
                let (wg, wloc) = parse_workgroup(fr, call)?;
                if !self.seen_workgroups.insert(wg.name.clone()) {
                    return Err(fr.bad(&call.location(), "E-GLSL-DUP", format!("duplicate workgroup `{}`", wg.name)));
                }
                self.workgroups.push(wg);
                self.workgroup_locs.push(wloc);
            }
            "compute" => {
                if self.compute.is_some() {
                    return Err(fr.bad(&call.location(), "E-GLSL-DUP", "duplicate `compute` block"));
                }
                self.compute = Some(parse_compute(fr, call)?);
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}

pub(crate) fn parse_storage(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
) -> Result<RawStorage, CompileError> {
    if call.block().is_some() {
        return Err(fr.bad(&call.location(), "E-GLSL-STORAGE", "`storage` does not accept a block"));
    }
    let (pos, kw) = split_pos_kw(fr, call)?;
    if pos.len() != 2 {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-STORAGE",
            "`storage` expects name and type (e.g. `storage :buf, array(:float), access: :read_write`)",
        ));
    }
    let name = extract_ident_sym(fr, &pos[0], "storage name", "E-GLSL-STORAGE")?;
    let ty = parse_type(fr, &pos[1])?;
    let mut access = StorageAccess::Read;
    let mut group: u32 = 0;
    let mut binding: Option<u32> = None;
    for (k, kloc, v) in kw {
        match k.as_str() {
            "access" => {
                let Some(sym) = prism_util::as_symbol(&v) else {
                    return Err(fr.bad(&v.location(), "E-GLSL-STORAGE", "`storage` `access:` must be `:read` or `:read_write`"));
                };
                access = match sym.as_str() {
                    "read" => StorageAccess::Read,
                    "read_write" => StorageAccess::ReadWrite,
                    other => {
                        return Err(fr.bad_suggest(
                            &v.location(),
                            "E-GLSL-STORAGE",
                            format!("invalid `storage` access `{other}` (expected `:read` or `:read_write`)"),
                            other,
                            VALID_ACCESS.iter().copied(),
                        ));
                    }
                };
            }
            "group" => group = parse_non_neg_u32(fr, &v, "`storage` `group:`", "E-GLSL-STORAGE")?,
            "binding" => binding = Some(parse_non_neg_u32(fr, &v, "`storage` `binding:`", "E-GLSL-STORAGE")?),
            other => {
                return Err(fr.bad_suggest(
                    &kloc,
                    "E-GLSL-STORAGE",
                    format!("unknown `storage` option `{other}:`"),
                    other,
                    STORAGE_KWARGS.iter().copied(),
                ));
            }
        }
    }
    let loc = fr.loc(&call.location());
    Ok(RawStorage { name, ty, access, group, binding, line: loc.span.line, loc })
}

pub(crate) fn parse_workgroup(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
) -> Result<(WorkgroupSpec, RawLoc), CompileError> {
    if call.block().is_some() {
        return Err(fr.bad(&call.location(), "E-GLSL-WORKGROUP", "`workgroup` does not accept a block"));
    }
    let (pos, kw) = split_pos_kw(fr, call)?;
    if !kw.is_empty() {
        return Err(fr.bad(&kw[0].1, "E-GLSL-WORKGROUP", format!("unknown `workgroup` option `{}:`", kw[0].0)));
    }
    if pos.len() != 2 {
        return Err(fr.bad(
            &call.location(),
            "E-GLSL-WORKGROUP",
            "`workgroup` expects name and type (e.g. `workgroup :tile, array(:float, 64)`)",
        ));
    }
    let name = extract_ident_sym(fr, &pos[0], "workgroup name", "E-GLSL-WORKGROUP")?;
    let ty = parse_type(fr, &pos[1])?;
    let loc = fr.loc(&call.location());
    Ok((WorkgroupSpec { name, ty, line: loc.span.line }, loc))
}

pub(crate) fn parse_compute(
    fr: &FileReader<'_>,
    call: &ruby_prism::CallNode<'_>,
) -> Result<RawCompute, CompileError> {
    let (pos, kw) = split_pos_kw(fr, call)?;
    if !pos.is_empty() {
        return Err(fr.bad(&pos[0].location(), "E-GLSL-COMPUTE", "`compute` takes no positional arguments"));
    }
    let mut workgroup_size: Option<[u32; 3]> = None;
    for (k, kloc, v) in kw {
        if k == "workgroup_size" {
            workgroup_size = Some(parse_workgroup_size(fr, &v)?);
        } else {
            return Err(fr.bad_suggest(&kloc, "E-GLSL-COMPUTE", format!("unknown `compute` option `{k}:`"), &k, ["workgroup_size"]));
        }
    }
    let Some(workgroup_size) = workgroup_size else {
        return Err(fr.bad(&call.location(), "E-GLSL-COMPUTE", "`compute` requires `workgroup_size:` (e.g. `compute workgroup_size: [64, 1, 1] do ... end`)"));
    };
    let Some(block) = call.block().and_then(|b| b.as_block_node()) else {
        return Err(fr.bad(&call.location(), "E-GLSL-COMPUTE", "`compute` requires a `do ... end` block"));
    };
    if let Some(params) = block.parameters() {
        return Err(fr.bad(&params.location(), "E-GLSL-COMPUTE", "`compute` block takes no parameters"));
    }
    let body = lower_block_body(fr, &block)?;
    Ok(RawCompute { workgroup_size, body, loc: fr.loc(&call.location()) })
}

fn parse_non_neg_u32(
    fr: &FileReader<'_>,
    node: &ruby_prism::Node<'_>,
    label: &str,
    code: &str,
) -> Result<u32, CompileError> {
    let Some(n) = prism_util::as_i64(node) else {
        return Err(fr.bad(&node.location(), code, format!("{label} must be a non-negative integer")));
    };
    u32::try_from(n).map_err(|_| fr.bad(&node.location(), code, format!("{label} must be a non-negative 32-bit integer, got {n}")))
}

fn parse_positive_dim(fr: &FileReader<'_>, node: &ruby_prism::Node<'_>) -> Result<u32, CompileError> {
    let Some(n) = prism_util::as_i64(node) else {
        return Err(fr.bad(&node.location(), "E-GLSL-COMPUTE", "`workgroup_size` dimensions must be positive integers"));
    };
    if n <= 0 {
        return Err(fr.bad(&node.location(), "E-GLSL-COMPUTE", format!("`workgroup_size` dimension must be >= 1, got {n}")));
    }
    u32::try_from(n).map_err(|_| fr.bad(&node.location(), "E-GLSL-COMPUTE", format!("`workgroup_size` dimension {n} exceeds u32 range")))
}

fn parse_workgroup_size(fr: &FileReader<'_>, node: &ruby_prism::Node<'_>) -> Result<[u32; 3], CompileError> {
    if prism_util::as_i64(node).is_some() {
        return Ok([parse_positive_dim(fr, node)?, 1, 1]);
    }
    if let Some(arr) = node.as_array_node() {
        let elems: Vec<_> = arr.elements().iter().collect();
        if elems.is_empty() || elems.len() > 3 {
            return Err(fr.bad(&node.location(), "E-GLSL-COMPUTE", format!("`workgroup_size` expects 1 to 3 dimensions, got {}", elems.len())));
        }
        let mut dims = [1u32; 3];
        for (i, el) in elems.iter().enumerate() {
            dims[i] = parse_positive_dim(fr, el)?;
        }
        return Ok(dims);
    }
    Err(fr.bad(&node.location(), "E-GLSL-COMPUTE", "`workgroup_size` must be a positive integer or array of 1..3 positive integers"))
}
