use crate::ir::{is_valid_semver_str, SlmIr};
use crate::reader_blocks;
use crate::reader_director;
use r2r_core::prism_util::{
    as_string, as_symbol_or_string, block_children, loc_byte_range, DslCall, ParsedFile,
};
use r2r_core::{CompileError, Diagnostic};
use std::collections::BTreeSet;

/// Builds a syntax error at the given Prism location.
pub(crate) fn bad(
    p: &ParsedFile<'_>,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    let (s, e) = loc_byte_range(p.source, loc);
    Diagnostic::bad(&p.path, p.source, s, e, code, msg, None, std::iter::empty::<&str>())
}

/// Rejects unknown keyword arguments on a directive.
pub(crate) fn allow_kw(
    p: &ParsedFile<'_>,
    c: &DslCall<'_>,
    code: &str,
    allowed: &[&str],
) -> Result<(), CompileError> {
    for (k, loc, _) in &c.kw {
        if !allowed.contains(&k.as_str()) {
            return Err(bad(
                p,
                loc,
                code,
                format!("unknown option '{k}:' on '{}'", c.name),
            ));
        }
    }
    Ok(())
}

/// Rejects a block on directives that do not accept one.
pub(crate) fn no_block(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<(), CompileError> {
    if let Some(blk) = &c.block {
        return Err(bad(
            p,
            &blk.location(),
            "E-MODEL-SYNTAX",
            format!("'{}' does not accept a block", c.name),
        ));
    }
    Ok(())
}

/// Parses an .slm small-language-model specification into a SlmIr.
pub fn read(path: &str, source: &str) -> Result<SlmIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let calls = parsed.top_level_calls()?;
    if calls.len() != 1 || calls[0].name != "slm" {
        let msg = "file must contain a single top-level slm unit with a name and do ... end block";
        return Err(match calls.first() {
            Some(c) => bad(&parsed, &c.loc, "E-MODEL-SYNTAX", msg),
            None => Diagnostic::bad(
                path,
                source,
                0,
                source.len().min(1),
                "E-MODEL-SYNTAX",
                msg,
                None,
                std::iter::empty::<&str>(),
            ),
        });
    }
    let root = &calls[0];
    allow_kw(&parsed, root, "E-MODEL-SYNTAX", &["version"])?;
    if root.pos.is_empty() || root.pos.len() > 1 {
        return Err(bad(
            &parsed,
            &root.loc,
            "E-MODEL-SYNTAX",
            "slm expects a single name (string or symbol) before the block",
        ));
    }
    let name = as_symbol_or_string(&root.pos[0]).ok_or_else(|| {
        bad(&parsed, &root.pos[0].location(), "E-MODEL-SYNTAX", "slm name must be a string or symbol")
    })?;
    let mut ir = SlmIr::new(name, path);
    ir.span = parsed.span(&root.loc);
    if let Some(vn) = root.kw_get("version") {
        let ver = as_string(vn).ok_or_else(|| {
            bad(&parsed, &vn.location(), "E-MODEL-SYNTAX", "version: must be a string")
        })?;
        if !is_valid_semver_str(&ver) {
            return Err(bad(
                &parsed,
                &vn.location(),
                "E-MODEL-SYNTAX",
                format!("invalid semver '{ver}'"),
            ));
        }
        ir.version = ver;
    }
    let blk = root.block.as_ref().ok_or_else(|| {
        bad(&parsed, &root.loc, "E-MODEL-SYNTAX", "slm requires a do ... end block")
    })?;

    let mut seen: BTreeSet<String> = BTreeSet::new();
    for child in block_children(blk, &parsed.index, &parsed.path, parsed.source)? {
        let key = match child.name.as_str() {
            "backbone" => "arch",
            "law" => "",
            other => other,
        };
        if !key.is_empty() && !seen.insert(key.to_string()) {
            return Err(bad(
                &parsed,
                &child.loc,
                "E-MODEL-DUPLICATE",
                format!("duplicate directive '{}'", child.name),
            ));
        }
        match child.name.as_str() {
            "target" => reader_blocks::parse_target(&parsed, &child, &mut ir)?,
            "arch" | "backbone" => reader_blocks::parse_arch(&parsed, &child, &mut ir)?,
            "attention" => reader_blocks::parse_attention(&parsed, &child, &mut ir)?,
            "hybrid_schedule" => reader_blocks::parse_schedule(&parsed, &child, &mut ir)?,
            "ffn" => reader_blocks::parse_ffn(&parsed, &child, &mut ir)?,
            "moe_ffn" => reader_blocks::parse_moe(&parsed, &child, &mut ir)?,
            "engram_table" => reader_blocks::parse_engram(&parsed, &child, &mut ir)?,
            "decoding" => reader_blocks::parse_decoding(&parsed, &child, &mut ir)?,
            "jepa" => reader_director::parse_jepa(&parsed, &child, &mut ir)?,
            "agent_runtime" => reader_director::parse_agent_runtime(&parsed, &child, &mut ir)?,
            "law" => reader_blocks::parse_law(&parsed, &child, &mut ir)?,
            other => {
                return Err(bad(
                    &parsed,
                    &child.loc,
                    "E-MODEL-UNKNOWN",
                    format!("unknown directive '{other}'"),
                ))
            }
        }
    }
    Ok(ir)
}
