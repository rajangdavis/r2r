//! CP5c named flash message maps: `notice: { key: "..." }, alert: { ... }`.

use crate::ir::AxumIr;
use crate::reader::decl::bad_loc;
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::{self, DslCall};
use std::collections::BTreeMap;

fn parse_message_map(path: &str, source: &str, call: &DslCall<'_>, key: &str, node: &ruby_prism::Node<'_>) -> Result<BTreeMap<String, String>, CompileError> {
    let elems: Vec<_> = if let Some(h) = node.as_hash_node() {
        h.elements().iter().collect()
    } else if let Some(kh) = node.as_keyword_hash_node() {
        kh.elements().iter().collect()
    } else {
        return Err(bad_loc(path, source, &node.location(), "E-AXUM-COOKIE", format!("`flash {key}:` expects a message hash")));
    };
    let mut map = BTreeMap::new();
    for elem in elems {
        let assoc = elem.as_assoc_node().ok_or_else(|| bad_loc(path, source, &elem.location(), "E-AXUM-COOKIE", format!("`flash {key}:` expects key/message pairs")))?;
        let name = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| bad_loc(path, source, &assoc.location(), "E-AXUM-COOKIE", format!("`flash {key}:` names must be symbols")))?;
        let message = prism_util::as_string(&assoc.value()).ok_or_else(|| bad_loc(path, source, &assoc.value().location(), "E-AXUM-COOKIE", format!("`flash {key}: :{name}` message must be a string")))?;
        map.insert(name, message);
    }
    let _ = call;
    Ok(map)
}

/// Record `notice:` / `alert:` named flash message maps on a `flash` declaration.
pub fn apply_flash_maps(path: &str, source: &str, call: &DslCall<'_>, ir: &mut AxumIr) -> Result<(), CompileError> {
    for (k, _kloc, v) in &call.kw {
        match k.as_str() {
            "notice" => ir.cp5c.notice_map = parse_message_map(path, source, call, "notice", v)?,
            "alert" => ir.cp5c.alert_map = parse_message_map(path, source, call, "alert", v)?,
            _ => {}
        }
    }
    Ok(())
}
