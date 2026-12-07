use crate::bindings::{BindingFn, BindingParam, BindingSpec, BindingTy};
use crate::fragments::ParsedSources;
use crate::ir::UiIr;
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::types::{camel_to_snake, snake_to_camel, ScalarType, Type};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Supported parameter types for connected MCP operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectedTy {
    String,
    I32,
    I64,
    F64,
    Bool,
    StringList,
    I64List,
    F64List,
}

impl ConnectedTy {
    pub fn from_dsl(name: &str) -> Option<Self> {
        match name {
            "string" => Some(Self::String),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "f64" => Some(Self::F64),
            "bool" => Some(Self::Bool),
            "string_list" => Some(Self::StringList),
            "i64_list" => Some(Self::I64List),
            "f64_list" => Some(Self::F64List),
            _ => None,
        }
    }

    pub fn rust_type(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::StringList => "Vec<String>",
            Self::I64List => "Vec<i64>",
            Self::F64List => "Vec<f64>",
        }
    }

    pub fn dsl_name(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::StringList => "string_list",
            Self::I64List => "i64_list",
            Self::F64List => "f64_list",
        }
    }

    pub fn to_binding_ty(self) -> BindingTy {
        match self {
            Self::String => BindingTy::String,
            Self::I32 | Self::I64 => BindingTy::I64,
            Self::F64 => BindingTy::F64,
            Self::Bool => BindingTy::Bool,
            Self::StringList | Self::I64List | Self::F64List => BindingTy::StringList,
        }
    }
}

/// Transport protocol for a connected external part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectedProtocol {
    Mcp,
    Lsp,
}

impl Default for ConnectedProtocol {
    fn default() -> Self {
        Self::Mcp
    }
}

/// One typed parameter of a connected operation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConnectedParam {
    pub name: String,
    pub ty: ConnectedTy,
    pub optional: bool,
}

/// One callable operation exposed by a connected MCP module.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConnectedOp {
    /// Effective exposed operation name after compose resolve.
    pub name: String,
    /// Underlying provider Rust client function name.
    pub operation: String,
    pub params: Vec<ConnectedParam>,
    /// Composed Rust client module name (e.g. "backend_client").
    pub client_mod: String,
}

/// One connected external provider module (MCP or LSP) exposed inside a GPUI app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedModule {
    /// Compose part name in snake_case (e.g. "backend" or "language").
    pub provider: String,
    /// PascalCase DSL module name (e.g. "Backend" or "Language").
    pub module_name: String,
    /// Composed Rust client module name (e.g. "backend_client").
    pub client_mod: String,
    #[serde(default)]
    pub protocol: ConnectedProtocol,
    /// Command argv for external LSP servers (empty for MCP links).
    #[serde(default)]
    pub command: Vec<String>,
    /// Exposed operations keyed by effective DSL operation name.
    pub ops: BTreeMap<String, ConnectedOp>,
}

impl ConnectedModule {
    pub fn prefix(&self) -> String {
        camel_to_snake(&self.module_name)
    }

    pub fn variant_name(&self, op: &ConnectedOp) -> String {
        snake_to_camel(&format!("{}_{}", self.prefix(), op.name))
    }

    pub fn then_enum_name(&self, op: &ConnectedOp) -> String {
        format!("{}Then", self.variant_name(op))
    }

    /// Lower an MCP `ConnectedModule` into a fallible effect `BindingSpec`.
    pub fn to_binding_spec(&self) -> BindingSpec {
        let mut fns = BTreeMap::new();
        for (op_name, op) in &self.ops {
            let params: Vec<BindingParam> = op
                .params
                .iter()
                .map(|p| BindingParam {
                    name: p.name.clone(),
                    ty: p.ty.to_binding_ty(),
                })
                .collect();
            let given: Vec<String> = op
                .params
                .iter()
                .map(|p| {
                    if p.optional {
                        format!("Some({})", p.name)
                    } else {
                        p.name.clone()
                    }
                })
                .collect();
            let rust = format!(
                "crate::{}::{}({})",
                op.client_mod,
                op.operation,
                given.join(", ")
            );
            fns.insert(
                op_name.clone(),
                BindingFn {
                    name: op_name.clone(),
                    params,
                    returns: Some(BindingTy::String),
                    rust,
                    effect: true,
                    fallible: true,
                    cx: false,
                    background: false,
                },
            );
        }
        BindingSpec {
            name: self.provider.clone(),
            module_name: self.module_name.clone(),
            path: None,
            crates: Vec::new(),
            rust_files: Vec::new(),
            fns,
            examples: Vec::new(),
            connected: true,
            line: 1,
        }
    }
}

/// An in-DSL `connected :language` LSP server declaration bound to state lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedServerSpec {
    pub name: String,
    pub module_name: String,
    pub command: Vec<String>,
    pub problems_list: Option<String>,
    pub hint_list: Option<String>,
    pub paint_list: Option<String>,
    pub choices_list: Option<String>,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

impl ConnectedServerSpec {
    /// Synthesize the standard LSP effect operations exposed under `self.module_name`.
    pub fn to_binding_spec(&self, index: usize) -> BindingSpec {
        let argv = self
            .command
            .iter()
            .map(|a| r2r_core::body::rust_string_literal(a))
            .collect::<Vec<_>>()
            .join(", ");
        let mut fns = BTreeMap::new();
        let mut add = |name: &str, params: &[(&str, BindingTy)], ret: Option<BindingTy>, rust: String| {
            fns.insert(
                name.to_string(),
                BindingFn {
                    name: name.to_string(),
                    params: params
                        .iter()
                        .map(|(n, ty)| BindingParam { name: (*n).to_string(), ty: *ty })
                        .collect(),
                    returns: ret,
                    rust,
                    effect: true,
                    fallible: false,
                    cx: false,
                    background: false,
                },
            );
        };
        let has_tokens = self.paint_list.is_some();
        add("opened", &[("path", BindingTy::String), ("text", BindingTy::String)], None,
            format!("lsp::opened({index}, &[{argv}], path, text, {has_tokens})"));
        add("start", &[], None, format!("lsp::wake({index}, &[{argv}])"));
        add("stop", &[], None, format!("lsp::stop({index})"));
        add("saved", &[("path", BindingTy::String)], None,
            format!("lsp::saved({index}, &[{argv}], path)"));
        add("closed", &[("path", BindingTy::String)], None,
            format!("lsp::closed({index}, path)"));
        add("focus", &[("path", BindingTy::String)], None,
            format!("lsp::focus({index}, path)"));
        add("configure", &[("settings", BindingTy::String)], None,
            format!("lsp::configure({index}, &[{argv}], settings)"));
        add("definition", &[("path", BindingTy::String), ("line", BindingTy::I64), ("col", BindingTy::I64)],
            Some(BindingTy::String), format!("lsp::definition({index}, &[{argv}], path, line, col)"));
        add("symbols", &[("path", BindingTy::String)], Some(BindingTy::String),
            format!("lsp::symbols({index}, &[{argv}], path)"));
        add("problem_files", &[], Some(BindingTy::String),
            format!("lsp::problem_files({index})"));
        if self.hint_list.is_some() {
            add("hover", &[("path", BindingTy::String), ("line", BindingTy::I64), ("col", BindingTy::I64)],
                None, format!("lsp::hover({index}, &[{argv}], path, line, col)"));
        }
        if self.choices_list.is_some() {
            add("complete", &[("path", BindingTy::String), ("line", BindingTy::I64), ("col", BindingTy::I64)],
                None, format!("lsp::complete({index}, &[{argv}], path, line, col)"));
        }
        BindingSpec {
            name: self.name.clone(),
            module_name: self.module_name.clone(),
            path: None,
            crates: Vec::new(),
            rust_files: Vec::new(),
            fns,
            examples: Vec::new(),
            connected: true,
            line: self.line,
        }
    }
}

/// Lowered record of a connected MCP operation invoked by an app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsedEffect {
    pub provider: String,
    pub module_name: String,
    pub op: ConnectedOp,
    pub variant_name: String,
    pub then_enum_name: String,
    pub takers: BTreeSet<String>,
}

const DIAGNOSTIC_FIELDS: &[(&str, ScalarType)] = &[
    ("id", ScalarType::I64),
    ("path", ScalarType::String),
    ("line", ScalarType::I64),
    ("col", ScalarType::I64),
    ("end_line", ScalarType::I64),
    ("end_col", ScalarType::I64),
    ("severity", ScalarType::String),
    ("message", ScalarType::String),
];

/// Attach external MCP/LSP links passed into `compile_with_links` and validate collisions.
pub fn attach_external_links(
    sources: &ParsedSources<'_>,
    ir: &mut UiIr,
    links: &[ConnectedModule],
) -> Result<(), CompileError> {
    let root = sources.file(0);
    for link in links {
        if link.protocol == ConnectedProtocol::Lsp {
            for srv in &mut ir.servers {
                if srv.name == link.provider && srv.command.is_empty() {
                    srv.command = link.command.clone();
                }
            }
            continue;
        }
        if ir.connected.iter().any(|m| m.module_name == link.module_name) {
            return Err(Diagnostic::bad(
                &root.path, root.source, 0, 0, "E-GPUI-CONNECTED",
                format!("connected module '{}' is attached twice", link.module_name),
                None, std::iter::empty::<&str>(),
            ));
        }
        if ir.bindings.iter().any(|b| b.module_name == link.module_name) {
            return Err(Diagnostic::bad(
                &root.path, root.source, 0, 0, "E-GPUI-CONNECTED",
                format!("connected module '{}' collides with binding '{}'", link.module_name, link.module_name),
                None, std::iter::empty::<&str>(),
            ));
        }
        if ir.records.iter().any(|r| r.name == link.module_name) {
            return Err(Diagnostic::bad(
                &root.path, root.source, 0, 0, "E-GPUI-CONNECTED",
                format!("connected module '{}' collides with record '{}'", link.module_name, link.module_name),
                None, std::iter::empty::<&str>(),
            ));
        }
        ir.connected.push(link.clone());
    }
    Ok(())
}

/// Validate in-DSL `connected :server` declarations against state lists and records.
pub fn validate_servers(sources: &ParsedSources<'_>, ir: &mut UiIr) -> Result<(), CompileError> {
    if ir.servers.len() > 1 {
        let extra = &ir.servers[1];
        let pf = sources.file(extra.file_idx);
        return Err(Diagnostic::bad(
            &pf.path, pf.source, extra.byte_start, extra.byte_end, "E-GPUI-CONNECTED",
            "an app may declare at most one language server", None, std::iter::empty::<&str>(),
        ));
    }
    for idx in 0..ir.servers.len() {
        let srv_name = ir.servers[idx].name.clone();
        let srv_mod = ir.servers[idx].module_name.clone();
        let pf = sources.file(ir.servers[idx].file_idx);
        let (bs, be) = (ir.servers[idx].byte_start, ir.servers[idx].byte_end);

        if ir.records.iter().any(|r| r.name == srv_mod) {
            return Err(Diagnostic::bad(
                &pf.path, pf.source, bs, be, "E-GPUI-CONNECTED",
                format!("connected server '{srv_mod}' collides with record '{srv_mod}'"),
                None, std::iter::empty::<&str>(),
            ));
        }
        if ir.bindings.iter().any(|b| b.module_name == srv_mod) {
            return Err(Diagnostic::bad(
                &pf.path, pf.source, bs, be, "E-GPUI-CONNECTED",
                format!("connected server '{srv_mod}' collides with binding '{srv_mod}'"),
                None, std::iter::empty::<&str>(),
            ));
        }
        let find_list = |lname: &str| ir.state.lists.iter().find(|l| l.name == lname).map(|l| l.of.clone());
        let Some(prob_rec_name) = find_list("problems") else {
            return Err(Diagnostic::bad(
                &pf.path, pf.source, bs, be, "E-GPUI-CONNECTED",
                format!("`connected :{srv_name}` requires `list :problems, of: :Problem` in `state`"),
                None, std::iter::empty::<&str>(),
            ));
        };
        if let Some(rec) = ir.records.iter().find(|r| r.name == prob_rec_name) {
            let rpf = sources.file(rec.file_idx);
            if rec.key != "id" {
                return Err(Diagnostic::bad(
                    &rpf.path, rpf.source, rec.byte_start, rec.byte_end, "E-GPUI-CONNECTED",
                    format!("diagnostic record '{}' must use `key: :id`", rec.name),
                    None, std::iter::empty::<&str>(),
                ));
            }
            for f in &rec.fields {
                let Some(&(_, want)) = DIAGNOSTIC_FIELDS.iter().find(|(k, _)| *k == f.name) else {
                    return Err(Diagnostic::bad(
                        &rpf.path, rpf.source, f.byte_start, f.byte_end, "E-GPUI-CONNECTED",
                        format!("diagnostic record '{}' has unknown field '{}'", rec.name, f.name),
                        Some(&f.name), DIAGNOSTIC_FIELDS.iter().map(|(k, _)| *k),
                    ));
                };
                if f.ty != Type::Scalar(want) {
                    return Err(Diagnostic::bad(
                        &rpf.path, rpf.source, f.byte_start, f.byte_end, "E-GPUI-CONNECTED",
                        format!("diagnostic field '{}' must be :{}", f.name, want.as_dsl()),
                        None, std::iter::empty::<&str>(),
                    ));
                }
            }
        }
        ir.servers[idx].problems_list = Some("problems".to_string());
        for (lname, req_fields) in [
            ("hint", &["text"][..]),
            ("paint", &["tokens"][..]),
            ("choices", &["text", "detail"][..]),
        ] {
            if let Some(rec_name) = find_list(lname) {
                if let Some(rec) = ir.records.iter().find(|r| r.name == rec_name) {
                    let rpf = sources.file(rec.file_idx);
                    let mut actual: Vec<(&str, &Type)> = rec.fields.iter().map(|f| (f.name.as_str(), &f.ty)).collect();
                    actual.sort_by_key(|(n, _)| *n);
                    let mut want: Vec<(&str, Type)> = vec![("id", Type::Scalar(ScalarType::I64))];
                    for rf in req_fields {
                        want.push((*rf, Type::Scalar(ScalarType::String)));
                    }
                    want.sort_by_key(|(n, _)| *n);
                    let shape_ok = rec.key == "id"
                        && actual.len() == want.len()
                        && actual.iter().zip(want.iter()).all(|((an, at), (wn, wt))| an == wn && *at == wt);
                    if !shape_ok {
                        return Err(Diagnostic::bad(
                            &rpf.path, rpf.source, rec.byte_start, rec.byte_end, "E-GPUI-CONNECTED",
                            format!("list `{lname}` record '{}' must have key :id (:i64) and string fields {:?}", rec.name, req_fields),
                            None, std::iter::empty::<&str>(),
                        ));
                    }
                }
                match lname {
                    "hint" => ir.servers[idx].hint_list = Some("hint".to_string()),
                    "paint" => ir.servers[idx].paint_list = Some("paint".to_string()),
                    "choices" => ir.servers[idx].choices_list = Some("choices".to_string()),
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_module_lowers_to_fallible_effect_binding() {
        let mut ops = BTreeMap::new();
        ops.insert(
            "open".to_string(),
            ConnectedOp {
                name: "open".to_string(),
                operation: "open".to_string(),
                params: vec![ConnectedParam {
                    name: "path".to_string(),
                    ty: ConnectedTy::String,
                    optional: false,
                }],
                client_mod: "store_client".to_string(),
            },
        );
        let cmod = ConnectedModule {
            provider: "store".to_string(),
            module_name: "Store".to_string(),
            client_mod: "store_client".to_string(),
            protocol: ConnectedProtocol::Mcp,
            command: Vec::new(),
            ops,
        };
        assert_eq!(cmod.variant_name(&cmod.ops["open"]), "StoreOpen");
        assert_eq!(cmod.then_enum_name(&cmod.ops["open"]), "StoreOpenThen");
        let spec = cmod.to_binding_spec();
        assert!(spec.connected);
        assert!(spec.fns["open"].effect);
        assert!(spec.fns["open"].fallible);
        assert_eq!(spec.fns["open"].rust, "crate::store_client::open(path)");
    }

    #[test]
    fn lsp_server_synthesizes_expected_ops() {
        let srv = ConnectedServerSpec {
            name: "language".to_string(),
            module_name: "Language".to_string(),
            command: vec!["r2r".to_string(), "lsp".to_string()],
            problems_list: Some("problems".to_string()),
            hint_list: Some("hint".to_string()),
            paint_list: Some("paint".to_string()),
            choices_list: None,
            line: 10,
            byte_start: 0,
            byte_end: 10,
            file_idx: 0,
        };
        let spec = srv.to_binding_spec(0);
        assert!(spec.fns.contains_key("opened"));
        assert!(spec.fns.contains_key("hover"));
        assert!(!spec.fns.contains_key("complete"));
        assert!(spec.fns["opened"].rust.contains("true"));
    }
}
