use crate::bindings::{BindingFn, BindingParam, BindingSpec, BindingTy};
use crate::types::{camel_to_snake, snake_to_camel, ScalarType, Type};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Supported parameter types for connected MCP/LSP operations.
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

    pub fn to_core_type(self) -> Type {
        match self {
            Self::String => Type::Scalar(ScalarType::String),
            Self::I32 => Type::Scalar(ScalarType::I32),
            Self::I64 => Type::Scalar(ScalarType::I64),
            Self::F64 => Type::Scalar(ScalarType::F64),
            Self::Bool => Type::Scalar(ScalarType::Bool),
            Self::StringList => Type::List(Box::new(Type::Scalar(ScalarType::String))),
            Self::I64List => Type::List(Box::new(Type::Scalar(ScalarType::I64))),
            Self::F64List => Type::List(Box::new(Type::Scalar(ScalarType::F64))),
        }
    }
}

/// Transport protocol for a connected external part.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectedProtocol {
    #[default]
    Mcp,
    Lsp,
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

/// Compute the snake_case prefix for a connected module's `module_name`.
pub fn prefix(module_name: &str) -> String {
    camel_to_snake(module_name)
}

/// Compute the PascalCase effect enum variant name for `(module_name, op)`.
pub fn variant_name(module_name: &str, op: &ConnectedOp) -> String {
    snake_to_camel(&format!("{}_{}", prefix(module_name), op.name))
}

/// Compute the PascalCase continuation enum name (`<Variant>Then`) for `(module_name, op)`.
pub fn then_enum_name(module_name: &str, op: &ConnectedOp) -> String {
    format!("{}Then", variant_name(module_name, op))
}

/// One connected external provider module (MCP or LSP) exposed inside a DSL app.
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
        prefix(&self.module_name)
    }

    pub fn variant_name(&self, op: &ConnectedOp) -> String {
        variant_name(&self.module_name, op)
    }

    pub fn then_enum_name(&self, op: &ConnectedOp) -> String {
        then_enum_name(&self.module_name, op)
    }

    /// Lower an MCP `ConnectedModule` into a fallible effect `BindingSpec`.
    pub fn to_binding_spec(&self) -> BindingSpec {
        let mut fns = BTreeMap::new();
        for (op_name, op) in &self.ops {
            let params: Vec<BindingParam<BindingTy>> = op
                .params
                .iter()
                .map(|p| BindingParam { name: p.name.clone(), ty: p.ty.to_binding_ty() })
                .collect();
            let given: Vec<String> = op
                .params
                .iter()
                .map(|p| if p.optional { format!("Some({})", p.name) } else { p.name.clone() })
                .collect();
            let rust = format!("crate::{}::{}({})", op.client_mod, op.operation, given.join(", "));
            fns.insert(
                op_name.clone(),
                BindingFn {
                    name: op_name.clone(),
                    params,
                    returns: Some(BindingTy::String),
                    rust,
                    effect: true,
                    fallible: true,
                    is_async: false,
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
            states: Vec::new(),
            records: Vec::new(),
            opaques: Vec::new(),
            fns,
            examples: Vec::new(),
            connected: true,
            line: 1,
        }
    }
}

/// Lowered record of a connected MCP operation actually invoked by an app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsedEffect {
    pub provider: String,
    pub module_name: String,
    pub op: ConnectedOp,
    pub variant_name: String,
    pub then_enum_name: String,
    pub takers: BTreeSet<String>,
}

/// Merge newly discovered effect usages and callback takers into the aggregate map.
pub fn merge_used_effects(
    dst: &mut BTreeMap<(String, String), UsedEffect>,
    src: BTreeMap<(String, String), UsedEffect>,
) {
    for (k, mut ue) in src {
        dst.entry(k)
            .and_modify(|existing| existing.takers.append(&mut ue.takers))
            .or_insert(ue);
    }
}
