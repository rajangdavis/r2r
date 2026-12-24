use r2r_core::body::rust_string_literal;
use r2r_core::diagnostic::Span;
use r2r_core::r2r_zero::EffectMask;
use r2r_core::{
    BodyExtension, Effect, EmbeddedFileSpec, LoweredBody, NewtypeSpec, ResourceBudget, ScalarType,
    StructSpec, TaggedEnumSpec, Type,
};
use r2r_core::type_defs::{ModuleSpec, StructImplSpec};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeSet;

/// Argument/option types accepted by `arg` and `option` (flags are always `bool`).
pub const ARG_TYPES: &[&str] = &[
    "string",
    "i32",
    "i64",
    "f64",
    "string_list",
    "i64_list",
    "f64_list",
];

/// Numeric argument types supporting `min:` / `max:`.
pub const NUMERIC_TYPES: &[&str] = &["i32", "i64", "f64"];

/// List argument types supporting `min_items:` / `max_items:`.
pub const LIST_TYPES: &[&str] = &["string_list", "i64_list", "f64_list"];

/// Crates already injected into every generated CLI crate.
pub const OWN_CRATES: &[&str] = &["clap", "regex"];

/// Built-ins from the shared body compiler that only have meaning inside an MCP server.
pub const MCP_ONLY: &[&str] = &[
    "elicit",
    "roots",
    "sample",
    "progress",
    "log",
    "hide_tool",
    "show_tool",
    "setting",
    "file_text",
    "file_path",
    "entry",
    "entry_args",
    "text",
    "image",
    "audio",
    "resource_link",
    "embedded_text",
    "embedded_blob",
    "blob",
    "result",
    "client_name",
    "client_version",
    "protocol_version",
    "request_id",
    "progress_token",
    "cancelled?",
];

/// Helper names reserved by the generated CLI crate (plus every MCP-only built-in).
pub const RESERVED_HELPERS: &[&str] = &[
    "main",
    "run",
    "cli",
    "json_str",
    "arith_error",
    "str_to_i",
    "str_to_int",
    "law",
    "elicit",
    "roots",
    "sample",
    "progress",
    "log",
    "hide_tool",
    "show_tool",
    "setting",
    "file_text",
    "file_path",
    "entry",
    "entry_args",
    "text",
    "image",
    "audio",
    "resource_link",
    "embedded_text",
    "embedded_blob",
    "blob",
    "result",
    "client_name",
    "client_version",
    "protocol_version",
    "request_id",
    "progress_token",
    "cancelled?",
    "http_request",
    "http_multipart",
    "html_dom_nodes",
    "regex_replace_all",
];

/// `BodyExtension` for the CLI domain: refuses MCP-only built-ins with CLI-specific messages.
#[derive(Debug, Default, Clone, Copy)]
pub struct ClapBodyExtension;

impl BodyExtension for ClapBodyExtension {
    fn refused_builtin(&self, name: &str) -> Option<&'static str> {
        match name {
            "elicit" => Some("`elicit` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "roots" => Some("`roots` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "sample" => Some("`sample` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "progress" => Some("`progress` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "log" => Some("`log` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "hide_tool" => Some("`hide_tool` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "show_tool" => Some("`show_tool` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "setting" => Some("`setting` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "file_text" => Some("`file_text` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "file_path" => Some("`file_path` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "entry" => Some("`entry` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "entry_args" => Some("`entry_args` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "text" => Some("`text` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "image" => Some("`image` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "audio" => Some("`audio` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "resource_link" => Some("`resource_link` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "embedded_text" => Some("`embedded_text` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "embedded_blob" => Some("`embedded_blob` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "blob" => Some("`blob` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "result" => Some("`result` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "client_name" => Some("`client_name` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "client_version" => Some("`client_version` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "protocol_version" => Some("`protocol_version` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "request_id" => Some("`request_id` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "progress_token" => Some("`progress_token` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            "cancelled?" => Some("`cancelled?` is an MCP built-in and has no meaning in a CLI; a `run` body ends in the string to print"),
            _ => None,
        }
    }
}

/// Complete typed intermediate representation of one `.rbst` CLI specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CliIr {
    pub source: String,
    pub name: String,
    pub version: String,
    pub about: Option<String>,
    /// Whether `set :rust, :none` was declared (enforced by `RustEscapePolicyPass`).
    #[serde(default)]
    pub pure_dsl: bool,
    /// Whether `set :fips, :strict` was declared (enforced by `FipsStrictPass`).
    #[serde(default)]
    pub fips_strict: bool,
    /// Whether `set :pqc, :strict` was declared (enforced by `PqcStrictPass`).
    #[serde(default)]
    pub pqc_strict: bool,
    /// Whether `set :profile, :compact` was declared (emits size/speed-tuned `[profile.release]`).
    #[serde(default)]
    pub compact_profile: bool,
    /// Whether `set :parser, :direct` was declared (emits zero-clap pure-`std` CLI parser).
    #[serde(default)]
    pub direct_parser: bool,
    pub args: Vec<ArgsStruct>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub root_command: Option<CommandSpec>,
    pub commands: Vec<CommandSpec>,
    pub helpers: Vec<HelperSpec>,
    pub laws: Vec<LawSpec>,
    pub crates: Vec<RustCrate>,
    pub rust_items: Vec<String>,
    pub externs: Vec<ExternSpec>,
    /// Checked arithmetic/runtime operations used by commands and runtime-reachable helpers.
    pub checked_ops: BTreeSet<String>,
    /// Checked operations used ONLY by laws / law-only helpers (emitted under `#[cfg(test)]`).
    pub law_checked_ops: BTreeSet<String>,
    /// Deduplicated, sequentially numbered (`RE_1`, `RE_2`, ...) regexes for arg patterns and bodies.
    pub regexes: Vec<RegexSpec>,
    /// Tagged-union enums declared via `enum :Name do ... end`.
    #[serde(default)]
    pub tagged_enums: Vec<TaggedEnumSpec>,
    /// Refined scalar newtypes declared via `newtype :Name, :scalar, ...`.
    #[serde(default)]
    pub newtypes: Vec<NewtypeSpec>,
    /// Plain data structs declared via `struct :Name do field ... end`.
    #[serde(default)]
    pub structs: Vec<StructSpec>,
    /// Ruby `module Name ... end` declarations lowered to Rust modules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<ModuleSpec>,
    /// Struct method bodies lowered from `def` inside `struct` blocks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub struct_impls: Vec<StructImplSpec>,
    /// Optional compile-time resource budget declared via `budget ...` / `resource_budget ...`.
    #[serde(default)]
    pub resource_budget: Option<ResourceBudget>,
    /// Compile-time embedded files declared via `embed_file "rel/path", as: :sym`.
    #[serde(default, with = "embedded_files_serde")]
    pub embedded_files: Vec<EmbeddedFileSpec>,
    /// Relative paths of `use_dsl` fragments included by this CLI unit.
    #[serde(default)]
    pub use_dsls: Vec<String>,
    /// Selective stdlib runtime helper tags required by runtime-reachable commands/helpers.
    #[serde(default)]
    pub stdlib_runtime: BTreeSet<String>,
    /// Selective stdlib runtime helper tags used only by laws / law-only helpers.
    #[serde(default)]
    pub law_stdlib_runtime: BTreeSet<String>,
    /// Whether any runtime-reachable body uses dynamic `Sqlite.*` helpers.
    #[serde(default)]
    pub uses_sqlite_runtime: bool,
    /// Whether any body uses `Crypto.*` AEAD/CSPRNG helpers (`ring` + `base64`).
    #[serde(default)]
    pub uses_crypto_aead_runtime: bool,
    /// Whether any command, helper, method, or law calls generic HTTP/HTML/Regex primitives.
    #[serde(default)]
    pub uses_http_client: bool,
    /// Optional declarative SQLite surface (`database :sqlite`, `table`, `query`, `execute`).
    #[serde(default)]
    pub sql: Option<r2r_sql::SqlIr>,
}

impl CliIr {
    /// Whether any runtime or law stdlib tag benefits from vetted SIMD `memchr = "2"`.
    pub fn uses_memchr(&self) -> bool {
        const MEMCHR_TAGS: &[&str] = &["json_read", "json_fast", "json_scan", "json_stream", "stream_line", "par_line", "memchr", "bytes_scan", "str_fields"];
        MEMCHR_TAGS.iter().any(|t| self.stdlib_runtime.contains(*t) || self.law_stdlib_runtime.contains(*t))
    }
    pub fn uses_aho_corasick(&self) -> bool { self.stdlib_runtime.contains("aho_corasick") || self.law_stdlib_runtime.contains("aho_corasick") }
    /// Whether runtime or law stdlib tags require the `regex` crate dynamically (`Regex.compile!`).
    pub fn uses_runtime_regex(&self) -> bool {
        self.stdlib_runtime.contains("runtime_regex") || self.law_stdlib_runtime.contains("runtime_regex")
    }
    /// Iterate over all command entrypoints (either the flat root command or all subcommands).
    pub fn iter_commands(&self) -> impl Iterator<Item = &CommandSpec> {
        self.root_command.iter().chain(self.commands.iter())
    }
}

/// An `args :CamelName do ... end` struct shared by commands and laws.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArgsStruct {
    pub name: String,
    pub line: usize,
    pub fields: Vec<FieldSpec>,
}

/// Kind of field declared inside an `args` struct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    Arg,
    Option,
    Flag,
}

/// Typed literal default value for an argument/option or helper keyword parameter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum DefaultValue {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    StrList(Vec<String>),
    IntList(Vec<i64>),
    FloatList(Vec<f64>),
}

impl DefaultValue {
    /// Format this default value as a Rust expression matching `ty.rust_param_type()`.
    pub fn to_rust_param_expr(&self, ty: &Type) -> String {
        if let Type::Opt(inner) = ty {
            return format!("Some({})", self.to_rust_param_expr(inner));
        }
        match (self, ty) {
            (DefaultValue::Str(s), _) => rust_string_literal(s),
            (DefaultValue::Int(n), Type::Scalar(ScalarType::I32)) => format!("{n}i32"),
            (DefaultValue::Int(n), Type::Scalar(ScalarType::F64)) => format_f64_lit(*n as f64),
            (DefaultValue::Int(n), _) => format!("{n}i64"),
            (DefaultValue::Float(f), _) => format_f64_lit(*f),
            (DefaultValue::Bool(b), _) => b.to_string(),
            (DefaultValue::StrList(items), _) => {
                if items.is_empty() {
                    "&[]".to_string()
                } else {
                    let elems: Vec<String> = items
                        .iter()
                        .map(|s| format!("{}.to_string()", rust_string_literal(s)))
                        .collect();
                    format!("&[{}]", elems.join(", "))
                }
            }
            (DefaultValue::IntList(items), _) => {
                if items.is_empty() {
                    "&[]".to_string()
                } else {
                    let elems: Vec<String> = items.iter().map(|n| format!("{n}i64")).collect();
                    format!("&[{}]", elems.join(", "))
                }
            }
            (DefaultValue::FloatList(items), _) => {
                if items.is_empty() {
                    "&[]".to_string()
                } else {
                    let elems: Vec<String> = items.iter().map(|f| format_f64_lit(*f)).collect();
                    format!("&[{}]", elems.join(", "))
                }
            }
        }
    }
}

/// Numeric range bound preserving exact integer vs floating-point representation.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "lowercase")]
pub enum NumBound {
    Int(i64),
    Float(f64),
}

impl NumBound {
    pub fn as_f64(self) -> f64 {
        match self {
            NumBound::Int(v) => v as f64,
            NumBound::Float(v) => v,
        }
    }

    pub fn as_i64(self) -> Option<i64> {
        match self {
            NumBound::Int(v) => Some(v),
            NumBound::Float(_) => None,
        }
    }
}

/// One `arg`, `option`, or `flag` inside an `args` struct.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldSpec {
    pub kind: FieldKind,
    pub name: String,
    /// Full body/Rust type of the field (`Type::Opt(...)` when `optional` is `true`).
    pub ty: Type,
    /// Original DSL base type name (e.g. `"string"`, `"i64"`, `"string_list"`, `"bool"`).
    pub dsl_type: String,
    pub line: usize,
    pub help: Option<String>,
    pub short: Option<char>,
    pub env: Option<String>,
    pub optional: bool,
    pub default: Option<DefaultValue>,
    pub min: Option<NumBound>,
    pub max: Option<NumBound>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub pattern: Option<String>,
    pub pattern_regex_id: Option<String>,
    pub enum_values: Option<Vec<String>>,
    pub min_items: Option<usize>,
    pub max_items: Option<usize>,
    #[serde(default)] pub is_count: bool,
}

/// One `command :name do run do |...| ... end end` declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub line: usize,
    pub args_struct: Option<String>,
    pub about: Option<String>,
    pub param_names: Vec<String>,
    #[serde(with = "lowered_body_serde")]
    pub body: LoweredBody,
    #[serde(default)]
    pub declared_effects: Option<Vec<Effect>>,
    #[serde(default)]
    pub uses_http_client: bool,
    #[serde(default)] pub returns_unit: bool,
}

/// One `helper :name, args: [...], returns: ... do |...| ... end` declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelperSpec {
    pub name: String,
    pub line: usize,
    pub params: Vec<(String, Type)>,
    pub kw: Vec<HelperKwSpec>,
    pub returns: Type,
    #[serde(with = "lowered_body_serde")]
    pub body: LoweredBody,
    pub used_in_runtime: bool,
    pub used_in_laws: bool,
    #[serde(default)]
    pub declared_effects: Option<Vec<Effect>>,
    #[serde(default)]
    pub uses_http_client: bool,
}

/// Keyword parameter specification on a `helper`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelperKwSpec {
    pub name: String,
    pub ty: Type,
    pub required: bool,
    pub default: Option<DefaultValue>,
    pub default_rust: Option<String>,
}

/// One `law :name, forall: :Struct, cases: N do |...| ... end` declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LawSpec {
    pub name: String,
    pub line: usize,
    pub forall: Option<String>,
    pub cases: u32,
    pub params: Vec<FieldSpec>,
    #[serde(with = "lowered_body_serde")]
    pub body: LoweredBody,
    #[serde(default)]
    pub uses_http_client: bool,
}

/// One `rust_crate "name", "version"` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustCrate {
    pub name: String,
    pub version: String,
    pub line: usize,
}

/// One `rust_fn :name, args: [...], returns: ...` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternSpec {
    pub name: String,
    pub line: usize,
    pub args: Vec<Type>,
    pub returns: Type,
    pub fallible: bool,
    #[serde(default)]
    pub declared_effects: Option<Vec<Effect>>,
}

/// One compiled regex static (`RE_1`, `RE_2`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegexSpec {
    pub id: String,
    pub pattern: String,
    /// `true` if referenced by an arg `pattern:`, command, or runtime helper; `false` if law-only.
    pub runtime: bool,
}

fn format_f64_lit(v: f64) -> String {
    let s = v.to_string();
    if s.contains('.') || s.contains('e') || s.contains('E') {
        format!("{s}f64")
    } else {
        format!("{s}.0f64")
    }
}

mod lowered_body_serde {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct LoweredBodyRepr {
        code: String,
        ty: Type,
        checked_ops: BTreeSet<String>,
        fallible: bool,
        uses_async: bool,
        async_reason: Option<String>,
        uses_context: bool,
        regexes: Vec<(String, String)>,
        used_helpers: BTreeSet<String>,
        used_externs: BTreeSet<String>,
        unused_locals: BTreeSet<String>,
        #[serde(default)]
        inferred_effects: u16,
        #[serde(default)]
        stdlib_runtime: BTreeSet<String>,
        #[serde(default)]
        uses_sqlite_runtime: bool,
        #[serde(default)]
        used_modules: BTreeSet<(String, String)>,
        #[serde(default)]
        used_struct_methods: BTreeSet<(String, String)>,
        #[serde(default)]
        self_mutated: bool,
        #[serde(default)]
        mutated_params: BTreeSet<String>,
        #[serde(default)]
        borrow_only_params: BTreeSet<String>,
    }

    pub fn serialize<S: Serializer>(body: &LoweredBody, serializer: S) -> Result<S::Ok, S::Error> {
        let repr = LoweredBodyRepr {
            code: body.code.clone(),
            ty: body.ty.clone(),
            checked_ops: body.checked_ops.clone(),
            fallible: body.fallible,
            uses_async: body.uses_async,
            async_reason: body.async_reason.clone(),
            uses_context: body.uses_context,
            regexes: body.regexes.clone(),
            used_helpers: body.used_helpers.clone(),
            used_externs: body.used_externs.clone(),
            unused_locals: body.unused_locals.clone(),
            inferred_effects: body.inferred_effects.bits(),
            stdlib_runtime: body.stdlib_runtime.clone(),
            uses_sqlite_runtime: body.uses_sqlite_runtime,
            used_modules: body.used_modules.clone(),
            used_struct_methods: body.used_struct_methods.clone(),
            self_mutated: body.self_mutated,
            mutated_params: body.mutated_params.clone(),
            borrow_only_params: body.borrow_only_params.clone(),
        };
        repr.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<LoweredBody, D::Error> {
        let repr = LoweredBodyRepr::deserialize(deserializer)?;
        Ok(LoweredBody {
            code: repr.code,
            ty: repr.ty,
            checked_ops: repr.checked_ops,
            fallible: repr.fallible,
            uses_async: repr.uses_async,
            async_reason: repr.async_reason,
            uses_context: repr.uses_context,
            regexes: repr.regexes,
            used_helpers: repr.used_helpers,
            used_externs: repr.used_externs,
            unused_locals: repr.unused_locals,
            inferred_effects: EffectMask::from_bits_truncate(repr.inferred_effects),
            stdlib_runtime: repr.stdlib_runtime,
            uses_sqlite_runtime: repr.uses_sqlite_runtime,
            used_modules: repr.used_modules,
            used_struct_methods: repr.used_struct_methods,
            self_mutated: repr.self_mutated,
            mutated_params: repr.mutated_params,
            borrow_only_params: repr.borrow_only_params,
            inferred_calls: Vec::new(),
        })
    }
}

mod embedded_files_serde {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct EmbeddedFileRepr {
        path: String,
        as_name: String,
        content: Option<String>,
        line: usize,
        col: usize,
        end_line: usize,
        end_col: usize,
    }

    pub fn serialize<S: Serializer>(items: &[EmbeddedFileSpec], serializer: S) -> Result<S::Ok, S::Error> {
        let reprs: Vec<EmbeddedFileRepr> = items
            .iter()
            .map(|e| EmbeddedFileRepr {
                path: e.path.clone(),
                as_name: e.as_name.clone(),
                content: e.content.clone(),
                line: e.span.line,
                col: e.span.col,
                end_line: e.span.end_line,
                end_col: e.span.end_col,
            })
            .collect();
        reprs.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<EmbeddedFileSpec>, D::Error> {
        let reprs = Vec::<EmbeddedFileRepr>::deserialize(deserializer)?;
        Ok(reprs
            .into_iter()
            .map(|r| EmbeddedFileSpec {
                path: r.path,
                as_name: r.as_name,
                content: r.content,
                span: Span {
                    line: r.line,
                    col: r.col,
                    end_line: r.end_line,
                    end_col: r.end_col,
                },
            })
            .collect())
    }
}
