use crate::model::{ModelQuerySpec, ModelSpec, SerializerSpec};
use crate::model_ext::{ConcernSpec, ExprSpec};
use crate::schema::{MigrationFileSpec, SchemaSpec};
use r2r_core::reflect::{Effect, ResourceBudget};
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::ScalarType;
use serde::{Deserialize, Serialize};

/// Supported SQL database adapters for `r2r-sql`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqlAdapter {
    Sqlite,
    Mysql,
    Postgres,
}

impl SqlAdapter {
    pub fn as_str(self) -> &'static str {
        match self {
            SqlAdapter::Sqlite => "sqlite",
            SqlAdapter::Mysql => "mysql",
            SqlAdapter::Postgres => "postgres",
        }
    }

    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "sqlite" => Some(SqlAdapter::Sqlite),
            "mysql" => Some(SqlAdapter::Mysql),
            "postgres" => Some(SqlAdapter::Postgres),
            _ => None,
        }
    }
}

/// Database connection specification declared via `database :sqlite, ...`, `database :mysql, ...`, or `database :postgres, ...`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseSpec {
    pub adapter: SqlAdapter,
    pub path: Option<String>,
    pub url: Option<String>,
    pub env: Option<String>,
    pub pool: Option<u32>,
    #[serde(default)]
    pub existing_db: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reading_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reading_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reading_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reading_pool: Option<u32>,
    pub line: usize,
}

impl DatabaseSpec {
    /// Return `true` when any read-replica connection override is configured.
    pub fn has_reading_replica(&self) -> bool {
        self.reading_path.is_some() || self.reading_url.is_some() || self.reading_env.is_some()
    }
}

/// One typed column field inside a `record` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordFieldSpec {
    pub name: String,
    pub ty: ScalarType,
    pub optional: bool,
    pub line: usize,
}

impl RecordFieldSpec {
    pub fn rust_type(&self) -> String {
        if self.optional {
            format!("Option<{}>", self.ty.as_rust())
        } else {
            self.ty.as_rust().to_string()
        }
    }

    pub fn dsl_type(&self) -> String {
        if self.optional {
            format!("{}?", self.ty.as_dsl())
        } else {
            self.ty.as_dsl().to_string()
        }
    }
}

/// One hydrated list field on a `record`, populated by a sub-query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordHydrationSpec {
    pub name: String,
    pub item_record: String,
    pub from_query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only_if: Option<String>,
    pub line: usize,
}

/// One computed instance method declared via `def ...` inside a `record`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordMethodSpec {
    pub name: String,
    pub params: Vec<String>,
    pub body_source: String,
    pub line: usize,
}

/// A typed SQL row record declared via `record :Note do ... end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordSpec {
    pub name: String,
    pub fields: Vec<RecordFieldSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hydrated_fields: Vec<RecordHydrationSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<RecordMethodSpec>,
    pub line: usize,
}

impl RecordSpec {
    pub fn contains_f64(&self) -> bool {
        self.fields.iter().any(|f| f.ty == ScalarType::F64)
    }

    /// Return `true` if this record or any transitively hydrated child record contains an `f64`.
    pub fn contains_f64_in(&self, records: &[RecordSpec]) -> bool {
        let mut visited = std::collections::BTreeSet::new();
        self.contains_f64_rec(records, &mut visited)
    }

    fn contains_f64_rec<'a>(
        &'a self,
        records: &'a [RecordSpec],
        visited: &mut std::collections::BTreeSet<&'a str>,
    ) -> bool {
        if !visited.insert(self.name.as_str()) {
            return false;
        }
        if self.contains_f64() {
            return true;
        }
        for h in &self.hydrated_fields {
            if let Some(child) = records.iter().find(|r| r.name == h.item_record) {
                if child.contains_f64_rec(records, visited) {
                    return true;
                }
            }
        }
        false
    }
}

/// Return shape of a `query` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueryReturn {
    Scalar(ScalarType),
    OptionalScalar(ScalarType),
    Record(String),
    OptionalRecord(String),
    ListRecord(String),
}

impl QueryReturn {
    pub fn rust_type(&self) -> String {
        match self {
            QueryReturn::Scalar(s) => s.as_rust().to_string(),
            QueryReturn::OptionalScalar(s) => format!("Option<{}>", s.as_rust()),
            QueryReturn::Record(r) => r.clone(),
            QueryReturn::OptionalRecord(r) => format!("Option<{r}>"),
            QueryReturn::ListRecord(r) => format!("Vec<{r}>"),
        }
    }

    pub fn dsl_type(&self) -> String {
        match self {
            QueryReturn::Scalar(s) => s.as_dsl().to_string(),
            QueryReturn::OptionalScalar(s) => format!("{}?", s.as_dsl()),
            QueryReturn::Record(r) => r.clone(),
            QueryReturn::OptionalRecord(r) => format!("{r}?"),
            QueryReturn::ListRecord(r) => format!("list({r})"),
        }
    }

    pub fn referenced_record(&self) -> Option<&str> {
        match self {
            QueryReturn::Scalar(_) | QueryReturn::OptionalScalar(_) => None,
            QueryReturn::Record(r)
            | QueryReturn::OptionalRecord(r)
            | QueryReturn::ListRecord(r) => Some(r.as_str()),
        }
    }
}

/// Named scalar parameter bound to a SQL `:placeholder`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryArgSpec {
    pub name: String,
    pub ty: ScalarType,
}

/// A typed SQL query declared via `query :name, args: {...}, returns: ..., sql: ...`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuerySpec {
    pub name: String,
    pub args: Vec<QueryArgSpec>,
    pub returns: QueryReturn,
    pub sql: String,
    pub placeholders: Vec<String>,
    pub effects: Vec<Effect>,
    pub declared_effects: Option<Vec<Effect>>,
    pub line: usize,
}

impl QuerySpec {
    pub fn contains_f64(&self) -> bool {
        self.args.iter().any(|a| a.ty == ScalarType::F64)
    }
}

/// A typed SQL statement declared via `execute :name, args: {...}, sql: ...`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteSpec {
    pub name: String,
    pub args: Vec<QueryArgSpec>,
    pub sql: String,
    pub placeholders: Vec<String>,
    pub effects: Vec<Effect>,
    pub declared_effects: Option<Vec<Effect>>,
    pub line: usize,
}

impl ExecuteSpec {
    pub fn contains_f64(&self) -> bool {
        self.args.iter().any(|a| a.ty == ScalarType::F64)
    }
}

/// Full intermediate representation of a compiled `r2r-sql` specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlIr {
    pub name: String,
    pub version: String,
    pub source: String,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub database: Option<DatabaseSpec>,
    pub migrations: Option<String>,
    pub schema_path: Option<String>,
    pub schema: Option<SchemaSpec>,
    pub migration_files: Vec<MigrationFileSpec>,
    pub records: Vec<RecordSpec>,
    pub models: Vec<ModelSpec>,
    pub serializers: Vec<SerializerSpec>,
    pub model_queries: Vec<ModelQuerySpec>,
    pub queries: Vec<QuerySpec>,
    pub executes: Vec<ExecuteSpec>,
    pub tagged_enums: Vec<TaggedEnumSpec>,
    pub newtypes: Vec<NewtypeSpec>,
    pub resource_budget: Option<ResourceBudget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub concerns: Vec<ConcernSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exprs: Vec<ExprSpec>,
}

impl SqlIr {
    /// Construct an empty `SqlIr` with all optional fields defaulted.
    pub fn empty(name: String, version: String, source: String) -> Self {
        Self {
            name,
            version,
            source,
            pure_dsl: false,
            fips_strict: false,
            pqc_strict: false,
            database: None,
            migrations: None,
            schema_path: None,
            schema: None,
            migration_files: Vec::new(),
            records: Vec::new(),
            models: Vec::new(),
            serializers: Vec::new(),
            model_queries: Vec::new(),
            queries: Vec::new(),
            executes: Vec::new(),
            tagged_enums: Vec::new(),
            newtypes: Vec::new(),
            resource_budget: None,
            concerns: Vec::new(),
            exprs: Vec::new(),
        }
    }
}
