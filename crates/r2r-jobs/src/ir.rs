use r2r_core::reflect::{Effect, ResourceBudget};
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::ScalarType;
use serde::{Deserialize, Serialize};

pub const DEFAULT_QUEUE: &str = "default";
pub const DEFAULT_RETRIES: u32 = 3;
pub const MAX_RETRIES: u32 = 50;

/// Backing store for durable or in-memory `r2r_jobs` execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobsBackend {
    #[default]
    Memory,
    Sqlite,
    Mysql,
}

impl JobsBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            JobsBackend::Memory => "memory",
            JobsBackend::Sqlite => "sqlite",
            JobsBackend::Mysql => "mysql",
        }
    }

    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "memory" => Some(JobsBackend::Memory),
            "sqlite" => Some(JobsBackend::Sqlite),
            "mysql" => Some(JobsBackend::Mysql),
            _ => None,
        }
    }
}

/// Typed payload argument for a background job or mailer email.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobArgSpec {
    pub name: String,
    pub ty: ScalarType,
    pub line: usize,
}

/// A background job declared via `job :SendWelcome, queue: :mailers, retries: 3 do ... end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSpec {
    pub name: String,
    pub queue: String,
    pub retries: u32,
    pub args: Vec<JobArgSpec>,
    pub effects: Vec<Effect>,
    pub declared_effects: Option<Vec<Effect>>,
    pub line: usize,
}

impl JobSpec {
    pub fn contains_f64(&self) -> bool {
        self.args.iter().any(|a| a.ty == ScalarType::F64)
    }
}

/// One email template/action declared inside a `mailer` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailSpec {
    pub name: String,
    pub subject: String,
    pub args: Vec<JobArgSpec>,
    pub effects: Vec<Effect>,
    pub declared_effects: Option<Vec<Effect>>,
    pub line: usize,
}

impl MailSpec {
    pub fn contains_f64(&self) -> bool {
        self.args.iter().any(|a| a.ty == ScalarType::F64)
    }
}

/// A mailer group declared via `mailer :UserMailer, from: "..." do ... end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailerSpec {
    pub name: String,
    pub from: String,
    pub mails: Vec<MailSpec>,
    pub line: usize,
}

/// Full intermediate representation of a compiled `r2r-jobs` specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobsIr {
    pub name: String,
    pub version: String,
    pub source: String,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub backend: JobsBackend,
    pub jobs: Vec<JobSpec>,
    pub mailers: Vec<MailerSpec>,
    pub tagged_enums: Vec<TaggedEnumSpec>,
    pub newtypes: Vec<NewtypeSpec>,
    pub resource_budget: Option<ResourceBudget>,
}
