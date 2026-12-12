use r2r_core::reflect::{Effect, ResourceBudget};
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::ScalarType;
use serde::{Deserialize, Serialize};

pub const DEFAULT_QUEUE: &str = "default";
pub const DEFAULT_RETRIES: u32 = 3;
pub const MAX_RETRIES: u32 = 50;
pub const DEFAULT_BACKOFF_SECS: u64 = 5;
pub const MIN_BACKOFF_SECS: u64 = 1;
pub const MAX_BACKOFF_SECS: u64 = 86_400;

fn default_backoff_secs() -> u64 {
    DEFAULT_BACKOFF_SECS
}

/// Backing store for durable or in-memory `r2r_jobs` execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobsBackend {
    #[default]
    Memory,
    Sqlite,
    Mysql,
    Postgres,
}

impl JobsBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            JobsBackend::Memory => "memory",
            JobsBackend::Sqlite => "sqlite",
            JobsBackend::Mysql => "mysql",
            JobsBackend::Postgres => "postgres",
        }
    }

    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "memory" => Some(JobsBackend::Memory),
            "sqlite" => Some(JobsBackend::Sqlite),
            "mysql" => Some(JobsBackend::Mysql),
            "postgres" => Some(JobsBackend::Postgres),
            _ => None,
        }
    }
}

/// Outbound mail delivery transport selected via `set :mail_transport, :dev | :smtp | :lettre`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MailTransport {
    #[default]
    Dev,
    Smtp,
    Lettre,
}

impl MailTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            MailTransport::Dev => "dev",
            MailTransport::Smtp => "smtp",
            MailTransport::Lettre => "lettre",
        }
    }

    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "dev" => Some(MailTransport::Dev),
            "smtp" => Some(MailTransport::Smtp),
            "lettre" => Some(MailTransport::Lettre),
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
    #[serde(default = "default_backoff_secs")]
    pub backoff_secs: u64,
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

/// A recurring UTC 5-field cron schedule declared via
/// `cron :NightlyCleanup, schedule: "0 3 * * *", job: :CleanupJob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronSpec {
    pub name: String,
    pub schedule: String,
    pub job: String,
    pub payload_json: String,
    pub line: usize,
}

/// One email template/action declared inside a `mailer` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailSpec {
    pub name: String,
    pub subject: String,
    #[serde(default)]
    pub body: String,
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
    #[serde(default)]
    pub mail_transport: MailTransport,
    pub jobs: Vec<JobSpec>,
    #[serde(default)]
    pub crons: Vec<CronSpec>,
    pub mailers: Vec<MailerSpec>,
    pub tagged_enums: Vec<TaggedEnumSpec>,
    pub newtypes: Vec<NewtypeSpec>,
    pub resource_budget: Option<ResourceBudget>,
}

impl JobsIr {
    /// Construct a default `JobsIr` for unit `name` sourced from `source`.
    pub fn new(name: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: "0.1.0".to_string(),
            source: source.into(),
            pure_dsl: false,
            fips_strict: false,
            pqc_strict: false,
            backend: JobsBackend::Memory,
            mail_transport: MailTransport::Dev,
            jobs: Vec::new(),
            crons: Vec::new(),
            mailers: Vec::new(),
            tagged_enums: Vec::new(),
            newtypes: Vec::new(),
            resource_budget: None,
        }
    }
}
