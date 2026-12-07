use crate::cron::CronSpec;
use crate::strtime::ParseTarget;
use r2r_core::Span;
use serde::{Deserialize, Serialize};

pub const WEEKDAYS: &[&str] = &["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
pub const DEFAULT_WORKDAYS: &[&str] = &["mon", "tue", "wed", "thu", "fri"];
pub const OBSERVED_POLICIES: &[&str] = &["none", "nearest_weekday", "next_monday"];
pub const DURATION_UNITS: &[&str] = &["minutes", "hours", "business_days"];
pub const DST_POLICIES: &[&str] = &["compatible", "earlier", "later", "skip_gap", "reject"];
pub const HOLIDAY_POLICIES: &[&str] = &["skip", "next_business_day", "prev_business_day"];
pub const SLA_STATUSES: &[&str] = &["on_track", "warning", "breached"];

/// Maps a lowercase weekday symbol (`"mon"`..`"sun"`) to ISO Monday=1..Sunday=7.
pub fn weekday_num(wd: &str) -> Option<i8> {
    match wd {
        "mon" => Some(1),
        "tue" => Some(2),
        "wed" => Some(3),
        "thu" => Some(4),
        "fri" => Some(5),
        "sat" => Some(6),
        "sun" => Some(7),
        _ => None,
    }
}

/// Root IR for a compiled temporal / schedule specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporalIr {
    pub name: String,
    pub version: String,
    pub default_timezone: Option<String>,
    pub source: String,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub span: Span,
    pub name_span: Span,
    pub version_span: Option<Span>,
    pub default_timezone_span: Option<Span>,
    pub timezones: Vec<TimezoneDecl>,
    pub formats: Vec<FormatDecl>,
    pub calendars: Vec<CalendarDecl>,
    pub slas: Vec<SlaDecl>,
    pub schedules: Vec<ScheduleDecl>,
    pub laws: Vec<LawDecl>,
    pub duplicates: Vec<DuplicateDecl>,
}

impl TemporalIr {
    pub fn find_timezone(&self, name: &str) -> Option<&TimezoneDecl> {
        self.timezones.iter().find(|t| t.name == name)
    }

    pub fn find_format(&self, name: &str) -> Option<&FormatDecl> {
        self.formats.iter().find(|f| f.name == name)
    }

    pub fn find_calendar(&self, name: &str) -> Option<&CalendarDecl> {
        self.calendars.iter().find(|c| c.name == name)
    }

    pub fn find_sla(&self, name: &str) -> Option<&SlaDecl> {
        self.slas.iter().find(|s| s.name == name)
    }

    pub fn find_schedule(&self, name: &str) -> Option<&ScheduleDecl> {
        self.schedules.iter().find(|s| s.name == name)
    }

    pub fn dst_laws(&self) -> Vec<&LawDecl> {
        self.laws
            .iter()
            .filter(|l| matches!(l.kind, LawKind::DstLaw { .. }))
            .collect()
    }

    pub fn unit_laws(&self) -> Vec<&LawDecl> {
        self.laws
            .iter()
            .filter(|l| matches!(l.kind, LawKind::Unit { .. }))
            .collect()
    }
}

/// A named IANA timezone alias: `timezone :ny, "America/New_York"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimezoneDecl {
    pub name: String,
    pub iana: String,
    pub span: Span,
    pub name_span: Span,
    pub iana_span: Span,
    pub line: usize,
}

/// A named `jiff::fmt::strtime` format: `format :iso_day, "%Y-%m-%d"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatDecl {
    pub name: String,
    pub pattern: String,
    pub parse_targets: Vec<ParseTarget>,
    pub span: Span,
    pub name_span: Span,
    pub pattern_span: Span,
    pub line: usize,
}

/// Either an alias symbol (`:ny`) or a direct IANA string (`"America/New_York"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZoneRef {
    Alias(String),
    Iana(String),
}

/// One daily business-hour interval (half-open `[start_min, end_min)`, minutes since midnight).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HourWindow {
    pub start_min: Option<i32>,
    pub end_min: Option<i32>,
    pub start_str: String,
    pub end_str: String,
    pub span: Span,
}

/// Kind of holiday rule inside a `calendar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HolidayKind {
    Exact {
        date: String,
    },
    Fixed {
        month: i64,
        day: i64,
        observed: String,
    },
    NthWeekday {
        month: i64,
        weekday: String,
        nth: i64,
        observed: String,
    },
}

/// A holiday declaration inside a `calendar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolidayRule {
    pub kind: HolidayKind,
    pub name: Option<String>,
    pub span: Span,
}

/// A business calendar declaration: `calendar :us_business do ... end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarDecl {
    pub name: String,
    pub zone: Option<ZoneRef>,
    pub zone_span: Option<Span>,
    pub resolved_zone: Option<String>,
    pub workdays: Vec<String>,
    pub workdays_span: Option<Span>,
    pub hours: Vec<HourWindow>,
    pub holidays: Vec<HolidayRule>,
    pub span: Span,
    pub name_span: Span,
    pub line: usize,
}

/// A positive duration specification used in SLAs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurationSpec {
    pub amount: i64,
    pub unit: String,
    pub span: Span,
}

/// A service-level agreement bound to a business calendar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlaDecl {
    pub name: String,
    pub calendar: Option<String>,
    pub calendar_span: Option<Span>,
    pub response: Option<DurationSpec>,
    pub resolution: Option<DurationSpec>,
    pub breach_warning: Option<i64>,
    pub breach_warning_span: Option<Span>,
    pub span: Span,
    pub name_span: Span,
    pub line: usize,
}

/// Schedule recurrence pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecurrenceKind {
    Daily {
        at_hour: Option<i8>,
        at_minute: Option<i8>,
        at_str: String,
    },
    Weekly {
        weekdays: Vec<String>,
        at_hour: Option<i8>,
        at_minute: Option<i8>,
        at_str: String,
    },
    MonthlyDay {
        day: i64,
        at_hour: Option<i8>,
        at_minute: Option<i8>,
        at_str: String,
    },
    MonthlyLastDay {
        at_hour: Option<i8>,
        at_minute: Option<i8>,
        at_str: String,
    },
    MonthlyNthWeekday {
        weekday: String,
        nth: i64,
        at_hour: Option<i8>,
        at_minute: Option<i8>,
        at_str: String,
    },
    Hourly {
        interval: i64,
    },
    Minutely {
        interval: i64,
    },
    Cron {
        expr: String,
        spec: Option<CronSpec>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecurrenceSpec {
    pub kind: RecurrenceKind,
    pub span: Span,
}

/// A recurring schedule declaration with explicit DST and holiday policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleDecl {
    pub name: String,
    pub zone: Option<ZoneRef>,
    pub zone_span: Option<Span>,
    pub resolved_zone: Option<String>,
    pub recurrence: Option<RecurrenceSpec>,
    pub extra_recurrences: Vec<RecurrenceSpec>,
    pub dst: String,
    pub dst_span: Option<Span>,
    pub business_days: Option<String>,
    pub business_days_span: Option<Span>,
    pub on_holiday: String,
    pub on_holiday_span: Option<Span>,
    pub span: Span,
    pub name_span: Span,
    pub line: usize,
}

/// Verification law kind: either a DST property law over a year range or a unit assertion law.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LawKind {
    DstLaw {
        schedule: String,
        schedule_span: Span,
        start_year: i64,
        end_year: i64,
        exclude_end: bool,
        years_span: Span,
    },
    Unit {
        assertions: Vec<LawAssertion>,
    },
}

/// A verification law declared in the spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawDecl {
    pub name: String,
    pub kind: LawKind,
    pub span: Span,
    pub name_span: Span,
    pub line: usize,
}

/// Declarative assertion kinds inside a unit `law` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LawAssertionKind {
    NextAfter {
        from: String,
        expected: Option<String>,
    },
    PrevBefore {
        from: String,
        expected: Option<String>,
    },
    Occurrences {
        from: String,
        to: String,
        limit: Option<i64>,
        expected: Vec<String>,
    },
    IsOpen {
        at: String,
        expected: bool,
    },
    IsBusinessDay {
        date: String,
        expected: bool,
    },
    IsHoliday {
        date: String,
        expected: bool,
    },
    NextOpen {
        from: String,
        expected: String,
    },
    AddBusinessDays {
        date: String,
        days: i64,
        expected: String,
    },
    AddBusinessMinutes {
        from: String,
        minutes: i64,
        expected: String,
    },
    ResponseDeadline {
        opened: String,
        expected: String,
    },
    ResolutionDeadline {
        opened: String,
        expected: String,
    },
    SlaStatus {
        opened: String,
        at: String,
        expected: String,
    },
    FormatZoned {
        zoned: String,
        expected: String,
    },
    ParseZoned {
        text: String,
        ok: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawAssertion {
    pub target: String,
    pub target_span: Span,
    pub expected_span: Span,
    pub span: Span,
    pub kind: LawAssertionKind,
}

/// Duplicate declaration record collected by the reader so the analyzer reports all duplicates together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateDecl {
    pub kind: String,
    pub name: String,
    pub first_span: Span,
    pub dup_span: Span,
}
