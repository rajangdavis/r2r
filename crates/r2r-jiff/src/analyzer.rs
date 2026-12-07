use crate::cron;
use crate::iana_zones;
use crate::ir::{
    CalendarDecl, DurationSpec, HolidayKind, HolidayRule, LawAssertion, LawAssertionKind, LawDecl,
    LawKind, RecurrenceKind, RecurrenceSpec, SlaDecl, TemporalIr, ZoneRef,
    DST_POLICIES, DURATION_UNITS, HOLIDAY_POLICIES, OBSERVED_POLICIES, SLA_STATUSES, WEEKDAYS,
};
use crate::strtime;
use r2r_core::diagnostic::MAX_FIXES;
use r2r_core::suggest::nearest_n;
use r2r_core::types::{is_rust_kw, is_semver, is_snake};
use r2r_core::{CompileError, Diagnostic, Related, Severity, Span};
use std::collections::{BTreeMap, BTreeSet};

const RESERVED_MOD_NAMES: &[&str] = &["tests", "__support"];

/// Static semantic validator for `TemporalIr`.
///
/// Collects ALL diagnostics across the entire specification and returns one
/// `CompileError` if any errors were found. On success, enriches the IR
/// (`resolved_zone`, `cron_spec`, `parse_targets`, sorted calendar `hours`).
pub fn analyze(mut ir: TemporalIr) -> Result<TemporalIr, CompileError> {
    let mut analyzer = Analyzer {
        path: ir.source.clone(),
        diagnostics: Vec::new(),
        suggestions: Vec::new(),
    };

    analyzer.check_header(&ir);
    analyzer.check_duplicates(&ir);
    analyzer.check_module_namespaces(&ir);
    analyzer.check_timezones(&ir);
    analyzer.check_formats(&mut ir);
    analyzer.check_calendars(&mut ir);
    analyzer.check_slas(&ir);
    analyzer.check_schedules(&mut ir);
    analyzer.check_laws(&ir);

    if !analyzer.diagnostics.is_empty() {
        let mut unique_sug = Vec::new();
        let mut seen = BTreeSet::new();
        for s in analyzer.suggestions {
            if seen.insert(s.clone()) {
                unique_sug.push(s);
            }
        }
        return Err(
            CompileError::from_diagnostics(analyzer.diagnostics).with_suggestions(unique_sug),
        );
    }

    Ok(ir)
}

struct Analyzer {
    path: String,
    diagnostics: Vec<Diagnostic>,
    suggestions: Vec<String>,
}

impl Analyzer {
    fn add_err(
        &mut self,
        span: Span,
        code: &str,
        message: impl Into<String>,
        near: Vec<String>,
        related: Vec<Related>,
    ) {
        let mut msg = message.into();
        if !near.is_empty() {
            let joined = near
                .iter()
                .map(|n| format!("`{n}`"))
                .collect::<Vec<_>>()
                .join(" or ");
            msg.push_str(&format!("; did you mean {joined}?"));
            self.suggestions.extend(near);
        }
        self.diagnostics.push(Diagnostic {
            path: Some(self.path.clone()),
            span: Some(span),
            severity: Severity::Error,
            code: Some(code.to_string()),
            message: msg,
            fixes: Vec::new(),
            related,
        });
    }

    fn err(&mut self, span: Span, code: &str, message: impl Into<String>) {
        self.add_err(span, code, message, Vec::new(), Vec::new());
    }

    fn err_suggest<I, S>(
        &mut self,
        span: Span,
        code: &str,
        message: impl Into<String>,
        word: &str,
        candidates: I,
    ) where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let near = nearest_n(word, candidates, MAX_FIXES);
        self.add_err(span, code, message, near, Vec::new());
    }

    fn check_ident(&mut self, span: Span, name: &str, what: &str) -> bool {
        if !is_snake(name) {
            self.err(
                span,
                "E-JIFF-NAME",
                format!("{what} must be a snake_case identifier (got `{name}`)"),
            );
            return false;
        }
        if is_rust_kw(name) {
            self.err(
                span,
                "E-JIFF-NAME",
                format!("{what} `{name}` is a reserved Rust keyword"),
            );
            return false;
        }
        true
    }

    // --- Header, duplicates, namespaces ---

    fn check_header(&mut self, ir: &TemporalIr) {
        self.check_ident(ir.name_span, &ir.name, "crate name");

        if let Some(vspan) = ir.version_span {
            if !is_semver(&ir.version) {
                self.err(
                    vspan,
                    "E-JIFF-ARG",
                    format!(
                        r#"version must be a valid semver string like "0.1.0" (got `{}`)"#,
                        ir.version
                    ),
                );
            }
        }

        if let (Some(tz), Some(tz_span)) = (&ir.default_timezone, ir.default_timezone_span) {
            self.check_iana_string(tz_span, tz, "root `timezone:`");
        }
    }

    fn check_duplicates(&mut self, ir: &TemporalIr) {
        for dup in &ir.duplicates {
            let rel = vec![Related {
                path: self.path.clone(),
                line: dup.first_span.line,
                col: dup.first_span.col,
                message: format!("first {} `{}` declared here", dup.kind, dup.name),
            }];
            self.add_err(
                dup.dup_span,
                "E-JIFF-DUP",
                format!("duplicate {} `{}`", dup.kind, dup.name),
                Vec::new(),
                rel,
            );
        }
    }

    fn check_module_namespaces(&mut self, ir: &TemporalIr) {
        let mut decls: Vec<(&'static str, &str, Span)> = Vec::new();
        for c in &ir.calendars {
            decls.push(("calendar", &c.name, c.name_span));
        }
        for s in &ir.slas {
            decls.push(("SLA", &s.name, s.name_span));
        }
        for sc in &ir.schedules {
            decls.push(("schedule", &sc.name, sc.name_span));
        }
        decls.sort_by_key(|(_, _, sp)| (sp.line, sp.col));

        let mut seen: BTreeMap<&str, (&'static str, Span)> = BTreeMap::new();
        for (kind, name, span) in decls {
            if RESERVED_MOD_NAMES.contains(&name) {
                self.err(
                    span,
                    "E-JIFF-NAME",
                    format!(
                        "{kind} name `{name}` is reserved by generated Rust module `mod {name}`"
                    ),
                );
            }

            if let Some(&(first_kind, first_span)) = seen.get(name) {
                if first_kind == kind {
                    continue;
                }
                let rel = vec![Related {
                    path: self.path.clone(),
                    line: first_span.line,
                    col: first_span.col,
                    message: format!("first {first_kind} `{name}` declared here"),
                }];
                self.add_err(
                    span,
                    "E-JIFF-DUP",
                    format!(
                        "{kind} `{name}` collides with {first_kind} `{name}` (both emit `pub mod {name}`)"
                    ),
                    Vec::new(),
                    rel,
                );
            } else {
                seen.insert(name, (kind, span));
            }
        }
    }

    // --- Timezones ---

    fn check_timezones(&mut self, ir: &TemporalIr) {
        for tz in &ir.timezones {
            self.check_ident(tz.name_span, &tz.name, "timezone name");
            self.check_iana_string(tz.iana_span, &tz.iana, &format!("timezone `:{}`", tz.name));
        }
    }

    fn check_iana_string(&mut self, span: Span, iana: &str, context: &str) -> bool {
        if iana_zones::is_valid(iana) {
            return true;
        }
        let near = iana_zones::suggest(iana, MAX_FIXES);
        self.add_err(
            span,
            "E-JIFF-TZ",
            format!("unknown IANA timezone `{iana}` in {context}"),
            near,
            Vec::new(),
        );
        false
    }

    fn resolve_zone(
        &mut self,
        zone: Option<&ZoneRef>,
        default_tz: Option<&str>,
        tz_map: &BTreeMap<String, String>,
        span: Span,
        context: &str,
    ) -> Option<String> {
        let Some(zref) = zone else {
            if let Some(def) = default_tz {
                if iana_zones::is_valid(def) {
                    return Some(def.to_string());
                }
                return None;
            }
            self.err(span, "E-JIFF-TZ", format!("{context} must declare a `zone`"));
            return None;
        };

        match zref {
            ZoneRef::Alias(alias) => match tz_map.get(alias) {
                Some(iana) => Some(iana.clone()),
                None => {
                    self.err_suggest(
                        span,
                        "E-JIFF-TZ",
                        format!("unknown timezone alias `:{alias}` in {context}"),
                        alias,
                        tz_map.keys().map(String::as_str),
                    );
                    None
                }
            },
            ZoneRef::Iana(iana) => {
                if self.check_iana_string(span, iana, context) {
                    Some(iana.clone())
                } else {
                    None
                }
            }
        }
    }

    // --- Formats ---

    fn check_formats(&mut self, ir: &mut TemporalIr) {
        for fmt in &mut ir.formats {
            self.check_ident(fmt.name_span, &fmt.name, "format name");
            match strtime::validate(&fmt.pattern) {
                Ok(validated) => {
                    fmt.parse_targets = validated.parse_targets;
                }
                Err(err) => {
                    self.err(
                        fmt.pattern_span,
                        "E-JIFF-FORMAT",
                        format!(
                            "invalid strtime pattern for format `:{}`: {}",
                            fmt.name, err.message
                        ),
                    );
                }
            }
        }
    }

    // --- Calendars ---

    fn check_calendars(&mut self, ir: &mut TemporalIr) {
        let tz_map: BTreeMap<String, String> = ir
            .timezones
            .iter()
            .map(|t| (t.name.clone(), t.iana.clone()))
            .collect();
        let default_tz = ir.default_timezone.clone();

        for cal in &mut ir.calendars {
            self.check_ident(cal.name_span, &cal.name, "calendar name");
            let zspan = cal.zone_span.unwrap_or(cal.span);
            cal.resolved_zone = self.resolve_zone(
                cal.zone.as_ref(),
                default_tz.as_deref(),
                &tz_map,
                zspan,
                &format!("calendar `:{}`", cal.name),
            );
            self.check_workdays(cal);
            self.check_hours(cal);
            self.check_holidays(cal);
        }
    }

    fn check_workdays(&mut self, cal: &CalendarDecl) {
        let span = cal.workdays_span.unwrap_or(cal.span);
        if cal.workdays.is_empty() {
            self.err(
                span,
                "E-JIFF-CALENDAR",
                format!("calendar `:{}` must have at least one workday", cal.name),
            );
            return;
        }
        let mut seen = BTreeSet::new();
        for wd in &cal.workdays {
            if !WEEKDAYS.contains(&wd.as_str()) {
                self.err_suggest(
                    span,
                    "E-JIFF-CALENDAR",
                    format!("unknown weekday `:{wd}` in calendar `:{}`", cal.name),
                    wd,
                    WEEKDAYS.iter().copied(),
                );
                continue;
            }
            if !seen.insert(wd.as_str()) {
                self.err(
                    span,
                    "E-JIFF-CALENDAR",
                    format!(
                        "duplicate weekday `:{wd}` in calendar `:{}` workdays",
                        cal.name
                    ),
                );
            }
        }
    }

    fn check_hours(&mut self, cal: &mut CalendarDecl) {
        let mut valid_windows = Vec::new();
        for w in &cal.hours {
            let s_ok = validate_hhmm(&w.start_str, false);
            let e_ok = validate_hhmm(&w.end_str, true);
            if !s_ok {
                self.err(
                    w.span,
                    "E-JIFF-HOURS",
                    format!(
                        "invalid start time `{}` in calendar `:{}` (expected HH:MM in 00:00..23:59)",
                        w.start_str, cal.name
                    ),
                );
            }
            if !e_ok {
                self.err(
                    w.span,
                    "E-JIFF-HOURS",
                    format!(
                        "invalid end time `{}` in calendar `:{}` (expected HH:MM in 00:01..24:00)",
                        w.end_str, cal.name
                    ),
                );
            }
            if !s_ok || !e_ok {
                continue;
            }
            let (Some(smin), Some(emin)) = (w.start_min, w.end_min) else {
                continue;
            };
            if smin >= emin {
                self.err(
                    w.span,
                    "E-JIFF-HOURS",
                    format!(
                        "inverted or empty hours window `{}..{}` in calendar `:{}` (start must be before end)",
                        w.start_str, w.end_str, cal.name
                    ),
                );
                continue;
            }
            valid_windows.push(w.clone());
        }

        valid_windows.sort_by_key(|w| (w.start_min.unwrap_or(0), w.end_min.unwrap_or(0)));
        for pair in valid_windows.windows(2) {
            let a = &pair[0];
            let b = &pair[1];
            if a.end_min.unwrap_or(0) > b.start_min.unwrap_or(0) {
                self.err(
                    b.span,
                    "E-JIFF-HOURS",
                    format!(
                        "overlapping hours windows `{}..{}` and `{}..{}` in calendar `:{}`",
                        a.start_str, a.end_str, b.start_str, b.end_str, cal.name
                    ),
                );
            }
        }
        if valid_windows.len() == cal.hours.len() {
            cal.hours = valid_windows;
        }
    }

    fn check_holidays(&mut self, cal: &CalendarDecl) {
        for h in &cal.holidays {
            match &h.kind {
                HolidayKind::Exact { date } => {
                    if !is_valid_iso_date(date) {
                        self.err(
                            h.span,
                            "E-JIFF-HOLIDAY",
                            format!(
                                "invalid holiday date `{date}` in calendar `:{}` (expected valid YYYY-MM-DD)",
                                cal.name
                            ),
                        );
                    }
                }
                HolidayKind::Fixed {
                    month,
                    day,
                    observed,
                } => {
                    if !(1..=12).contains(month) {
                        self.err(
                            h.span,
                            "E-JIFF-HOLIDAY",
                            format!(
                                "invalid month {month} in fixed holiday on calendar `:{}` (expected 1..12)",
                                cal.name
                            ),
                        );
                    } else {
                        let max_day = max_days_in_month(*month);
                        if !(1..=max_day).contains(day) {
                            self.err(
                                h.span,
                                "E-JIFF-HOLIDAY",
                                format!(
                                    "invalid day {day} for month {month} in fixed holiday on calendar `:{}` (expected 1..{max_day})",
                                    cal.name
                                ),
                            );
                        }
                    }
                    self.check_observed_policy(h, observed, &cal.name);
                }
                HolidayKind::NthWeekday {
                    month,
                    weekday,
                    nth,
                    observed,
                } => {
                    if !(1..=12).contains(month) {
                        self.err(
                            h.span,
                            "E-JIFF-HOLIDAY",
                            format!(
                                "invalid month {month} in nth_weekday holiday on calendar `:{}` (expected 1..12)",
                                cal.name
                            ),
                        );
                    }
                    if !WEEKDAYS.contains(&weekday.as_str()) {
                        self.err_suggest(
                            h.span,
                            "E-JIFF-HOLIDAY",
                            format!(
                                "unknown weekday `:{weekday}` in holiday on calendar `:{}`",
                                cal.name
                            ),
                            weekday,
                            WEEKDAYS.iter().copied(),
                        );
                    }
                    if !((1..=5).contains(nth) || *nth == -1) {
                        self.err(
                            h.span,
                            "E-JIFF-HOLIDAY",
                            format!(
                                "invalid `nth: {nth}` in holiday on calendar `:{}` (expected 1..5 or -1)",
                                cal.name
                            ),
                        );
                    }
                    self.check_observed_policy(h, observed, &cal.name);
                }
            }
        }
    }

    fn check_observed_policy(&mut self, holiday: &HolidayRule, observed: &str, cal_name: &str) {
        if !OBSERVED_POLICIES.contains(&observed) {
            self.err_suggest(
                holiday.span,
                "E-JIFF-HOLIDAY",
                format!(
                    "unknown observed policy `:{observed}` in calendar `:{cal_name}`"
                ),
                observed,
                OBSERVED_POLICIES.iter().copied(),
            );
        }
    }

    // --- SLAs ---

    fn check_slas(&mut self, ir: &TemporalIr) {
        let cal_names: Vec<&str> = ir.calendars.iter().map(|c| c.name.as_str()).collect();
        for sla in &ir.slas {
            self.check_ident(sla.name_span, &sla.name, "SLA name");
            match &sla.calendar {
                None => {
                    self.err(
                        sla.span,
                        "E-JIFF-SLA",
                        format!("SLA `:{}` must declare a `calendar`", sla.name),
                    );
                }
                Some(cname) if !cal_names.contains(&cname.as_str()) => {
                    self.err_suggest(
                        sla.calendar_span.unwrap_or(sla.span),
                        "E-JIFF-REF",
                        format!(
                            "SLA `:{}` references unknown calendar `:{cname}`",
                            sla.name
                        ),
                        cname,
                        cal_names.iter().copied(),
                    );
                }
                Some(_) => {}
            }

            if sla.response.is_none() && sla.resolution.is_none() {
                self.err(
                    sla.span,
                    "E-JIFF-SLA",
                    format!(
                        "SLA `:{}` must declare at least one of `response` or `resolution`",
                        sla.name
                    ),
                );
            }

            if let Some(ref d) = sla.response {
                self.check_duration(d, "response", sla);
            }
            if let Some(ref d) = sla.resolution {
                self.check_duration(d, "resolution", sla);
            }
            if let Some(pct) = sla.breach_warning {
                if !(1..=99).contains(&pct) {
                    self.err(
                        sla.breach_warning_span.unwrap_or(sla.span),
                        "E-JIFF-SLA",
                        format!(
                            "SLA `:{}` `breach_warning` must be in 1..99 (got {pct})",
                            sla.name
                        ),
                    );
                }
            }
        }
    }

    fn check_duration(&mut self, dur: &DurationSpec, label: &str, sla: &SlaDecl) {
        if dur.amount <= 0 {
            self.err(
                dur.span,
                "E-JIFF-SLA",
                format!(
                    "SLA `:{}` {label} amount must be > 0 (got {})",
                    sla.name, dur.amount
                ),
            );
        }
        if !DURATION_UNITS.contains(&dur.unit.as_str()) {
            self.err_suggest(
                dur.span,
                "E-JIFF-SLA",
                format!(
                    "unknown {label} duration unit `:{}` in SLA `:{}`",
                    dur.unit, sla.name
                ),
                &dur.unit,
                DURATION_UNITS.iter().copied(),
            );
        }
    }

    // --- Schedules ---

    fn check_schedules(&mut self, ir: &mut TemporalIr) {
        let tz_map: BTreeMap<String, String> = ir
            .timezones
            .iter()
            .map(|t| (t.name.clone(), t.iana.clone()))
            .collect();
        let cal_names: Vec<String> = ir.calendars.iter().map(|c| c.name.clone()).collect();
        let default_tz = ir.default_timezone.clone();

        for sched in &mut ir.schedules {
            self.check_ident(sched.name_span, &sched.name, "schedule name");
            let zspan = sched.zone_span.unwrap_or(sched.span);
            sched.resolved_zone = self.resolve_zone(
                sched.zone.as_ref(),
                default_tz.as_deref(),
                &tz_map,
                zspan,
                &format!("schedule `:{}`", sched.name),
            );

            if let Some(ref mut rec) = sched.recurrence {
                let sname = sched.name.clone();
                self.check_recurrence(&sname, rec);
                for extra in &sched.extra_recurrences {
                    self.err(
                        extra.span,
                        "E-JIFF-SCHEDULE",
                        format!("schedule `:{sname}` already declared a recurrence"),
                    );
                }
            } else {
                self.err(
                    sched.span,
                    "E-JIFF-SCHEDULE",
                    format!(
                        "schedule `:{}` must declare a recurrence (`every` or `cron`)",
                        sched.name
                    ),
                );
            }

            if !DST_POLICIES.contains(&sched.dst.as_str()) {
                self.err_suggest(
                    sched.dst_span.unwrap_or(sched.span),
                    "E-JIFF-SCHEDULE",
                    format!(
                        "unknown DST policy `:{}` in schedule `:{}`",
                        sched.dst, sched.name
                    ),
                    &sched.dst,
                    DST_POLICIES.iter().copied(),
                );
            }

            if let Some(ref cal) = sched.business_days {
                if !cal_names.iter().any(|c| c == cal) {
                    self.err_suggest(
                        sched.business_days_span.unwrap_or(sched.span),
                        "E-JIFF-REF",
                        format!(
                            "schedule `:{}` references unknown calendar `:{cal}`",
                            sched.name
                        ),
                        cal,
                        cal_names.iter().map(String::as_str),
                    );
                }
            }

            if !HOLIDAY_POLICIES.contains(&sched.on_holiday.as_str()) {
                self.err_suggest(
                    sched.on_holiday_span.unwrap_or(sched.span),
                    "E-JIFF-SCHEDULE",
                    format!(
                        "unknown `on_holiday` policy `:{}` in schedule `:{}`",
                        sched.on_holiday, sched.name
                    ),
                    &sched.on_holiday,
                    HOLIDAY_POLICIES.iter().copied(),
                );
            }
        }
    }

    fn check_recurrence(&mut self, sched_name: &str, rec: &mut RecurrenceSpec) {
        let span = rec.span;
        match &mut rec.kind {
            RecurrenceKind::Daily { at_str, .. } => {
                self.check_at_time(span, at_str, sched_name);
            }
            RecurrenceKind::Weekly {
                weekdays, at_str, ..
            } => {
                self.check_at_time(span, at_str, sched_name);
                if weekdays.is_empty() {
                    self.err(
                        span,
                        "E-JIFF-SCHEDULE",
                        format!(
                            "weekly schedule `:{sched_name}` must list at least one weekday in `on:`"
                        ),
                    );
                } else {
                    for wd in weekdays.iter() {
                        if !WEEKDAYS.contains(&wd.as_str()) {
                            self.err_suggest(
                                span,
                                "E-JIFF-SCHEDULE",
                                format!("unknown weekday `:{wd}` in schedule `:{sched_name}`"),
                                wd,
                                WEEKDAYS.iter().copied(),
                            );
                        }
                    }
                }
            }
            RecurrenceKind::MonthlyDay { day, at_str, .. } => {
                self.check_at_time(span, at_str, sched_name);
                if !(1..=31).contains(day) {
                    self.err(
                        span,
                        "E-JIFF-SCHEDULE",
                        format!(
                            "monthly schedule `:{sched_name}` `on_day:` must be in 1..31 (got {day})"
                        ),
                    );
                }
            }
            RecurrenceKind::MonthlyLastDay { at_str, .. } => {
                self.check_at_time(span, at_str, sched_name);
            }
            RecurrenceKind::MonthlyNthWeekday {
                weekday,
                nth,
                at_str,
                ..
            } => {
                self.check_at_time(span, at_str, sched_name);
                if !WEEKDAYS.contains(&weekday.as_str()) {
                    self.err_suggest(
                        span,
                        "E-JIFF-SCHEDULE",
                        format!("unknown weekday `:{weekday}` in schedule `:{sched_name}`"),
                        weekday,
                        WEEKDAYS.iter().copied(),
                    );
                }
                if !((1..=5).contains(nth) || *nth == -1) {
                    self.err(
                        span,
                        "E-JIFF-SCHEDULE",
                        format!(
                            "monthly schedule `:{sched_name}` `nth_weekday` rank must be 1..5 or -1 (got {nth})"
                        ),
                    );
                }
            }
            RecurrenceKind::Hourly { interval } | RecurrenceKind::Minutely { interval } => {
                if *interval <= 0 {
                    self.err(
                        span,
                        "E-JIFF-SCHEDULE",
                        format!(
                            "schedule `:{sched_name}` interval must be > 0 (got {interval})"
                        ),
                    );
                }
            }
            RecurrenceKind::Cron { expr, spec } => match cron::parse(expr) {
                Ok(parsed) => {
                    *spec = Some(parsed);
                }
                Err(msg) => {
                    self.err(
                        span,
                        "E-JIFF-CRON",
                        format!("invalid cron expression in schedule `:{sched_name}`: {msg}"),
                    );
                }
            },
        }
    }

    fn check_at_time(&mut self, span: Span, at_str: &str, sched_name: &str) {
        if !validate_hhmm(at_str, false) {
            self.err(
                span,
                "E-JIFF-SCHEDULE",
                format!(
                    "invalid `at:` time `{at_str}` in schedule `:{sched_name}` (expected HH:MM in 00:00..23:59)"
                ),
            );
        }
    }

    // --- Laws ---

    fn check_laws(&mut self, ir: &TemporalIr) {
        for law in &ir.laws {
            match &law.kind {
                LawKind::DstLaw {
                    schedule,
                    schedule_span,
                    start_year,
                    end_year,
                    exclude_end,
                    years_span,
                } => {
                    let sched_names: Vec<&str> =
                        ir.schedules.iter().map(|s| s.name.as_str()).collect();
                    if !sched_names.contains(&schedule.as_str()) {
                        self.err_suggest(
                            *schedule_span,
                            "E-JIFF-LAW",
                            format!("`dst_law` references unknown schedule `:{schedule}`"),
                            schedule,
                            sched_names.iter().copied(),
                        );
                    }
                    let last_inclusive = if *exclude_end {
                        end_year - 1
                    } else {
                        *end_year
                    };
                    let sep = if *exclude_end { "..." } else { ".." };
                    if *start_year > last_inclusive {
                        self.err(
                            *years_span,
                            "E-JIFF-LAW",
                            format!(
                                "`dst_law` `years:` range `{start_year}{sep}{end_year}` is empty"
                            ),
                        );
                    } else if *start_year < 1970 || last_inclusive > 2100 {
                        self.err(
                            *years_span,
                            "E-JIFF-LAW",
                            format!(
                                "`dst_law` `years:` range `{start_year}{sep}{end_year}` must lie within 1970..2100"
                            ),
                        );
                    }
                }
                LawKind::Unit { assertions } => {
                    if assertions.is_empty() {
                        self.err(
                            law.span,
                            "E-JIFF-LAW",
                            format!("law `{}` must contain at least one assertion", law.name),
                        );
                        continue;
                    }
                    for a in assertions {
                        self.check_assertion(ir, law, a);
                    }
                }
            }
        }
    }

    fn check_assertion(&mut self, ir: &TemporalIr, law: &LawDecl, a: &LawAssertion) {
        match &a.kind {
            LawAssertionKind::NextAfter { .. }
            | LawAssertionKind::PrevBefore { .. }
            | LawAssertionKind::Occurrences { .. } => {
                let sched_names: Vec<&str> = ir.schedules.iter().map(|s| s.name.as_str()).collect();
                if !sched_names.contains(&a.target.as_str()) {
                    self.err_suggest(
                        a.target_span,
                        "E-JIFF-REF",
                        format!(
                            "law `{}` references unknown schedule `:{}`",
                            law.name, a.target
                        ),
                        &a.target,
                        sched_names.iter().copied(),
                    );
                }
                if let LawAssertionKind::Occurrences {
                    limit: Some(lim), ..
                } = &a.kind
                {
                    if *lim <= 0 {
                        self.err(
                            a.span,
                            "E-JIFF-LAW",
                            format!("law `{}` `limit:` must be > 0 (got {lim})", law.name),
                        );
                    }
                }
            }
            LawAssertionKind::IsOpen { .. }
            | LawAssertionKind::IsBusinessDay { .. }
            | LawAssertionKind::IsHoliday { .. }
            | LawAssertionKind::NextOpen { .. }
            | LawAssertionKind::AddBusinessDays { .. }
            | LawAssertionKind::AddBusinessMinutes { .. } => {
                let cal_names: Vec<&str> = ir.calendars.iter().map(|c| c.name.as_str()).collect();
                if !cal_names.contains(&a.target.as_str()) {
                    self.err_suggest(
                        a.target_span,
                        "E-JIFF-REF",
                        format!(
                            "law `{}` references unknown calendar `:{}`",
                            law.name, a.target
                        ),
                        &a.target,
                        cal_names.iter().copied(),
                    );
                }
                match &a.kind {
                    LawAssertionKind::IsBusinessDay { date, .. }
                    | LawAssertionKind::IsHoliday { date, .. } => {
                        if !is_valid_iso_date(date) {
                            self.err(
                                a.span,
                                "E-JIFF-LAW",
                                format!("law `{}` has invalid ISO date `{date}`", law.name),
                            );
                        }
                    }
                    LawAssertionKind::AddBusinessDays { date, expected, .. } => {
                        if !is_valid_iso_date(date) {
                            self.err(
                                a.span,
                                "E-JIFF-LAW",
                                format!("law `{}` has invalid ISO date `{date}`", law.name),
                            );
                        }
                        if !is_valid_iso_date(expected) {
                            self.err(
                                a.expected_span,
                                "E-JIFF-LAW",
                                format!(
                                    "law `{}` has invalid expected ISO date `{expected}`",
                                    law.name
                                ),
                            );
                        }
                    }
                    _ => {}
                }
            }
            LawAssertionKind::ResponseDeadline { .. }
            | LawAssertionKind::ResolutionDeadline { .. }
            | LawAssertionKind::SlaStatus { .. } => {
                let sla_names: Vec<&str> = ir.slas.iter().map(|s| s.name.as_str()).collect();
                match ir.find_sla(&a.target) {
                    None => {
                        self.err_suggest(
                            a.target_span,
                            "E-JIFF-REF",
                            format!("law `{}` references unknown SLA `:{}`", law.name, a.target),
                            &a.target,
                            sla_names.iter().copied(),
                        );
                    }
                    Some(sla) => {
                        if matches!(a.kind, LawAssertionKind::ResponseDeadline { .. })
                            && sla.response.is_none()
                        {
                            self.err(
                                a.span,
                                "E-JIFF-LAW",
                                format!(
                                    "law `{}` asserts response deadline on SLA `:{}` which declares no `response`",
                                    law.name, a.target
                                ),
                            );
                        } else if matches!(a.kind, LawAssertionKind::ResolutionDeadline { .. })
                            && sla.resolution.is_none()
                        {
                            self.err(
                                a.span,
                                "E-JIFF-LAW",
                                format!(
                                    "law `{}` asserts resolution deadline on SLA `:{}` which declares no `resolution`",
                                    law.name, a.target
                                ),
                            );
                        }
                    }
                }
                if let LawAssertionKind::SlaStatus { expected, .. } = &a.kind {
                    if !SLA_STATUSES.contains(&expected.as_str()) {
                        self.err_suggest(
                            a.expected_span,
                            "E-JIFF-LAW",
                            format!("unknown SLA status `:{expected}` in law `{}`", law.name),
                            expected,
                            SLA_STATUSES.iter().copied(),
                        );
                    }
                }
            }
            LawAssertionKind::FormatZoned { .. } | LawAssertionKind::ParseZoned { .. } => {
                let fmt_names: Vec<&str> = ir.formats.iter().map(|f| f.name.as_str()).collect();
                if !fmt_names.contains(&a.target.as_str()) {
                    self.err_suggest(
                        a.target_span,
                        "E-JIFF-REF",
                        format!(
                            "law `{}` references unknown format `:{}`",
                            law.name, a.target
                        ),
                        &a.target,
                        fmt_names.iter().copied(),
                    );
                }
            }
        }
    }
}

fn max_days_in_month(month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 29,
        _ => 0,
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Validates a Gregorian `YYYY-MM-DD` date string including leap-year rules.
pub fn is_valid_iso_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let Ok(year) = s[0..4].parse::<i32>() else {
        return false;
    };
    let Ok(month) = s[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = s[8..10].parse::<u32>() else {
        return false;
    };
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let max_d = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day <= max_d
}

fn validate_hhmm(s: &str, allow_24: bool) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 5 || bytes[2] != b':' {
        return false;
    }
    if !bytes[0].is_ascii_digit()
        || !bytes[1].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
        || !bytes[4].is_ascii_digit()
    {
        return false;
    }
    let h = (bytes[0] - b'0') * 10 + (bytes[1] - b'0');
    let m = (bytes[3] - b'0') * 10 + (bytes[4] - b'0');
    if allow_24 && h == 24 && m == 0 {
        return true;
    }
    h <= 23 && m <= 59
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_iso_dates_with_leap_years() {
        assert!(is_valid_iso_date("2024-02-29"));
        assert!(!is_valid_iso_date("2025-02-29"));
        assert!(!is_valid_iso_date("2026-02-30"));
        assert!(is_valid_iso_date("2000-02-29"));
        assert!(!is_valid_iso_date("1900-02-29"));
        assert!(!is_valid_iso_date("2026-13-01"));
    }
}
