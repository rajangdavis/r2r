use crate::ir::{
    CalendarDecl, DuplicateDecl, DurationSpec, FormatDecl, HolidayKind, HolidayRule, HourWindow,
    LawAssertion, LawAssertionKind, LawDecl, LawKind, RecurrenceKind, RecurrenceSpec,
    ScheduleDecl, SlaDecl, TemporalIr, TimezoneDecl, ZoneRef, DEFAULT_WORKDAYS,
};
use r2r_core::prism_util::{
    as_bool, as_i64, as_string, as_symbol, as_symbol_or_string, block_children, loc_byte_range,
    node_span, parse_source, DslCall,
};
use r2r_core::{CompileError, Diagnostic, LineIndex, Span};
use std::collections::{BTreeMap, BTreeSet};

const TOP_DECLS: &[&str] = &[
    "set",
    "timezone",
    "zone",
    "format",
    "calendar",
    "sla",
    "schedule",
    "dst_law",
    "law",
];
const CALENDAR_DECLS: &[&str] = &["zone", "workdays", "hours", "holiday"];
const SLA_DECLS: &[&str] = &["calendar", "response", "resolution", "breach_warning"];
const SCHEDULE_DECLS: &[&str] = &["zone", "every", "cron", "dst", "business_days", "on_holiday"];
const EVERY_CADENCES: &[&str] = &["day", "week", "month", "hours", "minutes"];
const LAW_ASSERTS: &[&str] = &[
    "assert_next_after",
    "assert_prev_before",
    "assert_occurrences",
    "assert_open",
    "assert_business_day",
    "assert_holiday",
    "assert_next_open",
    "assert_add_business_days",
    "assert_add_business_minutes",
    "assert_response_deadline",
    "assert_resolution_deadline",
    "assert_sla_status",
    "assert_format",
    "assert_parse",
];

/// Parse a temporal/schedule `.rbst` file using Prism without evaluating Ruby.
pub fn read(path: &str, source: &str) -> Result<TemporalIr, CompileError> {
    let (result, index) = parse_source(path, source)?;
    let reader = Reader {
        path,
        source,
        index: &index,
    };
    reader.read_program(&result)
}

struct Reader<'a> {
    path: &'a str,
    source: &'a str,
    index: &'a LineIndex,
}

impl<'a> Reader<'a> {
    fn span(&self, loc: &ruby_prism::Location<'_>) -> Span {
        node_span(self.index, self.source, loc)
    }

    fn bad_loc(
        &self,
        loc: &ruby_prism::Location<'_>,
        code: &str,
        message: impl Into<String>,
    ) -> CompileError {
        CompileError::from_diagnostic(Diagnostic::at(self.path, self.span(loc), code, message))
    }

    fn bad_suggest<I, S>(
        &self,
        loc: &ruby_prism::Location<'_>,
        code: &str,
        message: impl Into<String>,
        word: &str,
        candidates: I,
    ) -> CompileError
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (start, end) = loc_byte_range(self.source, loc);
        Diagnostic::bad(
            self.path,
            self.source,
            start,
            end,
            code,
            message,
            Some(word),
            candidates,
        )
    }

    fn read_program(
        &self,
        result: &'a ruby_prism::ParseResult<'a>,
    ) -> Result<TemporalIr, CompileError> {
        let Some(program) = result.node().as_program_node() else {
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                self.path,
                self.index.whole_line_span(self.source, 1),
                "E-JIFF-ROOT",
                r#"a jiff_dsl file must be one `temporal "name" do ... end` or `schedule "name" do ... end` block"#,
            )));
        };

        let stmts: Vec<ruby_prism::Node<'a>> = program.statements().body().iter().collect();
        if stmts.len() != 1 {
            let loc = stmts
                .get(1)
                .map(|n| n.location())
                .unwrap_or_else(|| program.location());
            return Err(self.bad_loc(
                &loc,
                "E-JIFF-ROOT",
                r#"a jiff_dsl file must be one `temporal "name" do ... end` or `schedule "name" do ... end` block"#,
            ));
        }

        let Some(call_node) = stmts[0].as_call_node() else {
            return Err(self.bad_loc(
                &stmts[0].location(),
                "E-JIFF-ROOT",
                r#"a jiff_dsl file must be one `temporal "name" do ... end` or `schedule "name" do ... end` block"#,
            ));
        };

        let root_call = DslCall::from_call(&call_node, self.index, self.path, self.source)?;
        if !matches!(root_call.name.as_str(), "temporal" | "schedule")
            || root_call.block.is_none()
        {
            return Err(self.bad_loc(
                &root_call.loc,
                "E-JIFF-ROOT",
                r#"a jiff_dsl file must be one `temporal "name" do ... end` or `schedule "name" do ... end` block"#,
            ));
        }

        self.read_spec(&root_call)
    }

    fn read_spec(&self, call: &DslCall<'a>) -> Result<TemporalIr, CompileError> {
        self.only_keys(call, &["version", "timezone"])?;
        if call.pos.len() != 1 {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-ROOT",
                format!(
                    r#"`{}` takes one crate name: `{} "my_sched" do ... end`"#,
                    call.name, call.name
                ),
            ));
        }

        let name = self.str_lit(&call.pos[0], "the crate name")?;
        let name_span = self.span(&call.pos[0].location());

        let (version, version_span) = match call.kw_entry("version") {
            Some((_, vnode)) => (
                self.str_lit(vnode, "version")?,
                Some(self.span(&vnode.location())),
            ),
            None => ("0.1.0".to_string(), None),
        };

        let (default_timezone, default_timezone_span) = match call.kw_entry("timezone") {
            Some((_, tznode)) => (
                Some(self.str_lit(tznode, "timezone")?),
                Some(self.span(&tznode.location())),
            ),
            None => (None, None),
        };

        let mut ir = TemporalIr {
            name,
            version,
            default_timezone,
            source: self.path.to_string(),
            pure_dsl: false,
            fips_strict: false,
            pqc_strict: false,
            span: self.span(&call.loc),
            name_span,
            version_span,
            default_timezone_span,
            timezones: Vec::new(),
            formats: Vec::new(),
            calendars: Vec::new(),
            slas: Vec::new(),
            schedules: Vec::new(),
            laws: Vec::new(),
            duplicates: Vec::new(),
        };

        let mut seen_settings = BTreeSet::new();
        let mut seen_tz: BTreeMap<String, Span> = BTreeMap::new();
        let mut seen_fmt: BTreeMap<String, Span> = BTreeMap::new();
        let mut seen_cal: BTreeMap<String, Span> = BTreeMap::new();
        let mut seen_sla: BTreeMap<String, Span> = BTreeMap::new();
        let mut seen_sched: BTreeMap<String, Span> = BTreeMap::new();
        let mut seen_law: BTreeMap<String, Span> = BTreeMap::new();

        let block = call.block.as_ref().expect("root block verified");
        let children = block_children(block, self.index, self.path, self.source)?;

        for child in children {
            match child.name.as_str() {
                "set" => self.read_setting(
                    &child,
                    &mut seen_settings,
                    &mut ir.pure_dsl,
                    &mut ir.fips_strict,
                    &mut ir.pqc_strict,
                )?,
                "timezone" | "zone" => {
                    let decl = self.read_timezone(&child)?;
                    if let Some(&first_span) = seen_tz.get(&decl.name) {
                        ir.duplicates.push(DuplicateDecl {
                            kind: "timezone".to_string(),
                            name: decl.name,
                            first_span,
                            dup_span: decl.span,
                        });
                    } else {
                        seen_tz.insert(decl.name.clone(), decl.span);
                        ir.timezones.push(decl);
                    }
                }
                "format" => {
                    let decl = self.read_format(&child)?;
                    if let Some(&first_span) = seen_fmt.get(&decl.name) {
                        ir.duplicates.push(DuplicateDecl {
                            kind: "format".to_string(),
                            name: decl.name,
                            first_span,
                            dup_span: decl.span,
                        });
                    } else {
                        seen_fmt.insert(decl.name.clone(), decl.span);
                        ir.formats.push(decl);
                    }
                }
                "calendar" => {
                    let decl = self.read_calendar(&child)?;
                    if let Some(&first_span) = seen_cal.get(&decl.name) {
                        ir.duplicates.push(DuplicateDecl {
                            kind: "calendar".to_string(),
                            name: decl.name,
                            first_span,
                            dup_span: decl.span,
                        });
                    } else {
                        seen_cal.insert(decl.name.clone(), decl.span);
                        ir.calendars.push(decl);
                    }
                }
                "sla" => {
                    let decl = self.read_sla(&child)?;
                    if let Some(&first_span) = seen_sla.get(&decl.name) {
                        ir.duplicates.push(DuplicateDecl {
                            kind: "sla".to_string(),
                            name: decl.name,
                            first_span,
                            dup_span: decl.span,
                        });
                    } else {
                        seen_sla.insert(decl.name.clone(), decl.span);
                        ir.slas.push(decl);
                    }
                }
                "schedule" => {
                    let decl = self.read_schedule(&child)?;
                    if let Some(&first_span) = seen_sched.get(&decl.name) {
                        ir.duplicates.push(DuplicateDecl {
                            kind: "schedule".to_string(),
                            name: decl.name,
                            first_span,
                            dup_span: decl.span,
                        });
                    } else {
                        seen_sched.insert(decl.name.clone(), decl.span);
                        ir.schedules.push(decl);
                    }
                }
                "dst_law" => {
                    let decl = self.read_dst_law(&child)?;
                    if let Some(&first_span) = seen_law.get(&decl.name) {
                        ir.duplicates.push(DuplicateDecl {
                            kind: "law".to_string(),
                            name: decl.name.clone(),
                            first_span,
                            dup_span: decl.span,
                        });
                    } else {
                        seen_law.insert(decl.name.clone(), decl.span);
                    }
                    ir.laws.push(decl);
                }
                "law" => {
                    let decl = self.read_law(&child)?;
                    if let Some(&first_span) = seen_law.get(&decl.name) {
                        ir.duplicates.push(DuplicateDecl {
                            kind: "law".to_string(),
                            name: decl.name.clone(),
                            first_span,
                            dup_span: decl.span,
                        });
                    } else {
                        seen_law.insert(decl.name.clone(), decl.span);
                    }
                    ir.laws.push(decl);
                }
                other => {
                    return Err(self.bad_suggest(
                        &child.loc,
                        "E-JIFF-DECL",
                        format!("unknown declaration `{other}` inside `{}`", call.name),
                        other,
                        TOP_DECLS.iter().copied(),
                    ));
                }
            }
        }

        Ok(ir)
    }

    fn read_setting(
        &self,
        call: &DslCall<'a>,
        seen: &mut BTreeSet<String>,
        pure_dsl: &mut bool,
        fips_strict: &mut bool,
        pqc_strict: &mut bool,
    ) -> Result<(), CompileError> {
        if let Some(ref blk) = call.block {
            return Err(self.bad_loc(&blk.location(), "E-JIFF-SET", "`set` does not take a block"));
        }
        if let Some((k, kloc, _)) = call.kw.first() {
            return Err(self.bad_loc(
                kloc,
                "E-JIFF-SET",
                format!(
                    "`set` does not take keyword arguments (unexpected `{k}:`); expected `set :key, :value`"
                ),
            ));
        }
        if call.pos.len() != 2 {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-SET",
                format!(
                    "`set` takes 2 positional symbol arguments (`set :key, :value`), got {}",
                    call.pos.len()
                ),
            ));
        }
        let Some(key) = as_symbol(&call.pos[0]) else {
            return Err(self.bad_loc(
                &call.pos[0].location(),
                "E-JIFF-SET",
                "`set` key must be a symbol (supported: :rust, :fips, :pqc)",
            ));
        };
        let Some(val) = as_symbol(&call.pos[1]) else {
            return Err(self.bad_loc(
                &call.pos[1].location(),
                "E-JIFF-SET",
                format!("`set :{key}` value must be a symbol"),
            ));
        };

        match key.as_str() {
            "rust" => {
                if !seen.insert(key.clone()) {
                    return Err(self.bad_loc(
                        &call.loc,
                        "E-JIFF-SET",
                        "duplicate `set :rust` declaration",
                    ));
                }
                match val.as_str() {
                    "none" => *pure_dsl = true,
                    other => {
                        return Err(self.bad_suggest(
                            &call.pos[1].location(),
                            "E-JIFF-SET",
                            format!(
                                "unsupported value `:{other}` for `set :rust` (only `:none` is supported)"
                            ),
                            other,
                            ["none"],
                        ));
                    }
                }
            }
            "fips" => {
                if !seen.insert(key.clone()) {
                    return Err(self.bad_loc(
                        &call.loc,
                        "E-JIFF-SET",
                        "duplicate `set :fips` declaration",
                    ));
                }
                match val.as_str() {
                    "strict" => *fips_strict = true,
                    "off" => *fips_strict = false,
                    other => {
                        return Err(self.bad_suggest(
                            &call.pos[1].location(),
                            "E-JIFF-SET",
                            format!(
                                "unsupported value `:{other}` for `set :fips` (supported: :strict, :off)"
                            ),
                            other,
                            ["strict", "off"],
                        ));
                    }
                }
            }
            "pqc" => {
                if !seen.insert(key.clone()) {
                    return Err(self.bad_loc(
                        &call.loc,
                        "E-JIFF-SET",
                        "duplicate `set :pqc` declaration",
                    ));
                }
                match val.as_str() {
                    "strict" => *pqc_strict = true,
                    "off" => *pqc_strict = false,
                    other => {
                        return Err(self.bad_suggest(
                            &call.pos[1].location(),
                            "E-JIFF-SET",
                            format!(
                                "unsupported value `:{other}` for `set :pqc` (supported: :strict, :off)"
                            ),
                            other,
                            ["strict", "off"],
                        ));
                    }
                }
            }
            other => {
                return Err(self.bad_suggest(
                    &call.pos[0].location(),
                    "E-JIFF-SET",
                    format!("unknown setting `:{other}` (supported: :rust, :fips, :pqc)"),
                    other,
                    ["rust", "fips", "pqc"],
                ));
            }
        }
        Ok(())
    }

    fn read_timezone(&self, call: &DslCall<'a>) -> Result<TimezoneDecl, CompileError> {
        self.only_keys(call, &[])?;
        if call.pos.len() != 2 || call.block.is_some() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-TZ",
                r#"`timezone :name, "Area/Location"` takes a symbol name and an IANA timezone string"#,
            ));
        }
        let name = self.sym_lit(&call.pos[0], "timezone name")?;
        let iana = self.str_lit(&call.pos[1], "IANA timezone")?;
        let span = self.span(&call.loc);
        Ok(TimezoneDecl {
            name,
            iana,
            line: span.line,
            span,
            name_span: self.span(&call.pos[0].location()),
            iana_span: self.span(&call.pos[1].location()),
        })
    }

    fn read_format(&self, call: &DslCall<'a>) -> Result<FormatDecl, CompileError> {
        self.only_keys(call, &[])?;
        if call.pos.len() != 2 || call.block.is_some() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-FORMAT",
                r#"`format :name, "%Y-%m-%d"` takes a symbol name and a strtime pattern string"#,
            ));
        }
        let name = self.sym_lit(&call.pos[0], "format name")?;
        let pattern = self.str_lit(&call.pos[1], "format pattern")?;
        let span = self.span(&call.loc);
        Ok(FormatDecl {
            name,
            pattern,
            parse_targets: Vec::new(),
            line: span.line,
            span,
            name_span: self.span(&call.pos[0].location()),
            pattern_span: self.span(&call.pos[1].location()),
        })
    }

    fn read_calendar(&self, call: &DslCall<'a>) -> Result<CalendarDecl, CompileError> {
        self.only_keys(call, &[])?;
        if call.pos.len() != 1 || call.block.is_none() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-CALENDAR",
                "`calendar :name do ... end` takes one symbol name and a block",
            ));
        }
        let name = self.sym_lit(&call.pos[0], "calendar name")?;
        let span = self.span(&call.loc);
        let mut cal = CalendarDecl {
            name,
            zone: None,
            zone_span: None,
            resolved_zone: None,
            workdays: DEFAULT_WORKDAYS.iter().map(|s| (*s).to_string()).collect(),
            workdays_span: None,
            hours: Vec::new(),
            holidays: Vec::new(),
            line: span.line,
            span,
            name_span: self.span(&call.pos[0].location()),
        };

        let block = call.block.as_ref().expect("calendar block verified");
        for child in block_children(block, self.index, self.path, self.source)? {
            match child.name.as_str() {
                "zone" => {
                    let (zref, zspan) = self.read_zone_directive(&child)?;
                    cal.zone = Some(zref);
                    cal.zone_span = Some(zspan);
                }
                "workdays" => {
                    let (wds, wspan) = self.read_workdays(&child)?;
                    cal.workdays = wds;
                    cal.workdays_span = Some(wspan);
                }
                "hours" => {
                    self.read_hours(&child, &mut cal.hours)?;
                }
                "holiday" => {
                    cal.holidays.push(self.read_holiday(&child)?);
                }
                other => {
                    return Err(self.bad_suggest(
                        &child.loc,
                        "E-JIFF-DECL",
                        format!("unknown declaration `{other}` inside `calendar`"),
                        other,
                        CALENDAR_DECLS.iter().copied(),
                    ));
                }
            }
        }
        Ok(cal)
    }

    fn read_zone_directive(&self, call: &DslCall<'a>) -> Result<(ZoneRef, Span), CompileError> {
        self.only_keys(call, &[])?;
        if call.pos.len() != 1 || call.block.is_some() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-TZ",
                "`zone` takes one IANA string or timezone symbol",
            ));
        }
        let arg = &call.pos[0];
        let zspan = self.span(&arg.location());
        if let Some(s) = as_string(arg) {
            Ok((ZoneRef::Iana(s), zspan))
        } else if let Some(s) = as_symbol(arg) {
            Ok((ZoneRef::Alias(s), zspan))
        } else {
            Err(self.bad_loc(
                &arg.location(),
                "E-JIFF-TZ",
                "`zone` must be an IANA string or a timezone symbol",
            ))
        }
    }

    fn read_workdays(&self, call: &DslCall<'a>) -> Result<(Vec<String>, Span), CompileError> {
        self.only_keys(call, &[])?;
        if call.block.is_some() || call.pos.is_empty() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-CALENDAR",
                "`workdays :mon, :tue, ...` takes one or more weekday symbols",
            ));
        }
        let mut out = Vec::new();
        if call.pos.len() == 1 {
            if let Some(arr) = call.pos[0].as_array_node() {
                for el in arr.elements().iter() {
                    out.push(self.sym_lit(&el, "weekday")?);
                }
                return Ok((out, self.span(&call.loc)));
            }
        }
        for arg in &call.pos {
            out.push(self.sym_lit(arg, "weekday")?);
        }
        Ok((out, self.span(&call.loc)))
    }

    fn read_hours(
        &self,
        call: &DslCall<'a>,
        out: &mut Vec<HourWindow>,
    ) -> Result<(), CompileError> {
        self.only_keys(call, &[])?;
        if call.block.is_some() || call.pos.is_empty() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-HOURS",
                r#"`hours "09:00".."17:00"` takes one or more time ranges"#,
            ));
        }
        for arg in &call.pos {
            let Some(range) = arg.as_range_node() else {
                return Err(self.bad_loc(
                    &arg.location(),
                    "E-JIFF-HOURS",
                    r#"`hours` expects a string range like `"09:00".."17:00"`"#,
                ));
            };
            if range.operator_loc().as_slice() == b"..." {
                return Err(self.bad_loc(
                    &arg.location(),
                    "E-JIFF-HOURS",
                    "`hours` range must use inclusive `..`, not `...`",
                ));
            }
            let Some(left) = range.left() else {
                return Err(self.bad_loc(
                    &arg.location(),
                    "E-JIFF-HOURS",
                    "`hours` range requires a start time",
                ));
            };
            let Some(right) = range.right() else {
                return Err(self.bad_loc(
                    &arg.location(),
                    "E-JIFF-HOURS",
                    "`hours` range requires an end time",
                ));
            };
            let start_str = self.str_lit(&left, "start time")?;
            let end_str = self.str_lit(&right, "end time")?;
            out.push(HourWindow {
                start_min: parse_hhmm_minutes(&start_str, false),
                end_min: parse_hhmm_minutes(&end_str, true),
                start_str,
                end_str,
                span: self.span(&arg.location()),
            });
        }
        Ok(())
    }

    fn read_holiday(&self, call: &DslCall<'a>) -> Result<HolidayRule, CompileError> {
        if call.block.is_some() || call.pos.is_empty() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-HOLIDAY",
                "`holiday` takes a date string, `:fixed`, or `:nth_weekday`",
            ));
        }
        let span = self.span(&call.loc);

        if let Some(date_str) = as_string(&call.pos[0]) {
            self.only_keys(call, &["name"])?;
            if call.pos.len() > 2 {
                return Err(self.bad_loc(
                    &call.loc,
                    "E-JIFF-HOLIDAY",
                    r#"`holiday "YYYY-MM-DD", "Name"` takes at most two positional arguments"#,
                ));
            }
            if call.pos.len() == 2 && call.kw_get("name").is_some() {
                let (_, nnode) = call.kw_entry("name").expect("checked");
                return Err(self.bad_loc(
                    &nnode.location(),
                    "E-JIFF-HOLIDAY",
                    "cannot pass both a positional holiday name and `name:`",
                ));
            }
            let name = if call.pos.len() == 2 {
                Some(self.str_lit(&call.pos[1], "holiday name")?)
            } else if let Some(nnode) = call.kw_get("name") {
                Some(self.str_lit(nnode, "holiday name")?)
            } else {
                None
            };
            return Ok(HolidayRule {
                kind: HolidayKind::Exact { date: date_str },
                name,
                span,
            });
        }

        if let Some(kind) = as_symbol(&call.pos[0]) {
            if call.pos.len() != 1 {
                return Err(self.bad_loc(
                    &call.loc,
                    "E-JIFF-HOLIDAY",
                    format!("`holiday :{kind}` takes keyword arguments only after `:{kind}`"),
                ));
            }
            match kind.as_str() {
                "fixed" => {
                    self.only_keys(call, &["month", "day", "observed", "name"])?;
                    let (Some(mnode), Some(dnode)) = (call.kw_get("month"), call.kw_get("day"))
                    else {
                        return Err(self.bad_loc(
                            &call.loc,
                            "E-JIFF-HOLIDAY",
                            "`holiday :fixed` requires `month:` and `day:`",
                        ));
                    };
                    let month = self.int_lit(mnode, "month")?;
                    let day = self.int_lit(dnode, "day")?;
                    let observed = match call.kw_get("observed") {
                        Some(onode) => self.sym_lit(onode, "observed policy")?,
                        None => "none".to_string(),
                    };
                    let name = match call.kw_get("name") {
                        Some(nnode) => Some(self.str_lit(nnode, "holiday name")?),
                        None => None,
                    };
                    return Ok(HolidayRule {
                        kind: HolidayKind::Fixed {
                            month,
                            day,
                            observed,
                        },
                        name,
                        span,
                    });
                }
                "nth_weekday" => {
                    self.only_keys(call, &["month", "weekday", "nth", "observed", "name"])?;
                    let (Some(mnode), Some(wnode), Some(nnode)) = (
                        call.kw_get("month"),
                        call.kw_get("weekday"),
                        call.kw_get("nth"),
                    ) else {
                        return Err(self.bad_loc(
                            &call.loc,
                            "E-JIFF-HOLIDAY",
                            "`holiday :nth_weekday` requires `month:`, `weekday:`, and `nth:`",
                        ));
                    };
                    let month = self.int_lit(mnode, "month")?;
                    let weekday = self.sym_lit(wnode, "weekday")?;
                    let nth = self.int_lit(nnode, "nth")?;
                    let observed = match call.kw_get("observed") {
                        Some(onode) => self.sym_lit(onode, "observed policy")?,
                        None => "none".to_string(),
                    };
                    let name = match call.kw_get("name") {
                        Some(l_node) => Some(self.str_lit(l_node, "holiday name")?),
                        None => None,
                    };
                    return Ok(HolidayRule {
                        kind: HolidayKind::NthWeekday {
                            month,
                            weekday,
                            nth,
                            observed,
                        },
                        name,
                        span,
                    });
                }
                other => {
                    return Err(self.bad_suggest(
                        &call.pos[0].location(),
                        "E-JIFF-HOLIDAY",
                        format!("unknown holiday kind `:{other}`"),
                        other,
                        ["fixed", "nth_weekday"],
                    ));
                }
            }
        }

        Err(self.bad_loc(
            &call.pos[0].location(),
            "E-JIFF-HOLIDAY",
            "`holiday` expects a date string or `:fixed` / `:nth_weekday`",
        ))
    }

    fn read_sla(&self, call: &DslCall<'a>) -> Result<SlaDecl, CompileError> {
        self.only_keys(call, &[])?;
        if call.pos.len() != 1 || call.block.is_none() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-SLA",
                "`sla :name do ... end` takes one symbol name and a block",
            ));
        }
        let name = self.sym_lit(&call.pos[0], "SLA name")?;
        let span = self.span(&call.loc);
        let mut sla = SlaDecl {
            name,
            calendar: None,
            calendar_span: None,
            response: None,
            resolution: None,
            breach_warning: None,
            breach_warning_span: None,
            line: span.line,
            span,
            name_span: self.span(&call.pos[0].location()),
        };

        let block = call.block.as_ref().expect("sla block verified");
        for child in block_children(block, self.index, self.path, self.source)? {
            match child.name.as_str() {
                "calendar" => {
                    self.only_keys(&child, &[])?;
                    if child.pos.len() != 1 || child.block.is_some() {
                        return Err(self.bad_loc(
                            &child.loc,
                            "E-JIFF-SLA",
                            "`calendar :name` takes one calendar symbol",
                        ));
                    }
                    sla.calendar = Some(self.sym_lit(&child.pos[0], "calendar name")?);
                    sla.calendar_span = Some(self.span(&child.pos[0].location()));
                }
                "response" => {
                    sla.response = Some(self.read_duration(&child, "response")?);
                }
                "resolution" => {
                    sla.resolution = Some(self.read_duration(&child, "resolution")?);
                }
                "breach_warning" => {
                    self.only_keys(&child, &[])?;
                    let valid_arity = child.block.is_none()
                        && (child.pos.len() == 1
                            || (child.pos.len() == 2
                                && as_symbol(&child.pos[1]).as_deref() == Some("percent")));
                    if !valid_arity {
                        return Err(self.bad_loc(
                            &child.loc,
                            "E-JIFF-SLA",
                            "`breach_warning 80` (or `breach_warning 80, :percent`) takes an integer percentage",
                        ));
                    }
                    sla.breach_warning =
                        Some(self.int_lit(&child.pos[0], "breach_warning percentage")?);
                    sla.breach_warning_span = Some(self.span(&child.pos[0].location()));
                }
                other => {
                    return Err(self.bad_suggest(
                        &child.loc,
                        "E-JIFF-DECL",
                        format!("unknown declaration `{other}` inside `sla`"),
                        other,
                        SLA_DECLS.iter().copied(),
                    ));
                }
            }
        }
        Ok(sla)
    }

    fn read_duration(
        &self,
        call: &DslCall<'a>,
        label: &str,
    ) -> Result<DurationSpec, CompileError> {
        self.only_keys(call, &[])?;
        if call.pos.len() != 2 || call.block.is_some() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-SLA",
                format!(
                    "`{label} amount, :unit` takes an integer and a unit (`:minutes`, `:hours`, `:business_days`)"
                ),
            ));
        }
        Ok(DurationSpec {
            amount: self.int_lit(&call.pos[0], &format!("{label} amount"))?,
            unit: self.sym_lit(&call.pos[1], &format!("{label} unit"))?,
            span: self.span(&call.loc),
        })
    }

    fn read_schedule(&self, call: &DslCall<'a>) -> Result<ScheduleDecl, CompileError> {
        self.only_keys(call, &[])?;
        if call.pos.len() != 1 || call.block.is_none() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-SCHEDULE",
                "`schedule :name do ... end` takes one symbol name and a block",
            ));
        }
        let name = self.sym_lit(&call.pos[0], "schedule name")?;
        let span = self.span(&call.loc);
        let mut sched = ScheduleDecl {
            name,
            zone: None,
            zone_span: None,
            resolved_zone: None,
            recurrence: None,
            extra_recurrences: Vec::new(),
            dst: "compatible".to_string(),
            dst_span: None,
            business_days: None,
            business_days_span: None,
            on_holiday: "skip".to_string(),
            on_holiday_span: None,
            line: span.line,
            span,
            name_span: self.span(&call.pos[0].location()),
        };

        let block = call.block.as_ref().expect("schedule block verified");
        for child in block_children(block, self.index, self.path, self.source)? {
            match child.name.as_str() {
                "zone" => {
                    let (zref, zspan) = self.read_zone_directive(&child)?;
                    sched.zone = Some(zref);
                    sched.zone_span = Some(zspan);
                }
                "every" => {
                    let rec = self.read_every(&child)?;
                    if sched.recurrence.is_none() {
                        sched.recurrence = Some(rec);
                    } else {
                        sched.extra_recurrences.push(rec);
                    }
                }
                "cron" => {
                    self.only_keys(&child, &[])?;
                    if child.pos.len() != 1 || child.block.is_some() {
                        return Err(self.bad_loc(
                            &child.loc,
                            "E-JIFF-CRON",
                            r#"`cron "expr"` takes one cron expression string"#,
                        ));
                    }
                    let expr = self.str_lit(&child.pos[0], "cron expression")?;
                    let rec = RecurrenceSpec {
                        kind: RecurrenceKind::Cron { expr, spec: None },
                        span: self.span(&child.loc),
                    };
                    if sched.recurrence.is_none() {
                        sched.recurrence = Some(rec);
                    } else {
                        sched.extra_recurrences.push(rec);
                    }
                }
                "dst" => {
                    self.only_keys(&child, &[])?;
                    if child.pos.len() != 1 || child.block.is_some() {
                        return Err(self.bad_loc(
                            &child.loc,
                            "E-JIFF-SCHEDULE",
                            "`dst :policy` takes one DST policy symbol",
                        ));
                    }
                    sched.dst = self.sym_lit(&child.pos[0], "DST policy")?;
                    sched.dst_span = Some(self.span(&child.pos[0].location()));
                }
                "business_days" => {
                    self.only_keys(&child, &["on_holiday"])?;
                    if child.pos.len() != 1 || child.block.is_some() {
                        return Err(self.bad_loc(
                            &child.loc,
                            "E-JIFF-SCHEDULE",
                            "`business_days :calendar` takes a calendar symbol (optional `on_holiday:`)",
                        ));
                    }
                    sched.business_days = Some(self.sym_lit(&child.pos[0], "calendar name")?);
                    sched.business_days_span = Some(self.span(&child.pos[0].location()));
                    if let Some(hnode) = child.kw_get("on_holiday") {
                        sched.on_holiday = self.sym_lit(hnode, "on_holiday policy")?;
                        sched.on_holiday_span = Some(self.span(&hnode.location()));
                    }
                }
                "on_holiday" => {
                    self.only_keys(&child, &[])?;
                    if child.pos.len() != 1 || child.block.is_some() {
                        return Err(self.bad_loc(
                            &child.loc,
                            "E-JIFF-SCHEDULE",
                            "`on_holiday :policy` takes one holiday policy symbol",
                        ));
                    }
                    sched.on_holiday = self.sym_lit(&child.pos[0], "on_holiday policy")?;
                    sched.on_holiday_span = Some(self.span(&child.pos[0].location()));
                }
                other => {
                    return Err(self.bad_suggest(
                        &child.loc,
                        "E-JIFF-DECL",
                        format!("unknown declaration `{other}` inside `schedule`"),
                        other,
                        SCHEDULE_DECLS.iter().copied(),
                    ));
                }
            }
        }
        Ok(sched)
    }

    fn read_every(&self, call: &DslCall<'a>) -> Result<RecurrenceSpec, CompileError> {
        if call.block.is_some() {
            return Err(self.bad_loc(&call.loc, "E-JIFF-SCHEDULE", "`every` takes no block"));
        }
        let span = self.span(&call.loc);

        // Form: `every 4, :hours` or `every 15, :minutes`
        if call.pos.len() == 2 && as_i64(&call.pos[0]).is_some() {
            self.only_keys(call, &[])?;
            let interval = self.int_lit(&call.pos[0], "interval")?;
            let unit = self.sym_lit(&call.pos[1], "unit")?;
            return match unit.as_str() {
                "hours" | "hour" => Ok(RecurrenceSpec {
                    kind: RecurrenceKind::Hourly { interval },
                    span,
                }),
                "minutes" | "minute" => Ok(RecurrenceSpec {
                    kind: RecurrenceKind::Minutely { interval },
                    span,
                }),
                other => Err(self.bad_suggest(
                    &call.pos[1].location(),
                    "E-JIFF-SCHEDULE",
                    format!("numeric `every` supports `:hours` or `:minutes` (got `:{other}`)"),
                    other,
                    ["hours", "minutes"],
                )),
            };
        }

        if call.pos.len() != 1 {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-SCHEDULE",
                "`every` expects `:day`, `:week`, `:month`, `:hours`, `:minutes`, or `N, :hours/:minutes`",
            ));
        }
        let Some(cadence) = as_symbol(&call.pos[0]) else {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-SCHEDULE",
                "`every` expects `:day`, `:week`, `:month`, `:hours`, `:minutes`, or `N, :hours/:minutes`",
            ));
        };

        match cadence.as_str() {
            "day" => {
                self.only_keys(call, &["at"])?;
                let Some(at_node) = call.kw_get("at") else {
                    return Err(self.bad_loc(
                        &call.loc,
                        "E-JIFF-SCHEDULE",
                        r#"`every :day` requires `at: "HH:MM"`"#,
                    ));
                };
                let at_str = self.str_lit(at_node, "at time")?;
                let (at_hour, at_minute) = parse_hhmm_parts(&at_str);
                Ok(RecurrenceSpec {
                    kind: RecurrenceKind::Daily {
                        at_hour,
                        at_minute,
                        at_str,
                    },
                    span,
                })
            }
            "week" => {
                self.only_keys(call, &["on", "at"])?;
                let (Some(on_node), Some(at_node)) = (call.kw_get("on"), call.kw_get("at")) else {
                    return Err(self.bad_loc(
                        &call.loc,
                        "E-JIFF-SCHEDULE",
                        r#"`every :week` requires `on:` and `at: "HH:MM"`"#,
                    ));
                };
                let weekdays = if let Some(arr) = on_node.as_array_node() {
                    let mut wds = Vec::new();
                    for el in arr.elements().iter() {
                        wds.push(self.sym_lit(&el, "weekday")?);
                    }
                    wds
                } else if let Some(sym) = as_symbol(on_node) {
                    vec![sym]
                } else {
                    return Err(self.bad_loc(
                        &on_node.location(),
                        "E-JIFF-SCHEDULE",
                        "`on:` must be an array of weekday symbols or a weekday symbol",
                    ));
                };
                let at_str = self.str_lit(at_node, "at time")?;
                let (at_hour, at_minute) = parse_hhmm_parts(&at_str);
                Ok(RecurrenceSpec {
                    kind: RecurrenceKind::Weekly {
                        weekdays,
                        at_hour,
                        at_minute,
                        at_str,
                    },
                    span,
                })
            }
            "month" => {
                self.only_keys(call, &["on_day", "last_day", "nth_weekday", "at"])?;
                let Some(at_node) = call.kw_get("at") else {
                    return Err(self.bad_loc(
                        &call.loc,
                        "E-JIFF-SCHEDULE",
                        r#"`every :month` requires `at: "HH:MM"`"#,
                    ));
                };
                let modes: Vec<&str> = ["on_day", "last_day", "nth_weekday"]
                    .into_iter()
                    .filter(|k| call.kw_get(k).is_some())
                    .collect();
                if modes.len() != 1 {
                    return Err(self.bad_loc(
                        &call.loc,
                        "E-JIFF-SCHEDULE",
                        "`every :month` requires exactly one of `on_day:`, `last_day: true`, or `nth_weekday:`",
                    ));
                }
                let at_str = self.str_lit(at_node, "at time")?;
                let (at_hour, at_minute) = parse_hhmm_parts(&at_str);
                match modes[0] {
                    "on_day" => {
                        let dnode = call.kw_get("on_day").expect("checked");
                        let day = self.int_lit(dnode, "on_day")?;
                        Ok(RecurrenceSpec {
                            kind: RecurrenceKind::MonthlyDay {
                                day,
                                at_hour,
                                at_minute,
                                at_str,
                            },
                            span,
                        })
                    }
                    "last_day" => {
                        let lnode = call.kw_get("last_day").expect("checked");
                        let val = self.bool_lit(lnode, "last_day")?;
                        if !val {
                            return Err(self.bad_loc(
                                &lnode.location(),
                                "E-JIFF-SCHEDULE",
                                "`last_day:` must be `true`",
                            ));
                        }
                        Ok(RecurrenceSpec {
                            kind: RecurrenceKind::MonthlyLastDay {
                                at_hour,
                                at_minute,
                                at_str,
                            },
                            span,
                        })
                    }
                    "nth_weekday" => {
                        let anode = call.kw_get("nth_weekday").expect("checked");
                        let Some(arr) = anode.as_array_node() else {
                            return Err(self.bad_loc(
                                &anode.location(),
                                "E-JIFF-SCHEDULE",
                                "`nth_weekday:` must be a two-element array `[:mon, 1]`",
                            ));
                        };
                        let elems: Vec<ruby_prism::Node<'a>> = arr.elements().iter().collect();
                        if elems.len() != 2 {
                            return Err(self.bad_loc(
                                &anode.location(),
                                "E-JIFF-SCHEDULE",
                                "`nth_weekday:` must be a two-element array `[:mon, 1]`",
                            ));
                        }
                        let weekday = self.sym_lit(&elems[0], "weekday")?;
                        let nth = self.int_lit(&elems[1], "nth")?;
                        Ok(RecurrenceSpec {
                            kind: RecurrenceKind::MonthlyNthWeekday {
                                weekday,
                                nth,
                                at_hour,
                                at_minute,
                                at_str,
                            },
                            span,
                        })
                    }
                    _ => unreachable!(),
                }
            }
            "hours" | "hour" => {
                self.only_keys(call, &["interval"])?;
                let interval = match call.kw_get("interval") {
                    Some(inode) => self.int_lit(inode, "interval")?,
                    None => 1,
                };
                Ok(RecurrenceSpec {
                    kind: RecurrenceKind::Hourly { interval },
                    span,
                })
            }
            "minutes" | "minute" => {
                self.only_keys(call, &["interval"])?;
                let interval = match call.kw_get("interval") {
                    Some(inode) => self.int_lit(inode, "interval")?,
                    None => 1,
                };
                Ok(RecurrenceSpec {
                    kind: RecurrenceKind::Minutely { interval },
                    span,
                })
            }
            other => Err(self.bad_suggest(
                &call.pos[0].location(),
                "E-JIFF-SCHEDULE",
                format!("unknown `every` cadence `:{other}`"),
                other,
                EVERY_CADENCES.iter().copied(),
            )),
        }
    }

    fn read_dst_law(&self, call: &DslCall<'a>) -> Result<LawDecl, CompileError> {
        self.only_keys(call, &["years", "name"])?;
        if call.pos.len() != 1 || call.kw_get("years").is_none() || call.block.is_some() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-LAW",
                "`dst_law :schedule, years: 2024..2027` requires a schedule symbol and `years:` range",
            ));
        }
        let schedule = self.sym_lit(&call.pos[0], "schedule name")?;
        let schedule_span = self.span(&call.pos[0].location());
        let yr_node = call.kw_get("years").expect("checked");
        let years_span = self.span(&yr_node.location());
        let Some(range) = yr_node.as_range_node() else {
            return Err(self.bad_loc(
                &yr_node.location(),
                "E-JIFF-LAW",
                "`years:` must be an integer range like `2024..2027`",
            ));
        };
        let (Some(left), Some(right)) = (range.left(), range.right()) else {
            return Err(self.bad_loc(
                &yr_node.location(),
                "E-JIFF-LAW",
                "`years:` must be an integer range like `2024..2027`",
            ));
        };
        let (Some(start_year), Some(end_year)) = (as_i64(&left), as_i64(&right)) else {
            return Err(self.bad_loc(
                &yr_node.location(),
                "E-JIFF-LAW",
                "`years:` must be an integer range like `2024..2027`",
            ));
        };
        let exclude_end = range.operator_loc().as_slice() == b"...";
        let (name, name_span) = match call.kw_get("name") {
            Some(nnode) => (
                self.str_or_sym_lit(nnode, "law name")?,
                self.span(&nnode.location()),
            ),
            None => (format!("dst_law_{schedule}"), schedule_span),
        };
        let span = self.span(&call.loc);
        Ok(LawDecl {
            name,
            kind: LawKind::DstLaw {
                schedule,
                schedule_span,
                start_year,
                end_year,
                exclude_end,
                years_span,
            },
            line: span.line,
            span,
            name_span,
        })
    }

    fn read_law(&self, call: &DslCall<'a>) -> Result<LawDecl, CompileError> {
        self.only_keys(call, &[])?;
        if call.pos.len() != 1 || call.block.is_none() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-LAW",
                r#"`law "description" do ... end` takes a name and a block of assertions"#,
            ));
        }
        let name = self.str_or_sym_lit(&call.pos[0], "law name")?;
        let name_span = self.span(&call.pos[0].location());
        let block = call.block.as_ref().expect("law block verified");
        let mut assertions = Vec::new();
        for child in block_children(block, self.index, self.path, self.source)? {
            assertions.push(self.read_law_assertion(&child)?);
        }
        let span = self.span(&call.loc);
        Ok(LawDecl {
            name,
            kind: LawKind::Unit { assertions },
            line: span.line,
            span,
            name_span,
        })
    }

    fn read_law_assertion(&self, call: &DslCall<'a>) -> Result<LawAssertion, CompileError> {
        if call.block.is_some() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-LAW",
                format!("`{}` takes no block", call.name),
            ));
        }
        if !LAW_ASSERTS.contains(&call.name.as_str()) {
            return Err(self.bad_suggest(
                &call.loc,
                "E-JIFF-LAW",
                format!("unknown assertion `{}` inside `law`", call.name),
                &call.name,
                LAW_ASSERTS.iter().copied(),
            ));
        }
        if call.pos.len() != 1 {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-LAW",
                format!(
                    "`{}` takes one target symbol followed by keyword arguments",
                    call.name
                ),
            ));
        }
        let target = self.sym_lit(&call.pos[0], "assertion target")?;
        let target_span = self.span(&call.pos[0].location());
        let span = self.span(&call.loc);

        match call.name.as_str() {
            "assert_next_after" => {
                self.only_keys(call, &["from", "eq"])?;
                self.require_keys(call, &["from", "eq"])?;
                let from = self.str_lit(call.kw_get("from").expect("req"), "from")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.str_or_nil_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::NextAfter { from, expected },
                })
            }
            "assert_prev_before" => {
                self.only_keys(call, &["from", "eq"])?;
                self.require_keys(call, &["from", "eq"])?;
                let from = self.str_lit(call.kw_get("from").expect("req"), "from")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.str_or_nil_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::PrevBefore { from, expected },
                })
            }
            "assert_occurrences" => {
                self.only_keys(call, &["from", "to", "limit", "eq"])?;
                self.require_keys(call, &["from", "to", "eq"])?;
                let from = self.str_lit(call.kw_get("from").expect("req"), "from")?;
                let to = self.str_lit(call.kw_get("to").expect("req"), "to")?;
                let limit = match call.kw_get("limit") {
                    Some(lnode) => Some(self.int_lit(lnode, "limit")?),
                    None => None,
                };
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.str_array_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::Occurrences {
                        from,
                        to,
                        limit,
                        expected,
                    },
                })
            }
            "assert_open" => {
                self.only_keys(call, &["at", "eq"])?;
                self.require_keys(call, &["at", "eq"])?;
                let at = self.str_lit(call.kw_get("at").expect("req"), "at")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.bool_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::IsOpen { at, expected },
                })
            }
            "assert_business_day" => {
                self.only_keys(call, &["date", "eq"])?;
                self.require_keys(call, &["date", "eq"])?;
                let date = self.str_lit(call.kw_get("date").expect("req"), "date")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.bool_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::IsBusinessDay { date, expected },
                })
            }
            "assert_holiday" => {
                self.only_keys(call, &["date", "eq"])?;
                self.require_keys(call, &["date", "eq"])?;
                let date = self.str_lit(call.kw_get("date").expect("req"), "date")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.bool_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::IsHoliday { date, expected },
                })
            }
            "assert_next_open" => {
                self.only_keys(call, &["from", "eq"])?;
                self.require_keys(call, &["from", "eq"])?;
                let from = self.str_lit(call.kw_get("from").expect("req"), "from")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.str_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::NextOpen { from, expected },
                })
            }
            "assert_add_business_days" => {
                self.only_keys(call, &["date", "days", "eq"])?;
                self.require_keys(call, &["date", "days", "eq"])?;
                let date = self.str_lit(call.kw_get("date").expect("req"), "date")?;
                let days = self.int_lit(call.kw_get("days").expect("req"), "days")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.str_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::AddBusinessDays {
                        date,
                        days,
                        expected,
                    },
                })
            }
            "assert_add_business_minutes" => {
                self.only_keys(call, &["from", "minutes", "eq"])?;
                self.require_keys(call, &["from", "minutes", "eq"])?;
                let from = self.str_lit(call.kw_get("from").expect("req"), "from")?;
                let minutes = self.int_lit(call.kw_get("minutes").expect("req"), "minutes")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.str_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::AddBusinessMinutes {
                        from,
                        minutes,
                        expected,
                    },
                })
            }
            "assert_response_deadline" => {
                self.only_keys(call, &["opened", "eq"])?;
                self.require_keys(call, &["opened", "eq"])?;
                let opened = self.str_lit(call.kw_get("opened").expect("req"), "opened")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.str_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::ResponseDeadline { opened, expected },
                })
            }
            "assert_resolution_deadline" => {
                self.only_keys(call, &["opened", "eq"])?;
                self.require_keys(call, &["opened", "eq"])?;
                let opened = self.str_lit(call.kw_get("opened").expect("req"), "opened")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.str_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::ResolutionDeadline { opened, expected },
                })
            }
            "assert_sla_status" => {
                self.only_keys(call, &["opened", "at", "eq"])?;
                self.require_keys(call, &["opened", "at", "eq"])?;
                let opened = self.str_lit(call.kw_get("opened").expect("req"), "opened")?;
                let at = self.str_lit(call.kw_get("at").expect("req"), "at")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.sym_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::SlaStatus {
                        opened,
                        at,
                        expected,
                    },
                })
            }
            "assert_format" => {
                self.only_keys(call, &["zoned", "eq"])?;
                self.require_keys(call, &["zoned", "eq"])?;
                let zoned = self.str_lit(call.kw_get("zoned").expect("req"), "zoned")?;
                let eq_node = call.kw_get("eq").expect("req");
                let expected = self.str_lit(eq_node, "eq")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&eq_node.location()),
                    span,
                    kind: LawAssertionKind::FormatZoned { zoned, expected },
                })
            }
            "assert_parse" => {
                self.only_keys(call, &["text", "ok"])?;
                self.require_keys(call, &["text", "ok"])?;
                let text = self.str_lit(call.kw_get("text").expect("req"), "text")?;
                let ok_node = call.kw_get("ok").expect("req");
                let ok = self.bool_lit(ok_node, "ok")?;
                Ok(LawAssertion {
                    target,
                    target_span,
                    expected_span: self.span(&ok_node.location()),
                    span,
                    kind: LawAssertionKind::ParseZoned { text, ok },
                })
            }
            _ => unreachable!(),
        }
    }

    // --- Argument & literal helpers ---

    fn only_keys(&self, call: &DslCall<'a>, allowed: &[&str]) -> Result<(), CompileError> {
        for (k, kloc, _) in &call.kw {
            if !allowed.contains(&k.as_str()) {
                return Err(self.bad_suggest(
                    kloc,
                    "E-JIFF-ARG",
                    format!("`{}` takes no `{k}:`", call.name),
                    k,
                    allowed.iter().copied(),
                ));
            }
        }
        Ok(())
    }

    fn require_keys(&self, call: &DslCall<'a>, required: &[&str]) -> Result<(), CompileError> {
        let missing: Vec<String> = required
            .iter()
            .filter(|k| call.kw_get(k).is_none())
            .map(|k| format!("`{k}:`"))
            .collect();
        if !missing.is_empty() {
            return Err(self.bad_loc(
                &call.loc,
                "E-JIFF-ARG",
                format!("`{}` requires {}", call.name, missing.join(", ")),
            ));
        }
        Ok(())
    }

    fn sym_lit(&self, node: &ruby_prism::Node<'_>, what: &str) -> Result<String, CompileError> {
        as_symbol(node).ok_or_else(|| {
            self.bad_loc(
                &node.location(),
                "E-JIFF-ARG",
                format!("{what} must be a symbol like `:name`"),
            )
        })
    }

    fn str_lit(&self, node: &ruby_prism::Node<'_>, what: &str) -> Result<String, CompileError> {
        as_string(node).ok_or_else(|| {
            self.bad_loc(
                &node.location(),
                "E-JIFF-ARG",
                format!("{what} must be a string literal"),
            )
        })
    }

    fn str_or_sym_lit(
        &self,
        node: &ruby_prism::Node<'_>,
        what: &str,
    ) -> Result<String, CompileError> {
        as_symbol_or_string(node).ok_or_else(|| {
            self.bad_loc(
                &node.location(),
                "E-JIFF-ARG",
                format!("{what} must be a string or symbol literal"),
            )
        })
    }

    fn str_or_nil_lit(
        &self,
        node: &ruby_prism::Node<'_>,
        what: &str,
    ) -> Result<Option<String>, CompileError> {
        if node.as_nil_node().is_some() {
            return Ok(None);
        }
        as_string(node).map(Some).ok_or_else(|| {
            self.bad_loc(
                &node.location(),
                "E-JIFF-ARG",
                format!("{what} must be a string literal or `nil`"),
            )
        })
    }

    fn str_array_lit(
        &self,
        node: &ruby_prism::Node<'_>,
        what: &str,
    ) -> Result<Vec<String>, CompileError> {
        let Some(arr) = node.as_array_node() else {
            return Err(self.bad_loc(
                &node.location(),
                "E-JIFF-ARG",
                format!("{what} must be an array of strings"),
            ));
        };
        let mut out = Vec::new();
        for el in arr.elements().iter() {
            out.push(self.str_lit(&el, &format!("{what} element"))?);
        }
        Ok(out)
    }

    fn bool_lit(&self, node: &ruby_prism::Node<'_>, what: &str) -> Result<bool, CompileError> {
        as_bool(node).ok_or_else(|| {
            self.bad_loc(
                &node.location(),
                "E-JIFF-ARG",
                format!("{what} must be `true` or `false`"),
            )
        })
    }

    fn int_lit(&self, node: &ruby_prism::Node<'_>, what: &str) -> Result<i64, CompileError> {
        as_i64(node).ok_or_else(|| {
            self.bad_loc(
                &node.location(),
                "E-JIFF-ARG",
                format!("{what} must be an integer literal"),
            )
        })
    }
}

fn parse_hhmm_parts(s: &str) -> (Option<i8>, Option<i8>) {
    let bytes = s.as_bytes();
    if bytes.len() != 5 || bytes[2] != b':' {
        return (None, None);
    }
    if !bytes[0].is_ascii_digit()
        || !bytes[1].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
        || !bytes[4].is_ascii_digit()
    {
        return (None, None);
    }
    let h = ((bytes[0] - b'0') * 10 + (bytes[1] - b'0')) as i8;
    let m = ((bytes[3] - b'0') * 10 + (bytes[4] - b'0')) as i8;
    (Some(h), Some(m))
}

fn parse_hhmm_minutes(s: &str, allow_24: bool) -> Option<i32> {
    let (Some(h), Some(m)) = parse_hhmm_parts(s) else {
        return None;
    };
    if allow_24 && h == 24 && m == 0 {
        return Some(1440);
    }
    if (0..=23).contains(&h) && (0..=59).contains(&m) {
        Some(i32::from(h) * 60 + i32::from(m))
    } else {
        None
    }
}
