//! Deterministic Tier-0 temporal / DST verification runner over `r2r-ir::sim::SimHost`.

use std::time::Instant;

use r2r_ir::sim::{FaultKind, SimFailure, SimHost, SimReport};

use crate::cron::{self, CronSpec};
use crate::ir::{
    weekday_num, CalendarDecl, HolidayKind, LawKind, RecurrenceKind, RecurrenceSpec, ScheduleDecl,
    TemporalIr, ZoneRef, DEFAULT_WORKDAYS,
};
use crate::tzif::{
    civil_from_days, days_from_civil, days_in_month, nth_weekday_in_month, weekday_mon1, TzRules,
};

const PROBE_DELTAS: &[i64] = &[-7200, -3600, -60, -1, 0, 1, 60, 3600, 7200];

fn apply_observed(year: i32, month: u8, day: u8, policy: &str) -> (i32, u8, u8) {
    let wd = weekday_mon1(year, month, day);
    let days = days_from_civil(year, month, day);
    match policy {
        "nearest_weekday" => match wd {
            6 => civil_from_days(days - 1),
            7 => civil_from_days(days + 1),
            _ => (year, month, day),
        },
        "next_monday" => match wd {
            6 => civil_from_days(days + 2),
            7 => civil_from_days(days + 1),
            _ => (year, month, day),
        },
        _ => (year, month, day),
    }
}

fn parse_iso_date(raw: &str) -> Option<(i32, u8, u8)> {
    let mut parts = raw.split('-');
    let y = parts.next()?.parse::<i32>().ok()?;
    let m = parts.next()?.parse::<u8>().ok()?;
    let d = parts.next()?.parse::<u8>().ok()?;
    if parts.next().is_some() { return None; }
    Some((y, m, d))
}

/// Returns `true` if `(y, m, d)` matches any holiday rule in `cal`.
pub fn is_holiday(cal: &CalendarDecl, y: i32, m: u8, d: u8) -> bool {
    for h in &cal.holidays {
        match &h.kind {
            HolidayKind::Exact { date } => {
                if parse_iso_date(date) == Some((y, m, d)) {
                    return true;
                }
            }
            HolidayKind::Fixed { month, day, observed } => {
                let (hm, hd) = (*month as u8, *day as u8);
                for yr in [y - 1, y, y + 1] {
                    if hd >= 1 && hd <= days_in_month(yr, hm)
                        && apply_observed(yr, hm, hd, observed) == (y, m, d)
                    {
                        return true;
                    }
                }
            }
            HolidayKind::NthWeekday { month, weekday, nth, observed } => {
                let wd = weekday_num(weekday).unwrap_or(1);
                let hm = *month as u8;
                for yr in [y - 1, y, y + 1] {
                    if let Some((ry, rm, rd)) = nth_weekday_in_month(yr, hm, wd, *nth) {
                        if apply_observed(ry, rm, rd, observed) == (y, m, d) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// Returns `true` if `(y, m, d)` is a workday in `cal` and not a holiday.
pub fn is_business_day(cal: &CalendarDecl, y: i32, m: u8, d: u8) -> bool {
    let wd = weekday_mon1(y, m, d);
    let is_workday = if cal.workdays.is_empty() {
        DEFAULT_WORKDAYS.iter().filter_map(|w| weekday_num(w)).any(|n| n == wd)
    } else {
        cal.workdays.iter().filter_map(|w| weekday_num(w)).any(|n| n == wd)
    };
    is_workday && !is_holiday(cal, y, m, d)
}

/// Adjusts a nominal civil date according to `cal` and `on_holiday` (`next_business_day`, `prev_business_day`, `skip`, `keep`).
pub fn apply_business_day_shift(
    cal: &CalendarDecl,
    on_holiday: &str,
    y: i32,
    m: u8,
    d: u8,
) -> Option<(i32, u8, u8)> {
    match on_holiday {
        "keep" => Some((y, m, d)),
        "next_business_day" => {
            let mut days = days_from_civil(y, m, d);
            for _ in 0..366 {
                let (cy, cm, cd) = civil_from_days(days);
                if is_business_day(cal, cy, cm, cd) { return Some((cy, cm, cd)); }
                days += 1;
            }
            None
        }
        "prev_business_day" => {
            let mut days = days_from_civil(y, m, d);
            for _ in 0..366 {
                let (cy, cm, cd) = civil_from_days(days);
                if is_business_day(cal, cy, cm, cd) { return Some((cy, cm, cd)); }
                days -= 1;
            }
            None
        }
        _ => is_business_day(cal, y, m, d).then_some((y, m, d)),
    }
}

fn adjust_date(cal: Option<&CalendarDecl>, on_holiday: &str, y: i32, m: u8, d: u8) -> Option<(i32, u8, u8)> {
    match cal {
        Some(c) => apply_business_day_shift(c, on_holiday, y, m, d),
        None => Some((y, m, d)),
    }
}

fn step_month(year: i32, month: u8, delta: i32) -> (i32, u8) {
    let total = year * 12 + i32::from(month) - 1 + delta;
    (total.div_euclid(12), (total.rem_euclid(12) + 1) as u8)
}

fn cron_date_matches(cs: &CronSpec, y: i32, m: u8, d: u8) -> bool {
    if !cs.months.contains(&(m as i8)) { return false; }
    let dom_ok = cs.days_of_month.contains(&(d as i8));
    let dow_ok = cs.days_of_week.contains(&weekday_mon1(y, m, d));
    match (cs.dom_wildcard, cs.dow_wildcard) {
        (true, true) => true,
        (true, false) => dow_ok,
        (false, true) => dom_ok,
        (false, false) => dom_ok || dow_ok,
    }
}

fn scan_day_recurrence(
    sched: &ScheduleDecl,
    tz: &TzRules,
    cal: Option<&CalendarDecl>,
    probe_ts: i64,
    forward: bool,
    hour: u8,
    minute: u8,
    wd_filter: Option<&[i8]>,
) -> Option<i64> {
    let (ly, lm, ld, _, _, _) = tz.local_civil(probe_ts);
    let local_days = days_from_civil(ly, lm, ld);
    let lookback = if cal.is_some() { 31 } else { 1 };
    let mut nd_days = if forward { local_days - lookback } else { local_days + lookback };
    let step = if forward { 1 } else { -1 };
    let mut best: Option<i64> = None;
    let mut found_ed: Option<i64> = None;

    for _ in 0..400 {
        let (ny, nm, nd) = civil_from_days(nd_days);
        let wd_ok = wd_filter.is_none_or(|wds| wds.contains(&weekday_mon1(ny, nm, nd)));
        if wd_ok {
            if let Some((ey, em, ed)) = adjust_date(cal, &sched.on_holiday, ny, nm, nd) {
                let ed_days = days_from_civil(ey, em, ed);
                if let Some(fed) = found_ed {
                    if (forward && ed_days > fed + 1) || (!forward && ed_days < fed - 1) {
                        break;
                    }
                }
                if let Some(ts) = tz.resolve_civil(ey, em, ed, hour, minute, 0, &sched.dst) {
                    let ok = if forward { ts > probe_ts } else { ts < probe_ts };
                    if ok {
                        let better = best.is_none_or(|b| if forward { ts < b } else { ts > b });
                        if better {
                            best = Some(ts);
                            if found_ed.is_none() { found_ed = Some(ed_days); }
                        }
                    }
                }
            }
        }
        nd_days += step;
    }
    best
}

fn scan_month_recurrence(
    sched: &ScheduleDecl,
    tz: &TzRules,
    cal: Option<&CalendarDecl>,
    probe_ts: i64,
    forward: bool,
    rec: &RecurrenceKind,
) -> Option<i64> {
    let (ly, lm, _, _, _, _) = tz.local_civil(probe_ts);
    let (mut y, mut m) = step_month(ly, lm, if forward { -2 } else { 2 });
    let delta = if forward { 1 } else { -1 };
    let (hour, minute) = match rec {
        RecurrenceKind::MonthlyDay { at_hour, at_minute, .. }
        | RecurrenceKind::MonthlyLastDay { at_hour, at_minute, .. }
        | RecurrenceKind::MonthlyNthWeekday { at_hour, at_minute, .. } => {
            (at_hour.unwrap_or(0) as u8, at_minute.unwrap_or(0) as u8)
        }
        _ => return None,
    };

    for _ in 0..48 {
        let nominal = match rec {
            RecurrenceKind::MonthlyDay { day, .. } => {
                let clamped = (*day as u8).clamp(1, days_in_month(y, m));
                Some((y, m, clamped))
            }
            RecurrenceKind::MonthlyLastDay { .. } => Some((y, m, days_in_month(y, m))),
            RecurrenceKind::MonthlyNthWeekday { weekday, nth, .. } => {
                nth_weekday_in_month(y, m, weekday_num(weekday).unwrap_or(1), *nth)
            }
            _ => None,
        };
        if let Some((ny, nm, nd)) = nominal {
            if let Some((ey, em, ed)) = adjust_date(cal, &sched.on_holiday, ny, nm, nd) {
                if let Some(ts) = tz.resolve_civil(ey, em, ed, hour, minute, 0, &sched.dst) {
                    if (forward && ts > probe_ts) || (!forward && ts < probe_ts) {
                        return Some(ts);
                    }
                }
            }
        }
        let next = step_month(y, m, delta);
        y = next.0;
        m = next.1;
    }
    None
}

fn scan_interval_recurrence(
    tz: &TzRules,
    cal: Option<&CalendarDecl>,
    probe_ts: i64,
    forward: bool,
    step_secs: i64,
) -> Option<i64> {
    if step_secs <= 0 { return None; }
    let mut cand = if forward {
        probe_ts.div_euclid(step_secs).checked_add(1)?.checked_mul(step_secs)?
    } else {
        probe_ts.checked_sub(1)?.div_euclid(step_secs).checked_mul(step_secs)?
    };
    let Some(c) = cal else { return Some(cand); };
    let delta = if forward { step_secs } else { -step_secs };
    for _ in 0..200_000 {
        let (y, m, d, _, _, _) = tz.local_civil(cand);
        if is_business_day(c, y, m, d) { return Some(cand); }
        cand = cand.checked_add(delta)?;
    }
    None
}

fn scan_cron_recurrence(
    sched: &ScheduleDecl,
    tz: &TzRules,
    cal: Option<&CalendarDecl>,
    probe_ts: i64,
    forward: bool,
    cs: &CronSpec,
) -> Option<i64> {
    let (ly, lm, ld, _, _, _) = tz.local_civil(probe_ts);
    let local_days = days_from_civil(ly, lm, ld);
    let lookback = if cal.is_some() { 31 } else { 1 };
    let mut nd_days = if forward { local_days - lookback } else { local_days + lookback };
    let step = if forward { 1 } else { -1 };
    let mut best: Option<i64> = None;
    let mut found_ed: Option<i64> = None;

    for _ in 0..1500 {
        let (ny, nm, nd) = civil_from_days(nd_days);
        if cron_date_matches(cs, ny, nm, nd) {
            if let Some((ey, em, ed)) = adjust_date(cal, &sched.on_holiday, ny, nm, nd) {
                let ed_days = days_from_civil(ey, em, ed);
                if let Some(fed) = found_ed {
                    if (forward && ed_days > fed + 1) || (!forward && ed_days < fed - 1) {
                        break;
                    }
                }
                for &h in &cs.hours {
                    for &m in &cs.minutes {
                        if let Some(ts) = tz.resolve_civil(ey, em, ed, h as u8, m as u8, 0, &sched.dst) {
                            let ok = if forward { ts > probe_ts } else { ts < probe_ts };
                            if ok {
                                let better = best.is_none_or(|b| if forward { ts < b } else { ts > b });
                                if better {
                                    best = Some(ts);
                                    if found_ed.is_none() { found_ed = Some(ed_days); }
                                }
                            }
                        }
                    }
                }
            }
        }
        nd_days += step;
    }
    best
}

fn eval_recurrence(
    sched: &ScheduleDecl,
    rec: &RecurrenceSpec,
    tz: &TzRules,
    cal: Option<&CalendarDecl>,
    probe_ts: i64,
    forward: bool,
) -> Option<i64> {
    match &rec.kind {
        RecurrenceKind::Daily { at_hour, at_minute, .. } => scan_day_recurrence(
            sched, tz, cal, probe_ts, forward,
            at_hour.unwrap_or(0) as u8, at_minute.unwrap_or(0) as u8, None,
        ),
        RecurrenceKind::Weekly { weekdays, at_hour, at_minute, .. } => {
            let wds: Vec<i8> = weekdays.iter().filter_map(|w| weekday_num(w)).collect();
            scan_day_recurrence(
                sched, tz, cal, probe_ts, forward,
                at_hour.unwrap_or(0) as u8, at_minute.unwrap_or(0) as u8, Some(&wds),
            )
        }
        RecurrenceKind::MonthlyDay { .. }
        | RecurrenceKind::MonthlyLastDay { .. }
        | RecurrenceKind::MonthlyNthWeekday { .. } => {
            scan_month_recurrence(sched, tz, cal, probe_ts, forward, &rec.kind)
        }
        RecurrenceKind::Hourly { interval } => {
            scan_interval_recurrence(tz, cal, probe_ts, forward, interval.saturating_mul(3600))
        }
        RecurrenceKind::Minutely { interval } => {
            scan_interval_recurrence(tz, cal, probe_ts, forward, interval.saturating_mul(60))
        }
        RecurrenceKind::Cron { expr, spec } => {
            if let Some(cs) = spec {
                scan_cron_recurrence(sched, tz, cal, probe_ts, forward, cs)
            } else {
                let parsed = cron::parse(expr).ok()?;
                scan_cron_recurrence(sched, tz, cal, probe_ts, forward, &parsed)
            }
        }
    }
}

/// Computes the next occurrence strictly after `probe_ts` (Unix seconds).
pub fn next_after(
    sched: &ScheduleDecl,
    tz: &TzRules,
    cal: Option<&CalendarDecl>,
    probe_ts: i64,
) -> Option<i64> {
    sched.recurrence.iter().chain(sched.extra_recurrences.iter())
        .filter_map(|r| eval_recurrence(sched, r, tz, cal, probe_ts, true))
        .min()
}

/// Computes the previous occurrence strictly before `probe_ts` (Unix seconds).
pub fn prev_before(
    sched: &ScheduleDecl,
    tz: &TzRules,
    cal: Option<&CalendarDecl>,
    probe_ts: i64,
) -> Option<i64> {
    sched.recurrence.iter().chain(sched.extra_recurrences.iter())
        .filter_map(|r| eval_recurrence(sched, r, tz, cal, probe_ts, false))
        .max()
}

/// Resolves the [`TzRules`] for a schedule declaration using `ir.timezones` and `ir.default_timezone`.
pub fn resolve_schedule_zone(ir: &TemporalIr, sched: &ScheduleDecl) -> TzRules {
    if let Some(ref z) = sched.resolved_zone { return TzRules::load(z); }
    match &sched.zone {
        Some(ZoneRef::Iana(z)) => TzRules::load(z),
        Some(ZoneRef::Alias(a)) => {
            let iana = ir.find_timezone(a).map_or(a.as_str(), |t| t.iana.as_str());
            TzRules::load(iana)
        }
        None => match ir.default_timezone.as_deref() {
            Some(dtz) => TzRules::load(ir.find_timezone(dtz).map_or(dtz, |t| t.iana.as_str())),
            None => TzRules::utc(),
        },
    }
}

fn check_probe(
    sched: &ScheduleDecl,
    tz: &TzRules,
    cal: Option<&CalendarDecl>,
    probe_ts: i64,
    host: &mut SimHost,
    step_idx: usize,
    invariants_checked: &mut usize,
    failures: &mut Vec<SimFailure>,
) -> bool {
    let mut ok = true;
    *invariants_checked += 1;
    if let Some(n) = next_after(sched, tz, cal, probe_ts) {
        if n <= probe_ts {
            let reason = format!("next_after not strictly > probe: probe={probe_ts}, next={n}");
            failures.push(SimFailure { step: step_idx, target: sched.name.clone(), reason: reason.clone() });
            host.record_event("dst_violation", &sched.name, vec![probe_ts.to_string(), n.to_string()], reason, None);
            ok = false;
        } else if let Some(b) = prev_before(sched, tz, cal, n) {
            if b >= n || b > probe_ts {
                let reason = format!("prev_before(next) round-trip violated: probe={probe_ts}, back={b}, next={n}");
                failures.push(SimFailure { step: step_idx, target: sched.name.clone(), reason: reason.clone() });
                host.record_event("dst_violation", &sched.name, vec![probe_ts.to_string(), b.to_string(), n.to_string()], reason, None);
                ok = false;
            }
        }
    }
    *invariants_checked += 1;
    if let Some(p) = prev_before(sched, tz, cal, probe_ts) {
        if p >= probe_ts {
            let reason = format!("prev_before not strictly < probe: probe={probe_ts}, prev={p}");
            failures.push(SimFailure { step: step_idx, target: sched.name.clone(), reason: reason.clone() });
            host.record_event("dst_violation", &sched.name, vec![probe_ts.to_string(), p.to_string()], reason, None);
            ok = false;
        } else if let Some(f) = next_after(sched, tz, cal, p) {
            if f <= p || f < probe_ts {
                let reason = format!("next_after(prev) round-trip violated: prev={p}, fwd={f}, probe={probe_ts}");
                failures.push(SimFailure { step: step_idx, target: sched.name.clone(), reason: reason.clone() });
                host.record_event("dst_violation", &sched.name, vec![p.to_string(), f.to_string(), probe_ts.to_string()], reason, None);
                ok = false;
            }
        }
    }
    ok
}

/// Verifies all `DstLaw` declarations (or all schedules over 2024..=2027) on `host`.
pub fn run_jiff_dst_sim(ir: &TemporalIr, host: &mut SimHost, steps: usize) -> SimReport {
    let start = Instant::now();
    let mut failures = Vec::new();
    let mut steps_executed = 0usize;
    let mut invariants_checked = 0usize;

    let mut laws: Vec<(String, i64, i64)> = ir.dst_laws().into_iter().filter_map(|l| {
        if let LawKind::DstLaw { schedule, start_year, end_year, exclude_end, .. } = &l.kind {
            let end_y = if *exclude_end { end_year - 1 } else { *end_year };
            Some((schedule.clone(), *start_year, end_y))
        } else {
            None
        }
    }).collect();

    if laws.is_empty() {
        if ir.schedules.is_empty() {
            failures.push(SimFailure {
                step: 0,
                target: ir.name.clone(),
                reason: "no dst_laws or schedules declared".to_string(),
            });
            return finish_report(ir, host, steps_executed, invariants_checked, failures, start);
        }
        for s in &ir.schedules { laws.push((s.name.clone(), 2024, 2027)); }
    }

    let random_per_law = if steps == 0 { 0 } else { (steps / laws.len()).max(1) };

    for (sched_name, start_y, end_y) in laws {
        let Some(sched) = ir.find_schedule(&sched_name) else {
            let reason = format!("unknown schedule `{sched_name}` referenced by dst_law");
            failures.push(SimFailure { step: steps_executed, target: sched_name.clone(), reason });
            host.record_event("dst_law", &sched_name, vec![format!("{start_y}..={end_y}"), "0".to_string()], "fail", None);
            continue;
        };
        if start_y > end_y {
            let reason = format!("empty dst_law year range {start_y}..={end_y} for `{sched_name}`");
            failures.push(SimFailure { step: steps_executed, target: sched_name.clone(), reason });
            host.record_event("dst_law", &sched_name, vec![format!("{start_y}..={end_y}"), "0".to_string()], "fail", None);
            continue;
        }
        let tz = resolve_schedule_zone(ir, sched);
        let cal = sched.business_days.as_deref().and_then(|c| ir.find_calendar(c));
        let start_ts = days_from_civil(start_y as i32, 1, 1) * 86_400;
        let end_ts = days_from_civil(end_y as i32, 12, 31) * 86_400 + 86_399;

        let mut anchors = tz.transitions_in_range(start_ts, end_ts);
        for y in (start_y as i32)..=(end_y as i32) {
            for &(m, d) in &[(1u8, 1u8), (3, 15), (7, 1), (11, 1)] {
                if let Some(ts) = tz.resolve_civil(y, m, d, 2, 0, 0, "compatible") {
                    anchors.push(ts);
                }
            }
        }
        let mut probes = Vec::with_capacity(anchors.len() * PROBE_DELTAS.len() + random_per_law);
        for anchor in anchors {
            for &delta in PROBE_DELTAS {
                probes.push(anchor.saturating_add(delta));
            }
        }
        for _ in 0..random_per_law {
            let mut ts = host.rng.gen_i64_range(start_ts, end_ts);
            if host.faults.should_inject(FaultKind::ClockJump, &mut host.rng) {
                let jump = host.rng.gen_i64_range(-7200, 7200);
                ts = ts.saturating_add(jump).clamp(start_ts, end_ts);
                host.faults_injected += 1;
                host.clock.jump_to(ts.saturating_mul(1_000_000_000));
                host.record_event(
                    "clock_jump",
                    &sched.name,
                    vec![jump.to_string(), ts.to_string()],
                    "injected",
                    Some(FaultKind::ClockJump),
                );
            }
            probes.push(ts);
        }

        let mut law_ok = true;
        let law_probes = probes.len();
        for probe_ts in probes {
            steps_executed += 1;
            host.step_counter += 1;
            host.clock.jump_to(probe_ts.saturating_mul(1_000_000_000));
            if !check_probe(sched, &tz, cal, probe_ts, host, steps_executed, &mut invariants_checked, &mut failures) {
                law_ok = false;
            }
        }
        host.record_event(
            "dst_law",
            &sched.name,
            vec![format!("{start_y}..={end_y}"), law_probes.to_string()],
            if law_ok { "ok" } else { "fail" },
            None,
        );
    }

    finish_report(ir, host, steps_executed, invariants_checked, failures, start)
}

fn finish_report(
    ir: &TemporalIr,
    host: &SimHost,
    steps_executed: usize,
    invariants_checked: usize,
    failures: Vec<SimFailure>,
    start: Instant,
) -> SimReport {
    SimReport {
        domain: host.trace.domain.clone(),
        module: ir.name.clone(),
        seed: host.rng.seed(),
        steps_executed,
        faults_injected: host.faults_injected,
        invariants_checked,
        passed: failures.is_empty(),
        failures,
        trace_sha256: host.trace.canonical_digest().sha256,
        trace: host.trace.clone(),
        elapsed_us: start.elapsed().as_micros() as u64,
    }
}
