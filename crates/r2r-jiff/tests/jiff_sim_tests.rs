use std::path::Path;

use r2r_ir::sim::{FaultKind, FaultProfile, SimHost};
use r2r_jiff::sim::{
    is_business_day, is_holiday, next_after, prev_before, resolve_schedule_zone, run_jiff_dst_sim,
};
use r2r_jiff::tzif::{days_from_civil, TzRules};

fn load_fixture(rel: &str) -> r2r_jiff::TemporalIr {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures/jiff_dsl/examples").join(rel);
    let src = std::fs::read_to_string(&path).expect("fixture readable");
    r2r_jiff::compile(rel, &src).expect("fixture compiles cleanly")
}

fn utc_ts(y: i32, m: u8, d: u8, hh: u8, mm: u8, ss: u8, off_hours: i64) -> i64 {
    days_from_civil(y, m, d) * 86_400 + i64::from(hh) * 3600 + i64::from(mm) * 60 + i64::from(ss)
        - off_hours * 3600
}

#[test]
fn billing_sla_all_six_dst_laws_pass_and_are_deterministic() {
    let ir = load_fixture("billing_sla.rbst");
    assert_eq!(ir.dst_laws().len(), 6);

    let mut host1 = SimHost::new("jiff", &ir.name, 42, FaultProfile::none());
    let rep1 = run_jiff_dst_sim(&ir, &mut host1, 120);
    assert!(rep1.passed, "expected pass, failures: {:?}", rep1.failures);
    assert!(rep1.steps_executed > 0);
    assert!(rep1.invariants_checked > 0);
    assert!(rep1.failures.is_empty());
    assert_eq!(rep1.trace.events.len(), 6);

    let mut host2 = SimHost::new("jiff", &ir.name, 42, FaultProfile::none());
    let rep2 = run_jiff_dst_sim(&ir, &mut host2, 120);
    assert_eq!(rep1.trace_sha256, rep2.trace_sha256);
    assert_eq!(rep1.steps_executed, rep2.steps_executed);
    assert_eq!(rep1.invariants_checked, rep2.invariants_checked);

    let faults = FaultProfile::with_faults(vec![FaultKind::ClockJump], 500);
    let mut host3 = SimHost::new("jiff", &ir.name, 99, faults);
    let rep3 = run_jiff_dst_sim(&ir, &mut host3, 120);
    assert!(rep3.passed, "clock-jump sim failed: {:?}", rep3.failures);
    assert!(rep3.faults_injected > 0);
}

#[test]
fn oncall_cron_all_five_dst_laws_pass() {
    let ir = load_fixture("oncall_cron.rbst");
    assert_eq!(ir.dst_laws().len(), 5);

    let mut host = SimHost::new("jiff", &ir.name, 7, FaultProfile::none());
    let rep = run_jiff_dst_sim(&ir, &mut host, 100);
    assert!(rep.passed, "expected pass, failures: {:?}", rep.failures);
    assert!(rep.steps_executed > 0);
    assert!(rep.invariants_checked > 0);
    assert!(rep.failures.is_empty());
}

#[test]
fn spot_check_ny_dst_gap_fold_and_holidays() {
    let ir = load_fixture("billing_sla.rbst");
    let cal = ir.find_calendar("us_business").expect("us_business");

    assert!(is_holiday(cal, 2026, 7, 3));
    assert!(!is_business_day(cal, 2026, 7, 3));
    assert!(is_holiday(cal, 2021, 12, 31));
    assert!(is_holiday(cal, 2026, 5, 25));
    assert!(is_holiday(cal, 2026, 11, 26));
    assert!(is_holiday(cal, 2026, 6, 19));
    assert!(is_business_day(cal, 2026, 11, 25));

    let compat = ir.find_schedule("compat_0230").unwrap();
    let tz = resolve_schedule_zone(&ir, compat);
    let from_spring = utc_ts(2026, 3, 8, 1, 30, 0, -5);
    assert_eq!(next_after(compat, &tz, None, from_spring), Some(utc_ts(2026, 3, 8, 3, 30, 0, -4)));
    assert_eq!(
        prev_before(compat, &tz, None, utc_ts(2026, 3, 8, 4, 0, 0, -4)),
        Some(utc_ts(2026, 3, 8, 3, 30, 0, -4)),
    );

    let strict = ir.find_schedule("strict_0230").unwrap();
    assert_eq!(next_after(strict, &tz, None, from_spring), Some(utc_ts(2026, 3, 9, 2, 30, 0, -4)));

    let from_fall = utc_ts(2026, 11, 1, 0, 30, 0, -4);
    let fall_earlier = ir.find_schedule("fall_earlier").unwrap();
    let fall_later = ir.find_schedule("fall_later").unwrap();
    let strict_reject = ir.find_schedule("strict_reject").unwrap();
    assert_eq!(next_after(fall_earlier, &tz, None, from_fall), Some(utc_ts(2026, 11, 1, 1, 30, 0, -4)));
    assert_eq!(next_after(fall_later, &tz, None, from_fall), Some(utc_ts(2026, 11, 1, 1, 30, 0, -5)));
    assert_eq!(next_after(strict_reject, &tz, None, from_fall), Some(utc_ts(2026, 11, 2, 1, 30, 0, -5)));

    let daily_billing = ir.find_schedule("daily_billing").unwrap();
    assert_eq!(
        next_after(daily_billing, &tz, Some(cal), utc_ts(2026, 7, 2, 3, 0, 0, -4)),
        Some(utc_ts(2026, 7, 6, 2, 30, 0, -4)),
    );
}

#[test]
fn spot_check_uk_bst_and_fallback_rules() {
    let ir = load_fixture("oncall_cron.rbst");

    let probe = ir.find_schedule("uk_daily_bst_probe").unwrap();
    let uk_tz = resolve_schedule_zone(&ir, probe);
    assert_eq!(
        next_after(probe, &uk_tz, None, utc_ts(2026, 3, 29, 0, 30, 0, 0)),
        Some(utc_ts(2026, 3, 30, 1, 30, 0, 1)),
    );
    assert_eq!(
        next_after(probe, &uk_tz, None, utc_ts(2026, 10, 25, 0, 30, 0, 1)),
        Some(utc_ts(2026, 10, 25, 1, 30, 0, 1)),
    );

    let handover = ir.find_schedule("uk_weekday_handover").unwrap();
    assert_eq!(
        next_after(handover, &uk_tz, None, utc_ts(2026, 3, 27, 2, 0, 0, 0)),
        Some(utc_ts(2026, 3, 30, 1, 30, 0, 1)),
    );

    let tokyo = ir.find_schedule("tokyo_heartbeat").unwrap();
    let tokyo_tz = resolve_schedule_zone(&ir, tokyo);
    assert_eq!(
        next_after(tokyo, &tokyo_tz, None, utc_ts(2026, 3, 8, 0, 5, 0, 9)),
        Some(utc_ts(2026, 3, 8, 0, 15, 0, 9)),
    );
    assert_eq!(
        prev_before(tokyo, &tokyo_tz, None, utc_ts(2026, 3, 8, 0, 15, 0, 9)),
        Some(utc_ts(2026, 3, 8, 0, 0, 0, 9)),
    );

    let ny_fb = TzRules::fallback("America/New_York");
    assert_eq!(ny_fb.resolve_civil(2026, 3, 8, 2, 30, 0, "compatible"), Some(utc_ts(2026, 3, 8, 3, 30, 0, -4)));
    assert_eq!(ny_fb.resolve_civil(2026, 3, 8, 2, 30, 0, "skip_gap"), None);
    assert_eq!(ny_fb.resolve_civil(2026, 11, 1, 1, 30, 0, "earlier"), Some(utc_ts(2026, 11, 1, 1, 30, 0, -4)));
    assert_eq!(ny_fb.resolve_civil(2026, 11, 1, 1, 30, 0, "later"), Some(utc_ts(2026, 11, 1, 1, 30, 0, -5)));
    let uk_fb = TzRules::fallback("Europe/London");
    assert_eq!(uk_fb.resolve_civil(2026, 3, 29, 1, 30, 0, "skip_gap"), None);
    assert_eq!(uk_fb.resolve_civil(2026, 10, 25, 1, 30, 0, "skip_gap"), Some(utc_ts(2026, 10, 25, 1, 30, 0, 1)));
}
