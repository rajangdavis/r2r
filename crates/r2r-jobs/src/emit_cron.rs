use crate::emit::rust_str_lit;
use crate::ir::{JobsBackend, JobsIr};
use std::fmt::Write as _;

fn validate_cron_field(field: &str, label: &str, min: u32, max: u32) -> Result<(), String> {
    if field.is_empty() {
        return Err(format!("empty cron {label} field"));
    }
    let span = max - min + 1;
    for part in field.split(',') {
        if part.is_empty() {
            return Err(format!("empty list item in cron {label} field `{field}`"));
        }
        let (base, step_opt) = match part.split_once('/') {
            Some((b, s)) => {
                let step = s.parse::<u32>().map_err(|_| {
                    format!("invalid step `{s}` in cron {label} field `{part}`")
                })?;
                if step == 0 || step > span {
                    return Err(format!(
                        "step {step} out of range 1..={span} in cron {label} field `{part}`"
                    ));
                }
                (b, Some(step))
            }
            None => (part, None),
        };
        if base == "*" {
            continue;
        }
        if let Some((lo_s, hi_s)) = base.split_once('-') {
            let lo = lo_s.parse::<u32>().map_err(|_| {
                format!("invalid range start `{lo_s}` in cron {label} field `{part}`")
            })?;
            let hi = hi_s.parse::<u32>().map_err(|_| {
                format!("invalid range end `{hi_s}` in cron {label} field `{part}`")
            })?;
            if lo < min || hi > max || lo > hi {
                return Err(format!(
                    "range {lo}-{hi} out of bounds {min}..={max} in cron {label} field"
                ));
            }
        } else {
            if step_opt.is_some() {
                return Err(format!(
                    "step requires `*` or range in cron {label} field `{part}`"
                ));
            }
            let val = base.parse::<u32>().map_err(|_| {
                format!("invalid value `{base}` in cron {label} field `{part}`")
            })?;
            if val < min || val > max {
                return Err(format!(
                    "value {val} out of bounds {min}..={max} in cron {label} field"
                ));
            }
        }
    }
    Ok(())
}

/// Compile-time validate a 5-field UTC cron schedule (`minute hour dom month dow`).
pub fn validate_cron_schedule(expr: &str) -> Result<(), String> {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return Err(format!(
            "cron schedule `{expr}` must have exactly 5 whitespace-separated fields (minute hour dom month dow), found {}",
            parts.len()
        ));
    }
    validate_cron_field(parts[0], "minute", 0, 59)?;
    validate_cron_field(parts[1], "hour", 0, 23)?;
    validate_cron_field(parts[2], "day-of-month", 1, 31)?;
    validate_cron_field(parts[3], "month", 1, 12)?;
    validate_cron_field(parts[4], "day-of-week", 0, 7)?;
    Ok(())
}

/// Emit zero-dependency UTC 5-field `CronExpr`, `CRON_SCHEDULES`, `CronRunner`, and `spawn_cron_loop`.
pub(crate) fn emit_cron_runtime(ir: &JobsIr, out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub const CRON_SCHEDULES: &[(&str, &str, &str, &str)] = &[");
    for cron in &ir.crons {
        let _ = writeln!(
            out,
            "    ({}, {}, {}, {}),",
            rust_str_lit(&cron.name),
            rust_str_lit(&cron.schedule),
            rust_str_lit(&cron.job),
            rust_str_lit(&cron.payload_json),
        );
    }
    let _ = writeln!(out, "];");
    let _ = writeln!(out);

    let _ = writeln!(out, "/// Pure-arithmetic UTC calendar breakdown using Howard Hinnant's civil-from-days.");
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub fn utc_parts_from_unix(unix_secs: i64) -> (i64, u32, u32, u32, u32, u32) {{");
    let _ = writeln!(out, "    let days = unix_secs.div_euclid(86_400);");
    let _ = writeln!(out, "    let sod = unix_secs.rem_euclid(86_400) as u32;");
    let _ = writeln!(out, "    let hour = sod / 3600;");
    let _ = writeln!(out, "    let minute = (sod % 3600) / 60;");
    let _ = writeln!(out, "    let dow = (days + 4).rem_euclid(7) as u32;");
    let _ = writeln!(out, "    let z = days + 719_468;");
    let _ = writeln!(out, "    let era = if z >= 0 {{ z }} else {{ z - 146_096 }} / 146_097;");
    let _ = writeln!(out, "    let doe = (z - era * 146_097) as u64;");
    let _ = writeln!(out, "    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;");
    let _ = writeln!(out, "    let y = (yoe as i64) + era * 400;");
    let _ = writeln!(out, "    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);");
    let _ = writeln!(out, "    let mp = (5 * doy + 2) / 153;");
    let _ = writeln!(out, "    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;");
    let _ = writeln!(out, "    let month = (if mp < 10 {{ mp + 3 }} else {{ mp - 9 }}) as u32;");
    let _ = writeln!(out, "    let year = y + if month <= 2 {{ 1 }} else {{ 0 }};");
    let _ = writeln!(out, "    (year, month, day, hour, minute, dow)");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let _ = writeln!(out, "#[derive(Debug, Clone, PartialEq, Eq)]");
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub struct CronExpr {{");
    let _ = writeln!(out, "    minutes: u64,");
    let _ = writeln!(out, "    hours: u32,");
    let _ = writeln!(out, "    doms: u32,");
    let _ = writeln!(out, "    months: u16,");
    let _ = writeln!(out, "    dows: u8,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let _ = writeln!(out, "#[allow(dead_code)]\nfn parse_cron_mask(field: &str, min: u32, max: u32, wrap_seven: bool) -> Result<u64, String> {{");
    let _ = writeln!(out, "    if field.is_empty() {{ return Err(\"empty cron field\".to_string()); }}");
    let _ = writeln!(out, "    let span = max - min + 1;");
    let _ = writeln!(out, "    let mut mask = 0u64;");
    let _ = writeln!(out, "    for part in field.split(',') {{");
    let _ = writeln!(out, "        if part.is_empty() {{ return Err(format!(\"empty cron list item in {{field}}\")); }}");
    let _ = writeln!(out, "        let (base, step) = match part.split_once('/') {{");
    let _ = writeln!(out, "            Some((b, s)) => {{");
    let _ = writeln!(out, "                let n = s.parse::<u32>().map_err(|_| format!(\"invalid cron step {{s}}\"))?;");
    let _ = writeln!(out, "                if n == 0 || n > span {{ return Err(format!(\"cron step {{n}} out of bounds\")); }}");
    let _ = writeln!(out, "                (b, Some(n))");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "            None => (part, None),");
    let _ = writeln!(out, "        }};");
    let _ = writeln!(out, "        let (lo, hi) = if base == \"*\" {{");
    let _ = writeln!(out, "            (min, max)");
    let _ = writeln!(out, "        }} else if let Some((a, b)) = base.split_once('-') {{");
    let _ = writeln!(out, "            let lo = a.parse::<u32>().map_err(|_| format!(\"invalid cron start {{a}}\"))?;");
    let _ = writeln!(out, "            let hi = b.parse::<u32>().map_err(|_| format!(\"invalid cron end {{b}}\"))?;");
    let _ = writeln!(out, "            if lo < min || hi > max || lo > hi {{ return Err(format!(\"cron range {{lo}}-{{hi}} out of bounds\")); }}");
    let _ = writeln!(out, "            (lo, hi)");
    let _ = writeln!(out, "        }} else {{");
    let _ = writeln!(out, "            if step.is_some() {{ return Err(format!(\"cron step requires wildcard or range in {{part}}\")); }}");
    let _ = writeln!(out, "            let v = base.parse::<u32>().map_err(|_| format!(\"invalid cron value {{base}}\"))?;");
    let _ = writeln!(out, "            if v < min || v > max {{ return Err(format!(\"cron value {{v}} out of bounds\")); }}");
    let _ = writeln!(out, "            (v, v)");
    let _ = writeln!(out, "        }};");
    let _ = writeln!(out, "        let mut cur = lo;");
    let _ = writeln!(out, "        let inc = step.unwrap_or(1);");
    let _ = writeln!(out, "        while cur <= hi {{");
    let _ = writeln!(out, "            let bit = if wrap_seven && cur == 7 {{ 0 }} else {{ cur }};");
    let _ = writeln!(out, "            mask |= 1u64 << bit;");
    let _ = writeln!(out, "            cur = cur.saturating_add(inc);");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    Ok(mask)");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "impl CronExpr {{");
    let _ = writeln!(out, "    pub fn parse(expr: &str) -> Result<Self, String> {{");
    let _ = writeln!(out, "        let parts: Vec<&str> = expr.split_whitespace().collect();");
    let _ = writeln!(out, "        if parts.len() != 5 {{");
    let _ = writeln!(out, "            return Err(format!(\"expected 5 cron fields, got {{}}\", parts.len()));");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        Ok(Self {{");
    let _ = writeln!(out, "            minutes: parse_cron_mask(parts[0], 0, 59, false)?,");
    let _ = writeln!(out, "            hours: parse_cron_mask(parts[1], 0, 23, false)? as u32,");
    let _ = writeln!(out, "            doms: parse_cron_mask(parts[2], 1, 31, false)? as u32,");
    let _ = writeln!(out, "            months: parse_cron_mask(parts[3], 1, 12, false)? as u16,");
    let _ = writeln!(out, "            dows: parse_cron_mask(parts[4], 0, 7, true)? as u8,");
    let _ = writeln!(out, "        }})");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    pub fn matches_unix(&self, unix_secs: i64) -> bool {{");
    let _ = writeln!(out, "        let (_year, month, day, hour, minute, dow) = utc_parts_from_unix(unix_secs);");
    let _ = writeln!(out, "        ((self.minutes >> minute) & 1) == 1");
    let _ = writeln!(out, "            && ((self.hours >> hour) & 1) == 1");
    let _ = writeln!(out, "            && ((self.doms >> day) & 1) == 1");
    let _ = writeln!(out, "            && ((self.months >> month) & 1) == 1");
    let _ = writeln!(out, "            && ((self.dows >> dow) & 1) == 1");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let _ = writeln!(out, "#[derive(Debug, Clone)]\n#[allow(dead_code)]");
    let _ = writeln!(out, "struct CronEntry {{");
    let _ = writeln!(out, "    name: String,");
    let _ = writeln!(out, "    expr: CronExpr,");
    let _ = writeln!(out, "    job: String,");
    let _ = writeln!(out, "    payload_json: String,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let _ = writeln!(out, "#[derive(Debug, Default, Clone)]");
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub struct CronRunner {{");
    let _ = writeln!(out, "    entries: Vec<CronEntry>,");
    let _ = writeln!(out, "    last_minute_fired: std::collections::BTreeMap<String, i64>,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "impl CronRunner {{");
    let _ = writeln!(out, "    pub fn from_declared() -> Result<Self, String> {{");
    let _ = writeln!(out, "        Self::new(CRON_SCHEDULES.to_vec())");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    pub fn new(specs: Vec<(&str, &str, &str, &str)>) -> Result<Self, String> {{");
    let _ = writeln!(out, "        let mut entries = Vec::with_capacity(specs.len());");
    let _ = writeln!(out, "        for (name, schedule, job, payload) in specs {{");
    let _ = writeln!(out, "            entries.push(CronEntry {{");
    let _ = writeln!(out, "                name: name.to_string(),");
    let _ = writeln!(out, "                expr: CronExpr::parse(schedule)?,");
    let _ = writeln!(out, "                job: job.to_string(),");
    let _ = writeln!(out, "                payload_json: payload.to_string(),");
    let _ = writeln!(out, "            }});");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        Ok(Self {{ entries, last_minute_fired: std::collections::BTreeMap::new() }})");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    pub fn due_at(&mut self, unix_secs: i64) -> Vec<(String, String, String)> {{");
    let _ = writeln!(out, "        let bucket = unix_secs.div_euclid(60);");
    let _ = writeln!(out, "        let mut due = Vec::new();");
    let _ = writeln!(out, "        for entry in &self.entries {{");
    let _ = writeln!(out, "            if self.last_minute_fired.get(&entry.name) == Some(&bucket) {{ continue; }}");
    let _ = writeln!(out, "            if entry.expr.matches_unix(unix_secs) {{");
    let _ = writeln!(out, "                self.last_minute_fired.insert(entry.name.clone(), bucket);");
    let _ = writeln!(out, "                due.push((entry.name.clone(), entry.job.clone(), entry.payload_json.clone()));");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        due");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    pub fn tick_memory(&mut self, queue: &mut JobQueue, unix_secs: i64) -> Vec<u64> {{");
    let _ = writeln!(out, "        let mut ids = Vec::new();");
    let _ = writeln!(out, "        for (_name, job, payload) in self.due_at(unix_secs) {{");
    let _ = writeln!(out, "            ids.push(queue.enqueue(job_queue_name(&job), &job, payload, job_max_retries(&job)));");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        ids");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let await_kw = if matches!(ir.backend, JobsBackend::Mysql | JobsBackend::Postgres) { ".await" } else { "" };
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub fn spawn_cron_loop(");
    let _ = writeln!(out, "    store: DurableJobStore,");
    let _ = writeln!(out, "    mut shutdown: ::tokio::sync::watch::Receiver<bool>,");
    let _ = writeln!(out, ") -> ::tokio::task::JoinHandle<()> {{");
    let _ = writeln!(out, "    ::tokio::spawn(async move {{");
    let _ = writeln!(out, "        let Ok(mut runner) = CronRunner::from_declared() else {{ return; }};");
    let _ = writeln!(out, "        loop {{");
    let _ = writeln!(out, "            if *shutdown.borrow() {{ break; }}");
    let _ = writeln!(out, "            let now = now_unix_secs();");
    let _ = writeln!(out, "            let bucket = now.div_euclid(60);");
    let _ = writeln!(out, "            for (cron_name, job_name, payload_json) in runner.due_at(now) {{");
    let _ = writeln!(out, "                if let Ok(true) = store.record_cron_run(&cron_name, bucket, now){await_kw} {{");
    let _ = writeln!(out, "                    let _ = store.enqueue(job_queue_name(&job_name), &job_name, &payload_json, job_max_retries(&job_name), 0){await_kw};");
    let _ = writeln!(out, "                }}");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "            ::tokio::select! {{");
    let _ = writeln!(out, "                _ = ::tokio::time::sleep(std::time::Duration::from_secs(1)) => {{}}");
    let _ = writeln!(out, "                changed = shutdown.changed() => {{");
    let _ = writeln!(out, "                    if changed.is_err() || *shutdown.borrow() {{ break; }}");
    let _ = writeln!(out, "                }}");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }})");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}
