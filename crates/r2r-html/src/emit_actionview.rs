use crate::emit_helpers::as_str_ref;
use crate::emit_tags::{emit_attr_list_pub, push_esc_pub, push_lit_pub};
use crate::ir::{BlockTagAttr, HtmlIr, TemplateNode, ViewHelperKind};
use crate::template::{is_literal_arg, unquote_literal};

/// Zero-dependency Rails 8.1 ActionView standard view helper runtime functions.
pub(crate) const VIEW_HELPER_RUNTIME: &str = r##"
#[allow(dead_code)]
fn r2r_format_int_delim(int_part: &str, delimiter: &str) -> String {
    if delimiter.is_empty() || int_part.len() <= 3 { return int_part.to_string(); }
    let mut out = String::with_capacity(int_part.len() + int_part.len() / 3 * delimiter.len());
    let rem = int_part.len() % 3;
    if rem > 0 { out.push_str(&int_part[..rem]); }
    let mut pos = rem;
    while pos < int_part.len() {
        if pos > 0 { out.push_str(delimiter); }
        out.push_str(&int_part[pos..pos + 3]);
        pos += 3;
    }
    out
}

#[allow(dead_code)]
pub fn r2r_number_to_delimited(raw: &str, delimiter: &str, separator: &str) -> String {
    let s = raw.trim();
    let Ok(v) = s.parse::<f64>() else { return raw.to_string(); };
    if !v.is_finite() { return raw.to_string(); }
    let (neg, body) = match s.strip_prefix('-') { Some(r) => (true, r), None => (false, s.strip_prefix('+').unwrap_or(s)) };
    let (int_p, frac_p) = match body.split_once('.') { Some((a, b)) => (a, Some(b)), None => (body, None) };
    if !int_p.bytes().all(|b| b.is_ascii_digit()) || frac_p.is_some_and(|f| !f.bytes().all(|b| b.is_ascii_digit())) { return raw.to_string(); }
    let mut out = String::new();
    if neg { out.push('-'); }
    out.push_str(&r2r_format_int_delim(int_p, delimiter));
    if let Some(frac) = frac_p { out.push_str(separator); out.push_str(frac); }
    out
}

#[allow(dead_code)]
pub fn r2r_number_to_currency(raw: &str, unit: &str, precision: usize, delimiter: &str, separator: &str, fmt: &str) -> String {
    let Ok(val) = raw.trim().parse::<f64>() else { return raw.to_string(); };
    if !val.is_finite() { return raw.to_string(); }
    let neg = val < 0.0;
    let fixed = format!("{:.prec$}", val.abs(), prec = precision);
    let formatted = match fixed.split_once('.') {
        Some((i, f)) => format!("{}{}{}", r2r_format_int_delim(i, delimiter), separator, f),
        None => r2r_format_int_delim(&fixed, delimiter),
    };
    let body = fmt.replace("%u", unit).replace("%n", &formatted);
    if neg { format!("-{body}") } else { body }
}

#[allow(dead_code)]
pub fn r2r_number_to_percentage(raw: &str, precision: usize, delimiter: &str, separator: &str) -> String {
    let Ok(val) = raw.trim().parse::<f64>() else { return raw.to_string(); };
    if !val.is_finite() { return raw.to_string(); }
    let neg = val < 0.0;
    let fixed = format!("{:.prec$}", val.abs(), prec = precision);
    let formatted = match fixed.split_once('.') {
        Some((i, f)) => format!("{}{}{}", r2r_format_int_delim(i, delimiter), separator, f),
        None => r2r_format_int_delim(&fixed, delimiter),
    };
    if neg { format!("-{formatted}%") } else { format!("{formatted}%") }
}

#[allow(dead_code)]
pub fn r2r_number_to_human_size(raw: &str, precision: usize) -> String {
    let Ok(bytes) = raw.trim().parse::<f64>() else { return raw.to_string(); };
    if !bytes.is_finite() || bytes < 0.0 { return raw.to_string(); }
    if bytes < 1024.0 {
        let n = bytes.round() as u64;
        return if n == 1 { "1 Byte".to_string() } else { format!("{n} Bytes") };
    }
    let units = ["KB", "MB", "GB", "TB"];
    let mut v = bytes / 1024.0;
    let mut idx = 0usize;
    while v >= 1024.0 && idx + 1 < units.len() { v /= 1024.0; idx += 1; }
    let s = format!("{:.prec$}", v, prec = precision);
    let trimmed = if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.') } else { s.as_str() };
    format!("{trimmed} {}", units[idx])
}

#[allow(dead_code)]
fn r2r_days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

#[allow(dead_code)]
fn r2r_parse_timestamp_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if let Ok(ts) = s.parse::<i64>() { return Some(ts); }
    if !s.is_ascii() || s.len() < 10 { return None; }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' { return None; }
    let y: i64 = s[0..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) { return None; }
    let mut secs = r2r_days_from_civil(y, m, d) * 86400;
    if s.len() >= 16 && (b[10] == b'T' || b[10] == b' ') && b[13] == b':' {
        let hh: i64 = s[11..13].parse().ok()?;
        let mm: i64 = s[14..16].parse().ok()?;
        let ss: i64 = if s.len() >= 19 && b[16] == b':' { s[17..19].parse().unwrap_or(0) } else { 0 };
        secs += hh * 3600 + mm * 60 + ss;
    }
    Some(secs)
}

#[allow(dead_code)]
pub fn r2r_time_ago_in_words(raw: &str, now_raw: Option<&str>) -> String {
    let Some(ts) = r2r_parse_timestamp_secs(raw) else { return raw.to_string(); };
    let now = now_raw.and_then(r2r_parse_timestamp_secs).unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
    });
    let diff = (now - ts).unsigned_abs();
    let mins = (diff + 30) / 60;
    if diff < 30 || mins == 0 { return "less than a minute".to_string(); }
    if mins == 1 { return "1 minute".to_string(); }
    if mins <= 44 { return format!("{mins} minutes"); }
    if mins <= 89 { return "about 1 hour".to_string(); }
    if mins <= 1439 { return format!("about {} hours", (mins + 30) / 60); }
    if mins <= 2519 { return "1 day".to_string(); }
    if mins <= 43199 { return format!("{} days", (mins + 720) / 1440); }
    if mins <= 86399 { return "about 1 month".to_string(); }
    if mins <= 525599 { return format!("{} months", (mins + 21600) / 43200); }
    if mins <= 1051199 { return "about 1 year".to_string(); }
    format!("over {} years", mins / 525600)
}

#[allow(dead_code)]
pub fn r2r_pluralize(count_raw: &str, singular: &str, plural: Option<&str>) -> String {
    let count: i64 = count_raw.trim().parse().unwrap_or(0);
    if count == 1 { return format!("1 {singular}"); }
    if let Some(p) = plural { return format!("{count} {p}"); }
    let low = singular.to_ascii_lowercase();
    let pl = if low.ends_with('y') && singular.len() >= 2 && !matches!(low.as_bytes()[low.len() - 2], b'a' | b'e' | b'i' | b'o' | b'u') {
        format!("{}ies", &singular[..singular.len() - 1])
    } else if low.ends_with("ch") || low.ends_with("sh") || low.ends_with('s') || low.ends_with('x') || low.ends_with('z') {
        format!("{singular}es")
    } else {
        format!("{singular}s")
    };
    format!("{count} {pl}")
}

#[allow(dead_code)]
pub fn r2r_truncate(val: &str, length: usize, omission: &str, separator: &str) -> String {
    let chars: Vec<char> = val.chars().collect();
    if chars.len() <= length { return val.to_string(); }
    let om_len = omission.chars().count();
    let keep = length.saturating_sub(om_len);
    let mut prefix: String = chars[..keep].iter().collect();
    if !separator.is_empty() {
        if let Some(pos) = prefix.rfind(separator) { prefix.truncate(pos); }
    }
    prefix.push_str(omission);
    prefix
}

#[allow(dead_code)]
pub fn r2r_simple_format(val: &str, class: Option<&str>) -> String {
    let escaped = escape_html(val);
    let norm = escaped.replace("\r\n", "\n").replace('\r', "\n");
    let open = match class {
        Some(c) if !c.is_empty() => format!("<p class=\"{}\">", escape_html(c)),
        _ => "<p>".to_string(),
    };
    if norm.is_empty() { return format!("{open}</p>"); }
    let mut out = String::with_capacity(norm.len() + 16);
    let mut paras = Vec::new();
    let mut cur = String::new();
    let mut prev_blank = false;
    for line in norm.split('\n') {
        if line.is_empty() {
            if !cur.is_empty() { paras.push(std::mem::take(&mut cur)); }
            prev_blank = true;
        } else {
            if !cur.is_empty() { cur.push_str("<br />"); }
            cur.push_str(line);
            prev_blank = false;
        }
    }
    if !cur.is_empty() || paras.is_empty() || !prev_blank { if !cur.is_empty() || paras.is_empty() { paras.push(cur); } }
    for p in paras {
        out.push_str(&open);
        out.push_str(&p);
        out.push_str("</p>");
    }
    out
}

#[allow(dead_code)]
pub fn r2r_dom_id(base: &str, id: &str, prefix: Option<&str>) -> String {
    let id_t = id.trim();
    let core = if id_t.is_empty() || id_t == "0" { format!("new_{base}") } else { format!("{base}_{id_t}") };
    match prefix {
        Some(p) if !p.is_empty() => format!("{p}_{core}"),
        _ => core,
    }
}
"##;

/// Thread-safe fragment cache runtime with pluggable hooks for `{% cache %}`.
pub(crate) const FRAGMENT_CACHE_RUNTIME: &str = r##"
pub type FragmentCacheGetFn = fn(&str) -> Option<String>;
pub type FragmentCacheSetFn = fn(&str, &str, Option<u64>);

static R2R_FRAGMENT_CACHE_HOOKS: std::sync::OnceLock<
    std::sync::RwLock<Option<(FragmentCacheGetFn, FragmentCacheSetFn)>>,
> = std::sync::OnceLock::new();
static R2R_FRAGMENT_CACHE_MEM: std::sync::OnceLock<
    std::sync::RwLock<std::collections::HashMap<String, (std::sync::Arc<str>, Option<std::time::Instant>)>>,
> = std::sync::OnceLock::new();

#[allow(dead_code)]
pub fn set_fragment_cache_hooks(get: FragmentCacheGetFn, set: FragmentCacheSetFn) {
    let lock = R2R_FRAGMENT_CACHE_HOOKS.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(mut guard) = lock.write() { *guard = Some((get, set)); }
}

#[allow(dead_code)]
pub fn fragment_cache_clear() {
    if let Some(lock) = R2R_FRAGMENT_CACHE_MEM.get() {
        if let Ok(mut guard) = lock.write() { guard.clear(); }
    }
}

#[allow(dead_code)]
pub fn fragment_cache_get(key: &str) -> Option<std::sync::Arc<str>> {
    if let Some(lock) = R2R_FRAGMENT_CACHE_HOOKS.get() {
        if let Ok(guard) = lock.read() {
            if let Some((get_fn, _)) = *guard { return get_fn(key).map(std::sync::Arc::from); }
        }
    }
    let lock = R2R_FRAGMENT_CACHE_MEM.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    let guard = lock.read().ok()?;
    let (val, expires) = guard.get(key)?;
    if let Some(exp) = expires {
        if std::time::Instant::now() >= *exp { return None; }
    }
    Some(std::sync::Arc::clone(val))
}

#[allow(dead_code)]
pub fn fragment_cache_set(key: &str, value: &str, ttl_secs: Option<u64>) {
    if let Some(lock) = R2R_FRAGMENT_CACHE_HOOKS.get() {
        if let Ok(guard) = lock.read() {
            if let Some((_, set_fn)) = *guard { set_fn(key, value, ttl_secs); return; }
        }
    }
    let lock = R2R_FRAGMENT_CACHE_MEM.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    if let Ok(mut guard) = lock.write() {
        let exp = ttl_secs.map(|s| std::time::Instant::now() + std::time::Duration::from_secs(s));
        guard.insert(key.to_string(), (std::sync::Arc::from(value), exp));
    }
}
"##;

/// Deterministic compile-time FNV-1a 64-bit hex digest over a cache block's canonical AST.
pub(crate) fn template_body_digest_hex(body: &[TemplateNode]) -> String {
    let canonical = format!("{body:?}");
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in canonical.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

fn raw_to_str_expr<F>(raw: &str, resolve: &mut F) -> String
where
    F: FnMut(&str, bool) -> (String, bool),
{
    if is_literal_arg(raw) {
        match unquote_literal(raw) {
            Some(u) => format!("{u:?}"),
            None => format!("{:?}", raw.trim()),
        }
    } else {
        let (e, owned) = resolve(raw, false);
        as_str_ref(e, owned)
    }
}

fn raw_to_usize_expr<F>(raw: &str, default_val: usize, resolve: &mut F) -> String
where
    F: FnMut(&str, bool) -> (String, bool),
{
    if let Ok(n) = raw.trim().parse::<usize>() {
        return format!("{n}usize");
    }
    let s = raw_to_str_expr(raw, resolve);
    format!("({s}).trim().parse::<usize>().unwrap_or({default_val}usize)")
}

fn kw_val<'a>(kwargs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    kwargs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// Computes the `dom_id` expression for `record_expr` with optional `prefix`.
pub(crate) fn build_dom_id_expr<F>(
    record_raw: &str,
    prefix_raw: Option<&str>,
    dom_id_val: Option<&str>,
    resolve: &mut F,
) -> String
where
    F: FnMut(&str, bool) -> (String, bool),
{
    let (base, id_expr) = if let Some(lit) = unquote_literal(record_raw) {
        (lit, "\"\"".to_string())
    } else {
        let base = record_raw.rsplit('.').next().unwrap_or(record_raw).to_string();
        (base, dom_id_val.unwrap_or("\"\"").to_string())
    };
    let pref_expr = match prefix_raw {
        Some(p) => format!("Some({})", raw_to_str_expr(p, resolve)),
        None => "None".to_string(),
    };
    format!("r2r_dom_id({base:?}, {id_expr}, {pref_expr})")
}

/// Emits a `TemplateNode::ViewHelper` call into `String` or `HtmlByteSink`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_view_helper<F>(
    kind: ViewHelperKind,
    args: &[String],
    kwargs: &[(String, String)],
    dom_id_val: Option<&str>,
    target: &str,
    pad: &str,
    is_bytes: bool,
    out: &mut Vec<String>,
    mut resolve: F,
) where
    F: FnMut(&str, bool) -> (String, bool),
{
    let expr = match kind {
        ViewHelperKind::NumberToCurrency => {
            let v = raw_to_str_expr(&args[0], &mut resolve);
            let unit = kw_val(kwargs, "unit").map(|x| raw_to_str_expr(x, &mut resolve)).unwrap_or_else(|| "\"$\"".into());
            let prec = kw_val(kwargs, "precision").map(|x| raw_to_usize_expr(x, 2, &mut resolve)).unwrap_or_else(|| "2usize".into());
            let delim = kw_val(kwargs, "delimiter").map(|x| raw_to_str_expr(x, &mut resolve)).unwrap_or_else(|| "\",\"".into());
            let sep = kw_val(kwargs, "separator").map(|x| raw_to_str_expr(x, &mut resolve)).unwrap_or_else(|| "\".\"".into());
            let fmt = kw_val(kwargs, "format").map(|x| raw_to_str_expr(x, &mut resolve)).unwrap_or_else(|| "\"%u%n\"".into());
            format!("r2r_number_to_currency({v}, {unit}, {prec}, {delim}, {sep}, {fmt})")
        }
        ViewHelperKind::NumberToDelimited => {
            let v = raw_to_str_expr(&args[0], &mut resolve);
            let delim = kw_val(kwargs, "delimiter").map(|x| raw_to_str_expr(x, &mut resolve)).unwrap_or_else(|| "\",\"".into());
            let sep = kw_val(kwargs, "separator").map(|x| raw_to_str_expr(x, &mut resolve)).unwrap_or_else(|| "\".\"".into());
            format!("r2r_number_to_delimited({v}, {delim}, {sep})")
        }
        ViewHelperKind::NumberToHumanSize => {
            let v = raw_to_str_expr(&args[0], &mut resolve);
            let prec = kw_val(kwargs, "precision").map(|x| raw_to_usize_expr(x, 1, &mut resolve)).unwrap_or_else(|| "1usize".into());
            format!("r2r_number_to_human_size({v}, {prec})")
        }
        ViewHelperKind::NumberToPercentage => {
            let v = raw_to_str_expr(&args[0], &mut resolve);
            let prec = kw_val(kwargs, "precision").map(|x| raw_to_usize_expr(x, 3, &mut resolve)).unwrap_or_else(|| "3usize".into());
            let delim = kw_val(kwargs, "delimiter").map(|x| raw_to_str_expr(x, &mut resolve)).unwrap_or_else(|| "\"\"".into());
            let sep = kw_val(kwargs, "separator").map(|x| raw_to_str_expr(x, &mut resolve)).unwrap_or_else(|| "\".\"".into());
            format!("r2r_number_to_percentage({v}, {prec}, {delim}, {sep})")
        }
        ViewHelperKind::TimeAgoInWords => {
            let v = raw_to_str_expr(&args[0], &mut resolve);
            let now = kw_val(kwargs, "now").map(|x| format!("Some({})", raw_to_str_expr(x, &mut resolve))).unwrap_or_else(|| "None".into());
            format!("r2r_time_ago_in_words({v}, {now})")
        }
        ViewHelperKind::Pluralize => {
            let cnt = raw_to_str_expr(&args[0], &mut resolve);
            let sing = raw_to_str_expr(&args[1], &mut resolve);
            let pl = args.get(2).map(|x| format!("Some({})", raw_to_str_expr(x, &mut resolve))).unwrap_or_else(|| "None".into());
            format!("r2r_pluralize({cnt}, {sing}, {pl})")
        }
        ViewHelperKind::Truncate => {
            let v = raw_to_str_expr(&args[0], &mut resolve);
            let len = kw_val(kwargs, "length").map(|x| raw_to_usize_expr(x, 30, &mut resolve)).unwrap_or_else(|| "30usize".into());
            let om = kw_val(kwargs, "omission").map(|x| raw_to_str_expr(x, &mut resolve)).unwrap_or_else(|| "\"...\"".into());
            let sep = kw_val(kwargs, "separator").map(|x| raw_to_str_expr(x, &mut resolve)).unwrap_or_else(|| "\"\"".into());
            format!("r2r_truncate({v}, {len}, {om}, {sep})")
        }
        ViewHelperKind::SimpleFormat => {
            let v = raw_to_str_expr(&args[0], &mut resolve);
            let cls = kw_val(kwargs, "class").map(|x| format!("Some({})", raw_to_str_expr(x, &mut resolve))).unwrap_or_else(|| "None".into());
            let call = format!("r2r_simple_format({v}, {cls})");
            if is_bytes {
                out.push(format!("{pad}{target}.push_bytes({call}.as_bytes());"));
            } else {
                out.push(format!("{pad}{target}.push_str(&{call});"));
            }
            return;
        }
        ViewHelperKind::DomId => {
            build_dom_id_expr(&args[0], kw_val(kwargs, "prefix"), dom_id_val, &mut resolve)
        }
    };
    push_esc_pub(target, pad, is_bytes, &format!("&{expr}"), out);
}

/// Emits the opening `<turbo-frame id="..." ...>` tag.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_turbo_frame_open<F>(
    ir: &HtmlIr,
    id_expr: &str,
    id_is_dom_id: bool,
    dom_id_prefix: Option<&str>,
    dom_id_val: Option<&str>,
    attrs: &[BlockTagAttr],
    target: &str,
    pad: &str,
    is_bytes: bool,
    out: &mut Vec<String>,
    mut resolve: F,
) where
    F: FnMut(&str, bool) -> (String, bool),
{
    let mut buf = String::from("<turbo-frame id=\"");
    push_lit_pub(target, pad, is_bytes, &buf, out);
    buf.clear();
    if id_is_dom_id {
        let dom = build_dom_id_expr(id_expr, dom_id_prefix, dom_id_val, &mut resolve);
        push_esc_pub(target, pad, is_bytes, &format!("&{dom}"), out);
    } else {
        let id_ref = raw_to_str_expr(id_expr, &mut resolve);
        push_esc_pub(target, pad, is_bytes, &id_ref, out);
    }
    buf.push('"');
    emit_attr_list_pub(ir, attrs, target, pad, is_bytes, &mut buf, out, &mut resolve);
    buf.push('>');
    push_lit_pub(target, pad, is_bytes, &buf, out);
}

/// Emits `</turbo-frame>`.
pub(crate) fn emit_turbo_frame_close(target: &str, pad: &str, is_bytes: bool, out: &mut Vec<String>) {
    push_lit_pub(target, pad, is_bytes, "</turbo-frame>", out);
}

/// Emits `<turbo-cable-stream-source ...></turbo-cable-stream-source>`.
pub(crate) fn emit_turbo_stream_from<F>(
    channel: &str,
    target: &str,
    pad: &str,
    is_bytes: bool,
    out: &mut Vec<String>,
    mut resolve: F,
) where
    F: FnMut(&str, bool) -> (String, bool),
{
    push_lit_pub(target, pad, is_bytes, "<turbo-cable-stream-source channel=\"Turbo::StreamsChannel\" signed-stream-name=\"", out);
    let ch_ref = raw_to_str_expr(channel, &mut resolve);
    push_esc_pub(target, pad, is_bytes, &ch_ref, out);
    push_lit_pub(target, pad, is_bytes, "\"></turbo-cable-stream-source>", out);
}

/// Computes the Rust expression for a `{% cache %}` block's effective key.
pub(crate) fn build_cache_key_expr<F>(
    scope_name: &str,
    key_raw: &str,
    skip_digest: bool,
    body: &[TemplateNode],
    mut resolve: F,
) -> String
where
    F: FnMut(&str, bool) -> (String, bool),
{
    let key_expr = raw_to_str_expr(key_raw, &mut resolve);
    if skip_digest {
        format!("({key_expr}).to_string()")
    } else {
        let digest = template_body_digest_hex(body);
        format!("format!(\"views/{scope_name}/{digest}/{{}}\", {key_expr})")
    }
}

/// Emits a `{% cache %}` wrapper around pre-rendered body lines (String or Bytes mode).
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_cache_wrapper(
    key_expr: &str,
    expires_in: Option<u64>,
    target: &str,
    pad: &str,
    is_bytes: bool,
    body_wrote: bool,
    body_lines: Vec<String>,
    out: &mut Vec<String>,
) {
    let ttl = match expires_in { Some(s) => format!("Some({s}u64)"), None => "None".to_string() };
    let mk = if body_wrote { "mut " } else { "" };
    out.push(format!("{pad}{{"));
    out.push(format!("{pad}    let __cache_key = {key_expr};"));
    out.push(format!("{pad}    if let Some(__cached) = fragment_cache_get(&__cache_key) {{"));
    if is_bytes {
        out.push(format!("{pad}        {target}.push_bytes(__cached.as_bytes());"));
    } else {
        out.push(format!("{pad}        {target}.push_str(&__cached);"));
    }
    out.push(format!("{pad}    }} else {{"));
    if is_bytes {
        out.push(format!("{pad}        let {mk}__cache_vec: Vec<u8> = Vec::new();"));
        if body_wrote {
            out.push(format!("{pad}        let __cache_buf = &mut __cache_vec;"));
        }
        out.extend(body_lines);
        out.push(format!("{pad}        let __cache_str = String::from_utf8_lossy(&__cache_vec);"));
        out.push(format!("{pad}        fragment_cache_set(&__cache_key, &__cache_str, {ttl});"));
        out.push(format!("{pad}        {target}.push_bytes(&__cache_vec);"));
    } else {
        out.push(format!("{pad}        let {mk}__cache_buf = String::new();"));
        out.extend(body_lines);
        out.push(format!("{pad}        fragment_cache_set(&__cache_key, &__cache_buf, {ttl});"));
        out.push(format!("{pad}        {target}.push_str(&__cache_buf);"));
    }
    out.push(format!("{pad}    }}"));
    out.push(format!("{pad}}}"));
}

