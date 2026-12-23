//! Built-in zero-dependency User-Agent parser and modern-browser check runtime emission.

use crate::emit::body::split_call_args;
use crate::ir::AxumIr;

/// Lowers `browser_name` / `browser_os` (0 or 1 arg) into `(rust_expr, needs_headers)`.
pub(crate) fn lower_user_agent_str(
    cname: &str,
    pos: &[ruby_prism::Node<'_>],
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<(String, bool)> {
    let field = match cname {
        "browser_name" => "browser",
        "browser_os" => "os",
        _ => return None,
    };
    if pos.is_empty() {
        Some((
            format!("crate::web_runtime::r2r_parse_user_agent(headers.get(axum::http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or(\"\")).{field}.to_string()"),
            true,
        ))
    } else if pos.len() == 1 {
        Some((format!("crate::web_runtime::r2r_parse_user_agent(&({})).{field}.to_string()", lower_str(&pos[0])?), false))
    } else {
        None
    }
}

/// Lowers `browser_modern?` / `browser_ios?` / `browser_android?` (0 or 1 arg) into `(rust_expr, needs_headers)`.
pub(crate) fn lower_user_agent_bool(
    call: &ruby_prism::CallNode<'_>,
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<(String, bool)> {
    if call.receiver().is_some() || call.block().is_some() { return None; }
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    if !kw.is_empty() || pos.len() > 1 { return None; }
    let (ua, nh) = if pos.is_empty() {
        ("headers.get(axum::http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or(\"\")".to_string(), true)
    } else {
        (format!("&({})", lower_str(&pos[0])?), false)
    };
    match cname {
        "browser_modern?" => Some((format!("crate::web_runtime::r2r_browser_modern({ua})"), nh)),
        "browser_ios?" => Some((format!("crate::web_runtime::r2r_parse_user_agent({ua}).is_ios"), nh)),
        "browser_android?" => Some((format!("crate::web_runtime::r2r_parse_user_agent({ua}).is_android"), nh)),
        _ => None,
    }
}

/// Returns `true` when any route, not-found handler, or `current` block calls a `browser_*` builtin.
pub(crate) fn ir_uses_user_agent(ir: &AxumIr) -> bool {
    let has_ua = |b: &str| {
        b.contains("browser_name")
            || b.contains("browser_os")
            || b.contains("browser_modern?")
            || b.contains("browser_ios?")
            || b.contains("browser_android?")
    };
    ir.routes.iter().any(|r| has_ua(&r.body_source))
        || ir.not_found.as_ref().is_some_and(|r| has_ua(&r.body_source))
        || ir.cp5c.currents.iter().any(|c| has_ua(&c.body_source))
}

/// Emit `R2rUserAgent`, `r2r_parse_user_agent`, and `r2r_browser_modern` into `src/web_runtime.rs`.
pub(crate) fn emit_user_agent_runtime(out: &mut String) {
    out.push_str(USER_AGENT_RUNTIME);
}

const USER_AGENT_RUNTIME: &str = r##"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct R2rUserAgent {
    pub browser: &'static str,
    pub os: &'static str,
    pub major: u32,
    pub minor: u32,
    pub is_ios: bool,
    pub is_android: bool,
    pub is_mobile: bool,
    pub is_bot: bool,
}

fn ua_contains_icase(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn ua_extract_ver(ua: &str, marker: &str) -> Option<(u32, u32)> {
    let pos = ua.find(marker)?;
    let rest = &ua[pos + marker.len()..];
    let major_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if major_str.is_empty() {
        return None;
    }
    let major = major_str.parse::<u32>().ok()?;
    let after = &rest[major_str.len()..];
    let minor = if let Some(after_dot) = after.strip_prefix('.').or_else(|| after.strip_prefix('_')) {
        let minor_str: String = after_dot.chars().take_while(|c| c.is_ascii_digit()).collect();
        minor_str.parse::<u32>().unwrap_or(0)
    } else {
        0
    };
    Some((major, minor))
}

pub fn r2r_parse_user_agent(ua: &str) -> R2rUserAgent {
    let is_ipad = ua.contains("iPad");
    let is_ios = is_ipad || ua.contains("iPhone") || ua.contains("iPod");
    let is_android = ua.contains("Android");
    let is_mobile = is_ios || is_android || ua.contains("Mobile");
    let os = if is_ipad {
        "iPadOS"
    } else if is_ios {
        "iOS"
    } else if is_android {
        "Android"
    } else if ua.contains("CrOS") {
        "ChromeOS"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("Macintosh") || ua.contains("Mac OS X") {
        "macOS"
    } else if ua.contains("Linux") || ua.contains("X11") {
        "Linux"
    } else {
        "Unknown"
    };
    let is_bot = [
        "bot", "crawler", "spider", "slurp", "facebookexternalhit", "whatsapp",
        "slackbot", "discordbot", "telegrambot", "twitterbot", "linkedinbot",
        "applebot", "googlebot", "bingbot", "duckduckbot", "baiduspider",
        "yandex", "curl/", "wget/", "python-requests", "go-http-client",
        "lighthouse", "headlesschrome",
    ]
    .iter()
    .any(|kw| ua_contains_icase(ua, kw));

    let (browser, major, minor) = if ua.contains("AppleMessages")
        || ua.contains("MessagesViewService")
        || ua.contains("com.apple.MobileSMS")
    {
        let (maj, min) = ua_extract_ver(ua, "Version/").unwrap_or((0, 0));
        ("AppleMessages", maj, min)
    } else if let Some((maj, min)) = ua_extract_ver(ua, "SamsungBrowser/") {
        ("Samsung Internet", maj, min)
    } else if let Some((maj, min)) = ua_extract_ver(ua, "OPR/").or_else(|| ua_extract_ver(ua, "Opera/")) {
        let (maj, min) = if maj < 15 { ua_extract_ver(ua, "Version/").unwrap_or((maj, min)) } else { (maj, min) };
        ("Opera", maj, min)
    } else if let Some((maj, min)) = ua_extract_ver(ua, "Edg/")
        .or_else(|| ua_extract_ver(ua, "EdgA/"))
        .or_else(|| ua_extract_ver(ua, "EdgiOS/"))
        .or_else(|| ua_extract_ver(ua, "Edge/"))
    {
        ("Edge", maj, min)
    } else if let Some((maj, min)) = ua_extract_ver(ua, "Firefox/").or_else(|| ua_extract_ver(ua, "FxiOS/")) {
        ("Firefox", maj, min)
    } else if let Some((maj, min)) = ua_extract_ver(ua, "Chrome/").or_else(|| ua_extract_ver(ua, "CriOS/")) {
        ("Chrome", maj, min)
    } else if ua.contains("Safari/") && !ua.contains("MSIE ") && !ua.contains("Trident/") {
        let (maj, min) = ua_extract_ver(ua, "Version/").unwrap_or((0, 0));
        let b = if is_ios || ua.contains("Mobile/") { "Mobile Safari" } else { "Safari" };
        (b, maj, min)
    } else {
        ("Unknown", 0, 0)
    };

    R2rUserAgent {
        browser,
        os,
        major,
        minor,
        is_ios,
        is_android,
        is_mobile,
        is_bot,
    }
}

pub fn r2r_browser_modern(ua: &str) -> bool {
    if ua.trim().is_empty() {
        return true;
    }
    let info = r2r_parse_user_agent(ua);
    if info.is_bot {
        return true;
    }
    match info.browser {
        "AppleMessages" => true,
        "Safari" | "Mobile Safari" => (info.major, info.minor) >= (17, 2),
        "Chrome" | "Edge" => info.major >= 120,
        "Firefox" => info.major >= 121,
        "Opera" => info.major >= 106,
        "Samsung Internet" => info.major >= 24,
        _ => false,
    }
}
"##;
