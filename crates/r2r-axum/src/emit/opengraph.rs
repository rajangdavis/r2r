//! SSRF-hardened OpenGraph URL unfurler (`opengraph_unfurl`) runtime emitter.
#![forbid(unsafe_code)]

use crate::ir::AxumIr;

/// Return `true` when any route, controller, service, or cable body invokes OpenGraph helpers.
pub fn ir_uses_opengraph(ir: &AxumIr) -> bool {
    const NEEDLES: &[&str] = &["opengraph_unfurl", "parse_opengraph_meta", "is_blocked_ip"];
    let hit = |body: &str| NEEDLES.iter().any(|n| body.contains(n));
    ir.routes.iter().any(|r| hit(&r.body_source))
        || ir.not_found.as_ref().is_some_and(|r| hit(&r.body_source))
        || ir.controllers.iter().any(|c| {
            c.defs.iter().any(|d| hit(&d.body_source))
                || c.layout_locals.iter().any(|l| hit(&l.expr))
        })
        || ir.packs_cfg.services.iter().any(|s| hit(&s.body_source))
        || ir.cable.as_ref().is_some_and(|cable| {
            cable.channels.iter().any(|ch| {
                ch.stream_from.as_ref().is_some_and(|(_, b)| hit(b))
                    || ch.stream_for.as_ref().is_some_and(|(_, b)| hit(b))
                    || ch.after_subscribe.as_ref().is_some_and(|(_, b)| hit(b))
                    || ch.on_unsubscribe.as_ref().is_some_and(|(_, b)| hit(b))
                    || ch.performs.iter().any(|p| hit(&p.body_source))
            })
        })
}

/// Emit `src/opengraph.rs` implementing SSRF-guarded OpenGraph link unfurling.
pub fn emit_opengraph_rs() -> String {
    OPENGRAPH_TPL.to_string()
}

const OPENGRAPH_TPL: &str = r##"//! SSRF-hardened OpenGraph URL unfurler (`opengraph_unfurl`).
#![forbid(unsafe_code)]
#![allow(dead_code)]

const SOKURYU_OG_MAX_BODY: usize = 5 * 1024 * 1024;
const SOKURYU_OG_MAX_REQUESTS: usize = 10;
const SOKURYU_OG_TWITTER_HOSTS: [&str; 4] = ["twitter.com", "www.twitter.com", "x.com", "www.x.com"];
const SOKURYU_OG_IMAGE_TYPES: [&str; 4] = ["image/jpeg", "image/png", "image/gif", "image/webp"];
const SOKURYU_OG_MEDIA: [&str; 37] = [
    "zip", "tar", "tar.gz", "tar.bz2", "tar.xz", "gz", "bz2", "rar", "7z", "dmg", "exe", "msi", "pkg", "deb", "iso",
    "jpg", "jpeg", "png", "gif", "bmp", "mp4", "mov", "avi", "mkv", "wmv", "flv", "heic", "heif", "mp3", "wav", "ogg",
    "aac", "wma", "webm", "ogv", "mpg", "mpeg",
];

struct SokuryuOgLocation {
    url: reqwest::Url,
    host: String,
    port: u16,
}

fn og_parse_location(raw: &str) -> Option<SokuryuOgLocation> {
    if raw.is_empty() || raw.chars().any(|c| !c.is_ascii_graphic()) {
        return None;
    }
    let url = reqwest::Url::parse(raw).ok()?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return None;
    }
    let host = url.host_str()?.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = url.port_or_known_default()?;
    Some(SokuryuOgLocation { url, host, port })
}

/// Return `true` when `ip` falls in a loopback, private, link-local, CGNAT, documentation, benchmarking, multicast, reserved, unspecified, unique-local, mapped, or translated range.
pub fn is_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            a == 0
                || a == 10
                || a == 127
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 192 && b == 88 && c == 99)
                || (a == 192 && b == 168)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
                || a >= 224
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ip(std::net::IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xff00) == 0xff00
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x2001 && s[1] == 0x0000)
                || (s[0] == 0x0064 && s[1] == 0xff9b)
                || (s[0] == 0x2002)
                || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        }
    }
}

async fn og_resolve_public(host: &str, port: u16) -> Option<std::net::SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return (!is_blocked_ip(ip)).then(|| std::net::SocketAddr::new(ip, port));
    }
    let found = tokio::time::timeout(std::time::Duration::from_secs(10), tokio::net::lookup_host((host, port)))
        .await
        .ok()?
        .ok()?;
    found.into_iter().find(|a| !is_blocked_ip(a.ip()))
}

async fn og_valid_location(raw: &str) -> Option<(SokuryuOgLocation, std::net::SocketAddr)> {
    let loc = og_parse_location(raw)?;
    let addr = og_resolve_public(&loc.host, loc.port).await?;
    Some((loc, addr))
}

fn og_client(loc: &SokuryuOgLocation, addr: std::net::SocketAddr) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&loc.host, addr)
        .connect_timeout(std::time::Duration::from_secs(60))
        .read_timeout(std::time::Duration::from_secs(60))
        .build()
        .ok()
}

async fn og_request(mut loc: SokuryuOgLocation, mut addr: std::net::SocketAddr, head: bool) -> Option<reqwest::Response> {
    for _ in 0..SOKURYU_OG_MAX_REQUESTS {
        let http = og_client(&loc, addr)?;
        let req = if head { http.head(loc.url.clone()) } else { http.get(loc.url.clone()) };
        let res = req.header("Accept", "*/*").header("User-Agent", "Ruby").send().await.ok()?;
        if res.status().is_redirection() {
            let target = res.headers().get(reqwest::header::LOCATION)?.to_str().ok()?.to_string();
            let next = og_parse_location(&target)?;
            addr = og_resolve_public(&next.host, next.port).await?;
            loc = next;
            continue;
        }
        return Some(res);
    }
    None
}

fn og_media_type(res: &reqwest::Response) -> Option<String> {
    let v = res.headers().get(reqwest::header::CONTENT_TYPE)?.to_str().ok()?;
    Some(v.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
}

async fn og_fetch_document(loc: SokuryuOgLocation, addr: std::net::SocketAddr) -> Option<String> {
    let mut res = og_request(loc, addr, false).await?;
    if res.status() != reqwest::StatusCode::OK || og_media_type(&res).as_deref() != Some("text/html") {
        return None;
    }
    let declared = res
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    if declared > SOKURYU_OG_MAX_BODY as u64 {
        return None;
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = res.chunk().await.ok()? {
        if body.len() + chunk.len() > SOKURYU_OG_MAX_BODY {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(String::from_utf8_lossy(&body).into_owned())
}

fn og_media_url(raw: &str) -> bool {
    let Some(start) = raw.find("http://").or_else(|| raw.find("https://")) else { return false };
    let rest = raw[start..].split(char::is_whitespace).next().unwrap_or("");
    let after_scheme = rest.find("://").map(|i| &rest[i + 3..]).unwrap_or("");
    for (i, _) in after_scheme.match_indices('.') {
        if i == 0 {
            continue;
        }
        let tail = &after_scheme[i + 1..];
        for ext in &SOKURYU_OG_MEDIA {
            if tail.len() >= ext.len() && &tail[..ext.len()] == *ext {
                let next = tail[ext.len()..].chars().next();
                if next.map_or(true, |c| !(c.is_alphanumeric() || c == '_')) {
                    return true;
                }
            }
        }
    }
    false
}

fn og_fetch_url_for(raw: &str) -> String {
    if let Some(mut loc) = og_parse_location(raw) {
        let path = loc.url.path().to_string();
        if SOKURYU_OG_TWITTER_HOSTS.contains(&loc.host.as_str()) && !path.is_empty() && path != "/" && loc.url.set_host(Some("fxtwitter.com")).is_ok() {
            return loc.url.to_string();
        }
    }
    raw.to_string()
}

fn og_attributes_ordered(html: &str) -> Vec<(String, String)> {
    let doc = scraper::Html::parse_document(html);
    let Ok(meta) = scraper::Selector::parse("meta") else { return Vec::new() };
    let declared = doc.select(&meta).any(|t| {
        let el = t.value();
        el.attr("charset").is_some_and(|c| !c.trim().is_empty())
            || (el.attr("http-equiv").is_some_and(|h| h.eq_ignore_ascii_case("content-type"))
                && el.attr("content").is_some_and(|c| c.to_ascii_lowercase().contains("charset=")))
    });
    let mut out: Vec<(String, String)> = Vec::new();
    for tag in doc.select(&meta) {
        let el = tag.value();
        let key_attr = if el.attr("property").is_some() { el.attr("property") } else { el.attr("name") };
        let (Some(name), Some(content)) = (key_attr, el.attr("content")) else { continue };
        let picked = el.attr("property").is_some_and(|p| p.starts_with("og:")) || el.attr("name").is_some_and(|n| n.starts_with("og:"));
        if !picked || content.trim().is_empty() {
            continue;
        }
        let key = name.replace("og:", "");
        let content: String = if declared { content.to_string() } else { content.chars().filter(char::is_ascii).collect() };
        match out.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = content,
            None => out.push((key, content)),
        }
    }
    ["title", "url", "image", "description"]
        .iter()
        .filter_map(|k| out.iter().find(|(key, _)| key == k).cloned())
        .collect()
}

/// Extract OpenGraph `title`, `url`, `image`, and `description` `<meta>` tags from `html`.
pub fn parse_opengraph_meta(html: &str) -> std::collections::BTreeMap<String, String> {
    og_attributes_ordered(html).into_iter().collect()
}

fn og_strip_tags(s: &str) -> String {
    let frag = scraper::Html::parse_fragment(s);
    let text: String = frag.root_element().text().collect();
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\u{a0}' => out.push_str("&nbsp;"),
            other => out.push(other),
        }
    }
    out
}

fn og_json_string(s: &str) -> String {
    let base = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    base.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn og_blank(s: &str) -> bool {
    s.chars().all(char::is_whitespace)
}

/// Fetch, SSRF-validate, parse, and serialize OpenGraph metadata for `url` as ActiveSupport-escaped JSON.
pub async fn opengraph_unfurl(url: &str) -> Option<String> {
    let target = og_fetch_url_for(url);
    let html = match og_valid_location(&target).await {
        Some((loc, addr)) if !og_media_url(&target) => og_fetch_document(loc, addr).await.unwrap_or_default(),
        _ => String::new(),
    };
    let attrs = og_attributes_ordered(&html);
    let get = |k: &str| attrs.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
    let og_url = get("url");
    let canonical = match &og_url {
        Some(u) if og_valid_location(u).await.is_some() => u.clone(),
        _ => url.to_string(),
    };
    let image = match get("image") {
        Some(img) if !og_blank(&img) => match og_valid_location(&img).await {
            Some((loc, addr)) => match og_request(loc, addr, true).await {
                Some(res) => og_media_type(&res)
                    .filter(|t| SOKURYU_OG_IMAGE_TYPES.contains(&t.as_str()))
                    .map(|_| img),
                None => None,
            },
            None => None,
        },
        _ => None,
    };
    let title = og_strip_tags(&get("title").unwrap_or_default());
    let description = og_strip_tags(&get("description").unwrap_or_default());
    if og_blank(&title) || og_blank(&canonical) || og_blank(&description) {
        return None;
    }
    if let Some(img) = &image {
        og_valid_location(img).await?;
    }
    let mut keys: Vec<&str> = attrs.iter().map(|(k, _)| k.as_str()).collect();
    for k in ["url", "image"] {
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    let mut parts: Vec<String> = Vec::new();
    for k in keys {
        let value = match k {
            "title" => og_json_string(&title),
            "description" => og_json_string(&description),
            "url" => og_json_string(&canonical),
            _ => image.as_deref().map(og_json_string).unwrap_or_else(|| "null".to_string()),
        };
        parts.push(format!("\"{k}\":{value}"));
    }
    parts.push("\"context_for_validation\":{\"context\":null}".to_string());
    parts.push("\"errors\":{}".to_string());
    Some(format!("{{{}}}", parts.join(",")))
}
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emit::cargo_deps::collect_cargo_deps;

    #[test]
    fn opengraph_gates_reqwest_and_scraper() {
        let src = "application \"og\" do\n  get \"/unfurl\" do\n    let _ = opengraph_unfurl(\"https://example.com\")\n    text(\"ok\")\n  end\nend\n";
        let ir = crate::compile("og.rbst", src).unwrap();
        assert!(ir_uses_opengraph(&ir));
        let deps = collect_cargo_deps(&ir);
        assert!(deps.get("reqwest").is_some_and(|v| v.contains("rustls-tls-native-roots")));
        assert!(deps.get("scraper").is_some_and(|v| v.contains("deterministic")));
        assert!(deps["tokio"].contains("\"time\""));
        let files = crate::emit::files(&ir);
        let emitted = files.get("src/opengraph.rs").expect("opengraph.rs emitted");
        assert!(emitted.contains("#![forbid(unsafe_code)]"));
        assert!(emitted.contains("pub fn is_blocked_ip("));
        assert!(emitted.contains("pub fn parse_opengraph_meta("));
        assert!(emitted.contains("pub async fn opengraph_unfurl("));
        assert!(files["src/main.rs"].contains("mod opengraph;"));
    }
}
