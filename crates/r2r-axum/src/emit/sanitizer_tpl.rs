//! Static Rust runtime templates emitted into generated `src/sanitizer.rs`.

/// Default `ammonia` sanitizer, plain text converter, and ASCII strip helper.
pub(crate) const BASE_RUNTIME: &str = r##"#[allow(dead_code)]
fn sokuryu_ruby_strip(text: &str) -> &str {
    text.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace() || c == '\u{b}')
}

static SOKURYU_DEFAULT_SANITIZER: std::sync::LazyLock<::ammonia::Builder<'static>> = std::sync::LazyLock::new(|| {
    let mut builder = ::ammonia::Builder::default();
    builder.add_generic_attributes(&["class"]);
    builder
});
static SOKURYU_DEFAULT_CACHE: std::sync::LazyLock<std::sync::RwLock<(std::collections::HashMap<String, String>, usize)>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new((std::collections::HashMap::new(), 0)));
const SOKURYU_CACHE_MAX: usize = 8 << 20;

#[allow(dead_code)]
pub fn sanitize_default_into(buf: &mut String, html: &str) {
    if !html.bytes().any(|b| (b < 0x20 && b != b'\n' && b != b'\t') || b >= 0x7f || matches!(b, b'<' | b'>' | b'&')) {
        buf.push_str(html); return;
    }
    let cacheable = html.len() <= 64 << 10;
    if cacheable {
        let cache = SOKURYU_DEFAULT_CACHE.read().unwrap_or_else(|p| p.into_inner());
        if let Some(out) = cache.0.get(html) { buf.push_str(out); return; }
    }
    let out = SOKURYU_DEFAULT_SANITIZER.clean(html).to_string();
    buf.push_str(&out);
    if cacheable {
        let mut cache = SOKURYU_DEFAULT_CACHE.write().unwrap_or_else(|p| p.into_inner());
        let (map, bytes) = &mut *cache;
        if !map.contains_key(html) {
            let size = html.len() + out.len();
            if *bytes + size > SOKURYU_CACHE_MAX { map.clear(); *bytes = 0; }
            map.insert(html.to_owned(), out);
            *bytes += size;
        }
    }
}

#[allow(dead_code)]
pub fn sanitize_default(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    sanitize_default_into(&mut out, html);
    out
}

#[allow(dead_code)]
fn unescape_basic_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let (mut i, mut copied) = (0, 0);
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let rest = &s[i..];
            let repl = if rest.starts_with("&nbsp;") { Some((6, "\u{a0}")) }
                else if rest.starts_with("&lt;") { Some((4, "<")) }
                else if rest.starts_with("&gt;") { Some((4, ">")) }
                else if rest.starts_with("&quot;") { Some((6, "\"")) }
                else if rest.starts_with("&#39;") { Some((5, "'")) }
                else if rest.starts_with("&#x27;") { Some((6, "'")) }
                else if rest.starts_with("&amp;") { Some((5, "&")) }
                else { None };
            if let Some((len, ch)) = repl {
                out.push_str(&s[copied..i]);
                out.push_str(ch);
                i += len;
                copied = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&s[copied..]);
    out
}

#[allow(dead_code)]
pub fn plain_text(html: &str) -> String {
    if !html.contains('<') && !html.contains('&') { return sokuryu_ruby_strip(html).to_string(); }
    if let Some(inner) = html.strip_prefix("<div>").and_then(|s| s.strip_suffix("</div>"))
        .or_else(|| html.strip_prefix("<p>").and_then(|s| s.strip_suffix("</p>")))
    {
        if !inner.contains('<') && !inner.contains('>') && !inner.contains('&') {
            return sokuryu_ruby_strip(inner).to_string();
        }
    }
    static EMPTY: std::sync::LazyLock<::ammonia::Builder<'static>> = std::sync::LazyLock::new(::ammonia::Builder::empty);
    let cleaned = EMPTY.clean(html).to_string();
    let stripped = sokuryu_ruby_strip(&cleaned);
    if !stripped.contains('&') {
        return if stripped.len() == cleaned.len() { cleaned } else { stripped.to_string() };
    }
    unescape_basic_html(stripped)
}
"##;

/// `action_text_html` backed by HTML5 fragment parsing via `scraper`.
pub(crate) const ACTION_TEXT_HTML_SCRAPER: &str = r##"#[allow(dead_code)]
pub fn action_text_html(html: &str) -> String {
    ::scraper::Html::parse_fragment(sokuryu_ruby_strip(html)).root_element().inner_html()
}
"##;

/// `action_text_html` fallback when `scraper` is not enabled.
pub(crate) const ACTION_TEXT_HTML_PLAIN: &str = r##"#[allow(dead_code)]
pub fn action_text_html(html: &str) -> String { sokuryu_ruby_strip(html).to_string() }
"##;

/// `is_all_emoji` backed by `regex` Unicode emoji/ZWJ/VS16 matching.
pub(crate) const ALL_EMOJI_REGEX: &str = r##"#[allow(dead_code)]
pub fn is_all_emoji(html: &str) -> bool {
    if html.is_ascii() && !html.contains("&#") { return false; }
    static EMPTY: std::sync::LazyLock<::ammonia::Builder<'static>> = std::sync::LazyLock::new(::ammonia::Builder::empty);
    static EMOJI: std::sync::LazyLock<::regex::Regex> = std::sync::LazyLock::new(|| {
        ::regex::Regex::new(r"\A(?:\p{Emoji_Presentation}|\p{Extended_Pictographic}|\x{FE0F}|\x{200D}|\x{20E3}|[\x{1F3FB}-\x{1F3FF}])+\z").expect("emoji regex")
    });
    if !html.contains('<') && !html.contains('&') {
        return EMOJI.is_match(html.trim());
    }
    EMOJI.is_match(EMPTY.clean(html).to_string().trim())
}
"##;

/// `is_all_emoji` Unicode fallback when `regex` is not enabled.
pub(crate) const ALL_EMOJI_FALLBACK: &str = r##"#[allow(dead_code)]
pub fn is_all_emoji(html: &str) -> bool {
    if html.is_ascii() && !html.contains("&#") { return false; }
    static EMPTY: std::sync::LazyLock<::ammonia::Builder<'static>> = std::sync::LazyLock::new(::ammonia::Builder::empty);
    let cleaned = EMPTY.clean(html).to_string();
    let mut saw_emoji = false;
    for ch in cleaned.trim().chars() {
        if matches!(ch, '\u{200D}' | '\u{FE0E}' | '\u{FE0F}' | '\u{20E3}' | '\u{1F3FB}'..='\u{1F3FF}') { continue; }
        let ok = matches!(ch, '\u{1F300}'..='\u{1FAFF}' | '\u{2600}'..='\u{27BF}' | '\u{2300}'..='\u{23FF}' | '\u{1F1E6}'..='\u{1F1FF}' | '\u{2B50}' | '\u{2B55}' | '\u{203C}' | '\u{2049}' | '\u{2139}' | '\u{2194}'..='\u{2199}' | '\u{21A9}'..='\u{21AA}' | '\u{3030}' | '\u{303D}' | '\u{3297}' | '\u{3299}');
        if !ok { return false; }
        saw_emoji = true;
    }
    saw_emoji
}
"##;

/// Shared runtime for custom declared `sanitizer` profiles, autolinker, and `/play` parser.
pub(crate) const PROFILE_RUNTIME: &str = r##"#[allow(dead_code)]
#[derive(serde::Deserialize)]
struct SokuryuMention { id: i64, #[serde(default)] name: String, #[serde(default)] title: String, #[serde(default)] version: String }

#[allow(dead_code)]
fn sokuryu_parse_mentions(mentions_json: &str) -> Vec<SokuryuMention> {
    let trimmed = mentions_json.trim();
    if trimmed.is_empty() || trimmed == "[]" { return Vec::new(); }
    serde_json::from_str::<Vec<SokuryuMention>>(trimmed).unwrap_or_default()
}

type SokuryuAttachmentFn = fn(&str, &str, &[SokuryuMention]) -> Option<String>;
type SokuryuSoundFn = fn(&str) -> Option<String>;

struct SokuryuSanitizer {
    builder: ::ammonia::Builder<'static>,
    allows_div: bool,
    allows_p: bool,
    autolink: Option<&'static str>,
    cache: std::sync::RwLock<(std::collections::HashMap<String, String>, usize)>,
    attachments: Option<SokuryuAttachmentFn>,
    sounds: Option<SokuryuSoundFn>,
}

impl SokuryuSanitizer {
    fn new(tags: &[&'static str], attributes: &[&'static str], link_rel: bool, autolink: Option<&'static str>) -> Self {
        let mut builder = ::ammonia::Builder::default();
        let allows_div = tags.contains(&"div");
        let allows_p = tags.contains(&"p");
        builder.tags(tags.iter().copied().collect());
        builder.tag_attributes(std::collections::HashMap::new());
        builder.generic_attributes(attributes.iter().copied().collect());
        if !link_rel { builder.link_rel(None); }
        SokuryuSanitizer { builder, allows_div, allows_p, autolink, cache: std::sync::RwLock::new((std::collections::HashMap::new(), 0)), attachments: None, sounds: None }
    }
    #[allow(dead_code)] fn with_attachments(mut self, draw: SokuryuAttachmentFn) -> Self { self.attachments = Some(draw); self }
    #[allow(dead_code)] fn with_sounds(mut self, draw: SokuryuSoundFn) -> Self { self.sounds = Some(draw); self }

    fn is_safe_plain_fragment(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        !bytes.iter().any(|&b| (b < 0x20 && b != b'\n' && b != b'\t') || b >= 0x7f || matches!(b, b'<' | b'>' | b'&'))
            && (self.sounds.is_none() || !text.contains("/play "))
            && (self.autolink.is_none() || (!bytes.contains(&b'@') && !text.contains("://") && !bytes.windows(4).any(|w| w.eq_ignore_ascii_case(b"www."))))
    }

    fn clean_into(&self, buf: &mut String, html: &str, host: &str, mentions: &[SokuryuMention]) {
        if self.is_safe_plain_fragment(html) { buf.push_str(html); return; }
        if self.allows_div {
            if let Some(inner) = html.strip_prefix("<div>").and_then(|s| s.strip_suffix("</div>")) {
                if self.is_safe_plain_fragment(inner) { buf.push_str(html); return; }
            }
        }
        if self.allows_p {
            if let Some(inner) = html.strip_prefix("<p>").and_then(|s| s.strip_suffix("</p>")) {
                if self.is_safe_plain_fragment(inner) { buf.push_str(html); return; }
            }
        }
        let drawn = self.attachments.is_some() && html.contains("<action-text-attachment");
        let cacheable = html.len() <= 64 << 10 && !drawn;
        if cacheable {
            let cache = self.cache.read().unwrap_or_else(|p| p.into_inner());
            if let Some(out) = cache.0.get(html) { buf.push_str(out); return; }
        }
        let out = match self.sounds.and_then(|sound| sound(html)) {
            Some(sound) => sound,
            None => {
                let rewritten = self.attachments.filter(|_| drawn).and_then(|draw| draw(html, host, mentions));
                let mut out = self.builder.clean(rewritten.as_deref().unwrap_or(html)).to_string();
                if let Some(target) = self.autolink { out = sokuryu_autolink(&out, target); }
                out
            }
        };
        buf.push_str(&out);
        if cacheable {
            let mut cache = self.cache.write().unwrap_or_else(|p| p.into_inner());
            let (map, bytes) = &mut *cache;
            if !map.contains_key(html) {
                let size = html.len() + out.len();
                if *bytes + size > SOKURYU_CACHE_MAX { map.clear(); *bytes = 0; }
                map.insert(html.to_owned(), out);
                *bytes += size;
            }
        }
    }
}

const SOKURYU_AUTOLINK_SCHEMES: [&str; 24] = [
    "ed2k", "ftp", "http", "https", "irc", "mailto", "news", "gopher", "nntp", "telnet", "webcal", "xmpp",
    "callto", "feed", "svn", "urn", "aim", "rsync", "tag", "ssh", "sftp", "rtsp", "afs", "file",
];

fn sokuryu_autolink(html: &str, target: &str) -> String {
    let has_at = html.as_bytes().contains(&b'@');
    let has_url = html.contains("://") || html.as_bytes().windows(4).any(|w| w.eq_ignore_ascii_case(b"www."));
    match (has_at, has_url) {
        (false, false) => html.to_owned(),
        (true, false) => sokuryu_autolink_emails(html, target),
        (false, true) => sokuryu_autolink_urls(html, target),
        (true, true) => sokuryu_autolink_emails(&sokuryu_autolink_urls(html, target), target),
    }
}

fn sokuryu_inside_tag(lower: &str, open: &str, close: &str) -> bool {
    let mut end = lower.len();
    while let Some(at) = lower[..end].rfind(open) {
        end = at;
        let after = &lower[at + open.len()..];
        if after.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') { continue; }
        if let Some(gt) = after.find('>') { return !after[gt + 1..].contains(close); }
    }
    false
}

fn sokuryu_autolinked(left: &str, right: &str) -> bool {
    let after_gt = left.rfind('>').map_or(0, |at| at + 1);
    let tail = &left[after_gt..];
    let inner = tail.char_indices().last().map_or("", |(k, _)| &tail[..k]);
    if inner.contains('<') && right.contains('>') { return true; }
    if !left.contains('<') { return false; }
    let lower = left.to_ascii_lowercase();
    sokuryu_inside_tag(&lower, "<a", "</a>") || sokuryu_inside_tag(&lower, "<code", "</code>") || sokuryu_inside_tag(&lower, "<pre", "</pre>")
}

fn sokuryu_autolink_urls(html: &str, target: &str) -> String {
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len() + 64);
    let (mut i, mut copied) = (0, 0);
    while i < bytes.len() {
        if !bytes[i].is_ascii_alphabetic() || !html.is_char_boundary(i) { i += 1; continue; }
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() { i += 1; continue; }
        let rest = &html[i..];
        let lower: String = rest.bytes().take(12).map(|b| b.to_ascii_lowercase() as char).collect();
        let www_ok = i == 0 || !matches!(bytes[i - 1], b'.' | b'_' | b'-' | b'/');
        let prefix = if www_ok && lower.starts_with("www.") { Some((4, false)) } else {
            SOKURYU_AUTOLINK_SCHEMES.iter().filter(|s| lower.starts_with(*s) && rest[s.len()..].starts_with("://")).map(|s| (s.len() + 3, true)).next()
        };
        let Some((plen, scheme)) = prefix else { i += 1; continue; };
        let body = &rest[plen..];
        let body_len = body.find(|c: char| c.is_ascii_whitespace() || matches!(c, '\u{b}' | '<' | '>' | '\u{a0}' | '"' | '\'')).unwrap_or(body.len());
        if body_len == 0 { i += 1; continue; }
        let end = i + plen + body_len;
        out.push_str(&html[copied..i]);
        copied = end;
        if sokuryu_autolinked(&html[..i], &html[end..]) { out.push_str(&html[i..end]); i = end; continue; }
        let mut href = html[i..end].to_string();
        let mut trailing = String::new();
        loop {
            if href.ends_with("&gt;") {
                href.truncate(href.len() - 4);
                trailing.insert_str(0, "&gt;");
                continue;
            }
            let Some(c) = href.chars().last() else { break; };
            if c.is_alphanumeric() || matches!(c, '_' | '/' | '-' | '=' | '&') { break; }
            href.pop();
            let open = match c { ']' => Some('['), ')' => Some('('), '}' => Some('{'), _ => None };
            if let Some(open) = open {
                if href.matches(open).count() > href.matches(c).count() { href.push(c); break; }
            }
            trailing.insert(0, c);
        }
        if href.len() <= plen { out.push_str(&html[i..end]); i = end; continue; }
        let link = if scheme { href.clone() } else { format!("http://{href}") };
        out.push_str(&format!("<a target=\"{target}\" href=\"{link}\">{href}</a>"));
        out.push_str(&trailing);
        i = end;
    }
    out.push_str(&html[copied..]);
    out
}

fn sokuryu_autolink_emails(html: &str, target: &str) -> String {
    let local = |c: char| c.is_ascii_alphanumeric() || "_.!#$%&'*/=?^`{|}~+-".contains(c);
    let first = |c: char| c.is_ascii_alphanumeric() || "_.!#$%+-".contains(c);
    let label = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mut out = String::with_capacity(html.len());
    let (mut copied, mut search) = (0, 0);
    while let Some(found) = html[search..].find('@') {
        let at = search + found;
        search = at + 1;
        let mut start = at;
        for (k, c) in html[copied..at].char_indices().rev() { if !local(c) { break; } start = copied + k; }
        while start < at && !first(html[start..].chars().next().unwrap_or(' ')) {
            start += html[start..].chars().next().map_or(1, |c| c.len_utf8());
        }
        if start == at { continue; }
        let domain = &html[at + 1..];
        let (mut len, mut labels) = (0, 0);
        loop {
            let n = domain[len..].chars().take_while(|c| label(*c)).map(char::len_utf8).sum::<usize>();
            if n == 0 { break; }
            len += n; labels += 1;
            if domain[len..].starts_with('.') && domain[len + 1..].chars().next().is_some_and(label) { len += 1; } else { break; }
        }
        if labels < 2 { continue; }
        let end = at + 1 + len;
        search = end;
        if sokuryu_autolinked(&html[..start], &html[end..]) { continue; }
        let address = html[start..end].replace('&', "&amp;").replace('\'', "&#39;");
        out.push_str(&html[copied..start]);
        out.push_str(&format!("<a target=\"{target}\" href=\"mailto:{address}\">{address}</a>"));
        copied = end;
    }
    out.push_str(&html[copied..]);
    out
}

#[allow(dead_code)]
fn sokuryu_play_name(html: &str) -> Option<String> {
    if !html.contains("/play ") { return None; }
    let text = plain_text(html);
    let name = text.strip_prefix("/play ")?;
    (!name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')).then(|| name.to_string())
}

#[allow(dead_code)]
fn sokuryu_editable_simple(buf: &mut String, html: &str) {
    let source = sokuryu_ruby_strip(html);
    if source.chars().all(char::is_whitespace) { return; }
    buf.push_str("value=\"");
    for c in source.chars() {
        match c { '&' => buf.push_str("&amp;"), '<' => buf.push_str("&lt;"), '>' => buf.push_str("&gt;"), '"' => buf.push_str("&quot;"), '\'' => buf.push_str("&#39;"), c => buf.push(c) }
    }
    buf.push('"');
}
"##;

/// Base64 GlobalID `sgid` decoder for ActionText mention attachables.
pub(crate) const ATTACHABLE_BASE64_RUNTIME: &str = r##"#[allow(dead_code)]
fn sokuryu_attachable_gid(sgid: &str) -> Option<(String, i64)> {
    use ::base64::Engine;
    let decode = |text: &str| -> Option<String> {
        let text = text.trim_end_matches('=');
        let bytes = ::base64::engine::general_purpose::STANDARD_NO_PAD.decode(text)
            .or_else(|_| ::base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text)).ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    };
    let find = |text: &str| -> Option<(String, i64)> {
        let rest = &text[text.find("gid://")? + 6..];
        let (_, rest) = rest.split_once('/')?;
        let (model, rest) = rest.split_once('/')?;
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        Some((model.to_string(), digits.parse().ok()?))
    };
    let envelope = decode(sgid.split("--").next()?)?.replace("\\/", "/");
    if let Some(found) = find(&envelope) { return Some(found); }
    let inner = envelope.split_once("\"message\":\"")?.1.split('"').next()?;
    find(&decode(inner)?)
}
"##;

/// Fallback `sgid` decoder stub when mentions are not configured.
pub(crate) const ATTACHABLE_NOOP_RUNTIME: &str = r##"#[allow(dead_code)]
fn sokuryu_attachable_gid(_sgid: &str) -> Option<(String, i64)> { None }
"##;

/// ActionText opengraph embed and mention DOM rewriting runtime.
pub(crate) const ATTACHMENT_RUNTIME: &str = r##"struct SokuryuOpengraph { href: Option<String>, url: Option<String>, filename: Option<String>, description: Option<String> }
const SOKURYU_OPENGRAPH: &str = "application/vnd.actiontext.opengraph-embed";
const SOKURYU_MENTION: &str = "application/vnd.campfire.mention";
const SOKURYU_TWITTER_AVATAR: &str = "https://pbs.twimg.com/profile_images";
const SOKURYU_VOID_TAGS: [&str; 14] = ["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"];
enum SokuryuAttachment { Opengraph(SokuryuOpengraph), Mention(Option<i64>) }
type SokuryuOpengraphDrawFn = fn(&str, &str, &str, &str, &str, bool, bool, bool) -> String;
type SokuryuMentionDrawFn = fn(i64, &str, &str, &str) -> String;

fn sokuryu_rails_plain_text(element: ::scraper::ElementRef) -> String {
    let chomp = |text: String| text.trim_end_matches(['\n', '\r']).to_string();
    let mut out = String::new();
    for child in element.children() {
        if let Some(child) = ::scraper::ElementRef::wrap(child) {
            match child.value().name() {
                "action-text-attachment" => {}
                "p" | "h1" => out.push_str(&format!("{}\n\n", chomp(sokuryu_rails_plain_text(child)))),
                "div" => out.push_str(&format!("{}\n", chomp(sokuryu_rails_plain_text(child)))),
                "br" => out.push('\n'),
                _ => out.push_str(&sokuryu_rails_plain_text(child)),
            }
        } else if let Some(text) = child.value().as_text() {
            let text: &str = text;
            out.push_str(text.trim_end_matches(['\n', '\r']));
        }
    }
    out
}

fn sokuryu_web_url(value: Option<&str>, request_host: &str) -> Option<String> {
    let value = value?;
    if value.trim().is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) || value.bytes().any(|b| b"<>\"\\^`{|}".contains(&b)) { return None; }
    let bytes = value.as_bytes();
    for (at, &b) in bytes.iter().enumerate() {
        let hex = |k: usize| bytes.get(k).is_some_and(|d| d.is_ascii_hexdigit());
        if b == b'%' && !(hex(at + 1) && hex(at + 2)) { return None; }
    }
    let (scheme, rest) = value.split_once(':')?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) { return None; }
    let authority = rest.strip_prefix("//")?.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.starts_with('[') { return None; }
    let host = host_port.split(':').next().unwrap_or("");
    let last = host.split('.').filter(|label| !label.is_empty()).last()?;
    let named = !host.is_empty() && !host.contains('%') && host.contains('.') && last.chars().any(|c| c.is_ascii_alphabetic()) && !last.to_ascii_lowercase().starts_with("0x");
    let canonical = |h: &str| h.to_ascii_lowercase().strip_suffix('.').map(str::to_string).unwrap_or_else(|| h.to_ascii_lowercase());
    (named && canonical(host) != canonical(request_host)).then(|| value.to_string())
}

fn sokuryu_request_host(base: &str) -> &str {
    let rest = base.split_once("://").map_or(base, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority.rsplit('@').next().unwrap_or("").split(':').next().unwrap_or("")
}

fn sokuryu_element_text(element: ::scraper::ElementRef) -> String { sokuryu_ruby_strip(&element.text().collect::<String>()).to_string() }

fn sokuryu_opengraph(element: ::scraper::ElementRef, host: &str) -> SokuryuOpengraph {
    let attr = |name: &str| element.value().attr(name);
    if attr("filename").is_some_and(|f| !f.trim().is_empty()) {
        return SokuryuOpengraph { href: sokuryu_web_url(attr("href"), host), url: sokuryu_web_url(attr("url"), host), filename: attr("filename").map(str::to_string), description: attr("caption").map(str::to_string) };
    }
    static SEL_TITLE: std::sync::LazyLock<::scraper::Selector> = std::sync::LazyLock::new(|| ::scraper::Selector::parse(".og-embed__title").expect("selector"));
    static SEL_A: std::sync::LazyLock<::scraper::Selector> = std::sync::LazyLock::new(|| ::scraper::Selector::parse("a").expect("selector"));
    static SEL_IMG: std::sync::LazyLock<::scraper::Selector> = std::sync::LazyLock::new(|| ::scraper::Selector::parse(".og-embed__image img").expect("selector"));
    static SEL_DESC: std::sync::LazyLock<::scraper::Selector> = std::sync::LazyLock::new(|| ::scraper::Selector::parse(".og-embed__description").expect("selector"));
    let fragment = ::scraper::Html::parse_fragment(attr("content").unwrap_or(""));
    let title = fragment.select(&SEL_TITLE).next();
    let link = title.and_then(|t| t.select(&SEL_A).next());
    SokuryuOpengraph {
        href: sokuryu_web_url(link.and_then(|l| l.value().attr("href")), host),
        url: sokuryu_web_url(fragment.select(&SEL_IMG).next().and_then(|i| i.value().attr("src")), host),
        filename: link.or(title).map(sokuryu_element_text),
        description: fragment.select(&SEL_DESC).next().map(sokuryu_element_text),
    }
}

fn sokuryu_truncate(text: &str, length: usize) -> String {
    if text.chars().count() <= length { return text.to_string(); }
    let kept: String = text.chars().take(length - 1).collect();
    format!("{kept}…")
}

fn sokuryu_draw_opengraph(draw: SokuryuOpengraphDrawFn, embed: &SokuryuOpengraph) -> String {
    let href = embed.href.as_deref().unwrap_or("");
    let filename = embed.filename.as_deref().unwrap_or("");
    let title = match &embed.filename { Some(f) => sokuryu_truncate(f, 280), None => href.to_string() };
    let description = sokuryu_truncate(embed.description.as_deref().unwrap_or(""), 560);
    let image = embed.url.as_deref().unwrap_or("");
    draw(href, &title, &description, image, filename, image.starts_with(SOKURYU_TWITTER_AVATAR), embed.href.is_some(), embed.url.is_some())
}

fn sokuryu_is_embed(element: ::scraper::ElementRef) -> bool {
    element.value().name() == "action-text-attachment" && element.value().attr("content-type").is_some_and(|t| t.contains(SOKURYU_OPENGRAPH) || t.contains(SOKURYU_MENTION))
}

fn sokuryu_find_embeds(element: ::scraper::ElementRef, host: &str, found: &mut Vec<SokuryuAttachment>) {
    for child in element.children() {
        if let Some(child) = ::scraper::ElementRef::wrap(child) {
            if sokuryu_is_embed(child) {
                if child.value().attr("content-type").is_some_and(|t| t.contains(SOKURYU_MENTION)) {
                    let user = child.value().attr("sgid").and_then(sokuryu_attachable_gid).filter(|(model, _)| model == "User");
                    found.push(SokuryuAttachment::Mention(user.map(|(_, id)| id)));
                } else {
                    found.push(SokuryuAttachment::Opengraph(sokuryu_opengraph(child, host)));
                }
            } else { sokuryu_find_embeds(child, host, found); }
        }
    }
}

fn sokuryu_has_attachment(element: ::scraper::ElementRef) -> bool { element.descendants().filter_map(::scraper::ElementRef::wrap).any(|e| e.value().name() == "action-text-attachment") }
fn sokuryu_has_div(element: ::scraper::ElementRef) -> bool { element.descendants().filter_map(::scraper::ElementRef::wrap).any(|e| e.value().name() == "div") }

fn sokuryu_normalize_tweet_url(url: &str) -> String {
    if url.trim().is_empty() || url.chars().any(char::is_whitespace) || !(url.contains("x.com") || url.contains("twitter.com")) { return url.to_string(); }
    let (rest, fragment) = match url.split_once('#') { Some((r, f)) => (r, format!("#{f}")), None => (url, String::new()) };
    let rest = rest.split_once('?').map_or(rest, |(r, _)| r);
    let Some((scheme, after)) = rest.split_once("://") else { return format!("{rest}{fragment}"); };
    let (authority, path) = match after.find('/') { Some(at) => after.split_at(at), None => (after, "") };
    let (userinfo, host_port) = match authority.rsplit_once('@') { Some((u, hp)) => (format!("{u}@"), hp), None => (String::new(), authority) };
    let (host, port) = match host_port.split_once(':') { Some((h, p)) => (h, format!(":{p}")), None => (host_port, String::new()) };
    let host = if host.eq_ignore_ascii_case("x.com") { "twitter.com" } else { host };
    format!("{scheme}://{userinfo}{host}{port}{path}{fragment}")
}

fn sokuryu_escape_into(out: &mut String, text: &str, attribute: bool) {
    for c in text.chars() {
        match c { '&' => out.push_str("&amp;"), '<' => out.push_str("&lt;"), '>' => out.push_str("&gt;"), '"' if attribute => out.push_str("&quot;"), _ => out.push(c) }
    }
}

struct SokuryuBody { drawn: Vec<String>, solo: bool, trix: bool }

fn sokuryu_write_body(element: ::scraper::ElementRef, body: &SokuryuBody, next: &mut usize, out: &mut String) {
    for child in element.children() {
        if let Some(child) = ::scraper::ElementRef::wrap(child) {
            let name = child.value().name();
            if sokuryu_is_embed(child) {
                if let Some(drawn) = body.drawn.get(*next) { out.push_str(drawn); }
                *next += 1; continue;
            }
            if body.solo && !body.trix && name == "p" && !sokuryu_has_attachment(child) { continue; }
            out.push('<'); out.push_str(name);
            for (key, value) in child.value().attrs() {
                out.push(' '); out.push_str(key); out.push_str("=\""); sokuryu_escape_into(out, value, true); out.push('"');
            }
            out.push('>');
            if body.solo && body.trix && name == "div" {
                if let Some(drawn) = body.drawn.first() { out.push_str(drawn); }
            } else if !SOKURYU_VOID_TAGS.contains(&name) { sokuryu_write_body(child, body, next, out); }
            if !SOKURYU_VOID_TAGS.contains(&name) { out.push_str("</"); out.push_str(name); out.push('>'); }
        } else if let Some(text) = child.value().as_text() {
            let text: &str = text;
            sokuryu_escape_into(out, text, false);
        }
    }
}

fn sokuryu_draw_embeds(html: &str, host: &str, draw: Option<SokuryuOpengraphDrawFn>, draw_mention: Option<SokuryuMentionDrawFn>, mentions: &[SokuryuMention]) -> Option<String> {
    let host = sokuryu_request_host(host);
    let fragment = ::scraper::Html::parse_fragment(html);
    let root = fragment.root_element();
    let mut found = Vec::new();
    sokuryu_find_embeds(root, host, &mut found);
    if found.is_empty() { return None; }
    let solo = found.len() == 1 && matches!(&found[0], SokuryuAttachment::Opengraph(embed) if embed.href.as_deref().is_some_and(|href| {
        let text = sokuryu_rails_plain_text(root);
        sokuryu_normalize_tweet_url(href) == sokuryu_normalize_tweet_url(text.trim_end_matches(['\n', '\r']))
    }));
    let draw_one = |attachment: &SokuryuAttachment| match attachment {
        SokuryuAttachment::Opengraph(embed) => draw.map(|d| sokuryu_draw_opengraph(d, embed)).unwrap_or_default(),
        SokuryuAttachment::Mention(id) => match (draw_mention, id.and_then(|uid| mentions.iter().find(|m| m.id == uid))) {
            (Some(d), Some(user)) => d(user.id, &user.name, &user.title, &user.version),
            _ => String::new(),
        },
    };
    let body = SokuryuBody {
        drawn: found.iter().map(|a| {
            let mut drawn = draw_one(a);
            if drawn.ends_with('\n') { drawn.pop(); if drawn.ends_with('\r') { drawn.pop(); } }
            drawn
        }).collect(),
        solo, trix: sokuryu_has_div(root),
    };
    let mut out = String::new();
    sokuryu_write_body(root, &body, &mut 0, &mut out);
    Some(out)
}
"##;
