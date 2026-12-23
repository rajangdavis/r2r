//! Emitter for generated `src/sanitizer.rs` (custom `sanitizer` profiles + ActionText runtime).

use crate::emit::body::rust_str;
use crate::emit::sanitizer_tpl;
use crate::ir::AxumIr;
use crate::ir_sanitizer::{
    ir_has_attachments, ir_needs_base64_sanitizer, ir_needs_emoji_regex, ir_needs_scraper,
    SanitizerSpec, SoundAsset,
};
use std::fmt::Write as _;

const EDITABLE_RUNTIME: &str = r##"const SOKURYU_EDITABLE_VOID: [&str; 18] = ["area", "base", "basefont", "bgsound", "br", "col", "embed", "frame", "hr", "img", "input", "keygen", "link", "meta", "param", "source", "track", "wbr"];
const SOKURYU_EDITABLE_RAW: [&str; 8] = ["style", "script", "xmp", "iframe", "noembed", "noframes", "plaintext", "noscript"];

#[allow(dead_code)]
fn sokuryu_editable_escape(out: &mut String, text: &str, attribute: bool) {
    for c in text.chars() {
        match c { '&' => out.push_str("&amp;"), '\u{a0}' => out.push_str("&nbsp;"), '"' if attribute => out.push_str("&quot;"), '<' if !attribute => out.push_str("&lt;"), '>' if !attribute => out.push_str("&gt;"), _ => out.push(c) }
    }
}

#[allow(dead_code)]
fn sokuryu_attachment_orders(source: &str) -> Vec<Vec<String>> {
    let lower = source.to_ascii_lowercase();
    let bytes = source.as_bytes();
    let mut orders = Vec::new();
    let mut from = 0;
    while let Some(found) = lower[from..].find("<action-text-attachment") {
        let mut i = from + found + "<action-text-attachment".len();
        from = i;
        if !bytes.get(i).is_some_and(|b| b.is_ascii_whitespace() || *b == b'/' || *b == b'>') { continue; }
        let mut names: Vec<String> = Vec::new();
        loop {
            while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') { i += 1; }
            if i >= bytes.len() || bytes[i] == b'>' { break; }
            let start = i; i += 1;
            while i < bytes.len() && !(bytes[i].is_ascii_whitespace() || matches!(bytes[i], b'/' | b'>' | b'=')) { i += 1; }
            let name = lower[start..i].to_string();
            if !names.contains(&name) { names.push(name); }
            while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
            if bytes.get(i) == Some(&b'=') {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
                match bytes.get(i) {
                    Some(&quote) if quote == b'"' || quote == b'\'' => { i += 1; while i < bytes.len() && bytes[i] != quote { i += 1; } i += 1; }
                    _ => { while i < bytes.len() && !(bytes[i].is_ascii_whitespace() || bytes[i] == b'>') { i += 1; } }
                }
            }
        }
        orders.push(names);
        from = i.min(source.len());
    }
    orders
}

#[allow(dead_code)]
fn sokuryu_editable_write<F: FnMut(::scraper::ElementRef, &mut Vec<(String, String)>) -> bool>(
    element: ::scraper::ElementRef, orders: &[Vec<String>], next: &mut usize, rewrite: &mut F, raw: bool, out: &mut String,
) {
    for child in element.children() {
        if let Some(child) = ::scraper::ElementRef::wrap(child) {
            let name = child.value().name();
            let mut attrs: Vec<(String, String)> = child.value().attrs().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            if name == "action-text-attachment" {
                let order = orders.get(*next);
                *next += 1;
                if let Some(order) = order {
                    let position = |key: &str| order.iter().position(|n| n == key);
                    if attrs.len() == order.len() && attrs.iter().all(|(key, _)| position(key).is_some()) {
                        attrs.sort_by_key(|(key, _)| position(key));
                    }
                }
                if !rewrite(child, &mut attrs) { continue; }
            }
            out.push('<'); out.push_str(name);
            for (key, value) in &attrs {
                out.push(' '); out.push_str(key); out.push_str("=\""); sokuryu_editable_escape(out, value, true); out.push('"');
            }
            out.push('>');
            if SOKURYU_EDITABLE_VOID.contains(&name) { continue; }
            sokuryu_editable_write(child, orders, next, rewrite, SOKURYU_EDITABLE_RAW.contains(&name), out);
            out.push_str("</"); out.push_str(name); out.push('>');
        } else if let Some(text) = child.value().as_text() {
            let text: &str = text;
            if raw { out.push_str(text); } else { sokuryu_editable_escape(out, text, false); }
        } else if let Some(comment) = child.value().as_comment() {
            let comment: &str = comment;
            out.push_str("<!--"); out.push_str(comment); out.push_str("-->");
        }
    }
}

#[allow(dead_code)]
fn sokuryu_editable_set(attrs: &mut Vec<(String, String)>, name: &str, value: String) {
    match attrs.iter_mut().find(|(key, _)| key == name) { Some(entry) => entry.1 = value, None => attrs.push((name.to_string(), value)) }
}

#[allow(dead_code)]
fn sokuryu_json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"), '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"), '\u{8}' => out.push_str("\\b"), '\u{c}' => out.push_str("\\f"),
            '<' => out.push_str("\\u003c"), '>' => out.push_str("\\u003e"), '&' => out.push_str("\\u0026"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(dead_code)]
fn sokuryu_editable_attachable(element: ::scraper::ElementRef, host: &str) -> Option<SokuryuAttachment> {
    let content_type = element.value().attr("content-type").unwrap_or("");
    if content_type.contains(SOKURYU_OPENGRAPH) { return Some(SokuryuAttachment::Opengraph(sokuryu_opengraph(element, host))); }
    let user = element.value().attr("sgid").and_then(sokuryu_attachable_gid).filter(|(model, _)| model == "User");
    match user { Some((_, id)) => Some(SokuryuAttachment::Mention(Some(id))), None if content_type.contains(SOKURYU_MENTION) => Some(SokuryuAttachment::Mention(None)), None => None }
}

#[allow(dead_code)]
fn sokuryu_editable_attribute(
    buf: &mut String, html: &str, host: &str, draw_embed: Option<SokuryuOpengraphDrawFn>, draw_mention: Option<SokuryuMentionDrawFn>, mentions: &[SokuryuMention],
) {
    let host = sokuryu_request_host(host);
    let draw = |attachment: &SokuryuAttachment| -> Option<String> {
        let mut drawn = match attachment {
            SokuryuAttachment::Opengraph(embed) => sokuryu_draw_opengraph(draw_embed?, embed),
            SokuryuAttachment::Mention(id) => {
                let user = id.and_then(|uid| mentions.iter().find(|m| m.id == uid))?;
                (draw_mention?)(user.id, &user.name, &user.title, &user.version)
            }
        };
        if drawn.ends_with("\r\n") { drawn.truncate(drawn.len() - 2); } else if drawn.ends_with('\n') || drawn.ends_with('\r') { drawn.pop(); }
        Some(drawn)
    };
    let source = sokuryu_ruby_strip(html);
    let fragment = ::scraper::Html::parse_fragment(source);
    let mut editable = String::new();
    sokuryu_editable_write(fragment.root_element(), &sokuryu_attachment_orders(source), &mut 0, &mut |element, attrs| {
        let Some(attachment) = sokuryu_editable_attachable(element, host) else { return true };
        let Some(content) = draw(&attachment) else { return false };
        let content_type = match attachment { SokuryuAttachment::Opengraph(_) => SOKURYU_OPENGRAPH, SokuryuAttachment::Mention(_) => SOKURYU_MENTION };
        sokuryu_editable_set(attrs, "content-type", content_type.to_string());
        sokuryu_editable_set(attrs, "content", content);
        true
    }, false, &mut editable);
    if editable.chars().all(char::is_whitespace) { return; }
    let source = sokuryu_ruby_strip(&editable);
    let fragment = ::scraper::Html::parse_fragment(source);
    let mut value = String::new();
    sokuryu_editable_write(fragment.root_element(), &sokuryu_attachment_orders(source), &mut 0, &mut |element, attrs| {
        let has_url = attrs.iter().any(|(key, v)| key == "url" && !v.chars().all(char::is_whitespace));
        if !has_url {
            if let Some(content) = sokuryu_editable_attachable(element, host).and_then(|a| draw(&a)) {
                sokuryu_editable_set(attrs, "content", sokuryu_json_string(&content));
            }
        }
        true
    }, false, &mut value);
    buf.push_str("value=\"");
    for c in value.chars() {
        match c { '&' => buf.push_str("&amp;"), '<' => buf.push_str("&lt;"), '>' => buf.push_str("&gt;"), '"' => buf.push_str("&quot;"), '\'' => buf.push_str("&#39;"), c => buf.push(c) }
    }
    buf.push('"');
}
"##;

fn resolve_asset_url(ir: &AxumIr, logical: &str) -> String {
    for (k, v) in &ir.html.options.asset_digests {
        if k == logical {
            return v.clone();
        }
    }
    format!("/assets/{logical}")
}

fn emit_profile(ir: &AxumIr, spec: &SanitizerSpec, out: &mut String) {
    let pident = r2r_html::sanitize_ident(&spec.name);
    let upper = pident.to_ascii_uppercase();
    let og_partial = spec.attachments.get("application/vnd.actiontext.opengraph-embed");
    let mention_partial = spec.attachments.get("application/vnd.campfire.mention");
    let has_att = og_partial.is_some() || mention_partial.is_some();
    let has_sounds = !spec.sounds.is_empty();

    if let Some(og_name) = og_partial {
        let og_ident = r2r_html::sanitize_ident(og_name);
        let _ = writeln!(out, "fn sokuryu_render_og_{pident}(href: &str, title: &str, description: &str, image: &str, filename: &str, twitter_avatar: bool, has_href: bool, has_image: bool) -> String {{");
        out.push_str("    let mut locals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();\n");
        out.push_str("    locals.insert(\"href\", href.to_string());\n");
        out.push_str("    locals.insert(\"url\", image.to_string());\n");
        out.push_str("    locals.insert(\"image\", image.to_string());\n");
        out.push_str("    locals.insert(\"title\", title.to_string());\n");
        out.push_str("    locals.insert(\"filename\", filename.to_string());\n");
        out.push_str("    locals.insert(\"description\", description.to_string());\n");
        out.push_str("    locals.insert(\"content_type\", \"application/vnd.actiontext.opengraph-embed\".to_string());\n");
        out.push_str("    locals.insert(\"twitter_avatar\", if twitter_avatar { \"true\" } else { \"\" }.to_string());\n");
        out.push_str("    locals.insert(\"has_href\", if has_href { \"true\" } else { \"\" }.to_string());\n");
        out.push_str("    locals.insert(\"has_image\", if has_image { \"true\" } else { \"\" }.to_string());\n");
        let og_call = if ir.html.find_partial(og_name).is_some() { format!("crate::views::render_partial_map_{og_ident}(&locals)") } else { format!("crate::views::render_view_{og_ident}(Some(\"\"), &locals)") };
        let _ = writeln!(out, "    {og_call}");
        out.push_str("}\n\n");
    }

    if let Some(m_name) = mention_partial {
        let m_ident = r2r_html::sanitize_ident(m_name);
        let _ = writeln!(out, "fn sokuryu_render_mention_{pident}(id: i64, name: &str, title: &str, version: &str) -> String {{");
        out.push_str("    let mut locals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();\n");
        out.push_str("    locals.insert(\"id\", id.to_string());\n");
        out.push_str("    locals.insert(\"name\", name.to_string());\n");
        out.push_str("    locals.insert(\"title\", title.to_string());\n");
        out.push_str("    locals.insert(\"version\", version.to_string());\n");
        let m_call = if ir.html.find_partial(m_name).is_some() { format!("crate::views::render_partial_map_{m_ident}(&locals)") } else { format!("crate::views::render_view_{m_ident}(Some(\"\"), &locals)") };
        let _ = writeln!(out, "    {m_call}");
        out.push_str("}\n\n");
    }

    let og_opt = if og_partial.is_some() { format!("Some(sokuryu_render_og_{pident})") } else { "None".to_string() };
    let mention_opt = if mention_partial.is_some() { format!("Some(sokuryu_render_mention_{pident})") } else { "None".to_string() };

    if has_att {
        let _ = writeln!(out, "fn sokuryu_attachments_{pident}(html: &str, host: &str, mentions: &[SokuryuMention]) -> Option<String> {{");
        let _ = writeln!(out, "    sokuryu_draw_embeds(html, host, {og_opt}, {mention_opt}, mentions)");
        out.push_str("}\n\n");
    }

    if has_sounds {
        let _ = writeln!(out, "fn sokuryu_sound_{pident}_render(name: &str) -> Option<String> {{");
        out.push_str("    match name {\n");
        for (skey, asset) in &spec.sounds {
            let mp3_url = resolve_asset_url(ir, &format!("{skey}.mp3"));
            match asset {
                SoundAsset::Text(txt) => {
                    let p_name = &spec.sound_partials["text"];
                    let p_ident = r2r_html::sanitize_ident(p_name);
                    let p_call = if ir.html.find_partial(p_name).is_some() { format!("crate::views::render_partial_map_{p_ident}(&locals)") } else { format!("crate::views::render_view_{p_ident}(Some(\"\"), &locals)") };
                    let _ = writeln!(out, "        {} => {{", rust_str(skey));
                    out.push_str("            let mut locals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();\n");
                    let _ = writeln!(out, "            locals.insert(\"url\", {}.to_string());", rust_str(&mp3_url));
                    let _ = writeln!(out, "            locals.insert(\"text\", {}.to_string());", rust_str(txt));
                    let _ = writeln!(out, "            Some({p_call})");
                    out.push_str("        }\n");
                }
                SoundAsset::Image { path, width, height } => {
                    let p_name = &spec.sound_partials["image"];
                    let p_ident = r2r_html::sanitize_ident(p_name);
                    let p_call = if ir.html.find_partial(p_name).is_some() { format!("crate::views::render_partial_map_{p_ident}(&locals)") } else { format!("crate::views::render_view_{p_ident}(Some(\"\"), &locals)") };
                    let img_url = resolve_asset_url(ir, path);
                    let _ = writeln!(out, "        {} => {{", rust_str(skey));
                    out.push_str("            let mut locals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();\n");
                    let _ = writeln!(out, "            locals.insert(\"url\", {}.to_string());", rust_str(&mp3_url));
                    let _ = writeln!(out, "            locals.insert(\"src\", {}.to_string());", rust_str(&img_url));
                    let _ = writeln!(out, "            locals.insert(\"width\", {}.to_string());", rust_str(&width.to_string()));
                    let _ = writeln!(out, "            locals.insert(\"height\", {}.to_string());", rust_str(&height.to_string()));
                    let _ = writeln!(out, "            Some({p_call})");
                    out.push_str("        }\n");
                }
            }
        }
        out.push_str("        _ => None,\n    }\n}\n\n");
        let _ = writeln!(out, "fn sokuryu_sounds_{pident}(html: &str) -> Option<String> {{ sokuryu_play_name(html).and_then(|name| sokuryu_sound_{pident}_render(&name)) }}\n");
        let _ = writeln!(out, "#[allow(dead_code)]\npub fn is_sound_profile_{pident}(html: &str) -> bool {{ sokuryu_sounds_{pident}(html).is_some() }}\n");
    } else {
        let _ = writeln!(out, "#[allow(dead_code)]\npub fn is_sound_profile_{pident}(_html: &str) -> bool {{ false }}\n");
    }

    let tags_lit: Vec<String> = spec.tags.iter().map(|t| rust_str(t)).collect();
    let attrs_lit: Vec<String> = spec.attributes.iter().map(|a| rust_str(a)).collect();
    let auto_lit = match &spec.autolink_target {
        Some(t) => format!("Some({})", rust_str(t)),
        None => "None".to_string(),
    };
    let mut chain = String::new();
    if has_att { let _ = write!(chain, ".with_attachments(sokuryu_attachments_{pident})"); }
    if has_sounds { let _ = write!(chain, ".with_sounds(sokuryu_sounds_{pident})"); }
    let _ = writeln!(out, "static SOKURYU_SANITIZER_{upper}: std::sync::LazyLock<SokuryuSanitizer> = std::sync::LazyLock::new(|| {{");
    let _ = writeln!(out, "    SokuryuSanitizer::new(&[{}], &[{}], {}, {}){chain}", tags_lit.join(", "), attrs_lit.join(", "), spec.link_rel, auto_lit);
    out.push_str("});\n\n");

    let _ = writeln!(out, "#[allow(dead_code)]\npub fn sanitize_profile_{pident}_into(buf: &mut String, html: &str, host: &str, mentions_json: &str) {{");
    if mention_partial.is_some() {
        out.push_str("    let mentions = sokuryu_parse_mentions(mentions_json);\n");
        let _ = writeln!(out, "    SOKURYU_SANITIZER_{upper}.clean_into(buf, html, host, &mentions);");
    } else if has_att {
        out.push_str("    let _ = mentions_json;\n");
        let _ = writeln!(out, "    SOKURYU_SANITIZER_{upper}.clean_into(buf, html, host, &[]);");
    } else {
        out.push_str("    let _ = (host, mentions_json);\n");
        let _ = writeln!(out, "    SOKURYU_SANITIZER_{upper}.clean_into(buf, html, \"\", &[]);");
    }
    out.push_str("}\n\n");

    let _ = writeln!(out, "#[allow(dead_code)]\npub fn sanitize_profile_{pident}(html: &str, host: &str, mentions_json: &str) -> String {{");
    out.push_str("    let mut out = String::with_capacity(html.len());\n");
    let _ = writeln!(out, "    sanitize_profile_{pident}_into(&mut out, html, host, mentions_json);");
    out.push_str("    out\n}\n\n");

    let _ = writeln!(out, "#[allow(dead_code)]\npub fn editable_profile_{pident}_into(buf: &mut String, html: &str, host: &str, mentions_json: &str) {{");
    if has_att {
        out.push_str("    let mentions = sokuryu_parse_mentions(mentions_json);\n");
        let _ = writeln!(out, "    sokuryu_editable_attribute(buf, html, host, {og_opt}, {mention_opt}, &mentions);");
    } else {
        out.push_str("    let _ = (host, mentions_json);\n");
        out.push_str("    sokuryu_editable_simple(buf, html);\n");
    }
    out.push_str("}\n\n");
}

/// Emit the complete `src/sanitizer.rs` module for `ir`.
pub fn emit_sanitizer_rs(ir: &AxumIr) -> String {
    let mut out = String::from("//! Generated HTML sanitizer and ActionText attachables runtime.\n\n");
    out.push_str(sanitizer_tpl::BASE_RUNTIME);
    out.push('\n');
    if ir_needs_scraper(ir) {
        out.push_str(sanitizer_tpl::ACTION_TEXT_HTML_SCRAPER);
    } else {
        out.push_str(sanitizer_tpl::ACTION_TEXT_HTML_PLAIN);
    }
    out.push('\n');
    if ir_needs_emoji_regex(ir) {
        out.push_str(sanitizer_tpl::ALL_EMOJI_REGEX);
    } else {
        out.push_str(sanitizer_tpl::ALL_EMOJI_FALLBACK);
    }
    out.push('\n');
    if !ir.sanitizers.is_empty() {
        out.push_str(sanitizer_tpl::PROFILE_RUNTIME);
        out.push('\n');
        if ir_has_attachments(ir) {
            if ir_needs_base64_sanitizer(ir) {
                out.push_str(sanitizer_tpl::ATTACHABLE_BASE64_RUNTIME);
            } else {
                out.push_str(sanitizer_tpl::ATTACHABLE_NOOP_RUNTIME);
            }
            out.push('\n');
            out.push_str(sanitizer_tpl::ATTACHMENT_RUNTIME);
            out.push('\n');
            out.push_str(EDITABLE_RUNTIME);
            out.push('\n');
        }
        for spec in &ir.sanitizers {
            emit_profile(ir, spec, &mut out);
        }
    }
    out
}
