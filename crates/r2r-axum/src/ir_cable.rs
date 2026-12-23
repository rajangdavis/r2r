//! Declarative WebSocket / ActionCable IR types and helper predicates (Wave CP4).

use crate::ir::{AxumIr, CookieFormat};
use serde::{Deserialize, Serialize};

/// Connection handshake block (`connect do ... end`) inside a `cable` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CableConnectSpec {
    pub body_source: String,
    pub line: usize,
}

/// Declarative WebSocket / Sokuryu Cable endpoint (`cable "/cable", authenticate_with: :user do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CableSpec {
    pub path: String,
    pub authenticate_with: Option<String>,
    #[serde(default)]
    pub identified_by: Vec<String>,
    #[serde(default)]
    pub connect: Option<CableConnectSpec>,
    pub channels: Vec<CableChannelSpec>,
    pub line: usize,
}

/// Custom RPC `perform :action_name do |user, ...| ... end` handler on a cable channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CablePerformSpec {
    pub action: String,
    pub params: Vec<String>,
    pub body_source: String,
    pub line: usize,
}

/// Declarative ActionCable channel inside a `cable` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CableChannelSpec {
    pub class_name: String,
    pub channel_name: String,
    pub signed_stream: Option<String>,
    pub room_param: Option<String>,
    pub member_of: Option<String>,
    pub on_subscribe: Option<String>,
    pub stream_from: Option<(Vec<String>, String)>,
    pub stream_for: Option<(Vec<String>, String)>,
    pub after_subscribe: Option<(Vec<String>, String)>,
    pub on_unsubscribe: Option<(Vec<String>, String)>,
    pub performs: Vec<CablePerformSpec>,
    pub line: usize,
}

fn underscore_segment(seg: &str) -> String {
    let chars: Vec<char> = seg.chars().collect();
    let mut out = String::with_capacity(seg.len() + 4);
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '-' {
            out.push('_');
            continue;
        }
        if ch.is_ascii_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                if prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_is_lower)
                {
                    if !out.ends_with('_') {
                        out.push('_');
                    }
                }
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Normalize an ActionCable class name following `ActionCable::Channel::Naming#channel_name`.
pub fn action_cable_channel_name(class_name: &str) -> String {
    let trimmed = class_name.trim();
    let base = trimmed.strip_suffix("Channel").unwrap_or(trimmed);
    base.split("::")
        .filter(|s| !s.is_empty())
        .map(underscore_segment)
        .collect::<Vec<_>>()
        .join(":")
}

fn any_body_matches(ir: &AxumIr, mut pred: impl FnMut(&str) -> bool) -> bool {
    if ir.routes.iter().any(|r| pred(&r.body_source))
        || ir.not_found.as_ref().is_some_and(|r| pred(&r.body_source))
        || ir.controllers.iter().any(|c| {
            c.defs.iter().any(|d| pred(&d.body_source))
                || c.layout_locals.iter().any(|l| pred(&l.expr))
        })
    {
        return true;
    }
    ir.cable.as_ref().is_some_and(|cable| {
        cable.connect.as_ref().is_some_and(|c| pred(&c.body_source))
            || cable.channels.iter().any(|ch| {
            ch.stream_from.as_ref().is_some_and(|(_, b)| pred(b))
                || ch.stream_for.as_ref().is_some_and(|(_, b)| pred(b))
                || ch.after_subscribe.as_ref().is_some_and(|(_, b)| pred(b))
                || ch.on_unsubscribe.as_ref().is_some_and(|(_, b)| pred(b))
                || ch.performs.iter().any(|p| pred(&p.body_source))
        })
    })
}

/// Return `true` when a `cable` WebSocket endpoint is declared.
pub fn ir_uses_cable(ir: &AxumIr) -> bool {
    ir.cable.is_some()
}

/// Return `true` when `cookies` uses Rails wire format (`:rails` or `:rails7`).
pub fn ir_uses_rails_cookies(ir: &AxumIr) -> bool {
    ir.cookies
        .as_ref()
        .is_some_and(|c| matches!(c.format, CookieFormat::Rails | CookieFormat::Rails7))
}

/// Return `true` when any route, controller, or cable channel uses Rails signed/global IDs.
pub fn ir_uses_rails_signed_ids(ir: &AxumIr) -> bool {
    const NEEDLES: &[&str] = &[
        "rails_signed_id_for",
        "find_signed",
        "rails_signed_global_id",
        "find_rails_signed_global_id",
        "turbo_signed_stream_name",
        "global_id_param",
    ];
    let has_signed_stream = ir
        .cable
        .as_ref()
        .is_some_and(|c| c.channels.iter().any(|ch| ch.signed_stream.is_some()));
    has_signed_stream || any_body_matches(ir, |body| NEEDLES.iter().any(|n| body.contains(n)))
}

fn body_uses_rails_cookie_format(body: &str) -> bool {
    body.contains("format: :rails") || body.contains("format: \"rails")
}

/// Return `true` when any Rails-compatible cookie or signed-ID helper is required.
pub fn ir_uses_rails_crypto(ir: &AxumIr) -> bool {
    ir_uses_rails_cookies(ir)
        || ir_uses_rails_signed_ids(ir)
        || any_body_matches(ir, body_uses_rails_cookie_format)
        || r2r_html::ir_uses_rails_signed_helpers(&ir.html)
        || r2r_html::ir_uses_active_storage_helpers(&ir.html)
}

/// Return the symbol name of the first binary embedded file referenced via `file_text(...)`, if any.
pub fn binary_file_text_ref(ir: &AxumIr) -> Option<String> {
    for ef in ir.embedded_files.iter().filter(|ef| ef.binary) {
        let pats = [
            format!("file_text(:{})", ef.as_name),
            format!("file_text(\"{}\")", ef.as_name),
            format!("file_text('{}')", ef.as_name),
        ];
        if any_body_matches(ir, |body| pats.iter().any(|p| body.contains(p.as_str()))) {
            return Some(ef.as_name.clone());
        }
    }
    None
}

/// Return `true` when any route, controller, or cable body uses bcrypt password hashing.
pub fn ir_uses_bcrypt(ir: &AxumIr) -> bool {
    const NEEDLES: &[&str] = &["bcrypt_hash", "bcrypt_verify", "Bcrypt.hash", "Bcrypt.verify"];
    ir.sql.models.iter().any(|m| m.password.is_some())
        || any_body_matches(ir, |body| NEEDLES.iter().any(|n| body.contains(n)))
}

/// Return `true` when routes may broadcast onto ActionCable streams.
pub fn ir_needs_cable_broadcasts(ir: &AxumIr) -> bool {
    ir.cable.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_action_cable_channel_names() {
        assert_eq!(action_cable_channel_name("TypingNotificationsChannel"), "typing_notifications");
        assert_eq!(action_cable_channel_name("Turbo::StreamsChannel"), "turbo:streams");
        assert_eq!(action_cable_channel_name("RoomMessagesChannel"), "room_messages");
        assert_eq!(action_cable_channel_name("PresenceChannel"), "presence");
        assert_eq!(action_cable_channel_name("HeartbeatChannel"), "heartbeat");
        assert_eq!(action_cable_channel_name("HTTPServerChannel"), "http_server");
        assert_eq!(action_cable_channel_name("Foo-BarChannel"), "foo_bar");
    }

    #[test]
    fn detection_helpers_clean_on_plain_app() {
        let ir = crate::compile("app.rbst", "application \"plain\" do\n  get \"/\" do\n    text(\"ok\")\n  end\nend\n").unwrap();
        assert!(!ir_uses_cable(&ir));
        assert!(!ir_uses_rails_cookies(&ir));
        assert!(!ir_uses_rails_signed_ids(&ir));
        assert!(!ir_uses_rails_crypto(&ir));
        assert!(!ir_uses_bcrypt(&ir));
        assert!(!ir_needs_cable_broadcasts(&ir));
    }

    #[test]
    fn rejects_invalid_cable_and_cookie_formats() {
        let cases = [
            ("E-AXUM-COOKIE", "application \"a\" do\n  cookies format: :bogus\nend\n"),
            ("E-AXUM-COOKIE", "application \"a\" do\n  cookies secret: :missing, format: :rails7\nend\n"),
            ("E-CABLE", "application \"a\" do\n  cable \"no_slash\" do\n  end\nend\n"),
            ("E-CABLE", "application \"a\" do\n  cable \"/cable\" do\n  end\n  cable \"/c2\" do\n  end\nend\n"),
            ("E-CABLE", "application \"a\" do\n  cable \"/cable\" do\n    channel \"RoomChannel\"\n    channel \"RoomChannel\"\n  end\nend\n"),
            ("E-CABLE", "application \"a\" do\n  setting :sk, env: \"SK\"\n  cable \"/cable\" do\n    channel \"RoomChannel\", signed_stream: :sk, room_param: :room_id\n  end\nend\n"),
            ("E-CABLE", "application \"a\" do\n  cable \"/cable\" do\n    channel \"RoomChannel\", on_subscribe: :exec_x\n  end\nend\n"),
            ("E-CABLE", "application \"a\" do\n  setting :sk, env: \"SK\"\n  cable \"/cable\" do\n    channel \"RoomChannel\", signed_stream: :sk do\n      stream_from { |u| \"x\" }\n    end\n  end\nend\n"),
            ("E-CABLE", "application \"a\" do\n  cable \"/cable\" do\n    channel \"RoomChannel\" do\n      stream_for { |r| \"x\" }\n    end\n  end\nend\n"),
            ("E-CABLE", "application \"a\" do\n  cable \"/cable\" do\n    channel \"RoomChannel\" do\n      perform :ping do |u| u end\n      perform :ping do |u| u end\n    end\n  end\nend\n"),
            ("E-CABLE", "application \"a\" do\n  cable \"/cable\" do\n    channel \"RoomChannel\", signed_stream: :missing_setting\n  end\nend\n"),
            ("E-CABLE", "application \"a\" do\n  cable \"/cable\" do\n    channel \"RoomChannel\", room_param: :id, member_of: :missing_q\n  end\nend\n"),
            ("E-CABLE", "application \"a\" do\n  database :sqlite, path: \"tmp/a.db\"\n  query :q1, args: {}, returns: :i64, sql: \"SELECT 1\"\n  cable \"/cable\" do\n    channel \"RoomChannel\", room_param: :id, member_of: :q1, on_subscribe: :missing_e\n  end\nend\n"),
        ];
        for (expected_code, src) in cases {
            let err = crate::compile("bad.rbst", src).unwrap_err();
            let got = err.diagnostics.first().and_then(|d| d.code.as_deref());
            assert_eq!(got, Some(expected_code), "for source:\n{src}\ngot: {err:?}");
        }
    }
}
