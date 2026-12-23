//! Reader and semantic validator for `cable` WebSocket / ActionCable declarations.

use crate::ir::{AxumIr, CookieFormat};
use crate::ir_cable::{action_cable_channel_name, CableChannelSpec, CableConnectSpec, CablePerformSpec, CableSpec};
use crate::reader::decl::{bad_loc, bad_suggest};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall};
use std::collections::BTreeSet;

fn line_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    let l = line.max(1);
    CompileError::from_diagnostic(Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg))
}

fn err(path: &str, source: &str, loc: &ruby_prism::Location<'_>, msg: impl Into<String>) -> CompileError {
    bad_loc(path, source, loc, "E-CABLE", msg)
}

fn is_valid_snake_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else { return false; };
    first.is_ascii_lowercase() && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

struct RejectScopeFinder {
    found: bool,
}

impl<'pr> ruby_prism::Visit<'pr> for RejectScopeFinder {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if node.receiver().is_none() && node.name().as_slice() == b"reject_unauthorized_connection" {
            self.found = true;
            return;
        }
        ruby_prism::visit_call_node(self, node);
    }
}

fn check_no_reject_in_body(path: &str, source: &str, loc: &ruby_prism::Location<'_>, body: &str) -> Result<(), CompileError> {
    let parsed = ruby_prism::parse(body.as_bytes());
    let mut finder = RejectScopeFinder { found: false };
    ruby_prism::Visit::visit(&mut finder, &parsed.node());
    if finder.found {
        return Err(bad_loc(
            path,
            source,
            loc,
            "E-CABLE-REJECT-SCOPE",
            "`reject_unauthorized_connection` is only valid inside `cable` `connect do ... end`, not inside a channel",
        ));
    }
    Ok(())
}

struct SelfAssignChecker<'a> {
    declared: &'a BTreeSet<String>,
    undeclared: Option<String>,
}

impl<'pr> ruby_prism::Visit<'pr> for SelfAssignChecker<'_> {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if self.undeclared.is_some() {
            return;
        }
        if node.receiver().is_some_and(|recv| recv.as_self_node().is_some()) {
            if let Ok(cname) = std::str::from_utf8(node.name().as_slice()) {
                if let Some(attr) = cname.strip_suffix('=') {
                    if !attr.is_empty() && attr.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !self.declared.contains(attr) {
                        self.undeclared = Some(attr.to_string());
                        return;
                    }
                }
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

fn req_nonempty_sym(path: &str, source: &str, node: &ruby_prism::Node<'_>, label: &str) -> Result<String, CompileError> {
    prism_util::as_symbol_or_string(node)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| err(path, source, &node.location(), format!("`{label}` expects a non-empty symbol or name")))
}

fn extract_block_params(path: &str, source: &str, block: &ruby_prism::BlockNode<'_>) -> Result<Vec<String>, CompileError> {
    let Some(pnode) = block.parameters() else { return Ok(Vec::new()); };
    let Some(bp) = pnode.as_block_parameters_node() else {
        return Err(err(path, source, &pnode.location(), "invalid block parameters in `cable` callback"));
    };
    let Some(plist) = bp.parameters() else { return Ok(Vec::new()); };
    let mut out = Vec::new();
    for req in plist.requireds().iter() {
        let Some(rp) = req.as_required_parameter_node() else {
            return Err(err(path, source, &req.location(), "only simple positional block parameters are supported in `cable` callbacks"));
        };
        out.push(String::from_utf8_lossy(rp.name().as_slice()).into_owned());
    }
    Ok(out)
}

fn extract_block_body(source: &str, block: &ruby_prism::BlockNode<'_>) -> String {
    block.body().map(|b| {
        let (s, e) = prism_util::loc_byte_range(source, &b.location());
        source.get(s..e).unwrap_or("").trim().to_string()
    }).unwrap_or_default()
}

fn parse_callback_block(path: &str, source: &str, call: &DslCall<'_>, kind: &str) -> Result<(Vec<String>, String), CompileError> {
    if !call.pos.is_empty() || !call.kw.is_empty() {
        return Err(err(path, source, &call.loc, format!("`{kind}` does not accept positional or keyword arguments")));
    }
    let Some(ref block) = call.block else {
        return Err(err(path, source, &call.loc, format!("`{kind}` requires a block")));
    };
    Ok((extract_block_params(path, source, block)?, extract_block_body(source, block)))
}

fn collect_block_calls<'a>(path: &str, source: &str, block: &ruby_prism::BlockNode<'a>, index: &LineIndex, context: &str) -> Result<Vec<DslCall<'a>>, CompileError> {
    let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) else { return Ok(Vec::new()); };
    let mut out = Vec::new();
    for stmt in stmts.body().iter() {
        let Some(cnode) = stmt.as_call_node() else {
            return Err(err(path, source, &stmt.location(), format!("unexpected statement inside `{context}` block")));
        };
        out.push(DslCall::from_call(&cnode, index, path, source)?);
    }
    Ok(out)
}

fn parse_channel_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<CableChannelSpec, CompileError> {
    if call.pos.len() > 1 {
        return Err(err(path, source, &call.pos[1].location(), "`channel` accepts at most one class name string"));
    }
    let class_name = call.pos.first().and_then(prism_util::as_string).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| err(path, source, &call.loc, "`channel` requires a non-empty class name string"))?;
    let channel_name = action_cable_channel_name(&class_name);
    if channel_name.is_empty() {
        return Err(err(path, source, &call.loc, format!("invalid cable channel class name `{class_name}`")));
    }
    let (mut signed_stream, mut room_param, mut member_of, mut on_subscribe) = (None, None, None, None);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "signed_stream" => signed_stream = Some(req_nonempty_sym(path, source, v, "signed_stream:")?),
            "room_param" => room_param = Some(req_nonempty_sym(path, source, v, "room_param:")?),
            "member_of" => member_of = Some(req_nonempty_sym(path, source, v, "member_of:")?),
            "on_subscribe" => on_subscribe = Some(req_nonempty_sym(path, source, v, "on_subscribe:")?),
            other => return Err(bad_suggest(path, source, kloc, "E-CABLE", format!("unknown `channel` option `{other}:`"), other, ["signed_stream", "room_param", "member_of", "on_subscribe"])),
        }
    }
    if signed_stream.is_some() && room_param.is_some() {
        return Err(err(path, source, &call.loc, format!("cable channel `{class_name}` cannot specify both `signed_stream:` and `room_param:`")));
    }
    if on_subscribe.is_some() && member_of.is_none() {
        return Err(err(path, source, &call.loc, format!("cable channel `{class_name}` uses `on_subscribe:` without `member_of:`")));
    }
    let (mut stream_from, mut stream_for, mut after_subscribe, mut on_unsubscribe) = (None, None, None, None);
    let mut performs = Vec::new();
    let mut seen_actions = BTreeSet::new();
    if let Some(ref block) = call.block {
        for inner in collect_block_calls(path, source, block, index, "channel")? {
            match inner.name.as_str() {
                "stream_from" => {
                    if signed_stream.is_some() || room_param.is_some() {
                        return Err(err(path, source, &inner.loc, "`stream_from` is mutually exclusive with `signed_stream:` and `room_param:`"));
                    }
                    if stream_from.is_some() { return Err(err(path, source, &inner.loc, format!("duplicate `stream_from` in channel `{class_name}`"))); }
                    let parsed_cb = parse_callback_block(path, source, &inner, "stream_from")?;
                    check_no_reject_in_body(path, source, &inner.loc, &parsed_cb.1)?;
                    stream_from = Some(parsed_cb);
                }
                "stream_for" => {
                    if room_param.is_none() { return Err(err(path, source, &inner.loc, "`stream_for` requires `room_param:` on the channel")); }
                    if stream_for.is_some() { return Err(err(path, source, &inner.loc, format!("duplicate `stream_for` in channel `{class_name}`"))); }
                    let parsed_cb = parse_callback_block(path, source, &inner, "stream_for")?;
                    check_no_reject_in_body(path, source, &inner.loc, &parsed_cb.1)?;
                    stream_for = Some(parsed_cb);
                }
                "after_subscribe" => {
                    if after_subscribe.is_some() { return Err(err(path, source, &inner.loc, format!("duplicate `after_subscribe` in channel `{class_name}`"))); }
                    let parsed_cb = parse_callback_block(path, source, &inner, "after_subscribe")?;
                    check_no_reject_in_body(path, source, &inner.loc, &parsed_cb.1)?;
                    after_subscribe = Some(parsed_cb);
                }
                "on_unsubscribe" => {
                    if on_unsubscribe.is_some() { return Err(err(path, source, &inner.loc, format!("duplicate `on_unsubscribe` in channel `{class_name}`"))); }
                    let parsed_cb = parse_callback_block(path, source, &inner, "on_unsubscribe")?;
                    check_no_reject_in_body(path, source, &inner.loc, &parsed_cb.1)?;
                    on_unsubscribe = Some(parsed_cb);
                }
                "perform" => {
                    if inner.pos.len() > 1 || !inner.kw.is_empty() {
                        return Err(err(path, source, &inner.loc, "`perform` expects only an action name symbol and a block"));
                    }
                    let action = inner.pos.first().and_then(|n| req_nonempty_sym(path, source, n, "perform").ok())
                        .ok_or_else(|| err(path, source, &inner.loc, "`perform` requires an action name symbol"))?;
                    if !seen_actions.insert(action.clone()) {
                        return Err(err(path, source, &inner.loc, format!("duplicate `perform :{action}` in channel `{class_name}`")));
                    }
                    let Some(ref pblock) = inner.block else {
                        return Err(err(path, source, &inner.loc, format!("`perform :{action}` requires a block")));
                    };
                    let params = extract_block_params(path, source, pblock)?;
                    let body_source = extract_block_body(source, pblock);
                    check_no_reject_in_body(path, source, &inner.loc, &body_source)?;
                    let line = prism_util::node_span(index, source, &inner.loc).line;
                    performs.push(CablePerformSpec { action, params, body_source, line });
                }
                other => return Err(bad_suggest(path, source, &inner.loc, "E-CABLE", format!("unknown declaration `{other}` inside `channel`"), other, ["stream_from", "stream_for", "after_subscribe", "on_unsubscribe", "perform"])),
            }
        }
    }
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(CableChannelSpec {
        class_name, channel_name, signed_stream, room_param, member_of, on_subscribe,
        stream_from, stream_for, after_subscribe, on_unsubscribe, performs, line,
    })
}

/// Parse a `cable "/cable", authenticate_with: :user do ... end` declaration.
pub fn parse_cable_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr) -> Result<(), CompileError> {
    if ir.cable.is_some() { return Err(err(path, source, &call.loc, "duplicate `cable` declaration")); }
    if call.pos.len() > 1 { return Err(err(path, source, &call.pos[1].location(), "`cable` accepts at most one path string")); }
    let cable_path = call.pos.first().and_then(prism_util::as_string)
        .ok_or_else(|| err(path, source, &call.loc, "`cable` requires a mount path string starting with `/`"))?;
    if !cable_path.starts_with('/') || cable_path.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#') {
        return Err(err(path, source, &call.pos[0].location(), format!("cable path `{cable_path}` must start with `/` and contain no whitespace, `?`, or `#`")));
    }
    let mut authenticate_with = None;
    let mut turbo_streams = None;
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "authenticate_with" => authenticate_with = Some(req_nonempty_sym(path, source, v, "authenticate_with:")?),
            "turbo_streams" => turbo_streams = Some(req_nonempty_sym(path, source, v, "turbo_streams:")?),
            other => return Err(bad_suggest(path, source, kloc, "E-CABLE", format!("unknown `cable` option `{other}:`"), other, ["authenticate_with", "turbo_streams"])),
        }
    }
    let mut channels = Vec::new();
    let (mut seen_classes, mut seen_names) = (BTreeSet::new(), BTreeSet::new());
    if let Some(secret_sym) = turbo_streams {
        let line = prism_util::node_span(index, source, &call.loc).line;
        let class_name = "Turbo::StreamsChannel".to_string();
        let channel_name = action_cable_channel_name(&class_name);
        seen_classes.insert(class_name.clone());
        seen_names.insert(channel_name.clone());
        channels.push(CableChannelSpec {
            class_name, channel_name, signed_stream: Some(secret_sym),
            room_param: None, member_of: None, on_subscribe: None,
            stream_from: None, stream_for: None, after_subscribe: None, on_unsubscribe: None,
            performs: Vec::new(), line,
        });
    }
    let mut identified_by = Vec::new();
    let mut seen_idents = BTreeSet::new();
    let mut connect: Option<CableConnectSpec> = None;
    let mut connect_span: Option<Span> = None;
    if let Some(ref block) = call.block {
        for inner in collect_block_calls(path, source, block, index, "cable")? {
            match inner.name.as_str() {
                "identified_by" => {
                    if inner.pos.is_empty() || !inner.kw.is_empty() || inner.block.is_some() {
                        return Err(err(path, source, &inner.loc, "`identified_by` requires one or more identifier symbols and no block or keyword arguments"));
                    }
                    for arg in &inner.pos {
                        let ident = req_nonempty_sym(path, source, arg, "identified_by")?;
                        if !is_valid_snake_ident(&ident) {
                            return Err(err(path, source, &arg.location(), format!("`identified_by` identifier `{ident}` must be lowercase snake_case")));
                        }
                        if !seen_idents.insert(ident.clone()) {
                            return Err(bad_loc(path, source, &arg.location(), "E-CABLE-DUP-IDENT", format!("duplicate `identified_by` identifier `:{ident}`")));
                        }
                        identified_by.push(ident);
                    }
                }
                "connect" => {
                    if !inner.pos.is_empty() || !inner.kw.is_empty() {
                        return Err(err(path, source, &inner.loc, "`connect` does not accept positional or keyword arguments"));
                    }
                    let Some(ref cblock) = inner.block else {
                        return Err(err(path, source, &inner.loc, "`connect` requires a `do ... end` block"));
                    };
                    if connect.is_some() {
                        return Err(bad_loc(path, source, &inner.loc, "E-CABLE-DUP-CONNECT", "duplicate `connect` block inside `cable`"));
                    }
                    let body_source = extract_block_body(source, cblock);
                    let cspan = prism_util::node_span(index, source, &inner.loc);
                    connect_span = Some(cspan);
                    connect = Some(CableConnectSpec { body_source, line: cspan.line });
                }
                "channel" => {
                    let ch = parse_channel_call(path, source, &inner, index)?;
                    if !seen_classes.insert(ch.class_name.clone()) {
                        return Err(err(path, source, &inner.loc, format!("duplicate cable channel `{}`", ch.class_name)));
                    }
                    if !seen_names.insert(ch.channel_name.clone()) {
                        return Err(err(path, source, &inner.loc, format!("cable channel `{}` collides on normalized name `{}`", ch.class_name, ch.channel_name)));
                    }
                    channels.push(ch);
                }
                other => {
                    return Err(bad_suggest(path, source, &inner.loc, "E-CABLE", format!("unknown declaration `{other}` inside `cable`"), other, ["channel", "identified_by", "connect"]));
                }
            }
        }
    }
    if let (Some(ref c), Some(cspan)) = (&connect, connect_span) {
        let parsed = ruby_prism::parse(c.body_source.as_bytes());
        let mut checker = SelfAssignChecker { declared: &seen_idents, undeclared: None };
        ruby_prism::Visit::visit(&mut checker, &parsed.node());
        if let Some(attr) = checker.undeclared {
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                path,
                cspan,
                "E-CABLE-UNDECLARED-IDENT",
                format!("`self.{attr} = ...` inside `connect` is not declared in `identified_by`"),
            )));
        }
    }
    let line = prism_util::node_span(index, source, &call.loc).line;
    ir.cable = Some(CableSpec { path: cable_path, authenticate_with, identified_by, connect, channels, line });
    Ok(())
}

/// Parse a standalone top-level `channel "Name", ... do ... end` inside `app/channels/*.rbst`.
pub fn parse_standalone_channel_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr) -> Result<(), CompileError> {
    let ch = parse_channel_call(path, source, call, index)?;
    ir.pending_cable_channels.push(ch);
    Ok(())
}

/// Merge standalone `app/channels/*.rbst` declarations into `ir.cable` and cross-validate.
pub fn validate_cable(path: &str, ir: &mut AxumIr) -> Result<(), CompileError> {
    let pending = std::mem::take(&mut ir.pending_cable_channels);
    if !pending.is_empty() {
        let Some(ref mut cable) = ir.cable else {
            return Err(line_err(path, pending[0].line, "E-CABLE", format!("standalone cable channel `{}` requires a `cable \"/cable\"` mount in `config/routes.rbst`", pending[0].class_name)));
        };
        let mut seen_classes: BTreeSet<String> = cable.channels.iter().map(|c| c.class_name.clone()).collect();
        let mut seen_names: BTreeSet<String> = cable.channels.iter().map(|c| c.channel_name.clone()).collect();
        for ch in pending {
            if !seen_classes.insert(ch.class_name.clone()) {
                return Err(line_err(path, ch.line, "E-CABLE", format!("duplicate cable channel `{}`", ch.class_name)));
            }
            if !seen_names.insert(ch.channel_name.clone()) {
                return Err(line_err(path, ch.line, "E-CABLE", format!("cable channel `{}` collides on normalized name `{}`", ch.class_name, ch.channel_name)));
            }
            cable.channels.push(ch);
        }
    }
    if let Some(ref c) = ir.cookies {
        if matches!(c.format, CookieFormat::Rails | CookieFormat::Rails7) {
            if let Some(ref sname) = c.secret_setting {
                if !ir.settings.iter().any(|s| &s.name == sname) {
                    return Err(line_err(path, c.line, "E-AXUM-COOKIE", format!("`cookies secret: :{sname}` references undeclared setting `{sname}`")));
                }
            }
        }
    }
    let Some(ref cable) = ir.cable else { return Ok(()); };
    for ch in &cable.channels {
        if let Some(ref sname) = ch.signed_stream {
            if !ir.settings.iter().any(|s| &s.name == sname) {
                return Err(line_err(path, ch.line, "E-CABLE", format!("cable channel `{}` `signed_stream: :{sname}` references undeclared setting `{sname}`", ch.class_name)));
            }
        }
        if let Some(ref qname) = ch.member_of {
            let has_q = ir.sql.queries.iter().any(|q| &q.name == qname);
            if !has_q {
                return Err(line_err(path, ch.line, "E-CABLE", format!("cable channel `{}` `member_of: :{qname}` references undeclared SQL query `{qname}`", ch.class_name)));
            }
        }
        if let Some(ref ename) = ch.on_subscribe {
            if !ir.sql.executes.iter().any(|e| &e.name == ename) {
                return Err(line_err(path, ch.line, "E-CABLE", format!("cable channel `{}` `on_subscribe: :{ename}` references undeclared SQL execute `{ename}`", ch.class_name)));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::ir::CookieFormat;
    use crate::ir_cable::{ir_needs_cable_broadcasts, ir_uses_bcrypt, ir_uses_cable, ir_uses_rails_cookies, ir_uses_rails_crypto, ir_uses_rails_signed_ids};

    #[test]
    fn parses_valid_cable_and_rails_cookies() {
        let src = concat!(
            "application \"chat\" do\n  setting :secret_key, env: \"SECRET_KEY_BASE\", secret: true\n",
            "  cookies secret: :secret_key, format: :rails7\n  database :sqlite, path: \"tmp/chat.db\"\n",
            "  table :memberships do\n    column :id, :bigint, primary_key: true\n    column :room_id, :bigint\n    column :user_id, :bigint\n  end\n",
            "  query :room_for_user, args: { room_id: :i64, user_id: :i64 }, returns: :i64, sql: \"SELECT id FROM memberships WHERE room_id = :room_id AND user_id = :user_id\"\n",
            "  execute :connect_membership, args: { room_id: :i64, user_id: :i64 }, sql: \"UPDATE memberships SET room_id = :room_id WHERE user_id = :user_id\"\n",
            "  cable \"/cable\", authenticate_with: :user do\n    channel \"Turbo::StreamsChannel\", signed_stream: :secret_key\n",
            "    channel \"PresenceChannel\", room_param: :room_id, member_of: :room_for_user, on_subscribe: :connect_membership do\n",
            "      stream_for { |room| \"presence:#{room}\" }\n      after_subscribe { |user, room_id| broadcast_room(room_id, user) }\n",
            "      on_unsubscribe { |user, room_id| leave_room(room_id, user) }\n      perform :ping do |user, payload|\n        touch_user(user)\n      end\n    end\n",
            "    channel \"HeartbeatChannel\" do\n      stream_from { |user| \"heartbeat:#{user}\" }\n    end\n  end\n",
            "  post \"/login\" do\n    bcrypt_verify(\"pw\", \"hash\")\n  end\nend\n"
        );
        let ir = crate::compile("app.rbst", src).expect("valid cable app should compile");
        assert_eq!(ir.cookies.as_ref().unwrap().format, CookieFormat::Rails7);
        assert!(ir.has_cable() && ir_uses_cable(&ir) && ir_uses_rails_cookies(&ir));
        assert!(ir_uses_rails_signed_ids(&ir) && ir_uses_rails_crypto(&ir) && ir_uses_bcrypt(&ir) && ir_needs_cable_broadcasts(&ir));
        let cable = ir.cable.as_ref().unwrap();
        assert_eq!(cable.path, "/cable");
        assert_eq!(cable.authenticate_with.as_deref(), Some("user"));
        assert_eq!(cable.channels.len(), 3);
        assert_eq!(cable.channels[0].channel_name, "turbo:streams");
        assert_eq!(cable.channels[1].channel_name, "presence");
        assert_eq!(cable.channels[1].performs[0].action, "ping");
        assert_eq!(cable.channels[1].performs[0].params, vec!["user", "payload"]);
        assert_eq!(cable.channels[2].stream_from.as_ref().unwrap().0, vec!["user"]);
    }
}
