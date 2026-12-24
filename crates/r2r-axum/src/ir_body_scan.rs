//! Ruby Prism AST scanner for route bodies (`RouteSpec.body_source`).
//!
//! Replaces naive substring matching so string literals, HTML/docs examples,
//! and `#` comments never trigger false-positive web-crypto, format, or
//! `reqwest` dependencies, while interpolated `#{...}` calls still scan.

use ruby_prism::Visit;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BodyCalls {
    pub web_crypto: bool,
    pub format_ext: bool,
    pub request_upload: bool,
    pub webhook_post: bool,
    pub cp5c_runtime: bool,
    pub web_push: bool,
    pub flash_usage: bool,
}

fn call_name<'a>(node: &'a ruby_prism::CallNode<'a>) -> &'a str {
    std::str::from_utf8(node.name().as_slice()).unwrap_or("")
}

fn recv_is_none_or_self(node: &ruby_prism::CallNode<'_>) -> bool {
    node.receiver().is_none_or(|r| r.as_self_node().is_some())
}

fn node_is_ident(node: &ruby_prism::Node<'_>, expected: &str) -> bool {
    if let Some(c) = node.as_call_node() {
        return c.receiver().is_none() && call_name(&c) == expected;
    }
    if let Some(lv) = node.as_local_variable_read_node() {
        return lv.name().as_slice() == expected.as_bytes();
    }
    false
}

fn recv_is_ident(node: &ruby_prism::CallNode<'_>, expected: &str) -> bool {
    node.receiver().is_some_and(|r| node_is_ident(&r, expected))
}

fn call_has_kw_key(node: &ruby_prism::CallNode<'_>, keys: &[&str]) -> bool {
    let Some(args) = node.arguments() else { return false; };
    for arg in args.arguments().iter() {
        let elements = if let Some(kh) = arg.as_keyword_hash_node() {
            kh.elements()
        } else if let Some(h) = arg.as_hash_node() {
            h.elements()
        } else {
            continue;
        };
        for elem in elements.iter() {
            let Some(assoc) = elem.as_assoc_node() else { continue; };
            let Some(sym) = assoc.key().as_symbol_node() else { continue; };
            let unescaped = sym.unescaped();
            if keys.iter().any(|k| unescaped == k.as_bytes()) {
                return true;
            }
        }
    }
    false
}

struct BodyScanner {
    calls: BodyCalls,
}

impl<'pr> Visit<'pr> for BodyScanner {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        let name = call_name(node);
        let none_or_self = recv_is_none_or_self(node);

        if none_or_self
            && matches!(
                name,
                "cookie" | "set_cookie" | "delete_cookie" | "encrypted_cookie" | "reset_session" | "take_flash"
            )
        {
            self.calls.web_crypto = true;
        }
        if none_or_self && matches!(name, "take_flash" | "flash_now") {
            self.calls.flash_usage = true;
        }
        if matches!(name, "[]" | "[]=")
            && (recv_is_ident(node, "session") || recv_is_ident(node, "flash"))
        {
            self.calls.web_crypto = true;
        }
        if matches!(name, "[]" | "[]=") && recv_is_ident(node, "flash") {
            self.calls.flash_usage = true;
        }
        if name == "delete" && recv_is_ident(node, "session") {
            self.calls.web_crypto = true;
        }
        if none_or_self && name == "redirect_to" && call_has_kw_key(node, &["notice", "alert"]) {
            self.calls.web_crypto = true;
        }
        if none_or_self && matches!(name, "request_format" | "respond_to") {
            self.calls.format_ext = true;
        }
        if none_or_self && name == "request_upload" {
            self.calls.request_upload = true;
        }
        if none_or_self && name == "webhook_post" {
            self.calls.webhook_post = true;
            self.calls.cp5c_runtime = true;
        }
        if none_or_self
            && matches!(
                name,
                "rate_limited?" | "flash_now" | "web_push" | "etag" | "expect_params"
            )
        {
            self.calls.cp5c_runtime = true;
        }
        if none_or_self && name == "web_push" {
            self.calls.web_push = true;
        }
        if name == "expect" && recv_is_ident(node, "params") {
            self.calls.cp5c_runtime = true;
        }

        ruby_prism::visit_call_node(self, node);
    }

    fn visit_index_or_write_node(&mut self, node: &ruby_prism::IndexOrWriteNode<'pr>) {
        if node.receiver().is_some_and(|r| node_is_ident(&r, "session") || node_is_ident(&r, "flash")) {
            self.calls.web_crypto = true;
        }
        if node.receiver().is_some_and(|r| node_is_ident(&r, "flash")) {
            self.calls.flash_usage = true;
        }
        ruby_prism::visit_index_or_write_node(self, node);
    }

    fn visit_index_and_write_node(&mut self, node: &ruby_prism::IndexAndWriteNode<'pr>) {
        if node.receiver().is_some_and(|r| node_is_ident(&r, "session") || node_is_ident(&r, "flash")) {
            self.calls.web_crypto = true;
        }
        if node.receiver().is_some_and(|r| node_is_ident(&r, "flash")) {
            self.calls.flash_usage = true;
        }
        ruby_prism::visit_index_and_write_node(self, node);
    }

    fn visit_index_operator_write_node(&mut self, node: &ruby_prism::IndexOperatorWriteNode<'pr>) {
        if node.receiver().is_some_and(|r| node_is_ident(&r, "session") || node_is_ident(&r, "flash")) {
            self.calls.web_crypto = true;
        }
        if node.receiver().is_some_and(|r| node_is_ident(&r, "flash")) {
            self.calls.flash_usage = true;
        }
        ruby_prism::visit_index_operator_write_node(self, node);
    }
}

struct ExpectSpanFinder<'a> {
    source: &'a str,
    offset: usize,
    spans: Vec<(usize, usize)>,
}

impl<'pr> Visit<'pr> for ExpectSpanFinder<'_> {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if call_name(node) == "expect" && recv_is_ident(node, "params") {
            if let (Some(recv), Some(msg)) = (node.receiver(), node.message_loc()) {
                let (start, _) = r2r_core::prism_util::loc_byte_range(self.source, &recv.location());
                let (_, end) = r2r_core::prism_util::loc_byte_range(self.source, &msg);
                if start >= self.offset && end > start {
                    self.spans.push((start - self.offset, end - self.offset));
                }
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

pub fn rewrite_params_expect_calls(body: &str) -> String {
    if body.trim().is_empty() {
        return body.to_string();
    }
    let prefix = "__r2r_route ";
    let wrapped = format!("{prefix}{body}");
    let wrapped_res = ruby_prism::parse(wrapped.as_bytes());
    let mut spans = if wrapped_res.errors().next().is_none() {
        let mut f = ExpectSpanFinder { source: &wrapped, offset: prefix.len(), spans: Vec::new() };
        f.visit(&wrapped_res.node());
        f.spans
    } else {
        let bare_res = ruby_prism::parse(body.as_bytes());
        let mut f = ExpectSpanFinder { source: body, offset: 0, spans: Vec::new() };
        f.visit(&bare_res.node());
        f.spans
    };
    if spans.is_empty() {
        return body.to_string();
    }
    spans.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    spans.dedup();
    let mut out = body.to_string();
    for (start, end) in spans {
        if end <= out.len() && out.is_char_boundary(start) && out.is_char_boundary(end) {
            out.replace_range(start..end, "expect_params");
        }
    }
    out
}

pub fn scan_body(body: &str) -> BodyCalls {
    if body.trim().is_empty() {
        return BodyCalls::default();
    }
    let wrapped = format!("__r2r_route {body}");
    let wrapped_res = ruby_prism::parse(wrapped.as_bytes());
    let mut scanner = BodyScanner { calls: BodyCalls::default() };
    if wrapped_res.errors().next().is_none() {
        scanner.visit(&wrapped_res.node());
    } else {
        let bare_res = ruby_prism::parse(body.as_bytes());
        scanner.visit(&bare_res.node());
    }
    scanner.calls
}

pub fn body_uses_web_crypto(body: &str) -> bool {
    scan_body(body).web_crypto
}

pub fn body_uses_format_ext(body: &str) -> bool {
    scan_body(body).format_ext
}

pub fn body_uses_web_runtime(body: &str) -> bool {
    let c = scan_body(body);
    c.web_crypto || c.format_ext || c.request_upload
}

pub fn body_uses_webhook_post(body: &str) -> bool {
    scan_body(body).webhook_post
}

pub fn body_uses_cp5c_runtime(body: &str) -> bool {
    scan_body(body).cp5c_runtime
}

pub fn body_uses_web_push(body: &str) -> bool {
    scan_body(body).web_push
}

pub fn body_uses_flash(body: &str) -> bool {
    scan_body(body).flash_usage
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_strings_and_comments() {
        let body = r##"do
  # cookie(:who) session[:id] webhook_post("https://example.com") web_push(:sub, "hi")
  samples = [
    "cookie(:who)",
    "set_cookie(:a, \"b\")",
    "session[:id]",
    "session.delete(:id)",
    "flash[:notice]",
    "flash_now(:notice, \"hi\")",
    "take_flash(:notice)",
    "redirect_to \"/\", notice: \"hi\"",
    "request_format",
    "respond_to",
    "webhook_post(\"https://example.com\")",
    "web_push(:sub, \"hi\")",
    "etag(\"v1\")",
    "params.expect(:a)",
    "expect_params(:a)",
    "rate_limited?",
  ]
  render plain: samples.join("\n")
end"##;
        assert!(!body_uses_web_crypto(body));
        assert!(!body_uses_format_ext(body));
        assert!(!body_uses_web_runtime(body));
        assert!(!body_uses_webhook_post(body));
        assert!(!body_uses_cp5c_runtime(body));
        assert!(!body_uses_web_push(body));
        assert!(!body_uses_flash(body));
        assert_eq!(rewrite_params_expect_calls(body), body);
    }

    #[test]
    fn detects_real_calls_blocks_bare_and_interpolated() {
        for src in [
            "do\n  cookie(:who)\nend",
            "cookie(:who)",
            "do\n  render plain: \"hi #{cookie(:who)}\"\nend",
            "set_cookie(:a, \"b\")",
            "delete_cookie(:a)",
            "encrypted_cookie(:a)",
            "reset_session",
            "take_flash(:notice)",
            "session[:id]",
            "session[:id] = \"1\"",
            "session[:id] ||= \"1\"",
            "flash[:notice] ||= \"hi\"",
            "session.delete(:id)",
            "flash[:notice]",
            "redirect_to \"/\", notice: \"hi\"",
            "redirect_to \"/\", alert: \"oops\"",
        ] {
            assert!(body_uses_web_crypto(src), "expected web_crypto for: {src}");
            assert!(body_uses_web_runtime(src), "expected web_runtime for: {src}");
        }
        for src in ["do\n  request_format\nend", "respond_to do |f|\nend"] {
            assert!(body_uses_format_ext(src), "expected format_ext for: {src}");
            assert!(body_uses_web_runtime(src), "expected web_runtime for: {src}");
        }
        assert!(body_uses_web_runtime("do\n  request_upload(:file)\nend"));
        assert!(body_uses_webhook_post("do\n  webhook_post(\"https://x\")\nend"));
        assert!(body_uses_web_push("do\n  web_push(:sub, \"hi\")\nend"));
        for src in [
            "take_flash(:notice)",
            "flash_now(:notice, \"hi\")",
            "flash[:notice]",
            "flash[:notice] = \"hi\"",
            "flash[:notice] ||= \"hi\"",
            "self.flash_now(:notice, \"hi\")",
        ] {
            assert!(body_uses_flash(src), "expected flash_usage for: {src}");
        }
        for src in [
            "do\n  rate_limited?\nend",
            "flash_now(:notice, \"hi\")",
            "webhook_post(\"https://x\")",
            "web_push(:sub, \"hi\")",
            "etag(\"v1\")",
            "params.expect(:a)",
            "expect_params(:a)",
            "self.expect_params(:a)",
        ] {
            assert!(body_uses_cp5c_runtime(src), "expected cp5c_runtime for: {src}");
        }
    }

    #[test]
    fn rewrites_only_ast_params_expect_calls() {
        let src = "do\n  # params.expect(:comment)\n  s = \"params.expect(:literal) #{params.expect(:interp)}\"\n  x = params.expect(user: [:name])\n  y = params.expect user: [:email]\nend";
        let got = rewrite_params_expect_calls(src);
        assert!(got.contains("# params.expect(:comment)"));
        assert!(got.contains("\"params.expect(:literal) #{expect_params(:interp)}\""));
        assert!(got.contains("x = expect_params(user: [:name])"));
        assert!(got.contains("y = expect_params user: [:email]"));
        assert!(body_uses_cp5c_runtime(&got));
    }

    #[test]
    fn static_docs_example_emits_zero_web_crypto_or_reqwest() {
        let src = r#"
application "docs_app" do
  view :docs, template: "<pre>{{ example_code }}</pre>", locals: { example_code: :string }
  get "/docs" do
    render html: :docs, locals: { example_code: "cookie(:who); session[:id]; webhook_post(\"https://example.com\")" }
  end
end
"#;
        let ir = crate::compile("docs_app.rbst", src).expect("docs app should compile");
        assert!(!ir.needs_web_crypto());
        assert!(!ir.cp5c_needs_reqwest());
        let files = crate::emit_files(&ir);
        assert!(!files["src/main.rs"].contains("init_web_keys"));
        assert!(!files["src/routes.rs"].contains("init_web_keys"));
    }

    #[test]
    fn law_response_emission_allows_dead_code() {
        let src = r#"
application "law_app" do
  get "/ping" do
    render plain: "pong"
  end
  law :ping_ok do
    r = respond(:get, "/ping")
    assert_eq r.status, 200
  end
end
"#;
        let ir = crate::compile("law_app.rbst", src).expect("law app should compile");
        let files = crate::emit_files(&ir);
        let main_rs = &files["src/main.rs"];
        assert!(main_rs.contains("#[allow(dead_code)]\n    #[derive(Debug, Clone)]\n    pub struct LawResponse"));
        assert!(main_rs.contains("#[allow(dead_code)]\n    impl LawResponse"));
    }
}
