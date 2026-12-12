use r2r_core::types::{ScalarType, Type};
use r2r_html::{
    collect_referenced_vars, emit_views_rs, ir_uses_active_storage_helpers,
    ir_uses_rails_signed_helpers, lower_html_ir, parse_template, verify_render_locals, HtmlIr,
    HtmlOptions, LayoutChoice, LayoutSpec, LocalSpec, PartialSpec, ViewSpec,
};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

fn local(name: &str, ty: Type) -> LocalSpec {
    LocalSpec { name: name.into(), ty, explicit_type: true, line: 1 }
}

fn make_view(name: &str, locals: Vec<LocalSpec>, template: &str) -> ViewSpec {
    let nodes = parse_template("app.rbst", name, template)
        .unwrap_or_else(|e| panic!("parse_template failed for {name}: {e}"));
    ViewSpec {
        name: name.into(),
        layout: LayoutChoice::None,
        locals,
        template: template.into(),
        nodes,
        line: 1,
    }
}

fn make_ir(options: HtmlOptions, views: Vec<ViewSpec>) -> HtmlIr {
    HtmlIr {
        name: "cp5a_site".into(),
        version: "0.1.0".into(),
        source: "app.rbst".into(),
        options,
        layouts: Vec::new(),
        partials: Vec::new(),
        views,
        tagged_enums: Vec::new(),
        newtypes: Vec::new(),
        resource_budget: None,
        locales: Default::default(),
    }
}

fn compile_and_run_oracle(tag: &str, views_rs: &str, main_body: &str) {
    let stubs = r#"
pub mod rails_crypto {
    pub fn setting_secret_bytes(env_name: &str, default_val: Option<&str>) -> Vec<u8> {
        format!("{}:{}", env_name, default_val.unwrap_or("NONE")).into_bytes()
    }
    pub fn rails_signed_id_for(secret: &[u8], id: i64, purpose: &str) -> String {
        format!("sid({}|{}|{})", String::from_utf8_lossy(secret), id, purpose)
    }
    pub fn rails_signed_global_id(secret: &[u8], model: &str, id: i64, app: &str, purpose: &str) -> String {
        format!("sgid({}|{}|{}|{}|{})", String::from_utf8_lossy(secret), model, id, app, purpose)
    }
}
pub mod active_storage {
    pub fn active_storage_blob_id(secret: &[u8], id: i64) -> String {
        format!("blob({}|{})", String::from_utf8_lossy(secret), id)
    }
    pub fn active_storage_variation(secret: &[u8], fmt: &str, w: u32, h: u32) -> String {
        format!("var({}|{}|{}x{})", String::from_utf8_lossy(secret), fmt, w, h)
    }
}
"#;
    let harness = format!("{views_rs}\n{stubs}\n{main_body}\n");
    let tmp = std::env::temp_dir().join(format!("r2r_html_cp5a_{}_{}", tag, std::process::id()));
    let (src, bin) = (tmp.with_extension("rs"), tmp.with_extension("bin"));
    std::fs::write(&src, &harness).expect("write oracle rs");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("spawn rustc");
    assert!(
        out.status.success(),
        "rustc -Dwarnings failed for {tag}:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&bin).output().expect("run oracle binary");
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&bin);
    assert!(
        run.status.success(),
        "oracle binary failed for {tag}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn compiled_oracle_block_tags_and_signed_helpers_all_emitters() {
    let mut secrets = BTreeMap::new();
    secrets.insert("secret_key".into(), ("APP_SECRET_KEY".into(), Some("dev-key".into())));
    let opts = HtmlOptions { secret_settings: secrets, ..HtmlOptions::default() };

    let link_tpl = r#"{% link_to "/users/{{ rails_signed_id user_id, purpose: "user/avatar", secret: :secret_key }}?q={{ query }}", title: "{{ title }}", class: "btn avatar", data: { turbo_frame: "_top", signed_ref: "{{ rails_signed_id user_id, purpose: "ref", secret: :fallback_key }}" }, aria: { label: "Open {{ title }}" }, hidden: true %}<span>{{ title }}</span>{% endlink_to %}{% link_to "/plain", hidden: false %}Go{% endlink_to %}"#;
    let btn_tpl = concat!(
        r#"{% button_to "/a/{{ id }}", class: "btn" %}Default{% endbutton_to %}"#, "|",
        r#"{% button_to "/b/{{ id }}", method: "get" %}Get{% endbutton_to %}"#, "|",
        r#"{% button_to "/c/{{ id }}", method: "patch", aria: { label: "Patch" } %}Patch{% endbutton_to %}"#, "|",
        r#"{% button_to "/d/{{ id }}", method: "put" %}Put{% endbutton_to %}"#, "|",
        r#"{% button_to "/e/{{ id }}", method: "delete", data: { turbo_confirm: "Sure?" }, class: "danger" %}Del{% endbutton_to %}"#
    );
    let form_tpl = concat!(
        r#"{% form_with class: "stack", data: { controller: "form" }, multipart: true, url: "/items/{{ id }}", accept_charset: "UTF-8", method: "post", aria: { labelledby: "hdr" } %}<input>{% endform_with %}"#, "|",
        r#"{% form_with url: "/plain", multipart: false, method: "get" %}x{% endform_with %}"#, "|",
        r#"{% form_with method: "dialog", class: "dlg" %}Close{% endform_with %}"#
    );
    let signed_tpl = concat!(
        r#"sgid1={{ rails_signed_global_id "User", uid, app: "campfire", secret: :secret_key }};"#,
        r#"sgid2={{ rails_signed_global_id "User", uid32, app: "campfire", purpose: "mention", secret: :secret_key }};"#,
        r#"blob={{ active_storage_blob_id blob_id, secret: :secret_key }};"#,
        r#"var1={{ active_storage_variation fmt, resize_to_limit: [1200, 800], secret: :secret_key }};"#,
        r#"var2={{ active_storage_variation "png", resize_to_limit: [64, 64], secret: :secret_key }};"#,
        r#"{% for u in users %}{% link_to "/u/{{ rails_signed_id u.id, purpose: "user/avatar", secret: :secret_key }}", data: { sgid: "{{ rails_signed_global_id "User", u.id, app: "campfire", secret: :secret_key }}" } %}{{ u.name }}{% endlink_to %}{% endfor %}"#
    );
    let stream_tpl = r#"<ul>{% for p in items %}<li>{% link_to "/blobs/{{ active_storage_blob_id p.blob_id, secret: :secret_key }}/{{ active_storage_variation p.format, resize_to_limit: [320, 240], secret: :secret_key }}", class: "att" %}{{ p.filename }}{% endlink_to %}</li>{% endfor %}</ul>"#;

    let ir = make_ir(
        opts,
        vec![
            make_view(
                "link_case",
                vec![
                    local("user_id", Type::Scalar(ScalarType::I64)),
                    local("query", Type::string()),
                    local("title", Type::string()),
                ],
                link_tpl,
            ),
            make_view("button_case", vec![local("id", Type::Scalar(ScalarType::I64))], btn_tpl),
            make_view("form_case", vec![local("id", Type::Scalar(ScalarType::I64))], form_tpl),
            make_view(
                "signed_case",
                vec![
                    local("uid", Type::Scalar(ScalarType::I64)),
                    local("uid32", Type::Scalar(ScalarType::I32)),
                    local("blob_id", Type::Scalar(ScalarType::I64)),
                    local("fmt", Type::string()),
                    local("users", Type::List(Box::new(Type::Struct("UserRow".into())))),
                ],
                signed_tpl,
            ),
            make_view(
                "stream_case",
                vec![local("items", Type::List(Box::new(Type::Struct("ItemRow".into()))))],
                stream_tpl,
            ),
        ],
    );
    let views_rs = emit_views_rs(&ir);
    let main_body = r#"
pub struct UserRow { pub id: i64, pub name: String }
pub struct ItemRow { pub blob_id: i64, pub format: String, pub filename: String }

fn main() {
    let link_html = render_link_case(42, "a&b<c>\"'", "Hi <Ada>");
    assert_eq!(
        link_html,
        concat!(
            "<a title=\"Hi &lt;Ada&gt;\" class=\"btn avatar\" data-turbo-frame=\"_top\" ",
            "data-signed-ref=\"sid(FALLBACK_KEY:NONE|42|ref)\" aria-label=\"Open Hi &lt;Ada&gt;\" ",
            "hidden=\"hidden\" href=\"/users/sid(APP_SECRET_KEY:dev-key|42|user/avatar)?q=a&amp;b&lt;c&gt;&quot;&#x27;\">",
            "<span>Hi &lt;Ada&gt;</span></a><a href=\"/plain\">Go</a>"
        )
    );

    let mut m = std::collections::BTreeMap::new();
    m.insert("user_id", "42".to_string());
    m.insert("query", "a&b<c>\"'".to_string());
    m.insert("title", "Hi <Ada>".to_string());
    assert_eq!(render_view("link_case", None, &m).as_deref(), Some(link_html.as_str()));

    let btn_html = render_button_case(7);
    assert_eq!(
        btn_html,
        concat!(
            "<form class=\"button_to\" method=\"post\" action=\"/a/7\"><button class=\"btn\" type=\"submit\">Default</button></form>|",
            "<form class=\"button_to\" method=\"get\" action=\"/b/7\"><button type=\"submit\">Get</button></form>|",
            "<form class=\"button_to\" method=\"post\" action=\"/c/7\"><input type=\"hidden\" name=\"_method\" value=\"patch\"><button aria-label=\"Patch\" type=\"submit\">Patch</button></form>|",
            "<form class=\"button_to\" method=\"post\" action=\"/d/7\"><input type=\"hidden\" name=\"_method\" value=\"put\"><button type=\"submit\">Put</button></form>|",
            "<form class=\"button_to\" method=\"post\" action=\"/e/7\"><input type=\"hidden\" name=\"_method\" value=\"delete\"><button data-turbo-confirm=\"Sure?\" class=\"danger\" type=\"submit\">Del</button></form>"
        )
    );

    let form_html = render_form_case(9);
    assert_eq!(
        form_html,
        concat!(
            "<form class=\"stack\" data-controller=\"form\" enctype=\"multipart/form-data\" action=\"/items/9\" accept-charset=\"UTF-8\" method=\"post\" aria-labelledby=\"hdr\"><input></form>|",
            "<form action=\"/plain\" method=\"get\">x</form>|",
            "<form method=\"dialog\" class=\"dlg\">Close</form>"
        )
    );

    let users = vec![UserRow { id: 11, name: "Zoe".into() }];
    let signed_html = render_signed_case(5, 6, 99, "webp", &users);
    assert_eq!(
        signed_html,
        concat!(
            "sgid1=sgid(APP_SECRET_KEY:dev-key|User|5|campfire|attachable);",
            "sgid2=sgid(APP_SECRET_KEY:dev-key|User|6|campfire|mention);",
            "blob=blob(APP_SECRET_KEY:dev-key|99);",
            "var1=var(APP_SECRET_KEY:dev-key|webp|1200x800);",
            "var2=var(APP_SECRET_KEY:dev-key|png|64x64);",
            "<a data-sgid=\"sgid(APP_SECRET_KEY:dev-key|User|11|campfire|attachable)\" href=\"/u/sid(APP_SECRET_KEY:dev-key|11|user/avatar)\">Zoe</a>"
        )
    );

    let mut sink: Vec<u8> = Vec::new();
    write_stream_case_prefix(&mut sink);
    write_stream_case_item_items(&mut sink, "55", "pic.png", "png");
    write_stream_case_suffix(&mut sink);
    assert_eq!(
        String::from_utf8(sink).unwrap(),
        "<ul><li><a class=\"att\" href=\"/blobs/blob(APP_SECRET_KEY:dev-key|55)/var(APP_SECRET_KEY:dev-key|png|320x240)\">pic.png</a></li></ul>"
    );
}
"#;
    compile_and_run_oracle("all", &views_rs, main_body);
}

#[test]
fn predicates_locals_and_lower_ir_cover_block_tags_and_signed_helpers() {
    let plain_ir = make_ir(HtmlOptions::default(), vec![make_view("p", vec![], "<p>hi</p>")]);
    assert!(!ir_uses_rails_signed_helpers(&plain_ir));
    assert!(!ir_uses_active_storage_helpers(&plain_ir));

    let signed_in_link = make_view(
        "avatar",
        vec![local("uid", Type::Scalar(ScalarType::I64)), local("label", Type::string())],
        r#"{% if label %}{% link_to "/u/{{ rails_signed_id uid, purpose: "user/avatar", secret: :secret_key }}", data: { note: "{{ label }}" } %}ok{% endlink_to %}{% endif %}"#, 
    );
    let req = collect_referenced_vars(&signed_in_link.nodes);
    let provided: BTreeSet<String> = ["uid".into(), "label".into()].into_iter().collect();
    assert_eq!(req, provided);
    assert!(verify_render_locals("avatar", &req, &provided).is_ok());
    let ir1 = make_ir(HtmlOptions::default(), vec![signed_in_link]);
    assert!(ir_uses_rails_signed_helpers(&ir1));
    assert!(!ir_uses_active_storage_helpers(&ir1));
    assert!(lower_html_ir(&ir1).is_ok());

    let mut ir2 = make_ir(HtmlOptions::default(), vec![]);
    let partial_tpl = r#"{% link_to "/b/{{ active_storage_blob_id bid, secret: :secret_key }}" %}{{ active_storage_variation "png", resize_to_limit: [100, 100], secret: :secret_key }}{% endlink_to %}"#;
    let partial_nodes = parse_template("app.rbst", "att", partial_tpl).unwrap();
    assert_eq!(collect_referenced_vars(&partial_nodes), ["bid".to_string()].into_iter().collect());
    ir2.partials.push(PartialSpec {
        name: "att".into(),
        locals: vec![local("bid", Type::Scalar(ScalarType::I64))],
        template: partial_tpl.into(),
        nodes: partial_nodes,
        line: 1,
    });
    assert!(!ir_uses_rails_signed_helpers(&ir2));
    assert!(ir_uses_active_storage_helpers(&ir2));
    assert!(lower_html_ir(&ir2).is_ok());

    let mut ir3 = make_ir(HtmlOptions::default(), vec![]);
    let lay_tpl = r#"<div>{{ rails_signed_global_id "User", uid, app: "app", secret: :secret_key }}{{ yield }}</div>"#;
    let lay_nodes = parse_template("app.rbst", "main", lay_tpl).unwrap();
    ir3.layouts.push(LayoutSpec {
        name: "main".into(),
        template: lay_tpl.into(),
        referenced_vars: collect_referenced_vars(&lay_nodes),
        nodes: lay_nodes,
        line: 1,
    });
    assert!(ir_uses_rails_signed_helpers(&ir3));
    assert!(!ir_uses_active_storage_helpers(&ir3));
}

#[test]
fn rejects_malformed_block_tags_and_signed_helpers() {
    let bad_cases = [
        ("{% link_to \"/a\" %}x{% endbutton_to %}", "E-HTML-TAG"),
        ("{% form_with url: \"/a\" %}unclosed", "E-HTML-TAG"),
        ("{% endlink_to %}", "E-HTML-TAG"),
        ("{% link_to \"/a\", bogus: \"1\" %}x{% endlink_to %}", "E-HTML-TAG"),
        ("{% link_to \"/a\", class: \"a\", class: \"b\" %}x{% endlink_to %}", "E-HTML-TAG"),
        ("{% button_to \"/a\", method: \"head\" %}x{% endbutton_to %}", "E-HTML-TAG"),
        ("{% form_with method: \"delete\" %}x{% endform_with %}", "E-HTML-TAG"),
        ("{{ rails_signed_id uid, purpose: \"user/avatar\" }}", "E-HTML-TAG"),
        ("{{ rails_signed_id uid, secret: :secret_key }}", "E-HTML-TAG"),
        ("{{ rails_signed_global_id \"User\", uid, app: \"campfire\" }}", "E-HTML-TAG"),
        ("{{ rails_signed_global_id \"User\", uid, secret: :secret_key }}", "E-HTML-TAG"),
        ("{{ active_storage_blob_id bid }}", "E-HTML-TAG"),
        ("{{ active_storage_variation fmt, resize_to_limit: [100, 100] }}", "E-HTML-TAG"),
        ("{{ active_storage_variation fmt, resize_to_limit: [100], secret: :secret_key }}", "E-HTML-TAG"),
    ];
    for (tpl, expected_code) in bad_cases {
        let err = parse_template("app.rbst", "bad", tpl)
            .expect_err(&format!("expected error for template: {tpl}"));
        let rendered = err.to_string();
        assert!(
            rendered.contains(expected_code),
            "expected `{expected_code}` for `{tpl}`, got: {rendered}"
        );
    }
}

#[test]
fn block_tags_handle_multibyte_utf8_in_quoted_attributes() {
    let tpl = r#"{% button_to "/bots/{{ id }}", method: "delete", data: { turbo_confirm: "This can\u{2019}t be undone — {{ name }}!" } %}Delete{% endbutton_to %}"#
        .replace("\\u{2019}", "\u{2019}");
    let view = make_view("utf8_btn", vec![local("id", Type::Scalar(ScalarType::I64)), local("name", Type::string())], &tpl);
    let ir = make_ir(HtmlOptions::default(), vec![view]);
    let views_rs = emit_views_rs(&ir);
    assert!(views_rs.contains("can\u{2019}t be undone — "));
}
