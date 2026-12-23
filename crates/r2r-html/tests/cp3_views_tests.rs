use r2r_core::types::Type;
use r2r_html::{
    analyze_linear_stream_loops, collect_referenced_vars, emit_views_rs, ir_uses_sanitizer,
    lower_html_ir, parse_template, split_parent_prefix, var_root, HtmlIr, HtmlOptions,
    LayoutChoice, LocalSpec, TagAttrValue, TemplateNode, ViewSpec,
};
use std::collections::BTreeSet;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn compile_and_run_oracle(tag: &str, code: &str) {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!("r2r_html_cp3_{tag}_{}_{n}", std::process::id()));
    let (src, bin) = (tmp.with_extension("rs"), tmp.with_extension("bin"));
    std::fs::write(&src, code).expect("write oracle source");
    let compile = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("invoke rustc");
    assert!(
        compile.status.success(),
        "rustc failed for {tag}:\nstdout: {}\nstderr: {}\nsource:\n{code}",
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr),
    );
    let run = Command::new(&bin).output().expect("execute oracle binary");
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&bin);
    assert!(
        run.status.success(),
        "oracle binary failed for {tag}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
}

fn make_view(name: &str, locals: Vec<(&str, Type)>, template: &str) -> ViewSpec {
    let nodes = parse_template(&format!("{name}.html"), name, template).expect("template must parse");
    ViewSpec {
        name: name.to_string(),
        layout: LayoutChoice::None,
        locals: locals
            .into_iter()
            .map(|(n, ty)| LocalSpec { name: n.to_string(), ty, explicit_type: true, line: 1 })
            .collect(),
        template: template.to_string(),
        nodes,
        line: 1,
    }
}

fn make_ir(options: HtmlOptions, views: Vec<ViewSpec>) -> HtmlIr {
    HtmlIr {
        name: "cp3_views".into(),
        version: "0.1.0".into(),
        source: "views.rbst".into(),
        options,
        layouts: vec![],
        partials: vec![],
        views,
        tagged_enums: vec![],
        newtypes: vec![],
        resource_budget: None,
        locales: Default::default(),
    }
}

#[test]
fn loop_metadata_typed_map_nested_and_streaming_oracle() {
    let single_tpl = concat!(
        "{% for item in items %}",
        "[{{ loop.index }}/{{ loop.length }}:{{ loop.index0 }}:",
        "{% if loop.first %}F{% endif %}",
        "{% if loop.last %}L{% endif %}",
        "{% if loop.index == \"2\" %}TWO{% endif %}",
        "{% if loop.index != \"1\" %}!1{% endif %}",
        "={{ item }}]",
        "{% endfor %}",
    );
    let nested_tpl = concat!(
        "{% for row in rows %}",
        "({{ loop.index }}/{{ loop.length }}:",
        "{% for col in cols %}",
        "{{ loop.index0 }}:{{ col }}{% if loop.last %}!{% endif %}",
        "{% endfor %}",
        ")",
        "{% endfor %}",
    );
    let stream_nested_tpl = concat!(
        "<ul>{% for row in rows %}<li>{{ row }}:",
        "{% for tag in tags %}[{{ loop.index }}/{{ loop.length }}:{{ tag }}]{% endfor %}",
        "</li>{% endfor %}</ul>",
    );

    let single_nodes = parse_template("single.html", "single", single_tpl).unwrap();
    let refs = collect_referenced_vars(&single_nodes);
    assert_eq!(refs, ["items"].into_iter().map(String::from).collect::<BTreeSet<_>>());
    assert!(!refs.contains("loop"));

    let ir = make_ir(
        HtmlOptions::default(),
        vec![
            make_view("single", vec![("items", Type::list(Type::string()))], single_tpl),
            make_view("single_lines", vec![("items", Type::string())], single_tpl),
            make_view("nested", vec![("rows", Type::list(Type::string())), ("cols", Type::string())], nested_tpl),
            make_view("stream_nested", vec![("rows", Type::list(Type::string())), ("tags", Type::string())], stream_nested_tpl),
        ],
    );
    let streams = analyze_linear_stream_loops(&ir);
    assert_eq!(streams.iter().map(|s| s.view_name.as_str()).collect::<Vec<_>>(), vec!["stream_nested"]);

    let views_rs = emit_views_rs(&ir);
    let harness = format!(r#"{views_rs}
fn main() {{
    let items = vec!["a".to_string(), "b".to_string(), "c".to_string()];
    let expected = "[1/3:0:F=a][2/3:1:TWO!1=b][3/3:2:L!1=c]";
    assert_eq!(render_single(&items), expected);
    assert_eq!(render_single_lines("a\nb\nc"), expected);
    let mut map = std::collections::BTreeMap::new();
    map.insert("items", "a\nb\nc".to_string());
    assert_eq!(render_view("single", None, &map).as_deref(), Some(expected));

    let rows = vec!["r1".to_string(), "r2".to_string()];
    assert_eq!(render_nested(&rows, "x\ny"), "(1/2:0:x1:y!)(2/2:0:x1:y!)");

    let mut buf: Vec<u8> = Vec::new();
    write_stream_nested_prefix(&mut buf, "p\nq");
    write_stream_nested_item_rows(&mut buf, "p\nq", "R");
    write_stream_nested_suffix(&mut buf, "p\nq");
    assert_eq!(String::from_utf8(buf).unwrap(), "<ul><li>R:[1/2:p][2/2:q]</li></ul>");
}}
"#);
    compile_and_run_oracle("loop_meta", &harness);
}

#[test]
fn parent_scope_shadowing_and_negative_diagnostics() {
    assert_eq!(split_parent_prefix("item"), (0, "item"));
    assert_eq!(split_parent_prefix("../item"), (1, "item"));
    assert_eq!(split_parent_prefix("../../user.name"), (2, "user.name"));
    assert_eq!(var_root("../../user.name"), "user");

    let tpl = concat!(
        "{% for item in outer %}",
        "[O={{ item }}|P={{ ../item }}:",
        "{% for item in inner %}",
        "({{ item }}|{{ ../item }}|{{ ../../item }})",
        "{% endfor %}",
        "]",
        "{% endfor %}",
    );
    let nodes = parse_template("scope.html", "scope", tpl).expect("parent scope must parse");
    let refs = collect_referenced_vars(&nodes);
    assert_eq!(refs, ["inner", "item", "outer"].into_iter().map(String::from).collect::<BTreeSet<_>>());

    let inner_only = "{% for x in outer %}{% for y in inner %}{{ ../x }}{% endfor %}{% endfor %}";
    let inner_refs = collect_referenced_vars(&parse_template("s2.html", "s2", inner_only).unwrap());
    assert_eq!(inner_refs, ["inner", "outer"].into_iter().map(String::from).collect::<BTreeSet<_>>());

    let ir = make_ir(
        HtmlOptions::default(),
        vec![make_view(
            "scoped",
            vec![
                ("item", Type::string()),
                ("outer", Type::list(Type::string())),
                ("inner", Type::list(Type::string())),
            ],
            tpl,
        )],
    );
    let views_rs = emit_views_rs(&ir);
    let harness = format!(r#"{views_rs}
fn main() {{
    let outer = vec!["A".to_string(), "B".to_string()];
    let inner = vec!["1".to_string(), "2".to_string()];
    let expected = "[O=A|P=ROOT:(1|A|ROOT)(2|A|ROOT)][O=B|P=ROOT:(1|B|ROOT)(2|B|ROOT)]";
    assert_eq!(render_scoped("ROOT", &outer, &inner), expected);
    let mut map = std::collections::BTreeMap::new();
    map.insert("item", "ROOT".to_string());
    map.insert("outer", "A\nB".to_string());
    map.insert("inner", "1\n2".to_string());
    assert_eq!(render_view("scoped", None, &map).as_deref(), Some(expected));
}}
"#);
    compile_and_run_oracle("parent_scope", &harness);

    for bad in ["{{ ../x }}", "{% for a in xs %}{{ ../../a }}{% endfor %}", "{% for a in ../xs %}{{ a }}{% endfor %}"] {
        let err = parse_template("bad.html", "bad", bad).unwrap_err();
        assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-SCOPE")), "expected E-HTML-SCOPE for `{bad}`, got {err}");
    }
    for bad in ["{{ loop.index }}", "{% if loop.first %}x{% endif %}", "{% for a in xs %}{{ loop.bad }}{% endfor %}"] {
        let err = parse_template("bad.html", "bad", bad).unwrap_err();
        assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOOP")), "expected E-HTML-LOOP for `{bad}`, got {err}");
    }
}

#[test]
fn image_tag_and_importmap_tags_oracle_and_negative_tests() {
    let img_tpl = concat!(
        "{{ image_tag \"icon.svg\", alt: \"A & B\", class: \"icon\", size: 20, ",
        "aria: { hidden: \"true\" }, data: { turbo_frame: \"m\", foo_bar: \"1\" }, ",
        "hidden: true, draggable: false, title: user_title }}",
        "{{ image_tag \"hero.png\", size: \"120x80\", alt: \"Hero\" }}",
    );
    let map_tpl = "{{ importmap_tags }}{{ javascript_importmap_tags }}";
    let stream_img_tpl = "{% for item in items %}{{ image_tag \"icon.svg\", alt: item, size: 16 }}{% endfor %}";

    let img_nodes = parse_template("img.html", "img", img_tpl).unwrap();
    assert_eq!(collect_referenced_vars(&img_nodes), ["user_title"].into_iter().map(String::from).collect::<BTreeSet<_>>());
    assert!(matches!(&img_nodes[0], TemplateNode::ImageTag { logical, attrs, .. } if logical == "icon.svg" && attrs.iter().any(|a| a.name == "data-turbo-frame" && a.value == TagAttrValue::Static("m".into()))));

    let opts = HtmlOptions {
        asset_digests: vec![
            ("icon.svg".into(), "/assets/icon-abc123.svg".into()),
            ("application.js".into(), "/assets/application-deadbeef.js".into()),
            ("evil.js".into(), "/assets/</script><script>alert(1)</script>.js".into()),
        ],
        importmap_pins: vec![
            ("application".into(), "application.js".into()),
            ("pin\"quote".into(), "evil.js".into()),
            ("fallback".into(), "plain.js".into()),
        ],
        ..HtmlOptions::default()
    };
    let ir = make_ir(
        opts,
        vec![
            make_view("img_view", vec![("user_title", Type::string())], img_tpl),
            make_view("map_view", vec![], map_tpl),
            make_view("stream_img", vec![("items", Type::list(Type::string()))], stream_img_tpl),
        ],
    );
    let views_rs = emit_views_rs(&ir);
    let harness = format!(r#"{views_rs}
fn main() {{
    let expected_img = concat!(
        "<img alt=\"A &amp; B\" class=\"icon\" width=\"20\" height=\"20\" ",
        "aria-hidden=\"true\" data-turbo-frame=\"m\" data-foo-bar=\"1\" hidden=\"hidden\" title=\"Hi &lt;script&gt;\" src=\"/assets/icon-abc123.svg\" />",
        "<img width=\"120\" height=\"80\" alt=\"Hero\" src=\"/assets/hero.png\" />"
    );
    assert_eq!(render_img_view("Hi <script>"), expected_img);
    let mut map = std::collections::BTreeMap::new();
    map.insert("user_title", "Hi <script>".to_string());
    assert_eq!(render_view("img_view", None, &map).as_deref(), Some(expected_img));

    let one_map = "<script type=\"importmap\" data-turbo-track=\"reload\">{{\"imports\":{{\"application\":\"/assets/application-deadbeef.js\",\"pin\\\"quote\":\"/assets/<\\/script><script>alert(1)<\\/script>.js\",\"fallback\":\"/assets/plain.js\"}}}}</script>";
    let rendered_maps = render_map_view();
    assert_eq!(rendered_maps, format!("{{one_map}}{{one_map}}"));
    assert!(!rendered_maps.contains("</script><script>"));

    let mut buf: Vec<u8> = Vec::new();
    write_stream_img_item_items(&mut buf, "\"quoted\"");
    assert_eq!(String::from_utf8(buf).unwrap(), "<img alt=\"&quot;quoted&quot;\" width=\"16\" height=\"16\" src=\"/assets/icon-abc123.svg\" />");
}}
"#);
    compile_and_run_oracle("image_and_importmap", &harness);

    for bad in [
        "{{ image_tag }}",
        "{{ image_tag \"../secret.svg\" }}",
        "{{ image_tag \"/abs.svg\" }}",
        "{{ image_tag \"a\\b.svg\" }}",
        "{{ image_tag \"icon.svg\", size: \"120x\" }}",
        "{{ image_tag \"icon.svg\", size: \"abc\" }}",
        "{{ image_tag \"icon.svg\", size: -5 }}",
        "{{ image_tag \"icon.svg\", aria: \"nope\" }}",
    ] {
        let err = parse_template("bad.html", "bad", bad).unwrap_err();
        assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")), "expected E-HTML-TEMPLATE for `{bad}`, got {err}");
    }
}

#[test]
fn sanitizer_profiles_editable_sound_all_emoji_args_standalone_and_external() {
    let tpl = concat!(
        "{% args body:, base_url:, mentions: %}",
        "<div class=\"s\">{{ body | sanitize :chat_message, host: base_url, mentions: mentions }}</div>",
        "<input {{ body | editable :chat_message, host: base_url, mentions: mentions }}>",
        "{% if body | sound :chat_message %}<audio/>{% else %}<text/>{% endif %}",
        "{% if body | all_emoji %}<big/>{% else %}<normal/>{% endif %}",
    );
    let nodes = parse_template("msg.html", "msg", tpl).expect("CP3 sanitizer expressions must parse");
    assert!(matches!(&nodes[0], TemplateNode::Args { names, .. } if names == &vec!["body".to_string(), "base_url".to_string(), "mentions".to_string()]));
    assert_eq!(
        collect_referenced_vars(&nodes),
        ["base_url", "body", "mentions"].into_iter().map(String::from).collect::<BTreeSet<_>>(),
    );

    let args_only = parse_template("a.html", "a", "{% args x:, y: %}<p>hi</p>").unwrap();
    assert!(collect_referenced_vars(&args_only).is_empty());

    let plain_ir = make_ir(HtmlOptions::default(), vec![make_view("plain", vec![], "<p>hi</p>")]);
    assert!(!ir_uses_sanitizer(&plain_ir));

    let standalone_ir = make_ir(
        HtmlOptions { use_external_sanitizer: false, ..HtmlOptions::default() },
        vec![make_view("msg", vec![("body", Type::string()), ("base_url", Type::string()), ("mentions", Type::string())], tpl)],
    );
    assert!(ir_uses_sanitizer(&standalone_ir));
    let standalone_rs = emit_views_rs(&standalone_ir);
    let standalone_harness = format!(r#"{standalone_rs}
fn main() {{
    let html = render_msg("<b>hi</b><script>bad()</script>", "https://ex.test", "[]");
    assert!(html.contains("<div class=\"s\"><b>hi</b></div>"));
    assert!(html.contains("<input value=\"&lt;b&gt;hi&lt;/b&gt;&lt;script&gt;bad()&lt;/script&gt;\">"));
    assert!(html.contains("<text/><normal/>"));
    let emoji = render_msg("🎉 🔥", "https://ex.test", "[]");
    assert!(emoji.contains("<text/><big/>"));
}}
"#);
    compile_and_run_oracle("sanitizer_standalone", &standalone_harness);

    let ext_ir = make_ir(
        HtmlOptions { use_external_sanitizer: true, ..HtmlOptions::default() },
        vec![
            make_view("msg", vec![("body", Type::string()), ("base_url", Type::string()), ("mentions", Type::string())], tpl),
            make_view("def_san", vec![("body", Type::string())], "{{ body | sanitize }}"),
            make_view("stream_san", vec![("rows", Type::list(Type::string())), ("base_url", Type::string())], "{% for r in rows %}{{ r | sanitize :chat_message, host: base_url }}{% endfor %}"),
        ],
    );
    let ext_rs = emit_views_rs(&ext_ir);
    assert!(ext_rs.contains("crate::sanitizer::sanitize_default_into(&mut out,"));
    assert!(ext_rs.contains("crate::sanitizer::sanitize_profile_chat_message_into(&mut out,"));
    assert!(ext_rs.contains("crate::sanitizer::editable_profile_chat_message_into(&mut out,"));
    assert!(ext_rs.contains("crate::sanitizer::is_sound_profile_chat_message("));
    assert!(ext_rs.contains("crate::sanitizer::is_all_emoji("));
    let ext_harness = format!(r#"{ext_rs}
mod sanitizer {{
    pub fn sanitize_default_into(out: &mut String, input: &str) {{ out.push_str("DEF:"); out.push_str(input); }}
    pub fn sanitize_profile_chat_message_into(out: &mut String, input: &str, host: &str, mentions: &str) {{
        out.push_str(&format!("SAN({{input}}|{{host}}|{{mentions}})"));
    }}
    pub fn editable_profile_chat_message_into(out: &mut String, input: &str, host: &str, mentions: &str) {{
        out.push_str(&format!("EDIT({{input}}|{{host}}|{{mentions}})"));
    }}
    pub fn is_sound_profile_chat_message(input: &str) -> bool {{ input.contains("DING") }}
    pub fn is_all_emoji(input: &str) -> bool {{ input == "🚀" }}
}}
fn main() {{
    assert_eq!(render_def_san("ok"), "DEF:ok");
    let res = render_msg("DING", "https://chat.test", "[1]");
    assert_eq!(res, "<div class=\"s\">SAN(DING|https://chat.test|[1])</div><input EDIT(DING|https://chat.test|[1])><audio/><normal/>");
    let emoji_res = render_msg("🚀", "h", "m");
    assert!(emoji_res.contains("<text/><big/>"));
    let mut map = std::collections::BTreeMap::new();
    map.insert("body", "DING".to_string());
    map.insert("base_url", "https://chat.test".to_string());
    map.insert("mentions", "[1]".to_string());
    assert_eq!(render_view("msg", None, &map).as_deref(), Some(res.as_str()));
    let mut buf: Vec<u8> = Vec::new();
    write_stream_san_item_rows(&mut buf, "https://h", "hi");
    assert_eq!(String::from_utf8(buf).unwrap(), "SAN(hi|https://h|)");
}}
"#);
    compile_and_run_oracle("sanitizer_external", &ext_harness);

    for bad in [
        "{{ body | sanitize bad_no_colon }}",
        "{{ body | sanitize :BadCase }}",
        "{{ body | editable }}",
        "{% if body | sound bad %}x{% endif %}",
        "{% if body | unknown_cond %}x{% endif %}",
    ] {
        let err = parse_template("bad.html", "bad", bad).unwrap_err();
        assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-FILTER")), "expected E-HTML-FILTER for `{bad}`, got {err}");
    }
    for bad in ["{% args %}", "{% args a %}", "{% args a:, a: %}", "{{ body | sanitize :chat, bogus: x }}"] {
        let err = parse_template("bad.html", "bad", bad).unwrap_err();
        assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")), "expected E-HTML-TEMPLATE for `{bad}`, got {err}");
    }
}

#[test]
fn tier0_lowering_validates_all_cp3_nodes() {
    let tpl = concat!(
        "{% args items:, title:, body: %}",
        "{{ importmap_tags }}",
        "{{ image_tag \"icon.svg\", alt: title, size: 24, aria: { hidden: \"true\" } }}",
        "{% for title in items %}{{ loop.index }}:{{ title }}:{{ ../title }}{% if loop.first %}F{% endif %}{% if loop.last %}L{% endif %}{% endfor %}",
        "{{ body | sanitize :chat }}{{ body | editable :chat }}",
        "{% if body | sound :chat %}S{% endif %}{% if body | all_emoji %}E{% endif %}",
    );
    let opts = HtmlOptions {
        importmap_pins: vec![("app".into(), "app.js".into())],
        ..HtmlOptions::default()
    };
    let ir = make_ir(
        opts,
        vec![make_view("all_cp3", vec![("items", Type::list(Type::string())), ("title", Type::string()), ("body", Type::string())], tpl)],
    );
    let module = lower_html_ir(&ir).expect("Tier-0 lowering must validate all CP3 nodes");
    assert!(module.functions.iter().any(|f| f.name == "render_all_cp3"));
}
