//! CP6-Pre parity tests for Rails @ivar syntax, .empty? conditionals, and var-to-var IfEq.

use r2r_core::types::{ScalarType, Type};
use r2r_html::template::normalize_var_path;
use r2r_html::{
    collect_referenced_vars, emit_views_rs, lower_html_ir, parse_template, HtmlIr, HtmlOptions,
    LayoutChoice, LocalSpec, PartialSpec, TemplateNode, ViewSpec,
};
use r2r_ir::{eval_fn_with_host, EvalConfig, FaultProfile, IrValue, SimHost};
use std::collections::BTreeSet;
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

fn make_partial(name: &str, locals: Vec<LocalSpec>, template: &str) -> PartialSpec {
    let nodes = parse_template("app.rbst", name, template)
        .unwrap_or_else(|e| panic!("parse_template failed for partial {name}: {e}"));
    PartialSpec { name: name.into(), locals, template: template.into(), nodes, line: 1 }
}

fn make_ir(partials: Vec<PartialSpec>, views: Vec<ViewSpec>) -> HtmlIr {
    HtmlIr {
        name: "cp6pre_site".into(),
        version: "0.1.0".into(),
        source: "app.rbst".into(),
        options: HtmlOptions::default(),
        layouts: Vec::new(),
        partials,
        views,
        tagged_enums: Vec::new(),
        newtypes: Vec::new(),
        resource_budget: None,
        locales: Default::default(),
    }
}

fn compile_and_run_oracle(tag: &str, views_rs: &str, extra: &str) {
    let harness = format!("{views_rs}\n{extra}\n");
    let tmp = std::env::temp_dir().join(format!("r2r_html_cp6pre_{}_{}", tag, std::process::id()));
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
fn normalizes_ivars_empty_checks_and_var_comparisons_in_ast() {
    assert_eq!(normalize_var_path("@body_class"), "body_class");
    assert_eq!(normalize_var_path("../@label"), "../label");
    assert_eq!(normalize_var_path("@user.name"), "user.name");
    assert_eq!(normalize_var_path("@@bad"), "@@bad");
    assert_eq!(normalize_var_path("@"), "@");
    assert_eq!(normalize_var_path("foo.@bar"), "foo.@bar");
    assert_eq!(normalize_var_path("@loop.index"), "@loop.index");

    let tpl = concat!(
        r#"<body class="{{ @body_class }}"><a href="{{ @back_url }}">Back</a>"#,
        r#"{% if @next_involvement %}next{% endif %}"#,
        r#"{% if @involvement == "everything" %}all{% endif %}"#,
        r#"{% for x in @terms %}{{ ../@prefix }}:{{ x }}{% endfor %}"#,
        r#"{{ partial :badge, label: @label }}"#,
        r#"{% link_to "/r/{{ @room_id }}" %}{{ @user.name }}{% endlink_to %}"#,
        r#"{% if @presentation.empty? %}empty{% endif %}"#,
        r#"{% if id == current_user_id %}me{% endif %}"#,
        r#"{% if @a != @b %}diff{% endif %}"#,
        r#"{{ t "hello", name: @who }}"#,
        r#"{{ image_tag "x.svg", alt: @alt }}"#,
        r#"{{{ @raw_html }}}{{ sanitize @clean }}"#,
        r#"</body>"#,
    );
    let nodes = parse_template("v.html", "v", tpl).expect("parse ivar + parity template");
    let refs = collect_referenced_vars(&nodes);
    let expected: BTreeSet<String> = [
        "body_class", "back_url", "next_involvement", "involvement", "terms", "prefix", "label",
        "room_id", "user", "presentation", "id", "current_user_id", "a", "b", "who", "alt",
        "raw_html", "clean",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(refs, expected);

    assert!(nodes.iter().any(|n| matches!(
        n,
        TemplateNode::If { cond, empty_check: true, .. } if cond == "presentation"
    )));
    assert!(nodes.iter().any(|n| matches!(
        n,
        TemplateNode::IfEq { var, literal, negated: false, rhs_is_var: true, .. }
            if var == "id" && literal == "current_user_id"
    )));
    assert!(nodes.iter().any(|n| matches!(
        n,
        TemplateNode::IfEq { var, literal, negated: true, rhs_is_var: true, .. }
            if var == "a" && literal == "b"
    )));

    let legacy_if = r#"{"If":{"cond":"ok","then_branch":[],"else_branch":[],"line":1}}"#;
    let parsed_if: TemplateNode = serde_json::from_str(legacy_if).expect("serde default If");
    assert!(matches!(parsed_if, TemplateNode::If { empty_check: false, .. }));
    let legacy_ifeq = r#"{"IfEq":{"var":"a","literal":"b","negated":false,"then_branch":[],"else_branch":[],"line":1}}"#;
    let parsed_ifeq: TemplateNode = serde_json::from_str(legacy_ifeq).expect("serde default IfEq");
    assert!(matches!(parsed_ifeq, TemplateNode::IfEq { rhs_is_var: false, .. }));
}

#[test]
fn rejects_malformed_ivars_empty_checks_and_rhs_operands() {
    for bad in [
        "{{ @ }}",
        "{{ @@bad }}",
        "{{ foo.@bar }}",
        "{{ ../@ }}",
        "{{ ../@@bad }}",
        "{{ @loop.index }}",
        "{% if .empty? %}x{% endif %}",
        "{% if foo.bar? %}x{% endif %}",
        "{% if foo..empty? %}x{% endif %}",
        "{% if presentation .empty? %}x{% endif %}",
        "{% if loop.index.empty? %}x{% endif %}",
        "{% if id == 123 ?? %}x{% endif %}",
        "{% if id == @@bad %}x{% endif %}",
        "{% if id != foo.@bar %}x{% endif %}",
        "{% if a.empty? == \"true\" %}x{% endif %}",
    ] {
        let err = parse_template("bad.html", "bad", bad).unwrap_err();
        assert!(
            err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")),
            "expected E-HTML-TEMPLATE for `{bad}`, got {err}"
        );
    }

    let scope_err = parse_template("bad.html", "bad", "{% if id == ../missing %}x{% endif %}").unwrap_err();
    assert!(scope_err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-SCOPE")));

    let loop_err = parse_template("bad.html", "bad", "{% if id == loop.index %}x{% endif %}").unwrap_err();
    assert!(loop_err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOOP")));

    let bogus_loop = parse_template("bad.html", "bad", "{% for x in xs %}{% if x == loop.bogus %}y{% endif %}{% endfor %}").unwrap_err();
    assert!(bogus_loop.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOOP")));
}

#[test]
fn compiled_oracle_exercises_ivars_empty_checks_and_var_comparisons_all_emitters() {
    let badge = make_partial("badge", vec![local("label", Type::string())], "<b>{{ @label }}</b>");

    let ivar_view = make_view(
        "ivar_page",
        vec![
            local("body_class", Type::string()),
            local("next_involvement", Type::string()),
            local("room_id", Type::Scalar(ScalarType::I64)),
            local("label", Type::string()),
            local("terms", Type::list(Type::string())),
        ],
        r#"<div class="{{ @body_class }}">{% if @next_involvement %}[{{ @next_involvement }}]{% endif %}{% link_to "/r/{{ @room_id }}" %}Room{% endlink_to %}{{ partial :badge, label: @label }}{% for term in @terms %}<span>{{ term }}</span>{% endfor %}</div>"#,
    );

    let empty_list_view = make_view(
        "empty_list_case",
        vec![local("presentation", Type::list(Type::Opaque("Pres".into())))],
        "{% if presentation.empty? %}EMPTY{% else %}HAS{% endif %}",
    );

    let empty_str_view = make_view(
        "empty_str_case",
        vec![local("presentation", Type::string())],
        "{% if @presentation.empty? %}EMPTY{% else %}HAS{% endif %}",
    );

    let empty_opt_view = make_view(
        "empty_opt_case",
        vec![
            local("opt_s", Type::opt(Type::string())),
            local("flag", Type::bool()),
            local("num", Type::Scalar(ScalarType::I64)),
            local("msg", Type::Struct("Msg".into())),
        ],
        "{% if opt_s.empty? %}O1{% else %}O0{% endif %}|{% if flag.empty? %}B1{% else %}B0{% endif %}|{% if num.empty? %}N1{% else %}N0{% endif %}|{% if msg.presentation.empty? %}M1{% else %}M0{% endif %}",
    );

    let cmp_int_view = make_view(
        "cmp_int_case",
        vec![
            local("id", Type::Scalar(ScalarType::I64)),
            local("current_user_id", Type::Scalar(ScalarType::I64)),
        ],
        "{% if id == current_user_id %}ME{% else %}OTHER{% endif %}-{% if id != current_user_id %}DIFF{% else %}SAME{% endif %}",
    );

    let cmp_str_view = make_view(
        "cmp_str_case",
        vec![local("a", Type::string()), local("b", Type::string())],
        "{% if @a == @b %}EQ{% else %}NE{% endif %}",
    );

    let stream_cmp_view = make_view(
        "stream_cmp_case",
        vec![
            local("users", Type::list(Type::Opaque("Row".into()))),
            local("current_user_id", Type::string()),
        ],
        "<ul>{% for u in users %}<li>{% if u.id == current_user_id %}<b>{{ u.name }}</b>{% else %}<span>{{ u.name }}</span>{% endif %}{% if u.bio.empty? %}!{% endif %}</li>{% endfor %}</ul>",
    );

    let ir = make_ir(
        vec![badge],
        vec![
            ivar_view,
            empty_list_view,
            empty_str_view,
            empty_opt_view,
            cmp_int_view,
            cmp_str_view,
            stream_cmp_view,
        ],
    );
    let views_rs = emit_views_rs(&ir);

    let extra = r###"
pub struct Pres;
pub struct Msg { pub presentation: Vec<Pres> }
pub struct Row { pub id: i64, pub name: String, pub bio: String }

fn main() {
    let terms = vec!["a".to_string(), "b".to_string()];
    assert_eq!(
        render_ivar_page("dark", "all", 9, "Hi", &terms),
        r#"<div class="dark">[all]<a href="/r/9">Room</a><b>Hi</b><span>a</span><span>b</span></div>"#
    );
    assert_eq!(render_empty_list_case(&[]), "EMPTY");
    assert_eq!(render_empty_list_case(&[Pres]), "HAS");
    assert_eq!(render_empty_str_case(""), "EMPTY");
    assert_eq!(render_empty_str_case("hi"), "HAS");

    let m_empty = Msg { presentation: vec![] };
    let m_full = Msg { presentation: vec![Pres] };
    assert_eq!(render_empty_opt_case(None, false, 0, &m_empty), "O1|B0|N0|M1");
    assert_eq!(render_empty_opt_case(Some(""), false, 0, &m_empty), "O1|B0|N0|M1");
    assert_eq!(render_empty_opt_case(Some("ok"), true, 5, &m_full), "O0|B0|N0|M0");

    assert_eq!(render_cmp_int_case(42, 42), "ME-SAME");
    assert_eq!(render_cmp_int_case(42, 7), "OTHER-DIFF");
    assert_eq!(render_cmp_str_case("a", "a"), "EQ");
    assert_eq!(render_cmp_str_case("a", "b"), "NE");

    let mut map = std::collections::BTreeMap::new();
    map.insert("presentation", "".to_string());
    assert_eq!(render_view("empty_str_case", None, &map).as_deref(), Some("EMPTY"));
    map.insert("presentation", "hi".to_string());
    assert_eq!(render_view("empty_str_case", None, &map).as_deref(), Some("HAS"));

    let mut cmp_map = std::collections::BTreeMap::new();
    cmp_map.insert("id", "42".to_string());
    cmp_map.insert("current_user_id", "42".to_string());
    assert_eq!(render_view("cmp_int_case", None, &cmp_map).as_deref(), Some("ME-SAME"));
    cmp_map.insert("current_user_id", "7".to_string());
    assert_eq!(render_view("cmp_int_case", None, &cmp_map).as_deref(), Some("OTHER-DIFF"));

    let mut buf = Vec::new();
    let rows = vec![
        Row { id: 42, name: "Ada".into(), bio: "".into() },
        Row { id: 7, name: "Lin".into(), bio: "dev".into() },
    ];
    write_stream_cmp_case_prefix(&mut buf, "42");
    for r in &rows {
        let id_s = r.id.to_string();
        write_stream_cmp_case_item_users(&mut buf, "42", &r.bio, &id_s, &r.name);
    }
    write_stream_cmp_case_suffix(&mut buf, "42");
    assert_eq!(
        String::from_utf8(buf).unwrap(),
        "<ul><li><b>Ada</b>!</li><li><span>Lin</span></li></ul>"
    );
}
"###;
    compile_and_run_oracle("parity_all", &views_rs, extra);
}

#[test]
fn tier0_ir_lowers_and_evaluates_ivars_empty_check_and_var_eq() {
    let v_empty = make_view(
        "t0_empty",
        vec![local("presentation", Type::list(Type::string()))],
        "{% if @presentation.empty? %}E{% else %}F{% endif %}",
    );
    let v_cmp = make_view(
        "t0_cmp",
        vec![
            local("id", Type::Scalar(ScalarType::I64)),
            local("current_user_id", Type::Scalar(ScalarType::I64)),
        ],
        "{% if @id == @current_user_id %}Y{% else %}N{% endif %}{% if id != current_user_id %}D{% else %}S{% endif %}",
    );
    let ir = make_ir(vec![], vec![v_empty, v_cmp]);
    let module = lower_html_ir(&ir).expect("lower_html_ir validates");
    let mut host = SimHost::new("web", "cp6pre", 1, FaultProfile::none());
    let cfg = EvalConfig::default();

    let r1 = eval_fn_with_host(&module, "render_t0_empty", vec![IrValue::Array(vec![])], &cfg, &mut host).unwrap();
    assert_eq!(r1, IrValue::Str("E".into()));
    let r2 = eval_fn_with_host(&module, "render_t0_empty", vec![IrValue::Array(vec![IrValue::Str("x".into())])], &cfg, &mut host).unwrap();
    assert_eq!(r2, IrValue::Str("F".into()));

    let c1 = eval_fn_with_host(&module, "render_t0_cmp", vec![IrValue::I64(42), IrValue::I64(42)], &cfg, &mut host).unwrap();
    assert_eq!(c1, IrValue::Str("YS".into()));
    let c2 = eval_fn_with_host(&module, "render_t0_cmp", vec![IrValue::I64(42), IrValue::I64(7)], &cfg, &mut host).unwrap();
    assert_eq!(c2, IrValue::Str("ND".into()));
}

#[test]
fn nested_partial_paths_and_single_pass_json_loop_fields_oracle() {
    let nested = make_partial("messages/message", vec![local("body", Type::string())], "<li>{{ body }}</li>");
    let list_view = make_view(
        "rooms/show",
        vec![local("items", Type::string())],
        r#"<ul>{% for item in items %}{% render "messages/message", body: item.body %}<em>{{ item.author }}</em>{% endfor %}</ul>"#,
    );
    let underscore_nodes = parse_template("u.html", "u", r#"{% render "messages/_message", body: "ok" %}"#).expect("underscore partial");
    assert!(matches!(underscore_nodes.first(), Some(TemplateNode::PartialCall { name, .. }) if name == "messages/message"));
    let ir = make_ir(vec![nested], vec![list_view]);
    let views_rs = emit_views_rs(&ir);
    assert!(views_rs.contains("r2r_item_fields("), "must extract loop item fields once per iteration");
    let extra = r###"
fn main() {
    let mut map = std::collections::BTreeMap::new();
    map.insert("items", r#"[{"body":"hello","author":"Ada"},{"body":"world","author":"Lin"}]"#.to_string());
    let rendered = render_view("rooms/show", None, &map).expect("rooms/show renders");
    assert_eq!(rendered, "<ul><li>hello</li><em>Ada</em><li>world</li><em>Lin</em></ul>");
}
"###;
    compile_and_run_oracle("nested_partial_and_fields", &views_rs, extra);
}

#[test]
fn partial_into_direct_buffer_parity_oracle() {
    let empty_p = make_partial("empty_box", vec![], "");
    let lit_p = make_partial("badge", vec![local("unused", Type::string())], "<span>OK</span>");
    let leaf_p = make_partial(
        "item/row",
        vec![local("label", Type::string()), local("unused", Type::string())],
        "<li>{{ label }}</li>",
    );
    let parent_p = make_partial(
        "item/group",
        vec![local("title", Type::string())],
        r#"<ul>{% render "badge", unused: "x" %}{% render "item/row", label: title, unused: "y" %}{% render "empty_box" %}</ul>"#,
    );
    let page_v = make_view(
        "pages/list",
        vec![local("heading", Type::string()), local("items", Type::list(Type::string()))],
        r#"<section><h1>{{ heading }}</h1>{% for it in items %}{% render "item/row", label: it, unused: "" %}{% endfor %}{% render "item/group", title: heading %}</section>"#,
    );
    let ir = make_ir(vec![empty_p, lit_p, leaf_p, parent_p], vec![page_v]);
    let views_rs = emit_views_rs(&ir);
    assert!(views_rs.contains("pub fn partial_item_group_into("));
    assert!(views_rs.contains("partial_item_row_into("));
    assert!(views_rs.contains("pub fn render_partial_map_item_group_into("));
    assert!(views_rs.contains("render_partial_map_item_row_into("));
    assert!(!views_rs.contains("out.push_str(&partial_"));
    assert!(!views_rs.contains("out.push_str(&render_partial_map_"));
    assert!(!views_rs.contains("body.push_str(&render_partial_map_"));
    let extra = r###"
fn main() {
    let mut buf = String::from("PRE:");
    partial_empty_box_into(&mut buf);
    assert_eq!(buf, "PRE:");
    assert_eq!(partial_empty_box(), "");
    partial_badge_into("ignored", &mut buf);
    assert_eq!(buf, "PRE:<span>OK</span>");
    assert_eq!(partial_badge("ignored"), "<span>OK</span>");
    let mut grp_buf = String::from("PRE:");
    partial_item_group_into("A & B", &mut grp_buf);
    assert_eq!(grp_buf, format!("PRE:{}", partial_item_group("A & B")));
    assert_eq!(partial_item_group("A & B"), "<ul><span>OK</span><li>A &amp; B</li></ul>");
    let mut map = std::collections::BTreeMap::new();
    map.insert("title", "X < Y".to_string());
    map.insert("heading", "Top & Co".to_string());
    map.insert("items", "one\ntwo".to_string());
    let mut map_buf = String::from("PRE:");
    render_partial_map_empty_box_into(&map, &mut map_buf);
    render_partial_map_badge_into(&map, &mut map_buf);
    render_partial_map_item_group_into(&map, &mut map_buf);
    assert_eq!(map_buf, format!("PRE:{}{}{}", render_partial_map_empty_box(&map), render_partial_map_badge(&map), render_partial_map_item_group(&map)));
    assert_eq!(render_partial_map_item_group(&map), "<ul><span>OK</span><li>X &lt; Y</li></ul>");
    let typed_items = vec!["one".to_string(), "two".to_string()];
    assert_eq!(render_pages_list("Top & Co", &typed_items), render_view("pages/list", None, &map).unwrap());
}
"###;
    compile_and_run_oracle("partial_into_parity", &views_rs, extra);
}

#[test]
fn zero_btreemap_html_locals_overlay_and_itoa_oracle() {
    let leaf = make_partial("leaf", vec![local("title", Type::string()), local("parent_only", Type::string()), local("flag", Type::string())], "<span>{{ title }}|{{ parent_only }}|{{ flag }}</span>");
    let mid = make_partial("mid", vec![local("title", Type::string()), local("child_title", Type::string())], r#"<div data-t="{{ title }}">{% render "leaf", title: child_title, flag: "yes" %}</div>"#);
    let stream_csrf = make_partial("csrf_box", vec![local("label", Type::string())], "<i>{{ label }}:{{ csrf_token }}</i>");
    let page = make_view("page", vec![local("title", Type::string()), local("child_title", Type::string()), local("parent_only", Type::string())], r#"<main>{% render "mid", title: "Mid", child_title: child_title %}</main>"#);
    let feed = make_view("feed", vec![local("items", Type::string()), local("tag", Type::string())], r#"<span>{{ csrf_token }}</span><ul>{% for item in items %}<li>{{ item }}:{% render "csrf_box", label: tag %}</li>{% endfor %}</ul>"#);
    let ir = make_ir(vec![leaf, mid, stream_csrf], vec![page, feed]);
    let views_rs = emit_views_rs(&ir);
    assert!(!views_rs.contains("locals.clone()"), "partial calls must not clone locals");
    assert!(!views_rs.contains("let mut _p_locals"), "partial calls must not allocate BTreeMap");
    let extra = r###"
fn main() {
    let mut map = std::collections::BTreeMap::new();
    map.insert("title", "Root".to_string());
    map.insert("child_title", "Leaf & Co".to_string());
    map.insert("parent_only", "Inherited".to_string());
    let slice = SliceLocals(&[("title", "Old"), ("title", "Root"), ("child_title", "Leaf & Co"), ("parent_only", "Inherited")]);
    let expected_page = "<main><div data-t=\"Mid\"><span>Leaf &amp; Co|Inherited|yes</span></div></main>";
    assert_eq!(render_view("page", None, &map).as_deref(), Some(expected_page));
    assert_eq!(render_view("page", None, &slice).as_deref(), Some(expected_page));
    assert_eq!(render_view_page(None, &map), render_view_page(None, &slice));
    assert_eq!(render_partial("mid", &map), render_partial("mid", &slice));
    assert_eq!(render_partial_map_mid(&map), render_partial_map_mid(&slice));
    let ov = OverlayLocals { parent: &slice, overrides: &[("child_title", "O1"), ("child_title", "O2")] };
    assert_eq!(ov.get_local("child_title"), Some("O2"));
    assert_eq!(ov.get_local("parent_only"), Some("Inherited"));
    assert_eq!(ov.get_local("missing"), None);
    let mut stream_out = Vec::new();
    write_feed_item_items(&mut stream_out, "tok<1>", "T", "row");
    assert_eq!(String::from_utf8(stream_out).unwrap(), "<li>row:<i>T:tok&lt;1&gt;</i></li>");
    let mut buf = ItoaBuf::new();
    for n in [0_i64, 42, -1, i64::MIN, i64::MAX] {
        assert_eq!(buf.fmt_i64(n), n.to_string());
    }
}
"###;
    compile_and_run_oracle("zero_btreemap_html", &views_rs, extra);
}
