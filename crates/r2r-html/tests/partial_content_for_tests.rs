//! Executable-oracle tests for `{% content_for :slot %}` propagation from called partials.

use r2r_core::types::Type;
use r2r_html::{
    analyze_linear_stream_loops, collect_referenced_vars, emit_views_rs, lower_html_ir,
    parse_template, HtmlIr, HtmlOptions, LayoutChoice, LayoutSpec, LocalSpec, PartialSpec,
    ViewSpec,
};
use r2r_ir::{eval_fn_with_host, EvalConfig, FaultProfile, IrValue, SimHost};
use std::process::Command;

fn local(name: &str, ty: Type) -> LocalSpec {
    LocalSpec { name: name.into(), ty, explicit_type: true, line: 1 }
}

fn make_layout(name: &str, template: &str) -> LayoutSpec {
    let nodes = parse_template("app.rbst", name, template)
        .unwrap_or_else(|e| panic!("parse layout {name} failed: {e}"));
    let referenced_vars = collect_referenced_vars(&nodes);
    LayoutSpec { name: name.into(), template: template.into(), nodes, referenced_vars, line: 1 }
}

fn make_partial(name: &str, locals: Vec<LocalSpec>, template: &str) -> PartialSpec {
    let nodes = parse_template("app.rbst", name, template)
        .unwrap_or_else(|e| panic!("parse partial {name} failed: {e}"));
    PartialSpec { name: name.into(), locals, template: template.into(), nodes, line: 1 }
}

fn make_view(name: &str, layout: LayoutChoice, locals: Vec<LocalSpec>, template: &str) -> ViewSpec {
    let nodes = parse_template("app.rbst", name, template)
        .unwrap_or_else(|e| panic!("parse view {name} failed: {e}"));
    ViewSpec { name: name.into(), layout, locals, template: template.into(), nodes, line: 1 }
}

fn make_ir(default_layout: Option<&str>, layouts: Vec<LayoutSpec>, partials: Vec<PartialSpec>, views: Vec<ViewSpec>) -> HtmlIr {
    HtmlIr {
        name: "slot_oracle".into(),
        version: "0.1.0".into(),
        source: "app.rbst".into(),
        options: HtmlOptions { default_layout: default_layout.map(str::to_string), ..HtmlOptions::default() },
        layouts,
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
    let tmp = std::env::temp_dir().join(format!("r2r_html_partial_slots_{}_{}", tag, std::process::id()));
    let (src, bin) = (tmp.with_extension("rs"), tmp.with_extension("bin"));
    std::fs::write(&src, &harness).expect("write oracle rs");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("spawn rustc");
    if !out.status.success() {
        let _ = std::fs::remove_file(&src);
        panic!("rustc -Dwarnings failed for {tag}:\n{}", String::from_utf8_lossy(&out.stderr));
    }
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
fn campfire_two_partials_nested_bell_and_standalone_clean() {
    let layout = make_layout(
        "layouts/application",
        "<!doctype html><nav id=\"nav\">{{ yield :nav }}</nav><main>{{ yield }}</main><footer>{{ yield :footer }}</footer>",
    );
    let bell = make_partial(
        "rooms/bell",
        vec![local("room_id", Type::string())],
        "{% args room_id: %}<button data-bell=\"{{ room_id }}\">Bell</button>",
    );
    let nav = make_partial(
        "rooms/nav",
        vec![local("room_id", Type::string()), local("title", Type::string()), local("flag", Type::bool())],
        "{% args room_id:, title:, flag: %}{% content_for :nav %}<h1>{{ title }}</h1>{% if flag %}{{ partial \"rooms/bell\", room_id: room_id }}{% endif %}{% endcontent_for %}",
    );
    let composer = make_partial(
        "rooms/composer",
        vec![local("room_id", Type::string()), local("base_url", Type::string())],
        "{% args room_id:, base_url: %}{% content_for :footer %}<form id=\"composer\" action=\"{{ base_url }}/rooms/{{ room_id }}/messages\"></form>{% endcontent_for %}",
    );
    let show = make_view(
        "rooms/show",
        LayoutChoice::Inherit,
        vec![
            local("room_id", Type::string()),
            local("room_name", Type::string()),
            local("can_notify", Type::bool()),
            local("base_url", Type::string()),
            local("body_text", Type::string()),
        ],
        concat!(
            "{{ partial \"rooms/nav\", room_id: room_id, title: room_name, flag: can_notify }}",
            "<section>{{ body_text }}</section>",
            "{{ partial \"rooms/composer\", room_id: room_id, base_url: base_url }}",
        ),
    );
    let ir = make_ir(Some("application"), vec![layout], vec![bell, nav, composer], vec![show]);
    let views_rs = emit_views_rs(&ir);
    let extra = r###"
fn main() {
    let mut m = std::collections::BTreeMap::new();
    m.insert("room_id", "42".to_string());
    m.insert("room_name", "Ops & Dev".to_string());
    m.insert("can_notify", "true".to_string());
    m.insert("base_url", "https://chat.example".to_string());
    m.insert("body_text", "Hello <world>".to_string());
    let expected_on = concat!(
        "<!doctype html><nav id=\"nav\"><h1>Ops &amp; Dev</h1><button data-bell=\"42\">Bell</button></nav>",
        "<main><section>Hello &lt;world&gt;</section></main>",
        "<footer><form id=\"composer\" action=\"https://chat.example/rooms/42/messages\"></form></footer>",
    );
    assert_eq!(render_view("rooms/show", None, &m).unwrap(), expected_on);
    assert_eq!(render_rooms_show("42", "Ops & Dev", true, "https://chat.example", "Hello <world>"), expected_on);

    // Standalone partial rendering MUST NOT leak content_for into stdout
    assert_eq!(render_partial_map_rooms_nav(&m), "");
    assert_eq!(render_partial_map_rooms_composer(&m), "");
    assert_eq!(partial_rooms_nav("42", "Ops & Dev", true), "");
    assert_eq!(partial_rooms_composer("42", "https://chat.example"), "");

    // Toggle flag off
    m.insert("can_notify", String::new());
    let expected_off = concat!(
        "<!doctype html><nav id=\"nav\"><h1>Ops &amp; Dev</h1></nav>",
        "<main><section>Hello &lt;world&gt;</section></main>",
        "<footer><form id=\"composer\" action=\"https://chat.example/rooms/42/messages\"></form></footer>",
    );
    assert_eq!(render_view("rooms/show", None, &m).unwrap(), expected_off);
    assert_eq!(render_rooms_show("42", "Ops & Dev", false, "https://chat.example", "Hello <world>"), expected_off);
}
"###;
    compile_and_run_oracle("campfire_two_partials", &views_rs, extra);

    // Also verify Tier-0 lower_html_ir propagates partial content_for with bound args
    let ir_mod = lower_html_ir(&ir).expect("lower_html_ir");
    let mut host = SimHost::new("web", "slot_oracle", 1, FaultProfile::none());
    let f = ir_mod.functions.iter().find(|f| f.name == "render_rooms_show").unwrap();
    let args = vec![
        IrValue::Str("42".into()),
        IrValue::Str("Ops & Dev".into()),
        IrValue::Bool(true),
        IrValue::Str("https://chat.example".into()),
        IrValue::Str("Hello <world>".into()),
    ];
    let out = eval_fn_with_host(&ir_mod, &f.name, args, &EvalConfig::default(), &mut host).expect("eval");
    assert_eq!(
        out,
        IrValue::Str(concat!(
            "<!doctype html><nav id=\"nav\"><h1>Ops &amp; Dev</h1><button data-bell=\"42\">Bell</button></nav>",
            "<main><section>Hello &lt;world&gt;</section></main>",
            "<footer><form id=\"composer\" action=\"https://chat.example/rooms/42/messages\"></form></footer>",
        ).into()),
    );
}

#[test]
fn multiple_appends_conditional_and_transitive_partials() {
    let layout = make_layout(
        "layouts/app",
        "<nav>{{ yield :nav }}</nav><main>{{ yield }}</main>",
    );
    let leaf = make_partial(
        "nav/leaf",
        vec![local("label", Type::string()), local("show", Type::bool())],
        "{% args label:, show: %}{% if show %}{% content_for :nav %}[leaf:{{ label }}]{% endcontent_for %}{% endif %}",
    );
    let wrapper = make_partial(
        "nav/wrapper",
        vec![local("label", Type::string()), local("show", Type::bool())],
        "{% args label:, show: %}{% content_for :nav %}[wrap-pre]{% endcontent_for %}{{ partial \"nav/leaf\", label: label, show: show }}",
    );
    let page = make_view(
        "pages/multi",
        LayoutChoice::Inherit,
        vec![local("label", Type::string()), local("show", Type::bool())],
        concat!(
            "{% content_for :nav %}[direct-1]{% endcontent_for %}",
            "{{ partial \"nav/wrapper\", label: label, show: show }}",
            "{% content_for :nav %}[direct-2]{% endcontent_for %}",
            "<p>body</p>",
        ),
    );
    let ir = make_ir(Some("app"), vec![layout], vec![leaf, wrapper], vec![page]);
    let views_rs = emit_views_rs(&ir);
    let extra = r###"
fn main() {
    let mut m = std::collections::BTreeMap::new();
    m.insert("label", "A&B".to_string());
    m.insert("show", "1".to_string());
    let exp_on = "<nav>[direct-1][wrap-pre][leaf:A&amp;B][direct-2]</nav><main><p>body</p></main>";
    assert_eq!(render_view("pages/multi", None, &m).unwrap(), exp_on);
    assert_eq!(render_pages_multi("A&B", true), exp_on);

    m.insert("show", String::new());
    let exp_off = "<nav>[direct-1][wrap-pre][direct-2]</nav><main><p>body</p></main>";
    assert_eq!(render_view("pages/multi", None, &m).unwrap(), exp_off);
    assert_eq!(render_pages_multi("A&B", false), exp_off);
}
"###;
    compile_and_run_oracle("multi_conditional_transitive", &views_rs, extra);
}

#[test]
fn stream_path_propagates_prefix_partial_slot_and_rejects_loop_slot_partial() {
    let layout = make_layout(
        "layouts/app",
        "<nav>{{ yield :nav }}</nav><main>{{ yield }}</main>",
    );
    let nav = make_partial(
        "shared/nav",
        vec![local("heading", Type::string())],
        "{% args heading: %}{% content_for :nav %}<b>{{ heading }}</b>{% endcontent_for %}",
    );
    let streamable = make_view(
        "feed/index",
        LayoutChoice::Inherit,
        vec![local("heading", Type::string()), local("items", Type::list(Type::string()))],
        "{{ partial \"shared/nav\", heading: heading }}<ul>{% for item in items %}<li>{{ item }}</li>{% endfor %}</ul>",
    );
    let loop_slot = make_view(
        "feed/bad_loop",
        LayoutChoice::Inherit,
        vec![local("items", Type::list(Type::string()))],
        "<ul>{% for item in items %}{{ partial \"shared/nav\", heading: item }}<li>{{ item }}</li>{% endfor %}</ul>",
    );
    let ir = make_ir(Some("app"), vec![layout], vec![nav], vec![streamable, loop_slot]);
    let loops = analyze_linear_stream_loops(&ir);
    let names: Vec<&str> = loops.iter().map(|l| l.view_name.as_str()).collect();
    assert_eq!(names, vec!["feed/index"], "loop calling content_for partial must not linear-stream");
    let views_rs = emit_views_rs(&ir);
    let extra = r###"
fn main() {
    let mut streamed = Vec::new();
    write_feed_index_prefix(&mut streamed, "News & Updates");
    write_feed_index_item_items(&mut streamed, "News & Updates", "one");
    write_feed_index_item_items(&mut streamed, "News & Updates", "two");
    write_feed_index_suffix(&mut streamed, "News & Updates");
    let streamed_s = String::from_utf8(streamed).unwrap();
    let mut m = std::collections::BTreeMap::new();
    m.insert("heading", "News & Updates".to_string());
    m.insert("items", "one\ntwo".to_string());
    let map_s = render_view("feed/index", None, &m).unwrap();
    assert_eq!(streamed_s, "<nav><b>News &amp; Updates</b></nav><main><ul><li>one</li><li>two</li></ul></main>");
    assert_eq!(streamed_s, map_s);

    // Non-streamed loop view still renders all partial content_for items cleanly in map & typed paths
    let expected_loop = "<nav><b>one</b><b>two</b></nav><main><ul><li>one</li><li>two</li></ul></main>";
    assert_eq!(render_view("feed/bad_loop", None, &m).unwrap(), expected_loop);
    assert_eq!(render_feed_bad_loop(&["one".to_string(), "two".to_string()]), expected_loop);
}
"###;
    compile_and_run_oracle("stream_and_loop_slots", &views_rs, extra);
}

#[test]
fn cyclic_partials_do_not_stack_overflow_during_slot_analysis() {
    let layout = make_layout("layouts/app", "<nav>{{ yield :nav }}</nav><main>{{ yield }}</main>");
    let a = make_partial(
        "cycle/a",
        vec![local("x", Type::string())],
        "{% if x %}{{ partial \"cycle/b\", x: \"\" }}{% endif %}{% content_for :nav %}A{% endcontent_for %}",
    );
    let b = make_partial(
        "cycle/b",
        vec![local("x", Type::string())],
        "{% if x %}{{ partial \"cycle/a\", x: \"\" }}{% endif %}{% content_for :nav %}B{% endcontent_for %}",
    );
    let view = make_view(
        "cycle/show",
        LayoutChoice::Inherit,
        vec![local("x", Type::string())],
        "{{ partial \"cycle/a\", x: x }}<p>ok</p>",
    );
    let ir = make_ir(Some("app"), vec![layout], vec![a, b], vec![view]);
    let views_rs = emit_views_rs(&ir);
    let _ = lower_html_ir(&ir).expect("lower_html_ir must terminate on cyclic partials");
    let extra = r###"
fn main() {
    let mut m = std::collections::BTreeMap::new();
    m.insert("x", "1".to_string());
    assert_eq!(render_view("cycle/show", None, &m).unwrap(), "<nav>BA</nav><main><p>ok</p></main>");
    assert_eq!(render_cycle_show("1"), "<nav>BA</nav><main><p>ok</p></main>");
}
"###;
    compile_and_run_oracle("cyclic_partials", &views_rs, extra);
}

#[test]
fn partial_content_for_ifeq_literal_lhs_vs_dynamic_rhs_in_tier0_and_stream() {
    let layout = make_layout("layouts/app", "<nav>{{ yield :nav }}</nav><main>{{ yield }}</main>");
    let badge = make_partial(
        "nav/badge",
        vec![local("expected", Type::string()), local("actual", Type::string())],
        "{% args expected:, actual: %}{% if expected == actual %}{% content_for :nav %}[match]{% endcontent_for %}{% endif %}",
    );
    let view = make_view(
        "pages/badge",
        LayoutChoice::Inherit,
        vec![local("role", Type::string()), local("items", Type::list(Type::string()))],
        "{{ partial \"nav/badge\", expected: \"admin\", actual: role }}<ul>{% for item in items %}<li>{{ item }}</li>{% endfor %}</ul>",
    );
    let ir = make_ir(Some("app"), vec![layout], vec![badge], vec![view]);
    let ir_mod = lower_html_ir(&ir).expect("lower_html_ir");
    let mut host = SimHost::new("web", "slot_oracle", 1, FaultProfile::none());
    let out_match = eval_fn_with_host(
        &ir_mod,
        "render_pages_badge",
        vec![IrValue::Str("admin".into()), IrValue::Array(vec![IrValue::Str("x".into())])],
        &EvalConfig::default(),
        &mut host,
    )
    .expect("eval match");
    assert_eq!(out_match, IrValue::Str("<nav>[match]</nav><main><ul><li>x</li></ul></main>".into()));
    let out_miss = eval_fn_with_host(
        &ir_mod,
        "render_pages_badge",
        vec![IrValue::Str("guest".into()), IrValue::Array(vec![IrValue::Str("x".into())])],
        &EvalConfig::default(),
        &mut host,
    )
    .expect("eval miss");
    assert_eq!(out_miss, IrValue::Str("<nav></nav><main><ul><li>x</li></ul></main>".into()));
    let views_rs = emit_views_rs(&ir);
    let extra = r###"
fn main() {
    let mut s_match = Vec::new();
    write_pages_badge_prefix(&mut s_match, "admin");
    assert_eq!(String::from_utf8(s_match).unwrap(), "<nav>[match]</nav><main><ul>");
    let mut s_miss = Vec::new();
    write_pages_badge_prefix(&mut s_miss, "guest");
    assert_eq!(String::from_utf8(s_miss).unwrap(), "<nav></nav><main><ul>");
}
"###;
    compile_and_run_oracle("ifeq_literal_lhs", &views_rs, extra);
}
