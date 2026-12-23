//! Executable-oracle tests for Rails `image_tag` attribute ordering / self-closing
//! and consistent string boolean falsiness (`""` and `"false"`) across emitters & Tier-0 IR.

use r2r_core::types::{ScalarType, Type};
use r2r_html::{
    emit_views_rs, lower_html_ir, parse_template, HtmlIr, HtmlOptions, LayoutChoice, LayoutSpec,
    LocalSpec, PartialSpec, ViewSpec,
};
use r2r_ir::{eval_fn_with_host, EvalConfig, FaultProfile, IrValue, SimHost};
use std::process::Command;

fn local(name: &str, ty: Type) -> LocalSpec {
    LocalSpec { name: name.into(), ty, explicit_type: true, line: 1 }
}

fn make_layout(name: &str, template: &str) -> LayoutSpec {
    let nodes = parse_template("views.rbst", name, template)
        .unwrap_or_else(|e| panic!("parse layout {name} failed: {e}"));
    let referenced_vars = r2r_html::collect_referenced_vars(&nodes);
    LayoutSpec { name: name.into(), template: template.into(), nodes, referenced_vars, line: 1 }
}

fn make_partial(name: &str, locals: Vec<LocalSpec>, template: &str) -> PartialSpec {
    let nodes = parse_template("views.rbst", name, template)
        .unwrap_or_else(|e| panic!("parse partial {name} failed: {e}"));
    PartialSpec { name: name.into(), locals, template: template.into(), nodes, line: 1 }
}

fn make_view(name: &str, layout: LayoutChoice, locals: Vec<LocalSpec>, template: &str) -> ViewSpec {
    let nodes = parse_template("views.rbst", name, template)
        .unwrap_or_else(|e| panic!("parse view {name} failed: {e}"));
    ViewSpec { name: name.into(), layout, locals, template: template.into(), nodes, line: 1 }
}

fn compile_and_run_oracle(tag: &str, views_rs: &str, extra: &str) {
    let harness = format!("{views_rs}\n{extra}\n");
    let tmp = std::env::temp_dir().join(format!("r2r_html_img_bool_{}_{}", tag, std::process::id()));
    let (src, bin) = (tmp.with_extension("rs"), tmp.with_extension("bin"));
    std::fs::write(&src, &harness).expect("write oracle rs");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("run rustc");
    assert!(
        out.status.success(),
        "rustc failed for {tag}:\n{}\nsource:\n{harness}",
        String::from_utf8_lossy(&out.stderr),
    );
    let run = Command::new(&bin).output().expect("run oracle binary");
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&bin);
    assert!(
        run.status.success(),
        "oracle binary failed for {tag}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
}

#[test]
fn image_tag_rails_attr_order_and_string_bool_falsiness_oracle() {
    let shell_layout = make_layout(
        "shell",
        "<main>{{ yield }}</main><aside>{{ yield :badge }}</aside>",
    );
    let flag_box = make_partial(
        "flag_box",
        vec![local("flag", Type::string())],
        "{% if flag %}T{% else %}F{% endif %}|{% if flag.empty? %}E{% else %}N{% endif %}{% if flag %}{% content_for :badge %}ON{% endcontent_for %}{% endif %}",
    );

    let img_view = make_view(
        "img_parity",
        LayoutChoice::None,
        vec![local("alt_text", Type::string())],
        concat!(
            r#"{{ image_tag "menu-dots-horizontal.svg", class: "colorize--black", aria: { hidden: "true" } }}"#,
            r#"<script type="text/template">{{ image_tag "menu-dots-horizontal.svg", class: "colorize--black", aria: { hidden: "true" } }}</script>"#,
            r#"{{ image_tag "icon.svg", alt: alt_text, class: "ic" }}"#,
            r#"{{ image_tag "icon.svg" }}"#,
        ),
    );
    let stream_img_view = make_view(
        "stream_img_parity",
        LayoutChoice::None,
        vec![local("items", Type::list(Type::string()))],
        r#"{% for item in items %}{{ image_tag "icon.svg", alt: item }}{{ image_tag "icon.svg" }}{% endfor %}"#,
    );
    let bool_view = make_view(
        "bool_map",
        LayoutChoice::None,
        vec![local("flag", Type::string())],
        "{% if flag %}T{% else %}F{% endif %}|{% if flag.empty? %}E{% else %}N{% endif %}",
    );
    let stream_bool_view = make_view(
        "stream_bool",
        LayoutChoice::None,
        vec![local("items", Type::list(Type::string()))],
        "{% for flag in items %}[{% if flag %}T{% else %}F{% endif %}|{% if flag.empty? %}E{% else %}N{% endif %}]{% endfor %}",
    );
    let slot_empty = make_view(
        "slot_empty",
        LayoutChoice::Named("shell".into()),
        vec![],
        r#"{% render "flag_box", flag: "" %}"#,
    );
    let slot_false = make_view(
        "slot_false",
        LayoutChoice::Named("shell".into()),
        vec![],
        r#"{% render "flag_box", flag: "false" %}"#,
    );
    let slot_true = make_view(
        "slot_true",
        LayoutChoice::Named("shell".into()),
        vec![],
        r#"{% render "flag_box", flag: "true" %}"#,
    );

    let ir = HtmlIr {
        name: "img_bool".into(),
        version: "0.1.0".into(),
        source: "views.rbst".into(),
        options: HtmlOptions {
            asset_digests: vec![
                ("icon.svg".into(), "/assets/icon-9999aaaa.svg".into()),
                ("menu-dots-horizontal.svg".into(), "/assets/menu-dots-horizontal-12345678.svg".into()),
            ],
            ..HtmlOptions::default()
        },
        layouts: vec![shell_layout],
        partials: vec![flag_box],
        views: vec![
            img_view,
            stream_img_view,
            bool_view,
            stream_bool_view,
            slot_empty,
            slot_false,
            slot_true,
        ],
        tagged_enums: vec![],
        newtypes: vec![],
        resource_budget: None,
        locales: Default::default(),
    };

    let views_rs = emit_views_rs(&ir);
    let extra = r###"
fn main() {
    let expected_menu = "<img class=\"colorize--black\" aria-hidden=\"true\" src=\"/assets/menu-dots-horizontal-12345678.svg\" />";
    let expected_all = format!(
        "{expected_menu}<script type=\"text/template\">{expected_menu}</script><img alt=\"Hi &lt;b&gt;\" class=\"ic\" src=\"/assets/icon-9999aaaa.svg\" /><img src=\"/assets/icon-9999aaaa.svg\" />"
    );
    let mut map = std::collections::BTreeMap::new();
    map.insert("alt_text", "Hi <b>".to_string());
    assert_eq!(render_view("img_parity", None, &map).as_deref(), Some(expected_all.as_str()));
    assert_eq!(render_img_parity("Hi <b>"), expected_all);

    let mut sbuf = Vec::new();
    write_stream_img_parity_item_items(&mut sbuf, "\"v\"");
    assert_eq!(
        String::from_utf8(sbuf).unwrap(),
        "<img alt=\"&quot;v&quot;\" src=\"/assets/icon-9999aaaa.svg\" /><img src=\"/assets/icon-9999aaaa.svg\" />"
    );

    let cases = [
        ("", "F|E"),
        ("false", "F|N"),
        ("true", "T|N"),
        ("1", "T|N"),
        ("hello", "T|N"),
    ];
    for (flag, expected) in cases {
        let mut bm = std::collections::BTreeMap::new();
        bm.insert("flag", flag.to_string());
        assert_eq!(render_view("bool_map", None, &bm).as_deref(), Some(expected), "map failed for {flag:?}");
        assert_eq!(render_bool_map(flag), expected, "typed failed for {flag:?}");
        assert_eq!(render_stream_bool(&[flag.to_string()]), format!("[{expected}]"), "typed loop failed for {flag:?}");

        let mut buf = Vec::new();
        write_stream_bool_item_items(&mut buf, flag);
        assert_eq!(String::from_utf8(buf).unwrap(), format!("[{expected}]"), "stream failed for {flag:?}");
    }

    let empty_map = std::collections::BTreeMap::new();
    assert_eq!(render_view("slot_empty", None, &empty_map).as_deref(), Some("<main>F|E</main><aside></aside>"));
    assert_eq!(render_view("slot_false", None, &empty_map).as_deref(), Some("<main>F|N</main><aside></aside>"));
    assert_eq!(render_view("slot_true", None, &empty_map).as_deref(), Some("<main>T|N</main><aside>ON</aside>"));
}
"###;
    compile_and_run_oracle("parity", &views_rs, extra);
}

#[test]
fn tier0_ir_image_tag_and_string_bool_falsiness() {
    let v_img = make_view(
        "t0_img",
        LayoutChoice::None,
        vec![local("alt_text", Type::string())],
        concat!(
            r#"{{ image_tag "menu-dots-horizontal.svg", class: "colorize--black", aria: { hidden: "true" } }}"#,
            r#"<script type="text/template">{{ image_tag "menu-dots-horizontal.svg", class: "colorize--black", aria: { hidden: "true" } }}</script>"#,
            r#"{{ image_tag "icon.svg", alt: alt_text, class: "ic" }}"#,
            r#"{{ image_tag "icon.svg" }}"#,
        ),
    );
    let v_bool = make_view(
        "t0_bool",
        LayoutChoice::None,
        vec![local("flag", Type::string()), local("strict_bool", Type::Scalar(ScalarType::Bool))],
        "{% if flag %}T{% else %}F{% endif %}|{% if flag.empty? %}E{% else %}N{% endif %}|{% if strict_bool %}B1{% else %}B0{% endif %}",
    );
    let ir = HtmlIr {
        name: "t0_img_bool".into(),
        version: "0.1.0".into(),
        source: "views.rbst".into(),
        options: HtmlOptions::default(),
        layouts: vec![],
        partials: vec![],
        views: vec![v_img, v_bool],
        tagged_enums: vec![],
        newtypes: vec![],
        resource_budget: None,
        locales: Default::default(),
    };
    let module = lower_html_ir(&ir).expect("lower_html_ir validates");
    let mut host = SimHost::new("web", "t0_img_bool", 1, FaultProfile::none());
    host.web.register_asset("menu-dots-horizontal.svg", "/assets/menu-dots-horizontal-12345678.svg");
    host.web.register_asset("icon.svg", "/assets/icon-9999aaaa.svg");
    let cfg = EvalConfig::default();

    let img_val = eval_fn_with_host(
        &module,
        "render_t0_img",
        vec![IrValue::Str("Hi <b>".to_string())],
        &cfg,
        &mut host,
    )
    .expect("eval render_t0_img");
    let expected_menu = "<img class=\"colorize--black\" aria-hidden=\"true\" src=\"/assets/menu-dots-horizontal-12345678.svg\" />";
    assert_eq!(
        img_val,
        IrValue::Str(format!(
            "{expected_menu}<script type=\"text/template\">{expected_menu}</script><img alt=\"Hi &lt;b&gt;\" class=\"ic\" src=\"/assets/icon-9999aaaa.svg\" /><img src=\"/assets/icon-9999aaaa.svg\" />"
        ))
    );

    for (flag, strict_b, expected) in [
        ("", false, "F|E|B0"),
        ("false", false, "F|N|B0"),
        ("true", true, "T|N|B1"),
        ("1", false, "T|N|B0"),
        ("hello", true, "T|N|B1"),
    ] {
        let out = eval_fn_with_host(
            &module,
            "render_t0_bool",
            vec![IrValue::Str(flag.to_string()), IrValue::Bool(strict_b)],
            &cfg,
            &mut host,
        )
        .expect("eval render_t0_bool");
        assert_eq!(out, IrValue::Str(expected.to_string()), "tier0 failed for {flag:?}");
    }
}
