//! CT-4c `E-SECRET-LEAK` template validation tests for `r2r-html`.

use r2r_core::domain::Domain;
use r2r_html::HtmlDomain;

fn assert_secret_leak(label: &str, src: &str) {
    let err = HtmlDomain.check("views.rbst", src).expect_err(label);
    let has_code = err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-SECRET-LEAK"));
    assert!(has_code, "{label}: expected E-SECRET-LEAK diagnostic, got: {err}");
}

#[test]
fn positive_non_secret_template_compiles() {
    let src = r##"
views "ok_views", version: "0.1.0" do
  set :rust, :none
  partial :badge, locals: { label: :string }, template: <<~HTML
    <span>{{ label }}</span>
  HTML
  view :home, layout: false, locals: { title: :string, show: :bool }, template: <<~HTML
    <h1>{{ title }}</h1>
    {% if show %}{% render :badge, label: title %}{% endif %}
  HTML
end
"##;
    HtmlDomain.check("ok.rbst", src).expect("non-secret views must compile");
}

#[test]
fn negative_secret_locals_rejected_across_template_nodes() {
    let cases: &[(&str, &str)] = &[
        (
            "escaped_var",
            r##"views "v", version: "0.1.0" do
  view :show, layout: false, locals: { sec: :secret_string }, template: <<~HTML
    <p>{{ sec }}</p>
  HTML
end"##,
        ),
        (
            "root_path",
            r##"views "v", version: "0.1.0" do
  view :show, layout: false, locals: { sec: :secret_string }, template: <<~HTML
    <p>{{ sec.token }}</p>
  HTML
end"##,
        ),
        (
            "raw_var",
            r##"views "v", version: "0.1.0" do
  view :show, layout: false, locals: { sec: :secret_string }, template: <<~HTML
    <p>{{ sec|raw }}</p>
  HTML
end"##,
        ),
        (
            "html_attr",
            r##"views "v", version: "0.1.0" do
  view :show, layout: false, locals: { sec: :secret_string }, template: <<~HTML
    <div data-token="{{ sec }}">x</div>
  HTML
end"##,
        ),
        (
            "image_tag_attr",
            r##"views "v", version: "0.1.0" do
  view :show, layout: false, locals: { sec: :secret_string }, template: <<~HTML
    {{ image_tag "logo.png", alt: sec }}
  HTML
end"##,
        ),
        (
            "if_cond",
            r##"views "v", version: "0.1.0" do
  view :show, layout: false, locals: { sec: :secret_string }, template: <<~HTML
    {% if sec %}<p>yes</p>{% endif %}
  HTML
end"##,
        ),
        (
            "if_eq_cond",
            r##"views "v", version: "0.1.0" do
  view :show, layout: false, locals: { sec: :secret_bytes }, template: <<~HTML
    {% if sec == "abc" %}<p>yes</p>{% endif %}
  HTML
end"##,
        ),
        (
            "partial_pass_through",
            r##"views "v", version: "0.1.0" do
  partial :card, locals: { val: :string }, template: <<~HTML
    <span>{{ val }}</span>
  HTML
  view :show, layout: false, locals: { sec: :secret_string }, template: <<~HTML
    {% render :card, val: sec %}
  HTML
end"##,
        ),
        (
            "partial_own_secret",
            r##"views "v", version: "0.1.0" do
  partial :card, locals: { sec: :secret_string }, template: <<~HTML
    <span>{{ sec }}</span>
  HTML
end"##,
        ),
        (
            "layout_refs_view_secret",
            r##"views "v", version: "0.1.0" do
  layout :app, template: <<~HTML
    <body data-k="{{ sec }}">{{ yield }}</body>
  HTML
  view :show, layout: :app, locals: { sec: :secret_bytes }, template: <<~HTML
    <p>hi</p>
  HTML
end"##,
        ),
    ];
    for (label, src) in cases {
        assert_secret_leak(label, src);
    }
}

#[test]
fn indexed_secret_and_layout_secret_settings_without_view_secret_locals_are_rejected() {
    use r2r_core::types::Type;
    use r2r_html::ir::{HtmlIr, HtmlOptions, LayoutChoice, LayoutSpec, LocalSpec, TemplateNode, ViewSpec};
    use r2r_html::secret_check::check_secrets;
    use r2r_html::LocaleCatalog;

    let indexed_ir = HtmlIr {
        name: "idx_leak".into(),
        version: "0.1.0".into(),
        source: "views.rbst".into(),
        options: HtmlOptions::default(),
        layouts: vec![],
        partials: vec![],
        views: vec![ViewSpec {
            name: "show".into(),
            layout: LayoutChoice::None,
            locals: vec![LocalSpec { name: "sec".into(), ty: Type::secret_string(), explicit_type: true, line: 2 }],
            template: String::new(),
            nodes: vec![TemplateNode::EscapedVar { name: "sec[0]".into(), line: 3 }],
            line: 2,
        }],
        tagged_enums: vec![],
        newtypes: vec![],
        resource_budget: None,
        locales: LocaleCatalog::default(),
    };
    let err = check_secrets("views.rbst", &indexed_ir).expect_err("sec[0] must trigger E-SECRET-LEAK");
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-SECRET-LEAK")), "got: {err}");

    let mut opts = HtmlOptions::default();
    opts.secret_settings.insert("api_key".into(), ("API_KEY".into(), None));
    let layout_ir = HtmlIr {
        name: "layout_leak".into(),
        version: "0.1.0".into(),
        source: "views.rbst".into(),
        options: opts,
        layouts: vec![LayoutSpec {
            name: "app".into(),
            template: String::new(),
            nodes: vec![TemplateNode::EscapedVar { name: "api_key".into(), line: 4 }],
            referenced_vars: ["api_key".into()].into_iter().collect(),
            line: 3,
        }],
        partials: vec![],
        views: vec![ViewSpec {
            name: "home".into(),
            layout: LayoutChoice::Named("app".into()),
            locals: vec![LocalSpec { name: "title".into(), ty: Type::string(), explicit_type: true, line: 5 }],
            template: String::new(),
            nodes: vec![TemplateNode::EscapedVar { name: "title".into(), line: 6 }],
            line: 5,
        }],
        tagged_enums: vec![],
        newtypes: vec![],
        resource_budget: None,
        locales: LocaleCatalog::default(),
    };
    let lerr = check_secrets("views.rbst", &layout_ir).expect_err("layout secret setting leak without view secret locals must fail");
    assert!(lerr.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-SECRET-LEAK")), "got: {lerr}");
}
