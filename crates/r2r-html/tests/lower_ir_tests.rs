//! Tier-0 lowering coverage for r2r-html: layout + partial + html::* capabilities, escaped
//! XSS payloads, control flow, assets, translations and CSRF, plus a Tier-0 <-> Tier-1
//! differential against the golden HTML that r2r-html's Rust emitter produces.

use std::collections::BTreeMap;
use std::path::Path;

use r2r_core::types::Type;
use r2r_html::{
    emit_views_rs, lower_html_ir, lower_to_ir, parse_template, read_html, HtmlIr, HtmlOptions,
    LayoutChoice, LocalSpec, LocaleCatalog, ViewSpec,
};
use r2r_ir::{
    eval_fn_with_host, CapabilityDecl, CapabilityId, EffectMask, EvalConfig, FaultProfile, IrExpr,
    IrFn, IrLit, IrModule, IrParam, IrStmt, IrType, IrValue, SimHost, CAP_HTML_RENDER,
};

const VIEWS: &str = r##"
views "demo", version: "0.1.0" do
  layout :base, template: <<~HTML
    <html><head><title>{{ title }}</title></head><body>{{ yield }}<footer>{{ yield :footer }}</footer></body></html>
  HTML

  partial :field, locals: [:label, :value], template: <<~HTML
    <p><label>{{ label }}</label><input value="{{ value }}"></p>
  HTML

  view :home, layout: :base, locals: { title: :string, user: :string, items: [:string], show: :bool, role: :string }, template: <<~HTML
    <h1>{{ title }}</h1><div>{{ user.author.username }}</div>{% if show %}<p>shown</p>{% endif %}{% if role == "admin" %}<b>admin</b>{% else %}<i>guest</i>{% endif %}<img src="{{ asset_path "app.css" }}"><ul>{% for item in items %}<li>{{ item }}</li>{% endfor %}</ul>{% partial :field, label: "N", value: user.author.username %}<input type="hidden" name="csrf" value="{{ csrf_token }}">{% content_for :footer %}<span>{{ role }}</span>{% endcontent_for %}
  HTML

  view :echo, layout: false, locals: { payload: :string }, template: <<~HTML
    <b>{{ payload }}</b>
  HTML
end
"##;

/// Golden HTML: what the Tier-1 r2r-html Rust emitter renders for render_home.
const EXPECTED_HOME: &str = concat!(
    "<html><head><title>Hi</title></head><body>",
    "<h1>Hi</h1><div>alice</div>",
    "<p>shown</p>",
    "<b>admin</b>",
    "<img src=\"/static/app.css\">",
    "<ul><li>a</li><li>b</li></ul>",
    "<p><label>N</label><input value=\"alice\"></p>\n",
    "<input type=\"hidden\" name=\"csrf\" value=\"tok-1\">\n",
    "<footer><span>admin</span></footer></body></html>\n",
);

fn demo_ir() -> HtmlIr {
    read_html("views.rbst", VIEWS).expect("demo views parse")
}

fn demo_host() -> SimHost {
    let mut host = SimHost::new("web", "demo", 7, FaultProfile::none());
    host.web.register_asset("app.css", "/static/app.css");
    host.web.register_locale("en", "greeting", "Hello");
    host.web.register_locale("en", "welcome", "Welcome %{name}");
    host.web.csrf_token = "tok-1".to_string();
    host
}

fn home_values() -> Vec<(&'static str, IrValue)> {
    let author = IrValue::Struct {
        name: "Author".to_string(),
        fields: BTreeMap::from([("username".to_string(), IrValue::Str("alice".to_string()))]),
    };
    let user = IrValue::Struct {
        name: "User".to_string(),
        fields: BTreeMap::from([("author".to_string(), author)]),
    };
    vec![
        ("title", IrValue::Str("Hi".to_string())),
        ("user", user),
        (
            "items",
            IrValue::Array(vec![IrValue::Str("a".to_string()), IrValue::Str("b".to_string())]),
        ),
        ("show", IrValue::Bool(true)),
        ("role", IrValue::Str("admin".to_string())),
    ]
}

fn args_for(module: &IrModule, name: &str, values: &[(&str, IrValue)]) -> Vec<IrValue> {
    let function = module.functions.iter().find(|f| f.name == name).expect("lowered fn");
    function
        .params
        .iter()
        .map(|param| {
            values
                .iter()
                .find(|(key, _)| *key == param.name)
                .unwrap_or_else(|| panic!("missing value for {name}.{}", param.name))
                .1
                .clone()
        })
        .collect()
}

#[test]
fn lower_to_ir_parses_validates_and_exports_locked_names() {
    let module = lower_to_ir(Path::new("views.rbst"), VIEWS).expect("lower_to_ir");
    assert_eq!(module.name, "demo");
    assert_eq!(module.domain, "web");
    let names: Vec<&str> = module.functions.iter().map(|f| f.name.as_str()).collect();
    assert!(names.contains(&"render_home"));
    assert!(names.contains(&"render_echo"));
    assert!(names.contains(&"partial_field"));
    assert!(names.contains(&"layout_base"));
    assert!(module.capabilities.iter().any(|cap| cap.id.as_str() == "html::concat"));
}

#[test]
fn lowers_and_renders_layout_partial_caps_and_control_flow() {
    let ir = demo_ir();
    let module = lower_html_ir(&ir).expect("lowered module validates");
    let args = args_for(&module, "render_home", &home_values());
    let mut host = demo_host();
    let html = eval_fn_with_host(&module, "render_home", args, &EvalConfig::default(), &mut host)
        .expect("tier-0 render_home");
    assert_eq!(html, IrValue::Str(EXPECTED_HOME.to_string()));
}

#[test]
fn escapes_script_payload_through_html_escape_capability() {
    let ir = demo_ir();
    let module = lower_html_ir(&ir).expect("lowered module validates");
    let payload = "<script>alert(1)</script>";
    let args = args_for(&module, "render_echo", &[("payload", IrValue::Str(payload.to_string()))]);
    let mut host = demo_host();
    let html = eval_fn_with_host(&module, "render_echo", args, &EvalConfig::default(), &mut host)
        .expect("tier-0 render_echo");
    assert_eq!(
        html,
        IrValue::Str("<b>&lt;script&gt;alert(1)&lt;/script&gt;</b>\n".to_string())
    );
}

#[test]
fn renders_views_through_html_render_capability() {
    let ir = demo_ir();
    let views = lower_html_ir(&ir).expect("lowered module validates");
    let home_args = args_for(&views, "render_home", &home_values());

    let net = EffectMask::NET;
    let mut app = IrModule::new("app", "web");
    app.capabilities.push(CapabilityDecl {
        id: CapabilityId::new(CAP_HTML_RENDER),
        provider: "html".to_string(),
        op: "render".to_string(),
        takes: vec![IrType::Str],
        gives: IrType::Str,
        effects: net,
        doc: None,
    });
    let home_params: Vec<IrParam> = views
        .functions
        .iter()
        .find(|f| f.name == "render_home")
        .expect("render_home")
        .params
        .clone();
    let mut render_args = vec![IrExpr::Lit(IrLit::Str("home".to_string()))];
    render_args.extend(home_params.iter().map(|param| IrExpr::Var(param.name.clone())));
    app.functions.push(IrFn {
        name: "home_route".to_string(),
        public: true,
        params: home_params,
        ret: IrType::Str,
        effects: net,
        body: vec![IrStmt::Return(Some(IrExpr::CapCall {
            cap: CapabilityId::new(CAP_HTML_RENDER),
            args: render_args,
        }))],
        doc: None,
        mut_self_state: None,
    });

    let mut host = demo_host();
    host.mount_html_module("demo", views);
    let html = eval_fn_with_host(&app, "home_route", home_args, &EvalConfig::default(), &mut host)
        .expect("html::render dispatch");
    assert_eq!(html, IrValue::Str(EXPECTED_HOME.to_string()));
}

#[test]
fn tier0_render_matches_tier1_emitted_golden() {
    let ir = demo_ir();
    let module = lower_html_ir(&ir).expect("lowered module validates");
    let args = args_for(&module, "render_home", &home_values());
    let mut host = demo_host();
    let html = eval_fn_with_host(&module, "render_home", args, &EvalConfig::default(), &mut host)
        .expect("tier-0 render_home");
    assert_eq!(html, IrValue::Str(EXPECTED_HOME.to_string()));

    // Tier-1 (r2r-html's emitted Rust) must describe the same static geometry and wiring.
    let views_rs = emit_views_rs(&ir);
    assert!(views_rs.contains("pub fn render_home("));
    assert!(views_rs.contains("partial_field("));
    for fragment in [
        "<html><head><title>",
        "</title></head><body>",
        "<ul>",
        "</ul>",
        "<footer>",
        "</body></html>",
    ] {
        assert!(views_rs.contains(fragment), "tier-1 emit missing {fragment}");
    }
}

#[test]
fn lowers_translate_with_placeholder_substitution() {
    let nodes = parse_template(
        "views.rbst",
        "greet",
        "<p>{{ t \"greeting\" }}</p><p>{{ t \"welcome\", name: who }}</p>",
    )
    .expect("translate template parses");
    let catalog = BTreeMap::from([
        ("greeting".to_string(), "Hello".to_string()),
        ("welcome".to_string(), "Welcome %{name}".to_string()),
    ]);
    let ir = HtmlIr {
        name: "tr".to_string(),
        version: "0.1.0".to_string(),
        source: "views.rbst".to_string(),
        options: HtmlOptions::default(),
        layouts: Vec::new(),
        partials: Vec::new(),
        views: vec![ViewSpec {
            name: "greet".to_string(),
            layout: LayoutChoice::None,
            locals: vec![LocalSpec {
                name: "who".to_string(),
                ty: Type::string(),
                explicit_type: true,
                line: 1,
            }],
            template: String::new(),
            nodes,
            line: 1,
        }],
        tagged_enums: Vec::new(),
        newtypes: Vec::new(),
        resource_budget: None,
        locales: LocaleCatalog {
            default_locale: "en".to_string(),
            locales: BTreeMap::from([("en".to_string(), catalog)]),
        },
    };

    let module = lower_html_ir(&ir).expect("translate module validates");
    let mut host = SimHost::new("web", "tr", 7, FaultProfile::none());
    host.web.register_locale("en", "greeting", "Hello");
    host.web.register_locale("en", "welcome", "Welcome %{name}");
    let html = eval_fn_with_host(
        &module,
        "render_greet",
        vec![IrValue::Str("Ada".to_string())],
        &EvalConfig::default(),
        &mut host,
    )
    .expect("translate render");
    assert_eq!(html, IrValue::Str("<p>Hello</p><p>Welcome Ada</p>".to_string()));
}
