use r2r_core::domain::Domain;
use r2r_core::invariants::{CompilePolicy, InvariantSuite};
use r2r_core::profile::Profiler;
use r2r_html::{
    collect_referenced_vars, emit_views_rs, load_views_from_dir, parse_template, read_html,
    sanitize_ident, verify_render_locals, HtmlDomain, HtmlIr, HtmlOptions, TemplateNode,
};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

const FULL_VIEWS_DSL: &str = r##"
views "demo_views", version: "0.1.0" do
  set :views, "app/views"
  set :layout, :layout
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict

  budget max_binary_kb: 2048, max_rss_mb: 16, max_p99_ms: 5

  enum :AlertLevel do
    variant :Info
    variant :Warn, :string
  end

  newtype :TitleText, :string, non_empty: true, max_length: 120

  layout :layout, template: <<~HTML
    <!doctype html>
    <html>
    <head><title>{{ title }}</title></head>
    <body><main>{{ yield }}</main></body>
    </html>
  HTML

  partial :form_field, locals: [:field, :value, :error], template: <<~HTML
    <p><input name="{{ field }}" value="{{ value }}"><span>{{ error }}</span></p>
  HTML

  view :signup, layout: :layout, locals: [:title, :name, :email, :error], template: <<~HTML
    <h1>Sign up</h1>
    {% render :form_field, field: "name", value: name, error: error %}
    {% render :form_field, field: "email", value: email, error: "" %}
  HTML

  view :greeting, layout: false, locals: { show: :bool, body: :string }, template: <<~HTML
    {% if show %}<p>{{ body|sanitize }}</p>{% else %}<p>Hidden</p>{% endif %}
  HTML

  view :receipt, layout: false, locals: [:raw_html], template: <<~HTML
    <section>{{ raw_html|raw }}</section>
  HTML

  view :list, layout: false, locals: { items: [:string] }, template: <<~HTML
    <ul>{% for item in items %}<li>{{ item }}</li>{% endfor %}</ul>
  HTML
end
"##;

#[test]
fn parses_interpolation_control_flow_layout_and_partials() {
    let ir = read_html("views.rbst", FULL_VIEWS_DSL).expect("valid views DSL should parse");
    assert_eq!(ir.name, "demo_views");
    assert_eq!(ir.layouts.len(), 1);
    assert_eq!(ir.partials.len(), 1);
    assert_eq!(ir.views.len(), 4);
    assert_eq!(ir.tagged_enums.len(), 1);
    assert_eq!(ir.newtypes.len(), 1);
    assert!(ir.resource_budget.is_some());

    let nodes = parse_template(
        "inline.html",
        "mix",
        "{{ a }}{{ b|raw }}{{ c|sanitize }}{% if d %}{% for x in xs %}{{ x }}{% endfor %}{% else %}no{% endif %}",
    )
    .unwrap();
    assert!(matches!(nodes[0], TemplateNode::EscapedVar { ref name, .. } if name == "a"));
    assert!(matches!(nodes[1], TemplateNode::RawVar { ref name, .. } if name == "b"));
    assert!(matches!(nodes[2], TemplateNode::SanitizedVar { ref name, .. } if name == "c"));
    let refs = collect_referenced_vars(&nodes);
    assert_eq!(
        refs,
        ["a", "b", "c", "d", "xs"].into_iter().map(String::from).collect::<BTreeSet<_>>()
    );
}

#[test]
fn emits_escape_sanitize_partials_layouts_and_passes_universal_invariants() {
    let domain = HtmlDomain;
    assert_eq!(domain.root_keyword(), "views");
    assert_eq!(domain.domain(), "web");
    assert_eq!(domain.name(), "r2r-html");

    let mut profiler = Profiler::new("views.rbst", FULL_VIEWS_DSL.len());
    let (table, files) = domain
        .compile_emit("views.rbst", FULL_VIEWS_DSL, &mut profiler)
        .expect("compile_emit should succeed");
    let report = profiler.finish(domain.name(), files.len(), 0);
    assert_eq!(report.compiler, "r2r-html");

    assert_eq!(table.compiler, "r2r-html");
    assert_eq!(table.domain, "web");
    assert_eq!(table.root_keyword, "views");
    assert!(!table.schema_fp.is_empty());
    assert!(table.pure_dsl);
    assert!(table.fips_strict);
    assert!(table.pqc_strict);

    let views_rs = files.get("src/views.rs").expect("src/views.rs emitted");
    assert!(views_rs.contains("pub fn escape_html("));
    assert!(views_rs.contains("pub fn sanitize_html("));
    assert!(views_rs.contains("pub fn partial_form_field("));
    assert!(views_rs.contains("pub fn render_signup("));
    assert!(views_rs.contains("pub fn render_greeting(show: bool, body: &str) -> String"));
    assert!(views_rs.contains("pub fn render_receipt(raw_html: &str) -> String"));
    assert!(views_rs.contains("pub fn render_list(items: &[String]) -> String"));
    assert!(views_rs.contains("partial_form_field_into(\"name\", name, error, &mut out)"));
    assert!(views_rs.contains("for item in items"));
    assert!(views_rs.contains("pub enum AlertLevel"));
    assert!(views_rs.contains("pub struct TitleText"));

    let ir = read_html("views.rbst", FULL_VIEWS_DSL).unwrap();
    assert_eq!(emit_views_rs(&ir), *views_rs);

    let suite = InvariantSuite::default_universal();
    suite
        .run(&table, &files, &CompilePolicy::default())
        .expect("universal invariants must pass");
}

#[test]
fn refuses_missing_local() {
    let src = r##"
views "bad", version: "0.1.0" do
  layout :base, template: "<title>{{ title }}</title>{{ yield }}"
  view :home, layout: :base, locals: [:name], template: "<h1>{{ name }}</h1>"
end
"##;
    let err = read_html("bad.rbst", src).unwrap_err();
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-MISSING-LOCAL")));
    assert!(err.to_string().contains("title"));

    let req: BTreeSet<String> = ["title", "name"].into_iter().map(String::from).collect();
    let prov: BTreeSet<String> = ["name"].into_iter().map(String::from).collect();
    let msg = verify_render_locals("home", &req, &prov).unwrap_err();
    assert!(msg.contains("E-HTML-MISSING-LOCAL") && msg.contains("title"));
}

#[test]
fn refuses_unused_local() {
    let src = r##"
views "bad", version: "0.1.0" do
  view :home, layout: false, locals: [:name, :extra], template: "<h1>{{ name }}</h1>"
end
"##;
    let err = read_html("bad.rbst", src).unwrap_err();
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-UNUSED-LOCAL")));
    assert!(err.to_string().contains("extra"));

    let req: BTreeSet<String> = ["name"].into_iter().map(String::from).collect();
    let prov: BTreeSet<String> = ["name", "extra"].into_iter().map(String::from).collect();
    let msg = verify_render_locals("home", &req, &prov).unwrap_err();
    assert!(msg.contains("E-HTML-UNUSED-LOCAL") && msg.contains("extra"));
}

#[test]
fn refuses_layout_without_yield_and_view_with_yield() {
    let missing_yield = r##"
views "bad", version: "0.1.0" do
  layout :base, template: "<html><body>No yield</body></html>"
end
"##;
    let err = read_html("bad.rbst", missing_yield).unwrap_err();
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-MISSING-YIELD")));

    let yield_in_view = r##"
views "bad", version: "0.1.0" do
  view :home, layout: false, template: "<div>{{ yield }}</div>"
end
"##;
    let err = read_html("bad.rbst", yield_in_view).unwrap_err();
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-YIELD-FORBIDDEN")));
}

#[test]
fn refuses_unclosed_tags_unmatched_closers_and_unknown_filters() {
    let e1 = parse_template("t.html", "a", "<p>{{ name</p>").unwrap_err();
    assert!(e1.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")));

    let e2 = parse_template("t.html", "b", "{% if ok %}<p>hi</p>").unwrap_err();
    assert!(e2.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")));

    let e3 = parse_template("t.html", "c", "{% endif %}").unwrap_err();
    assert!(e3.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")));

    let e4 = parse_template("t.html", "d", "{% endfor %}").unwrap_err();
    assert!(e4.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")));

    let e5 = parse_template("t.html", "e", "{{ title|upcase }}").unwrap_err();
    assert!(e5.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-FILTER")));
}

#[test]
fn refuses_unknown_partial_and_bad_partial_args() {
    let src = r##"
views "bad", version: "0.1.0" do
  view :home, layout: false, locals: [:name], template: "{% render :missing, value: name %}"
end
"##;
    let err = read_html("bad.rbst", src).unwrap_err();
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-UNKNOWN-PARTIAL")));
}

#[test]
fn parses_and_emits_slots_asset_path_if_eq_and_partial_expr() {
    let nodes = parse_template(
        "page.html",
        "pages/start",
        concat!(
            r#"{% content_for :title %}Start — {{ site }}{% endcontent_for %}"#,
            r#"<link href="{{ asset_path "site.css" }}">"#,
            r#"{{ partial :plate_x }}"#,
            r#"{% if nav_active == "start" %}ACTIVE{% endif %}"#,
            r#"{% if nav_active != "home" %}NOT_HOME{% else %}HOME{% endif %}"#,
        ),
    )
    .expect("new template constructs should parse");

    assert!(matches!(nodes[0], TemplateNode::ContentFor { ref slot, .. } if slot == "title"));
    assert!(nodes.iter().any(|n| matches!(n, TemplateNode::AssetPath { ref logical, .. } if logical == "site.css")));
    assert!(nodes.iter().any(|n| matches!(n, TemplateNode::PartialCall { ref name, .. } if name == "plate_x")));
    assert!(nodes.iter().any(|n| matches!(n, TemplateNode::IfEq { ref var, ref literal, negated: false, .. } if var == "nav_active" && literal == "start")));
    assert!(nodes.iter().any(|n| matches!(n, TemplateNode::IfEq { ref var, ref literal, negated: true, ref else_branch, .. } if var == "nav_active" && literal == "home" && !else_branch.is_empty())));

    let refs = collect_referenced_vars(&nodes);
    assert_eq!(
        refs,
        ["nav_active", "site"].into_iter().map(String::from).collect::<BTreeSet<_>>()
    );

    let layout_nodes = parse_template(
        "layouts/application.html",
        "layouts/application",
        "<title>{{ yield :title }}</title>{{ yield }}",
    )
    .unwrap();
    assert!(matches!(layout_nodes[1], TemplateNode::YieldSlot { ref slot, .. } if slot == "title"));

    let mut ir = HtmlIr {
        name: "site_test".to_string(),
        version: "0.1.0".to_string(),
        source: "inline".to_string(),
        options: HtmlOptions {
            default_layout: Some("application".to_string()),
            asset_digests: vec![("z.js".to_string(), "/assets/z-999.js".to_string()), ("site.css".to_string(), "/assets/site-abc123.css".to_string())],
            ..HtmlOptions::default()
        },
        layouts: vec![r2r_html::LayoutSpec {
            name: "layouts/application".to_string(),
            template: String::new(),
            nodes: layout_nodes,
            referenced_vars: BTreeSet::new(),
            line: 1,
        }],
        partials: vec![r2r_html::PartialSpec {
            name: "plate_x".to_string(),
            locals: vec![],
            template: "<span>X</span>".to_string(),
            nodes: vec![TemplateNode::Literal("<span>X</span>".to_string())],
            line: 1,
        }],
        views: vec![r2r_html::ViewSpec {
            name: "pages/start".to_string(),
            layout: r2r_html::LayoutChoice::Inherit,
            locals: vec![
                r2r_html::LocalSpec {
                    name: "nav_active".to_string(),
                    ty: r2r_core::types::Type::string(),
                    explicit_type: false,
                    line: 1,
                },
                r2r_html::LocalSpec {
                    name: "site".to_string(),
                    ty: r2r_core::types::Type::string(),
                    explicit_type: false,
                    line: 1,
                },
            ],
            template: String::new(),
            nodes,
            line: 1,
        }],
        tagged_enums: vec![],
        newtypes: vec![],
        resource_budget: None,
        locales: Default::default(),
    };

    assert!(ir.find_layout("application").is_some());
    assert!(ir.find_layout("layouts/application").is_some());
    assert_eq!(sanitize_ident("pages/zh/home"), "pages_zh_home");
    assert_eq!(sanitize_ident("layouts/application"), "layouts_application");
    assert_eq!(sanitize_ident("show"), "show");
    assert_eq!(sanitize_ident("404"), "v_404");

    let rs = emit_views_rs(&ir);
    assert!(rs.contains("#![allow(dead_code)]"));
    assert!(rs.contains("pub const ASSET_DIGESTS"));
    assert!(rs.contains("/assets/site-abc123.css"));
    assert!(rs.contains("pub fn asset_path(logical: &str) -> String"));
    assert!(rs.contains("pub fn asset_path_cow(logical: &str) -> std::borrow::Cow<'static, str>"));
    assert!(rs.contains("asset_path_cow(\"site.css\")"));
    assert!(rs.find("(\"site.css\"").unwrap() < rs.find("(\"z.js\"").unwrap());
    let bin_dir = std::env::temp_dir().join(format!("r2r_html_cow_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&bin_dir);
    let bin_src = bin_dir.join("main.rs");
    let bin_exe = bin_dir.join("main.bin");
    let prog = format!("{rs}\nfn main() {{ assert!(matches!(asset_path_cow(\"site.css\"), std::borrow::Cow::Borrowed(\"/assets/site-abc123.css\"))); assert!(matches!(asset_path_cow(\"z.js\"), std::borrow::Cow::Borrowed(\"/assets/z-999.js\"))); assert!(matches!(asset_path_cow(\"missing.png\"), std::borrow::Cow::Owned(ref s) if s == \"/assets/missing.png\")); assert_eq!(asset_path(\"site.css\"), \"/assets/site-abc123.css\"); assert_eq!(asset_path(\"missing.png\"), \"/assets/missing.png\"); assert!(render_view_pages_start(None, &std::collections::BTreeMap::from([(\"nav_active\", \"start\".into()), (\"site\", \"S\".into())])).contains(\"/assets/site-abc123.css\")); }}");
    std::fs::write(&bin_src, prog).unwrap();
    let st = Command::new("rustc").args(["--edition", "2021", "-D", "warnings"]).arg(&bin_src).arg("-o").arg(&bin_exe).status().unwrap();
    assert!(st.success());
    assert!(Command::new(&bin_exe).status().unwrap().success());
    let _ = std::fs::remove_dir_all(&bin_dir);
    assert!(rs.contains("pub fn render_layout_layouts_application("));
    assert!(rs.contains("pub fn render_partial_map_plate_x("));
    assert!(rs.contains("pub fn render_view_pages_start("));
    assert!(rs.contains("pub fn render_view("));

    // Also ensure layout lookup works in reverse when stored without "layouts/" prefix.
    ir.layouts[0].name = "application".to_string();
    assert!(ir.find_layout("layouts/application").is_some());
}

#[test]
fn refuses_invalid_content_for_asset_path_and_if_comparisons() {
    let e1 = parse_template("t.html", "a", "{% content_for :title %}Hello").unwrap_err();
    assert!(e1.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")));

    let e2 = parse_template("t.html", "b", "{% endcontent_for %}").unwrap_err();
    assert!(e2.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")));

    let e3 = parse_template("t.html", "c", r#"{{ asset_path "../secret" }}"#).unwrap_err();
    assert!(e3.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")));

    let e4 = parse_template("t.html", "d", r#"{{ asset_path "" }}"#).unwrap_err();
    assert!(e4.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")));

    let e5 = parse_template("t.html", "e", "{% if nav == 123 ?? %}x{% endif %}").unwrap_err();
    assert!(e5.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")));

    let e6 = parse_template("t.html", "f", r#"{% if a == "x" && b == "y" %}x{% endif %}"#).unwrap_err();
    assert!(e6.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")));
}

#[test]
fn load_views_from_dir_classifies_files_respects_precedence_and_emits_warning_free_rust() {
    let root = std::env::temp_dir().join(format!("r2r_html_disk_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("layouts")).unwrap();
    std::fs::create_dir_all(root.join("partials")).unwrap();
    std::fs::create_dir_all(root.join("pages/zh")).unwrap();
    std::fs::create_dir_all(root.join("shared")).unwrap();

    std::fs::write(
        root.join("layouts/application.html"),
        r#"<!doctype html><title>{{ yield :title }}</title><link href="{{ asset_path "site.css" }}"><nav>{% if nav_active == "home" %}H{% else %}O{% endif %}</nav>{{ partial :plate_drawer }}{{ yield }}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("layouts/zh.html"),
        r#"<html lang="zh"><title>{{ yield :title }}</title>{{ yield }}</html>"#,
    )
    .unwrap();
    std::fs::write(
        root.join("plate_drawer.html"),
        "{% raw %}<aside>{{ not_a_tag }}</aside>{% endraw %}",
    )
    .unwrap();
    std::fs::write(root.join("partials/badge.html"), "<span>{{ label }}</span>").unwrap();
    std::fs::write(root.join("shared/_card.html"), "<div>{{ body }}</div>").unwrap();
    std::fs::write(
        root.join("pages/home.html"),
        r#"{% content_for :title %}Home{% endcontent_for %}<h1>{{ heading }}</h1>{% render :badge, label: "new" %}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("pages/zh/home.html"),
        "{% content_for :title %}主页{% endcontent_for %}<p>{{ intro }}</p>",
    )
    .unwrap();

    let mut ir = HtmlIr {
        name: "disk_unit".to_string(),
        version: "0.1.0".to_string(),
        source: "disk".to_string(),
        options: HtmlOptions {
            views_dir: Some(root.to_string_lossy().into_owned()),
            default_layout: Some("application".to_string()),
            asset_digests: vec![("site.css".to_string(), "/assets/site-deadbeef.css".to_string())],
            ..HtmlOptions::default()
        },
        layouts: vec![],
        partials: vec![],
        views: vec![r2r_html::ViewSpec {
            name: "pages/home".to_string(),
            layout: r2r_html::LayoutChoice::Inherit,
            locals: vec![],
            template: "<p>INLINE</p>".to_string(),
            nodes: vec![TemplateNode::Literal("<p>INLINE</p>".to_string())],
            line: 1,
        }],
        tagged_enums: vec![],
        newtypes: vec![],
        resource_budget: None,
        locales: Default::default(),
    };

    load_views_from_dir(&root, &mut ir).expect("disk views should load");
    assert_eq!(ir.layouts.len(), 2);
    assert!(ir.find_layout("application").is_some());
    assert!(ir.find_layout("layouts/zh").is_some());
    assert!(ir.find_partial("plate_drawer").is_some());
    assert!(ir.find_partial("plate_drawer").unwrap().locals.is_empty());
    assert!(ir.find_partial("badge").is_some());
    assert!(ir.find_partial("shared/card").is_some());
    // Inline view takes precedence over disk file with the same name.
    assert_eq!(ir.find_view("pages/home").unwrap().template, "<p>INLINE</p>");
    assert!(ir.find_view("pages/zh/home").is_some());

    let views_rs = emit_views_rs(&ir);
    let src_file = root.join("views.rs");
    let out_file = root.join("libviews.rlib");
    std::fs::write(&src_file, &views_rs).unwrap();
    let output = Command::new("rustc")
        .args(["--crate-type", "lib", "--edition", "2021", "-D", "warnings"])
        .arg(&src_file)
        .arg("-o")
        .arg(&out_file)
        .output()
        .expect("rustc must run");
    assert!(
        output.status.success(),
        "emitted views.rs failed rustc -D warnings:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Symlink escaping views_dir must be refused.
    #[cfg(unix)]
    {
        let outside = std::env::temp_dir().join(format!("r2r_html_outside_{}.html", std::process::id()));
        std::fs::write(&outside, "<p>secret</p>").unwrap();
        let link = root.join("escape.html");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let mut ir2 = HtmlIr {
            name: "esc".to_string(),
            version: "0.1.0".to_string(),
            source: "disk".to_string(),
            options: HtmlOptions::default(),
            layouts: vec![],
            partials: vec![],
            views: vec![],
            tagged_enums: vec![],
            newtypes: vec![],
            resource_budget: None,
            locales: Default::default(),
        };
        let err = load_views_from_dir(&root, &mut ir2).unwrap_err();
        assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-VIEWS-DIR")));
        let _ = std::fs::remove_file(&outside);
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn loads_views_from_real_r2rkernel_org_dir_and_emits_compilable_views_rs() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        manifest_dir.join("../../../r2rkernel_org/app/views"),
        manifest_dir.join("../../r2rkernel_org/app/views"),
    ];
    let Some(views_dir) = candidates.into_iter().find(|p| p.is_dir()) else {
        return;
    };

    let mut ir = HtmlIr {
        name: "r2rkernel_org".to_string(),
        version: "0.1.0".to_string(),
        source: "disk".to_string(),
        options: HtmlOptions {
            views_dir: Some("app/views".to_string()),
            default_layout: Some("layouts/application".to_string()),
            ..HtmlOptions::default()
        },
        layouts: vec![],
        partials: vec![],
        views: vec![],
        tagged_enums: vec![],
        newtypes: vec![],
        resource_budget: None,
        locales: Default::default(),
    };

    load_views_from_dir(&views_dir, &mut ir).expect("r2rkernel_org views should load cleanly");

    assert!(ir.find_layout("layouts/application").is_some());
    assert!(ir.find_layout("application").is_some());

    let plate_partials: Vec<_> = ir
        .partials
        .iter()
        .filter(|p| p.name.starts_with("plate_"))
        .collect();
    assert!(ir.partials.len() >= 10, "expected >=10 partials, got {}", ir.partials.len());
    assert!(plate_partials.len() >= 10, "expected >=10 plate_* partials, got {}", plate_partials.len());
    assert!(plate_partials.iter().all(|p| p.locals.is_empty()));
    assert!(ir.partials.iter().any(|p| p.name == "plate_shader_acid_fbm"));
    assert!(ir.partials.iter().any(|p| p.name == "plate_greebles"));

    for view in [
        "pages/home",
        "pages/start",
        "pages/kernel",
        "pages/source",
        "pages/apps",
        "pages/not_found",
    ] {
        assert!(ir.find_view(view).is_some(), "expected view `{view}`");
    }
    assert!(ir.views.len() >= 8, "expected >=8 views, got {}", ir.views.len());

    let views_rs = emit_views_rs(&ir);
    for needle in [
        "pub fn render_view_pages_home(",
        "pub fn render_view_pages_start(",
        "pub fn render_view_pages_kernel(",
        "pub fn render_view_pages_source(",
        "pub fn render_view_pages_apps(",
        "pub fn render_view_pages_not_found(",
        "pub fn render_layout_layouts_application(",
        "pub fn render_partial_map_plate_source_drawer(",
        "pub fn asset_path(",
        "pub fn render_view(",
    ] {
        assert!(views_rs.contains(needle), "expected emitted views.rs to contain `{needle}`");
    }

    // Verify emitted views.rs compiles cleanly with zero warnings under rustc -D warnings.
    let tmp_dir = std::env::temp_dir().join(format!("r2r_html_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let src_file = tmp_dir.join("views.rs");
    let out_file = tmp_dir.join("libviews.rlib");
    std::fs::write(&src_file, &views_rs).expect("write temp views.rs");
    let status = Command::new("rustc")
        .args(["--crate-type", "lib", "--edition", "2021", "-D", "warnings"])
        .arg(&src_file)
        .arg("-o")
        .arg(&out_file)
        .output();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    if let Ok(output) = status {
        assert!(
            output.status.success(),
            "emitted views.rs failed rustc -D warnings:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn dotted_fields_and_linear_stream_smoke() {
    let nodes = parse_template(
        "feed.html",
        "feed",
        "{% for chirp in chirps %}<li>{{ chirp.text }} by {{ chirp.author.username }}</li>{% endfor %}",
    )
    .expect("dotted field template should parse");
    assert_eq!(
        collect_referenced_vars(&nodes),
        ["chirps"].into_iter().map(String::from).collect::<BTreeSet<_>>()
    );
    let ir = read_html("views.rbst", FULL_VIEWS_DSL).unwrap();
    let loops = r2r_html::analyze_linear_stream_loops(&ir);
    assert_eq!(loops.len(), 1);
    assert_eq!(loops[0].view_name, "list");
    assert_eq!(loops[0].list_var, "items");
    assert!(loops[0].item_fields.is_empty());
    let views_rs = emit_views_rs(&ir);
    assert!(views_rs.contains("pub trait HtmlByteSink"));
    assert!(views_rs.contains("pub fn write_escaped_html("));
    assert!(views_rs.contains("pub fn write_escaped_html_bytes("));
    assert!(views_rs.contains("pub fn write_list_prefix("));
    assert!(views_rs.contains("pub fn write_list_item_items("));
    assert!(views_rs.contains("pub fn write_list_suffix("));
}

#[test]
fn zero_btreemap_layout_slots_and_append_oracle() {
    let dsl = r##"
views "slot_views", version: "0.1.0" do
  set :layout, :layout

  layout :layout, template: <<~HTML
    <head>{{ yield :head }}</head><main>{{ yield }}</main><footer>{{ yield :footer }}</footer>
  HTML

  view :plain, locals: [:msg], template: <<~HTML
    <p>{{ msg }}</p>
  HTML

  view :rich, locals: [:msg], template: <<~HTML
    {% content_for :head %}<meta name="a" content="{{ msg }}">{% endcontent_for %}
    <p>{{ msg }}</p>
    {% content_for :head %}<meta name="b" content="2">{% endcontent_for %}
    {% content_for :footer %}F{% endcontent_for %}
  HTML
end
"##;
    let ir = read_html("slot_views.rbst", dsl).unwrap();
    let rs = emit_views_rs(&ir);
    assert!(rs.contains("pub fn render_layout_layout(_body: &str, slots: &[(&'static str, String)]")
        || rs.contains("pub fn render_layout_layout(body: &str, slots: &[(&'static str, String)]"));
    assert!(rs.contains("render_named_layout(lname, &body, &[], locals)"));
    assert!(rs.contains("let mut slots: Vec<(&'static str, String)> = Vec::with_capacity(2);"));
    assert!(!rs.contains("BTreeMap<&'static str, String>"));
    assert!(rs.contains("fn render_named_layout(name: &str, body: &str, slots: &[(&'static str, String)]"));
    assert!(!rs.contains("BTreeMap<&str, String>, locals"));

    let tmp_dir = std::env::temp_dir().join(format!("r2r_html_slot_vec_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let src = tmp_dir.join("main.rs");
    let bin = tmp_dir.join("main.bin");
    let oracle = r###"
fn main() {
    let m = std::collections::BTreeMap::from([("msg", "A&B".to_string())]);
    let plain_out = render_view("plain", None, &m).unwrap();
    assert_eq!(plain_out.trim(), "<head></head><main><p>A&amp;B</p>\n</main><footer></footer>");
    let rich_out = render_view("rich", None, &m).unwrap();
    assert!(rich_out.starts_with(r#"<head><meta name="a" content="A&amp;B"><meta name="b" content="2"></head><main>"#), "got {rich_out}");
    assert!(rich_out.contains("<p>A&amp;B</p>") && rich_out.trim_end().ends_with("</main><footer>F</footer>"), "got {rich_out}");
    assert_eq!(render_layout_layout("hi", &[], &m).trim(), "<head></head><main>hi</main><footer></footer>");
}
"###;
    std::fs::write(&src, format!("{rs}
{oracle}")).unwrap();
    let st = Command::new("rustc").args(["--edition", "2021", "-D", "warnings"]).arg(&src).arg("-o").arg(&bin).status().unwrap();
    assert!(st.success());
    assert!(Command::new(&bin).status().unwrap().success());
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn fragment_cache_hashmap_and_arc_zero_copy_hit() {
    let dsl = r##"
views "cache_views", version: "0.1.0" do
  view :card, locals: [:val], template: <<~HTML
    {% cache "card", skip_digest: true %}<span>{{ val }}</span>{% endcache %}
  HTML
end
"##;
    let ir = read_html("cache_views.rbst", dsl).unwrap();
    let rs = emit_views_rs(&ir);
    assert!(rs.contains("std::collections::HashMap<String, (std::sync::Arc<str>, Option<std::time::Instant>)>"));
    assert!(!rs.contains("R2R_FRAGMENT_CACHE_MEM: std::sync::OnceLock<
    std::sync::RwLock<std::collections::BTreeMap"));

    let tmp_dir = std::env::temp_dir().join(format!("r2r_html_cache_arc_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let src = tmp_dir.join("main.rs");
    let bin = tmp_dir.join("main.bin");
    let oracle = r##"
fn main() {
    let mut m = std::collections::BTreeMap::from([("val", "v1".to_string())]);
    assert_eq!(render_view("card", None, &m).unwrap(), "<span>v1</span>
");
    let a = fragment_cache_get("card").expect("cached hit 1");
    let b = fragment_cache_get("card").expect("cached hit 2");
    assert!(std::sync::Arc::ptr_eq(&a, &b));
    m.insert("val", "v2".to_string());
    assert_eq!(render_view("card", None, &m).unwrap(), "<span>v1</span>
");
    fragment_cache_clear();
    assert_eq!(render_view("card", None, &m).unwrap(), "<span>v2</span>
");
}
"##;
    std::fs::write(&src, format!("{rs}
{oracle}")).unwrap();
    let st = Command::new("rustc").args(["--edition", "2021", "-D", "warnings"]).arg(&src).arg("-o").arg(&bin).status().unwrap();
    assert!(st.success());
    assert!(Command::new(&bin).status().unwrap().success());
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
