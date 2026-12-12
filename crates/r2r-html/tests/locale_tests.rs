use r2r_html::{
    collect_referenced_vars, emit_views_rs, load_locales_from_dir, parse_locale_yaml,
    parse_template, read_html, resolve_translation_key, TemplateNode,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_html_{tag}_{}_{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn parses_locale_yaml_nested_quotes_comments_utf8_and_rejects_invalid() {
    let yaml = concat!(
        "# top comment\n",
        "\n",
        "en:\n",
        "  nav:\n",
        "    home: \"Home\" # trailing comment\n",
        "    about: 'It''s About'\n",
        "    plain: Plain Value # inline comment\n",
        "    escaped: \"Line1\\n\\t\\\"Quoted\\\"\\\\End\"\n",
        "  posts:\n",
        "    index:\n",
        "      title: Posts & Updates\n",
        "      welcome: Welcome, %{name} (%{count})!\n",
        "pt-BR:\n",
        "  nav:\n",
        "    home: \"Início\"\n",
        "ja:\n",
        "  nav:\n",
        "    home: \"ホーム\"\n",
    );
    let parsed = parse_locale_yaml("locales.yml", yaml).expect("valid YAML must parse");
    assert_eq!(parsed["en"]["nav.home"], "Home");
    assert_eq!(parsed["en"]["nav.about"], "It's About");
    assert_eq!(parsed["en"]["nav.plain"], "Plain Value");
    assert_eq!(parsed["en"]["nav.escaped"], "Line1\n\t\"Quoted\"\\End");
    assert_eq!(parsed["en"]["posts.index.title"], "Posts & Updates");
    assert_eq!(parsed["en"]["posts.index.welcome"], "Welcome, %{name} (%{count})!");
    assert_eq!(parsed["pt-BR"]["nav.home"], "Início");
    assert_eq!(parsed["ja"]["nav.home"], "ホーム");

    let bad_cases = [
        ("tabs", "en:\n\tnav: Home\n"),
        ("dup_key", "en:\n  nav:\n    home: A\n    home: B\n"),
        ("map_leaf_conflict", "en:\n  nav: Top\n  nav:\n    home: A\n"),
        ("bad_indent", "en:\n  nav:\n    home: A\n   bad: B\n"),
        ("flow_list", "en:\n  items: [a, b]\n"),
        ("flow_map", "en:\n  meta: {a: 1}\n"),
        ("sequence", "en:\n  - item\n"),
        ("unterminated", "en:\n  home: \"oops\n"),
        ("top_scalar", "en: hello\n"),
    ];
    for (label, src) in bad_cases {
        let err = parse_locale_yaml(label, src).unwrap_err();
        assert!(
            err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOCALE-YAML")),
            "case `{label}` expected E-HTML-LOCALE-YAML, got: {err}"
        );
    }
}

#[test]
fn loads_locales_from_dir_sorted_and_refuses_symlink_escape_and_bad_default() {
    let root = make_temp_dir("loc_dir");
    let loc_dir = root.join("config/locales");
    fs::create_dir_all(&loc_dir).unwrap();
    fs::write(loc_dir.join("en.yml"), "en:\n  nav:\n    home: Home\n").unwrap();
    fs::write(loc_dir.join("es.yaml"), "es:\n  nav:\n    home: Inicio\n").unwrap();

    let cat = load_locales_from_dir(&root, "config/locales", None).unwrap();
    assert_eq!(cat.default_locale, "en");
    assert_eq!(cat.locales["en"]["nav.home"], "Home");
    assert_eq!(cat.locales["es"]["nav.home"], "Inicio");

    let cat_es = load_locales_from_dir(&root, "config/locales", Some("es")).unwrap();
    assert_eq!(cat_es.default_locale, "es");

    let err_def = load_locales_from_dir(&root, "config/locales", Some("fr")).unwrap_err();
    assert!(err_def.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOCALE-DEFAULT")));

    // Duplicate key across files must be refused.
    fs::write(loc_dir.join("en_extra.yml"), "en:\n  nav:\n    home: Duplicate\n").unwrap();
    let err_dup = load_locales_from_dir(&root, "config/locales", None).unwrap_err();
    assert!(err_dup.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOCALE-YAML")));
    fs::remove_file(loc_dir.join("en_extra.yml")).unwrap();

    // Symlink pointing outside locales_dir must be refused.
    let outside = root.join("secret.yml");
    fs::write(&outside, "fr:\n  nav:\n    home: Secret\n").unwrap();
    std::os::unix::fs::symlink(&outside, loc_dir.join("escape.yml")).unwrap();
    let err_sym = load_locales_from_dir(&root, "config/locales", None).unwrap_err();
    assert!(err_sym.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOCALE-DIR")));

    // Parent-directory traversal in locales_dir must be refused.
    let err_trav = load_locales_from_dir(&root, "../outside", None).unwrap_err();
    assert!(err_trav.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOCALE-DIR")));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn template_parsing_lazy_lookup_and_validation_refusals() {
    let tpl = "{{ t \"nav.home\" }} {{ t '.title' }} {{ t '.welcome', name: user_name, count: \"3\" }} {{ csrf_token }}";
    let nodes = parse_template("posts/index.html", "posts/index", tpl).unwrap();
    assert!(nodes.iter().any(|n| matches!(n, TemplateNode::Translate { key, args, .. } if key == "nav.home" && args.is_empty())));
    assert!(nodes.iter().any(|n| matches!(n, TemplateNode::Translate { key, args, .. } if key == ".title" && args.is_empty())));
    assert!(nodes.iter().any(|n| matches!(n, TemplateNode::Translate { key, args, .. } if key == ".welcome" && args.len() == 2)));
    assert!(nodes.iter().any(|n| matches!(n, TemplateNode::CsrfToken { .. })));

    let refs = collect_referenced_vars(&nodes);
    assert_eq!(refs, ["user_name"].into_iter().map(String::from).collect::<BTreeSet<_>>());

    assert_eq!(resolve_translation_key("view", "posts/index", ".title"), "posts.index.title");
    assert_eq!(resolve_translation_key("view", "posts/index", "nav.home"), "nav.home");
    assert_eq!(resolve_translation_key("layout", "application", ".footer"), "layouts.application.footer");
    assert_eq!(resolve_translation_key("layout", "layouts/application", ".footer"), "layouts.application.footer");
    assert_eq!(resolve_translation_key("partial", "header", ".brand"), "partials.header.brand");
    assert_eq!(resolve_translation_key("partial", "partials/header", ".brand"), "partials.header.brand");

    let root = make_temp_dir("loc_val");
    let loc_dir = root.join("config/locales");
    fs::create_dir_all(&loc_dir).unwrap();
    fs::write(
        loc_dir.join("en.yml"),
        "en:\n  home:\n    greet: \"Hello, %{name}!\"\n  nav:\n    home: Home\n",
    ).unwrap();
    fs::write(
        loc_dir.join("es.yml"),
        "es:\n  home:\n    greet: \"¡Hola, %{name}!\"\n",
    ).unwrap();
    let dsl_path = root.join("app.rbst").to_string_lossy().into_owned();

    // Missing key in default locale -> E-HTML-LOCALE-KEY
    let bad_key = r##"
views "bad_key", version: "0.1.0" do
  set :locales, "config/locales"
  view :home, layout: false, template: "<h1>{{ t \".missing\" }}</h1>"
end
"##;
    let err = read_html(&dsl_path, bad_key).unwrap_err();
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOCALE-KEY")), "got: {err}");

    // Missing interpolation arg -> E-HTML-LOCALE-ARG
    let missing_arg = r##"
views "missing_arg", version: "0.1.0" do
  set :locales, "config/locales"
  view :home, layout: false, template: "<p>{{ t \".greet\" }}</p>"
end
"##;
    let err = read_html(&dsl_path, missing_arg).unwrap_err();
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOCALE-ARG")), "got: {err}");

    // Extra interpolation arg -> E-HTML-LOCALE-ARG
    let extra_arg = r##"
views "extra_arg", version: "0.1.0" do
  set :locales, "config/locales"
  view :home, layout: false, locals: [:user], template: "<p>{{ t \".greet\", name: user, extra: \"1\" }}</p>"
end
"##;
    let err = read_html(&dsl_path, extra_arg).unwrap_err();
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOCALE-ARG")), "got: {err}");

    // Secondary locale missing a key (nav.home) falls back cleanly at compile time.
    let fallback_ok = r##"
views "fallback_ok", version: "0.1.0" do
  set :locales, "config/locales"
  view :home, layout: false, locals: [:user], template: "<p>{{ t \"nav.home\" }} {{ t \".greet\", name: user }}</p>"
end
"##;
    let ir = read_html(&dsl_path, fallback_ok).expect("secondary locale fallback must pass");
    assert!(ir.has_locales());
    assert!(!ir.uses_csrf_token());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn zero_locale_codegen_when_locales_unused() {
    let dsl = r##"
views "plain_site", version: "0.1.0" do
  view :index, layout: false, locals: [:title], template: "<h1>{{ title }}</h1><input value=\"{{ csrf_token }}\">"
end
"##;
    let ir = read_html("plain.rbst", dsl).unwrap();
    assert!(!ir.has_locales());
    assert!(ir.uses_csrf_token());
    let rs = emit_views_rs(&ir);
    assert!(!rs.contains("pub enum Locale"));
    assert!(!rs.contains("from_accept_language"));
    assert!(rs.contains("__csrf_token"));
}

#[test]
fn emitted_views_rs_compiles_with_d_warnings_and_runs_locales_csrf_and_streaming() {
    let root = make_temp_dir("loc_run");
    let loc_dir = root.join("config/locales");
    fs::create_dir_all(&loc_dir).unwrap();
    fs::write(
        loc_dir.join("en.yml"),
        concat!(
            "en:\n",
            "  nav:\n",
            "    home: \"Home & News\"\n",
            "  layouts:\n",
            "    app:\n",
            "      footer: \"Built with r2r\"\n",
            "  partials:\n",
            "    badge:\n",
            "      label: \"Role: %{role}\"\n",
            "  home:\n",
            "    title: \"Dashboard\"\n",
            "    welcome: \"Hello & welcome, %{name} (#%{count})!\"\n",
            "    en_only: \"English fallback\"\n",
            "  feed:\n",
            "    heading: \"Latest Posts\"\n",
            "    byline: \"By %{author}\"\n",
        ),
    ).unwrap();
    fs::write(
        loc_dir.join("es.yml"),
        concat!(
            "es:\n",
            "  nav:\n",
            "    home: \"Inicio\"\n",
            "  layouts:\n",
            "    app:\n",
            "      footer: \"Hecho con r2r\"\n",
            "  partials:\n",
            "    badge:\n",
            "      label: \"Rol: %{role}\"\n",
            "  home:\n",
            "    title: \"Tablero\"\n",
            "    welcome: \"¡Hola, %{name} (#%{count})!\"\n",
            "  feed:\n",
            "    heading: \"Últimas publicaciones\"\n",
            "    byline: \"Por %{author}\"\n",
        ),
    ).unwrap();
    fs::write(
        loc_dir.join("pt-BR.yml"),
        "pt-BR:\n  nav:\n    home: \"Início\"\n",
    ).unwrap();

    let dsl = r##"
views "i18n_site", version: "0.1.0" do
  set :locales, "config/locales"
  default_locale :en
  set :layout, :app

  layout :app, template: <<~HTML
    <main>{{ yield }}</main><footer>{{ t ".footer" }}</footer>
  HTML

  partial :badge, locals: [:role], template: "<span data-csrf=\"{{ csrf_token }}\">{{ t \".label\", role: role }}</span>"

  view :home, layout: :app, locals: [:user_name, :user_role], template: <<~HTML
    <nav>{{ t "nav.home" }}</nav>
    <h1>{{ t ".title" }}</h1>
    <p>{{ t ".welcome", name: user_name, count: "3" }}</p>
    <em>{{ t ".en_only" }}</em>
    <input type="hidden" name="_csrf" value="{{ csrf_token }}">
    {% render :badge, role: user_role %}
  HTML

  view :feed, layout: false, locals: [:posts], template: <<~HTML
    <h2>{{ t ".heading" }}</h2>
    <input name="_csrf" value="{{ csrf_token }}">
    <ul>{% for post in posts %}<li>{{ t ".byline", author: post.author }}: {{ post.body }}</li>{% endfor %}</ul>
  HTML
end
"##;

    let dsl_path = root.join("app.rbst").to_string_lossy().into_owned();
    let ir = read_html(&dsl_path, dsl).expect("i18n DSL must parse and validate");
    let views_rs = emit_views_rs(&ir);

    let harness = r##"
mod views;
use std::collections::BTreeMap;
use views::*;

fn main() {
    assert_eq!(Locale::DEFAULT, Locale::En);
    assert_eq!(Locale::ALL, &[Locale::En, Locale::Es, Locale::PtBr]);
    assert_eq!(Locale::En.as_str(), "en");
    assert_eq!(Locale::PtBr.as_str(), "pt-BR");

    assert_eq!(Locale::from_str_opt("en"), Some(Locale::En));
    assert_eq!(Locale::from_str_opt("ES"), Some(Locale::Es));
    assert_eq!(Locale::from_str_opt("es-MX"), Some(Locale::Es));
    assert_eq!(Locale::from_str_opt("pt-BR"), Some(Locale::PtBr));
    assert_eq!(Locale::from_str_opt("pt_br"), Some(Locale::PtBr));
    assert_eq!(Locale::from_str_opt("fr"), None);

    assert_eq!(Locale::from_accept_language("es-MX, en;q=0.8"), Locale::Es);
    assert_eq!(Locale::from_accept_language("en;q=0, es;q=0.5"), Locale::Es);
    assert_eq!(Locale::from_accept_language("fr, pt-BR;q=0.9, es;q=0.5"), Locale::PtBr);
    assert_eq!(Locale::from_accept_language("de, ja"), Locale::En);

    assert_eq!(t_nav_home(Locale::En), "Home & News");
    assert_eq!(t_nav_home(Locale::Es), "Inicio");
    assert_eq!(t_nav_home(Locale::PtBr), "Início");
    assert_eq!(t_home_en_only(Locale::Es), "English fallback");

    let mut s = String::new();
    write_t_home_welcome(&mut s, Locale::En, "7", "<Ada>");
    assert_eq!(s, "Hello &amp; welcome, &lt;Ada&gt; (#7)!");

    let mut b: Vec<u8> = Vec::new();
    write_t_home_welcome_bytes(&mut b, Locale::Es, "7", "<Ada>");
    assert_eq!(String::from_utf8(b).unwrap(), "¡Hola, &lt;Ada&gt; (#7)!");

    // Map view in Spanish with escaped CSRF token.
    let mut locals = BTreeMap::new();
    locals.insert("user_name", "Ada & Bob".to_string());
    locals.insert("user_role", "admin".to_string());
    locals.insert("__locale", "es-AR".to_string());
    locals.insert("__csrf_token", "tok<\"&>".to_string());
    let es_html = render_view_home(None, &locals);
    assert!(es_html.contains("<nav>Inicio</nav>"));
    assert!(es_html.contains("<h1>Tablero</h1>"));
    assert!(es_html.contains("¡Hola, Ada &amp; Bob (#3)!"));
    assert!(es_html.contains("<em>English fallback</em>"));
    assert!(es_html.contains("value=\"tok&lt;&quot;&amp;&gt;\""));
    assert!(es_html.contains("data-csrf=\"tok&lt;&quot;&amp;&gt;\""));
    assert!(es_html.contains("Rol: admin"));
    assert!(es_html.contains("<footer>Hecho con r2r</footer>"));

    // Absent __locale defaults to English and absent __csrf_token renders empty.
    let mut min_locals = BTreeMap::new();
    min_locals.insert("user_name", "Grace".to_string());
    min_locals.insert("user_role", "ops".to_string());
    let en_html = render_view_home(None, &min_locals);
    assert!(en_html.contains("<nav>Home &amp; News</nav>"));
    assert!(en_html.contains("<h1>Dashboard</h1>"));
    assert!(en_html.contains("value=\"\""));
    assert!(en_html.contains("<footer>Built with r2r</footer>"));

    // Zero-alloc HtmlByteSink streaming with __locale + __csrf_token.
    let mut sink: Vec<u8> = Vec::new();
    write_feed_prefix(&mut sink, "csrf&1", "es");
    write_feed_item_posts(&mut sink, "csrf&1", "es", "<Cam>", "Hola");
    write_feed_suffix(&mut sink, "csrf&1", "es");
    let streamed = String::from_utf8(sink).unwrap();
    assert!(streamed.contains("<h2>Últimas publicaciones</h2>"));
    assert!(streamed.contains("value=\"csrf&amp;1\""));
    assert!(streamed.contains("<li>Por &lt;Cam&gt;: Hola</li>"));
}
"##;

    fs::write(root.join("views.rs"), &views_rs).unwrap();
    fs::write(root.join("main.rs"), harness).unwrap();
    let bin = root.join("i18n_bin");
    let compile = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "bin", "-D", "warnings", "-o"])
        .arg(&bin)
        .arg(root.join("main.rs"))
        .output()
        .expect("rustc must run");
    assert!(
        compile.status.success(),
        "emitted views.rs failed rustc -D warnings:\n{}\n--- views.rs ---\n{}",
        String::from_utf8_lossy(&compile.stderr),
        views_rs
    );
    let run = Command::new(&bin).output().expect("compiled i18n binary must run");
    assert!(run.status.success(), "binary failed: {}", String::from_utf8_lossy(&run.stderr));

    let _ = fs::remove_dir_all(&root);
}
