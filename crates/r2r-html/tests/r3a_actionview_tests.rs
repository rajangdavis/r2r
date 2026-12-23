use r2r_core::types::Type;
use r2r_html::{
    emit_views_rs, ir_uses_form_builders, ir_uses_fragment_cache, ir_uses_view_helpers,
    parse_locale_yaml, parse_template, validate_locales, HtmlIr, HtmlOptions, LayoutChoice,
    LocalSpec, LocaleCatalog, ViewSpec,
};
use std::process::Command;

fn local(name: &str) -> LocalSpec {
    LocalSpec { name: name.into(), ty: Type::string(), explicit_type: true, line: 1 }
}

fn make_view(name: &str, locals: Vec<LocalSpec>, template: &str) -> ViewSpec {
    let nodes = parse_template("test.rbst", name, template).unwrap_or_else(|e| panic!("parse failed for `{name}`: {e}"));
    ViewSpec { name: name.into(), layout: LayoutChoice::None, locals, template: template.into(), nodes, line: 1 }
}

fn make_ir(views: Vec<ViewSpec>, locales: LocaleCatalog) -> HtmlIr {
    HtmlIr {
        name: "av_app".into(), version: "0.1.0".into(), source: "av.rbst".into(),
        options: HtmlOptions::default(), layouts: vec![], partials: vec![], views,
        tagged_enums: vec![], newtypes: vec![], resource_budget: None, locales,
    }
}

fn compile_and_run_oracle(tag: &str, views_rs: &str, main_body: &str) {
    let harness = format!("{views_rs}\n{main_body}\n");
    let tmp = std::env::temp_dir().join(format!("r2r_html_r3a_{tag}_{}", std::process::id()));
    let (src, bin) = (tmp.with_extension("rs"), tmp.with_extension("bin"));
    std::fs::write(&src, &harness).expect("write oracle");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("spawn rustc");
    assert!(
        out.status.success(),
        "rustc -D warnings failed for {tag}:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&bin).output().expect("run oracle");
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
fn compiled_oracle_model_bound_form_with_builders_errors_and_csrf() {
    let edit_tpl = concat!(
        r#"{% form_with model: post, url: "/posts/42", method: :patch, errors: form_errors do |f| %}"#,
        r#"{{ f.label :title, "Post Title", class: "lbl" }}"#,
        r#"{{ f.text_field :title, placeholder: "Title", required: true }}"#,
        r#"{{ f.email_field :author_email }}"#,
        r#"{{ f.password_field :secret_pass }}"#,
        r#"{{ f.text_area :body, rows: 5, cols: 40 }}"#,
        r#"{{ f.hidden_field :parent_id }}"#,
        r#"{{ f.number_field :quantity, min: 1, max: 99 }}"#,
        r#"{{ f.date_field :published_on }}"#,
        r#"{{ f.select :status, [["Draft", "draft"], ["Live", "live"]], prompt: "Choose..." }}"#,
        r#"{{ f.select :tag, tag_choices, include_blank: true }}"#,
        r#"{{ f.check_box :published }}"#,
        r#"{{ f.radio_button :kind, "article" }}{{ f.radio_button :kind, "video" }}"#,
        r#"{{ f.errors :title }}{{ f.errors :body }}"#,
        r#"{{ f.submit "Save Post", class: "btn" }}"#,
        r#"{% endform_with %}"#,
        "|",
        r#"{% form_with url: "/search", scope: :q, method: :get do |f| %}{{ f.text_field :term }}{{ f.submit }}{% endform_with %}"#
    );
    let ir = make_ir(vec![make_view("posts_edit", vec![local("post"), local("form_errors"), local("tag_choices")], edit_tpl)], LocaleCatalog::default());
    assert!(ir_uses_form_builders(&ir));
    assert!(ir.uses_csrf_token());
    assert!(!ir_uses_view_helpers(&ir));
    assert!(!ir_uses_fragment_cache(&ir));
    let views_rs = emit_views_rs(&ir);
    let main = r##"
fn main() {
    let mut m: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();
    m.insert("__csrf_token", "tok<&>".into());
    m.insert("post.title", "Hello <World>".into());
    m.insert("post.author_email", "ada@example.com".into());
    m.insert("post.secret_pass", "s3cr3t!".into());
    m.insert("post.body", "Line & <b>body</b>".into());
    m.insert("post.parent_id", "7".into());
    m.insert("post.quantity", "3".into());
    m.insert("post.published_on", "2026-12-18".into());
    m.insert("post.status", "live".into());
    m.insert("post.tag", "tech".into());
    m.insert("post.published", "true".into());
    m.insert("post.kind", "article".into());
    m.insert("tag_choices", r#"[["News","news"],["Tech","tech"]]"#.into());
    m.insert("form_errors.__json", r#"{"errors":{"title":["can't be blank","has <xss>"]}}"#.into());
    let html = render_view("posts_edit", None, &m).unwrap();
    let (form1, form2) = html.split_once('|').unwrap();
    assert!(form1.starts_with(r#"<form action="/posts/42" method="post"><input type="hidden" name="_method" value="patch"><input type="hidden" name="authenticity_token" value="tok&lt;&amp;&gt;">"#), "form1={form1}");
    assert!(form1.contains(r#"<div class="field_with_errors"><label for="post_title" class="lbl">Post Title</label></div>"#));
    assert!(form1.contains(r#"<div class="field_with_errors"><input type="text" name="post[title]" id="post_title" value="Hello &lt;World&gt;" placeholder="Title" required="required" aria-invalid="true"></div>"#));
    assert!(form1.contains(r#"<input type="email" name="post[author_email]" id="post_author_email" value="ada@example.com">"#));
    assert!(form1.contains(r#"<input type="password" name="post[secret_pass]" id="post_secret_pass">"#));
    assert!(!form1.contains("s3cr3t!"));
    assert!(form1.contains(r#"<textarea name="post[body]" id="post_body" rows="5" cols="40">Line &amp; &lt;b&gt;body&lt;/b&gt;</textarea>"#));
    assert!(!form1.contains(r#"id="post_body" rows="5" cols="40" aria-invalid"#));
    assert!(form1.contains(r#"<input type="hidden" name="post[parent_id]" id="post_parent_id" value="7">"#));
    assert!(form1.contains(r#"<input type="number" name="post[quantity]" id="post_quantity" value="3" min="1" max="99">"#));
    assert!(form1.contains(r#"<input type="date" name="post[published_on]" id="post_published_on" value="2026-12-18">"#));
    assert!(form1.contains(r#"<option value="live" selected="selected">Live</option>"#));
    assert!(form1.contains(r#"<option value=""></option><option value="news">News</option><option value="tech" selected="selected">Tech</option>"#));
    assert!(form1.contains(r#"<input type="hidden" name="post[published]" value="0" autocomplete="off"><input type="checkbox" name="post[published]" id="post_published" value="1" checked="checked">"#));
    assert!(form1.contains(r#"<input type="radio" name="post[kind]" id="post_kind_article" value="article" checked="checked">"#));
    assert!(form1.contains(r#"<input type="radio" name="post[kind]" id="post_kind_video" value="video">"#));
    assert!(form1.contains(r#"<span class="field-error">can&#x27;t be blank</span><span class="field-error">has &lt;xss&gt;</span>"#));
    assert!(form1.contains(r#"<input type="submit" name="commit" value="Save Post" class="btn">"#));
    assert!(form2.starts_with(r#"<form action="/search" method="get">"#));
    assert!(!form2.contains("authenticity_token"));
    assert!(!form2.contains("_method"));
    assert!(form2.contains(r#"name="q[term]" id="q_term""#));
}
"##;
    compile_and_run_oracle("form_with", &views_rs, main);
}

#[test]
fn compiled_oracle_standard_view_helpers_utf8_and_xss_safe() {
    let tpl = concat!(
        r#"cur1={{ number_to_currency(price) }};"#,
        r#"cur2={{ number_to_currency price, unit: "€", precision: 2, delimiter: ".", separator: ",", format: "%n %u" }};"#,
        r#"del={{ number_to_delimited(big_num) }};"#,
        r#"sz1={{ number_to_human_size(sz_bytes) }};"#,
        r#"sz2={{ number_to_human_size(sz_kb, precision: 1) }};"#,
        r#"pct={{ number_to_percentage(ratio, precision: 1) }};"#,
        r#"ago1={{ time_ago_in_words(ts_sec, now: ts_now) }};"#,
        r#"ago2={{ time_ago_in_words(ts_iso, now: ts_now_iso) }};"#,
        r#"pl1={{ pluralize(one, "post") }};"#,
        r#"pl2={{ pluralize(two, "category") }};"#,
        r#"pl3={{ pluralize(two, "box") }};"#,
        r#"pl4={{ pluralize(two, "person", "people") }};"#,
        r#"tr1={{ truncate(utf8_txt, length: 8, omission: "...") }};"#,
        r#"tr2={{ truncate(words, length: 14, separator: " ") }};"#,
        r#"sf={{ simple_format(bio, class: "prose") }};"#,
        r#"id1={{ dom_id(post) }};"#,
        r#"id2={{ dom_id post, prefix: "edit" }};"#,
        r#"id3={{ dom_id(draft) }}"#
    );
    let locals = vec![
        local("price"), local("big_num"), local("sz_bytes"), local("sz_kb"), local("ratio"),
        local("ts_sec"), local("ts_now"), local("ts_iso"), local("ts_now_iso"),
        local("one"), local("two"), local("utf8_txt"), local("words"), local("bio"),
        local("post"), local("draft"),
    ];
    let ir = make_ir(vec![make_view("helpers", locals, tpl)], LocaleCatalog::default());
    assert!(ir_uses_view_helpers(&ir));
    let views_rs = emit_views_rs(&ir);
    let main = r##"
fn main() {
    let mut m: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();
    m.insert("price", "1234.5".into());
    m.insert("big_num", "1234567.89".into());
    m.insert("sz_bytes", "500".into());
    m.insert("sz_kb", "1536".into());
    m.insert("ratio", "85.54".into());
    m.insert("ts_sec", "1700000000".into());
    m.insert("ts_now", "1700000720".into());
    m.insert("ts_iso", "2024-01-01T00:00:00Z".into());
    m.insert("ts_now_iso", "2026-06-01T00:00:00Z".into());
    m.insert("one", "1".into());
    m.insert("two", "2".into());
    m.insert("utf8_txt", "日本語テスト文字列です".into());
    m.insert("words", "hello brave new world".into());
    m.insert("bio", "Hello <script>x</script>\nLine2\n\nPara2".into());
    m.insert("post.id", "42".into());
    m.insert("draft.id", "0".into());
    let out = render_view("helpers", None, &m).unwrap();
    assert!(out.contains("cur1=$1,234.50;"), "out={out}");
    assert!(out.contains("cur2=1.234,50 €;"), "out={out}");
    assert!(out.contains("del=1,234,567.89;"), "out={out}");
    assert!(out.contains("sz1=500 Bytes;"), "out={out}");
    assert!(out.contains("sz2=1.5 KB;"), "out={out}");
    assert!(out.contains("pct=85.5%;"), "out={out}");
    assert!(out.contains("ago1=12 minutes;"), "out={out}");
    assert!(out.contains("ago2=over 2 years;"), "out={out}");
    assert!(out.contains("pl1=1 post;"), "out={out}");
    assert!(out.contains("pl2=2 categories;"), "out={out}");
    assert!(out.contains("pl3=2 boxes;"), "out={out}");
    assert!(out.contains("pl4=2 people;"), "out={out}");
    assert!(out.contains("tr1=日本語テス...;"), "out={out}");
    assert!(out.contains("tr2=hello...;"), "out={out}");
    assert!(out.contains(r#"sf=<p class="prose">Hello &lt;script&gt;x&lt;/script&gt;<br />Line2</p><p class="prose">Para2</p>;"#), "out={out}");
    assert!(out.contains("id1=post_42;"), "out={out}");
    assert!(out.contains("id2=edit_post_42;"), "out={out}");
    assert!(out.contains("id3=new_draft"), "out={out}");
    assert_eq!(r2r_number_to_delimited("infinity", ",", "."), "infinity");
    assert_eq!(r2r_number_to_delimited("1e10", ",", "."), "1e10");
    assert_eq!(r2r_time_ago_in_words("2026-01-01 12:3é", Some("1700000000")), "2026-01-01 12:3é");
}
"##;
    compile_and_run_oracle("view_helpers", &views_rs, main);
}

#[test]
fn compiled_oracle_cldr_plurals_and_i18n_localize() {
    let yaml = r#"
en:
  items:
    zero: "No items"
    one: "%{count} item"
    other: "%{count} items"
  messages:
    one: "%{owner}: %{count} msg"
    other: "%{owner}: %{count} msgs"
ru:
  items:
    one: "%{count} элемент"
    few: "%{count} элемента"
    many: "%{count} элементов"
    other: "%{count} элемента"
  messages:
    one: "%{owner}: %{count} сообщение"
    few: "%{owner}: %{count} сообщения"
    many: "%{owner}: %{count} сообщений"
    other: "%{owner}: %{count} сообщения"
fr:
  items:
    one: "%{count} article"
    other: "%{count} articles"
  messages:
    one: "%{owner}: %{count} message"
    other: "%{owner}: %{count} messages"
"#;
    let locales_map = parse_locale_yaml("locales.yml", yaml).expect("parse yaml");
    let catalog = LocaleCatalog { default_locale: "en".into(), locales: locales_map };
    let tpl = r#"{{ t "items", count: n }}|{{ t "messages", count: n, owner: owner }}|{{ l day, format: :short }}|{{ l day, format: :long }}|{{ l total }}"#;
    let ir = make_ir(vec![make_view("i18n_demo", vec![local("n"), local("owner"), local("day"), local("total")], tpl)], catalog);
    validate_locales("test.rbst", &ir).expect("valid plural + localize");
    let views_rs = emit_views_rs(&ir);
    let main = r##"
fn main() {
    let run_case = |loc: &str, n: &str| -> String {
        let mut m: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();
        m.insert("__locale", loc.into());
        m.insert("n", n.into());
        m.insert("owner", "<Ada>".into());
        m.insert("day", "2026-12-18".into());
        m.insert("total", "1234.5".into());
        render_view("i18n_demo", None, &m).unwrap()
    };
    assert!(run_case("en", "0").starts_with("No items|&lt;Ada&gt;: 0 msgs|"));
    assert!(run_case("en", "1").starts_with("1 item|&lt;Ada&gt;: 1 msg|"));
    assert!(run_case("en", "5").starts_with("5 items|&lt;Ada&gt;: 5 msgs|"));
    assert!(run_case("ru", "1").starts_with("1 элемент|&lt;Ada&gt;: 1 сообщение|"));
    assert!(run_case("ru", "2").starts_with("2 элемента|&lt;Ada&gt;: 2 сообщения|"));
    assert!(run_case("ru", "5").starts_with("5 элементов|&lt;Ada&gt;: 5 сообщений|"));
    assert!(run_case("ru", "11").starts_with("11 элементов|&lt;Ada&gt;: 11 сообщений|"));
    assert!(run_case("ru", "21").starts_with("21 элемент|&lt;Ada&gt;: 21 сообщение|"));
    let en_out = run_case("en", "2");
    assert!(en_out.contains("Dec 18") && en_out.contains("December 18, 2026"), "en_out={en_out}");
}
"##;
    compile_and_run_oracle("cldr_i18n", &views_rs, main);
}

#[test]
fn compiled_oracle_turbo_tags_and_fragment_cache_hooks() {
    let tpl = concat!(
        r#"{% turbo_frame_tag "posts_list", src: "/posts", loading: "lazy", target: "_top", data: { controller: "frame" } %}List{% endturbo_frame_tag %}"#,
        r#"{% turbo_frame_tag dom_id(post, prefix: "edit") %}Edit{% endturbo_frame_tag %}"#,
        r#"{{ turbo_stream_from channel }}"#,
        r#"{% cache cache_key, expires_in: 60 %}<span>{{ payload }}</span>{% endcache %}"#,
        r#"{% cache "raw_key", skip_digest: true %}<b>{{ payload }}</b>{% endcache %}"#
    );
    let ir = make_ir(vec![make_view("turbo_cache", vec![local("post"), local("channel"), local("cache_key"), local("payload")], tpl)], LocaleCatalog::default());
    assert!(ir_uses_fragment_cache(&ir));
    assert!(ir_uses_view_helpers(&ir));
    let views_rs = emit_views_rs(&ir);
    let main = r##"
use std::sync::{Mutex, OnceLock};
static HOOK_LOG: OnceLock<Mutex<Vec<(String, Option<u64>)>>> = OnceLock::new();
static HOOK_STORE: OnceLock<Mutex<std::collections::BTreeMap<String, String>>> = OnceLock::new();
fn custom_get(k: &str) -> Option<String> {
    HOOK_STORE.get_or_init(|| Mutex::new(std::collections::BTreeMap::new())).lock().unwrap().get(k).cloned()
}
fn custom_set(k: &str, v: &str, ttl: Option<u64>) {
    HOOK_LOG.get_or_init(|| Mutex::new(Vec::new())).lock().unwrap().push((k.to_string(), ttl));
    HOOK_STORE.get_or_init(|| Mutex::new(std::collections::BTreeMap::new())).lock().unwrap().insert(k.to_string(), v.to_string());
}
fn main() {
    let mut m: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();
    m.insert("post.id", "9".into());
    m.insert("channel", "room:<1>".into());
    m.insert("cache_key", "post-9".into());
    m.insert("payload", "v1".into());
    let r1 = render_view("turbo_cache", None, &m).unwrap();
    assert!(r1.contains(r#"<turbo-frame id="posts_list" src="/posts" loading="lazy" target="_top" data-controller="frame">List</turbo-frame>"#));
    assert!(r1.contains(r#"<turbo-frame id="edit_post_9">Edit</turbo-frame>"#));
    assert!(r1.contains(r#"<turbo-cable-stream-source channel="Turbo::StreamsChannel" signed-stream-name="room:&lt;1&gt;"></turbo-cable-stream-source>"#));
    assert!(r1.contains("<span>v1</span><b>v1</b>"));
    m.insert("payload", "v2".into());
    let r2 = render_view("turbo_cache", None, &m).unwrap();
    assert!(r2.contains("<span>v1</span><b>v1</b>"), "expected cache hit, got {r2}");
    fragment_cache_clear();
    let r3 = render_view("turbo_cache", None, &m).unwrap();
    assert!(r3.contains("<span>v2</span><b>v2</b>"), "expected post-clear refresh, got {r3}");
    set_fragment_cache_hooks(custom_get, custom_set);
    m.insert("payload", "v3".into());
    let r4 = render_view("turbo_cache", None, &m).unwrap();
    assert!(r4.contains("<span>v3</span><b>v3</b>"));
    let log = HOOK_LOG.get().unwrap().lock().unwrap();
    assert_eq!(log.len(), 2);
    assert!(log[0].0.starts_with("views/turbo_cache/") && log[0].0.ends_with("/post-9"), "digest key={}", log[0].0);
    assert_eq!(log[0].1, Some(60));
    assert_eq!(log[1].0, "raw_key");
    assert_eq!(log[1].1, None);
}
"##;
    compile_and_run_oracle("turbo_cache", &views_rs, main);
}

#[test]
fn zero_codegen_overhead_when_actionview_features_unused() {
    let ir = make_ir(vec![make_view("plain", vec![local("name")], "<p>{{ name }}</p>")], LocaleCatalog::default());
    assert!(!ir_uses_form_builders(&ir));
    assert!(!ir_uses_view_helpers(&ir));
    assert!(!ir_uses_fragment_cache(&ir));
    let rs = emit_views_rs(&ir);
    assert!(!rs.contains("r2r_form_field_errors"));
    assert!(!rs.contains("r2r_number_to_currency"));
    assert!(!rs.contains("set_fragment_cache_hooks"));
}

#[test]
fn rejects_invalid_actionview_syntax_and_plural_args() {
    let bad_templates = [
        ("{{ f.text_field :title }}", "E-HTML-TEMPLATE"),
        ("{{ l created_on, format: :bogus }}", "E-HTML-TEMPLATE"),
        ("{% cache \"k\", expires_in: \"abc\" %}x{% endcache %}", "E-HTML-TEMPLATE"),
        ("{% cache \"k\", skip_digest: \"maybe\" %}x{% endcache %}", "E-HTML-TEMPLATE"),
        ("{% turbo_frame_tag \"id\" %}unclosed", "E-HTML-TEMPLATE"),
        ("{% cache \"k\" %}unclosed", "E-HTML-TEMPLATE"),
        ("{{ number_to_currency price, bogus: 1 }}", "E-HTML-TEMPLATE"),
    ];
    for (tpl, expected_code) in bad_templates {
        let err = parse_template("bad.rbst", "bad", tpl).expect_err(&format!("expected error for `{tpl}`"));
        assert!(
            err.diagnostics.iter().any(|d| d.code.as_deref() == Some(expected_code)),
            "template `{tpl}` expected {expected_code}, got: {err}"
        );
    }
    let yaml = "en:\n  items:\n    one: \"1\"\n    other: \"%{count}\"\n  messages:\n    one: \"%{owner}: 1\"\n    other: \"%{owner}: %{count}\"\n";
    let cat = LocaleCatalog { default_locale: "en".into(), locales: parse_locale_yaml("l.yml", yaml).unwrap() };
    let ir_no_count = make_ir(vec![make_view("v1", vec![], r#"{{ t "items" }}"#)], cat.clone());
    let e1 = validate_locales("t.rbst", &ir_no_count).unwrap_err();
    assert!(e1.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOCALE-ARG")), "got: {e1}");
    let ir_no_owner = make_ir(vec![make_view("v2", vec![local("n")], r#"{{ t "messages", count: n }}"#)], cat);
    let e2 = validate_locales("t.rbst", &ir_no_owner).unwrap_err();
    assert!(e2.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOCALE-ARG")), "got: {e2}");
}

#[test]
fn bare_helper_names_and_piped_vars_parse_as_variables() {
    for ident in ["dom_id", "l", "truncate", "pluralize"] {
        let tpl = format!("{{{{ {ident} }}}}");
        let nodes = parse_template("bare.rbst", "bare", &tpl)
            .unwrap_or_else(|e| panic!("bare `{ident}` must parse as EscapedVar: {e}"));
        assert_eq!(nodes.len(), 1);
        assert!(
            matches!(&nodes[0], r2r_html::TemplateNode::EscapedVar { name, .. } if name == ident),
            "expected EscapedVar({ident}), got: {:?}", nodes[0]
        );
        let raw_tpl = format!("{{{{ {ident} | raw }}}}");
        let raw_nodes = parse_template("raw.rbst", "raw", &raw_tpl)
            .unwrap_or_else(|e| panic!("piped `{ident} | raw` must parse as RawVar: {e}"));
        assert!(
            matches!(&raw_nodes[0], r2r_html::TemplateNode::RawVar { name, .. } if name == ident),
            "expected RawVar({ident}), got: {:?}", raw_nodes[0]
        );
    }
    let err = parse_template("bad.rbst", "bad", "{{ l() }}").expect_err("empty l() must fail");
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")));
}

#[test]
fn cross_locale_placeholder_union_matches_emitted_write_t_arity() {
    let yaml = "en:\n  items:\n    one: \"1 item\"\n    other: \"%{count} items\"\nru:\n  items:\n    one: \"%{count} элемент\"\n    other: \"%{count} элементов\"\n";
    let cat = LocaleCatalog { default_locale: "en".into(), locales: parse_locale_yaml("u.yml", yaml).unwrap() };
    let ir = make_ir(vec![make_view("v_union", vec![local("n")], r#"{{ t "items.one", count: n }}|{{ t "items", count: n }}"#)], cat);
    let views_rs = emit_views_rs(&ir);
    let main = r##"
fn main() {
    let mut m: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();
    m.insert("__locale", "ru".into());
    m.insert("n", "21".into());
    assert_eq!(render_view("v_union", None, &m).unwrap(), "21 элемент|21 элемент");
    m.insert("__locale", "en".into());
    m.insert("n", "1".into());
    assert_eq!(render_view("v_union", None, &m).unwrap(), "1 item|1 item");
}
"##;
    compile_and_run_oracle("union_arity", &views_rs, main);
}
