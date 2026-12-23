use r2r_core::types::Type;
use r2r_html::{
    analyze_linear_stream_loops, collect_referenced_vars, emit_views_rs, parse_template, read_html,
    verify_render_locals, HtmlIr, HtmlOptions, LayoutChoice, LayoutSpec, LinearStreamLoop,
    LocalSpec, PartialSpec, TemplateNode, ViewSpec,
};
use std::collections::BTreeSet;
use std::process::Command;

#[test]
fn parses_dotted_field_expressions_and_tracks_root_vars() {
    let tpl = concat!(
        "{% for chirp in chirps %}",
        "<span>{{ chirp.text }}</span>",
        "<b>{{ chirp.author.username }}</b>",
        "<div>{{{ chirp.raw_html }}}</div>",
        "<section>{{ sanitize chirp.bio }}</section>",
        "{% if chirp.pinned %}PIN{% endif %}",
        "{% if chirp.author.role == \"admin\" %}ADMIN{% else %}USER{% endif %}",
        "{% render :badge, label: chirp.author.username %}",
        "{% endfor %}",
    );
    let nodes = parse_template("feed.html", "feed", tpl).expect("dotted expressions must parse");
    let TemplateNode::For { item, list, body, .. } = &nodes[0] else {
        panic!("expected top-level For node");
    };
    assert_eq!(item, "chirp");
    assert_eq!(list, "chirps");
    assert!(body.iter().any(|n| matches!(n, TemplateNode::EscapedVar { name, .. } if name == "chirp.text")));
    assert!(body.iter().any(|n| matches!(n, TemplateNode::EscapedVar { name, .. } if name == "chirp.author.username")));
    assert!(body.iter().any(|n| matches!(n, TemplateNode::RawVar { name, .. } if name == "chirp.raw_html")));
    assert!(body.iter().any(|n| matches!(n, TemplateNode::SanitizedVar { name, .. } if name == "chirp.bio")));
    assert!(body.iter().any(|n| matches!(n, TemplateNode::If { cond, .. } if cond == "chirp.pinned")));
    assert!(body.iter().any(|n| matches!(n, TemplateNode::IfEq { var, literal, .. } if var == "chirp.author.role" && literal == "admin")));

    assert_eq!(
        collect_referenced_vars(body),
        ["chirp"].into_iter().map(String::from).collect::<BTreeSet<_>>()
    );
    let view_refs = collect_referenced_vars(&nodes);
    assert_eq!(view_refs, ["chirps"].into_iter().map(String::from).collect::<BTreeSet<_>>());
    verify_render_locals("feed", &view_refs, &view_refs).expect("root tracking satisfies verify_render_locals");

    for bad in [
        "{{ chirp. }}",
        "{{ .chirp }}",
        "{{ chirp..text }}",
        "{{ chirp.match }}",
        "{{{ chirp..raw }}}",
        "{{ sanitize chirp.1bad }}",
    ] {
        let err = parse_template("bad.html", "bad", bad).unwrap_err();
        assert!(
            err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-HTML-TEMPLATE")),
            "expected E-HTML-TEMPLATE for `{bad}`, got: {err}"
        );
    }
}

#[test]
fn analyzes_linear_stream_loops_with_and_without_layout_and_rejects_non_linear() {
    let dsl = r##"
views "stream_unit", version: "0.1.0" do
  set :layout, :app

  layout :app, template: <<~HTML
    <!doctype html><html><head><title>{{ yield :page_title }} — {{ site }}</title></head><body>{{ yield }}</body></html>
  HTML

  partial :tag_pill, locals: [:label], template: "<span class=\"pill\">{{ label }}</span>"

  view :feed, layout: :app, locals: [:site, :heading, :chirps], template: <<~'HTML'
    {% content_for :page_title %}Feed{% endcontent_for %}
    <h1>{{ heading }}</h1>
    <ul>{% for chirp in chirps %}<li>{{ chirp.text }} — @{{ chirp.author.username }} (#{{ chirp.id }}){% render :tag_pill, label: chirp.author.username %}</li>{% endfor %}</ul>
  HTML

  view :flat_list, layout: false, locals: { items: [:string] }, template: <<~HTML
    <ol>{% for item in items %}<li>{{ item }}</li>{% endfor %}</ol>
  HTML

  view :double_iter, layout: false, locals: { items: [:string] }, template: <<~HTML
    <ul>{% for a in items %}<li>{{ a }}</li>{% endfor %}</ul>
    <ul>{% for b in items %}<li>{{ b }}</li>{% endfor %}</ul>
  HTML

  view :checked_before_loop, layout: false, locals: { items: [:string] }, template: <<~HTML
    {% if items %}<p>non-empty</p>{% endif %}
    <ul>{% for item in items %}<li>{{ item }}</li>{% endfor %}</ul>
  HTML

  view :branched_loop, layout: false, locals: { show: :bool, items: [:string] }, template: <<~HTML
    {% if show %}<ul>{% for item in items %}<li>{{ item }}</li>{% endfor %}</ul>{% endif %}
  HTML

  view :nested_same_list, layout: false, locals: { items: [:string] }, template: <<~HTML
    {% for a in items %}{% for b in items %}{{ a }}{{ b }}{% endfor %}{% endfor %}
  HTML
end
"##;

    let ir = read_html("views.rbst", dsl).expect("stream DSL should parse");
    let loops = analyze_linear_stream_loops(&ir);
    let names: Vec<&str> = loops.iter().map(|l| l.view_name.as_str()).collect();
    assert_eq!(names, vec!["feed", "flat_list"]);

    let feed: &LinearStreamLoop = &loops[0];
    assert_eq!(feed.fn_ident, "feed");
    assert_eq!(feed.list_var, "chirps");
    assert_eq!(feed.item_var, "chirp");
    assert_eq!(feed.scalar_locals, vec!["heading", "site"]);
    assert_eq!(feed.item_fields, vec!["author.username", "id", "text"]);
    assert!(feed.static_bytes_est > 50);
    assert!(feed.per_item_bytes_est > 4 * 64);

    let flat: &LinearStreamLoop = &loops[1];
    assert_eq!(flat.fn_ident, "flat_list");
    assert_eq!(flat.list_var, "items");
    assert_eq!(flat.item_var, "item");
    assert!(flat.scalar_locals.is_empty());
    assert!(flat.item_fields.is_empty());
    assert_eq!(flat.static_bytes_est, "<ol>".len() + "</ol>\n".len());
    assert_eq!(flat.per_item_bytes_est, "<li>".len() + "</li>".len() + 64);
}

#[test]
fn streaming_output_equivalence_xss_escaping_and_bin_dwarnings_gate() {
    let layout_nodes = parse_template(
        "layouts/app.html",
        "layouts/app",
        concat!(
            "<!doctype html><html><head><title>{{ yield :title }} — {{ site }}</title>",
            "<link href=\"{{ asset_path \"app.css\" }}\"></head><body>{{ yield }}</body></html>",
        ),
    )
    .unwrap();
    let feed_nodes = parse_template(
        "chirps/index.html",
        "chirps/index",
        concat!(
            "{% content_for :title %}主页{% endcontent_for %}",
            "<h1>{{ heading }}</h1><ul>",
            "{% for chirp in chirps %}",
            "<li data-id=\"{{ chirp.id }}\">",
            "{% if chirp.pinned %}[PIN]{% endif %}",
            "{% if chirp.role == \"admin\" %}[A]{% else %}[U]{% endif %}",
            "<span>{{ chirp.text }}</span>",
            "<em>{{ chirp.author.username }}</em>",
            "<div>{{{ chirp.raw_badge }}}</div>",
            "<p>{{ sanitize chirp.bio }}</p>",
            "{% render :pill, label: chirp.author.username %}",
            "</li>",
            "{% endfor %}",
            "</ul>",
        ),
    )
    .unwrap();
    let flat_nodes = parse_template(
        "flat.html",
        "flat",
        "<ul>{% for item in items %}<li>{{ item }}</li>{% endfor %}</ul>",
    )
    .unwrap();
    let bare_nodes = parse_template(
        "bare.html",
        "bare",
        "{% for x in xs %}{{ x }}{% endfor %}",
    )
    .unwrap();

    let ir = HtmlIr {
        name: "chirps_stream".to_string(),
        version: "0.1.0".to_string(),
        source: "inline".to_string(),
        options: HtmlOptions {
            default_layout: Some("layouts/app".to_string()),
            asset_digests: vec![("app.css".to_string(), "/assets/app-1234.css".to_string())],
            ..HtmlOptions::default()
        },
        layouts: vec![LayoutSpec {
            name: "layouts/app".to_string(),
            template: String::new(),
            nodes: layout_nodes,
            referenced_vars: ["site"].into_iter().map(String::from).collect(),
            line: 1,
        }],
        partials: vec![PartialSpec {
            name: "pill".to_string(),
            locals: vec![LocalSpec { name: "label".to_string(), ty: Type::string(), explicit_type: false, line: 1 }],
            template: String::new(),
            nodes: parse_template("pill.html", "pill", "<i>{{ label }}</i>").unwrap(),
            line: 1,
        }],
        views: vec![
            ViewSpec {
                name: "chirps/index".to_string(),
                layout: LayoutChoice::Inherit,
                locals: vec![
                    LocalSpec { name: "heading".to_string(), ty: Type::string(), explicit_type: false, line: 1 },
                    LocalSpec { name: "chirps".to_string(), ty: Type::list(Type::string()), explicit_type: false, line: 1 },
                ],
                template: String::new(),
                nodes: feed_nodes,
                line: 1,
            },
            ViewSpec {
                name: "flat".to_string(),
                layout: LayoutChoice::None,
                locals: vec![LocalSpec { name: "items".to_string(), ty: Type::list(Type::string()), explicit_type: true, line: 1 }],
                template: String::new(),
                nodes: flat_nodes,
                line: 1,
            },
            ViewSpec {
                name: "bare".to_string(),
                layout: LayoutChoice::None,
                locals: vec![LocalSpec { name: "xs".to_string(), ty: Type::list(Type::string()), explicit_type: true, line: 1 }],
                template: String::new(),
                nodes: bare_nodes,
                line: 1,
            },
        ],
        tagged_enums: vec![],
        newtypes: vec![],
        resource_budget: None,
        locales: Default::default(),
    };

    let views_rs = emit_views_rs(&ir);
    let tmp_dir = std::env::temp_dir().join(format!("r2r_html_stream_bin_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("views.rs"), &views_rs).unwrap();

    // Gate 1 (Wave T1 Retro Fix #1): pure `mod views; fn main() {}` with `--crate-type bin -D warnings`.
    let dead_main = tmp_dir.join("dead_main.rs");
    let dead_bin = tmp_dir.join("dead_bin");
    std::fs::write(&dead_main, "mod views;\nfn main() {}\n").unwrap();
    let dead_out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "bin", "-D", "warnings"])
        .arg(&dead_main)
        .arg("-o")
        .arg(&dead_bin)
        .output()
        .expect("rustc must run");
    assert!(
        dead_out.status.success(),
        "dead-code bin -D warnings gate failed:\n{}",
        String::from_utf8_lossy(&dead_out.stderr)
    );

    // Gate 2: execute compiled binary asserting byte-for-byte HTML & XSS equivalence.
    let run_main = tmp_dir.join("run_main.rs");
    let run_bin = tmp_dir.join("run_bin");
    let harness = r##"mod views;

fn main() {
    let xss = "<script>alert(\"xss'&\")</script> — 主页 & café";
    let expected_esc = "&lt;script&gt;alert(&quot;xss&#x27;&amp;&quot;)&lt;/script&gt; — 主页 &amp; café";
    assert_eq!(views::escape_html(xss), expected_esc);
    let mut s = String::new();
    views::write_escaped_html(&mut s, xss);
    assert_eq!(s, expected_esc);
    let mut b = Vec::new();
    views::write_escaped_html_bytes(&mut b, xss);
    assert_eq!(String::from_utf8(b).unwrap(), expected_esc);

    let items = vec![
        "plain".to_string(),
        "<script>alert('x&y')</script>".to_string(),
        "\"quoted\" & > <".to_string(),
    ];
    let rendered = views::render_flat(&items);
    let mut streamed = Vec::with_capacity(
        views::STREAM_FLAT_STATIC_EST + items.len() * views::STREAM_FLAT_ITEM_EST
    );
    views::write_flat_prefix(&mut streamed);
    for it in &items {
        views::write_flat_item_items(&mut streamed, it);
    }
    views::write_flat_suffix(&mut streamed);
    assert_eq!(streamed, rendered.as_bytes());

    let mut buf = Vec::with_capacity(
        views::STREAM_CHIRPS_INDEX_STATIC_EST + 2 * views::STREAM_CHIRPS_INDEX_ITEM_EST
    );
    views::write_chirps_index_prefix(&mut buf, "Chirp & <Talk>", "R2R");
    views::write_chirps_index_item_chirps(
        &mut buf,
        "Chirp & <Talk>",
        "R2R",
        "alice<1>",
        "<b>ok</b><script>bad()</script>",
        "42",
        "1",
        "<em>RAW</em>",
        "admin",
        "<script>alert(\"xss'&\")</script>",
    );
    views::write_chirps_index_item_chirps(
        &mut buf,
        "Chirp & <Talk>",
        "R2R",
        "bob",
        "plain",
        "43",
        "",
        "",
        "member",
        "hello & 'world'",
    );
    views::write_chirps_index_suffix(&mut buf, "Chirp & <Talk>", "R2R");

    let got = String::from_utf8(buf).unwrap();
    let expected = concat!(
        "<!doctype html><html><head><title>主页 — R2R</title>",
        "<link href=\"/assets/app-1234.css\"></head><body>",
        "<h1>Chirp &amp; &lt;Talk&gt;</h1><ul>",
        "<li data-id=\"42\">[PIN][A]",
        "<span>&lt;script&gt;alert(&quot;xss&#x27;&amp;&quot;)&lt;/script&gt;</span>",
        "<em>alice&lt;1&gt;</em>",
        "<div><em>RAW</em></div>",
        "<p><b>ok</b></p>",
        "<i>alice&lt;1&gt;</i>",
        "</li>",
        "<li data-id=\"43\">[U]",
        "<span>hello &amp; &#x27;world&#x27;</span>",
        "<em>bob</em>",
        "<div></div>",
        "<p>plain</p>",
        "<i>bob</i>",
        "</li>",
        "</ul></body></html>",
    );
    assert_eq!(got, expected);
}
"##;
    std::fs::write(&run_main, harness).unwrap();
    let run_build = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "bin", "-D", "warnings"])
        .arg(&run_main)
        .arg("-o")
        .arg(&run_bin)
        .output()
        .expect("rustc must run");
    assert!(
        run_build.status.success(),
        "runtime harness compile failed:\n{}",
        String::from_utf8_lossy(&run_build.stderr)
    );
    let exec_out = Command::new(&run_bin).output().expect("compiled harness must execute");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(
        exec_out.status.success(),
        "runtime harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&exec_out.stdout),
        String::from_utf8_lossy(&exec_out.stderr)
    );
}

#[test]
fn swar_html_escape_matches_byte_oracle_across_alignments_and_utf8() {
    let ir = HtmlIr {
        name: "swar_oracle".to_string(),
        version: "0.1.0".to_string(),
        source: "inline".to_string(),
        options: HtmlOptions::default(),
        layouts: vec![],
        partials: vec![],
        views: vec![ViewSpec {
            name: "ping".to_string(),
            layout: LayoutChoice::None,
            locals: vec![LocalSpec { name: "msg".to_string(), ty: Type::string(), explicit_type: true, line: 1 }],
            template: String::new(),
            nodes: parse_template("ping.html", "ping", "<p>{{ msg }}</p>").unwrap(),
            line: 1,
        }],
        tagged_enums: vec![],
        newtypes: vec![],
        resource_budget: None,
        locales: Default::default(),
    };
    let views_rs = emit_views_rs(&ir);
    let tmp_dir = std::env::temp_dir().join(format!("r2r_html_swar_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("views.rs"), &views_rs).unwrap();
    let test_rs = tmp_dir.join("swar_test.rs");
    let test_bin = tmp_dir.join("swar_test_bin");
    let harness = r##"mod views;

fn ref_escape(s: &str) -> String {
    String::from_utf8(ref_escape_bytes(s)).unwrap()
}

fn ref_escape_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            b'"' => out.extend_from_slice(b"&quot;"),
            b'\'' => out.extend_from_slice(b"&#x27;"),
            _ => out.push(b),
        }
    }
    out
}

fn check_both(input: &str) {
    let mut s_out = String::new();
    views::write_escaped_html(&mut s_out, input);
    assert_eq!(s_out, ref_escape(input), "write_escaped_html mismatch for {input:?}");
    let mut b_out = Vec::new();
    views::write_escaped_html_bytes(&mut b_out, input);
    assert_eq!(b_out, ref_escape_bytes(input), "write_escaped_html_bytes mismatch for {input:?}");
}

#[test]
fn swar_oracle_exhaustive_cases() {
    let clean: String = (0..64).map(|i| (b'a' + (i % 26)) as char).collect();
    for len in 0..=64 {
        check_both(&clean[..len]);
    }
    for sp in ['&', '<', '>', '"', '\''] {
        for offset in 0..16 {
            let mut s = "abcdefgh01234567".to_string();
            s.insert(offset, sp);
            check_both(&s);
        }
        check_both(&sp.to_string().repeat(19));
    }
    check_both("&<>\"'");
    check_both("01234567&<>\"'89!@#$%^*()-_=+[]{}|;:,./?~ ");
    check_both("速流 🦀🔥 a&b <c> \"d\" 'e' 速流速流速流");
    check_both("1234567速流<🦀>89&'\"🔥");
}
"##;
    std::fs::write(&test_rs, harness).unwrap();
    let build = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(&test_rs)
        .arg("-o")
        .arg(&test_bin)
        .output()
        .expect("rustc must run");
    assert!(build.status.success(), "swar oracle compile failed:\n{}", String::from_utf8_lossy(&build.stderr));
    let exec_out = Command::new(&test_bin).output().expect("swar oracle must run");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(exec_out.status.success(), "swar oracle failed:\n{}", String::from_utf8_lossy(&exec_out.stdout));
}
