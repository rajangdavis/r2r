use r2r_tower::{
    axum_layers_has_format_extension, axum_layers_needs_bytes, compile,
    emit_axum_format_extension_fn, emit_axum_layers_rs, emit_axum_rack_defaults_fn,
    rack_defaults_needs_full_middleware, validate_layers, LayerKind, TowerLayerSpec,
};
use std::collections::BTreeMap;

fn assert_clean_public_rust(code: &str, context: &str) {
    assert!(!code.contains("unsafe"), "{context}: unexpected unsafe");
    assert!(!code.contains(concat!("axum", "_dsl")), "{context}: leaked internal name");
    assert!(!code.contains(concat!("rr", "ails")), "{context}: leaked retired name");
}

fn compile_and_run_rustc(tag: &str, body: &str) {
    let tmp = std::env::temp_dir().join(format!("r2r_tower_{tag}_{}", std::process::id()));
    let src_path = tmp.with_extension("rs");
    let bin_path = tmp.with_extension("bin");
    std::fs::write(&src_path, body).unwrap();
    let status = std::process::Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("invoke rustc");
    assert!(status.success(), "{tag}: rustc failed");
    let run = std::process::Command::new(&bin_path)
        .status()
        .expect("run compiled test binary");
    assert!(run.success(), "{tag}: runtime check failed");
    let _ = std::fs::remove_file(&src_path);
    let _ = std::fs::remove_file(&bin_path);
}

#[test]
fn parses_format_extension_and_extended_rack_defaults_options() {
    let src = r##"
middleware "cp1_stack" do
  use_layer :format_extension
  use_layer :rack_defaults,
    security_headers: true,
    etag: true,
    vary_accept: true,
    preload: ["app.css", "/assets/extra.css"],
    refresh_cookies: ["session_token", "remember_me"],
    session_cookie: "_app_session",
    except: ["/assets", "/cable"],
    version: :app_version,
    revision: "rev-42"
end
"##;
    let ir = compile("cp1.rbst", src).unwrap();
    assert_eq!(ir.layers.len(), 2);
    assert_eq!(ir.layers[0].kind, LayerKind::FormatExtension);
    assert!(ir.layers[0].kind.inferred_effects().is_empty());
    assert!(axum_layers_has_format_extension(&ir.layers));
    assert!(rack_defaults_needs_full_middleware(&ir.layers));
    assert!(axum_layers_needs_bytes(&ir.layers));

    let rack_opts = &ir.layers[1].options;
    assert_eq!(rack_opts.get("security_headers").map(String::as_str), Some("true"));
    assert_eq!(rack_opts.get("etag").map(String::as_str), Some("true"));
    assert_eq!(rack_opts.get("vary_accept").map(String::as_str), Some("true"));
    assert_eq!(rack_opts.get("preload").map(String::as_str), Some("app.css,/assets/extra.css"));
    assert_eq!(rack_opts.get("refresh_cookies").map(String::as_str), Some("session_token,remember_me"));
    assert_eq!(rack_opts.get("session_cookie").map(String::as_str), Some("_app_session"));
    assert_eq!(rack_opts.get("except").map(String::as_str), Some("/assets,/cable"));
    assert_eq!(rack_opts.get("version").map(String::as_str), Some("app_version"));
    assert_eq!(rack_opts.get("revision").map(String::as_str), Some("rev-42"));
    validate_layers("cp1.rbst", src, &ir.layers).unwrap();
}

#[test]
fn rejects_invalid_format_extension_and_rack_defaults_options() {
    let dup_fmt = compile(
        "dup.rbst",
        r##"middleware "d" do use_layer :format_extension; format_extension end"##,
    )
    .unwrap_err();
    assert_eq!(dup_fmt.diagnostics[0].code.as_deref(), Some("E-DUP-LAYER"));

    for bad_src in [
        r##"middleware "a" do use_layer :rack_defaults, etag: "yes" end"##,
        r##"middleware "a" do use_layer :rack_defaults, vary_accept: 1 end"##,
        r##"middleware "a" do use_layer :rack_defaults, preload: "app.css" end"##,
        r##"middleware "a" do use_layer :rack_defaults, refresh_cookies: [""] end"##,
        r##"middleware "a" do use_layer :rack_defaults, session_cookie: "" end"##,
        r##"middleware "a" do use_layer :rack_defaults, version: 123 end"##,
        r##"middleware "a" do use_layer :trace, etag: true end"##,
    ] {
        let err = compile("bad.rbst", bad_src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-LAYER-OPT"), "src: {bad_src}");
    }
}

#[test]
fn emits_and_executes_format_extension_routing_helpers() {
    let mut code = String::new();
    let routes = vec![
        "/messages/{id}/boosts".to_string(),
        "/boosts/{id}".to_string(),
        "/account/users.turbo_stream".to_string(),
        "/files/{*rest}".to_string(),
    ];
    let statics = vec!["/".to_string(), "/assets".to_string()];
    emit_axum_format_extension_fn(&mut code, &routes, &statics);
    assert_clean_public_rust(&code, "format_extension");
    assert!(code.contains("pub fn apply_format_extension(router: axum::Router) -> axum::Router"));
    assert!(code.contains("async fn r2r_format_extension("));
    assert!(code.contains("text/vnd.turbo-stream.html"));
    assert!(code.contains("application/json"));
    assert!(!code.contains("\"/\""), "root mount `/` should be filtered from R2R_FORMAT_MOUNTS");

    let start = code.find("const R2R_FORMAT_ROUTES").unwrap();
    let end = code.find("async fn r2r_format_extension").unwrap();
    let harness = format!(
        "#![forbid(unsafe_code)]\n{}\nfn main() {{\n\
assert!(!r2r_format_routed(\"/messages/1/boosts.turbo_stream\"));\n\
assert!(r2r_format_routed(\"/messages/1/boosts\"));\n\
assert!(!r2r_format_routed(\"/boosts/5.turbo_stream\"));\n\
assert!(r2r_format_routed(\"/boosts/5\"));\n\
assert!(r2r_format_routed(\"/account/users.turbo_stream\"));\n\
assert!(r2r_format_routed(\"/assets/app.css\"));\n\
assert!(r2r_format_routed(\"/files/a/b.json\"));\n\
assert!(R2R_FORMATS.iter().any(|(k, v)| *k == \"turbo_stream\" && *v == \"text/vnd.turbo-stream.html\"));\n\
}}\n",
        &code[start..end]
    );
    compile_and_run_rustc("format_ext_helpers", &harness);
}

#[test]
fn emits_simple_vs_full_rack_defaults_and_executes_helpers() {
    let simple_ir = compile(
        "simple.rbst",
        r##"middleware "s" do use_layer :rack_defaults, security_headers: true end"##,
    )
    .unwrap();
    assert!(!rack_defaults_needs_full_middleware(&simple_ir.layers));
    assert!(!axum_layers_needs_bytes(&simple_ir.layers));
    let simple_code = emit_axum_layers_rs(&simple_ir.layers, false);
    assert!(simple_code.contains("apply_security_headers"));
    assert!(!simple_code.contains("r2r_rack_defaults"));

    let full_ir = compile(
        "full.rbst",
        r##"
middleware "f" do
  set :force_ssl, true
  use_layer :rack_defaults,
    security_headers: true,
    etag: true,
    vary_accept: true,
    preload: ["app.css"],
    refresh_cookies: ["session_token"],
    session_cookie: "_app_session",
    except: ["/assets"],
    version: :app_version,
    revision: "deadbeef"
end
"##,
    )
    .unwrap();
    assert!(rack_defaults_needs_full_middleware(&full_ir.layers));
    assert!(axum_layers_needs_bytes(&full_ir.layers));
    let full_code = emit_axum_layers_rs(&full_ir.layers, full_ir.force_ssl);
    assert_clean_public_rust(&full_code, "full_rack_defaults");
    assert!(full_code.contains(".layer(axum::middleware::from_fn(r2r_rack_defaults))"));
    assert!(!full_code.contains("apply_security_headers"));
    assert!(full_code.contains("</assets/app.css>; rel=preload; as=style; nopush"));
    assert!(full_code.contains("strict-transport-security"));
    assert!(full_code.contains("max-age=31536000"));
    assert!(full_code.contains("x-version"));
    assert!(full_code.contains("x-rev"));
    assert!(full_code.contains("max-age=0, private, must-revalidate"));
    assert!(full_code.contains("r2r_random_token"));

    let mut standalone = String::new();
    let mut opts = BTreeMap::new();
    opts.insert("etag".to_string(), "true".to_string());
    opts.insert("vary_accept".to_string(), "true".to_string());
    opts.insert("except".to_string(), "/assets".to_string());
    opts.insert("session_cookie".to_string(), "_sid".to_string());
    emit_axum_rack_defaults_fn(
        &mut standalone,
        &TowerLayerSpec { kind: LayerKind::RackDefaults, line: 1, options: opts },
    );
    let h_start = standalone.find("const R2R_RACK_EXCEPT").unwrap();
    let h_end = standalone.find("async fn r2r_rack_defaults").unwrap();
    let harness = format!(
        "#![forbid(unsafe_code)]\n{}\nfn main() {{\n\
assert!(r2r_rack_exempt(\"/assets\"));\n\
assert!(r2r_rack_exempt(\"/assets/app.css\"));\n\
assert!(!r2r_rack_exempt(\"/assets2\"));\n\
let d1 = r2r_rack_digest(b\"hello\", false);\n\
let d2 = r2r_rack_digest(b\"hello\", false);\n\
assert_eq!(d1.len(), 32);\n\
assert_eq!(d1, d2);\n\
assert_ne!(r2r_rack_digest(b\"hello\", true), r2r_rack_digest(b\"hello\", true));\n\
assert!(r2r_rack_accept_format(\"text/vnd.turbo-stream.html, text/html\", false));\n\
assert!(!r2r_rack_accept_format(\"text/html, */*;q=0.8\", false));\n\
assert!(r2r_rack_accept_format(\"text/html, */*;q=0.8\", true));\n\
assert!(!r2r_rack_accept_format(\"   \", false));\n\
let tok = r2r_random_token();\n\
assert_eq!(tok.len(), 32);\n\
assert!(tok.chars().all(|c| c.is_ascii_hexdigit()));\n\
}}\n",
        &standalone[h_start..h_end]
    );
    compile_and_run_rustc("rack_defaults_helpers", &harness);
}
