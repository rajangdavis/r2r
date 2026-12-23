use r2r_core::bindings::{load_binding, BindingCrate, BindingLiteral, BindingTy};
use r2r_core::bindings_parse::{parse_binding_source, BindingParseConfig};
use r2r_core::prism_util::ParsedFile;

const RICH_CFG: BindingParseConfig = BindingParseConfig {
    err_code: "E-BIND",
    extend_allowed: &["T::Sig"],
    extend_err_msg: "extend T::Sig only",
    module_name_example: "Onebox",
    allow_rust_crate_alias: true,
    allow_effects: false,
    allow_const_writes: false,
    nilable_hint: "",
    allow_async: true,
    allow_state: true,
    allow_rich_types: true,
};

const STRICT_CFG: BindingParseConfig = BindingParseConfig {
    err_code: "E-STRICT",
    extend_allowed: &["T::Sig"],
    extend_err_msg: "extend T::Sig only",
    module_name_example: "Synth",
    allow_rust_crate_alias: false,
    allow_effects: false,
    allow_const_writes: false,
    nilable_hint: "; nilable unsupported",
    allow_async: false,
    allow_state: false,
    allow_rich_types: false,
};

#[test]
fn parses_rich_types_state_records_opaques_async_and_crate_features() {
    let src = r#"module Onebox
  crate "reqwest", "0.12", default_features: false, features: ["rustls-tls-native-roots"]
  crate "flate2", "1.1", default_features: false, features: ["zlib-rs", "runtime_detection"]

  state :client, type_rust: "reqwest::Client", init: "reqwest::Client::new()"

  opaque :RawPool, type_rust: "std::sync::Arc<String>"

  record :LinkCard do
    field :title, String
    field :image_url, T.nilable(String)
    field :tags, T::Array[String]
    field :scores, T::Array[I64]
    field :meta, T::Hash[String, String]
    field :raw, Bytes
  end

  sig { params(url: String).returns(T::Result[LinkCard]) }
  rust "fetch_card(client, url).await", async: true
  def self.fetch(url); end

  sig { params(data: Bytes, handle: RawPool).returns(Bytes) }
  rust "compress(data, handle)", fallible: true
  def self.compress(data, handle); end

  sig { params(s: String).returns(T.nilable(String)) }
  rust "clean_opt(s)"
  def self.clean_opt(s); end

  example :clean_opt, "ok", expect: "ok"
  example :clean_opt, "", expect: nil
end
"#;
    let spec = parse_binding_source("onebox", "bindings/onebox.rbst", src, &RICH_CFG).expect("parse rich binding");
    assert_eq!(spec.module_name, "Onebox");
    assert_eq!(spec.crates.len(), 2);
    assert!(!spec.crates[0].default_features);
    assert_eq!(spec.crates[0].features, vec!["rustls-tls-native-roots"]);
    assert_eq!(spec.crates[0].version_req(), Some("0.12"));
    assert_eq!(
        spec.crates[1].cargo_toml_value(),
        r#"{ version = "1.1", default-features = false, features = ["zlib-rs", "runtime_detection"] }"#
    );
    assert_eq!(spec.states.len(), 1);
    assert_eq!(spec.states[0].name, "client");
    assert_eq!(spec.opaques.len(), 1);
    assert_eq!(spec.opaques[0].name, "RawPool");
    assert_eq!(spec.records.len(), 1);
    assert_eq!(spec.records[0].fields.len(), 6);
    assert_eq!(spec.records[0].fields[1].ty, BindingTy::Opt(Box::new(BindingTy::String)));
    assert_eq!(spec.records[0].fields[3].ty, BindingTy::List(Box::new(BindingTy::I64)));
    assert_eq!(spec.records[0].fields[4].ty, BindingTy::Map(Box::new(BindingTy::String)));
    assert_eq!(spec.records[0].fields[5].ty, BindingTy::Bytes);

    let fetch = spec.find_fn("fetch").expect("fetch");
    assert!(fetch.is_async);
    assert!(fetch.fallible);
    assert_eq!(fetch.returns, Some(BindingTy::Record("LinkCard".to_string())));

    let comp = spec.find_fn("compress").expect("compress");
    assert!(!comp.is_async);
    assert!(comp.fallible);
    assert_eq!(comp.params[0].ty, BindingTy::Bytes);
    assert_eq!(comp.params[1].ty, BindingTy::Opaque("RawPool".to_string()));
    assert_eq!(comp.params[0].ty.rust_param_type(), "&[u8]");
    assert_eq!(comp.params[1].ty.rust_param_type(), "&RawPool");
    assert_eq!(comp.returns.as_ref().unwrap().rust_type(), "Vec<u8>");

    assert_eq!(spec.examples.len(), 2);
    assert_eq!(spec.examples[1].expect, BindingLiteral::Nil);
}

#[test]
fn rejects_rich_features_when_disabled_and_invalid_types() {
    let async_src = r#"module M
  sig { params(x: String).returns(String) }
  rust "x", async: true
  def self.f(x); x; end
end
"#;
    assert!(parse_binding_source("m", "bindings/m.rb", async_src, &STRICT_CFG).is_err());

    let state_src = r#"module M
  state :c, type_rust: "i64", init: "0"
  sig { params(x: String).returns(String) }
  rust "x"
  def self.f(x); x; end
end
"#;
    assert!(parse_binding_source("m", "bindings/m.rb", state_src, &STRICT_CFG).is_err());

    let bad_hash = r#"module M
  sig { params(x: T::Hash[I64, String]).returns(String) }
  rust "x"
  def self.f(x); end
end
"#;
    let err = parse_binding_source("m", "bindings/m.rbst", bad_hash, &RICH_CFG).unwrap_err();
    assert!(err.diagnostics[0].message.contains("String"));

    let bad_param_res = r#"module M
  sig { params(x: T::Result[String]).returns(String) }
  rust "x"
  def self.f(x); end
end
"#;
    let err = parse_binding_source("m", "bindings/m.rbst", bad_param_res, &RICH_CFG).unwrap_err();
    assert!(err.diagnostics[0].message.contains("T::Result"));

    let crate_default = BindingCrate::new("ammonia", r#""4.2""#);
    assert_eq!(crate_default.cargo_toml_value(), r#""4.2""#);
}

#[test]
fn loads_rbst_binding_from_app_root_when_root_file_is_in_config_dir() {
    let dir = std::env::temp_dir().join(format!("r2r_core_bind_v0_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("config")).unwrap();
    std::fs::create_dir_all(dir.join("bindings")).unwrap();
    let app_path = dir.join("config/application.rbst");
    let app_src = "use_bindings :sanitizer
";
    std::fs::write(&app_path, app_src).unwrap();
    std::fs::write(
        dir.join("bindings/sanitizer.rbst"),
        r#"module Sanitizer
  crate "ammonia", "4.2"
  sig { params(html: String).returns(String) }
  rust "ammonia::clean(html)"
  def self.clean(html); end
end
"#,
    ).unwrap();
    let parsed = ParsedFile::parse(app_path.to_string_lossy().into_owned(), app_src).unwrap();
    let loc = parsed.result().node().location();
    let spec = load_binding(
        "sanitizer",
        &app_path.to_string_lossy(),
        &app_path.to_string_lossy(),
        &parsed,
        &loc,
        1,
        &RICH_CFG,
        "missing sanitizer",
    ).expect("load .rbst from sibling bindings/");
    assert_eq!(spec.module_name, "Sanitizer");
    assert!(spec.path.as_deref().unwrap().ends_with("sanitizer.rbst"));
    let _ = std::fs::remove_dir_all(&dir);
}
