use r2r_core::emit_rust::{
    rewrite_crate_root_imports, strip_inner_crate_attrs, RustEnum, RustField, RustFn, RustMatch,
    RustModule, RustStruct, RustVariant, RustWriter,
};
use r2r_core::prism_dsl::{
    block_calls, opt_kw_bool, opt_kw_int, opt_kw_str, opt_kw_str_list, opt_kw_sym_or_str,
    opt_kw_u16, parse_rust_file_call, parse_set_call, parse_string_array, parse_use_bindings_call,
    parse_use_dsl_call, reject_unknown_kws, req_kw_str, req_kw_sym_or_str, req_pos_str,
    req_pos_sym_or_str, SettingValue,
};
use r2r_core::prism_util::ParsedFile;
use r2r_core::runtime_check::{
    check_composed_module_with_stubs, check_crate_with_stubs, run_tests_with_stubs, StubCrate,
};
use std::collections::BTreeMap;

#[test]
fn prism_dsl_parses_set_directives_and_refuses_malformed() {
    let src = r#"
set :mode, :fast
set :name, "synth"
set :channels, 16
set :gain, 0.75
set :strict, true
"#;
    let parsed = ParsedFile::parse("test.rbst", src).unwrap();
    let calls = parsed.top_level_calls().unwrap();
    assert_eq!(calls.len(), 5);

    let d0 = parse_set_call("test.rbst", src, &calls[0]).unwrap();
    assert_eq!(d0.key, "mode");
    assert_eq!(d0.value, SettingValue::Symbol("fast".into()));
    assert_eq!(d0.value.as_symbol(), Some("fast"));

    let d1 = parse_set_call("test.rbst", src, &calls[1]).unwrap();
    assert_eq!(d1.value, SettingValue::Str("synth".into()));
    assert_eq!(d1.value.as_sym_or_str(), Some("synth"));

    let d2 = parse_set_call("test.rbst", src, &calls[2]).unwrap();
    assert_eq!(d2.value, SettingValue::Int(16));
    assert_eq!(d2.value.as_int(), Some(16));

    let d3 = parse_set_call("test.rbst", src, &calls[3]).unwrap();
    assert_eq!(d3.value, SettingValue::Float(0.75));
    assert!((d3.value.as_float().unwrap() - 0.75).abs() < 1e-9);

    let d4 = parse_set_call("test.rbst", src, &calls[4]).unwrap();
    assert_eq!(d4.value, SettingValue::Bool(true));
    assert_eq!(d4.value.as_bool(), Some(true));

    // Malformed cases produce E-DSL-SET
    for bad in [
        "set :only_one",
        "set 123, :val",
        "set :bad_val, [1, 2]",
        "set :a, :b, extra: 1",
        "set(:a, :b) { foo }",
    ] {
        let p = ParsedFile::parse("bad.rbst", bad).unwrap();
        let cs = p.top_level_calls().unwrap();
        let err = parse_set_call("bad.rbst", bad, &cs[0]).unwrap_err();
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some("E-DSL-SET"),
            "expected E-DSL-SET for `{bad}`, got {err}"
        );
    }
}

#[test]
fn prism_dsl_parses_include_directives_and_extractors() {
    let src = r#"
rust_file "src/extra.rs", as: :extra_mod
rust_file "src/plain.rs"
use_dsl "parts/common.rbst"
use_bindings :midi_bind
port :clock, "out", label: "Main", kind: :midi, ch: 2, port_num: 1024, active: true, tags: %w[a b]
"#;
    let parsed = ParsedFile::parse("app.rbst", src).unwrap();
    let calls = parsed.top_level_calls().unwrap();

    let (rf_path, rf_alias, _) = parse_rust_file_call("app.rbst", src, &calls[0]).unwrap();
    assert_eq!(rf_path, "src/extra.rs");
    assert_eq!(rf_alias.as_deref(), Some("extra_mod"));

    let (rf_path2, rf_alias2, _) = parse_rust_file_call("app.rbst", src, &calls[1]).unwrap();
    assert_eq!(rf_path2, "src/plain.rs");
    assert_eq!(rf_alias2, None);

    let (dsl_path, _) = parse_use_dsl_call("app.rbst", src, &calls[2]).unwrap();
    assert_eq!(dsl_path, "parts/common.rbst");

    let (bind_name, _) = parse_use_bindings_call("app.rbst", src, &calls[3]).unwrap();
    assert_eq!(bind_name, "midi_bind");

    let c = &calls[4];
    assert_eq!(req_pos_sym_or_str("app.rbst", src, c, 0, "port name", "E-PORT").unwrap(), "clock");
    assert_eq!(req_pos_str("app.rbst", src, c, 1, "direction", "E-PORT").unwrap(), "out");
    assert_eq!(req_kw_str("app.rbst", src, c, "label", "E-PORT").unwrap(), "Main");
    assert_eq!(opt_kw_str("app.rbst", src, c, "missing", "E-PORT").unwrap(), None);
    assert_eq!(req_kw_sym_or_str("app.rbst", src, c, "kind", "E-PORT").unwrap(), "midi");
    assert_eq!(opt_kw_sym_or_str("app.rbst", src, c, "kind", "E-PORT").unwrap().as_deref(), Some("midi"));
    assert_eq!(opt_kw_int("app.rbst", src, c, "ch", "E-PORT").unwrap(), Some(2));
    assert_eq!(opt_kw_u16("app.rbst", src, c, "port_num", "E-PORT").unwrap(), Some(1024));
    assert_eq!(opt_kw_bool("app.rbst", src, c, "active", "E-PORT").unwrap(), Some(true));
    assert_eq!(
        opt_kw_str_list("app.rbst", src, c, "tags", "E-PORT").unwrap(),
        Some(vec!["a".to_string(), "b".to_string()])
    );
    reject_unknown_kws(
        "app.rbst",
        src,
        c,
        &["label", "kind", "ch", "port_num", "active", "tags"],
        "E-KW",
    )
    .unwrap();

    // Unknown kw produces suggestion diagnostic
    let bad_kw = "port :x, labl: \"typo\"";
    let bp = ParsedFile::parse("typo.rbst", bad_kw).unwrap();
    let bc = bp.top_level_calls().unwrap();
    let err = reject_unknown_kws("typo.rbst", bad_kw, &bc[0], &["label", "kind"], "E-KW").unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-KW"));
    assert!(err.suggestions.contains(&"label".to_string()));

    // Out-of-range u16 fails cleanly
    let bad_u16 = "port :x, port_num: 70000";
    let up = ParsedFile::parse("u16.rbst", bad_u16).unwrap();
    let uc = up.top_level_calls().unwrap();
    let uerr = opt_kw_u16("u16.rbst", bad_u16, &uc[0], "port_num", "E-U16").unwrap_err();
    assert!(uerr.diagnostics[0].message.contains("out of range"));

    // parse_string_array refuses non-string elements
    let bad_arr = "port :x, tags: [:ok, 42]";
    let ap = ParsedFile::parse("arr.rbst", bad_arr).unwrap();
    let ac = ap.top_level_calls().unwrap();
    let arr_node = ac[0].kw_get("tags").unwrap();
    assert!(parse_string_array("arr.rbst", bad_arr, arr_node, "tags", "E-ARR").is_err());
}

#[test]
fn prism_dsl_block_calls_extracts_children_and_refuses_non_calls() {
    let ok_src = r#"
group :main do
  item :a
  item :b, count: 2
end
"#;
    let parsed = ParsedFile::parse("ok.rbst", ok_src).unwrap();
    let calls = parsed.top_level_calls().unwrap();
    let kids = block_calls(&calls[0], "ok.rbst", ok_src).unwrap();
    assert_eq!(kids.len(), 2);
    assert_eq!(kids[0].name, "item");
    assert_eq!(kids[1].name, "item");

    let bad_src = r#"
group :bad do
  x = 1
end
"#;
    let bad_parsed = ParsedFile::parse("bad.rbst", bad_src).unwrap();
    let bad_calls = bad_parsed.top_level_calls().unwrap();
    assert!(block_calls(&bad_calls[0], "bad.rbst", bad_src).is_err());
}

#[test]
fn emit_rust_builds_warning_free_module_and_compiles_with_rustc() {
    let src = RustModule::new()
        .header("Generated foundation check module.")
        .inner_attr("forbid(unsafe_code)")
        .items(|w: &mut RustWriter| {
            RustStruct::new("PacketHeader")
                .doc("C-layout packet header.")
                .derives(["Debug", "Clone", "Copy", "PartialEq", "Eq"])
                .repr("C")
                .pub_field("version", "u8")
                .pub_field("length", "u16")
                .emit(w);
            w.blank();
            RustEnum::new("Event")
                .derives(["Debug", "Clone", "PartialEq", "Eq"])
                .variant(RustVariant::unit("Tick"))
                .variant(RustVariant::tuple("NoteOn", ["u8", "u8"]))
                .variant(RustVariant::struct_variant(
                    "Header",
                    vec![RustField::new("hdr", "PacketHeader")],
                ))
                .emit(w);
            w.blank();
            RustFn::new("event_weight")
                .doc("Compute deterministic event weight.")
                .param("ev", "&Event")
                .ret("u32")
                .emit_with_body(w, |w| {
                    RustMatch::new("ev")
                        .arm("Event::Tick", "1")
                        .arm("Event::NoteOn(note, vel)", "(*note as u32) + (*vel as u32)")
                        .arm_block("Event::Header { hdr }", "(hdr.version as u32) + (hdr.length as u32)")
                        .emit(w);
                });
        })
        .emit();

    assert!(src.contains("#![forbid(unsafe_code)]"));
    assert!(src.contains("#[repr(C)]"));

    let mut files = BTreeMap::new();
    files.insert("src/lib.rs".to_string(), src);
    check_crate_with_stubs("emit_rust_smoke", &files, "src/lib.rs", "lib", &[])
        .expect("emitted Rust module must compile cleanly under rustc -D warnings");
}

#[test]
fn emit_rust_compose_mode_strips_inner_attrs_and_rewrites_local_crate_imports() {
    let standalone = RustModule::new()
        .inner_attr("forbid(unsafe_code)")
        .inner_attr("allow(\n    clippy::all,\n)")
        .compose_mode(true)
        .local_mods(["proto", "runtime"])
        .use_path("crate::proto::Frame")
        .use_path("crate::{proto, runtime}")
        .use_path("crate::external::KeepMe")
        .items(|w| {
            w.line("// crate::proto stays untouched in comments");
            w.line("pub const NOTE: &str = \"crate::proto stays untouched in strings\";");
            w.line("pub type F = crate::proto::Frame;");
        })
        .emit();

    assert!(!standalone.contains("#![forbid"));
    assert!(!standalone.contains("clippy::all"));
    assert!(standalone.contains("use super::proto::Frame;"));
    assert!(standalone.contains("use super::{proto, runtime};"));
    assert!(standalone.contains("use crate::external::KeepMe;"));
    assert!(standalone.contains("// crate::proto stays untouched in comments"));
    assert!(standalone.contains("\"crate::proto stays untouched in strings\""));
    assert!(standalone.contains("pub type F = super::proto::Frame;"));

    // Direct helper checks
    let stripped = strip_inner_crate_attrs("#![forbid(unsafe_code)]\npub fn f() {}\n");
    assert_eq!(stripped, "pub fn f() {}\n");
    let rewritten = rewrite_crate_root_imports(
        "use crate::proto::A; use my_crate::proto::B; use crate::other::C;",
        &["proto"],
    );
    assert_eq!(
        rewritten,
        "use super::proto::A; use my_crate::proto::B; use crate::other::C;"
    );
}

fn sample_stub_chain() -> Vec<StubCrate> {
    let stub_a = StubCrate::new(
        "stub_a",
        r#"
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MidiTick(pub u32);
pub fn make_tick(v: u32) -> MidiTick { MidiTick(v) }
"#,
    );
    let stub_b = StubCrate::new(
        "stub_b",
        r#"
pub fn advance(t: stub_a::MidiTick, delta: u32) -> stub_a::MidiTick {
    stub_a::MidiTick(t.0 + delta)
}
"#,
    )
    .with_dep("stub_a");
    vec![stub_a, stub_b]
}

fn sample_multifile_crate(runtime_import: &str) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    files.insert(
        "src/lib.rs".to_string(),
        r#"#![forbid(unsafe_code)]
pub mod proto;
pub mod runtime;
"#
        .to_string(),
    );
    files.insert(
        "src/proto.rs".to_string(),
        r#"pub struct Step {
    pub delta: u32,
}
"#
        .to_string(),
    );
    files.insert(
        "src/runtime.rs".to_string(),
        format!(
            r#"{runtime_import}

pub fn step_once(base: u32, s: &Step) -> u32 {{
    let t = stub_a::make_tick(base);
    stub_b::advance(t, s.delta).0
}}

#[cfg(test)]
mod tests {{
    use super::*;
    #[test]
    fn steps_forward() {{
        assert_eq!(step_once(10, &Step {{ delta: 5 }}), 15);
    }}
}}
"#
        ),
    );
    files
}

#[test]
fn runtime_check_compiles_multifile_crate_standalone_composed_and_runs_tests() {
    let stubs = sample_stub_chain();
    let files = sample_multifile_crate("use super::proto::Step;");

    check_crate_with_stubs("rt_ok", &files, "src/lib.rs", "lib", &stubs)
        .expect("standalone crate with 2-stub chain should compile under -D warnings");
    check_composed_module_with_stubs("rt_ok", "midi_part", &files, &stubs)
        .expect("composed module with super:: import should compile under -D warnings");
    run_tests_with_stubs("rt_ok_tests", &files, "src/lib.rs", &stubs)
        .expect("compiled unit tests against stubs should pass");
}

#[test]
fn runtime_check_fails_on_type_mismatch_and_unused_warning() {
    let stubs = sample_stub_chain();

    // Type mismatch
    let mut bad_type = sample_multifile_crate("use super::proto::Step;");
    bad_type.insert(
        "src/runtime.rs".to_string(),
        "use super::proto::Step;\npub fn broken(s: &Step) -> u32 { stub_b::advance(s.delta, 1).0 }\n"
            .to_string(),
    );
    let err = check_crate_with_stubs("rt_bad_type", &bad_type, "src/lib.rs", "lib", &stubs)
        .unwrap_err();
    assert!(
        err.contains("mismatched types") || err.contains("E0308"),
        "expected real rustc type error, got:\n{err}"
    );

    // Unused variable warning rejected under -D warnings
    let mut bad_warn = sample_multifile_crate("use super::proto::Step;");
    bad_warn.insert(
        "src/runtime.rs".to_string(),
        "use super::proto::Step;\npub fn warn_fn(s: &Step) -> u32 { let unused_x = 1; s.delta }\n"
            .to_string(),
    );
    let werr = check_crate_with_stubs("rt_bad_warn", &bad_warn, "src/lib.rs", "lib", &stubs)
        .unwrap_err();
    assert!(
        werr.contains("unused_variables") || werr.contains("unused variable"),
        "expected -D warnings unused variable failure, got:\n{werr}"
    );
}

#[test]
fn runtime_check_composed_catches_crate_root_import_in_runtime_rs() {
    let stubs = sample_stub_chain();
    let files = sample_multifile_crate("use crate::proto::Step;");

    // Standalone compiles because `crate::proto` resolves at crate root...
    check_crate_with_stubs("rt_crate_root", &files, "src/lib.rs", "lib", &stubs)
        .expect("standalone crate::proto should compile");

    // ...but composed embedding catches the broken `use crate::proto`!
    let err = check_composed_module_with_stubs("rt_crate_root", "midi_part", &files, &stubs)
        .unwrap_err();
    assert!(
        err.contains("unresolved import") || err.contains("E0432") || err.contains("proto"),
        "expected composed unresolved import error, got:\n{err}"
    );
}
