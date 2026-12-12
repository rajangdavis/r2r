use r2r_gpui::emit::{files as emit_full_files, state_crate_files};
use r2r_gpui::{
    compile, compile_with_links, ConnectedModule, ConnectedOp, ConnectedParam, ConnectedProtocol,
    ConnectedTy,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "r2r_gpui_state_smoke_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(par) = p.parent() {
            std::fs::create_dir_all(par).expect("create parent");
        }
        std::fs::write(&p, content).expect("write file");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn compile_and_run_headless_crate(tag: &str, files: &BTreeMap<String, String>) -> String {
    let dir = TempDir::new(tag);
    for (rel, content) in files {
        dir.write(rel, content);
    }
    let lib_rs = dir.0.join("src/lib.rs");
    let bin = dir.0.join(format!("{tag}_tests"));

    let compile_out = Command::new("rustc")
        .args([
            "--edition=2021",
            "--test",
            "-D",
            "warnings",
            "--crate-name",
            "gpui_state_smoke",
            "-o",
        ])
        .arg(&bin)
        .arg(&lib_rs)
        .output()
        .expect("invoke rustc");

    assert!(
        compile_out.status.success(),
        "rustc --test -D warnings failed for {tag}:\nSTDOUT:\n{}\nSTDERR:\n{}\n--- state.rs ---\n{}\n--- laws.rs ---\n{}",
        String::from_utf8_lossy(&compile_out.stdout),
        String::from_utf8_lossy(&compile_out.stderr),
        files.get("src/state.rs").map(String::as_str).unwrap_or(""),
        files.get("src/laws.rs").map(String::as_str).unwrap_or(""),
    );

    let run_out = Command::new(&bin).output().expect("run compiled law test binary");
    let stdout = String::from_utf8_lossy(&run_out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&run_out.stderr).into_owned();
    assert!(
        run_out.status.success(),
        "headless law test binary failed for {tag}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
    stdout
}

#[test]
fn emits_and_runs_multifile_state_bindings_connected_and_laws_under_deny_warnings() {
    let dir = TempDir::new("src_app");
    dir.write(
        "bindings/synth_io.rs",
        "#![allow(dead_code)]\npub fn format_hex(v: i64) -> String { format!(\"{:02X}\", v) }\npub fn push_cc(_ch: i64, _cc: i64) {}\n",
    );
    dir.write(
        "bindings/synth_io.rb",
        r#"module SynthIo
  extend T::Sig
  extend GpuiDsl::BindingDsl
  rust_file "synth_io.rs", as: :synth_rt

  rust 'synth_rt::format_hex(v)'
  sig { params(v: I64).returns(String) }
  def self.hex_byte(v) = format("%02X", v)
  example :hex_byte, 127, expect: "7F"
  example :hex_byte, 0, expect: "00"

  rust "synth_rt::push_cc(ch, cc)", effect: true
  sig { params(ch: I64, cc: I64).void }
  def self.send_cc(ch, cc) = nil
end
"#,
    );
    dir.write(
        "parts/notes.rbst",
        r#"fragment dsl: :ui do
  record :Note, key: :id do
    field :id, :i64
    field :title, :string
    field :pinned, :bool
  end

  state do
    list :notes, of: :Note
    derive :pinned_count, :i64 do
      @notes.count { |n| n.pinned }
    end
  end

  action :add_note, id: :i64, title: :string do
    @notes.put(Note.new(id: id, title: title.strip, pinned: true))
  end

  action :unpin, id: :i64 do
    @notes[id].pinned = false
  end

  action :drop_note, id: :i64 do
    @notes.delete(id)
  end
end
"#,
    );

    let root_src = r#"ui "studio_pad" do
  require_relative "parts/notes"
  use_bindings :synth_io

  state do
    field :gain, :i64, default: 64
    field :badge, :string, default: ""
    derive :gain_hex, :string do
      SynthIo.hex_byte(@gain)
    end
  end

  init do
    3.times do |i|
      @notes << Note.new(id: i + 1, title: "Seed #{i + 1}", pinned: i == 0)
    end
    SynthIo.send_cc(1, 7)
  end

  action :set_gain, v: :i64 do
    @gain = v.clamp(0, 127)
    @badge = @gain.to_s.rjust(3, "0")
    SynthIo.send_cc(1, @gain)
  end

  action :sync_vault, path: :string do
    Vault.open(path, then: :on_loaded)
  end

  action :on_loaded, body: :string do
    @badge = body
  end

  view :Main do
    column :size_full do
      text @gain_hex
    end
  end

  law :init_seeds_notes_and_emits_effect do
    assert_eq @notes.size, 3
    assert_eq @pinned_count, 1
    assert sent?(:SynthIo, :send_cc)
  end

  law :gain_clamps_and_formats_hex, forall: :i64, cases: 16 do |v|
    send :set_gain, v
    assert @gain >= 0 && @gain <= 127
    assert_eq @gain_hex.chars.count, 2
  end

  law :vault_sync_pushes_connected_effect do
    send :sync_vault, "patch.json"
    assert sent?(:Vault, :open)
  end

  law :notes_crud_updates_derived_count, forall: :Note, cases: 12 do |title|
    before = @pinned_count
    send :add_note, 99, title
    assert @notes.key?(99)
    assert_eq @pinned_count, before + 1
    send :unpin, 99
    assert_eq @pinned_count, before
    send :drop_note, 99
    assert !@notes.key?(99)
  end
end
"#;
    let root_path = dir.write("studio_pad.rbst", root_src);

    let mut ops = BTreeMap::new();
    ops.insert(
        "open".to_string(),
        ConnectedOp {
            name: "open".to_string(),
            operation: "open".to_string(),
            params: vec![ConnectedParam {
                name: "path".to_string(),
                ty: ConnectedTy::String,
                optional: false,
            }],
            client_mod: "vault_client".to_string(),
        },
    );
    let links = vec![ConnectedModule {
        provider: "vault".to_string(),
        module_name: "Vault".to_string(),
        client_mod: "vault_client".to_string(),
        protocol: ConnectedProtocol::Mcp,
        command: Vec::new(),
        ops,
    }];

    let ir = compile_with_links(&root_path.to_string_lossy(), root_src, &links)
        .expect("multi-file GPUI app must compile");
    let files = state_crate_files(&ir);

    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("src/lib.rs"));
    assert!(files.contains_key("src/types.rs"));
    assert!(files.contains_key("src/bindings.rs"));
    assert!(files.contains_key("src/state.rs"));
    assert!(files.contains_key("src/laws.rs"));
    assert!(!files["Cargo.toml"].contains("gpui ="));

    let out = compile_and_run_headless_crate("studio_pad", &files);
    assert!(out.contains("law_init_seeds_notes_and_emits_effect ... ok"), "out={out}");
    assert!(out.contains("law_gain_clamps_and_formats_hex ... ok"), "out={out}");
    assert!(out.contains("law_vault_sync_pushes_connected_effect ... ok"), "out={out}");
    assert!(out.contains("law_notes_crud_updates_derived_count ... ok"), "out={out}");
    assert!(out.contains("binding_synth_io_hex_byte_example_1 ... ok"), "out={out}");
    assert!(out.contains("binding_synth_io_hex_byte_example_2 ... ok"), "out={out}");
}

#[test]
fn real_inbox_fixture_compiles_and_passes_all_laws_headlessly() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/fixtures/gpui_dsl/examples/inbox.rbst");
    let src = std::fs::read_to_string(&path).expect("read inbox.rbst");
    let ir = compile(&path.to_string_lossy(), &src).expect("compile inbox.rbst");
    let files = state_crate_files(&ir);
    let out = compile_and_run_headless_crate("inbox", &files);
    assert!(out.contains("law_mark_all_read_clears_the_count ... ok"), "out={out}");
    assert!(out.contains("law_toggling_twice_changes_nothing ... ok"), "out={out}");
    assert!(out.contains("law_a_new_thread_is_unread_and_counted ... ok"), "out={out}");
}

#[test]
fn review_hardening_cargo_toml_connected_only_and_unused_action_params() {
    let dir = TempDir::new("cargo_hardening");
    dir.write("local_dep/Cargo.toml", "[package]\nname = \"local_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    dir.write(
        "bindings/alpha.rb",
        r#"module Alpha
  extend T::Sig
  extend GpuiDsl::BindingDsl
  crate "serde_json", "1"
  crate "local_dep", path: "../local_dep"
  rust "x + 1"
  sig { params(x: I64).returns(I64) }
  def self.inc(x) = x + 1
end
"#,
    );
    dir.write(
        "bindings/beta.rb",
        r#"module Beta
  extend T::Sig
  extend GpuiDsl::BindingDsl
  crate "serde_json", "1"
  rust "x + 2"
  sig { params(x: I64).returns(I64) }
  def self.inc2(x) = x + 2
end
"#,
    );
    let cargo_src = r#"ui "cargo_check" do
  use_bindings :alpha
  use_bindings :beta
  view :Main do
    text "ok"
  end
end
"#;
    let cargo_path = dir.write("cargo_check.rbst", cargo_src);
    let cargo_ir = compile(&cargo_path.to_string_lossy(), cargo_src).expect("compile cargo_check");
    let cargo_toml = &emit_full_files(&cargo_ir)["Cargo.toml"];
    assert_eq!(cargo_toml.matches("serde_json = \"1\"").count(), 1, "cargo_toml=\n{cargo_toml}");
    assert!(cargo_toml.contains("local_dep = { path = "), "cargo_toml=\n{cargo_toml}");
    assert!(!cargo_toml.contains("\"\\\"1\\\"\""), "must not double-quote version: {cargo_toml}");

    let conn_src = r#"ui "conn_only" do
  record :Item, key: :id do
    field :id, :i64
    field :label, :string
  end
  state do
    field :mask, :i64, default: 0x1f
    field :tag, :string, default: 'init'
    list :items, of: :Item
  end
  action :touch, v: :i64, a: :i64 do
    @mask = 0x2a
    @items << Item.new(id: 1, label: "one")
    @items[1].label = "updated"
    Remote.ping("ok")
  end
  view :Main do
    text @tag
  end
  law :connected_only_and_defaults_work do
    assert_eq @mask, 31
    assert_eq @tag, "init"
    send :touch, 9, 8
    assert_eq @mask, 42
    assert_eq @items[1].label, "updated"
    assert sent?(:Remote, :ping)
  end
end
"#;
    let mut ops = BTreeMap::new();
    ops.insert(
        "ping".to_string(),
        ConnectedOp {
            name: "ping".to_string(),
            operation: "ping".to_string(),
            params: vec![ConnectedParam {
                name: "msg".to_string(),
                ty: ConnectedTy::String,
                optional: false,
            }],
            client_mod: "remote_client".to_string(),
        },
    );
    let links = vec![ConnectedModule {
        provider: "remote".to_string(),
        module_name: "Remote".to_string(),
        client_mod: "remote_client".to_string(),
        protocol: ConnectedProtocol::Mcp,
        command: Vec::new(),
        ops,
    }];
    let conn_ir = compile_with_links("conn_only.rbst", conn_src, &links).expect("compile conn_only");
    let conn_files = state_crate_files(&conn_ir);
    assert!(!conn_files.contains_key("src/bindings.rs"));
    let out = compile_and_run_headless_crate("conn_only", &conn_files);
    assert!(out.contains("law_connected_only_and_defaults_work ... ok"), "out={out}");
}

#[test]
fn sent_one_arg_clipboard_appearance_after_and_dispatch_hygiene_under_deny_warnings() {
    let dir = TempDir::new("sent_one_arg");
    dir.write(
        "bindings/midi.rs",
        "#![allow(dead_code)]\npub fn send_cc(_port: &str, _ch: i64, _cc: i64, _val: i64) {}\n",
    );
    dir.write(
        "bindings/midi.rb",
        r#"module Midi
  extend T::Sig
  extend GpuiDsl::BindingDsl
  rust_file "midi.rs", as: :midi_rt

  rust "midi_rt::send_cc(port, ch, cc, val)", effect: true
  sig { params(port: String, ch: I64, cc: I64, val: I64).void }
  def self.send_cc(port, ch, cc, val) = nil
end
"#,
    );
    let src = r#"ui "fx_rack" do
  use_bindings :midi
  clipboard

  state do
    field :level, :i64, default: 100
    field :toast, :bool, default: false
    field :tag, :string, default: ""
  end

  action :fire_cc do
    Midi.send_cc("Out", 2, 18, @level)
  end

  action :copy_bundle, bundle: :string do
    Clipboard.write(bundle)
  end

  action :switch_mode, mode: :string do
    set_appearance mode
  end

  action :show_toast do
    @toast = true
    after(250, :hide_toast)
    after(500, [:set_level, 42])
  end

  action :hide_toast do
    @toast = false
  end

  action :set_level, v: :i64 do
    @level = v
  end

  action :unused_param_hygiene, unused_x: :i64, unused_title: :string do
    @tag = "unused_title"
  end

  view :Main do
    text @tag
  end

  law :one_arg_sent_checks_exact_midi_args do
    send :fire_cc
    assert sent?(Midi.send_cc("Out", 2, 18, 100))
    assert !sent?(Midi.send_cc("Out", 2, 18, 99))
    assert !sent?(Midi.send_cc("Other", 2, 18, 100))
  end

  law :clipboard_and_appearance_and_after_effects do
    bundle = "patch-v1"
    send :copy_bundle, bundle
    send :switch_mode, "dark"
    send :show_toast
    send :unused_param_hygiene, 7, "ignored"
    assert sent?(Clipboard.write(bundle))
    assert !sent?(Clipboard.write("other"))
    assert sent?(set_appearance("dark"))
    assert !sent?(set_appearance("light"))
    assert sent?(after(250, :hide_toast))
    assert sent?(after(500, [:set_level, 42]))
    assert !sent?(after(999, :hide_toast))
    assert_eq @tag, "unused_title"
  end
end
"#;
    let root_path = dir.write("fx_rack.rbst", src);
    let ir = compile(&root_path.to_string_lossy(), src).expect("fx_rack must compile");
    let files = state_crate_files(&ir);
    assert!(
        !files["src/state.rs"].contains("unused_variables"),
        "dispatch & helpers must not need #[allow(unused_variables)]:\n{}",
        files["src/state.rs"]
    );
    let out = compile_and_run_headless_crate("fx_rack", &files);
    assert!(out.contains("law_one_arg_sent_checks_exact_midi_args ... ok"), "out={out}");
    assert!(out.contains("law_clipboard_and_appearance_and_after_effects ... ok"), "out={out}");
}

#[test]
fn bitmask_gated_recompute_derives_skips_unrelated_and_chains_fixed_point() {
    let src = r##"ui "derive_mask" do
  state do
    field :a, :i64, default: 1
    field :b, :i64, default: 10
    derive :a_quad, :i64 do
      @a_double * 2
    end
    derive :a_double, :i64 do
      @a * 2
    end
    derive :b_double, :i64 do
      @b * 2
    end
  end

  action :set_a, v: :i64 do
    @a = v
  end

  view :Main do
    text "#{@a_quad}"
  end

  law :dispatch_chains_derives_in_reverse_order do
    assert_eq @a_double, 2
    assert_eq @a_quad, 4
    assert_eq @b_double, 20
    send :set_a, 5
    assert_eq @a_double, 10
    assert_eq @a_quad, 20
    assert_eq @b_double, 20
  end
end
"##;
    let ir = compile("derive_mask.rbst", src).expect("derive_mask must compile");
    let mut files = state_crate_files(&ir);
    files.get_mut("src/laws.rs").unwrap().push_str(
        r#"
#[test]
fn recompute_derives_for_gates_by_bitmask() {
    let mut st = State::new();
    assert_eq!(st.a_double, 2);
    assert_eq!(st.a_quad, 4);
    assert_eq!(st.b_double, 20);

    st.b = 99;
    let d0 = st.recompute_derives_for(F_A);
    assert_eq!(d0, 0);
    assert_eq!(st.b_double, 20, "b_double must be skipped when only F_A is dirty");

    st.a = 5;
    let d1 = st.recompute_derives_for(F_A);
    assert_eq!(st.a_double, 10);
    assert_eq!(st.a_quad, 20);
    assert_eq!(st.b_double, 20);
    assert_eq!(d1, F_A_DOUBLE | F_A_QUAD);

    let d2 = st.recompute_derives_for(F_B);
    assert_eq!(st.b_double, 198);
    assert_eq!(d2, F_B_DOUBLE);

    assert_eq!(st.recompute_derives_for(0), 0);
}
"#,
    );
    let out = compile_and_run_headless_crate("derive_mask", &files);
    assert!(out.contains("law_dispatch_chains_derives_in_reverse_order ... ok"), "out={out}");
    assert!(out.contains("recompute_derives_for_gates_by_bitmask ... ok"), "out={out}");
}

#[test]
fn fail_callback_math_contrast_string_methods_and_composed_laws_run_headlessly() {
    let dir = TempDir::new("fail_math_laws");
    dir.write(
        "bindings/hex_util.rb",
        r#"module HexUtil
  extend T::Sig
  extend GpuiDsl::BindingDsl
  rust 'format!("{:02X}", v)'
  sig { params(v: I64).returns(String) }
  def self.byte(v) = format("%02X", v)
  example :byte, 255, expect: "FF"
end
"#,
    );
    let src = r##"ui "math_fail_demo" do
  use_bindings :hex_util

  theme do
    color :background, 0xf0fff0
    color :foreground, 0x000000
  end

  state do
    field :cursor, :i64, default: 0
    field :status, :string, default: ""
    field :angle_sum, :i64, default: 0
    derive :wcag_ok, :bool do
      contrast(@foreground, @background) >= 4.5
    end
  end

  action :set_appearance, mode: :string do
    @background = mode == "dark" ? 0x000000 : 0xf0fff0
    @foreground = mode == "dark" ? 0xffffff : 0x000000
  end

  action :poll_remote, tag: :string do
    Remote.watch(@cursor, [tag], then: :on_ok, fail: :on_fail)
  end

  action :on_ok, msg: :string do
    if msg.start_with?("ok:")
      parts = msg.split(":")
      @status = parts.join("-")
    end
  end

  action :on_fail, err: :string do
    @status = err.end_with?("!") ? err.strip : err
  end

  action :compute_trig do
    @angle_sum = (sin(0.0) + cos(0.0) + sqrt(9.0)).round
  end

  view :Main do
    text @status
  end

  law :fail_kwarg_math_contrast_and_methods do
    set_appearance "dark"
    compute_trig
    poll_remote "live"
    on_ok "ok:ready"
    @background == 0x000000 && @wcag_ok && @angle_sum == 4 &&
      @status == "ok-ready" &&
      HexUtil.byte(255) == "FF" &&
      sent?(Remote.watch(0, ["live"])) &&
      sent?(Remote.watch(0, ["live"], then: :on_ok)) &&
      sent?(Remote.watch(0, ["live"], then: :on_ok, fail: :on_fail)) &&
      !sent?(Remote.watch(0, ["live"], fail: :wrong_cb))
  end
end
"##;
    let app_path = dir.write("math_fail_demo.rbst", src);
    let mut ops = BTreeMap::new();
    ops.insert(
        "watch".to_string(),
        ConnectedOp {
            name: "watch".to_string(),
            operation: "watch".to_string(),
            params: vec![
                ConnectedParam { name: "cursor".to_string(), ty: ConnectedTy::I64, optional: false },
                ConnectedParam { name: "tags".to_string(), ty: ConnectedTy::StringList, optional: false },
            ],
            client_mod: "remote_client".to_string(),
        },
    );
    let links = vec![ConnectedModule {
        provider: "remote".to_string(),
        module_name: "Remote".to_string(),
        client_mod: "remote_client".to_string(),
        protocol: ConnectedProtocol::Mcp,
        command: Vec::new(),
        ops,
    }];
    let ir = compile_with_links(&app_path.to_string_lossy(), src, &links)
        .expect("math_fail_demo must compile");

    // 1. Standalone headless crate execution
    let files = state_crate_files(&ir);
    let out = compile_and_run_headless_crate("math_fail_standalone", &files);
    assert!(out.contains("law_fail_kwarg_math_contrast_and_methods ... ok"), "out={out}");
    assert!(out.contains("binding_hex_util_byte_example_1 ... ok"), "out={out}");

    // 2. Composed-style nested module execution (verifies emit_laws_rs_for(&ir, true) with super::!)
    let mut nested = BTreeMap::new();
    nested.insert("src/lib.rs".to_string(), "pub mod app_part;
".to_string());
    nested.insert(
        "src/app_part/mod.rs".to_string(),
        "pub mod types;
pub mod bindings;
pub mod state;
#[cfg(test)]
mod laws;
".to_string(),
    );
    nested.insert("src/app_part/types.rs".to_string(), files["src/types.rs"].clone());
    nested.insert(
        "src/app_part/bindings.rs".to_string(),
        files["src/bindings.rs"].replace("crate::types", "super::types").replace("crate::bindings", "super::bindings").replace("crate::state", "super::state"),
    );
    nested.insert(
        "src/app_part/state.rs".to_string(),
        files["src/state.rs"].replace("crate::types", "super::types").replace("crate::bindings", "super::bindings").replace("crate::state", "super::state"),
    );
    nested.insert("src/app_part/laws.rs".to_string(), r2r_gpui::emit::laws::emit_laws_rs_for(&ir, true));
    let nested_out = compile_and_run_headless_crate("math_fail_composed_laws", &nested);
    assert!(nested_out.contains("app_part::laws::law_fail_kwarg_math_contrast_and_methods ... ok"), "out={nested_out}");
    assert!(nested_out.contains("app_part::laws::binding_hex_util_byte_example_1 ... ok"), "out={nested_out}");
}

#[test]
fn theme_helpers_interp_escapes_scoped_locals_ordered_list_and_typed_list_effects() {
    let src = r###"ui "workbench" do
  record :Node, key: :id do
    field :id, :string
    field :open, :bool
  end

  theme stored: true do
    color :bg, 0x0b120b
    color :fg, 0x0cdc4a
    size :font_size, 16
  end

  state do
    list :nodes, of: :Node
    field :order_out, :string, default: ""
    field :hex_out, :string, default: ""
    field :esc_out, :string, default: ""
    field :found, :i64, default: 0
  end

  action :exercise do
    # 1. Insertion-order KeyedList with non-alphabetical string keys + self-ref toggle
    @nodes << Node.new(id: "root", open: true)
    @nodes << Node.new(id: "root/z", open: false)
    @nodes << Node.new(id: "root/a", open: true)
    @nodes["root/z"].open = !@nodes["root/z"].open
    acc = ""
    @nodes.each do |n|
      acc = (acc == "" ? n.id : "#{acc},#{n.id}")
    end
    @order_out = acc

    # 2. Theme helpers + hex + to_s(16) + rjust + delete_prefix/delete_suffix
    raw = "#112233.hex".delete_prefix("#").delete_suffix(".hex")
    theme_set_color theme_color_name(0), raw.hex
    @hex_out = "##{theme_color("bg").to_s(16).rjust(6, "0")}"
    theme_invert
    theme_invert

    # 3. Interpolated string escape fidelity (no double-escaping of \t, \n, \", {})
    tag = "ok"
    @esc_out = "{\"tag\":\"#{tag}\"}\t1\n2"

    # 4. Sibling if-branch local reuse without scope leakage or unused_mut
    if true
      r = 10
      cand = r + 1
      @found = cand
    end
    if true
      r = 20
      cand = r + 2
      @found = cand
    end

    # 5. Typed i64_list / f64_list connected effect
    Remote.batch([1, 2, 3], [0.5, 1.5])
  end

  action :reset_all do
    theme_reset
  end

  law :all_runtime_edge_cases_pass do
    exercise
    after_ex = @order_out == "root,root/z,root/a" &&
               @nodes["root/z"].open &&
               @hex_out == "#112233" &&
               @bg == 0x112233 &&
               @esc_out == "{\"tag\":\"ok\"}\t1\n2" &&
               @found == 22 &&
               sent?(Remote.batch([1, 2, 3], [0.5, 1.5]))
    reset_all
    after_ex && @bg == 0x0b120b && @fg == 0x0cdc4a && @font_size == 16
  end
end
"###;

    let mut ops = BTreeMap::new();
    ops.insert(
        "batch".to_string(),
        ConnectedOp {
            name: "batch".to_string(),
            operation: "batch".to_string(),
            params: vec![
                ConnectedParam { name: "ids".to_string(), ty: ConnectedTy::I64List, optional: false },
                ConnectedParam { name: "weights".to_string(), ty: ConnectedTy::F64List, optional: false },
            ],
            client_mod: "remote_client".to_string(),
        },
    );
    let links = vec![ConnectedModule {
        provider: "remote".to_string(),
        module_name: "Remote".to_string(),
        client_mod: "remote_client".to_string(),
        protocol: ConnectedProtocol::Mcp,
        command: Vec::new(),
        ops,
    }];
    let ir = compile_with_links("workbench.rbst", src, &links).expect("workbench must compile");
    let files = state_crate_files(&ir);
    assert!(files["src/state.rs"].contains("ids: Vec<i64>"), "Effect must keep Vec<i64>");
    assert!(files["src/state.rs"].contains("weights: Vec<f64>"), "Effect must keep Vec<f64>");
    let out = compile_and_run_headless_crate("workbench_edge_cases", &files);
    assert!(out.contains("law_all_runtime_edge_cases_pass ... ok"), "out={out}");
}
