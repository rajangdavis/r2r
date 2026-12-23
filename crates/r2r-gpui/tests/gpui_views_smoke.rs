use crate::common;

use common::gpui_stub_crates;
use r2r_core::{check_composed_module_with_stubs, check_crate_with_stubs};
use r2r_gpui::emit::{self, part_files};
use r2r_gpui::{compile, compile_with_links, ConnectedModule, ConnectedOp, ConnectedParam, ConnectedProtocol, ConnectedTy};
use std::collections::BTreeMap;

#[test]
fn standalone_real_gpui_app_compiles_with_stubs_under_deny_warnings() {
    let src = r##"
ui "deck_studio", version: "0.2.0", title: "Deck Studio", width: 1280, height: 800 do
  clipboard

  record :Line, key: :id do
    field :id, :i64
    field :text, :string
  end

  theme :studio do
    color :background, 0x0b120b
    color :card, 0x162416
    color :foreground, 0x0cdc4a
    color :border, 0x264826
    size :radius, 8
  end

  state do
    field :gain, :i64, default: 64, stored: true
    field :scroll_row, :i64, default: 0
    field :show_modal, :bool, default: false
    list :lines, of: :Line
    derive :line_count, :i64 do
      @lines.size
    end
  end

  action :set_gain, v: :i64 do
    @gain = v
  end
  action :toggle_modal do
    @show_modal = !@show_modal
  end
  action :copy_gain do
    Clipboard.write("gain")
  end

  partial :meter_strip do |label, tint: :foreground|
    row :items_center, gap: 6 do
      text label, color: tint, text_size: 13
      dial_knob value: @gain, on_change: [:set_gain, 80]
    end
  end

  component :DialKnob do
    prop :value, :i64
    prop :max, :i64, default: 127
    state :dragging, :bool, default: false
    emits :i64
    computed :ratio, :f64 do
      value.to_f / max.to_f
    end
    on_mouse_down do |x|
      dragging = true
      pick x
    end
    on_drag do |x|
      pick x
    end
    on :pick do |x|
      frac = (x - left(:track)) / width(:track)
      emit (frac * max.to_f).to_i
    end
    column :items_center, ref: :track, w: 64, h: 64, bg: :card, rounded: :radius do
      text "#{value}", color: :foreground
    end
  end

  view :LineRow, row: :lines do |line|
    row :w_full, px: 8, py: 4 do
      text line.text, color: :foreground
    end
  end

  view :StatusBar, count: :i64 do
    row :w_full, :justify_between, p: 8, bg: :card do
      text "#{count}", color: :foreground
    end
  end

  view :MainDeck do
    column :size_full, bg: :background, p: 12, gap: 8, with: { foreground: 0x00ff88 } do
      row :w_full, :justify_between, :items_center do
        image "logos/brand.png", w: 48, h: 24
        svg "icons/knob.svg", size: 24, color: :foreground, rotate: 45, opacity: 0.9
        text "#{frame_ms}", text_size: 12, color: :foreground
        button "Copy", on_click: :copy_gain, px: 10, py: 4, bg: :card, rounded: :radius, hover: { bg: :border }
        button "Modal", on_click: :toggle_modal, px: 10, py: 4, bg: :card, rounded: :radius
      end
      meter_strip "Drive"
      3.times do |idx|
        text "#{idx}"
      end
      @lines.each do |it|
        text it.text
      end
      @lines.each virtual: true, item_height: 24, scroll_to: @scroll_row do |item|
        line_row item
      end
      status_bar count: @line_count
      if @show_modal
        dialog p: 16, bg: :card, rounded: :radius, border: 1, border_color: :border do
          text "Settings", font_bold: true
        end
      end
    end
  end

  window :MainDeck, title: "Deck Studio", width: 1280, height: 800
end
"##;
    let ir = compile("deck_studio.rbst", src).expect("standalone app compiles");
    let files = emit::files(&ir);

    assert!(files["Cargo.toml"].contains("gpui = \"0.2.2\""));
    assert!(files["Cargo.toml"].contains("serde ="));
    assert!(files["Cargo.toml"].contains("serde_json ="));
    assert!(files["src/views.rs"].contains("ScrollStrategy::Center"));
    assert!(files["src/views.rs"].contains("self.scroll_to_0.as_ref() != Some(&__st)"));
    assert!(files["src/views.rs"].contains("__vitems.iter().position("));
    assert!(files["src/views.rs"].contains("pub fn render_view_line_row(__render_ctx: &RenderCtx<'_>, line: &super::types::Line, __scope: &str)"));
    assert!(files["src/views.rs"].contains("(__start + __vix)"));
    assert!(files["src/views.rs"].contains("Vec::<gpui::AnyElement>::new()"));
    assert!(!files["src/views.rs"].contains("HashSet"));
    assert!(files["src/views.rs"].contains("#[inline(never)]"));
    assert!(files["src/views.rs"].contains("request_animation_frame"));
    assert!(files["src/runtime.rs"].contains("pub fn load_stored"));
    assert!(files["src/runtime.rs"].contains("pub fn save_stored"));
    assert!(files["src/runtime.rs"].contains("create_dir_all"));
    assert!(files["src/runtime.rs"].contains("std::process::id()"));
    assert!(files["src/components.rs"].contains("self.ref_left(\"track\")"));
    assert!(!files["src/components.rs"].contains("unsupported"));

    let stubs = gpui_stub_crates();
    check_crate_with_stubs("gpui_deck_studio", &files, "src/main.rs", "bin", &stubs)
        .expect("standalone GPUI 0.2.2 crate must compile under rustc -D warnings");

    let part = part_files(&ir);
    assert!(!part.mod_rs.contains("crate::state"));
    assert!(!part.mod_rs.contains("crate::types"));
    for (k, v) in &part.extra_files {
        assert!(!v.contains("crate::state"), "crate::state leaked in {k}");
        assert!(!v.contains("crate::types"), "crate::types leaked in {k}");
    }
    let mut part_crate = BTreeMap::new();
    part_crate.insert("src/lib.rs".to_string(), part.mod_rs);
    for (rel, body) in part.extra_files {
        part_crate.insert(format!("src/{rel}"), body);
    }
    check_composed_module_with_stubs("gpui_deck_part", "deck_part", &part_crate, &stubs)
        .expect("composed GPUI part must compile under rustc -D warnings");
}

#[test]
fn composed_gpui_mcp_part_compiles_with_store_client_under_deny_warnings() {
    let src = r##"
ui "vault_ui", version: "0.1.0", title: "Vault", width: 1024, height: 640 do
  record :Entry, key: :id do
    field :id, :i64
    field :name, :string
  end

  state do
    field :selected, :string, default: ""
    list :entries, of: :Entry
  end

  action :open_entry, path: :string do
    @selected = path
    Store.open(path)
  end

  view :VaultView do
    column :size_full, p: 12, gap: 8 do
      text @selected
      @entries.each virtual: true, item_height: 28 do |entry|
        button entry.name, on_click: [:open_entry, entry.name]
      end
    end
  end

  window :VaultView, title: "Vault", width: 1024, height: 640
end
"##;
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
            client_mod: "store_client".to_string(),
        },
    );
    let links = vec![ConnectedModule {
        provider: "store".to_string(),
        module_name: "Store".to_string(),
        client_mod: "store_client".to_string(),
        protocol: ConnectedProtocol::Mcp,
        command: Vec::new(),
        ops,
    }];

    let ir = compile_with_links("vault_ui.rbst", src, &links).expect("connected GPUI app compiles");
    let part = part_files(&ir);

    assert_eq!(part.deps.get("gpui").map(String::as_str), Some("\"0.2.2\""));
    assert!(part.deps.contains_key("tokio"));
    assert!(part.deps.contains_key("serde"));
    assert!(part.deps.contains_key("serde_json"));
    assert!(part.mod_rs.contains("--store-addr"));
    assert!(part.mod_rs.contains("crate::store_client::set_addr"));
    assert!(part.extra_files["runtime.rs"].contains("crate::store_client::open(__p_path)"));
    assert!(part.extra_files["views.rs"].contains("ScrollStrategy::Center"));
    assert!(!part.extra_files["views.rs"].contains("HashSet"));
    assert!(!part.extra_files["views.rs"].contains("request_animation_frame"));
    assert!(!part.mod_rs.contains("crate::state"));
    assert!(!part.mod_rs.contains("crate::types"));
    for (k, v) in &part.extra_files {
        assert!(!v.contains("crate::state"), "crate::state leaked in {k}");
        assert!(!v.contains("crate::types"), "crate::types leaked in {k}");
    }

    let mut composed_files = BTreeMap::new();
    composed_files.insert(
        "src/lib.rs".to_string(),
        "pub mod store_client;\npub mod vault_ui;\n".to_string(),
    );
    composed_files.insert(
        "src/store_client.rs".to_string(),
        "pub fn set_addr(_flag: Option<String>) {}\npub async fn open(_path: String) -> Result<String, String> { Ok(String::new()) }\n".to_string(),
    );
    composed_files.insert("src/vault_ui/mod.rs".to_string(), part.mod_rs);
    for (rel, body) in part.extra_files {
        composed_files.insert(format!("src/vault_ui/{rel}"), body);
    }

    let stubs = gpui_stub_crates();
    check_crate_with_stubs("gpui_vault_composed", &composed_files, "src/lib.rs", "lib", &stubs)
        .expect("composed GPUI + MCP part must compile under rustc -D warnings");
}

#[test]
fn real_gpui_022_parity_laws_assets_with_props_fail_and_zero_rust_file_binding() {
    let dir = std::env::temp_dir().join(format!("r2r_gpui_parity_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bindings")).unwrap();
    // Binding with ZERO rust_file and ZERO crate: delegates directly to external module path.
    std::fs::write(
        dir.join("bindings/audio_bus.rb"),
        r#"module AudioBus
  extend T::Sig
  extend GpuiDsl::BindingDsl

  rust "crate::audio_rig::runtime::send_cc(port, ch, cc, val)", effect: true
  sig { params(port: String, ch: I64, cc: I64, val: I64).void }
  def self.send_cc(port, ch, cc, val) = nil

  rust 'format!("{:02X}", v)'
  sig { params(v: I64).returns(String) }
  def self.hex_byte(v) = format("%02X", v)
  example :hex_byte, 127, expect: "7F"
end
"#,
    ).unwrap();

    let src = r##"ui "synth_deck", version: "0.3.0", title: "Synth Deck", width: 1280, height: 800 do
  use_bindings :audio_bus

  theme do
    color :background, 0xf0fff0
    color :foreground, 0x000000
    color :card, 0xffffff
    color :border, 0x000000
  end

  state do
    field :port, :string, default: "Bus 1"
    field :level, :i64, default: 64
    field :bypass, :i64, default: 127
    field :body, :i64, default: 0x286bb3
    field :status, :string, default: ""
    field :cursor, :i64, default: 0
    derive :ink, :i64 do
      contrast(0x000000, @body) >= 3.0 ? 0x000000 : 0xffffff
    end
    derive :paper, :i64 do
      @ink == 0x000000 ? 0xffffff : 0x000000
    end
    derive :readable, :bool do
      contrast(@ink, @body) >= 3.0 && contrast(@ink, @paper) >= 4.5
    end
  end

  action :set_appearance, mode: :string do
    @background = mode == "dark" ? 0x03040a : 0xf0fff0
  end

  action :set_level, v: :i64 do
    @level = v.clamp(0, 127)
    AudioBus.send_cc(@port, 1, 14, @level)
  end

  action :set_bypass, v: :i64 do
    @bypass = v
  end

  action :watch_tick do
    DeckMcp.watch(@cursor, ["sync"], then: :on_watch_ok, fail: :on_watch_err)
  end

  action :on_watch_ok, payload: :string do
    @status = payload.start_with?("ok:") ? payload.upcase : "bad"
  end

  action :on_watch_err, msg: :string do
    @status = msg
  end

  component :Toggle do
    prop :label, :string
    prop :value, :i64
    prop :ink, :i64
    prop :paper, :i64
    emits :i64
    state :rx, :i64, default: 30
    state :ry, :i64, default: 30
    computed :on_r, :i64 do
      value >= 64 ? 120 : 0
    end
    computed :diam, :i64 do
      on_r * 2
    end
    on_mouse_down do |x, y|
      if height > 30.0 && x - left(:pads) < width(:pads) / 2.0
        @rx = (x - left(:pads)).round
        @ry = (y - top(:pads)).round
        emit 127 if value < 64
      else
        emit 0
      end
    end
    row :relative, ref: :pads, w: 120, h: 60, border: 3, border_color: ink, rounded: :md, bg: paper do
      div :absolute, left: @rx - on_r, top: @ry - on_r, size: diam, rounded: :full, bg: ink
      text label.upcase, :text_center, text_size: :sm
    end
  end

  partial :panel_action do |lbl, act|
    row :cursor_pointer, border: 2, border_color: :border, on_click: act do
      text lbl, text_size: :xs
    end
  end

  view :DeckView do
    column :size_full, :flex_wrap, bg: :background, with: { ink: @ink, paper: @paper } do
      svg "art/star.svg", :absolute,
          left: window_width / 2 + (40.0 * cos(frame_ms.to_f / 1000.0)).round,
          top: window_height / 2 + (sqrt(1600.0) * sin(frame_ms.to_f / 1000.0)).round,
          size: 24, rotate: 30.0, color: 0xffffff, opacity: 60 + (@level % 35)
      image "art/panel.png", :flex_none, w: 64, h: 64
      toggle label: "Bypass", value: @bypass, on_change: :set_bypass
      panel_action "Watch", :watch_tick
      text AudioBus.hex_byte(@level), text_size: :lg
    end
  end

  law :contrast_and_mcp_fail_and_zero_rust_file_binding do
    set_appearance "dark"
    set_level 100
    watch_tick
    @background == 0x03040a && @readable &&
      sent?(AudioBus.send_cc("Bus 1", 1, 14, 100)) &&
      sent?(DeckMcp.watch(0, ["sync"])) &&
      sent?(DeckMcp.watch(0, ["sync"], then: :on_watch_ok, fail: :on_watch_err)) &&
      !sent?(DeckMcp.watch(0, ["sync"], fail: :other_err))
  end

  window :DeckView, title: "Synth Deck", width: 1280, height: 800, maximized: true
end
"##;
    let app_path = dir.join("synth_deck.rbst");
    std::fs::write(&app_path, src).unwrap();

    let mut ops = BTreeMap::new();
    ops.insert("watch".to_string(), ConnectedOp {
        name: "watch".to_string(),
        operation: "watch".to_string(),
        params: vec![
            ConnectedParam { name: "cursor".to_string(), ty: ConnectedTy::I64, optional: false },
            ConnectedParam { name: "tags".to_string(), ty: ConnectedTy::StringList, optional: false },
        ],
        client_mod: "deck_mcp_client".to_string(),
    });
    let links = vec![ConnectedModule {
        provider: "deck_mcp".to_string(),
        module_name: "DeckMcp".to_string(),
        client_mod: "deck_mcp_client".to_string(),
        protocol: ConnectedProtocol::Mcp,
        command: Vec::new(),
        ops,
    }];

    let ir = compile_with_links(&app_path.to_string_lossy(), src, &links)
        .expect("full parity app must compile");

    // 1. Standalone files(): includes src/laws.rs, FileAssets, with_assets, with: props on Toggle, sin/cos/sqrt
    let files = emit::files(&ir);
    assert!(files.contains_key("src/laws.rs"), "standalone emit must include src/laws.rs");
    assert!(files["src/main.rs"].contains("#[cfg(test)]
mod laws;"));
    assert!(files["src/runtime.rs"].contains("struct FileAssets;"));
    assert!(files["src/runtime.rs"].contains("impl gpui::AssetSource for FileAssets"));
    assert!(files["src/runtime.rs"].contains("with_assets(FileAssets)"));
    assert!(files["src/runtime.rs"].contains("let port: &str = port.as_str();"));
    assert!(files["src/views.rs"].contains("self.comp_toggle"));
    assert!(files["src/views.rs"].contains("c.sync(__props, __emit, cx)"));
    assert!(files["src/views.rs"].contains("ink: self.state.ink"));
    assert!(files["src/views.rs"].contains("paper: self.state.paper"));
    assert!(files["src/views.rs"].contains(".cos()"));
    assert!(files["src/views.rs"].contains(".sin()"));
    assert!(files["src/views.rs"].contains(".sqrt()"));
    assert!(files["src/components.rs"].contains(".border_3()"));
    assert!(files["src/components.rs"].contains(".rounded_md()"));
    assert!(files["src/components.rs"].contains("f32::from(b.origin.x)"));
    assert!(!files["src/components.rs"].contains("unsupported"));
    assert!(!files["src/views.rs"].contains("unsupported"));

    // 2. Composed part_files(): includes laws.rs with super:: hygiene and compiles with external audio_rig + deck_mcp_client
    let part = part_files(&ir);
    assert!(part.extra_files.contains_key("laws.rs"), "composed part must include laws.rs");
    assert!(part.mod_rs.contains("#[cfg(test)]
mod laws;"));
    assert!(part.extra_files["laws.rs"].contains("use super::state::*;"));
    assert!(part.extra_files["laws.rs"].contains("use super::bindings;"));
    assert!(!part.extra_files["laws.rs"].contains("crate::state"));
    assert!(!part.extra_files["laws.rs"].contains("crate::bindings"));
    assert!(!part.extra_files["views.rs"].contains("crate::bindings"));

    let mut composed_files = BTreeMap::new();
    composed_files.insert(
        "src/lib.rs".to_string(),
        "pub mod audio_rig;
pub mod deck_mcp_client;
pub mod synth_deck;
".to_string(),
    );
    composed_files.insert(
        "src/audio_rig.rs".to_string(),
        "pub mod runtime { pub fn send_cc(_port: &str, _ch: i64, _cc: i64, _val: i64) {} }
".to_string(),
    );
    composed_files.insert(
        "src/deck_mcp_client.rs".to_string(),
        "pub fn set_addr(_flag: Option<String>) {}
pub async fn watch(_cursor: i64, _tags: Vec<String>) -> Result<String, String> { Ok(String::new()) }
".to_string(),
    );
    composed_files.insert("src/synth_deck/mod.rs".to_string(), part.mod_rs);
    for (rel, body) in part.extra_files {
        composed_files.insert(format!("src/synth_deck/{rel}"), body);
    }

    let stubs = gpui_stub_crates();
    check_crate_with_stubs("gpui_parity_composed", &composed_files, "src/lib.rs", "lib", &stubs)
        .expect("composed parity crate must compile under rustc -D warnings");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn interactive_runtime_components_paint_controls_and_tailwind_parity() {
    let dir = std::env::temp_dir().join(format!("r2r_gpui_interactive_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bindings")).unwrap();
    std::fs::write(
        dir.join("bindings/ports.rb"),
        r#"module Ports
  extend T::Sig
  extend GpuiDsl::BindingDsl

  rust 'vec!["Port A".to_string(), "Port B".to_string()]', effect: true
  sig { returns(T::Array[String]) }
  def self.outputs = ["Port A", "Port B"]
end
"#,
    )
    .unwrap();

    let src = r##"ui "console_app", version: "0.4.0", title: "Console", width: 1200, height: 760 do
  use_bindings :ports
  clipboard

  record :RowItem, key: :id do
    field :id, :i64
    field :name, :string
  end

  theme :studio do
    color :background, 0x0b120b
    color :card, 0x162416
    color :foreground, 0xe5e5e5
    color :border, 0x264826
    font :font_sans, "Inter"
  end

  state do
    field :port, :string, default: "Port A", stored: true
    field :level, :i64, default: 64
    field :show_dlg, :bool, default: false
    field :note, :string, default: ""
    list :rows, of: :RowItem
  end

  action :turn, cc: :i64, v: :i64 do
    @level = cc + v
  end
  action :pick_port, name: :string do
    @port = name
  end
  action :pick_row, name: :string do
    @note = name
  end
  action :paste_clip do
    Clipboard.read(then: :pick_row)
  end
  action :schedule_close do
    after 150, :close_dlg
  end
  action :close_dlg do
    @show_dlg = false
  end

  component :Rotary do
    prop :value, :i64
    emits :i64
    on_mouse_down do |x|
      pick x
    end
    on_drag do |x|
      pick x
    end
    on :pick do |x|
      if width(:track) > 0.0
        emit ((x - left(:track)) / width(:track) * 127.0).round
      end
    end
    div :relative, ref: :track, w: 64, h: 64 do
      paint :absolute, :size_full do |w, h|
        rect 0.0, 0.0, w, h, :card, 80
        circle w / 2.0, h / 2.0, 12.0, :foreground, 100
        triangle 0.0, 0.0, w, 0.0, w / 2.0, h, :border, 50
        line 0.0, h / 2.0, w, h / 2.0, 2.0, 0xffffff, 100
      end
    end
  end

  view :Toolbar do
    row :w_full, gap: 16, p: 10, font: :font_sans do
      if @level > 0
        button "Paste", on_click: :paste_clip
        button "Schedule", on_click: :schedule_close
      end
      rotary value: @level, on_change: [:turn, 14]
      select :flex_1, bind: :port, options: Ports.outputs, on_change: :pick_port, h: 40, px: 3, border: 2, border_color: :border, bg: :card
    end
  end

  view :MainConsole do
    column :size_full, bg: :background, p: 10, gap: 16, font: :font_sans do
      toolbar
      2.times do |i|
        button "Step #{i}", on_click: [:turn, i]
      end
      @rows.each do |r|
        button r.name, on_click: [:pick_row, r.name]
      end
      if @show_dlg
        dialog on_close: :close_dlg, p: 10, bg: :card, border: 3, border_color: :border do
          text "Dialog"
        end
      end
    end
  end

  window :MainConsole, title: "Console", width: 1200, height: 760
end
"##;
    let app_path = dir.join("console_app.rbst");
    std::fs::write(&app_path, src).unwrap();
    let ir = compile(&app_path.to_string_lossy(), src).expect("interactive app compiles");
    let files = emit::files(&ir);

    // 1. Runtime start / dispatch / persistence / effects
    assert!(files["src/views.rs"].contains("pub fn start("));
    assert!(files["src/views.rs"].contains("super::runtime::load_stored("));
    assert!(files["src/views.rs"].contains("super::runtime::save_stored("));
    assert!(files["src/views.rs"].contains("super::runtime::run_effects("));
    assert!(files["src/runtime.rs"].contains("effect_list_ports_outputs"));
    assert!(files["src/runtime.rs"].contains("Effect::After"));
    assert!(files["src/runtime.rs"].contains("Effect::ClipboardRead"));

    // 2. Helper views & times/each loops emit live cx.listener (zero dead clicks!) and splice flat onto parent containers
    assert!(files["src/views.rs"].contains("fn render_view_toolbar(&mut self"));
    assert!(files["src/views.rs"].contains(".children(if "));
    assert!(files["src/views.rs"].contains("Vec::<gpui::AnyElement>::new()"));
    assert!(!files["src/views.rs"].contains("let _ = &__act;"));

    // 3. Custom component Entity + Render + ref bounds + drag + on_change appending emitted value
    assert!(files["src/components.rs"].contains("impl gpui::Render for Rotary"));
    assert!(files["src/components.rs"].contains("__ref_track"));
    assert!(files["src/components.rs"].contains("window.on_mouse_event"));
    assert!(files["src/views.rs"].contains("self.comp_rotary"));
    assert!(files["src/views.rs"].contains("Action::Turn { cc: __arg_0.clone(), v: __emitted.clone() }"));

    // 4. Paint emits real canvas draw primitives
    assert!(files["src/components.rs"].contains("__paint_rect("));
    assert!(files["src/components.rs"].contains("__paint_circle("));
    assert!(files["src/components.rs"].contains("__paint_triangle("));
    assert!(files["src/components.rs"].contains("__paint_line("));

    // 5. Dialog + Select emit real interactive GPUI code
    assert!(files["src/views.rs"].contains("self.dialog_focus"));
    assert!(files["src/views.rs"].contains("AnchoredPositionMode::Window"));
    assert!(files["src/views.rs"].contains("self.select_open"));
    assert!(files["src/views.rs"].contains("super::runtime::effect_list_ports_outputs()"));

    // 6. Tailwind spacing + font_family
    assert!(files["src/views.rs"].contains(".gap_16()"));
    assert!(files["src/views.rs"].contains(".p_10()"));
    assert!(files["src/views.rs"].contains(".font_family("));

    // Offline rustc -D warnings compile check
    let stubs = gpui_stub_crates();
    check_crate_with_stubs("gpui_console_interactive", &files, "src/main.rs", "bin", &stubs)
        .expect("interactive GPUI crate must compile under rustc -D warnings");

    // Also verify text_input codegen (text_input.rs requires full GPUI crate, checked in real compose build)
    let ti_src = r##"ui "ti_app", version: "0.1.0", title: "TI" do
  state do
    field :draft, :string, default: "", stored: true
  end
  action :submit_draft, txt: :string do
    @draft = txt
  end
  view :Root do
    column :size_full do
      text_input bind: :draft, placeholder: "Type...", on_submit: :submit_draft, h: 44, px: 3, border: 2
    end
  end
  window :Root, title: "TI"
end
"##;
    let ti_ir = compile("ti_app.rbst", ti_src).expect("text_input app compiles");
    let ti_files = emit::files(&ti_ir);
    assert!(ti_files.contains_key("src/text_input.rs"));
    assert!(ti_files["src/views.rs"].contains("self.text_inputs"));
    assert!(ti_files["src/views.rs"].contains(r#"TextInput::new("Type...""#));
    assert!(ti_files["src/views.rs"].contains(".bound("));
    assert!(ti_files["src/views.rs"].contains("inp.sync_idle(&__cur_val, window)"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn editor_views_slice2_smoke_compiles_cleanly() {
    let src = r##"
ui "editor_smoke", version: "0.1.0", title: "Editor Smoke" do
  theme :ink do
    color :bg, 0x1e1e2e
    color :fg, 0xcdd6f4
    color :muted, 0x6c7086
    color :raised, 0x313244
    color :accent, 0x89b4fa
  end

  record :Line, key: :id do
    field :id, :i64
    field :text, :string
    field :tokens, :string
  end

  state do
    list :lines, of: :Line
    field :active_line, :i64, default: 1
    field :cursor_col, :i64, default: 0
    field :tree_open, :bool, default: true
    field :palette_open, :bool, default: false
    field :cmd_down, :bool, default: false
    field :ligatures, :bool, default: true
    field :cols, :i64, default: 80
    field :query, :string, default: ""
    field :last_typed, :string, default: ""
    field :defined_col, :i64, default: -1
    field :accent_hex, :i64, default: 0x89b4fa
    field :bg_hex, :i64, default: 0x1e1e2e
    derive :palette_rows, :string do
      commands_matching(@query)
    end
  end

  action :toggle_tree, command: "Toggle sidebar" do
    @tree_open = !@tree_open
  end

  action :open_palette, command: "Command palette" do
    @palette_open = true
  end

  action :close_palette do
    @palette_open = false
  end

  action :exec_cmd, name: :string do
    @palette_open = false
    run_command(name)
  end

  action :insert_char, ch: :string do
    @last_typed = ch
  end

  action :click_at, line_id: :i64, col: :i64 do
    @active_line = line_id
    @cursor_col = col
  end

  action :define_at, line_id: :i64, col: :i64 do
    @active_line = line_id
    @defined_col = col
  end

  action :fit, cols: :i64 do
    @cols = cols
  end

  action :set_theme_color, slot: :string, hex: :i64 do
    if slot == "accent"
      @accent_hex = hex
    end
  end

  key "secondary-b", :toggle_tree
  key "secondary-shift-p", :open_palette
  key "escape", :close_palette
  typed :insert_char
  held "secondary", into: :cmd_down

  view :Main do
    column :size_full, bg: :bg, color: :fg do
      div :flex_1, on_width: :fit, ligatures: @ligatures do
        text "hello world",
             marks: [{ from: 0, count: 5, bg: :raised, underline: true }],
             tokens: "0:5:3",
             token_colors: { comment: :muted, keyword: :accent },
             on_click_char: [:click_at, 1],
             on_secondary_click_char: [:define_at, 1]
      end
      row :gap_2 do
        color_picker value: @accent_hex, on_change: [:set_theme_color, "accent"], label: "Accent"
        color_picker bind: :bg_hex
      end
      virtual_list @lines, item_height: 22, scroll_to: @active_line do |line|
        text line.text,
             marks: [{ from: @cursor_col, count: 1, bg: :raised }],
             tokens: line.tokens,
             token_colors: { comment: :muted, string: :accent },
             on_click_char: [:click_at, line.id],
             on_secondary_click_char: [:define_at, line.id]
      end
    end
  end

  window :Main, title: "Editor Smoke"
end
"##;
    let ir = compile("editor_smoke.rbst", src).expect("editor smoke compiles");
    let files = emit::files(&ir);

    assert!(files["src/state.rs"].contains("pub fn commands_matching(&self, query: &str) -> String"));
    assert!(files["src/state.rs"].contains("pub fn run_command(&mut self, name: &str)"));
    assert!(files["src/state.rs"].contains("pub fn __set_cmd_down(&mut self, down: bool) -> u64"));
    assert!(files["src/views.rs"].contains(".track_focus(&__focus)"));
    assert!(files["src/views.rs"].contains(".on_key_down("));
    assert!(files["src/views.rs"].contains(".on_modifiers_changed("));
    assert!(files["src/views.rs"].contains("pub fn text_marks("));
    assert!(files["src/views.rs"].contains("gpui::StyledText::new("));
    assert!(files["src/views.rs"].contains("gpui::FontFeatures::default()"));
    assert!(files["src/views.rs"].contains("self.color_picker_open"));
    assert!(files["src/views.rs"].contains("self.width_sites"));
    assert!(files["src/views.rs"].contains("gpui::ScrollStrategy::Center"));
    assert!(!files["src/views.rs"].contains("gpui::ScrollStrategy::Nearest"));

    let stubs = gpui_stub_crates();
    check_crate_with_stubs("gpui_editor_slice2", &files, "src/main.rs", "bin", &stubs)
        .expect("Slice 2 editor GPUI crate must compile under rustc -D warnings");

    // Verify text_area codegen (text_area.rs uses full GPUI crate, checked in real compose build)
    let ta_src = r##"ui "ta_app", version: "0.1.0", title: "TA" do
  state do
    field :notes, :string, default: "", stored: true
  end
  action :on_notes, body: :string do
    @notes = body
  end
  view :Root do
    column :size_full do
      text_area bind: :notes, placeholder: "Write notes...", rows: 5, on_change: :on_notes
    end
  end
  window :Root, title: "TA"
end
"##;
    let ta_ir = compile("ta_app.rbst", ta_src).expect("text_area app compiles");
    let ta_files = emit::files(&ta_ir);
    assert!(ta_files.contains_key("src/text_area.rs"));
    assert!(ta_files["src/views.rs"].contains("self.text_areas"));
    assert!(ta_files["src/views.rs"].contains(r#"TextArea::new("Write notes...""#));
    assert!(ta_files["src/views.rs"].contains("a.sync(&__cur_val)"));
    assert!(ta_files["src/runtime.rs"].contains("super::text_area::bind_keys(cx)"));
}

#[test]
fn native_app_menus_shortcuts_and_cursor_styles_compile_cleanly() {
    let src = r##"ui "menu_cursor_smoke", version: "0.1.0", title: "Menu Cursor Smoke" do
  state do
    field :dragging, :bool, default: false
    field :mode, :string, default: "ew_resize"
  end

  action :on_drag, v: :i64 do
    @dragging = v > 0
  end

  component :DragHandle do
    prop :cur, :string, default: "grab"
    state :active, :bool, default: false
    emits :i64
    on_mouse_down do |x, y|
      @active = true
      emit 1
    end
    div :cursor_ew_resize, cursor: (@active ? "grabbing" : "ew_resize") do
      div cursor: :grab do
        div cursor: cur do
          text "knob"
        end
      end
    end
  end

  view :Root do
    column :size_full, :cursor_default do
      row :cursor_pointer do
        div :cursor_text do text "t" end
        div :cursor_crosshair do text "c" end
        div :cursor_grab do text "g" end
        div :cursor_grabbing do text "gb" end
        div :cursor_ew_resize do text "ew" end
        div :cursor_ns_resize do text "ns" end
        div :cursor_move do text "m" end
        div :cursor_not_allowed do text "na" end
        div :cursor_none do text "no" end
      end
      div cursor: :crosshair do text "sym" end
      div cursor: "ew_resize" do text "str" end
      div cursor: (@dragging ? "grabbing" : "ew_resize") do text "dyn" end
      div cursor: @mode do text "field" end
      drag_handle cur: "ns_resize", on_change: :on_drag
    end
  end

  window :Root, title: "Menu Cursor Smoke"
end
"##;
    let ir = compile("menu_cursor_smoke.rbst", src).expect("menu/cursor smoke compiles");
    let files = emit::files(&ir);
    let rt = &files["src/runtime.rs"];
    assert!(rt.contains("gpui::actions!(r2r_app, [Quit, Hide, HideOthers, ShowAll, Minimize, Zoom, ToggleFullScreen]);"));
    assert!(rt.contains("cx.on_action(|_: &Quit, cx| cx.quit());"));
    assert!(rt.contains("cx.on_action(|_: &Hide, cx| cx.hide());"));
    assert!(rt.contains("cx.on_action(|_: &HideOthers, cx| cx.hide_other_apps());"));
    assert!(rt.contains("cx.on_action(|_: &ShowAll, cx| cx.unhide_other_apps());"));
    assert!(rt.contains("window.minimize_window()"));
    assert!(rt.contains("window.zoom_window()"));
    assert!(rt.contains("window.toggle_fullscreen()"));
    assert!(rt.contains(r#"gpui::KeyBinding::new("cmd-q", Quit, None)"#));
    assert!(rt.contains(r#"gpui::KeyBinding::new("cmd-h", Hide, None)"#));
    assert!(rt.contains(r#"gpui::KeyBinding::new("cmd-alt-h", HideOthers, None)"#));
    assert!(rt.contains(r#"gpui::KeyBinding::new("cmd-m", Minimize, None)"#));
    assert!(rt.contains(r#"gpui::KeyBinding::new("cmd-ctrl-f", ToggleFullScreen, None)"#));
    assert!(!rt.contains(r#""cmd-w""#), "runtime must not bind cmd-w globally");
    assert!(rt.contains("cx.set_menus(vec!["));
    assert!(rt.contains("name: WINDOW_TITLE.into()"));
    assert!(rt.contains(r#"name: "Window".into()"#));

    let views = &files["src/views.rs"];
    for needle in [
        ".cursor(gpui::CursorStyle::Arrow)",
        ".cursor(gpui::CursorStyle::IBeam)",
        ".cursor(gpui::CursorStyle::Crosshair)",
        ".cursor(gpui::CursorStyle::OpenHand)",
        ".cursor(gpui::CursorStyle::ClosedHand)",
        ".cursor(gpui::CursorStyle::ResizeLeftRight)",
        ".cursor(gpui::CursorStyle::ResizeUpDown)",
        ".cursor(gpui::CursorStyle::OperationNotAllowed)",
        ".cursor(gpui::CursorStyle::None)",
        ".as_str()",
    ] {
        assert!(views.contains(needle), "views.rs missing {needle}");
    }
    assert!(files["src/components.rs"].contains(".cursor(gpui::CursorStyle::OpenHand)"));
    assert!(files["src/components.rs"].contains(".as_str()"));

    let stubs = gpui_stub_crates();
    check_crate_with_stubs("gpui_menu_cursor_smoke", &files, "src/main.rs", "bin", &stubs)
        .expect("menus, shortcuts, and cursor styles must compile under rustc -D warnings");
}

#[test]
fn mcp_effect_arm_params_named_view_cx_this_do_not_shadow() {
    let src = r##"
ui "shadow_ui", version: "0.1.0", title: "Shadow", width: 800, height: 600 do
  state do
    field :out, :string, default: ""
    field :err, :string, default: ""
  end

  action :got_ok, payload: :string do
    @out = payload
  end

  action :got_err, msg: :string do
    @err = msg
  end

  action :trigger, v: :string, c: :string, t: :i64, n: :string do
    Bridge.inspect(v, c, t, n, then: :got_ok, fail: :got_err)
  end

  view :ShadowView do
    column :size_full, p: 8 do
      text @out
      text @err
      button "Run", on_click: [:trigger, "v", "c", 1, "n"]
    end
  end

  window :ShadowView, title: "Shadow", width: 800, height: 600
end
"##;
    let make_links = |client_mod: &str| {
        let mut ops = BTreeMap::new();
        ops.insert(
            "inspect".to_string(),
            ConnectedOp {
                name: "inspect".to_string(),
                operation: "inspect".to_string(),
                params: vec![
                    ConnectedParam { name: "view".to_string(), ty: ConnectedTy::String, optional: false },
                    ConnectedParam { name: "cx".to_string(), ty: ConnectedTy::String, optional: false },
                    ConnectedParam { name: "this".to_string(), ty: ConnectedTy::I64, optional: false },
                    ConnectedParam { name: "note".to_string(), ty: ConnectedTy::String, optional: true },
                ],
                client_mod: client_mod.to_string(),
            },
        );
        vec![ConnectedModule {
            provider: "bridge".to_string(),
            module_name: "Bridge".to_string(),
            client_mod: client_mod.to_string(),
            protocol: ConnectedProtocol::Mcp,
            command: Vec::new(),
            ops,
        }]
    };

    let stubs = gpui_stub_crates();

    // 1. Standalone binary (!active_mcp arm): must ignore fields with `..` and not shadow `view` / `cx`
    let ir = compile_with_links("shadow_ui.rbst", src, &make_links("bridge_client"))
        .expect("shadow_ui compiles with MCP params named view/cx/this");
    let standalone_files = emit::files(&ir);
    assert!(
        standalone_files["src/runtime.rs"].contains("Effect::BridgeInspect { .. } => { let _ = &view.endpoints; }"),
        "standalone runtime must wildcard-ignore inactive MCP arm:\n{}",
        standalone_files["src/runtime.rs"]
    );
    check_crate_with_stubs("gpui_shadow_standalone", &standalone_files, "src/main.rs", "bin", &stubs)
        .expect("standalone GPUI app with view/cx/this MCP params must compile under -D warnings");

    // 2. Composed active MCP part: binds params to `__p_<name>` so view/cx/this never shadow
    let part = part_files(&ir);
    assert!(
        part.extra_files["runtime.rs"].contains(
            "Effect::BridgeInspect { view: __p_view, cx: __p_cx, this: __p_this, note: __p_note, then: __cb_then, fail: __cb_fail } => {"
        ),
        "composed runtime must alias MCP params to __p_*:\n{}",
        part.extra_files["runtime.rs"]
    );
    assert!(
        part.extra_files["runtime.rs"].contains("crate::bridge_client::inspect(__p_view, __p_cx, __p_this, Some(__p_note))"),
        "composed runtime must pass __p_* args:\n{}",
        part.extra_files["runtime.rs"]
    );
    let mut composed_files = BTreeMap::new();
    composed_files.insert(
        "src/lib.rs".to_string(),
        "pub mod bridge_client;\npub mod shadow_ui;\n".to_string(),
    );
    composed_files.insert(
        "src/bridge_client.rs".to_string(),
        "pub fn set_addr(_flag: Option<String>) {}\npub async fn inspect(_view: String, _cx: String, _this: i64, _note: Option<String>) -> Result<String, String> { Ok(String::new()) }\n".to_string(),
    );
    composed_files.insert("src/shadow_ui/mod.rs".to_string(), part.mod_rs);
    for (rel, body) in part.extra_files {
        composed_files.insert(format!("src/shadow_ui/{rel}"), body);
    }
    check_crate_with_stubs("gpui_shadow_composed_mcp", &composed_files, "src/lib.rs", "lib", &stubs)
        .expect("composed GPUI + active MCP part with view/cx/this params must compile under -D warnings");

    // 3. Composed module check via check_composed_module_with_stubs (inactive MCP client_mod)
    let ir_stub = compile_with_links("shadow_ui.rbst", src, &make_links(""))
        .expect("shadow_ui compiles with empty client_mod");
    let part_stub = part_files(&ir_stub);
    let mut part_crate = BTreeMap::new();
    part_crate.insert("src/lib.rs".to_string(), part_stub.mod_rs);
    for (rel, body) in part_stub.extra_files {
        part_crate.insert(format!("src/{rel}"), body);
    }
    check_composed_module_with_stubs("gpui_shadow_composed_mod", "shadow_ui", &part_crate, &stubs)
        .expect("composed GPUI module with view/cx/this MCP params must compile under -D warnings");
}
