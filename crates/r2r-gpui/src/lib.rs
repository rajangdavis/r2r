pub mod analyzer;
pub mod bindings;
mod bindings_parse;
pub mod connected;
pub mod emit;
pub mod fragments;
pub mod ir;
pub mod partials;
pub mod reader;
pub mod reflect;

pub use connected::{
    ConnectedModule, ConnectedOp, ConnectedParam, ConnectedProtocol, ConnectedServerSpec,
    ConnectedTy,
};
pub use emit::files as emit_files;
pub use ir::UiIr;
pub use reflect::build_reflection;

use fragments::{LoadedSources, ParsedSources};
use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;
use std::time::Instant;

/// Parse, validate, and lower a `.rbst` GPUI source string (and any on-disk fragments/bindings) into `UiIr`.
pub fn compile(path: &str, source: &str) -> Result<UiIr, CompileError> {
    compile_with_links(path, source, &[])
}

/// Parse, validate, and lower a `.rbst` GPUI source string with connected MCP/LSP links into `UiIr`.
pub fn compile_with_links(
    path: &str,
    source: &str,
    links: &[ConnectedModule],
) -> Result<UiIr, CompileError> {
    let loaded = LoadedSources::load(path, source)?;
    let parsed = ParsedSources::parse(&loaded)?;
    let raw = reader::read_sources(&parsed)?;
    analyzer::analyze_sources(&parsed, raw, links)
}

/// Parse, validate, and lower a `.rbst` GPUI source string while recording profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<UiIr, CompileError> {
    compile_with_links_profiled(path, source, &[], profiler)
}

/// Parse, validate, and lower a `.rbst` GPUI source string with connected links while profiling.
pub fn compile_with_links_profiled(
    path: &str,
    source: &str,
    links: &[ConnectedModule],
    profiler: &mut Profiler,
) -> Result<UiIr, CompileError> {
    let t0 = Instant::now();
    let loaded = LoadedSources::load(path, source)?;
    let parsed = ParsedSources::parse(&loaded)?;
    let raw = reader::read_sources(&parsed)?;
    let micros = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    profiler.record_phase("parse_and_read", micros, None);
    profiler.time("analyze", || analyzer::analyze_sources(&parsed, raw, links))
}

/// GPUI native desktop UI compiler domain (`ui "..." do ... end`).
#[derive(Debug, Default, Clone, Copy)]
pub struct GpuiDomain;

impl Domain for GpuiDomain {
    fn root_keyword(&self) -> &'static str {
        "ui"
    }

    fn domain(&self) -> &'static str {
        "gpu"
    }

    fn name(&self) -> &'static str {
        "r2r-gpui"
    }

    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        compile(path, source).map(|_| ())
    }

    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        let ir = compile(path, source)?;
        Ok(emit::files(&ir))
    }

    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        let ir = compile_profiled(path, source, profiler)?;
        let table = profiler.time("reflect", || reflect::build_reflection(&ir));
        Ok(table)
    }

    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let ir = compile_profiled(path, source, profiler)?;
        let table = profiler.time("reflect", || reflect::build_reflection(&ir));
        let files = profiler.time("emit_code", || emit::files(&ir));
        Ok((table, files))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::ViewKind;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "r2r_gpui_int_{tag}_{}_{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn write(&self, rel: &str, content: &str) -> PathBuf {
            let p = self.0.join(rel);
            if let Some(par) = p.parent() { std::fs::create_dir_all(par).unwrap(); }
            std::fs::write(&p, content).unwrap();
            p
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn compiles_realistic_multifile_app_with_fragments_bindings_connected_and_partials() {
        let dir = TempDir::new("full_app");
        dir.write("bindings/audio_io.rs", "pub fn send_cc(_ch: i64, _cc: i64) {}\n");
        dir.write("bindings/audio_io.rb", r#"module AudioIo
  extend T::Sig
  extend GpuiDsl::BindingDsl
  crate "serde_json", "1"
  rust_file "audio_io.rs", as: :audio_rt
  rust 'format!("{:02X}", v)'
  sig { params(v: I64).returns(String) }
  def self.hex_byte(v) = format("%02X", v)
  example :hex_byte, 127, expect: "7F"
  rust "audio_rt::send_cc(ch, cc)", effect: true
  sig { params(ch: I64, cc: I64).void }
  def self.send_cc(ch, cc) = nil
end
"#);
        dir.write("widgets/knob.rbst", r##"fragment dsl: :ui do
  component :DialKnob do
    prop :value, :i64
    prop :min, :i64, default: 0
    prop :max, :i64, default: 127
    state :dragging, :bool, default: false
    emits :i64
    role :slider
    computed :ratio, :f64 do
      value.to_f / max.to_f
    end
    on_mouse_down do |x|
      pick x
    end
    on_drag do |x|
      pick x
    end
    on :pick do |x|
      emit value
    end
    column :items_center do
      text "#{value}"
    end
  end
end
"##);
        dir.write("pages/rack.rbst", r##"fragment dsl: :ui do
  partial :cc_dial do |cc, label, big: true|
    column :items_center do
      dial_knob value: @gain, on_change: [:set_gain, cc]
      text label, color: :foreground
    end
  end

  view :LineRow, row: :lines do |part|
    row :w_full do
      @cursors.size.times do |i|
        div :absolute, left: 0, top: 0
      end
      text part.text, :flex_1, on_click_char: [:click_row, part.id],
           on_secondary_click_char: [:define_row, part.id],
           marks: [{ from: 0, count: 1, bg: :raised }],
           tokens: ""
    end
  end

  view :StatusBar, count: :i64 do
    row :w_full do
      text "#{count}"
    end
  end

  view :MainDeck do
    column :size_full, bg: :background do
      cc_dial 16, "Drive", big: true
      @lines.each virtual: true, scroll_to: @scroll_row do |item|
        line_row item
      end
      status_bar count: @line_count
    end
  end
end
"##);
        dir.write("lang/state.rbst", r#"fragment dsl: :ui do
  record :Problem, key: :id do
    field :id, :i64
    field :path, :string
    field :line, :i64
    field :col, :i64
    field :severity, :string
    field :message, :string
  end
  record :Hint, key: :id do
    field :id, :i64
    field :text, :string
  end
  record :Paint, key: :id do
    field :id, :i64
    field :tokens, :string
  end
  state do
    list :problems, of: :Problem
    list :hint, of: :Hint
    list :paint, of: :Paint
    field :cmd_down, :bool, default: false
  end
  connected :language
end
"#);
        let root_src = r#"ui "doc_rack" do
  require_relative "widgets/*"
  require_relative "lang/state"
  require_relative "pages/rack"
  use_bindings :audio_io
  clipboard

  record :Line, key: :id do
    field :id, :i64
    field :text, :string
  end
  record :Cursor, key: :id do
    field :id, :i64
    field :row, :i64
  end

  theme stored: true do
    color :background, 0x0b120b
    color :raised, 0x1d3a1d
    color :foreground, 0x0cdc4a
    font :mono, "JetBrains Mono"
    size :font_size, 15
  end

  state do
    field :gain, :i64, default: 64, stored: true
    field :scroll_row, :i64, default: 0
    list :lines, of: :Line
    list :cursors, of: :Cursor
    derive :line_count, :i64 do
      @lines.size
    end
  end

  init do
    AudioIo.send_cc(1, 16)
  end

  action :set_gain, cc: :i64 do
    @gain = cc
  end
  action :toggle_wrap, command: true do
    @scroll_row = 0
  end
  action :copy_doc, command: "Copy document" do
    Clipboard.write("ok")
  end
  action :insert_char, ch: :string do
    @scroll_row = 1
  end
  action :click_row, id: :i64 do
    @scroll_row = id
  end
  action :define_row, id: :i64 do
    @scroll_row = id
  end

  typed :insert_char
  held "secondary", into: :cmd_down
  key "secondary-c", :copy_doc
  key "ctrl-cmd-/", :toggle_wrap

  law :gain_updates_cleanly do
    dispatch(:set_gain, 99)
    assert @gain == 99
  end

  window :MainDeck, title: "Doc Rack", width: 1280, height: 800, maximized: true
end
"#;
        let root_path = dir.write("doc_rack.rbst", root_src);

        let mut ops = BTreeMap::new();
        ops.insert("open".to_string(), ConnectedOp {
            name: "open".to_string(),
            operation: "open".to_string(),
            params: vec![ConnectedParam { name: "path".to_string(), ty: ConnectedTy::String, optional: false }],
            client_mod: "vault_client".to_string(),
        });
        let links = vec![
            ConnectedModule {
                provider: "vault".to_string(),
                module_name: "Vault".to_string(),
                client_mod: "vault_client".to_string(),
                protocol: ConnectedProtocol::Mcp,
                command: Vec::new(),
                ops,
            },
            ConnectedModule {
                provider: "language".to_string(),
                module_name: "Language".to_string(),
                client_mod: String::new(),
                protocol: ConnectedProtocol::Lsp,
                command: vec!["r2r".to_string(), "lsp".to_string()],
                ops: BTreeMap::new(),
            },
        ];

        let ir = compile_with_links(&root_path.to_string_lossy(), root_src, &links)
            .expect("full multi-file GPUI app must compile");

        assert_eq!(ir.source_files.len(), 4);
        assert!(ir.clipboard);
        assert!(ir.find_binding("AudioIo").is_some());
        assert!(ir.find_binding("Clipboard").is_some());
        assert!(ir.find_connected("Vault").is_some());
        assert_eq!(ir.servers.len(), 1);
        assert_eq!(ir.servers[0].command, vec!["r2r", "lsp"]);
        assert_eq!(ir.servers[0].problems_list.as_deref(), Some("problems"));
        assert_eq!(ir.servers[0].hint_list.as_deref(), Some("hint"));
        assert_eq!(ir.servers[0].paint_list.as_deref(), Some("paint"));
        assert_eq!(ir.partials.len(), 1);
        assert_eq!(ir.partials[0].params.len(), 3);
        assert_eq!(ir.partials[0].params[2].default_expr.as_deref(), Some("true"));
        assert_eq!(ir.typed.as_ref().and_then(|t| t.action.as_deref()), Some("insert_char"));
        assert_eq!(ir.held.len(), 1);
        assert_eq!(ir.held[0].modifier, "secondary");
        assert_eq!(ir.actions.iter().find(|a| a.name == "toggle_wrap").unwrap().command.as_deref(), Some("Toggle wrap"));
        assert_eq!(ir.actions.iter().find(|a| a.name == "copy_doc").unwrap().command.as_deref(), Some("Copy document"));
        assert!(ir.themes[0].stored);
        assert!(ir.state.fields.iter().any(|f| f.name == "background" && f.is_theme_token && f.stored));
        assert_eq!(ir.components[0].computed.len(), 1);
        assert_eq!(ir.components[0].handlers.len(), 3);
        assert_eq!(ir.views.iter().find(|v| v.name == "LineRow").unwrap().kind, ViewKind::Row);
        assert_eq!(ir.views.iter().find(|v| v.name == "StatusBar").unwrap().kind, ViewKind::Props);
        // Partial `cc_dial` reads `@gain`, so `MainDeck` inherits `@gain` in its dirty mask!
        let gain_bit = ir.state.slot_bit("gain").unwrap();
        let deck = ir.views.iter().find(|v| v.name == "MainDeck").unwrap();
        assert_ne!(deck.dirty_mask & gain_bit, 0);
    }

    #[test]
    fn validates_held_typed_command_and_connected_errors() {
        let bad_held = r#"ui "h" do
  state do
    field :n, :i64, default: 0
  end
  held "secondary", into: :n
  view do
    text "x"
  end
end
"#;
        assert_eq!(compile("h.rbst", bad_held).unwrap_err().diagnostics[0].code.as_deref(), Some("E-HELD"));

        let bad_typed = r#"ui "t" do
  typed :ghost
  view do
    text "x"
  end
end
"#;
        assert_eq!(compile("t.rbst", bad_typed).unwrap_err().diagnostics[0].code.as_deref(), Some("E-UNKNOWN-ACTION"));

        let bad_cmd = r#"ui "c" do
  action :go, n: :i64, command: "Go" do
  end
  view do
    text "x"
  end
end
"#;
        assert_eq!(compile("c.rbst", bad_cmd).unwrap_err().diagnostics[0].code.as_deref(), Some("E-ACTION"));

        let bad_conn = r#"ui "l" do
  connected :language
  view do
    text "x"
  end
end
"#;
        assert_eq!(compile("l.rbst", bad_conn).unwrap_err().diagnostics[0].code.as_deref(), Some("E-GPUI-CONNECTED"));
    }
}
