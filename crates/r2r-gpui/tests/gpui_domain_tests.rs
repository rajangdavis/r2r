use r2r_core::reflect::{Effect, ResourceBudget};
use r2r_core::{Domain, Profiler};
use r2r_gpui::ir::ViewNode;
use r2r_gpui::{build_reflection, compile, emit_files, GpuiDomain};
use std::path::PathBuf;

fn gpui_example(name: &str) -> (String, String) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/fixtures/gpui_dsl/examples")
        .join(name);
    let src = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()));
    (path.to_string_lossy().into_owned(), src)
}

fn has_virtual_list(nodes: &[ViewNode]) -> bool {
    nodes.iter().any(|n| match n {
        ViewNode::List { virtualized: true, .. } => true,
        ViewNode::Container { children, .. }
        | ViewNode::List { children, .. }
        | ViewNode::ComponentCall { children, .. } => has_virtual_list(children),
        ViewNode::If { then_nodes, else_nodes, .. } => {
            has_virtual_list(then_nodes) || has_virtual_list(else_nodes)
        }
        _ => false,
    })
}

#[test]
fn compiles_real_critique_fixture() {
    let (path, src) = gpui_example("critique.rbst");
    let ir = compile(&path, &src).expect("critique.rbst must compile");
    assert_eq!(ir.name, "critique");
    assert_eq!(ir.records.len(), 2);
    assert_eq!(ir.state.lists.len(), 2);
    assert_eq!(ir.actions.len(), 5);
    assert_eq!(ir.views.len(), 4);
    assert_eq!(ir.benches.len(), 6);
    assert_eq!(ir.effective_width(), 1200);
    assert_eq!(ir.effective_height(), 800);

    let items_bit = ir.state.slot_bit("items").expect("items bit");
    let panels_bit = ir.state.slot_bit("panels").expect("panels bit");
    let shared_bit = ir.state.slot_bit("shared").expect("shared bit");

    let bump = ir.actions.iter().find(|a| a.name == "bump").unwrap();
    assert_eq!(bump.dirty_mask, items_bit);
    assert_eq!(bump.dirty_mask & panels_bit, 0);

    let bump_shared = ir.actions.iter().find(|a| a.name == "bump_shared").unwrap();
    assert_eq!(bump_shared.dirty_mask, shared_bit);

    let files = emit_files(&ir);
    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("src/main.rs"));
    assert!(files.contains_key("src/types.rs"));
    assert!(files.contains_key("src/state.rs"));
    assert!(files.contains_key("src/views.rs"));
    assert!(files["src/types.rs"].contains("pub struct Item"));
    assert!(files["src/views.rs"].contains("impl gpui::Render for MainView"));
}

#[test]
fn compiles_real_inbox_fixture_with_virtual_list_and_transitive_dirty_mask() {
    let (path, src) = gpui_example("inbox.rbst");
    let ir = compile(&path, &src).expect("inbox.rbst must compile");
    assert_eq!(ir.name, "inbox");
    assert_eq!(ir.keys.len(), 2);
    assert_eq!(ir.laws.len(), 3);
    assert!(ir.views.iter().any(|v| has_virtual_list(&v.nodes)));

    // `mark_read` mutates `@threads`, which transitively dirties derived `@unread_count`.
    let threads_bit = ir.state.slot_bit("threads").unwrap();
    let unread_bit = ir.state.slot_bit("unread_count").unwrap();
    let mark_read = ir.actions.iter().find(|a| a.name == "mark_read").unwrap();
    assert_ne!(mark_read.dirty_mask & threads_bit, 0);
    assert_ne!(mark_read.dirty_mask & unread_bit, 0);

    let files = emit_files(&ir);
    assert!(files["src/views.rs"].contains("pub fn visible_range("));
    assert!(files["src/views.rs"].contains("bounded via visible_range"));
}

#[test]
fn compiles_real_pedal_and_themes_fixtures() {
    let (pedal_path, pedal_src) = gpui_example("pedal.rbst");
    let pedal = compile(&pedal_path, &pedal_src).expect("pedal.rbst must compile");
    assert_eq!(pedal.name, "pedal");
    assert_eq!(pedal.themes.len(), 1);
    assert_eq!(pedal.bindings.len(), 2);
    let set_gain = pedal.actions.iter().find(|a| a.name == "set_gain").unwrap();
    assert!(set_gain.inferred_effects.contains(&Effect::Io));

    let (themes_path, themes_src) = gpui_example("themes.rbst");
    let themes = compile(&themes_path, &themes_src).expect("themes.rbst must compile");
    assert_eq!(themes.name, "themes");
    assert!(!themes.requires.is_empty());
    assert!(themes.warnings.is_empty());
}

#[test]
fn supports_lang2_enum_newtype_effects_budget_and_reflection() {
    let src = r##"
ui "studio", version: "0.2.0", title: "Studio", width: 1280, height: 720, theme: :dark do
  budget max_binary_kb: 4096, max_rss_mb: 64, max_p99_ms: 16

  enum :ToolMode do
    variant :Select
    variant :Brush, :i64
    variant :Erase, radius: :f64
  end

  newtype :LayerId, :i64, min: 1, max: 10000

  theme :dark do
    color :bg, "#111827"
    color :accent, "#38bdf8"
    font :mono, "JetBrains Mono"
  end

  record :Layer, key: :id do
    field :id, :i64
    field :title, :string
  end

  state do
    field :count, :i64, default: 0
    field :status, :string, default: "ready"
    list :layers, of: :Layer
    derive :doubled, :i64 do
      @count * 2
    end
  end

  helper :fmt_count, args: %i[i64], returns: :string, effects: %i[pure] do |n|
    "#{n}"
  end

  action :bump, delta: :i64, effects: %i[pure] do
    @count = @count + delta
  end

  action :save_doc, effects: %i[io] do
    @status = "saved"
  end

  key "cmd-s", :save_doc

  component :Badge, label: :string do
    text label
  end

  view do
    column :size_full do
      text "#{@count}"
      button "Save", on_click: :save_doc
      virtual_list @layers, item_height: 32 do |layer|
        text layer.title
      end
    end
  end
end
"##;
    let domain = GpuiDomain;
    assert_eq!(domain.root_keyword(), "ui");
    assert_eq!(domain.domain(), "gpu");
    assert_eq!(domain.name(), "r2r-gpui");

    let mut profiler = Profiler::new("test.rbst", 0);
    let (table, files) = domain
        .compile_emit("studio.rbst", src, &mut profiler)
        .expect("studio unit must compile and emit");

    assert_eq!(table.compiler, "r2r-gpui");
    assert_eq!(table.domain, "gpu");
    assert_eq!(table.root_keyword, "ui");
    assert_eq!(
        table.resource_budget,
        Some(ResourceBudget {
            max_binary_kb: Some(4096),
            max_rss_mb: Some(64),
            max_p99_ms: Some(16),
            ..Default::default()
        })
    );
    assert!(table.types.iter().any(|t| t.name == "ToolMode" && t.kind == "enum"));
    assert!(table.types.iter().any(|t| t.name == "LayerId" && t.kind == "newtype"));
    assert!(table.types.iter().any(|t| t.name == "Layer" && t.kind == "record"));
    assert!(table.types.iter().any(|t| t.name == "State" && t.kind == "state"));
    assert_eq!(table.helpers.len(), 1);
    assert_eq!(table.helpers[0].declared_effects, Some(vec![Effect::Pure]));

    let save_ep = table.entrypoints.iter().find(|e| e.name == "save_doc").unwrap();
    assert_eq!(save_ep.declared_effects, Some(vec![Effect::Io]));
    assert!(save_ep.effects.contains(&Effect::Io));

    assert!(files["src/types.rs"].contains("pub enum ToolMode"));
    assert!(files["src/types.rs"].contains("pub struct LayerId"));
    assert!(files["src/types.rs"].contains("pub const BG: u32 = 0x111827;"));
    assert!(files["src/main.rs"].contains("max_binary_kb=4096"));
    assert!(files["src/views.rs"].contains("impl gpui::Render for RootView"));
    assert!(files["src/views.rs"].contains("pub fn render_badge("));

    // Dirty flag isolation: `bump` writes `@count` + derived `@doubled`, NOT `@status`.
    let ir = compile("studio.rbst", src).unwrap();
    let count_bit = ir.state.slot_bit("count").unwrap();
    let doubled_bit = ir.state.slot_bit("doubled").unwrap();
    let status_bit = ir.state.slot_bit("status").unwrap();
    let bump = ir.actions.iter().find(|a| a.name == "bump").unwrap();
    assert_eq!(bump.dirty_mask, count_bit | doubled_bit);
    assert_eq!(bump.dirty_mask & status_bit, 0);
}

#[test]
fn reflection_fingerprint_is_deterministic_and_sensitive() {
    let src_a = r##"
ui "det" do
  state do
    field :x, :i64, default: 1
  end
  view do
    text "#{@x}"
  end
end
"##;
    let src_b = r##"
ui "det" do
  state do
    field :y, :i64, default: 1
  end
  view do
    text "#{@y}"
  end
end
"##;
    let t1 = build_reflection(&compile("det.rbst", src_a).unwrap());
    let t2 = build_reflection(&compile("det.rbst", src_a).unwrap());
    let t3 = build_reflection(&compile("det.rbst", src_b).unwrap());
    assert!(t1.schema_fp.starts_with("r2r1:"));
    assert_eq!(t1.schema_fp, t2.schema_fp);
    assert_ne!(t1.schema_fp, t3.schema_fp);
}

#[test]
fn policy_settings_pure_dsl_fips_and_pqc() {
    let src = r##"
ui "secure" do
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict
  state do
    field :ok, :bool, default: true
  end
  view do
    text "ok"
  end
end
"##;
    let ir = compile("secure.rbst", src).expect("pure+fips+pqc must compile");
    let table = build_reflection(&ir);
    assert!(table.pure_dsl);
    assert!(table.fips_strict);
    assert!(table.pqc_strict);
    let files = emit_files(&ir);
    assert!(files["Cargo.toml"].contains("policy: fips=strict"));
    assert!(files["Cargo.toml"].contains("policy: pqc=strict"));

    let forbidden = r##"
ui "bad_pure" do
  set :rust, :none
  rust_crate "rand", "0.8"
  view do
    text "nope"
  end
end
"##;
    let err = compile("bad_pure.rbst", forbidden).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-PURE-DSL"));
}

#[test]
fn refuses_unknown_record_duplicate_action_unknown_key_and_bad_color() {
    let bad_list = r##"
ui "bad_list" do
  state do
    list :items, of: :Ghost
  end
  view do
    text "x"
  end
end
"##;
    let err = compile("bad_list.rbst", bad_list).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-UNKNOWN-RECORD"));

    let dup_action = r##"
ui "dup_action" do
  action :ping do
  end
  action :ping do
  end
  view do
    text "x"
  end
end
"##;
    let err = compile("dup_action.rbst", dup_action).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-DUP-ACTION"));

    let bad_key = r##"
ui "bad_key" do
  action :save do
  end
  key "cmd-k", :missing_action
  view do
    text "x"
  end
end
"##;
    let err = compile("bad_key.rbst", bad_key).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-UNKNOWN-ACTION"));

    let bad_click = r##"
ui "bad_click" do
  view do
    button "Go", on_click: :nowhere
  end
end
"##;
    let err = compile("bad_click.rbst", bad_click).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-UNKNOWN-ACTION"));

    let bad_color = r##"
ui "bad_color" do
  theme :broken do
    color :bg, "#zzzzzz"
  end
  view do
    text "x"
  end
end
"##;
    let err = compile("bad_color.rbst", bad_color).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-THEME-COLOR"));

    let no_view = r##"
ui "headless" do
  state do
    field :n, :i64, default: 0
  end
end
"##;
    let ir = compile("headless.rbst", no_view).expect("missing view yields warning");
    assert!(!ir.warnings.is_empty());
}
