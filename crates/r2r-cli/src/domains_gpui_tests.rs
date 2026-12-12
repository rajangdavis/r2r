use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "r2r_cli_gpui_dial_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(par) = p.parent() {
            std::fs::create_dir_all(par).unwrap();
        }
        std::fs::write(&p, content).unwrap();
        p
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const MCP_STORE: &str = r#"mcp "store_srv", version: "0.1.0" do
  setting :port, env: "STORE_PORT", type: :i64, default: 7450
  params :OpenParams do
field :path, :string
  end
  tool :open, params: :OpenParams do
body do |path|
  "opened: #{path}"
end
  end
  transport :http, port: setting(:port)
end
"#;

const GPUI_FRAGMENT: &str = r#"fragment dsl: :ui do
  record :Problem, key: :id do
field :id, :i64
field :path, :string
field :line, :i64
field :col, :i64
field :severity, :string
field :message, :string
  end
  state do
list :problems, of: :Problem
  end
  connected :language
end
"#;

const GPUI_UI: &str = r#"ui "desk_app" do
  require_relative "lang/state"

  state do
field :status, :string, default: ""
  end

  action :open_doc, path: :string do
Store.open(path, then: :loaded)
  end

  action :loaded, text: :string do
@status = text
  end

  view :Main do
column :size_full do
  text @status
end
  end
end
"#;

#[test]
fn checks_multifile_gpui_app_with_sibling_app_rbst_mcp_and_lsp() {
    let dir = TempDir::new("app_rbst");
    dir.write("store.rbst", MCP_STORE);
    dir.write("lang/state.rbst", GPUI_FRAGMENT);
    let ui_path = dir.write("desk.rbst", GPUI_UI);
    dir.write(
        "app.rbst",
        r#"compose "desk_suite" do
  part :store, dsl: :mcp
  part :desk, dsl: :ui, crate: :gpui
  part :language, external: true, command: "r2r lsp"

  output :binary do
entry :desk
serve :store
connect :desk, to: :store, over: :mcp
connect :desk, to: :language, over: :lsp
  end
end
"#,
    );

    let app_path = dir.0.join("app.rbst");
    let app_src = std::fs::read_to_string(&app_path).unwrap();
    let (cir, can) = r2r_compose::compile(&app_path.to_string_lossy(), &app_src).expect("app.rbst must compile");
    assert!(!can.links.is_empty(), "cir={cir:?}");
    let path_str = ui_path.to_string_lossy().into_owned();
    let links = discover_sibling_links(&path_str);
    assert!(links.iter().any(|l| l.module_name == "Store" && l.ops.contains_key("open")));
    assert!(links.iter().any(|l| l.module_name == "Language" && l.protocol == r2r_gpui::ConnectedProtocol::Lsp));

    WorkspaceGpuiDomain
        .check(&path_str, GPUI_UI)
        .expect("WorkspaceGpuiDomain must check GPUI app via sibling app.rbst");
    let files = WorkspaceGpuiDomain
        .emit(&path_str, GPUI_UI)
        .expect("WorkspaceGpuiDomain must emit GPUI app via sibling app.rbst");
    assert!(files["src/state.rs"].contains("StoreOpen"));
}

#[test]
fn checks_multifile_gpui_app_with_sibling_compose_rbst() {
    let dir = TempDir::new("compose_rbst");
    dir.write("store.rbst", MCP_STORE);
    dir.write("lang/state.rbst", GPUI_FRAGMENT);
    let ui_path = dir.write("desk.rbst", GPUI_UI);
    dir.write(
        "compose.rbst",
        r#"compose "desk_suite" do
  part :store, dsl: :mcp
  part :desk, dsl: :ui, crate: :gpui

  output :binary do
entry :desk
serve :store
connect :desk, to: :store, over: :mcp
  end
end
"#,
    );

    let path_str = ui_path.to_string_lossy().into_owned();
    let links = discover_sibling_links(&path_str);
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].module_name, "Store");
    WorkspaceGpuiDomain
        .check(&path_str, GPUI_UI)
        .expect("WorkspaceGpuiDomain must check GPUI app via sibling compose.rbst");
}

const COMPOSED_GPUI_UI: &str = r#"ui "desk_app" do
  state do
field :status, :string, default: ""
  end

  action :open_doc, path: :string do
Store.open(path, then: :loaded)
  end

  action :loaded, text: :string do
@status = text
  end

  view :Main do
column :size_full do
  text @status
end
  end
end
"#;

#[test]
fn composes_gpui_and_mcp_parts_into_single_binary_crate() {
    let dir = TempDir::new("compose_gpui_mcp");
    dir.write("store.rbst", MCP_STORE);
    dir.write("desk.rbst", COMPOSED_GPUI_UI);
    let app_path = dir.write(
        "app.rbst",
        r#"compose "desk_suite" do
  part :store, dsl: :mcp
  part :desk, dsl: :ui, crate: :gpui

  output :binary do
entry :desk
serve :store
connect :desk, to: :store, over: :mcp
  end
end
"#,
    );

    let app_path_str = app_path.to_string_lossy().into_owned();
    let app_src = std::fs::read_to_string(&app_path).unwrap();
    let (ir, analyzed) = r2r_compose::compile(&app_path_str, &app_src)
        .expect("app.rbst must compile");
    let files = r2r_compose::emit_crate(&ir, &analyzed, &super::super::NativePartProvider)
        .expect("r2r_compose::emit_crate must succeed with GPUI + MCP parts");
    let reg = super::super::default_registry();
    let reg_files = reg
        .get_by_root("compose")
        .expect("compose domain registered")
        .emit(&app_path_str, &app_src)
        .expect("default_registry compose emit must succeed");
    assert_eq!(files, reg_files);

    let cargo = &files["Cargo.toml"];
    assert!(cargo.contains("gpui = \"0.2.2\""), "Cargo.toml missing gpui dep:\n{cargo}");
    assert!(cargo.contains("rmcp"), "Cargo.toml missing rmcp dep:\n{cargo}");
    assert!(cargo.contains("tokio"), "Cargo.toml missing tokio dep:\n{cargo}");

    let main_rs = &files["src/main.rs"];
    assert!(
        main_rs.contains("std::thread::spawn") && main_rs.contains("dispatch_serve"),
        "src/main.rs must spawn background serve thread:\n{main_rs}"
    );
    assert!(
        main_rs.contains("desk::run_from(&args)"),
        "src/main.rs must invoke desk::run_from(&args):\n{main_rs}"
    );

    for expected in [
        "src/desk.rs",
        "src/desk/types.rs",
        "src/desk/state.rs",
        "src/desk/views.rs",
        "src/desk/runtime.rs",
        "src/store/client.rs",
        "src/store.rs",
    ] {
        assert!(files.contains_key(expected), "missing emitted file {expected}");
    }

    let mut saw_store_client = false;
    for (rel, body) in &files {
        if (rel == "src/desk.rs" || rel.starts_with("src/desk/")) && rel.ends_with(".rs") {
            assert!(!body.contains("crate::state"), "{rel} leaked crate::state");
            assert!(!body.contains("crate::types"), "{rel} leaked crate::types");
            if body.contains("crate::store_client") {
                saw_store_client = true;
            }
        }
    }
    assert!(saw_store_client, "expected src/desk/*.rs to reference crate::store_client");
}

#[test]
fn nsh_and_default_ui_part_dispatch_stay_distinct() {
    use r2r_compose::PartProvider;

    let nsh_src = r##"ui "mini_nsh", crate: :nsh, version: "0.1.0", title: "Mini" do
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict
  set :target, :all
  set :linux_gtk, :opt_in
  state :count, :i64, default: 0
  theme do
color :bg, "#0b0f14"
color :fg, "#f3f6fa"
size :md, 16
  end
  view :App do
vstack gap: :md, padding: :md, bg: "theme.color.bg" do
  text "Count: #{@count}", color: "theme.color.fg"
end
  end
end
"##;
    let nsh_part = PartSpec {
        name: "app".to_string(),
        kind: PartKind::DomainFile {
            dsl: "ui".to_string(),
            crate_name: Some("nsh".to_string()),
            file: "app.rbst".to_string(),
            resolved_path: "app.rbst".to_string(),
        },
        optional: false,
        line: 1,
    };
    let nsh_art = super::super::NativePartProvider
        .compile_part_with_links(&nsh_part, "app.rbst", nsh_src, &[])
        .expect("nsh part must compile")
        .expect("nsh part must produce artifact");
    assert!(nsh_art.entry_from_fn.is_none());
    assert!(!nsh_art.deps.contains_key("gpui"));

    let standalone_gpui = r#"ui "mini_gpui" do
  state do
field :status, :string, default: "ok"
  end
  view :Main do
column :size_full do
  text @status
end
  end
end
"#;
    let default_gpui_part = PartSpec {
        name: "desk".to_string(),
        kind: PartKind::DomainFile {
            dsl: "ui".to_string(),
            crate_name: None,
            file: "desk.rbst".to_string(),
            resolved_path: "desk.rbst".to_string(),
        },
        optional: false,
        line: 1,
    };
    let gpui_art = super::super::NativePartProvider
        .compile_part_with_links(&default_gpui_part, "desk.rbst", standalone_gpui, &[])
        .expect("default ui part must compile as gpui")
        .expect("default ui part must produce artifact");
    assert_eq!(gpui_art.entry_from_fn.as_deref(), Some("run_from"));
    assert!(gpui_art.main_thread);
    assert!(gpui_art.deps.contains_key("gpui"));
}

#[test]
fn mounts_sibling_audio_part_in_standalone_gpui_emit() {
    let dir = TempDir::new("sibling_audio");
    dir.write(
        "synth_rig.rbst",
        r#"midi "synth_rig", version: "0.1.0" do
  set :rust, :none
  output :out, match: "Synth"
  device :lead, port: :out, channel: 1 do
cc :cutoff, number: 74, range: 0..127
  end
  law :lead_cutoff do
assert_cc :lead, :cutoff, value: 64, bytes: "B0 4A 40"
  end
end
"#,
    );
    let ui_src = r#"ui "synth_ui" do
  state do
field :status, :string, default: "ready"
  end
  view :Main do
column :size_full do
  text @status
end
  end
end
"#;
    let ui_path = dir.write("synth_ui.rbst", ui_src);
    dir.write(
        "app.rbst",
        r#"compose "synth_suite" do
  part :synth_rig, dsl: :audio
  part :synth_ui, dsl: :ui, crate: :gpui
  output :binary do
entry :synth_ui
  end
end
"#,
    );

    let path_str = ui_path.to_string_lossy().into_owned();
    let files = WorkspaceGpuiDomain
        .emit(&path_str, ui_src)
        .expect("standalone GPUI emit with sibling audio part must succeed");
    assert!(files.contains_key("src/synth_rig.rs"), "missing src/synth_rig.rs");
    assert!(files.contains_key("src/synth_rig/protocol.rs"), "missing src/synth_rig/protocol.rs");
    assert!(files.contains_key("src/synth_rig/runtime.rs"), "missing src/synth_rig/runtime.rs");
    assert!(
        files["src/main.rs"].contains("mod synth_rig;"),
        "src/main.rs missing mod synth_rig;:\n{}",
        files["src/main.rs"]
    );
    assert!(
        files["Cargo.toml"].contains("midir = \"0.10\""),
        "Cargo.toml missing midir dep:\n{}",
        files["Cargo.toml"]
    );
}

#[test]
fn compile_gpui_part_wires_lsp_link_from_provider_command() {
    let ui_src = r#"ui "editor_ui" do
  connected :language

  record :Problem, key: :id do
    field :id, :i64
    field :path, :string
    field :line, :i64
    field :col, :i64
    field :end_line, :i64
    field :end_col, :i64
    field :severity, :string
    field :message, :string
  end

  state do
    field :status, :string, default: "idle"
    list :problems, of: :Problem
  end

  init do
    Language.start
  end

  action :open_doc, path: :string, text: :string do
    @status = path
    Language.opened(path, text)
  end

  view :Main do
    column :size_full do
      text @status
    end
  end
end
"#;
    let lsp_link = AnalyzedLink {
        consumer: "editor".to_string(),
        provider: "language".to_string(),
        over: Transport::Lsp,
        operations: Vec::new(),
        provider_command: vec!["r2r".to_string(), "lsp".to_string()],
        events_route: None,
        line: 5,
    };
    let art = compile_gpui_part("editor.rbst", ui_src, &[lsp_link])
        .expect("compile_gpui_part with Transport::Lsp link must succeed");
    assert!(
        art.extra_files.contains_key("lsp.rs"),
        "composed GPUI part with LSP link must emit lsp.rs"
    );
    assert!(
        art.module_rs.contains("pub mod lsp;"),
        "mod.rs must declare pub mod lsp;:\n{}",
        art.module_rs
    );
    assert!(
        art.extra_files["state.rs"].contains("pub fn __language_published("),
        "state.rs missing LSP diagnostic plumbing"
    );
    assert!(
        art.extra_files["runtime.rs"].contains("pub fn drain_lsp("),
        "runtime.rs missing drain_lsp plumbing"
    );
    assert!(
        art.extra_files["runtime.rs"].contains(r#"&["r2r", "lsp"]"#),
        "runtime.rs missing forwarded provider_command:\n{}",
        art.extra_files["runtime.rs"]
    );
    assert!(art.deps.contains_key("serde_json"), "deps must include serde_json for LSP");
}
