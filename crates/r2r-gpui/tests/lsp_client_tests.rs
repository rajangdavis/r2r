#[allow(dead_code)]
#[path = "../assets/lsp_client.rs"]
mod lsp_client;

use r2r_core::{check_composed_module_with_stubs, check_crate_with_stubs, StubCrate};
use r2r_gpui::emit::{self, part_files};
use r2r_gpui::{compile_with_links, ConnectedModule, ConnectedProtocol};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("r2r_gpui_lsp_{tag}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn write(&self, rel: &str, body: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(&p, body).expect("write temp file");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

use crate::common;

fn lsp_stub_crates() -> Vec<StubCrate> {
    let mut stubs = common::gpui_stub_crates();
    stubs.push(StubCrate::new(
        "local_dep",
        r#"
pub fn helper_tag(input: &str) -> String { format!("tag:{input}") }
"#,
    ));
    stubs
}

#[test]
fn lsp_client_public_api_surface_is_callable() {
    let _ = lsp_client::take();
    let _ = lsp_client::take_hovers();
    let _ = lsp_client::take_tokens();
    let _ = lsp_client::take_completions();
    assert_eq!(lsp_client::problem_files(99), "");
}

#[test]
fn lsp_and_cx_background_path_bindings_compile_standalone_composed_and_headless() {
    let dir = TempDir::new("full_lsp");
    let local_dep_dir = dir.0.join("local_dep");
    dir.write(
        "local_dep/Cargo.toml",
        "[package]\nname = \"local_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    dir.write(
        "local_dep/src/lib.rs",
        "pub fn helper_tag(input: &str) -> String { format!(\"tag:{input}\") }\n",
    );
    dir.write(
        "app/bindings/desk.rb",
        r#"
module Desk
  extend T::Sig
  extend R2rCore::BindingDsl

  crate "local_dep", path: "../../local_dep"

  sig { void }
  rust "cx.defer(|_| ())", effect: true, cx: true
  def self.full_screen; end

  sig { returns(String) }
  rust "cx.read_from_clipboard().and_then(|c| c.text()).unwrap_or_default()", effect: true, cx: true
  def self.peek_clip; end

  sig { params(query: String).returns(String) }
  rust "local_dep::helper_tag(query)", effect: true, background: true
  def self.scan(query); end
end
"#,
    );

    let app_src = r#"
ui "code_bench", version: "0.1.0", title: "Code Bench", width: 1000, height: 700 do
  use_bindings :desk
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

  record :Hint, key: :id do
    field :id, :i64
    field :text, :string
  end

  record :Paint, key: :id do
    field :id, :i64
    field :tokens, :string
  end

  record :Choice, key: :id do
    field :id, :i64
    field :text, :string
    field :detail, :string
  end

  state do
    field :status, :string, default: ""
    list :problems, of: :Problem
    list :hint, of: :Hint
    list :paint, of: :Paint
    list :choices, of: :Choice
    derive :problem_count, :i64 do
      @problems.size
    end
  end

  init do
    Language.start
    Desk.full_screen
  end

  action :open_doc, path: :string, text: :string do
    Language.opened(path, text)
    Language.hover(path, 1, 1)
    Language.complete(path, 1, 2)
    Language.definition(path, 1, 1, then: :got_text)
    Language.symbols(path, then: :got_text)
    Language.problem_files(then: :got_text)
  end

  action :manage_doc, path: :string do
    Language.saved(path)
    Language.focus(path)
    Language.configure("{}")
    Language.closed(path)
    Language.stop
  end

  action :run_bindings, q: :string do
    Desk.peek_clip(then: :got_text)
    Desk.scan(q, then: :got_text)
  end

  action :got_text, value: :string do
    @status = value
  end

  view :Main do
    div do
      text @status
    end
  end
end
"#;
    let app_path = dir.write("app/app.rbst", app_src);

    let lsp_link = ConnectedModule {
        provider: "language".to_string(),
        module_name: "Language".to_string(),
        client_mod: String::new(),
        protocol: ConnectedProtocol::Lsp,
        command: vec!["r2r".to_string(), "lsp".to_string()],
        ops: BTreeMap::new(),
    };
    let ir = compile_with_links(app_path.to_str().unwrap(), app_src, &[lsp_link])
        .expect("compile GPUI app with LSP + cx/background/path bindings");

    let files = emit::files(&ir);
    assert!(files.contains_key("src/lsp.rs"), "standalone files must include src/lsp.rs");
    assert!(files["src/main.rs"].contains("mod lsp;"), "main.rs must declare mod lsp");
    assert!(files["Cargo.toml"].contains("serde_json = \"1\""), "Cargo.toml must include serde_json");

    let canon_dep = std::fs::canonicalize(&local_dep_dir).expect("canonical local_dep");
    let canon_str = canon_dep.to_string_lossy();
    assert!(
        files["Cargo.toml"].contains(&format!("local_dep = {{ path = \"{canon_str}\" }}")),
        "relative path: must resolve to canonical absolute path; got:\n{}",
        files["Cargo.toml"]
    );

    assert!(files["src/state.rs"].contains("pub fn __language_published("));
    assert!(files["src/state.rs"].contains("pub fn __language_hovered("));
    assert!(files["src/state.rs"].contains("pub fn __language_tokened("));
    assert!(files["src/state.rs"].contains("pub fn __language_completed("));
    assert!(files["src/runtime.rs"].contains("pub fn drain_lsp("));
    assert!(files["src/runtime.rs"].contains("pub fn start_lsp_drain("));
    assert!(files["src/runtime.rs"].contains("super::lsp::definition("));
    assert!(files["src/runtime.rs"].contains("super::lsp::symbols("));
    assert!(files["src/runtime.rs"].contains("super::lsp::problem_files("));
    assert!(files["src/runtime.rs"].contains("let cx: &mut gpui::App = &mut *cx;"));
    assert!(files["src/views.rs"].contains("super::runtime::start_lsp_drain(cx);"));

    // 1. Headless state crate stays 100% zero-dep (local_dep is not needed in state.rs since Desk has only effects)
    let state_files = emit::state_crate_files(&ir);
    check_crate_with_stubs("code_bench_state", &state_files, "src/lib.rs", "lib", &[])
        .expect("headless state crate compiles with zero external deps");

    // 2. Full standalone crate compiles cleanly under rustc -D warnings
    let stubs = lsp_stub_crates();
    check_crate_with_stubs("code_bench_bin", &files, "src/main.rs", "bin", &stubs)
        .expect("standalone LSP + bindings GPUI crate compiles under -D warnings");

    // 3. Composed part module compiles cleanly under rustc -D warnings
    let part = part_files(&ir);
    assert!(part.extra_files.contains_key("lsp.rs"), "composed part must include lsp.rs");
    assert!(part.mod_rs.contains("pub mod lsp;"), "composed mod.rs must declare pub mod lsp");
    assert!(part.deps.contains_key("serde_json"), "composed part deps must include serde_json");
    assert!(part.deps.contains_key("local_dep"), "composed part deps must include local_dep");
    let mut part_crate = BTreeMap::new();
    part_crate.insert("src/lib.rs".to_string(), part.mod_rs);
    for (rel, body) in part.extra_files {
        part_crate.insert(format!("src/{rel}"), body);
    }
    check_composed_module_with_stubs("code_bench_part", "code_bench", &part_crate, &stubs)
        .expect("composed LSP + bindings GPUI module compiles under -D warnings");
}
