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

fn lsp_stub_crates() -> Vec<StubCrate> {
    let gpui = StubCrate::new(
        "gpui",
        r#"
use std::future::Future;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

pub type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Pixels(pub f32);
impl From<Pixels> for f32 { fn from(p: Pixels) -> f32 { p.0 } }
pub fn px(v: f32) -> Pixels { Pixels(v) }

#[derive(Debug, Clone, Copy, Default)]
pub struct Point<T> { pub x: T, pub y: T }
#[derive(Debug, Clone, Copy, Default)]
pub struct Size<T> { pub width: T, pub height: T }
pub fn size<T>(width: T, height: T) -> Size<T> { Size { width, height } }

#[derive(Debug, Clone, Copy, Default)]
pub struct Bounds<T> { pub origin: Point<T>, pub size: Size<T> }
impl Bounds<Pixels> {
    pub fn centered(_display: Option<()>, sz: Size<Pixels>, _cx: &App) -> Self {
        Self { origin: Point { x: Pixels(0.0), y: Pixels(0.0) }, size: sz }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum WindowBounds { Windowed(Bounds<Pixels>), Maximized(Bounds<Pixels>) }
#[derive(Default)]
pub struct TitlebarOptions { pub title: Option<SharedString> }
#[derive(Default)]
pub struct WindowOptions { pub window_bounds: Option<WindowBounds>, pub titlebar: Option<TitlebarOptions> }

pub struct ClipboardItem;
impl ClipboardItem {
    pub fn new_string(_s: String) -> Self { Self }
    pub fn text(&self) -> Option<String> { None }
}

pub struct TextSystem;
impl TextSystem { pub fn add_fonts(&self, _: Vec<std::borrow::Cow<'static, [u8]>>) -> Result<()> { Ok(()) } }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorStyle {
    Arrow, IBeam, Crosshair, ClosedHand, OpenHand, PointingHand,
    ResizeLeftRight, ResizeUpDown, OperationNotAllowed, None,
}
pub trait Action: 'static {}
#[macro_export]
macro_rules! actions {
    ($ns:ident, [$($name:ident),* $(,)?]) => {
        $(
            #[derive(Clone, PartialEq, Eq)]
            pub struct $name;
            impl $crate::Action for $name {}
        )*
    };
}
pub struct KeyBinding;
impl KeyBinding {
    pub fn new<A: Action>(_keystrokes: &str, _action: A, _context: Option<&str>) -> Self { Self }
}
pub struct Menu { pub name: SharedString, pub items: Vec<MenuItem> }
pub struct MenuItem;
impl MenuItem {
    pub fn action<A: Action>(_name: impl Into<SharedString>, _action: A) -> Self { Self }
    pub fn separator() -> Self { Self }
}
pub struct AnyView;
pub struct AnyWindowHandle;
impl AnyWindowHandle {
    pub fn update<R, F: FnOnce(AnyView, &mut Window, &mut App) -> R>(&self, _cx: &mut App, _f: F) -> Result<R> { Err(String::new()) }
}

pub struct Window;
impl Window {
    pub fn viewport_size(&self) -> Size<Pixels> { size(px(1280.0), px(800.0)) }
    pub fn request_animation_frame(&mut self) {}
    pub fn minimize_window(&self) {}
    pub fn zoom_window(&self) {}
    pub fn toggle_fullscreen(&self) {}
}

pub struct Task<T>(PhantomData<T>);
impl<T> Task<T> { pub fn detach(self) {} }
impl<T> Future for Task<T> {
    type Output = T;
    fn poll(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<T> { Poll::Pending }
}

pub struct BackgroundExecutor;
impl BackgroundExecutor {
    pub fn spawn<F: Future + Send + 'static>(&self, _f: F) -> Task<F::Output>
    where F::Output: Send + 'static { Task(PhantomData) }
    pub fn timer(&self, _: std::time::Duration) -> Task<()> { Task(PhantomData) }
}

#[derive(Clone)]
pub struct AsyncApp;
impl AsyncApp {
    pub fn background_executor(&self) -> BackgroundExecutor { BackgroundExecutor }
}

pub trait UpdateCx {}
impl UpdateCx for App {}
impl UpdateCx for AsyncApp {}
impl<V> UpdateCx for Context<V> {}

pub struct WeakEntity<T>(PhantomData<T>);
impl<T> Clone for WeakEntity<T> { fn clone(&self) -> Self { Self(PhantomData) } }
impl<T> WeakEntity<T> {
    pub fn update<R, C: UpdateCx, F: FnOnce(&mut T, &mut Context<T>) -> R>(&self, _cx: &mut C, _f: F) -> Result<R> { Err(String::new()) }
}

pub struct Entity<T>(PhantomData<T>);
impl<T> Clone for Entity<T> { fn clone(&self) -> Self { Self(PhantomData) } }

pub struct Context<V> { app: App, _m: PhantomData<V> }
impl<V> Deref for Context<V> { type Target = App; fn deref(&self) -> &App { &self.app } }
impl<V> DerefMut for Context<V> { fn deref_mut(&mut self) -> &mut App { &mut self.app } }
impl<V> Context<V> {
    pub fn notify(&mut self) {}
    pub fn spawn<F, Fut>(&self, _f: F) -> Task<()>
    where F: FnOnce(WeakEntity<V>, &mut AsyncApp) -> Fut + 'static, Fut: Future<Output = ()> + 'static { Task(PhantomData) }
}

pub trait AppContext {
    fn new<T, F: FnOnce(&mut Context<T>) -> T>(&mut self, f: F) -> Entity<T>;
}
pub struct App { ts: TextSystem }
impl AppContext for App {
    fn new<T, F: FnOnce(&mut Context<T>) -> T>(&mut self, _f: F) -> Entity<T> { Entity(PhantomData) }
}
impl App {
    pub fn open_window<V, F: FnOnce(&mut Window, &mut App) -> Entity<V>>(&mut self, _opts: WindowOptions, _f: F) -> Result<()> { Ok(()) }
    pub fn activate(&mut self, _: bool) {}
    pub fn defer<F: FnOnce(&mut App) + 'static>(&mut self, _: F) {}
    pub fn read_from_clipboard(&self) -> Option<ClipboardItem> { None }
    pub fn text_system(&self) -> &TextSystem { &self.ts }
    pub fn on_action<A: Action, F: Fn(&A, &mut App) + 'static>(&mut self, _: F) {}
    pub fn bind_keys(&mut self, _: impl IntoIterator<Item = KeyBinding>) {}
    pub fn set_menus(&mut self, _: Vec<Menu>) {}
    pub fn active_window(&self) -> Option<AnyWindowHandle> { None }
    pub fn quit(&self) {}
    pub fn hide(&self) {}
    pub fn hide_other_apps(&self) {}
    pub fn unhide_other_apps(&self) {}
}

pub struct Application;
impl Application {
    pub fn new() -> Self { Self }
    pub fn run<F: FnOnce(&mut App) + 'static>(self, _f: F) {}
}

pub struct AnyElement;
pub trait IntoElement: Sized { fn into_any_element(self) -> AnyElement { AnyElement } }
pub trait Render: Sized + 'static { fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement; }

#[derive(Debug, Clone, Default)]
pub struct SharedString(pub String);
impl From<String> for SharedString { fn from(s: String) -> Self { Self(s) } }
impl From<&'static str> for SharedString { fn from(s: &'static str) -> Self { Self(s.to_string()) } }

pub trait AnimationExt: Sized {}
pub trait Styled: Sized {
    fn flex(self) -> Self { self }
    fn flex_col(self) -> Self { self }
    fn size_full(self) -> Self { self }
    fn cursor(self, _: CursorStyle) -> Self { self }
}
pub trait ParentElement: Sized {
    fn child(self, _: impl IntoElement) -> Self { self }
}

pub struct Div;
impl Styled for Div {}
impl ParentElement for Div {}
impl IntoElement for Div {}
impl IntoElement for String {}
impl IntoElement for &str {}
pub fn div() -> Div { Div }

pub mod prelude { pub use super::{IntoElement, ParentElement, Render, Styled}; }
"#,
    );

    let serde_json = StubCrate::new(
        "serde_json",
        r#"
use std::collections::BTreeMap;
use std::fmt;
use std::ops::{Index, IndexMut};

pub type Map<K, V> = BTreeMap<K, V>;

#[derive(Debug, Clone, PartialEq, Default)]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<Value>),
    Object(Map<String, Value>),
}

static NULL: Value = Value::Null;

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{{}}")
    }
}

impl PartialEq<i64> for Value {
    fn eq(&self, other: &i64) -> bool {
        matches!(self, Value::Int(v) if v == other)
    }
}

impl Index<&str> for Value {
    type Output = Value;
    fn index(&self, key: &str) -> &Self::Output {
        match self {
            Value::Object(m) => m.get(key).unwrap_or(&NULL),
            _ => &NULL,
        }
    }
}

impl IndexMut<&str> for Value {
    fn index_mut(&mut self, key: &str) -> &mut Self::Output {
        if !matches!(self, Value::Object(_)) {
            *self = Value::Object(Map::new());
        }
        match self {
            Value::Object(m) => m.entry(key.to_string()).or_insert(Value::Null),
            _ => unreachable!(),
        }
    }
}

impl Value {
    pub fn as_object(&self) -> Option<&Map<String, Value>> { match self { Self::Object(m) => Some(m), _ => None } }
    pub fn as_array(&self) -> Option<&Vec<Value>> { match self { Self::Array(a) => Some(a), _ => None } }
    pub fn as_i64(&self) -> Option<i64> { match self { Self::Int(v) => Some(*v), _ => None } }
    pub fn as_f64(&self) -> Option<f64> { match self { Self::Float(v) => Some(*v), _ => None } }
    pub fn as_bool(&self) -> Option<bool> { match self { Self::Bool(v) => Some(*v), _ => None } }
    pub fn as_str(&self) -> Option<&str> { match self { Self::String(v) => Some(v), _ => None } }
    pub fn is_null(&self) -> bool { matches!(self, Self::Null) }
    pub fn is_object(&self) -> bool { matches!(self, Self::Object(_)) }
    pub fn get(&self, k: &str) -> Option<&Value> { self.as_object().and_then(|m| m.get(k)) }
}

impl From<i64> for Value { fn from(v: i64) -> Self { Self::Int(v) } }
impl From<i32> for Value { fn from(v: i32) -> Self { Self::Int(v as i64) } }
impl From<usize> for Value { fn from(v: usize) -> Self { Self::Int(v as i64) } }
impl From<f64> for Value { fn from(v: f64) -> Self { Self::Float(v) } }
impl From<bool> for Value { fn from(v: bool) -> Self { Self::Bool(v) } }
impl From<String> for Value { fn from(v: String) -> Self { Self::String(v) } }
impl From<&str> for Value { fn from(v: &str) -> Self { Self::String(v.to_string()) } }
impl From<&String> for Value { fn from(v: &String) -> Self { Self::String(v.clone()) } }
impl From<&Value> for Value { fn from(v: &Value) -> Self { v.clone() } }
impl From<Vec<Value>> for Value { fn from(v: Vec<Value>) -> Self { Self::Array(v) } }
impl From<Map<String, Value>> for Value { fn from(v: Map<String, Value>) -> Self { Self::Object(v) } }

pub fn from_str<T: Default>(_s: &str) -> Result<T, String> { Ok(T::default()) }
pub fn from_slice<T: Default>(_b: &[u8]) -> Result<T, String> { Ok(T::default()) }
pub fn to_string_pretty(_v: &Value) -> Result<String, String> { Ok("{}".to_string()) }
pub fn to_val<T: ?Sized>(_: &T) -> Value { Value::Null }

#[macro_export]
macro_rules! json {
    ({ $($body:tt)* }) => {{
        let mut __m = $crate::Map::new();
        $crate::json!(@obj __m; $($body)*);
        $crate::Value::Object(__m)
    }};
    ([ $($body:tt)* ]) => {{
        let mut __a = Vec::new();
        $crate::json!(@arr __a; $($body)*);
        $crate::Value::Array(__a)
    }};
    (@obj $m:ident;) => {};
    (@obj $m:ident; $k:tt : { $($inner:tt)* } , $($rest:tt)*) => {
        $m.insert($k.to_string(), $crate::json!({ $($inner)* }));
        $crate::json!(@obj $m; $($rest)*);
    };
    (@obj $m:ident; $k:tt : { $($inner:tt)* }) => {
        $m.insert($k.to_string(), $crate::json!({ $($inner)* }));
    };
    (@obj $m:ident; $k:tt : [ $($inner:tt)* ] , $($rest:tt)*) => {
        $m.insert($k.to_string(), $crate::json!([ $($inner)* ]));
        $crate::json!(@obj $m; $($rest)*);
    };
    (@obj $m:ident; $k:tt : [ $($inner:tt)* ]) => {
        $m.insert($k.to_string(), $crate::json!([ $($inner)* ]));
    };
    (@obj $m:ident; $k:tt : $v:expr , $($rest:tt)*) => {
        $m.insert($k.to_string(), $crate::to_val(&($v)));
        $crate::json!(@obj $m; $($rest)*);
    };
    (@obj $m:ident; $k:tt : $v:expr) => {
        $m.insert($k.to_string(), $crate::to_val(&($v)));
    };
    (@arr $a:ident;) => {};
    (@arr $a:ident; { $($inner:tt)* } , $($rest:tt)*) => {
        $a.push($crate::json!({ $($inner)* }));
        $crate::json!(@arr $a; $($rest)*);
    };
    (@arr $a:ident; { $($inner:tt)* }) => {
        $a.push($crate::json!({ $($inner)* }));
    };
    (@arr $a:ident; [ $($inner:tt)* ] , $($rest:tt)*) => {
        $a.push($crate::json!([ $($inner)* ]));
        $crate::json!(@arr $a; $($rest)*);
    };
    (@arr $a:ident; [ $($inner:tt)* ]) => {
        $a.push($crate::json!([ $($inner)* ]));
    };
    (@arr $a:ident; $v:expr , $($rest:tt)*) => {
        $a.push($crate::to_val(&($v)));
        $crate::json!(@arr $a; $($rest)*);
    };
    (@arr $a:ident; $v:expr) => {
        $a.push($crate::to_val(&($v)));
    };
    ($v:expr) => { $crate::to_val(&($v)) };
}
"#,
    );

    let tokio = StubCrate::new(
        "tokio",
        r#"
pub mod runtime {
    pub struct Builder;
}
"#,
    );

    let local_dep = StubCrate::new(
        "local_dep",
        r#"
pub fn helper_tag(input: &str) -> String { format!("tag:{input}") }
"#,
    );

    vec![gpui, serde_json, tokio, local_dep]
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
