use r2r_core::invariants::{CompilePolicy, FipsStrictPass, InvariantPass, InvariantSuite, PqcStrictPass};
use r2r_core::runtime_check::{
    check_composed_module_with_stubs, check_crate_with_stubs, StubCrate,
};
use r2r_core::{Domain, Profiler};
use r2r_nsh::{build_reflection, compile, emit_files, NshDomain};
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static LAW_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

const COUNTER_SPEC: &str = r##"
nsh "counter", version: "0.1.0", title: "Counter", appearance: :dark do
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict
  set :target, :all
  set :linux_gtk, :opt_in

  state :count, :i64, default: 0
  derive :doubled, :i64, expr: "@count * 2"

  action :increment do
    inc :count, 1
  end

  action :decrement do
    dec :count, 1
  end

  theme do
    color :bg, "#0b0f14"
    color :fg, "#f3f6fa"
    color :accent, "#ff4d6d"
    size :sm, 8
    size :md, 16
    control :button, style: "px-3 py-2 rounded bg-accent text-fg"
  end

  view :App do
    vstack gap: :md, padding: :md, bg: "theme.color.bg" do
      text "Count: #{@count}", color: "theme.color.fg"
      text "Doubled: #{@doubled}", color: "theme.color.fg"
      when "@count > 0" do
        text "Positive!", color: "theme.color.accent"
      end
      hstack gap: :sm do
        button "Increment", on_press: :increment, style: "theme.control.button"
        button "Decrement", on_press: :decrement, style: "theme.control.button"
      end
    end
  end

  law :counter_increments do
    viewport 400, 600
    color_scheme :dark
    wait_for "Count: 0"
    press "Increment"
    wait_for "Count: 1"
    assert_text "Doubled: 2"
    assert_text "Positive!"
    max_recomputes 4
  end
end
"##;

const TASKS_SPEC: &str = r##"
ui "tasks", crate: :nsh, version: "0.1.0", title: "Tasks", id: "org.r2r.tasks", appearance: :system do
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict
  set :target, :all
  set :linux_gtk, :opt_in

  record :Task, key: :id do
    field :id, :u64
    field :title, :string
    field :done, :bool
  end

  state :tasks, [:Task]
  state :draft, :string, default: ""
  derive :remaining, :i64, expr: "@tasks.len"

  action :set_draft, params: { text: :string } do
    set :draft, "text"
  end

  action :add_task do
    push :tasks, id: "1_u64", title: "@draft", done: "false"
    clear :draft
  end

  action :toggle_task, params: { id: :u64 } do
    toggle_field :tasks, :id, :done
  end

  theme do
    color :bg, "#0b0f14"
    color :fg, "#f3f6fa"
    color :muted, "#8a96a8"
    color :accent, "#ff4d6d"
    size :sm, 8
    size :md, 16
    control :switch, track: "w-10 h-6 rounded-full bg-muted", thumb: "w-5 h-5 rounded-full bg-fg"
    control :button, style: "px-3 py-2 rounded bg-accent text-fg"
    control :input, style: "px-2 py-1 rounded bg-bg text-fg"
  end

  view :TaskBadge, props: { label: :string } do
    text "props.label", color: "theme.color.muted"
  end

  view :App do
    vstack gap: :md, padding: :md, bg: "theme.color.bg" do
      text "Remaining: #{@remaining}", color: "theme.color.fg"
      render :TaskBadge, label: "String::from(\"Synced\")"
      hstack gap: :sm do
        input value: "@draft", placeholder: "New task...", on_change: :set_draft, on_submit: :add_task, style: "theme.control.input"
        button "Add", on_press: :add_task, style: "theme.control.button"
      end
      when "@remaining > 0" do
        text "Has items", color: "theme.color.accent"
      end
      list "@tasks", id: "task-list", as: :task do
        hstack gap: :sm do
          switch checked: "task.done", style: "theme.control.switch", on_change: :toggle_task
          text "task.title", color: "theme.color.fg"
        end
      end
    end
  end

  law :add_and_scroll_tasks do
    viewport 390, 844
    color_scheme :dark
    fixture "/api/tasks", "[]"
    wait_for "Remaining: 0"
    type_text "input", "Ship r2r-nsh"
    press "Add"
    wait_for "Remaining: 1"
    assert_text "Has items"
    assert_text "Ship r2r-nsh"
    scroll "task-list", 420.0
    back
    max_recomputes 6
  end
end
"##;

fn nsh_v081_stubs() -> Vec<StubCrate> {
    let nsh_core = r##"
use std::cell::{Cell, RefCell};
use std::rc::Rc;

thread_local! {
    pub static RECOMPUTE_COUNT: Cell<usize> = const { Cell::new(0) };
}

pub fn reset_recomputes() { RECOMPUTE_COUNT.with(|c| c.set(0)); }
pub fn get_recomputes() -> usize { RECOMPUTE_COUNT.with(|c| c.get()) }
pub fn bump_recomputes() { RECOMPUTE_COUNT.with(|c| c.set(c.get() + 1)); }

#[macro_export]
macro_rules! native_module {
    ($name:expr, $root:ty) => {
        pub const NSH_NATIVE_MODULE_NAME: &str = $name;
        pub fn nsh_native_module_root() -> $root { <$root as Default>::default() }
    };
}

pub mod prelude {
    use super::{bump_recomputes, RefCell, Rc};

    pub struct Signal<T>(Rc<RefCell<T>>);
    impl<T> Clone for Signal<T> { fn clone(&self) -> Self { Self(Rc::clone(&self.0)) } }
    impl<T: Clone> Signal<T> {
        pub fn new(val: T) -> Self { Self(Rc::new(RefCell::new(val))) }
        pub fn get(&self) -> T { self.0.borrow().clone() }
        pub fn set(&self, val: T) { *self.0.borrow_mut() = val; bump_recomputes(); }
        pub fn update(&self, f: impl FnOnce(&mut T)) { f(&mut *self.0.borrow_mut()); bump_recomputes(); }
    }

    pub struct Computed<T>(Rc<dyn Fn() -> T>);
    impl<T> Clone for Computed<T> { fn clone(&self) -> Self { Self(Rc::clone(&self.0)) } }
    impl<T> Computed<T> { pub fn get(&self) -> T { (self.0)() } }
    pub fn computed<T: 'static>(f: impl Fn() -> T + 'static) -> Computed<T> { Computed(Rc::new(f)) }
    pub fn untracked<R>(f: impl FnOnce() -> R) -> R { f() }

    pub trait IntoText { fn into_text_fn(self) -> Rc<dyn Fn() -> String>; }
    impl IntoText for &str {
        fn into_text_fn(self) -> Rc<dyn Fn() -> String> { let s = self.to_string(); Rc::new(move || s.clone()) }
    }
    impl IntoText for String {
        fn into_text_fn(self) -> Rc<dyn Fn() -> String> { Rc::new(move || self.clone()) }
    }
    impl<F: Fn() -> String + 'static> IntoText for F {
        fn into_text_fn(self) -> Rc<dyn Fn() -> String> { Rc::new(self) }
    }

    pub struct ListIndex(pub usize);
    impl ListIndex { pub fn index(&self) -> usize { self.0 } }

    pub enum ElementKind {
        Group(Vec<Element>),
        Text(Rc<dyn Fn() -> String>),
        Button { label: Rc<dyn Fn() -> String>, on_press: Option<Rc<dyn Fn()>> },
        Switch { checked: Rc<dyn Fn() -> bool>, on_change: Option<Rc<dyn Fn(bool)>> },
        Input { value: Rc<dyn Fn() -> String>, on_change: Option<Rc<dyn Fn(String)>>, on_submit: Option<Rc<dyn Fn()>> },
        When { cond: Rc<dyn Fn() -> bool>, body: Rc<dyn Fn() -> Element> },
        List { len: Rc<dyn Fn() -> usize>, build: Rc<dyn Fn(ListIndex) -> Element> },
    }

    pub struct Element {
        pub id: Option<String>,
        pub kind: ElementKind,
    }

    impl Element {
        pub fn id(mut self, id: impl Into<String>) -> Self { self.id = Some(id.into()); self }
        pub fn gap(self, _: f64) -> Self { self }
        pub fn padding(self, _: f64) -> Self { self }
        pub fn style(self, _: &str) -> Self { self }
        pub fn color(self, _: &str) -> Self { self }
        pub fn bg(self, _: &str) -> Self { self }
        pub fn border(self, _: &str) -> Self { self }
        pub fn track_style(self, _: &str) -> Self { self }
        pub fn thumb_style(self, _: &str) -> Self { self }
        pub fn placeholder(self, _: &str) -> Self { self }
        pub fn children<I: IntoIterator<Item = Element>>(mut self, items: I) -> Self {
            self.kind = ElementKind::Group(items.into_iter().collect());
            self
        }
        pub fn keys<K: 'static>(self, _: impl Fn() -> Vec<K> + 'static) -> Self { self }
        pub fn on_press(mut self, f: impl Fn() + 'static) -> Self {
            if let ElementKind::Button { on_press, .. } = &mut self.kind { *on_press = Some(Rc::new(f)); }
            self
        }
        pub fn on_change_bool(mut self, f: impl Fn(bool) + 'static) -> Self {
            if let ElementKind::Switch { on_change, .. } = &mut self.kind { *on_change = Some(Rc::new(f)); }
            self
        }
        pub fn on_change_str(mut self, f: impl Fn(String) + 'static) -> Self {
            if let ElementKind::Input { on_change, .. } = &mut self.kind { *on_change = Some(Rc::new(f)); }
            self
        }
        pub fn on_submit(mut self, f: impl Fn() + 'static) -> Self {
            if let ElementKind::Input { on_submit, .. } = &mut self.kind { *on_submit = Some(Rc::new(f)); }
            self
        }
    }

    pub trait OnChangeArg<A> { fn bind_change(el: Element, f: Self) -> Element; }
    impl<F: Fn(bool) + 'static> OnChangeArg<bool> for F {
        fn bind_change(el: Element, f: Self) -> Element { el.on_change_bool(f) }
    }
    impl<F: Fn(String) + 'static> OnChangeArg<String> for F {
        fn bind_change(el: Element, f: Self) -> Element { el.on_change_str(f) }
    }
    impl Element {
        pub fn on_change<A, F: OnChangeArg<A>>(self, f: F) -> Self { F::bind_change(self, f) }
    }

    pub trait Component { fn render(&self) -> Element; }

    pub fn vstack() -> Element { Element { id: None, kind: ElementKind::Group(Vec::new()) } }
    pub fn hstack() -> Element { Element { id: None, kind: ElementKind::Group(Vec::new()) } }
    pub fn container() -> Element { Element { id: None, kind: ElementKind::Group(Vec::new()) } }
    pub fn text(t: impl IntoText) -> Element { Element { id: None, kind: ElementKind::Text(t.into_text_fn()) } }
    pub fn when(cond: impl Fn() -> bool + 'static, body: impl Fn() -> Element + 'static) -> Element {
        Element { id: None, kind: ElementKind::When { cond: Rc::new(cond), body: Rc::new(body) } }
    }
    pub fn virtual_list(len: impl Fn() -> usize + 'static, build: impl Fn(ListIndex) -> Element + 'static) -> Element {
        Element { id: None, kind: ElementKind::List { len: Rc::new(len), build: Rc::new(build) } }
    }
}

pub mod element {
    pub mod desktop {
        use crate::prelude::{Element, ElementKind};
        pub fn window(_title: impl Into<String>, root: Element) -> Element {
            Element { id: None, kind: ElementKind::Group(vec![root]) }
        }
    }
}
"##;

    let nsh_base = r##"
use nsh_core::prelude::{Element, ElementKind, IntoText};
use std::rc::Rc;

pub fn button(label: impl IntoText) -> Element {
    Element { id: None, kind: ElementKind::Button { label: label.into_text_fn(), on_press: None } }
}
pub fn switch(checked: impl Fn() -> bool + 'static) -> Element {
    Element { id: None, kind: ElementKind::Switch { checked: Rc::new(checked), on_change: None } }
}
pub fn input(value: impl Fn() -> String + 'static) -> Element {
    Element { id: None, kind: ElementKind::Input { value: Rc::new(value), on_change: None, on_submit: None } }
}
"##;

    let nsh_engine = r##"
use nsh_core::prelude::Element;

#[derive(Debug, Clone, Copy)]
pub enum ColorScheme { System, Light, Dark }

#[derive(Debug, Clone, Default)]
pub struct MemoryStorage;
impl MemoryStorage { pub fn new() -> Self { Self } }

#[derive(Debug, Clone, Default)]
pub struct Clock;
impl Clock { pub fn manual() -> Self { Self } }

#[derive(Debug, Clone, Default)]
pub struct StubNetwork { pub fixtures: Vec<(String, String)> }
impl StubNetwork {
    pub fn from_fixtures(items: &[(&str, &str)]) -> Self {
        Self { fixtures: items.iter().map(|(u, b)| ((*u).to_string(), (*b).to_string())).collect() }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WorkCounts { pub recomputes: usize }

pub struct EngineConfig {
    pub mount: Box<dyn Fn() -> Element>,
    pub viewport: (u32, u32),
    pub color_scheme: ColorScheme,
}

impl EngineConfig {
    pub fn new(mount: Box<dyn Fn() -> Element>) -> Self {
        Self { mount, viewport: (800, 600), color_scheme: ColorScheme::System }
    }
    pub fn storage(self, _: MemoryStorage) -> Self { self }
    pub fn clock(self, _: Clock) -> Self { self }
    pub fn network(self, _: StubNetwork) -> Self { self }
    pub fn viewport(mut self, w: u32, h: u32) -> Self { self.viewport = (w, h); self }
    pub fn color_scheme(mut self, cs: ColorScheme) -> Self { self.color_scheme = cs; self }
}
"##;

    let nsh_testing = r##"
use nsh_core::prelude::{Component, Element, ElementKind, ListIndex};
use nsh_engine::{EngineConfig, WorkCounts};

pub fn windowed_root<C: Component + Default + 'static>() -> Box<dyn Fn() -> Element> {
    Box::new(|| C::default().render())
}

pub struct Headless {
    root: Element,
}

fn collect_text(el: &Element, out: &mut Vec<String>) {
    match &el.kind {
        ElementKind::Group(children) => for c in children { collect_text(c, out); },
        ElementKind::Text(f) => out.push(f()),
        ElementKind::Button { label, .. } => out.push(label()),
        ElementKind::Switch { .. } => {}
        ElementKind::Input { value, .. } => out.push(value()),
        ElementKind::When { cond, body } => if cond() { collect_text(&body(), out); },
        ElementKind::List { len, build } => {
            for i in 0..len() { collect_text(&build(ListIndex(i)), out); }
        }
    }
}

fn press_in(el: &Element, target: &str) -> bool {
    match &el.kind {
        ElementKind::Group(children) => children.iter().any(|c| press_in(c, target)),
        ElementKind::Button { label, on_press } => {
            if label() == target {
                if let Some(cb) = on_press { cb(); }
                return true;
            }
            false
        }
        ElementKind::When { cond, body } => if cond() { press_in(&body(), target) } else { false },
        ElementKind::List { len, build } => (0..len()).any(|i| press_in(&build(ListIndex(i)), target)),
        _ => false,
    }
}

fn type_in(el: &Element, text: &str) -> bool {
    match &el.kind {
        ElementKind::Group(children) => children.iter().any(|c| type_in(c, text)),
        ElementKind::Input { on_change, .. } => {
            if let Some(cb) = on_change { cb(text.to_string()); }
            true
        }
        ElementKind::When { cond, body } => if cond() { type_in(&body(), text) } else { false },
        _ => false,
    }
}

fn submit_in(el: &Element) -> bool {
    match &el.kind {
        ElementKind::Group(children) => children.iter().any(submit_in),
        ElementKind::Input { on_submit, .. } => {
            if let Some(cb) = on_submit { cb(); }
            true
        }
        ElementKind::When { cond, body } => if cond() { submit_in(&body()) } else { false },
        _ => false,
    }
}

impl Headless {
    pub fn start(cfg: EngineConfig) -> Self {
        nsh_core::reset_recomputes();
        let root = (cfg.mount)();
        Self { root }
    }
    pub fn press(&mut self, label: &str) {
        assert!(press_in(&self.root, label), "button `{label}` not found in headless tree");
    }
    pub fn type_text(&mut self, _target: &str, text: &str) {
        assert!(type_in(&self.root, text), "input widget not found in headless tree");
    }
    pub fn submit(&mut self, _target: &str) {
        assert!(submit_in(&self.root), "input widget not found for submit");
    }
    pub fn scroll(&mut self, _target: &str, _offset: f64) {}
    pub fn back(&mut self) {}
    pub fn contains_text(&self, needle: &str) -> bool {
        let mut texts = Vec::new();
        collect_text(&self.root, &mut texts);
        texts.iter().any(|t| t.contains(needle))
    }
    pub fn wait_for(&mut self, needle: &str) {
        assert!(self.contains_text(needle), "wait_for failed: `{needle}` not found in rendered tree");
    }
    pub fn work_counts(&self) -> WorkCounts {
        WorkCounts { recomputes: nsh_core::get_recomputes() }
    }
}
"##;

    vec![
        StubCrate::new("nsh_core", nsh_core),
        StubCrate::new("nsh_base", nsh_base).with_dep("nsh_core"),
        StubCrate::new("nsh_engine", nsh_engine).with_dep("nsh_core"),
        StubCrate::new("nsh_testing", nsh_testing).with_deps(["nsh_core", "nsh_engine"]),
    ]
}

fn run_emitted_laws(tag: &str, crate_name: &str, files: &BTreeMap<String, String>) {
    let seq = LAW_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_nsh_laws_{tag}_{}_{}", std::process::id(), seq));
    let out_dir = dir.join("out");
    fs::create_dir_all(&out_dir).expect("create temp dir");
    for (rel, content) in files {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() { fs::create_dir_all(parent).expect("mkdir"); }
        fs::write(&p, content).expect("write emitted file");
    }
    let stubs = nsh_v081_stubs();
    let mut rlibs: BTreeMap<String, std::path::PathBuf> = BTreeMap::new();
    for stub in &stubs {
        let src = dir.join(format!("{}.rs", stub.name));
        fs::write(&src, &stub.lib_rs).expect("write stub");
        let mut cmd = Command::new("rustc");
        cmd.args(["--edition", "2021", "--crate-type", "lib", "--crate-name", &stub.name, "-A", "warnings"])
            .arg("--out-dir").arg(&out_dir)
            .arg("-L").arg(format!("dependency={}", out_dir.display()));
        for dep in &stub.deps {
            cmd.arg("--extern").arg(format!("{dep}={}", rlibs[dep].display()));
        }
        cmd.arg(&src);
        let out = cmd.output().expect("compile stub");
        assert!(out.status.success(), "stub `{}` failed:\n{}", stub.name, String::from_utf8_lossy(&out.stderr));
        rlibs.insert(stub.name.clone(), out_dir.join(format!("lib{}.rlib", stub.name)));
    }

    let mut lib_cmd = Command::new("rustc");
    lib_cmd.args(["--edition", "2021", "--crate-type", "lib", "--crate-name", crate_name, "-D", "warnings"])
        .arg("--out-dir").arg(&out_dir)
        .arg("-L").arg(format!("dependency={}", out_dir.display()))
        .arg("--extern").arg(format!("nsh_core={}", rlibs["nsh_core"].display()))
        .arg("--extern").arg(format!("nsh_base={}", rlibs["nsh_base"].display()))
        .arg(dir.join("src/lib.rs"));
    let lib_out = lib_cmd.output().expect("compile emitted lib");
    assert!(lib_out.status.success(), "emitted lib failed:\n{}", String::from_utf8_lossy(&lib_out.stderr));
    let app_rlib = out_dir.join(format!("lib{crate_name}.rlib"));

    let test_bin = out_dir.join(format!("{crate_name}_laws"));
    let mut test_cmd = Command::new("rustc");
    test_cmd.args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg("-L").arg(format!("dependency={}", out_dir.display()))
        .arg("--extern").arg(format!("{crate_name}={}", app_rlib.display()))
        .arg("--extern").arg(format!("nsh_core={}", rlibs["nsh_core"].display()))
        .arg("--extern").arg(format!("nsh_engine={}", rlibs["nsh_engine"].display()))
        .arg("--extern").arg(format!("nsh_testing={}", rlibs["nsh_testing"].display()))
        .arg("-o").arg(&test_bin)
        .arg(dir.join("tests/laws.rs"));
    let test_out = test_cmd.output().expect("compile emitted laws");
    assert!(test_out.status.success(), "emitted laws compile failed:\n{}", String::from_utf8_lossy(&test_out.stderr));

    let run_out = Command::new(&test_bin).output().expect("run laws binary");
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    let _ = fs::remove_dir_all(&dir);
    assert!(run_out.status.success(), "emitted laws execution failed:\nstdout:\n{stdout}\nstderr:\n{stderr}");
}

#[test]
fn golden_counter_compile_emit_compose_and_laws() {
    let ir = compile("counter.rbst", COUNTER_SPEC).expect("counter compiles");
    let files = emit_files(&ir);
    assert!(files["Cargo.toml"].contains("nsh-core = { version = \"0.8.1\", default-features = false }"));
    assert!(files["Cargo.toml"].contains("desktop-linux = [\"dep:nsh-platform-linux\"]"));
    assert!(!files["src/store.rs"].contains("crate::"));
    assert!(!files["src/views.rs"].contains("crate::"));
    assert!(!files["src/theme_tokens.rs"].contains("crate::"));
    assert!(files["src/views.rs"].contains("move || format!"));
    assert!(files["src/store.rs"].contains("untracked(move ||"));

    let stubs = nsh_v081_stubs();
    check_crate_with_stubs("counter", &files, "src/lib.rs", "lib", &stubs).expect("counter lib compiles");
    check_composed_module_with_stubs("counter", "app", &files, &stubs).expect("counter composes");
    check_crate_with_stubs("counter_bin", &files, "src/main.rs", "bin", &stubs).expect("counter bin compiles");
    run_emitted_laws("counter", &ir.crate_name(), &files);
}

#[test]
fn golden_tasks_compile_emit_compose_and_laws() {
    let ir = compile("tasks.rbst", TASKS_SPEC).expect("tasks compiles");
    let files = emit_files(&ir);
    assert!(files["nsh.json"].contains("\"id\": \"org.r2r.tasks\""));
    assert!(files["theme.json"].contains("\"#0b0f14\""));
    assert!(files["src/views.rs"].contains("virtual_list("));
    assert!(files["src/views.rs"].contains(".keys("));
    assert!(files["src/views.rs"].contains("at.index()"));

    let stubs = nsh_v081_stubs();
    check_crate_with_stubs("tasks", &files, "src/lib.rs", "lib", &stubs).expect("tasks lib compiles");
    check_composed_module_with_stubs("tasks", "app", &files, &stubs).expect("tasks composes");
    check_crate_with_stubs("tasks_bin", &files, "src/main.rs", "bin", &stubs).expect("tasks bin compiles");
    run_emitted_laws("tasks", &ir.crate_name(), &files);
}

#[test]
fn reflection_determinism_and_fips_pqc_passes() {
    let domain = NshDomain;
    assert_eq!(domain.root_keyword(), "nsh");
    assert_eq!(domain.domain(), "gpu");
    assert_eq!(domain.name(), "r2r-nsh");

    let mut p1 = Profiler::new("tasks.rbst", TASKS_SPEC.len());
    let (t1, f1) = domain.compile_emit("tasks.rbst", TASKS_SPEC, &mut p1).expect("emit 1");
    let mut p2 = Profiler::new("tasks.rbst", TASKS_SPEC.len());
    let t2 = domain.compile_check("tasks.rbst", TASKS_SPEC, &mut p2).expect("check 2");
    assert_eq!(t1.schema_fp, t2.schema_fp);
    assert!(t1.schema_fp.starts_with("r2r1:"));
    assert!(t1.fips_strict);
    assert!(t1.pqc_strict);
    assert!(t1.types.iter().any(|t| t.name == "Task" && t.kind == "shape"));

    let policy = CompilePolicy {
        forbid_rust_escape: true,
        forbid_vacuous_laws: true,
        forbid_impure_laws: true,
        fips_strict: true,
        pqc_strict: true,
        release: false,
    };
    FipsStrictPass.check(&t1, &f1, &policy).expect("FipsStrictPass passes");
    PqcStrictPass.check(&t1, &f1, &policy).expect("PqcStrictPass passes");
    InvariantSuite::default_universal().run(&t1, &f1, &policy).expect("default_universal passes");
    let _ = build_reflection;
}

fn assert_code(spec: &str, expected: &str) {
    let err = compile("bad.rbst", spec).expect_err(&format!("expected error `{expected}`"));
    assert!(
        err.diagnostics.iter().any(|d| d.code.as_deref() == Some(expected)),
        "expected `{expected}`, got:\n{err}"
    );
}

#[test]
fn enforces_all_documented_diagnostics() {
    // E-NSH-ROOT: missing crate: :nsh or wrong crate
    assert_code(r##"ui "bad" do end"##, "E-NSH-ROOT");
    assert_code(r##"ui "bad", crate: :gpui do end"##, "E-NSH-ROOT");
    assert_code(r##"cli "bad" do end"##, "E-NSH-ROOT");

    // E-NSH-STATIC-WHEN: literal, snapshot: true, and .get()
    assert_code(r##"nsh "w1" do state :c, :i64; view :App do when true do text "hi" end end end"##, "E-NSH-STATIC-WHEN");
    assert_code(r##"nsh "w2" do state :c, :i64; view :App do when "@c.get() > 0" do text "hi" end end end"##, "E-NSH-STATIC-WHEN");
    assert_code(r##"nsh "w3" do state :c, :i64; view :App do when "@c > 0", snapshot: true do text "hi" end end end"##, "E-NSH-STATIC-WHEN");

    // E-NSH-CELL-SIGNAL: local state/signal inside list
    assert_code(r##"
nsh "cell" do
  record :Item, key: :id do field :id, :u64 end
  state :items, [:Item]
  view :App do
    list "@items", as: :item do
      signal :leaked, default: 0
      text "item.id"
    end
  end
end
"##, "E-NSH-CELL-SIGNAL");

    // E-NSH-LIST-KEY: record missing key: or invalid key field
    assert_code(r##"
nsh "nokey" do
  record :Item do field :id, :u64 end
  state :items, [:Item]
  view :App do list "@items", as: :item do text "item.id" end end
end
"##, "E-NSH-LIST-KEY");
    assert_code(r##"
nsh "badkey" do
  record :Item, key: :missing do field :id, :u64 end
  state :items, [:Item]
  view :App do list "@items", as: :item do text "item.id" end end
end
"##, "E-NSH-LIST-KEY");

    // E-NSH-PROP-FORK: local signal initialized from props.*
    assert_code(r##"
nsh "fork" do
  view :Row, props: { title: :string } do
    signal :draft, from: props.title
    text "props.title"
  end
end
"##, "E-NSH-PROP-FORK");

    // E-NSH-UNSTYLED-CONTROL: switch and button without theme style
    assert_code(r##"nsh "sw" do state :on, :bool; view :App do switch checked: "@on" end end"##, "E-NSH-UNSTYLED-CONTROL");
    assert_code(r##"nsh "bt" do view :App do button "Click" end end"##, "E-NSH-UNSTYLED-CONTROL");

    // E-NSH-RAW-COLOR: raw hex and rgb(...) inside view
    assert_code(r##"nsh "hex" do view :App do text "hi", color: "#ff0000" end end"##, "E-NSH-RAW-COLOR");
    assert_code(r##"nsh "rgb" do view :App do vstack bg: "rgb(10, 20, 30)" do text "hi" end end end"##, "E-NSH-RAW-COLOR");

    // E-NSH-FIPS-NET: net or websocket with fips/pqc strict
    assert_code(r##"nsh "f1" do set :fips, :strict; set :net, :on end"##, "E-NSH-FIPS-NET");
    assert_code(r##"nsh "f2" do set :pqc, :strict; set :websocket, :on end"##, "E-NSH-FIPS-NET");

    // E-NSH-DUPLICATE, E-NSH-UNKNOWN-TYPE, E-NSH-UNKNOWN-TOKEN, E-NSH-LAW
    assert_code(r##"nsh "dup" do state :x, :i64; state :x, :i64 end"##, "E-NSH-DUPLICATE");
    assert_code(r##"nsh "ut" do state :x, :Ghost end"##, "E-NSH-UNKNOWN-TYPE");
    assert_code(r##"nsh "utok" do view :App do text "hi", color: "theme.color.nope" end end"##, "E-NSH-UNKNOWN-TOKEN");
    assert_code(r##"nsh "law1" do law :bad do bogus_step "x" end end"##, "E-NSH-LAW");
    assert_code(r##"nsh "law2" do law :empty do end end"##, "E-NSH-LAW");
}

#[test]
fn adversarial_keywords_collisions_nonfinite_and_escaping() {
    // Rust reserved keywords rejected
    assert_code(r##"nsh "kw1" do state :type, :i64 end"##, "E-NSH-SYNTAX");
    assert_code(r##"nsh "kw2" do action :match do end end"##, "E-NSH-SYNTAX");
    assert_code(r##"nsh "kw3" do view :async do end end"##, "E-NSH-SYNTAX");

    // Case-collision names rejected
    assert_code(r##"nsh "col1" do record :Task do field :id, :u64 end; record :task do field :id, :u64 end end"##, "E-NSH-DUPLICATE");
    assert_code(r##"nsh "col2" do state :foo_bar, :i64; state :fooBar, :i64 end"##, "E-NSH-DUPLICATE");

    // Non-finite floats in theme sizes & state defaults rejected
    assert_code(r##"nsh "nan1" do theme do size :bad, Float::NAN end end"##, "E-NSH-SYNTAX");
    assert_code(r##"nsh "inf1" do state :x, :f64, default: Float::INFINITY end"##, "E-NSH-SYNTAX");

    // Quoted/braced/backslash titles & labels + empty list compile cleanly under rustc -D warnings
    let adversarial = r##"
nsh "edge_app", version: "0.1.0", title: "He said \"hi\" \\ {0}" do
  set :linux_gtk, :off
  record :Row, key: :id do
    field :id, :u64
    field :note, :string
  end
  state :rows, [:Row]
  state :count, :i64, default: 0
  action :bump do inc :count, 1 end
  theme do
    color :fg, "#ffffff"
    control :button, style: "btn"
  end
  view :App do
    vstack do
      text "He said \"hi\" \\ {0}", color: "theme.color.fg"
      text "Braces {0} and #{@count}", color: "theme.color.fg"
      button "Go \"now\" \\ {1}", on_press: :bump, style: "theme.control.button"
      list "@rows", as: :r do
        text "r.note"
      end
    end
  end
  law :edge_ok do
    wait_for "He said \"hi\" \\ {0}"
    press "Go \"now\" \\ {1}"
    wait_for "Braces {0} and 1"
    max_recomputes 4
  end
end
"##;
    let ir = compile("edge.rbst", adversarial).expect("adversarial spec compiles");
    let files = emit_files(&ir);
    assert!(!files["Cargo.toml"].contains("nsh-platform-linux"));
    let stubs = nsh_v081_stubs();
    check_crate_with_stubs("edge_app", &files, "src/lib.rs", "lib", &stubs).expect("edge lib compiles");
    check_composed_module_with_stubs("edge_app", "app", &files, &stubs).expect("edge composes");
    check_crate_with_stubs("edge_bin", &files, "src/main.rs", "bin", &stubs).expect("edge bin compiles");
    run_emitted_laws("edge_app", &ir.crate_name(), &files);
}

#[test]
fn review_regressions_transitive_cell_signal_static_when_controls_collisions_and_string_keys() {
    // 1. E-NSH-CELL-SIGNAL via render :Child inside list
    let transitive_sig = r##"
nsh "cell_render" do
  record :Item, key: :id do field :id, :u64 end
  state :items, [:Item]
  view :RowCell do
    signal :leaked, default: 0
    text "row"
  end
  view :App do
    list "@items", as: :item do
      render :RowCell
    end
  end
end
"##;
    assert_code(transitive_sig, "E-NSH-CELL-SIGNAL");

    // 2. E-NSH-STATIC-WHEN bypasses: whitespace .get (), .get_untracked(), substring var match, unknown props
    assert_code(r##"nsh "w1" do state :ok, :bool; view :App do when "@ok.get ()" do text "x" end end end"##, "E-NSH-STATIC-WHEN");
    assert_code(r##"nsh "w2" do state :ok, :bool; view :App do when "@ok.get_untracked()" do text "x" end end end"##, "E-NSH-STATIC-WHEN");
    assert_code(
        r##"nsh "w3" do record :Row, key: :id do field :id, :u64 end; state :rows, [:Row]; view :App do list "@rows", as: :r do when "other.is_empty()" do text "x" end end end end"##,
        "E-NSH-STATIC-WHEN",
    );
    assert_code(r##"nsh "w4" do view :App do when "props.ghost" do text "x" end end end"##, "E-NSH-UNKNOWN-TOKEN");

    // 3. E-NSH-UNSTYLED-CONTROL bypasses: button referencing size or switch-only control; empty switch slots
    assert_code(r##"nsh "b1" do theme do size :md, 12 end; view :App do button "Go", style: "theme.size.md" end end"##, "E-NSH-UNSTYLED-CONTROL");
    assert_code(r##"nsh "b2" do theme do control :switch, track: "t", thumb: "h" end; view :App do button "Go", style: "theme.control.switch" end end"##, "E-NSH-UNSTYLED-CONTROL");
    assert_code(r##"nsh "s1" do state :on, :bool; view :App do switch "@on", track_style: "", thumb_style: "" end end"##, "E-NSH-UNSTYLED-CONTROL");

    // 4. Root crate leak, identifier collisions, non-ident size tokens, CSS Color 4
    assert_code(r##"nsh "bad_crate", crate: :gpui do end"##, "E-NSH-ROOT");
    assert_code(r##"nsh "col_sa" do state :count, :i64; action :count do end end"##, "E-NSH-DUPLICATE");
    assert_code(r##"nsh "col_new" do state :new, :i64 end"##, "E-NSH-DUPLICATE");
    assert_code(r##"nsh "col_store" do record :Store do field :id, :u64 end end"##, "E-NSH-DUPLICATE");
    assert_code(r##"nsh "col_rv" do record :App do field :id, :u64 end; view :App do text "hi" end end"##, "E-NSH-DUPLICATE");
    assert_code(r##"nsh "bad_gap" do view :App do vstack gap: "8" do text "hi" end end end"##, "E-NSH-UNKNOWN-TOKEN");
    assert_code(r##"nsh "oklch_raw" do view :App do text "hi", color: "oklch(0.7 0.2 150)" end end"##, "E-NSH-RAW-COLOR");

    // 5. String-keyed list + UTF-8 reactive text + PascalCase control token compile & pass live rustc -D warnings
    let utf8_and_str_key = r##"
ui "str_key_utf8", crate: :nsh, version: "0.1.0", title: "Café — Tasks" do
  record :Note, key: :slug do
    field :slug, :string
    field :title, :string
    field :done, :bool
  end
  state :notes, [:Note]
  state :count, :i64, default: 0
  action :bump do inc :count, 1 end
  action :toggle_note, params: { slug: :string } do
    toggle_field :notes, :slug, :done
  end
  theme do
    color :fg, "#f3f6fa"
    control :MySwitch, track: "w-10 h-6", thumb: "w-5 h-5"
    control :PrimaryBtn, style: "px-3 py-2"
  end
  view :App do
    vstack do
      text "✓ Café — #{@count}", color: "theme.color.fg"
      button "Bump ✓", on_press: :bump, style: "theme.control.MyBtn"
      list "@notes", as: :note do
        hstack do
          switch "note.done", style: "theme.control.MySwitch", on_change: :toggle_note
          text "note.title", color: "theme.color.fg"
        end
      end
    end
  end
  law :utf8_increment do
    wait_for "✓ Café — 0"
    press "Bump ✓"
    wait_for "✓ Café — 1"
    max_recomputes 4
  end
end
"##.replace("theme.control.MyBtn", "theme.control.PrimaryBtn");
    let ir = compile("utf8_str_key.rbst", &utf8_and_str_key).expect("utf8 + string-key spec compiles");
    let files = emit_files(&ir);
    assert!(files["src/views.rs"].contains("✓ Café — "), "UTF-8 text must not be corrupted");
    let stubs = nsh_v081_stubs();
    check_crate_with_stubs("str_key_utf8", &files, "src/lib.rs", "lib", &stubs).expect("str_key_utf8 lib compiles");
    check_composed_module_with_stubs("str_key_utf8", "app", &files, &stubs).expect("str_key_utf8 composes");
    check_crate_with_stubs("str_key_utf8_bin", &files, "src/main.rs", "bin", &stubs).expect("str_key_utf8 bin compiles");
    run_emitted_laws("str_key_utf8", &ir.crate_name(), &files);
}

#[test]
fn part_files_exports_composed_seam_and_compiles_as_bin_module() {
    let ir = compile("counter.rbst", COUNTER_SPEC).expect("counter compiles");
    let pf = r2r_nsh::emit::part_files(&ir);

    assert!(!pf.mod_rs.contains("#![forbid(unsafe_code)]"));
    assert!(!pf.mod_rs.contains("fn main("));
    assert!(!pf.mod_rs.contains("native_module!"));
    assert!(pf.mod_rs.contains("pub mod store;"));
    assert!(pf.mod_rs.contains("pub mod theme_tokens;"));
    assert!(pf.mod_rs.contains("pub mod views;"));
    assert!(pf.mod_rs.contains("pub use store::*;"));
    assert!(pf.mod_rs.contains("pub use views::{App, render_app};"));
    assert!(pf.mod_rs.contains("pub fn run() -> std::process::ExitCode"));
    assert!(pf.mod_rs.contains("platform::Root::of::<self::App>().tokens(self::theme_tokens::css_vars())"));

    assert!(pf.extra_files.contains_key("store.rs"));
    assert!(pf.extra_files.contains_key("theme_tokens.rs"));
    assert!(pf.extra_files.contains_key("views.rs"));
    assert!(pf.assets.contains_key("nsh.json"));
    assert!(pf.assets.contains_key("theme.json"));

    assert_eq!(pf.deps.get("nsh-core").map(String::as_str), Some(r#"{ version = "0.8.1", default-features = false }"#));
    assert_eq!(pf.deps.get("nsh-base").map(String::as_str), Some(r#"{ version = "0.8.1", default-features = false }"#));
    assert_eq!(pf.deps.get("nsh-platform-linux").map(String::as_str), Some(r#"{ version = "0.8.1", default-features = false, optional = true }"#));
    assert_eq!(pf.deps.get("nsh-platform-macos").map(String::as_str), Some(r#"{ version = "0.8.1", default-features = false, optional = true }"#));
    assert_eq!(pf.deps.get("nsh-platform-windows").map(String::as_str), Some(r#"{ version = "0.8.1", default-features = false, optional = true }"#));
    assert!(pf.dev_deps.contains_key("nsh-testing"));
    assert!(pf.dev_deps.contains_key("nsh-engine"));
    assert_eq!(pf.features.get("desktop-linux"), Some(&vec!["dep:nsh-platform-linux".to_string()]));
    assert_eq!(pf.features.get("desktop-macos"), Some(&vec!["dep:nsh-platform-macos".to_string()]));
    assert_eq!(pf.features.get("desktop-windows"), Some(&vec!["dep:nsh-platform-windows".to_string()]));

    // Explicit linux_gtk = :off omits nsh-platform-linux and desktop-linux.
    let no_gtk_ir = compile("no_gtk.rbst", r#"nsh "plain" do set :linux_gtk, :off; view :App do text "hi" end end"#).expect("plain compiles");
    let no_gtk_pf = r2r_nsh::emit::part_files(&no_gtk_ir);
    assert!(!no_gtk_pf.deps.contains_key("nsh-platform-linux"));
    assert!(!no_gtk_pf.features.contains_key("desktop-linux"));
    assert!(!no_gtk_pf.mod_rs.contains("desktop-linux"));
    let no_gtk_files = r2r_nsh::emit::files(&no_gtk_ir);
    assert!(!no_gtk_files["src/main.rs"].contains("desktop-linux"));

    // Mount as a composed binary shell: src/main.rs + src/app.rs + src/app/{store,theme_tokens,views}.rs.
    let mut bin_files = BTreeMap::new();
    bin_files.insert("src/main.rs".to_string(), "mod app;\nfn main() -> std::process::ExitCode { app::run() }\n".to_string());
    bin_files.insert("src/app.rs".to_string(), pf.mod_rs.clone());
    for (rel, body) in &pf.extra_files {
        bin_files.insert(format!("src/app/{rel}"), body.clone());
    }
    let stubs = nsh_v081_stubs();
    check_crate_with_stubs("counter_part_bin", &bin_files, "src/main.rs", "bin", &stubs)
        .expect("composed NSH part binary compiles cleanly under rustc -D warnings");
}
