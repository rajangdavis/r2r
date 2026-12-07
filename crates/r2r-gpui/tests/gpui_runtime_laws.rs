//! Executable GPUI 0.2.2 runtime-law suite for `r2r-gpui`.
//!
//! Compiles real emitted `r2r-gpui` crates against an instrumented `gpui` stub
//! that walks the element tree, executes `deferred` layers under GPUI 0.2.2's
//! non-reentrant `defer_draw` invariant, enforces per-frame `ElementId`
//! uniqueness, runs `canvas` prepaint callbacks, and dispatches live pointer
//! and keyboard events through `Context::listener`.

use r2r_core::runtime_check::{run_tests_with_stubs, StubCrate};
use r2r_gpui::compile;
use r2r_gpui::emit::{self, invariants::verify_gpui_invariants};
use std::collections::BTreeMap;

fn instrumented_stubs() -> Vec<StubCrate> {
    let gpui = StubCrate::new("gpui", INSTRUMENTED_GPUI_STUB);
    let serde_json = StubCrate::new(
        "serde_json",
        r#"
use std::collections::BTreeMap;
pub type Map<K, V> = BTreeMap<K, V>;
#[derive(Debug, Clone)]
pub enum Value { Object(Map<String, Value>), Int(i64), Float(f64), Bool(bool), Str(String) }
impl Value {
    pub fn as_object(&self) -> Option<&Map<String, Value>> { match self { Self::Object(m) => Some(m), _ => None } }
    pub fn as_i64(&self) -> Option<i64> { match self { Self::Int(v) => Some(*v), _ => None } }
    pub fn as_f64(&self) -> Option<f64> { match self { Self::Float(v) => Some(*v), _ => None } }
    pub fn as_bool(&self) -> Option<bool> { match self { Self::Bool(v) => Some(*v), _ => None } }
    pub fn as_str(&self) -> Option<&str> { match self { Self::Str(v) => Some(v), _ => None } }
}
impl From<i64> for Value { fn from(v: i64) -> Self { Self::Int(v) } }
impl From<i32> for Value { fn from(v: i32) -> Self { Self::Int(v as i64) } }
impl From<f64> for Value { fn from(v: f64) -> Self { Self::Float(v) } }
impl From<bool> for Value { fn from(v: bool) -> Self { Self::Bool(v) } }
impl From<String> for Value { fn from(v: String) -> Self { Self::Str(v) } }
pub fn from_str(_s: &str) -> Result<Value, String> { Ok(Value::Object(Map::new())) }
pub fn to_string_pretty(_v: &Value) -> Result<String, String> { Ok("{}".to_string()) }
"#,
    );
    vec![gpui, serde_json]
}

const INSTRUMENTED_GPUI_STUB: &str = r##"
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::future::Future;
use std::ops::{Add, Deref, DerefMut, Range, Sub};
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context as TaskContext, Poll};

pub type Result<T> = std::result::Result<T, String>;

thread_local! {
    static DEFERRED_DRAWING: Cell<usize> = const { Cell::new(0) };
}

struct DeferredGuard;
impl DeferredGuard {
    fn enter() -> Self {
        DEFERRED_DRAWING.with(|c| c.set(c.get() + 1));
        Self
    }
}
impl Drop for DeferredGuard {
    fn drop(&mut self) {
        DEFERRED_DRAWING.with(|c| c.set(c.get().saturating_sub(1)));
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Pixels(pub f32);
impl From<Pixels> for f32 { fn from(p: Pixels) -> f32 { p.0 } }
impl Add for Pixels { type Output = Pixels; fn add(self, rhs: Self) -> Self { Pixels(self.0 + rhs.0) } }
impl Sub for Pixels { type Output = Pixels; fn sub(self, rhs: Self) -> Self { Pixels(self.0 - rhs.0) } }
pub fn px(v: f32) -> Pixels { Pixels(v) }

pub trait Length { fn to_px(&self) -> Option<f32> { None } }
impl Length for Pixels { fn to_px(&self) -> Option<f32> { Some(self.0) } }
#[derive(Debug, Clone, Copy)]
pub struct DefiniteLength(pub f32);
impl Length for DefiniteLength {}
pub fn relative(v: f32) -> DefiniteLength { DefiniteLength(v) }

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Radians(pub f32);
pub fn radians(v: f32) -> Radians { Radians(v) }
#[derive(Debug, Clone, Copy, Default)]
pub struct Transformation;
impl Transformation { pub fn rotate(_: Radians) -> Self { Self } }

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Rgba { pub r: f32, pub g: f32, pub b: f32, pub a: f32 }
pub fn rgb(v: u32) -> Rgba {
    Rgba { r: ((v >> 16) & 0xff) as f32 / 255.0, g: ((v >> 8) & 0xff) as f32 / 255.0, b: (v & 0xff) as f32 / 255.0, a: 1.0 }
}
pub fn rgba(v: u32) -> Rgba {
    Rgba { r: ((v >> 24) & 0xff) as f32 / 255.0, g: ((v >> 16) & 0xff) as f32 / 255.0, b: ((v >> 8) & 0xff) as f32 / 255.0, a: (v & 0xff) as f32 / 255.0 }
}
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Hsla { pub h: f32, pub s: f32, pub l: f32, pub a: f32 }
impl From<Rgba> for Hsla { fn from(c: Rgba) -> Self { Self { h: 0.0, s: 0.0, l: 0.0, a: c.a } } }
pub fn hsla(h: f32, s: f32, l: f32, a: f32) -> Hsla { Hsla { h, s, l, a } }

pub trait Fill { fn to_rgba(&self) -> Option<Rgba> { None } }
impl Fill for Rgba { fn to_rgba(&self) -> Option<Rgba> { Some(*self) } }
impl Fill for Hsla {}
#[derive(Debug, Clone, Copy)]
pub struct LinearColorStop;
#[derive(Debug, Clone, Copy)]
pub struct LinearGradient;
impl Fill for LinearGradient {}
pub fn linear_color_stop(_: impl Fill, _: f32) -> LinearColorStop { LinearColorStop }
pub fn linear_gradient(_: f32, _: LinearColorStop, _: LinearColorStop) -> LinearGradient { LinearGradient }

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Point<T> { pub x: T, pub y: T }
pub fn point<T>(x: T, y: T) -> Point<T> { Point { x, y } }
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Size<T> { pub width: T, pub height: T }
pub fn size<T>(width: T, height: T) -> Size<T> { Size { width, height } }
#[derive(Debug, Clone, Copy, Default)]
pub struct BoxShadow { pub color: Hsla, pub offset: Point<Pixels>, pub blur_radius: Pixels, pub spread_radius: Pixels }
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Bounds<T> { pub origin: Point<T>, pub size: Size<T> }
impl Bounds<Pixels> {
    pub fn new(origin: Point<Pixels>, size: Size<Pixels>) -> Self { Self { origin, size } }
    pub fn centered(_: Option<()>, sz: Size<Pixels>, _: &App) -> Self { Self { origin: point(px(0.0), px(0.0)), size: sz } }
}

pub struct PaintQuad;
pub fn fill(_: Bounds<Pixels>, _: impl Fill) -> PaintQuad { PaintQuad }
pub struct Path;
pub struct PathBuilder;
impl PathBuilder {
    pub fn fill() -> Self { Self }
    pub fn stroke(_: Pixels) -> Self { Self }
    pub fn move_to(&mut self, _: Point<Pixels>) {}
    pub fn line_to(&mut self, _: Point<Pixels>) {}
    pub fn arc_to(&mut self, _: Point<Pixels>, _: Pixels, _: bool, _: bool, _: Point<Pixels>) {}
    pub fn close(&mut self) {}
    pub fn build(self) -> Result<Path> { Ok(Path) }
}

#[derive(Debug, Clone, Copy)]
pub enum WindowBounds { Windowed(Bounds<Pixels>), Maximized(Bounds<Pixels>) }
#[derive(Default)]
pub struct TitlebarOptions { pub title: Option<SharedString> }
#[derive(Default)]
pub struct WindowOptions { pub window_bounds: Option<WindowBounds>, pub titlebar: Option<TitlebarOptions> }

#[derive(Debug, Clone, Copy)]
pub struct FontWeight(pub f32);
impl FontWeight {
    pub const NORMAL: Self = Self(400.0);
    pub const MEDIUM: Self = Self(500.0);
    pub const SEMIBOLD: Self = Self(600.0);
    pub const BOLD: Self = Self(700.0);
}

pub trait AssetSource: Send + Sync + 'static {
    fn load(&self, path: &str) -> Result<Option<std::borrow::Cow<'static, [u8]>>>;
    fn list(&self, path: &str) -> Result<Vec<SharedString>>;
}

pub struct ClipboardItem;
impl ClipboardItem { pub fn new_string(_: String) -> Self { Self } pub fn text(&self) -> Option<String> { None } }

#[derive(Debug, Clone, Default)]
pub struct FocusHandle;
impl FocusHandle {
    pub fn contains_focused(&self, _: &Window, _: &App) -> bool { false }
    pub fn is_focused(&self, _: &Window) -> bool { false }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton { Left, Right, Middle }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchPhase { Capture, Bubble }
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Modifiers { pub control: bool, pub alt: bool, pub shift: bool, pub platform: bool, pub function: bool }
impl Modifiers {
    pub fn secondary(&self) -> bool {
        #[cfg(target_os = "macos")] { self.platform }
        #[cfg(not(target_os = "macos"))] { self.control }
    }
}
pub struct MouseDownEvent { pub position: Point<Pixels>, pub button: MouseButton, pub modifiers: Modifiers }
pub struct MouseMoveEvent { pub position: Point<Pixels>, pub pressed_button: Option<MouseButton> }
pub struct MouseUpEvent { pub position: Point<Pixels>, pub button: MouseButton }
#[derive(Debug, Clone, Default)]
pub struct Keystroke { pub key: String, pub key_char: Option<String>, pub modifiers: Modifiers }
pub struct KeyDownEvent { pub keystroke: Keystroke }
pub struct ModifiersChangedEvent { pub modifiers: Modifiers }
pub struct ClickEvent;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct UnderlineStyle { pub thickness: Pixels, pub color: Option<Hsla>, pub wavy: bool }
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HighlightStyle { pub color: Option<Hsla>, pub background_color: Option<Hsla>, pub underline: Option<UnderlineStyle> }
#[derive(Debug, Clone, Default)]
pub struct TextLayout { text: String }
impl TextLayout {
    pub fn index_for_position(&self, pos: Point<Pixels>) -> std::result::Result<usize, usize> {
        let col = (pos.x.0 / 8.0).floor().max(0.0) as usize;
        let byte_ix = self.text.char_indices().nth(col).map_or(self.text.len(), |(i, _)| i);
        Ok(byte_ix)
    }
}
pub struct StyledText {
    pub text: String,
    pub highlights: Vec<(Range<usize>, HighlightStyle)>,
    layout: TextLayout,
}
impl StyledText {
    pub fn new(text: impl Into<SharedString>) -> Self {
        let s = text.into().0;
        let layout = TextLayout { text: s.clone() };
        Self { text: s, highlights: Vec::new(), layout }
    }
    pub fn with_highlights(mut self, highlights: impl IntoIterator<Item = (Range<usize>, HighlightStyle)>) -> Self {
        self.highlights = highlights.into_iter().collect();
        self
    }
    pub fn layout(&self) -> &TextLayout { &self.layout }
}
impl IntoElement for StyledText {
    fn into_any_element(self) -> AnyElement {
        AnyElement(ElementNode::new(NodeKind::StyledText { text: self.text, highlights: self.highlights }))
    }
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FontFeatures(pub std::sync::Arc<Vec<(String, u32)>>);
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextStyleRefinement { pub font_features: Option<FontFeatures> }
#[derive(Debug, Clone, Copy, Default)]
pub struct AbsoluteLength(pub Pixels);
impl AbsoluteLength { pub fn to_pixels(&self, _rem: Pixels) -> Pixels { self.0 } }
#[derive(Debug, Clone, Default)]
pub struct TextRun { pub len: usize }
#[derive(Debug, Clone, Default)]
pub struct TextStyle { pub font_size: AbsoluteLength }
impl TextStyle { pub fn to_run(&self, len: usize) -> TextRun { TextRun { len } } }
#[derive(Debug, Clone, Copy, Default)]
pub struct ShapedLine { pub width: Pixels }

#[derive(Debug, Clone, Copy)]
pub enum HitboxBehavior { Normal }
#[derive(Debug, Clone, Copy, Default)]
pub struct Hitbox { pub hovered: bool }
impl Hitbox { pub fn is_hovered(&self, _: &Window) -> bool { self.hovered } }

#[derive(Clone, Default)]
pub struct TextSystem { pub loaded_font_bytes: Rc<RefCell<Vec<usize>>> }
impl TextSystem {
    pub fn add_fonts(&self, fonts: Vec<std::borrow::Cow<'static, [u8]>>) -> Result<()> {
        let mut v = self.loaded_font_bytes.borrow_mut();
        for f in fonts { v.push(f.len()); }
        Ok(())
    }
    pub fn shape_line(&self, text: SharedString, _: Pixels, _: &[TextRun], _: Option<Pixels>) -> ShapedLine {
        ShapedLine { width: px((text.0.len() as f32) * 8.0) }
    }
}

#[derive(Clone)]
pub struct Animation {
    pub ms: u64,
    pub ease: Rc<dyn Fn(f32) -> f32>,
    pub repeating: bool,
}
impl Animation {
    pub fn new(d: std::time::Duration) -> Self { Self { ms: d.as_millis() as u64, ease: Rc::new(|t| t), repeating: false } }
    pub fn with_easing(mut self, f: impl Fn(f32) -> f32 + 'static) -> Self { self.ease = Rc::new(f); self }
    pub fn repeat(mut self) -> Self { self.repeating = true; self }
}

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
pub struct AnyWindowHandle;
impl AnyWindowHandle {
    pub fn update<R, F: FnOnce(AnyView, &mut Window, &mut App) -> R>(&self, _cx: &mut App, _f: F) -> Result<R> { Err(String::new()) }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct StyleSnap {
    pub w: Option<f32>,
    pub h: Option<f32>,
    pub size: Option<f32>,
    pub left: Option<f32>,
    pub top: Option<f32>,
    pub opacity: Option<f32>,
    pub bg: Option<Rgba>,
    pub text_color: Option<Rgba>,
    pub border_color: Option<Rgba>,
    pub cursor: Option<CursorStyle>,
}

#[derive(Debug, Clone)]
pub struct AnimRecord {
    pub id: String,
    pub ms: u64,
    pub at_0: StyleSnap,
    pub at_half: StyleSnap,
    pub at_1: StyleSnap,
}

pub struct Window {
    pub focused: usize,
    pub viewport: Size<Pixels>,
    pub anim_frames: usize,
    pub hitbox_hovered: bool,
    pub ts: TextSystem,
    pub mouse_up_listeners: Vec<Box<dyn Fn(&MouseUpEvent, DispatchPhase, &mut Window, &mut App)>>,
}
impl Default for Window {
    fn default() -> Self { Self::new() }
}
impl Window {
    pub fn new() -> Self {
        Self { focused: 0, viewport: size(px(1280.0), px(800.0)), anim_frames: 0, hitbox_hovered: false, ts: TextSystem::default(), mouse_up_listeners: Vec::new() }
    }
    pub fn text_style(&self) -> TextStyle { TextStyle { font_size: AbsoluteLength(px(14.0)) } }
    pub fn rem_size(&self) -> Pixels { px(16.0) }
    pub fn text_system(&self) -> &TextSystem { &self.ts }
    pub fn viewport_size(&self) -> Size<Pixels> { self.viewport }
    pub fn request_animation_frame(&mut self) { self.anim_frames += 1; }
    pub fn focus(&mut self, _: &FocusHandle) { self.focused += 1; }
    pub fn insert_hitbox(&mut self, _: Bounds<Pixels>, _: HitboxBehavior) -> Hitbox { Hitbox { hovered: self.hitbox_hovered } }
    pub fn paint_quad(&mut self, _: PaintQuad) {}
    pub fn paint_path(&mut self, _: Path, _: impl Fill) {}
    pub fn on_mouse_event<E: 'static, F>(&mut self, f: F) where F: Fn(&E, DispatchPhase, &mut Window, &mut App) + 'static {
        if std::any::TypeId::of::<E>() == std::any::TypeId::of::<MouseUpEvent>() {
            self.mouse_up_listeners.push(Box::new(move |ev: &MouseUpEvent, phase, win, app| {
                if let Some(e) = (ev as &dyn std::any::Any).downcast_ref::<E>() { f(e, phase, win, app); }
            }));
        }
    }
    pub fn dispatch_mouse_up(&mut self, position: Point<Pixels>, app: &mut App) {
        let ev = MouseUpEvent { position, button: MouseButton::Left };
        let listeners = std::mem::take(&mut self.mouse_up_listeners);
        for l in &listeners { l(&ev, DispatchPhase::Bubble, self, app); }
        self.mouse_up_listeners = listeners;
    }
    pub fn minimize_window(&self) {}
    pub fn zoom_window(&self) {}
    pub fn toggle_fullscreen(&self) {}
}

pub struct Task<T>(std::marker::PhantomData<T>);
impl<T> Task<T> { pub fn detach(self) {} }
impl<T> Future for Task<T> {
    type Output = T;
    fn poll(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<T> { Poll::Pending }
}
pub struct BackgroundExecutor;
impl BackgroundExecutor {
    pub fn spawn<F: Future + Send + 'static>(&self, _: F) -> Task<F::Output> where F::Output: Send + 'static { Task(std::marker::PhantomData) }
    pub fn timer(&self, _: std::time::Duration) -> Task<()> { Task(std::marker::PhantomData) }
}
#[derive(Clone)]
pub struct AsyncApp;
impl AsyncApp { pub fn background_executor(&self) -> BackgroundExecutor { BackgroundExecutor } }

pub trait UpdateCx {}
impl UpdateCx for App {}
impl UpdateCx for AsyncApp {}
impl<V> UpdateCx for Context<V> {}

pub struct WeakEntity<T> { inner: Weak<RefCell<T>> }
impl<T> Clone for WeakEntity<T> { fn clone(&self) -> Self { Self { inner: self.inner.clone() } } }
impl<T: 'static> WeakEntity<T> {
    pub fn update<R, C: UpdateCx, F: FnOnce(&mut T, &mut Context<T>) -> R>(&self, _cx: &mut C, f: F) -> Result<R> {
        let Some(rc) = self.inner.upgrade() else { return Err("dropped".into()); };
        let ent = Entity { inner: rc.clone() };
        let mut cx = Context::new(ent);
        let mut borrow = rc.borrow_mut();
        Ok(f(&mut *borrow, &mut cx))
    }
}

pub struct Entity<T> { pub inner: Rc<RefCell<T>> }
impl<T> Clone for Entity<T> { fn clone(&self) -> Self { Self { inner: self.inner.clone() } } }
impl<T: 'static> Entity<T> {
    pub fn new(value: T) -> Self { Self { inner: Rc::new(RefCell::new(value)) } }
    pub fn downgrade(&self) -> WeakEntity<T> { WeakEntity { inner: Rc::downgrade(&self.inner) } }
    pub fn update<R, C: UpdateCx, F: FnOnce(&mut T, &mut Context<T>) -> R>(&self, _cx: &mut C, f: F) -> R {
        let mut cx = Context::new(self.clone());
        let mut borrow = self.inner.borrow_mut();
        f(&mut *borrow, &mut cx)
    }
}
impl<T: Render> IntoElement for Entity<T> {
    fn into_any_element(self) -> AnyElement { AnyElement(ElementNode::new(NodeKind::Entity)) }
}
pub struct AnyView;

pub struct Context<V> {
    app: App,
    entity: Option<Entity<V>>,
    pub notified: Rc<Cell<usize>>,
    pub stopped: Rc<Cell<bool>>,
}
impl<V: 'static> Context<V> {
    pub fn new(entity: Entity<V>) -> Self {
        let stopped = Rc::new(Cell::new(false));
        Self { app: App::with_stopped(stopped.clone()), entity: Some(entity), notified: Rc::new(Cell::new(0)), stopped }
    }
    fn detached() -> Self {
        let stopped = Rc::new(Cell::new(false));
        Self { app: App::with_stopped(stopped.clone()), entity: None, notified: Rc::new(Cell::new(0)), stopped }
    }
    pub fn notify(&mut self) { self.notified.set(self.notified.get() + 1); }
    pub fn entity(&self) -> Entity<V> { self.entity.as_ref().expect("entity").clone() }
    pub fn weak_entity(&self) -> WeakEntity<V> { self.entity().downgrade() }
    pub fn focus_handle(&self) -> FocusHandle { FocusHandle }
    pub fn stop_propagation(&mut self) { self.stopped.set(true); }
    pub fn listener<E, F>(&self, f: F) -> impl Fn(&E, &mut Window, &mut App) + 'static
    where F: Fn(&mut V, &E, &mut Window, &mut Context<V>) + 'static {
        let entity = self.entity();
        let notified = self.notified.clone();
        let stopped = self.stopped.clone();
        move |ev, win, _app| {
            let mut cx = Context { app: App::with_stopped(stopped.clone()), entity: Some(entity.clone()), notified: notified.clone(), stopped: stopped.clone() };
            let mut borrow = entity.inner.borrow_mut();
            f(&mut *borrow, ev, win, &mut cx);
        }
    }
    pub fn spawn<F, Fut>(&self, _: F) -> Task<()>
    where F: FnOnce(WeakEntity<V>, &mut AsyncApp) -> Fut + 'static, Fut: Future<Output = ()> + 'static { Task(std::marker::PhantomData) }
}
impl<V> Deref for Context<V> { type Target = App; fn deref(&self) -> &App { &self.app } }
impl<V> DerefMut for Context<V> { fn deref_mut(&mut self) -> &mut App { &mut self.app } }

pub trait AppContext {
    fn new<T: 'static, F: FnOnce(&mut Context<T>) -> T>(&mut self, f: F) -> Entity<T>;
}

#[derive(Clone, Default)]
pub struct App {
    pub stopped: Rc<Cell<bool>>,
    pub ts: TextSystem,
    pub deferred_fns: Rc<RefCell<Vec<Box<dyn FnOnce(&mut App)>>>>,
}
impl App {
    pub fn new() -> Self { Self::with_stopped(Rc::new(Cell::new(false))) }
    fn with_stopped(stopped: Rc<Cell<bool>>) -> Self {
        Self { stopped, ts: TextSystem::default(), deferred_fns: Rc::new(RefCell::new(Vec::new())) }
    }
    pub fn open_window<V, F: FnOnce(&mut Window, &mut App) -> Entity<V>>(&mut self, _: WindowOptions, _: F) -> Result<()> { Ok(()) }
    pub fn activate(&mut self, _: bool) {}
    pub fn write_to_clipboard(&mut self, _: ClipboardItem) {}
    pub fn read_from_clipboard(&self) -> Option<ClipboardItem> { None }
    pub fn stop_propagation(&mut self) { self.stopped.set(true); }
    pub fn defer<F: FnOnce(&mut App) + 'static>(&mut self, f: F) { self.deferred_fns.borrow_mut().push(Box::new(f)); }
    pub fn text_system(&self) -> &TextSystem { &self.ts }
    pub fn background_executor(&self) -> BackgroundExecutor { BackgroundExecutor }
    pub fn on_action<A: Action, F: Fn(&A, &mut App) + 'static>(&mut self, _: F) {}
    pub fn bind_keys(&mut self, _: impl IntoIterator<Item = KeyBinding>) {}
    pub fn set_menus(&mut self, _: Vec<Menu>) {}
    pub fn active_window(&self) -> Option<AnyWindowHandle> { None }
    pub fn quit(&self) {}
    pub fn hide(&self) {}
    pub fn hide_other_apps(&self) {}
    pub fn unhide_other_apps(&self) {}
}
impl AppContext for App {
    fn new<T: 'static, F: FnOnce(&mut Context<T>) -> T>(&mut self, f: F) -> Entity<T> {
        let mut cx = Context::detached();
        Entity::new(f(&mut cx))
    }
}
impl<V> AppContext for Context<V> {
    fn new<T: 'static, F: FnOnce(&mut Context<T>) -> T>(&mut self, f: F) -> Entity<T> {
        let mut cx = Context::detached();
        Entity::new(f(&mut cx))
    }
}

pub struct Application;
impl Application {
    pub fn new() -> Self { Self }
    pub fn with_assets<A: AssetSource>(self, _: A) -> Self { self }
    pub fn run<F: FnOnce(&mut App) + 'static>(self, _: F) {}
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedString(pub String);
impl From<String> for SharedString { fn from(s: String) -> Self { Self(s) } }
impl From<&'static str> for SharedString { fn from(s: &'static str) -> Self { Self(s.to_string()) } }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElementId { Name(SharedString) }
impl ElementId { pub fn into_string(self) -> String { let Self::Name(s) = self; s.0 } }
impl From<&'static str> for ElementId { fn from(s: &'static str) -> Self { Self::Name(SharedString::from(s)) } }
impl From<SharedString> for ElementId { fn from(s: SharedString) -> Self { Self::Name(s) } }
impl From<(&'static str, usize)> for ElementId { fn from((s, n): (&'static str, usize)) -> Self { Self::Name(SharedString(format!("{s}:{n}"))) } }

pub struct StyleRefinement;
impl StyleRefinement {
    pub fn bg(self, _: impl Fill) -> Self { self }
    pub fn text_color(self, _: impl Fill) -> Self { self }
    pub fn border_color(self, _: impl Fill) -> Self { self }
    pub fn opacity(self, _: f32) -> Self { self }
}

pub enum NodeKind {
    Div,
    Anchored { pos: Option<(f32, f32)>, snap_margin: Option<f32> },
    Deferred { priority: usize, child: Option<Box<ElementNode>> },
    Canvas { run: Option<Box<dyn FnOnce(Bounds<Pixels>, &mut Window, &mut App)>> },
    Text(String),
    StyledText { text: String, highlights: Vec<(Range<usize>, HighlightStyle)> },
    Entity,
    Other,
}

pub struct ElementNode {
    pub kind: NodeKind,
    pub id: Option<String>,
    pub occlude: bool,
    pub font_family: Option<String>,
    pub text_style_ref: Option<TextStyleRefinement>,
    pub style: StyleSnap,
    pub anim: Option<AnimRecord>,
    pub children: Vec<ElementNode>,
    pub on_click: Option<Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>>,
    pub on_hover: Option<Box<dyn Fn(&bool, &mut Window, &mut App)>>,
    pub on_mouse_down: Option<Box<dyn Fn(&MouseDownEvent, &mut Window, &mut App)>>,
    pub on_mouse_down_out: Option<Box<dyn Fn(&MouseDownEvent, &mut Window, &mut App)>>,
    pub on_key_down: Option<Box<dyn Fn(&KeyDownEvent, &mut Window, &mut App)>>,
    pub on_modifiers_changed: Option<Box<dyn Fn(&ModifiersChangedEvent, &mut Window, &mut App)>>,
}

impl ElementNode {
    pub fn new(kind: NodeKind) -> Self {
        Self {
            kind, id: None, occlude: false, font_family: None, text_style_ref: None, style: StyleSnap::default(), anim: None,
            children: Vec::new(), on_click: None, on_hover: None, on_mouse_down: None, on_mouse_down_out: None, on_key_down: None,
            on_modifiers_changed: None,
        }
    }
    pub fn first_with_mouse_down(&self) -> Option<&ElementNode> {
        if self.on_mouse_down.is_some() { return Some(self); }
        for c in &self.children { if let Some(h) = c.first_with_mouse_down() { return Some(h); } }
        None
    }
    pub fn first_with_font_features(&self) -> Option<&FontFeatures> {
        if let Some(ref f) = self.text_style_ref.as_ref().and_then(|t| t.font_features.as_ref()) { return Some(f); }
        for c in &self.children { if let Some(h) = c.first_with_font_features() { return Some(h); } }
        None
    }
    pub fn first_with_hover(&self) -> Option<&ElementNode> {
        if self.on_hover.is_some() { return Some(self); }
        for c in &self.children { if let Some(h) = c.first_with_hover() { return Some(h); } }
        None
    }
    pub fn find_by_id(&self, target: &str) -> Option<&ElementNode> {
        if self.id.as_deref() == Some(target) { return Some(self); }
        for c in &self.children { if let Some(hit) = c.find_by_id(target) { return Some(hit); } }
        None
    }
    pub fn find_anchored_containing_id(&self, target: &str) -> Option<(Option<(f32, f32)>, Option<f32>)> {
        for c in &self.children {
            if let Some(hit) = c.find_anchored_containing_id(target) { return Some(hit); }
        }
        if let NodeKind::Anchored { pos, snap_margin } = self.kind {
            if self.find_by_id(target).is_some() { return Some((pos, snap_margin)); }
        }
        None
    }
}

pub struct AnyElement(pub ElementNode);
pub trait IntoElement: Sized { fn into_any_element(self) -> AnyElement; }
pub trait Render: Sized + 'static { fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement; }

macro_rules! stub_scale_methods { ($($name:ident),* $(,)?) => { $(fn $name(self) -> Self { self })* }; }
pub trait Styled: Sized {
    fn set_font_family_hook(self, _font: String) -> Self { self }
    fn style_mut_hook(&mut self) -> Option<&mut StyleSnap> { None }
    fn flex(self) -> Self { self } fn flex_col(self) -> Self { self } fn flex_row(self) -> Self { self } fn flex_wrap(self) -> Self { self }
    fn flex_1(self) -> Self { self } fn flex_none(self) -> Self { self } fn flex_grow(self) -> Self { self } fn flex_shrink_0(self) -> Self { self }
    fn size_full(self) -> Self { self } fn w_full(self) -> Self { self } fn h_full(self) -> Self { self }
    fn min_w_0(self) -> Self { self } fn min_h_0(self) -> Self { self }
    fn relative(self) -> Self { self } fn absolute(self) -> Self { self } fn inset_0(self) -> Self { self }
    fn left_0(self) -> Self { self } fn top_0(self) -> Self { self } fn whitespace_nowrap(self) -> Self { self }
    fn items_center(self) -> Self { self } fn items_start(self) -> Self { self } fn items_end(self) -> Self { self }
    fn justify_start(self) -> Self { self } fn justify_center(self) -> Self { self } fn justify_between(self) -> Self { self } fn justify_end(self) -> Self { self }
    fn overflow_hidden(self) -> Self { self } fn overflow_y_scroll(self) -> Self { self } fn overflow_x_scroll(self) -> Self { self } fn overflow_scroll(self) -> Self { self }
    fn cursor_pointer(mut self) -> Self { if let Some(s) = self.style_mut_hook() { s.cursor = Some(CursorStyle::PointingHand); } self }
    fn cursor(mut self, c: CursorStyle) -> Self { if let Some(s) = self.style_mut_hook() { s.cursor = Some(c); } self }
    fn text_center(self) -> Self { self }
    fn font_bold(self) -> Self { self } fn font_weight(self, _: FontWeight) -> Self { self }
    fn font_family(self, f: impl Into<SharedString>) -> Self { self.set_font_family_hook(f.into().0) }
    fn line_height(self, _: Pixels) -> Self { self }
    fn w(mut self, l: impl Length) -> Self { if let Some(s) = self.style_mut_hook() { s.w = l.to_px(); } self }
    fn h(mut self, l: impl Length) -> Self { if let Some(s) = self.style_mut_hook() { s.h = l.to_px(); } self }
    fn min_w(self, _: impl Length) -> Self { self } fn max_w(self, _: impl Length) -> Self { self }
    fn min_h(self, _: impl Length) -> Self { self } fn max_h(self, _: impl Length) -> Self { self }
    fn size(mut self, l: impl Length) -> Self { if let Some(s) = self.style_mut_hook() { s.size = l.to_px(); } self }
    fn left(mut self, p: Pixels) -> Self { if let Some(s) = self.style_mut_hook() { s.left = Some(p.0); } self }
    fn top(mut self, p: Pixels) -> Self { if let Some(s) = self.style_mut_hook() { s.top = Some(p.0); } self }
    fn right(self, _: Pixels) -> Self { self } fn bottom(self, _: Pixels) -> Self { self }
    fn p(self, _: Pixels) -> Self { self } fn px(self, _: Pixels) -> Self { self } fn py(self, _: Pixels) -> Self { self }
    fn pt(self, _: Pixels) -> Self { self } fn pb(self, _: Pixels) -> Self { self } fn pl(self, _: Pixels) -> Self { self } fn pr(self, _: Pixels) -> Self { self }
    fn m(self, _: Pixels) -> Self { self } fn mx(self, _: Pixels) -> Self { self } fn my(self, _: Pixels) -> Self { self }
    fn mt(self, _: Pixels) -> Self { self } fn mb(self, _: Pixels) -> Self { self } fn ml(self, _: Pixels) -> Self { self } fn mr(self, _: Pixels) -> Self { self }
    fn gap(self, _: Pixels) -> Self { self }
    stub_scale_methods!(
        p_0, p_0p5, p_1, p_1p5, p_2, p_2p5, p_3, p_4, p_5, p_6, p_8, p_10, p_12, p_16,
        px_0, px_0p5, px_1, px_1p5, px_2, px_2p5, px_3, px_4, px_5, px_6, px_8, px_10, px_12, px_16,
        py_0, py_0p5, py_1, py_1p5, py_2, py_2p5, py_3, py_4, py_5, py_6, py_8, py_10, py_12, py_16,
        pt_0, pt_1, pt_2, pt_3, pt_4, pt_5, pt_6, pt_8, pt_10, pt_12, pt_16,
        pb_0, pb_1, pb_2, pb_3, pb_4, pb_5, pb_6, pb_8, pb_10, pb_12, pb_16,
        pl_0, pl_1, pl_2, pl_3, pl_4, pl_5, pl_6, pl_8, pl_10, pl_12, pl_16,
        pr_0, pr_1, pr_2, pr_3, pr_4, pr_5, pr_6, pr_8, pr_10, pr_12, pr_16,
        m_0, m_1, m_2, m_3, m_4, m_5, m_6, m_8, m_10, m_12, m_16,
        mx_0, mx_1, mx_2, mx_3, mx_4, mx_5, mx_6, mx_8, mx_10, mx_12, mx_16,
        my_0, my_1, my_2, my_3, my_4, my_5, my_6, my_8, my_10, my_12, my_16,
        mt_0, mt_1, mt_2, mt_3, mt_4, mt_5, mt_6, mt_8, mt_10, mt_12, mt_16,
        mb_0, mb_1, mb_2, mb_3, mb_4, mb_5, mb_6, mb_8, mb_10, mb_12, mb_16,
        ml_0, ml_1, ml_2, ml_3, ml_4, ml_5, ml_6, ml_8, ml_10, ml_12, ml_16,
        mr_0, mr_1, mr_2, mr_3, mr_4, mr_5, mr_6, mr_8, mr_10, mr_12, mr_16,
        gap_0, gap_0p5, gap_1, gap_1p5, gap_2, gap_2p5, gap_3, gap_4, gap_5, gap_6, gap_8, gap_10, gap_12, gap_16
    );
    fn bg(mut self, f: impl Fill) -> Self { if let Some(s) = self.style_mut_hook() { s.bg = f.to_rgba(); } self }
    fn text_color(mut self, f: impl Fill) -> Self { if let Some(s) = self.style_mut_hook() { s.text_color = f.to_rgba(); } self }
    fn border_color(mut self, f: impl Fill) -> Self { if let Some(s) = self.style_mut_hook() { s.border_color = f.to_rgba(); } self }
    fn border_0(self) -> Self { self } fn border_1(self) -> Self { self } fn border_2(self) -> Self { self } fn border_3(self) -> Self { self }
    fn border_4(self) -> Self { self } fn border_5(self) -> Self { self } fn border_6(self) -> Self { self } fn border_7(self) -> Self { self } fn border_8(self) -> Self { self }
    fn border_t_1(self) -> Self { self } fn border_b_1(self) -> Self { self } fn border_l_1(self) -> Self { self } fn border_r_1(self) -> Self { self }
    fn rounded(self, _: Pixels) -> Self { self } fn rounded_sm(self) -> Self { self } fn rounded_md(self) -> Self { self } fn rounded_lg(self) -> Self { self } fn rounded_full(self) -> Self { self }
    fn shadow(self, _: Vec<BoxShadow>) -> Self { self } fn shadow_sm(self) -> Self { self } fn shadow_md(self) -> Self { self } fn shadow_lg(self) -> Self { self }
    fn opacity(mut self, v: f32) -> Self { if let Some(s) = self.style_mut_hook() { s.opacity = Some(v); } self }
    fn text_xs(self) -> Self { self } fn text_sm(self) -> Self { self } fn text_base(self) -> Self { self } fn text_lg(self) -> Self { self } fn text_xl(self) -> Self { self } fn text_2xl(self) -> Self { self }
    fn text_size(self, _: Pixels) -> Self { self }
    fn hover<F: FnOnce(StyleRefinement) -> StyleRefinement>(self, _: F) -> Self { self }
    fn text_style(&mut self) -> &mut Option<TextStyleRefinement> {
        Box::leak(Box::new(None))
    }
}

pub struct Div { node: ElementNode }
impl Div {
    pub fn id(mut self, id: impl Into<ElementId>) -> Stateful<Div> { self.node.id = Some(id.into().into_string()); Stateful { node: self.node, _m: std::marker::PhantomData } }
    pub fn occlude(mut self) -> Self { self.node.occlude = true; self }
    pub fn track_focus(self, _: &FocusHandle) -> Self { self }
    pub fn child(mut self, c: impl IntoElement) -> Self { self.node.children.push(c.into_any_element().0); self }
    pub fn children<I: IntoIterator>(mut self, it: I) -> Self where I::Item: IntoElement {
        for c in it { self.node.children.push(c.into_any_element().0); }
        self
    }
    pub fn on_mouse_down<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(mut self, _: MouseButton, f: F) -> Self { self.node.on_mouse_down = Some(Box::new(f)); self }
    pub fn on_mouse_down_out<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(mut self, f: F) -> Self { self.node.on_mouse_down_out = Some(Box::new(f)); self }
    pub fn on_mouse_up<F: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static>(self, _: MouseButton, _: F) -> Self { self }
    pub fn on_mouse_move<F: Fn(&MouseMoveEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_key_down<F: Fn(&KeyDownEvent, &mut Window, &mut App) + 'static>(mut self, f: F) -> Self { self.node.on_key_down = Some(Box::new(f)); self }
    pub fn on_modifiers_changed<F: Fn(&ModifiersChangedEvent, &mut Window, &mut App) + 'static>(mut self, f: F) -> Self { self.node.on_modifiers_changed = Some(Box::new(f)); self }
}

pub struct Stateful<E> { node: ElementNode, _m: std::marker::PhantomData<E> }
impl<E> Stateful<E> {
    pub fn occlude(mut self) -> Self { self.node.occlude = true; self }
    pub fn track_focus(self, _: &FocusHandle) -> Self { self }
    pub fn child(mut self, c: impl IntoElement) -> Self { self.node.children.push(c.into_any_element().0); self }
    pub fn children<I: IntoIterator>(mut self, it: I) -> Self where I::Item: IntoElement {
        for c in it { self.node.children.push(c.into_any_element().0); }
        self
    }
    pub fn on_click<F: Fn(&ClickEvent, &mut Window, &mut App) + 'static>(mut self, f: F) -> Self { self.node.on_click = Some(Box::new(f)); self }
    pub fn on_hover<F: Fn(&bool, &mut Window, &mut App) + 'static>(mut self, f: F) -> Self { self.node.on_hover = Some(Box::new(f)); self }
    pub fn on_mouse_down<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(mut self, _: MouseButton, f: F) -> Self { self.node.on_mouse_down = Some(Box::new(f)); self }
    pub fn on_mouse_down_out<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(mut self, f: F) -> Self { self.node.on_mouse_down_out = Some(Box::new(f)); self }
    pub fn on_mouse_up<F: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static>(self, _: MouseButton, _: F) -> Self { self }
    pub fn on_mouse_move<F: Fn(&MouseMoveEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_key_down<F: Fn(&KeyDownEvent, &mut Window, &mut App) + 'static>(mut self, f: F) -> Self { self.node.on_key_down = Some(Box::new(f)); self }
    pub fn on_modifiers_changed<F: Fn(&ModifiersChangedEvent, &mut Window, &mut App) + 'static>(mut self, f: F) -> Self { self.node.on_modifiers_changed = Some(Box::new(f)); self }
}

#[derive(Debug, Clone, Copy)]
pub enum AnchoredPositionMode { Window, Local }
pub struct Anchored { node: ElementNode }
impl Anchored {
    pub fn position_mode(self, _: AnchoredPositionMode) -> Self { self }
    pub fn position(mut self, p: Point<Pixels>) -> Self {
        if let NodeKind::Anchored { ref mut pos, .. } = self.node.kind { *pos = Some((p.x.0, p.y.0)); }
        self
    }
    pub fn snap_to_window_with_margin(mut self, m: Pixels) -> Self {
        if let NodeKind::Anchored { ref mut snap_margin, .. } = self.node.kind { *snap_margin = Some(m.0); }
        self
    }
    pub fn child(mut self, c: impl IntoElement) -> Self { self.node.children.push(c.into_any_element().0); self }
}
pub fn anchored() -> Anchored { Anchored { node: ElementNode::new(NodeKind::Anchored { pos: None, snap_margin: None }) } }

pub struct Deferred { node: ElementNode }
impl Deferred {
    pub fn with_priority(mut self, p: usize) -> Self {
        if let NodeKind::Deferred { ref mut priority, .. } = self.node.kind { *priority = p; }
        self
    }
}
pub fn deferred(child: impl IntoElement) -> Deferred {
    Deferred { node: ElementNode::new(NodeKind::Deferred { priority: 0, child: Some(Box::new(child.into_any_element().0)) }) }
}

pub trait IntoImageSource {}
impl IntoImageSource for std::path::PathBuf {}
impl IntoImageSource for String {}
impl IntoImageSource for &str {}
pub struct Img;
pub struct Svg;
impl Svg { pub fn path(self, _: impl Into<SharedString>) -> Self { self } pub fn with_transformation(self, _: Transformation) -> Self { self } }
pub struct Canvas { node: ElementNode }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollStrategy { Top, Center, Bottom }
#[derive(Clone, Default)]
pub struct UniformListScrollHandle {
    pub scrolls: Rc<RefCell<Vec<(usize, ScrollStrategy)>>>,
}
impl UniformListScrollHandle {
    pub fn new() -> Self { Self { scrolls: Rc::new(RefCell::new(Vec::new())) } }
    pub fn scroll_to_item(&self, ix: usize, strat: ScrollStrategy) {
        self.scrolls.borrow_mut().push((ix, strat));
    }
}
pub struct UniformList;
impl UniformList { pub fn track_scroll(self, _: UniformListScrollHandle) -> Self { self } }

impl Styled for Div {
    fn set_font_family_hook(mut self, f: String) -> Self { self.node.font_family = Some(f); self }
    fn style_mut_hook(&mut self) -> Option<&mut StyleSnap> { Some(&mut self.node.style) }
    fn text_style(&mut self) -> &mut Option<TextStyleRefinement> { &mut self.node.text_style_ref }
}
impl<E> Styled for Stateful<E> {
    fn set_font_family_hook(mut self, f: String) -> Self { self.node.font_family = Some(f); self }
    fn style_mut_hook(&mut self) -> Option<&mut StyleSnap> { Some(&mut self.node.style) }
    fn text_style(&mut self) -> &mut Option<TextStyleRefinement> { &mut self.node.text_style_ref }
}
pub struct AnimationElement<E> { node: ElementNode, _m: std::marker::PhantomData<E> }
impl<E: IntoElement> IntoElement for AnimationElement<E> { fn into_any_element(self) -> AnyElement { AnyElement(self.node) } }
pub trait FluentBuilder: Sized {
    fn when(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self { if cond { f(self) } else { self } }
    fn map(self, f: impl FnOnce(Self) -> Self) -> Self { f(self) }
}
impl<T: Sized> FluentBuilder for T {}
pub trait AnimationExt: Sized + IntoElement {
    fn probe_empty() -> Self;
    fn with_animation(self, id: impl Into<ElementId>, anim: Animation, f: impl Fn(Self, f32) -> Self + 'static) -> AnimationElement<Self> {
        let ease = anim.ease;
        let at_0 = f(Self::probe_empty(), (ease)(0.0)).into_any_element().0.style;
        let at_half = f(Self::probe_empty(), (ease)(0.5)).into_any_element().0.style;
        let at_1 = f(Self::probe_empty(), (ease)(1.0)).into_any_element().0.style;
        let mut node = f(self, (ease)(1.0)).into_any_element().0;
        node.anim = Some(AnimRecord { id: id.into().into_string(), ms: anim.ms, at_0, at_half, at_1 });
        AnimationElement { node, _m: std::marker::PhantomData }
    }
}
impl AnimationExt for Div { fn probe_empty() -> Self { div() } }
impl<E: IntoElement> AnimationExt for Stateful<E> {
    fn probe_empty() -> Self { Stateful { node: ElementNode::new(NodeKind::Div), _m: std::marker::PhantomData } }
}
impl Styled for Img {}
impl Styled for Svg {}
impl Styled for Canvas {}
impl Styled for UniformList {}

impl IntoElement for AnyElement { fn into_any_element(self) -> AnyElement { self } }
impl IntoElement for Div { fn into_any_element(self) -> AnyElement { AnyElement(self.node) } }
impl<E> IntoElement for Stateful<E> { fn into_any_element(self) -> AnyElement { AnyElement(self.node) } }
impl IntoElement for Anchored { fn into_any_element(self) -> AnyElement { AnyElement(self.node) } }
impl IntoElement for Deferred { fn into_any_element(self) -> AnyElement { AnyElement(self.node) } }
impl IntoElement for Img { fn into_any_element(self) -> AnyElement { AnyElement(ElementNode::new(NodeKind::Other)) } }
impl IntoElement for Svg { fn into_any_element(self) -> AnyElement { AnyElement(ElementNode::new(NodeKind::Other)) } }
impl IntoElement for Canvas { fn into_any_element(self) -> AnyElement { AnyElement(self.node) } }
impl IntoElement for UniformList { fn into_any_element(self) -> AnyElement { AnyElement(ElementNode::new(NodeKind::Other)) } }
impl IntoElement for String { fn into_any_element(self) -> AnyElement { AnyElement(ElementNode::new(NodeKind::Text(self))) } }
impl IntoElement for &str { fn into_any_element(self) -> AnyElement { AnyElement(ElementNode::new(NodeKind::Text(self.to_string()))) } }
impl IntoElement for SharedString { fn into_any_element(self) -> AnyElement { AnyElement(ElementNode::new(NodeKind::Text(self.0))) } }

pub fn div() -> Div { Div { node: ElementNode::new(NodeKind::Div) } }
pub fn img(_: impl IntoImageSource) -> Img { Img }
pub fn svg() -> Svg { Svg }
pub fn canvas<P: 'static, F1, F2>(prepaint: F1, paint: F2) -> Canvas
where F1: FnOnce(Bounds<Pixels>, &mut Window, &mut App) -> P + 'static,
      F2: FnOnce(Bounds<Pixels>, P, &mut Window, &mut App) + 'static {
    Canvas { node: ElementNode::new(NodeKind::Canvas { run: Some(Box::new(move |b, w, a| { let p = prepaint(b, w, a); paint(b, p, w, a); })) }) }
}
pub fn uniform_list<R, F>(_: impl Into<ElementId>, _: usize, _: F) -> UniformList
where R: IntoElement, F: Fn(Range<usize>, &mut Window, &mut App) -> Vec<R> + 'static { UniformList }

pub struct FrameReport {
    pub root: ElementNode,
    pub deferred_roots: Vec<ElementNode>,
    pub seen_ids: BTreeSet<String>,
    pub deferred_count: usize,
    pub anims: Vec<AnimRecord>,
}

impl FrameReport {
    pub fn find_by_id(&self, id: &str) -> Option<&ElementNode> {
        if let Some(hit) = self.root.find_by_id(id) { return Some(hit); }
        for d in &self.deferred_roots { if let Some(hit) = d.find_by_id(id) { return Some(hit); } }
        None
    }
    pub fn find_anchored_in_deferred(&self, id: &str) -> Option<(Option<(f32, f32)>, Option<f32>)> {
        for d in &self.deferred_roots { if let Some(hit) = d.find_anchored_containing_id(id) { return Some(hit); } }
        None
    }
    pub fn first_backdrop(&self) -> Option<&ElementNode> {
        fn find_occ(n: &ElementNode) -> Option<&ElementNode> {
            if n.occlude && matches!(n.kind, NodeKind::Div) && n.id.is_none() { return Some(n); }
            for c in &n.children { if let Some(h) = find_occ(c) { return Some(h); } }
            None
        }
        for d in &self.deferred_roots { if let Some(h) = find_occ(d) { return Some(h); } }
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_node(
    node: &mut ElementNode,
    win: &mut Window,
    app: &mut App,
    canvas_bounds: Bounds<Pixels>,
    seen_ids: &mut BTreeSet<String>,
    queue: &mut Vec<(usize, ElementNode)>,
    deferred_count: &mut usize,
    anims: &mut Vec<AnimRecord>,
) {
    if let Some(ref id) = node.id {
        assert!(seen_ids.insert(id.clone()), "duplicate ElementId in frame: {id}");
    }
    if let Some(ref anim) = node.anim {
        assert!(seen_ids.insert(anim.id.clone()), "duplicate animation ElementId in frame: {}", anim.id);
        anims.push(anim.clone());
    }
    match &mut node.kind {
        NodeKind::Deferred { priority, child } => {
            let depth = DEFERRED_DRAWING.with(|c| c.get());
            assert_eq!(depth, 0, "cannot call defer_draw during deferred drawing");
            *deferred_count += 1;
            if let Some(c) = child.take() { queue.push((*priority, *c)); }
            return;
        }
        NodeKind::Canvas { run } => {
            if let Some(f) = run.take() { f(canvas_bounds, win, app); }
        }
        _ => {}
    }
    for c in &mut node.children {
        walk_node(c, win, app, canvas_bounds, seen_ids, queue, deferred_count, anims);
    }
}

pub fn paint_frame(mut root: ElementNode, win: &mut Window, app: &mut App, canvas_bounds: Bounds<Pixels>) -> FrameReport {
    let mut seen_ids = BTreeSet::new();
    let mut queue = Vec::new();
    let mut deferred_count = 0usize;
    let mut anims = Vec::new();
    walk_node(&mut root, win, app, canvas_bounds, &mut seen_ids, &mut queue, &mut deferred_count, &mut anims);
    queue.sort_by_key(|(p, _)| *p);
    let mut deferred_roots = Vec::with_capacity(queue.len());
    {
        let _guard = DeferredGuard::enter();
        for (_, mut dnode) in queue {
            let mut nested_q = Vec::new();
            walk_node(&mut dnode, win, app, canvas_bounds, &mut seen_ids, &mut nested_q, &mut deferred_count, &mut anims);
            deferred_roots.push(dnode);
        }
    }
    FrameReport { root, deferred_roots, seen_ids, deferred_count, anims }
}

pub fn render_and_paint<V: Render>(entity: &Entity<V>, win: &mut Window, canvas_bounds: Bounds<Pixels>) -> FrameReport {
    let mut cx = Context::new(entity.clone());
    let root = entity.inner.borrow_mut().render(win, &mut cx).into_any_element().0;
    let mut app = App::new();
    paint_frame(root, win, &mut app, canvas_bounds)
}

pub fn render_paint_and_flush<V: Render>(entity: &Entity<V>, win: &mut Window, canvas_bounds: Bounds<Pixels>) -> FrameReport {
    let mut cx = Context::new(entity.clone());
    let root = entity.inner.borrow_mut().render(win, &mut cx).into_any_element().0;
    let mut app = App::new();
    let report = paint_frame(root, win, &mut app, canvas_bounds);
    let fns = std::mem::take(&mut *app.deferred_fns.borrow_mut());
    for f in fns { f(&mut app); }
    report
}

pub mod prelude { pub use super::{FluentBuilder, IntoElement, Render, Styled}; }
"##;

fn compile_and_run_laws(tag: &str, rbst_src: &str, law_mod_src: &str) -> BTreeMap<String, String> {
    let ir = compile(&format!("{tag}.rbst"), rbst_src).unwrap_or_else(|e| panic!("{tag} compile failed: {e}"));
    let mut files = emit::files(&ir);
    assert_eq!(
        verify_gpui_invariants(&files["src/views.rs"]),
        Ok(()),
        "{tag}: emitted src/views.rs failed static GPUI invariants"
    );
    files.get_mut("src/views.rs").unwrap().push_str("
#[cfg(test)]
mod runtime_laws {
    use super::*;
");
    files.get_mut("src/views.rs").unwrap().push_str(law_mod_src);
    files.get_mut("src/views.rs").unwrap().push_str("
}
");
    run_tests_with_stubs(tag, &files, "src/main.rs", &instrumented_stubs())
        .unwrap_or_else(|e| panic!("{tag} runtime laws failed:
{e}"));
    files
}

#[test]
fn canary_nested_defer_draw_panics_non_vacuously() {
    let mut files = BTreeMap::new();
    files.insert(
        "src/lib.rs".to_string(),
        r#"
#[test]
fn nested_deferred_must_panic() {
    let bad = gpui::deferred(gpui::div().child(gpui::deferred(gpui::div())));
    let mut win = gpui::Window::new();
    let mut app = gpui::App::new();
    let bounds = gpui::Bounds::new(gpui::point(gpui::px(0.0), gpui::px(0.0)), gpui::size(gpui::px(100.0), gpui::px(30.0)));
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        gpui::paint_frame(gpui::IntoElement::into_any_element(bad).0, &mut win, &mut app, bounds);
    }));
    let err = res.expect_err("canary MUST panic on nested defer_draw");
    let msg = err.downcast_ref::<String>().map(String::as_str).or_else(|| err.downcast_ref::<&str>().copied()).unwrap_or("");
    assert!(msg.contains("cannot call defer_draw during deferred drawing"), "unexpected panic: {msg}");
}
"#.to_string(),
    );
    run_tests_with_stubs("canary_defer_draw", &files, "src/lib.rs", &instrumented_stubs())
        .expect("canary law must compile and prove panic detection");
}

#[test]
fn law_dialog_direct_and_partial_select_lifting() {
    let src = r#"
ui "dialog_select_app", version: "0.1.0", title: "Dialog Select", width: 900, height: 600 do
  theme :studio do
    color :bg, 0x101014
    color :card, 0x1c1c22
    color :fg, 0xf4f4f6
    color :border, 0x33333c
    font :font_sans, "Inter"
  end

  state do
    field :show_dlg, :bool, default: true
    field :show_slots, :bool, default: true
    field :mode, :string, default: "Auto"
    field :slot, :string, default: "A"
  end

  action :close_dlg do
    @show_dlg = false
  end
  action :set_mode, v: :string do
    @mode = v
  end
  action :set_slot, v: :string do
    @slot = v
  end

  partial :slot_picker do
    select bind: :slot, options: ["A", "B", "C"], on_change: :set_slot, h: 36
  end

  view :Root do
    column :size_full, bg: :bg do
      if @show_dlg
        dialog on_close: :close_dlg, font: :font_sans, p: 16, bg: :card, border: 2, border_color: :border do
          select bind: :mode, options: ["Auto", "Manual"], on_change: :set_mode, h: 36
          if @show_slots
            2.times do |i|
              slot_picker
            end
          end
        end
      end
    end
  end

  window :Root, title: "Dialog Select", width: 900, height: 600
end
"#;

    let law = r#"
    #[test]
    fn direct_and_partial_selects_lift_onto_dialog_backdrop() {
        let ent = gpui::Entity::new(RootView::new());
        let mut win = gpui::Window::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(120.0), gpui::px(200.0)), gpui::size(gpui::px(260.0), gpui::px(36.0)));

        // Frame 1: measure all 3 triggers (direct + 2 partial-in-times selects)
        let f1 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f1.deferred_count, 1);
        let trig_keys: Vec<String> = f1.seen_ids.iter()
            .filter_map(|id| id.strip_suffix(":trig").map(str::to_string))
            .collect();
        assert_eq!(trig_keys.len(), 3, "expected 1 direct + 2 partial-in-times select triggers, got {trig_keys:?}");

        // Open each select one by one and verify zero nested defer_draw panic + lifted onto backdrop after __box
        for key in &trig_keys {
            ent.inner.borrow_mut().select_open = Some(key.clone());
            let f = gpui::render_and_paint(&ent, &mut win, bounds);
            assert_eq!(f.deferred_count, 1, "select {key} must NOT emit a second deferred layer");
            let backdrop = f.first_backdrop().expect("dialog backdrop present");
            assert_eq!(backdrop.font_family.as_deref(), Some("Inter"), "backdrop must inherit dialog font");
            assert!(backdrop.children.len() >= 2, "backdrop must contain __box plus lifted select");
            let menu_id = format!("{key}:menu");
            assert!(backdrop.children[0].find_by_id(&menu_id).is_none(), "menu must be lifted outside __box");
            let (pos, snap) = backdrop.children[1].find_anchored_containing_id(&menu_id)
                .expect("lifted select menu must appear as anchored child after __box");
            assert_eq!(pos, Some((120.0, 236.0)));
            assert_eq!(snap, Some(8.0));
        }
    }
"#;
    let files = compile_and_run_laws("dialog_direct_partial_select", src, law);
    assert_eq!(
        files["src/views.rs"].matches("gpui::deferred(").count(),
        1,
        "dialog view with only in-dialog selects must emit exactly 1 gpui::deferred("
    );
}

#[test]
fn law_helper_view_select_inside_dialog_and_at_top_level() {
    let src = r#"
ui "helper_view_select_app", version: "0.1.0", title: "Helper View Select", width: 900, height: 600 do
  theme :studio do
    color :bg, 0x101014
    color :card, 0x1c1c22
    color :border, 0x33333c
  end

  state do
    field :show_dlg, :bool, default: false
    field :port, :string, default: "In 1"
  end

  action :close_dlg do
    @show_dlg = false
  end
  action :set_port, p: :string do
    @port = p
  end

  view :PickerPanel do
    row :w_full do
      select bind: :port, options: ["In 1", "In 2"], on_change: :set_port, h: 32
    end
  end

  view :Root do
    column :size_full, bg: :bg do
      picker_panel
      if @show_dlg
        dialog on_close: :close_dlg, p: 16, bg: :card, border: 2, border_color: :border do
          picker_panel
        end
      end
    end
  end

  window :Root, title: "Helper View Select", width: 900, height: 600
end
"#;

    let law = r#"
    #[test]
    fn helper_view_select_defers_at_top_level_and_lifts_inside_dialog() {
        let ent = gpui::Entity::new(RootView::new());
        let mut win = gpui::Window::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(50.0), gpui::px(80.0)), gpui::size(gpui::px(200.0), gpui::px(32.0)));

        // Case A: Dialog closed -> top-level helper view select defers normally
        let f_closed = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f_closed.deferred_count, 0);
        let top_key = f_closed.seen_ids.iter().find_map(|id| id.strip_suffix(":trig")).unwrap().to_string();
        ent.inner.borrow_mut().select_open = Some(top_key.clone());
        let f_top_open = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f_top_open.deferred_count, 1, "top-level select must defer normally");
        let (pos, snap) = f_top_open.find_anchored_in_deferred(&format!("{top_key}:menu")).expect("top-level popup deferred");
        assert_eq!(pos, Some((50.0, 112.0)));
        assert_eq!(snap, Some(8.0));

        // Case B: Dialog open -> BOTH helper views render with unique IDs; in-dialog select lifts without nested defer_draw panic
        {
            let mut v = ent.inner.borrow_mut();
            v.select_open = None;
            v.state.show_dlg = true;
        }
        let f_both = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f_both.deferred_count, 1);
        let all_keys: Vec<String> = f_both.seen_ids.iter().filter_map(|id| id.strip_suffix(":trig").map(str::to_string)).collect();
        assert_eq!(all_keys.len(), 2, "both top-level and in-dialog helper view triggers must have unique IDs");
        let dlg_key = all_keys.iter().find(|k| **k != top_key).unwrap().clone();

        ent.inner.borrow_mut().select_open = Some(dlg_key.clone());
        let f_dlg_open = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f_dlg_open.deferred_count, 1, "in-dialog helper-view select must NOT add nested defer_draw");
        let backdrop = f_dlg_open.first_backdrop().expect("dialog backdrop");
        assert!(backdrop.children.len() >= 2, "helper-view select must lift onto dialog backdrop");
        assert!(backdrop.children[1].find_by_id(&format!("{dlg_key}:menu")).is_some());
    }
"#;
    compile_and_run_laws("helper_view_select", src, law);
}

#[test]
fn law_nested_dialog_inside_dialog_never_panics() {
    let src = r#"
ui "nested_dialog_app", version: "0.1.0", title: "Nested Dialogs", width: 900, height: 600 do
  theme :studio do
    color :bg, 0x101014
    color :card, 0x1c1c22
    color :border, 0x33333c
  end

  state do
    field :outer_open, :bool, default: true
    field :inner_open, :bool, default: true
    field :choice, :string, default: "X"
  end

  action :close_outer do
    @outer_open = false
  end
  action :close_inner do
    @inner_open = false
  end

  view :Root do
    column :size_full, bg: :bg do
      if @outer_open
        dialog on_close: :close_outer, p: 16, bg: :card, border: 2, border_color: :border do
          text "Outer"
          if @inner_open
            dialog on_close: :close_inner, p: 12, bg: :card, border: 2, border_color: :border do
              text "Inner"
              select bind: :choice, options: ["X", "Y"], h: 32
            end
          end
        end
      end
    end
  end

  window :Root, title: "Nested Dialogs", width: 900, height: 600
end
"#;

    let law = r#"
    #[test]
    fn nested_dialogs_and_inner_select_render_with_single_deferred_layer() {
        let ent = gpui::Entity::new(RootView::new());
        let mut win = gpui::Window::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(60.0), gpui::px(90.0)), gpui::size(gpui::px(180.0), gpui::px(32.0)));
        let f1 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f1.deferred_count, 1, "outer+inner dialogs must share a single deferred layer");
        let sel_key = f1.seen_ids.iter().find_map(|id| id.strip_suffix(":trig")).unwrap().to_string();
        ent.inner.borrow_mut().select_open = Some(sel_key.clone());
        let f2 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f2.deferred_count, 1);
        assert!(f2.find_by_id(&format!("{sel_key}:menu")).is_some(), "inner select menu must render cleanly");
        assert_eq!(ent.inner.borrow().deferred_depth, 0, "deferred_depth must return to 0 after render");
    }
"#;
    compile_and_run_laws("nested_dialog", src, law);
}

#[test]
fn law_unique_element_ids_across_loops_dialogs_selects_and_views() {
    let src = r#"
ui "unique_ids_app", version: "0.1.0", title: "Unique IDs", width: 900, height: 600 do
  record :RowItem, key: :id do
    field :id, :i64
    field :name, :string
  end
  theme :studio do
    color :bg, 0x101014
    color :card, 0x1c1c22
    color :border, 0x33333c
  end

  state do
    field :show_dlg, :bool, default: true
    field :pick, :string, default: "One"
    list :items, of: :RowItem
  end

  action :noop do
    @show_dlg = true
  end
  action :close_dlg do
    @show_dlg = false
  end

  view :BadgeBar do
    row do
      button "Go", on_click: :noop
      select bind: :pick, options: ["One", "Two"], h: 30
    end
  end

  view :Root do
    column :size_full, bg: :bg do
      badge_bar
      badge_bar
      3.times do |i|
        button "T #{i}", on_click: :noop
      end
      @items.each do |it|
        button it.name, on_click: :noop
      end
      if @show_dlg
        dialog on_close: :close_dlg, p: 12, bg: :card, border: 2, border_color: :border do
          badge_bar
        end
      end
    end
  end

  window :Root, title: "Unique IDs", width: 900, height: 600
end
"#;

    let law = r#"
    #[test]
    fn all_rendered_element_ids_are_unique_in_frame() {
        let ent = gpui::Entity::new(RootView::new());
        {
            let mut v = ent.inner.borrow_mut();
            v.state.items.insert(1, crate::types::RowItem { id: 1, name: "Alpha".into() });
            v.state.items.insert(2, crate::types::RowItem { id: 2, name: "Beta".into() });
        }
        let mut win = gpui::Window::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(10.0), gpui::px(10.0)), gpui::size(gpui::px(150.0), gpui::px(30.0)));
        let f1 = gpui::render_and_paint(&ent, &mut win, bounds);
        let trig_key = f1.seen_ids.iter().find_map(|id| id.strip_suffix(":trig")).unwrap().to_string();
        ent.inner.borrow_mut().select_open = Some(trig_key);
        let f2 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert!(f2.seen_ids.len() >= 12, "expected >=12 unique ElementIds across views/loops/dialog/select, got {}", f2.seen_ids.len());
    }
"#;
    compile_and_run_laws("unique_ids", src, law);
}

#[test]
fn law_select_bounds_mouse_out_escape_order_and_backdrop_close() {
    let src = r#"
ui "select_interactions_app", version: "0.1.0", title: "Select Interactions", width: 900, height: 600 do
  theme :studio do
    color :bg, 0x101014
    color :card, 0x1c1c22
    color :border, 0x33333c
  end

  state do
    field :show_dlg, :bool, default: true
    field :choice, :string, default: "One"
  end

  action :close_dlg do
    @show_dlg = false
  end

  view :Root do
    column :size_full, bg: :bg do
      if @show_dlg
        dialog on_close: :close_dlg, p: 16, bg: :card, border: 2, border_color: :border do
          select bind: :choice, options: ["One", "Two"], h: 40
        end
      end
    end
  end

  window :Root, title: "Select Interactions", width: 900, height: 600
end
"#;

    let law = r#"
    #[test]
    fn bounds_mouse_down_out_guard_escape_ordering_and_backdrop_close() {
        let ent = gpui::Entity::new(RootView::new());
        let mut win = gpui::Window::new();
        let mut app = gpui::App::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(100.0), gpui::px(150.0)), gpui::size(gpui::px(200.0), gpui::px(40.0)));

        // 1. Canvas prepaint records trigger bounds [100, 150, 200, 40] into select_at
        let f1 = gpui::render_and_paint(&ent, &mut win, bounds);
        let key = f1.seen_ids.iter().find_map(|id| id.strip_suffix(":trig")).unwrap().to_string();
        let recorded = ent.inner.borrow().select_at.get(&key).expect("select_at entry").get();
        assert_eq!(recorded, [100.0, 150.0, 200.0, 40.0]);

        // 2. Click trigger opens select; popup positions below trigger at (100, 190)
        f1.find_by_id(&format!("{key}:trig")).unwrap().on_click.as_ref().unwrap()(&gpui::ClickEvent, &mut win, &mut app);
        assert_eq!(ent.inner.borrow().select_open.as_deref(), Some(key.as_str()));
        let f2 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f2.find_anchored_in_deferred(&format!("{key}:menu")), Some((Some((100.0, 190.0)), Some(8.0))));

        // 3. on_mouse_down_out INSIDE trigger rect leaves select_open unchanged
        let menu = f2.find_by_id(&format!("{key}:menu")).expect("open popup");
        let inside = gpui::MouseDownEvent { position: gpui::point(gpui::px(150.0), gpui::px(170.0)), button: gpui::MouseButton::Left, modifiers: gpui::Modifiers::default() };
        menu.on_mouse_down_out.as_ref().unwrap()(&inside, &mut win, &mut app);
        assert_eq!(ent.inner.borrow().select_open.as_deref(), Some(key.as_str()), "click inside trigger rect must NOT close popup");

        // 4. on_mouse_down_out OUTSIDE trigger rect closes select_open without closing dialog
        let outside = gpui::MouseDownEvent { position: gpui::point(gpui::px(10.0), gpui::px(10.0)), button: gpui::MouseButton::Left, modifiers: gpui::Modifiers::default() };
        menu.on_mouse_down_out.as_ref().unwrap()(&outside, &mut win, &mut app);
        assert_eq!(ent.inner.borrow().select_open, None, "click outside trigger rect must close popup");
        assert!(ent.inner.borrow().state.show_dlg, "outside select click must NOT close dialog");

        // 5. Escape with select_open == Some(...) closes select ONLY (does NOT dispatch on_close)
        ent.inner.borrow_mut().select_open = Some(key.clone());
        let f3 = gpui::render_and_paint(&ent, &mut win, bounds);
        let backdrop = f3.first_backdrop().expect("backdrop");
        let dialog_box = &backdrop.children[0];
        let esc = gpui::KeyDownEvent { keystroke: gpui::Keystroke { key: "escape".to_string(), key_char: None, modifiers: gpui::Modifiers::default() } };
        dialog_box.on_key_down.as_ref().unwrap()(&esc, &mut win, &mut app);
        assert_eq!(ent.inner.borrow().select_open, None, "first Escape must close select");
        assert!(ent.inner.borrow().state.show_dlg, "first Escape must NOT close dialog");

        // 6. Second Escape with select_open == None dispatches on_close
        dialog_box.on_key_down.as_ref().unwrap()(&esc, &mut win, &mut app);
        assert!(!ent.inner.borrow().state.show_dlg, "second Escape must close dialog");

        // 7. Backdrop click clears select_open AND dispatches on_close
        {
            let mut v = ent.inner.borrow_mut();
            v.state.show_dlg = true;
            v.select_open = Some(key.clone());
        }
        let f4 = gpui::render_and_paint(&ent, &mut win, bounds);
        let bd4 = f4.first_backdrop().expect("backdrop");
        bd4.on_mouse_down.as_ref().unwrap()(&outside, &mut win, &mut app);
        assert_eq!(ent.inner.borrow().select_open, None, "backdrop click must clear select_open");
        assert!(!ent.inner.borrow().state.show_dlg, "backdrop click must dispatch on_close");
    }
"#;
    compile_and_run_laws("select_interactions", src, law);
}

#[test]
fn transition_snaps_initial_then_interpolates_size_pos_opacity_and_color() {
    let src = r##"
ui "anim_interp" do
  theme :studio do
    color :background, 0x111111
    color :foreground, 0xffffff
  end

  state do
    field :open, :bool, default: false
  end

  action :toggle do
    @open = !@open
  end

  view :Main do
    column do
      div :absolute,
          left: (@open ? 100 : 0),
          size: (@open ? 200 : 0),
          opacity: (@open ? 100 : 0),
          bg: (@open ? 0xff0000 : 0x0000ff),
          color: (@open ? 0x00ff00 : 0x000000),
          border_color: (@open ? 0xffffff : 0x000000),
          transition: 400
      div w: (@open ? 100 : 0), transition: { ms: 200, ease: :linear }
    end
  end
end
"##;
    let law = r#"
    fn approx(a: f32, b: f32) -> bool { (a - b).abs() < 1e-3 }

    #[test]
    fn law_transition_snaps_then_interpolates_with_easing() {
        let ent = gpui::Entity::new(MainView::new());
        let mut win = gpui::Window::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(0.0), gpui::px(0.0)), gpui::size(gpui::px(400.0), gpui::px(400.0)));

        // Frame 1: snaps with gen == 0 (no startup animation)
        let f1 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f1.anims.len(), 2, "both animated elements must emit AnimRecords");
        assert!(f1.anims[0].id.ends_with(":0"), "initial render must be gen 0: {}", f1.anims[0].id);
        assert_eq!(f1.anims[0].at_0, f1.anims[0].at_1, "initial snap must have from == to");
        assert_eq!(f1.anims[0].at_1.size, Some(0.0));
        assert_eq!(f1.anims[0].at_1.left, Some(0.0));
        assert_eq!(f1.anims[0].at_1.opacity, Some(0.0));
        assert_eq!(f1.anims[0].at_1.bg, Some(gpui::rgb(0x0000ff)));

        // Flip @open -> true
        ent.inner.borrow_mut().dispatch_headless(Action::Toggle);
        let f2 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert!(f2.anims[0].id.ends_with(":1"), "retarget must bump gen to 1: {}", f2.anims[0].id);
        assert_eq!(f2.anims[0].ms, 400);
        assert_eq!(f2.anims[0].at_0.size, Some(0.0));
        assert!(approx(f2.anims[0].at_half.size.unwrap(), 200.0 * 0.875), "ease_out(0.5) must be 0.875: {:?}", f2.anims[0].at_half.size);
        assert!(approx(f2.anims[0].at_half.left.unwrap(), 100.0 * 0.875));
        assert!(approx(f2.anims[0].at_half.opacity.unwrap(), 0.875));
        assert!(approx(f2.anims[0].at_half.bg.unwrap().r, 0.875));
        assert!(approx(f2.anims[0].at_half.bg.unwrap().b, 0.125));
        assert!(approx(f2.anims[0].at_half.text_color.unwrap().g, 0.875));
        assert!(approx(f2.anims[0].at_half.border_color.unwrap().r, 0.875));
        assert_eq!(f2.anims[0].at_1.size, Some(200.0));
        assert_eq!(f2.anims[0].at_1.bg, Some(gpui::rgb(0xff0000)));

        // Linear element verifies ease: :linear (0.5 at midpoint)
        assert!(f2.anims[1].id.ends_with(":1"));
        assert_eq!(f2.anims[1].ms, 200);
        assert!(approx(f2.anims[1].at_half.w.unwrap(), 50.0), "linear(0.5) must be 0.5: {:?}", f2.anims[1].at_half.w);
        assert_eq!(f2.anims[1].at_1.w, Some(100.0));
    }
"#;
    compile_and_run_laws("transition_interp", src, law);
}

#[test]
fn transition_steady_state_rerender_does_not_restart_and_midflight_retarget_is_smooth() {
    let src = r##"
ui "anim_steady" do
  theme :studio do
    color :background, 0x111111
    color :foreground, 0xffffff
  end

  state do
    field :active, :bool, default: false
  end

  action :activate do
    @active = true
  end

  view :Main do
    column do
      text "tick #{frame_ms}"
      div size: (@active ? 100 : 0), transition: { ms: 200, ease: :linear }
    end
  end
end
"##;
    let law = r#"
    #[test]
    fn law_steady_state_keeps_gen_and_midflight_retarget_uses_shown_at() {
        let ent = gpui::Entity::new(MainView::new());
        let mut win = gpui::Window::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(0.0), gpui::px(0.0)), gpui::size(gpui::px(400.0), gpui::px(400.0)));

        let _ = gpui::render_and_paint(&ent, &mut win, bounds);
        ent.inner.borrow_mut().dispatch_headless(Action::Activate);
        let f2 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert!(f2.anims[0].id.ends_with(":1"));

        // Steady-state re-renders (even as frame_ms ticks) must NOT restart or bump gen
        ent.inner.borrow_mut().frame_ms += 16;
        let f3 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f3.anims[0].id, f2.anims[0].id, "steady-state rerender must preserve gen");

        // Direct Tween::retarget_at mid-flight verification
        let t0 = std::time::Instant::now();
        let mut tw = crate::runtime::Tween::new(200, crate::runtime::Tween::linear);
        let (g0, f0, to0) = tw.retarget_at(&[0.0], t0);
        assert_eq!((g0, f0, to0), (0, vec![0.0], vec![0.0]));
        let (g1, _, _) = tw.retarget_at(&[100.0], t0);
        assert_eq!(g1, 1);
        let mid = t0 + std::time::Duration::from_millis(100);
        let shown = tw.shown_at(mid);
        assert!((shown[0] - 50.0).abs() < 1e-3, "expected 50.0 at midpoint, got {:?}", shown);
        let (g2, from2, to2) = tw.retarget_at(&[0.0], mid);
        assert_eq!(g2, 2);
        assert!((from2[0] - 50.0).abs() < 1e-3, "mid-flight retarget must start from shown_at: {:?}", from2);
        assert_eq!(to2, vec![0.0]);
    }
"#;
    compile_and_run_laws("transition_steady_midflight", src, law);
}

#[test]
fn row_view_transitions_have_independent_state_and_unique_ids() {
    let src = r##"
ui "row_anim" do
  theme :studio do
    color :background, 0x111111
    color :foreground, 0xffffff
  end

  record :RowItem, key: :id do
    field :id, :i64
    field :name, :string
  end

  state do
    field :selected, :string, default: ""
    list :rows, of: :RowItem
  end

  action :pick, name: :string do
    @selected = name
  end

  view :Main do
    column do
      @rows.each do |r|
        item_row r
      end
    end
  end

  view :ItemRow, row: :rows do |r|
    row size: (@selected == r.name ? 120 : 40),
        color: (@selected == r.name ? 0xa855f7 : 0xffffff),
        transition: 300 do
      text r.name
    end
  end
end
"##;
    let law = r#"
    #[test]
    fn law_row_views_have_independent_tweens_and_unique_ids() {
        let ent = gpui::Entity::new(MainView::new());
        {
            let mut v = ent.inner.borrow_mut();
            v.state.rows.insert(1, crate::types::RowItem { id: 1, name: "alpha".into() });
            v.state.rows.insert(2, crate::types::RowItem { id: 2, name: "beta".into() });
        }
        let mut win = gpui::Window::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(0.0), gpui::px(0.0)), gpui::size(gpui::px(400.0), gpui::px(400.0)));

        let f1 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f1.anims.len(), 2);
        assert_ne!(f1.anims[0].id, f1.anims[1].id, "row animation IDs must be unique");
        assert!(f1.anims[0].id.ends_with(":0") && f1.anims[1].id.ends_with(":0"));

        // Selecting "alpha" must retarget row 0 only; row 1 stays at gen 0
        ent.inner.borrow_mut().dispatch_headless(Action::Pick { name: "alpha".into() });
        let f2 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert!(f2.anims[0].id.ends_with(":1"), "selected row must animate: {}", f2.anims[0].id);
        assert!(f2.anims[1].id.ends_with(":0"), "unselected row must stay untouched: {}", f2.anims[1].id);
        assert_eq!(f2.anims[0].at_1.size, Some(120.0));
        assert_eq!(f2.anims[1].at_1.size, Some(40.0));
    }
"#;
    compile_and_run_laws("row_view_transitions", src, law);
}

#[test]
fn component_transitions_root_tween_and_off_element_mouse_up() {
    let src = r##"
ui "comp_anim" do
  theme :studio do
    color :background, 0x111111
    color :foreground, 0xffffff
  end

  component :RootAnim do
    prop :big, :bool, default: false
    emits :i64

    div size: (big ? 80 : 20), transition: 250 do
      text "root"
    end
  end

  component :PadPill do
    prop :label, :string, default: "TAP"
    prop :ink, :i64, default: 0x000000
    prop :paper, :i64, default: 0xffffff
    emits :i64

    state :down, :bool, default: false

    on_mouse_down do |x, y|
      @down = true
      emit 1
    end

    on_mouse_up do |x, y|
      @down = false
    end

    computed :reach, :i64 do
      @down ? 100 : 0
    end

    div :relative do
      div :absolute, size: reach * 2, bg: ink, transition: 300
      text label
    end
  end

  state do
    field :hits, :i64, default: 0
  end

  action :hit, v: :i64 do
    @hits = @hits + v
  end

  view :Main do
    column do
      root_anim big: (@hits > 0), on_change: :hit
      pad_pill label: "TAP", on_change: :hit
    end
  end
end
"##;
    let law = r#"
    #[test]
    fn law_component_root_transition_and_off_element_mouse_up() {
        let mut win = gpui::Window::new();
        let mut app = gpui::App::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(10.0), gpui::px(10.0)), gpui::size(gpui::px(60.0), gpui::px(60.0)));

        let _ = MainView::new();
        // 1. RootAnim has transition: directly on its single root container (wrapped safely)
        let root_ent = gpui::Entity::new(crate::components::RootAnim::new(
            crate::components::RootAnimProps { big: false },
            Box::new(|_, _, _| {}),
        ));
        let rf1 = gpui::render_and_paint(&root_ent, &mut win, bounds);
        assert_eq!(rf1.anims.len(), 1);
        assert!(rf1.anims[0].id.ends_with(":0"));
        root_ent.inner.borrow_mut().props.big = true;
        let rf2 = gpui::render_and_paint(&root_ent, &mut win, bounds);
        assert!(rf2.anims[0].id.ends_with(":1"));
        assert_eq!(rf2.anims[0].at_0.size, Some(20.0));
        assert_eq!(rf2.anims[0].at_1.size, Some(80.0));

        // 2. PadPill presses down, animates ripple, and clears @down on off-element MouseUpEvent
        let emitted = std::rc::Rc::new(std::cell::Cell::new(0i64));
        let em_c = emitted.clone();
        let pill = gpui::Entity::new(crate::components::PadPill::new(
            crate::components::PadPillProps::default(),
            Box::new(move |v, _, _| em_c.set(em_c.get() + v)),
        ));
        let pf1 = gpui::render_and_paint(&pill, &mut win, bounds);
        assert_eq!(pf1.anims.len(), 1);
        assert!(!pill.inner.borrow().state.down);

        // Press inside pill
        let down_ev = gpui::MouseDownEvent { position: gpui::point(gpui::px(20.0), gpui::px(20.0)), button: gpui::MouseButton::Left, modifiers: gpui::Modifiers::default() };
        pf1.root.on_mouse_down.as_ref().expect("pill mouse_down")(&down_ev, &mut win, &mut app);
        assert!(pill.inner.borrow().state.down, "mouse_down must set @down = true");
        assert_eq!(emitted.get(), 1);

        let pf2 = gpui::render_and_paint(&pill, &mut win, bounds);
        assert!(pf2.anims[0].id.ends_with(":1"), "ripple must expand on press");
        assert_eq!(pf2.anims[0].at_1.size, Some(200.0));

        // Release mouse FAR OUTSIDE pill bounds -> window-level MouseUpEvent clears @down!
        win.dispatch_mouse_up(gpui::point(gpui::px(999.0), gpui::px(999.0)), &mut app);
        assert!(!pill.inner.borrow().state.down, "off-element mouse_up must clear @down");
    }
"#;
    compile_and_run_laws("component_anim_and_off_up", src, law);
}

#[test]
fn conditional_frame_ms_requests_frames_only_when_visible() {
    let src = r##"
ui "cond_clock" do
  theme :studio do
    color :background, 0x111111
    color :foreground, 0xffffff
  end

  state do
    field :x, :i64, default: 0
  end

  view :Main do
    column do
      if window_width >= 1240
        ambient_leaves
      end
      text "core"
    end
  end

  view :AmbientLeaves do
    div left: (frame_ms % 100) do
      text "leaf"
    end
  end
end
"##;
    let law = r#"
    #[test]
    fn law_conditional_frame_ms_ticks_only_when_rendered() {
        let ent = gpui::Entity::new(MainView::new());
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(0.0), gpui::px(0.0)), gpui::size(gpui::px(1400.0), gpui::px(800.0)));

        // Wide viewport (>= 1240) renders AmbientLeaves -> requests animation frame
        let mut win = gpui::Window::new();
        win.viewport = gpui::size(gpui::px(1400.0), gpui::px(800.0));
        let _ = gpui::render_and_paint(&ent, &mut win, bounds);
        assert!(win.anim_frames > 0, "wide viewport must request animation frame when clock view is visible");

        // Narrow viewport (< 1240) hides AmbientLeaves -> zero animation frames requested
        win.anim_frames = 0;
        win.viewport = gpui::size(gpui::px(800.0), gpui::px(600.0));
        let _ = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(win.anim_frames, 0, "narrow viewport must NOT request animation frames when clock view is hidden");
    }
"#;
    compile_and_run_laws("conditional_frame_ms", src, law);
}

#[test]
fn hover_text_color_tracks_hover_and_applies_text_style() {
    let src = r##"
ui "hover_text" do
  theme :studio do
    color :background, 0x111111
    color :foreground, 0x222222
  end

  state do
    field :clicks, :i64, default: 0
  end

  action :ping do
    @clicks = @clicks + 1
  end

  view :Main do
    column do
      row bg: 0xeeeeee, color: 0x111111, hover: { bg: 0x000000, color: 0xffffff }, on_click: :ping do
        text "ACTION"
      end
      div pulse: true do
        text "glow"
      end
      div appear: true do
        text "hi"
      end
    end
  end
end
"##;
    let law = r#"
    #[test]
    fn law_hover_text_color_pulse_appear_and_font_loader() {
        let ent = gpui::Entity::new(MainView::new());
        let mut win = gpui::Window::new();
        let mut app = gpui::App::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(0.0), gpui::px(0.0)), gpui::size(gpui::px(400.0), gpui::px(200.0)));

        // Frame 1: not hovered -> text_color is base 0x111111
        let f1 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert!(ent.inner.borrow().hovered.is_empty());
        assert_eq!(f1.anims.len(), 2, "pulse + appear must produce 2 AnimRecords");
        let btn1 = f1.root.first_with_hover().expect("hovered button element");
        assert_eq!(btn1.style.text_color, Some(gpui::rgb(0x111111)));

        // Hover enter -> inserts into hovered and re-render applies 0xffffff text_color
        btn1.on_hover.as_ref().unwrap()(&true, &mut win, &mut app);
        assert_eq!(ent.inner.borrow().hovered.len(), 1);
        let f2 = gpui::render_and_paint(&ent, &mut win, bounds);
        let btn2 = f2.root.first_with_hover().expect("hovered button element");
        assert_eq!(btn2.style.text_color, Some(gpui::rgb(0xffffff)), "hovered element must apply hover text_color");

        // Hover leave -> clears hovered and reverts text_color
        btn2.on_hover.as_ref().unwrap()(&false, &mut win, &mut app);
        assert!(ent.inner.borrow().hovered.is_empty());
        let f3 = gpui::render_and_paint(&ent, &mut win, bounds);
        let btn3 = f3.root.first_with_hover().expect("hovered button element");
        assert_eq!(btn3.style.text_color, Some(gpui::rgb(0x111111)));

        // Font loader runs safely even when no fonts/ directory exists
        crate::runtime::load_app_fonts(&mut app);
    }
"#;
    let files = compile_and_run_laws("hover_text_tracking", src, law);
    // Prove no duplicate .id( on the same element chain
    assert!(!files["src/views.rs"].contains(".id(gpui::SharedString::from(__hov_key.clone()))"), "element with on_click must reuse its existing .id(...)");
}

#[test]
fn command_palette_keys_typed_and_held_runtime_laws() {
    let src = r##"
ui "editor_keys_law" do
  state do
    field :tree_open, :bool, default: false
    field :palette_open, :bool, default: false
    field :quick_open, :bool, default: false
    field :cmd_down, :bool, default: false
    field :typed_buf, :string, default: ""
    field :query, :string, default: ""
  end

  action :toggle_tree, command: "Toggle sidebar" do
    @tree_open = !@tree_open
  end

  action :open_palette, command: "Command palette" do
    @palette_open = true
  end

  action :open_quick, command: "Quick open" do
    @quick_open = true
  end

  action :exec_cmd, name: :string do
    run_command(name)
  end

  action :insert_char, ch: :string do
    @typed_buf = @typed_buf + ch
  end

  key "secondary-b", :toggle_tree
  key "secondary-p", :open_quick
  key "secondary-shift-p", :open_palette
  typed :insert_char
  held "secondary", into: :cmd_down

  view :Main do
    column :size_full do
      text @typed_buf
    end
  end
  window :Main, title: "Keys Law"
end
"##;
    let law = r#"
    fn sec_mods(shift: bool) -> gpui::Modifiers {
        gpui::Modifiers {
            control: !cfg!(target_os = "macos"),
            platform: cfg!(target_os = "macos"),
            shift,
            alt: false,
            function: false,
        }
    }

    #[test]
    fn law_commands_keys_typed_and_held() {
        let ent = gpui::Entity::new(MainView::new());
        let mut win = gpui::Window::new();
        let mut app = gpui::App::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(0.0), gpui::px(0.0)), gpui::size(gpui::px(800.0), gpui::px(600.0)));

        // 1. commands_matching formatting & case-insensitive filtering
        let all_cmds = ent.inner.borrow().state.commands_matching("");
        assert!(all_cmds.contains("toggle_tree	Toggle sidebar	cmd-b"), "got: {all_cmds}");
        assert!(all_cmds.contains("open_palette	Command palette	cmd-shift-p"), "got: {all_cmds}");
        let side = ent.inner.borrow().state.commands_matching("SIDE");
        assert_eq!(side, "toggle_tree	Toggle sidebar	cmd-b");

        // 2. run_command dispatches matching 0-arg command and ignores unknown
        ent.inner.borrow_mut().state.run_command("toggle_tree");
        assert!(ent.inner.borrow().state.tree_open);
        ent.inner.borrow_mut().state.run_command("does_not_exist");
        assert!(ent.inner.borrow().state.tree_open);

        // 3. Render focuses root once and attaches key_down + modifiers_changed
        let f1 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(win.focused, 1, "root view must focus once on first render");
        let _ = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(win.focused, 1, "root view must not steal focus on subsequent renders");

        let kd = f1.root.on_key_down.as_ref().expect("root on_key_down");
        let mc = f1.root.on_modifiers_changed.as_ref().expect("root on_modifiers_changed");

        // 4. Exact modifier matching: secondary-shift-p hits open_palette ONLY (not open_quick!)
        let shift_p = gpui::KeyDownEvent {
            keystroke: gpui::Keystroke { key: "p".into(), key_char: Some("P".into()), modifiers: sec_mods(true) },
        };
        kd(&shift_p, &mut win, &mut app);
        assert!(ent.inner.borrow().state.palette_open, "secondary-shift-p must trigger open_palette");
        assert!(!ent.inner.borrow().state.quick_open, "secondary-shift-p must NOT trigger secondary-p");

        // secondary-p hits open_quick ONLY
        let plain_p = gpui::KeyDownEvent {
            keystroke: gpui::Keystroke { key: "p".into(), key_char: Some("p".into()), modifiers: sec_mods(false) },
        };
        kd(&plain_p, &mut win, &mut app);
        assert!(ent.inner.borrow().state.quick_open);

        // 5. typed handler accepts printable chars without control/platform, ignores modified keys
        let printable = gpui::KeyDownEvent {
            keystroke: gpui::Keystroke { key: "a".into(), key_char: Some("a".into()), modifiers: gpui::Modifiers::default() },
        };
        kd(&printable, &mut win, &mut app);
        let ctrl_z = gpui::KeyDownEvent {
            keystroke: gpui::Keystroke { key: "z".into(), key_char: Some("z".into()), modifiers: sec_mods(false) },
        };
        kd(&ctrl_z, &mut win, &mut app);
        assert_eq!(ent.inner.borrow().state.typed_buf, "a");

        // 6. held modifier tracks press and release
        assert!(!ent.inner.borrow().state.cmd_down);
        mc(&gpui::ModifiersChangedEvent { modifiers: sec_mods(false) }, &mut win, &mut app);
        assert!(ent.inner.borrow().state.cmd_down);
        mc(&gpui::ModifiersChangedEvent { modifiers: gpui::Modifiers::default() }, &mut win, &mut app);
        assert!(!ent.inner.borrow().state.cmd_down);
    }
"#;
    compile_and_run_laws("editor_keys_law", src, law);
}

#[test]
fn text_marks_click_char_on_width_ligatures_color_picker_and_scroll_nearest_laws() {
    let src = r##"
ui "editor_surface_law" do
  theme :ink do
    color :raised, 0x313244
    color :muted, 0x6c7086
    color :accent, 0x89b4fa
  end

  record :Line, key: :id do
    field :id, :i64
    field :text, :string
  end

  state do
    list :lines, of: :Line
    field :target_id, :i64, default: 0
    field :clicked_line, :i64, default: 0
    field :clicked_col, :i64, default: -1
    field :defined_col, :i64, default: -1
    field :fit_cols, :i64, default: 0
    field :fit_calls, :i64, default: 0
    field :ligatures, :bool, default: false
    field :swatch_hex, :i64, default: 0x3b82f6
  end

  action :click_at, line_id: :i64, col: :i64 do
    @clicked_line = line_id
    @clicked_col = col
  end

  action :define_at, line_id: :i64, col: :i64 do
    @clicked_line = line_id
    @defined_col = col
  end

  action :fit, cols: :i64 do
    @fit_cols = cols
    @fit_calls = @fit_calls + 1
  end

  action :set_color, hex: :i64 do
    @swatch_hex = hex
  end

  view :Main do
    column :size_full do
      div :flex_1, on_width: :fit, ligatures: @ligatures do
        text "fn main()",
             marks: [{ from: 3, count: 4, bg: :raised, underline: true }],
             tokens: "0:2:3",
             token_colors: { comment: :muted, keyword: :accent },
             on_click_char: [:click_at, 7],
             on_secondary_click_char: [:define_at, 7]
      end
      color_picker value: @swatch_hex, on_change: :set_color, label: "Swatch"
      virtual_list @lines, item_height: 20, scroll_to: @target_id do |line|
        text line.text
      end
    end
  end
  window :Main, title: "Surface Law"
end
"##;
    let law = r#"
    fn sec_mods() -> gpui::Modifiers {
        gpui::Modifiers {
            control: !cfg!(target_os = "macos"),
            platform: cfg!(target_os = "macos"),
            shift: false,
            alt: false,
            function: false,
        }
    }

    #[test]
    fn law_marks_click_char_width_ligatures_picker_and_scroll() {
        let ent = gpui::Entity::new(MainView::new());
        {
            let mut v = ent.inner.borrow_mut();
            v.state.lines.insert(10, crate::types::Line { id: 10, text: "first".into() });
            v.state.lines.insert(20, crate::types::Line { id: 20, text: "second".into() });
            v.state.lines.insert(30, crate::types::Line { id: 30, text: "third".into() });
            v.state.target_id = 30;
        }
        let mut win = gpui::Window::new();
        let mut app = gpui::App::new();
        let b800 = gpui::Bounds::new(gpui::point(gpui::px(0.0), gpui::px(0.0)), gpui::size(gpui::px(800.0), gpui::px(400.0)));

        // 1. Direct text_marks unit law: ASCII + UTF-8, space & colon tokens, marks overlay + underline
        let colors = [Some(gpui::rgb(0x6c7086)), None, None, Some(gpui::rgb(0x89b4fa))];
        let runs_colon = text_marks("fn main()", &[(3, 4, Some(gpui::rgb(0x313244)), None, true)], "0:2:3", &colors);
        assert_eq!(runs_colon.len(), 2);
        assert_eq!(runs_colon[0].0, 0..2);
        assert_eq!(runs_colon[0].1.color, Some(gpui::rgb(0x89b4fa).into()));
        assert_eq!(runs_colon[1].0, 3..7);
        assert_eq!(runs_colon[1].1.background_color, Some(gpui::rgb(0x313244).into()));
        assert!(runs_colon[1].1.underline.is_some());

        let runs_utf8 = text_marks("é fn", &[], "2 2 3", &colors);
        assert_eq!(runs_utf8.len(), 1);
        assert_eq!(runs_utf8[0].0, 3..5, "UTF-8 char offsets must map to valid byte offsets");

        // 2. Render & flush: on_width measures 800px / 8px = 100 cols; ligatures false disables calt/liga/dlig;
        //    scroll_to target_id=30 resolves to 0-based index 2 with ScrollStrategy::Center!
        let f1 = gpui::render_paint_and_flush(&ent, &mut win, b800);
        assert_eq!(ent.inner.borrow().state.fit_cols, 100);
        assert_eq!(ent.inner.borrow().state.fit_calls, 1);
        let ff = f1.root.first_with_font_features().expect("font_features set");
        assert_eq!(ff.0.len(), 3, "ligatures: false must disable calt, liga, dlig");
        assert_eq!(
            *ent.inner.borrow().scroll_handle_0.scrolls.borrow(),
            vec![(2usize, gpui::ScrollStrategy::Center)],
            "scroll_to must map key 30 -> slice index 2 with ScrollStrategy::Center"
        );

        // Re-rendering at same width deduplicates on_width; resizing to 640px dispatches 80 cols
        let _ = gpui::render_paint_and_flush(&ent, &mut win, b800);
        assert_eq!(ent.inner.borrow().state.fit_calls, 1, "unchanged width must not re-dispatch");
        let b640 = gpui::Bounds::new(gpui::point(gpui::px(0.0), gpui::px(0.0)), gpui::size(gpui::px(640.0), gpui::px(400.0)));
        let _ = gpui::render_paint_and_flush(&ent, &mut win, b640);
        assert_eq!(ent.inner.borrow().state.fit_cols, 80);
        assert_eq!(ent.inner.borrow().state.fit_calls, 2);

        // 3. on_click_char (primary) vs on_secondary_click_char (secondary)
        let md_node = f1.root.first_with_mouse_down().expect("clickable text");
        let pri_ev = gpui::MouseDownEvent {
            position: gpui::point(gpui::px(24.0), gpui::px(4.0)),
            button: gpui::MouseButton::Left,
            modifiers: gpui::Modifiers::default(),
        };
        md_node.on_mouse_down.as_ref().unwrap()(&pri_ev, &mut win, &mut app);
        assert_eq!(ent.inner.borrow().state.clicked_line, 7);
        assert_eq!(ent.inner.borrow().state.clicked_col, 3);
        assert_eq!(ent.inner.borrow().state.defined_col, -1);

        let sec_ev = gpui::MouseDownEvent {
            position: gpui::point(gpui::px(40.0), gpui::px(4.0)),
            button: gpui::MouseButton::Left,
            modifiers: sec_mods(),
        };
        md_node.on_mouse_down.as_ref().unwrap()(&sec_ev, &mut win, &mut app);
        assert_eq!(ent.inner.borrow().state.defined_col, 5);

        // 4. color_picker trigger opens swatch palette, clicking swatch 0 sets 0xef4444 and closes
        let trig = f1.find_by_id("cp_2:trig").expect("color_picker trigger");
        trig.on_click.as_ref().unwrap()(&gpui::ClickEvent, &mut win, &mut app);
        assert_eq!(ent.inner.borrow().color_picker_open.as_deref(), Some("cp_2"));
        let f2 = gpui::render_and_paint(&ent, &mut win, b800);
        let sw0 = f2.find_by_id("cp_2:sw:0").expect("color_picker swatch 0");
        sw0.on_click.as_ref().unwrap()(&gpui::ClickEvent, &mut win, &mut app);
        assert_eq!(ent.inner.borrow().state.swatch_hex, 0xef4444);
        assert_eq!(ent.inner.borrow().color_picker_open, None);
    }
"#;
    let files = compile_and_run_laws("editor_surface_law", src, law);
    assert!(files["src/views.rs"].contains("ScrollStrategy::Center"));
}

#[test]
fn runtime_law_cursor_styles_static_and_dynamic_in_view_and_component() {
    let src = r##"ui "cursor_law", version: "0.1.0", title: "Cursor Law" do
  state do
    field :dragging, :bool, default: false
  end

  action :toggle_drag do
    @dragging = !@dragging
  end

  action :on_knob, v: :i64 do
    @dragging = v > 0
  end

  component :KnobDrag do
    state :dragging, :bool, default: false
    emits :i64
    on_mouse_down do |x, y|
      @dragging = !@dragging
      emit 1
    end
    div cursor: (@dragging ? "grabbing" : "ns_resize") do
      text "knob"
    end
  end

  view :Main do
    column :size_full do
      div :cursor_crosshair do text "x" end
      div :cursor_ew_resize do text "ew" end
      div :cursor_ns_resize do text "ns" end
      div :cursor_grab do text "g" end
      div :cursor_grabbing do text "gb" end
      div cursor: :not_allowed do text "na" end
      div cursor: (@dragging ? "grabbing" : "ew_resize") do text "d" end
      knob_drag on_change: :on_knob
    end
  end
end
"##;
    let law = r#"
    #[test]
    fn law_cursor_styles_static_and_dynamic() {
        let mut win = gpui::Window::new();
        let mut app = gpui::App::new();
        let bounds = gpui::Bounds::new(gpui::point(gpui::px(0.0), gpui::px(0.0)), gpui::size(gpui::px(400.0), gpui::px(300.0)));

        let ent = gpui::Entity::new(MainView::new());
        let f1 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f1.root.children[0].style.cursor, Some(gpui::CursorStyle::Crosshair));
        assert_eq!(f1.root.children[1].style.cursor, Some(gpui::CursorStyle::ResizeLeftRight));
        assert_eq!(f1.root.children[2].style.cursor, Some(gpui::CursorStyle::ResizeUpDown));
        assert_eq!(f1.root.children[3].style.cursor, Some(gpui::CursorStyle::OpenHand));
        assert_eq!(f1.root.children[4].style.cursor, Some(gpui::CursorStyle::ClosedHand));
        assert_eq!(f1.root.children[5].style.cursor, Some(gpui::CursorStyle::OperationNotAllowed));
        assert_eq!(f1.root.children[6].style.cursor, Some(gpui::CursorStyle::ResizeLeftRight));

        ent.inner.borrow_mut().state.dispatch(crate::state::Action::ToggleDrag);
        let f2 = gpui::render_and_paint(&ent, &mut win, bounds);
        assert_eq!(f2.root.children[6].style.cursor, Some(gpui::CursorStyle::ClosedHand));

        let knob = gpui::Entity::new(crate::components::KnobDrag::new(
            crate::components::KnobDragProps::default(),
            Box::new(|_, _, _| {}),
        ));
        let k1 = gpui::render_and_paint(&knob, &mut win, bounds);
        assert_eq!(k1.root.style.cursor, Some(gpui::CursorStyle::ResizeUpDown));
        let down_ev = gpui::MouseDownEvent {
            position: gpui::point(gpui::px(10.0), gpui::px(10.0)),
            button: gpui::MouseButton::Left,
            modifiers: gpui::Modifiers::default(),
        };
        k1.root.on_mouse_down.as_ref().expect("knob mouse_down")(&down_ev, &mut win, &mut app);
        let k2 = gpui::render_and_paint(&knob, &mut win, bounds);
        assert_eq!(k2.root.style.cursor, Some(gpui::CursorStyle::ClosedHand));
    }
"#;
    let files = compile_and_run_laws("cursor_law", src, law);
    assert!(files["src/runtime.rs"].contains("cx.set_menus(vec!["));
    assert!(files["src/runtime.rs"].contains(r#"gpui::KeyBinding::new("cmd-m", Minimize, None)"#));
}

