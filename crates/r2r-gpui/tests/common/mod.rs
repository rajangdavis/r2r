//! Shared non-instrumented stub crates for `r2r-gpui` integration tests.

use r2r_core::StubCrate;

#[allow(dead_code)]
pub fn gpui_stub() -> StubCrate {
    let gpui = StubCrate::new(
        "gpui",
        r#"
use std::future::Future;
use std::marker::PhantomData;
use std::ops::{Add, Deref, DerefMut, Range, Sub};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

pub type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Pixels(pub f32);
impl From<Pixels> for f32 { fn from(p: Pixels) -> f32 { p.0 } }
impl Add for Pixels { type Output = Pixels; fn add(self, rhs: Self) -> Self { Pixels(self.0 + rhs.0) } }
impl Sub for Pixels { type Output = Pixels; fn sub(self, rhs: Self) -> Self { Pixels(self.0 - rhs.0) } }
pub fn px(v: f32) -> Pixels { Pixels(v) }

pub trait Length {}
impl Length for Pixels {}
#[derive(Debug, Clone, Copy)]
pub struct DefiniteLength(pub f32);
impl Length for DefiniteLength {}
pub fn relative(v: f32) -> DefiniteLength { DefiniteLength(v) }

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Radians(pub f32);
pub fn radians(v: f32) -> Radians { Radians(v) }

#[derive(Debug, Clone, Copy, Default)]
pub struct Transformation;
impl Transformation { pub fn rotate(_angle: Radians) -> Self { Self } }

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Rgba { pub r: f32, pub g: f32, pub b: f32, pub a: f32 }
pub fn rgb(v: u32) -> Rgba {
    Rgba { r: ((v >> 16) & 0xff) as f32 / 255.0, g: ((v >> 8) & 0xff) as f32 / 255.0, b: (v & 0xff) as f32 / 255.0, a: 1.0 }
}
pub fn rgba(v: u32) -> Rgba {
    Rgba { r: ((v >> 24) & 0xff) as f32 / 255.0, g: ((v >> 16) & 0xff) as f32 / 255.0, b: ((v >> 8) & 0xff) as f32 / 255.0, a: (v & 0xff) as f32 / 255.0 }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Hsla { pub h: f32, pub s: f32, pub l: f32, pub a: f32 }
impl From<Rgba> for Hsla { fn from(_: Rgba) -> Self { Self { h: 0.0, s: 0.0, l: 0.0, a: 1.0 } } }
pub fn hsla(h: f32, s: f32, l: f32, a: f32) -> Hsla { Hsla { h, s, l, a } }

pub trait Fill {}
impl Fill for Rgba {}
impl Fill for Hsla {}
#[derive(Debug, Clone, Copy)]
pub struct LinearColorStop;
#[derive(Debug, Clone, Copy)]
pub struct LinearGradient;
impl Fill for LinearGradient {}
pub fn linear_color_stop(_c: impl Fill, _pct: f32) -> LinearColorStop { LinearColorStop }
pub fn linear_gradient(_angle: f32, _from: LinearColorStop, _to: LinearColorStop) -> LinearGradient { LinearGradient }

#[derive(Debug, Clone, Copy, Default)]
pub struct Point<T> { pub x: T, pub y: T }
pub fn point<T>(x: T, y: T) -> Point<T> { Point { x, y } }
#[derive(Debug, Clone, Copy, Default)]
pub struct Size<T> { pub width: T, pub height: T }
pub fn size<T>(width: T, height: T) -> Size<T> { Size { width, height } }

#[derive(Debug, Clone, Copy, Default)]
pub struct BoxShadow { pub color: Hsla, pub offset: Point<Pixels>, pub blur_radius: Pixels, pub spread_radius: Pixels }

#[derive(Debug, Clone, Copy, Default)]
pub struct Bounds<T> { pub origin: Point<T>, pub size: Size<T> }
impl Bounds<Pixels> {
    pub fn new(origin: Point<Pixels>, size: Size<Pixels>) -> Self { Self { origin, size } }
    pub fn centered(_display: Option<()>, sz: Size<Pixels>, _cx: &App) -> Self {
        Self { origin: Point { x: Pixels(0.0), y: Pixels(0.0) }, size: sz }
    }
}

pub struct PaintQuad;
pub fn fill(_bounds: Bounds<Pixels>, _color: impl Fill) -> PaintQuad { PaintQuad }
pub struct Path;
pub struct PathBuilder;
impl PathBuilder {
    pub fn fill() -> Self { Self }
    pub fn stroke(_w: Pixels) -> Self { Self }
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
impl ClipboardItem { pub fn new_string(_s: String) -> Self { Self } pub fn text(&self) -> Option<String> { None } }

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

#[derive(Debug, Clone, Copy, Default)]
pub struct UnderlineStyle { pub thickness: Pixels, pub color: Option<Hsla>, pub wavy: bool }
#[derive(Debug, Clone, Copy, Default)]
pub struct HighlightStyle { pub color: Option<Hsla>, pub background_color: Option<Hsla>, pub underline: Option<UnderlineStyle> }
#[derive(Debug, Clone, Default)]
pub struct TextLayout;
impl TextLayout {
    pub fn index_for_position(&self, _pos: Point<Pixels>) -> std::result::Result<usize, usize> { Ok(0) }
}
pub struct StyledText { layout: TextLayout }
impl StyledText {
    pub fn new(_text: impl Into<SharedString>) -> Self { Self { layout: TextLayout } }
    pub fn with_highlights(self, _: impl IntoIterator<Item = (Range<usize>, HighlightStyle)>) -> Self { self }
    pub fn layout(&self) -> &TextLayout { &self.layout }
}
impl IntoElement for StyledText {}
#[derive(Debug, Clone, Default)]
pub struct FontFeatures(pub std::sync::Arc<Vec<(String, u32)>>);
#[derive(Debug, Clone, Default)]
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
pub struct Hitbox;
impl Hitbox { pub fn is_hovered(&self, _: &Window) -> bool { false } }

pub struct TextSystem;
impl TextSystem {
    pub fn add_fonts(&self, _: Vec<std::borrow::Cow<'static, [u8]>>) -> Result<()> { Ok(()) }
    pub fn shape_line(&self, text: SharedString, _: Pixels, _: &[TextRun], _: Option<Pixels>) -> ShapedLine {
        ShapedLine { width: px((text.0.len() as f32) * 8.0) }
    }
}

pub struct Animation;
impl Animation {
    pub fn new(_: std::time::Duration) -> Self { Self }
    pub fn with_easing(self, _: impl Fn(f32) -> f32 + 'static) -> Self { self }
    pub fn repeat(self) -> Self { self }
}
pub struct AnimationElement<E>(PhantomData<E>);
impl<E: IntoElement> IntoElement for AnimationElement<E> {}
pub trait AnimationExt: Sized {
    fn with_animation(self, _id: impl Into<ElementId>, _anim: Animation, _f: impl Fn(Self, f32) -> Self + 'static) -> AnimationElement<Self> {
        AnimationElement(PhantomData)
    }
}
impl<E: IntoElement> AnimationExt for E {}
pub trait FluentBuilder: Sized {
    fn when(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self { if cond { f(self) } else { self } }
    fn map(self, f: impl FnOnce(Self) -> Self) -> Self { f(self) }
}
impl<T: Sized> FluentBuilder for T {}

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

pub struct Window { ts: TextSystem }
impl Window {
    pub fn viewport_size(&self) -> Size<Pixels> { size(px(1280.0), px(800.0)) }
    pub fn request_animation_frame(&mut self) {}
    pub fn focus(&mut self, _: &FocusHandle) {}
    pub fn insert_hitbox(&mut self, _: Bounds<Pixels>, _: HitboxBehavior) -> Hitbox { Hitbox }
    pub fn paint_quad(&mut self, _: PaintQuad) {}
    pub fn paint_path(&mut self, _: Path, _: impl Fill) {}
    pub fn on_mouse_event<E, F>(&mut self, _: F) where F: Fn(&E, DispatchPhase, &mut Window, &mut App) + 'static {}
    pub fn text_style(&self) -> TextStyle { TextStyle { font_size: AbsoluteLength(px(14.0)) } }
    pub fn rem_size(&self) -> Pixels { px(16.0) }
    pub fn text_system(&self) -> &TextSystem { &self.ts }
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
    pub fn spawn<F: Future + Send + 'static>(&self, _f: F) -> Task<F::Output> where F::Output: Send + 'static { Task(PhantomData) }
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
impl<T> Entity<T> {
    pub fn downgrade(&self) -> WeakEntity<T> { WeakEntity(PhantomData) }
    pub fn update<R, C: UpdateCx, F: FnOnce(&mut T, &mut Context<T>) -> R>(&self, _cx: &mut C, _f: F) -> R { panic!("stub") }
}
impl<T: Render> IntoElement for Entity<T> {}
pub struct AnyView;

pub struct Context<V> { app: App, _m: PhantomData<V> }
impl<V> Deref for Context<V> { type Target = App; fn deref(&self) -> &App { &self.app } }
impl<V> DerefMut for Context<V> { fn deref_mut(&mut self) -> &mut App { &mut self.app } }
impl<V> Context<V> {
    pub fn notify(&mut self) {}
    pub fn entity(&self) -> Entity<V> { Entity(PhantomData) }
    pub fn weak_entity(&self) -> WeakEntity<V> { WeakEntity(PhantomData) }
    pub fn focus_handle(&self) -> FocusHandle { FocusHandle }
    pub fn stop_propagation(&mut self) {}
    pub fn listener<E, F>(&self, _f: F) -> impl Fn(&E, &mut Window, &mut App) + 'static
    where F: Fn(&mut V, &E, &mut Window, &mut Context<V>) + 'static {
        move |_e, _w, _cx| {}
    }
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
impl<V> AppContext for Context<V> {
    fn new<T, F: FnOnce(&mut Context<T>) -> T>(&mut self, _f: F) -> Entity<T> { Entity(PhantomData) }
}
impl App {
    pub fn open_window<V, F: FnOnce(&mut Window, &mut App) -> Entity<V>>(&mut self, _opts: WindowOptions, _f: F) -> Result<()> { Ok(()) }
    pub fn activate(&mut self, _ignoring_other_apps: bool) {}
    pub fn write_to_clipboard(&mut self, _item: ClipboardItem) {}
    pub fn read_from_clipboard(&self) -> Option<ClipboardItem> { None }
    pub fn stop_propagation(&mut self) {}
    pub fn defer<F: FnOnce(&mut App) + 'static>(&mut self, _: F) {}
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

pub struct Application;
impl Application {
    pub fn new() -> Self { Self }
    pub fn with_assets<A: AssetSource>(self, _assets: A) -> Self { self }
    pub fn run<F: FnOnce(&mut App) + 'static>(self, _f: F) {}
}

pub struct AnyElement;
pub trait IntoElement: Sized { fn into_any_element(self) -> AnyElement { AnyElement } }
pub trait Render: Sized + 'static { fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement; }

#[derive(Debug, Clone, Default)]
pub struct SharedString(pub String);
impl From<String> for SharedString { fn from(s: String) -> Self { Self(s) } }
impl From<&'static str> for SharedString { fn from(s: &'static str) -> Self { Self(s.to_string()) } }

pub enum ElementId { Name(SharedString) }
impl From<&'static str> for ElementId { fn from(s: &'static str) -> Self { Self::Name(SharedString::from(s)) } }
impl From<SharedString> for ElementId { fn from(s: SharedString) -> Self { Self::Name(s) } }
impl From<(&'static str, usize)> for ElementId { fn from((s, n): (&'static str, usize)) -> Self { Self::Name(SharedString(format!("{s}:{n}"))) } }

pub struct ClickEvent;
pub struct StyleRefinement;
impl StyleRefinement {
    pub fn bg(self, _: impl Fill) -> Self { self }
    pub fn text_color(self, _: impl Fill) -> Self { self }
    pub fn border_color(self, _: impl Fill) -> Self { self }
    pub fn opacity(self, _: f32) -> Self { self }
}

macro_rules! stub_scale_methods {
    ($($name:ident),* $(,)?) => { $(fn $name(self) -> Self { self })* };
}

pub trait Styled: Sized {
    fn flex(self) -> Self { self }
    fn flex_col(self) -> Self { self }
    fn flex_row(self) -> Self { self }
    fn flex_wrap(self) -> Self { self }
    fn flex_1(self) -> Self { self }
    fn flex_none(self) -> Self { self }
    fn flex_grow(self) -> Self { self }
    fn flex_shrink_0(self) -> Self { self }
    fn size_full(self) -> Self { self }
    fn w_full(self) -> Self { self }
    fn h_full(self) -> Self { self }
    fn min_w_0(self) -> Self { self }
    fn min_h_0(self) -> Self { self }
    fn relative(self) -> Self { self }
    fn absolute(self) -> Self { self }
    fn inset_0(self) -> Self { self }
    fn left_0(self) -> Self { self }
    fn top_0(self) -> Self { self }
    fn whitespace_nowrap(self) -> Self { self }
    fn items_center(self) -> Self { self }
    fn items_start(self) -> Self { self }
    fn items_end(self) -> Self { self }
    fn justify_start(self) -> Self { self }
    fn justify_center(self) -> Self { self }
    fn justify_between(self) -> Self { self }
    fn justify_end(self) -> Self { self }
    fn overflow_hidden(self) -> Self { self }
    fn overflow_y_scroll(self) -> Self { self }
    fn overflow_x_scroll(self) -> Self { self }
    fn overflow_scroll(self) -> Self { self }
    fn cursor_pointer(self) -> Self { self }
    fn cursor(self, _: CursorStyle) -> Self { self }
    fn text_center(self) -> Self { self }
    fn font_bold(self) -> Self { self }
    fn font_weight(self, _: FontWeight) -> Self { self }
    fn font_family(self, _: impl Into<SharedString>) -> Self { self }
    fn line_height(self, _: Pixels) -> Self { self }
    fn w(self, _: impl Length) -> Self { self }
    fn h(self, _: impl Length) -> Self { self }
    fn min_w(self, _: impl Length) -> Self { self }
    fn max_w(self, _: impl Length) -> Self { self }
    fn min_h(self, _: impl Length) -> Self { self }
    fn max_h(self, _: impl Length) -> Self { self }
    fn size(self, _: impl Length) -> Self { self }
    fn left(self, _: Pixels) -> Self { self }
    fn top(self, _: Pixels) -> Self { self }
    fn right(self, _: Pixels) -> Self { self }
    fn bottom(self, _: Pixels) -> Self { self }
    fn p(self, _: Pixels) -> Self { self }
    fn px(self, _: Pixels) -> Self { self }
    fn py(self, _: Pixels) -> Self { self }
    fn pt(self, _: Pixels) -> Self { self }
    fn pb(self, _: Pixels) -> Self { self }
    fn pl(self, _: Pixels) -> Self { self }
    fn pr(self, _: Pixels) -> Self { self }
    fn m(self, _: Pixels) -> Self { self }
    fn mx(self, _: Pixels) -> Self { self }
    fn my(self, _: Pixels) -> Self { self }
    fn mt(self, _: Pixels) -> Self { self }
    fn mb(self, _: Pixels) -> Self { self }
    fn ml(self, _: Pixels) -> Self { self }
    fn mr(self, _: Pixels) -> Self { self }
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
    fn bg(self, _: impl Fill) -> Self { self }
    fn text_color(self, _: impl Fill) -> Self { self }
    fn border_color(self, _: impl Fill) -> Self { self }
    fn border_0(self) -> Self { self }
    fn border_1(self) -> Self { self }
    fn border_2(self) -> Self { self }
    fn border_3(self) -> Self { self }
    fn border_4(self) -> Self { self }
    fn border_5(self) -> Self { self }
    fn border_6(self) -> Self { self }
    fn border_7(self) -> Self { self }
    fn border_8(self) -> Self { self }
    fn border_t_1(self) -> Self { self }
    fn border_b_1(self) -> Self { self }
    fn border_l_1(self) -> Self { self }
    fn border_r_1(self) -> Self { self }
    fn rounded(self, _: Pixels) -> Self { self }
    fn rounded_sm(self) -> Self { self }
    fn rounded_md(self) -> Self { self }
    fn rounded_lg(self) -> Self { self }
    fn rounded_full(self) -> Self { self }
    fn shadow(self, _: Vec<BoxShadow>) -> Self { self }
    fn shadow_sm(self) -> Self { self }
    fn shadow_md(self) -> Self { self }
    fn shadow_lg(self) -> Self { self }
    fn opacity(self, _: f32) -> Self { self }
    fn text_xs(self) -> Self { self }
    fn text_sm(self) -> Self { self }
    fn text_base(self) -> Self { self }
    fn text_lg(self) -> Self { self }
    fn text_xl(self) -> Self { self }
    fn text_2xl(self) -> Self { self }
    fn text_size(self, _: Pixels) -> Self { self }
    fn hover<F: FnOnce(StyleRefinement) -> StyleRefinement>(self, _f: F) -> Self { self }
    fn text_style(&mut self) -> &mut Option<TextStyleRefinement> {
        Box::leak(Box::new(None))
    }
}

pub trait ParentElement: Sized {
    fn child(self, _: impl IntoElement) -> Self { self }
    fn children<I: IntoIterator>(self, _: I) -> Self where I::Item: IntoElement { self }
}

pub struct Div;
impl Div {
    pub fn id(self, _: impl Into<ElementId>) -> Stateful<Div> { Stateful(PhantomData) }
    pub fn occlude(self) -> Self { self }
    pub fn track_focus(self, _: &FocusHandle) -> Self { self }
    pub fn on_mouse_down<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(self, _: MouseButton, _: F) -> Self { self }
    pub fn on_mouse_down_out<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_mouse_up<F: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static>(self, _: MouseButton, _: F) -> Self { self }
    pub fn on_mouse_move<F: Fn(&MouseMoveEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_key_down<F: Fn(&KeyDownEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_modifiers_changed<F: Fn(&ModifiersChangedEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
}
impl ParentElement for Div {}
pub struct Stateful<E>(PhantomData<E>);
impl<E> Stateful<E> {
    pub fn occlude(self) -> Self { self }
    pub fn track_focus(self, _: &FocusHandle) -> Self { self }
    pub fn on_click<F: Fn(&ClickEvent, &mut Window, &mut App) + 'static>(self, _f: F) -> Self { self }
    pub fn on_hover<F: Fn(&bool, &mut Window, &mut App) + 'static>(self, _f: F) -> Self { self }
    pub fn on_mouse_down<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(self, _: MouseButton, _: F) -> Self { self }
    pub fn on_mouse_down_out<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_mouse_up<F: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static>(self, _: MouseButton, _: F) -> Self { self }
    pub fn on_mouse_move<F: Fn(&MouseMoveEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_key_down<F: Fn(&KeyDownEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_modifiers_changed<F: Fn(&ModifiersChangedEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
}
impl<E> ParentElement for Stateful<E> {}

#[derive(Debug, Clone, Copy)]
pub enum AnchoredPositionMode { Window, Local }
pub struct Anchored;
impl Anchored {
    pub fn position_mode(self, _: AnchoredPositionMode) -> Self { self }
    pub fn position(self, _: Point<Pixels>) -> Self { self }
    pub fn snap_to_window_with_margin(self, _: Pixels) -> Self { self }
}
impl ParentElement for Anchored {}
pub fn anchored() -> Anchored { Anchored }
pub struct Deferred;
impl Deferred { pub fn with_priority(self, _: usize) -> Self { self } }
pub fn deferred(_: impl IntoElement) -> Deferred { Deferred }

pub trait IntoImageSource {}
impl IntoImageSource for std::path::PathBuf {}
impl IntoImageSource for String {}
impl IntoImageSource for &str {}
pub struct Img;
pub struct Svg;
impl Svg {
    pub fn path(self, _: impl Into<SharedString>) -> Self { self }
    pub fn with_transformation(self, _: Transformation) -> Self { self }
}
pub struct Canvas;
#[derive(Debug, Clone, Copy)]
pub enum ScrollStrategy { Top, Center, Bottom }
#[derive(Clone)]
pub struct UniformListScrollHandle;
impl UniformListScrollHandle {
    pub fn new() -> Self { Self }
    pub fn scroll_to_item(&self, _ix: usize, _strategy: ScrollStrategy) {}
}
pub struct UniformList;
impl UniformList { pub fn track_scroll(self, _: UniformListScrollHandle) -> Self { self } }

impl Styled for Div {}
impl<E> Styled for Stateful<E> {}
impl Styled for Img {}
impl Styled for Svg {}
impl Styled for Canvas {}
impl Styled for UniformList {}

impl IntoElement for AnyElement {}
impl IntoElement for Div {}
impl<E> IntoElement for Stateful<E> {}
impl IntoElement for Anchored {}
impl IntoElement for Deferred {}
impl IntoElement for Img {}
impl IntoElement for Svg {}
impl IntoElement for Canvas {}
impl IntoElement for UniformList {}
impl IntoElement for String {}
impl IntoElement for &str {}
impl IntoElement for SharedString {}

pub fn div() -> Div { Div }
pub fn img(_: impl IntoImageSource) -> Img { Img }
pub fn svg() -> Svg { Svg }
pub fn canvas<P, F1, F2>(_prepaint: F1, _paint: F2) -> Canvas
where F1: FnOnce(Bounds<Pixels>, &mut Window, &mut App) -> P + 'static,
      F2: FnOnce(Bounds<Pixels>, P, &mut Window, &mut App) + 'static { Canvas }
pub fn uniform_list<R, F>(_id: impl Into<ElementId>, _item_count: usize, _render: F) -> UniformList
where R: IntoElement, F: Fn(Range<usize>, &mut Window, &mut App) -> Vec<R> + 'static { UniformList }

pub mod prelude { pub use super::{FluentBuilder, IntoElement, ParentElement, Render, Styled}; }
"#,
    );
    gpui
}

#[allow(dead_code)]
pub fn serde_json_stub() -> StubCrate {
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
    serde_json
}

#[allow(dead_code)]
pub fn tokio_stub() -> StubCrate {
    let tokio = StubCrate::new(
        "tokio",
        r#"
pub mod runtime {
    use std::future::Future;
    pub struct Builder;
    impl Builder {
        pub fn new_current_thread() -> Self { Self }
        pub fn enable_all(&mut self) -> &mut Self { self }
        pub fn build(&mut self) -> Result<Runtime, String> { Ok(Runtime) }
    }
    pub struct Runtime;
    impl Runtime {
        pub fn block_on<F: Future>(&self, _fut: F) -> F::Output { panic!("stub runtime") }
    }
}
"#,
    );
    tokio
}

#[allow(dead_code)]
pub fn gpui_stub_crates() -> Vec<StubCrate> {
    vec![gpui_stub(), serde_json_stub(), tokio_stub()]
}
