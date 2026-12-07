use r2r_core::{check_composed_module_with_stubs, check_crate_with_stubs, StubCrate};
use r2r_gpui::emit::{self, part_files};
use r2r_gpui::{compile, compile_with_links, ConnectedModule, ConnectedOp, ConnectedParam, ConnectedProtocol, ConnectedTy};
use std::collections::BTreeMap;

fn gpui_stub_crates() -> Vec<StubCrate> {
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

pub struct Div;
impl Div {
    pub fn id(self, _: impl Into<ElementId>) -> Stateful<Div> { Stateful(PhantomData) }
    pub fn occlude(self) -> Self { self }
    pub fn track_focus(self, _: &FocusHandle) -> Self { self }
    pub fn child(self, _: impl IntoElement) -> Self { self }
    pub fn children<I: IntoIterator>(self, _: I) -> Self where I::Item: IntoElement { self }
    pub fn on_mouse_down<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(self, _: MouseButton, _: F) -> Self { self }
    pub fn on_mouse_down_out<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_mouse_up<F: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static>(self, _: MouseButton, _: F) -> Self { self }
    pub fn on_mouse_move<F: Fn(&MouseMoveEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_key_down<F: Fn(&KeyDownEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_modifiers_changed<F: Fn(&ModifiersChangedEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
}
pub struct Stateful<E>(PhantomData<E>);
impl<E> Stateful<E> {
    pub fn occlude(self) -> Self { self }
    pub fn track_focus(self, _: &FocusHandle) -> Self { self }
    pub fn child(self, _: impl IntoElement) -> Self { self }
    pub fn children<I: IntoIterator>(self, _: I) -> Self where I::Item: IntoElement { self }
    pub fn on_click<F: Fn(&ClickEvent, &mut Window, &mut App) + 'static>(self, _f: F) -> Self { self }
    pub fn on_hover<F: Fn(&bool, &mut Window, &mut App) + 'static>(self, _f: F) -> Self { self }
    pub fn on_mouse_down<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(self, _: MouseButton, _: F) -> Self { self }
    pub fn on_mouse_down_out<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_mouse_up<F: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static>(self, _: MouseButton, _: F) -> Self { self }
    pub fn on_mouse_move<F: Fn(&MouseMoveEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_key_down<F: Fn(&KeyDownEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
    pub fn on_modifiers_changed<F: Fn(&ModifiersChangedEvent, &mut Window, &mut App) + 'static>(self, _: F) -> Self { self }
}
#[derive(Debug, Clone, Copy)]
pub enum AnchoredPositionMode { Window, Local }
pub struct Anchored;
impl Anchored {
    pub fn position_mode(self, _: AnchoredPositionMode) -> Self { self }
    pub fn position(self, _: Point<Pixels>) -> Self { self }
    pub fn snap_to_window_with_margin(self, _: Pixels) -> Self { self }
    pub fn child(self, _: impl IntoElement) -> Self { self }
}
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

pub mod prelude { pub use super::{FluentBuilder, IntoElement, Render, Styled}; }
"#,
    );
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
    vec![gpui, serde_json, tokio]
}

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
    assert!(part.extra_files["runtime.rs"].contains("crate::store_client::open(path)"));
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
