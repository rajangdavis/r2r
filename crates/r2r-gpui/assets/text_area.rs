// The multi-line text field every generated store crate carries when its app uses `text_area`. Do not edit.
//
// text_input.rs's field (itself adapted from gpui 0.2.2's examples/input.rs, Apache-2.0), made multi-line: the
// text wraps to the field's width, Enter inserts a newline, Up and Down move a line, a selection can span lines,
// and every edit calls `on_change` with the whole text. The field grows to fit its text, from `rows` lines up.

use std::ops::Range;

use gpui::{
    actions, div, fill, point, prelude::*, px, relative, rgba, size, App, Bounds, ClipboardItem, Context,
    CursorStyle, ElementId, ElementInputHandler, Entity, EntityInputHandler, FocusHandle, Focusable,
    GlobalElementId, KeyBinding, LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad,
    Pixels, Point, SharedString, Style, TextAlign, TextRun, UTF16Selection, UnderlineStyle, Window, WrappedLine,
};
use unicode_segmentation::*;

actions!(
    text_area,
    [Backspace, Delete, Left, Right, Up, Down, SelectLeft, SelectRight, SelectAll, Home, End, ShowCharacterPalette, Paste, Cut, Copy, Newline]
);

const CONTEXT: &str = "TextArea";

/// Binds the field's keys. They apply only while a text area is focused.
pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, Some(CONTEXT)),
        KeyBinding::new("delete", Delete, Some(CONTEXT)),
        KeyBinding::new("left", Left, Some(CONTEXT)),
        KeyBinding::new("right", Right, Some(CONTEXT)),
        KeyBinding::new("up", Up, Some(CONTEXT)),
        KeyBinding::new("down", Down, Some(CONTEXT)),
        KeyBinding::new("shift-left", SelectLeft, Some(CONTEXT)),
        KeyBinding::new("shift-right", SelectRight, Some(CONTEXT)),
        KeyBinding::new("secondary-a", SelectAll, Some(CONTEXT)),
        KeyBinding::new("secondary-v", Paste, Some(CONTEXT)),
        KeyBinding::new("secondary-c", Copy, Some(CONTEXT)),
        KeyBinding::new("secondary-x", Cut, Some(CONTEXT)),
        KeyBinding::new("home", Home, Some(CONTEXT)),
        KeyBinding::new("end", End, Some(CONTEXT)),
        KeyBinding::new("enter", Newline, Some(CONTEXT)),
        KeyBinding::new("ctrl-cmd-space", ShowCharacterPalette, Some(CONTEXT)),
    ]);
}

/// Called with the whole text after every edit.
pub type OnChange = Box<dyn Fn(String, &mut Window, &mut App)>;

/// One paragraph as last laid out: where it starts in the text, its wrapped lines, and its top.
struct Laid {
    start: usize,
    line: WrappedLine,
    top: Pixels,
}

pub struct TextArea {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    rows: usize,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    laid: Vec<Laid>,
    last_bounds: Option<Bounds<Pixels>>,
    last_line_height: Pixels,
    last_height: Option<Pixels>,
    is_selecting: bool,
    on_change: OnChange,
    /// `text ..., selectable: true`: the text can be selected and copied but not edited; no caret, no IME, and
    /// the selection shows only while it has focus.
    read_only: bool,
}

impl TextArea {
    pub fn new(placeholder: &str, text: String, rows: usize, on_change: OnChange, cx: &mut Context<Self>) -> Self {
        let end = text.len();
        TextArea {
            focus_handle: cx.focus_handle(),
            content: text.into(),
            placeholder: SharedString::from(placeholder.to_string()),
            rows: rows.max(1),
            selected_range: end..end,
            selection_reversed: false,
            marked_range: None,
            laid: Vec::new(),
            last_bounds: None,
            last_line_height: px(20.0),
            last_height: None,
            is_selecting: false,
            on_change,
            read_only: false,
        }
    }

    /// Selectable, copyable, not editable (see `read_only`).
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    /// Follows the bound field when something else sets it (a loaded theme), leaving the caret at the end.
    pub fn sync(&mut self, text: &str) {
        if self.content.as_ref() != text {
            self.content = text.to_string().into();
            let end = self.content.len();
            self.selected_range = end..end;
            self.marked_range = None;
        }
    }

    fn changed(&self, window: &mut Window, cx: &mut Context<Self>) {
        (self.on_change)(self.content.to_string(), window, cx);
    }

    fn left(&mut self, _: &Left, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), cx);
        } else {
            self.move_to(self.selected_range.start, cx)
        }
    }

    fn right(&mut self, _: &Right, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), cx);
        } else {
            self.move_to(self.selected_range.end, cx)
        }
    }

    fn up(&mut self, _: &Up, _: &mut Window, cx: &mut Context<Self>) {
        self.move_vertically(-1.0, cx);
    }

    fn down(&mut self, _: &Down, _: &mut Window, cx: &mut Context<Self>) {
        self.move_vertically(1.0, cx);
    }

    fn move_vertically(&mut self, dir: f32, cx: &mut Context<Self>) {
        let lh = self.last_line_height;
        let Some(p) = self.point_for_index(self.cursor_offset()) else {
            return;
        };
        let target = point(p.x, p.y + lh * dir + lh / 2.0);
        let ix = self.index_for_local_point(target);
        self.move_to(ix, cx);
    }

    fn select_left(&mut self, _: &SelectLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), cx);
    }

    fn select_right(&mut self, _: &SelectRight, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), cx);
    }

    fn select_all(&mut self, _: &SelectAll, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, cx);
        self.select_to(self.content.len(), cx)
    }

    fn home(&mut self, _: &Home, _: &mut Window, cx: &mut Context<Self>) {
        let start = self.content[..self.cursor_offset()].rfind('\n').map(|i| i + 1).unwrap_or(0);
        self.move_to(start, cx);
    }

    fn end(&mut self, _: &End, _: &mut Window, cx: &mut Context<Self>) {
        let c = self.cursor_offset();
        let end = self.content[c..].find('\n').map(|i| c + i).unwrap_or(self.content.len());
        self.move_to(end, cx);
    }

    fn newline(&mut self, _: &Newline, window: &mut Window, cx: &mut Context<Self>) {
        self.replace_text_in_range(None, "\n", window, cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.previous_boundary(self.cursor_offset()), cx)
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.next_boundary(self.cursor_offset()), cx)
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn on_mouse_down(&mut self, event: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus_handle);
        self.is_selecting = true;
        let ix = self.index_for_mouse_position(event.position);
        if event.modifiers.shift {
            self.select_to(ix, cx);
        } else {
            self.move_to(ix, cx)
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _window: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(&mut self, event: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), cx);
        }
    }

    fn show_character_palette(&mut self, _: &ShowCharacterPalette, window: &mut Window, _: &mut Context<Self>) {
        window.show_character_palette();
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.replace_text_in_range(None, &text, window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(self.content[self.selected_range.clone()].to_string()));
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(self.content[self.selected_range.clone()].to_string()));
            self.replace_text_in_range(None, "", window, cx)
        }
    }

    fn move_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        self.selected_range = offset..offset;
        cx.notify()
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn select_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        if self.selection_reversed {
            self.selected_range.start = offset
        } else {
            self.selected_range.end = offset
        };
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        cx.notify()
    }

    /// The caret position for a byte index, relative to the field's top-left, from the last layout.
    fn point_for_index(&self, ix: usize) -> Option<Point<Pixels>> {
        let lh = self.last_line_height;
        let laid = self.laid.iter().rev().find(|l| l.start <= ix)?;
        let local = (ix - laid.start).min(laid.line.len());
        let p = laid.line.position_for_index(local, lh)?;
        Some(point(p.x, p.y + laid.top))
    }

    fn index_for_local_point(&self, p: Point<Pixels>) -> usize {
        let lh = self.last_line_height;
        if self.content.is_empty() || self.laid.is_empty() {
            return 0;
        }
        if p.y < px(0.0) {
            return 0;
        }
        let laid = self.laid.iter().rev().find(|l| l.top <= p.y).unwrap_or(&self.laid[0]);
        let local = point(p.x.max(px(0.0)), p.y - laid.top);
        let i = match laid.line.closest_index_for_position(local, lh) {
            Ok(i) | Err(i) => i,
        };
        (laid.start + i).min(self.content.len())
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        let Some(bounds) = self.last_bounds else {
            return 0;
        };
        self.index_for_local_point(point(position.x - bounds.left(), position.y - bounds.top()))
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;
        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }
        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;
        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }
        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }
}

impl EntityInputHandler for TextArea {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection { range: self.range_to_utf16(&self.selected_range), reversed: self.selection_reversed })
    }

    fn marked_text_range(&self, _window: &mut Window, _cx: &mut Context<Self>) -> Option<Range<usize>> {
        self.marked_range.as_ref().map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {
        self.marked_range = None;
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.read_only {
            return;
        }
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        self.content = (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..]).into();
        self.selected_range = range.start + new_text.len()..range.start + new_text.len();
        self.marked_range.take();
        cx.notify();
        self.changed(window, cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.read_only {
            return;
        }
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        self.content = (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..]).into();
        self.marked_range = if new_text.is_empty() { None } else { Some(range.start..range.start + new_text.len()) };
        self.selected_range = new_selected_range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .map(|new_range| new_range.start + range.start..new_range.end + range.end)
            .unwrap_or_else(|| range.start + new_text.len()..range.start + new_text.len());
        cx.notify();
        self.changed(window, cx);
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let range = self.range_from_utf16(&range_utf16);
        let a = self.point_for_index(range.start)?;
        let b = self.point_for_index(range.end)?;
        let lh = self.last_line_height;
        Some(Bounds::from_corners(
            point(bounds.left() + a.x, bounds.top() + a.y),
            point(bounds.left() + b.x.max(a.x), bounds.top() + b.y + lh),
        ))
    }

    fn character_index_for_point(
        &mut self,
        point: gpui::Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let ix = self.index_for_mouse_position(point);
        Some(self.offset_to_utf16(ix))
    }
}

struct AreaElement {
    input: Entity<TextArea>,
}

struct PrepaintState {
    laid: Vec<Laid>,
    cursor: Option<PaintQuad>,
    selection: Vec<PaintQuad>,
}

impl IntoElement for AreaElement {
    type Element = Self;

    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for AreaElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        // The height is the larger of `rows` lines and the text as it wrapped last frame (one frame behind as the
        // text grows, which is not visible while typing a line at a time).
        let input = self.input.read(cx);
        let min = window.line_height() * input.rows as f32;
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = input.last_height.unwrap_or(min).max(min).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let content = input.content.clone();
        let selected_range = input.selected_range.clone();
        let cursor_ix = input.cursor_offset();
        let style = window.text_style();
        let lh = window.line_height();
        let (display_text, text_color) = if content.is_empty() {
            let mut faint = style.color;
            faint.a *= 0.4;
            (input.placeholder.clone(), faint)
        } else {
            (content.clone(), style.color)
        };
        let run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if let Some(marked) = input.marked_range.as_ref().filter(|_| !content.is_empty()) {
            vec![
                TextRun { len: marked.start, ..run.clone() },
                TextRun {
                    len: marked.end - marked.start,
                    underline: Some(UnderlineStyle { color: Some(run.color), thickness: px(1.0), wavy: false }),
                    ..run.clone()
                },
                TextRun { len: display_text.len() - marked.end, ..run },
            ]
            .into_iter()
            .filter(|r| r.len > 0)
            .collect()
        } else {
            vec![run]
        };
        let font_size = style.font_size.to_pixels(window.rem_size());
        let lines = window
            .text_system()
            .shape_text(display_text.clone(), font_size, &runs, Some(bounds.size.width), None)
            .unwrap_or_default();

        // Paragraph starts: shape_text splits on '\n', one WrappedLine per paragraph.
        let mut laid = Vec::new();
        let (mut start, mut top) = (0usize, px(0.0));
        for line in lines {
            let len = line.len();
            let h = line.size(lh).height.max(lh);
            laid.push(Laid { start, line, top });
            start += len + 1;
            top += h;
        }

        let at = |ix: usize| -> Point<Pixels> {
            let Some(l) = laid.iter().rev().find(|l| l.start <= ix) else {
                return point(px(0.0), px(0.0));
            };
            let p = l.line.position_for_index((ix - l.start).min(l.line.len()), lh).unwrap_or_default();
            point(p.x, p.y + l.top)
        };
        let o = bounds.origin;
        let (cursor, selection) = if content.is_empty() || selected_range.is_empty() {
            let p = if content.is_empty() { point(px(0.0), px(0.0)) } else { at(cursor_ix) };
            (Some(fill(Bounds::new(point(o.x + p.x, o.y + p.y), size(px(2.), lh)), gpui::blue())), vec![])
        } else {
            let (a, b) = (at(selected_range.start), at(selected_range.end));
            let tint = rgba(0x3311ff30);
            let quads = if a.y == b.y {
                vec![fill(Bounds::from_corners(point(o.x + a.x, o.y + a.y), point(o.x + b.x, o.y + a.y + lh)), tint)]
            } else {
                let right = o.x + bounds.size.width;
                let mut q = vec![fill(Bounds::from_corners(point(o.x + a.x, o.y + a.y), point(right, o.y + a.y + lh)), tint)];
                if b.y > a.y + lh {
                    q.push(fill(Bounds::from_corners(point(o.x, o.y + a.y + lh), point(right, o.y + b.y)), tint));
                }
                q.push(fill(Bounds::from_corners(point(o.x, o.y + b.y), point(o.x + b.x, o.y + b.y + lh)), tint));
                q
            };
            (None, quads)
        };
        PrepaintState { laid, cursor, selection }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let (focus_handle, read_only) = {
            let input = self.input.read(cx);
            (input.focus_handle.clone(), input.read_only)
        };
        let focused = focus_handle.is_focused(window);
        if !read_only {
            window.handle_input(&focus_handle, ElementInputHandler::new(bounds, self.input.clone()), cx);
        }
        for q in prepaint.selection.drain(..) {
            if focused || !read_only {
                window.paint_quad(q);
            }
        }
        let lh = window.line_height();
        for l in &prepaint.laid {
            let _ = l.line.paint(point(bounds.left(), bounds.top() + l.top), lh, TextAlign::Left, None, window, cx);
        }
        if focused && !read_only {
            if let Some(cursor) = prepaint.cursor.take() {
                window.paint_quad(cursor);
            }
        }
        let laid = std::mem::take(&mut prepaint.laid);
        let height = laid.last().map(|l| l.top + l.line.size(lh).height.max(lh)).unwrap_or(lh);
        self.input.update(cx, |input, cx| {
            input.laid = laid;
            input.last_bounds = Some(bounds);
            input.last_line_height = lh;
            if input.last_height != Some(height) {
                input.last_height = Some(height);
                cx.notify();
            }
        });
    }
}

impl Render for TextArea {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .w_full()
            .key_context(CONTEXT)
            .track_focus(&self.focus_handle(cx))
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::up))
            .on_action(cx.listener(Self::down))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::newline))
            .on_action(cx.listener(Self::show_character_palette))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .child(AreaElement { input: cx.entity() })
    }
}

impl Focusable for TextArea {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}
