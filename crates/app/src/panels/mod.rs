mod arrows;
mod band;
mod code;
mod decompiler;
mod graph;
mod hex;
mod listing;
mod output;
mod outside;
mod overview;
mod project;
mod registers;
mod tables;

use listing::line_color;

pub use band::Band;
pub use code::CodePanel;
pub use decompiler::{DecompilerPanel, Target, thousands};
pub use graph::GraphPanel;
pub use hex::HexPanel;
pub use listing::ListingPanel;
pub use output::OutputPanel;
pub use overview::OverviewPanel;
pub use project::ProjectPanel;
pub use registers::{RegistersPanel, StackPanel};
pub use tables::{TableKind, TablePanel};

use gpui::{
    App, Bounds, Context, Div, InteractiveElement, IntoElement, MouseButton, MouseDownEvent,
    MouseMoveEvent, ParentElement, Pixels, SharedString, Styled, canvas, div, px, relative,
};
use gpui_component::{ActiveTheme, Icon, Sizable, StyledExt, h_flex, menu::PopupMenu};

use crate::{
    actions::{
        CopyAddress, EditComment, MakeArray, MakeCode, MakeData, MakeFunction, MakeString,
        PatchBytes, PatchCode, Rename, RunToCursor, SaveData, SetType, ShowReferences,
        ToggleBreakpoint, ToggleGraph, Undefine, WriteNumber,
    },
    scroller::Scroller,
    settings::Style,
    views::View,
};

pub const ROW_HEIGHT: Pixels = px(20.);
const SHORTEST_THUMB: f32 = 0.04;
const SCROLLBAR_WIDTH: Pixels = px(12.);
/// Slightly more than one monospace character at our text size, for estimating widths.
pub const CHARACTER_WIDTH: Pixels = px(8.);

/// The parts of a dock panel that are the same for all of ours.
macro_rules! dock_panel {
    ($panel:ty, $name:expr, |$this:ident, $cx:ident| $title:expr) => {
        dock_panel!($panel, $name, |$this, $cx| $title, |this, _cx| this
            .focus
            .clone());
    };
    (
        $panel:ty,
        $name:expr,
        |$this:ident, $cx:ident| $title:expr,
        |$that:ident, $app:ident| $focus:expr
    ) => {
        impl gpui::EventEmitter<gpui_component::dock::PanelEvent> for $panel {}

        impl gpui::Focusable for $panel {
            fn focus_handle(&self, $app: &gpui::App) -> gpui::FocusHandle {
                let $that = self;
                $focus
            }
        }

        impl gpui_component::dock::BasePanel for $panel {
            fn panel_name(&self) -> &'static str {
                $name
            }

            /// Only the IDA style opens views when they are needed.
            fn closable(&self, cx: &gpui::App) -> bool {
                crate::settings::Style::of(cx) == crate::settings::Style::Ida
            }
        }

        impl gpui_component::dock::Panel for $panel {
            fn title(
                &mut self,
                _: &mut gpui::Window,
                $cx: &mut gpui::Context<Self>,
            ) -> impl gpui::IntoElement {
                let $this = self;
                crate::panels::tab($title, $cx)
            }

            fn inner_padding(&self, _: &gpui::App) -> bool {
                false
            }
        }
    };
}
pub(crate) use dock_panel;

/// What the tab of a view says. The IDA style has a small picture in front of it.
fn tab((view, title): (View, impl Into<SharedString>), cx: &App) -> Div {
    let icon = Icon::default().path(format!("icons/{}.svg", view.icon()));
    let icon = icon.xsmall().text_color(cx.theme().muted_foreground);
    h_flex()
        .gap_1p5()
        .children((Style::of(cx) == Style::Ida).then_some(icon))
        .child(title.into())
}

/// Centered gray text for a panel with nothing to show.
pub fn empty(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .size_full()
        .p_4()
        .flex()
        .items_center()
        .justify_center()
        .text_sm()
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// What a right click on assembly offers.
fn code_menu(menu: PopupMenu, is_graph: bool) -> PopupMenu {
    menu.menu("Rename or add label", Box::new(Rename))
        .menu("Edit comment", Box::new(EditComment))
        .menu("Set type or signature", Box::new(SetType))
        .menu("Show references", Box::new(ShowReferences))
        .separator()
        .menu(
            if is_graph { "Text view" } else { "Graph view" },
            Box::new(ToggleGraph),
        )
        .separator()
        .menu("Code", Box::new(MakeCode))
        .menu("Data", Box::new(MakeData(None)))
        .menu("Offset", Box::new(MakeData(Some("offset"))))
        .menu("String", Box::new(MakeString))
        .menu("Array…", Box::new(MakeArray))
        .menu("Undefine", Box::new(Undefine))
        .menu("Create function", Box::new(MakeFunction))
        .menu("Decimal or hexadecimal", Box::new(WriteNumber("toggle")))
        .separator()
        .menu("Breakpoint", Box::new(ToggleBreakpoint))
        .menu("Run to cursor", Box::new(RunToCursor))
        .separator()
        .menu("Patch instruction…", Box::new(PatchCode))
        .menu("Patch bytes…", Box::new(PatchBytes))
        .menu("Save data to a file…", Box::new(SaveData))
        .separator()
        .menu("Copy address", Box::new(CopyAddress))
}

/// The line at the bottom of a view that says where it is.
fn footer(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .flex_none()
        .px_2()
        .h(px(20.))
        .truncate()
        .bg(cx.theme().muted)
        .border_t_1()
        .border_color(cx.theme().border)
        .font_family(listing::mono(cx))
        .text_size(px(12.))
        .child(text.into())
}

/// A view that scrolls by rows and draws its own scrollbar.
pub trait RowView: Sized + 'static {
    fn scroll(&mut self) -> &mut RowScroll;
}

#[derive(Default)]
pub struct RowScroll {
    pub rows: Scroller,
    /// How far the rows are shifted to the left.
    left: Pixels,
    bounds: Bounds<Pixels>,
    /// Where in the thumb it was grabbed, as a fraction of the track.
    grabbed: Option<f32>,
}

impl RowScroll {
    fn track_fraction(&self, y: Pixels) -> f32 {
        (y - self.bounds.top()) / self.bounds.size.height.max(px(1.))
    }
}

/// Lays out the visible rows of a [`RowView`] with wheel scrolling and a scrollbar. Rows wider
/// than the panel, up to `width`, scroll sideways with Shift and the wheel or with a trackpad.
pub fn row_view<V: RowView>(
    view: &mut V,
    rows: Vec<impl IntoElement>,
    width: Pixels,
    cx: &mut Context<V>,
) -> Div {
    let entity = cx.entity();
    let scroll = view.scroll();
    let room = scroll.bounds.size.width - SCROLLBAR_WIDTH;
    let furthest = (width - room).max(px(0.));
    scroll.left = scroll.left.min(furthest);
    let left = scroll.left;
    let offset = ROW_HEIGHT * -scroll.rows.hidden_fraction();
    let thumb = scroll.rows.thumb(SHORTEST_THUMB);
    let theme = cx.theme();

    div()
        .relative()
        .size_full()
        .overflow_hidden()
        .child(
            canvas(
                move |bounds, _, cx| {
                    entity.update(cx, |view, cx| {
                        let scroll = view.scroll();
                        scroll.bounds = bounds;
                        let visible = f64::from(bounds.size.height / ROW_HEIGHT);
                        if scroll.rows.set_visible(visible) {
                            cx.notify();
                        }
                    });
                },
                |_, _, _, _| {},
            )
            .absolute()
            .size_full(),
        )
        .on_scroll(cx.listener(move |view, event: &gpui::ScrollEvent, _, cx| {
            let mut delta = event.delta.pixel_delta(ROW_HEIGHT);
            if event.modifiers.shift && delta.x == px(0.) {
                delta = gpui::point(delta.y, px(0.));
            }
            let scroll = view.scroll();
            scroll.rows.scroll_by(-f64::from(delta.y / ROW_HEIGHT));
            scroll.left = (scroll.left - delta.x).clamp(px(0.), furthest);
            cx.notify();
        }))
        .child(
            div()
                .absolute()
                .top(offset)
                .left(-left)
                .w(width.max(room))
                .v_flex()
                .children(rows),
        )
        .children(thumb.map(|(start, length)| {
            div()
                .absolute()
                .top_0()
                .right_0()
                .w(SCROLLBAR_WIDTH)
                .h_full()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|view, event: &MouseDownEvent, _, cx| {
                        let scroll = view.scroll();
                        let at = scroll.track_fraction(event.position.y);
                        if let Some((start, length)) = scroll.rows.thumb(SHORTEST_THUMB) {
                            // Clicking the empty track centers the thumb there.
                            let inside = at >= start && at <= start + length;
                            let grabbed = if inside { at - start } else { length / 2. };
                            scroll.grabbed = Some(grabbed);
                            scroll.rows.drag_thumb_to(at - grabbed, SHORTEST_THUMB);
                        }
                        cx.stop_propagation();
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .absolute()
                        .top(relative(start))
                        .h(relative(length))
                        .left(px(2.))
                        .right(px(2.))
                        .rounded_full()
                        .bg(theme.scrollbar_thumb),
                )
        }))
        .on_mouse_move(cx.listener(|view, event: &MouseMoveEvent, _, cx| {
            let scroll = view.scroll();
            let Some(grabbed) = scroll.grabbed else {
                return;
            };
            if event.pressed_button == Some(MouseButton::Left) {
                let at = scroll.track_fraction(event.position.y);
                scroll.rows.drag_thumb_to(at - grabbed, SHORTEST_THUMB);
            } else {
                scroll.grabbed = None;
            }
            cx.notify();
        }))
}
