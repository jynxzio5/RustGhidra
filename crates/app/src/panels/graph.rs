//! The function under the cursor as blocks of assembly with arrows between them.

use std::{ops::Range, rc::Rc};

use engine::{Branch, FunctionGraph, FunctionPlace, GraphBlock, ListingRow, RowKind};
use gpui::{
    AnyElement, AppContext, Bounds, Context, Entity, FocusHandle, Hsla, InteractiveElement,
    IntoElement, MouseButton, MouseDownEvent, MouseMoveEvent, ParentElement, PathBuilder, Pixels,
    Point, Render, ScrollEvent, SharedString, Styled, Task, Window, canvas, div, font, point,
    prelude::FluentBuilder, px,
};
use gpui_component::{
    ActiveTheme, Sizable,
    button::{Button, ButtonVariants},
    h_flex,
    menu::ContextMenuExt,
};
use serde_json::json;

use super::{
    code_menu, dock_panel, empty, line_color,
    listing::{mono, point_at},
};
use crate::{
    graph_layout::{Layout, layout},
    palette::Palette,
    session::{Session, SessionEvent},
    settings::Style,
    views::View,
};

/// Sizes at a zoom of 1.
const TEXT_SIZE: f32 = 12.;
const ROW: f32 = 17.;
const PADDING: f32 = 7.;
const NARROWEST: f32 = 90.;
/// Text this small cannot be read, and drawing thousands of rows of it is slow.
const READABLE: f32 = 0.45;
const ZOOMS: Range<f32> = 0.05..2.5;
const MNEMONIC: usize = 8;
const LONGEST_COMMENT: usize = 48;

pub struct Shown {
    graph: FunctionGraph,
    pub layout: Layout,
    pub sizes: Vec<(f32, f32)>,
}

pub struct GraphPanel {
    session: Entity<Session>,
    focus: FocusHandle,
    /// The function under the cursor, which the tab shows even if the graph is hidden.
    name: Option<String>,
    locate: Option<Task<()>>,
    shown: Option<Rc<Shown>>,
    message: Option<SharedString>,
    /// The cursor moved. Looked at when drawing, so a hidden graph costs nothing.
    moved: bool,
    /// The program changed, so what is shown may be out of date.
    changed: bool,
    load: Option<Task<()>>,
    /// The part of the graph in the top left corner.
    corner: (f32, f32),
    zoom: f32,
    bounds: Bounds<Pixels>,
    /// An address to bring into view once the size of the panel is known.
    reveal: Option<SharedString>,
    dragged_from: Option<Point<Pixels>>,
}

dock_panel!(GraphPanel, "graph", |this, cx| {
    let title = View::Graph.title(Style::of(cx));
    let title = match &this.name {
        Some(name) if Style::of(cx) == Style::Standard => format!("{title}: {name}"),
        _ => title.to_string(),
    };
    (View::Graph, title)
});

impl GraphPanel {
    pub fn new(session: Entity<Session>, cx: &mut Context<Self>) -> Self {
        cx.subscribe(&session, |this, _, event, cx| {
            match event {
                SessionEvent::Navigated => {
                    this.moved = true;
                    this.find_name(cx);
                }
                SessionEvent::ProgramChanged => {
                    this.changed = true;
                    this.find_name(cx);
                }
                SessionEvent::ProgramOpened | SessionEvent::ProgramClosed => {
                    this.name = None;
                    this.locate = None;
                    this.show_message(None);
                }
                _ => return,
            }
            cx.notify();
        })
        .detach();
        let debugging = session.read(cx).debugging.clone();
        cx.observe(&debugging, |_, _, cx| cx.notify()).detach();
        Self {
            session,
            focus: cx.focus_handle(),
            name: None,
            locate: None,
            shown: None,
            message: None,
            moved: false,
            changed: false,
            load: None,
            corner: (0., 0.),
            zoom: 1.,
            bounds: Bounds::default(),
            reveal: None,
            dragged_from: None,
        }
    }

    pub fn drawing(&self) -> Option<Rc<Shown>> {
        self.shown.clone()
    }

    /// How large it is drawn, and which part is in the top left corner.
    pub fn view_state(&self) -> (f32, (f32, f32)) {
        (self.zoom, self.corner)
    }

    /// Puts a place of the graph in the middle.
    pub fn center_on(&mut self, x: f32, y: f32, cx: &mut Context<Self>) {
        let (across, down) = self.view();
        self.corner = (
            x - (across.end - across.start) / 2.,
            y - (down.end - down.start) / 2.,
        );
        self.stay_near();
        cx.notify();
    }

    fn show_message(&mut self, message: Option<SharedString>) {
        self.shown = None;
        self.message = message;
        self.load = None;
    }

    fn find_name(&mut self, cx: &mut Context<Self>) {
        let session = self.session.read(cx);
        let Some(address) = session.cursor() else {
            return;
        };
        let params = json!({ "address": address });
        let function = session.request::<Option<FunctionPlace>>("function.at", params);
        self.locate = Some(cx.spawn(async move |this, cx| {
            let function = function.await.ok().flatten();
            this.update(cx, |this, cx| {
                this.name = function.map(|function| function.name);
                cx.notify();
            })
            .ok();
        }));
    }

    /// Shows the function under the cursor, asking for its graph only if it is needed.
    fn follow_cursor(&mut self, character: f32, cx: &mut Context<Self>) {
        self.moved = false;
        let changed = std::mem::take(&mut self.changed);
        let Some(address) = self.session.read(cx).cursor().cloned() else {
            return;
        };
        if !changed && self.block_at(&address).is_some() {
            self.reveal = Some(address);
            return;
        }
        let params = json!({ "address": address });
        let answer = self
            .session
            .read(cx)
            .request::<FunctionGraph>("graph.function", params);
        let style = Style::of(cx);
        let drawn = cx.background_spawn(async move {
            let graph = answer.await?;
            let sizes: Vec<_> = graph
                .blocks
                .iter()
                .map(|block| size(block, style, character))
                .collect();
            let edges: Vec<_> = graph.edges.iter().map(|e| (e.from, e.to)).collect();
            let layout = layout(&sizes, &edges);
            engine::Result::Ok(Shown {
                graph,
                layout,
                sizes,
            })
        });
        self.load = Some(cx.spawn(async move |this, cx| {
            let drawn = drawn.await;
            this.update(cx, |this, cx| {
                match drawn {
                    Ok(shown) => {
                        let same = this
                            .shown
                            .as_ref()
                            .is_some_and(|old| old.graph.address == shown.graph.address);
                        this.shown = Some(Rc::new(shown));
                        this.message = None;
                        if !same {
                            this.show_top();
                        }
                        this.reveal = Some(address);
                    }
                    Err(error) => this.show_message(Some(error.to_string().into())),
                }
                cx.notify();
            })
            .ok();
        }));
    }

    /// The block and the row that show an address.
    fn block_at(&self, address: &str) -> Option<(usize, usize)> {
        let blocks = &self.shown.as_ref()?.graph.blocks;
        blocks.iter().enumerate().find_map(|(index, block)| {
            let is_there = |row: &ListingRow| row.address == address && !is_heading(row);
            let row = block.rows.iter().position(is_there)?;
            Some((index, row))
        })
    }

    /// Puts the entry of the function at the top, in the middle.
    fn show_top(&mut self) {
        if let Some(shown) = &self.shown
            && let (Some(block), Some(size)) = (shown.layout.blocks.first(), shown.sizes.first())
        {
            let width = f32::from(self.bounds.size.width) / self.zoom;
            self.corner = (block.0 + size.0 / 2. - width / 2., block.1 - 12.);
        }
    }

    /// Moves the view only if the address is outside it.
    fn bring_into_view(&mut self, address: &str, style: Style) {
        let Some((block, row)) = self.block_at(address) else {
            return;
        };
        let Some(shown) = &self.shown else { return };
        let ((x, y), (width, _)) = (shown.layout.blocks[block], shown.sizes[block]);
        let above = title(&shown.graph.blocks[block], style).is_some();
        // The start of a function is worth nothing without its name.
        let y = match (block, row) {
            (0, row) if is_heading(&shown.graph.blocks[0].rows[0]) && row < 60 => y,
            _ => y + PADDING + ROW * (row + usize::from(above)) as f32,
        };
        let (across, down) = self.view();
        let visible = x + width > across.start + 20.
            && x < across.end - 20.
            && y >= down.start
            && y + ROW <= down.end;
        if !visible {
            self.corner = (
                x + width / 2. - (across.end - across.start) / 2.,
                y - (down.end - down.start) / 3.,
            );
        }
    }

    /// The part of the graph that is on screen.
    pub fn view(&self) -> (Range<f32>, Range<f32>) {
        let width = f32::from(self.bounds.size.width) / self.zoom;
        let height = f32::from(self.bounds.size.height) / self.zoom;
        let (x, y) = self.corner;
        (x..x + width, y..y + height)
    }

    /// Keeps at least a piece of the graph on screen.
    fn stay_near(&mut self) {
        let Some(shown) = &self.shown else { return };
        let (across, down) = self.view();
        let (width, height) = shown.layout.size;
        let edge = 60. / self.zoom;
        let limit = |corner: f32, shown: f32, whole: f32| {
            corner.clamp((edge - shown).min(0.), (whole - edge).max(0.))
        };
        self.corner = (
            limit(self.corner.0, across.end - across.start, width),
            limit(self.corner.1, down.end - down.start, height),
        );
    }

    /// Zooms while keeping the same place of the graph under `at`.
    fn zoom_to(&mut self, zoom: f32, at: Point<Pixels>) {
        let zoom = zoom.clamp(ZOOMS.start, ZOOMS.end);
        let inside = at - self.bounds.origin;
        let (x, y) = (f32::from(inside.x), f32::from(inside.y));
        self.corner.0 += x / self.zoom - x / zoom;
        self.corner.1 += y / self.zoom - y / zoom;
        self.zoom = zoom;
        self.stay_near();
    }

    fn fit(&mut self) {
        let Some(shown) = &self.shown else { return };
        let (width, height) = shown.layout.size;
        let room = self.bounds.size;
        let zoom = (f32::from(room.width) / width).min(f32::from(room.height) / height);
        self.zoom = zoom.clamp(ZOOMS.start, 1.);
        let (across, down) = self.view();
        self.corner = (
            (width - (across.end - across.start)) / 2.,
            ((height - (down.end - down.start)) / 2.).min(0.),
        );
    }

    fn scrolled(&mut self, event: &ScrollEvent, cx: &mut Context<Self>) {
        let mut delta = event.delta.pixel_delta(px(48.));
        if event.modifiers.control {
            let zoom = self.zoom * (f32::from(delta.y) / 320.).exp();
            self.zoom_to(zoom, event.position);
        } else {
            if event.modifiers.shift && delta.x == px(0.) {
                delta = point(delta.y, px(0.));
            }
            self.corner.0 -= f32::from(delta.x) / self.zoom;
            self.corner.1 -= f32::from(delta.y) / self.zoom;
            self.stay_near();
        }
        cx.notify();
    }

    fn dragged(&mut self, event: &MouseMoveEvent, cx: &mut Context<Self>) {
        let Some(from) = self.dragged_from else {
            return;
        };
        if !matches!(
            event.pressed_button,
            Some(MouseButton::Left | MouseButton::Middle)
        ) {
            self.dragged_from = None;
            return;
        }
        let moved = event.position - from;
        self.corner.0 -= f32::from(moved.x) / self.zoom;
        self.corner.1 -= f32::from(moved.y) / self.zoom;
        self.dragged_from = Some(event.position);
        self.stay_near();
        cx.notify();
    }

    fn select(&mut self, address: String, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus, cx);
        self.session
            .update(cx, |session, cx| session.navigate(address, cx));
    }

    fn render_block(
        &self,
        index: usize,
        shown: &Shown,
        cursor: Option<&str>,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let ((x, y), (width, height)) = (shown.layout.blocks[index], shown.sizes[index]);
        let (across, down) = self.view();
        if x > across.end || x + width < across.start || y > down.end || y + height < down.start {
            return None;
        }
        let zoom = self.zoom;
        let scaled = |length: f32| px(length * zoom);
        let block = &shown.graph.blocks[index];
        let current = cursor.is_some_and(|at| block.rows.iter().any(|row| row.address == at));
        let title = title(block, Style::of(cx));
        let above = usize::from(title.is_some());
        let theme = cx.theme();
        let frame = div()
            .absolute()
            .left(scaled(x - self.corner.0))
            .top(scaled(y - self.corner.1))
            .w(scaled(width))
            .h(scaled(height))
            .bg(theme.popover)
            .border_1()
            .border_color(if current { theme.primary } else { theme.border })
            .when(Style::of(cx) == Style::Standard, |frame| {
                frame.rounded(scaled(4.))
            });
        if zoom < READABLE {
            return Some(frame.into_any_element());
        }
        // A block can be thousands of rows long, so only what can be seen is drawn.
        let from_top = |edge: f32| ((edge - y - PADDING) / ROW - above as f32).max(0.) as usize;
        let rows = from_top(down.start)..(from_top(down.end) + 2).min(block.rows.len());
        let rows = rows.map(|number| {
            let row = &block.rows[number];
            let here = cursor == Some(row.address.as_str()) && !is_heading(row);
            self.render_row(number, row, here, cx)
                .top(scaled(PADDING + ROW * (number + above) as f32))
                .into_any_element()
        });
        Some(
            frame
                .overflow_hidden()
                .children(title.map(|title| {
                    div()
                        .absolute()
                        .top(scaled(PADDING))
                        .left(scaled(PADDING))
                        .h(scaled(ROW))
                        .whitespace_nowrap()
                        .text_color(Palette::get().label)
                        .child(title)
                }))
                .children(rows.collect::<Vec<_>>())
                .into_any_element(),
        )
    }

    fn render_row(
        &self,
        number: usize,
        row: &ListingRow,
        at_cursor: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let colors = Palette::get();
        let address = row.address.clone();
        let select = |address: String| {
            cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                cx.stop_propagation();
                this.select(address.clone(), window, cx);
            })
        };
        let mut operands = Vec::with_capacity(row.operands.len() * 2);
        for (index, operand) in row.operands.iter().enumerate() {
            if index > 0 {
                let comma = div().text_color(colors.address).child(", ");
                operands.push(comma.into_any_element());
            }
            let text = div().text_color(colors.operand).child(operand.text.clone());
            operands.push(match &operand.target {
                None => text
                    .on_any_mouse_down(point_at(&self.session, row, index))
                    .into_any_element(),
                Some(target) => text
                    .id(SharedString::from(format!("to-{address}-{index}")))
                    .text_color(colors.link)
                    .cursor_pointer()
                    .hover(|style| style.underline())
                    .on_mouse_down(MouseButton::Left, select(target.clone()))
                    .into_any_element(),
            });
        }
        let color = line_color(row, at_cursor, &self.session, cx);
        let heading = match row.kind {
            RowKind::Signature => Some(colors.comment),
            RowKind::Function => Some(colors.function),
            RowKind::Variable => Some(colors.label),
            _ => None,
        };
        let line = h_flex()
            .id(SharedString::from(format!("at-{address}-{number}")))
            .absolute()
            .left_0()
            .right_0()
            .h(px(ROW * self.zoom))
            .px(px(PADDING * self.zoom))
            .whitespace_nowrap()
            .when_some(color, |line, color| line.bg(color))
            .on_mouse_down(MouseButton::Left, select(address.clone()))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                    this.select(address.clone(), window, cx);
                }),
            );
        if is_heading(row) {
            return line
                .when_some(heading, |line, color| line.text_color(color))
                .child(heading_text(row));
        }
        line.child(
            div()
                .text_color(colors.mnemonic)
                .child(format!("{:<MNEMONIC$}", mnemonic(row))),
        )
        .children(operands)
        .children(comment(row).map(|text| div().text_color(colors.comment).child(text)))
    }
}

/// What is above the first instruction of a function, in the IDA style.
fn is_heading(row: &ListingRow) -> bool {
    matches!(
        row.kind,
        RowKind::Signature | RowKind::Function | RowKind::Variable | RowKind::Empty
    )
}

fn heading_text(row: &ListingRow) -> String {
    let text = row.text.as_deref().unwrap_or_default();
    match row.kind {
        RowKind::Signature => format!("; {text}"),
        RowKind::Function => format!("{text} proc near"),
        RowKind::Variable => format!("{text}= {}", row.detail.as_deref().unwrap_or_default()),
        _ => String::new(),
    }
}

/// The line at the top of a block, if it has one.
fn title(block: &GraphBlock, style: Style) -> Option<String> {
    match style {
        Style::Standard => Some(block.label.as_ref().unwrap_or(&block.address).clone()),
        // The first block has the name of the function in its rows.
        Style::Ida if block.rows.first().is_some_and(is_heading) => None,
        Style::Ida => block.label.as_ref().map(|label| format!("{label}:")),
    }
}

fn mnemonic(row: &ListingRow) -> String {
    format!("{} ", row.mnemonic.as_deref().unwrap_or("??"))
}

fn comment(row: &ListingRow) -> Option<String> {
    let text = row.comment.as_ref()?.replace('\n', "  ");
    Some(match text.char_indices().nth(LONGEST_COMMENT) {
        Some((end, _)) => format!("  ; {}…", &text[..end]),
        None => format!("  ; {text}"),
    })
}

/// How large a block is drawn when a character is this wide.
fn size(block: &GraphBlock, style: Style, character: f32) -> (f32, f32) {
    let length = |text: &str| text.chars().count();
    let title = title(block, style);
    let above = usize::from(title.is_some());
    let longest = block.rows.iter().map(|row| {
        if is_heading(row) {
            return length(&heading_text(row));
        }
        let operands: usize = row.operands.iter().map(|o| length(&o.text) + 2).sum();
        length(&mnemonic(row)).max(MNEMONIC)
            + operands.saturating_sub(2)
            + comment(row).map_or(0, |text| length(&text))
    });
    let title = title.map_or(0, |title| length(&title));
    let characters = longest.chain([title]).max().unwrap_or_default() + 1;
    (
        (characters as f32 * character + 2. * PADDING).max(NARROWEST),
        (block.rows.len() + above) as f32 * ROW + 2. * PADDING,
    )
}

fn arrow_color(branch: Branch) -> Hsla {
    let colors = Palette::get();
    match branch {
        Branch::Always => colors.arrow,
        Branch::Taken => colors.arrow_taken,
        Branch::NotTaken => colors.arrow_not_taken,
    }
}

/// Draws all arrows of one kind as a single shape, which is much faster than one by one.
fn paint_arrows(
    shown: &Shown,
    branch: Branch,
    place: impl Fn((f32, f32)) -> Point<Pixels>,
    screen: Bounds<Pixels>,
    zoom: f32,
    window: &mut Window,
) {
    let mut lines = PathBuilder::stroke(px((1.5 * zoom).clamp(0.75, 2.)));
    let mut heads = PathBuilder::fill();
    let mut any = false;
    for (edge, arrow) in shown.graph.edges.iter().zip(&shown.layout.arrows) {
        if edge.kind != branch {
            continue;
        }
        let corners: Vec<_> = arrow.corners.iter().map(|&c| place(c)).collect();
        let around = |of: fn(&Point<Pixels>) -> Pixels| {
            let all = corners.iter().map(of);
            let least = all.clone().fold(px(f32::MAX), Pixels::min);
            (least, all.fold(px(f32::MIN), Pixels::max))
        };
        let ((left, right), (top, bottom)) = (around(|p| p.x), around(|p| p.y));
        let seen = right >= screen.left()
            && left <= screen.right()
            && bottom >= screen.top()
            && top <= screen.bottom();
        let (true, [first, rest @ ..]) = (seen, corners.as_slice()) else {
            continue;
        };
        any = true;
        lines.move_to(*first);
        rest.iter().for_each(|corner| lines.line_to(*corner));
        if arrow.joins {
            continue;
        }
        let tip = rest.last().unwrap_or(first);
        let (wide, long) = (px(4. * zoom), px(7. * zoom));
        heads.add_polygon(
            &[
                *tip,
                point(tip.x - wide, tip.y - long),
                point(tip.x + wide, tip.y - long),
            ],
            true,
        );
    }
    if any {
        for path in [lines.build(), heads.build()].into_iter().flatten() {
            window.paint_path(path, arrow_color(branch));
        }
    }
}

impl Render for GraphPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.moved || self.changed {
            let text = window.text_system();
            let id = text.resolve_font(&font(mono(cx)));
            let character = text
                .em_advance(id, px(TEXT_SIZE))
                .map_or(TEXT_SIZE * 0.62, f32::from);
            self.follow_cursor(character, cx);
        }
        if self.bounds.size.width > px(0.)
            && let Some(address) = self.reveal.take()
        {
            self.bring_into_view(&address, Style::of(cx));
        }

        let cursor = self.session.read(cx).cursor().cloned();
        let content = match self.shown.clone() {
            None => {
                let message = self.message.clone();
                let message = message.unwrap_or("Select a function to see its graph".into());
                empty(message, cx).into_any_element()
            }
            Some(shown) => {
                let blocks: Vec<_> = (0..shown.graph.blocks.len())
                    .filter_map(|index| self.render_block(index, &shown, cursor.as_deref(), cx))
                    .collect();
                let (corner, zoom) = (self.corner, self.zoom);
                let arrows = canvas(
                    |_, _, _| {},
                    move |bounds, _, window, _| {
                        let place = |(x, y): (f32, f32)| {
                            bounds.origin
                                + point(px((x - corner.0) * zoom), px((y - corner.1) * zoom))
                        };
                        for branch in [Branch::Always, Branch::NotTaken, Branch::Taken] {
                            paint_arrows(&shown, branch, place, bounds, zoom, window);
                        }
                    },
                );
                div()
                    .size_full()
                    .child(arrows.absolute().size_full())
                    .children(blocks)
                    .into_any_element()
            }
        };

        let entity = cx.entity();
        let measure = canvas(
            move |bounds, _, cx| {
                entity.update(cx, |this, cx| {
                    if this.bounds != bounds {
                        let first = this.bounds.size.width == px(0.);
                        this.bounds = bounds;
                        if first {
                            this.show_top();
                        }
                        cx.notify();
                    }
                });
            },
            |_, _, _, _| {},
        );
        let middle = self.bounds.center();
        let button =
            |id: &'static str, label: SharedString| Button::new(id).label(label).ghost().xsmall();
        let controls = h_flex()
            .absolute()
            .right_2()
            .bottom_2()
            .rounded_md()
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().popover)
            // Clicks here are not the start of a drag.
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                button("smaller", "−".into())
                    .tooltip("Zoom out (Ctrl and the wheel)")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.zoom_to(this.zoom / 1.25, middle);
                        cx.notify();
                    })),
            )
            .child(
                button("size", format!("{:.0}%", self.zoom * 100.).into())
                    .tooltip("Back to 100%")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.zoom_to(1., middle);
                        cx.notify();
                    })),
            )
            .child(
                button("larger", "+".into())
                    .tooltip("Zoom in (Ctrl and the wheel)")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.zoom_to(this.zoom * 1.25, middle);
                        cx.notify();
                    })),
            )
            .child(
                button("fit", "Fit".into())
                    .tooltip("Show the whole function")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.fit();
                        cx.notify();
                    })),
            );

        let start_drag = |this: &mut Self,
                          event: &MouseDownEvent,
                          window: &mut Window,
                          cx: &mut Context<Self>| {
            window.focus(&this.focus, cx);
            this.dragged_from = Some(event.position);
        };
        div()
            .id("graph")
            .key_context("Graph")
            .track_focus(&self.focus)
            .relative()
            .size_full()
            .overflow_hidden()
            .font_family(mono(cx))
            .text_size(px(TEXT_SIZE * self.zoom))
            .on_scroll(cx.listener(|this, event, _, cx| this.scrolled(event, cx)))
            .on_mouse_down(MouseButton::Left, cx.listener(start_drag))
            .on_mouse_down(MouseButton::Middle, cx.listener(start_drag))
            .on_mouse_move(cx.listener(|this, event, _, cx| this.dragged(event, cx)))
            .child(measure.absolute().size_full())
            .child(content)
            .when(self.shown.is_some(), |panel| {
                panel.child(controls.text_size(px(TEXT_SIZE)))
            })
            .context_menu(|menu, _, _| code_menu(menu, true))
    }
}
