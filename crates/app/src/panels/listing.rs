use std::collections::{HashMap, HashSet};

use engine::{ListingInfo, ListingPage, ListingRow, Location, RowKind};
use gpui::{
    AnyElement, App, Context, Entity, FocusHandle, Hsla, InteractiveElement, IntoElement,
    MouseButton, MouseDownEvent, ParentElement, Pixels, Render, SharedString, Styled, TaskExt,
    Window, div, prelude::FluentBuilder, px,
};
use gpui_component::{ActiveTheme, StyledExt, h_flex, menu::ContextMenuExt};
use serde_json::json;

use super::{
    CHARACTER_WIDTH, ROW_HEIGHT, RowScroll, RowView, arrows, code_menu, dock_panel, empty,
    outside::outside, row_view,
};
use crate::{
    actions::{CursorDown, CursorUp, PageDown, PageUp},
    address::Address,
    palette::Palette,
    session::{Session, SessionEvent},
    settings::{Settings, Style},
    views::View,
};

const PAGE: usize = 256;
/// The address, bytes and mnemonic columns together.
const COLUMNS_WIDTH: Pixels = px(470.);
const MNEMONIC_WIDTH: Pixels = px(84.);
/// How much further to the right instructions are than names, in the IDA style.
const INDENT: Pixels = px(130.);
/// Room for the first bytes of an instruction, if the IDA style shows them.
const OPCODES_WIDTH: f32 = 200.;
const MARK_WIDTH: Pixels = px(14.);
/// Pages kept in memory. Enough to scroll around without asking again.
const MOST_PAGES: usize = 64;

pub struct ListingPanel {
    session: Entity<Session>,
    focus: FocusHandle,
    scroll: RowScroll,
    info: Option<ListingInfo>,
    pages: HashMap<usize, Vec<ListingRow>>,
    wanted: HashSet<usize>,
    /// The row to keep in view once a listing is ready.
    cursor_row: Option<usize>,
    error: Option<SharedString>,
}

dock_panel!(ListingPanel, "listing", |_this, cx| (
    View::Listing,
    View::Listing.title(Style::of(cx))
));

impl RowView for ListingPanel {
    fn scroll(&mut self) -> &mut RowScroll {
        &mut self.scroll
    }
}

impl ListingPanel {
    pub fn new(session: Entity<Session>, cx: &mut Context<Self>) -> Self {
        cx.subscribe(&session, |this, _, event, cx| match event {
            SessionEvent::ProgramOpened | SessionEvent::ProgramChanged => this.reopen(cx),
            SessionEvent::ProgramClosed => {
                this.info = None;
                this.forget_rows();
                this.scroll.rows.set_total(0);
                cx.notify();
            }
            SessionEvent::Navigated => this.follow_cursor(cx),
            _ => {}
        })
        .detach();
        let debugging = session.read(cx).debugging.clone();
        cx.observe(&debugging, |_, _, cx| cx.notify()).detach();
        cx.observe_global::<Settings>(|_, cx| cx.notify()).detach();
        Self {
            session,
            focus: cx.focus_handle(),
            scroll: RowScroll::default(),
            info: None,
            pages: HashMap::new(),
            wanted: HashSet::new(),
            cursor_row: None,
            error: None,
        }
    }

    fn forget_rows(&mut self) {
        self.pages.clear();
        self.wanted.clear();
        self.cursor_row = None;
        self.error = None;
    }

    /// Asks for a fresh row index. The old rows stay on screen until it arrives.
    fn reopen(&mut self, cx: &mut Context<Self>) {
        let info = self
            .session
            .read(cx)
            .request::<ListingInfo>("listing.open", json!({}));
        cx.spawn(async move |this, cx| {
            let info = info.await;
            this.update(cx, |this, cx| {
                this.forget_rows();
                match info {
                    Ok(info) => {
                        this.info = Some(info);
                        this.scroll.rows.set_total(info.total);
                        this.follow_cursor(cx);
                    }
                    Err(error) => {
                        this.info = None;
                        this.error = Some(error.to_string().into());
                    }
                }
                cx.notify();
            })
        })
        .detach_and_log_err(cx);
    }

    fn follow_cursor(&mut self, cx: &mut Context<Self>) {
        let session = self.session.read(cx);
        let (Some(_), Some(address)) = (self.info, session.cursor().cloned()) else {
            return;
        };
        let params = json!({ "address": address });
        let place = session.request::<Location>("listing.locate", params);
        cx.spawn(async move |this, cx| {
            // A place with no memory, such as an external symbol, has no row to go to.
            let Ok(Location { row: Some(row), .. }) = place.await else {
                return anyhow::Ok(());
            };
            this.update(cx, |this, cx| {
                if this.session.read(cx).cursor() == Some(&address) {
                    // Moving between the header rows of one address keeps the exact row.
                    let stays = this
                        .cursor_row
                        .and_then(|row| this.row(row))
                        .is_some_and(|row| row.address == address.as_ref());
                    if !stays {
                        this.cursor_row = Some(row);
                    }
                    this.scroll.rows.reveal(this.cursor_row.unwrap_or(row));
                    cx.notify();
                }
            })
        })
        .detach_and_log_err(cx);
    }

    fn row(&self, row: usize) -> Option<&ListingRow> {
        self.pages.get(&(row / PAGE))?.get(row % PAGE)
    }

    /// Requests the pages behind the visible rows, plus one more on each side.
    fn load_visible(&mut self, cx: &mut Context<Self>) {
        let Some(info) = self.info else { return };
        let rows = self.scroll.rows.rows();
        if rows.is_empty() {
            return;
        }
        let shown = rows.start / PAGE..=(rows.end - 1) / PAGE;
        let last = (info.total - 1) / PAGE;
        for page in shown.start().saturating_sub(1)..=(shown.end() + 1).min(last) {
            if self.pages.contains_key(&page) || !self.wanted.insert(page) {
                continue;
            }
            let params =
                json!({ "generation": info.generation, "start": page * PAGE, "count": PAGE });
            let answer = self
                .session
                .read(cx)
                .request::<ListingPage>("listing.rows", params);
            cx.spawn(async move |this, cx| {
                let answer = answer.await;
                this.update(cx, |this, cx| {
                    if this
                        .info
                        .is_none_or(|now| now.generation != info.generation)
                    {
                        return;
                    }
                    this.wanted.remove(&page);
                    match answer {
                        Ok(answer) => {
                            this.keep_near(page);
                            this.pages.insert(page, answer.rows);
                        }
                        // A newer index is already on its way.
                        Err(error) if error.kind() == Some("stale") => {}
                        Err(error) => this.error = Some(error.to_string().into()),
                    }
                    cx.notify();
                })
            })
            .detach_and_log_err(cx);
        }
    }

    fn keep_near(&mut self, page: usize) {
        if self.pages.len() >= MOST_PAGES {
            self.pages
                .retain(|other, _| other.abs_diff(page) <= MOST_PAGES / 4);
        }
    }

    fn select(&mut self, row: usize, cx: &mut Context<Self>) {
        self.cursor_row = Some(row);
        self.scroll.rows.reveal(row);
        if let Some(address) = self.row(row).map(|row| row.address.clone()) {
            self.session
                .update(cx, |session, cx| session.navigate(address, cx));
        }
        cx.notify();
    }

    fn move_cursor(&mut self, by: isize, cx: &mut Context<Self>) {
        let total = self.scroll.rows.total();
        if total > 0 {
            let row = self.cursor_row.unwrap_or(0).saturating_add_signed(by);
            self.select(row.min(total - 1), cx);
        }
    }

    /// The place, instruction and comments of a row. Names are further to the left, so they stand
    /// out without any lines around them.
    fn render_ida_row(
        &self,
        index: usize,
        row: &ListingRow,
        place: Pixels,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let colors = Palette::get();
        let text = row.text.clone().unwrap_or_default();
        let detail = row.detail.clone().unwrap_or_default();
        let muted = cx.theme().muted_foreground;
        let is_x86 = self
            .session
            .read(cx)
            .program
            .as_ref()
            .is_some_and(|program| program.language.starts_with("x86"));
        let remark = |text: String| div().ml_6().text_color(colors.comment).child(text);
        let uses = row.uses.as_ref().filter(|uses| !uses.is_empty());
        let uses = uses.map(|uses| div().ml_6().text_color(muted).child(format!("; {uses}")));
        let colored = |color, text: String| div().text_color(color).child(text).into_any_element();

        let mut parts = vec![
            div()
                .w(place)
                .flex_none()
                .text_color(colors.address)
                .child(row.place.clone().unwrap_or_default())
                .into_any_element(),
        ];
        if cx.global::<Settings>().opcode_bytes {
            let bytes = spaced(row.bytes.as_deref().unwrap_or_default()).to_uppercase();
            parts.push(
                column(OPCODES_WIDTH)
                    .text_color(colors.bytes)
                    .child(bytes)
                    .into_any_element(),
            );
        }
        match row.kind {
            RowKind::Block => {
                parts.push(colored(colors.label, format!("; {text}")));
                parts.push(remark(detail).into_any_element());
            }
            RowKind::Head => {
                let line = format!(
                    "; {} S U B R O U T I N E {}",
                    "=".repeat(15),
                    "=".repeat(39)
                );
                parts.push(colored(colors.comment, line));
            }
            RowKind::Break => parts.push(colored(muted, format!("; {}", "-".repeat(75)))),
            RowKind::Empty => {}
            RowKind::Signature => parts.push(colored(colors.comment, format!("; {text}"))),
            RowKind::Variable => {
                parts.push(colored(colors.label, format!("{text:<15} ")));
                parts.push(colored(colors.operand, format!("= {detail}")));
            }
            RowKind::Function | RowKind::End => {
                let ends = row.kind == RowKind::End;
                if ends && !is_x86 {
                    parts.push(colored(colors.comment, format!("; End of function {text}")));
                } else {
                    parts.push(colored(colors.function, text));
                }
                if is_x86 {
                    let word = if ends { "endp" } else { "proc near" };
                    let word = div().ml_2().text_color(colors.mnemonic).child(word);
                    parts.push(word.into_any_element());
                }
                parts.extend(uses.map(IntoElement::into_any_element));
            }
            RowKind::Label => {
                let text = if row.code { format!("{text}:") } else { text };
                parts.push(colored(colors.label, text));
                parts.extend(uses.map(IntoElement::into_any_element));
            }
            RowKind::PreComment => {
                let text = format!("; {}", text.replace('\n', "  "));
                let comment = div().pl(INDENT).text_color(colors.comment).child(text);
                parts.push(comment.into_any_element());
            }
            RowKind::Unit | RowKind::Undefined => {
                let color = match (row.patched, row.code) {
                    (true, _) => colors.patched,
                    (_, true) => colors.mnemonic,
                    _ => colors.label,
                };
                let mnemonic = div()
                    .ml(INDENT)
                    .min_w(MNEMONIC_WIDTH)
                    .flex_none()
                    .text_color(color)
                    .child(format!("{} ", row.mnemonic.clone().unwrap_or_default()));
                parts.push(mnemonic.into_any_element());
                parts.extend(self.render_operands(index, row, cx));
                parts.extend(row.comment.as_ref().map(|comment| {
                    remark(format!("; {}", comment.replace('\n', "  "))).into_any_element()
                }));
            }
        }
        parts
    }

    /// The dot next to an instruction, where a click sets a breakpoint.
    fn render_mark(&self, index: usize, cx: &mut Context<Self>) -> AnyElement {
        let colors = Palette::get();
        let space = div().w(MARK_WIDTH).h_full().flex_none();
        let Some(row) = self.row(index).filter(|row| is_instruction(row)) else {
            return space.into_any_element();
        };
        let address = SharedString::from(row.address.clone());
        let debugging = self.session.read(cx).debugging.read(cx);
        let mark = if debugging.instruction().as_deref() == Some(row.address.as_str()) {
            div().text_color(colors.changed).child("➔")
        } else {
            let on = debugging.has_breakpoint(&row.address);
            let size = if on { px(9.) } else { px(4.) };
            div()
                .size(size)
                .rounded_full()
                .bg(if on { colors.breakpoint } else { colors.bytes })
        };
        space
            .id(("mark", index))
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .child(mark)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    let debugging = this.session.read(cx).debugging.clone();
                    let address = address.clone();
                    debugging.update(cx, |d, cx| d.toggle_breakpoint(address, cx));
                }),
            )
            .into_any_element()
    }

    /// Where the jumps on screen go, for every row that is on screen.
    fn arrows(&self) -> Vec<Vec<arrows::Piece>> {
        let nowhere = arrows::Row {
            address: u64::MAX,
            jumps_to: None,
            always: false,
        };
        let offset = |address: &str| Address::parse(address).map(|address| address.offset);
        let rows = self.scroll.rows.rows().map(|index| {
            let Some(row) = self.row(index) else {
                return nowhere;
            };
            let named = matches!(row.kind, RowKind::Function | RowKind::Label | RowKind::Unit);
            let (true, Some(address)) = (named, offset(&row.address)) else {
                return nowhere;
            };
            let jump = row
                .code
                .then(|| arrows::jump(row.mnemonic.as_deref()?))
                .flatten();
            let target = row.operands.last().and_then(|o| offset(o.target.as_ref()?));
            arrows::Row {
                address,
                jumps_to: jump.and(target),
                always: jump.unwrap_or_default(),
            }
        });
        arrows::pieces(&rows.collect::<Vec<_>>())
    }

    fn render_row(
        &self,
        index: usize,
        place: Pixels,
        arrows: Option<Vec<arrows::Piece>>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let colors = Palette::get();
        let at_cursor = self.cursor_row == Some(index);
        let color = match self.row(index) {
            Some(row) => line_color(row, at_cursor, &self.session, cx),
            None => at_cursor.then_some(colors.cursor_line),
        };
        let line = h_flex()
            .id(("row", index))
            .h(ROW_HEIGHT)
            .w_full()
            .pr_2()
            .whitespace_nowrap()
            .when_some(color, |line, color| line.bg(color))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                    this.select(index, cx);
                }),
            )
            // Right-clicking acts on the row under the pointer.
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                    this.select(index, cx);
                }),
            );
        let line = line
            .children(arrows.map(|pieces| arrows::draw(pieces, colors.arrow, colors.arrow_taken)))
            .child(self.render_mark(index, cx));
        let Some(row) = self.row(index) else {
            return line.into_any_element();
        };
        if Style::of(cx) == Style::Ida {
            let parts = self.render_ida_row(index, row, place, cx);
            return line.children(parts).into_any_element();
        }
        let text = SharedString::from(row.text.clone().unwrap_or_default());
        let detail = SharedString::from(row.detail.clone().unwrap_or_default());
        let muted = cx.theme().muted_foreground;
        let xrefs = (row.xrefs > 0).then(|| {
            div().ml_4().text_color(muted).child(match row.xrefs {
                1 => "1 reference".to_string(),
                count => format!("{count} references"),
            })
        });

        match row.kind {
            RowKind::Block => line
                .border_t_1()
                .border_color(cx.theme().border)
                .font_semibold()
                .text_color(colors.label)
                .child(text)
                .child(div().ml_4().font_normal().text_color(muted).child(detail)),
            RowKind::Function => line
                .border_t_1()
                .border_color(cx.theme().border)
                .text_color(colors.function)
                .child(if detail.is_empty() { text } else { detail })
                .children(xrefs),
            RowKind::Label => line
                .text_color(colors.label)
                .child(format!("{text}:"))
                .children(xrefs),
            RowKind::PreComment => line
                .pl(px(150.))
                .text_color(colors.comment)
                .child(format!("; {}", text.replace('\n', "  "))),
            // The standard style has none of these, except while it changes.
            RowKind::Head
            | RowKind::Signature
            | RowKind::Variable
            | RowKind::End
            | RowKind::Break
            | RowKind::Empty => line,
            RowKind::Unit | RowKind::Undefined => {
                let mnemonic = match row.kind {
                    RowKind::Undefined if row.bytes.is_none() => {
                        format!("{} bytes, not initialized", row.length)
                    }
                    RowKind::Undefined => "??".into(),
                    _ => row.mnemonic.clone().unwrap_or_default(),
                };
                line.child(
                    column(150.)
                        .text_color(colors.address)
                        .child(row.address.clone()),
                )
                .child(
                    column(210.)
                        .text_color(if row.patched {
                            colors.patched
                        } else {
                            colors.bytes
                        })
                        .child(spaced(row.bytes.as_deref().unwrap_or_default())),
                )
                .child(
                    div()
                        .min_w(MNEMONIC_WIDTH)
                        .flex_none()
                        .text_color(if row.code {
                            colors.mnemonic
                        } else {
                            colors.label
                        })
                        .child(mnemonic),
                )
                .children(self.render_operands(index, row, cx))
                .children(row.comment.as_ref().map(|comment| {
                    div()
                        .ml_6()
                        .text_color(colors.comment)
                        .child(format!("; {}", comment.replace('\n', "  ")))
                }))
            }
        }
        .into_any_element()
    }

    fn render_operands(
        &self,
        number: usize,
        row: &ListingRow,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let colors = Palette::get();
        let mut elements = Vec::with_capacity(row.operands.len() * 2);
        for (index, operand) in row.operands.iter().enumerate() {
            if index > 0 {
                elements.push(
                    div()
                        .text_color(colors.address)
                        .child(", ")
                        .into_any_element(),
                );
            }
            let text = div().text_color(colors.operand).child(operand.text.clone());
            elements.push(match operand.target.clone() {
                None => text
                    .on_any_mouse_down(point_at(&self.session, row, index))
                    .into_any_element(),
                Some(target) => text
                    .id(SharedString::from(format!("operand-{number}-{index}")))
                    .text_color(colors.link)
                    .cursor_pointer()
                    .hover(|style| style.underline())
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                            cx.stop_propagation();
                            window.focus(&this.focus, cx);
                            let target = target.clone();
                            this.session
                                .update(cx, |session, cx| session.navigate(target, cx));
                        }),
                    )
                    .into_any_element(),
            });
        }
        elements
    }
}

/// Remembers the operand that is clicked. The click goes on to the row, which moves the cursor.
pub fn point_at(
    session: &Entity<Session>,
    row: &ListingRow,
    operand: usize,
) -> impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static {
    let (session, address) = (session.clone(), row.address.clone());
    move |_, _, cx| session.update(cx, |session, _| session.point_at(address.clone(), operand))
}

fn is_instruction(row: &ListingRow) -> bool {
    row.kind == RowKind::Unit && row.code
}

/// The background of a row: where the program is, where it will stop, or the cursor.
pub fn line_color(
    row: &ListingRow,
    at_cursor: bool,
    session: &Entity<Session>,
    cx: &App,
) -> Option<Hsla> {
    let colors = Palette::get();
    let debugging = session.read(cx).debugging.read(cx);
    if is_instruction(row) {
        if debugging.instruction().as_deref() == Some(row.address.as_str()) {
            return Some(colors.instruction_line);
        }
        if debugging.has_breakpoint(&row.address) {
            return Some(colors.breakpoint_line);
        }
    }
    at_cursor.then_some(colors.cursor_line)
}

/// How many characters a row has after the address, bytes and mnemonic columns.
fn characters(row: &ListingRow) -> usize {
    let length = |text: &Option<String>| text.as_ref().map_or(0, |text| text.len() + 4);
    let operands: usize = row
        .operands
        .iter()
        .map(|operand| operand.text.len() + 2)
        .sum();
    operands + length(&row.text) + length(&row.detail) + length(&row.comment) + length(&row.uses)
}

fn column(width: f32) -> gpui::Div {
    div().w(px(width)).flex_none().overflow_hidden()
}

/// Puts a space between bytes: `4889` becomes `48 89`.
fn spaced(hex: &str) -> String {
    let mut text = String::with_capacity(hex.len() * 3 / 2);
    for (index, digit) in hex.chars().enumerate() {
        if index > 0 && index % 2 == 0 {
            text.push(' ');
        }
        text.push(digit);
    }
    text
}

impl Render for ListingPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = if let Some(error) = &self.error {
            empty(error.clone(), cx)
        } else if self.info.is_none() {
            empty("Open a program to see its listing", cx)
        } else {
            self.load_visible(cx);
            let place = self
                .scroll
                .rows
                .rows()
                .filter_map(|row| self.row(row)?.place.as_ref())
                .map(String::len)
                .max()
                .unwrap_or_default();
            let place = CHARACTER_WIDTH * (place + 1) as f32;
            let mut arrows = (Style::of(cx) == Style::Ida).then(|| self.arrows().into_iter());
            let rows = self
                .scroll
                .rows
                .rows()
                .map(|row| {
                    let arrows = arrows.as_mut().and_then(Iterator::next);
                    self.render_row(row, place, arrows, cx)
                })
                .collect();
            let longest = self
                .scroll
                .rows
                .rows()
                .filter_map(|row| self.row(row))
                .map(characters)
                .max()
                .unwrap_or_default();
            let width = COLUMNS_WIDTH + CHARACTER_WIDTH * longest as f32;
            row_view(self, rows, width, cx)
        };
        let page = self.scroll.rows.page() as isize;
        // The IDA style shows this above both the text and the graph.
        let outside = (Style::of(cx) == Style::Standard)
            .then(|| outside(self.session.read(cx), cx))
            .flatten();
        div()
            .id("listing")
            .key_context("Listing")
            .track_focus(&self.focus)
            .size_full()
            .v_flex()
            .font_family(mono(cx))
            .text_size(px(13.))
            .on_action(cx.listener(|this, _: &CursorUp, _, cx| this.move_cursor(-1, cx)))
            .on_action(cx.listener(|this, _: &CursorDown, _, cx| this.move_cursor(1, cx)))
            .on_action(cx.listener(move |this, _: &PageUp, _, cx| this.move_cursor(-page, cx)))
            .on_action(cx.listener(move |this, _: &PageDown, _, cx| this.move_cursor(page, cx)))
            .children(outside)
            .child(div().flex_1().min_h_0().child(content))
            .context_menu(|menu, _, _| code_menu(menu, false))
    }
}

pub fn mono(cx: &App) -> SharedString {
    cx.theme().mono_font_family.clone()
}

#[cfg(test)]
mod tests {
    use super::spaced;

    #[test]
    fn spaces_out_bytes() {
        assert_eq!(spaced("4889c4"), "48 89 c4");
        assert_eq!(spaced(""), "");
    }
}
