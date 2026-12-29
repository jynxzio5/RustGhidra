use std::collections::{HashMap, HashSet};

use engine::{ListingInfo, ListingPage, ListingRow, Location, Operand, RowKind};
use gpui::{
    AnyElement, App, Context, Entity, FocusHandle, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, ParentElement, Pixels, Render, SharedString, Styled, TaskExt, Window, div,
    prelude::FluentBuilder, px,
};
use gpui_component::{ActiveTheme, StyledExt, h_flex, menu::ContextMenuExt};
use serde_json::json;

use super::{CHARACTER_WIDTH, ROW_HEIGHT, RowScroll, RowView, dock_panel, empty, row_view};
use crate::{
    actions::{
        CopyAddress, CursorDown, CursorUp, EditComment, PageDown, PageUp, PatchBytes, PatchCode,
        Rename, SaveData, SetType, ShowReferences,
    },
    palette::Palette,
    session::{Session, SessionEvent},
};

const PAGE: usize = 256;
/// The address, bytes and mnemonic columns together.
const COLUMNS_WIDTH: Pixels = px(470.);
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

dock_panel!(ListingPanel, "listing", |_this, _cx| "Listing");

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

    fn render_row(&self, index: usize, cx: &mut Context<Self>) -> AnyElement {
        let colors = Palette::get();
        let line = h_flex()
            .id(("row", index))
            .h(ROW_HEIGHT)
            .w_full()
            .px_2()
            .whitespace_nowrap()
            .when(self.cursor_row == Some(index), |line| {
                line.bg(colors.cursor_line)
            })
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
        let Some(row) = self.row(index) else {
            return line.into_any_element();
        };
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
                        .min_w(px(84.))
                        .flex_none()
                        .text_color(if row.code {
                            colors.mnemonic
                        } else {
                            colors.label
                        })
                        .child(mnemonic),
                )
                .children(self.render_operands(index, &row.operands, cx))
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
        row: usize,
        operands: &[Operand],
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let colors = Palette::get();
        let mut elements = Vec::with_capacity(operands.len() * 2);
        for (index, operand) in operands.iter().enumerate() {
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
                None => text.into_any_element(),
                Some(target) => text
                    .id(SharedString::from(format!("operand-{row}-{index}")))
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

/// How many characters a row has after the address, bytes and mnemonic columns.
fn characters(row: &ListingRow) -> usize {
    let length = |text: &Option<String>| text.as_ref().map_or(0, |text| text.len() + 4);
    let operands: usize = row
        .operands
        .iter()
        .map(|operand| operand.text.len() + 2)
        .sum();
    operands + length(&row.text) + length(&row.detail) + length(&row.comment)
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
            let rows = self
                .scroll
                .rows
                .rows()
                .map(|row| self.render_row(row, cx))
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
        div()
            .id("listing")
            .key_context("Listing")
            .track_focus(&self.focus)
            .size_full()
            .font_family(mono(cx))
            .text_size(px(13.))
            .on_action(cx.listener(|this, _: &CursorUp, _, cx| this.move_cursor(-1, cx)))
            .on_action(cx.listener(|this, _: &CursorDown, _, cx| this.move_cursor(1, cx)))
            .on_action(cx.listener(move |this, _: &PageUp, _, cx| this.move_cursor(-page, cx)))
            .on_action(cx.listener(move |this, _: &PageDown, _, cx| this.move_cursor(page, cx)))
            .child(content)
            .context_menu(|menu, _, _| {
                menu.menu("Rename or add label", Box::new(Rename))
                    .menu("Edit comment", Box::new(EditComment))
                    .menu("Set type or signature", Box::new(SetType))
                    .separator()
                    .menu("Patch instruction", Box::new(PatchCode))
                    .menu("Patch bytes", Box::new(PatchBytes))
                    .menu("Save data to a file…", Box::new(SaveData))
                    .separator()
                    .menu("Show references", Box::new(ShowReferences))
                    .menu("Copy address", Box::new(CopyAddress))
            })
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
