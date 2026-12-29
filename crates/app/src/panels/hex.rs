use std::collections::{HashMap, HashSet};

use engine::{Bytes, MemoryBlock};
use gpui::{
    AnyElement, Context, Entity, FocusHandle, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, ParentElement, Render, SharedString, Styled, TaskExt, Window, div,
    prelude::FluentBuilder, px,
};
use gpui_component::h_flex;
use serde_json::json;

use super::{ROW_HEIGHT, RowScroll, RowView, dock_panel, empty, listing::mono, row_view};
use crate::{
    palette::Palette,
    session::{Session, SessionEvent},
};

const BYTES_PER_ROW: u64 = 16;
const ROWS_PER_PAGE: u64 = 256;
const PAGE_BYTES: u64 = BYTES_PER_ROW * ROWS_PER_PAGE;
const MOST_PAGES: usize = 64;

/// An address split into its space prefix, offset and printed width, so rows can be computed here.
#[derive(Clone, Debug, PartialEq)]
struct Address {
    space: String,
    offset: u64,
    digits: usize,
}

impl Address {
    fn parse(text: &str) -> Option<Self> {
        let split = text.rfind(':').map_or(0, |colon| colon + 1);
        let (space, digits) = text.split_at(split);
        Some(Self {
            space: space.into(),
            offset: u64::from_str_radix(digits, 16).ok()?,
            digits: digits.len(),
        })
    }

    fn plus(&self, bytes: u64) -> String {
        format!(
            "{}{:0width$x}",
            self.space,
            self.offset + bytes,
            width = self.digits
        )
    }
}

pub struct HexPanel {
    session: Entity<Session>,
    focus: FocusHandle,
    scroll: RowScroll,
    block: Option<(MemoryBlock, Address)>,
    pages: HashMap<u64, Option<Vec<u8>>>,
    wanted: HashSet<u64>,
    /// Goes up whenever `pages` is thrown away, so late answers can be ignored.
    generation: usize,
}

dock_panel!(HexPanel, "bytes", |this, _cx| match &this.block {
    Some((block, _)) => format!("Bytes: {}", block.name),
    None => "Bytes".to_string(),
});

impl RowView for HexPanel {
    fn scroll(&mut self) -> &mut RowScroll {
        &mut self.scroll
    }
}

impl HexPanel {
    pub fn new(session: Entity<Session>, cx: &mut Context<Self>) -> Self {
        cx.subscribe(&session, |this, _, event, cx| match event {
            SessionEvent::Navigated => this.follow_cursor(cx),
            SessionEvent::ProgramOpened
            | SessionEvent::ProgramClosed
            | SessionEvent::ProgramChanged => {
                this.set_block(None);
                this.follow_cursor(cx);
                cx.notify();
            }
            SessionEvent::ProjectChanged | SessionEvent::Notice(..) => {}
        })
        .detach();
        Self {
            session,
            focus: cx.focus_handle(),
            scroll: RowScroll::default(),
            block: None,
            pages: HashMap::new(),
            wanted: HashSet::new(),
            generation: 0,
        }
    }

    fn set_block(&mut self, block: Option<(MemoryBlock, Address)>) {
        let rows = block
            .as_ref()
            .map_or(0, |(block, _)| block.size.div_ceil(BYTES_PER_ROW));
        self.block = block;
        self.pages.clear();
        self.wanted.clear();
        self.generation += 1;
        self.scroll.rows.set_total(rows as usize);
    }

    fn cursor_offset(&self, cx: &gpui::App) -> Option<u64> {
        let (block, start) = self.block.as_ref()?;
        offset_in(
            block,
            start,
            &Address::parse(self.session.read(cx).cursor()?)?,
        )
    }

    fn follow_cursor(&mut self, cx: &mut Context<Self>) {
        if self.cursor_offset(cx).is_none() {
            let session = self.session.read(cx);
            let found = session
                .program
                .as_ref()
                .zip(session.cursor())
                .and_then(|(program, at)| {
                    let at = Address::parse(at)?;
                    program.blocks.iter().find_map(|block| {
                        let start = Address::parse(&block.start)?;
                        offset_in(block, &start, &at)?;
                        Some((block.clone(), start))
                    })
                });
            // An address outside memory leaves the current block on screen.
            if found.is_none() {
                return;
            }
            self.set_block(found);
        }
        if let Some(offset) = self.cursor_offset(cx) {
            self.scroll.rows.reveal((offset / BYTES_PER_ROW) as usize);
        }
        cx.notify();
    }

    fn load_visible(&mut self, cx: &mut Context<Self>) {
        let Some((block, start)) = &self.block else {
            return;
        };
        if !block.initialized {
            return;
        }
        let rows = self.scroll.rows.rows();
        if rows.is_empty() {
            return;
        }
        let generation = self.generation;
        for page in rows.start as u64 / ROWS_PER_PAGE..=(rows.end as u64 - 1) / ROWS_PER_PAGE {
            if self.pages.contains_key(&page) || !self.wanted.insert(page) {
                continue;
            }
            let params = json!({ "address": start.plus(page * PAGE_BYTES), "length": PAGE_BYTES });
            let answer = self.session.read(cx).request::<Bytes>("bytes", params);
            cx.spawn(async move |this, cx| {
                let bytes = answer.await.ok().and_then(|answer| decode(&answer.bytes?));
                this.update(cx, |this, cx| {
                    if this.generation == generation {
                        if this.pages.len() >= MOST_PAGES {
                            this.pages.retain(|other, _| other.abs_diff(page) <= 8);
                        }
                        this.wanted.remove(&page);
                        this.pages.insert(page, bytes);
                        cx.notify();
                    }
                })
            })
            .detach_and_log_err(cx);
        }
    }

    fn byte(&self, offset: u64) -> Option<u8> {
        let page = self.pages.get(&(offset / PAGE_BYTES))?.as_ref()?;
        page.get((offset % PAGE_BYTES) as usize).copied()
    }

    fn render_row(
        &self,
        row: usize,
        block: &MemoryBlock,
        start: &Address,
        cursor: Option<u64>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let colors = Palette::get();
        let first = row as u64 * BYTES_PER_ROW;
        let offsets = first..(first + BYTES_PER_ROW).min(block.size);
        let mut text = String::new();
        let cells: Vec<_> = offsets
            .map(|offset| {
                let byte = self.byte(offset);
                text.push(match byte {
                    Some(byte @ 0x20..=0x7e) => byte.into(),
                    Some(_) => '.',
                    None => ' ',
                });
                let address = start.plus(offset);
                div()
                    .id(("byte", offset as usize))
                    .w(px(24.))
                    .flex_none()
                    .text_color(if byte == Some(0) {
                        colors.bytes
                    } else {
                        colors.operand
                    })
                    .when(cursor == Some(offset), |cell| {
                        cell.bg(colors.same_name).text_color(colors.function)
                    })
                    .child(byte.map_or("??".into(), |byte| format!("{byte:02x}")))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                            window.focus(&this.focus, cx);
                            let address = address.clone();
                            this.session
                                .update(cx, |session, cx| session.navigate(address, cx));
                        }),
                    )
            })
            .collect();
        h_flex()
            .h(ROW_HEIGHT)
            .px_2()
            .whitespace_nowrap()
            .child(
                div()
                    .w(px(150.))
                    .flex_none()
                    .text_color(colors.address)
                    .child(start.plus(first)),
            )
            .child(
                h_flex()
                    .w(px(24. * BYTES_PER_ROW as f32 + 12.))
                    .flex_none()
                    .children(cells),
            )
            .child(
                div()
                    .text_color(colors.comment)
                    .child(SharedString::from(text)),
            )
            .into_any_element()
    }
}

fn offset_in(block: &MemoryBlock, start: &Address, at: &Address) -> Option<u64> {
    let offset = at.offset.checked_sub(start.offset)?;
    (at.space == start.space && offset < block.size).then_some(offset)
}

fn decode(hex: &str) -> Option<Vec<u8>> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

impl Render for HexPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.load_visible(cx);
        let content = match self.block.clone() {
            None => empty("Open a program to see its bytes", cx),
            Some((block, start)) => {
                let cursor = self.cursor_offset(cx);
                let rows = self
                    .scroll
                    .rows
                    .rows()
                    .map(|row| self.render_row(row, &block, &start, cursor, cx))
                    .collect();
                row_view(self, rows, px(700.), cx)
            }
        };
        div()
            .track_focus(&self.focus)
            .size_full()
            .font_family(mono(cx))
            .text_size(px(13.))
            .child(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_keep_their_space_and_width() {
        let plain = Address::parse("00401000").unwrap();
        assert_eq!(plain.plus(0x20), "00401020");
        let overlay = Address::parse("ov::0ff0").unwrap();
        assert_eq!(overlay.plus(0x10), "ov::1000");
        assert_eq!(Address::parse("not an address"), None);
    }

    #[test]
    fn decodes_hex() {
        assert_eq!(decode("00ff10").unwrap(), [0, 255, 16]);
        assert_eq!(decode("0g"), None);
    }
}
