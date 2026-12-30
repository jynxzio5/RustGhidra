use std::collections::{HashMap, HashSet};

use engine::{Bytes, MemoryBlock};
use gpui::{
    AnyElement, Context, Entity, FocusHandle, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, ParentElement, Render, SharedString, Styled, TaskExt, Window, div,
    prelude::FluentBuilder, px,
};
use gpui_component::{StyledExt, h_flex};
use serde_json::json;

use super::{
    ROW_HEIGHT, RowScroll, RowView, code::code_title, dock_panel, empty, footer, listing::mono,
    row_view,
};
use crate::{
    address::Address,
    debugging::DebugEvent,
    palette::Palette,
    session::{Session, SessionEvent},
    settings::Style,
    views::View,
};

const BYTES_PER_ROW: u64 = 16;
const ROWS_PER_PAGE: u64 = 256;
const PAGE_BYTES: u64 = BYTES_PER_ROW * ROWS_PER_PAGE;
const MOST_PAGES: usize = 64;

pub struct HexPanel {
    session: Entity<Session>,
    focus: FocusHandle,
    scroll: RowScroll,
    block: Option<(MemoryBlock, Address)>,
    /// Whether it shows memory of a program that is being debugged instead of the listing's.
    memory: bool,
    memory_cursor: u64,
    pages: HashMap<u64, Option<Vec<Option<u8>>>>,
    wanted: HashSet<u64>,
    /// Goes up whenever `pages` is thrown away, so late answers can be ignored.
    generation: usize,
}

dock_panel!(HexPanel, "bytes", |this, cx| {
    let title = View::Bytes.title(Style::of(cx));
    let title = match &this.block {
        Some((block, _)) if Style::of(cx) == Style::Standard => {
            format!("{title}: {}", block.name)
        }
        _ => title.to_string(),
    };
    (View::Bytes, title)
});

impl RowView for HexPanel {
    fn scroll(&mut self) -> &mut RowScroll {
        &mut self.scroll
    }
}

impl HexPanel {
    pub fn new(session: Entity<Session>, cx: &mut Context<Self>) -> Self {
        cx.subscribe(&session, |this, _, event, cx| match event {
            SessionEvent::Navigated => {
                this.memory = false;
                this.follow_cursor(cx);
            }
            SessionEvent::ProgramOpened
            | SessionEvent::ProgramClosed
            | SessionEvent::ProgramChanged => {
                this.memory = false;
                this.set_block(None);
                this.follow_cursor(cx);
                cx.notify();
            }
            _ => {}
        })
        .detach();
        let debugging = session.read(cx).debugging.clone();
        cx.subscribe(&debugging, |this, _, event, cx| match event {
            DebugEvent::Began => {}
            DebugEvent::Stopped => {
                this.forget_bytes();
                cx.notify();
            }
            DebugEvent::Ended => {
                this.memory = false;
                this.set_block(None);
                this.follow_cursor(cx);
                cx.notify();
            }
        })
        .detach();
        Self {
            session,
            focus: cx.focus_handle(),
            scroll: RowScroll::default(),
            block: None,
            memory: false,
            memory_cursor: 0,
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
        self.forget_bytes();
        self.scroll.rows.set_total(rows as usize);
    }

    fn forget_bytes(&mut self) {
        self.pages.clear();
        self.wanted.clear();
        self.generation += 1;
    }

    /// Shows memory of the program that is being debugged, which the listing does not have.
    pub fn show_memory(&mut self, address: u64, cx: &mut Context<Self>) {
        const AROUND: u64 = 0x10_0000;
        let start = address.saturating_sub(AROUND) & !0xfff;
        let digits = self.session.read(cx).debugging.read(cx).bits as usize / 4;
        let start_text = format!("{start:0digits$x}");
        let block = MemoryBlock {
            name: "memory".into(),
            start: start_text.clone(),
            end: format!("{:0digits$x}", start.saturating_add(2 * AROUND - 1)),
            size: 2 * AROUND,
            read: true,
            write: true,
            execute: false,
            initialized: true,
        };
        self.memory = true;
        self.memory_cursor = address - start;
        self.set_block(Address::parse(&start_text).map(|start| (block, start)));
        let row = (self.memory_cursor / BYTES_PER_ROW) as usize;
        self.scroll.rows.reveal(row);
        cx.notify();
    }

    fn cursor_offset(&self, cx: &gpui::App) -> Option<u64> {
        let (block, start) = self.block.as_ref()?;
        if self.memory {
            return Some(self.memory_cursor);
        }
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
            let from = start.plus(page * PAGE_BYTES);
            let session = self.session.read(cx);
            // While a program stands still, its memory says more than the file.
            let debugging = session.debugging.read(cx);
            let place = if self.memory {
                Some(start.offset + page * PAGE_BYTES)
            } else {
                debugging.in_memory(&from)
            };
            let live = place.and_then(|place| debugging.read(place, PAGE_BYTES as usize));
            let params = json!({ "address": from, "length": PAGE_BYTES });
            let stored = session.request::<Bytes>("bytes", params);
            cx.spawn(async move |this, cx| {
                let bytes = match live {
                    Some(live) => live.await.ok(),
                    None => stored.await.ok().and_then(|answer| decode(&answer.bytes?)),
                };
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
        page.get((offset % PAGE_BYTES) as usize).copied().flatten()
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
        let look = self.session.read(cx).look(cx);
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
                    .child(match (byte, look.style) {
                        (None, _) => "??".to_string(),
                        (Some(byte), Style::Standard) => format!("{byte:02x}"),
                        (Some(byte), Style::Ida) => format!("{byte:02X}"),
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                            window.focus(&this.focus, cx);
                            if this.memory {
                                this.memory_cursor = offset;
                                cx.notify();
                                return;
                            }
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
                    .child(look.address(&start.plus(first))),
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

/// `None` in the result stands for a byte that is not there.
fn decode(hex: &str) -> Option<Vec<Option<u8>>> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| Some(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()))
        .collect::<Option<Vec<_>>>()
        .filter(|bytes| bytes.iter().all(Option::is_some))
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
        let style = Style::of(cx);
        let position = self.block.as_ref().zip(self.cursor_offset(cx));
        let position = position.filter(|_| style == Style::Ida || self.memory);
        let position = position.map(|((block, start), offset)| {
            let address = self.session.read(cx).look(cx).address(&start.plus(offset));
            if self.memory {
                format!("{address}: memory of the program")
            } else {
                let code = code_title(self.session.read(cx), cx);
                format!("{address}: {} (Synchronized with {code})", block.name)
            }
        });
        div()
            .key_context("Hex")
            .track_focus(&self.focus)
            .size_full()
            .v_flex()
            .font_family(mono(cx))
            .text_size(px(13.))
            .child(div().flex_1().min_h_0().child(content))
            .children(position.map(|text| footer(text, cx)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_hex() {
        assert_eq!(decode("00ff10").unwrap(), [0, 255, 16].map(Some));
        assert_eq!(decode("0g"), None);
    }
}
