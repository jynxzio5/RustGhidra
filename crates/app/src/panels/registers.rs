//! The registers and flags of the thread that is shown, and what is on its stack.

use gpui::{
    AnyElement, ClickEvent, Context, Entity, FocusHandle, InteractiveElement, IntoElement,
    ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Window, div,
    prelude::FluentBuilder, px,
};
use gpui_component::{ActiveTheme, Icon, Sizable, StyledExt, h_flex};

use super::{ROW_HEIGHT, dock_panel, empty, listing::mono};
use crate::{
    actions::{ChangeRegister, GoToMemory},
    palette::Palette,
    session::Session,
    settings::Style,
    views::View,
};

const WAITS: &str = "The program runs. Pause it to look inside";
const OFF: &str = "Press F9 to start the program";

/// Where a program can have something in memory.
const PLACES: std::ops::Range<u64> = 0x1_0000..0x7fff_ffff_0000;

/// A value, with an arrow that leads to the place if it can be an address.
fn value(id: SharedString, value: u64, digits: usize, meaning: SharedString) -> impl IntoElement {
    let colors = Palette::get();
    h_flex()
        .gap_1()
        .child(
            div()
                .text_color(colors.operand)
                .child(format!("{value:0digits$X}")),
        )
        .when(!meaning.is_empty() || PLACES.contains(&value), |row| {
            let arrow = Icon::default().path("icons/corner-down-right.svg");
            row.child(
                h_flex()
                    .id(id)
                    .gap_1()
                    .cursor_pointer()
                    .text_color(colors.link)
                    .hover(|style| style.underline())
                    .on_click(move |_, window, cx| {
                        cx.stop_propagation();
                        window.dispatch_action(Box::new(GoToMemory(value)), cx);
                    })
                    .child(arrow.xsmall())
                    .child(meaning),
            )
        })
}

pub struct RegistersPanel {
    session: Entity<Session>,
    focus: FocusHandle,
}

dock_panel!(RegistersPanel, "registers", |_this, cx| (
    View::Registers,
    View::Registers.title(Style::of(cx))
));

impl RegistersPanel {
    pub fn new(session: Entity<Session>, cx: &mut Context<Self>) -> Self {
        let debugging = session.read(cx).debugging.clone();
        cx.observe(&debugging, |_, _, cx| cx.notify()).detach();
        Self {
            session,
            focus: cx.focus_handle(),
        }
    }
}

impl Render for RegistersPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let debugging = self.session.read(cx).debugging.read(cx);
        let Some(stop) = debugging.stop() else {
            return empty(if debugging.is_on() { WAITS } else { OFF }, cx).into_any_element();
        };
        let colors = Palette::get();
        let digits = debugging.bits as usize / 4;
        let registers = stop.registers.iter().map(|register| {
            let name = register.name;
            let changed = debugging.has_changed(name);
            h_flex()
                .id(name)
                .h(ROW_HEIGHT)
                .px_2()
                .gap_3()
                .whitespace_nowrap()
                .hover(|style| style.bg(cx.theme().table_hover))
                .on_click(move |event: &ClickEvent, window, cx| {
                    if event.click_count() == 2 {
                        window.dispatch_action(Box::new(ChangeRegister(name)), cx);
                    }
                })
                .child(
                    div()
                        .w(px(36.))
                        .flex_none()
                        .text_color(if changed {
                            colors.changed
                        } else {
                            colors.label
                        })
                        .child(name),
                )
                .child(value(
                    format!("value-{name}").into(),
                    register.value,
                    digits,
                    debugging.meaning(register.meaning.as_ref()),
                ))
        });
        let flags = stop.flags.iter().map(|(name, on)| {
            h_flex()
                .h(ROW_HEIGHT)
                .gap_2()
                .child(div().text_color(colors.label).child(*name))
                .child(
                    div()
                        .text_color(if *on { colors.changed } else { colors.operand })
                        .child(if *on { "1" } else { "0" }),
                )
        });
        div()
            .id("registers")
            .track_focus(&self.focus)
            .size_full()
            .overflow_y_scroll()
            .font_family(mono(cx))
            .text_size(px(13.))
            .child(
                h_flex()
                    .items_start()
                    .child(
                        div()
                            .v_flex()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .children(registers),
                    )
                    .child(
                        div()
                            .v_flex()
                            .flex_none()
                            .px_3()
                            .border_l_1()
                            .border_color(cx.theme().border)
                            .children(flags),
                    ),
            )
            .into_any_element()
    }
}

pub struct StackPanel {
    session: Entity<Session>,
    focus: FocusHandle,
}

dock_panel!(StackPanel, "stack", |_this, cx| (
    View::Stack,
    View::Stack.title(Style::of(cx))
));

impl StackPanel {
    pub fn new(session: Entity<Session>, cx: &mut Context<Self>) -> Self {
        let debugging = session.read(cx).debugging.clone();
        cx.observe(&debugging, |_, _, cx| cx.notify()).detach();
        Self {
            session,
            focus: cx.focus_handle(),
        }
    }
}

impl Render for StackPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let debugging = self.session.read(cx).debugging.read(cx);
        let Some(stop) = debugging.stop() else {
            return empty(if debugging.is_on() { WAITS } else { OFF }, cx).into_any_element();
        };
        let colors = Palette::get();
        let digits = debugging.bits as usize / 4;
        let words: Vec<AnyElement> = stop
            .stack
            .iter()
            .enumerate()
            .map(|(index, word)| {
                h_flex()
                    .h(ROW_HEIGHT)
                    .px_2()
                    .gap_3()
                    .whitespace_nowrap()
                    // The top of the stack.
                    .when(index == 0, |row| row.bg(colors.instruction_line))
                    .child(
                        div()
                            .text_color(colors.address)
                            .child(format!("{:0digits$X}", word.address)),
                    )
                    .child(value(
                        format!("word-{index}").into(),
                        word.value,
                        digits,
                        debugging.meaning(word.meaning.as_ref()),
                    ))
                    .into_any_element()
            })
            .collect();
        div()
            .id("stack")
            .track_focus(&self.focus)
            .size_full()
            .overflow_y_scroll()
            .font_family(mono(cx))
            .text_size(px(13.))
            .children(words)
            .into_any_element()
    }
}
