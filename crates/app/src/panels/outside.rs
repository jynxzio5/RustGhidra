//! Where a program is while it is in code that the listing does not have, such as a DLL.

use gpui::{App, IntoElement, ParentElement, Styled, div, prelude::FluentBuilder, px};
use gpui_component::{ActiveTheme, StyledExt};

use super::listing::mono;
use crate::{palette::Palette, session::Session};

/// The next instructions, if the program that is being debugged is outside of the listing.
pub fn outside(session: &Session, cx: &App) -> Option<impl IntoElement + use<>> {
    let debugging = session.debugging.read(cx);
    let stop = debugging.stop()?;
    if stop.outside.is_empty() || debugging.instruction().is_some() {
        return None;
    }
    let colors = Palette::get();
    let place = stop
        .calls
        .first()
        .map(|place| debugging.place(place))
        .filter(|place| !place.is_empty());
    let digits = debugging.bits as usize / 4;
    let title = format!(
        "The program is at {}, which is not in this listing",
        place.unwrap_or_else(|| format!("{:X}", stop.instruction).into())
    );
    let lines = stop
        .outside
        .iter()
        .take(10)
        .enumerate()
        .map(|(index, line)| {
            div()
                .px_2()
                .flex()
                .gap_4()
                .whitespace_nowrap()
                .when(index == 0, |row| row.bg(colors.instruction_line))
                .child(
                    div()
                        .text_color(colors.address)
                        .child(format!("{:0digits$X}", line.address)),
                )
                .child(div().text_color(colors.operand).child(line.text.clone()))
        });
    Some(
        div()
            .v_flex()
            .flex_none()
            .py_1()
            .border_b_1()
            .border_color(cx.theme().border)
            .font_family(mono(cx))
            .text_size(px(13.))
            .child(div().px_2().text_color(colors.comment).child(title))
            .children(lines),
    )
}
