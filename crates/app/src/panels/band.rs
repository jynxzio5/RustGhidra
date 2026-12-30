//! A strip with the whole program in it, from the first address to the last.

use engine::{OverviewPart, PartKind};
use gpui::{
    Bounds, Context, Entity, InteractiveElement, IntoElement, MouseButton, MouseDownEvent,
    MouseMoveEvent, ParentElement, Pixels, Render, Styled, Task, Window, canvas, div, fill, point,
    px, rgb, size,
};
use gpui_component::{ActiveTheme, StyledExt, h_flex};
use serde_json::json;

use crate::{
    actions::ShowCode,
    address::Address,
    palette::Palette,
    session::{Session, SessionEvent},
    settings::{Settings, Style},
};

/// How many parts to ask for. More than most screens can show side by side makes no difference.
const PARTS: usize = 1200;

pub struct Band {
    session: Entity<Session>,
    parts: Vec<OverviewPart>,
    bounds: Bounds<Pixels>,
    load: Option<Task<()>>,
}

impl Band {
    pub fn new(session: Entity<Session>, cx: &mut Context<Self>) -> Self {
        cx.subscribe(&session, |this, _, event, cx| match event {
            SessionEvent::ProgramOpened | SessionEvent::ProgramChanged => this.reload(cx),
            SessionEvent::ProgramClosed => {
                this.load = None;
                this.parts.clear();
                cx.notify();
            }
            SessionEvent::Navigated => cx.notify(),
            _ => {}
        })
        .detach();
        cx.observe_global::<Settings>(Self::reload).detach();
        Self {
            session,
            parts: Vec::new(),
            bounds: Bounds::default(),
            load: None,
        }
    }

    fn reload(&mut self, cx: &mut Context<Self>) {
        let session = self.session.read(cx);
        // Only one style shows it.
        if Style::of(cx) != Style::Ida || session.program.is_none() {
            return;
        }
        let parts = session.request::<Vec<OverviewPart>>("overview", json!({ "count": PARTS }));
        self.load = Some(cx.spawn(async move |this, cx| {
            // Without it there is nothing to see here, and everything else still works.
            let parts = parts.await.unwrap_or_default();
            this.update(cx, |this, cx| {
                this.parts = parts;
                cx.notify();
            })
            .ok();
        }));
    }

    /// Goes to what is under the pointer.
    fn go(&mut self, at: Pixels, window: &mut Window, cx: &mut Context<Self>) {
        let fraction = f64::from((at - self.bounds.left()) / self.bounds.size.width.max(px(1.)));
        let after = self.parts.partition_point(|part| part.start <= fraction);
        if let Some(part) = self.parts.get(after.saturating_sub(1)) {
            let address = part.address.clone();
            self.session
                .update(cx, |session, cx| session.navigate(address, cx));
            window.dispatch_action(Box::new(ShowCode), cx);
        }
    }
}

/// How far into the program an address is, from 0 to 1.
fn place_of(parts: &[OverviewPart], address: &str) -> Option<f64> {
    let address = Address::parse(address)?;
    let part = parts.iter().rev().find(|part| {
        Address::parse(&part.address)
            .is_some_and(|start| start.space == address.space && start.offset <= address.offset)
    });
    Some(part?.start)
}

/// Neighbours of the same kind as one piece: where it starts and ends, and what it is.
fn pieces(parts: &[OverviewPart]) -> Vec<(f64, f64, PartKind)> {
    let mut pieces: Vec<(f64, f64, PartKind)> = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let end = parts.get(index + 1).map_or(1., |next| next.start);
        match pieces.last_mut() {
            Some((_, last, kind)) if *kind == part.kind => *last = end,
            _ => pieces.push((part.start, end, part.kind)),
        }
    }
    pieces
}

const LEGEND: [(PartKind, &str); 6] = [
    (PartKind::Library, "Library function"),
    (PartKind::Function, "Regular function"),
    (PartKind::Code, "Instruction"),
    (PartKind::Data, "Data"),
    (PartKind::Unknown, "Unexplored"),
    (PartKind::External, "External symbol"),
];

/// Where the cursor is.
const MARK: u32 = 0xffe14d;

impl Render for Band {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let pieces = pieces(&self.parts);
        let cursor = self.session.read(cx).cursor();
        let cursor = cursor.and_then(|address| place_of(&self.parts, address));
        let band = cx.entity();
        let strip = canvas(
            move |bounds, _, cx| band.update(cx, |band, _| band.bounds = bounds),
            move |bounds, (), window, _| {
                let x = |fraction: f64| bounds.left() + bounds.size.width * fraction as f32;
                for (start, end, kind) in pieces {
                    let width = (x(end) - x(start)).max(px(1.));
                    let area = Bounds::new(
                        point(x(start), bounds.top()),
                        size(width, bounds.size.height),
                    );
                    window.paint_quad(fill(area, Palette::part(kind)));
                }
                if let Some(cursor) = cursor {
                    // An arrow from above.
                    for row in 0..6 {
                        let half = px(5. - row as f32);
                        let area = Bounds::new(
                            point(x(cursor) - half, bounds.top() + px(row as f32)),
                            size(half * 2. + px(1.), px(1.)),
                        );
                        window.paint_quad(fill(area, rgb(MARK)));
                    }
                    let line = Bounds::new(
                        point(x(cursor), bounds.top()),
                        size(px(1.), bounds.size.height),
                    );
                    window.paint_quad(fill(line, rgb(MARK)));
                }
            },
        )
        .size_full();
        let legend = LEGEND.map(|(kind, name)| {
            h_flex()
                .gap_2()
                .text_xs()
                .child(div().w(px(18.)).h(px(12.)).bg(Palette::part(kind)))
                .child(name)
        });
        div()
            .v_flex()
            .px_2()
            .py_1()
            .gap_1()
            .bg(cx.theme().title_bar)
            .border_b_1()
            .border_color(cx.theme().border)
            .child(
                div()
                    .w_full()
                    .h(px(18.))
                    .bg(cx.theme().muted)
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, event: &MouseDownEvent, window, cx| {
                            this.go(event.position.x, window, cx);
                        }),
                    )
                    .on_mouse_move(cx.listener(|this, event: &MouseMoveEvent, window, cx| {
                        if event.pressed_button == Some(MouseButton::Left) {
                            this.go(event.position.x, window, cx);
                        }
                    }))
                    .child(strip),
            )
            .child(h_flex().gap_4().children(legend))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts() -> Vec<OverviewPart> {
        let part = |address: &str, kind, start| OverviewPart {
            address: address.into(),
            kind,
            start,
        };
        vec![
            part("401000", PartKind::Function, 0.),
            part("402000", PartKind::Function, 0.25),
            part("403000", PartKind::Data, 0.5),
            part("ov::0000", PartKind::Data, 0.75),
        ]
    }

    #[test]
    fn neighbours_of_one_kind_are_one_piece() {
        assert_eq!(
            pieces(&parts()),
            [(0., 0.5, PartKind::Function), (0.5, 1., PartKind::Data)]
        );
    }

    #[test]
    fn knows_where_an_address_is() {
        let parts = parts();
        assert_eq!(place_of(&parts, "4025ff"), Some(0.25));
        assert_eq!(place_of(&parts, "ov::0010"), Some(0.75));
        assert_eq!(place_of(&parts, "400000"), None);
    }
}
