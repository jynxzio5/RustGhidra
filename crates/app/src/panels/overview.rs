//! The whole graph of a function, with a frame around the part that is on screen.

use gpui::{
    Bounds, Context, Entity, FocusHandle, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, MouseMoveEvent, ParentElement, Pixels, Point, Render, Styled, Window, canvas,
    div, fill, outline, point, px, size,
};
use gpui_component::ActiveTheme;

use super::{CodePanel, GraphPanel, dock_panel, empty};
use crate::{palette::Palette, settings::Style, views::View};

pub struct OverviewPanel {
    graph: Entity<GraphPanel>,
    code: Entity<CodePanel>,
    focus: FocusHandle,
    bounds: Bounds<Pixels>,
}

dock_panel!(OverviewPanel, "overview", |_this, cx| (
    View::Overview,
    View::Overview.title(Style::of(cx))
));

/// Fits something of one size into a room: how much smaller it gets, and where it starts.
fn fit((width, height): (f32, f32), room: (f32, f32)) -> (f32, (f32, f32)) {
    const EDGE: f32 = 6.;
    let (across, down) = ((room.0 - 2. * EDGE).max(1.), (room.1 - 2. * EDGE).max(1.));
    let scale = (across / width.max(1.)).min(down / height.max(1.)).min(0.5);
    let start = (
        (room.0 - width * scale) / 2.,
        (room.1 - height * scale) / 2.,
    );
    (scale, start)
}

impl OverviewPanel {
    pub fn new(graph: Entity<GraphPanel>, code: Entity<CodePanel>, cx: &mut Context<Self>) -> Self {
        cx.observe(&graph, |_, _, cx| cx.notify()).detach();
        cx.observe(&code, |_, _, cx| cx.notify()).detach();
        Self {
            graph,
            code,
            focus: cx.focus_handle(),
            bounds: Bounds::default(),
        }
    }

    /// Has the graph show the place under the pointer.
    fn go(&mut self, at: Point<Pixels>, cx: &mut Context<Self>) {
        let bounds = self.bounds;
        self.graph.update(cx, |graph, cx| {
            if let Some(drawing) = graph.drawing() {
                let room = (f32::from(bounds.size.width), f32::from(bounds.size.height));
                let (scale, start) = fit(drawing.layout.size, room);
                let inside = at - bounds.origin;
                graph.center_on(
                    (f32::from(inside.x) - start.0) / scale,
                    (f32::from(inside.y) - start.1) / scale,
                    cx,
                );
            }
        });
    }
}

impl Render for OverviewPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let graph = self.graph.read(cx);
        let (drawing, (across, down)) = (graph.drawing(), graph.view());
        // There is nothing to see from above while the code is shown as text.
        let Some(drawing) = drawing.filter(|_| self.code.read(cx).shows_graph()) else {
            return empty("", cx).into_any_element();
        };
        let entity = cx.entity();
        let theme = cx.theme();
        let (block, frame, seen) = (theme.muted_foreground, theme.primary, theme.background);
        let arrow = Palette::get().arrow;
        let map = canvas(
            move |bounds, _, cx| entity.update(cx, |this, _| this.bounds = bounds),
            move |bounds, (), window, _| {
                let room = (f32::from(bounds.size.width), f32::from(bounds.size.height));
                let (scale, start) = fit(drawing.layout.size, room);
                let place = |x: f32, y: f32| {
                    bounds.origin + point(px(start.0 + x * scale), px(start.1 + y * scale))
                };
                let area = |x: f32, y: f32, width: f32, height: f32| {
                    let least = |length: f32| px((length * scale).max(1.));
                    Bounds::new(place(x, y), size(least(width), least(height)))
                };
                let view = area(
                    across.start,
                    down.start,
                    across.end - across.start,
                    down.end - down.start,
                )
                .intersect(&bounds);
                window.paint_quad(fill(view, seen));
                for line in &drawing.layout.arrows {
                    for ends in line.corners.windows(2) {
                        let ((x1, y1), (x2, y2)) = (ends[0], ends[1]);
                        let line = area(x1.min(x2), y1.min(y2), (x2 - x1).abs(), (y2 - y1).abs());
                        window.paint_quad(fill(line, arrow));
                    }
                }
                for (&(x, y), &(width, height)) in drawing.layout.blocks.iter().zip(&drawing.sizes)
                {
                    let area = area(x, y, width, height);
                    window.paint_quad(outline(area, block, gpui::BorderStyle::Solid));
                }
                window.paint_quad(outline(view, frame, gpui::BorderStyle::Solid));
            },
        );
        div()
            .track_focus(&self.focus)
            .size_full()
            .overflow_hidden()
            .bg(cx.theme().muted)
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, event: &MouseDownEvent, _, cx| this.go(event.position, cx)),
            )
            .on_mouse_move(cx.listener(|this, event: &MouseMoveEvent, _, cx| {
                if event.pressed_button == Some(MouseButton::Left) {
                    this.go(event.position, cx);
                }
            }))
            .child(map.size_full())
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::fit;

    #[test]
    fn a_graph_fits_into_the_overview() {
        let (scale, start) = fit((1000., 4000.), (212., 212.));
        assert_eq!(scale, 0.05);
        assert_eq!(start, (81., 6.));
        // A small one is not blown up.
        assert_eq!(fit((100., 100.), (212., 212.)).0, 0.5);
    }
}
