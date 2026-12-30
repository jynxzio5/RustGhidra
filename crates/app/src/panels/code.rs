//! Assembly the way IDA has it: one view, which is a graph inside functions and text elsewhere.

use engine::{FunctionPlace, Surroundings};
use gpui::{
    App, Context, Entity, FocusHandle, Focusable, IntoElement, ParentElement, Render, Styled, Task,
    Window, div,
};
use gpui_component::StyledExt;
use serde_json::json;

use super::{GraphPanel, ListingPanel, dock_panel, footer, outside::outside};
use crate::{
    session::{Session, SessionEvent},
    settings::Style,
    views::View,
};

pub struct CodePanel {
    session: Entity<Session>,
    listing: Entity<ListingPanel>,
    graph: Entity<GraphPanel>,
    /// Whether functions are shown as a graph.
    as_graph: bool,
    in_function: bool,
    place: Surroundings,
    load: Option<Task<()>>,
}

dock_panel!(
    CodePanel,
    "code",
    |this, cx| { (View::Code, code_title(this.session.read(cx), cx)) },
    |this, cx| this.shown_focus(cx)
);

/// What IDA calls the view of the code: another name while a program is being debugged.
pub fn code_title(session: &Session, cx: &App) -> &'static str {
    let debugging = session.debugging.read(cx);
    match (debugging.is_on(), debugging.bits) {
        (true, 32) => "IDA View-EIP",
        (true, _) => "IDA View-RIP",
        _ => View::Code.title(Style::Ida),
    }
}

impl CodePanel {
    pub fn new(
        session: Entity<Session>,
        listing: Entity<ListingPanel>,
        graph: Entity<GraphPanel>,
        cx: &mut Context<Self>,
    ) -> Self {
        cx.subscribe(&session, |this, _, event, cx| match event {
            SessionEvent::Navigated | SessionEvent::ProgramChanged => this.find_place(cx),
            SessionEvent::ProgramOpened | SessionEvent::ProgramClosed => {
                this.in_function = false;
                this.place = Surroundings::default();
                cx.notify();
            }
            _ => {}
        })
        .detach();
        let debugging = session.read(cx).debugging.clone();
        cx.observe(&debugging, |_, _, cx| cx.notify()).detach();
        // The footer says how large the graph is drawn.
        cx.observe(&graph, |_, _, cx| cx.notify()).detach();
        Self {
            session,
            listing,
            graph,
            as_graph: true,
            in_function: false,
            place: Surroundings::default(),
            load: None,
        }
    }

    pub fn shows_graph(&self) -> bool {
        self.as_graph && self.in_function
    }

    /// Returns whether functions are a graph from now on.
    pub fn set_graph(&mut self, as_graph: bool, cx: &mut Context<Self>) {
        self.as_graph = as_graph;
        cx.notify();
    }

    fn shown_focus(&self, cx: &gpui::App) -> FocusHandle {
        if self.shows_graph() {
            self.graph.focus_handle(cx)
        } else {
            self.listing.focus_handle(cx)
        }
    }

    fn find_place(&mut self, cx: &mut Context<Self>) {
        let session = self.session.read(cx);
        let Some(address) = session.cursor() else {
            return;
        };
        let params = json!({ "address": address });
        let function = session.request::<Option<FunctionPlace>>("function.at", params.clone());
        let place = session.request::<Surroundings>("place", params);
        self.load = Some(cx.spawn(async move |this, cx| {
            let (function, place) = futures::join!(function, place);
            this.update(cx, |this, cx| {
                this.in_function = function.ok().flatten().is_some();
                this.place = place.unwrap_or_default();
                cx.notify();
            })
            .ok();
        }));
    }
}

impl Render for CodePanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Changing between text and graph must not lose the keyboard.
        let (listing, graph) = (self.listing.focus_handle(cx), self.graph.focus_handle(cx));
        let (shown, hidden) = if self.shows_graph() {
            (graph, listing)
        } else {
            (listing, graph)
        };
        if hidden.contains_focused(window, cx) {
            window.focus(&shown, cx);
        }

        let session = self.session.read(cx);
        let text = session.cursor().map(|address| {
            let offset = self.place.file_offset;
            let offset = offset.map_or("UNKNOWN ".into(), |offset| format!("{offset:08X} "));
            let name = Some(self.place.name.as_str()).filter(|name| !name.is_empty());
            let zoom = self.shows_graph().then(|| {
                let (zoom, (x, y)) = self.graph.read(cx).view_state();
                format!("{:.2}% ({x:.0},{y:.0}) ", zoom * 100.)
            });
            format!(
                "{}{offset}{}: {} (Synchronized with {})",
                zoom.unwrap_or_default(),
                session.look(cx).address(address),
                name.unwrap_or(&self.place.segment),
                View::Bytes.title(Style::of(cx)),
            )
        });
        let content = if self.shows_graph() {
            self.graph.clone().into_any_element()
        } else {
            self.listing.clone().into_any_element()
        };
        div()
            .size_full()
            .v_flex()
            .children(outside(session, cx))
            .child(div().flex_1().min_h_0().child(content))
            .children(text.map(|text| footer(text, cx)))
    }
}
