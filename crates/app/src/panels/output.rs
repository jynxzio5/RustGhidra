use gpui::{
    AppContext, Context, Entity, FocusHandle, IntoElement, ParentElement, Render, Styled, Window,
    div, point, px,
};
use gpui_component::input::{Editor, EditorState};

use super::{dock_panel, empty};
use crate::{
    session::{Session, SessionEvent},
    settings::Style,
    views::View,
};

/// What scripts have printed, and what the window has said.
pub struct OutputPanel {
    session: Entity<Session>,
    focus: FocusHandle,
    text: Entity<EditorState>,
}

dock_panel!(OutputPanel, "output", |_this, cx| (
    View::Output,
    View::Output.title(Style::of(cx))
));

impl OutputPanel {
    pub fn new(session: Entity<Session>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let text = cx.new(|cx| {
            EditorState::new(window, cx)
                .line_number(false)
                .scroll_beyond_last_line(Some(0))
        });
        cx.subscribe_in(&session, window, |this, session, event, window, cx| {
            if matches!(event, SessionEvent::ScriptOutput) {
                let output = session.read(cx).output.trim_end().to_string();
                this.text.update(cx, |text, cx| {
                    text.set_value(output, window, cx);
                    // The editor stops at its last line.
                    text.set_scroll_offset(point(px(0.), px(-1e9)), cx);
                });
                cx.notify();
            }
        })
        .detach();
        Self {
            session,
            focus: cx.focus_handle(),
            text,
        }
    }
}

impl Render for OutputPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.session.read(cx).output.is_empty() {
            return empty("Messages and the output of scripts come here", cx);
        }
        div()
            .size_full()
            .child(Editor::new(&self.text).readonly(true).h_full())
    }
}
