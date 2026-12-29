use std::rc::Rc;

use engine::{CodeLine, CodeToken, Decompiled};
use gpui::{
    AnyElement, Context, Entity, FocusHandle, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, ParentElement, Render, ScrollStrategy, SharedString, Styled, Task,
    UniformListScrollHandle, Window, div, prelude::FluentBuilder, px, uniform_list,
};
use gpui_component::{ActiveTheme, StyledExt, h_flex, menu::ContextMenuExt};
use serde_json::json;

use super::{ROW_HEIGHT, dock_panel, empty, listing::mono};
use crate::{
    actions::{CopyAddress, Rename, SetType, ShowReferences},
    palette::Palette,
    session::{Session, SessionEvent},
};

/// What a rename or a new type in this panel would apply to.
#[derive(Clone, PartialEq)]
pub enum Target {
    Variable {
        function: String,
        name: String,
        data_type: String,
    },
    Symbol {
        address: String,
        name: String,
    },
}

pub struct DecompilerPanel {
    session: Entity<Session>,
    focus: FocusHandle,
    scroll: UniformListScrollHandle,
    code: Option<Rc<Decompiled>>,
    message: Option<SharedString>,
    working: bool,
    /// The clicked token's text; every token with the same text lights up.
    selected: Option<SharedString>,
    target: Option<Target>,
    load: Option<Task<()>>,
}

dock_panel!(
    DecompilerPanel,
    "decompiler",
    |this, _cx| match &this.code {
        Some(code) => format!("Decompiler: {}", code.name),
        None => "Decompiler".to_string(),
    }
);

impl DecompilerPanel {
    pub fn new(session: Entity<Session>, cx: &mut Context<Self>) -> Self {
        cx.subscribe(&session, |this, _, event, cx| match event {
            SessionEvent::Navigated => this.follow_cursor(false, cx),
            SessionEvent::ProgramChanged => this.follow_cursor(true, cx),
            SessionEvent::ProgramOpened | SessionEvent::ProgramClosed => {
                this.show_message(None, cx);
            }
            SessionEvent::ProjectChanged | SessionEvent::Notice(..) => {}
        })
        .detach();
        Self {
            session,
            focus: cx.focus_handle(),
            scroll: UniformListScrollHandle::new(),
            code: None,
            message: None,
            working: false,
            selected: None,
            target: None,
            load: None,
        }
    }

    pub fn target(&self) -> Option<&Target> {
        self.target.as_ref()
    }

    fn show_message(&mut self, message: Option<SharedString>, cx: &mut Context<Self>) {
        self.code = None;
        self.message = message;
        self.working = false;
        self.selected = None;
        self.target = None;
        cx.notify();
    }

    /// Shows the function under the cursor, decompiling only if it is a different one or `changed`.
    fn follow_cursor(&mut self, changed: bool, cx: &mut Context<Self>) {
        let session = self.session.read(cx);
        let Some(address) = session.cursor().cloned() else {
            return;
        };
        let params = json!({ "address": address });
        let entry = session.request::<Option<String>>("function.at", params.clone());
        // Replacing the task drops the wait for a function nobody is looking at any more.
        self.load = Some(cx.spawn(async move |this, cx| {
            let entry = entry.await.ok().flatten();
            let answer = this.update(cx, |this, cx| {
                let Some(entry) = entry else {
                    this.show_message(Some("The cursor is not in a function".into()), cx);
                    return None;
                };
                let shown = this.code.as_ref().is_some_and(|code| code.address == entry);
                if shown && !changed {
                    this.working = false;
                    this.reveal(&address);
                    cx.notify();
                    return None;
                }
                this.working = true;
                cx.notify();
                Some(
                    this.session
                        .read(cx)
                        .request::<Decompiled>("decompile", params),
                )
            });
            let Ok(Some(answer)) = answer else { return };
            let answer = answer.await;
            this.update(cx, |this, cx| {
                this.working = false;
                match answer {
                    Ok(code) => {
                        let same = this
                            .code
                            .as_ref()
                            .is_some_and(|c| c.address == code.address);
                        this.code = Some(Rc::new(code));
                        this.message = None;
                        if !same {
                            this.selected = None;
                            this.target = None;
                            this.scroll.scroll_to_item(0, ScrollStrategy::Top);
                            this.reveal(&address);
                        }
                    }
                    Err(error) if error.kind() == Some("superseded") => {}
                    Err(error) => this.show_message(Some(error.to_string().into()), cx),
                }
                cx.notify();
            })
            .ok();
        }));
    }

    /// Scrolls to the line that came from an address, if there is one.
    fn reveal(&self, address: &str) {
        let Some(code) = &self.code else { return };
        if code.address == address {
            return;
        }
        if let Some(line) = code.lines.iter().position(|line| line_is_at(line, address)) {
            self.scroll.scroll_to_item(line, ScrollStrategy::Center);
        }
    }

    fn click(&mut self, token: &CodeToken, follow: bool, cx: &mut Context<Self>) {
        self.selected = Some(token.text.clone().into());
        self.target = match (&token.variable, &token.target, &self.code) {
            (Some(name), _, Some(code)) => Some(Target::Variable {
                function: code.address.clone(),
                name: name.clone(),
                data_type: token.variable_type.clone().unwrap_or_default(),
            }),
            (None, Some(address), _) => Some(Target::Symbol {
                address: address.clone(),
                name: token.text.clone(),
            }),
            _ => None,
        };
        let destination = if follow {
            token.target.clone()
        } else {
            token.address.clone()
        };
        if let Some(address) = destination {
            self.session
                .update(cx, |session, cx| session.navigate(address, cx));
        }
        cx.notify();
    }

    fn render_line(&self, index: usize, line: &CodeLine, cx: &mut Context<Self>) -> AnyElement {
        let colors = Palette::get();
        let at_cursor = self
            .session
            .read(cx)
            .cursor()
            .is_some_and(|address| line_is_at(line, address));
        h_flex()
            .h(ROW_HEIGHT)
            .whitespace_nowrap()
            .when(at_cursor, |line| line.bg(colors.cursor_line))
            .child(
                div()
                    .w(px(44.))
                    .flex_none()
                    .pr_3()
                    .text_right()
                    .text_color(colors.bytes)
                    .child((index + 1).to_string()),
            )
            .child(" ".repeat(line.indent))
            .children(line.tokens.iter().enumerate().map(|(position, token)| {
                let text = div()
                    .text_color(Palette::token(token.color))
                    .child(token.text.clone());
                if token.text.trim().is_empty() {
                    return text.into_any_element();
                }
                let same = self.selected.as_deref() == Some(token.text.as_str());
                let clicked = token.clone();
                text.id(SharedString::from(format!("token-{index}-{position}")))
                    .rounded_xs()
                    .when(same && is_name(&token.text), |text| {
                        text.bg(colors.same_name)
                    })
                    .when(token.target.is_some(), |text| {
                        text.cursor_pointer().hover(|style| style.underline())
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener({
                            let clicked = clicked.clone();
                            move |this, event: &MouseDownEvent, window, cx| {
                                window.focus(&this.focus, cx);
                                this.click(&clicked, event.click_count == 2, cx);
                            }
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                            window.focus(&this.focus, cx);
                            this.click(&clicked, false, cx);
                        }),
                    )
                    .into_any_element()
            }))
            .into_any_element()
    }
}

fn line_is_at(line: &CodeLine, address: &str) -> bool {
    line.tokens
        .iter()
        .any(|token| token.address.as_deref() == Some(address))
}

/// Punctuation repeats everywhere, so lighting it up says nothing.
fn is_name(text: &str) -> bool {
    text.chars().any(char::is_alphanumeric)
}

impl Render for DecompilerPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match &self.code {
            None if self.working => empty("Decompiling…", cx).into_any_element(),
            None => {
                let message = self.message.clone();
                empty(
                    message.unwrap_or("Select a function to decompile it".into()),
                    cx,
                )
                .into_any_element()
            }
            Some(code) => {
                let widest = code
                    .lines
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, line)| {
                        line.indent + line.tokens.iter().map(|t| t.text.len()).sum::<usize>()
                    })
                    .map(|(index, _)| index);
                let code = code.clone();
                uniform_list(
                    "code",
                    code.lines.len(),
                    cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                        range
                            .map(|index| this.render_line(index, &code.lines[index], cx))
                            .collect::<Vec<_>>()
                    }),
                )
                .track_scroll(&self.scroll)
                .with_width_from_item(widest)
                .with_horizontal_sizing_behavior(gpui::ListHorizontalSizingBehavior::Unconstrained)
                .size_full()
                .into_any_element()
            }
        };
        let warning = self.code.as_ref().and_then(|code| code.warning.clone());
        div()
            .id("decompiler")
            .key_context("Decompiler")
            .track_focus(&self.focus)
            .size_full()
            .v_flex()
            .font_family(mono(cx))
            .text_size(px(13.))
            .children(warning.filter(|text| !text.trim().is_empty()).map(|text| {
                div()
                    .px_2()
                    .py_1()
                    .text_color(cx.theme().warning)
                    .child(text)
            }))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .when(self.working, |d| d.opacity(0.6))
                    .child(content),
            )
            .context_menu(|menu, _, _| {
                menu.menu("Rename", Box::new(Rename))
                    .menu("Set type or signature", Box::new(SetType))
                    .separator()
                    .menu("Show references", Box::new(ShowReferences))
                    .menu("Copy address", Box::new(CopyAddress))
            })
    }
}
