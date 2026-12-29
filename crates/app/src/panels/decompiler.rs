use std::{
    collections::HashMap,
    rc::Rc,
    time::{Duration, Instant},
};

use engine::{CodeLine, CodeToken, Decompiled, FunctionPlace};
use gpui::{
    AnyElement, AppContext, Context, Entity, FocusHandle, InteractiveElement, IntoElement,
    MouseButton, MouseDownEvent, ParentElement, Render, ScrollStrategy, SharedString, Styled, Task,
    UniformListScrollHandle, Window, div, prelude::FluentBuilder, px, uniform_list,
};
use gpui_component::{
    ActiveTheme, Sizable, StyledExt, button::Button, h_flex, menu::ContextMenuExt,
};
use serde_json::json;

use super::{ROW_HEIGHT, dock_panel, empty, listing::mono};
use crate::{
    actions::{CopyAddress, Rename, SetType, ShowReferences},
    palette::Palette,
    session::{Session, SessionEvent},
};

/// How long a function may take before the panel asks whether to go on, in seconds.
const PATIENCE: u32 = 600;
const MOST_PATIENCE: u32 = 3600;
/// Code that is about to be replaced stays this long, so that quick changes do not flicker.
const KEEP_OLD: Duration = Duration::from_millis(700);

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
    working: Option<Working>,
    /// Functions that took too long, by address. Moving around in one does not start over.
    given_up: HashMap<String, GivenUp>,
    /// The one of these that the message is about.
    shows_given_up: Option<FunctionPlace>,
    /// The clicked token's text; every token with the same text lights up.
    selected: Option<SharedString>,
    target: Option<Target>,
    locate: Option<Task<()>>,
    load: Option<Task<()>>,
}

struct Working {
    function: FunctionPlace,
    since: Instant,
    seconds: u32,
}

struct GivenUp {
    reason: SharedString,
    /// How long to try next.
    seconds: u32,
}

dock_panel!(DecompilerPanel, "decompiler", |this, _cx| match (
    &this.working,
    &this.code,
    &this.shows_given_up
) {
    (Some(Working { function, .. }), ..) | (_, None, Some(function)) => {
        format!("Decompiler: {}", function.name)
    }
    (_, Some(code), _) => format!("Decompiler: {}", code.name),
    _ => "Decompiler".to_string(),
});

impl DecompilerPanel {
    pub fn new(session: Entity<Session>, cx: &mut Context<Self>) -> Self {
        cx.subscribe(&session, |this, _, event, cx| match event {
            SessionEvent::Navigated => this.follow_cursor(false, cx),
            SessionEvent::ProgramChanged => this.follow_cursor(true, cx),
            SessionEvent::ProgramOpened | SessionEvent::ProgramClosed => {
                this.locate = None;
                this.load = None;
                this.given_up.clear();
                this.show_message(None, cx);
            }
            _ => {}
        })
        .detach();
        Self {
            session,
            focus: cx.focus_handle(),
            scroll: UniformListScrollHandle::new(),
            code: None,
            message: None,
            working: None,
            given_up: HashMap::new(),
            shows_given_up: None,
            selected: None,
            target: None,
            locate: None,
            load: None,
        }
    }

    pub fn target(&self) -> Option<&Target> {
        self.target.as_ref()
    }

    fn show_message(&mut self, message: Option<SharedString>, cx: &mut Context<Self>) {
        self.code = None;
        self.message = message;
        self.working = None;
        self.shows_given_up = None;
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
        let function = session.request::<Option<FunctionPlace>>("function.at", params);
        // Replacing the task drops the wait for a place nobody is looking at any more.
        self.locate = Some(cx.spawn(async move |this, cx| {
            let function = function.await.ok().flatten();
            this.update(cx, |this, cx| match function {
                Some(function) => this.show(function, changed, cx),
                None => {
                    this.stop_working(cx);
                    this.show_message(Some("The cursor is not in a function".into()), cx);
                }
            })
            .ok();
        }));
    }

    fn show(&mut self, function: FunctionPlace, changed: bool, cx: &mut Context<Self>) {
        let mut seconds = PATIENCE;
        if let Some(working) = &self.working
            && working.function.address == function.address
        {
            if !changed {
                return;
            }
            seconds = working.seconds;
        } else if self.given_up.contains_key(&function.address) {
            self.stop_working(cx);
            self.show_message(None, cx);
            self.shows_given_up = Some(function);
            return;
        } else if !changed
            && self
                .code
                .as_ref()
                .is_some_and(|code| code.address == function.address)
        {
            self.stop_working(cx);
            self.reveal_cursor(cx);
            cx.notify();
            return;
        }
        self.decompile(function, seconds, cx);
    }

    /// Decompiles a function. The engine drops the one it was working on.
    fn decompile(&mut self, function: FunctionPlace, seconds: u32, cx: &mut Context<Self>) {
        let params = json!({ "address": function.address, "seconds": seconds });
        let session = self.session.read(cx);
        let answer = session.request::<Decompiled>("decompile", params);
        self.given_up.remove(&function.address);
        self.working = Some(Working {
            function: function.clone(),
            since: Instant::now(),
            seconds,
        });
        cx.notify();
        self.load = Some(cx.spawn(async move |this, cx| {
            // Shows the seconds go by until the answer is there.
            let clock = this.clone();
            let _clock = cx.spawn(async move |cx| {
                loop {
                    let pause = Duration::from_millis(500);
                    cx.background_executor().timer(pause).await;
                    if clock.update(cx, |_, cx| cx.notify()).is_err() {
                        break;
                    }
                }
            });
            let answer = answer.await;
            this.update(cx, |this, cx| {
                this.finished(function, seconds, answer, cx);
            })
            .ok();
        }));
    }

    fn finished(
        &mut self,
        function: FunctionPlace,
        seconds: u32,
        answer: engine::Result<Decompiled>,
        cx: &mut Context<Self>,
    ) {
        match answer {
            Ok(code) => {
                let same = self
                    .code
                    .as_ref()
                    .is_some_and(|c| c.address == code.address);
                self.working = None;
                self.shows_given_up = None;
                self.message = None;
                self.code = Some(Rc::new(code));
                if !same {
                    self.selected = None;
                    self.target = None;
                    self.scroll.scroll_to_item(0, ScrollStrategy::Top);
                    self.reveal_cursor(cx);
                }
            }
            Err(error) if error.kind() == Some("superseded") => self.working = None,
            Err(error) if error.kind() == Some("too_large") => {
                let reason = format!("{error} You can still read its graph and assembly.");
                self.give_up(function, reason, seconds.saturating_mul(10), cx);
            }
            Err(error) => self.show_message(Some(error.to_string().into()), cx),
        }
        cx.notify();
    }

    fn give_up(
        &mut self,
        function: FunctionPlace,
        reason: impl Into<SharedString>,
        seconds: u32,
        cx: &mut Context<Self>,
    ) {
        let given_up = GivenUp {
            reason: reason.into(),
            seconds: seconds.min(MOST_PATIENCE),
        };
        self.given_up.insert(function.address.clone(), given_up);
        self.show_message(None, cx);
        self.shows_given_up = Some(function);
    }

    /// Tells the engine that nobody waits for the function any more.
    fn stop_working(&mut self, cx: &mut Context<Self>) -> Option<Working> {
        let working = self.working.take()?;
        self.load = None;
        let session = self.session.read(cx);
        let stopped = session.request::<bool>("decompile.cancel", json!({}));
        cx.background_spawn(stopped).detach();
        Some(working)
    }

    fn stop(&mut self, cx: &mut Context<Self>) {
        if let Some(working) = self.stop_working(cx) {
            let reason = format!("Stopped decompiling {}.", working.function.name);
            self.give_up(working.function, reason, working.seconds, cx);
        }
    }

    fn reveal_cursor(&self, cx: &Context<Self>) {
        if let Some(address) = self.session.read(cx).cursor() {
            self.reveal(address);
        }
    }

    /// What there is to say while there is no code to show.
    fn render_state(&self, cx: &mut Context<Self>) -> AnyElement {
        let (text, button) = if let Some(working) = &self.working {
            let elapsed = working.since.elapsed();
            if elapsed < KEEP_OLD {
                return empty("Decompiling…", cx).into_any_element();
            }
            let text = format!(
                "Decompiling {}, {} bytes: {} s",
                working.function.name,
                thousands(working.function.size),
                elapsed.as_secs(),
            );
            let stop = Button::new("stop-decompiling")
                .label("Stop")
                .on_click(cx.listener(|this, _, _, cx| this.stop(cx)));
            (text.into(), stop)
        } else if let Some(function) = &self.shows_given_up
            && let Some(given_up) = self.given_up.get(&function.address)
        {
            let (function, seconds) = (function.clone(), given_up.seconds);
            let more = Button::new("decompile-for-longer")
                .label(match seconds / 60 {
                    0 | 1 => "Try for a minute".to_string(),
                    minutes => format!("Try for {minutes} minutes"),
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.decompile(function.clone(), seconds, cx);
                }));
            (given_up.reason.clone(), more)
        } else {
            let message = self.message.clone();
            let message = message.unwrap_or("Select a function to decompile it".into());
            return empty(message, cx).into_any_element();
        };
        div()
            .size_full()
            .p_4()
            .v_flex()
            .items_center()
            .justify_center()
            .gap_3()
            .text_sm()
            .text_color(cx.theme().muted_foreground)
            .child(div().max_w(px(360.)).text_center().child(text))
            .child(button.small().outline())
            .into_any_element()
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

/// Writes a number with commas between the thousands.
pub fn thousands(number: u64) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// Punctuation repeats everywhere, so lighting it up says nothing.
fn is_name(text: &str) -> bool {
    text.chars().any(char::is_alphanumeric)
}

impl Render for DecompilerPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Old code says nothing about a function that takes a while.
        let waits = self
            .working
            .as_ref()
            .is_some_and(|w| w.since.elapsed() >= KEEP_OLD);
        let content = match self.code.as_ref().filter(|_| !waits) {
            None => self.render_state(cx),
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
        let warning = self.code.as_ref().filter(|_| !waits);
        let warning = warning.and_then(|code| code.warning.clone());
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
                    .when(self.working.is_some() && !waits, |d| d.opacity(0.6))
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

#[cfg(test)]
mod tests {
    use super::thousands;

    #[test]
    fn writes_large_numbers_readably() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(73_601), "73,601");
        assert_eq!(thousands(211_491_078), "211,491,078");
    }
}
