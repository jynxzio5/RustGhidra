use std::{
    collections::HashMap,
    rc::Rc,
    time::{Duration, Instant},
};

use engine::{CodeLine, CodeToken, Decompiled, FunctionPlace, TokenColor};
use gpui::{
    AnyElement, AppContext, Context, Entity, FocusHandle, InteractiveElement, IntoElement,
    MouseButton, MouseDownEvent, ParentElement, Render, ScrollStrategy, SharedString, Styled, Task,
    UniformListScrollHandle, Window, div, prelude::FluentBuilder, px, uniform_list,
};
use gpui_component::{
    ActiveTheme, Icon, IconName, Sizable, StyledExt, button::Button, h_flex, menu::ContextMenuExt,
};
use serde::Serialize;
use serde_json::json;

use super::{ROW_HEIGHT, dock_panel, empty, footer, listing::mono};
use crate::{
    actions::{
        CopyAddress, FoldAll, Rename, RunToCursor, SetType, ShowReferences, SplitVariable,
        ToggleBreakpoint, ToggleFold, UnfoldAll, WriteNumber,
    },
    folding::Folding,
    palette::Palette,
    session::{NewName, Renamed, Session, SessionEvent},
    settings::Style,
    views::View,
};

/// How long a function may take before the panel asks whether to go on, in seconds.
const PATIENCE: u32 = 600;
const MOST_PATIENCE: u32 = 3600;
/// Code that is about to be replaced stays this long, so that quick changes do not flicker.
const KEEP_OLD: Duration = Duration::from_millis(700);

/// Where something is in the code of a function.
#[derive(Clone, PartialEq, Serialize)]
pub struct Place {
    function: String,
    line: usize,
    token: usize,
    text: String,
}

/// What a rename or a new type in this panel would apply to.
#[derive(Clone, PartialEq)]
pub enum Target {
    Variable {
        function: String,
        name: String,
        data_type: String,
        /// Known if the variable stands for something else in another place.
        splits_at: Option<Place>,
    },
    Symbol {
        address: String,
        name: String,
    },
    Number(Place),
}

pub struct DecompilerPanel {
    session: Entity<Session>,
    focus: FocusHandle,
    scroll: UniformListScrollHandle,
    code: Option<Rc<Decompiled>>,
    folding: Folding,
    /// The line of the last click.
    line: Option<usize>,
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

dock_panel!(DecompilerPanel, "decompiler", |this, cx| {
    let title = View::Decompiler.title(Style::of(cx));
    let title = match this.function_name() {
        Some(name) if Style::of(cx) == Style::Standard => format!("{title}: {name}"),
        _ => title.to_string(),
    };
    (View::Decompiler, title)
});

impl DecompilerPanel {
    pub fn new(session: Entity<Session>, cx: &mut Context<Self>) -> Self {
        cx.subscribe(&session, |this, _, event, cx| match event {
            SessionEvent::Navigated => this.follow_cursor(false, cx),
            SessionEvent::ProgramChanged => this.follow_cursor(true, cx),
            SessionEvent::Renamed(new) => this.show_new_name(new, cx),
            SessionEvent::ProgramOpened | SessionEvent::ProgramClosed => {
                this.locate = None;
                this.load = None;
                this.given_up.clear();
                this.show_message(None, cx);
            }
            _ => {}
        })
        .detach();
        let debugging = session.read(cx).debugging.clone();
        cx.observe(&debugging, |_, _, cx| cx.notify()).detach();
        Self {
            session,
            focus: cx.focus_handle(),
            scroll: UniformListScrollHandle::new(),
            code: None,
            folding: Folding::default(),
            line: None,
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

    fn function_name(&self) -> Option<&str> {
        match (&self.working, &self.code, &self.shows_given_up) {
            (Some(Working { function, .. }), ..) | (_, None, Some(function)) => {
                Some(&function.name)
            }
            (_, Some(code), _) => Some(&code.name),
            _ => None,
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
                    if !changed {
                        this.session
                            .update(cx, |_, cx| cx.emit(SessionEvent::LeftFunctions));
                    }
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
                self.folding.update(&code.lines, same);
                self.code = Some(Rc::new(code));
                if !same {
                    self.line = None;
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

    /// Shows a new name at once. The function is decompiled again, but that can take a while.
    fn show_new_name(&mut self, new: &NewName, cx: &mut Context<Self>) {
        let Some(code) = &mut self.code else { return };
        if matches!(&new.what, Renamed::VariableOf(function) if *function != code.address) {
            return;
        }
        for token in Rc::make_mut(code)
            .lines
            .iter_mut()
            .flat_map(|line| &mut line.tokens)
        {
            let is_it = match &new.what {
                Renamed::VariableOf(_) => token.variable.as_ref() == Some(&new.was),
                Renamed::At(address) => token.target.as_ref() == Some(address),
            };
            if is_it && token.text == new.was {
                token.text.clone_from(&new.name);
            }
            if is_it && token.variable.is_some() {
                token.variable = Some(new.name.clone());
            }
        }
        if let Some(Target::Variable { name, .. } | Target::Symbol { name, .. }) = &mut self.target
            && *name == new.was
        {
            name.clone_from(&new.name);
            self.selected = Some(new.name.clone().into());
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

    fn reveal_cursor(&mut self, cx: &Context<Self>) {
        if let Some(address) = self.session.read(cx).cursor().cloned() {
            self.reveal(&address);
        }
    }

    fn stop_button(&self, cx: &mut Context<Self>) -> Button {
        Button::new("stop-decompiling")
            .label("Stop")
            .on_click(cx.listener(|this, _, _, cx| this.stop(cx)))
    }

    /// Says that the code on screen is being decompiled again, if that takes a while.
    fn render_update(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let seconds = self.working.as_ref()?.since.elapsed().as_secs();
        let text = format!("Decompiling again after a change: {seconds} s");
        Some(
            h_flex()
                .px_2()
                .py_1()
                .gap_3()
                .text_color(cx.theme().muted_foreground)
                .child(text)
                .child(self.stop_button(cx).xsmall().outline()),
        )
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
            (text.into(), self.stop_button(cx))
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
    fn reveal(&mut self, address: &str) {
        let Some(code) = &self.code else { return };
        if code.address == address {
            return;
        }
        let is_there = |line: &usize| line_is_at(&code.lines[*line], address);
        // Nothing has to be unfolded if one of the lines that are shown is from there too.
        let shown = self.folding.rows().iter().copied().find(is_there);
        let Some(line) = shown.or_else(|| (0..code.lines.len()).find(is_there)) else {
            return;
        };
        self.folding.show(line);
        if let Some(row) = self.folding.row_of(line) {
            self.scroll.scroll_to_item(row, ScrollStrategy::Center);
        }
    }

    fn toggle_fold(&mut self, line: usize, cx: &mut Context<Self>) {
        self.folding.toggle(line);
        cx.notify();
    }

    fn click(
        &mut self,
        (line, position): (usize, usize),
        token: &CodeToken,
        follow: bool,
        cx: &mut Context<Self>,
    ) {
        self.line = Some(line);
        self.selected = Some(token.text.clone().into());
        let place = self.code.as_ref().map(|code| Place {
            function: code.address.clone(),
            line,
            token: position,
            text: token.text.clone(),
        });
        self.target = match (&token.variable, &token.target, &self.code) {
            (Some(name), _, Some(code)) => Some(Target::Variable {
                function: code.address.clone(),
                name: name.clone(),
                data_type: token.variable_type.clone().unwrap_or_default(),
                splits_at: place.filter(|_| token.splits),
            }),
            (None, Some(address), _) => Some(Target::Symbol {
                address: address.clone(),
                name: token.text.clone(),
            }),
            (None, None, _) if token.number => place.map(Target::Number),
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
        let session = self.session.read(cx);
        let at_cursor = session
            .cursor()
            .is_some_and(|address| line_is_at(line, address));
        let debugging = session.debugging.read(cx);
        let runs = debugging
            .instruction()
            .is_some_and(|address| line_is_at(line, &address));
        let stops = debugging
            .breakpoints()
            .any(|address| line_is_at(line, address));
        let color = match () {
            () if runs => Some(colors.instruction_line),
            () if stops => Some(colors.breakpoint_line),
            () => at_cursor.then_some(colors.cursor_line),
        };
        let mark = div().size(px(7.)).rounded_full();
        h_flex()
            .h(ROW_HEIGHT)
            .whitespace_nowrap()
            .when_some(color, |line, color| line.bg(color))
            .child(
                div()
                    .w(px(12.))
                    .pl_1()
                    .flex_none()
                    .children(stops.then(|| mark.bg(colors.breakpoint))),
            )
            .child(
                div()
                    .w(px(36.))
                    .flex_none()
                    .pr_3()
                    .text_right()
                    .text_color(colors.bytes)
                    .child((index + 1).to_string()),
            )
            .child(self.render_fold(index, cx))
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
                                let place = (index, position);
                                this.click(place, &clicked, event.click_count == 2, cx);
                            }
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                            window.focus(&this.focus, cx);
                            this.click((index, position), &clicked, false, cx);
                        }),
                    )
                    .into_any_element()
            }))
            .when(self.folding.is_folded(index), |row| {
                let hidden = match self.folding.inside(index) {
                    Some(1) => " … 1 line".to_string(),
                    lines => format!(" … {} lines", lines.unwrap_or_default()),
                };
                row.child(div().text_color(colors.bytes).child(hidden))
            })
            .into_any_element()
    }

    /// The arrow next to a line that begins a block.
    fn render_fold(&self, line: usize, cx: &mut Context<Self>) -> AnyElement {
        let space = div().w(px(18.)).flex_none();
        if self.folding.inside(line).is_none() {
            return space.into_any_element();
        }
        let icon = if self.folding.is_folded(line) {
            IconName::ChevronRight
        } else {
            IconName::ChevronDown
        };
        space
            .id(SharedString::from(format!("fold-{line}")))
            .cursor_pointer()
            .text_color(cx.theme().muted_foreground)
            .child(Icon::new(icon).xsmall())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                    this.toggle_fold(line, cx);
                }),
            )
            .into_any_element()
    }
}

fn line_is_at(line: &CodeLine, address: &str) -> bool {
    line.tokens
        .iter()
        .filter(|token| token.color != TokenColor::Comment)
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
        let slow = self
            .working
            .as_ref()
            .filter(|working| working.since.elapsed() >= KEEP_OLD);
        // Old code says nothing about another function, but it helps with a new state of this one.
        let updates = slow.is_some_and(|working| {
            self.code
                .as_ref()
                .is_some_and(|code| code.address == working.function.address)
        });
        let waits = slow.is_some() && !updates;
        let content = match self.code.as_ref().filter(|_| !waits) {
            None => self.render_state(cx),
            Some(code) => {
                let code = code.clone();
                uniform_list(
                    "code",
                    self.folding.rows().len(),
                    cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                        range
                            .filter_map(|row| this.folding.rows().get(row).copied())
                            .map(|line| this.render_line(line, &code.lines[line], cx))
                            .collect::<Vec<_>>()
                    }),
                )
                .track_scroll(&self.scroll)
                .with_width_from_item(self.folding.widest())
                .with_horizontal_sizing_behavior(gpui::ListHorizontalSizingBehavior::Unconstrained)
                .size_full()
                .into_any_element()
            }
        };
        let warning = self.code.as_ref().filter(|_| !waits);
        let warning = warning.and_then(|code| code.warning.clone());
        let panel = cx.entity();
        let code = self.code.as_ref().filter(|_| Style::of(cx) == Style::Ida);
        let position = code.zip(self.session.read(cx).cursor());
        let position = position.map(|(code, address)| {
            let line = self.line.map_or(1, |line| line + 1);
            format!("{}:{line} ({})", code.name, address.to_uppercase())
        });
        div()
            .id("decompiler")
            .key_context("Decompiler")
            .track_focus(&self.focus)
            .size_full()
            .v_flex()
            .font_family(mono(cx))
            .text_size(px(13.))
            .on_action(cx.listener(|this, _: &ToggleFold, _, cx| {
                if let Some(line) = this.line {
                    this.toggle_fold(line, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &FoldAll, _, cx| {
                this.folding.fold_all();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &UnfoldAll, _, cx| {
                this.folding.unfold_all();
                cx.notify();
            }))
            .children(updates.then(|| self.render_update(cx)).flatten())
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
                    .when(self.working.is_some() && slow.is_none(), |d| d.opacity(0.6))
                    .child(content),
            )
            .children(position.map(|text| footer(text, cx)))
            .context_menu(move |menu, _, cx| {
                let target = panel.read(cx).target();
                let splits = matches!(
                    target,
                    Some(Target::Variable {
                        splits_at: Some(_),
                        ..
                    })
                );
                let is_number = matches!(target, Some(Target::Number(_)));
                menu.menu("Rename", Box::new(Rename))
                    .menu("Set type or signature", Box::new(SetType))
                    .menu_with_enable(
                        "Make this a separate variable",
                        Box::new(SplitVariable),
                        splits,
                    )
                    .menu_with_enable(
                        "Decimal or hexadecimal",
                        Box::new(WriteNumber("toggle")),
                        is_number,
                    )
                    .menu_with_enable("Character", Box::new(WriteNumber("character")), is_number)
                    .separator()
                    .menu("Breakpoint", Box::new(ToggleBreakpoint))
                    .menu("Run to cursor", Box::new(RunToCursor))
                    .separator()
                    .menu("Show references", Box::new(ShowReferences))
                    .menu("Copy address", Box::new(CopyAddress))
                    .separator()
                    .menu("Fold or unfold this block", Box::new(ToggleFold))
                    .menu("Fold all blocks", Box::new(FoldAll))
                    .menu("Unfold all blocks", Box::new(UnfoldAll))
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
