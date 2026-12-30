//! The dialogs of the window.

use std::{cell::Cell, rc::Rc};

use engine::{AnalysisOption, LoadSpec};
use gpui::{
    App, AppContext, Entity, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, TaskExt, Window, div, prelude::FluentBuilder, px,
};
use gpui_component::{
    ActiveTheme, Disableable, StyledExt, WindowExt,
    button::{Button, ButtonVariants},
    checkbox::Checkbox,
    dialog::DialogFooter,
    h_flex,
    input::{Editor, EditorState, Input, InputState},
};
use serde_json::{Map, Value, json};

use crate::{
    actions::{Choice, CursorDown, CursorUp, Search},
    debugging::Start,
    panels::{TableKind, TablePanel},
    session::{Level, NewName, Renamed, Session, SessionEvent, Wanted},
};

/// A line of text to change.
pub struct Question {
    title: SharedString,
    now: String,
    hint: Option<SharedString>,
}

/// Where a dialog is with sending its answer to the engine.
#[derive(Default)]
pub struct Sending {
    busy: bool,
    problem: Option<SharedString>,
}

impl Question {
    pub fn new(title: impl Into<SharedString>, now: String) -> Self {
        Self {
            title: title.into(),
            now,
            hint: None,
        }
    }

    pub fn hint(mut self, hint: impl Into<SharedString>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Shows the question. Enter sends the request that `request` makes of the answer.
    pub fn ask(
        self,
        session: Entity<Session>,
        window: &mut Window,
        cx: &mut App,
        request: impl Fn(String) -> (&'static str, Value) + 'static,
    ) {
        let now = self.now.clone();
        self.show(window, cx, move |text, sending, window, cx| {
            if text == now {
                window.close_dialog(cx);
            } else {
                let (method, params) = request(text);
                send(&session, sending, method, params, window, cx);
            }
        });
    }

    /// Shows the question, and goes on with any answer.
    pub fn then(
        self,
        window: &mut Window,
        cx: &mut App,
        next: impl Fn(String, &mut Window, &mut App) + 'static,
    ) {
        self.show(window, cx, move |text, _, window, cx| {
            window.close_dialog(cx);
            next(text, window, cx);
        });
    }

    fn show(
        self,
        window: &mut Window,
        cx: &mut App,
        answer: impl Fn(String, &Entity<Sending>, &mut Window, &mut App) + 'static,
    ) {
        let input = cx.new(|cx| InputState::new(window, cx).default_value(self.now.clone()));
        let sending = cx.new(|_| Sending::default());
        let first_time = Cell::new(true);
        let answer = Rc::new(answer);
        window.open_dialog(cx, move |dialog, window, cx| {
            if first_time.replace(false) {
                input.update(cx, |input, cx| {
                    input.focus(window, cx);
                    input.select_all(window, cx);
                });
            }
            let submit = {
                let (input, sending, answer) = (input.clone(), sending.clone(), answer.clone());
                move |window: &mut Window, cx: &mut App| {
                    let text = input.read(cx).value().trim().to_string();
                    answer(text, &sending, window, cx);
                }
            };
            let on_enter = submit.clone();
            dialog
                .title(self.title.clone())
                .child(
                    div()
                        .v_flex()
                        .gap_2()
                        .child(Input::new(&input))
                        .children(self.hint.clone().map(|hint| small_print(hint, cx)))
                        .children(problem(&sending, cx)),
                )
                .on_ok(move |_, window, cx| {
                    on_enter(window, cx);
                    // It closes when the answer has been accepted.
                    false
                })
                .footer(dialog_buttons("OK", &sending, cx, submit))
        });
    }
}

pub fn small_print(text: impl Into<SharedString>, cx: &App) -> impl IntoElement {
    div()
        .text_xs()
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// Splits at spaces, except inside double quotes.
pub fn split_arguments(text: &str) -> Vec<String> {
    let mut arguments = Vec::new();
    let mut current: Option<String> = None;
    let mut quoted = false;
    for c in text.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                current.get_or_insert_default();
            }
            c if c.is_whitespace() && !quoted => arguments.extend(current.take()),
            c => current.get_or_insert_default().push(c),
        }
    }
    arguments.extend(current);
    arguments
}

/// Sends a change to the engine. The dialog closes if it is accepted. If not, it says why and keeps
/// what was written, so it can be corrected.
pub fn send(
    session: &Entity<Session>,
    sending: &Entity<Sending>,
    method: &'static str,
    params: Value,
    window: &mut Window,
    cx: &mut App,
) {
    if sending.read(cx).busy {
        return;
    }
    let renamed = new_name(&params);
    let answer = session.read(cx).request::<Value>(method, params);
    sending.update(cx, |sending, _| {
        *sending = Sending {
            busy: true,
            problem: None,
        };
    });
    window.refresh();
    let (session, sending) = (session.clone(), sending.downgrade());
    window
        .spawn(cx, async move |cx| {
            let answer = answer.await;
            cx.update(|window, cx| {
                let problem = match answer {
                    Ok(done) => {
                        if let Some(renamed) = renamed {
                            session.update(cx, |_, cx| cx.emit(SessionEvent::Renamed(renamed)));
                        }
                        if let Some(message) = done["message"].as_str() {
                            let message = message.to_string();
                            session.update(cx, |s, cx| s.notice(Level::Info, message, cx));
                        }
                        // The dialog may have been cancelled in the meantime.
                        if sending.upgrade().is_some() {
                            window.close_dialog(cx);
                        }
                        None
                    }
                    Err(error) => Some(SharedString::from(error.to_string())),
                };
                let shown = sending.update(cx, |sending, _| {
                    *sending = Sending {
                        busy: false,
                        problem: problem.clone(),
                    };
                });
                if let (Err(_), Some(problem)) = (shown, problem) {
                    session.update(cx, |s, cx| s.notice(Level::Error, problem, cx));
                }
                window.refresh();
            })
        })
        .detach_and_log_err(cx);
}

/// The new name that a change gives to something in the decompiled code.
fn new_name(params: &Value) -> Option<NewName> {
    let text = |key: &str| Some(params[key].as_str()?.to_string());
    let (was, what) = match (text("variable"), text("was")) {
        (Some(was), _) => (was, Renamed::VariableOf(text("function")?)),
        (None, was) => (was?, Renamed::At(text("address")?)),
    };
    let name = text("name").filter(|name| !name.is_empty())?;
    Some(NewName { was, name, what })
}

pub fn problem(sending: &Entity<Sending>, cx: &App) -> Option<impl IntoElement> {
    let problem = sending.read(cx).problem.clone()?;
    Some(div().text_sm().text_color(cx.theme().danger).child(problem))
}

pub fn dialog_buttons(
    accept: &'static str,
    sending: &Entity<Sending>,
    cx: &App,
    submit: impl Fn(&mut Window, &mut App) + 'static,
) -> DialogFooter {
    let busy = sending.read(cx).busy;
    DialogFooter::new()
        .child(
            Button::new("cancel")
                .label("Cancel")
                .on_click(|_, window, cx| window.close_dialog(cx)),
        )
        .child(
            Button::new("accept")
                .primary()
                .label(if busy { "Working…" } else { accept })
                .disabled(busy)
                .on_click(move |_, window, cx| submit(window, cx)),
        )
}

pub const NEW_SCRIPT: &str = "\
// What the script does, for the list of scripts.
//@category Mine

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class MyScript extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            println(function.getEntryPoint() + \" \" + function.getName());
        }
    }
}
";

/// A dialog to write code in. Saving sends it to the engine as `source`, next to `params`.
pub struct CodeEditor {
    pub title: SharedString,
    pub hint: Option<&'static str>,
    pub language: &'static str,
    pub source: String,
    pub method: &'static str,
    pub params: Value,
}

impl CodeEditor {
    pub fn open(self, session: Entity<Session>, window: &mut Window, cx: &mut App) {
        let editor = cx.new(|cx| {
            EditorState::new(window, cx)
                .language(self.language)
                .default_value(self.source)
        });
        let sending = cx.new(|_| Sending::default());
        let first_time = Cell::new(true);
        window.open_dialog(cx, move |dialog, window, cx| {
            if first_time.replace(false) {
                editor.update(cx, |editor, cx| editor.focus(window, cx));
            }
            let save = {
                let (session, editor, sending) = (session.clone(), editor.clone(), sending.clone());
                let (method, params) = (self.method, self.params.clone());
                move |window: &mut Window, cx: &mut App| {
                    let mut params = params.clone();
                    params["source"] = json!(editor.read(cx).value().to_string());
                    send(&session, &sending, method, params, window, cx);
                }
            };
            dialog
                .title(self.title.clone())
                .w(px(860.))
                .overlay_closable(false)
                .child(
                    div()
                        .v_flex()
                        .gap_2()
                        .child(Editor::new(&editor).h(px(460.)))
                        .children(self.hint.map(|hint| small_print(hint, cx)))
                        .children(problem(&sending, cx)),
                )
                .footer(dialog_buttons("Save", &sending, cx, save))
        });
    }
}

/// Lists every way to load a file when the engine does not recognize its format.
pub fn choose_loader(
    session: Entity<Session>,
    file: String,
    specs: Vec<LoadSpec>,
    save: bool,
    window: &mut Window,
    cx: &mut App,
) {
    if specs.is_empty() {
        session.update(cx, |session, cx| {
            session.notice(Level::Error, "No loader can read this file", cx);
        });
        return;
    }
    let specs = Rc::new(specs);
    window.open_dialog(cx, move |dialog, _, cx| {
        let choices = specs.iter().enumerate().map(|(index, spec)| {
            let (session, file, spec) = (session.clone(), file.clone(), spec.clone());
            let label = format!(
                "{}  {}  {}",
                spec.loader,
                spec.language.as_deref().unwrap_or_default(),
                spec.compiler.as_deref().unwrap_or_default()
            );
            div()
                .id(("spec", index))
                .px_2()
                .py_1()
                .cursor_pointer()
                .hover(|style| style.bg(cx.theme().table_hover))
                .child(label)
                .on_click(move |_, window, cx| {
                    window.close_dialog(cx);
                    let (file, spec) = (file.clone(), spec.clone());
                    session.update(cx, |session, cx| session.import(file, Some(spec), save, cx));
                })
        });
        dialog
            .title("Choose how to load this file")
            .w(px(640.))
            .child(
                div()
                    .id("specs")
                    .max_h(px(420.))
                    .overflow_y_scroll()
                    .text_sm()
                    .children(choices),
            )
    });
}

pub fn analysis_dialog(
    session: Entity<Session>,
    options: Vec<AnalysisOption>,
    window: &mut Window,
    cx: &mut App,
) {
    let enabled: Rc<Vec<Cell<bool>>> = Rc::new(
        options
            .iter()
            .map(|option| Cell::new(option.enabled))
            .collect(),
    );
    let options = Rc::new(options);
    window.open_dialog(cx, move |dialog, _, _| {
        let boxes = options.iter().enumerate().map(|(index, option)| {
            let enabled = enabled.clone();
            Checkbox::new(("analyzer", index))
                .label(option.name.clone())
                .checked(enabled[index].get())
                .when_some(option.description.clone(), |checkbox, text| {
                    checkbox.tooltip(text)
                })
                .on_change(move |checked, window, _| {
                    enabled[index].set(*checked);
                    window.refresh();
                })
        });
        let (session, options, enabled) = (session.clone(), options.clone(), enabled.clone());
        dialog
            .title("Analyze this program?")
            .w(px(560.))
            .child(
                div()
                    .id("analyzers")
                    .v_flex()
                    .gap_1()
                    .max_h(px(440.))
                    .overflow_y_scroll()
                    .children(boxes),
            )
            .footer(
                DialogFooter::new()
                    .child(
                        Button::new("later")
                            .label("Not now")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                    )
                    .child(Button::new("analyze").primary().label("Analyze").on_click(
                        move |_, window, cx| {
                            window.close_dialog(cx);
                            let chosen: Map<String, Value> = options
                                .iter()
                                .zip(enabled.iter())
                                .map(|(option, on)| (option.name.clone(), on.get().into()))
                                .collect();
                            session.update(cx, |s, cx| s.analyze(chosen.into(), cx));
                        },
                    )),
            )
    });
}

/// Asks what to look for. Without `all`, the first place behind the cursor is shown.
pub fn search_dialog(session: Entity<Session>, what: Search, window: &mut Window, cx: &mut App) {
    let last = session.read(cx).last_search(Some(what)).cloned();
    let last = last.unwrap_or_else(|| Wanted::next(what));
    let input = cx.new(|cx| InputState::new(window, cx).default_value(last.text.clone()));
    let choices: Rc<[Cell<bool>; 3]> = Rc::new([
        Cell::new(last.exact_case),
        Cell::new(last.regex),
        Cell::new(false),
    ]);
    let first_time = Cell::new(true);
    let (title, hint) = match what {
        Search::Bytes => (
            "Binary search",
            "Bytes in hexadecimal, such as 48 8B ?? 05, where ?? is any byte. A text goes in \
             quotes: \"MZ\"",
        ),
        Search::Number => (
            "Search for immediate value",
            "64, 0x40 or 40h. It is found in instructions and in data",
        ),
        _ => (
            "Text search",
            "Looks at names, comments, instructions and data, as the listing shows them",
        ),
    };
    window.open_dialog(cx, move |dialog, window, cx| {
        if first_time.replace(false) {
            input.update(cx, |input, cx| {
                input.focus(window, cx);
                input.select_all(window, cx);
            });
        }
        let search = {
            let (session, input, choices) = (session.clone(), input.clone(), choices.clone());
            move |window: &mut Window, cx: &mut App| {
                let text = input.read(cx).value().trim().to_string();
                if text.is_empty() {
                    return;
                }
                let wanted = Wanted {
                    what,
                    text,
                    exact_case: choices[0].get(),
                    regex: choices[1].get(),
                };
                let all = choices[2].get();
                window.close_dialog(cx);
                session.update(cx, |session, cx| {
                    if all {
                        session.find_all(wanted, cx);
                    } else {
                        session.find_next(wanted, cx);
                    }
                });
            }
        };
        let choice = |index: usize, label: &'static str| {
            let choices = choices.clone();
            Checkbox::new(("choice", index))
                .label(label)
                .checked(choices[index].get())
                .on_change(move |on, window, _| {
                    choices[index].set(*on);
                    window.refresh();
                })
        };
        let on_enter = search.clone();
        dialog
            .title(title)
            .child(
                div()
                    .v_flex()
                    .gap_3()
                    .child(Input::new(&input))
                    .when(what == Search::Text, |form| {
                        form.child(choice(0, "Case-sensitive"))
                            .child(choice(1, "Regular expression"))
                    })
                    .child(choice(2, "Find all occurrences"))
                    .child(small_print(hint, cx)),
            )
            .on_ok(move |_, window, cx| {
                on_enter(window, cx);
                false
            })
            .footer(ok_buttons("Search", search))
    });
}

pub fn about(engine: String, window: &mut Window, cx: &mut App) {
    let version = option_env!("RUSTGHIDRA_VERSION").unwrap_or("built from source");
    window.open_dialog(cx, move |dialog, _, _| {
        dialog.title("RustGhidra").child(
            div()
                .v_flex()
                .gap_1()
                .text_sm()
                .child(format!("Version: {version}"))
                .child(format!("Engine: Ghidra {engine}"))
                .child("github.com/jynxzio5/RustGhidra"),
        )
    });
}

/// Cancel, and a button that goes on.
fn ok_buttons(
    accept: &'static str,
    submit: impl Fn(&mut Window, &mut App) + 'static,
) -> DialogFooter {
    DialogFooter::new()
        .child(
            Button::new("cancel")
                .label("Cancel")
                .on_click(|_, window, cx| window.close_dialog(cx)),
        )
        .child(
            Button::new("accept")
                .primary()
                .label(accept)
                .on_click(move |_, window, cx| submit(window, cx)),
        )
}

/// Lets someone pick a row of a list, and goes on with where it leads.
pub fn choose(
    title: SharedString,
    kind: TableKind,
    subject: Option<SharedString>,
    session: Entity<Session>,
    window: &mut Window,
    cx: &mut App,
    then: impl Fn(SharedString, &mut Window, &mut App) + 'static,
) {
    let table = cx.new(|cx| TablePanel::chooser(kind, subject, session, window, cx));
    let then = Rc::new(then);
    // The dialog has to be there first, so that the keyboard returns to where it was.
    let first_time = Cell::new(true);
    window.open_dialog(cx, move |dialog, window, cx| {
        if first_time.replace(false) {
            table.update(cx, |table, cx| table.focus_filter(window, cx));
        }
        let take = {
            let (table, then) = (table.clone(), then.clone());
            move |window: &mut Window, cx: &mut App| {
                if let Some(choice) = table.read(cx).choice(cx) {
                    window.close_dialog(cx);
                    then(choice, window, cx);
                }
            }
        };
        let (on_enter, on_choice) = (take.clone(), take.clone());
        let (up, down) = (table.clone(), table.clone());
        dialog
            .title(title.clone())
            .w(px(900.))
            .child(
                div()
                    .key_context("Chooser")
                    .h(px(430.))
                    .on_action(move |_: &Choice, window, cx| on_choice(window, cx))
                    .on_action(move |_: &CursorUp, _, cx| {
                        up.update(cx, |table, cx| table.move_choice(-1, cx));
                    })
                    .on_action(move |_: &CursorDown, _, cx| {
                        down.update(cx, |table, cx| table.move_choice(1, cx));
                    })
                    .child(table.clone()),
            )
            .on_ok(move |_, window, cx| {
                on_enter(window, cx);
                false
            })
            .footer(ok_buttons("OK", take))
    });
}

/// Asks before a program runs, because debugging it does everything that it does.
pub fn start_dialog(
    start: Start,
    window: &mut Window,
    cx: &mut App,
    then: impl Fn(Start, &mut Window, &mut App) -> Result<(), String> + 'static,
) {
    let mut field =
        |text: &str| cx.new(|cx| InputState::new(window, cx).default_value(text.to_string()));
    let fields = [
        ("Application", field(&start.application)),
        ("Input file", field(&start.studied)),
        ("Directory", field(&start.folder)),
        ("Parameters", field(&start.arguments)),
    ];
    let problem: Rc<Cell<Option<SharedString>>> = Rc::default();
    let first_time = Cell::new(true);
    let then = Rc::new(then);
    window.open_dialog(cx, move |dialog, window, cx| {
        if first_time.replace(false) {
            fields[3].1.update(cx, |field, cx| field.focus(window, cx));
        }
        let begin = {
            let (fields, then, problem) = (fields.clone(), then.clone(), problem.clone());
            move |window: &mut Window, cx: &mut App| {
                let text = |index: usize| fields[index].1.read(cx).value().trim().to_string();
                let start = Start {
                    application: text(0),
                    studied: text(1),
                    folder: text(2),
                    arguments: text(3),
                };
                match then(start, window, cx) {
                    Ok(()) => window.close_dialog(cx),
                    Err(text) => {
                        problem.set(Some(text.into()));
                        window.refresh();
                    }
                }
            }
        };
        let shown = problem.take();
        problem.set(shown.clone());
        let on_enter = begin.clone();
        dialog
            .title("Start the debugger")
            .w(px(640.))
            .child(
                div()
                    .v_flex()
                    .gap_3()
                    .child(div().text_sm().child(
                        "Debugging runs the program on this computer, with everything that it does. \
                         Do not start one that could be harmful.",
                    ))
                    .children(fields.iter().map(|(name, field)| {
                        h_flex()
                            .gap_2()
                            .child(div().w(px(90.)).flex_none().text_sm().child(*name))
                            .child(div().flex_1().child(Input::new(field)))
                    }))
                    .children(shown.map(|text| {
                        div().text_sm().text_color(cx.theme().danger).child(text)
                    })),
            )
            .on_ok(move |_, window, cx| {
                on_enter(window, cx);
                false
            })
            .footer(ok_buttons("Start", begin))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_keep_an_argument_together() {
        assert_eq!(split_arguments("  one two "), ["one", "two"]);
        assert_eq!(
            split_arguments(r#"0x10 "two words" """#),
            ["0x10", "two words", ""]
        );
        assert_eq!(split_arguments(r#"C:\a\"b c".txt"#), [r"C:\a\b c.txt"]);
        assert!(split_arguments("  ").is_empty());
    }
}
