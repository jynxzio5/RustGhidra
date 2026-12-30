//! What is around the views: the menus, the toolbar and the status bar.

use gpui::{
    Action, AnyElement, Context, IntoElement, ParentElement, SharedString, Styled, Window, div,
    img, prelude::FluentBuilder, px,
};
use gpui_component::{
    ActiveTheme, Disableable, Icon, Sizable, StyledExt, TitleBar,
    button::{Button, ButtonVariants},
    h_flex,
    input::Input,
    menu::{DropdownMenu, PopupMenu},
    progress::Progress,
};

use super::{LOGO, Workspace};
use crate::{
    actions::*,
    panels::TableKind,
    session::{Direction, Phase},
    settings::{Settings, Style},
    views::View,
};

/// What the menus have to know to say what is possible now.
#[derive(Clone)]
struct Now {
    style: Style,
    settings: Settings,
    idle: bool,
    has_project: bool,
    /// Whether a program is open.
    open: bool,
    changed: bool,
    back: bool,
    forward: bool,
    undo: Option<SharedString>,
    redo: Option<SharedString>,
    /// Whether a program is being debugged, and whether it stands still.
    debugging: bool,
    stopped: bool,
}

fn labelled(verb: &str, name: Option<&str>) -> SharedString {
    match name {
        Some(name) if !name.is_empty() => format!("{verb} {}", name.to_lowercase()).into(),
        _ => verb.to_string().into(),
    }
}

type Entry = (&'static str, Box<dyn Action>, bool);
type Menu = Box<dyn Fn(PopupMenu, &mut Window, &mut Context<PopupMenu>) -> PopupMenu>;

/// Adds entries to a menu, with a line where there is `None`.
fn add(menu: PopupMenu, entries: Vec<Option<Entry>>) -> PopupMenu {
    entries.into_iter().fold(menu, |menu, entry| match entry {
        None => menu.separator(),
        Some((label, action, enabled)) => menu.menu_with_enable(label, action, enabled),
    })
}

fn entry(label: &'static str, action: impl Action, enabled: bool) -> Option<Entry> {
    Some((label, Box::new(action), enabled))
}

fn undo_entries(menu: PopupMenu, now: &Now) -> PopupMenu {
    let label = |name: &Option<SharedString>, verb| labelled(verb, name.as_deref());
    menu.menu_with_enable(label(&now.undo, "Undo"), Box::new(Undo), now.undo.is_some())
        .menu_with_enable(label(&now.redo, "Redo"), Box::new(Redo), now.redo.is_some())
        .separator()
}

fn debugger_menu(menu: PopupMenu, now: &Now) -> PopupMenu {
    let Now {
        open,
        debugging,
        stopped,
        ..
    } = *now;
    let start = if debugging {
        "Continue process"
    } else {
        "Start process…"
    };
    let off = open && !debugging;
    add(
        menu,
        vec![
            entry(start, StartOrContinue, off || stopped),
            entry("Attach to process…", AttachProcess, off),
            entry("Pause process", PauseProcess, debugging && !stopped),
            entry("Terminate process", TerminateProcess, debugging),
            entry("Detach from process", DetachProcess, debugging),
            None,
            entry("Step into", StepInto, off || stopped),
            entry("Step over", StepOver, off || stopped),
            entry("Run until return", StepOut, stopped),
            entry("Run to cursor", RunToCursor, off || stopped),
            entry("Go to the current instruction", ShowInstruction, stopped),
            None,
            entry("Add or delete breakpoint", ToggleBreakpoint, open),
        ],
    )
}

/// A check mark for each setting that both styles have in a menu.
fn setting_entries(menu: PopupMenu, now: &Now) -> PopupMenu {
    let ida = now.style == Style::Ida;
    menu.menu_with_check("IDA style", ida, Box::new(SwitchStyle))
        .menu_with_check("Light colors", now.settings.light, Box::new(SwitchLight))
        .when(ida, |menu| {
            menu.menu_with_check(
                "Opcode bytes",
                now.settings.opcode_bytes,
                Box::new(SwitchOpcodeBytes),
            )
        })
}

fn file_menu(menu: PopupMenu, now: &Now) -> PopupMenu {
    let (idle, ida) = (now.idle, now.style == Style::Ida);
    let (load, quit) = if ida {
        ("Load file…", "Exit")
    } else {
        ("Import file…", "Quit")
    };
    add(
        menu,
        vec![
            entry("New project…", NewProject, idle),
            entry("Open project…", OpenProject, idle),
            None,
            entry(load, ImportFile, idle && now.has_project),
            entry("Save", Save, idle && now.changed),
            entry("Save patched file…", SavePatchedFile, idle && now.open),
            None,
            entry("New script…", NewScript, true),
            entry("Scripts", Show(View::Table(TableKind::Scripts)), true),
            None,
            entry(quit, Quit, true),
        ],
    )
}

fn help_menu(menu: PopupMenu, now: &Now) -> PopupMenu {
    let look = now.settings.check_for_updates;
    menu.menu("Shortcuts on the web…", Box::new(ShowManual))
        .separator()
        .menu("Check for updates", Box::new(CheckForUpdates))
        .menu_with_check(
            "Check for updates at the start",
            look,
            Box::new(SwitchUpdateCheck),
        )
        .separator()
        .menu("About RustGhidra…", Box::new(ShowAbout))
}

fn standard_menus(now: Now) -> Vec<(&'static str, Menu)> {
    let with = |make: fn(PopupMenu, &Now) -> PopupMenu| {
        let now = now.clone();
        Box::new(
            move |menu: PopupMenu, _: &mut Window, _: &mut Context<PopupMenu>| make(menu, &now),
        ) as Menu
    };
    vec![
        ("File", with(file_menu)),
        (
            "Edit",
            with(|menu, now| {
                let open = now.open;
                add(
                    undo_entries(menu, now),
                    vec![
                        entry("Rename or add label…", Rename, open),
                        entry("Edit comment…", EditComment, open),
                        entry("Set type or signature…", SetType, open),
                        entry("New type…", NewType, open),
                        None,
                        entry("Make code", MakeCode, open),
                        entry("Make data", MakeData(None), open),
                        entry("Make address", MakeData(Some("offset")), open),
                        entry("Make text", MakeString, open),
                        entry("Make array…", MakeArray, open),
                        entry("Undefine", Undefine, open),
                        entry("Make function", MakeFunction, open),
                        entry("Remove function", DeleteFunction, open),
                        entry("Decimal or hexadecimal number", WriteNumber("toggle"), open),
                        None,
                        entry("Patch instruction…", PatchCode, open),
                        entry("Patch bytes…", PatchBytes, open),
                    ],
                )
            }),
        ),
        (
            "Navigate",
            with(|menu, now| {
                let open = now.open;
                add(
                    menu,
                    vec![
                        entry("Go to…", GoTo, open),
                        entry("Back", GoBack, now.back),
                        entry("Forward", GoForward, now.forward),
                        None,
                        entry("Find text…", Find(Search::Text), open),
                        entry("Find bytes…", Find(Search::Bytes), open),
                        entry("Find number…", Find(Search::Number), open),
                        entry("Find next", FindNext(None), open),
                        None,
                        entry("Show references", ShowReferences, open),
                        entry("Assembly or graph", ToggleGraph, open),
                    ],
                )
            }),
        ),
        (
            "View",
            with(|menu, now| {
                let menu = setting_entries(menu, now).separator();
                let menu = view_entries(menu, now.style, |_| true);
                add(
                    menu,
                    vec![None, entry("Reset the layout", ResetDesktop, true)],
                )
            }),
        ),
        (
            "Analysis",
            with(|menu, now| {
                let idle = now.idle;
                add(
                    menu,
                    vec![
                        entry("Analyze…", Analyze, idle && now.open),
                        entry("Recover C++ classes", RecoverClasses, idle && now.open),
                        entry("Stop current job", CancelJob, !idle),
                    ],
                )
            }),
        ),
        ("Debug", with(debugger_menu)),
        ("Help", with(help_menu)),
    ]
}

fn view_entries(menu: PopupMenu, style: Style, wanted: fn(View) -> bool) -> PopupMenu {
    View::ALL
        .into_iter()
        .filter(|&view| view.is_in(style) && wanted(view))
        .fold(menu, |menu, view| {
            menu.menu(view.title(style), Box::new(Show(view)))
        })
}

/// The menus that someone who knows IDA expects, with the entries that there is something for.
fn ida_menus(now: Now) -> Vec<(&'static str, Menu)> {
    let with = |make: fn(PopupMenu, &Now, &mut Window, &mut Context<PopupMenu>) -> PopupMenu| {
        let now = now.clone();
        Box::new(
            move |menu: PopupMenu, window: &mut Window, cx: &mut Context<PopupMenu>| {
                make(menu, &now, window, cx)
            },
        ) as Menu
    };
    vec![
        ("File", with(|menu, now, _, _| file_menu(menu, now))),
        (
            "Edit",
            with(|menu, now, window, cx| {
                let open = now.open;
                let menu = add(
                    undo_entries(menu, now),
                    vec![
                        entry("Export data…", SaveData, open),
                        None,
                        entry("Code", MakeCode, open),
                        entry("Data", MakeData(None), open),
                        entry("String", MakeString, open),
                        entry("Array…", MakeArray, open),
                        entry("Undefine", Undefine, open),
                        entry("Rename…", Rename, open),
                        None,
                    ],
                );
                menu.submenu("Operand type", window, cx, move |menu, _, _| {
                    add(
                        menu,
                        vec![
                            entry("Offset", MakeData(Some("offset")), open),
                            None,
                            entry("Hexadecimal", WriteNumber("hex"), open),
                            entry("Decimal", WriteNumber("toggle"), open),
                            entry("Binary", WriteNumber("binary"), open),
                            entry("Character", WriteNumber("character"), open),
                        ],
                    )
                })
                .submenu("Comments", window, cx, move |menu, _, _| {
                    add(menu, vec![entry("Enter comment…", EditComment, open)])
                })
                .submenu("Functions", window, cx, move |menu, _, _| {
                    add(
                        menu,
                        vec![
                            entry("Create function", MakeFunction, open),
                            entry("Delete function", DeleteFunction, open),
                            entry("Set type…", SetType, open),
                        ],
                    )
                })
                .submenu("Patch program", window, cx, move |menu, _, _| {
                    add(
                        menu,
                        vec![
                            entry("Change byte…", PatchBytes, open),
                            entry("Assemble…", PatchCode, open),
                            entry("Patched bytes", Show(View::Table(TableKind::Patches)), open),
                            entry("Apply patches to a new file…", SavePatchedFile, open),
                        ],
                    )
                })
            }),
        ),
        (
            "Jump",
            with(|menu, now, _, _| {
                let open = now.open;
                add(
                    menu,
                    vec![
                        entry("Jump to previous position", GoBack, now.back),
                        entry("Jump to next position", GoForward, now.forward),
                        None,
                        entry("Jump to address…", GoTo, open),
                        entry("Jump by name…", Choose(TableKind::Symbols), open),
                        entry("Jump to function…", Choose(TableKind::Functions), open),
                        entry("Jump to segment…", Choose(TableKind::Segments), open),
                        entry("List cross references to…", ShowReferences, open),
                        entry("Jump to entry point…", Choose(TableKind::Exports), open),
                    ],
                )
            }),
        ),
        (
            "Search",
            with(|menu, now, _, _| {
                let open = now.open;
                let next = |label, what| entry(label, FindNext(Some(what)), open);
                add(
                    menu,
                    vec![
                        next("Next code", Search::Code),
                        next("Next data", Search::Data),
                        next("Next unexplored", Search::Unexplored),
                        None,
                        entry("Immediate value…", Find(Search::Number), open),
                        next("Next immediate value", Search::Number),
                        entry("Text…", Find(Search::Text), open),
                        next("Next text", Search::Text),
                        entry("Sequence of bytes…", Find(Search::Bytes), open),
                        next("Next sequence of bytes", Search::Bytes),
                    ],
                )
            }),
        ),
        (
            "View",
            with(|menu, now, window, cx| {
                let open = now.open;
                let menu = menu.submenu("Open subviews", window, cx, |menu, _, _| {
                    let menu = add(
                        menu,
                        vec![
                            entry("Disassembly", Show(View::Code), true),
                            entry("Generate pseudocode", Show(View::Decompiler), true),
                            None,
                        ],
                    );
                    view_entries(menu, Style::Ida, |view| {
                        !View::CODE.contains(&view) && !view.is_for_debugging()
                    })
                });
                add(
                    menu,
                    vec![
                        entry("Graph overview", Show(View::Overview), true),
                        entry("Text or graph", ToggleGraph, open),
                        None,
                        entry("Hide or unhide", ToggleFold, open),
                        entry("Hide all", FoldAll, open),
                        entry("Unhide all", UnfoldAll, open),
                    ],
                )
            }),
        ),
        (
            "Debugger",
            with(|menu, now, window, cx| {
                let menu = menu.submenu("Debugger windows", window, cx, |menu, _, _| {
                    let menu = view_entries(menu, Style::Ida, View::is_for_debugging);
                    let points = View::Table(TableKind::Breakpoints);
                    menu.menu("Breakpoint list", Box::new(Show(points)))
                });
                debugger_menu(menu.separator(), now)
            }),
        ),
        (
            "Options",
            with(|menu, now, _, _| {
                let idle = now.idle;
                add(
                    setting_entries(menu, now),
                    vec![
                        None,
                        entry("Analyze program…", Analyze, idle && now.open),
                        entry("Recover C++ classes", RecoverClasses, idle && now.open),
                        entry("Stop current job", CancelJob, !idle),
                    ],
                )
            }),
        ),
        (
            "Windows",
            with(|menu, now, _, _| {
                let menu = add(
                    menu,
                    vec![
                        entry("Reset desktop", ResetDesktop, true),
                        entry("Close window", CloseView, true),
                        None,
                    ],
                );
                view_entries(menu, now.style, |view| {
                    use TableKind::*;
                    matches!(
                        view,
                        View::Table(Functions | Types | Imports | Exports)
                            | View::Code
                            | View::Decompiler
                            | View::Bytes
                            | View::Output
                            | View::Project
                    )
                })
            }),
        ),
        ("Help", with(|menu, now, _, _| help_menu(menu, now))),
    ]
}

/// One of the pictures that come with the user interface library.
fn picture(name: &str) -> Icon {
    Icon::default().path(format!("icons/{name}.svg"))
}

impl Workspace {
    fn now(&self, cx: &Context<Self>) -> Now {
        let session = self.session.read(cx);
        let debugging = session.debugging.read(cx);
        let edit = &session.edit;
        let name = |possible: bool, name: &Option<String>| {
            possible.then(|| SharedString::from(name.clone().unwrap_or_default()))
        };
        Now {
            style: Style::of(cx),
            settings: cx.global::<Settings>().clone(),
            idle: session.is_idle(),
            has_project: session.project.is_some(),
            open: session.program.is_some(),
            changed: edit.changed,
            back: session.can_go(Direction::Back),
            forward: session.can_go(Direction::Forward),
            undo: name(edit.can_undo, &edit.undo_name),
            redo: name(edit.can_redo, &edit.redo_name),
            debugging: debugging.is_on(),
            stopped: debugging.stop().is_some(),
        }
    }

    pub(super) fn render_title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let now = self.now(cx);
        let ida = now.style == Style::Ida;
        let menus = if ida {
            ida_menus(now)
        } else {
            standard_menus(now)
        };
        let menus = menus.into_iter().map(|(name, menu)| {
            let code = self.last_code.clone();
            Button::new(name)
                .label(name)
                .ghost()
                .xsmall()
                .dropdown_menu(move |list, window, cx| {
                    // Closing a view is about the one that has the keyboard, not about code.
                    let list = if name == "Windows" {
                        list
                    } else {
                        list.action_context(code.clone())
                    };
                    menu(list, window, cx)
                })
        });
        let file = self.session.read(cx).program.as_ref().filter(|_| ida);
        let file = file.map(|program| {
            let path = program.executable_path.as_deref().unwrap_or_default();
            let changed = if self.session.read(cx).edit.changed {
                " (unsaved)"
            } else {
                ""
            };
            let path = path.trim_start_matches('/');
            format!("{}{changed}  {path}", program.name)
        });
        TitleBar::new().child(
            h_flex()
                .flex_1()
                .pr_2()
                .gap_1()
                .child(img(LOGO.clone()).size(px(20.)))
                .child(
                    div()
                        .pl_1()
                        .pr_3()
                        .text_sm()
                        .font_semibold()
                        .text_color(cx.theme().primary)
                        .child("RustGhidra"),
                )
                .children(menus)
                .children(file.map(|file| {
                    div()
                        .pl_6()
                        .max_w(px(620.))
                        .truncate()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child(file)
                }))
                .child(div().flex_1())
                .children(self.render_update_button(cx)),
        )
    }

    pub(super) fn render_toolbar(&self, cx: &mut Context<Self>) -> AnyElement {
        match Style::of(cx) {
            Style::Standard => self.render_standard_toolbar(cx).into_any_element(),
            Style::Ida => self.render_ida_toolbar(cx).into_any_element(),
        }
    }

    fn render_standard_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let now = self.now(cx);
        let session = self.session.read(cx);
        h_flex()
            .px_2()
            .py_1()
            .gap_1()
            .border_b_1()
            .border_color(cx.theme().border)
            .child(tool("arrow-left", "Back (Alt+Left)", GoBack, now.back))
            .child(tool(
                "arrow-right",
                "Forward (Alt+Right)",
                GoForward,
                now.forward,
            ))
            .child(div().w(px(320.)).child(Input::new(&self.go_to).small()))
            .children(debugger_tools(&now, cx))
            .child(div().flex_1())
            .children(session.program.as_ref().map(|program| {
                div()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child(format!(
                        "{}{}  ·  {}  ·  {}",
                        program.name,
                        if session.edit.changed {
                            " (unsaved)"
                        } else {
                            ""
                        },
                        program.language,
                        program.format.as_deref().unwrap_or("unknown format"),
                    ))
            }))
    }

    /// The tools in the order that IDA has them in.
    fn render_ida_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let now = self.now(cx);
        let open = now.open;
        let line = || {
            div()
                .w(px(1.))
                .h(px(18.))
                .mx_1()
                .bg(cx.theme().border)
                .into_any_element()
        };
        let points = View::Table(TableKind::Breakpoints);
        let tools = vec![
            tool(
                "folder-open",
                "Open project (Ctrl+O)",
                OpenProject,
                now.idle,
            ),
            tool("save", "Save (Ctrl+W)", Save, now.idle && now.changed),
            line(),
            tool(
                "arrow-left",
                "Jump to previous position (Esc)",
                GoBack,
                now.back,
            ),
            tool(
                "arrow-right",
                "Jump to next position (Ctrl+Enter)",
                GoForward,
                now.forward,
            ),
            line(),
            tool(
                "hash",
                "Search for immediate value (Alt+I)",
                Find(Search::Number),
                open,
            ),
            tool("type", "Search for text (Alt+T)", Find(Search::Text), open),
            tool(
                "binary",
                "Search for bytes (Alt+B)",
                Find(Search::Bytes),
                open,
            ),
            line(),
            tool("corner-down-right", "Jump to address (G)", GoTo, open),
            tool("text-cursor-input", "Rename (N)", Rename, open),
            line(),
            tool("workflow", "Text or graph (Space)", ToggleGraph, open),
            tool(
                "file-code",
                "Generate pseudocode (F5)",
                Show(View::Decompiler),
                open,
            ),
            line(),
            tool("code", "Make code (C)", MakeCode, open),
            tool("database", "Make data (D)", MakeData(None), open),
            tool("text-quote", "Make string (A)", MakeString, open),
            tool("brackets", "Make array (*)", MakeArray, open),
            tool("square-function", "Create function (P)", MakeFunction, open),
            tool("pencil", "Edit comment (;)", EditComment, open),
            tool("eraser", "Undefine (U)", Undefine, open),
            line(),
        ];
        h_flex()
            .px_2()
            .py_0p5()
            .gap_0p5()
            .bg(cx.theme().title_bar)
            .border_b_1()
            .border_color(cx.theme().border)
            .children(tools)
            .children(debugger_tools(&now, cx))
            .child(line())
            .child(tool(
                "list",
                "Breakpoint list (Ctrl+Alt+B)",
                Show(points),
                open,
            ))
            .child(tool(
                "circle-dot",
                "Add or delete breakpoint (F2)",
                ToggleBreakpoint,
                open,
            ))
    }

    pub(super) fn render_status_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let session = self.session.read(cx);
        let theme = cx.theme();
        let ida = Style::of(cx) == Style::Ida;
        let muted = theme.muted_foreground;
        let (text, color) = match (&session.phase, &session.job) {
            (Phase::Starting, _) => ("Starting the engine…".into(), muted),
            (Phase::Failed(reason), _) => (reason.clone(), theme.danger),
            (Phase::Ready(_), Some(_)) if ida => ("AU: working".into(), theme.foreground),
            (Phase::Ready(_), None) if ida => ("AU: idle".into(), theme.foreground),
            (Phase::Ready(info), _) => (format!("Engine {} ready", info.version).into(), muted),
        };
        let debugging = session.debugging.read(cx);
        let process = match (debugging.is_on(), debugging.stop().is_some()) {
            (false, _) => None,
            (true, true) => Some("Debugger: suspended"),
            (true, false) => Some("Debugger: running"),
        };
        h_flex()
            .h(px(26.))
            .px_3()
            .gap_4()
            .text_xs()
            .bg(theme.status_bar)
            .border_t_1()
            .border_color(theme.status_bar_border)
            .child(div().text_color(color).child(text))
            // The way that searches go.
            .children(ida.then_some("Down"))
            .children(process)
            .child(div().flex_1())
            .children(self.render_update_progress(cx))
            .children(session.job.as_ref().map(|job| {
                let detail = job.progress.message.clone().unwrap_or_default();
                let bar = Progress::new("job").w(px(140.));
                h_flex()
                    .gap_2()
                    .child(job.title.clone())
                    .child(
                        div()
                            .max_w(px(420.))
                            .truncate()
                            .text_color(theme.muted_foreground)
                            .child(detail),
                    )
                    .child(match job.progress.fraction() {
                        Some(fraction) => bar.value(fraction * 100.),
                        None => bar.loading(true),
                    })
                    .child(
                        Button::new("stop")
                            .xsmall()
                            .ghost()
                            .label(if job.cancelling {
                                "Stopping…"
                            } else {
                                "Stop"
                            })
                            .disabled(job.cancelling)
                            .on_click(|_, window, cx| {
                                window.dispatch_action(Box::new(CancelJob), cx);
                            }),
                    )
            }))
            .children(
                session
                    .cursor()
                    .map(|address| session.look(cx).address(address)),
            )
    }
}

fn tool(
    icon: &'static str,
    tip: &'static str,
    action: impl Action + Clone,
    enabled: bool,
) -> AnyElement {
    Button::new(tip)
        .icon(picture(icon))
        .ghost()
        .small()
        .tooltip(tip)
        .disabled(!enabled)
        .on_click(move |_, window, cx| window.dispatch_action(Box::new(action.clone()), cx))
        .into_any_element()
}

/// The buttons to run a program, with the ones for single steps while there is one.
fn debugger_tools(now: &Now, cx: &Context<Workspace>) -> Vec<AnyElement> {
    let Now {
        open,
        debugging,
        stopped,
        ..
    } = *now;
    let off = open && !debugging;
    let mut tools = vec![
        tool(
            "play",
            "Start or continue process (F9)",
            StartOrContinue,
            off || stopped,
        ),
        tool(
            "pause",
            "Pause process",
            PauseProcess,
            debugging && !stopped,
        ),
        tool(
            "square",
            "Terminate process (Ctrl+F2)",
            TerminateProcess,
            debugging,
        ),
    ];
    if debugging {
        tools.extend([
            tool("arrow-down-to-dot", "Step into (F7)", StepInto, stopped),
            tool("redo-dot", "Step over (F8)", StepOver, stopped),
            tool(
                "arrow-up-from-dot",
                "Run until return (Ctrl+F7)",
                StepOut,
                stopped,
            ),
        ]);
    }
    let name = if debugger::is_supported() {
        "Local Windows debugger"
    } else {
        "No debugger"
    };
    tools.push(
        div()
            .ml_1()
            .px_2()
            .rounded_sm()
            .border_1()
            .border_color(cx.theme().border)
            .text_xs()
            .child(name)
            .into_any_element(),
    );
    tools
}
