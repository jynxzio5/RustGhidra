//! The main window: menus, toolbar, docked panels, status bar, and the dialogs they lead to.

use std::{
    cell::Cell,
    path::PathBuf,
    rc::Rc,
    sync::{Arc, LazyLock},
};

use engine::{
    AnalysisOption, DataItem, ListingPage, LoadSpec, NumberAt, Patchable, RowKind, Script, TypeAt,
    TypeSource,
};
use gpui::{
    App, AppContext, ClipboardItem, Context, Entity, FocusHandle, Focusable, Image, ImageFormat,
    InteractiveElement, IntoElement, ParentElement, PathPromptOptions, Render, SharedString,
    StatefulInteractiveElement, Styled, TaskExt, Window, div, img, prelude::FluentBuilder, px,
};
use gpui_component::{
    ActiveTheme, Disableable, IconName, Sizable, StyledExt, TitleBar, WindowExt,
    button::{Button, ButtonVariants},
    checkbox::Checkbox,
    dialog::DialogFooter,
    dock::{
        BasePanelView, DockArea, DockLayout, DockPlacement, DockSkin, PaneRef, Panel, PanelId,
        panel_handle,
    },
    h_flex,
    input::{Editor, EditorState, Input, InputEvent, InputState},
    menu::DropdownMenu,
    notification::Notification,
    progress::Progress,
};
use serde_json::{Map, Value, json};

use crate::{
    actions::*,
    panels::{
        Band, DecompilerPanel, GraphPanel, HexPanel, ListingPanel, OutputPanel, ProjectPanel,
        TableKind, TablePanel, Target,
    },
    session::{Direction, Level, NewName, Phase, Renamed, Session, SessionEvent, StartWith},
    settings::{Settings, Style},
    views::View,
};

/// Twice as large as it is shown, for screens with a high resolution.
static LOGO: LazyLock<Arc<Image>> = LazyLock::new(|| {
    let file = include_bytes!("../icon/titlebar.png");
    Arc::new(Image::from_bytes(ImageFormat::Png, file.to_vec()))
});

pub struct Workspace {
    session: Entity<Session>,
    focus: FocusHandle,
    dock: Entity<DockArea>,
    views: [Shown; View::ALL.len()],
    band: Entity<Band>,
    decompiler: Entity<DecompilerPanel>,
    references: Entity<TablePanel>,
    go_to: Entity<InputState>,
    /// Set once the user has said what to do with unsaved edits, so closing goes through.
    may_close: Rc<Cell<bool>>,
}

/// A view with what it takes to show it and to give it the keyboard.
struct Shown {
    view: View,
    panel: Arc<dyn BasePanelView>,
    id: PanelId,
    focus: FocusHandle,
}

impl Shown {
    fn new<P: Panel>(view: View, panel: &Entity<P>, cx: &App) -> Self {
        Self {
            view,
            // The handle is what lets the tab show the panel's own title.
            panel: panel_handle(panel.clone()),
            id: panel.entity_id().into(),
            focus: panel.read(cx).focus_handle(cx),
        }
    }
}

impl Workspace {
    pub fn new(start_with: StartWith, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let session = Session::new(start_with, cx);
        let listing = cx.new(|cx| ListingPanel::new(session.clone(), cx));
        let graph = cx.new(|cx| GraphPanel::new(session.clone(), cx));
        let decompiler = cx.new(|cx| DecompilerPanel::new(session.clone(), cx));
        let hex = cx.new(|cx| HexPanel::new(session.clone(), cx));
        let project = cx.new(|cx| ProjectPanel::new(session.clone(), cx));
        let output = cx.new(|cx| OutputPanel::new(session.clone(), window, cx));
        let references =
            cx.new(|cx| TablePanel::new(TableKind::References, session.clone(), window, cx));
        let band = cx.new(|cx| Band::new(session.clone(), cx));
        let views = View::ALL.map(|view| match view {
            View::Listing => Shown::new(view, &listing, cx),
            View::Graph => Shown::new(view, &graph, cx),
            View::Decompiler => Shown::new(view, &decompiler, cx),
            View::Bytes => Shown::new(view, &hex, cx),
            View::Project => Shown::new(view, &project, cx),
            View::Output => Shown::new(view, &output, cx),
            View::Table(TableKind::References) => Shown::new(view, &references, cx),
            View::Table(kind) => {
                let table = cx.new(|cx| TablePanel::new(kind, session.clone(), window, cx));
                Shown::new(view, &table, cx)
            }
        });
        let (dock, _skin) = DockSkin::dock_area("main", Some(1), window, cx);

        let go_to = cx.new(|cx| InputState::new(window, cx).placeholder("Go to address or symbol"));
        cx.subscribe_in(&go_to, window, |this, input, event, window, cx| {
            if let InputEvent::PressEnter { .. } = event {
                let text = input.read(cx).value().trim().to_string();
                if !text.is_empty() {
                    this.session
                        .update(cx, |session, cx| session.go_to(text, cx));
                    input.update(cx, |input, cx| input.set_value("", window, cx));
                    window.focus(&this.focus, cx);
                    if Style::of(cx) == Style::Ida {
                        this.show_code(window, cx);
                    }
                }
            }
        })
        .detach();
        cx.observe(&session, |_, _, cx| cx.notify()).detach();
        cx.subscribe_in(&session, window, Self::on_session_event)
            .detach();

        let may_close = Rc::new(Cell::new(false));
        let this = cx.weak_entity();
        let allowed = may_close.clone();
        window.on_window_should_close(cx, move |window, cx| {
            allowed.get()
                || this
                    .update(cx, |this, cx| this.try_close(window, cx))
                    .unwrap_or(true)
        });

        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        let this = Self {
            session,
            focus,
            dock,
            views,
            band,
            decompiler,
            references,
            go_to,
            may_close,
        };
        this.arrange(Style::of(cx), window, cx);
        this
    }

    //---- Views ------------------------------------------------------------------------------

    /// Puts every view in the place that it has in a style.
    fn arrange(&self, style: Style, window: &mut Window, cx: &mut Context<Self>) {
        use TableKind::*;
        let tabs = |views: &[View]| {
            views.iter().fold(DockLayout::tabs(), |tabs, &view| {
                tabs.panel_view(self.shown(view).panel.clone(), cx)
            })
        };
        let (left, left_width, center, bottom, bottom_height) = match style {
            Style::Standard => (
                DockLayout::v_split()
                    .child(tabs(&[View::Project]), Some(px(240.)))
                    .child(tabs(&[Functions, Symbols, Types].map(View::Table)), None),
                px(330.),
                DockLayout::h_split()
                    .child(tabs(&[View::Listing, View::Graph]), None)
                    .child(tabs(&[View::Decompiler]), Some(px(560.))),
                tabs(&[
                    View::Table(Strings),
                    View::Table(References),
                    View::Table(Segments),
                    View::Table(Imports),
                    View::Table(Exports),
                    View::Bytes,
                    View::Table(Patches),
                    View::Table(Scripts),
                    View::Output,
                ]),
                px(230.),
            ),
            Style::Ida => (
                DockLayout::v_split()
                    .child(tabs(&[View::Table(Functions)]), None)
                    .child(tabs(&[View::Project]), Some(px(170.))),
                px(330.),
                DockLayout::h_split().child(
                    tabs(&[
                        View::Listing,
                        View::Graph,
                        View::Decompiler,
                        View::Bytes,
                        View::Table(Types),
                        View::Table(Strings),
                        View::Table(Imports),
                        View::Table(Exports),
                        View::Table(Symbols),
                        View::Table(Segments),
                    ]),
                    None,
                ),
                tabs(&[
                    View::Output,
                    View::Table(References),
                    View::Table(Patches),
                    View::Table(Scripts),
                ]),
                px(170.),
            ),
        };
        self.dock.update(cx, |dock, cx| {
            dock.set_center(center, window, cx);
            dock.set_dock(DockPlacement::Left, left, window, cx);
            dock.set_dock_size(DockPlacement::Left, left_width, window, cx);
            dock.set_dock(DockPlacement::Bottom, bottom, window, cx);
            dock.set_dock_size(DockPlacement::Bottom, bottom_height, window, cx);
        });
    }

    fn shown(&self, view: View) -> &Shown {
        self.views
            .iter()
            .find(|shown| shown.view == view)
            .expect("every view is made at the start")
    }

    /// Brings a view to the front, without the keyboard.
    fn reveal(&self, view: View, window: &mut Window, cx: &mut Context<Self>) {
        let id = self.shown(view).id;
        self.dock.update(cx, |dock, cx| {
            for side in [DockPlacement::Left, DockPlacement::Bottom] {
                let has_it = dock
                    .layout(side)
                    .is_some_and(|tree| tree.find_panel_node(id).is_some());
                if has_it && !dock.is_dock_open(side) {
                    dock.toggle_dock(side, window, cx);
                }
            }
            dock.select_panel(id, window, cx);
        });
    }

    fn show(&self, view: View, window: &mut Window, cx: &mut Context<Self>) {
        self.reveal(view, window, cx);
        window.focus(&self.shown(view).focus, cx);
    }

    /// Whether a view is in front of the others in its place.
    fn is_in_front(&self, view: View, cx: &App) -> bool {
        let id = self.shown(view).id;
        let dock = self.dock.read(cx);
        let mut found = false;
        for side in [
            DockPlacement::Center,
            DockPlacement::Left,
            DockPlacement::Bottom,
        ] {
            if let Some(tree) = dock.layout(side) {
                tree.root().walk(&mut |node| {
                    if let PaneRef::Tabs { panels, active_ix } = node.kind() {
                        found |= panels.get(active_ix) == Some(&id);
                    }
                });
            }
        }
        found
    }

    /// Shows the place of the cursor: in the view that has the code now, or else in the listing.
    fn show_code(&self, window: &mut Window, cx: &mut Context<Self>) {
        let now = View::CODE
            .into_iter()
            .find(|&view| self.is_in_front(view, cx));
        self.show(now.unwrap_or(View::Listing), window, cx);
    }

    /// Switches between assembly and C code.
    fn toggle_code(&mut self, _: &ToggleCode, window: &mut Window, cx: &mut Context<Self>) {
        let in_decompiler = self
            .shown(View::Decompiler)
            .focus
            .contains_focused(window, cx);
        let view = if in_decompiler {
            View::Listing
        } else {
            View::Decompiler
        };
        self.show(view, window, cx);
    }

    /// Changes between our own style and that of IDA, and remembers it.
    fn switch_style(&mut self, _: &SwitchStyle, window: &mut Window, cx: &mut Context<Self>) {
        let style = match Style::of(cx) {
            Style::Standard => Style::Ida,
            Style::Ida => Style::Standard,
        };
        let settings = Settings { style };
        let saved = settings.save();
        cx.set_global(settings);
        bind_keys(style, cx);
        self.arrange(style, window, cx);
        self.session.update(cx, |session, cx| {
            session.use_style(cx);
            if let Err(error) = saved {
                let text = format!("The setting is on until you quit. Not saved: {error}");
                session.notice(Level::Error, text, cx);
            }
        });
        cx.notify();
    }

    fn on_session_event(
        &mut self,
        _: &Entity<Session>,
        event: &SessionEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            SessionEvent::Notice(level, text) => {
                let note = match level {
                    Level::Info => Notification::info(text.clone()),
                    Level::Error => Notification::error(text.clone()).autohide(false),
                };
                window.push_notification(note, cx);
            }
            SessionEvent::ProgramOpened => {
                let analyzed = self
                    .session
                    .read(cx)
                    .program
                    .as_ref()
                    .is_some_and(|info| info.analyzed);
                if !analyzed {
                    self.choose_analysis(window, cx);
                }
            }
            SessionEvent::LeftFunctions => {
                // There is only room for one of them in the IDA style.
                if Style::of(cx) == Style::Ida && self.is_in_front(View::Decompiler, cx) {
                    self.show(View::Listing, window, cx);
                }
            }
            _ => {}
        }
    }

    //---- Unsaved edits ----------------------------------------------------------------------

    /// Runs `then(save)`, first asking about unsaved edits if there are any.
    fn with_edits_settled(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        then: impl Fn(&mut Self, bool, &mut Window, &mut Context<Self>) + 'static,
    ) {
        if !self.session.read(cx).edit.changed {
            then(self, false, window, cx);
            return;
        }
        let name = self
            .session
            .read(cx)
            .program
            .as_ref()
            .map(|p| p.name.clone());
        let title = format!("Save changes to {}?", name.unwrap_or_default());
        let this = cx.weak_entity();
        let then = Rc::new(then);
        window.open_dialog(cx, move |dialog, _, _| {
            let choose = |save: bool| {
                let (this, then) = (this.clone(), then.clone());
                move |_: &gpui::ClickEvent, window: &mut Window, cx: &mut App| {
                    window.close_dialog(cx);
                    this.update(cx, |this, cx| then(this, save, window, cx))
                        .ok();
                }
            };
            dialog
                .title(title.clone())
                .child("Changes you do not save are lost.")
                .footer(
                    DialogFooter::new()
                        .child(
                            Button::new("cancel")
                                .label("Cancel")
                                .on_click(|_, window, cx| window.close_dialog(cx)),
                        )
                        .child(
                            Button::new("discard")
                                .label("Discard")
                                .on_click(choose(false)),
                        )
                        .child(
                            Button::new("save")
                                .primary()
                                .label("Save")
                                .on_click(choose(true)),
                        ),
                )
        });
    }

    /// Returns whether the window may close right now.
    fn try_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if !self.session.read(cx).edit.changed {
            self.session.update(cx, |session, _| session.shut_down());
            return true;
        }
        self.with_edits_settled(window, cx, |this, save, window, cx| {
            let session = this.session.read(cx);
            let settled = if save {
                session.request::<Value>("program.save", json!({}))
            } else {
                // Goes back to the last save, which is not in the program's own file yet.
                session.request::<Value>("program.close", json!({ "save": false }))
            };
            cx.spawn_in(window, async move |this, cx| {
                let settled = settled.await;
                this.update_in(cx, |this, window, cx| match settled {
                    Ok(_) => this.finish_closing(window, cx),
                    Err(_) if !save => this.finish_closing(window, cx),
                    // Keep the window, and the edits, if they could not be written.
                    Err(error) => this.session.update(cx, |session, cx| {
                        session.notice(Level::Error, format!("Not saved: {error}"), cx);
                    }),
                })
            })
            .detach_and_log_err(cx);
        });
        false
    }

    fn finish_closing(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.may_close.set(true);
        self.session.update(cx, |session, _| session.shut_down());
        window.remove_window();
    }

    fn quit(&mut self, _: &Quit, window: &mut Window, cx: &mut Context<Self>) {
        if self.try_close(window, cx) {
            window.remove_window();
        }
    }

    //---- Projects and files -----------------------------------------------------------------

    fn new_project(&mut self, _: &NewProject, window: &mut Window, cx: &mut Context<Self>) {
        self.with_edits_settled(window, cx, |_, save, window, cx| {
            let folder = std::env::home_dir().unwrap_or_default();
            let path = cx.prompt_for_new_path(&folder, Some("My project"));
            cx.spawn_in(window, async move |this, cx| {
                if let Some(path) = path.await?? {
                    this.update(cx, |this, cx| {
                        this.session
                            .update(cx, |s, cx| s.open_project_at(path, true, save, cx));
                    })?;
                }
                anyhow::Ok(())
            })
            .detach_and_log_err(cx);
        });
    }

    fn open_project(&mut self, _: &OpenProject, window: &mut Window, cx: &mut Context<Self>) {
        self.with_edits_settled(window, cx, |_, save, window, cx| {
            let paths = prompt_for_file("Choose a project's .gpr file", cx);
            cx.spawn_in(window, async move |this, cx| {
                let Some(path) = paths.await??.and_then(|paths| paths.into_iter().next()) else {
                    return anyhow::Ok(());
                };
                this.update(cx, |this, cx| {
                    this.session.update(cx, |session, cx| {
                        if path
                            .extension()
                            .is_some_and(|e| e.eq_ignore_ascii_case("gpr"))
                        {
                            session.open_project_at(path, false, save, cx);
                        } else {
                            session.notice(Level::Error, "Choose a file that ends in .gpr", cx);
                        }
                    });
                })
            })
            .detach_and_log_err(cx);
        });
    }

    fn import_file(&mut self, _: &ImportFile, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.read(cx).project.is_none() {
            self.session.update(cx, |session, cx| {
                session.notice(Level::Info, "Create or open a project first", cx);
            });
            return;
        }
        self.with_edits_settled(window, cx, |_, save, window, cx| {
            let paths = prompt_for_file("Choose a program to import", cx);
            cx.spawn_in(window, async move |this, cx| {
                let Some(path) = paths.await??.and_then(|paths| paths.into_iter().next()) else {
                    return anyhow::Ok(());
                };
                let file = path.to_string_lossy().into_owned();
                let probe = this.update(cx, |this, cx| {
                    let params = json!({ "file": file });
                    this.session
                        .read(cx)
                        .request::<Vec<LoadSpec>>("import.probe", params)
                })?;
                let specs = probe.await;
                this.update_in(cx, |this, window, cx| {
                    this.session.update(cx, |session, cx| match specs {
                        Err(error) => session.notice(Level::Error, error.to_string(), cx),
                        Ok(specs) if specs.iter().any(|spec| spec.preferred) => {
                            session.import(file, None, save, cx);
                        }
                        Ok(specs) => {
                            let session = cx.entity();
                            choose_loader(session, file, specs, save, window, cx);
                        }
                    });
                })
            })
            .detach_and_log_err(cx);
        });
    }

    fn open_program(&mut self, action: &OpenProgram, window: &mut Window, cx: &mut Context<Self>) {
        let path = action.0.clone();
        self.with_edits_settled(window, cx, move |this, save, _, cx| {
            let path = path.clone();
            this.session
                .update(cx, |session, cx| session.open_program(path, save, cx));
        });
    }

    //---- Analysis ---------------------------------------------------------------------------

    fn choose_analysis(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let session = self.session.clone();
        if session.read(cx).program.is_none() {
            return;
        }
        let options = session
            .read(cx)
            .request::<Vec<AnalysisOption>>("analysis.options", json!({}));
        cx.spawn_in(window, async move |_, cx| {
            let options = options.await?;
            cx.update(|window, cx| analysis_dialog(session, options, window, cx))
        })
        .detach_and_log_err(cx);
    }

    //---- Editing ----------------------------------------------------------------------------

    fn rename(&mut self, _: &Rename, window: &mut Window, cx: &mut Context<Self>) {
        let decompiler = self.decompiler.read(cx);
        let in_decompiler = decompiler.focus_handle(cx).contains_focused(window, cx);
        let session = self.session.clone();
        if in_decompiler {
            match decompiler.target().cloned() {
                Some(Target::Variable { function, name, .. }) => {
                    let question = Question::new("Rename variable", name.clone());
                    question.ask(session, window, cx, move |new| {
                        let params = json!({ "function": function, "variable": name, "name": new });
                        ("variable.update", params)
                    });
                }
                Some(Target::Symbol { address, name }) => {
                    let question = Question::new("Rename symbol", name.clone());
                    question.ask(session, window, cx, move |new| {
                        let params = json!({ "address": address, "was": name, "name": new });
                        ("rename.symbol", params)
                    });
                }
                Some(Target::Number(place)) => {
                    let place = json!(place);
                    let now = session
                        .read(cx)
                        .request::<NumberAt>("number.at", place.clone());
                    self.when_known(now, window, cx, move |now, window, cx| {
                        let hint = if now.names.is_empty() {
                            "You can also write the number itself in another way: 64, 0x40 or '@'"
                                .to_string()
                        } else {
                            format!("Known names for it: {}", now.names.join(", "))
                        };
                        Question::new(format!("Name for {}", now.value), now.name)
                            .hint(hint)
                            .ask(session, window, cx, move |name| {
                                let mut params = place.clone();
                                params["name"] = name.into();
                                ("number.name", params)
                            });
                    });
                }
                None => session.update(cx, |session, cx| {
                    let hint = "Click a name or a number in the C code first";
                    session.notice(Level::Info, hint, cx);
                }),
            }
            return;
        }
        self.with_rows_at_cursor(window, cx, |address, page, session, window, cx| {
            let name = page
                .rows
                .iter()
                .take_while(|row| row.address == address.as_ref())
                .find(|row| matches!(row.kind, RowKind::Function | RowKind::Label))
                .and_then(|row| row.text.as_deref())
                .and_then(|name| name.rsplit("::").next())
                .unwrap_or_default()
                .to_string();
            let title = if name.is_empty() {
                "Add label"
            } else {
                "Rename"
            };
            Question::new(title, name).ask(session, window, cx, move |name| {
                ("rename.symbol", json!({ "address": address, "name": name }))
            });
        });
    }

    /// Makes one of the things that a variable is used for a variable of its own.
    fn split_variable(&mut self, _: &SplitVariable, window: &mut Window, cx: &mut Context<Self>) {
        let session = self.session.clone();
        match self.decompiler.read(cx).target().cloned() {
            Some(Target::Variable {
                name,
                splits_at: Some(place),
                ..
            }) => Question::new(format!("Name for what {name} is here"), String::new())
                .hint("In other places, the same variable stands for something else")
                .ask(session, window, cx, move |new| {
                    let mut params = json!(place);
                    params["name"] = new.into();
                    ("variable.split", params)
                }),
            target => session.update(cx, |session, cx| {
                let hint = match target {
                    Some(Target::Variable { name, .. }) => {
                        format!("{name} is the same thing everywhere, so it cannot be split")
                    }
                    _ => "Click a variable in the C code first".to_string(),
                };
                session.notice(Level::Info, hint, cx);
            }),
        }
    }

    /// Sets the type of a variable or of data, or the signature of a function.
    fn set_type(&mut self, _: &SetType, window: &mut Window, cx: &mut Context<Self>) {
        let session = self.session.clone();
        let decompiler = self.decompiler.read(cx);
        let target = decompiler
            .focus_handle(cx)
            .contains_focused(window, cx)
            .then(|| decompiler.target().cloned())
            .flatten();
        let address = match target {
            Some(Target::Variable {
                function,
                name,
                data_type,
                ..
            }) => {
                let question = Question::new(format!("Type of {name}"), data_type);
                question.ask(session, window, cx, move |text| {
                    let params = json!({ "function": function, "variable": name, "type": text });
                    ("variable.update", params)
                });
                return;
            }
            Some(Target::Symbol { address, .. }) => Some(SharedString::from(address)),
            Some(Target::Number(_)) | None => session.read(cx).cursor().cloned(),
        };
        let Some(address) = address else { return };
        let params = json!({ "address": address });
        let now = session.read(cx).request::<TypeAt>("type.at", params);
        self.when_known(now, window, cx, move |now, window, cx| {
            let title = if now.function {
                "Signature"
            } else {
                "Type of this data"
            };
            Question::new(title, now.text).ask(session, window, cx, move |text| {
                ("type.apply", json!({ "address": address, "text": text }))
            });
        });
    }

    fn new_type(&mut self, _: &NewType, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.read(cx).program.is_some() {
            let start = "struct new_type {\n    int first;\n};\n";
            let editor = CodeEditor {
                title: "New type".into(),
                hint: None,
                language: "c",
                source: start.into(),
                method: "type.define",
                params: json!({}),
            };
            editor.open(self.session.clone(), window, cx);
        }
    }

    fn edit_type(&mut self, action: &EditType, window: &mut Window, cx: &mut Context<Self>) {
        let session = self.session.clone();
        let path = action.0.clone();
        let params = json!({ "path": path });
        let source = session
            .read(cx)
            .request::<TypeSource>("type.source", params);
        self.when_known(source, window, cx, move |known, window, cx| {
            let editor = CodeEditor {
                title: format!("Edit {}", known.name).into(),
                hint: None,
                language: "c",
                source: known.source,
                method: "type.define",
                params: json!({ "path": path }),
            };
            editor.open(session, window, cx);
        });
    }

    fn new_script(&mut self, _: &NewScript, window: &mut Window, cx: &mut Context<Self>) {
        let editor = CodeEditor {
            title: "New script".into(),
            hint: Some(
                "It is saved in the ghidra_scripts folder in your home folder, under the name of \
                 the class.",
            ),
            language: "java",
            source: NEW_SCRIPT.into(),
            method: "script.save",
            params: json!({}),
        };
        editor.open(self.session.clone(), window, cx);
    }

    fn edit_script(&mut self, action: &EditScript, window: &mut Window, cx: &mut Context<Self>) {
        let session = self.session.clone();
        let script = session
            .read(cx)
            .request::<Script>("script.source", json!({ "script": action.0 }));
        self.when_known(script, window, cx, move |script, window, cx| {
            let editor = CodeEditor {
                title: format!("Edit {}", script.name).into(),
                hint: (!script.own)
                    .then_some("This script comes with Ghidra. Saving makes your own copy of it."),
                language: "java",
                source: script.source,
                method: "script.save",
                params: json!({ "script": script.path }),
            };
            editor.open(session, window, cx);
        });
    }

    fn run_script(&mut self, action: &RunScript, window: &mut Window, cx: &mut Context<Self>) {
        self.run_script_called(&action.0, true, window, cx);
    }

    /// Gives virtual calls the names of their functions, if the program says what its classes are.
    fn recover_classes(&mut self, _: &RecoverClasses, window: &mut Window, cx: &mut Context<Self>) {
        // It only has questions for programs that it does not support well.
        self.run_script_called("RecoverClassesFromRTTIScript", false, window, cx);
    }

    /// `may_ask` says whether to let the user answer the questions of a script that has some.
    fn run_script_called(
        &mut self,
        script: &str,
        may_ask: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let session = self.session.clone();
        let script = session
            .read(cx)
            .request::<Script>("script.source", json!({ "script": script }));
        let this = cx.weak_entity();
        self.when_known(script, window, cx, move |script, window, cx| {
            let (asks, title) = (script.asks, format!("Run {}", script.name));
            let run = move |arguments: String, window: &mut Window, cx: &mut App| {
                this.update(cx, |this, cx| this.reveal(View::Output, window, cx))
                    .ok();
                let (script, arguments) = (script.clone(), split_arguments(&arguments));
                session.update(cx, |s, cx| s.run_script(script, arguments, cx));
            };
            if !(asks && may_ask) {
                run(String::new(), window, cx);
                return;
            }
            Question::new(title, String::new())
                .hint(
                    "This script asks for something. Write the answers in order, with spaces \
                     between them and quotes around an answer that has spaces itself.",
                )
                .then(window, cx, run);
        });
    }

    /// Changes the instruction at the cursor, or with `as_bytes` whatever bytes are there.
    fn patch(&mut self, as_bytes: bool, window: &mut Window, cx: &mut Context<Self>) {
        let session = self.session.clone();
        let Some(address) = session.read(cx).cursor().cloned() else {
            return;
        };
        let params = json!({ "address": address });
        let now = session
            .read(cx)
            .request::<Patchable>("patch.at", params.clone());
        if !as_bytes {
            // This takes the engine some seconds the first time, so it starts while people type.
            let ready = session.read(cx).request::<Value>("patch.prepare", params);
            cx.background_spawn(async move { ready.await.ok() })
                .detach();
        }
        self.when_known(now, window, cx, move |now, window, cx| {
            let address = now.address;
            let (title, text, key, hint) = if as_bytes {
                (
                    format!("Bytes at {address}"),
                    now.bytes,
                    "bytes",
                    "Only the copy in the project changes. Use Save patched file to get a new file.",
                )
            } else {
                (
                    format!("Instruction at {address}"),
                    now.assembly.unwrap_or_default(),
                    "assembly",
                    "Put a semicolon between instructions. Room that is left over is filled with \
                     NOPs. Only the copy in the project changes.",
                )
            };
            Question::new(title, text)
                .hint(hint)
                .ask(session, window, cx, move |text| {
                    ("patch.apply", json!({ "address": address, key: text }))
                });
        });
    }

    fn save_data(&mut self, _: &SaveData, _: &mut Window, cx: &mut Context<Self>) {
        let session = self.session.read(cx);
        let Some(address) = session.cursor().cloned() else {
            return;
        };
        let data = session.request::<DataItem>("data.at", json!({ "address": address }));
        cx.spawn(async move |this, cx| {
            let data = match data.await {
                Ok(data) => data,
                Err(error) => {
                    return this.update(cx, |this, cx| {
                        this.session.update(cx, |session, cx| {
                            session.notice(Level::Error, error.to_string(), cx);
                        });
                    });
                }
            };
            // The name comes from the program, so only plain characters are kept.
            let name = data
                .name
                .replace(|c: char| !c.is_ascii_alphanumeric() && c != '_', "_");
            let folder = std::env::home_dir().unwrap_or_default();
            let path = this.update(cx, |_, cx| {
                cx.prompt_for_new_path(&folder, Some(&format!("{name}.bin")))
            })?;
            if let Some(path) = path.await?? {
                this.update(cx, |this, cx| {
                    this.session.update(cx, |s, cx| s.save_data(data, path, cx));
                })?;
            }
            anyhow::Ok(())
        })
        .detach_and_log_err(cx);
    }

    fn save_patched_file(&mut self, _: &SavePatchedFile, _: &mut Window, cx: &mut Context<Self>) {
        let Some(program) = self.session.read(cx).program.clone() else {
            return;
        };
        let name = std::path::Path::new(&program.name);
        let part =
            |part: Option<&std::ffi::OsStr>| part.map(|part| part.to_string_lossy().into_owned());
        let stem = part(name.file_stem()).unwrap_or_default();
        let name = match part(name.extension()) {
            Some(extension) => format!("{stem}-patched.{extension}"),
            None => format!("{stem}-patched"),
        };
        let folder = std::env::home_dir().unwrap_or_default();
        let path = cx.prompt_for_new_path(&folder, Some(&name));
        cx.spawn(async move |this, cx| {
            if let Some(path) = path.await?? {
                this.update(cx, |this, cx| {
                    this.session.update(cx, |s, cx| s.save_patched(path, cx));
                })?;
            }
            anyhow::Ok(())
        })
        .detach_and_log_err(cx);
    }

    /// Continues with an answer from the engine, or shows why there is none.
    fn when_known<T: 'static>(
        &self,
        answer: impl Future<Output = engine::Result<T>> + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
        then: impl FnOnce(T, &mut Window, &mut App) + 'static,
    ) {
        let session = self.session.clone();
        cx.spawn_in(window, async move |_, cx| {
            let answer = answer.await;
            cx.update(|window, cx| match answer {
                Ok(answer) => then(answer, window, cx),
                Err(error) => session.update(cx, |session, cx| {
                    session.notice(Level::Error, error.to_string(), cx);
                }),
            })
        })
        .detach_and_log_err(cx);
    }

    fn edit_comment(&mut self, _: &EditComment, window: &mut Window, cx: &mut Context<Self>) {
        self.with_rows_at_cursor(window, cx, |address, page, session, window, cx| {
            let comment = page
                .rows
                .iter()
                .take_while(|row| row.address == address.as_ref())
                .find_map(|row| row.comment.clone())
                .unwrap_or_default();
            Question::new("Comment", comment).ask(session, window, cx, move |text| {
                let params = json!({ "address": address, "type": "eol", "text": text });
                ("comment.set", params)
            });
        });
    }

    /// Looks up what the engine has at the cursor, so dialogs start from the real current value.
    fn with_rows_at_cursor(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        then: impl FnOnce(SharedString, ListingPage, Entity<Session>, &mut Window, &mut App) + 'static,
    ) {
        let session = self.session.clone();
        let Some(address) = session.read(cx).cursor().cloned() else {
            return;
        };
        let page = session
            .read(cx)
            .request::<ListingPage>("listing.at", json!({ "address": address }));
        self.when_known(page, window, cx, |page, window, cx| {
            then(address, page, session, window, cx);
        });
    }

    fn show_references(&mut self, _: &ShowReferences, window: &mut Window, cx: &mut Context<Self>) {
        let decompiler = self.decompiler.read(cx);
        let from_decompiler = match decompiler.target() {
            Some(Target::Symbol { address, .. })
                if decompiler.focus_handle(cx).contains_focused(window, cx) =>
            {
                Some(SharedString::from(address.clone()))
            }
            _ => None,
        };
        let Some(address) = from_decompiler.or_else(|| self.session.read(cx).cursor().cloned())
        else {
            return;
        };
        self.references
            .update(cx, |panel, cx| panel.show_references_to(address, cx));
        self.reveal(View::Table(TableKind::References), window, cx);
    }

    /// Switches between the listing and the graph, like the space bar in other tools.
    fn toggle_graph(&mut self, _: &ToggleGraph, window: &mut Window, cx: &mut Context<Self>) {
        let in_graph = self.shown(View::Graph).focus.contains_focused(window, cx);
        let view = if in_graph { View::Listing } else { View::Graph };
        self.show(view, window, cx);
    }

    fn copy_address(&mut self, _: &CopyAddress, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(address) = self.session.read(cx).cursor() {
            cx.write_to_clipboard(ClipboardItem::new_string(address.to_string()));
        }
    }

    //---- Drawing ----------------------------------------------------------------------------

    fn render_title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let session = self.session.read(cx);
        let idle = session.is_idle();
        let has_project = session.project.is_some();
        let has_program = session.program.is_some();
        let edit = session.edit.clone();
        let (can_back, can_forward) = (
            session.can_go(Direction::Back),
            session.can_go(Direction::Forward),
        );
        let style = Style::of(cx);
        let menu_button = |name: &'static str| Button::new(name).label(name).ghost().xsmall();
        let undo_label = labelled("Undo", edit.undo_name.as_deref());
        let redo_label = labelled("Redo", edit.redo_name.as_deref());

        TitleBar::new().child(
            h_flex()
                .gap_1()
                .child(img(LOGO.clone()).size(px(20.)))
                .child(
                    div()
                        .pl_1()
                        .pr_3()
                        .text_sm()
                        .font_semibold()
                        .text_color(cx.theme().primary)
                        .child("rustGhidra"),
                )
                .child(menu_button("File").dropdown_menu(move |menu, _, _| {
                    menu.menu_with_enable("New project…", Box::new(NewProject), idle)
                        .menu_with_enable("Open project…", Box::new(OpenProject), idle)
                        .separator()
                        .menu_with_enable("Import file…", Box::new(ImportFile), idle && has_project)
                        .menu_with_enable("Save", Box::new(Save), idle && edit.changed)
                        .menu_with_enable(
                            "Save patched file…",
                            Box::new(SavePatchedFile),
                            idle && has_program,
                        )
                        .separator()
                        .menu("Quit", Box::new(Quit))
                }))
                .child(menu_button("Edit").dropdown_menu(move |menu, _, _| {
                    menu.menu_with_enable(undo_label.clone(), Box::new(Undo), edit.can_undo)
                        .menu_with_enable(redo_label.clone(), Box::new(Redo), edit.can_redo)
                        .separator()
                        .menu_with_enable("Rename or add label…", Box::new(Rename), has_program)
                        .menu_with_enable("Edit comment…", Box::new(EditComment), has_program)
                        .menu_with_enable("Set type or signature…", Box::new(SetType), has_program)
                        .separator()
                        .menu_with_enable("New type…", Box::new(NewType), has_program)
                        .separator()
                        .menu_with_enable("Patch instruction…", Box::new(PatchCode), has_program)
                        .menu_with_enable("Patch bytes…", Box::new(PatchBytes), has_program)
                }))
                .child(menu_button("Navigate").dropdown_menu(move |menu, _, _| {
                    menu.menu_with_enable("Go to…", Box::new(GoTo), has_program)
                        .menu_with_enable("Back", Box::new(GoBack), can_back)
                        .menu_with_enable("Forward", Box::new(GoForward), can_forward)
                        .separator()
                        .menu_with_enable("Show references", Box::new(ShowReferences), has_program)
                        .menu_with_enable("Assembly or graph", Box::new(ToggleGraph), has_program)
                }))
                .child(menu_button("View").dropdown_menu(move |menu, _, _| {
                    let menu = menu
                        .menu_with_check("IDA style", style == Style::Ida, Box::new(SwitchStyle))
                        .separator();
                    View::ALL.into_iter().fold(menu, |menu, view| {
                        menu.menu(view.title(style), Box::new(Show(view)))
                    })
                }))
                .child(menu_button("Analysis").dropdown_menu(move |menu, _, _| {
                    menu.menu_with_enable("Analyze…", Box::new(Analyze), idle && has_program)
                        .menu_with_enable(
                            "Recover C++ classes",
                            Box::new(RecoverClasses),
                            idle && has_program,
                        )
                        .menu_with_enable("Stop current job", Box::new(CancelJob), !idle)
                })),
        )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let session = self.session.read(cx);
        let (back, forward) = match Style::of(cx) {
            Style::Standard => ("Back (Alt+Left)", "Forward (Alt+Right)"),
            Style::Ida => ("Back (Esc)", "Forward (Ctrl+Enter)"),
        };
        let button = |id: &'static str, icon: IconName, tip: &'static str| {
            Button::new(id).icon(icon).ghost().small().tooltip(tip)
        };
        h_flex()
            .px_2()
            .py_1()
            .gap_1()
            .border_b_1()
            .border_color(cx.theme().border)
            .child(
                button("back", IconName::ArrowLeft, back)
                    .disabled(!session.can_go(Direction::Back))
                    .on_click(|_, window, cx| window.dispatch_action(Box::new(GoBack), cx)),
            )
            .child(
                button("forward", IconName::ArrowRight, forward)
                    .disabled(!session.can_go(Direction::Forward))
                    .on_click(|_, window, cx| window.dispatch_action(Box::new(GoForward), cx)),
            )
            .child(div().w(px(320.)).child(Input::new(&self.go_to).small()))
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

    fn render_status_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let session = self.session.read(cx);
        let theme = cx.theme();
        let (text, color) = match &session.phase {
            Phase::Starting => ("Starting the engine…".into(), theme.muted_foreground),
            Phase::Ready(info) => (
                format!("Engine {} ready", info.version).into(),
                theme.muted_foreground,
            ),
            Phase::Failed(reason) => (reason.clone(), theme.danger),
        };
        h_flex()
            .h(px(26.))
            .px_3()
            .gap_3()
            .text_xs()
            .bg(theme.status_bar)
            .border_t_1()
            .border_color(theme.status_bar_border)
            .child(div().text_color(color).child(text))
            .child(div().flex_1())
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

fn labelled(verb: &str, name: Option<&str>) -> SharedString {
    match name {
        Some(name) if !name.is_empty() => format!("{verb} {}", name.to_lowercase()).into(),
        _ => verb.to_string().into(),
    }
}

type ChosenPaths = futures::channel::oneshot::Receiver<anyhow::Result<Option<Vec<PathBuf>>>>;

fn prompt_for_file(prompt: &'static str, cx: &App) -> ChosenPaths {
    cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: Some(prompt.into()),
    })
}

/// A line of text to change.
struct Question {
    title: SharedString,
    now: String,
    hint: Option<SharedString>,
}

/// Where a dialog is with sending its answer to the engine.
#[derive(Default)]
struct Sending {
    busy: bool,
    problem: Option<SharedString>,
}

impl Question {
    fn new(title: impl Into<SharedString>, now: String) -> Self {
        Self {
            title: title.into(),
            now,
            hint: None,
        }
    }

    fn hint(mut self, hint: impl Into<SharedString>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Shows the question. Enter sends the request that `request` makes of the answer.
    fn ask(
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
    fn then(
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

fn small_print(text: impl Into<SharedString>, cx: &App) -> impl IntoElement {
    div()
        .text_xs()
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// Splits at spaces, except inside double quotes.
fn split_arguments(text: &str) -> Vec<String> {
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
fn send(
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

fn problem(sending: &Entity<Sending>, cx: &App) -> Option<impl IntoElement> {
    let problem = sending.read(cx).problem.clone()?;
    Some(div().text_sm().text_color(cx.theme().danger).child(problem))
}

fn dialog_buttons(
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

const NEW_SCRIPT: &str = "\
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
struct CodeEditor {
    title: SharedString,
    hint: Option<&'static str>,
    language: &'static str,
    source: String,
    method: &'static str,
    params: Value,
}

impl CodeEditor {
    fn open(self, session: Entity<Session>, window: &mut Window, cx: &mut App) {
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
fn choose_loader(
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

fn analysis_dialog(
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

impl Render for Workspace {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .id("workspace")
            .track_focus(&self.focus)
            .size_full()
            .v_flex()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .on_action(cx.listener(Self::new_project))
            .on_action(cx.listener(Self::open_project))
            .on_action(cx.listener(Self::import_file))
            .on_action(cx.listener(Self::open_program))
            .on_action(cx.listener(Self::quit))
            .on_action(cx.listener(Self::rename))
            .on_action(cx.listener(Self::edit_comment))
            .on_action(cx.listener(Self::set_type))
            .on_action(cx.listener(Self::split_variable))
            .on_action(cx.listener(Self::new_type))
            .on_action(cx.listener(Self::edit_type))
            .on_action(cx.listener(Self::save_patched_file))
            .on_action(cx.listener(Self::save_data))
            .on_action(cx.listener(Self::new_script))
            .on_action(cx.listener(Self::edit_script))
            .on_action(cx.listener(Self::run_script))
            .on_action(cx.listener(Self::recover_classes))
            .on_action(cx.listener(|this, _: &PatchCode, window, cx| this.patch(false, window, cx)))
            .on_action(cx.listener(|this, _: &PatchBytes, window, cx| this.patch(true, window, cx)))
            .on_action(cx.listener(|this, action: &RevertPatch, _, cx| {
                let address = action.0.clone();
                this.session.update(cx, |s, cx| s.revert_patch(address, cx));
            }))
            .on_action(cx.listener(|this, action: &DeleteType, _, cx| {
                let params = json!({ "path": action.0 });
                this.session
                    .update(cx, |s, cx| s.edit("type.delete", params, cx));
            }))
            .on_action(cx.listener(Self::show_references))
            .on_action(cx.listener(Self::copy_address))
            .on_action(cx.listener(Self::toggle_graph))
            .on_action(cx.listener(Self::toggle_code))
            .on_action(cx.listener(Self::switch_style))
            .on_action(cx.listener(|this, show: &Show, window, cx| this.show(show.0, window, cx)))
            .on_action(cx.listener(|this, _: &ShowCode, window, cx| this.show_code(window, cx)))
            .on_action(cx.listener(|this, _: &Analyze, window, cx| {
                this.choose_analysis(window, cx);
            }))
            .on_action(cx.listener(|this, _: &Save, _, cx| {
                this.session.update(cx, |session, cx| {
                    if session.edit.changed {
                        session.save(cx);
                    }
                });
            }))
            .on_action(cx.listener(|this, _: &CancelJob, _, cx| {
                this.session
                    .update(cx, |session, cx| session.cancel_job(cx));
            }))
            .on_action(cx.listener(|this, _: &Undo, _, cx| {
                this.session
                    .update(cx, |s, cx| s.edit("edit.undo", json!({}), cx));
            }))
            .on_action(cx.listener(|this, _: &Redo, _, cx| {
                this.session
                    .update(cx, |s, cx| s.edit("edit.redo", json!({}), cx));
            }))
            .on_action(cx.listener(|this, _: &GoBack, _, cx| {
                this.session
                    .update(cx, |session, cx| session.go(Direction::Back, cx));
            }))
            .on_action(cx.listener(|this, _: &GoForward, _, cx| {
                this.session
                    .update(cx, |session, cx| session.go(Direction::Forward, cx));
            }))
            .on_action(cx.listener(|this, _: &GoTo, window, cx| {
                this.go_to.update(cx, |input, cx| input.focus(window, cx));
            }))
            .child(self.render_title_bar(cx))
            .child(self.render_toolbar(cx))
            .when(Style::of(cx) == Style::Ida, |window| {
                window.child(self.band.clone())
            })
            .child(div().flex_1().min_h_0().child(self.dock.clone()))
            .child(self.render_status_bar(cx))
    }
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
