//! The main window: menus, toolbar, docked panels, status bar, and the dialogs they lead to.

mod chrome;
mod debugger;
mod dialogs;
mod updating;

use std::{
    cell::Cell,
    ffi::OsString,
    path::PathBuf,
    rc::Rc,
    sync::{Arc, LazyLock},
};

use engine::{
    AnalysisOption, DataItem, ListingPage, LoadSpec, NumberAt, Patchable, RowKind, Script,
    Surroundings, TypeAt, TypeSource,
};
use gpui::{
    App, AppContext, ClipboardItem, Context, Entity, FocusHandle, Focusable, Image, ImageFormat,
    InteractiveElement, IntoElement, ParentElement, PathPromptOptions, Render, SharedString,
    Styled, TaskExt, Window, div, prelude::FluentBuilder, px,
};
use gpui_component::{
    ActiveTheme, StyledExt, WindowExt,
    button::{Button, ButtonVariants},
    dialog::DialogFooter,
    dock::{
        BasePanelView, DockArea, DockLayout, DockPlacement, DockSkin, InsertTarget, PaneRef, Panel,
        PanelId, panel_handle,
    },
    input::{InputEvent, InputState},
    notification::Notification,
};
use serde_json::{Value, json};

use crate::{
    actions::*,
    palette,
    panels::{
        Band, CodePanel, DecompilerPanel, GraphPanel, HexPanel, ListingPanel, OutputPanel,
        OverviewPanel, ProjectPanel, RegistersPanel, StackPanel, TableKind, TablePanel, Target,
        thousands,
    },
    session::{Direction, Level, Phase, Session, SessionEvent, StartWith, Wanted},
    settings::{Settings, Style},
    updates::Updates,
    views::View,
};
use dialogs::{
    CodeEditor, NEW_SCRIPT, Question, analysis_dialog, choose, choose_loader, search_dialog,
    split_arguments,
};

/// Twice as large as it is shown, for screens with a high resolution.
static LOGO: LazyLock<Arc<Image>> = LazyLock::new(|| {
    let file = include_bytes!("../icon/titlebar.png");
    Arc::new(Image::from_bytes(ImageFormat::Png, file.to_vec()))
});

/// The part of our page that lists the shortcuts.
const MANUAL: &str = "https://github.com/jynxzio5/RustGhidra#shortcuts";
const LEFT_WIDTH: gpui::Pixels = px(330.);

pub struct Workspace {
    session: Entity<Session>,
    updates: Entity<Updates>,
    focus: FocusHandle,
    dock: Entity<DockArea>,
    skin: Rc<DockSkin>,
    views: [Shown; View::ALL.len()],
    band: Entity<Band>,
    code: Entity<CodePanel>,
    decompiler: Entity<DecompilerPanel>,
    hex: Entity<HexPanel>,
    references: Entity<TablePanel>,
    go_to: Entity<InputState>,
    /// The view that had the keyboard last, even if a menu has it now.
    last_view: View,
    /// The same of a view of the code. What the menus offer is about its cursor.
    last_code: FocusHandle,
    /// The views that belong in the middle while nothing is being debugged.
    in_middle: Vec<View>,
    /// Set once the user has said what to do with unsaved edits, so closing goes through.
    may_close: Rc<Cell<bool>>,
}

/// Takes a panel out of the dock.
type Remove = Rc<dyn Fn(&mut DockArea, &mut Window, &mut Context<DockArea>)>;

/// A view with what it takes to show it and to give it the keyboard.
struct Shown {
    view: View,
    remove: Remove,
    panel: Arc<dyn BasePanelView>,
    id: PanelId,
    focus: FocusHandle,
}

impl Shown {
    fn new<P: Panel>(view: View, panel: &Entity<P>, cx: &App) -> Self {
        let entity = panel.clone();
        Self {
            view,
            remove: Rc::new(move |dock, window, cx| {
                dock.remove_panel(entity.clone(), window, cx);
            }),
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
        let code = cx.new(|cx| CodePanel::new(session.clone(), listing.clone(), graph.clone(), cx));
        let overview = cx.new(|cx| OverviewPanel::new(graph.clone(), code.clone(), cx));
        let registers = cx.new(|cx| RegistersPanel::new(session.clone(), cx));
        let stack = cx.new(|cx| StackPanel::new(session.clone(), cx));
        let views = View::ALL.map(|view| match view {
            View::Code => Shown::new(view, &code, cx),
            View::Overview => Shown::new(view, &overview, cx),
            View::Registers => Shown::new(view, &registers, cx),
            View::Stack => Shown::new(view, &stack, cx),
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
        let (dock, skin) = DockSkin::dock_area("main", Some(1), window, cx);

        let go_to = cx.new(|cx| InputState::new(window, cx).placeholder("Go to address or symbol"));
        cx.subscribe_in(&go_to, window, |this, input, event, window, cx| {
            if let InputEvent::PressEnter { .. } = event {
                let text = input.read(cx).value().trim().to_string();
                if !text.is_empty() {
                    input.update(cx, |input, cx| input.set_value("", window, cx));
                    this.jump(text, window, cx);
                }
            }
        })
        .detach();
        cx.observe(&session, |_, _, cx| cx.notify()).detach();
        cx.subscribe_in(&session, window, Self::on_session_event)
            .detach();
        let debugging = session.read(cx).debugging.clone();
        cx.observe(&debugging, |_, _, cx| cx.notify()).detach();
        cx.subscribe_in(&debugging, window, Self::on_debug_event)
            .detach();

        let updates = cx.new(Updates::new);
        cx.observe(&updates, |_, _, cx| cx.notify()).detach();
        cx.subscribe_in(&updates, window, Self::on_update_event)
            .detach();

        let may_close = Rc::new(Cell::new(false));
        let this = cx.weak_entity();
        let allowed = may_close.clone();
        window.on_window_should_close(cx, move |window, cx| {
            allowed.get()
                || this
                    .update(cx, |this, cx| this.try_close(None, window, cx))
                    .unwrap_or(true)
        });

        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        let this = Self {
            session,
            updates,
            focus,
            dock,
            skin,
            views,
            band,
            decompiler,
            hex,
            references,
            go_to,
            last_view: Self::assembly(cx),
            last_code: Focusable::focus_handle(&code, cx),
            code,
            in_middle: Self::usual_views(cx),
            may_close,
        };
        this.arrange(window, cx);
        this
    }

    //---- Views ------------------------------------------------------------------------------

    /// Puts every view in the place that it has in the style of the window, or while a program is
    /// being debugged.
    fn arrange(&self, window: &mut Window, cx: &mut Context<Self>) {
        use TableKind::*;
        let style = Style::of(cx);
        let session = self.session.read(cx);
        let (open, debugging) = (
            session.program.is_some(),
            session.debugging.read(cx).is_on(),
        );
        let tabs = |views: &[View]| {
            views.iter().fold(DockLayout::tabs(), |tabs, &view| {
                tabs.panel_view(self.shown(view).panel.clone(), cx)
            })
        };
        let below = [
            View::Table(Strings),
            View::Table(References),
            View::Table(Found),
            View::Table(Segments),
            View::Table(Imports),
            View::Table(Exports),
            View::Bytes,
            View::Table(Patches),
            View::Table(Scripts),
            View::Table(Breakpoints),
            View::Output,
        ];
        let mut left = None;
        let (center, bottom, bottom_height) = if debugging {
            let mut views = self.in_middle.clone();
            // These have their own places here.
            views.retain(|view| ![View::Bytes, View::Table(Breakpoints)].contains(view));
            let bottom = match style {
                Style::Standard => below
                    .iter()
                    .rev()
                    .filter(|v| **v != View::Bytes)
                    .copied()
                    .collect(),
                Style::Ida => vec![View::Output],
            };
            let right = DockLayout::v_split()
                .child(tabs(&[View::Registers]), None)
                .child(
                    tabs(
                        &[Modules, Threads, Calls, Breakpoints].map(View::Table)
                            [..if style == Style::Ida { 4 } else { 3 }],
                    ),
                    Some(window.viewport_size().height * 0.22),
                );
            let above = DockLayout::h_split()
                .child(tabs(&views), None)
                .child(right, Some(px(460.)));
            let memory = DockLayout::h_split()
                .child(tabs(&[View::Bytes]), None)
                .child(tabs(&[View::Stack]), Some(px(460.)));
            let center = DockLayout::v_split()
                .child(above, None)
                .child(memory, Some(px(230.)));
            (center, tabs(&bottom), px(120.))
        } else if style == Style::Ida {
            // Without a program, there is only the project to do something with.
            let lists =
                tabs(&[View::Table(Functions), View::Project]).active_index(usize::from(!open));
            left = Some(
                DockLayout::v_split()
                    .child(lists, None)
                    .child(tabs(&[View::Overview]), Some(px(200.))),
            );
            let center = DockLayout::h_split().child(tabs(&self.in_middle), None);
            (center, tabs(&[View::Output]), px(150.))
        } else {
            left = Some(
                DockLayout::v_split()
                    .child(tabs(&[View::Project]), Some(px(240.)))
                    .child(tabs(&[Functions, Symbols, Types].map(View::Table)), None),
            );
            let center = DockLayout::h_split()
                .child(tabs(&[View::Listing, View::Graph]), None)
                .child(tabs(&[View::Decompiler]), Some(px(560.)));
            (center, tabs(&below), px(230.))
        };
        self.dock.update(cx, |dock, cx| {
            dock.set_center(center, window, cx);
            match left {
                Some(left) => {
                    dock.set_dock(DockPlacement::Left, left, window, cx);
                    dock.set_dock_size(DockPlacement::Left, LEFT_WIDTH, window, cx);
                }
                None => dock.remove_dock(DockPlacement::Left, window, cx),
            }
            dock.set_dock(DockPlacement::Bottom, bottom, window, cx);
            dock.set_dock_size(DockPlacement::Bottom, bottom_height, window, cx);
        });
        // IDA has its views closed until someone needs them.
        self.skin.set_close_button_visible(style == Style::Ida, cx);
    }

    fn shown(&self, view: View) -> &Shown {
        self.views
            .iter()
            .find(|shown| shown.view == view)
            .expect("every view is made at the start")
    }

    /// The views that are open in the middle of the window, from left to right.
    fn open_in_center(&self, cx: &App) -> Vec<View> {
        let dock = self.dock.read(cx);
        let tree = dock.layout(DockPlacement::Center);
        let panels: Vec<PanelId> = tree.map_or(Vec::new(), |tree| tree.panels().collect());
        panels
            .into_iter()
            .filter_map(|id| Some(self.views.iter().find(|shown| shown.id == id)?.view))
            .collect()
    }

    /// Where a view goes if it was closed.
    fn home(view: View) -> (DockPlacement, gpui::Pixels) {
        match view {
            View::Project | View::Overview | View::Table(TableKind::Functions) => {
                (DockPlacement::Left, LEFT_WIDTH)
            }
            View::Output => (DockPlacement::Bottom, px(150.)),
            _ => (DockPlacement::Center, px(400.)),
        }
    }

    /// Brings a view to the front, without the keyboard. Opens it if it is closed.
    fn reveal(&self, view: View, window: &mut Window, cx: &mut Context<Self>) {
        // The IDA style has text and graph in one view.
        let view = match (Style::of(cx), view) {
            (Style::Ida, View::Listing | View::Graph) => {
                let as_graph = view == View::Graph;
                self.code
                    .update(cx, |code, cx| code.set_graph(as_graph, cx));
                View::Code
            }
            (Style::Standard, View::Code) => View::Listing,
            (Style::Standard, View::Overview) => View::Graph,
            _ => view,
        };
        let shown = self.shown(view);
        let (id, code) = (shown.id, self.shown(View::Code).id);
        self.dock.update(cx, |dock, cx| {
            let place = [
                DockPlacement::Center,
                DockPlacement::Left,
                DockPlacement::Bottom,
            ]
            .into_iter()
            .find(|side| {
                dock.layout(*side)
                    .is_some_and(|tree| tree.find_panel_node(id).is_some())
            });
            match place {
                Some(DockPlacement::Center) => {}
                Some(side) if !dock.is_dock_open(side) => dock.toggle_dock(side, window, cx),
                Some(_) => {}
                None => {
                    let (side, size) = Self::home(view);
                    dock.add_panel_view(shown.panel.clone(), side, Some(size), window, cx);
                    if view == View::Decompiler {
                        // C code belongs next to the assembly that it is made of.
                        let node = dock.layout(side).and_then(|tree| {
                            let node = tree.find_panel_node(code)?;
                            let PaneRef::Tabs { panels, .. } = tree.find_node(node)?.kind() else {
                                return None;
                            };
                            let after = panels.iter().position(|panel| *panel == code)? + 1;
                            Some((node, after))
                        });
                        if let Some((node, after)) = node {
                            let target = InsertTarget::Tabs {
                                node,
                                ix: Some(after),
                                activate: true,
                            };
                            dock.move_panel(id, target, window, cx);
                        }
                    }
                }
            }
            dock.select_panel(id, window, cx);
        });
    }

    fn show(&self, view: View, window: &mut Window, cx: &mut Context<Self>) {
        self.reveal(view, window, cx);
        let focus = match (Style::of(cx), view) {
            (Style::Ida, View::Code | View::Listing | View::Graph) => {
                Focusable::focus_handle(&self.code, cx)
            }
            _ => self.shown(view).focus.clone(),
        };
        window.focus(&focus, cx);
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

    /// Assembly in the style of the window.
    fn assembly(cx: &App) -> View {
        match Style::of(cx) {
            Style::Standard => View::Listing,
            Style::Ida => View::Code,
        }
    }

    /// Shows the place of the cursor: in the view that has the code now, or else in the listing.
    fn show_code(&self, window: &mut Window, cx: &mut Context<Self>) {
        let now = View::CODE
            .into_iter()
            .find(|&view| self.is_in_front(view, cx));
        self.show(now.unwrap_or(Self::assembly(cx)), window, cx);
    }

    /// Switches between assembly and C code.
    fn toggle_code(&mut self, _: &ToggleCode, window: &mut Window, cx: &mut Context<Self>) {
        let in_decompiler = self
            .shown(View::Decompiler)
            .focus
            .contains_focused(window, cx);
        let view = if in_decompiler {
            Self::assembly(cx)
        } else {
            View::Decompiler
        };
        self.show(view, window, cx);
    }

    /// Closes the view that had the keyboard last. Only the IDA style opens them when needed.
    fn close_view(&mut self, _: &CloseView, window: &mut Window, cx: &mut Context<Self>) {
        if Style::of(cx) != Style::Ida {
            return;
        }
        let remove = self.shown(self.last_view).remove.clone();
        self.dock.update(cx, |dock, cx| remove(dock, window, cx));
        let mut center = self.open_in_center(cx).into_iter();
        if let Some(view) = center.find(|&view| self.is_in_front(view, cx)) {
            self.show(view, window, cx);
        }
    }

    /// Changes between our own style and that of IDA, and remembers it.
    fn switch_style(&mut self, _: &SwitchStyle, window: &mut Window, cx: &mut Context<Self>) {
        let mut settings = cx.global::<Settings>().clone();
        settings.style = match settings.style {
            Style::Standard => Style::Ida,
            Style::Ida => Style::Standard,
        };
        bind_keys(settings.style, cx);
        self.keep(settings, cx);
        // What was open belongs to the other style.
        self.in_middle = Self::usual_views(cx);
        self.arrange(window, cx);
        self.session.update(cx, |session, cx| session.use_style(cx));
        cx.notify();
    }

    /// Uses other settings from now on.
    fn keep(&self, settings: Settings, cx: &mut Context<Self>) {
        let saved = settings.save();
        cx.set_global(settings);
        if let Err(error) = saved {
            self.session.update(cx, |session, cx| {
                let text = format!("The setting is on until you quit. Not saved: {error}");
                session.notice(Level::Error, text, cx);
            });
        }
    }

    fn switch_light(&mut self, _: &SwitchLight, window: &mut Window, cx: &mut Context<Self>) {
        let mut settings = cx.global::<Settings>().clone();
        settings.light = !settings.light;
        palette::apply(settings.light, cx);
        self.keep(settings, cx);
        window.refresh();
    }

    fn switch_opcode_bytes(
        &mut self,
        _: &SwitchOpcodeBytes,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut settings = cx.global::<Settings>().clone();
        settings.opcode_bytes = !settings.opcode_bytes;
        self.keep(settings, cx);
        window.refresh();
    }

    fn usual_views(cx: &App) -> Vec<View> {
        match Style::of(cx) {
            Style::Standard => vec![View::Listing, View::Graph, View::Decompiler],
            Style::Ida => vec![
                View::Code,
                View::Bytes,
                View::Table(TableKind::Types),
                View::Table(TableKind::Imports),
                View::Table(TableKind::Exports),
            ],
        }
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
                self.session
                    .update(cx, |session, cx| session.print(text, cx));
                let note = match level {
                    Level::Info => Notification::info(text.clone()),
                    Level::Error => Notification::error(text.clone()).autohide(false),
                };
                window.push_notification(note, cx);
            }
            SessionEvent::ProgramOpened => {
                let info = self.session.read(cx).program.clone();
                let analyzed = info.as_ref().is_some_and(|info| info.analyzed);
                if let Some(info) = info {
                    let said = format!(
                        "{} is open: {}, {}, {} functions, {} names",
                        info.name,
                        info.format.as_deref().unwrap_or("unknown format"),
                        info.language,
                        thousands(info.functions as u64),
                        thousands(info.symbols as u64),
                    );
                    self.session
                        .update(cx, |session, cx| session.print(&said, cx));
                }
                if Style::of(cx) == Style::Ida {
                    self.reveal(View::Table(TableKind::Functions), window, cx);
                }
                self.show(Self::assembly(cx), window, cx);
                if !analyzed {
                    self.choose_analysis(window, cx);
                }
            }
            SessionEvent::ShowCode => self.show_code(window, cx),
            SessionEvent::Import(file) => self.import(file.clone(), false, window, cx),
            SessionEvent::Found => self.show(View::Table(TableKind::Found), window, cx),
            SessionEvent::LeftFunctions => {
                // There is only room for one of them in the IDA style.
                if Style::of(cx) == Style::Ida && self.is_in_front(View::Decompiler, cx) {
                    self.show(View::Code, window, cx);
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

    /// Returns whether the window may close right now. The app starts `again` with these arguments.
    fn try_close(
        &mut self,
        again: Option<Vec<OsString>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if !self.session.read(cx).edit.changed {
            Self::start_again(again);
            self.session.update(cx, |session, _| session.shut_down());
            return true;
        }
        self.with_edits_settled(window, cx, move |this, save, window, cx| {
            let session = this.session.read(cx);
            let settled = if save {
                session.request::<Value>("program.save", json!({}))
            } else {
                // Goes back to the last save, which is not in the program's own file yet.
                session.request::<Value>("program.close", json!({ "save": false }))
            };
            let again = again.clone();
            cx.spawn_in(window, async move |this, cx| {
                let settled = settled.await;
                this.update_in(cx, |this, window, cx| match settled {
                    Ok(_) => this.finish_closing(again, window, cx),
                    Err(_) if !save => this.finish_closing(again, window, cx),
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

    fn finish_closing(
        &mut self,
        again: Option<Vec<OsString>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        Self::start_again(again);
        self.may_close.set(true);
        self.session.update(cx, |session, _| session.shut_down());
        window.remove_window();
    }

    fn quit(&mut self, _: &Quit, window: &mut Window, cx: &mut Context<Self>) {
        if self.try_close(None, window, cx) {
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
                this.update_in(cx, |this, window, cx| this.import(file, save, window, cx))
            })
            .detach_and_log_err(cx);
        });
    }

    /// Imports a file, after asking what it is if the engine cannot tell.
    fn import(&mut self, file: String, save: bool, window: &mut Window, cx: &mut Context<Self>) {
        let params = json!({ "file": file });
        let session = self.session.read(cx);
        let specs = session.request::<Vec<LoadSpec>>("import.probe", params);
        cx.spawn_in(window, async move |this, cx| {
            let specs = specs.await;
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
        if Style::of(cx) == Style::Ida {
            let session = self.session.read(cx);
            let shown = session.look(cx).address(&address);
            let place = session.request::<Surroundings>("place", json!({ "address": address }));
            cx.spawn_in(window, async move |this, cx| {
                let name = place.await.map(|place| place.name).unwrap_or_default();
                let title = format!(
                    "xrefs to {}",
                    if name.is_empty() { shown.into() } else { name }
                );
                this.update_in(cx, |this, window, cx| {
                    this.choose_place(title, TableKind::References, Some(address), window, cx);
                })
            })
            .detach_and_log_err(cx);
            return;
        }
        self.references
            .update(cx, |panel, cx| panel.show_references_to(address, cx));
        self.reveal(View::Table(TableKind::References), window, cx);
    }

    /// Lets someone pick a place from a list in a dialog, and goes there.
    fn choose_place(
        &self,
        title: impl Into<SharedString>,
        kind: TableKind,
        subject: Option<SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.session.read(cx).program.is_none() {
            return;
        }
        let this = cx.weak_entity();
        let session = self.session.clone();
        let go = move |address, window: &mut Window, cx: &mut App| {
            this.update(cx, |this, cx| {
                this.session
                    .update(cx, |session, cx| session.navigate(address, cx));
                this.show_code(window, cx);
            })
            .ok();
        };
        choose(title.into(), kind, subject, session, window, cx, go);
    }

    fn choose_from(&mut self, from: &Choose, window: &mut Window, cx: &mut Context<Self>) {
        let title = match from.0 {
            TableKind::Functions => "Choose function to jump to",
            TableKind::Segments => "Choose segment to jump to",
            TableKind::Exports => "Choose an entry point",
            _ => "Choose name",
        };
        self.choose_place(title, from.0, None, window, cx);
    }

    /// Asks where to go. The standard style has a field for it that is always there.
    fn ask_where(&mut self, _: &GoTo, window: &mut Window, cx: &mut Context<Self>) {
        if Style::of(cx) == Style::Standard {
            self.go_to.update(cx, |input, cx| input.focus(window, cx));
            return;
        }
        if self.session.read(cx).program.is_none() {
            return;
        }
        let this = cx.weak_entity();
        Question::new("Jump to address", String::new())
            .hint("An address, a name, or a name and a distance such as sub_401000+12")
            .then(window, cx, move |text, window, cx| {
                this.update(cx, |this, cx| {
                    if !text.is_empty() {
                        this.jump(text, window, cx);
                    }
                })
                .ok();
            });
    }

    /// Goes to a place that someone has written down.
    fn jump(&mut self, text: String, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(memory) = self.memory_place(&text, cx) {
            self.go_to_memory(&GoToMemory(memory), window, cx);
            return;
        }
        self.session
            .update(cx, |session, cx| session.go_to(text, cx));
        self.show_code(window, cx);
    }

    fn find(&mut self, find: &Find, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.read(cx).program.is_some() {
            search_dialog(self.session.clone(), find.0, window, cx);
        }
    }

    fn find_next(&mut self, next: &FindNext, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.read(cx).program.is_none() {
            return;
        }
        let last = self.session.read(cx).last_search(next.0).cloned();
        let wanted = match (last, next.0) {
            (Some(last), _) => last,
            (None, Some(what @ (Search::Code | Search::Data | Search::Unexplored))) => {
                Wanted::next(what)
            }
            // Nobody has said yet what to look for.
            (None, what) => {
                let what = what.unwrap_or(Search::Text);
                return search_dialog(self.session.clone(), what, window, cx);
            }
        };
        self.session
            .update(cx, |session, cx| session.find_next(wanted, cx));
    }

    //---- Saying what bytes are --------------------------------------------------------------

    /// Changes what is at the cursor. With a title, it is a job that can take a while.
    fn change(
        &self,
        job: Option<&'static str>,
        method: &'static str,
        params: Value,
        cx: &mut Context<Self>,
    ) {
        self.session
            .update(cx, |session, cx| session.change(job, method, params, cx));
    }

    fn make_array(&mut self, _: &MakeArray, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.read(cx).program.is_none() {
            return;
        }
        let this = cx.weak_entity();
        Question::new("Convert to array", "2".to_string())
            .hint("How many elements like the one at the cursor")
            .then(window, cx, move |text, _, cx| {
                this.update(cx, |this, cx| match text.parse::<u32>() {
                    Ok(count) => this.change(None, "array.make", json!({ "count": count }), cx),
                    Err(_) => this.session.update(cx, |session, cx| {
                        let text = format!("{text} is not a number of elements");
                        session.notice(Level::Error, text, cx);
                    }),
                })
                .ok();
            });
    }

    /// Writes the number at the cursor in another way.
    fn write_number(&mut self, way: &WriteNumber, window: &mut Window, cx: &mut Context<Self>) {
        let decompiler = self.decompiler.read(cx);
        if !decompiler.focus_handle(cx).contains_focused(window, cx) {
            self.change(None, "number.format", json!({ "format": way.0 }), cx);
            return;
        }
        match decompiler.target() {
            Some(Target::Number(place)) => {
                let mut params = json!(place);
                params["format"] = way.0.into();
                self.session
                    .update(cx, |s, cx| s.edit("number.write", params, cx));
            }
            _ => self.session.update(cx, |session, cx| {
                session.notice(Level::Info, "Click a number in the C code first", cx);
            }),
        }
    }

    /// Switches between the listing and the graph, like the space bar in other tools.
    fn toggle_graph(&mut self, _: &ToggleGraph, window: &mut Window, cx: &mut Context<Self>) {
        if Style::of(cx) == Style::Ida {
            let now = self.code.read(cx).shows_graph();
            let view = if now { View::Listing } else { View::Graph };
            self.show(view, window, cx);
            return;
        }
        let in_graph = self.shown(View::Graph).focus.contains_focused(window, cx);
        let view = if in_graph { View::Listing } else { View::Graph };
        self.show(view, window, cx);
    }

    fn copy_address(&mut self, _: &CopyAddress, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(address) = self.session.read(cx).cursor() {
            cx.write_to_clipboard(ClipboardItem::new_string(address.to_string()));
        }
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

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let style = Style::of(cx);
        let focused = self.views.iter().find(|shown| {
            shown.view.is_in(style) && shown.panel.focus_handle(cx).contains_focused(window, cx)
        });
        if let Some(shown) = focused {
            self.last_view = shown.view;
            if View::CODE.contains(&shown.view) {
                self.last_code = shown.panel.focus_handle(cx);
            }
        }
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
            .on_action(cx.listener(Self::ask_where))
            .on_action(cx.listener(|this, _: &ShowAbout, window, cx| {
                let engine = match &this.session.read(cx).phase {
                    Phase::Ready(info) => info.version.clone(),
                    _ => "not started".into(),
                };
                dialogs::about(engine, window, cx);
            }))
            .on_action(|_: &ShowManual, _, cx| cx.open_url(MANUAL))
            .on_action(cx.listener(|this, _: &CheckForUpdates, _, cx| {
                this.updates
                    .update(cx, |updates, cx| updates.check(true, cx));
            }))
            .on_action(cx.listener(Self::switch_update_check))
            .on_action(cx.listener(Self::show_update))
            .on_action(cx.listener(Self::choose_from))
            .on_action(cx.listener(Self::find))
            .on_action(cx.listener(Self::find_next))
            .on_action(cx.listener(Self::switch_light))
            .on_action(cx.listener(Self::switch_opcode_bytes))
            .on_action(cx.listener(Self::close_view))
            .on_action(cx.listener(|this, _: &ResetDesktop, window, cx| {
                this.in_middle = Self::usual_views(cx);
                this.arrange(window, cx);
            }))
            .on_action(cx.listener(|this, _: &MakeCode, _, cx| {
                this.change(Some("Making code"), "code.make", json!({}), cx);
            }))
            .on_action(cx.listener(|this, _: &MakeFunction, _, cx| {
                this.change(Some("Making a function"), "function.make", json!({}), cx);
            }))
            .on_action(cx.listener(|this, _: &Undefine, _, cx| {
                this.change(None, "code.undefine", json!({}), cx);
            }))
            .on_action(cx.listener(|this, _: &DeleteFunction, _, cx| {
                this.change(None, "function.delete", json!({}), cx);
            }))
            .on_action(cx.listener(|this, data: &MakeData, _, cx| {
                let params = data.0.map_or(json!({}), |size| json!({ "size": size }));
                this.change(None, "data.make", params, cx);
            }))
            .on_action(cx.listener(|this, _: &MakeString, _, cx| {
                this.change(None, "string.make", json!({}), cx);
            }))
            .on_action(cx.listener(Self::make_array))
            .on_action(cx.listener(Self::write_number))
            .on_action(cx.listener(Self::toggle_breakpoint))
            .on_action(cx.listener(Self::start_or_continue))
            .on_action(cx.listener(Self::attach))
            .on_action(cx.listener(Self::pause))
            .on_action(cx.listener(Self::terminate))
            .on_action(cx.listener(Self::detach))
            .on_action(cx.listener(Self::step_into))
            .on_action(cx.listener(Self::step_over))
            .on_action(cx.listener(Self::step_out))
            .on_action(cx.listener(Self::run_to_cursor))
            .on_action(cx.listener(Self::show_instruction))
            .on_action(cx.listener(Self::go_to_memory))
            .on_action(cx.listener(Self::change_register))
            .child(self.render_title_bar(cx))
            .child(self.render_toolbar(cx))
            .when(Style::of(cx) == Style::Ida, |window| {
                window.child(self.band.clone())
            })
            .child(div().flex_1().min_h_0().child(self.dock.clone()))
            .child(self.render_status_bar(cx))
    }
}
