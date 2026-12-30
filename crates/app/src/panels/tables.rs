use std::cmp::Ordering;

use engine::{
    DataType, DefinedString, Export, Found, Function, Import, Patch, Rows, Script, Segment, Symbol,
    Xref,
};
use gpui::{
    Action, AnyElement, App, AppContext, Context, Entity, FocusHandle, InteractiveElement,
    IntoElement, ParentElement, Render, SharedString, Styled, Task, Window, div,
    prelude::FluentBuilder, px,
};
use gpui_component::{
    ActiveTheme, Disableable, Icon, Sizable, StyledExt,
    button::Button,
    h_flex,
    input::{Input, InputEvent, InputState},
    table::{Column, ColumnSort, DataTable, TableDelegate, TableEvent, TableState},
};
use serde_json::json;

use super::{dock_panel, empty, footer, listing::mono};
use crate::{
    actions::{
        Choice, DeleteType, EditScript, EditType, GoToMemory, NewScript, NewType, RevertPatch,
        RunScript, SavePatchedFile, ShowCode,
    },
    address::{Address, Look},
    debugging::read_hex,
    names::Word,
    session::{Session, SessionEvent},
    settings::{Settings, Style},
    views::View,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableKind {
    Functions,
    Symbols,
    Types,
    Strings,
    Segments,
    Imports,
    Exports,
    References,
    /// Everything that a search has found.
    Found,
    Patches,
    Scripts,
    // These are about a program that is being debugged.
    Calls,
    Threads,
    Modules,
    Breakpoints,
    /// Programs that run now, to pick one.
    Processes,
}

impl TableKind {
    /// Whether its rows come from the debugger instead of the engine.
    fn is_for_debugging(self) -> bool {
        matches!(
            self,
            Self::Calls | Self::Threads | Self::Modules | Self::Breakpoints
        )
    }

    /// Column names and widths. The rows below have their cells in this order.
    fn columns(self, style: Style) -> &'static [(&'static str, f32)] {
        match (self, style) {
            (Self::Functions, Style::Standard) => &[
                ("Name", 220.),
                ("Address", 130.),
                ("Size", 70.),
                ("Signature", 420.),
            ],
            (Self::Functions, Style::Ida) => &[
                ("Function name", 200.),
                ("Segment", 75.),
                ("Start", 150.),
                ("Length", 75.),
                ("Prototype", 520.),
            ],
            (Self::Symbols, _) => &[
                ("Name", 300.),
                ("Address", 150.),
                ("Type", 100.),
                ("Namespace", 180.),
                ("Source", 110.),
            ],
            (Self::Types, _) => &[
                ("Name", 190.),
                ("Kind", 75.),
                ("Size", 60.),
                ("Category", 220.),
            ],
            (Self::Strings, Style::Standard) => &[
                ("Address", 130.),
                ("Value", 520.),
                ("Length", 70.),
                ("Type", 120.),
            ],
            (Self::Strings, Style::Ida) => &[
                ("Address", 150.),
                ("Length", 75.),
                ("Type", 120.),
                ("String", 620.),
            ],
            (Self::Segments, _) => &[
                ("Name", 130.),
                ("Start", 150.),
                ("End", 150.),
                ("Size", 100.),
                ("R", 40.),
                ("W", 40.),
                ("X", 40.),
                ("Class", 70.),
                ("Comment", 300.),
            ],
            (Self::Imports, _) => &[
                ("Address", 150.),
                ("Ordinal", 75.),
                ("Name", 380.),
                ("Library", 220.),
            ],
            (Self::Exports, _) => &[("Name", 420.), ("Address", 150.), ("Ordinal", 75.)],
            (Self::References, Style::Standard) => &[
                ("Address", 130.),
                ("Function", 220.),
                ("Type", 170.),
                ("Instruction", 420.),
            ],
            (Self::References, Style::Ida) => &[
                ("Direction", 80.),
                ("Type", 55.),
                ("Address", 150.),
                ("Function", 220.),
                ("Text", 420.),
            ],
            (Self::Found, _) => &[("Address", 150.), ("Function", 220.), ("Text", 620.)],
            (Self::Calls, _) => &[("Address", 150.), ("Function", 420.)],
            (Self::Threads, _) => &[
                ("Now", 45.),
                ("ID", 75.),
                ("Address", 150.),
                ("Place", 300.),
            ],
            (Self::Modules, _) => &[
                ("Name", 170.),
                ("Base", 150.),
                ("Size", 90.),
                ("Path", 520.),
            ],
            (Self::Breakpoints, _) => &[("Address", 150.), ("Place", 420.)],
            (Self::Processes, _) => &[("ID", 80.), ("Name", 420.)],
            (Self::Patches, _) => &[
                ("Address", 150.),
                ("Original", 200.),
                ("Patched", 200.),
                ("Now", 320.),
                ("Function", 220.),
                ("Careful", 420.),
            ],
            (Self::Scripts, _) => &[
                ("Name", 290.),
                ("From", 90.),
                ("Category", 180.),
                ("Description", 900.),
            ],
        }
    }
}

#[derive(Clone)]
enum Cell {
    Text(SharedString),
    Number(u64),
}

impl Cell {
    fn text(&self) -> SharedString {
        match self {
            Cell::Text(text) => text.clone(),
            Cell::Number(number) => number.to_string().into(),
        }
    }

    fn compare(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Cell::Number(a), Cell::Number(b)) => a.cmp(b),
            _ => self.text().to_lowercase().cmp(&other.text().to_lowercase()),
        }
    }
}

struct Row {
    /// Where the row leads: an address, or the path of a type or script.
    address: SharedString,
    cells: Vec<Cell>,
    /// Everything searchable, in lower case.
    search: String,
}

impl Row {
    fn new(address: &str, cells: Vec<Cell>) -> Self {
        let search = cells
            .iter()
            .map(|cell| cell.text().to_lowercase())
            .collect::<Vec<_>>()
            .join("\n");
        Self {
            address: SharedString::from(address.to_owned()),
            cells,
            search,
        }
    }
}

fn text(value: impl Into<SharedString>) -> Cell {
    Cell::Text(value.into())
}

fn number(value: Option<u64>) -> Cell {
    value.map_or_else(|| text(""), Cell::Number)
}

fn function_row(f: Function, look: Look) -> Row {
    let start = look.address(&f.address);
    let cells = match look.style {
        Style::Standard => vec![
            text(f.name),
            text(start),
            Cell::Number(f.size),
            text(f.signature),
        ],
        Style::Ida => vec![
            text(f.name),
            text(f.segment),
            text(start),
            Cell::Number(f.size),
            text(f.signature),
        ],
    };
    Row::new(&f.address, cells)
}

fn symbol_row(s: Symbol, look: Look) -> Row {
    let kind = match (s.external, s.exported) {
        (true, _) => "Import".to_string(),
        (_, true) => format!("{}, exported", s.kind),
        _ => s.kind,
    };
    Row::new(
        &s.address,
        vec![
            text(s.name),
            text(look.address(&s.address)),
            text(kind),
            text(s.namespace),
            text(s.source),
        ],
    )
}

fn type_row(t: DataType) -> Row {
    Row::new(
        &t.path,
        vec![
            text(t.name),
            text(t.kind),
            Cell::Number(t.size),
            text(t.category),
        ],
    )
}

fn string_row(s: DefinedString, look: Look) -> Row {
    let value = s.value.unwrap_or_default().replace(['\r', '\n', '\t'], " ");
    let address = text(look.address(&s.address));
    let (value, length, kind) = (text(value), Cell::Number(s.length as u64), text(s.kind));
    let cells = match look.style {
        Style::Standard => vec![address, value, length, kind],
        Style::Ida => vec![address, length, kind, value],
    };
    Row::new(&s.address, cells)
}

fn segment_row(s: Segment, look: Look) -> Row {
    // In IDA, a segment ends at the first address after it.
    let end = match (look.style, Address::parse(&s.start)) {
        (Style::Ida, Some(start)) => start.plus(s.size),
        _ => s.end,
    };
    let mut access = s.access.chars().map(|allowed| match allowed {
        '-' => text("."),
        letter => text(letter.to_string()),
    });
    let mut allowed = || access.next().unwrap_or_else(|| text(""));
    Row::new(
        &s.start,
        vec![
            text(s.name),
            text(look.address(&s.start)),
            text(look.address(&end)),
            Cell::Number(s.size),
            allowed(),
            allowed(),
            allowed(),
            text(s.class),
            text(s.comment.unwrap_or_default()),
        ],
    )
}

fn import_row(i: Import, look: Look) -> Row {
    Row::new(
        &i.address,
        vec![
            text(look.address(&i.address)),
            number(i.ordinal),
            text(i.name),
            text(i.library),
        ],
    )
}

fn export_row(e: Export, look: Look) -> Row {
    Row::new(
        &e.address,
        vec![
            text(e.name),
            text(look.address(&e.address)),
            number(e.ordinal),
        ],
    )
}

/// `subject` is the place that is referred to.
fn reference_row(x: Xref, subject: &str, look: Look) -> Row {
    let from = text(look.address(&x.from));
    let function = text(x.function.unwrap_or_default());
    let instruction = text(x.text.unwrap_or_default());
    let cells = match look.style {
        Style::Standard => vec![from, function, text(x.kind), instruction],
        Style::Ida => {
            let offset = |address: &str| Address::parse(address).map(|address| address.offset);
            let up = offset(&x.from) < offset(subject);
            vec![
                text(if up { "Up" } else { "Down" }),
                text(reference_letter(&x.kind)),
                from,
                function,
                instruction,
            ]
        }
    };
    Row::new(&x.from, cells)
}

/// One letter for calls (p), jumps (j), reading, writing, and taking the address (o).
fn reference_letter(kind: &str) -> &'static str {
    let has = |word| kind.to_uppercase().contains(word);
    match () {
        () if has("CALL") => "p",
        () if has("JUMP") => "j",
        () if has("WRITE") => "w",
        () if has("READ") => "r",
        () => "o",
    }
}

fn patch_row(p: Patch, look: Look) -> Row {
    Row::new(
        &p.address,
        vec![
            text(look.address(&p.address)),
            text(p.original),
            text(p.patched),
            text(p.text),
            text(p.function),
            text(p.caution.unwrap_or_default()),
        ],
    )
}

fn script_row(s: Script) -> Row {
    Row::new(
        &s.path,
        vec![
            text(s.name),
            text(if s.own { "You" } else { "Ghidra" }),
            text(s.category),
            text(s.description),
        ],
    )
}

fn found_row(f: Found, look: Look) -> Row {
    Row::new(
        &f.address,
        vec![
            text(look.address(&f.address)),
            text(f.function.unwrap_or_default()),
            text(f.text),
        ],
    )
}

fn process_row(process: debugger::Process) -> Row {
    let id = process.id.to_string();
    Row::new(
        &id,
        vec![Cell::Number(process.id.into()), text(process.name)],
    )
}

struct Delegate {
    kind: TableKind,
    style: Style,
    rows: Vec<Row>,
    /// Which rows are shown, in order.
    shown: Vec<usize>,
    filter: String,
    sort: Option<(usize, bool)>,
}

impl Delegate {
    fn refresh(&mut self) {
        let words: Vec<_> = self.filter.split_whitespace().map(Word::new).collect();
        self.shown = (0..self.rows.len())
            .filter(|&row| words.iter().all(|word| word.is_in(&self.rows[row].search)))
            .collect();
        if let Some((column, descending)) = self.sort {
            let rows = &self.rows;
            self.shown.sort_by(|&a, &b| {
                let order = rows[a].cells[column].compare(&rows[b].cells[column]);
                if descending { order.reverse() } else { order }
            });
        }
    }
}

impl TableDelegate for Delegate {
    fn columns_count(&self, _: &App) -> usize {
        self.kind.columns(self.style).len()
    }

    fn rows_count(&self, _: &App) -> usize {
        self.shown.len()
    }

    fn column(&self, index: usize, _: &App) -> Column {
        let (name, width) = self.kind.columns(self.style)[index];
        Column::new(name, name)
            .width(px(width))
            .sortable()
            .movable(false)
    }

    fn perform_sort(
        &mut self,
        column: usize,
        sort: ColumnSort,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) {
        self.sort = match sort {
            ColumnSort::Default => None,
            ColumnSort::Ascending => Some((column, false)),
            ColumnSort::Descending => Some((column, true)),
        };
        self.refresh();
        cx.notify();
    }

    fn render_td(
        &mut self,
        row: usize,
        column: usize,
        _: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let cell = self
            .shown
            .get(row)
            .map(|&row| self.rows[row].cells[column].text());
        let icon = match self.kind {
            TableKind::Functions => Some("icons/square-function.svg"),
            TableKind::Imports => Some("icons/arrow-down-to-line.svg"),
            TableKind::Exports => Some("icons/arrow-up-from-line.svg"),
            _ => None,
        };
        let icon = icon.filter(|_| column == 0 && self.style == Style::Ida);
        h_flex()
            .gap_1()
            .children(icon.map(|icon| Icon::default().path(icon).xsmall()))
            .child(div().truncate().child(cell.unwrap_or_default()))
    }
}

pub struct TablePanel {
    session: Entity<Session>,
    focus: FocusHandle,
    table: Entity<TableState<Delegate>>,
    filter: Entity<InputState>,
    truncated: bool,
    error: Option<SharedString>,
    /// For references: the address they lead to.
    subject: Option<SharedString>,
    /// The address or path of the selected row.
    selected: Option<SharedString>,
    /// Whether it is in a dialog where someone picks a row.
    is_chooser: bool,
    load: Option<Task<()>>,
}

dock_panel!(TablePanel, "table", |this, cx| {
    let view = View::Table(this.table.read(cx).delegate().kind);
    let title = view.title(Style::of(cx));
    let title = match &this.subject {
        Some(subject) => format!(
            "{title} to {}",
            this.session.read(cx).look(cx).address(subject)
        ),
        None if view == View::Table(TableKind::Found) => {
            match this.session.read(cx).found.text.as_ref() {
                "" => title.to_string(),
                text => format!("{title} of: {}", text.chars().take(24).collect::<String>()),
            }
        }
        None => title.to_string(),
    };
    (view, title)
});

impl TablePanel {
    pub fn new(
        kind: TableKind,
        session: Entity<Session>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let delegate = Delegate {
            kind,
            style: Style::of(cx),
            rows: Vec::new(),
            shown: Vec::new(),
            filter: String::new(),
            sort: None,
        };
        let table = cx.new(|cx| TableState::new(delegate, window, cx).col_selectable(false));
        let filter = cx.new(|cx| InputState::new(window, cx).placeholder("Filter"));

        cx.subscribe(&session, move |this, _, event, cx| match event {
            SessionEvent::ProgramOpened | SessionEvent::ProgramClosed => {
                this.subject = None;
                this.reload(cx);
            }
            // Scripts do not depend on the program, and a run should not undo the selection.
            SessionEvent::ProgramChanged if kind != TableKind::Scripts => this.reload(cx),
            SessionEvent::ScriptsChanged if kind == TableKind::Scripts => this.reload(cx),
            SessionEvent::Found if kind == TableKind::Found => this.reload(cx),
            _ => {}
        })
        .detach();
        if kind.is_for_debugging() {
            let debugging = session.read(cx).debugging.clone();
            cx.observe(&debugging, |this, _, cx| this.reload(cx))
                .detach();
        }
        cx.observe_global::<Settings>(Self::use_style).detach();
        cx.subscribe_in(&table, window, |this, table, event, window, cx| {
            let (TableEvent::SelectRow(row) | TableEvent::DoubleClickedRow(row)) = event else {
                return;
            };
            let delegate = table.read(cx).delegate();
            let Some(&row) = delegate.shown.get(*row) else {
                return;
            };
            let place = delegate.rows[row].address.clone();
            let opens = matches!(event, TableEvent::DoubleClickedRow(_));
            let style = delegate.style;
            if this.is_chooser {
                this.selected = Some(place);
                if opens {
                    window.dispatch_action(Box::new(Choice), cx);
                }
                cx.notify();
                return;
            }
            match delegate.kind {
                TableKind::Types if opens => {
                    window.dispatch_action(Box::new(EditType(place.to_string())), cx);
                }
                TableKind::Scripts if opens => {
                    window.dispatch_action(Box::new(EditScript(place.to_string())), cx);
                }
                TableKind::Threads if opens => {
                    if let Ok(id) = place.parse() {
                        let debugging = this.session.read(cx).debugging.read(cx);
                        debugging.with(|debugger| debugger.select_thread(id));
                    }
                }
                TableKind::Calls | TableKind::Modules if opens => {
                    if let Some(memory) = read_hex(&place) {
                        window.dispatch_action(Box::new(GoToMemory(memory)), cx);
                    }
                }
                TableKind::Types
                | TableKind::Scripts
                | TableKind::Threads
                | TableKind::Calls
                | TableKind::Modules
                | TableKind::Processes => {}
                // Tables are in front of the code in the IDA style, so only a double click goes
                // there.
                _ if style == Style::Ida && !opens => {}
                _ => {
                    let address = place.clone();
                    this.session
                        .update(cx, |session, cx| session.navigate(address, cx));
                    if style == Style::Ida {
                        window.dispatch_action(Box::new(ShowCode), cx);
                    }
                }
            }
            this.selected = Some(place);
            cx.notify();
        })
        .detach();
        cx.subscribe(&filter, |this, filter, event, cx| {
            if matches!(event, InputEvent::Change) {
                let value = filter.read(cx).value().to_string();
                this.table.update(cx, |table, cx| {
                    table.delegate_mut().filter = value;
                    table.delegate_mut().refresh();
                    cx.notify();
                });
                this.select_none(cx);
            }
        })
        .detach();

        Self {
            session,
            focus: cx.focus_handle(),
            table,
            filter,
            truncated: false,
            error: None,
            subject: None,
            selected: None,
            is_chooser: false,
            load: None,
        }
    }

    /// A list for a dialog.
    pub fn chooser(
        kind: TableKind,
        subject: Option<SharedString>,
        session: Entity<Session>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut this = Self::new(kind, session, window, cx);
        this.is_chooser = true;
        this.subject = subject;
        this.reload(cx);
        this
    }

    /// Puts the keyboard in the field that filters the list.
    pub fn focus_filter(&self, window: &mut Window, cx: &mut App) {
        self.filter
            .update(cx, |filter, cx| filter.focus(window, cx));
    }

    /// What someone has picked: the selected row, or the first one if there is none.
    pub fn choice(&self, cx: &App) -> Option<SharedString> {
        let delegate = self.table.read(cx).delegate();
        let first = || Some(delegate.rows[*delegate.shown.first()?].address.clone());
        self.selected.clone().or_else(first)
    }

    /// Goes some rows up or down, for the arrow keys while someone writes a filter.
    pub fn move_choice(&mut self, by: isize, cx: &mut Context<Self>) {
        self.table.update(cx, |table, cx| {
            let count = table.delegate().shown.len();
            if count > 0 {
                let row = match table.selected_row() {
                    Some(row) => row.saturating_add_signed(by).min(count - 1),
                    None => 0,
                };
                table.set_selected_row(row, cx);
                table.scroll_to_row(row, cx);
            }
        });
    }

    /// Has the columns of the style that the settings say. The rows for them come from the engine
    /// once it writes in that style.
    fn use_style(&mut self, cx: &mut Context<Self>) {
        let style = Style::of(cx);
        let delegate = self.table.read(cx).delegate();
        let (kind, old) = (delegate.kind, delegate.style);
        if style == old {
            return;
        }
        let same = kind.columns(style) == kind.columns(old);
        if !same {
            self.load = None;
            self.set_rows(Vec::new(), false, cx);
        }
        self.table.update(cx, |table, cx| {
            let delegate = table.delegate_mut();
            delegate.style = style;
            if !same {
                delegate.sort = None;
                table.refresh(cx);
            }
            cx.notify();
        });
    }

    pub fn show_references_to(&mut self, address: SharedString, cx: &mut Context<Self>) {
        self.subject = Some(address);
        self.reload(cx);
        cx.notify();
    }

    /// The rows about the program that is being debugged.
    fn debugging_rows(&self, kind: TableKind, cx: &App) -> Vec<Row> {
        let session = self.session.read(cx);
        let (look, debugging) = (session.look(cx), session.debugging.read(cx));
        if kind == TableKind::Breakpoints {
            let rows = debugging.breakpoints().map(|address| {
                let is_here = debugging.instruction().as_deref() == Some(address.as_ref());
                let state = if is_here {
                    "The program is here"
                } else {
                    "Enabled"
                };
                Row::new(address, vec![text(look.address(address)), text(state)])
            });
            return rows.collect();
        }
        let Some(stop) = debugging.stop() else {
            return Vec::new();
        };
        let digits = debugging.bits as usize / 4;
        let hex = |value: u64| text(format!("{value:0digits$X}"));
        match kind {
            TableKind::Calls => stop
                .calls
                .iter()
                .map(|call| {
                    let cells = vec![hex(call.address), text(debugging.place(call))];
                    Row::new(&format!("{:x}", call.address), cells)
                })
                .collect(),
            TableKind::Threads => stop
                .threads
                .iter()
                .map(|thread| {
                    let shown = if thread.id == stop.thread { "➔" } else { "" };
                    Row::new(
                        &thread.id.to_string(),
                        vec![
                            text(shown),
                            Cell::Number(thread.id.into()),
                            hex(thread.place.address),
                            text(debugging.place(&thread.place)),
                        ],
                    )
                })
                .collect(),
            TableKind::Modules => stop
                .modules
                .iter()
                .map(|module| {
                    let file = module.file.as_ref().map(|file| file.display().to_string());
                    Row::new(
                        &format!("{:x}", module.base),
                        vec![
                            text(module.name.clone()),
                            hex(module.base),
                            Cell::Number(module.size),
                            text(file.unwrap_or_default()),
                        ],
                    )
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    fn reload(&mut self, cx: &mut Context<Self>) {
        let kind = self.table.read(cx).delegate().kind;
        if kind.is_for_debugging() {
            let rows = self.debugging_rows(kind, cx);
            self.set_rows(rows, false, cx);
            return;
        }
        if kind == TableKind::Processes {
            let rows = debugger::processes().map(|all| all.into_iter().map(process_row).collect());
            self.set_rows(rows.unwrap_or_default(), false, cx);
            return;
        }
        if self.session.read(cx).program.is_none() {
            self.load = None;
            self.set_rows(Vec::new(), false, cx);
            return;
        }
        let look = self.session.read(cx).look(cx);
        let none = json!({});
        match kind {
            TableKind::Found => {
                let found = &self.session.read(cx).found;
                let rows = found.rows.iter().cloned().map(|f| found_row(f, look));
                let (rows, truncated) = (rows.collect(), found.truncated);
                self.set_rows(rows, truncated, cx);
            }
            // Handled above.
            TableKind::Calls
            | TableKind::Threads
            | TableKind::Modules
            | TableKind::Breakpoints
            | TableKind::Processes => {}
            TableKind::Functions => {
                self.fetch("functions", none, move |f| function_row(f, look), cx);
            }
            TableKind::Symbols => self.fetch("symbols", none, move |s| symbol_row(s, look), cx),
            TableKind::Types => self.fetch("types", none, type_row, cx),
            TableKind::Scripts => self.fetch("scripts", none, script_row, cx),
            TableKind::Patches => self.fetch("patches", none, move |p| patch_row(p, look), cx),
            TableKind::Strings => self.fetch("strings", none, move |s| string_row(s, look), cx),
            TableKind::Segments => self.fetch("segments", none, move |s| segment_row(s, look), cx),
            TableKind::Imports => self.fetch("imports", none, move |i| import_row(i, look), cx),
            TableKind::Exports => self.fetch("exports", none, move |e| export_row(e, look), cx),
            TableKind::References => match self.subject.clone() {
                Some(address) => {
                    let params = json!({ "address": address });
                    let to_row = move |x| reference_row(x, &address, look);
                    self.fetch("xrefs", params, to_row, cx);
                }
                None => self.set_rows(Vec::new(), false, cx),
            },
        }
    }

    fn fetch<T: serde::de::DeserializeOwned + Send + 'static>(
        &mut self,
        method: &str,
        params: serde_json::Value,
        to_row: impl Fn(T) -> Row + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        let answer = self.session.read(cx).request::<Rows<T>>(method, params);
        // Large tables take a moment to convert, so that happens off the UI thread too.
        let rows = cx.background_spawn(async move {
            let answer = answer.await?;
            let rows = answer.rows.into_iter().map(to_row).collect::<Vec<_>>();
            engine::Result::Ok((rows, answer.truncated))
        });
        self.load = Some(cx.spawn(async move |this, cx| {
            let rows = rows.await;
            this.update(cx, |this, cx| match rows {
                Ok((rows, truncated)) => this.set_rows(rows, truncated, cx),
                Err(error) => {
                    this.set_rows(Vec::new(), false, cx);
                    this.error = Some(error.to_string().into());
                }
            })
            .ok();
        }));
    }

    fn set_rows(&mut self, rows: Vec<Row>, truncated: bool, cx: &mut Context<Self>) {
        self.truncated = truncated;
        self.error = None;
        self.table.update(cx, |table, cx| {
            table.delegate_mut().rows = rows;
            table.delegate_mut().refresh();
            cx.notify();
        });
        self.select_none(cx);
    }

    /// Forgets the selected row after the rows have changed. A dialog has the first one selected.
    fn select_none(&mut self, cx: &mut Context<Self>) {
        self.selected = None;
        let first = self.is_chooser && !self.table.read(cx).delegate().shown.is_empty();
        self.table.update(cx, |table, cx| {
            if first {
                table.set_selected_row(0, cx);
            } else {
                table.clear_selection(cx);
            }
        });
        cx.notify();
    }
}

/// The buttons beside the filter: a label, and what it does if that is possible now.
fn buttons(kind: TableKind, open: bool, selected: Option<&SharedString>) -> Vec<AnyElement> {
    let selected = selected.map(ToString::to_string);
    let on_selected = |action: fn(String) -> Box<dyn Action>| selected.clone().map(action);
    let always = |action: Box<dyn Action>| open.then_some(action);
    let choices = match kind {
        TableKind::Types => vec![
            ("New", always(Box::new(NewType))),
            ("Edit", on_selected(|path| Box::new(EditType(path)))),
            ("Delete", on_selected(|path| Box::new(DeleteType(path)))),
        ],
        TableKind::Patches => vec![
            (
                "Revert",
                on_selected(|address| Box::new(RevertPatch(address))),
            ),
            ("Save patched file…", always(Box::new(SavePatchedFile))),
        ],
        TableKind::Scripts => vec![
            ("Run", on_selected(|path| Box::new(RunScript(path)))),
            ("Edit", on_selected(|path| Box::new(EditScript(path)))),
            ("New", always(Box::new(NewScript))),
        ],
        _ => vec![],
    };
    choices
        .into_iter()
        .map(|(label, action)| {
            Button::new(label)
                .label(label)
                .xsmall()
                .disabled(action.is_none())
                .on_click(move |_, window, cx| {
                    if let Some(action) = &action {
                        window.dispatch_action(action.boxed_clone(), cx);
                    }
                })
                .into_any_element()
        })
        .collect()
}

impl Render for TablePanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let delegate = self.table.read(cx).delegate();
        let open = self.session.read(cx).program.is_some();
        let buttons = buttons(delegate.kind, open, self.selected.as_ref());
        let (shown, total) = (delegate.shown.len(), delegate.rows.len());
        let count = match (shown == total, self.truncated) {
            (true, false) => format!("{total}"),
            (false, false) => format!("{shown} of {total}"),
            (_, true) => format!("{shown} of the first {total}; the rest were left out"),
        };
        let content = if let Some(error) = &self.error {
            empty(error.clone(), cx).into_any_element()
        } else if total == 0 {
            let hint = match (delegate.kind, delegate.style) {
                (TableKind::Processes, _) => "Nothing here",
                _ if !open => "Open a program first",
                (TableKind::References, _) if self.subject.is_none() => {
                    "Press X in the code to see what refers to the cursor"
                }
                (TableKind::References, _) if self.is_chooser => "Nothing refers to this",
                (TableKind::Patches, _) => "Press Ctrl+Alt+K in the code to change an instruction",
                (TableKind::Breakpoints, _) => "Press F2 in the code to set a breakpoint",
                (TableKind::Found, _) => "Press Alt+T for a text, or Alt+B for bytes",
                (TableKind::Calls | TableKind::Threads | TableKind::Modules, _) => {
                    "This has something while a program that is being debugged stands still"
                }
                _ => "Nothing here",
            };
            empty(hint, cx).into_any_element()
        } else {
            DataTable::new(&self.table)
                .xsmall()
                .bordered(false)
                .into_any_element()
        };
        let ida = delegate.style == Style::Ida;
        let line = self.table.read(cx).selected_row().map_or(0, |row| row + 1);
        // IDA says below a list where someone is in it.
        let position = ida.then(|| {
            let name = self.selected.as_ref().filter(|_| line > 0).map(|_| {
                let delegate = self.table.read(cx).delegate();
                let row = delegate.shown.get(line - 1).map(|&row| &delegate.rows[row]);
                row.map_or_else(String::new, |row| format!(", /{}", row.cells[0].text()))
            });
            format!("Line {line} of {shown}{}", name.unwrap_or_default())
        });
        div()
            .track_focus(&self.focus)
            .size_full()
            .when(ida, |panel| panel.flex().flex_col_reverse())
            .when(!ida, |panel| panel.v_flex())
            .children(position.map(|text| footer(text, cx)))
            .child(
                h_flex()
                    .flex_none()
                    .p_1()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .child(Input::new(&self.filter).xsmall().cleanable(true)),
                    )
                    .child(
                        div()
                            .px_1()
                            .text_xs()
                            .text_color(if self.truncated {
                                cx.theme().warning
                            } else {
                                cx.theme().muted_foreground
                            })
                            .child(count),
                    )
                    .children(buttons),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .font_family(mono(cx))
                    .child(content),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delegate() -> Delegate {
        let row = |name: &'static str, size| {
            Row::new(
                name,
                vec![text(name), text("00"), Cell::Number(size), text("void")],
            )
        };
        let mut delegate = Delegate {
            kind: TableKind::Functions,
            style: Style::Standard,
            rows: vec![
                row("main", 90),
                row("Read_file", 1000),
                row("read_line", 200),
            ],
            shown: Vec::new(),
            filter: String::new(),
            sort: None,
        };
        delegate.refresh();
        delegate
    }

    #[test]
    fn filter_ignores_case_and_needs_every_word() {
        let mut delegate = delegate();
        assert_eq!(delegate.shown, [0, 1, 2]);
        delegate.filter = "READ".into();
        delegate.refresh();
        assert_eq!(delegate.shown, [1, 2]);
        delegate.filter = "read line".into();
        delegate.refresh();
        assert_eq!(delegate.shown, [2]);
    }

    #[test]
    fn rows_have_a_cell_for_every_column() {
        for style in [Style::Standard, Style::Ida] {
            let look = Look::new(style, "x86:LE:64:default");
            let count = |kind: TableKind| kind.columns(style).len();
            let function = json!({
                "address": "140001000", "name": "f", "signature": "void f()", "size": 4,
                "segment": ".text", "thunk": false,
            });
            let function = function_row(serde_json::from_value(function).unwrap(), look);
            assert_eq!(function.cells.len(), count(TableKind::Functions));
            let string = json!({ "address": "1400", "value": "a", "type": "string", "length": 2 });
            let string = string_row(serde_json::from_value(string).unwrap(), look);
            assert_eq!(string.cells.len(), count(TableKind::Strings));
            let segment = json!({
                "name": ".text", "start": "140001000", "end": "140001fff", "size": 4096,
                "access": "R-X", "class": "CODE",
            });
            let segment = segment_row(serde_json::from_value(segment).unwrap(), look);
            assert_eq!(segment.cells.len(), count(TableKind::Segments));
            let end = match style {
                Style::Standard => "140001fff",
                Style::Ida => "0000000140002000",
            };
            assert_eq!(segment.cells[2].text(), end);
            let import = json!({ "address": "1400", "name": "Sleep", "library": "KERNEL32.DLL" });
            let import = import_row(serde_json::from_value(import).unwrap(), look);
            assert_eq!(import.cells.len(), count(TableKind::Imports));
            let export = json!({ "address": "1400", "name": "DllMain", "ordinal": 1 });
            let export = export_row(serde_json::from_value(export).unwrap(), look);
            assert_eq!(export.cells.len(), count(TableKind::Exports));
            let xref = json!({ "from": "1300", "type": "UNCONDITIONAL_CALL" });
            let xref = reference_row(serde_json::from_value(xref).unwrap(), "1400", look);
            assert_eq!(xref.cells.len(), count(TableKind::References));
            if style == Style::Ida {
                assert_eq!(
                    (&*xref.cells[0].text(), &*xref.cells[1].text()),
                    ("Up", "p")
                );
            }
        }
    }

    #[test]
    fn numbers_sort_as_numbers() {
        let mut delegate = delegate();
        delegate.sort = Some((2, true));
        delegate.refresh();
        assert_eq!(delegate.shown, [1, 2, 0]);
    }
}
