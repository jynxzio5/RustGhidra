use std::cmp::Ordering;

use engine::{
    DataType, DefinedString, Export, Function, Import, Patch, Rows, Script, Segment, Symbol, Xref,
};
use gpui::{
    Action, AnyElement, App, AppContext, Context, Entity, FocusHandle, InteractiveElement,
    IntoElement, ParentElement, Render, SharedString, Styled, Task, Window, div, px,
};
use gpui_component::{
    ActiveTheme, Disableable, Sizable, StyledExt,
    button::Button,
    h_flex,
    input::{Input, InputEvent, InputState},
    table::{Column, ColumnSort, DataTable, TableDelegate, TableEvent, TableState},
};
use serde_json::json;

use super::{dock_panel, empty, listing::mono};
use crate::{
    actions::{
        DeleteType, EditScript, EditType, NewScript, NewType, RevertPatch, RunScript,
        SavePatchedFile, ShowCode,
    },
    address::{Address, Look},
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
    Patches,
    Scripts,
}

impl TableKind {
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
        div().truncate().child(cell.unwrap_or_default())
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
    load: Option<Task<()>>,
}

dock_panel!(TablePanel, "table", |this, cx| {
    let title = View::Table(this.table.read(cx).delegate().kind).title(Style::of(cx));
    match &this.subject {
        Some(subject) => format!(
            "{title} to {}",
            this.session.read(cx).look(cx).address(subject)
        ),
        None => title.to_string(),
    }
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
            _ => {}
        })
        .detach();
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
            match delegate.kind {
                TableKind::Types if opens => {
                    window.dispatch_action(Box::new(EditType(place.to_string())), cx);
                }
                TableKind::Scripts if opens => {
                    window.dispatch_action(Box::new(EditScript(place.to_string())), cx);
                }
                TableKind::Types | TableKind::Scripts => {}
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
                    table.clear_selection(cx);
                    cx.notify();
                });
                this.selected = None;
                cx.notify();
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
            load: None,
        }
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

    fn reload(&mut self, cx: &mut Context<Self>) {
        if self.session.read(cx).program.is_none() {
            self.load = None;
            self.set_rows(Vec::new(), false, cx);
            return;
        }
        let look = self.session.read(cx).look(cx);
        let none = json!({});
        match self.table.read(cx).delegate().kind {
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
        self.selected = None;
        self.table.update(cx, |table, cx| {
            table.delegate_mut().rows = rows;
            table.delegate_mut().refresh();
            table.clear_selection(cx);
            cx.notify();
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
                _ if !open => "Open a program first",
                (TableKind::References, _) if self.subject.is_none() => {
                    "Press X in the code to see what refers to the cursor"
                }
                (TableKind::Patches, Style::Standard) => {
                    "Press P in the listing to change an instruction"
                }
                (TableKind::Patches, Style::Ida) => {
                    "Press Ctrl+Alt+K in the code to change an instruction"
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
        div()
            .track_focus(&self.focus)
            .size_full()
            .v_flex()
            .child(
                h_flex()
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
