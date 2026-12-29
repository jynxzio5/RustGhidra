use std::cmp::Ordering;

use engine::{DataType, DefinedString, Function, Patch, Rows, Script, Symbol, Xref};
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
        SavePatchedFile,
    },
    session::{Session, SessionEvent},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TableKind {
    Functions,
    Symbols,
    Types,
    Strings,
    References,
    Patches,
    Scripts,
}

impl TableKind {
    fn title(self) -> &'static str {
        match self {
            Self::Functions => "Functions",
            Self::Symbols => "Symbols",
            Self::Types => "Types",
            Self::Strings => "Strings",
            Self::References => "References",
            Self::Patches => "Patches",
            Self::Scripts => "Scripts",
        }
    }

    /// Column names and widths. The first column whose name is "Address" is where a row leads.
    fn columns(self) -> &'static [(&'static str, f32)] {
        match self {
            Self::Functions => &[
                ("Name", 220.),
                ("Address", 130.),
                ("Size", 70.),
                ("Signature", 420.),
            ],
            Self::Symbols => &[
                ("Name", 260.),
                ("Address", 130.),
                ("Type", 100.),
                ("Namespace", 180.),
                ("Source", 110.),
            ],
            Self::Types => &[
                ("Name", 190.),
                ("Kind", 75.),
                ("Size", 60.),
                ("Category", 220.),
            ],
            Self::Strings => &[
                ("Address", 130.),
                ("Value", 520.),
                ("Length", 70.),
                ("Type", 120.),
            ],
            Self::References => &[
                ("Address", 130.),
                ("Function", 220.),
                ("Type", 170.),
                ("Instruction", 420.),
            ],
            Self::Patches => &[
                ("Address", 130.),
                ("Original", 200.),
                ("Patched", 200.),
                ("Now", 320.),
                ("Function", 220.),
                ("Careful", 420.),
            ],
            Self::Scripts => &[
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

fn function_row(f: Function) -> Row {
    let address = f.address.clone();
    Row::new(
        &address,
        vec![
            text(f.name),
            text(f.address),
            Cell::Number(f.size),
            text(f.signature),
        ],
    )
}

fn symbol_row(s: Symbol) -> Row {
    let kind = match (s.external, s.exported) {
        (true, _) => "Import".to_string(),
        (_, true) => format!("{}, exported", s.kind),
        _ => s.kind,
    };
    let address = s.address.clone();
    Row::new(
        &address,
        vec![
            text(s.name),
            text(s.address),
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

fn string_row(s: DefinedString) -> Row {
    let address = s.address.clone();
    let value = s.value.unwrap_or_default().replace(['\r', '\n', '\t'], " ");
    Row::new(
        &address,
        vec![
            text(s.address),
            text(value),
            Cell::Number(s.length as u64),
            text(s.kind),
        ],
    )
}

fn reference_row(x: Xref) -> Row {
    let address = x.from.clone();
    Row::new(
        &address,
        vec![
            text(x.from),
            text(x.function.unwrap_or_default()),
            text(x.kind),
            text(x.text.unwrap_or_default()),
        ],
    )
}

fn patch_row(p: Patch) -> Row {
    Row::new(
        &p.address,
        vec![
            text(p.address.clone()),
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
    rows: Vec<Row>,
    /// Which rows are shown, in order.
    shown: Vec<usize>,
    filter: String,
    sort: Option<(usize, bool)>,
}

impl Delegate {
    fn refresh(&mut self) {
        let words: Vec<_> = self
            .filter
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        self.shown = (0..self.rows.len())
            .filter(|&row| {
                words
                    .iter()
                    .all(|word| self.rows[row].search.contains(word))
            })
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
        self.kind.columns().len()
    }

    fn rows_count(&self, _: &App) -> usize {
        self.shown.len()
    }

    fn column(&self, index: usize, _: &App) -> Column {
        let (name, width) = self.kind.columns()[index];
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
    let kind = this.table.read(cx).delegate().kind;
    match &this.subject {
        Some(subject) => format!("{} to {subject}", kind.title()),
        None => kind.title().to_string(),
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
            match delegate.kind {
                TableKind::Types if opens => {
                    window.dispatch_action(Box::new(EditType(place.to_string())), cx);
                }
                TableKind::Scripts if opens => {
                    window.dispatch_action(Box::new(EditScript(place.to_string())), cx);
                }
                TableKind::Types | TableKind::Scripts => {}
                _ => {
                    let address = place.clone();
                    this.session
                        .update(cx, |session, cx| session.navigate(address, cx));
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
        match self.table.read(cx).delegate().kind {
            TableKind::Functions => self.fetch("functions", json!({}), function_row, cx),
            TableKind::Symbols => self.fetch("symbols", json!({}), symbol_row, cx),
            TableKind::Types => self.fetch("types", json!({}), type_row, cx),
            TableKind::Scripts => self.fetch("scripts", json!({}), script_row, cx),
            TableKind::Patches => self.fetch("patches", json!({}), patch_row, cx),
            TableKind::Strings => self.fetch("strings", json!({}), string_row, cx),
            TableKind::References => match self.subject.clone() {
                Some(address) => {
                    self.fetch("xrefs", json!({ "address": address }), reference_row, cx);
                }
                None => self.set_rows(Vec::new(), false, cx),
            },
        }
    }

    fn fetch<T: serde::de::DeserializeOwned + Send + 'static>(
        &mut self,
        method: &str,
        params: serde_json::Value,
        to_row: fn(T) -> Row,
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
            let hint = match (delegate.kind, self.session.read(cx).program.is_some()) {
                (_, false) => "Open a program first",
                (TableKind::References, _) if self.subject.is_none() => {
                    "Press X in the listing to see what refers to the cursor"
                }
                (TableKind::Patches, _) => "Press P in the listing to change an instruction",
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
    fn numbers_sort_as_numbers() {
        let mut delegate = delegate();
        delegate.sort = Some((2, true));
        delegate.refresh();
        assert_eq!(delegate.shown, [1, 2, 0]);
    }
}
