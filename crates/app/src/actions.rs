use gpui::{Action, App, Global, KeyBinding, actions};

use crate::{panels::TableKind, settings::Style, views::View};

actions!(
    rustghidra,
    [
        NewProject,
        OpenProject,
        ImportFile,
        Save,
        Quit,
        Undo,
        Redo,
        Analyze,
        RecoverClasses,
        CancelJob,
        GoTo,
        GoBack,
        GoForward,
        Rename,
        SplitVariable,
        EditComment,
        SetType,
        NewType,
        PatchCode,
        PatchBytes,
        SavePatchedFile,
        SaveData,
        NewScript,
        ShowReferences,
        ToggleGraph,
        ToggleCode,
        ShowCode,
        SwitchStyle,
        CopyAddress,
        ToggleFold,
        FoldAll,
        UnfoldAll,
        CursorUp,
        CursorDown,
        PageUp,
        PageDown,
    ]
);

/// Opens a program from the project by its path.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct OpenProgram(pub String);

/// Opens the editor for the type at a path.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct EditType(pub String);

#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct DeleteType(pub String);

/// Puts back the original bytes of the patch at an address.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct RevertPatch(pub String);

/// Runs the script at a path.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct RunScript(pub String);

/// Opens the script at a path for editing.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct EditScript(pub String);

/// Brings a view to the front.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct Show(pub View);

/// The keys that belong to the user interface library, which every style has.
struct LibraryKeys(Vec<KeyBinding>);

impl Global for LibraryKeys {}

/// Makes the keys of a style the ones that count.
pub fn bind_keys(style: Style, cx: &mut App) {
    if !cx.has_global::<LibraryKeys>() {
        let keys = cx.key_bindings().borrow().bindings().cloned().collect();
        cx.set_global(LibraryKeys(keys));
    }
    let library = cx.global::<LibraryKeys>().0.clone();
    cx.clear_key_bindings();
    cx.bind_keys(library);
    cx.bind_keys(match style {
        Style::Standard => standard_keys(),
        Style::Ida => ida_keys(),
    });
}

const ANYWHERE: Option<&str> = None;
const CODE: Option<&str> = Some("Listing || Graph || Decompiler");
const ASSEMBLY: Option<&str> = Some("Listing || Graph");
const LISTING: Option<&str> = Some("Listing");
const DECOMPILER: Option<&str> = Some("Decompiler");

fn standard_keys() -> Vec<KeyBinding> {
    let mut keys = common_keys();
    keys.extend([
        KeyBinding::new("ctrl-s", Save, ANYWHERE),
        KeyBinding::new("alt-left", GoBack, ANYWHERE),
        KeyBinding::new("alt-right", GoForward, ANYWHERE),
        KeyBinding::new("l", Rename, CODE),
        KeyBinding::new("p", PatchCode, ASSEMBLY),
        KeyBinding::new("shift-p", PatchBytes, ASSEMBLY),
        KeyBinding::new("a", Analyze, ASSEMBLY),
        KeyBinding::new("s", SplitVariable, DECOMPILER),
    ]);
    keys
}

/// The same in every style.
fn common_keys() -> Vec<KeyBinding> {
    vec![
        KeyBinding::new("ctrl-n", NewProject, ANYWHERE),
        KeyBinding::new("ctrl-o", OpenProject, ANYWHERE),
        KeyBinding::new("ctrl-i", ImportFile, ANYWHERE),
        KeyBinding::new("ctrl-g", GoTo, ANYWHERE),
        KeyBinding::new("ctrl-z", Undo, CODE),
        KeyBinding::new("ctrl-y", Redo, CODE),
        KeyBinding::new("ctrl-shift-z", Redo, CODE),
        KeyBinding::new("g", GoTo, CODE),
        KeyBinding::new("y", SetType, CODE),
        KeyBinding::new("x", ShowReferences, CODE),
        KeyBinding::new("space", ToggleGraph, ASSEMBLY),
        KeyBinding::new(";", EditComment, ASSEMBLY),
        KeyBinding::new("f", ToggleFold, DECOMPILER),
        KeyBinding::new("shift-f", FoldAll, DECOMPILER),
        KeyBinding::new("up", CursorUp, LISTING),
        KeyBinding::new("down", CursorDown, LISTING),
        KeyBinding::new("pageup", PageUp, LISTING),
        KeyBinding::new("pagedown", PageDown, LISTING),
    ]
}

/// Menus show the last key of an action, so the best known one comes last.
fn ida_keys() -> Vec<KeyBinding> {
    let show = |key, view| KeyBinding::new(key, Show(view), ANYWHERE);
    let mut keys = common_keys();
    keys.extend([
        KeyBinding::new("ctrl-w", Save, ANYWHERE),
        KeyBinding::new("escape", GoBack, CODE),
        KeyBinding::new("ctrl-enter", GoForward, CODE),
        KeyBinding::new("n", Rename, CODE),
        KeyBinding::new("ctrl-x", ShowReferences, CODE),
        KeyBinding::new("x", ShowReferences, CODE),
        KeyBinding::new("/", EditComment, CODE),
        KeyBinding::new("shift-;", EditComment, ASSEMBLY),
        KeyBinding::new(":", EditComment, ASSEMBLY),
        KeyBinding::new(";", EditComment, ASSEMBLY),
        KeyBinding::new("tab", ToggleCode, CODE),
        KeyBinding::new("ctrl-alt-k", PatchCode, ASSEMBLY),
        KeyBinding::new("f2", PatchBytes, ASSEMBLY),
        KeyBinding::new("shift-s", SplitVariable, DECOMPILER),
        KeyBinding::new("shift-f2", NewScript, ANYWHERE),
        KeyBinding::new("insert", NewType, CODE),
        show("f5", View::Decompiler),
        show("shift-f9", View::Table(TableKind::Types)),
        show("shift-f1", View::Table(TableKind::Types)),
        show("shift-f3", View::Table(TableKind::Functions)),
        show("shift-f4", View::Table(TableKind::Symbols)),
        show("shift-f7", View::Table(TableKind::Segments)),
        show("shift-f12", View::Table(TableKind::Strings)),
        show("ctrl-p", View::Table(TableKind::Functions)),
        show("ctrl-l", View::Table(TableKind::Symbols)),
        show("ctrl-s", View::Table(TableKind::Segments)),
        show("ctrl-e", View::Table(TableKind::Exports)),
    ]);
    keys
}
