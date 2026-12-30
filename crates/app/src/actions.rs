use gpui::{Action, App, Global, KeyBinding, actions};

use crate::{panels::TableKind, settings::Style, views::View};

/// What to look for in a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Search {
    Text,
    Bytes,
    Number,
    /// The next instruction, defined data, or bytes that are neither.
    Code,
    Data,
    Unexplored,
}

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
        SwitchLight,
        SwitchOpcodeBytes,
        ResetDesktop,
        CloseView,
        MakeCode,
        Undefine,
        MakeFunction,
        DeleteFunction,
        MakeString,
        MakeArray,
        ToggleBreakpoint,
        StartOrContinue,
        PauseProcess,
        TerminateProcess,
        DetachProcess,
        AttachProcess,
        StepInto,
        StepOver,
        StepOut,
        RunToCursor,
        ShowInstruction,
        Choice,
        ShowAbout,
        CheckForUpdates,
        SwitchUpdateCheck,
        ShowUpdate,
        ShowManual,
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

/// Makes data at the cursor: a `byte`, `word`, `dword`, `qword` or `offset`, or with nothing the
/// next size.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct MakeData(pub Option<&'static str>);

/// Writes the number at the cursor as `hex`, `decimal`, `binary` or `character`, or with `toggle`
/// as the other one of the first two.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct WriteNumber(pub &'static str);

/// Asks what to look for.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct Find(pub Search);

/// Goes to the next place with what someone looked for before.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct FindNext(pub Option<Search>);

/// Lets someone pick a place from a list.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct Choose(pub TableKind);

/// Shows what is at an address in the memory of the program that is being debugged.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct GoToMemory(pub u64);

/// Asks for a new value for a register.
#[derive(Action, Clone, PartialEq)]
#[action(namespace = rustghidra, no_json)]
pub struct ChangeRegister(pub &'static str);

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
/// Everywhere but in places to write in, for keys that would be missed there.
const NOT_WRITING: Option<&str> = Some("!Input");

fn standard_keys() -> Vec<KeyBinding> {
    let mut keys = common_keys();
    keys.extend([
        KeyBinding::new("ctrl-s", Save, ANYWHERE),
        KeyBinding::new("ctrl-i", ImportFile, ANYWHERE),
        KeyBinding::new("alt-left", GoBack, ANYWHERE),
        KeyBinding::new("alt-right", GoForward, ANYWHERE),
        KeyBinding::new("l", Rename, CODE),
        KeyBinding::new("shift-p", PatchBytes, ASSEMBLY),
        KeyBinding::new("ctrl-shift-a", Analyze, ANYWHERE),
        KeyBinding::new("s", SplitVariable, DECOMPILER),
        KeyBinding::new("ctrl-f", Find(Search::Text), CODE),
        KeyBinding::new("f3", FindNext(None), ANYWHERE),
    ]);
    keys
}

/// The same in every style.
fn common_keys() -> Vec<KeyBinding> {
    vec![
        KeyBinding::new("ctrl-n", NewProject, ANYWHERE),
        KeyBinding::new("ctrl-o", OpenProject, ANYWHERE),
        KeyBinding::new("ctrl-g", GoTo, ANYWHERE),
        KeyBinding::new("ctrl-z", Undo, CODE),
        KeyBinding::new("ctrl-y", Redo, CODE),
        KeyBinding::new("ctrl-shift-z", Redo, CODE),
        KeyBinding::new("g", GoTo, CODE),
        KeyBinding::new("y", SetType, CODE),
        KeyBinding::new("x", ShowReferences, CODE),
        KeyBinding::new("space", ToggleGraph, ASSEMBLY),
        KeyBinding::new("c", MakeCode, ASSEMBLY),
        KeyBinding::new("u", Undefine, ASSEMBLY),
        KeyBinding::new("p", MakeFunction, ASSEMBLY),
        KeyBinding::new("d", MakeData(None), ASSEMBLY),
        KeyBinding::new("o", MakeData(Some("offset")), ASSEMBLY),
        KeyBinding::new("a", MakeString, ASSEMBLY),
        KeyBinding::new("shift-8", MakeArray, ASSEMBLY),
        KeyBinding::new("*", MakeArray, ASSEMBLY),
        KeyBinding::new("h", WriteNumber("toggle"), CODE),
        KeyBinding::new("q", WriteNumber("hex"), ASSEMBLY),
        KeyBinding::new("b", WriteNumber("binary"), ASSEMBLY),
        KeyBinding::new("r", WriteNumber("character"), CODE),
        KeyBinding::new("ctrl-alt-k", PatchCode, ASSEMBLY),
        KeyBinding::new("alt-t", Find(Search::Text), ANYWHERE),
        KeyBinding::new("alt-b", Find(Search::Bytes), ANYWHERE),
        KeyBinding::new("alt-i", Find(Search::Number), ANYWHERE),
        KeyBinding::new("f2", ToggleBreakpoint, CODE),
        KeyBinding::new("f9", StartOrContinue, ANYWHERE),
        KeyBinding::new("ctrl-f2", TerminateProcess, ANYWHERE),
        KeyBinding::new("f7", StepInto, ANYWHERE),
        KeyBinding::new("f8", StepOver, ANYWHERE),
        KeyBinding::new("ctrl-f7", StepOut, ANYWHERE),
        KeyBinding::new("f4", RunToCursor, CODE),
        KeyBinding::new(";", EditComment, ASSEMBLY),
        KeyBinding::new("f", ToggleFold, DECOMPILER),
        KeyBinding::new("shift-f", FoldAll, DECOMPILER),
        KeyBinding::new("up", CursorUp, Some("Chooser > Input")),
        KeyBinding::new("down", CursorDown, Some("Chooser > Input")),
        KeyBinding::new("up", CursorUp, LISTING),
        KeyBinding::new("down", CursorDown, LISTING),
        KeyBinding::new("pageup", PageUp, LISTING),
        KeyBinding::new("pagedown", PageDown, LISTING),
    ]
}

/// Menus show the last key of an action, so the best known one comes last.
fn ida_keys() -> Vec<KeyBinding> {
    let show = |key, view| KeyBinding::new(key, Show(view), ANYWHERE);
    let choose = |key, kind| KeyBinding::new(key, Choose(kind), ANYWHERE);
    let mut keys = common_keys();
    keys.extend([
        KeyBinding::new("ctrl-w", Save, ANYWHERE),
        KeyBinding::new("alt-x", Quit, ANYWHERE),
        KeyBinding::new("alt-f3", CloseView, ANYWHERE),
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
        KeyBinding::new("f2", PatchBytes, Some("Hex")),
        KeyBinding::new("ctrl-t", FindNext(Some(Search::Text)), NOT_WRITING),
        KeyBinding::new("ctrl-b", FindNext(Some(Search::Bytes)), NOT_WRITING),
        KeyBinding::new("ctrl-i", FindNext(Some(Search::Number)), NOT_WRITING),
        KeyBinding::new("alt-c", FindNext(Some(Search::Code)), NOT_WRITING),
        KeyBinding::new("ctrl-d", FindNext(Some(Search::Data)), NOT_WRITING),
        KeyBinding::new("ctrl-u", FindNext(Some(Search::Unexplored)), NOT_WRITING),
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
        show("ctrl-alt-b", View::Table(TableKind::Breakpoints)),
        show("ctrl-alt-s", View::Table(TableKind::Calls)),
        show("ctrl-alt-p", View::Table(TableKind::Patches)),
        choose("ctrl-p", TableKind::Functions),
        choose("ctrl-l", TableKind::Symbols),
        choose("ctrl-s", TableKind::Segments),
        choose("ctrl-e", TableKind::Exports),
    ]);
    keys
}
