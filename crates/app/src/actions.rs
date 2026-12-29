use gpui::{Action, App, KeyBinding, actions};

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

pub fn bind_keys(cx: &mut App) {
    let anywhere = None;
    let code = Some("Listing || Graph || Decompiler");
    let assembly = Some("Listing || Graph");
    let listing = Some("Listing");
    let decompiler = Some("Decompiler");
    cx.bind_keys([
        KeyBinding::new("ctrl-n", NewProject, anywhere),
        KeyBinding::new("ctrl-o", OpenProject, anywhere),
        KeyBinding::new("ctrl-i", ImportFile, anywhere),
        KeyBinding::new("ctrl-s", Save, anywhere),
        KeyBinding::new("ctrl-g", GoTo, anywhere),
        KeyBinding::new("alt-left", GoBack, anywhere),
        KeyBinding::new("alt-right", GoForward, anywhere),
        KeyBinding::new("ctrl-z", Undo, code),
        KeyBinding::new("ctrl-y", Redo, code),
        KeyBinding::new("ctrl-shift-z", Redo, code),
        KeyBinding::new("g", GoTo, code),
        KeyBinding::new("l", Rename, code),
        KeyBinding::new("y", SetType, code),
        KeyBinding::new("x", ShowReferences, code),
        KeyBinding::new("space", ToggleGraph, assembly),
        KeyBinding::new(";", EditComment, assembly),
        KeyBinding::new("p", PatchCode, assembly),
        KeyBinding::new("shift-p", PatchBytes, assembly),
        KeyBinding::new("a", Analyze, assembly),
        KeyBinding::new("s", SplitVariable, decompiler),
        KeyBinding::new("f", ToggleFold, decompiler),
        KeyBinding::new("shift-f", FoldAll, decompiler),
        KeyBinding::new("up", CursorUp, listing),
        KeyBinding::new("down", CursorDown, listing),
        KeyBinding::new("pageup", PageUp, listing),
        KeyBinding::new("pagedown", PageDown, listing),
    ]);
}
