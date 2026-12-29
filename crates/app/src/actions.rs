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
        CancelJob,
        GoTo,
        GoBack,
        GoForward,
        Rename,
        EditComment,
        ShowReferences,
        CopyAddress,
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

pub fn bind_keys(cx: &mut App) {
    let anywhere = None;
    let code = Some("Listing || Decompiler");
    let listing = Some("Listing");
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
        KeyBinding::new("x", ShowReferences, code),
        KeyBinding::new(";", EditComment, listing),
        KeyBinding::new("a", Analyze, listing),
        KeyBinding::new("up", CursorUp, listing),
        KeyBinding::new("down", CursorDown, listing),
        KeyBinding::new("pageup", PageUp, listing),
        KeyBinding::new("pagedown", PageDown, listing),
    ]);
}
