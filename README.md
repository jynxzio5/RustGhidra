# rustGhidra

A native reverse engineering app for Windows and Linux, written in Rust with
[GPUI](https://gpui.rs). Open a program and read its assembly, decompiled C, strings and references
side by side.

![rustGhidra with a Windows program open](docs/screenshot.png)

## Download

Get the latest version from [Releases](https://github.com/jynxzio5/rustGhidra/releases), unpack it
and start `rustghidra`. Everything it needs is included. Every push to `main` publishes a new
version for Windows and Linux.

## What it does

- Imports Windows, Linux, macOS and raw files for dozens of processors, and analyzes them
- Assembly listing with clickable addresses
- Decompiler with clickable functions and variables
- Functions, symbols, strings, references and bytes, all with filters
- Rename, comment, undo and redo, saved in a project

Still to come: access for AI agents, a type and structure editor, function graphs, patching and
scripts.

## Shortcuts

| Key | Action | Key | Action |
| --- | --- | --- | --- |
| Ctrl+N / Ctrl+O | New / open project | G or Ctrl+G | Go to address or symbol |
| Ctrl+I | Import a file | Alt+Left / Alt+Right | Back / forward |
| Ctrl+S | Save | L | Rename, or add a label |
| Ctrl+Z / Ctrl+Y | Undo / redo | ; | Comment |
| A | Analyze | X | Show references |

Double-click a function in the decompiler to follow it. Shift and the wheel scroll sideways.

## Build it yourself

You need [rustup](https://rustup.rs), Python 3.11 or later and a JDK 25 in `JAVA_HOME`. Windows also
needs the Visual Studio C++ tools. For the packages Linux needs, see
[the build workflow](.github/workflows/build.yml).

```
python scripts/engine.py
cargo run --release -p rustghidra
```

The first command downloads the analysis engine and prepares it in `engine`. After changing the code
in `bridge`, run `python scripts/engine.py --bridge`.

| Folder | What is in it |
| --- | --- |
| `crates/app` | The window, panels, menus and shortcuts |
| `crates/engine` | Starts the analysis engine and gives Rust typed access to it |
| `bridge` | The Java side of that connection |
| `scripts` | Prepares the engine and makes the packages |

`cargo test` runs the unit tests. To also test against the real engine, set `RUSTGHIDRA_SAMPLE` to a
small program and run `cargo test -- --ignored`.

## Credits and licence

rustGhidra is under the [Apache License 2.0](LICENSE). Loading, analysis and decompiling are done by
the engine of [Ghidra](https://github.com/NationalSecurityAgency/ghidra), which is under the same
licence; see [NOTICE](NOTICE). This is an independent project, not made or endorsed by the NSA.
