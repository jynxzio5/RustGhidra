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
- Function graph, next to the listing
- Decompiler with clickable functions and variables
- Structures, enums and other types, edited as C
- Functions, symbols, strings, references and bytes, all with filters
- Rename, retype, comment, undo and redo, saved in a project
- Patch instructions or bytes, and save a changed copy of the program

![The graph of a function](docs/graph.png)

Still to come: scripts.

## For AI agents

`rustghidra-mcp`, in the same download, gives AI agents the whole engine through the
[Model Context Protocol](https://modelcontextprotocol.io). To add it to Claude Code:

```
claude mcp add rustghidra -- /path/to/rustghidra-mcp
```

Other agents take the same program as a stdio MCP server. Then ask for something like "open
`/path/to/program` and find out how it checks its licence". The agent opens and analyzes programs
itself. The window does not have to be open.

| Tools | What an agent can do with them |
| --- | --- |
| `open_program`, `wait_for_analysis`, `overview` | Import, analyze and get to know a program |
| `list_functions`, `decompile`, `disassemble`, `read_memory` | Read code, many functions in one call |
| `search`, `find_bytes` | Search names, strings, comments, assembly, decompiled C and bytes |
| `references`, `call_graph` | Follow what uses what |
| `edit`, `define_types`, `list_types`, `undo` | Rename, retype, comment, add structures and patch code, in batches |
| `save_patched_file` | Write a copy of the program with the patches in it |
| `export_program` | Write all decompiled C to a folder, to read with ordinary file tools |

Agents keep their work in their own projects, in `%LOCALAPPDATA%\rustGhidra\projects` on Windows and
`~/.local/share/rustGhidra/projects` on Linux. Open one in the app to see what an agent found, or
give an agent the path of your own project. Only one of them can have a project open at a time. The
server never changes the original program file, runs the program or opens a network port.

## Shortcuts

| Key | Action | Key | Action |
| --- | --- | --- | --- |
| Ctrl+N / Ctrl+O | New / open project | G or Ctrl+G | Go to address or symbol |
| Ctrl+I | Import a file | Alt+Left / Alt+Right | Back / forward |
| Ctrl+S | Save | L | Rename, or add a label |
| Ctrl+Z / Ctrl+Y | Undo / redo | Y | Set a type or signature |
| A | Analyze | ; | Comment |
| Space | Listing or graph | X | Show references |
| P | Patch an instruction | Shift+P | Patch bytes |

Double-click a function in the decompiler to follow it, or a type in the Types tab to edit it. Shift
and the wheel scroll sideways. In the graph, drag to move around, and hold Ctrl with the wheel to
zoom.

## Patching

Press P on an instruction and write what should be there instead. Several instructions go on one line
with a semicolon between them, and room that is left over is filled with NOPs. Patched bytes are red
in the listing. The Patches tab lists them, takes single ones back and saves a patched copy of the
program. The original file is never changed. A copy no longer has a valid digital signature.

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
| `crates/mcp` | The server for AI agents |
| `crates/engine` | Starts the analysis engine and gives Rust typed access to it |
| `bridge` | The Java side of that connection |
| `scripts` | Prepares the engine and makes the packages |

`cargo test` runs the unit tests. To also test against the real engine, set `RUSTGHIDRA_SAMPLE` to a
small program and run `cargo test -- --ignored`.

## Credits and licence

rustGhidra is under the [Apache License 2.0](LICENSE). Loading, analysis and decompiling are done by
the engine of [Ghidra](https://github.com/NationalSecurityAgency/ghidra), which is under the same
licence; see [NOTICE](NOTICE). This is an independent project, not made or endorsed by the NSA.
