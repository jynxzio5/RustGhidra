<div align="center">

<img src="docs/logo.png" width="220" alt="">

# RustGhidra

**The power of Ghidra in a fast native app, for you and for your AI agents.**

[![Build](https://github.com/jynxzio5/RustGhidra/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/jynxzio5/RustGhidra/actions/workflows/build.yml)
[![Latest version](https://img.shields.io/github/v/release/jynxzio5/RustGhidra?label=version&color=f47230)](https://github.com/jynxzio5/RustGhidra/releases/latest)
[![Licence](https://img.shields.io/github/license/jynxzio5/RustGhidra?label=licence&color=257de0)](LICENSE)

[Download](#download) · [What it does](#what-it-does) · [Speed](#speed) ·
[IDA style](#ida-style) · [Debugger](#debugger) · [AI agents](#for-ai-agents) ·
[Languages](#what-is-written-in-what) · [Build it yourself](#build-it-yourself)

</div>

![A Windows program open in RustGhidra: functions, assembly and decompiled C](docs/screenshot.png)

RustGhidra is a reverse engineering app for Windows and Linux. Open a program and read its assembly,
decompiled C, strings and references side by side. The window is written in Rust with
[GPUI](https://gpui.rs), and the engine of Ghidra works behind it.

## Download

Get one of these from the [latest version](https://github.com/jynxzio5/RustGhidra/releases/latest).
Everything the app needs is included.

| File | What to do with it |
| --- | --- |
| `…-windows-x64-setup.exe` | Start it to install RustGhidra on Windows |
| `…-windows-x64.zip` | The portable version for Windows: unpack it and start `RustGhidra.exe` |
| `…-linux-x64.tar.gz` | Unpack it and start `rustghidra`. `add-to-menu.sh` puts it in the applications menu |

The installer puts RustGhidra in the start menu, for you only and without admin rights. If you like,
it also adds "Open with RustGhidra" to the right-click menu of programs. You can uninstall it in the
settings of Windows, which leaves your projects alone. The installer is not signed, so Windows may
warn you about it: choose "More info" and then "Run anyway".

Every push to `main` publishes a new version for Windows and Linux.

RustGhidra updates itself. When there is a new version, a button in the title bar says so and shows
what is new. It downloads only the files that have changed, usually less than a tenth of the whole
app, while you go on working. Restart opens the new version with the same program. To find out, the
app asks GitHub for the latest version at the start and every six hours. You can switch that off
under Help. Versions up to 0.1.11 cannot do this yet, so replace them by hand once.

## What it does

- Imports Windows, Linux, macOS and raw files for dozens of processors, and analyzes them
- Assembly listing with clickable addresses, and a graph of each function next to it
- Decompiler with clickable functions and variables, which also finishes very large functions
- C code also for functions with broken instructions, as in packed programs, for the `switch`es of
  debug builds, and with SSE instructions that Ghidra gets wrong
- Turn bytes into code, functions, data, strings and arrays by hand, and back into bytes
- Search the whole program for text, bytes with unknown parts such as `48 8b ?? 05`, and numbers
- A [debugger](#debugger) for Windows programs, with breakpoints, steps, registers and the stack
- Structures, enums and other types, edited as C
- Functions, symbols, strings, segments, imports, exports, references and bytes, with filters
- An [IDA style](#ida-style) for people who are used to IDA: its layout, window names, shortcuts, and
  names such as `sub_401000`
- Finds the short strings Ghidra leaves out, such as `"key"` or `"GET"`, and shows them in the C code
- Rename, retype, comment, undo and redo, saved in a project. Saving keeps what you can undo
- Give a number in the C code a name, split a variable that is used for several things, and fold
  blocks you are done with
- Recover C++ classes, so that virtual calls show the name of the function
- Shows the `__try` blocks of 64-bit Windows programs, and `strlen`, `memcpy` and `memset` where the
  compiler has put loops in their place
- Patch instructions or bytes, and save a changed copy of the program
- Save the files that are inside a program, such as archives and other programs, to your disk
- Run the 270 scripts that come with Ghidra, or write your own in Java

| The graph of a function | A structure, edited as C |
| --- | --- |
| ![The blocks of a function with arrows between them, next to its C code](docs/graph.png) | ![A window with the C code of a structure](docs/type.png) |

## Speed

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/speed-dark.svg">
  <img src="docs/speed-light.svg" alt="Seconds in Ghidra 12.2 and RustGhidra. Import: 17.6 and 6.0. Analysis: 131 and 81. All 4,817 functions: 45, with 6 that have no code, and 51. A 15 KB function: 7.4 and 2.6. A 67 KB function: fails after 162, and 4.4. A 74 KB function: not done after 300, and 16.1.">
</picture>

On a 240 MB program, RustGhidra is about 3 times as fast as Ghidra 12.2 in the import and 1.6 times
in the analysis. Its decompiler is Ghidra's with [our changes](decompiler). It is faster in large
functions, some of which the original never finishes, and it always gives the same result for the
same function. Going through all 4,817 functions takes it a little longer, but it has code for all
of them. Ghidra has none for 6: it stops 4 at its default limit of 30 seconds, and crashes in 2.

<details>
<summary>How this was measured</summary>

On Windows 11 with 12 processor cores, on December 29, 2026, with an unchanged Ghidra 12.2 that
could use 8 GB of memory. Import and analysis are the average of two rounds in which both took
turns, and the rounds were less than a second apart. The decompiling was measured once. All
functions were decompiled 8 at a time, in Ghidra with its default limit of 30 seconds for each.
Single ones had 300. Ghidra worked on the last two at the same time, RustGhidra on one after the
other. Other programs and computers give other numbers.

</details>

## For AI agents

`rustghidra-mcp`, in the same download, gives AI agents the whole engine through the
[Model Context Protocol](https://modelcontextprotocol.io). To add it to Claude Code:

```
claude mcp add rustghidra -- /path/to/rustghidra-mcp
```

The Windows installer puts it in `%LOCALAPPDATA%\Programs\RustGhidra`.

To let agents also run scripts, put `--scripts` at the end of that command. A script can do anything
on your computer that you can, so this is off unless you ask for it.

Other agents take the same program as a stdio MCP server. Then ask for something like "open
`/path/to/program` and find out how it checks its licence". The agent opens and analyzes programs
itself. The window does not have to be open.

| Tools | What an agent can do with them |
| --- | --- |
| `open_program`, `wait_for_analysis`, `overview` | Import, analyze and get to know a program |
| `list_functions`, `decompile`, `disassemble`, `read_memory` | Read code, many functions in one call |
| `search`, `find_bytes` | Search names, strings, comments, assembly, decompiled C and bytes |
| `references`, `call_graph` | Follow what uses what |
| `edit`, `define_types`, `list_types`, `undo` | Rename, retype, split variables, name numbers, comment, make or undo code and functions, add structures and patch code, in batches |
| `recover_classes` | Find the classes of a C++ program and name the functions in virtual calls |
| `save_patched_file` | Write a copy of the program with the patches in it |
| `save_bytes` | Write a file that is inside the program, or any other range of bytes, to a file |
| `run_script`, with `--scripts` | Write and run Ghidra scripts, for what the other tools cannot do |
| `export_program` | Write all decompiled C to a folder, to read with ordinary file tools |

Agents keep their work in their own projects, in `%LOCALAPPDATA%\RustGhidra\projects` on Windows and
`~/.local/share/RustGhidra/projects` on Linux. Open one in the app to see what an agent found, or
give an agent the path of your own project. "Open with RustGhidra" and `rustghidra /path/to/program`
use the same projects. Only one of them can have a project open at a time. The
server never changes the original program file, runs the program or opens a network port. Only a
script could do that. The debugger is only in the window, where you start it yourself.

## Shortcuts

| Key | Action | Key | Action |
| --- | --- | --- | --- |
| Ctrl+N / Ctrl+O | New / open project | G or Ctrl+G | Go to address or symbol |
| Ctrl+I | Import a file | Alt+Left / Alt+Right | Back / forward |
| Ctrl+S | Save | L | Rename, or add a label |
| Ctrl+Z / Ctrl+Y | Undo / redo | Y | Set a type or signature |
| Space | Listing or graph | ; | Comment |
| Ctrl+Shift+A | Analyze | X | Show references |
| Ctrl+Alt+K | Patch an instruction | Shift+P | Patch bytes |
| F | Fold a block of C code | Shift+F | Fold all blocks |
| S | Split a variable | Ctrl+F or Alt+T | Search for text |
| Alt+B / Alt+I | Search for bytes / a number | F3 | Next place that was searched for |

These say what the bytes at the cursor are, in both styles:

| Key | Action | Key | Action |
| --- | --- | --- | --- |
| C | Code | U | Nothing: undefine it |
| P | A function | A | A string |
| D | Data. Again for the next size | O | An address |
| * | An array | H | A number as decimal or hexadecimal |
| Q / B | A number as hexadecimal / binary | R | A number as a character |

And these are for the [debugger](#debugger), also in both styles:

| Key | Action | Key | Action |
| --- | --- | --- | --- |
| F9 | Start or continue | F2 | Set or remove a breakpoint |
| F7 | Step into | F8 | Step over |
| Ctrl+F7 | Run until the function returns | F4 | Run to the cursor |
| Ctrl+F2 | End the program | | |

The [IDA style](#ida-style) has keys of its own.

Double-click a function in the decompiler to follow it, or a type in the Types tab to edit it. Shift
and the wheel scroll sideways. In the graph, drag to move around, and hold Ctrl with the wheel to
zoom.

## IDA style

Choose View > IDA style to switch it on or off. The app remembers it.

| Assembly | C code |
| --- | --- |
| ![The graph of a function in the IDA style, with the toolbar, the strip that shows the whole program, the functions and the graph overview](docs/ida.png) | ![C code in the IDA style, with names such as a1 and v5](docs/ida-code.png) |

- The menus, the toolbar and the windows are where IDA has them. The views are tabs next to the
  functions and the graph overview, with names such as IDA View-A, Pseudocode-A, Hex View-1 and
  Local Types. A strip above them shows the whole program, and a click goes there
- While you debug, the windows change to IDA View-RIP, General registers, Stack view, Modules,
  Threads and Hex View-1, and change back afterwards
- Things without a name are called `sub_401000`, `loc_401020` or `dword_403000`, and assembly looks
  like `mov eax, [rbp+var_18]`
- C code has variables such as `a1` and `v5`, types such as `__int64` and `_DWORD`, and says where a
  variable is kept, as in `int v5; // eax`

Only the looks change. The project stays the same, so you can switch at any time, and Ghidra can
still open it. Go to and the filters understand the names of both styles, whichever is on:
`sub_401000` and `FUN_00401000` find the same function. You can also type types, signatures and
instructions the way they are shown.

| Key | Action | Key | Action |
| --- | --- | --- | --- |
| G | Go to address or name | Esc / Ctrl+Enter | Back / forward |
| F5 | C code | Tab | Assembly or C code |
| Space | Text or graph | X | Show xrefs |
| N | Rename | Y | Set a type |
| ; or : or / | Comment | Ctrl+W | Save |
| Shift+F12 | Strings | Shift+F7 or Ctrl+S | Segments |
| Shift+F3 or Ctrl+P | Functions | Shift+F4 or Ctrl+L | Names |
| Ctrl+E | Exports | Shift+F1 or Shift+F9 | Local Types |
| Alt+T / Ctrl+T | Search for text / next | Alt+B / Ctrl+B | Search for bytes / next |
| Alt+I / Ctrl+I | Search for a number / next | Alt+C / Ctrl+D / Ctrl+U | Next code / data / unexplored |
| Ctrl+Alt+K | Patch an instruction | F2 in the hex view | Patch bytes |
| Ctrl+Alt+B | Breakpoints | Ctrl+Alt+P | Patched bytes |
| Shift+S | Split a variable | Insert | New type |
| Shift+F2 | New script | Alt+F3 | Close the window |

The keys C, U, P, D, A, O, *, H and those of the debugger are under [Shortcuts](#shortcuts), because
they are the same in both styles. Ctrl+P, Ctrl+S, Ctrl+L and Ctrl+E open a list to choose from, and
Shift with a function key opens the window.

What an IDA user will miss: RustGhidra cannot open IDA databases and has no IDAPython. Its scripts
are those of [Ghidra](#scripts).

RustGhidra has nothing to do with IDA or its maker, Hex-Rays, and contains nothing from them.

## Debugger

![A program that is being debugged, with its code, registers, modules, stack and memory](docs/debugger.png)

Set breakpoints with F2 in the assembly or the C code and press F9. The debugger runs the program for
real, with everything it does to your computer, so it asks first. Use a virtual machine for programs
you do not trust. You can also attach to a program that is already running, and leave it running when
you are done.

When the program stops, the code follows it. You see the registers, the stack, the calls that led
there, the threads and the modules, and the hex view shows the memory of the program. Registers can
be changed. The listing keeps the addresses of the file, even when Windows has put the program
somewhere else in memory.

It debugs 64-bit and 32-bit Windows programs and works only in the Windows version. There are no
hardware breakpoints and no breakpoints with conditions yet.

## Cleaning up C code

L also works on a number in the C code: call it `MAX_LENGTH`, or write it another way, such as `64`,
`0x40` or `'@'`. An empty name brings the number back. H switches between decimal and hexadecimal at
once, also in the assembly.

Compilers use the same register for things that have nothing to do with each other, and then they can
end up as one variable. Click it in one place and press S to give it a name of its own there.

For a C++ program that has run-time type information, choose Analysis > Recover C++ classes after
the analysis. This runs a script of Ghidra that makes a type for each class and its virtual functions.

## Patching

Press Ctrl+Alt+K on an instruction and write what should be there instead. Several instructions go on one line
with a semicolon between them, and room that is left over is filled with NOPs. Patched bytes are red
in the listing. The Patches tab lists them, takes single ones back and saves a patched copy of the
program. The original file is never changed. A copy no longer has a valid digital signature.

![A changed jump: its bytes are red, it is in the list of patches, and the decompiled C is shorter](docs/patch.png)

## Large programs

You can read and edit a program while a slow function is still being decompiled. After a moment the
decompiler shows how long it has been working, with a button to stop it. After a change, only the
functions that it matters to are decompiled again, and you can go on reading the old code until the
new one is there.

To save a file that is inside the program, right-click its data in the listing and choose "Save data
to a file…".

## Scripts

The Scripts tab lists the scripts that come with Ghidra and those in the `ghidra_scripts` folder in
your home folder. Select one and press Run. What it prints is in the Output tab. The changes of a
script are one step for undo, and if it fails or you stop it, the program stays as it was. Scripts
written for Ghidra work as they are, except those in Python and those that open windows of their own.

## What is written in what

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/jynxzio5/RustGhidra/pictures/languages-dark.svg">
  <img src="https://raw.githubusercontent.com/jynxzio5/RustGhidra/pictures/languages-light.svg" alt="Squares for the lines of code in each part of RustGhidra, colored by language: Rust, Java or C++">
</picture>

What you see and what agents talk to is Rust. The Java part gives Rust access to Ghidra's engine, and
the C++ part makes its decompiler faster. GitHub Actions
[counts the code again](.github/workflows/pictures.yml) after each change.

## Build it yourself

You need [rustup](https://rustup.rs), Python 3.11 or later, a JDK 25 in `JAVA_HOME` and a C++
compiler, which on Windows is the one of Visual Studio. For the packages Linux needs, see
[the build workflow](.github/workflows/build.yml).

```
python scripts/engine.py
cargo run --release -p rustghidra
```

The first command downloads the analysis engine, builds the decompiler and prepares both in `engine`.
After changing the code in `bridge`, run `python scripts/engine.py --bridge`. After changing something
in `decompiler`, run `python scripts/decompiler.py`, and with `--test` to compare it with the original
in Ghidra's own tests.

| Folder | What is in it |
| --- | --- |
| `crates/app` | The window, panels, menus and shortcuts |
| `crates/mcp` | The server for AI agents |
| `crates/engine` | Starts the analysis engine and gives Rust typed access to it |
| `crates/debugger` | Runs and stops Windows programs, and reads their memory |
| `crates/updater` | Finds, downloads and installs new versions |
| `bridge` | The Java side of that connection |
| `decompiler` | Our changes to Ghidra's decompiler: patches, and files of our own |
| `scripts` | Prepares the engine, makes the packages and draws the pictures above |

`cargo test` runs the unit tests. To also test against the real engine, set `RUSTGHIDRA_SAMPLE` to a
small program and run `cargo test -- --ignored`.

## Credits and licence

RustGhidra is under the [Apache License 2.0](LICENSE). Loading, analysis and decompiling are done by
the engine of [Ghidra](https://github.com/NationalSecurityAgency/ghidra), which is under the same
licence; see [NOTICE](NOTICE). This is an independent project, not made or endorsed by the NSA.
