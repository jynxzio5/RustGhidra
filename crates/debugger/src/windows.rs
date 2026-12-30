//! The debugger for Windows, for programs with 64 and 32 bits.

// Debugging another process is made of calls to Windows. Each one says why it is right.
#![allow(unsafe_code)]

mod code;
mod process;
mod registers;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
    ops::Bound,
    path::{Path, PathBuf},
    ptr,
    sync::{
        Mutex, PoisonError,
        mpsc::{Receiver, TryRecvError, channel},
    },
    thread,
};

use futures::channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, HANDLE, INVALID_HANDLE_VALUE,
        NTSTATUS,
    },
    System::{
        Diagnostics::{
            Debug::{
                CREATE_PROCESS_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT, ContinueDebugEvent,
                DEBUG_EVENT, DebugActiveProcess, DebugActiveProcessStop, DebugBreakProcess,
                DebugSetProcessKillOnExit, EXCEPTION_DEBUG_EVENT, EXCEPTION_RECORD,
                EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
                OUTPUT_DEBUG_STRING_EVENT, OUTPUT_DEBUG_STRING_INFO, UNLOAD_DLL_DEBUG_EVENT,
                WaitForDebugEventEx,
            },
            ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
        },
        Threading::{
            CREATE_NEW_CONSOLE, CREATE_NO_WINDOW, CreateProcessW, DEBUG_ONLY_THIS_PROCESS,
            IsWow64Process, OpenProcess, PROCESS_INFORMATION, PROCESS_SYNCHRONIZE, ResumeThread,
            STARTUPINFOW, SuspendThread, TerminateProcess, WaitForSingleObject,
        },
    },
};

use self::{
    process::{Process, is_same, path_of, wide},
    registers::Registers,
};
use crate::{
    Command, Debugger, End, Error, Event, FirstStop, Launch, Meaning, Module, Options, Place,
    Reason, Register, Stop, Target, Thread, Word,
};

const INT3: u8 = 0xcc;
/// How long to wait for the program before looking at what we are asked to do, in milliseconds.
const PATIENCE: u32 = 15;
const STACK_WORDS: usize = 256;
const MOST_CALLS: usize = 100;
const OUTSIDE_LINES: usize = 64;
const LONGEST_TEXT: usize = 64;

const BREAKPOINT: u32 = 0x8000_0003;
const SINGLE_STEP: u32 = 0x8000_0004;
/// The same two in a 32-bit program on a 64-bit Windows.
const NARROW_BREAKPOINT: u32 = 0x4000_001f;
const NARROW_SINGLE_STEP: u32 = 0x4000_001e;
/// Exceptions that programs use for their own purposes all the time.
const ORDINARY: [(u32, &str); 5] = [
    (0xe06d_7363, "C++ exception"),
    (0xe043_4352, ".NET exception"),
    (0x406d_1388, "name for a thread"),
    (0x4001_0006, "text for a debugger"),
    (0x4001_000a, "text for a debugger"),
];

/// The library for names is not made for more than one thread.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

pub fn start(options: Options) -> (Debugger, UnboundedReceiver<Event>) {
    let (commands, orders) = channel();
    let (events, receiver) = unbounded();
    thread::spawn(move || {
        let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        let end = match launch(&options.target) {
            Ok(()) => Loop::new(options, orders, events.clone()).run(),
            Err(problem) => End::Failed(problem.to_string()),
        };
        events.unbounded_send(Event::Ended(end)).ok();
    });
    (Debugger { commands }, receiver)
}

fn launch(target: &Target) -> io::Result<()> {
    match target {
        // SAFETY: Windows checks the number.
        Target::Attach(id) => unsafe {
            if DebugActiveProcess(*id) == 0 {
                return Err(io::Error::last_os_error());
            }
            // It was not ours before, so it goes on if we do not.
            DebugSetProcessKillOnExit(0);
            Ok(())
        },
        Target::Start(launch) => create(launch),
    }
}

fn create(launch: &Launch) -> io::Result<()> {
    let file = wide(launch.file.as_os_str());
    let line = format!("\"{}\" {}", launch.file.display(), launch.arguments);
    let mut line = wide(line.trim_end().as_ref());
    let folder = launch.folder.as_deref().or(launch.file.parent());
    let folder = folder.filter(|folder| !folder.as_os_str().is_empty());
    let folder = folder.map(|folder| wide(folder.as_os_str()));
    let window = if launch.window {
        CREATE_NEW_CONSOLE
    } else {
        CREATE_NO_WINDOW
    };
    // SAFETY: every text ends with a zero, and both structures are ours. The handles that this
    // returns are not needed, because the first event has its own.
    unsafe {
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        let mut created: PROCESS_INFORMATION = std::mem::zeroed();
        let done = CreateProcessW(
            file.as_ptr(),
            line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            DEBUG_ONLY_THIS_PROCESS | window,
            ptr::null(),
            folder
                .as_ref()
                .map_or(ptr::null(), |folder| folder.as_ptr()),
            &startup,
            &mut created,
        );
        if done == 0 {
            return Err(io::Error::last_os_error());
        }
        CloseHandle(created.hThread);
        CloseHandle(created.hProcess);
    }
    Ok(())
}

pub fn processes() -> crate::Result<Vec<crate::Process>> {
    let refused = || Error::Refused(io::Error::last_os_error().to_string());
    let mut all = Vec::new();
    // SAFETY: the structure is ours and says how large it is.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(refused());
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot, &mut entry);
        while more != 0 {
            let name = entry.szExeFile;
            let length = name.iter().position(|&c| c == 0).unwrap_or(name.len());
            all.push(crate::Process {
                id: entry.th32ProcessID,
                name: String::from_utf16_lossy(&name[..length]),
            });
            more = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    // The first two are parts of Windows that are no programs.
    all.retain(|process| process.id > 4 && process.id != std::process::id());
    all.sort_by_key(|process| process.name.to_lowercase());
    Ok(all)
}

/// What to do until the next stop.
#[derive(Clone, Copy, Debug)]
enum Plan {
    Run,
    Step,
    /// Stop at an address, on any level or only on one.
    Until {
        address: u64,
        level: Option<Level>,
    },
}

/// One call among many. In a function that calls itself, the same address comes by for others too.
#[derive(Clone, Copy, Debug)]
struct Level {
    thread: u32,
    /// Where the stack ends at least when the call is over.
    stack: u64,
    /// Where it was, and the frame, before the call.
    before: (u64, u64),
}

/// A thread that takes one step while a breakpoint is lifted.
struct Lifted {
    address: u64,
    thread: u32,
}

/// The event that keeps the program standing still.
#[derive(Clone, Copy)]
struct Held {
    thread: u32,
    status: NTSTATUS,
}

struct Loop {
    options: Options,
    orders: Receiver<Command>,
    events: UnboundedSender<Event>,
    process: Option<Process>,
    threads: BTreeMap<u32, HANDLE>,
    main_thread: u32,
    modules: BTreeMap<u64, Module>,
    /// Where the studied file is.
    base: Option<u64>,
    breakpoints: BTreeSet<u64>,
    /// The bytes that were where our breakpoints are now.
    placed: HashMap<u64, u8>,
    plan: Plan,
    lifted: Option<Lifted>,
    /// The threads that we have told to take one step.
    trapped: BTreeSet<u32>,
    /// The threads that still have to get past the breakpoint that they are at. Something else can
    /// happen before they have, and then they come to it once more.
    passing: HashMap<u32, u64>,
    /// The thread that is shown and that takes steps.
    current: u32,
    reason: Reason,
    held: Option<Held>,
    /// Windows itself stops a program once before it runs, and a 32-bit program twice.
    greeted: [bool; 2],
    pausing: bool,
}

enum Outcome {
    /// Let the program go on, with this answer to the event.
    Go(NTSTATUS),
    Stay(Reason, NTSTATUS),
    End(End),
}

impl Loop {
    fn new(options: Options, orders: Receiver<Command>, events: UnboundedSender<Event>) -> Self {
        let attached = matches!(options.target, Target::Attach(_));
        Self {
            breakpoints: options.breakpoints.iter().copied().collect(),
            options,
            orders,
            events,
            process: None,
            threads: BTreeMap::new(),
            main_thread: 0,
            modules: BTreeMap::new(),
            base: None,
            placed: HashMap::new(),
            plan: Plan::Run,
            lifted: None,
            trapped: BTreeSet::new(),
            passing: HashMap::new(),
            current: 0,
            reason: Reason::Paused,
            held: None,
            greeted: [false; 2],
            // The first stop in a process that was running already is there to look around.
            pausing: attached,
        }
    }

    fn tell(&self, event: Event) {
        self.events.unbounded_send(event).ok();
    }

    fn message(&self, text: impl Into<String>) {
        self.tell(Event::Message(text.into()));
    }

    fn process(&self) -> &Process {
        self.process
            .as_ref()
            .expect("the first event is the process")
    }

    fn run(mut self) -> End {
        loop {
            let end = if self.held.is_some() {
                match self.orders.recv() {
                    Ok(command) => self.obey(command),
                    Err(_) => self.leave(),
                }
            } else {
                self.wait_and_obey()
            };
            if let Some(end) = end {
                return end;
            }
        }
    }

    fn wait_and_obey(&mut self) -> Option<End> {
        // SAFETY: these are plain numbers, for which zero is fine.
        let mut event: DEBUG_EVENT = unsafe { std::mem::zeroed() };
        // SAFETY: the structure is ours.
        if unsafe { WaitForDebugEventEx(&mut event, PATIENCE) } != 0 {
            match self.happened(&event) {
                Outcome::Go(status) => self.release(event.dwThreadId, status),
                Outcome::Stay(reason, status) => self.stay(event.dwThreadId, reason, status),
                Outcome::End(end) => {
                    self.let_end(event.dwThreadId);
                    return Some(end);
                }
            }
        }
        // There is nothing to give orders about before the first event.
        while self.process.is_some() && self.held.is_none() {
            let end = match self.orders.try_recv() {
                Ok(command) => self.obey(command),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => self.leave(),
            };
            if end.is_some() {
                return end;
            }
        }
        None
    }

    //---- What happens in the program --------------------------------------------------------

    fn happened(&mut self, event: &DEBUG_EVENT) -> Outcome {
        let thread = event.dwThreadId;
        // SAFETY: the code of the event says which part of it is there.
        unsafe {
            match event.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let created = event.u.CreateProcessInfo;
                    self.begin(event.dwProcessId, thread, created.hProcess, created.hThread);
                    self.loaded(created.lpBaseOfImage as u64, path_of(created.hFile));
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    self.threads.insert(thread, event.u.CreateThread.hThread);
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    self.threads.remove(&thread);
                    self.trapped.remove(&thread);
                    self.passing.remove(&thread);
                    if self.lifted.as_ref().is_some_and(|l| l.thread == thread) {
                        self.put_back();
                    }
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let loaded = event.u.LoadDll;
                    self.loaded(loaded.lpBaseOfDll as u64, path_of(loaded.hFile));
                }
                UNLOAD_DLL_DEBUG_EVENT => self.unloaded(event.u.UnloadDll.lpBaseOfDll as u64),
                OUTPUT_DEBUG_STRING_EVENT => self.told(&event.u.DebugString),
                EXIT_PROCESS_DEBUG_EVENT => {
                    return Outcome::End(End::Exited(event.u.ExitProcess.dwExitCode));
                }
                EXCEPTION_DEBUG_EVENT => {
                    let exception = event.u.Exception;
                    return self.exception(
                        thread,
                        &exception.ExceptionRecord,
                        exception.dwFirstChance != 0,
                    );
                }
                _ => {}
            }
        }
        Outcome::Go(DBG_CONTINUE)
    }

    fn begin(&mut self, id: u32, thread: u32, process: HANDLE, main: HANDLE) {
        let mut narrow = 0;
        // SAFETY: the handle comes from Windows.
        unsafe { IsWow64Process(process, &mut narrow) };
        let bits = if narrow == 0 { 64 } else { 32 };
        let folder = self.options.studied.parent().unwrap_or(Path::new("."));
        self.process = Some(Process::new(process, id, bits, folder));
        self.threads.insert(thread, main);
        self.main_thread = thread;
        self.current = thread;
        self.tell(Event::Started { process: id, bits });
    }

    fn loaded(&mut self, base: u64, file: Option<PathBuf>) {
        let (size, entry) = self.process().headers(base).unwrap_or_default();
        self.process().module_loaded(file.as_deref(), base, size);
        let name = file.as_deref().and_then(Path::file_name);
        let name = name.map_or_else(|| "?".into(), |name| name.to_string_lossy().into_owned());
        self.message(format!("{base:X}: loaded {name}"));
        let studied = file
            .as_deref()
            .is_some_and(|file| is_same(file, &self.options.studied));
        let module = Module {
            name,
            file,
            base,
            size,
        };
        self.modules.insert(base, module);
        if !studied || self.base.is_some() {
            return;
        }
        self.base = Some(base);
        self.tell(Event::Loaded { base });
        let address = match self.options.first_stop {
            FirstStop::Nowhere => None,
            FirstStop::Entry => (entry != 0).then_some(base + entry),
            FirstStop::Offset(offset) => Some(base + offset),
        };
        if let Some(address) = address {
            self.plan = Plan::Until {
                address,
                level: None,
            };
        }
        self.place_all();
    }

    fn unloaded(&mut self, base: u64) {
        self.process().module_unloaded(base);
        if let Some(module) = self.modules.remove(&base) {
            self.message(format!("{base:X}: unloaded {}", module.name));
            let gone = base..base + module.size;
            self.placed.retain(|address, _| !gone.contains(address));
        }
        if self.base == Some(base) {
            self.base = None;
            self.tell(Event::Unloaded);
        }
    }

    /// The program has a text for debuggers.
    fn told(&self, said: &OUTPUT_DEBUG_STRING_INFO) {
        let mut bytes = vec![0; usize::from(said.nDebugStringLength).min(4096)];
        let read = self
            .process()
            .read(said.lpDebugStringData as u64, &mut bytes);
        bytes.truncate(read);
        let text = if said.fUnicode == 0 {
            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            let units = bytes.as_chunks().0.iter().copied().map(u16::from_le_bytes);
            String::from_utf16_lossy(&units.collect::<Vec<_>>())
        };
        self.message(format!(
            "The program says: {}",
            text.trim_end_matches(['\0', '\n', '\r'])
        ));
    }

    fn exception(&mut self, thread: u32, record: &EXCEPTION_RECORD, first: bool) -> Outcome {
        let code = record.ExceptionCode as u32;
        let address = record.ExceptionAddress as u64;
        match code {
            BREAKPOINT | NARROW_BREAKPOINT => {
                if self.placed.contains_key(&address) {
                    return self.reached(thread, address);
                }
                let greeting = &mut self.greeted[usize::from(code == NARROW_BREAKPOINT)];
                let greets = !std::mem::replace(greeting, true);
                if std::mem::take(&mut self.pausing) {
                    // This is a thread that Windows has made just for this.
                    self.current = self.main_thread;
                    if !self.threads.contains_key(&self.current) {
                        self.current = thread;
                    }
                    return Outcome::Stay(Reason::Paused, DBG_CONTINUE);
                }
                if greets {
                    return Outcome::Go(DBG_CONTINUE);
                }
                self.current = thread;
                let reason =
                    Reason::Exception("The program has a breakpoint of its own here".into());
                Outcome::Stay(reason, DBG_CONTINUE)
            }
            SINGLE_STEP | NARROW_SINGLE_STEP => self.stepped(thread),
            _ => {
                self.passing.remove(&thread);
                let known = ORDINARY.iter().find(|(ordinary, _)| *ordinary == code);
                if let (Some((_, what)), true) = (known, first) {
                    if !what.starts_with("text") {
                        self.message(format!("{address:X}: {what}"));
                    }
                    return Outcome::Go(DBG_EXCEPTION_NOT_HANDLED);
                }
                self.current = thread;
                let mut text = describe(code, record);
                if !first {
                    text.push_str(". The program does not deal with it, so it will end");
                }
                Outcome::Stay(Reason::Exception(text), DBG_EXCEPTION_NOT_HANDLED)
            }
        }
    }

    /// A thread has come to one of our breakpoints.
    fn reached(&mut self, thread: u32, address: u64) -> Outcome {
        let Some(mut registers) = self.registers(thread) else {
            return Outcome::Go(DBG_CONTINUE);
        };
        registers.set_instruction(address);
        self.give(thread, &registers);
        if self.passing.get(&thread) == Some(&address) {
            self.pass(thread, address);
            return Outcome::Go(DBG_CONTINUE);
        }
        let is_kept = self
            .base
            .is_some_and(|base| self.breakpoints.contains(&address.wrapping_sub(base)));
        let arrived = match self.plan {
            Plan::Until {
                address: wanted,
                level,
            } => {
                wanted == address
                    && level.is_none_or(|level| self.is_on(&level, thread, address, &registers))
            }
            Plan::Run | Plan::Step => false,
        };
        if is_kept || arrived {
            self.current = thread;
            let reason = if is_kept {
                Reason::Breakpoint
            } else {
                Reason::Step
            };
            return Outcome::Stay(reason, DBG_CONTINUE);
        }
        self.pass(thread, address);
        Outcome::Go(DBG_CONTINUE)
    }

    /// Whether a call is over, now that a thread is at the address that it returns to.
    fn is_on(&self, level: &Level, thread: u32, address: u64, registers: &Registers) -> bool {
        if level.thread != thread {
            return false;
        }
        if registers.stack() >= level.stack {
            return true;
        }
        // Some helpers of 32-bit programs make room on the stack of the function that calls them.
        // They keep its frame, or write over the address that they return to.
        let process = self.process();
        let (stack, frame) = level.before;
        let returns_to = stack.wrapping_sub(process.pointer_size() as u64);
        process.bits == 32
            && (registers.frame() == frame
                || process.number(returns_to, process.pointer_size()) != Some(address))
    }

    /// A thread has taken the one step that it was told to.
    fn stepped(&mut self, thread: u32) -> Outcome {
        if !self.trapped.remove(&thread) {
            // The program has set this up itself.
            return Outcome::Go(DBG_EXCEPTION_NOT_HANDLED);
        }
        self.passing.remove(&thread);
        if self.lifted.as_ref().is_some_and(|l| l.thread == thread) {
            self.put_back();
        }
        if matches!(self.plan, Plan::Step) && thread == self.current {
            return Outcome::Stay(Reason::Step, DBG_CONTINUE);
        }
        Outcome::Go(DBG_CONTINUE)
    }

    //---- Standing still ---------------------------------------------------------------------

    fn stay(&mut self, thread: u32, reason: Reason, status: NTSTATUS) {
        self.put_back();
        self.plan = Plan::Run;
        self.place_all();
        self.held = Some(Held { thread, status });
        self.reason = reason;
        self.show();
    }

    fn show(&self) {
        if let Some(stop) = self.describe_stop() {
            self.tell(Event::Stopped(Box::new(stop)));
        }
    }

    fn describe_stop(&self) -> Option<Stop> {
        let process = self.process();
        let registers = self.registers(self.current)?;
        let place = |address| Place {
            address,
            meaning: self.meaning(address),
        };
        let size = process.pointer_size();
        let top = registers.stack();
        let mut stack = vec![0; STACK_WORDS * size];
        let read = process.read(top, &mut stack);
        let words = stack[..read].chunks_exact(size).enumerate();
        let calls = process.calls(self.threads[&self.current], &registers, MOST_CALLS);
        let instruction = registers.instruction();
        let outside = match self.meaning(instruction) {
            Some(Meaning::Studied(_)) => Vec::new(),
            _ => {
                let mut bytes = vec![0; OUTSIDE_LINES * code::LONGEST];
                let read = self.read(instruction, &mut bytes);
                code::lines(&bytes[..read], instruction, process.bits, OUTSIDE_LINES)
            }
        };
        Some(Stop {
            reason: self.reason.clone(),
            thread: self.current,
            instruction,
            registers: registers
                .all()
                .into_iter()
                .map(|(name, value)| Register {
                    name,
                    value,
                    meaning: self.meaning(value).filter(|_| name != "EFL"),
                })
                .collect(),
            flags: registers.flags(),
            stack: words
                .map(|(index, bytes)| {
                    let mut value = [0; 8];
                    value[..size].copy_from_slice(bytes);
                    let value = u64::from_le_bytes(value);
                    Word {
                        address: top + (index * size) as u64,
                        value,
                        meaning: self.meaning(value),
                    }
                })
                .collect(),
            calls: calls
                .into_iter()
                .map(|(address, _)| place(address))
                .collect(),
            threads: self
                .threads
                .keys()
                .filter_map(|&id| {
                    Some(Thread {
                        id,
                        place: place(self.registers(id)?.instruction()),
                    })
                })
                .collect(),
            modules: self.modules.values().cloned().collect(),
            outside,
        })
    }

    fn module_at(&self, address: u64) -> Option<&Module> {
        let up_to = (Bound::Unbounded, Bound::Included(address));
        let (_, module) = self.modules.range(up_to).next_back()?;
        (address - module.base < module.size).then_some(module)
    }

    fn meaning(&self, value: u64) -> Option<Meaning> {
        if value < 0x1_0000 {
            return None;
        }
        let Some(module) = self.module_at(value) else {
            return self.text_at(value).map(Meaning::Other);
        };
        if self.base == Some(module.base) {
            return Some(Meaning::Studied(value - module.base));
        }
        let library = module
            .name
            .rsplit_once('.')
            .map_or(&*module.name, |(name, _)| name);
        Some(Meaning::Other(match self.process().name(value) {
            Some((name, 0)) => format!("{library}!{name}"),
            Some((name, behind)) => format!("{library}!{name}+{behind:X}"),
            None => format!("{library}+{:X}", value - module.base),
        }))
    }

    /// A text that is at an address, with its quotes.
    fn text_at(&self, address: u64) -> Option<String> {
        let mut bytes = [0; LONGEST_TEXT * 2];
        let read = self.process().read(address, &mut bytes);
        let bytes = &bytes[..read];
        let printable = |c: &u8| (b' '..=b'~').contains(c);
        let narrow = bytes.iter().take_while(|c| printable(c)).count();
        let units = bytes.as_chunks::<2>().0.iter();
        let wide = units
            .take_while(|[c, high]| *high == 0 && printable(c))
            .count();
        let text: String = if narrow >= 4 {
            bytes[..narrow.min(LONGEST_TEXT)]
                .iter()
                .map(|&c| char::from(c))
                .collect()
        } else if wide >= 4 {
            bytes[..wide * 2]
                .iter()
                .step_by(2)
                .map(|&c| char::from(c))
                .collect()
        } else {
            return None;
        };
        let more = if narrow.max(wide) >= LONGEST_TEXT {
            "…"
        } else {
            ""
        };
        Some(format!("\"{text}{more}\""))
    }

    //---- What we are asked to do ------------------------------------------------------------

    fn obey(&mut self, command: Command) -> Option<End> {
        let stands = self.held.is_some();
        match command {
            Command::Continue if stands => self.go(Plan::Run),
            Command::StepInto if stands => self.go(Plan::Step),
            Command::StepOver if stands => self.step_over(),
            Command::StepOut if stands => self.step_out(),
            Command::RunTo(address) if stands => self.go(Plan::Until {
                address,
                level: None,
            }),
            Command::SelectThread(id) if stands && self.threads.contains_key(&id) => {
                self.current = id;
                self.show();
            }
            Command::Pause if !stands => {
                self.pausing = true;
                // SAFETY: the process is alive, or else its end would have been the last event.
                if unsafe { DebugBreakProcess(self.process().handle) } == 0 {
                    self.pausing = false;
                    let problem = io::Error::last_os_error();
                    self.message(format!("The program cannot be paused: {problem}"));
                }
            }
            Command::Terminate => self.terminate(),
            Command::Detach => return Some(self.detach()),
            Command::Breakpoint { offset, on } => {
                if on {
                    self.breakpoints.insert(offset);
                } else {
                    self.breakpoints.remove(&offset);
                }
                self.place_all();
            }
            Command::Read {
                address,
                length,
                reply,
            } => {
                reply.send(self.read_with_gaps(address, length)).ok();
            }
            Command::Write {
                address,
                bytes,
                reply,
            } => {
                reply.send(self.write(address, &bytes)).ok();
            }
            Command::SetRegister { name, value, reply } => {
                reply.send(self.set_register(&name, value)).ok();
            }
            // Too late or too early. The next event shows how things are.
            _ => {}
        }
        None
    }

    /// The one who gave the orders is gone.
    fn leave(&mut self) -> Option<End> {
        if matches!(self.options.target, Target::Attach(_)) {
            return Some(self.detach());
        }
        self.terminate();
        // Its end arrives as an event, after which nobody waits for orders any more.
        self.orders = channel().1;
        loop {
            if let Some(held) = self.held.take() {
                self.release(held.thread, held.status);
            }
            // SAFETY: as in `wait_and_obey`.
            let mut event: DEBUG_EVENT = unsafe { std::mem::zeroed() };
            if unsafe { WaitForDebugEventEx(&mut event, 5000) } == 0 {
                return Some(End::Exited(0));
            }
            if let Outcome::End(end) = self.happened(&event) {
                self.let_end(event.dwThreadId);
                return Some(end);
            }
            self.release(event.dwThreadId, DBG_CONTINUE);
        }
    }

    fn terminate(&mut self) {
        // SAFETY: the process is alive, or else its end would have been the last event.
        unsafe { TerminateProcess(self.process().handle, 1) };
        if let Some(held) = self.held.take() {
            self.release(held.thread, held.status);
        }
    }

    /// Answers the last event, and waits until the program is gone and its file is free again.
    fn let_end(&mut self, thread: u32) {
        // SAFETY: the process exists until its last event is answered, and the handle is ours.
        unsafe {
            let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, self.process().id);
            self.release(thread, DBG_CONTINUE);
            if !process.is_null() {
                WaitForSingleObject(process, 5000);
                CloseHandle(process);
            }
        }
    }

    fn detach(&mut self) -> End {
        self.put_back();
        self.plan = Plan::Run;
        self.breakpoints.clear();
        self.place_all();
        // SAFETY: this is the thread that debugs the process.
        unsafe {
            DebugSetProcessKillOnExit(0);
            if let Some(held) = self.held.take() {
                self.release(held.thread, held.status);
            }
            DebugActiveProcessStop(self.process().id);
        }
        End::Detached
    }

    fn step_over(&mut self) {
        let Some(registers) = self.registers(self.current) else {
            return;
        };
        let at = registers.instruction();
        let mut bytes = [0; code::LONGEST];
        let read = self.read(at, &mut bytes);
        self.go(
            match code::behind(&bytes[..read], at, self.process().bits) {
                Some(address) => Plan::Until {
                    address,
                    level: Some(self.level(&registers, 0)),
                },
                None => Plan::Step,
            },
        );
    }

    fn level(&self, registers: &Registers, less: u64) -> Level {
        Level {
            thread: self.current,
            stack: registers.stack() + less,
            before: (registers.stack(), registers.frame()),
        }
    }

    fn step_out(&mut self) {
        let Some(registers) = self.registers(self.current) else {
            return;
        };
        let calls = self
            .process()
            .calls(self.threads[&self.current], &registers, 2);
        match calls.get(1) {
            Some(&(address, _)) => self.go(Plan::Until {
                address,
                level: Some(self.level(&registers, 1)),
            }),
            None => {
                self.message("No function called this one, so there is nowhere to return to");
                self.show();
            }
        }
    }

    /// Lets the program run until the plan is fulfilled.
    fn go(&mut self, plan: Plan) {
        let Some(held) = self.held.take() else {
            return;
        };
        self.plan = plan;
        self.place_all();
        // Someone may have chosen another thread than the one that has stopped.
        for thread in [held.thread, self.current] {
            let at = self.registers(thread).map(|r| r.instruction());
            if let Some(at) = at.filter(|at| self.placed.contains_key(at)) {
                self.passing.insert(thread, at);
            }
        }
        if let Some(&at) = self.passing.get(&self.current) {
            self.pass(self.current, at);
        } else if matches!(plan, Plan::Step) {
            self.trap(self.current);
        }
        self.tell(Event::Resumed);
        self.release(held.thread, held.status);
    }

    fn release(&self, thread: u32, status: NTSTATUS) {
        // SAFETY: this answers an event that this thread has received.
        unsafe { ContinueDebugEvent(self.process().id, thread, status) };
    }

    //---- Breakpoints ------------------------------------------------------------------------

    /// Puts breakpoints where they are wanted now, and takes the others away.
    fn place_all(&mut self) {
        let mut wanted: BTreeSet<u64> = match self.base {
            Some(base) => self
                .breakpoints
                .iter()
                .map(|offset| base + offset)
                .collect(),
            None => BTreeSet::new(),
        };
        if let Plan::Until { address, .. } = self.plan {
            wanted.insert(address);
        }
        let old: Vec<_> = self.placed.keys().copied().collect();
        for address in old.into_iter().filter(|address| !wanted.contains(address)) {
            if let Some(byte) = self.placed.remove(&address) {
                let is_lifted = self.lifted.as_ref().is_some_and(|l| l.address == address);
                if !is_lifted {
                    self.process().write(address, &[byte]).ok();
                }
            }
        }
        for address in wanted {
            if self.placed.contains_key(&address) {
                continue;
            }
            let mut byte = [0];
            let there = self.process().read(address, &mut byte) == 1;
            if there && self.process().write(address, &[INT3]).is_ok() {
                self.placed.insert(address, byte[0]);
            } else {
                self.message(format!("{address:X}: a breakpoint is not possible here"));
                if let Some(base) = self.base {
                    self.breakpoints.remove(&address.wrapping_sub(base));
                }
            }
        }
    }

    /// Has a thread go past a breakpoint: it takes one step without it, while the others wait.
    fn pass(&mut self, thread: u32, address: u64) {
        self.put_back();
        self.passing.insert(thread, address);
        let Some(&byte) = self.placed.get(&address) else {
            return;
        };
        if self.process().write(address, &[byte]).is_err() || !self.trap(thread) {
            return;
        }
        for (_, &other) in self.threads.iter().filter(|&(&id, _)| id != thread) {
            // SAFETY: Windows keeps the handles of living threads open for us.
            unsafe { SuspendThread(other) };
        }
        self.lifted = Some(Lifted { address, thread });
    }

    /// Puts a lifted breakpoint back.
    fn put_back(&mut self) {
        let Some(lifted) = self.lifted.take() else {
            return;
        };
        if self.placed.contains_key(&lifted.address) {
            self.process().write(lifted.address, &[INT3]).ok();
        }
        for (_, &other) in self.threads.iter().filter(|&(&id, _)| id != lifted.thread) {
            // SAFETY: these were suspended in `pass`. For a newer one, this does nothing.
            unsafe { ResumeThread(other) };
        }
    }

    //---- Registers and memory ---------------------------------------------------------------

    fn registers(&self, thread: u32) -> Option<Registers> {
        let handle = self.threads.get(&thread)?;
        Registers::of(*handle, self.process().bits).ok()
    }

    fn give(&self, thread: u32, registers: &Registers) -> bool {
        match registers.give(self.threads[&thread]) {
            Ok(()) => true,
            Err(problem) => {
                self.message(format!("The registers cannot be changed: {problem}"));
                false
            }
        }
    }

    fn trap(&mut self, thread: u32) -> bool {
        let trapped = self.registers(thread).is_some_and(|mut registers| {
            registers.set_trap(true);
            self.give(thread, &registers)
        });
        if trapped {
            self.trapped.insert(thread);
        }
        trapped
    }

    fn set_register(&mut self, name: &str, value: u64) -> crate::Result<()> {
        if self.held.is_none() {
            return Err(Error::Running);
        }
        let mut registers = self.registers(self.current).ok_or(Error::Ended)?;
        if !registers.set(name, value) {
            return Err(Error::Refused(format!(
                "There is no register called {name}"
            )));
        }
        if !self.give(self.current, &registers) {
            return Err(Error::Refused(format!("{name} cannot have this value")));
        }
        self.show();
        Ok(())
    }

    /// Reads memory the way it is without us.
    fn read(&self, address: u64, into: &mut [u8]) -> usize {
        let read = self.process().read(address, into);
        for (&place, &byte) in &self.placed {
            if let Some(byte_there) = place
                .checked_sub(address)
                .and_then(|at| into.get_mut(at as usize))
            {
                *byte_there = byte;
            }
        }
        read
    }

    fn read_with_gaps(&self, address: u64, length: usize) -> Vec<Option<u8>> {
        let mut all = Vec::with_capacity(length);
        while all.len() < length {
            let from = address.wrapping_add(all.len() as u64);
            let mut bytes = vec![0; (length - all.len()).min((4096 - from % 4096) as usize)];
            let read = self.read(from, &mut bytes);
            all.extend(bytes[..read].iter().copied().map(Some));
            all.resize(all.len() + bytes.len() - read, None);
        }
        all
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> crate::Result<()> {
        let mut real = bytes.to_vec();
        for (place, byte) in &mut self.placed {
            // The breakpoint stays, and what is under it changes.
            if let Some(new) = place
                .checked_sub(address)
                .and_then(|at| real.get_mut(at as usize))
            {
                *byte = std::mem::replace(new, INT3);
            }
        }
        let done = self.process().write(address, &real);
        done.map_err(|problem| Error::Refused(problem.to_string()))?;
        if self.held.is_some() {
            self.show();
        }
        Ok(())
    }
}

fn describe(code: u32, record: &EXCEPTION_RECORD) -> String {
    let what = match code {
        0xc000_0005 => {
            let how = match record.ExceptionInformation[0] {
                0 => "read from",
                1 => "write to",
                _ => "run code at",
            };
            let where_to = record.ExceptionInformation[1];
            return format!("The program tried to {how} {where_to:X}, where it may not");
        }
        0xc000_0094 => "The program divided by zero",
        0xc000_001d => "This is not a valid instruction",
        0xc000_0096 => "Only Windows itself may run this instruction",
        0xc000_00fd => "The stack is full",
        0xc000_0409 | 0xc000_0374 => "The program has found that its memory is damaged",
        0x8000_0001 => "The program touched a guarded page",
        _ => return format!("Exception {code:08X}"),
    };
    what.into()
}
