//! A program that runs under the debugger, and what the window knows about it.
//!
//! The listing has the addresses that the program was imported with. In memory it is usually
//! somewhere else, so everything that goes to or comes from the debugger is moved by the difference.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::PathBuf,
    rc::Rc,
};

use debugger::{
    Debugger, End, Event, FirstStop, Launch, Meaning, Options, Place, Reason, Stop, Target,
};
use engine::{ListingPage, ProgramInfo, RowKind, Surroundings};
use futures::{StreamExt, future::join_all};
use gpui::{Context, EventEmitter, SharedString, Task, WeakEntity};
use serde_json::json;

use crate::{
    address::Address,
    session::{Level, Session, SessionEvent},
};

pub enum Phase {
    Off,
    Running,
    Stopped(Rc<Stop>),
}

pub enum DebugEvent {
    /// The program is there.
    Began,
    /// It stands still, at the place of the cursor if that is in the listing.
    Stopped,
    Ended,
}

/// How to start a program, the way someone has written it down.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Start {
    /// What to run.
    pub application: String,
    /// The file that the listing is about, which can be a library that the application loads.
    pub studied: String,
    pub folder: String,
    pub arguments: String,
}

pub struct Debugging {
    session: WeakEntity<Session>,
    debugger: Option<Debugger>,
    pub phase: Phase,
    /// 32 or 64, once the program is there.
    pub bits: u8,
    /// Where the studied file is in memory.
    base: Option<u64>,
    program: Option<Rc<ProgramInfo>>,
    /// Where the studied file begins in the listing.
    image: Option<Address>,
    /// By their distance from the start of the file.
    breakpoints: BTreeMap<u64, SharedString>,
    /// The ones of programs that are not open now, by path.
    elsewhere: HashMap<String, BTreeMap<u64, SharedString>>,
    /// How to start each program, by path.
    starts: HashMap<String, Start>,
    /// What is at places in the studied file, like `main+5`.
    names: HashMap<u64, SharedString>,
    /// The registers that differ from the last stop.
    changed: HashSet<&'static str>,
    last: HashMap<&'static str, u64>,
    listen: Option<Task<()>>,
}

impl EventEmitter<DebugEvent> for Debugging {}

type Context_<'a> = Context<'a, Debugging>;

impl Debugging {
    pub fn new(session: WeakEntity<Session>) -> Self {
        Self {
            session,
            debugger: None,
            phase: Phase::Off,
            bits: 64,
            base: None,
            program: None,
            image: None,
            breakpoints: BTreeMap::new(),
            elsewhere: HashMap::new(),
            starts: HashMap::new(),
            names: HashMap::new(),
            changed: HashSet::new(),
            last: HashMap::new(),
            listen: None,
        }
    }

    /// Takes the program that is open now. One that is still being debugged ends.
    pub fn use_program(&mut self, program: Option<Rc<ProgramInfo>>, cx: &mut Context_) {
        if let Some(old) = &self.program {
            let points = std::mem::take(&mut self.breakpoints);
            self.elsewhere.insert(old.path.clone(), points);
        }
        self.over(cx);
        self.names.clear();
        self.image = program.as_ref().and_then(|p| Address::parse(&p.image_base));
        let points = program
            .as_ref()
            .and_then(|p| self.elsewhere.remove(&p.path));
        self.breakpoints = points.unwrap_or_default();
        self.program = program;
        cx.notify();
    }

    pub fn is_on(&self) -> bool {
        !matches!(self.phase, Phase::Off)
    }

    pub fn stop(&self) -> Option<&Rc<Stop>> {
        match &self.phase {
            Phase::Stopped(stop) => Some(stop),
            _ => None,
        }
    }

    pub fn has_changed(&self, register: &str) -> bool {
        self.changed.contains(register)
    }

    //---- Places -----------------------------------------------------------------------------

    /// The address in the listing of a place in the studied file.
    pub fn listed(&self, offset: u64) -> Option<String> {
        let address = Address::parse(&self.image.as_ref()?.plus(offset))?;
        let is_there = self.program.as_ref()?.blocks.iter().any(|block| {
            Address::parse(&block.start).is_some_and(|start| {
                start.space == address.space
                    && address
                        .offset
                        .checked_sub(start.offset)
                        .is_some_and(|after| after < block.size)
            })
        });
        is_there.then(|| address.plus(0))
    }

    /// How far an address in the listing is from the start of the studied file.
    fn offset(&self, address: &str) -> Option<u64> {
        let (image, address) = (self.image.as_ref()?, Address::parse(address)?);
        (address.space == image.space)
            .then(|| address.offset.checked_sub(image.offset))
            .flatten()
    }

    /// Whether an address, as someone has written it, is one of the listing.
    pub fn is_listed(&self, address: &str) -> bool {
        self.offset(address)
            .and_then(|offset| self.listed(offset))
            .is_some()
    }

    /// The address in the listing of a place in memory.
    pub fn listed_at(&self, memory: u64) -> Option<String> {
        self.listed(memory.checked_sub(self.base?)?)
    }

    /// Where something of the listing is in memory now.
    pub fn in_memory(&self, address: &str) -> Option<u64> {
        Some(self.base?.wrapping_add(self.offset(address)?))
    }

    /// The place in the listing that the program is at.
    pub fn instruction(&self) -> Option<String> {
        self.listed_at(self.stop()?.instruction)
    }

    /// What a value points at.
    pub fn meaning(&self, meaning: Option<&Meaning>) -> SharedString {
        match meaning {
            Some(Meaning::Studied(offset)) => self.names.get(offset).cloned().unwrap_or_default(),
            Some(Meaning::Other(text)) => text.clone().into(),
            None => SharedString::default(),
        }
    }

    pub fn place(&self, place: &Place) -> SharedString {
        self.meaning(place.meaning.as_ref())
    }

    /// Finds out what the places in the studied file are called that a stop is about.
    fn name_places(&self, stop: &Stop, cx: &mut Context_) {
        let registers = stop.registers.iter().map(|r| r.meaning.as_ref());
        let stack = stop.stack.iter().map(|word| word.meaning.as_ref());
        let calls = stop.calls.iter().map(|place| place.meaning.as_ref());
        let threads = stop.threads.iter().map(|t| t.place.meaning.as_ref());
        let unknown: HashSet<u64> = registers
            .chain(stack)
            .chain(calls)
            .chain(threads)
            .filter_map(|meaning| match meaning? {
                Meaning::Studied(offset) => Some(*offset),
                Meaning::Other(_) => None,
            })
            .filter(|offset| !self.names.contains_key(offset))
            .collect();
        let Some(session) = self.session.upgrade() else {
            return;
        };
        let names = unknown.into_iter().filter_map(|offset| {
            let address = self.listed(offset)?;
            let answer = session
                .read(cx)
                .request::<Surroundings>("place", json!({ "address": address }));
            Some(async move {
                let place = answer.await.unwrap_or_default();
                let name = match (place.name.is_empty(), place.segment.is_empty()) {
                    (false, _) => place.name,
                    (true, false) => format!("{}:{address}", place.segment),
                    (true, true) => address,
                };
                (offset, SharedString::from(name))
            })
        });
        let names = join_all(names.collect::<Vec<_>>());
        cx.spawn(async move |this, cx| {
            let names = names.await;
            this.update(cx, |this, cx| {
                this.names.extend(names);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    //---- Breakpoints ------------------------------------------------------------------------

    /// The address in the listing of each breakpoint.
    pub fn breakpoints(&self) -> impl Iterator<Item = &SharedString> {
        self.breakpoints.values()
    }

    pub fn has_breakpoint(&self, address: &str) -> bool {
        !self.breakpoints.is_empty()
            && self
                .offset(address)
                .is_some_and(|offset| self.breakpoints.contains_key(&offset))
    }

    /// Sets a breakpoint at an instruction, or takes it away.
    pub fn toggle_breakpoint(&mut self, address: SharedString, cx: &mut Context_) {
        let Some(offset) = self.offset(&address) else {
            return;
        };
        if self.breakpoints.contains_key(&offset) {
            self.put_breakpoint(offset, None, cx);
            return;
        }
        let Some(session) = self.session.upgrade() else {
            return;
        };
        // One in the middle of an instruction would change what the program does.
        let rows = session
            .read(cx)
            .request::<ListingPage>("listing.at", json!({ "address": address }));
        cx.spawn(async move |this, cx| {
            let is_code = rows.await.is_ok_and(|page| {
                page.rows.iter().any(|row| {
                    row.kind == RowKind::Unit && row.code && row.address == address.as_ref()
                })
            });
            this.update(cx, |this, cx| {
                if is_code {
                    this.put_breakpoint(offset, Some(address), cx);
                } else {
                    this.say(
                        Level::Info,
                        "Breakpoints need an instruction to be at. C makes code of bytes",
                        cx,
                    );
                }
            })
            .ok();
        })
        .detach();
    }

    fn put_breakpoint(&mut self, offset: u64, at: Option<SharedString>, cx: &mut Context_) {
        if let Some(debugger) = &self.debugger {
            debugger.set_breakpoint(offset, at.is_some());
        }
        match at {
            Some(address) => self.breakpoints.insert(offset, address),
            None => self.breakpoints.remove(&offset),
        };
        cx.notify();
    }

    //---- Running ----------------------------------------------------------------------------

    /// How the open program was started the last time, or else how it probably starts.
    pub fn how_to_start(&self) -> Option<Start> {
        let program = self.program.as_ref()?;
        if let Some(start) = self.starts.get(&program.path) {
            return Some(start.clone());
        }
        let path = program.executable_path.clone().unwrap_or_default();
        // The engine writes a drive as "/C:/".
        let path = match path.strip_prefix('/') {
            Some(rest) if rest.chars().nth(1) == Some(':') => rest.replace('/', "\\"),
            _ => path,
        };
        let folder = PathBuf::from(&path);
        let folder = folder.parent().map(|folder| folder.display().to_string());
        let is_library = path.to_lowercase().ends_with(".dll");
        Some(Start {
            application: if is_library {
                String::new()
            } else {
                path.clone()
            },
            studied: path,
            folder: folder.unwrap_or_default(),
            arguments: String::new(),
        })
    }

    /// Why the open program cannot be debugged here.
    pub fn problem(&self) -> Option<&'static str> {
        let Some(program) = &self.program else {
            return Some("Open a program first");
        };
        let is_for_windows = program
            .format
            .as_ref()
            .is_some_and(|format| format.contains("Portable Executable"));
        match () {
            () if !debugger::is_supported() => Some("The debugger only works on Windows for now"),
            () if !is_for_windows || !program.language.starts_with("x86") => {
                Some("The debugger runs programs for Windows on Intel and AMD processors")
            }
            () if self.is_on() => Some("A program is being debugged already"),
            () => None,
        }
    }

    /// Runs the program. Whoever asks for this has said that it may run.
    pub fn start(
        &mut self,
        start: Start,
        first_stop: FirstStop,
        cx: &mut Context_,
    ) -> Result<(), String> {
        if let Some(problem) = self.problem() {
            return Err(problem.into());
        }
        for (what, file) in [
            ("application", &start.application),
            ("input file", &start.studied),
        ] {
            if !PathBuf::from(file).is_file() {
                return Err(format!("The {what} is not there: {file}"));
            }
        }
        let folder = start.folder.trim();
        let options = Options {
            target: Target::Start(Launch {
                file: start.application.clone().into(),
                arguments: start.arguments.clone(),
                folder: (!folder.is_empty()).then(|| folder.into()),
                window: true,
            }),
            studied: start.studied.clone().into(),
            breakpoints: self.breakpoints.keys().copied().collect(),
            first_stop,
        };
        if let Some(program) = &self.program {
            self.starts.insert(program.path.clone(), start);
        }
        self.run(options, cx)
    }

    pub fn attach(&mut self, process: u32, cx: &mut Context_) -> Result<(), String> {
        if let Some(problem) = self.problem() {
            return Err(problem.into());
        }
        let studied = self.how_to_start().map(|start| start.studied);
        self.run(
            Options {
                target: Target::Attach(process),
                studied: studied.unwrap_or_default().into(),
                breakpoints: self.breakpoints.keys().copied().collect(),
                first_stop: FirstStop::Nowhere,
            },
            cx,
        )
    }

    fn run(&mut self, options: Options, cx: &mut Context_) -> Result<(), String> {
        let (debugger, mut events) =
            Debugger::start(options).map_err(|problem| problem.to_string())?;
        self.debugger = Some(debugger);
        self.phase = Phase::Running;
        self.last.clear();
        self.changed.clear();
        self.listen = Some(cx.spawn(async move |this, cx| {
            while let Some(event) = events.next().await {
                if this
                    .update(cx, |this, cx| this.on_event(event, cx))
                    .is_err()
                {
                    break;
                }
            }
        }));
        cx.emit(DebugEvent::Began);
        cx.notify();
        Ok(())
    }

    /// Where to stop first so that the program gets to the cursor.
    pub fn first_stop_at(&self, address: &str) -> FirstStop {
        self.offset(address)
            .map_or(FirstStop::Entry, FirstStop::Offset)
    }

    fn on_event(&mut self, event: Event, cx: &mut Context_) {
        match event {
            Event::Started { process, bits } => {
                self.bits = bits;
                let text = format!("Debugging process {process}, a {bits}-bit program");
                self.say_quietly(&text, cx);
            }
            Event::Loaded { base } => {
                self.base = Some(base);
                self.say_quietly(&format!("The program is at {base:X} in memory"), cx);
            }
            Event::Unloaded => self.base = None,
            Event::Resumed => self.phase = Phase::Running,
            Event::Message(text) => self.say_quietly(&text, cx),
            Event::Stopped(stop) => self.stopped(*stop, cx),
            Event::Ended(end) => {
                let (level, text) = match end {
                    End::Exited(code) => (
                        Level::Info,
                        format!("The program has ended with exit code {code} (0x{code:X})"),
                    ),
                    End::Detached => (
                        Level::Info,
                        "The program runs on without the debugger".into(),
                    ),
                    End::Failed(reason) => (Level::Error, reason),
                };
                self.over(cx);
                self.say(level, &text, cx);
            }
        }
        cx.notify();
    }

    fn stopped(&mut self, stop: Stop, cx: &mut Context_) {
        let now: HashMap<_, _> = stop.registers.iter().map(|r| (r.name, r.value)).collect();
        if self.last.is_empty() && self.base.is_none() {
            let program = self.session.upgrade();
            let program = program.and_then(|session| session.read(cx).program.clone());
            if let Some(program) = program {
                let name = &program.name;
                let text = format!(
                    "{name} is not loaded in this process, so the listing cannot follow it"
                );
                self.say(Level::Info, &text, cx);
            }
        }
        // Selecting a thread or changing a register shows the same stop once more.
        self.changed = now
            .iter()
            .filter(|(name, value)| self.last.get(*name).is_some_and(|last| last != *value))
            .map(|(name, _)| *name)
            .collect();
        self.last = now;
        self.name_places(&stop, cx);
        if let Reason::Exception(what) = &stop.reason {
            let text = format!("{what}. F9 lets the program deal with it");
            self.say(Level::Error, &text, cx);
        }
        self.phase = Phase::Stopped(Rc::new(stop));
        if let (Some(address), Some(session)) = (self.instruction(), self.session.upgrade()) {
            session.update(cx, |session, cx| session.navigate(address, cx));
        }
        cx.emit(DebugEvent::Stopped);
    }

    /// Forgets the program. If it still runs, it ends.
    fn over(&mut self, cx: &mut Context_) {
        let was_on = self.is_on();
        self.debugger = None;
        self.listen = None;
        self.phase = Phase::Off;
        self.base = None;
        if was_on {
            cx.emit(DebugEvent::Ended);
        }
    }

    fn say(&self, level: Level, text: &str, cx: &mut Context_) {
        self.session
            .update(cx, |_, cx| {
                cx.emit(SessionEvent::Notice(level, text.to_string().into()));
            })
            .ok();
    }

    /// Writes something where the scripts write.
    fn say_quietly(&self, text: &str, cx: &mut Context_) {
        self.session
            .update(cx, |session, cx| session.print(text, cx))
            .ok();
    }

    /// Does something with the program, if there is one.
    pub fn with(&self, act: impl FnOnce(&Debugger)) {
        if let Some(debugger) = &self.debugger {
            act(debugger);
        }
    }

    pub fn run_to(&self, address: &str) {
        if let (Some(debugger), Some(place)) = (&self.debugger, self.in_memory(address)) {
            debugger.run_to(place);
        }
    }

    /// Changes a register. The next stop event shows it.
    pub fn set_register(
        &self,
        name: &str,
        value: u64,
    ) -> Option<impl Future<Output = debugger::Result<()>> + Send + use<>> {
        Some(self.debugger.as_ref()?.set_register(name, value))
    }

    /// Reads memory of the program, if it stands still.
    pub fn read(
        &self,
        address: u64,
        length: usize,
    ) -> Option<impl Future<Output = debugger::Result<Vec<Option<u8>>>> + Send + use<>> {
        self.stop()?;
        Some(self.debugger.as_ref()?.read(address, length))
    }
}

/// Reads a number like people write them in a debugger: hexadecimal, with or without a sign that
/// says so.
pub fn read_hex(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .or_else(|| text.strip_suffix(['h', 'H']))
        .unwrap_or(text)
        .replace(['`', '_'], "");
    u64::from_str_radix(&digits, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_addresses_the_way_people_write_them() {
        for text in ["7ff61a2b", "0x7FF61A2B", "7FF61A2Bh", " 7ff6`1a2b "] {
            assert_eq!(read_hex(text), Some(0x7ff6_1a2b), "{text}");
        }
        assert_eq!(read_hex("main"), None);
        assert_eq!(read_hex(""), None);
    }

    fn debugging() -> Debugging {
        let program = json!({
            "name": "a.exe", "path": "/a.exe", "format": "Portable Executable (PE)",
            "executable_path": "/C:/Tools/a.exe", "sha256": null,
            "language": "x86:LE:64:default", "compiler": "windows", "image_base": "140000000",
            "analyzed": true, "functions": 1, "symbols": 1, "entry": "140001000",
            "blocks": [{
                "name": ".text", "start": "140001000", "end": "140001fff", "size": 4096,
                "read": true, "write": false, "execute": true, "initialized": true,
            }],
            "edit": { "changed": false, "can_undo": false, "can_redo": false },
        });
        let mut debugging = Debugging::new(WeakEntity::new_invalid());
        let program: ProgramInfo = serde_json::from_value(program).unwrap();
        debugging.image = Address::parse(&program.image_base);
        debugging.program = Some(Rc::new(program));
        debugging
    }

    #[test]
    fn places_move_with_the_program() {
        let mut debugging = debugging();
        assert_eq!(debugging.in_memory("140001010"), None);
        debugging.base = Some(0x7ff6_0000_0000);
        assert_eq!(debugging.in_memory("140001010"), Some(0x7ff6_0000_1010));
        let listed = debugging.listed_at(0x7ff6_0000_1010);
        assert_eq!(listed.as_deref(), Some("140001010"));
        // Not in the part of the program that the listing has, and before all of it.
        assert_eq!(debugging.listed_at(0x7ff6_0000_2000), None);
        assert_eq!(debugging.listed_at(0x1000), None);
    }

    #[test]
    #[cfg(windows)]
    fn knows_how_a_program_starts() {
        let start = debugging().how_to_start().unwrap();
        assert_eq!(start.application, r"C:\Tools\a.exe");
        assert_eq!(start.studied, start.application);
        assert_eq!(start.folder, r"C:\Tools");
    }
}
