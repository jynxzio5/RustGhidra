//! Debugs real programs: one of our own, and a 32-bit one that comes with Windows.
#![cfg(all(windows, target_arch = "x86_64"))]

use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::LazyLock,
    time::Duration,
};

use debugger::{
    Debugger, End, Event, FirstStop, Launch, Meaning, Options, Reason, Stop, Target, processes,
};
use futures::{StreamExt, channel::mpsc::UnboundedReceiver, executor::block_on};

static DEBUGGEE: LazyLock<PathBuf> = LazyLock::new(|| {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/programs/debuggee.rs");
    let program = Path::new(env!("CARGO_TARGET_TMPDIR")).join("debuggee.exe");
    let compiled = Command::new("rustc")
        .args(["--edition=2024", "-O", "-o"])
        .args([&program, &source])
        .status()
        .unwrap();
    assert!(compiled.success());
    program
});

struct Session {
    debugger: Debugger,
    events: UnboundedReceiver<Event>,
    base: u64,
    messages: Vec<String>,
}

impl Session {
    fn start(file: &Path, arguments: &str, breakpoints: &[u64], first_stop: FirstStop) -> Self {
        let options = Options {
            target: Target::Start(Launch {
                file: file.into(),
                arguments: arguments.into(),
                folder: None,
                window: false,
            }),
            studied: file.into(),
            breakpoints: breakpoints.into(),
            first_stop,
        };
        let (debugger, events) = Debugger::start(options).unwrap();
        Self {
            debugger,
            events,
            base: 0,
            messages: Vec::new(),
        }
    }

    /// Waits for the next stop, or the end.
    fn wait(&mut self) -> Result<Box<Stop>, End> {
        loop {
            match block_on(self.events.next()).expect("the end comes before nothing does") {
                Event::Stopped(stop) => return Ok(stop),
                Event::Ended(end) => return Err(end),
                Event::Loaded { base } => self.base = base,
                Event::Message(text) => self.messages.push(text),
                Event::Started { .. } | Event::Unloaded | Event::Resumed => {}
            }
        }
    }

    fn stop(&mut self, reason: &Reason) -> Box<Stop> {
        let stop = self.wait();
        let stop = stop.unwrap_or_else(|end| {
            panic!("{end:?}, base {:X}, after {:#?}", self.base, self.messages)
        });
        assert_eq!(&stop.reason, reason);
        stop
    }

    /// Waits until the program has said something.
    fn until_told(&mut self, name: &str) {
        let start = format!("The program says: {name} ");
        while !self.messages.iter().any(|m| m.starts_with(&start)) {
            match block_on(self.events.next()).expect("it says it before it ends") {
                Event::Loaded { base } => self.base = base,
                Event::Message(text) => self.messages.push(text),
                Event::Stopped(_) | Event::Ended(_) => panic!("too early: {:?}", self.messages),
                Event::Started { .. } | Event::Unloaded | Event::Resumed => {}
            }
        }
    }

    fn told(&self, name: &str) -> u64 {
        let start = format!("The program says: {name} ");
        let told = self.messages.iter().find_map(|m| m.strip_prefix(&start));
        told.unwrap_or_else(|| panic!("no {name} in {:?}", self.messages))
            .parse()
            .unwrap()
    }
}

fn register(stop: &Stop, name: &str) -> u64 {
    let register = stop.registers.iter().find(|r| r.name == name);
    register.unwrap_or_else(|| panic!("no {name}")).value
}

/// Where the functions of our program are.
fn places() -> (u64, u64) {
    let mut session = Session::start(&DEBUGGEE, "", &[], FirstStop::Nowhere);
    assert_eq!(session.wait().unwrap_err(), End::Exited(6));
    assert_eq!(session.told("result"), 6);
    (session.told("count"), session.told("work"))
}

#[test]
fn breakpoints_steps_and_changes() {
    let (count, _) = places();
    let mut session = Session::start(&DEBUGGEE, "", &[count], FirstStop::Entry);
    let entry = session.stop(&Reason::Step);
    assert!(matches!(
        entry
            .registers
            .iter()
            .find(|r| r.name == "RIP")
            .unwrap()
            .meaning,
        Some(Meaning::Studied(_))
    ));

    // It counts down from 5, once for every level.
    session.debugger.resume();
    let first = session.stop(&Reason::Breakpoint);
    let count_at = session.base + count;
    assert_eq!((first.instruction, register(&first, "RCX")), (count_at, 5));
    assert!(first.outside.is_empty());
    assert!(matches!(first.calls[1].meaning, Some(Meaning::Studied(_))));
    let last_call = &first.calls.last().unwrap().meaning;
    assert!(matches!(last_call, Some(Meaning::Other(name)) if name.starts_with("ntdll!RtlUser")));

    // Nobody sees the breakpoint in memory.
    let file = std::fs::read(&*DEBUGGEE).unwrap();
    let code = block_on(session.debugger.read(count_at, 16)).unwrap();
    let code: Vec<u8> = code.into_iter().map(Option::unwrap).collect();
    assert!(file.windows(16).any(|part| part == code));
    let nothing = block_on(session.debugger.read(8, 4)).unwrap();
    assert_eq!(nothing, [None; 4]);

    session.debugger.step_into();
    let next = session.stop(&Reason::Step);
    assert_ne!(next.instruction, first.instruction);

    session.debugger.resume();
    let second = session.stop(&Reason::Breakpoint);
    assert_eq!(register(&second, "RCX"), 4);
    assert_eq!(second.calls.len(), first.calls.len() + 1);

    // Without the breakpoint, the end of this call comes after three more on the same address.
    session.debugger.set_breakpoint(count, false);
    session.debugger.step_out();
    let back = session.stop(&Reason::Step);
    assert_eq!(back.calls.len(), first.calls.len());
    assert_eq!(back.instruction, second.calls[1].address);
    assert_eq!(register(&back, "RAX"), 5);
    assert_eq!(register(&back, "RSP"), register(&second, "RSP") + 8);

    block_on(session.debugger.set_register("RAX", 41)).unwrap();
    assert_eq!(register(&session.stop(&Reason::Step), "RAX"), 41);
    assert!(block_on(session.debugger.set_register("EAX", 1)).is_err());
    session.debugger.resume();
    assert_eq!(session.wait().unwrap_err(), End::Exited(42));
    assert_eq!(session.told("result"), 42);
}

#[test]
fn a_step_over_a_call_stays_on_its_level() {
    let (count, _) = places();
    let mut session = Session::start(&DEBUGGEE, "", &[], FirstStop::Offset(count));
    let start = session.stop(&Reason::Step);
    assert_eq!(register(&start, "RCX"), 5);
    let level = start.calls.len();
    let mut steps = 0;
    loop {
        session.debugger.step_over();
        let stop = session.stop(&Reason::Step);
        steps += 1;
        assert!(stop.calls.len() <= level && steps < 60);
        if stop.calls.len() < level {
            assert_eq!(register(&stop, "RAX"), 6);
            break;
        }
    }
    session.debugger.run_to(session.base + count);
    // It never comes by again.
    assert_eq!(session.wait().unwrap_err(), End::Exited(6));
}

#[test]
fn no_thread_gets_past_a_breakpoint() {
    let (_, work) = places();
    let mut session = Session::start(&DEBUGGEE, "threads", &[work], FirstStop::Nowhere);
    let mut stops = 0;
    let end = loop {
        match session.wait() {
            Ok(stop) => {
                assert_eq!(stop.reason, Reason::Breakpoint);
                assert_eq!(stop.instruction, session.base + work);
                stops += 1;
                session.debugger.resume();
            }
            Err(end) => break end,
        }
    };
    assert_eq!((stops, end), (200, End::Exited(0)));
}

#[test]
fn a_crash_is_explained() {
    let mut session = Session::start(&DEBUGGEE, "crash", &[], FirstStop::Nowhere);
    let what = Reason::Exception("The program tried to write to 8, where it may not".into());
    session.stop(&what);
    session.debugger.resume();
    let last = session.wait().unwrap();
    assert!(matches!(last.reason, Reason::Exception(text) if text.ends_with("so it will end")));
    session.debugger.resume();
    assert_eq!(session.wait().unwrap_err(), End::Exited(0xc000_0005));
}

#[test]
fn a_running_program_can_be_paused_joined_and_ended() {
    let mut session = Session::start(&DEBUGGEE, "spin", &[], FirstStop::Nowhere);
    session.until_told("spins");
    std::thread::sleep(Duration::from_millis(300));
    session.debugger.pause();
    let stop = session.stop(&Reason::Paused);
    assert!(stop.threads.iter().any(|thread| thread.id == stop.thread));
    // It sleeps, which happens in a library.
    assert!(!stop.outside.is_empty());
    let text = format!("{:?}", stop.calls);
    assert!(
        text.contains("ntdll!") && text.contains("Studied"),
        "{text}"
    );
    session.debugger.terminate();
    assert_eq!(session.wait().unwrap_err(), End::Exited(1));

    let mut child = Command::new(&*DEBUGGEE).arg("spin").spawn().unwrap();
    std::thread::sleep(Duration::from_secs(1));
    let id = child.id();
    let all = processes().unwrap();
    assert!(all.iter().any(|p| p.id == id && p.name == "debuggee.exe"));
    let options = Options {
        target: Target::Attach(id),
        studied: DEBUGGEE.clone(),
        breakpoints: Vec::new(),
        first_stop: FirstStop::Nowhere,
    };
    let (debugger, events) = Debugger::start(options).unwrap();
    let mut session = Session {
        debugger,
        events,
        base: 0,
        messages: Vec::new(),
    };
    session.stop(&Reason::Paused);
    assert_ne!(session.base, 0);
    session.debugger.detach();
    assert_eq!(session.wait().unwrap_err(), End::Detached);
    std::thread::sleep(Duration::from_millis(200));
    assert!(child.try_wait().unwrap().is_none(), "it should still run");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn nothing_stays_behind_when_the_debugger_goes() {
    let session = Session::start(&DEBUGGEE, "spin", &[], FirstStop::Entry);
    let mut events = session.events;
    let mut id = 0;
    loop {
        match block_on(events.next()).unwrap() {
            Event::Started { process, .. } => id = process,
            Event::Stopped(_) => break,
            _ => {}
        }
    }
    drop(session.debugger);
    while let Some(event) = block_on(events.next()) {
        assert!(!matches!(event, Event::Stopped(_)));
    }
    // Windows may list it a moment longer than it runs.
    let is_there = || processes().unwrap().iter().any(|p| p.id == id);
    let gone = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(50));
        !is_there()
    });
    assert!(gone, "{id} is still there");
}

#[test]
fn narrow_programs_work_too() {
    let file = Path::new(r"C:\Windows\SysWOW64\whoami.exe");
    let mut session = Session::start(file, "/?", &[], FirstStop::Entry);
    let stop = session.stop(&Reason::Step);
    assert_eq!(stop.registers.len(), 10);
    assert_eq!(register(&stop, "EIP"), stop.instruction);
    assert_eq!(stop.stack[1].address - stop.stack[0].address, 4);
    // Among these are calls of helpers that change the stack of their caller.
    let mut steps = 0;
    let end = loop {
        session.debugger.step_over();
        match session.wait() {
            Ok(next) => {
                steps += 1;
                if steps == 10 {
                    let text = format!("{:?}", next.calls);
                    assert!(text.contains("ntdll!"), "{text}");
                }
            }
            Err(end) => break end,
        }
    };
    // The last one is the call that ends the program. If one is missed, it ends much earlier.
    assert_eq!(end, End::Exited(0));
    assert!(steps > 40, "only {steps} steps");
}

#[test]
fn a_file_that_is_no_program_is_refused() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let mut session = Session::start(&file, "", &[], FirstStop::Entry);
    assert!(matches!(session.wait().unwrap_err(), End::Failed(_)));
}
