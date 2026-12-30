//! Runs a program under control: breakpoints, single steps, registers and memory.
//!
//! Windows only tells the thread that started a program what happens in it, so all of this is done
//! by a thread of its own. A [`Debugger`] sends it commands, and it answers with [`Event`]s.
//!
//! Programs move around in memory. What someone studies has fixed addresses, so breakpoints are
//! given as offsets from the start of the studied file, and [`Event::Loaded`] says where that is.

#[cfg(all(windows, target_arch = "x86_64"))]
mod windows;

use std::{path::PathBuf, sync::mpsc::Sender};

use futures::channel::{mpsc::UnboundedReceiver, oneshot};

#[derive(Clone, Debug, thiserror::Error)]
pub enum Error {
    #[error("The debugger only works on Windows for now")]
    Unsupported,
    #[error("The program is not running any more")]
    Ended,
    #[error("Stop the program first")]
    Running,
    #[error("{0}")]
    Refused(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// What to debug.
#[derive(Clone, Debug)]
pub enum Target {
    Start(Launch),
    /// A process that is running already.
    Attach(u32),
}

#[derive(Clone, Debug)]
pub struct Launch {
    pub file: PathBuf,
    /// As someone would write them behind the name of the program.
    pub arguments: String,
    /// Where it runs. The folder of the file if there is none.
    pub folder: Option<PathBuf>,
    /// Whether a console program gets a window.
    pub window: bool,
}

/// Where to stop for the first time, besides breakpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstStop {
    Nowhere,
    /// The entry point of the studied file.
    Entry,
    /// An offset in the studied file.
    Offset(u64),
}

#[derive(Clone, Debug)]
pub struct Options {
    pub target: Target,
    /// The file that addresses are about: the program itself, or a library that it loads.
    pub studied: PathBuf,
    /// Offsets in the studied file.
    pub breakpoints: Vec<u64>,
    pub first_stop: FirstStop,
}

#[derive(Clone, Debug)]
pub enum Event {
    Started {
        process: u32,
        /// 32 or 64.
        bits: u8,
    },
    /// The studied file is in memory now, from this address on.
    Loaded {
        base: u64,
    },
    /// It is gone again.
    Unloaded,
    Stopped(Box<Stop>),
    Resumed,
    /// Something to tell, such as what the program sends to debuggers.
    Message(String),
    /// The program has ended, or runs on without the debugger. Nothing comes after this.
    Ended(End),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    Exited(u32),
    Detached,
    /// It could not be started.
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    Breakpoint,
    Step,
    Paused,
    /// Something went wrong in the program. It gets to deal with it when it goes on.
    Exception(String),
}

/// Everything there is to know while the program stands still.
#[derive(Clone, Debug)]
pub struct Stop {
    pub reason: Reason,
    pub thread: u32,
    pub instruction: u64,
    pub registers: Vec<Register>,
    pub flags: Vec<(&'static str, bool)>,
    /// From the top of the stack.
    pub stack: Vec<Word>,
    /// The functions that wait for each other, the current one first.
    pub calls: Vec<Place>,
    pub threads: Vec<Thread>,
    pub modules: Vec<Module>,
    /// The next instructions, if they are not in the studied file.
    pub outside: Vec<Line>,
}

#[derive(Clone, Debug)]
pub struct Register {
    pub name: &'static str,
    pub value: u64,
    pub meaning: Option<Meaning>,
}

/// A value in memory.
#[derive(Clone, Debug)]
pub struct Word {
    pub address: u64,
    pub value: u64,
    pub meaning: Option<Meaning>,
}

#[derive(Clone, Debug)]
pub struct Place {
    pub address: u64,
    pub meaning: Option<Meaning>,
}

/// What a value points at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Meaning {
    /// An offset in the studied file, for which others know better names.
    Studied(u64),
    /// Something like `ntdll!NtClose+14`, or a text.
    Other(String),
}

#[derive(Clone, Debug)]
pub struct Thread {
    pub id: u32,
    pub place: Place,
}

#[derive(Clone, Debug)]
pub struct Module {
    pub name: String,
    pub file: Option<PathBuf>,
    pub base: u64,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct Line {
    pub address: u64,
    pub text: String,
}

/// A process that could be debugged.
#[derive(Clone, Debug)]
pub struct Process {
    pub id: u32,
    pub name: String,
}

// Without a debugger for a system, nobody reads what is in these.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), expect(dead_code))]
enum Command {
    Continue,
    StepInto,
    StepOver,
    StepOut,
    /// An address in memory.
    RunTo(u64),
    Pause,
    Terminate,
    Detach,
    Breakpoint {
        offset: u64,
        on: bool,
    },
    SelectThread(u32),
    Read {
        address: u64,
        length: usize,
        reply: oneshot::Sender<Vec<Option<u8>>>,
    },
    Write {
        address: u64,
        bytes: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    SetRegister {
        name: String,
        value: u64,
        reply: oneshot::Sender<Result<()>>,
    },
}

/// Whether there is a debugger for this system.
pub const fn is_supported() -> bool {
    cfg!(all(windows, target_arch = "x86_64"))
}

/// The processes that are running now, by name.
pub fn processes() -> Result<Vec<Process>> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    return windows::processes();
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    Err(Error::Unsupported)
}

/// A program that is being debugged. It ends when this is dropped, unless it was running before.
#[derive(Debug)]
pub struct Debugger {
    commands: Sender<Command>,
}

impl Debugger {
    pub fn start(options: Options) -> Result<(Self, UnboundedReceiver<Event>)> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        return Ok(windows::start(options));
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            let _ = options;
            Err(Error::Unsupported)
        }
    }

    /// Commands that make no sense at the moment, such as a step while it runs, do nothing.
    fn send(&self, command: Command) {
        // If the program has ended, an event has said so.
        self.commands.send(command).ok();
    }

    pub fn resume(&self) {
        self.send(Command::Continue);
    }

    pub fn step_into(&self) {
        self.send(Command::StepInto);
    }

    /// Goes on to the next instruction, with everything that a call does in between.
    pub fn step_over(&self) {
        self.send(Command::StepOver);
    }

    /// Goes on until the current function has returned.
    pub fn step_out(&self) {
        self.send(Command::StepOut);
    }

    /// Goes on until an address in memory is reached.
    pub fn run_to(&self, address: u64) {
        self.send(Command::RunTo(address));
    }

    pub fn pause(&self) {
        self.send(Command::Pause);
    }

    pub fn terminate(&self) {
        self.send(Command::Terminate);
    }

    /// Lets the program run without the debugger.
    pub fn detach(&self) {
        self.send(Command::Detach);
    }

    /// Sets or removes a breakpoint at an offset in the studied file.
    pub fn set_breakpoint(&self, offset: u64, on: bool) {
        self.send(Command::Breakpoint { offset, on });
    }

    /// Shows what another thread does. The answer is one more [`Event::Stopped`].
    pub fn select_thread(&self, id: u32) {
        self.send(Command::SelectThread(id));
    }

    async fn ask<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> std::result::Result<T, Error> {
        let (reply, answer) = oneshot::channel();
        self.send(command(reply));
        answer.await.map_err(|_| Error::Ended)
    }

    /// Reads memory as the program has it, without our breakpoints. What cannot be read is `None`.
    pub fn read(
        &self,
        address: u64,
        length: usize,
    ) -> impl Future<Output = Result<Vec<Option<u8>>>> + Send + use<> {
        let (reply, answer) = oneshot::channel();
        self.send(Command::Read {
            address,
            length,
            reply,
        });
        async move { answer.await.map_err(|_| Error::Ended) }
    }

    pub async fn write(&self, address: u64, bytes: Vec<u8>) -> Result<()> {
        self.ask(|reply| Command::Write {
            address,
            bytes,
            reply,
        })
        .await?
    }

    /// Changes a register of the thread that is shown.
    pub fn set_register(
        &self,
        name: &str,
        value: u64,
    ) -> impl Future<Output = Result<()>> + Send + use<> {
        let (reply, answer) = oneshot::channel();
        self.send(Command::SetRegister {
            name: name.to_string(),
            value,
            reply,
        });
        async move { answer.await.map_err(|_| Error::Ended)? }
    }
}
