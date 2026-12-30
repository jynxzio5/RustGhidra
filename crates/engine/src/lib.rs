//! Runs the Ghidra engine as a child process and talks to it over stdin and stdout.
//!
//! The Java half lives in `bridge`. Every message is one line of JSON.

mod install;
mod projects;
mod protocol;

use std::{
    collections::HashMap,
    fs::File,
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Child, ChildStdin, Command, Stdio},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    thread,
};

use futures::channel::{mpsc, oneshot};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

pub use install::Install;
pub use projects::{own_project, own_projects};
pub use protocol::*;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The engine understood the request and refused it. `kind` is stable; `message` is for people.
    #[error("{message}")]
    Refused { kind: String, message: String },
    #[error("The analysis engine has stopped")]
    Stopped,
    #[error("The engine sent an answer this version does not understand: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("{0}")]
    Install(String),
    #[error("Could not start the engine: {0}")]
    Start(#[from] std::io::Error),
}

impl Error {
    /// The engine's name for a refusal, such as `unsaved` or `stale`.
    pub fn kind(&self) -> Option<&str> {
        match self {
            Error::Refused { kind, .. } => Some(kind),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

type Reply = oneshot::Sender<Result<Value>>;

struct Shared {
    /// `None` once the engine has stopped, so late requests fail instead of waiting forever.
    pending: Mutex<Option<HashMap<u64, Reply>>>,
    stdin: Mutex<Option<ChildStdin>>,
    next_id: AtomicU64,
}

/// A handle to the running engine. Clones share one process.
#[derive(Clone)]
pub struct Engine {
    shared: Arc<Shared>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Engine {
    /// Starts the engine. Events arrive on the receiver, beginning with [`Event::Ready`] and
    /// ending with [`Event::Stopped`].
    pub fn start(
        install: &Install,
        log_file: Option<PathBuf>,
    ) -> Result<(Self, mpsc::UnboundedReceiver<Event>)> {
        let stderr = match log_file {
            Some(path) => Stdio::from(File::create(path)?),
            None => Stdio::null(),
        };
        let mut command = install.command()?;
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr);
        hide_console(&mut command);

        let mut child = command.spawn()?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or(Error::Stopped)?;
        let shared = Arc::new(Shared {
            pending: Mutex::new(Some(HashMap::new())),
            stdin: Mutex::new(stdin),
            next_id: AtomicU64::new(1),
        });
        let (events, receiver) = mpsc::unbounded();
        let reader = shared.clone();
        thread::Builder::new()
            .name("engine-reader".into())
            .spawn(move || read_messages(reader, BufReader::new(stdout), child, events))?;
        Ok((Self { shared }, receiver))
    }

    /// Sends a request now and returns a future for its answer. Dropping the future does not stop
    /// the work; use [`Engine::cancel_job`] for that.
    pub fn request<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> impl Future<Output = Result<T>> + Send + use<T> {
        let answer = self.send(method, params);
        async move {
            let value = answer?.await.map_err(|_| Error::Stopped)??;
            Ok(serde_json::from_value(value)?)
        }
    }

    fn send(&self, method: &str, params: Value) -> Result<oneshot::Receiver<Result<Value>>> {
        let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
        let (reply, answer) = oneshot::channel();
        lock(&self.shared.pending)
            .as_mut()
            .ok_or(Error::Stopped)?
            .insert(id, reply);

        let mut line = json!({ "id": id, "method": method, "params": params }).to_string();
        line.push('\n');
        let written = match lock(&self.shared.stdin).as_mut() {
            Some(stdin) => stdin
                .write_all(line.as_bytes())
                .and_then(|()| stdin.flush()),
            None => return Err(Error::Stopped),
        };
        if written.is_err() {
            if let Some(pending) = lock(&self.shared.pending).as_mut() {
                pending.remove(&id);
            }
            return Err(Error::Stopped);
        }
        Ok(answer)
    }

    /// Asks the running import, analysis or save to stop.
    pub fn cancel_job(&self) -> impl Future<Output = Result<bool>> + Send + use<> {
        self.request("job.cancel", json!({}))
    }

    /// Closes the engine's input. It releases the project and exits, and unsaved edits are lost.
    pub fn shut_down(&self) {
        lock(&self.shared.stdin).take();
    }
}

fn read_messages(
    shared: Arc<Shared>,
    stdout: impl BufRead,
    mut child: Child,
    events: mpsc::UnboundedSender<Event>,
) {
    for line in stdout.lines() {
        let Ok(line) = line else { break };
        // Anything that is not one of our messages is stray output from a library.
        let Ok(message) = serde_json::from_str::<Message>(&line) else {
            continue;
        };
        match message {
            Message::Event(event) => {
                let _ = events.unbounded_send(event);
            }
            Message::Reply { id, result, error } => {
                let reply = lock(&shared.pending).as_mut().and_then(|p| p.remove(&id));
                if let Some(reply) = reply {
                    let _ = reply.send(match error {
                        Some(e) => Err(Error::Refused {
                            kind: e.kind,
                            message: e.message,
                        }),
                        None => Ok(result),
                    });
                }
            }
        }
    }
    // Dropping the senders wakes every caller that is still waiting.
    lock(&shared.pending).take();
    lock(&shared.stdin).take();
    let code = child.wait().ok().and_then(|status| status.code());
    let _ = events.unbounded_send(Event::Stopped { code });
}

#[cfg(windows)]
fn hide_console(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console(_: &mut Command) {}
