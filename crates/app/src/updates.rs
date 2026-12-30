//! Looks for new versions, gets them ready while the app is in use, and has them put in place when
//! it closes.

use std::{
    ffi::OsString,
    rc::Rc,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use futures::{StreamExt, channel::mpsc};
use gpui::{Context, EventEmitter};
use updater::{Folder, Progress, Release, Version, Waiting};

use crate::{session::Level, settings::Settings};

/// How long until the next look at GitHub, for windows that stay open.
const PAUSE: Duration = Duration::from_hours(6);

/// Set if the app has to start again once it has closed, to what it is started with.
static AGAIN: Mutex<Option<Vec<OsString>>> = Mutex::new(None);

#[derive(Clone)]
pub enum Phase {
    /// There is nothing newer, as far as we know.
    Current,
    Available(Rc<Release>),
    Preparing(Rc<Release>, Progress),
    /// It is put in place when the app closes.
    Ready(Version),
}

pub enum UpdateEvent {
    Found(Version),
    Ready(Version),
    Notice(Level, String),
}

pub struct Updates {
    /// Unknown if someone has built the app themselves.
    running: Option<Version>,
    /// Where to put new versions, if this is a folder that we have packed.
    folder: Option<Folder>,
    phase: Phase,
    checking: bool,
    stop: Arc<AtomicBool>,
}

impl EventEmitter<UpdateEvent> for Updates {}

enum Step {
    Progress(Progress),
    Done(anyhow::Result<()>),
}

fn running() -> Option<Version> {
    option_env!("RUSTGHIDRA_VERSION")?.parse().ok()
}

/// Does something that takes long, without holding up the window.
fn aside<T: Send + 'static>(
    work: impl FnOnce(mpsc::UnboundedSender<T>) + Send + 'static,
) -> mpsc::UnboundedReceiver<T> {
    let (sender, receiver) = mpsc::unbounded();
    thread::spawn(move || work(sender));
    receiver
}

impl Updates {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let this = Self {
            running: running(),
            folder: Folder::of_this_app(),
            phase: Phase::Current,
            checking: false,
            stop: Arc::default(),
        };
        // Those who build the app themselves also update it themselves.
        let Some(running) = this.running else {
            return this;
        };
        let folder = this.folder.clone();
        let mut waiting = aside(move |sender| {
            let waiting = folder.and_then(|folder| {
                folder.clean(running);
                folder.waiting()
            });
            sender.unbounded_send(waiting).ok();
        });
        cx.spawn(async move |this, cx| -> anyhow::Result<()> {
            if let Some(Some(waiting)) = waiting.next().await {
                this.update(cx, |this, cx| this.still_waiting(waiting, cx))?;
            }
            loop {
                this.update(cx, |this, cx| {
                    if cx.global::<Settings>().check_for_updates {
                        this.check(false, cx);
                    }
                })?;
                cx.background_executor().timer(PAUSE).await;
            }
        })
        .detach();
        this
    }

    pub fn running(&self) -> Option<Version> {
        self.running
    }

    pub fn phase(&self) -> &Phase {
        &self.phase
    }

    /// Whether a new version can be put in the place of this one.
    pub fn can_install(&self) -> bool {
        self.running.is_some() && self.folder.is_some()
    }

    /// It was ready before, but could not be put in place when the app closed.
    fn still_waiting(&mut self, waiting: Waiting, cx: &mut Context<Self>) {
        self.phase = Phase::Ready(waiting.version);
        if let Some(problem) = waiting.problem {
            let text = format!(
                "RustGhidra {} is not in place yet. {problem}",
                waiting.version
            );
            cx.emit(UpdateEvent::Notice(Level::Error, text));
        }
        cx.notify();
    }

    /// Asks GitHub for the latest version. Someone who has `asked` also hears if there is nothing.
    pub fn check(&mut self, asked: bool, cx: &mut Context<Self>) {
        if self.checking || matches!(self.phase, Phase::Preparing(..)) {
            return;
        }
        self.checking = true;
        let mut answer = aside(|sender| {
            sender.unbounded_send(updater::latest()).ok();
        });
        cx.spawn(async move |this, cx| {
            let answer = answer.next().await;
            this.update(cx, |this, cx| {
                this.checking = false;
                match answer {
                    Some(Ok(release)) => this.found(release, asked, cx),
                    Some(Err(error)) if asked => {
                        cx.emit(UpdateEvent::Notice(Level::Error, format!("{error:#}")));
                    }
                    // It is not worth a word if nobody has asked. Maybe the computer is offline.
                    _ => {}
                }
            })
        })
        .detach();
    }

    fn found(&mut self, release: Release, asked: bool, cx: &mut Context<Self>) {
        let version = release.version;
        let Some(running) = self.running else {
            let text = format!("This RustGhidra was built from source. The latest is {version}");
            cx.emit(UpdateEvent::Notice(Level::Info, text));
            return;
        };
        let have = match self.phase {
            Phase::Ready(ready) => ready,
            _ => running,
        };
        if version > have {
            // Nobody has to hear about the same one again and again.
            let known = matches!(&self.phase, Phase::Available(known) if known.version == version);
            self.phase = Phase::Available(Rc::new(release));
            if asked || !known {
                cx.emit(UpdateEvent::Found(version));
            }
            cx.notify();
        } else if asked && have > running {
            cx.emit(UpdateEvent::Ready(have));
        } else if asked {
            let text = format!("RustGhidra {running} is the latest version");
            cx.emit(UpdateEvent::Notice(Level::Info, text));
        }
    }

    /// Downloads the version that is available and gets it ready.
    pub fn prepare(&mut self, cx: &mut Context<Self>) {
        let (Phase::Available(release), Some(folder)) = (&self.phase, self.folder.clone()) else {
            return;
        };
        let release = release.clone();
        self.stop = Arc::default();
        let (stop, wanted) = (self.stop.clone(), Release::clone(&release));
        self.phase = Phase::Preparing(release.clone(), Progress::Comparing);
        let mut steps = aside(move |sender| {
            let mut last = None;
            let done = folder.prepare(&wanted, &stop, |progress| {
                // Every hundredth is enough to see that it goes on.
                if let Progress::Downloaded { done, total } = progress {
                    let now = Some(done * 100 / total.max(1));
                    if now == last {
                        return;
                    }
                    last = now;
                }
                sender.unbounded_send(Step::Progress(progress)).ok();
            });
            sender.unbounded_send(Step::Done(done)).ok();
        });
        cx.spawn(async move |this, cx| {
            while let Some(step) = steps.next().await {
                this.update(cx, |this, cx| {
                    match step {
                        Step::Progress(progress) => {
                            this.phase = Phase::Preparing(release.clone(), progress);
                        }
                        Step::Done(Ok(())) => {
                            this.phase = Phase::Ready(release.version);
                            cx.emit(UpdateEvent::Ready(release.version));
                        }
                        Step::Done(Err(error)) => {
                            this.phase = Phase::Available(release.clone());
                            if !this.stop.load(Ordering::Relaxed) {
                                let text = format!("{error:#}");
                                cx.emit(UpdateEvent::Notice(Level::Error, text));
                            }
                        }
                    }
                    cx.notify();
                })?;
            }
            anyhow::Ok(())
        })
        .detach();
        cx.notify();
    }

    /// Stops the download.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Has the app start again when it has closed.
pub fn start_again(arguments: Vec<OsString>) {
    *AGAIN.lock().unwrap_or_else(PoisonError::into_inner) = Some(arguments);
}

/// The last thing the app does, without a window: puts a version that is ready in its place, and
/// starts again if that is wanted.
pub fn finish() {
    let (Some(running), Some(folder)) = (running(), Folder::of_this_app()) else {
        return;
    };
    if folder.waiting().is_some_and(|new| new.version > running)
        && let Err(error) = folder.install()
    {
        // The next start says so in the window.
        eprintln!("The new version is not in place: {error:#}");
    }
    let again = AGAIN.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(arguments) = again
        && let Err(error) = folder.start(&arguments)
    {
        eprintln!("RustGhidra cannot be started again: {error}");
    }
}
