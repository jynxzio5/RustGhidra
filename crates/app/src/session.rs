//! The state every panel shares: the engine, the open project and program, and where we are in it.

use std::{path::PathBuf, rc::Rc};

use engine::{
    AnalysisResult, DataItem, Done, EditState, Engine, EngineInfo, Error, Event, Found, Imported,
    Install, Location, Patched, PatchedFile, ProgramInfo, Progress, ProjectInfo, Rows, SavedBytes,
    Script, ScriptResult,
};
use futures::StreamExt;
use gpui::{App, AppContext, Context, Entity, EventEmitter, SharedString, TaskExt};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::{
    actions::Search, address::Look, debugging::Debugging, panels::thousands, settings::Style,
};

pub enum Phase {
    Starting,
    Ready(EngineInfo),
    Failed(SharedString),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Error,
}

pub struct NewName {
    pub was: String,
    pub name: String,
    pub what: Renamed,
}

pub enum Renamed {
    /// A variable of the function at this address.
    VariableOf(String),
    /// What is at this address.
    At(String),
}

pub enum SessionEvent {
    ProjectChanged,
    ProgramOpened,
    ProgramClosed,
    /// The program's contents changed; anything on screen may be out of date.
    ProgramChanged,
    /// Something in decompiled code has a new name, which can be shown before it is decompiled
    /// again.
    Renamed(NewName),
    Navigated,
    /// The place of the cursor should be seen.
    ShowCode,
    /// The cursor went from a function to a place that has no decompiled code.
    LeftFunctions,
    /// `Session::output` changed.
    ScriptOutput,
    /// A script was saved.
    ScriptsChanged,
    /// A search for everything has ended. What it found is in `Session::found`.
    Found,
    Notice(Level, SharedString),
    /// This file should come into the project that is open.
    Import(String),
}

pub struct Job {
    pub title: SharedString,
    pub progress: Progress,
    pub cancelling: bool,
}

/// What to open once the engine is up, from the command line.
#[derive(Default)]
pub struct StartWith {
    pub project: Option<PathBuf>,
    pub program: Option<String>,
    /// A program that is not in a project, or in the one that it has of its own.
    pub file: Option<PathBuf>,
}

/// What someone looks for, and how.
#[derive(Clone, Debug, PartialEq)]
pub struct Wanted {
    pub what: Search,
    pub text: String,
    pub exact_case: bool,
    pub regex: bool,
}

impl Wanted {
    pub fn next(what: Search) -> Self {
        Self {
            what,
            text: String::new(),
            exact_case: false,
            regex: false,
        }
    }

    fn params(&self) -> Value {
        let what = match self.what {
            Search::Text => "text",
            Search::Bytes => "bytes",
            Search::Number => "number",
            Search::Code => "code",
            Search::Data => "data",
            Search::Unexplored => "unexplored",
        };
        json!({ "what": what, "find": self.text, "case": self.exact_case, "regex": self.regex })
    }
}

/// Everything that a search has found.
#[derive(Default)]
pub struct AllFound {
    pub text: SharedString,
    pub rows: Vec<Found>,
    pub truncated: bool,
}

pub struct Session {
    start_with: StartWith,
    engine: Option<Engine>,
    pub phase: Phase,
    pub project: Option<ProjectInfo>,
    pub program: Option<Rc<ProgramInfo>>,
    pub edit: EditState,
    /// What scripts and the debugger have printed, and in the IDA style also what was done.
    pub output: String,
    pub job: Option<Job>,
    pub debugging: Entity<Debugging>,
    pub found: AllFound,
    /// The last search of each kind, the latest one last.
    searches: Vec<Wanted>,
    history: History,
    /// The part of an instruction that was clicked last, and the address of the instruction.
    operand: Option<(SharedString, usize)>,
}

impl EventEmitter<SessionEvent> for Session {}

type Context_<'a> = Context<'a, Session>;

impl Session {
    pub fn new(start_with: StartWith, cx: &mut App) -> Entity<Self> {
        cx.new(|cx| {
            let session = cx.weak_entity();
            let debugging = cx.new(|_| Debugging::new(session));
            let mut this = Self {
                start_with,
                engine: None,
                phase: Phase::Starting,
                project: None,
                program: None,
                edit: EditState::default(),
                output: String::new(),
                job: None,
                debugging,
                found: AllFound::default(),
                searches: Vec::new(),
                history: History::default(),
                operand: None,
            };
            this.start(cx);
            this
        })
    }

    fn start(&mut self, cx: &mut Context_) {
        let log = std::env::temp_dir().join("rustghidra-engine.log");
        let started = Install::find().and_then(|install| Engine::start(&install, Some(log)));
        let (engine, mut events) = match started {
            Ok(started) => started,
            Err(error) => {
                self.phase = Phase::Failed(error.to_string().into());
                return;
            }
        };
        self.engine = Some(engine);
        cx.spawn(async move |this, cx| {
            while let Some(event) = events.next().await {
                if this
                    .update(cx, |this, cx| this.on_event(event, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
    }

    fn on_event(&mut self, event: Event, cx: &mut Context_) {
        match event {
            Event::Ready(info) => {
                self.phase = Phase::Ready(info);
                self.use_style(cx);
                if let Some(project) = self.start_with.project.take() {
                    self.open_project_at(project, false, false, cx);
                } else if let Some(file) = self.start_with.file.take() {
                    self.open_own_project(file, cx);
                }
            }
            Event::Progress(progress) => {
                if let Some(job) = &mut self.job {
                    job.progress = progress;
                }
            }
            Event::ProgramChanged(edit) => {
                self.edit = edit;
                cx.emit(SessionEvent::ProgramChanged);
            }
            Event::ScriptOutput { text } => {
                self.output.push_str(&text);
                cx.emit(SessionEvent::ScriptOutput);
            }
            Event::ScriptsChanged {} => cx.emit(SessionEvent::ScriptsChanged),
            Event::Stopped { code } => {
                let code = code.map_or("unknown".into(), |code| code.to_string());
                let log = std::env::temp_dir().join("rustghidra-engine.log");
                self.phase = Phase::Failed(
                    format!(
                        "The engine stopped (exit code {code}). See {}",
                        log.display()
                    )
                    .into(),
                );
                self.engine = None;
                self.job = None;
            }
        }
        cx.notify();
    }

    /// Has the engine write everything in the style that the settings say, and shows it that way.
    pub fn use_style(&self, cx: &mut Context_) {
        let params = json!({ "style": Style::of(cx).engine_name() });
        let answer = self.request::<Value>("style.set", params);
        cx.spawn(async move |this, cx| {
            let answer = answer.await;
            this.update(cx, |this, cx| match answer {
                Ok(_) if this.program.is_some() => cx.emit(SessionEvent::ProgramChanged),
                Ok(_) | Err(Error::Stopped) => {}
                Err(error) => this.notice(Level::Error, error.to_string(), cx),
            })
        })
        .detach_and_log_err(cx);
    }

    /// How to write addresses.
    pub fn look(&self, cx: &App) -> Look {
        let program = self.program.as_ref();
        Look::new(
            Style::of(cx),
            program.map_or("", |program| program.language.as_str()),
        )
    }

    pub fn is_ready(&self) -> bool {
        matches!(self.phase, Phase::Ready(_))
    }

    /// Whether a new import, analysis or save can start.
    pub fn is_idle(&self) -> bool {
        self.is_ready() && self.job.is_none()
    }

    pub fn request<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> impl Future<Output = engine::Result<T>> + Send + use<T> {
        let answer = self
            .engine
            .as_ref()
            .map(|engine| engine.request(method, params));
        async move { answer.ok_or(Error::Stopped)?.await }
    }

    pub fn shut_down(&mut self) {
        if let Some(engine) = self.engine.take() {
            engine.shut_down();
        }
    }

    /// Adds a line to the output.
    pub fn print(&mut self, text: &str, cx: &mut Context_) {
        const LONGEST: usize = 1 << 20;
        self.output.push_str(text.trim_end());
        self.output.push('\n');
        if self.output.len() > LONGEST {
            let half = self.output.len() / 2;
            let start = self.output[half..]
                .find('\n')
                .map_or(half, |at| half + at + 1);
            self.output.drain(..start);
        }
        cx.emit(SessionEvent::ScriptOutput);
    }

    pub fn notice(&self, level: Level, text: impl Into<SharedString>, cx: &mut Context_) {
        cx.emit(SessionEvent::Notice(level, text.into()));
    }

    /// Runs a request that can take a while, with progress in the status bar.
    fn run_job<T: DeserializeOwned + 'static>(
        &mut self,
        title: impl Into<SharedString>,
        method: &'static str,
        params: Value,
        cx: &mut Context_,
        done: impl FnOnce(&mut Self, T, &mut Context_) + 'static,
    ) {
        if self.job.is_some() {
            self.notice(Level::Info, "Wait for the current job to finish", cx);
            return;
        }
        self.job = Some(Job {
            title: title.into(),
            progress: Progress::default(),
            cancelling: false,
        });
        cx.notify();
        let answer = self.request::<T>(method, params);
        cx.spawn(async move |this, cx| {
            let answer = answer.await;
            this.update(cx, |this, cx| {
                this.job = None;
                match answer {
                    Ok(value) => done(this, value, cx),
                    Err(error) if error.kind() == Some("cancelled") => {
                        this.notice(Level::Info, "Cancelled", cx);
                    }
                    Err(error) => this.notice(Level::Error, error.to_string(), cx),
                }
                cx.notify();
            })
        })
        .detach_and_log_err(cx);
    }

    pub fn cancel_job(&mut self, cx: &mut Context_) {
        if let (Some(job), Some(engine)) = (&mut self.job, &self.engine) {
            job.cancelling = true;
            cx.background_spawn(engine.cancel_job()).detach();
            cx.notify();
        }
    }

    /// Creates or opens a project given the path of its `.gpr` file.
    pub fn open_project_at(&mut self, path: PathBuf, create: bool, save: bool, cx: &mut Context_) {
        let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
            return;
        };
        let name = name.to_string_lossy();
        let name = name.strip_suffix(".gpr").unwrap_or(&name).to_string();
        self.open_project(
            folder.to_string_lossy().into_owned(),
            name,
            create,
            save,
            cx,
        );
    }

    /// Opens the project that a file has of its own, where agents also keep their work on it.
    fn open_own_project(&mut self, file: PathBuf, cx: &mut Context_) {
        let path = file.clone();
        let project = cx.background_spawn(async move {
            let project = engine::own_project(&std::path::absolute(path)?)?;
            let is_new = !project.is_file();
            if let Some(folder) = project.parent() {
                std::fs::create_dir_all(folder)?;
            }
            std::io::Result::Ok((project, is_new))
        });
        cx.spawn(async move |this, cx| {
            let project = project.await;
            this.update(cx, |this, cx| match project {
                Ok((project, is_new)) => {
                    this.start_with.file = Some(file);
                    this.open_project_at(project, is_new, false, cx);
                }
                Err(error) => this.notice(Level::Error, error.to_string(), cx),
            })
        })
        .detach_and_log_err(cx);
    }

    /// Opens the file that the app was started with, once its project is there.
    fn open_first_file(&mut self, file: PathBuf, cx: &mut Context_) {
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        let files = self.project.iter().flat_map(|project| &project.files);
        let mut known = files.filter(|f| f.program && f.name == name);
        if let Some(path) = known.next().map(|f| f.path.clone()) {
            self.open_program(path, false, cx);
            return;
        }
        let file = std::path::absolute(&file).unwrap_or(file);
        let file = file.to_string_lossy().into_owned();
        cx.emit(SessionEvent::Import(file));
    }

    /// Creates or opens a project. Any open one is closed first; `save` says what to do with edits.
    fn open_project(
        &mut self,
        directory: String,
        name: String,
        create: bool,
        save: bool,
        cx: &mut Context_,
    ) {
        // This is for the first project only, even if that one does not open.
        let start_with = std::mem::take(&mut self.start_with);
        let params = json!({ "directory": directory, "name": name });
        let method = if create {
            "project.create"
        } else {
            "project.open"
        };
        self.run_job(
            "Closing project",
            "project.close",
            json!({ "save": save }),
            cx,
            {
                move |this, _: Value, cx| {
                    this.program_closed(cx);
                    this.project = None;
                    cx.emit(SessionEvent::ProjectChanged);
                    this.run_job(
                        "Opening project",
                        method,
                        params,
                        cx,
                        move |this, project, cx| {
                            this.project = Some(project);
                            cx.emit(SessionEvent::ProjectChanged);
                            if let Some(program) = start_with.program {
                                this.open_program(program, false, cx);
                            } else if let Some(file) = start_with.file {
                                this.open_first_file(file, cx);
                            }
                        },
                    );
                }
            },
        );
    }

    fn refresh_project(&mut self, cx: &mut Context_) {
        let files = self.request::<ProjectInfo>("project.files", json!({}));
        cx.spawn(async move |this, cx| {
            let project = files.await?;
            this.update(cx, |this, cx| {
                this.project = Some(project);
                cx.emit(SessionEvent::ProjectChanged);
                cx.notify();
            })
        })
        .detach_and_log_err(cx);
    }

    /// Imports a file and opens it. `spec` picks a loader when the engine has no clear favorite.
    pub fn import(
        &mut self,
        file: String,
        spec: Option<engine::LoadSpec>,
        save: bool,
        cx: &mut Context_,
    ) {
        let mut params = json!({ "file": file });
        if let Some(spec) = spec {
            params["loader_class"] = json!(spec.loader_class);
            params["language"] = json!(spec.language);
            params["compiler"] = json!(spec.compiler);
        }
        self.run_job(
            "Importing",
            "import.run",
            params,
            cx,
            move |this, done: Imported, cx| {
                this.refresh_project(cx);
                this.open_program(done.path, save, cx);
            },
        );
    }

    pub fn open_program(&mut self, path: String, save: bool, cx: &mut Context_) {
        let params = json!({ "path": path, "save": save });
        self.run_job(
            "Opening program",
            "program.open",
            params,
            cx,
            |this, info, cx| {
                this.program_opened(info, cx);
            },
        );
    }

    fn program_opened(&mut self, info: ProgramInfo, cx: &mut Context_) {
        self.edit = info.edit.clone();
        let start = info
            .entry
            .clone()
            .or_else(|| info.blocks.first().map(|block| block.start.clone()));
        self.program = Some(Rc::new(info));
        self.history = History::default();
        self.found = AllFound::default();
        self.tell_debugger(cx);
        cx.emit(SessionEvent::ProgramOpened);
        if let Some(start) = start {
            self.navigate(start, cx);
        }
    }

    fn program_closed(&mut self, cx: &mut Context_) {
        if self.program.take().is_some() {
            self.edit = EditState::default();
            self.history = History::default();
            self.found = AllFound::default();
            self.tell_debugger(cx);
            cx.emit(SessionEvent::ProgramClosed);
        }
    }

    fn tell_debugger(&self, cx: &mut Context_) {
        let program = self.program.clone();
        self.debugging
            .update(cx, |debugging, cx| debugging.use_program(program, cx));
    }

    pub fn analyze(&mut self, options: Value, cx: &mut Context_) {
        let params = json!({ "options": options });
        self.run_job(
            "Analyzing",
            "analysis.run",
            params,
            cx,
            |this, done: AnalysisResult, cx| {
                this.refresh_program(cx);
                let text = if done.cancelled {
                    "Analysis stopped early; results so far are kept"
                } else {
                    "Analysis finished"
                };
                this.notice(Level::Info, text, cx);
            },
        );
    }

    fn refresh_program(&mut self, cx: &mut Context_) {
        let info = self.request::<ProgramInfo>("program.info", json!({}));
        cx.spawn(async move |this, cx| {
            let info = info.await?;
            this.update(cx, |this, cx| {
                this.edit = info.edit.clone();
                this.program = Some(Rc::new(info));
                cx.notify();
            })
        })
        .detach_and_log_err(cx);
    }

    pub fn save(&mut self, cx: &mut Context_) {
        let params = json!({ "keep_undo": true });
        self.run_job("Saving", "program.save", params, cx, |this, edit, cx| {
            this.edit = edit;
            this.notice(Level::Info, "Saved", cx);
        });
    }

    /// Makes a small change. The engine announces the new state itself.
    pub fn edit(&mut self, method: &'static str, params: Value, cx: &mut Context_) {
        let answer = self.request::<EditState>(method, params);
        cx.spawn(async move |this, cx| {
            if let Err(error) = answer.await {
                this.update(cx, |this, cx| {
                    this.notice(Level::Error, error.to_string(), cx)
                })?;
            }
            anyhow::Ok(())
        })
        .detach_and_log_err(cx);
    }

    /// Changes what is at the cursor. If that can take the engine a while, it is a job.
    pub fn change(
        &mut self,
        job: Option<&'static str>,
        method: &'static str,
        mut params: Value,
        cx: &mut Context_,
    ) {
        let Some(address) = self.cursor().cloned() else {
            return;
        };
        if let Some((_, operand)) = self.operand.as_ref().filter(|(at, _)| *at == address) {
            params["operand"] = json!(operand);
        }
        params["address"] = json!(address);
        if let Some(title) = job {
            self.run_job(title, method, params, cx, |this, done: Done, cx| {
                this.print(&done.text, cx);
            });
            return;
        }
        let answer = self.request::<Done>(method, params);
        cx.spawn(async move |this, cx| {
            let answer = answer.await;
            this.update(cx, |this, cx| match answer {
                Ok(done) => this.print(&done.text, cx),
                Err(error) => this.notice(Level::Error, error.to_string(), cx),
            })
        })
        .detach_and_log_err(cx);
    }

    /// The last thing that someone looked for, of one kind or of any.
    pub fn last_search(&self, what: Option<Search>) -> Option<&Wanted> {
        self.searches
            .iter()
            .rev()
            .find(|wanted| what.is_none_or(|what| what == wanted.what))
    }

    /// Goes to the next place that has what is wanted, after the cursor.
    pub fn find_next(&mut self, wanted: Wanted, cx: &mut Context_) {
        let mut params = wanted.params();
        params["from"] = json!(self.cursor());
        self.remember_search(&wanted);
        self.run_job(
            "Searching",
            "search.run",
            params,
            cx,
            move |this, found: Rows<Found>, cx| match found.rows.into_iter().next() {
                Some(found) => {
                    this.navigate(found.address, cx);
                    cx.emit(SessionEvent::ShowCode);
                }
                None => {
                    let text = match wanted.text.as_str() {
                        "" => "There is no more of that behind the cursor".to_string(),
                        text => format!("Not found behind the cursor: {text}"),
                    };
                    this.notice(Level::Info, text, cx);
                }
            },
        );
    }

    /// Finds every place that has what is wanted.
    pub fn find_all(&mut self, wanted: Wanted, cx: &mut Context_) {
        let mut params = wanted.params();
        params["all"] = json!(true);
        self.remember_search(&wanted);
        self.run_job(
            "Searching",
            "search.run",
            params,
            cx,
            move |this, found: Rows<Found>, cx| {
                this.found = AllFound {
                    text: wanted.text.into(),
                    rows: found.rows,
                    truncated: found.truncated,
                };
                cx.emit(SessionEvent::Found);
            },
        );
    }

    fn remember_search(&mut self, wanted: &Wanted) {
        if !wanted.text.is_empty() {
            self.searches.retain(|other| other.what != wanted.what);
            self.searches.push(wanted.clone());
        }
    }

    /// Puts back the original bytes of the patch that starts at an address.
    pub fn revert_patch(&mut self, address: String, cx: &mut Context_) {
        let params = json!({ "address": address });
        self.run_job(
            "Reverting",
            "patch.revert",
            params,
            cx,
            |this, done: Patched, cx| this.notice(Level::Info, done.message, cx),
        );
    }

    /// Writes one data item, such as a resource, to a file.
    pub fn save_data(&mut self, data: DataItem, file: PathBuf, cx: &mut Context_) {
        // The system's own dialog has asked about replacing a file.
        let params = json!({
            "address": data.address,
            "length": data.length,
            "file": file,
            "replace": true,
        });
        let title = format!("Saving {}", data.name);
        self.run_job(
            title,
            "bytes.save",
            params,
            cx,
            |this, saved: SavedBytes, cx| {
                let text = format!("Wrote {} bytes to {}", thousands(saved.length), saved.file);
                this.notice(Level::Info, text, cx);
            },
        );
    }

    /// Writes a copy of the program file with the patches in it.
    pub fn save_patched(&mut self, file: PathBuf, cx: &mut Context_) {
        // The system's own dialog has asked about replacing a file.
        let params = json!({ "file": file, "replace": true });
        self.run_job(
            "Writing the patched file",
            "patch.save",
            params,
            cx,
            move |this, saved: PatchedFile, cx| {
                let text = match saved.patches.len() {
                    0 => format!("Wrote {}, without any patches", saved.file),
                    1 => format!("Wrote {} with 1 patch", saved.file),
                    count => format!("Wrote {} with {count} patches", saved.file),
                };
                this.notice(Level::Info, text, cx);
                if saved.missing > 0 {
                    let text = format!(
                        "{} changed bytes could not be put in the file. The list of patches says why.",
                        saved.missing
                    );
                    this.notice(Level::Error, text, cx);
                }
            },
        );
    }

    /// Runs a script on the open program, with the cursor where it is now.
    pub fn run_script(&mut self, script: Script, arguments: Vec<String>, cx: &mut Context_) {
        let before = self.output.clone();
        if self.is_idle() {
            self.print(&script.name, cx);
        }
        let params = json!({
            "script": script.path,
            "arguments": arguments,
            "address": self.cursor(),
        });
        self.run_job(
            format!("Running {}", script.name),
            "script.run",
            params,
            cx,
            move |this, ended: ScriptResult, cx| {
                let (level, end) = match ended.problem {
                    Some(problem) => (Level::Error, problem),
                    None => (Level::Info, format!("{} has finished", ended.name)),
                };
                // The answer can overtake the last thing the script printed.
                this.output = format!("{before}{}\n{}", ended.name, ended.output);
                if ended.truncated {
                    this.output.push_str("\n… The rest was left out.\n");
                }
                this.print(&end, cx);
                this.notice(level, end, cx);
            },
        );
    }

    /// The address the cursor is on.
    pub fn cursor(&self) -> Option<&SharedString> {
        self.history.current()
    }

    /// Remembers which part of an instruction was clicked, for keys that change a number.
    pub fn point_at(&mut self, address: String, operand: usize) {
        self.operand = Some((address.into(), operand));
    }

    pub fn navigate(&mut self, address: impl Into<SharedString>, cx: &mut Context_) {
        if self.program.is_some() && self.history.visit(address.into()) {
            cx.emit(SessionEvent::Navigated);
            cx.notify();
        }
    }

    pub fn go_to(&mut self, text: String, cx: &mut Context_) {
        let place = self.request::<Location>("goto", json!({ "text": text }));
        cx.spawn(async move |this, cx| {
            let place = place.await;
            this.update(cx, |this, cx| match place {
                Ok(place) => this.navigate(place.address, cx),
                Err(error) => this.notice(Level::Error, error.to_string(), cx),
            })
        })
        .detach_and_log_err(cx);
    }

    pub fn can_go(&self, direction: Direction) -> bool {
        self.history.can_go(direction)
    }

    pub fn go(&mut self, direction: Direction, cx: &mut Context_) {
        if self.history.go(direction) {
            cx.emit(SessionEvent::Navigated);
            cx.notify();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Back,
    Forward,
}

/// Visited addresses, like a browser's back and forward buttons.
#[derive(Default)]
struct History {
    visited: Vec<SharedString>,
    index: usize,
}

impl History {
    const LONGEST: usize = 500;

    fn current(&self) -> Option<&SharedString> {
        self.visited.get(self.index)
    }

    /// Returns whether this is a different place.
    fn visit(&mut self, address: SharedString) -> bool {
        if self.current() == Some(&address) {
            return false;
        }
        self.visited.truncate(self.index + 1);
        self.visited.push(address);
        if self.visited.len() > Self::LONGEST {
            self.visited.remove(0);
        }
        self.index = self.visited.len() - 1;
        true
    }

    fn can_go(&self, direction: Direction) -> bool {
        match direction {
            Direction::Back => self.index > 0,
            Direction::Forward => self.index + 1 < self.visited.len(),
        }
    }

    fn go(&mut self, direction: Direction) -> bool {
        let possible = self.can_go(direction);
        if possible {
            match direction {
                Direction::Back => self.index -= 1,
                Direction::Forward => self.index += 1,
            }
        }
        possible
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_works_like_a_browser() {
        let mut history = History::default();
        assert!(history.visit("a".into()));
        assert!(!history.visit("a".into()));
        history.visit("b".into());
        history.visit("c".into());
        assert!(history.go(Direction::Back) && history.go(Direction::Back));
        assert!(!history.go(Direction::Back));
        history.visit("d".into());
        assert!(!history.can_go(Direction::Forward));
        assert_eq!(history.visited, ["a", "d"]);
    }

    #[test]
    fn history_forgets_the_oldest_places() {
        let mut history = History::default();
        for i in 0..History::LONGEST + 10 {
            history.visit(i.to_string().into());
        }
        assert_eq!(history.visited.len(), History::LONGEST);
        assert_eq!(history.current().unwrap(), "509");
    }
}
