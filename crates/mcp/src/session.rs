//! The engine, the open program and the analysis running on it.

use std::{
    env, fs,
    fs::File,
    io,
    path::{Path, PathBuf, absolute},
    pin::pin,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use engine::{
    Engine, Error, Event, Imported, Install, ProgramInfo, Progress, ProjectInfo, ScriptResult,
};
use futures::StreamExt;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{sync::watch, task::JoinHandle, time::timeout};

/// Many agents give up on a call after a minute, so waiting for analysis stops before that.
const PATIENCE: Duration = Duration::from_secs(45);
const STARTUP: Duration = Duration::from_secs(50);

/// What an agent is told when something does not work.
pub type Outcome<T = String> = Result<T, String>;

#[derive(Default)]
pub struct Session {
    engine: Option<Engine>,
    /// Ends when the engine has ended.
    events: Option<JoinHandle<()>>,
    progress: Arc<Mutex<Option<Progress>>>,
    project: Option<PathBuf>,
    program: Option<String>,
    /// Holds the outcome once analysis has ended.
    analysis: Option<AnalysisOutcome>,
}

pub type AnalysisOutcome = watch::Receiver<Option<Outcome<()>>>;

/// Waits for an analysis for as long as an agent is likely to stay on the line, which it has been
/// since `start`.
pub async fn wait(mut outcome: AnalysisOutcome, start: Instant) -> Outcome<()> {
    let left = PATIENCE.saturating_sub(start.elapsed());
    match timeout(left, outcome.wait_for(Option::is_some)).await {
        Ok(Ok(ended)) => match &*ended {
            Some(Err(error)) => Err(format!("Analysis failed: {error}")),
            _ => Ok(()),
        },
        Ok(Err(_)) => Err("The analysis stopped without an answer".into()),
        Err(_) => Ok(()),
    }
}

pub enum Analysis {
    Idle,
    Running(String),
}

impl Session {
    async fn engine(&mut self) -> Outcome<Engine> {
        if let Some(engine) = &self.engine {
            return Ok(engine.clone());
        }
        let install = Install::find().map_err(|e| e.to_string())?;
        let log = env::temp_dir().join(format!("rustghidra-mcp-{}.log", std::process::id()));
        let (engine, mut events) =
            Engine::start(&install, Some(log.clone())).map_err(|e| e.to_string())?;
        match timeout(STARTUP, events.next()).await {
            Ok(Some(Event::Ready(_))) => {}
            _ => {
                engine.shut_down();
                return Err(format!(
                    "The analysis engine did not start. Its log is {}",
                    log.display()
                ));
            }
        }
        let progress = self.progress.clone();
        self.events = Some(tokio::spawn(async move {
            while let Some(event) = events.next().await {
                if let Event::Progress(now) = event {
                    *progress.lock().unwrap_or_else(PoisonError::into_inner) = Some(now);
                }
            }
        }));
        self.engine = Some(engine.clone());
        Ok(engine)
    }

    /// Sends a request to the engine and turns a refusal into something an agent can act on.
    pub async fn request<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
    ) -> Outcome<T> {
        let engine = self.engine().await?;
        let answer = engine.request(method, params).await;
        self.explain(answer)
    }

    fn explain<T>(&mut self, answer: engine::Result<T>) -> Outcome<T> {
        match answer {
            Ok(answer) => Ok(answer),
            Err(Error::Stopped) => {
                *self = Self::default();
                Err(
                    "The analysis engine stopped. Call open_program to start it again; \
                     finished edits were saved."
                        .into(),
                )
            }
            Err(error) => Err(match error.kind() {
                Some("no_program") => "No program is open. Call open_program first.".into(),
                _ => error.to_string(),
            }),
        }
    }

    /// Requests that need the finished program, or that would wait behind the analysis.
    pub async fn request_when_ready<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
    ) -> Outcome<T> {
        self.ready()?;
        self.request(method, params).await
    }

    fn ready(&self) -> Outcome<()> {
        match self.analysis() {
            Analysis::Running(progress) => Err(format!(
                "Analysis is still running ({progress}). Call wait_for_analysis, then try again."
            )),
            Analysis::Idle => Ok(()),
        }
    }

    /// Runs a script and stops it after `limit`. If it does not react to that, the engine has to
    /// go with it.
    pub async fn run_script(&mut self, params: Value, limit: Duration) -> Outcome<ScriptResult> {
        self.ready()?;
        let engine = self.engine().await?;
        let mut answer = pin!(engine.request::<ScriptResult>("agent.script", params));
        if let Ok(answer) = timeout(limit, &mut answer).await {
            return self.explain(answer);
        }
        let _ = engine.cancel_job().await;
        if let Ok(answer) = timeout(Duration::from_secs(5), &mut answer).await {
            return self.explain(answer);
        }
        self.shut_down().await;
        *self = Self::default();
        Err(
            "The script did not stop when its time was up, so the engine was ended. Nothing the \
             script did was kept. Call open_program to go on. Long loops have to call \
             monitor.checkCancelled()."
                .into(),
        )
    }

    pub fn analysis(&self) -> Analysis {
        match &self.analysis {
            Some(outcome) if outcome.borrow().is_none() => {
                let progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
                Analysis::Running(describe(progress.as_ref()))
            }
            _ => Analysis::Idle,
        }
    }

    /// Opens a program and starts analyzing it if that has not been done before.
    pub async fn open(
        &mut self,
        file: Option<&str>,
        project: Option<&str>,
        program: Option<&str>,
        analyze: bool,
    ) -> Outcome<ProgramInfo> {
        if let Analysis::Running(progress) = self.analysis() {
            return Err(format!(
                "{} is still being analyzed ({progress}). Call wait_for_analysis before opening \
                 something else.",
                self.program.as_deref().unwrap_or("The open program")
            ));
        }
        let file = file.map(existing).transpose()?;
        let project = match (project, &file) {
            (Some(project), _) => absolute(project).map_err(|e| e.to_string())?,
            (None, Some(file)) => own_project(file)?,
            (None, None) => return Err("Give a file to import, or a project to open.".into()),
        };
        let info = self.open_project(&project).await?;

        let known = |path: &str| {
            let programs = info.files.iter().filter(|f| f.program);
            programs
                .filter(|f| f.path == path || f.name == path.trim_start_matches('/'))
                .map(|f| f.path.clone())
                .next()
        };
        let path = match (program, &file) {
            (Some(program), _) => known(program).ok_or_else(|| {
                format!("There is no {program} in this project. {}", contents(&info))
            })?,
            (None, Some(file)) => {
                let name = file.file_name().unwrap_or_default().to_string_lossy();
                match known(&name) {
                    Some(path) => path,
                    None => {
                        let file = json!({ "file": file });
                        let imported: Imported = self.request("import.run", file).await?;
                        imported.path
                    }
                }
            }
            (None, None) => {
                let mut programs = info.files.iter().filter(|f| f.program);
                match (programs.next(), programs.next()) {
                    (Some(only), None) => only.path.clone(),
                    _ => return Err(format!("Say which program to open. {}", contents(&info))),
                }
            }
        };

        self.analysis = None;
        let open = json!({ "path": path, "save": true });
        let info: ProgramInfo = self.request("program.open", open).await?;
        self.program = Some(info.name.clone());
        if info.edit.changed {
            // An earlier session was cut off, and the engine brought its edits back.
            let _: Value = self.request("program.save", json!({})).await?;
        }
        if analyze && !info.analyzed {
            self.start_analysis().await?;
        }
        Ok(info)
    }

    async fn open_project(&mut self, project: &Path) -> Outcome<ProjectInfo> {
        if self.project.as_deref() == Some(project) {
            return self.request("project.files", json!({})).await;
        }
        if self.project.is_some() {
            let _: Value = self
                .request("project.close", json!({ "save": true }))
                .await?;
            self.project = None;
            self.program = None;
        }
        let (Some(directory), Some(name)) = (project.parent(), project.file_stem()) else {
            return Err(format!("{} is not a project", project.display()));
        };
        let place = json!({ "directory": directory, "name": name.to_string_lossy() });
        let method = if project.is_file() {
            "project.open"
        } else if project.starts_with(own_projects()?) {
            fs::create_dir_all(directory).map_err(|e| e.to_string())?;
            "project.create"
        } else {
            return Err(format!("There is no project at {}", project.display()));
        };
        let info = self.request(method, place).await.map_err(|error| {
            if error.to_lowercase().contains("lock") {
                format!(
                    "{} is in use. Close it in RustGhidra or in the other agent first.",
                    project.display()
                )
            } else {
                error
            }
        })?;
        self.project = Some(project.to_owned());
        Ok(info)
    }

    async fn start_analysis(&mut self) -> Outcome<()> {
        let engine = self.engine().await?;
        *self.progress.lock().unwrap_or_else(PoisonError::into_inner) = None;
        let (done, outcome) = watch::channel(None);
        self.analysis = Some(outcome);
        tokio::spawn(async move {
            let result = async {
                engine.request::<Value>("analysis.run", json!({})).await?;
                engine.request::<Value>("program.save", json!({})).await
            };
            let result = result.await.map(|_| ()).map_err(|e| e.to_string());
            let _ = done.send(Some(result));
        });
        Ok(())
    }

    /// The end of the running analysis, to wait for without holding on to the session.
    pub fn analysis_outcome(&self) -> Option<AnalysisOutcome> {
        self.analysis.clone()
    }

    pub async fn shut_down(&mut self) {
        if let Some(engine) = self.engine.take() {
            // The engine saves the edits before it ends. An unfinished analysis is given up.
            engine.shut_down();
            if let Some(events) = self.events.take() {
                let _ = timeout(Duration::from_secs(20), events).await;
            }
        }
    }
}

fn describe(progress: Option<&Progress>) -> String {
    let Some(progress) = progress else {
        return "just started".into();
    };
    let step = progress.message.as_deref().unwrap_or_default().trim();
    let share = progress.fraction().map(|f| format!("{:.0}%", f * 100.0));
    match (step, share) {
        ("", None) => "in progress".into(),
        ("", Some(share)) => share,
        (step, None) => step.into(),
        (step, Some(share)) => format!("{step}, {share} of this step"),
    }
}

fn contents(project: &ProjectInfo) -> String {
    let programs: Vec<_> = project
        .files
        .iter()
        .filter(|f| f.program)
        .map(|f| f.path.as_str())
        .collect();
    if programs.is_empty() {
        "The project has no programs yet.".into()
    } else {
        format!("The project has: {}", programs.join(", "))
    }
}

fn existing(file: &str) -> Outcome<PathBuf> {
    let path = absolute(file).map_err(|e| e.to_string())?;
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!("There is no file at {}", path.display()))
    }
}

/// Where programs opened by agents are kept, so that opening one again is instant.
fn own_projects() -> Outcome<PathBuf> {
    if let Some(folder) = env::var_os("RUSTGHIDRA_PROJECTS") {
        return absolute(PathBuf::from(folder)).map_err(|e| e.to_string());
    }
    let folder = if cfg!(windows) {
        env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else {
        env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
    };
    folder
        .map(|folder| {
            // How the name was written up to version 0.1.11. Linux sees a difference.
            let before = folder.join("rustGhidra");
            let ours = if !cfg!(windows) && before.is_dir() {
                before
            } else {
                folder.join("RustGhidra")
            };
            ours.join("projects")
        })
        .ok_or_else(|| "Set RUSTGHIDRA_PROJECTS to a folder for projects".into())
}

/// One project for each file, named after its contents: a changed file is a new program.
fn own_project(file: &Path) -> Outcome<PathBuf> {
    let mut hash = Sha256::new();
    File::open(file)
        .and_then(|mut file| io::copy(&mut file, &mut hash))
        .map_err(|e| format!("Could not read {}: {e}", file.display()))?;
    let hash: String = hash.finalize()[..6]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name: String = file
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(40)
        .collect();
    let name = format!("{name}-{hash}");
    Ok(own_projects()?.join(&name).join(format!("{name}.gpr")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_progress_with_what_is_known() {
        let progress = |message: &str, progress, maximum| Progress {
            job: "analysis.run".into(),
            message: Some(message.into()),
            progress,
            maximum,
        };
        assert_eq!(describe(None), "just started");
        assert_eq!(describe(Some(&progress("", 0, 0))), "in progress");
        assert_eq!(describe(Some(&progress("Strings", 0, 0))), "Strings");
        assert_eq!(
            describe(Some(&progress("Strings", 1, 4))),
            "Strings, 25% of this step"
        );
    }

    #[test]
    fn a_project_is_named_after_the_file_and_its_contents() {
        let folder = env::temp_dir().join(format!("rustghidra-name-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join("my app.v2.exe");
        fs::write(&file, "one").unwrap();
        let first = own_project(&file).unwrap();
        fs::write(&file, "two").unwrap();
        let second = own_project(&file).unwrap();
        fs::remove_dir_all(&folder).unwrap();
        let name = first.file_stem().unwrap().to_str().unwrap();
        assert!(name.starts_with("my_app_v2-"), "{name}");
        assert_eq!(first.extension().unwrap(), "gpr");
        assert_ne!(first, second);
    }
}
