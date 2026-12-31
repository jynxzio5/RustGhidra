//! The folder that the app was unpacked to, and how a new version gets into it.

use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use sha2::{Digest, Sha256};

use crate::{
    changes::{assemble, go_on},
    release::{Release, Version, agent, hex},
};

/// The app itself. Windows does not care about capitals, so this also finds `RustGhidra.exe`.
const PROGRAM: &str = if cfg!(windows) {
    "rustghidra.exe"
} else {
    "rustghidra"
};
const ENGINE: &str = "engine";
/// Where new versions are prepared.
const UPDATE: &str = "update";
/// What the new version has replaced. Its files can still be in use for a moment.
const OLD: &str = "old";
/// Why a version that is ready could not be put in place.
const PROBLEM: &str = "problem.txt";
/// Whoever has this file open is the only one who works in the folder.
const LOCK: &str = "lock";
/// Where Windows keeps what our installer has said about the app.
#[cfg(windows)]
const INSTALLED: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RustGhidra_is1";
/// How long to wait for others to let go of a file.
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });

/// The folder with the app and its engine, as people have unpacked it.
#[derive(Clone, Debug)]
pub struct Folder {
    pub(crate) path: PathBuf,
}

/// How far a download is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Progress {
    /// Which files are different is not known yet.
    Comparing,
    Downloaded {
        done: u64,
        total: u64,
    },
    Unpacking,
}

/// A version that is ready to be put in place.
#[derive(Clone, Debug, PartialEq)]
pub struct Waiting {
    pub version: Version,
    /// Why that did not work when the app closed the last time.
    pub problem: Option<String>,
}

impl Folder {
    /// Finds the folder of the running app. There is none if it was not made by our packages.
    pub fn of_this_app() -> Option<Self> {
        let path = env::current_exe().ok()?.parent()?.to_path_buf();
        let is_whole = path.join(PROGRAM).is_file() && path.join(ENGINE).is_dir();
        is_whole.then_some(Self { path })
    }

    fn update(&self) -> PathBuf {
        self.path.join(UPDATE)
    }

    /// The newest version that is ready.
    pub fn waiting(&self) -> Option<Waiting> {
        let names = fs::read_dir(self.update()).ok()?.flatten();
        let version = names
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .max()?;
        let problem = fs::read_to_string(self.update().join(PROBLEM)).ok();
        Some(Waiting { version, problem })
    }

    /// Removes what is left of earlier updates, up to the version that is running.
    pub fn clean(&self, running: Version) {
        // Another window can be preparing something right now.
        let Ok(_lock) = self.lock() else { return };
        let Ok(names) = fs::read_dir(self.update()) else {
            return;
        };
        for entry in names.flatten() {
            let version = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse().ok());
            if version.is_none_or(|version: Version| version <= running)
                && ![PROBLEM, LOCK]
                    .map(OsStr::new)
                    .contains(&&*entry.file_name())
            {
                remove(&entry.path()).ok();
            }
        }
        if self.waiting().is_none() {
            drop(_lock);
            remove(&self.update()).ok();
        }
    }

    /// Lets only one window at a time work in the update folder.
    pub(crate) fn lock(&self) -> Result<File> {
        let folder = self.update();
        if !folder.exists() {
            bail!("There is nothing to lock");
        }
        let file = File::create(folder.join(LOCK))?;
        // On Linux, a program that is being started has our open files for a moment, and with them
        // a lock that we have already let go of.
        for _ in 0..25 {
            if file.try_lock().is_ok() {
                return Ok(file);
            }
            thread::sleep(Duration::from_millis(20));
        }
        bail!("Another window is already working on an update")
    }

    /// Downloads a version, checks it and unpacks it. It is ready when this returns.
    pub fn prepare(
        &self,
        release: &Release,
        stop: &AtomicBool,
        mut progress: impl FnMut(Progress),
    ) -> Result<()> {
        let update = self.update();
        fs::create_dir_all(&update)
            .with_context(|| format!("Nothing can be written to {}", self.path.display()))?;
        let _lock = self.lock()?;
        let package = update.join("package");
        let unpacked = update.join("unpacked");
        let result = (|| {
            remove(&unpacked)?;
            fs::create_dir(&unpacked)?;
            let new = unpacked.join("RustGhidra");
            let assembled = assemble(release, &self.path, &new, stop, &mut progress)
                // The list may not have been complete.
                .and_then(|done| {
                    if done {
                        top(&unpacked).map(|_| true)
                    } else {
                        Ok(false)
                    }
                });
            go_on(stop)?;
            if let Err(error) = &assembled {
                eprintln!("The whole package is needed: {error:#}");
            }
            if !assembled.unwrap_or(false) {
                remove(&unpacked)?;
                fs::create_dir(&unpacked)?;
                download(release, &package, stop, &mut progress)?;
                progress(Progress::Unpacking);
                unpack(&package, &unpacked)?;
            }
            let new = top(&unpacked)?;
            let ready = update.join(release.version.to_string());
            remove(&ready)?;
            // A virus scanner may still be looking at what is new.
            patiently(|| fs::rename(&new, &ready))?;
            remove(&update.join(PROBLEM)).context("The new version cannot be put in its folder")
        })();
        remove(&package).ok();
        remove(&unpacked).ok();
        result
    }

    /// Puts the version that is ready in the place of this one, if there is one. The app's engine
    /// has to be on its way out. If something is in use, everything stays as it was.
    pub fn install(&self) -> Result<Option<Version>> {
        let Some(waiting) = self.waiting() else {
            return Ok(None);
        };
        let result = self
            .lock()
            .and_then(|_lock| self.put_in_place(waiting.version));
        if let Err(error) = &result {
            fs::write(self.update().join(PROBLEM), format!("{error:#}")).ok();
        }
        #[cfg(windows)]
        if result.is_ok() {
            // Folders that were not made by the installer are not in that list.
            self.tell_windows(waiting.version).ok();
        }
        result.map(|()| Some(waiting.version))
    }

    /// Corrects the version in the list of installed apps, where the installer has put this one.
    #[cfg(windows)]
    fn tell_windows(&self, version: Version) -> Result<()> {
        let key = windows_registry::CURRENT_USER
            .options()
            .read()
            .write()
            .open(INSTALLED)?;
        let installed = fs::canonicalize(key.get_string("InstallLocation")?)?;
        if installed == fs::canonicalize(&self.path)? {
            key.set_string("DisplayVersion", version.to_string())?;
        }
        Ok(())
    }

    fn put_in_place(&self, version: Version) -> Result<()> {
        let new = self.update().join(version.to_string());
        let old = self.update().join(OLD);
        remove(&old).context("The version before this one is still in use")?;
        fs::create_dir(&old)?;
        let names = fs::read_dir(&new)?.map(|entry| Ok(entry?.file_name()));
        let mut names: Vec<OsString> = names.collect::<io::Result<_>>()?;
        // The engine is what others can be using, so it shows at once whether this works. The app
        // comes last: until then, the one that is there can do this again.
        names.sort_by_key(|name| (is(name, PROGRAM), name != ENGINE));
        for (count, name) in names.iter().enumerate() {
            if let Err(error) = self.replace(name, &new, &old) {
                for name in names[..count].iter().rev() {
                    // It has just worked in the other direction.
                    fs::rename(self.path.join(name), new.join(name)).ok();
                    fs::rename(old.join(name), self.path.join(name)).ok();
                }
                return Err(error);
            }
        }
        remove(&new).ok();
        remove(&self.update().join(PROBLEM)).ok();
        Ok(())
    }

    fn replace(&self, name: &OsStr, new: &Path, old: &Path) -> Result<()> {
        let place = self.path.join(name);
        let there = place.symlink_metadata().is_ok();
        if there {
            patiently(|| {
                if is_running_from(&place) {
                    return Err(io::ErrorKind::ResourceBusy.into());
                }
                fs::rename(&place, old.join(name))
            })
            .map_err(|error| {
                let name = name.display();
                if is_taken(&error) {
                    return anyhow!(
                        "{name} is in use. Close the other windows of RustGhidra and the AI \
                         agents that use it, then restart"
                    );
                }
                anyhow!(error).context(format!("{name} cannot be replaced"))
            })?;
        }
        let moved = patiently(|| fs::rename(new.join(name), &place));
        if moved.is_err() && there {
            fs::rename(old.join(name), &place).ok();
        }
        moved.with_context(|| format!("{} cannot be replaced", place.display()))
    }

    /// Starts the app that is in the folder now.
    pub fn start(&self, arguments: &[OsString]) -> io::Result<()> {
        Command::new(self.path.join(PROGRAM))
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(drop)
    }
}

fn is(name: &OsStr, other: &str) -> bool {
    if cfg!(windows) {
        name.eq_ignore_ascii_case(other)
    } else {
        name == other
    }
}

/// Removes a file or a folder, if it is there.
fn remove(path: &Path) -> io::Result<()> {
    let removed = match path.symlink_metadata() {
        Err(_) => return Ok(()),
        Ok(what) if what.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
    };
    match removed {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Tries something again for a while, for files that someone else is about to let go of.
fn patiently<T>(mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let start = Instant::now();
    loop {
        match attempt() {
            Err(error) if is_taken(&error) => {
                if start.elapsed() > PATIENCE {
                    return Err(error);
                }
                thread::sleep(Duration::from_millis(100));
            }
            result => return result,
        }
    }
}

/// Whether someone else may have the file. For folders, Windows only says that access is denied.
fn is_taken(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(error.kind(), PermissionDenied | ResourceBusy)
        || cfg!(windows) && matches!(error.raw_os_error(), Some(32 | 33))
}

/// Linux moves files that are in use without a word. The engine loads parts of itself later, so
/// its folder has to stay until it has ended.
fn is_running_from(place: &Path) -> bool {
    if cfg!(windows) || !place.is_dir() {
        return false;
    }
    let Ok(processes) = fs::read_dir("/proc") else {
        return false;
    };
    processes
        .flatten()
        .filter_map(|process| fs::read_link(process.path().join("exe")).ok())
        .any(|program| program.starts_with(place))
}

fn download(
    release: &Release,
    file: &Path,
    stop: &AtomicBool,
    progress: &mut impl FnMut(Progress),
) -> Result<()> {
    let package = &release.package;
    let mut answer = agent(None)
        .get(&package.url)
        .call()
        .context("The new version cannot be downloaded")?;
    let mut answer = answer.body_mut().as_reader();
    let mut file = File::create(file)?;
    let (mut hash, mut done) = (Sha256::new(), 0);
    let mut buffer = vec![0; 1 << 16];
    loop {
        go_on(stop)?;
        let count = answer.read(&mut buffer).context("The download broke off")?;
        if count == 0 {
            break;
        }
        done += count as u64;
        ensure!(
            done <= package.size,
            "The download is larger than it should be"
        );
        hash.update(&buffer[..count]);
        file.write_all(&buffer[..count])?;
        let total = package.size;
        progress(Progress::Downloaded { done, total });
    }
    ensure!(
        package.digest == format!("sha256:{}", hex(&hash.finalize())),
        "The download is damaged, so it was thrown away"
    );
    Ok(())
}

/// Windows and Linux both come with a program that unpacks what we publish for them.
fn unpack(package: &Path, into: &Path) -> Result<()> {
    let program = match env::var_os("SystemRoot").filter(|_| cfg!(windows)) {
        Some(windows) => PathBuf::from(windows).join(r"System32\tar.exe"),
        None => "tar".into(),
    };
    let mut command = Command::new(program);
    // Without a full path, letters that this program does not know cannot be in the way.
    let name = package.file_name().unwrap_or_default();
    command
        .arg("-xf")
        .arg(Path::new("..").join(name))
        .current_dir(into)
        .stdin(Stdio::null());
    hide_console(&mut command);
    let output = command
        .output()
        .context("The program tar, which unpacks the new version, cannot be started")?;
    ensure!(
        output.status.success(),
        "The new version cannot be unpacked: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// The folder in a package, which has everything in it.
fn top(unpacked: &Path) -> Result<PathBuf> {
    let folders: Vec<_> = fs::read_dir(unpacked)?.collect::<io::Result<_>>()?;
    let [folder] = &folders[..] else {
        bail!(
            "The package has {} things in it instead of one",
            folders.len()
        );
    };
    let folder = folder.path();
    ensure!(
        folder.join(PROGRAM).is_file() && folder.join(ENGINE).is_dir(),
        "Something is missing in the package"
    );
    Ok(folder)
}

#[cfg(windows)]
fn hide_console(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console(_: &mut Command) {}
