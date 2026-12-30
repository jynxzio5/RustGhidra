//! Gets a new version by downloading only the files that differ from the ones that are here.
//!
//! Beside every package, `scripts/package.py` publishes a list of what is in it: how to recognize
//! each file, and where its compressed content is in the package. GitHub lets us read just that.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Component, Path},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use flate2::read::DeflateDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{
    folder::Progress,
    release::{Release, agent, hex},
};

/// Files that are this close to each other are downloaded in one go, with what is between them.
const GAP: u64 = 256 << 10;
/// With more pieces than this, the whole package is quicker.
const MOST_PIECES: usize = 100;

/// A file in a package.
#[derive(Deserialize)]
pub(crate) struct Listed {
    /// From the folder of the app, with `/` on every system.
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// In seconds since 1970. The engine compares the ages of some of its files.
    modified: u64,
    program: bool,
    offset: u64,
    length: u64,
}

impl Listed {
    fn end(&self) -> u64 {
        self.offset.saturating_add(self.length)
    }
}

/// Makes the new version in `new`, from the files that are `here` and what has changed. This is
/// `false` if it is better to download the whole package.
pub(crate) fn assemble(
    release: &Release,
    here: &Path,
    new: &Path,
    stop: &AtomicBool,
    progress: &mut impl FnMut(Progress),
) -> Result<bool> {
    let Some(list) = &release.list else {
        return Ok(false);
    };
    progress(Progress::Comparing);
    let mut text = String::new();
    let mut answer = agent(None).get(&list.url).call()?;
    let answer = answer.body_mut().as_reader();
    answer.take(list.size + 1).read_to_string(&mut text)?;
    ensure!(
        list.digest == format!("sha256:{}", hex(&Sha256::digest(&text))),
        "The list of files is damaged"
    );
    let files: Vec<Listed> = serde_json::from_str(&text)?;

    let mut missing = Vec::new();
    for file in &files {
        go_on(stop)?;
        let path = Path::new(&file.path);
        ensure!(
            path.components().all(|c| matches!(c, Component::Normal(_))),
            "{} is not in the folder of the app",
            file.path
        );
        let target = new.join(path);
        fs::create_dir_all(target.parent().context("A file without a name")?)?;
        let is_same = match File::open(here.join(path)) {
            Ok(old) if old.metadata()?.len() == file.size => write(old, &target, file)?,
            _ if file.size == 0 => write(io::empty(), &target, file)?,
            _ => false,
        };
        if !is_same {
            missing.push(file);
        }
    }

    missing.sort_by_key(|file| file.offset);
    let pieces: Vec<_> = missing
        .chunk_by(|one, next| next.offset <= one.end().saturating_add(GAP))
        .map(|files| (files, files[0].offset, files[files.len() - 1].end()))
        .collect();
    let total = pieces.iter().map(|(_, start, end)| end - start).sum();
    if pieces.len() > MOST_PIECES || total > release.size() / 2 {
        return Ok(false);
    }
    let mut done = 0;
    let agent = agent(None);
    for (files, start, end) in pieces {
        let mut answer = agent
            .get(&release.package.url)
            .header("Range", format!("bytes={start}-{}", end.saturating_sub(1)))
            .call()?;
        ensure!(answer.status() == 206, "Parts cannot be downloaded");
        let mut answer = Watched {
            reader: answer.body_mut().as_reader(),
            stop,
            read: |count| {
                done += count;
                progress(Progress::Downloaded { done, total });
            },
        };
        let mut at = start;
        for file in files {
            let Some(between) = file.offset.checked_sub(at) else {
                bail!("Two files are in the same place");
            };
            io::copy(&mut (&mut answer).take(between), &mut io::sink())?;
            let mut content = (&mut answer).take(file.length);
            let is_right = write(
                DeflateDecoder::new(&mut content),
                &new.join(&file.path),
                file,
            )?;
            ensure!(is_right, "{} is damaged", file.path);
            io::copy(&mut content, &mut io::sink())?;
            at = file.end();
        }
    }
    Ok(true)
}

/// Fails if someone wants no more.
pub(crate) fn go_on(stop: &AtomicBool) -> io::Result<()> {
    if stop.load(Ordering::Relaxed) {
        return Err(io::Error::other("The download was stopped"));
    }
    Ok(())
}

/// Writes a file of the new version, and says whether it is what the list says.
fn write(content: impl Read, path: &Path, listed: &Listed) -> Result<bool> {
    let cannot = || format!("{} cannot be written", path.display());
    let mut content = content.take(listed.size.saturating_add(1));
    let mut file = File::create(path).with_context(cannot)?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let count = content.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
        file.write_all(&buffer[..count]).with_context(cannot)?;
    }
    file.set_modified(UNIX_EPOCH + Duration::from_secs(listed.modified))?;
    allow_to_run(&file, listed.program)?;
    Ok(hex(&hash.finalize()) == listed.sha256)
}

#[cfg(unix)]
fn allow_to_run(file: &File, program: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if program { 0o755 } else { 0o644 };
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn allow_to_run(_: &File, _: bool) -> io::Result<()> {
    Ok(())
}

/// Something that is being downloaded.
struct Watched<'a, R, F> {
    reader: R,
    stop: &'a AtomicBool,
    read: F,
}

impl<R: Read, F: FnMut(u64)> Read for Watched<'_, R, F> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        go_on(self.stop)?;
        let count = self.reader.read(buffer)?;
        (self.read)(count as u64);
        Ok(count)
    }
}
