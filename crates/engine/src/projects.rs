//! The projects that programs get of their own when nobody has said where to keep them.

use std::{
    env,
    fs::File,
    io,
    path::{Path, PathBuf, absolute},
};

use sha2::{Digest, Sha256};

/// Where these projects are, so that opening a program again is instant.
pub fn own_projects() -> io::Result<PathBuf> {
    if let Some(folder) = env::var_os("RUSTGHIDRA_PROJECTS") {
        return absolute(PathBuf::from(folder));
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
        .ok_or_else(|| io::Error::other("Set RUSTGHIDRA_PROJECTS to a folder for projects"))
}

/// One project for each file, named after its contents: a changed file is a new program. The window
/// and the agents use the same one.
pub fn own_project(file: &Path) -> io::Result<PathBuf> {
    let mut hash = Sha256::new();
    File::open(file)
        .and_then(|mut file| io::copy(&mut file, &mut hash))
        .map_err(|e| io::Error::new(e.kind(), format!("Could not read {}: {e}", file.display())))?;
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
    use std::fs;

    use super::*;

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
