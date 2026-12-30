//! What the window remembers from one start to the next.

use std::{env, fs, io, path::PathBuf};

use gpui::{App, Global};
use serde::{Deserialize, Serialize};

/// How the window is laid out, which keys it takes, and what things without a name are called.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Style {
    #[default]
    Standard,
    /// The way of IDA, for people who are used to it.
    Ida,
}

impl Style {
    pub fn of(cx: &App) -> Self {
        cx.try_global::<Settings>()
            .map(|settings| settings.style)
            .unwrap_or_default()
    }

    /// What the engine calls it.
    pub fn engine_name(self) -> &'static str {
        match self {
            Self::Standard => "ghidra",
            Self::Ida => "ida",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct Settings {
    pub style: Style,
    /// Dark text on a light background.
    pub light: bool,
    /// Whether the IDA style shows the bytes of each instruction.
    pub opcode_bytes: bool,
    /// Whether to ask GitHub for a new version now and then.
    pub check_for_updates: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            style: Style::default(),
            light: false,
            opcode_bytes: false,
            check_for_updates: true,
        }
    }
}

impl Global for Settings {}

impl Settings {
    /// Reads the settings. If there are none, or they make no sense, it starts with the usual ones.
    pub fn load() -> Self {
        file()
            .and_then(|file| fs::read_to_string(file).ok())
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> io::Result<()> {
        let file = file().ok_or_else(|| io::Error::other("There is no folder for settings"))?;
        if let Some(folder) = file.parent() {
            fs::create_dir_all(folder)?;
        }
        fs::write(file, serde_json::to_string_pretty(self)?)
    }
}

fn file() -> Option<PathBuf> {
    let folder = if cfg!(windows) {
        PathBuf::from(env::var_os("APPDATA")?).join("RustGhidra")
    } else {
        env::var_os("XDG_CONFIG_HOME")
            .filter(|folder| !folder.is_empty())
            .map(PathBuf::from)
            .or_else(|| Some(env::home_dir()?.join(".config")))?
            .join("rustghidra")
    };
    Some(folder.join("settings.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_the_same_after_a_start() {
        let settings = Settings {
            style: Style::Ida,
            light: true,
            ..Default::default()
        };
        let text = serde_json::to_string(&settings).unwrap();
        assert_eq!(serde_json::from_str::<Settings>(&text).unwrap(), settings);
        // One from an earlier version, which had less.
        let old = serde_json::from_str::<Settings>(r#"{"style":"ida"}"#).unwrap();
        assert_eq!((old.style, old.light), (Style::Ida, false));
        assert!(old.check_for_updates);
    }
}
