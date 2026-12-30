//! Finds new versions on GitHub, downloads them and puts them in the place of this one.
//!
//! A new version is prepared in a folder named `update` beside the app, while the app is in use. It
//! is only put in place when the app has closed, because Windows does not let go of files before.
//! Only files that have changed are downloaded, or the whole package if that does not work.

mod changes;
mod folder;
mod release;

pub use folder::{Folder, Progress, Waiting};
pub use release::{Release, Version, latest};

/// Where people can get every version themselves.
pub const PAGE: &str = "https://github.com/jynxzio5/rustGhidra/releases/latest";

#[cfg(test)]
mod tests;
