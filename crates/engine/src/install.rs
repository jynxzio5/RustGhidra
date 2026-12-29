use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

use crate::{Error, Result};

const BRIDGE_JAR: &str = "Ghidra/Features/RustBridge/lib/RustBridge.jar";
const UTILITY_JAR: &str = "Ghidra/Framework/Utility/lib/Utility.jar";
const LAUNCH_PROPERTIES: &str = "support/launch.properties";

/// A built Ghidra tree that contains the RustBridge module.
#[derive(Clone, Debug)]
pub struct Install {
    root: PathBuf,
}

impl Install {
    /// Checks that a folder holds a usable engine, and says what is missing if not.
    pub fn at(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        for needed in [UTILITY_JAR, BRIDGE_JAR, LAUNCH_PROPERTIES] {
            if !root.join(needed).is_file() {
                return Err(Error::Install(format!(
                    "{} is not a rustGhidra engine: {needed} is missing",
                    root.display()
                )));
            }
        }
        Ok(Self { root })
    }

    /// Uses `RUSTGHIDRA_ENGINE` if set, then an `engine` folder beside the program or above it.
    pub fn find() -> Result<Self> {
        if let Some(root) = env::var_os("RUSTGHIDRA_ENGINE") {
            return Self::at(PathBuf::from(root));
        }
        let program = env::current_exe()?;
        program
            .ancestors()
            .skip(1)
            .find_map(|folder| Self::at(folder.join("engine")).ok())
            .ok_or_else(|| {
                Error::Install(
                    "No analysis engine found. Put it in an \"engine\" folder beside the program, \
                     or set RUSTGHIDRA_ENGINE to its location."
                        .into(),
                )
            })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn command(&self) -> Result<Command> {
        let properties = fs::read_to_string(self.root.join(LAUNCH_PROPERTIES))?;
        let mut command = Command::new(self.java());
        command
            .args(vm_arguments(&properties, env::consts::OS))
            .arg("-cp")
            .arg(self.root.join(UTILITY_JAR))
            .args(["ghidra.Ghidra", "ghidra.rustbridge.BridgeLauncher"]);
        Ok(command)
    }

    /// Prefers the runtime shipped with the engine, then `JAVA_HOME`, then whatever is on the path.
    fn java(&self) -> PathBuf {
        let name = if cfg!(windows) { "java.exe" } else { "java" };
        [
            Some(self.root.join("jre")),
            env::var_os("JAVA_HOME").map(PathBuf::from),
        ]
        .into_iter()
        .flatten()
        .map(|home| home.join("bin").join(name))
        .find(|path| path.is_file())
        .unwrap_or_else(|| name.into())
    }
}

/// Reads the JVM options Ghidra's own launcher would pass on this system.
fn vm_arguments(properties: &str, os: &str) -> Vec<String> {
    let for_this_os = format!("VMARGS_{}", os.to_uppercase());
    properties
        .lines()
        .filter_map(|line| line.trim().split_once('='))
        .filter(|(key, _)| *key == "VMARGS" || *key == for_this_os)
        .map(|(_, value)| value.trim())
        // "-Dname=" is a placeholder for the user to fill in, except for the XML switches, where
        // the empty value is what turns external access off.
        .filter(|value| {
            !value.is_empty() && (!value.ends_with('=') || value.contains("accessExternal"))
        })
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_common_and_matching_os_arguments() {
        let properties = "# comment\nJAVA_HOME_OVERRIDE=\nVMARGS=-Xshare:off\n\
            VMARGS_LINUX=-Dlinux=1\nVMARGS_WINDOWS=-Dwin=1\nVMARGS=\n";
        assert_eq!(
            vm_arguments(properties, "windows"),
            ["-Xshare:off", "-Dwin=1"]
        );
        assert_eq!(
            vm_arguments(properties, "linux"),
            ["-Xshare:off", "-Dlinux=1"]
        );
    }

    #[test]
    fn keeps_the_empty_switches_that_block_external_xml() {
        let properties = "VMARGS=-Dfont.size.override=\nVMARGS=-Djavax.xml.accessExternalDTD=\n";
        assert_eq!(
            vm_arguments(properties, "windows"),
            ["-Djavax.xml.accessExternalDTD="]
        );
    }

    #[test]
    fn says_what_is_missing() {
        let error = Install::at("no/such/folder").unwrap_err().to_string();
        assert!(error.contains("Utility.jar is missing"), "{error}");
    }
}
