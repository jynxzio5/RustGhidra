//! What GitHub says about the latest version.

use std::{fmt, str::FromStr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use ureq::{
    Agent,
    tls::{RootCerts, TlsConfig},
};

const LATEST: &str = "https://api.github.com/repos/jynxzio5/RustGhidra/releases/latest";

/// What the name of the package for this system ends with.
const PACKAGE: &str = if cfg!(windows) {
    "-windows-x64.zip"
} else {
    "-linux-x64.tar.gz"
};

/// What the name of the list of files in that package ends with.
const LIST: &str = if cfg!(windows) {
    "-windows-x64.files.json"
} else {
    "-linux-x64.files.json"
};

/// A version such as 0.1.12.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u64; 3]);

impl FromStr for Version {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let parts: Vec<u64> = text
            .strip_prefix('v')
            .unwrap_or(text)
            .split('.')
            .map(str::parse)
            .collect::<Result<_, _>>()
            .with_context(|| format!("{text} is not a version"))?;
        match parts.try_into() {
            Ok(parts) => Ok(Self(parts)),
            Err(_) => bail!("{text} is not a version"),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let [major, minor, patch] = self.0;
        write!(f, "{major}.{minor}.{patch}")
    }
}

#[derive(Clone, Debug)]
pub struct Release {
    pub version: Version,
    /// What is new, as plain text.
    pub notes: String,
    pub(crate) package: Package,
    pub(crate) list: Option<Package>,
}

impl Release {
    /// How large the whole package is.
    pub fn size(&self) -> u64 {
        self.package.size
    }
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Package {
    name: String,
    #[serde(rename = "browser_download_url")]
    pub url: String,
    pub size: u64,
    /// `sha256:` and the hash of the file.
    pub digest: String,
}

/// Asks GitHub for the latest version. This takes as long as the network does.
pub fn latest() -> Result<Release> {
    let answer = agent(Some(Duration::from_secs(30)))
        .get(LATEST)
        .header("Accept", "application/vnd.github+json")
        .call()
        .and_then(|mut answer| answer.body_mut().read_to_string())
        .context("GitHub cannot be reached")?;
    read(&answer)
}

pub(crate) fn read(answer: &str) -> Result<Release> {
    #[derive(Deserialize)]
    struct Answer {
        tag_name: String,
        body: Option<String>,
        assets: Vec<Package>,
    }
    let answer: Answer = serde_json::from_str(answer).context("GitHub's answer makes no sense")?;
    let version = answer.tag_name.parse()?;
    if !cfg!(target_arch = "x86_64") {
        bail!("There are no packages for this processor");
    }
    let find = |end| answer.assets.iter().find(|asset| asset.name.ends_with(end));
    let package = find(PACKAGE)
        .with_context(|| format!("Version {version} has no package for this system"))?;
    // Below the line is how to unpack it, for people who read this on GitHub.
    let notes = answer.body.unwrap_or_default().replace('\r', "");
    let notes = notes.split("\n---\n").next().unwrap_or_default();
    Ok(Release {
        version,
        notes: unwrapped(notes.trim()),
        package: package.clone(),
        list: find(LIST).cloned(),
    })
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Something that downloads. `whole` is how long an answer may take from start to end.
pub(crate) fn agent(whole: Option<Duration>) -> Agent {
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .build();
    Agent::config_builder()
        .tls_config(tls)
        // The tests have a server of their own, without a certificate.
        .https_only(!cfg!(test))
        .user_agent("RustGhidra")
        .timeout_global(whole)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_per_read(Some(Duration::from_secs(30)))
        .build()
        .into()
}

/// Puts lines that were wrapped together again, because the window shows every line break.
fn unwrapped(notes: &str) -> String {
    let mut text = String::new();
    let mut wrapped = false;
    for line in notes.lines() {
        let words = line.trim();
        let starts = words.is_empty() || words.starts_with(['#', '`']) || {
            let mark = words.split(' ').next().unwrap_or_default();
            ["-", "*"].contains(&mark) || mark.strip_suffix('.').is_some_and(is_number)
        };
        if wrapped && !starts {
            text.push(' ');
            text.push_str(words);
        } else {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(line.trim_end());
        }
        wrapped = !words.is_empty() && !words.starts_with(['#', '`']);
    }
    text
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}
