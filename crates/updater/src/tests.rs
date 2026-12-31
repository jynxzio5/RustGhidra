use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use flate2::{Compression, write::DeflateEncoder};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    changes::Listed,
    folder::{Folder, Progress, Waiting},
    release::{Release, Version, hex, read},
};

const PROGRAM: &str = if cfg!(windows) {
    "rustghidra.exe"
} else {
    "rustghidra"
};

fn version(text: &str) -> Version {
    text.parse().unwrap()
}

/// An empty folder for one test.
fn room(name: &str) -> PathBuf {
    let room =
        std::env::temp_dir().join(format!("rustghidra updater {} {name}", std::process::id()));
    fs::remove_dir_all(&room).ok();
    fs::create_dir_all(&room).unwrap();
    room
}

/// Writes something that looks like an unpacked package.
fn write_app(folder: &Path, version: &str) {
    fs::create_dir_all(folder.join("engine/jre")).unwrap();
    for file in [PROGRAM, "engine/jre/java", "README.md"] {
        fs::write(folder.join(file), version).unwrap();
    }
}

/// What the version is that each file belongs to.
fn versions(folder: &Path) -> Vec<String> {
    [PROGRAM, "engine/jre/java", "README.md"]
        .map(|file| fs::read_to_string(folder.join(file)).unwrap())
        .into()
}

/// Packs a version the way `scripts/package.py` does.
fn package(room: &Path, version: &str) -> Vec<u8> {
    let made = room.join("made");
    write_app(&made.join("RustGhidra"), version);
    let (tar, options) = if cfg!(windows) {
        let windows = std::env::var("SystemRoot").unwrap();
        (
            format!(r"{windows}\System32\tar.exe"),
            ["-a", "-cf", "package.zip"],
        )
    } else {
        ("tar".into(), ["-z", "-cf", "package.zip"])
    };
    let packed = Command::new(tar)
        .args(options)
        .arg("RustGhidra")
        .current_dir(&made)
        .status();
    assert!(packed.unwrap().success());
    fs::read(made.join("package.zip")).unwrap()
}

/// Serves a file, whole or in parts as GitHub does, and counts what goes out.
fn serve_and_count(content: Vec<u8>) -> (String, Arc<AtomicU64>) {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let sent = Arc::new(AtomicU64::new(0));
    let count = sent.clone();
    thread::spawn(move || {
        for client in server.incoming() {
            let mut client = client.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                client.read_exact(&mut byte).unwrap();
                request.push(byte[0].to_ascii_lowercase());
            }
            let request = String::from_utf8(request).unwrap();
            let (status, part) = match request.split_once("range: bytes=") {
                None => ("200 OK", &content[..]),
                Some((_, range)) => {
                    let (start, end) = range.lines().next().unwrap().split_once('-').unwrap();
                    let (start, end): (usize, usize) =
                        (start.parse().unwrap(), end.parse().unwrap());
                    ("206 Partial Content", &content[start..=end])
                }
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                part.len()
            );
            client.write_all(head.as_bytes()).unwrap();
            count.fetch_add(part.len() as u64, Ordering::Relaxed);
            // It may have been stopped.
            client.write_all(part).ok();
        }
    });
    (format!("http://{address}/package"), sent)
}

fn serve(content: Vec<u8>) -> String {
    serve_and_count(content).0
}

/// Makes a package and its list of files. Between the contents is something else, as in reality.
fn listed_package(files: &[(&str, Vec<u8>)]) -> (Vec<u8>, String) {
    let mut package = Vec::new();
    let mut list = Vec::new();
    for (path, content) in files {
        package.extend(b"the name of a file");
        let offset = package.len();
        let mut squeezed = DeflateEncoder::new(package, Compression::fast());
        squeezed.write_all(content).unwrap();
        package = squeezed.finish().unwrap();
        list.push(json!({
            "path": path, "sha256": hex(&Sha256::digest(content)), "size": content.len(),
            "modified": 1_700_000_000, "program": *path == PROGRAM,
            "offset": offset, "length": package.len() - offset,
        }));
    }
    (package, json!(list).to_string())
}

/// Bytes that cannot be compressed, always the same ones for a seed.
fn noise(seed: u8, size: usize) -> Vec<u8> {
    let blocks = (0..size.div_ceil(32))
        .flat_map(|n| Sha256::digest([&[seed], &n.to_le_bytes()[..]].concat()));
    blocks.take(size).collect()
}

fn release(version: &str, content: &[u8], url: String) -> Release {
    release_with_list(version, content, url, None)
}

fn release_with_list(version: &str, content: &[u8], url: String, list: Option<&str>) -> Release {
    let asset = |name: &str, content: &[u8], url: &str| {
        json!({
            "name": format!("RustGhidra-{version}-{name}"), "browser_download_url": url,
            "size": content.len(), "digest": format!("sha256:{}", hex(&Sha256::digest(content))),
        })
    };
    let mut assets = vec![
        asset("linux-x64.tar.gz", content, &url),
        asset("windows-x64.zip", content, &url),
    ];
    if let Some(list) = list {
        let url = serve(list.into());
        assets.insert(0, asset("linux-x64.files.json", list.as_bytes(), &url));
        assets.insert(1, asset("windows-x64.files.json", list.as_bytes(), &url));
    }
    let answer = json!({
        "tag_name": format!("v{version}"),
        "body": "Something new\r\n\r\n- And more,\r\n  in two lines\r\n- Last\r\n\r\n---\r\nUnpack it",
        "assets": assets,
    });
    read(&answer.to_string()).unwrap()
}

static GO_ON: AtomicBool = AtomicBool::new(false);

#[test]
fn versions_are_numbers() {
    assert!(version("v0.1.10") > version("0.1.9"));
    assert!(version("0.2.0") > version("0.1.99"));
    assert_eq!(version("0.1.12").to_string(), "0.1.12");
    for no_version in ["", "0.1", "0.1.x", "old", "0.1.2.3"] {
        assert!(no_version.parse::<Version>().is_err(), "{no_version}");
    }
}

#[test]
fn a_new_version_takes_the_place_of_the_old_one() {
    let room = room("whole way é");
    let folder = Folder {
        path: room.join("app"),
    };
    write_app(&folder.path, "0.1.12");
    fs::write(folder.path.join("notes of mine.txt"), "keep").unwrap();
    assert_eq!(folder.waiting(), None);
    assert_eq!(folder.install().unwrap(), None);

    let content = package(&room, "0.1.13");
    let release = release("0.1.13", &content, serve(content.clone()));
    assert_eq!(
        release.notes,
        "Something new\n\n- And more, in two lines\n- Last"
    );
    let mut steps = Vec::new();
    folder
        .prepare(&release, &GO_ON, |step| steps.push(step))
        .unwrap();
    let size = content.len() as u64;
    assert_eq!(
        steps[steps.len() - 2..],
        [
            Progress::Downloaded {
                done: size,
                total: size
            },
            Progress::Unpacking
        ]
    );
    // Nothing changes while the app is in use, and it is still ready after a start.
    assert_eq!(versions(&folder.path), ["0.1.12"; 3]);
    folder.clean(version("0.1.12"));
    let ready = Waiting {
        version: version("0.1.13"),
        problem: None,
    };
    assert_eq!(folder.waiting(), Some(ready));

    assert_eq!(folder.install().unwrap(), Some(version("0.1.13")));
    assert_eq!(versions(&folder.path), ["0.1.13"; 3]);
    assert_eq!(folder.waiting(), None);
    folder.clean(version("0.1.13"));
    assert!(!folder.path.join("update").exists());
    assert_eq!(
        fs::read_to_string(folder.path.join("notes of mine.txt")).unwrap(),
        "keep"
    );
    fs::remove_dir_all(room).unwrap();
}

#[test]
fn only_one_window_works_on_an_update() {
    let room = room("lock");
    let folder = Folder {
        path: room.join("app"),
    };
    fs::create_dir_all(folder.path.join("update")).unwrap();
    let lock = folder.lock().unwrap();
    let error = folder.lock().unwrap_err();
    assert!(error.to_string().contains("Another window"), "{error}");
    // The other one lets go of it a little later.
    let other = thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        drop(lock);
    });
    drop(folder.lock().unwrap());
    other.join().unwrap();
    fs::remove_dir_all(room).unwrap();
}

#[test]
fn a_bad_download_is_thrown_away() {
    let room = room("bad");
    let folder = Folder {
        path: room.join("app"),
    };
    write_app(&folder.path, "0.1.12");
    let content = package(&room, "0.1.13");
    let mut damaged = content.clone();
    damaged[content.len() / 2] ^= 1;
    let prepare = |served: Vec<u8>, stop: bool| {
        let release = release("0.1.13", &content, serve(served));
        let stop = AtomicBool::new(stop);
        let result = folder.prepare(&release, &stop, |_| {});
        stop.store(false, Ordering::Relaxed);
        format!("{:#}", result.unwrap_err())
    };
    assert!(prepare(damaged, false).contains("damaged"));
    assert!(prepare(content[..100].to_vec(), false).contains("damaged"));
    assert!(prepare([&content[..], b"more"].concat(), false).contains("larger"));
    assert!(prepare(content.clone(), true).contains("stopped"));

    let no_package = b"no package at all".to_vec();
    let release = release("0.1.13", &no_package, serve(no_package.clone()));
    let error = folder.prepare(&release, &GO_ON, |_| {}).unwrap_err();
    assert!(error.to_string().contains("cannot be unpacked"), "{error}");
    assert_eq!(folder.waiting(), None);
    folder.clean(version("0.1.12"));
    assert!(!folder.path.join("update").exists());
    assert_eq!(versions(&folder.path), ["0.1.12"; 3]);
    fs::remove_dir_all(room).unwrap();
}

#[test]
fn only_what_has_changed_is_downloaded() {
    let room = room("changes é");
    let folder = Folder {
        path: room.join("app"),
    };
    // Like the real one: the engine is most of it, and stays the same.
    let engine = [noise(1, 900_000), noise(2, 700_000)];
    let old = [
        (PROGRAM, noise(3, 50_000)),
        ("README.md", b"old".to_vec()),
        ("engine/big one", engine[0].clone()),
        ("engine/jre/java", engine[1].clone()),
        ("engine/damaged", noise(9, 1000)),
        ("engine/gone", b"not in the new one".to_vec()),
    ];
    let new = [
        (PROGRAM, noise(4, 60_000)),
        ("engine/a/new/one", noise(5, 3000)),
        ("engine/big one", engine[0].clone()),
        ("engine/damaged", noise(6, 1000)),
        ("engine/empty", Vec::new()),
        ("engine/jre/java", engine[1].clone()),
        ("README.md", b"new".to_vec()),
    ];
    for (path, content) in &old {
        let path = folder.path.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    let (content, list) = listed_package(&new);
    let (url, sent) = serve_and_count(content.clone());
    let release = release_with_list("0.1.13", &content, url, Some(&list));
    let mut steps = Vec::new();
    folder
        .prepare(&release, &GO_ON, |step| steps.push(step))
        .unwrap();

    let sent = sent.load(Ordering::Relaxed);
    assert!((64_000..70_000).contains(&sent), "{sent}");
    assert_eq!(steps[0], Progress::Comparing);
    let all = Progress::Downloaded {
        done: sent,
        total: sent,
    };
    assert_eq!(steps.last(), Some(&all));

    folder.install().unwrap();
    for (path, content) in &new {
        let path = folder.path.join(path);
        assert!(fs::read(&path).unwrap() == *content, "{}", path.display());
        let about = path.metadata().unwrap();
        let age = about
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH);
        assert_eq!(age.unwrap().as_secs(), 1_700_000_000);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let is_program = about.permissions().mode() & 0o111 != 0;
            assert_eq!(is_program, path.ends_with(PROGRAM));
        }
    }
    assert!(!folder.path.join("engine/gone").exists());
    fs::remove_dir_all(room).unwrap();
}

#[test]
fn the_whole_package_helps_if_the_list_does_not() {
    let room = room("no use");
    let content = package(&room, "0.1.13");
    let entry = |path: &str, sha256: &str, offset: usize| {
        json!([{
            "path": path, "sha256": sha256, "size": 6, "modified": 0, "program": false,
            "offset": offset, "length": 8,
        }])
        .to_string()
    };
    for list in [
        "[]".into(),
        "not a list".into(),
        entry("README.md", "something else", 0),
        entry("README.md", "past the end", content.len() - 8),
        entry("../outside", "", 0),
        entry("/outside", "", 0),
    ] {
        let folder = Folder {
            path: room.join("app"),
        };
        write_app(&folder.path, "0.1.12");
        let url = serve(content.clone());
        let release = release_with_list("0.1.13", &content, url, Some(&list));
        folder.prepare(&release, &GO_ON, |_| {}).unwrap();
        folder.install().unwrap();
        assert_eq!(versions(&folder.path), ["0.1.13"; 3], "{list}");
        assert!(!folder.path.join("update/outside").exists());
        fs::remove_dir_all(folder.path).unwrap();
    }

    // Someone who stops it does not want the whole package instead.
    let folder = Folder {
        path: room.join("app"),
    };
    write_app(&folder.path, "0.1.12");
    let (url, sent) = serve_and_count(content.clone());
    let release = release_with_list("0.1.13", &content, url, Some("[]"));
    let stop = AtomicBool::new(true);
    let error = folder.prepare(&release, &stop, |_| {}).unwrap_err();
    assert!(error.to_string().contains("stopped"), "{error}");
    assert_eq!(sent.load(Ordering::Relaxed), 0);
    fs::remove_dir_all(room).unwrap();
}

/// Updates to what `scripts/package.py` has made, from something that is almost the same.
#[test]
#[ignore = "needs the path of a package, without what its name ends with"]
fn the_real_package_is_an_update() {
    let package = std::env::var("RUSTGHIDRA_PACKAGE").expect("RUSTGHIDRA_PACKAGE is not set");
    let end = if cfg!(windows) { "zip" } else { "tar.gz" };
    let content = fs::read(format!("{package}.{end}")).unwrap();
    let list = fs::read_to_string(format!("{package}.files.json")).unwrap();
    let files: Vec<Listed> = serde_json::from_str(&list).unwrap();
    let unpacked = Path::new(&package).with_file_name("RustGhidra");

    let room = room("real");
    let folder = Folder {
        path: room.join("app"),
    };
    let changed = |file: &Listed| !file.path.contains('/') || file.path.contains("decompile");
    for file in &files {
        let path = folder.path.join(&file.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        if changed(file) {
            fs::write(path, "old").unwrap();
        } else {
            fs::copy(unpacked.join(&file.path), path).unwrap();
        }
    }
    let (url, sent) = serve_and_count(content.clone());
    let release = release_with_list("0.1.13", &content, url, Some(&list));
    let start = std::time::Instant::now();
    folder.prepare(&release, &GO_ON, |_| {}).unwrap();
    let sent = sent.load(Ordering::Relaxed);
    println!("{sent} of {} bytes, {:?}", content.len(), start.elapsed());
    assert!(sent > 0 && sent < content.len() as u64 / 5, "{sent}");

    folder.install().unwrap();
    for file in &files {
        let content = fs::read(folder.path.join(&file.path)).unwrap();
        assert_eq!(content.len() as u64, file.size, "{}", file.path);
        assert_eq!(hex(&Sha256::digest(&content)), file.sha256, "{}", file.path);
    }
    // It runs, so its files may be run where that is a question.
    let java =
        folder
            .path
            .join("engine/jre/bin")
            .join(if cfg!(windows) { "java.exe" } else { "java" });
    assert!(
        Command::new(java)
            .arg("-version")
            .status()
            .unwrap()
            .success()
    );
    fs::remove_dir_all(room).unwrap();
}

/// On Windows, nobody can move a file that is open without permission to do so.
#[cfg(windows)]
#[test]
fn everything_stays_if_something_is_in_use() {
    use std::os::windows::fs::OpenOptionsExt;

    let room = room("in use");
    let folder = Folder {
        path: room.join("app"),
    };
    write_app(&folder.path, "0.1.12");
    write_app(&folder.path.join("update/0.1.13"), "0.1.13");
    // After the engine and before the app, so that something has to be taken back.
    let open = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(folder.path.join("README.md"))
        .unwrap();
    let error = format!("{:#}", folder.install().unwrap_err());
    assert!(error.contains("README.md is in use"), "{error}");
    assert_eq!(versions(&folder.path), ["0.1.12"; 3]);
    let waiting = folder.waiting().unwrap();
    assert_eq!(waiting.problem.as_deref(), Some(&*error));

    drop(open);
    folder.install().unwrap();
    assert_eq!(versions(&folder.path), ["0.1.13"; 3]);
    assert_eq!(folder.waiting(), None);
    fs::remove_dir_all(room).unwrap();
}

#[test]
fn an_update_that_broke_off_is_finished() {
    let room = room("broken off");
    let folder = Folder {
        path: room.join("app"),
    };
    write_app(&folder.path, "0.1.12");
    let new = folder.path.join("update/0.1.13");
    write_app(&new, "0.1.13");
    // The engine is in place already, and the computer went off between two steps.
    fs::rename(
        folder.path.join("engine"),
        folder.path.join("update/old engine"),
    )
    .unwrap();
    fs::rename(new.join("engine"), folder.path.join("engine")).unwrap();
    fs::remove_file(folder.path.join("README.md")).unwrap();
    folder.clean(version("0.1.12"));
    folder.install().unwrap();
    assert_eq!(versions(&folder.path), ["0.1.13"; 3]);
    // One that is older than what runs is not for anyone.
    write_app(&folder.path.join("update/0.1.11"), "0.1.11");
    folder.clean(version("0.1.13"));
    assert_eq!(folder.waiting(), None);
    fs::remove_dir_all(room).unwrap();
}

#[test]
#[ignore = "asks GitHub"]
fn github_has_a_version() {
    let release = crate::latest().unwrap();
    assert!(release.version > version("0.1.0") && release.size() > 100_000_000);
    // It also gives us a part of a package, which is what updates are made of.
    let part = crate::release::agent(None)
        .get(&release.package.url)
        .header("Range", "bytes=1-3")
        .call();
    let mut part = part.unwrap();
    assert_eq!(part.status(), 206);
    let part = part.body_mut().read_to_vec().unwrap();
    let start: &[u8] = if cfg!(windows) {
        b"K\x03\x04"
    } else {
        b"\x8b\x08\x00"
    };
    assert_eq!(part, start);
}
