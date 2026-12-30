//! Uses the server the way an agent does. Set `RUSTGHIDRA_SAMPLE` to a small executable, prepare the
//! engine, then run `cargo test -p rustghidra-mcp -- --ignored`.

use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

use serde_json::{Value, json};

struct Agent {
    server: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    id: u64,
}

impl Agent {
    fn start(projects: &Path) -> Self {
        Self::start_with(projects, &[])
    }

    fn start_with(projects: &Path, arguments: &[&str]) -> Self {
        let mut server = Command::new(env!("CARGO_BIN_EXE_rustghidra-mcp"))
            .args(arguments)
            .env("RUSTGHIDRA_PROJECTS", projects)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut agent = Self {
            stdin: server.stdin.take(),
            stdout: BufReader::new(server.stdout.take().unwrap()),
            server,
            id: 0,
        };
        let hello = agent.request(
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1" },
            }),
        );
        assert_eq!(hello["serverInfo"]["name"], "rustghidra");
        assert!(
            hello["instructions"]
                .as_str()
                .unwrap()
                .contains("open_program")
        );
        agent.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        agent
    }

    fn send(&mut self, message: Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{message}").unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let id = self.id;
        self.send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let mut line = String::new();
            assert_ne!(self.stdout.read_line(&mut line).unwrap(), 0, "server ended");
            // Anything on stdout that is not a message would break a real agent.
            let mut message: Value = serde_json::from_str(&line).unwrap();
            if message["id"] == id {
                assert!(message.get("error").is_none(), "{method}: {message}");
                return message["result"].take();
            }
        }
    }

    fn call(&mut self, tool: &str, arguments: Value) -> Result<String, String> {
        let result = self.request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        );
        let text = result["content"][0]["text"].as_str().unwrap().to_owned();
        if env::var_os("RUSTGHIDRA_SHOW").is_some() {
            let shown: String = text.chars().take(1500).collect();
            println!("\n>>> {tool} {arguments}\n{shown}");
        }
        match result["isError"].as_bool() {
            Some(true) => Err(text),
            _ => Ok(text),
        }
    }

    fn open(&mut self, sample: &str) {
        let mut text = self
            .call("open_program", json!({ "file": sample }))
            .unwrap();
        while text.contains("still running") || text.contains("Still running") {
            text = self.call("wait_for_analysis", json!({})).unwrap();
        }
    }

    fn close(mut self) {
        self.stdin.take();
        assert!(self.server.wait().unwrap().success());
    }

    fn kill_with_engine(mut self) {
        let id = self.server.id().to_string();
        let killed = if cfg!(windows) {
            Command::new("taskkill")
                .args(["/F", "/T", "/PID", &id])
                .output()
        } else {
            Command::new("pkill").args(["-KILL", "-P", &id]).output()
        };
        assert!(killed.unwrap().status.success());
        let _ = self.server.kill();
        self.server.wait().unwrap();
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.server.kill();
    }
}

struct TempFolder(PathBuf);

impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Address and name of every function in a list_functions answer.
fn rows(list: &str) -> Vec<(String, String)> {
    list.lines()
        .filter(|line| line.starts_with("  "))
        .map(|line| {
            let mut words = line.split_whitespace().map(str::to_owned);
            (words.next().unwrap(), words.next().unwrap())
        })
        .collect()
}

#[test]
#[ignore = "needs a prepared engine"]
fn an_agent_can_study_and_improve_a_program() {
    let sample = env::var("RUSTGHIDRA_SAMPLE").expect("RUSTGHIDRA_SAMPLE");
    let folder = TempFolder(env::temp_dir().join(format!("rustghidra-mcp-{}", std::process::id())));
    let projects = folder.0.join("projects");
    let mut agent = Agent::start(&projects);

    let tools = agent.request("tools/list", json!({}));
    let tools = tools["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 19);
    // Scripts can do anything, so they are only there for those who ask for them.
    assert!(!tools.iter().any(|tool| tool["name"] == "run_script"));
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
        assert!(tool["annotations"]["readOnlyHint"].is_boolean(), "{tool}");
    }

    let early = agent.call("overview", json!({})).unwrap_err();
    assert!(early.contains("open_program"), "{early}");
    let missing = agent.call("open_program", json!({ "file": "no/such/file" }));
    assert!(missing.unwrap_err().contains("no file"));
    agent.open(&sample);

    let overview = agent.call("overview", json!({})).unwrap();
    assert!(
        overview.contains(", analyzed") && overview.contains("Imports:"),
        "{overview}"
    );

    let largest = json!({ "sort": "size", "limit": 40 });
    let largest = rows(&agent.call("list_functions", largest).unwrap());
    let (address, name) = &largest[0];

    let both = json!({ "functions": [name, largest[1].0, "no_such_function"] });
    let code = agent.call("decompile", both).unwrap();
    assert!(code.contains(&format!("// {name} at {address}")), "{code}");
    assert!(code.contains("no_such_function\n// problem:"), "{code}");

    let assembly = agent.call("disassemble", json!({ "at": name })).unwrap();
    assert!(assembly.contains(address.as_str()), "{assembly}");
    let some = agent
        .call("disassemble", json!({ "at": address, "count": 3 }))
        .unwrap();
    assert!(some.contains("continues at"), "{some}");

    let everywhere = json!({
        "pattern": "[a-z]{4}",
        "in": ["names", "strings", "comments", "instructions", "code"],
        "limit": 3,
    });
    let found = agent.call("search", everywhere).unwrap();
    assert!(
        !found.contains("no time") && !found.contains("Not searched"),
        "{found}"
    );
    for place in ["names", "strings", "instructions", "code"] {
        assert!(found.contains(&format!("{place}: ")), "{found}");
        assert!(!found.contains(&format!("{place}: nothing")), "{found}");
    }
    let broken = agent.call("search", json!({ "pattern": "(" })).unwrap_err();
    assert!(broken.contains("regular expression"), "{broken}");

    let start = agent
        .call("read_memory", json!({ "at": address, "length": 8 }))
        .unwrap();
    let bytes: Vec<_> = start.split_whitespace().skip(1).take(8).collect();
    let pattern = format!("{} ?? {}", bytes[0], bytes[2..].join(" "));
    let found = agent
        .call("find_bytes", json!({ "bytes": pattern }))
        .unwrap();
    assert!(found.contains(address.as_str()), "{found}");
    assert!(agent.call("find_bytes", json!({ "bytes": "4g" })).is_err());
    assert!(
        agent
            .call("find_bytes", json!({ "bytes": "?? ??" }))
            .is_err()
    );
    let file = folder.0.join("saved.bin");
    let save = json!({ "at": address, "length": 8, "file": file });
    let saved = agent.call("save_bytes", save.clone()).unwrap();
    assert!(saved.contains("Wrote 8 bytes"), "{saved}");
    let written = fs::read(&file).unwrap();
    let written: Vec<_> = written.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(written, bytes);
    assert!(agent.call("save_bytes", save).is_err());

    let around = json!({ "targets": [name, "no_such_name"], "direction": "both" });
    let around = agent.call("references", around).unwrap();
    assert!(around.contains("references to ") && around.contains("references from "));
    let graph = json!({ "function": name, "depth": 2 });
    assert!(agent.call("call_graph", graph).unwrap().contains(" -> "));

    let source = "enum Mode { MODE_READ = 1, MODE_WRITE = 2 };\n\
                  struct Header { int magic; enum Mode mode; char name[16]; };";
    let defined = agent
        .call("define_types", json!({ "source": source }))
        .unwrap();
    assert!(defined.contains("Header (24 bytes)"), "{defined}");
    let types = json!({ "filter": "^Header$", "definitions": true });
    let shown = agent.call("list_types", types).unwrap();
    assert!(shown.contains("/* 0x8 */ char name[16];"), "{shown}");
    let bad = agent.call("define_types", json!({ "source": "struct { oops" }));
    assert!(bad.is_err());

    // A function the decompiler gives a parameter, so that renaming one is tested too.
    let all: Vec<_> = largest.iter().map(|(address, _)| address.clone()).collect();
    let target = all
        .iter()
        .find(|address| {
            let code = agent
                .call("decompile", json!({ "functions": [address] }))
                .unwrap();
            code.contains("param_1") && !code.contains("problem:")
        })
        .expect("a function with a parameter");
    let edit = json!({
        "renames": [{ "target": target, "name": "study_me" }],
        "variables": [
            { "function": target, "variable": "param_1", "name": "header", "type": "Header *" },
            { "function": target, "variable": "no_such_variable", "name": "x" },
        ],
        "comments": [{ "address": target, "text": "Read by an agent" }],
    });
    let report = agent.call("edit", edit).unwrap();
    assert!(
        report.starts_with("Applied and saved: 3. Failed: 1."),
        "{report}"
    );
    let code = agent
        .call("decompile", json!({ "functions": ["study_me"] }))
        .unwrap();
    assert!(code.contains("Header *header"), "{code}");
    assert!(code.contains("Read by an agent"), "{code}");

    let signature = "int study_me(Header *input, int count)";
    let edit = json!({ "signatures": [{ "function": "study_me", "signature": signature }] });
    agent.call("edit", edit).unwrap();
    let list = json!({ "filter": "^study_me$" });
    let shown = agent.call("list_functions", list.clone()).unwrap();
    assert!(shown.contains("Header * input, int count"), "{shown}");
    agent.call("undo", json!({})).unwrap();
    let shown = agent.call("list_functions", list).unwrap();
    assert!(
        shown.contains("Header * header") && !shown.contains("count"),
        "{shown}"
    );
    assert!(agent.call("edit", json!({})).is_err());

    // Taken apart and made again in one call.
    let here = json!([{ "address": "study_me" }]);
    let edit = json!({ "undefine": here, "make_code": here, "create_functions": here });
    let report = agent.call("edit", edit).unwrap();
    assert!(report.starts_with("Applied and saved: 3."), "{report}");
    let again = agent.call("edit", json!({ "make_code": here }));
    assert!(again.unwrap_err().contains("is code already"));
    agent.call("undo", json!({})).unwrap();

    // Not every number in the code is a constant, so this takes the first that can have a name.
    let named = all.iter().find_map(|address| {
        let code = agent.call("decompile", json!({ "functions": [address] }));
        let code = code.unwrap();
        let mut words = code.split(|c: char| !c.is_ascii_alphanumeric());
        let value = words.find(|word| word.starts_with("0x") && word.len() < 7)?;
        let number = json!({ "function": address, "value": value, "name": "AGENT_LIMIT" });
        let report = agent.call("edit", json!({ "numbers": [number] })).ok()?;
        report
            .starts_with("Applied and saved: 1.")
            .then(|| address.clone())
    });
    let named = json!({ "functions": [named.expect("a number that can have a name")] });
    let code = agent.call("decompile", named.clone()).unwrap();
    assert!(code.contains("AGENT_LIMIT"), "{code}");
    agent.call("undo", json!({})).unwrap();
    let code = agent.call("decompile", named).unwrap();
    assert!(!code.contains("AGENT_LIMIT"), "{code}");

    let nowhere = json!({
        "function": target, "variable": "header", "name": "part", "split_at": "0",
    });
    let refused = agent.call("edit", json!({ "variables": [nowhere] }));
    let refused = refused.unwrap_or_else(|problem| problem);
    assert!(!refused.contains("Applied and saved: 1"), "{refused}");

    let patched = folder.0.join("patched");
    let edit = json!({ "patches": [
        { "address": "study_me", "assembly": "xor eax, eax; ret" },
        { "address": "study_me", "assembly": "fly away" },
    ] });
    let report = agent.call("edit", edit).unwrap();
    assert!(
        report.starts_with("Applied and saved: 1. Failed: 1."),
        "{report}"
    );
    let save = json!({ "file": patched });
    let saved = agent.call("save_patched_file", save.clone()).unwrap();
    assert!(saved.contains(" -> ") && !saved.contains("NOT"), "{saved}");
    let (copy, original) = (fs::read(&patched).unwrap(), fs::read(&sample).unwrap());
    assert!(copy.len() == original.len() && copy != original);
    assert!(agent.call("save_patched_file", save).is_err());
    agent.call("undo", json!({})).unwrap();

    let export = folder.0.join("export");
    let export_to = json!({ "directory": export });
    let exported = agent.call("export_program", export_to.clone()).unwrap();
    assert!(!exported.contains("took too long"), "{exported}");
    let index = fs::read_to_string(export.join("functions.tsv")).unwrap();
    let row = index
        .lines()
        .find(|line| line.contains("study_me"))
        .unwrap();
    let file = export
        .join("functions")
        .join(row.rsplit('\t').next().unwrap());
    assert!(fs::read_to_string(file).unwrap().contains("Header *header"));
    let again = agent.call("export_program", export_to).unwrap_err();
    assert!(again.contains("not empty"), "{again}");

    // A second agent is told why it has to wait, and later finds the work of the first.
    let mut second = Agent::start(&projects);
    let busy = second
        .call("open_program", json!({ "file": sample }))
        .unwrap_err();
    assert!(busy.contains("in use"), "{busy}");
    agent.close();
    second.open(&sample);
    let study = json!({ "functions": ["study_me"] });
    let code = second.call("decompile", study.clone()).unwrap();
    assert!(code.contains("Header *header") && code.contains("Read by an agent"));

    // Being killed right after an edit loses nothing.
    let edit = json!({ "comments": [{ "address": "study_me", "text": "Last words" }] });
    second.call("edit", edit).unwrap();
    second.kill_with_engine();
    // Opening once more shows that the recovered edit was then saved for good.
    for _ in 0..2 {
        let mut next = Agent::start(&projects);
        next.open(&sample);
        let code = next.call("decompile", study.clone()).unwrap();
        assert!(
            code.contains("Header *header") && code.contains("Last words"),
            "{code}"
        );
        next.close();
    }
}

#[test]
#[ignore = "needs a prepared engine"]
fn an_agent_can_run_scripts_if_allowed() {
    let sample = env::var("RUSTGHIDRA_SAMPLE").expect("RUSTGHIDRA_SAMPLE");
    let folder =
        TempFolder(env::temp_dir().join(format!("rustghidra-scripts-{}", std::process::id())));
    let mut agent = Agent::start_with(&folder.0, &["--scripts"]);
    let open = json!({ "file": sample, "analyze": false });
    agent.call("open_program", open.clone()).unwrap();

    let script = |body: &str| {
        format!(
            "import ghidra.app.script.GhidraScript;\n\
             public class Probe extends GhidraScript {{\n\
             public void run() throws Exception {{\n{body}\n}}\n}}\n"
        )
    };
    let label = "createLabel(currentProgram.getMinAddress(), \"by_script\", true);";
    let body = format!("{label} println(\"hello \" + getScriptArgs()[0]);");
    let run = json!({ "source": script(&body), "arguments": ["there"] });
    let done = agent.call("run_script", run).unwrap();
    assert!(done.contains("Probe has finished") && done.contains("hello there"));
    let search = json!({ "pattern": "by_script", "in": ["names"] });
    let found = agent.call("search", search.clone()).unwrap();
    assert!(!found.contains("names: nothing"), "{found}");

    let broken = json!({ "source": script("oops") });
    let broken = agent.call("run_script", broken).unwrap_err();
    assert!(
        broken.contains("does not compile") && broken.contains("Probe.java:4"),
        "{broken}"
    );
    assert!(agent.call("run_script", json!({})).is_err());

    // A script that cannot be stopped costs the engine, but none of the work.
    let endless = "for (long i = 0; ; i++) if (i < 0) println(\"never\");";
    let endless = json!({ "source": script(endless), "seconds": 1 });
    let stuck = agent.call("run_script", endless).unwrap_err();
    assert!(stuck.contains("open_program"), "{stuck}");
    agent.call("open_program", open).unwrap();
    let found = agent.call("search", search).unwrap();
    assert!(!found.contains("names: nothing"), "{found}");
    agent.close();
}
