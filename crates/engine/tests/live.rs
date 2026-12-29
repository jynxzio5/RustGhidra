//! Runs against a real engine. Set `RUSTGHIDRA_ENGINE` to its folder and `RUSTGHIDRA_SAMPLE` to a
//! small executable, then run `cargo test -p engine -- --ignored`.

use std::{env, fs, path::PathBuf};

use engine::*;
use futures::{StreamExt, executor::block_on};
use serde_json::{Value, json};

struct TempFolder(PathBuf);

impl TempFolder {
    fn new(name: &str) -> Self {
        let path = env::temp_dir().join(format!("rustghidra-{name}-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "needs a built engine"]
fn every_answer_decodes() {
    let folder = TempFolder::new("live");
    let sample = env::var("RUSTGHIDRA_SAMPLE").expect("RUSTGHIDRA_SAMPLE");
    let (engine, mut events) = Engine::start(&Install::find().unwrap(), None).unwrap();

    block_on(async {
        assert!(matches!(events.next().await, Some(Event::Ready(info)) if info.protocol == 1));

        let project = json!({ "directory": folder.0, "name": "live" });
        let created: ProjectInfo = engine.request("project.create", project).await.unwrap();
        assert!(created.files.is_empty());

        let file = json!({ "file": sample });
        let specs: Vec<LoadSpec> = engine.request("import.probe", file.clone()).await.unwrap();
        assert!(specs.iter().any(|spec| spec.preferred));
        let imported: Imported = engine.request("import.run", file).await.unwrap();
        let open = json!({ "path": imported.path });
        let program: ProgramInfo = engine.request("program.open", open).await.unwrap();
        assert!(!program.analyzed && !program.blocks.is_empty());

        let options: Vec<AnalysisOption> =
            engine.request("analysis.options", json!({})).await.unwrap();
        assert!(!options.is_empty());
        let result: AnalysisResult = engine.request("analysis.run", json!({})).await.unwrap();
        assert!(!result.cancelled);
        let mut steps = Vec::new();
        while let Ok(event) = events.try_recv() {
            if let Event::Progress(progress) = event {
                steps.extend(progress.message.filter(|_| progress.job == "analysis.run"));
            }
        }
        assert!(!steps.is_empty());

        let functions: Rows<Function> = engine.request("functions", json!({})).await.unwrap();
        let _: Rows<Symbol> = engine.request("symbols", json!({})).await.unwrap();
        let _: Rows<DefinedString> = engine.request("strings", json!({})).await.unwrap();
        let function = functions
            .rows
            .iter()
            .find(|f| !f.thunk && f.size > 40)
            .unwrap();
        let at = json!({ "address": function.address });

        let listing: ListingInfo = engine.request("listing.open", json!({})).await.unwrap();
        let place: Location = engine.request("listing.locate", at.clone()).await.unwrap();
        let here: ListingPage = engine.request("listing.at", at.clone()).await.unwrap();
        assert!(here.rows.iter().any(|row| row.kind == RowKind::Unit));
        assert!(here.rows.iter().all(|row| row.address == function.address));
        let mut start = 0;
        while start < listing.total {
            let page = json!({ "generation": listing.generation, "start": start, "count": 2000 });
            let page: ListingPage = engine.request("listing.rows", page).await.unwrap();
            assert!(!page.rows.is_empty() && page.start == start);
            if let Some(row) = place.row.and_then(|row| row.checked_sub(start))
                && let Some(row) = page.rows.get(row)
            {
                assert_eq!(
                    (row.kind, &row.address),
                    (RowKind::Function, &function.address)
                );
            }
            start += page.rows.len();
        }

        // A comment adds one row, and only the rows around it are made again.
        let comment = |text: &str| {
            let comment = json!({ "address": function.address, "type": "pre", "text": text });
            engine.request::<EditState>("comment.set", comment)
        };
        comment("Read me").await.unwrap();
        let longer: ListingInfo = engine.request("listing.open", json!({})).await.unwrap();
        assert_eq!(longer.total, listing.total + 1);
        let here: ListingPage = engine.request("listing.at", at.clone()).await.unwrap();
        assert!(here.rows.iter().any(|row| row.kind == RowKind::PreComment));
        comment("").await.unwrap();
        let shorter: ListingInfo = engine.request("listing.open", json!({})).await.unwrap();
        assert_eq!(shorter.total, listing.total);

        let place: Option<FunctionPlace> = engine.request("function.at", at.clone()).await.unwrap();
        assert!(place.is_some_and(|f| f.address == function.address && f.size > 40));

        // Only the last of several requests counts, and one can be stopped.
        let other = functions.rows.iter().rfind(|f| !f.thunk).unwrap();
        let first = engine.request::<Decompiled>("decompile", at.clone());
        let second = json!({ "address": other.address });
        let second = engine.request::<Decompiled>("decompile", second);
        assert_eq!(second.await.unwrap().address, other.address);
        let given_up = |answer: Result<Decompiled>| {
            answer.map_or_else(|e| e.kind() == Some("superseded"), |_| true)
        };
        assert!(given_up(first.await));
        let stopped = engine.request::<Decompiled>("decompile", at.clone());
        let _: bool = engine.request("decompile.cancel", json!({})).await.unwrap();
        assert!(given_up(stopped.await));
        let code: Decompiled = engine.request("decompile", at.clone()).await.unwrap();
        assert!(code.lines.iter().any(|line| !line.tokens.is_empty()));

        let start = &program.blocks[0].start;
        let file = folder.0.join("start.bin");
        let save = json!({ "address": start, "length": 64, "file": file });
        let saved: SavedBytes = engine.request("bytes.save", save.clone()).await.unwrap();
        assert_eq!((saved.length, &saved.address), (64, start));
        let bytes = json!({ "address": start, "length": 64 });
        let bytes: Bytes = engine.request("bytes", bytes).await.unwrap();
        let written: String = fs::read(&file)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(bytes.bytes, Some(written));
        let again = engine.request::<SavedBytes>("bytes.save", save).await;
        assert_eq!(again.unwrap_err().kind(), Some("exists"));
        let code = engine.request::<DataItem>("data.at", at.clone()).await;
        assert_eq!(code.unwrap_err().kind(), Some("no_data"));

        let graph: FunctionGraph = engine.request("graph.function", at.clone()).await.unwrap();
        assert_eq!(graph.address, function.address);
        assert_eq!(graph.blocks[0].address, function.address);
        assert!(graph.blocks.iter().all(|block| !block.rows.is_empty()));
        assert!(
            graph
                .edges
                .iter()
                .all(|e| e.from.max(e.to) < graph.blocks.len())
        );
        // Every block but the entry has to be reached from somewhere.
        assert!((1..graph.blocks.len()).all(|n| graph.edges.iter().any(|edge| edge.to == n)));
        let _: Rows<Xref> = engine.request("xrefs", at).await.unwrap();
        let range = json!({ "address": function.address, "length": 32 });
        let bytes: Bytes = engine.request("bytes", range).await.unwrap();
        assert_eq!(bytes.bytes.unwrap().len(), 64);

        let error = engine
            .request::<Value>("program.close", json!({}))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), Some("unsaved"));
        let _: EditState = engine.request("program.save", json!({})).await.unwrap();
        let _: Value = engine.request("project.close", json!({})).await.unwrap();

        engine.shut_down();
        let mut last = None;
        while let Some(event) = events.next().await {
            last = Some(event);
        }
        assert!(
            matches!(last, Some(Event::Stopped { code: Some(0) })),
            "{last:?}"
        );
        let late = engine.request::<Value>("engine.info", json!({})).await;
        assert!(matches!(late, Err(Error::Stopped)));
    });
}

#[test]
#[ignore = "needs a built engine"]
fn types_survive_editing() {
    let folder = TempFolder::new("types");
    let sample = env::var("RUSTGHIDRA_SAMPLE").expect("RUSTGHIDRA_SAMPLE");
    let (engine, _events) = Engine::start(&Install::find().unwrap(), None).unwrap();

    block_on(async {
        let project = json!({ "directory": folder.0, "name": "types" });
        let _: ProjectInfo = engine.request("project.create", project).await.unwrap();
        let file = json!({ "file": sample });
        let imported: Imported = engine.request("import.run", file).await.unwrap();
        let open = json!({ "path": imported.path });
        let _: ProgramInfo = engine.request("program.open", open).await.unwrap();
        let _: AnalysisResult = engine.request("analysis.run", json!({})).await.unwrap();

        let types = async || -> Vec<DataType> {
            let types: Rows<DataType> = engine.request("types", json!({})).await.unwrap();
            types.rows
        };
        let source = async |path: &str| -> String {
            let source: TypeSource = engine
                .request("type.source", json!({ "path": path }))
                .await
                .unwrap();
            source.source
        };

        let define = async |path: Option<&str>, source: &str| -> Result<EditState> {
            let mut params = json!({ "source": source });
            if let Some(path) = path {
                params["path"] = json!(path);
            }
            engine.request("type.define", params).await
        };
        let list = async || -> Vec<String> {
            let all = types().await;
            let mut all: Vec<_> = all
                .iter()
                .map(|t| format!("{} {} {}", t.path, t.kind, t.size))
                .collect();
            all.sort();
            all
        };

        // Accepting any type unchanged has to leave it, and all others, as they were.
        let known = types().await;
        let before = list().await;
        assert!(known.iter().any(|t| t.kind == "struct"));
        let mut refused = 0;
        for known in &known {
            let old = source(&known.path).await;
            match define(Some(&known.path), &old).await {
                Ok(_) => assert_eq!(source(&known.path).await, old, "{}", known.path),
                Err(Error::Refused { kind, .. }) if kind == "rejected" => refused += 1,
                Err(error) => panic!("{}: {error}", known.path),
            }
        }
        assert_eq!(list().await, before);
        assert!(
            refused * 10 < known.len(),
            "{refused} types cannot be edited"
        );

        // Nested types, a name from each side of the braces, comments, flags above 2^31.
        let written = "struct inner { char tag; int value; };\n\
            typedef struct {\n    struct inner first; // the head\n    struct inner *next;\n\
            \x20   int flag:3; /* three bits */\n} outer;\n\
            enum flags {\n    LOW = 1,\n    HIGH = 0x80000000, // the top bit\n};\n\
            typedef struct inner *inner_pointer;";
        define(None, written).await.unwrap();
        assert_eq!(
            source("/inner").await,
            "struct inner {\n    /* 0x0 */ char tag;\n    /* 0x4 */ int value;\n};\n"
        );
        let outer = source("/outer").await;
        for part in [
            "first; // the head",
            "/* 0x8 */ inner *next;",
            "int flag:3; // three bits",
        ] {
            assert!(outer.contains(part), "{part} is not in {outer}");
        }
        assert!(
            source("/flags")
                .await
                .contains("HIGH = 0x80000000, // the top bit")
        );

        // A new name is a rename, and what uses the type follows.
        let renamed = source("/inner").await.replace("inner", "node");
        define(Some("/inner"), &renamed).await.unwrap();
        assert!(source("/outer").await.contains("node *next;"));
        assert!(source("/inner_pointer").await.contains("typedef node *"));
        assert!(!types().await.iter().any(|t| t.name == "inner"));
        let taken = source("/node").await.replace("node", "outer");
        assert!(define(Some("/node"), &taken).await.is_err());

        // Gaps are written out, stay gaps, and hold later fields in place.
        let gaps = "#pragma pack(1)\nstruct gaps {\n    char a;\n    undefined gap_0x1[7];\n    int b;\n};";
        define(None, gaps).await.unwrap();
        let gaps = source("/gaps").await;
        assert!(gaps.contains("/* 0x8 */ int b;"), "{gaps}");

        // Mistakes say what is wrong and change nothing.
        let before = list().await;
        for wrong in [
            "struct broken { int a }",
            "struct s { missing_type a; };",
            "",
            "int x;",
        ] {
            match define(None, wrong).await {
                Err(Error::Refused { kind, message }) => {
                    assert!(
                        kind == "rejected" && !message.is_empty(),
                        "{wrong}: {kind} {message}"
                    );
                }
                other => panic!("{wrong}: {other:?}"),
            }
        }
        assert_eq!(list().await, before);

        // Types reach functions, variables and data.
        let functions: Rows<Function> = engine.request("functions", json!({})).await.unwrap();
        let function = functions
            .rows
            .iter()
            .find(|f| !f.thunk && f.size > 200)
            .unwrap();
        let at = json!({ "address": function.address });
        let signature = async || -> TypeAt { engine.request("type.at", at.clone()).await.unwrap() };
        assert!(signature().await.function);
        let params =
            json!({ "address": function.address, "text": "int start_here(node *head, flags how)" });
        let _: EditState = engine.request("type.apply", params).await.unwrap();
        assert_eq!(
            signature().await.text,
            "int start_here(node * head, flags how)"
        );
        let code: Decompiled = engine.request("decompile", at.clone()).await.unwrap();
        let (variable, old) = code
            .lines
            .iter()
            .flat_map(|line| &line.tokens)
            .find_map(|t| Some((t.variable.clone()?, t.variable_type.clone()?)))
            .unwrap();
        let params = json!({
            "function": function.address, "variable": variable, "name": "renamed_here", "type": old,
        });
        let _: EditState = engine.request("variable.update", params).await.unwrap();
        let code: Decompiled = engine.request("decompile", at).await.unwrap();
        assert!(
            code.lines
                .iter()
                .flat_map(|line| &line.tokens)
                .any(|t| t.variable.as_deref() == Some("renamed_here"))
        );

        let strings: Rows<DefinedString> = engine.request("strings", json!({})).await.unwrap();
        let data = json!({ "address": strings.rows[0].address });
        let old: TypeAt = engine.request("type.at", data.clone()).await.unwrap();
        assert!(!old.function && !old.text.is_empty());
        let params = json!({ "address": strings.rows[0].address, "text": "byte[2]" });
        let _: EditState = engine.request("type.apply", params).await.unwrap();
        let new: TypeAt = engine.request("type.at", data).await.unwrap();
        assert_eq!(new.text, "byte[2]");

        let _: EditState = engine
            .request("type.delete", json!({ "path": "/gaps" }))
            .await
            .unwrap();
        assert!(!types().await.iter().any(|t| t.name == "gaps"));
        engine.shut_down();
    });
}

/// Needs a sample for an x86 processor.
#[test]
#[ignore = "needs a built engine"]
fn patches_reach_the_saved_file() {
    let folder = TempFolder::new("patches");
    let sample = env::var("RUSTGHIDRA_SAMPLE").expect("RUSTGHIDRA_SAMPLE");
    let (engine, _events) = Engine::start(&Install::find().unwrap(), None).unwrap();

    block_on(async {
        let project = json!({ "directory": folder.0, "name": "patches" });
        let _: ProjectInfo = engine.request("project.create", project).await.unwrap();
        let file = json!({ "file": sample });
        let imported: Imported = engine.request("import.run", file).await.unwrap();
        let open = json!({ "path": imported.path });
        let _: ProgramInfo = engine.request("program.open", open).await.unwrap();
        let _: AnalysisResult = engine.request("analysis.run", json!({})).await.unwrap();
        let functions: Rows<Function> = engine.request("functions", json!({})).await.unwrap();
        let mut large = functions.rows.iter().filter(|f| !f.thunk && f.size > 40);
        let first = large.next().unwrap().address.clone();
        let second = large.next().unwrap().address.clone();

        let at = async |address: &str| -> Patchable {
            let at = json!({ "address": address });
            engine.request("patch.at", at).await.unwrap()
        };
        let patch = async |address: &str, key: &str, text: &str| -> Result<Patched> {
            let params = json!({ "address": address, key: text });
            engine.request("patch.apply", params).await
        };
        let patches = async || -> Vec<Patch> {
            let patches: Rows<Patch> = engine.request("patches", json!({})).await.unwrap();
            patches.rows
        };
        let save = async |name: &str, replace: bool| -> Result<PatchedFile> {
            let params = json!({ "file": folder.0.join(name), "replace": replace });
            engine.request("patch.save", params).await
        };
        let original = fs::read(&sample).unwrap();
        let written = |name: &str| fs::read(folder.0.join(name)).unwrap();

        // Without patches the copy equals the file that was imported.
        assert!(save("same", false).await.unwrap().patches.is_empty());
        assert!(written("same") == original);

        // Case and spacing do not matter, and whole instructions are replaced.
        let before = at(&first).await;
        patch(&first, "assembly", "xor eax, eax; ret")
            .await
            .unwrap();
        assert_eq!(at(&first).await.assembly.unwrap(), "XOR EAX,EAX");
        patch(&second, "bytes", "90 c3").await.unwrap();
        assert_eq!(at(&second).await.assembly.unwrap(), "NOP");
        let made = patches().await;
        assert!(made.iter().any(|p| p.address == second), "{made:?}");
        assert!(made.iter().all(|p| p.caution.is_none()), "{made:?}");

        let saved = save("patched", false).await.unwrap();
        assert_eq!((saved.patches.len(), saved.missing), (made.len(), 0));
        let copy = written("patched");
        assert_eq!(copy.len(), original.len());
        let changed = copy.iter().zip(&original).filter(|(a, b)| a != b).count();
        let listed: Vec<_> = made
            .iter()
            .flat_map(|p| p.original.split(' ').zip(p.patched.split(' ')))
            .collect();
        assert!(listed.iter().all(|(old, new)| old != new), "{made:?}");
        assert_eq!(changed, listed.len());

        // Nothing is overwritten unasked, and the imported file never.
        let refused = |result: Result<PatchedFile>| match result {
            Err(Error::Refused { kind, .. }) => kind,
            other => panic!("{other:?}"),
        };
        assert_eq!(refused(save("patched", false).await), "exists");
        save("patched", true).await.unwrap();
        assert_eq!(refused(save("no/folder", false).await), "rejected");
        let over = json!({ "file": sample, "replace": true });
        assert_eq!(
            refused(engine.request("patch.save", over).await),
            "rejected"
        );
        assert!(fs::read(&sample).unwrap() == original);

        // Mistakes change nothing.
        for (key, text) in [
            ("assembly", "fly away"),
            ("assembly", "mov [rax], 1"),
            ("assembly", ""),
            ("bytes", "9"),
            ("bytes", "no"),
        ] {
            assert!(patch(&first, key, text).await.is_err(), "{text}");
        }
        assert_eq!(patches().await.len(), made.len());

        // Reverting works row by row, and leaves the original program.
        for made in &made {
            let revert = json!({ "address": made.address });
            let _: Patched = engine.request("patch.revert", revert).await.unwrap();
        }
        assert!(patches().await.is_empty());
        let after = at(&first).await;
        assert_eq!(
            (after.assembly, after.bytes),
            (before.assembly, before.bytes)
        );
        save("back", false).await.unwrap();
        assert!(written("back") == original);
        let _: EditState = engine.request("edit.undo", json!({})).await.unwrap();
        assert_eq!(patches().await.len(), 1);
    });
}

#[test]
#[ignore = "needs a built engine"]
fn scripts_run_and_leave_nothing_half_done() {
    let folder = TempFolder::new("scripts");
    let sample = env::var("RUSTGHIDRA_SAMPLE").expect("RUSTGHIDRA_SAMPLE");
    let (engine, mut events) = Engine::start(&Install::find().unwrap(), None).unwrap();

    block_on(async {
        let project = json!({ "directory": folder.0, "name": "scripts" });
        let _: ProjectInfo = engine.request("project.create", project).await.unwrap();
        let file = json!({ "file": sample });
        let imported: Imported = engine.request("import.run", file).await.unwrap();
        let open = json!({ "path": imported.path });
        let program: ProgramInfo = engine.request("program.open", open).await.unwrap();
        let start = &program.blocks[0].start;

        let script = |body: &str| {
            format!(
                "import ghidra.app.script.GhidraScript;\n\
                 public class Probe extends GhidraScript {{\n\
                 public void run() throws Exception {{\n{body}\n}}\n}}\n"
            )
        };
        let run = async |body: &str, arguments: &[&str]| -> ScriptResult {
            let params = json!({ "source": script(body), "arguments": arguments });
            engine.request("script.run", params).await.unwrap()
        };
        let label = |name: &str| format!("createLabel(toAddr(\"{start}\"), \"{name}\", true);");
        let labels = async || -> Vec<String> {
            let symbols: Rows<Symbol> = engine.request("symbols", json!({})).await.unwrap();
            symbols.rows.into_iter().map(|s| s.name).collect()
        };

        let hello = "println(currentProgram.getName() + \" \" + askString(\"a\", \"b\"));";
        let ended = run(hello, &["two words"]).await;
        assert_eq!(ended.problem, None);
        assert_eq!(ended.output, format!("{} two words\n", program.name));
        let unanswered = run(hello, &[]).await.problem.unwrap();
        assert!(unanswered.contains("asks for \"a b\""), "{unanswered}");

        // Mistakes in the code come back with the line they are on.
        let broken = run("int x = \"text\";", &[]).await;
        assert!(broken.problem.unwrap().contains("does not compile"));
        assert!(broken.output.contains("Probe.java:4"), "{}", broken.output);

        // The changes of a script stay together: all of them if it finishes, else none.
        assert_eq!(run(&label("kept"), &[]).await.problem, None);
        assert!(labels().await.contains(&"kept".into()));
        let _: EditState = engine.request("edit.undo", json!({})).await.unwrap();
        assert!(!labels().await.contains(&"kept".into()));
        let fails = label("half_done") + "\nthrow new Exception(\"gave up\");";
        let problem = run(&fails, &[]).await.problem.unwrap();
        assert!(
            problem.contains("gave up") && problem.contains("line 5"),
            "{problem}"
        );
        assert!(!labels().await.contains(&"half_done".into()));

        // What it prints arrives while it runs, so it can be stopped as soon as it has begun.
        while events.try_recv().is_ok() {}
        let endless =
            label("endless") + "\nprintln(\"begun\"); while (true) monitor.checkCancelled();";
        let stop = async {
            while let Some(event) = events.next().await {
                if matches!(event, Event::ScriptOutput { text } if text == "begun\n") {
                    assert!(engine.cancel_job().await.unwrap());
                    return;
                }
            }
        };
        let (ended, ()) = futures::join!(run(&endless, &[]), stop);
        assert!(ended.problem.unwrap().contains("stopped"));
        assert!(!labels().await.contains(&"endless".into()));

        let scripts: Rows<Script> = engine.request("scripts", json!({})).await.unwrap();
        let known = scripts
            .rows
            .iter()
            .find(|s| s.name == "ComputeCyclomaticComplexity")
            .unwrap();
        assert!(!known.own && !known.asks && !known.description.is_empty());
        let known = json!({ "script": known.path });
        let read: Script = engine.request("script.source", known).await.unwrap();
        assert!(read.source.contains("extends GhidraScript"));
    });
}
