//! Runs against a real engine. Set `RUSTGHIDRA_ENGINE` to its folder and `RUSTGHIDRA_SAMPLE` to a
//! small executable, then run `cargo test -p engine -- --ignored`.

use std::{collections::BTreeSet, env, fs, path::PathBuf};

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
        // Every name can be typed the way the list shows it.
        for function in &functions.rows {
            let name = json!({ "text": function.name });
            let found: Location = engine.request("goto", name).await.unwrap();
            let mut same = functions.rows.iter().filter(|f| f.name == function.name);
            assert!(same.any(|f| f.address == found.address), "{function:?}");
        }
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

/// Adds constant data with three short texts, of which the function at an address uses two.
const SHORT_TEXTS: &str = r#"
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.*;
import ghidra.rustbridge.ReferencedStringsAnalyzer;
public class ShortTexts extends GhidraScript {
    public void run() throws Exception {
        byte[] texts = "key\0no\0\0G\0E\0T\0\0\0".getBytes("US-ASCII");
        Address start = toAddr(0x7000L);
        var block = currentProgram.getMemory().createInitializedBlock("texts", start,
            new java.io.ByteArrayInputStream(texts), texts.length, monitor, false);
        block.setPermissions(true, false, false);
        ReferenceManager all = currentProgram.getReferenceManager();
        Address user = toAddr(getScriptArgs()[0]);
        all.addMemoryReference(user, start, RefType.DATA, SourceType.ANALYSIS, 0);
        all.addMemoryReference(user, start.add(4), RefType.READ, SourceType.ANALYSIS, 0);
        all.addMemoryReference(user, start.add(8), RefType.DATA, SourceType.ANALYSIS, 0);
        new ReferencedStringsAnalyzer().added(currentProgram, currentProgram.getMemory(), monitor,
            new MessageLog());
    }
}
"#;

/// Needs a sample for an x86 processor.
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
        let text = "int start_here(const struct node *head, enum flags how)";
        let params = json!({ "address": function.address, "text": text });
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
        let shows = async |name: &str| -> bool {
            let code: Decompiled = engine.request("decompile", at.clone()).await.unwrap();
            let mut tokens = code.lines.iter().flat_map(|line| &line.tokens);
            tokens.any(|t| t.variable.as_deref() == Some(name))
        };
        assert!(shows("renamed_here").await);

        // Names in the code are taken. Those of variables that are gone from it are not.
        let rename = async |from: &str, to: &str| -> Result<Value> {
            let params = json!({ "function": function.address, "variable": from, "name": to });
            engine.request("variable.update", params).await
        };
        let leftover = format!(
            "import ghidra.app.script.GhidraScript;\n\
             import ghidra.program.model.data.Undefined;\n\
             import ghidra.program.model.listing.*;\n\
             import ghidra.program.model.symbol.SourceType;\n\
             public class Leftover extends GhidraScript {{\n\
             public void run() throws Exception {{\n\
             var function = getFunctionAt(toAddr(\"{}\"));\n\
             var type = Undefined.getUndefinedDataType(4);\n\
             var register = currentProgram.getRegister(\"EBX\");\n\
             function.addLocalVariable(\n\
             new LocalVariableImpl(\"gone\", 0x70000, type, register, currentProgram),\n\
             SourceType.USER_DEFINED);\n}}\n}}\n",
            function.address
        );
        let params = json!({ "source": leftover, "arguments": [] });
        let ended: ScriptResult = engine.request("script.run", params).await.unwrap();
        assert_eq!(ended.problem, None, "{}", ended.output);
        assert!(shows("renamed_here").await && !shows("gone").await);
        let done = rename("renamed_here", "gone").await.unwrap();
        assert!(
            done["message"].as_str().unwrap().contains("gone_1"),
            "{done}"
        );
        assert!(shows("gone").await && !shows("renamed_here").await);
        match rename("how", "gone").await {
            Err(Error::Refused { message, .. }) => assert!(message.contains("already")),
            other => panic!("{other:?}"),
        }

        // A short text is a string if something points to it.
        let params = json!({ "source": SHORT_TEXTS, "arguments": [function.address] });
        let ended: ScriptResult = engine.request("script.run", params).await.unwrap();
        assert_eq!(ended.problem, None, "{}", ended.output);
        let strings: Rows<DefinedString> = engine.request("strings", json!({})).await.unwrap();
        let found = |text: &str| {
            strings
                .rows
                .iter()
                .any(|s| s.value.as_deref() == Some(text))
        };
        assert!(found("key") && found("GET") && !found("no"));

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

/// Prints where the first functions of a program refer to.
const REFERENCES: &str = r#"
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.*;
public class References extends GhidraScript {
    public void run() throws Exception {
        ReferenceManager all = currentProgram.getReferenceManager();
        int left = 40;
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            if (function.isThunk()) {
                continue;
            }
            if (left-- == 0) {
                break;
            }
            for (Address from : all.getReferenceSourceIterator(function.getBody(), true)) {
                for (Reference one : all.getReferencesFrom(from)) {
                    println(from + " " + one.getOperandIndex() + " " + one.getReferenceType() +
                        " " + one.getToAddress() + " " + one.getSource() + " " + one.isPrimary());
                }
            }
        }
    }
}
"#;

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
        // Everything the program knows about what its code refers to.
        let references = async || -> Vec<String> {
            let params = json!({ "source": REFERENCES, "arguments": [] });
            let ended: ScriptResult = engine.request("script.run", params).await.unwrap();
            assert_eq!(ended.problem, None, "{}", ended.output);
            ended.output.lines().map(String::from).collect()
        };

        // Without patches the copy equals the file that was imported.
        assert!(save("same", false).await.unwrap().patches.is_empty());
        assert!(written("same") == original);

        // Case and spacing do not matter, and whole instructions are replaced.
        let before = at(&first).await;
        let known = references().await;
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

        // What Ghidra found out about the code comes back too, such as names of stack variables.
        assert_eq!(references().await, known);
        let on_stack = |line: &&String| line.contains("Stack[");
        let places: BTreeSet<&str> = known
            .iter()
            .filter(on_stack)
            .take(20)
            .map(|line| line.split(' ').next().unwrap())
            .collect();
        assert!(!places.is_empty());
        for place in &places {
            patch(place, "assembly", "nop").await.unwrap();
        }
        // This one reaches past the instruction it replaces, into the next.
        patch(&second, "assembly", "mov rax, qword ptr [rsp + 0x20]")
            .await
            .unwrap();
        let shown = at(&second).await.assembly.unwrap();
        assert!(shown.starts_with("MOV RAX"), "{shown}");
        let left = references().await;
        assert!(left.iter().filter(on_stack).count() < known.iter().filter(on_stack).count());
        for made in patches().await {
            let revert = json!({ "address": made.address });
            let _: Patched = engine.request("patch.revert", revert).await.unwrap();
        }
        assert_eq!(references().await, known);
        let _: EditState = engine.request("edit.undo", json!({})).await.unwrap();
        assert_eq!(patches().await.len(), 1);
        let _: EditState = engine.request("edit.redo", json!({})).await.unwrap();
        assert_eq!(references().await, known);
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

fn tokens(code: &Decompiled) -> impl Iterator<Item = (usize, usize, &CodeToken)> {
    code.lines.iter().enumerate().flat_map(|(line, content)| {
        let tokens = content.tokens.iter().enumerate();
        tokens.map(move |(position, token)| (line, position, token))
    })
}

fn place(code: &Decompiled, (line, token, found): (usize, usize, &CodeToken)) -> Value {
    json!({ "function": code.address, "line": line, "token": token, "text": found.text })
}

/// Names numbers, splits variables, and saves in between.
#[test]
#[ignore = "needs a built engine"]
fn code_can_be_cleaned_up_and_saved() {
    let folder = TempFolder::new("clean");
    let sample = env::var("RUSTGHIDRA_SAMPLE").expect("RUSTGHIDRA_SAMPLE");
    let (engine, _events) = Engine::start(&Install::find().unwrap(), None).unwrap();

    block_on(async {
        let project = json!({ "directory": folder.0, "name": "clean" });
        let _: ProjectInfo = engine.request("project.create", project).await.unwrap();
        let file = json!({ "file": sample });
        let imported: Imported = engine.request("import.run", file).await.unwrap();
        let open = json!({ "path": imported.path });
        let _: ProgramInfo = engine.request("program.open", open.clone()).await.unwrap();
        let _: AnalysisResult = engine.request("analysis.run", json!({})).await.unwrap();
        let functions: Rows<Function> = engine.request("functions", json!({})).await.unwrap();
        let decompile = async |address: &str| -> Decompiled {
            let at = json!({ "address": address });
            engine.request("decompile", at).await.unwrap()
        };
        let named = |code: &Decompiled, name: &str| tokens(code).any(|(.., t)| t.text == name);

        let (mut with_number, mut with_split, mut tried) = (None, None, 0);
        for function in functions.rows.iter().filter(|f| !f.thunk) {
            let code = decompile(&function.address).await;
            if with_number.is_none() && tokens(&code).any(|(.., t)| t.number) {
                with_number = Some(code.address.clone());
            }
            if with_split.is_none() && tokens(&code).any(|(.., t)| t.splits) {
                with_split = Some(code.address.clone());
            }
            tried += tokens(&code)
                .filter(|(.., t)| t.color == TokenColor::Comment && t.text.contains("__try until"))
                .count();
        }
        // The six blocks of whoami.exe are only found by looking at its exception table.
        assert!(!cfg!(windows) || tried > 0);

        let with_number = with_number.unwrap();
        let code = decompile(&with_number).await;
        let number = tokens(&code).find(|(.., t)| t.number).unwrap();
        let mut at = place(&code, number);
        let now: NumberAt = engine.request("number.at", at.clone()).await.unwrap();
        assert!(!now.value.is_empty() && now.name.is_empty());
        at["name"] = json!("MOST_OF_THEM");
        let _: EditState = engine.request("number.name", at.clone()).await.unwrap();
        // It is about code that was replaced.
        let late = engine.request::<EditState>("number.name", at).await;
        assert_eq!(late.unwrap_err().kind(), Some("stale"));
        let code = decompile(&with_number).await;
        let name = tokens(&code).find(|(.., t)| t.text == "MOST_OF_THEM");
        let mut at = place(&code, name.unwrap());
        let now: NumberAt = engine.request("number.at", at.clone()).await.unwrap();
        assert_eq!(now.name, "MOST_OF_THEM");
        at["name"] = json!("");
        let _: EditState = engine.request("number.name", at).await.unwrap();
        assert!(!named(&decompile(&with_number).await, "MOST_OF_THEM"));

        if let Some(address) = &with_split {
            let code = decompile(address).await;
            let variable = tokens(&code).find(|(.., t)| t.splits).unwrap();
            let mut at = place(&code, variable);
            at["name"] = json!("only_here");
            let _: EditState = engine.request("variable.split", at).await.unwrap();
            assert!(named(&decompile(address).await, "only_here"));
            let _: EditState = engine.request("edit.undo", json!({})).await.unwrap();
            assert!(!named(&decompile(address).await, "only_here"));
        }

        // Saving keeps what can be undone, and closing without saving goes back to that state.
        let rename = async |name: &str| -> EditState {
            let params = json!({ "address": with_number, "name": name });
            engine.request("rename.symbol", params).await.unwrap()
        };
        assert!(rename("saved_name").await.changed);
        let keep = json!({ "keep_undo": true });
        let saved: EditState = engine.request("program.save", keep).await.unwrap();
        assert!(!saved.changed && saved.can_undo);
        assert!(rename("lost_name").await.changed);
        let state: EditState = engine.request("edit.undo", json!({})).await.unwrap();
        assert!(state.can_undo && state.can_redo);
        assert!(rename("lost_name").await.changed);
        let drop = json!({ "save": false });
        let _: Value = engine.request("program.close", drop).await.unwrap();
        let _: ProgramInfo = engine.request("program.open", open).await.unwrap();
        assert_eq!(decompile(&with_number).await.name, "saved_name");
        engine.shut_down();
    });
}

/// The names and types of IDA are only another way to show and to find the same things.
#[test]
#[ignore = "needs a built engine"]
fn ida_style_names_lead_to_the_same_places() {
    let folder = TempFolder::new("ida");
    let sample = env::var("RUSTGHIDRA_SAMPLE").expect("RUSTGHIDRA_SAMPLE");
    let (engine, _events) = Engine::start(&Install::find().unwrap(), None).unwrap();

    block_on(async {
        let style = async |style: &str| {
            let style = json!({ "style": style });
            let _: Value = engine.request("style.set", style).await.unwrap();
        };
        let functions =
            async || -> Rows<Function> { engine.request("functions", json!({})).await.unwrap() };
        // The window sets it before there is a program.
        style("ida").await;
        let project = json!({ "directory": folder.0, "name": "ida" });
        let _: ProjectInfo = engine.request("project.create", project).await.unwrap();
        let file = json!({ "file": sample });
        let imported: Imported = engine.request("import.run", file).await.unwrap();
        let open = json!({ "path": imported.path });
        let program: ProgramInfo = engine.request("program.open", open).await.unwrap();
        let _: AnalysisResult = engine.request("analysis.run", json!({})).await.unwrap();

        let ida = functions().await.rows;
        style("ghidra").await;
        let ghidra = functions().await.rows;
        assert_eq!(ida.len(), ghidra.len());
        let unnamed: Vec<_> = ghidra
            .iter()
            .zip(&ida)
            .filter(|(old, _)| old.name.starts_with("FUN_"))
            .collect();
        assert!(!unnamed.is_empty());
        for current in ["ghidra", "ida"] {
            style(current).await;
            let _: ListingInfo = engine.request("listing.open", json!({})).await.unwrap();
            for (old, new) in &unnamed {
                assert!(new.name.starts_with("sub_") && old.address == new.address);
                for text in [&old.name, &new.name, &new.name.to_lowercase()] {
                    let text = json!({ "text": text });
                    let found: Location = engine.request("goto", text).await.unwrap();
                    assert_eq!(found.address, new.address);
                }
            }
        }

        // The style is IDA's now. What it shows can also be typed.
        let decompile = async |address: &str| -> Decompiled {
            let at = json!({ "address": address });
            engine.request("decompile", at).await.unwrap()
        };
        // The variables in the statements, in the order in which they are used.
        let variables = |code: &Decompiled| -> Vec<String> {
            let starts = |line: &CodeLine| line.tokens.iter().any(|token| token.text == "{");
            let block = code.lines.iter().position(starts).unwrap_or_default();
            let empty = |line: &CodeLine| line.tokens.iter().all(|t| t.text.trim().is_empty());
            let declarations = code.lines[block..].iter().position(empty);
            tokens(code)
                .filter(|(line, ..)| declarations.is_some_and(|lines| *line > block + lines))
                .filter(|(.., token)| token.variable.is_some())
                .map(|(.., token)| token.text.clone())
                .collect()
        };
        let mut with_variables = None;
        for (_, function) in unnamed.iter().filter(|(_, new)| !new.thunk).take(60) {
            let code = decompile(&function.address).await;
            assert_eq!(code.name, function.name);
            let made_up = |text: &str| {
                ["FUN_", "DAT_", "LAB_", "undefined8", "param_"]
                    .iter()
                    .any(|word| text.starts_with(word))
            };
            let left = tokens(&code).find(|(.., token)| made_up(&token.text));
            assert!(left.is_none(), "{}: {left:?}", function.name);
            let numbered: BTreeSet<_> = variables(&code)
                .into_iter()
                .filter(|name| name.starts_with('v') && name.len() < 4)
                .collect();
            if with_variables.is_none() && numbered.len() > 3 {
                let first = numbered.into_iter().next().unwrap();
                with_variables = Some((function.address.clone(), first));
            }
        }
        let (address, variable) = with_variables.unwrap();
        let named = |code: &Decompiled, name: &str| tokens(code).any(|(.., t)| t.text == name);
        // Only the last code counts for changes.
        let before = decompile(&address).await;
        let rename = json!({ "function": address, "variable": variable, "name": "counter" });
        let _: EditState = engine.request("variable.update", rename).await.unwrap();
        let after = decompile(&address).await;
        // The others keep their numbers, although the one with a name is declared somewhere else.
        let expected: Vec<_> = variables(&before)
            .into_iter()
            .map(|name| {
                if name == variable {
                    "counter".into()
                } else {
                    name
                }
            })
            .collect();
        assert_eq!(variables(&after), expected);
        style("ghidra").await;
        assert!(named(&decompile(&address).await, "counter"));
        style("ida").await;

        let at = json!({ "address": address });
        let here: ListingPage = engine.request("listing.at", at).await.unwrap();
        let place = here.rows.iter().find_map(|row| row.place.as_ref());
        assert!(place.is_some_and(|place| place.contains(':')));

        let segments: Rows<Segment> = engine.request("segments", json!({})).await.unwrap();
        // The analysis can add some.
        assert!(segments.rows.len() >= program.blocks.len());
        assert!(segments.rows.iter().any(|segment| segment.access == "R-X"));
        let imports: Rows<Import> = engine.request("imports", json!({})).await.unwrap();
        assert!(imports.rows.iter().all(|import| !import.name.is_empty()));
        let exports: Rows<Export> = engine.request("exports", json!({})).await.unwrap();
        // It is in a Windows program, and there it has libraries and a place to start.
        assert!(!cfg!(windows) || (!imports.rows.is_empty() && !exports.rows.is_empty()));
        let count = json!({ "count": 100 });
        let parts: Vec<OverviewPart> = engine.request("overview", count).await.unwrap();
        assert!(parts.iter().any(|part| part.kind == PartKind::Function));
        assert!(parts.is_sorted_by(|a, b| a.start <= b.start) && parts[0].start == 0.);
        engine.shut_down();
    });
}

/// What the keys C, U, P, D, A, * and H do, and the searches.
#[test]
#[ignore = "needs a built engine"]
fn bytes_can_be_told_what_they_are_and_be_found() {
    let folder = TempFolder::new("by-hand");
    let sample = env::var("RUSTGHIDRA_SAMPLE").expect("RUSTGHIDRA_SAMPLE");
    let (engine, _events) = Engine::start(&Install::find().unwrap(), None).unwrap();

    block_on(async {
        let project = json!({ "directory": folder.0, "name": "by-hand" });
        let _: ProjectInfo = engine.request("project.create", project).await.unwrap();
        let file = json!({ "file": sample });
        let imported: Imported = engine.request("import.run", file).await.unwrap();
        let open = json!({ "path": imported.path });
        let program: ProgramInfo = engine.request("program.open", open).await.unwrap();
        let _: AnalysisResult = engine.request("analysis.run", json!({})).await.unwrap();

        // The rows at an address, the item itself last.
        let rows_at = async |address: &str| -> Vec<ListingRow> {
            let _: ListingInfo = engine.request("listing.open", json!({})).await.unwrap();
            let at = json!({ "address": address });
            let page: ListingPage = engine.request("listing.at", at).await.unwrap();
            page.rows
        };
        let change = async |method: &str, address: &str, more: Value| {
            let mut params = more;
            params["address"] = address.into();
            engine.request::<Done>(method, params).await
        };
        let done = async |method: &str, address: &str, more: Value| {
            let done = change(method, address, more).await.unwrap();
            assert!(!done.text.is_empty());
        };
        let look = |rows: &[ListingRow]| format!("{rows:?}");

        // A function is taken apart and made again, and is the same as before.
        let functions: Rows<Function> = engine.request("functions", json!({})).await.unwrap();
        let function = functions
            .rows
            .iter()
            .find(|function| !function.thunk && function.size > 150)
            .unwrap();
        let start = function.address.as_str();
        let before = rows_at(start).await;
        assert!(before.iter().any(|row| row.kind == RowKind::Function));
        done("code.undefine", start, json!({})).await;
        assert_eq!(
            rows_at(start).await.last().unwrap().kind,
            RowKind::Undefined
        );
        done("code.make", start, json!({})).await;
        assert!(rows_at(start).await.last().unwrap().code);
        assert!(change("code.make", start, json!({})).await.is_err());
        done("function.make", start, json!({})).await;
        assert_eq!(look(&rows_at(start).await), look(&before));
        done("function.delete", start, json!({})).await;
        let rows = rows_at(start).await;
        assert!(rows.iter().all(|row| row.kind != RowKind::Function));
        done("function.make", start, json!({})).await;

        // D goes from one size to the next, * repeats the item, A reads text.
        let strings: Rows<DefinedString> = engine.request("strings", json!({})).await.unwrap();
        let string = strings
            .rows
            .iter()
            .find(|string| string.length > 20 && ["unicode", "string"].contains(&&*string.kind))
            .unwrap();
        let item = string.address.as_str();
        let length = async || rows_at(item).await.last().unwrap().length;
        assert_eq!(length().await, string.length as u64);
        let mut lengths = Vec::new();
        for _ in 0..5 {
            done("data.make", item, json!({})).await;
            lengths.push(length().await);
        }
        assert_eq!(lengths, [1, 2, 4, 8, 1]);
        done("data.make", item, json!({ "size": "word" })).await;
        done("array.make", item, json!({ "count": "0x8" })).await;
        assert_eq!(length().await, 16);
        assert!(
            change("array.make", item, json!({ "count": "0" }))
                .await
                .is_err()
        );
        done("code.undefine", item, json!({})).await;
        done("string.make", item, json!({})).await;
        // The analysis counts the zeros up to the next string as well.
        assert!(length().await.abs_diff(string.length as u64) < 8);

        // Every search: the next one after a place is the next one in the list of all.
        let search = async |what: &str, find: &str, more: Value| {
            let mut params = more;
            params["what"] = what.into();
            params["find"] = find.into();
            engine.request::<Rows<Found>>("search.run", params).await
        };
        let first = &program.blocks[0].start;
        for (what, find) in [("text", "rsp"), ("bytes", "8b ??"), ("number", "0x10")] {
            let all = search(what, find, json!({ "all": true }))
                .await
                .unwrap()
                .rows;
            assert!(all.len() > 1, "{what}");
            let mut from = first.clone();
            for expected in all.iter().take(2) {
                let next = search(what, find, json!({ "from": from })).await.unwrap();
                assert_eq!(next.rows[0].address, expected.address, "{what}");
                from = expected.address.clone();
            }
        }
        for (what, find) in [
            ("bytes", "zz"),
            ("bytes", "??"),
            ("number", "abc"),
            ("text", ""),
        ] {
            assert!(
                search(what, find, json!({})).await.is_err(),
                "{what} {find}"
            );
        }

        // H changes a number and changes it back.
        let numbers = search("number", "0x10", json!({ "all": true }))
            .await
            .unwrap();
        let mut numbers = numbers
            .rows
            .iter()
            .filter(|found| found.text.ends_with(",0x10"));
        let number = numbers.next().unwrap().address.as_str();
        let before = rows_at(number).await;
        let operands = &before.iter().find(|row| row.code).unwrap().operands;
        let operand = operands.iter().rposition(|o| o.text == "0x10").unwrap();
        let toggle = json!({ "format": "toggle", "operand": operand });
        done("number.format", number, toggle.clone()).await;
        let shown = look(&rows_at(number).await);
        assert!(
            shown.contains(r#""16""#) && shown != look(&before),
            "{shown}"
        );
        done("number.format", number, json!({ "format": "toggle" })).await;
        assert_eq!(look(&rows_at(number).await), look(&before));

        // The same in the C code.
        let mut changed = false;
        for function in functions.rows.iter().filter(|function| !function.thunk) {
            let at = json!({ "address": function.address });
            let code: Decompiled = engine.request("decompile", at.clone()).await.unwrap();
            let number = tokens(&code).find(|(.., token)| {
                token.number && token.text.starts_with("0x") && token.text.len() == 4
            });
            let Some((line, token, found)) = number else {
                continue;
            };
            let mut params = place(&code, (line, token, found));
            params["format"] = "toggle".into();
            let _: Value = engine.request("number.write", params).await.unwrap();
            let after: Decompiled = engine.request("decompile", at).await.unwrap();
            let value = u64::from_str_radix(&found.text[2..], 16).unwrap();
            assert_eq!(after.lines[line].tokens[token].text, value.to_string());
            changed = true;
            break;
        }
        assert!(changed);
    });
}
