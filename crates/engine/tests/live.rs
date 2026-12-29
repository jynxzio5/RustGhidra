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

        let entry: Option<String> = engine.request("function.at", at.clone()).await.unwrap();
        assert_eq!(entry.as_ref(), Some(&function.address));
        let code: Decompiled = engine.request("decompile", at.clone()).await.unwrap();
        assert!(code.lines.iter().any(|line| !line.tokens.is_empty()));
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
