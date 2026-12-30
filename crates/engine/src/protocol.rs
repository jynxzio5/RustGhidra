//! The shapes of everything the engine sends.

use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum Message {
    Event(Event),
    Reply {
        id: u64,
        #[serde(default)]
        result: Value,
        error: Option<Refusal>,
    },
}

#[derive(Debug, Deserialize)]
pub(crate) struct Refusal {
    pub kind: String,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "event", content = "data")]
pub enum Event {
    #[serde(rename = "ready")]
    Ready(EngineInfo),
    #[serde(rename = "progress")]
    Progress(Progress),
    /// The open program was edited, undone, redone or analyzed.
    #[serde(rename = "program.changed")]
    ProgramChanged(EditState),
    /// A running script has printed something.
    #[serde(rename = "script.output")]
    ScriptOutput { text: String },
    /// A script was saved.
    #[serde(rename = "scripts.changed")]
    ScriptsChanged {},
    /// The process has ended. Sent by this crate, not by the engine.
    #[serde(skip)]
    Stopped { code: Option<i32> },
}

#[derive(Clone, Debug, Deserialize)]
pub struct EngineInfo {
    pub version: String,
    pub java: String,
    pub protocol: u32,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Progress {
    pub job: String,
    #[serde(default)]
    pub message: Option<String>,
    pub progress: i64,
    pub maximum: i64,
}

impl Progress {
    /// How far along the job is, from 0 to 1, or `None` when the engine cannot tell.
    pub fn fraction(&self) -> Option<f32> {
        (self.maximum > 0 && self.progress >= 0)
            .then(|| (self.progress as f32 / self.maximum as f32).min(1.0))
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct EditState {
    pub changed: bool,
    pub can_undo: bool,
    pub can_redo: bool,
    pub undo_name: Option<String>,
    pub redo_name: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ProjectInfo {
    pub name: String,
    pub directory: String,
    pub files: Vec<ProjectFile>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ProjectFile {
    pub path: String,
    pub name: String,
    #[serde(rename = "type")]
    pub content_type: String,
    pub program: bool,
    pub modified: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LoadSpec {
    pub loader: String,
    pub loader_class: String,
    pub language: Option<String>,
    pub compiler: Option<String>,
    pub preferred: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Imported {
    pub path: String,
    pub count: usize,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ProgramInfo {
    pub name: String,
    pub path: String,
    pub format: Option<String>,
    pub executable_path: Option<String>,
    pub sha256: Option<String>,
    pub language: String,
    pub compiler: String,
    pub image_base: String,
    pub analyzed: bool,
    pub functions: usize,
    pub symbols: usize,
    pub entry: Option<String>,
    pub blocks: Vec<MemoryBlock>,
    pub edit: EditState,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MemoryBlock {
    pub name: String,
    pub start: String,
    pub end: String,
    pub size: u64,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    pub initialized: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AnalysisOption {
    pub name: String,
    pub enabled: bool,
    pub description: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AnalysisResult {
    pub cancelled: bool,
    pub log: String,
}

#[derive(Clone, Copy, Debug, Deserialize)]
pub struct ListingInfo {
    pub generation: u64,
    pub total: usize,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ListingPage {
    pub generation: u64,
    pub start: usize,
    pub rows: Vec<ListingRow>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RowKind {
    Block,
    Function,
    PreComment,
    Label,
    Unit,
    Undefined,
    // Only the IDA style has these.
    /// The line above a function.
    Head,
    Signature,
    /// A variable on the stack, with its place in `detail`.
    Variable,
    /// The end of a function.
    End,
    /// A line behind code that does not go on.
    Break,
    Empty,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ListingRow {
    pub address: String,
    pub kind: RowKind,
    pub length: u64,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub xrefs: usize,
    /// The address with the segment it is in. Only the IDA style has this and `uses`.
    #[serde(default)]
    pub place: Option<String>,
    /// Some of the places that refer to it.
    #[serde(default)]
    pub uses: Option<String>,
    #[serde(default)]
    pub bytes: Option<String>,
    #[serde(default)]
    pub code: bool,
    #[serde(default)]
    pub mnemonic: Option<String>,
    #[serde(default)]
    pub operands: Vec<Operand>,
    #[serde(default)]
    pub comment: Option<String>,
    /// Whether any of its bytes differ from the imported file.
    #[serde(default)]
    pub patched: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Operand {
    pub text: String,
    pub target: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct FunctionGraph {
    pub address: String,
    pub name: String,
    /// The entry comes first.
    pub blocks: Vec<GraphBlock>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct GraphBlock {
    pub address: String,
    pub label: Option<String>,
    pub rows: Vec<ListingRow>,
}

/// `from` and `to` are positions in the list of blocks.
#[derive(Clone, Debug, Deserialize)]
pub struct GraphEdge {
    pub from: usize,
    pub to: usize,
    pub kind: Branch,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Branch {
    Always,
    Taken,
    NotTaken,
}

/// Something that a search has found.
#[derive(Clone, Debug, Deserialize)]
pub struct Found {
    pub address: String,
    pub function: Option<String>,
    pub text: String,
}

/// What a change has done, for people to read.
#[derive(Clone, Debug, Deserialize)]
pub struct Done {
    pub text: String,
}

/// What an address is part of.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Surroundings {
    /// The function or name there, with the distance from its start, like `main+5`.
    pub name: String,
    pub segment: String,
    /// Where it is in the imported file.
    pub file_offset: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Location {
    pub address: String,
    pub row: Option<usize>,
}

/// A table the engine may have cut short. Show `truncated` to the user when it is set.
#[derive(Clone, Debug, Deserialize)]
pub struct Rows<T> {
    pub rows: Vec<T>,
    pub truncated: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Function {
    pub address: String,
    pub name: String,
    pub signature: String,
    /// The part of memory it is in.
    #[serde(default)]
    pub segment: String,
    pub size: u64,
    pub thunk: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub namespace: String,
    pub address: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub source: String,
    pub external: bool,
    pub exported: bool,
}

/// A part of memory.
#[derive(Clone, Debug, Deserialize)]
pub struct Segment {
    pub name: String,
    pub start: String,
    /// The last address in it.
    pub end: String,
    pub size: u64,
    /// `R`, `W` and `X`, each with a `-` in its place if it is not allowed.
    pub access: String,
    pub class: String,
    pub comment: Option<String>,
}

/// Something the program takes from a library.
#[derive(Clone, Debug, Deserialize)]
pub struct Import {
    /// The place in the program that holds the address of it.
    pub address: String,
    pub name: String,
    pub library: String,
    pub ordinal: Option<u64>,
}

/// Something that others can use.
#[derive(Clone, Debug, Deserialize)]
pub struct Export {
    pub address: String,
    pub name: String,
    pub ordinal: Option<u64>,
}

/// What there is in one of many equal parts of a program.
#[derive(Clone, Debug, Deserialize)]
pub struct OverviewPart {
    pub address: String,
    pub kind: PartKind,
    /// How much of the program is before it, from 0 to 1.
    pub start: f64,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PartKind {
    Function,
    /// A function that comes from a known library.
    Library,
    /// Code that is in no function.
    Code,
    Data,
    Text,
    /// Something that the program takes from others.
    External,
    Unknown,
}

/// A structure, union, enum, typedef or function type the program knows.
#[derive(Clone, Debug, Deserialize)]
pub struct DataType {
    /// Identifies the type, categories included.
    pub path: String,
    pub name: String,
    pub kind: String,
    pub category: String,
    pub size: u64,
}

/// A type written as C, which can be edited and sent back.
#[derive(Clone, Debug, Deserialize)]
pub struct TypeSource {
    pub name: String,
    pub source: String,
}

/// The signature of the function at an address, or the type of the data there.
#[derive(Clone, Debug, Deserialize)]
pub struct TypeAt {
    pub function: bool,
    pub text: String,
}

/// A number in decompiled code.
#[derive(Clone, Debug, Deserialize)]
pub struct NumberAt {
    pub value: String,
    /// The name it has. Empty if it has none.
    pub name: String,
    /// Names of the same value in the types of the program, and names given to other numbers.
    pub names: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DefinedString {
    pub address: String,
    pub value: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub length: usize,
}

/// A script that can be run on the open program.
#[derive(Clone, Debug, Deserialize)]
pub struct Script {
    pub path: String,
    pub name: String,
    /// Whether it is in the user's own folder. The others come with the engine.
    pub own: bool,
    pub category: String,
    pub description: String,
    /// Whether it asks for something, which has to be given as arguments.
    pub asks: bool,
    /// Only there when one script is asked for.
    #[serde(default)]
    pub source: String,
}

/// How a script ended. What it changed stays only if there was no problem.
#[derive(Clone, Debug, Deserialize)]
pub struct ScriptResult {
    pub name: String,
    pub output: String,
    pub truncated: bool,
    pub problem: Option<String>,
}

/// What is at an address, as text to edit.
#[derive(Clone, Debug, Deserialize)]
pub struct Patchable {
    /// Where the instruction or data starts.
    pub address: String,
    pub assembly: Option<String>,
    pub bytes: String,
}

/// What a change to instructions or bytes did.
#[derive(Clone, Debug, Deserialize)]
pub struct Patched {
    pub message: String,
}

/// Neighbouring bytes that differ from the imported file.
#[derive(Clone, Debug, Deserialize)]
pub struct Patch {
    pub address: String,
    pub length: u64,
    pub original: String,
    pub patched: String,
    pub text: String,
    pub function: String,
    /// Why it may not work in a saved copy of the program file.
    pub caution: Option<String>,
}

/// A copy of the program file with the patches in it.
#[derive(Clone, Debug, Deserialize)]
pub struct PatchedFile {
    pub file: String,
    #[serde(rename = "rows")]
    pub patches: Vec<Patch>,
    /// How many changed bytes could not be put in the file.
    pub missing: usize,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Xref {
    pub from: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub function: Option<String>,
    pub text: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Bytes {
    pub address: String,
    pub length: usize,
    /// Hex digits, or `None` for memory that has no contents.
    pub bytes: Option<String>,
}

/// The function around an address.
#[derive(Clone, Debug, Deserialize)]
pub struct FunctionPlace {
    /// Where the function starts.
    pub address: String,
    pub name: String,
    pub size: u64,
}

/// A data item, such as a string, a table or a resource.
#[derive(Clone, Debug, Deserialize)]
pub struct DataItem {
    pub address: String,
    pub name: String,
    pub length: u64,
}

/// Memory that was written to a file.
#[derive(Clone, Debug, Deserialize)]
pub struct SavedBytes {
    pub file: String,
    pub address: String,
    pub length: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Decompiled {
    pub address: String,
    pub name: String,
    pub signature: String,
    pub warning: Option<String>,
    pub lines: Vec<CodeLine>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CodeLine {
    pub indent: usize,
    pub tokens: Vec<CodeToken>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TokenColor {
    Keyword,
    Comment,
    Type,
    Function,
    Variable,
    Constant,
    Parameter,
    Global,
    Error,
    Special,
    Default,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CodeToken {
    pub text: String,
    pub color: TokenColor,
    /// Where in the program this token came from.
    pub address: Option<String>,
    /// Where following this token leads.
    pub target: Option<String>,
    /// The local variable or parameter this token names.
    pub variable: Option<String>,
    /// The type of that variable.
    pub variable_type: Option<String>,
    /// Whether that variable stands for something else in another place.
    #[serde(default)]
    pub splits: bool,
    /// Whether this is a number that can have a name.
    #[serde(default)]
    pub number: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Message {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn tells_events_from_replies() {
        let ready = r#"{"event":"ready","data":{"version":"12.2","java":"25","protocol":1}}"#;
        assert!(
            matches!(parse(ready), Message::Event(Event::Ready(info)) if info.version == "12.2")
        );

        let Message::Reply { id, result, error } = parse(r#"{"id":4,"result":null}"#) else {
            panic!("not a reply");
        };
        assert!(id == 4 && result.is_null() && error.is_none());

        let refused = r#"{"id":5,"error":{"kind":"stale","message":"Reopen"}}"#;
        assert!(
            matches!(parse(refused), Message::Reply { error: Some(e), .. } if e.kind == "stale")
        );
    }

    #[test]
    fn progress_without_a_maximum_is_indeterminate() {
        let progress = |progress, maximum| Progress {
            progress,
            maximum,
            ..Default::default()
        };
        assert_eq!(progress(5, 0).fraction(), None);
        assert_eq!(progress(5, 10).fraction(), Some(0.5));
        assert_eq!(progress(20, 10).fraction(), Some(1.0));
    }
}
