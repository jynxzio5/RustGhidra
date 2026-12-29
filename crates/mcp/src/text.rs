//! Turns the engine's answers into compact text. Agents pay for every character they read.

use std::{fmt::Write, time::Duration};

use engine::{PatchedFile, ProgramInfo, ScriptResult};
use serde::Deserialize;

/// About as much as common agents accept from one call.
const MAX_CHARACTERS: usize = 48_000;
const MAX_LINE: usize = 400;

#[derive(Deserialize)]
pub struct Overview {
    #[serde(flatten)]
    pub program: ProgramInfo,
    pub imports: Vec<Library>,
    pub exports: Vec<Export>,
    pub named_functions: usize,
    pub largest: Vec<FunctionRow>,
    pub most_used: Vec<FunctionRow>,
    pub strings: usize,
    pub large_data: Vec<LargeData>,
}

/// A resource or another large item in memory.
#[derive(Deserialize)]
pub struct LargeData {
    pub address: String,
    pub name: Option<String>,
    pub length: u64,
    pub start: Option<String>,
    pub looks_like: Option<String>,
}

#[derive(Deserialize)]
pub struct Library {
    pub library: String,
    pub names: Vec<Option<String>>,
}

#[derive(Deserialize)]
pub struct Export {
    pub address: String,
    pub name: Option<String>,
}

#[derive(Deserialize)]
pub struct FunctionRow {
    pub address: String,
    pub name: String,
    pub size: u64,
    pub references: usize,
    pub signature: String,
    pub thunk: bool,
}

#[derive(Deserialize)]
pub struct FunctionPage {
    pub total: usize,
    pub offset: usize,
    pub rows: Vec<FunctionRow>,
}

#[derive(Deserialize)]
pub struct Place {
    pub name: String,
}

#[derive(Deserialize)]
pub struct Code {
    pub asked: String,
    pub address: Option<String>,
    pub name: Option<String>,
    pub code: Option<String>,
    pub error: Option<String>,
    /// Whether the decompiler might manage it with more time.
    #[serde(default)]
    pub too_large: bool,
    #[serde(default)]
    pub callers: Vec<Place>,
}

#[derive(Default, Deserialize)]
pub struct Hits {
    pub total: usize,
    pub rows: Vec<Hit>,
    /// How many functions there was no time for.
    #[serde(default)]
    pub waiting: usize,
    /// Functions that have no code to search.
    #[serde(default)]
    pub failed: Vec<String>,
}

#[derive(Default, Deserialize)]
pub struct Hit {
    pub address: String,
    pub text: Option<String>,
    pub function: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub line: Option<usize>,
    #[serde(default)]
    pub used_by: Vec<String>,
}

#[derive(Deserialize)]
pub struct Disassembly {
    pub signature: Option<String>,
    pub rows: Vec<Instruction>,
    pub next: Option<String>,
}

#[derive(Deserialize)]
pub struct Instruction {
    pub address: String,
    pub bytes: String,
    pub text: String,
    pub label: Option<String>,
    pub note: Option<String>,
}

#[derive(Deserialize)]
pub struct References {
    pub asked: String,
    pub address: Option<String>,
    pub name: Option<String>,
    pub error: Option<String>,
    pub to: Option<Hits>,
    pub from: Option<Hits>,
}

#[derive(Deserialize)]
pub struct CallGraph {
    pub name: String,
    pub address: String,
    pub edges: Vec<Edge>,
    pub truncated: bool,
}

#[derive(Deserialize)]
pub struct Edge {
    pub depth: usize,
    pub from: Place,
    pub to: Place,
}

#[derive(Deserialize)]
pub struct Types {
    pub total: usize,
    pub rows: Vec<TypeRow>,
    pub definitions: Option<String>,
}

#[derive(Deserialize)]
pub struct TypeRow {
    pub name: String,
    pub category: String,
    pub size: i64,
}

#[derive(Deserialize)]
pub struct EditResult {
    pub ok: bool,
    pub list: String,
    pub message: String,
}

/// Cuts text to a number of characters and says so.
fn cut(text: &str, most: usize) -> String {
    match text.char_indices().nth(most) {
        Some((end, _)) => format!("{}… (cut)", &text[..end]),
        None => text.to_owned(),
    }
}

/// Shows text from the program on one line.
fn one_line(text: &str) -> String {
    let escaped = text
        .replace('\\', "\\\\")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
        .replace('\t', "\\t");
    cut(&escaped, MAX_LINE)
}

/// Collects lines until an agent would not accept more, and then says what to do about it.
struct Page {
    text: String,
    left_out: usize,
}

impl Page {
    fn new(head: impl Into<String>) -> Self {
        Self {
            text: head.into(),
            left_out: 0,
        }
    }

    fn line(&mut self, line: impl AsRef<str>) -> bool {
        let line = line.as_ref();
        if self.left_out > 0 || self.text.len() + line.len() > MAX_CHARACTERS {
            self.left_out += 1;
            return false;
        }
        if !self.text.is_empty() {
            self.text.push('\n');
        }
        self.text.push_str(line);
        true
    }

    fn finish(mut self, advice: &str) -> String {
        if self.left_out > 0 {
            let _ = write!(
                self.text,
                "\n… {} more lines left out. {advice}",
                self.left_out
            );
        }
        self.text
    }
}

pub fn overview(o: &Overview) -> String {
    let p = &o.program;
    let mut page = Page::new(format!(
        "{} ({}, {}, {})\nsha256 {}\nimage base {}, entry {}\n{} functions ({} named), {} strings, {}",
        p.name,
        p.format.as_deref().unwrap_or("unknown format"),
        p.language,
        p.compiler,
        p.sha256.as_deref().unwrap_or("unknown"),
        p.image_base,
        p.entry.as_deref().unwrap_or("unknown"),
        p.functions,
        o.named_functions,
        o.strings,
        if p.analyzed {
            "analyzed"
        } else {
            "not analyzed yet"
        },
    ));
    page.line("\nMemory:");
    for block in &p.blocks {
        let flag = |on, letter| if on { letter } else { '-' };
        page.line(format!(
            "  {}  {}-{}  {}{}{}{}",
            block.name,
            block.start,
            block.end,
            flag(block.read, 'r'),
            flag(block.write, 'w'),
            flag(block.execute, 'x'),
            if block.initialized {
                ""
            } else {
                "  no contents"
            },
        ));
    }
    if !o.imports.is_empty() {
        page.line("\nImports:");
        for library in &o.imports {
            let names: Vec<_> = library.names.iter().flatten().map(String::as_str).collect();
            let shown = names.len().min(150);
            let more = names.len() - shown;
            page.line(format!(
                "  {}: {}{}",
                library.library,
                names[..shown].join(", "),
                if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                },
            ));
        }
    }
    if !o.exports.is_empty() {
        page.line(format!("\nExports ({}):", o.exports.len()));
        for export in o.exports.iter().take(100) {
            page.line(format!(
                "  {}  {}",
                export.address,
                export.name.as_deref().unwrap_or("(no name)")
            ));
        }
        if o.exports.len() > 100 {
            page.line(format!("  and {} more; use search", o.exports.len() - 100));
        }
    }
    if !o.large_data.is_empty() {
        page.line("\nLargest data (save_bytes writes one to a file):");
        for data in &o.large_data {
            page.line(format!(
                "  {}  {}  {} bytes  {}",
                data.address,
                data.name.as_deref().unwrap_or("(no name)"),
                data.length,
                match (&data.looks_like, &data.start) {
                    (Some(kind), _) => kind.clone(),
                    (None, Some(start)) => format!("starts with {start}"),
                    (None, None) => String::new(),
                },
            ));
        }
    }
    page.line("\nLargest functions:");
    o.largest.iter().for_each(|f| {
        page.line(function_row(f));
    });
    page.line("\nMost used functions:");
    o.most_used.iter().for_each(|f| {
        page.line(function_row(f));
    });
    page.finish("Use list_functions and search for the rest.")
}

fn function_row(f: &FunctionRow) -> String {
    format!(
        "  {}  {}  {} bytes, {} references{}  {}",
        f.address,
        f.name,
        f.size,
        f.references,
        if f.thunk { ", thunk" } else { "" },
        cut(&f.signature, MAX_LINE),
    )
}

pub fn functions(page: &FunctionPage) -> String {
    if page.total == 0 {
        return "No functions match.".into();
    }
    let mut out = Page::new(format!("{} functions match.", page.total));
    let shown = page
        .rows
        .iter()
        .take_while(|f| out.line(function_row(f)))
        .count();
    let next = page.offset + shown;
    let mut text = out.text;
    if next < page.total {
        let _ = write!(
            text,
            "\n… {} more. Continue with offset={next}.",
            page.total - next
        );
    }
    text
}

/// Shows whole functions while they fit, then names the ones that did not.
pub fn code(functions: &[Code], from_line: usize) -> String {
    let mut text = String::new();
    let mut later = Vec::new();
    for function in functions {
        let mut head = format!("// {}", function.asked);
        if let (Some(name), Some(address)) = (&function.name, &function.address) {
            head = format!("// {name} at {address}");
            let callers: Vec<_> = function
                .callers
                .iter()
                .take(12)
                .map(|c| c.name.as_str())
                .collect();
            if !callers.is_empty() {
                let more = function.callers.len() - callers.len();
                let _ = write!(head, ", called by {}", callers.join(", "));
                if more > 0 {
                    let _ = write!(head, " and {more} more");
                }
            }
        }
        if let Some(error) = &function.error {
            let _ = write!(head, "\n// problem: {}", one_line(error));
            if function.too_large {
                head.push_str(
                    " Read it with disassemble and a count, or ask again with more seconds.",
                );
            }
        }
        let body = function.code.as_deref().unwrap_or_default().trim();
        let lines: Vec<&str> = body.lines().skip(from_line.saturating_sub(1)).collect();
        let length: usize = lines.iter().map(|line| line.len() + 1).sum();
        if !text.is_empty() && text.len() + head.len() + length > MAX_CHARACTERS {
            later.push(function.name.as_deref().unwrap_or(&function.asked));
            continue;
        }
        if !text.is_empty() {
            text.push_str("\n\n");
        }
        text.push_str(&head);
        for (index, line) in lines.iter().enumerate() {
            if text.len() + line.len() > MAX_CHARACTERS {
                let _ = write!(
                    text,
                    "\n// … {} more lines. Ask for this function alone with from_line={}.",
                    lines.len() - index,
                    from_line.max(1) + index
                );
                break;
            }
            text.push('\n');
            text.push_str(line);
        }
    }
    if !later.is_empty() {
        let _ = write!(
            text,
            "\n\n// Not shown, because the answer was getting too long: {}",
            later.join(", ")
        );
    }
    text
}

pub fn search(kinds: &[(String, Hits)]) -> String {
    let mut page = Page::new("");
    for (kind, hits) in kinds {
        page.line(format!("{kind}: {}", count(hits)));
        for hit in &hits.rows {
            page.line(format!("  {}", hit_row(hit)));
        }
        if hits.waiting > 0 {
            page.line(format!(
                "  There was no time yet for {} functions. Search again to go on with them.",
                hits.waiting
            ));
        }
        if !hits.failed.is_empty() {
            page.line(format!(
                "  Not searched, because decompiling them took too long or failed: {}{}. Search \
                 their instructions, or decompile them with more seconds and search again.",
                hits.failed[..hits.failed.len().min(20)].join(", "),
                match hits.failed.len() {
                    0..=20 => String::new(),
                    all => format!(" and {} more", all - 20),
                },
            ));
        }
    }
    page.finish("Use a narrower pattern or a lower limit.")
}

pub fn bytes_found(hits: &Hits) -> String {
    let mut page = Page::new(count(hits));
    for hit in &hits.rows {
        page.line(format!("  {}", hit_row(hit)));
    }
    page.finish("Use a longer pattern.")
}

fn count(hits: &Hits) -> String {
    match hits.total {
        0 => "nothing found".into(),
        total if total > hits.rows.len() => {
            format!("{total} found, showing the first {}", hits.rows.len())
        }
        total => format!("{total} found"),
    }
}

fn hit_row(hit: &Hit) -> String {
    let mut row = hit.address.clone();
    if let Some(function) = &hit.function {
        let _ = write!(row, "  {function}");
    }
    if let Some(line) = hit.line {
        let _ = write!(row, " line {line}");
    }
    if let Some(kind) = &hit.kind {
        let _ = write!(row, "  [{kind}]");
    }
    if let Some(text) = &hit.text {
        let _ = write!(row, "  {}", one_line(text));
    }
    if !hit.used_by.is_empty() {
        let shown = hit.used_by.len().min(8);
        let _ = write!(row, "  <- {}", hit.used_by[..shown].join(", "));
        if hit.used_by.len() > shown {
            let _ = write!(row, " and {} more", hit.used_by.len() - shown);
        }
    }
    row
}

pub fn disassembly(d: &Disassembly) -> String {
    let mut page = Page::new(d.signature.clone().unwrap_or_default());
    let mut stopped_at = None;
    for row in &d.rows {
        let mut line = String::new();
        if let Some(label) = &row.label {
            let _ = writeln!(line, "{label}:");
        }
        let _ = write!(line, "  {}  {:<20}  {}", row.address, row.bytes, row.text);
        if let Some(note) = &row.note {
            let _ = write!(line, "  ; {}", one_line(note));
        }
        if !page.line(line) {
            stopped_at = Some(&row.address);
            break;
        }
    }
    let mut text = page.text;
    if let Some(next) = stopped_at.or(d.next.as_ref()) {
        let _ = write!(
            text,
            "\n… continues at {next}. Ask again with that address and a count."
        );
    }
    text
}

pub fn references(targets: &[References]) -> String {
    let mut page = Page::new("");
    for target in targets {
        let (Some(address), None) = (&target.address, &target.error) else {
            let problem = target.error.as_deref().unwrap_or("not found");
            page.line(format!("{}: {problem}", target.asked));
            continue;
        };
        let name = target.name.as_deref().unwrap_or(&target.asked);
        for (hits, direction) in [(&target.to, "to"), (&target.from, "from")] {
            let Some(hits) = hits else { continue };
            page.line(format!(
                "references {direction} {name} ({address}): {}",
                count(hits)
            ));
            for hit in &hits.rows {
                page.line(format!("  {}", hit_row(hit)));
            }
        }
    }
    page.finish("Ask about fewer targets at once.")
}

pub fn call_graph(graph: &CallGraph, callers: bool) -> String {
    let what = if callers {
        "Callers of"
    } else {
        "Calls made by"
    };
    if graph.edges.is_empty() {
        return format!("{what} {} ({}): none", graph.name, graph.address);
    }
    let mut page = Page::new(format!("{what} {} ({}):", graph.name, graph.address));
    // Edges arrive grouped by the function they were found from, nearest first.
    let near = |edge: &'_ Edge| {
        if callers {
            edge.to.name.clone()
        } else {
            edge.from.name.clone()
        }
    };
    let mut rest = graph.edges.as_slice();
    while let Some(first) = rest.first() {
        let group = rest
            .iter()
            .take_while(|e| e.depth == first.depth && near(e) == near(first))
            .count();
        let far: Vec<_> = rest[..group]
            .iter()
            .map(|e| if callers { &e.from.name } else { &e.to.name })
            .map(String::as_str)
            .collect();
        let arrow = if callers { "<-" } else { "->" };
        page.line(format!(
            "  {} {} {arrow} {}",
            first.depth,
            near(first),
            far.join(", ")
        ));
        rest = &rest[group..];
    }
    if graph.truncated {
        page.line("… there are more. Raise limit, or start from a function further along.");
    }
    page.finish("Use a lower depth.")
}

/// Sixteen bytes a line with the printable characters beside them.
pub fn memory(address: &str, bytes: &str) -> String {
    let digits = address.rsplit(':').next().unwrap_or(address);
    let prefix = &address[..address.len() - digits.len()];
    let start = u64::from_str_radix(digits, 16).ok();
    let values: Vec<u8> = (0..bytes.len() / 2)
        .filter_map(|i| u8::from_str_radix(bytes.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect();
    let mut page = Page::new("");
    for (row, chunk) in values.chunks(16).enumerate() {
        let place = match start {
            Some(start) => format!(
                "{prefix}{:0width$x}",
                start.wrapping_add(row as u64 * 16),
                width = digits.len()
            ),
            None => format!("{address}+{:x}", row * 16),
        };
        let hex: Vec<_> = chunk.iter().map(|byte| format!("{byte:02x}")).collect();
        let plain: String = chunk
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        page.line(format!("{place}  {:<47}  {plain}", hex.join(" ")));
    }
    page.finish("Read less at once.")
}

pub fn types(types: &Types) -> String {
    if types.total == 0 {
        return "No types match.".into();
    }
    let mut page = Page::new(if types.total > types.rows.len() {
        format!(
            "{} types match, showing the first {}",
            types.total,
            types.rows.len()
        )
    } else {
        format!("{} types match", types.total)
    });
    for row in &types.rows {
        page.line(format!(
            "  {}  {} bytes  {}",
            row.name, row.size, row.category
        ));
    }
    if let Some(definitions) = &types.definitions {
        page.line("");
        for line in definitions.lines() {
            page.line(line);
        }
    }
    page.finish("Use a narrower filter.")
}

pub fn script(result: &ScriptResult, limit: Duration) -> String {
    let head = match &result.problem {
        Some(problem) if problem.ends_with("was stopped") => format!(
            "{problem} after {} seconds. Nothing it did was kept. Give more seconds if it needs them.",
            limit.as_secs()
        ),
        Some(problem) => format!("{problem}\nNothing it did was kept."),
        None => format!("{} has finished.", result.name),
    };
    let mut page = Page::new(head);
    if !result.output.is_empty() {
        page.line("It printed:");
        for line in result.output.lines() {
            page.line(cut(line, MAX_LINE));
        }
    }
    if result.truncated {
        page.line("The rest was too much to keep.");
    }
    page.finish("Print less.")
}

pub fn patched(saved: &PatchedFile) -> String {
    let mut page = Page::new(match saved.patches.len() {
        0 => format!(
            "Wrote {}. Nothing is patched, so it equals the original.",
            saved.file
        ),
        count => format!("Wrote {}. Places patched: {count}.", saved.file),
    });
    if saved.missing > 0 {
        page.line(format!(
            "{} changed bytes could NOT be put in the file.",
            saved.missing
        ));
    }
    for patch in &saved.patches {
        let caution = patch.caution.as_deref();
        page.line(one_line(&format!(
            "  {} {}: {} -> {}{}",
            patch.address,
            patch.text,
            patch.original,
            patch.patched,
            caution.map_or_else(String::new, |caution| format!(" (careful: {caution})")),
        )));
    }
    page.finish("They are all in the file.")
}

pub fn edits(results: &[EditResult]) -> String {
    let failed = results.iter().filter(|r| !r.ok).count();
    let done = results.len() - failed;
    let mut page = Page::new(match failed {
        0 => format!("Applied and saved: {done}."),
        _ => format!("Applied and saved: {done}. Failed: {failed}."),
    });
    // Failures first: they are what needs attention.
    for result in results.iter().filter(|r| !r.ok) {
        page.line(format!(
            "  FAILED {}: {}",
            result.list,
            one_line(&result.message)
        ));
    }
    for result in results.iter().filter(|r| r.ok) {
        page.line(format!("  {}: {}", result.list, one_line(&result.message)));
    }
    page.finish("They were handled all the same.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn function(name: &str, code: &str) -> Code {
        Code {
            asked: name.into(),
            address: Some("1000".into()),
            name: Some(name.into()),
            code: Some(code.into()),
            error: None,
            too_large: false,
            callers: vec![],
        }
    }

    #[test]
    fn code_that_does_not_fit_is_named_not_dropped() {
        let long = "x = 1;\n".repeat(5_000);
        let text = code(
            &[
                function("a", &long),
                function("b", &long),
                function("c", "y;"),
            ],
            1,
        );
        assert!(text.len() < MAX_CHARACTERS + 300);
        assert!(text.contains("// a at 1000") && text.contains("// c at 1000"));
        assert!(
            text.ends_with("too long: b"),
            "{}",
            &text[text.len() - 80..]
        );
    }

    #[test]
    fn a_huge_function_can_be_read_in_parts_without_gaps() {
        let source: String = (1..=20_000).map(|n| format!("line {n};\n")).collect();
        let mut from = 1;
        let mut seen = 0;
        loop {
            let text = code(&[function("big", &source)], from);
            seen += text.lines().filter(|l| l.starts_with("line ")).count();
            match text.rsplit_once("from_line=") {
                Some((_, next)) => from = next.trim_end_matches('.').parse().unwrap(),
                None => break,
            }
        }
        assert_eq!(seen, 20_000);
    }

    #[test]
    fn text_from_the_program_stays_on_one_line() {
        assert_eq!(one_line("a\r\nb\tc\\"), "a\\r\\nb\\tc\\\\");
        let cut = one_line(&"é".repeat(1_000));
        assert!(cut.starts_with('é') && cut.ends_with("… (cut)"));
    }

    #[test]
    fn a_function_list_says_where_to_continue() {
        let row = |n: usize| FunctionRow {
            address: format!("{n:x}"),
            name: format!("f{n}"),
            size: 1,
            references: 0,
            signature: "void f(void)".into(),
            thunk: false,
        };
        let page = |rows, offset, total| FunctionPage {
            total,
            offset,
            rows,
        };
        let text = functions(&page((0..10).map(row).collect(), 20, 50));
        assert!(
            text.ends_with("20 more. Continue with offset=30."),
            "{text}"
        );
        let text = functions(&page((0..5_000).map(row).collect(), 0, 5_000));
        let next: usize = text
            .rsplit_once("offset=")
            .and_then(|(_, n)| n.trim_end_matches('.').parse().ok())
            .unwrap();
        assert!(text.contains(&format!("  f{}  ", next - 1)));
        assert!(!text.contains(&format!("  f{next}  ")));
    }

    #[test]
    fn memory_shows_addresses_bytes_and_characters() {
        let text = memory("ram:00001000", "48656c6c6f00ff2048656c6c6f00ff2041");
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(
            lines[0],
            "ram:00001000  48 65 6c 6c 6f 00 ff 20 48 65 6c 6c 6f 00 ff 20  Hello.. Hello.. "
        );
        assert!(lines[1].starts_with("ram:00001010  41 ") && lines[1].ends_with("  A"));
    }

    #[test]
    fn failed_edits_come_first() {
        let result = |ok, message: &str| EditResult {
            ok,
            list: "renames".into(),
            message: message.into(),
        };
        let text = edits(&[result(true, "fine"), result(false, "taken")]);
        assert!(text.starts_with("Applied and saved: 1. Failed: 1."));
        assert!(text.find("taken") < text.find("fine"));
    }
}
