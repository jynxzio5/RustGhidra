//! Which lines of the C code are shown. The others are in a block that is folded.

use std::collections::{BTreeMap, HashMap, HashSet};

use engine::{CodeLine, TokenColor};

/// A block, by the first address in it and the number of blocks before it with the same one. That
/// usually stays the same when a function is decompiled again.
type Key = (Option<String>, usize);

#[derive(Default)]
pub struct Folding {
    /// The lines with an opening brace, each with the line of the closing one.
    blocks: BTreeMap<usize, usize>,
    keys: HashMap<usize, Key>,
    folded: HashSet<Key>,
    widths: Vec<usize>,
    /// The lines that are shown.
    rows: Vec<usize>,
    widest: Option<usize>,
}

impl Folding {
    /// Takes over new code. The blocks that were folded stay folded in the same function.
    pub fn update(&mut self, lines: &[CodeLine], same_function: bool) {
        self.blocks = find_blocks(lines);
        self.keys.clear();
        let mut seen = HashMap::<_, usize>::new();
        for (&start, &end) in &self.blocks {
            let mut tokens = lines[start..=end].iter().flat_map(|line| &line.tokens);
            let address = tokens.find_map(|token| token.address.clone());
            let count = seen.entry(address.clone()).or_default();
            self.keys.insert(start, (address, *count));
            *count += 1;
        }
        if same_function {
            let known = self.keys.values().collect::<HashSet<_>>();
            self.folded.retain(|key| known.contains(key));
        } else {
            self.folded.clear();
        }
        self.widths = lines.iter().map(width).collect();
        self.arrange();
    }

    fn arrange(&mut self) {
        self.rows.clear();
        let mut line = 0;
        while line < self.widths.len() {
            self.rows.push(line);
            line = match self.blocks.get(&line) {
                Some(&end) if self.is_folded(line) => end,
                _ => line + 1,
            };
        }
        self.widest = (0..self.rows.len()).max_by_key(|&row| self.widths[self.rows[row]]);
    }

    pub fn rows(&self) -> &[usize] {
        &self.rows
    }

    /// The row with the longest line.
    pub fn widest(&self) -> Option<usize> {
        self.widest
    }

    /// The row a line is in, if it is shown.
    pub fn row_of(&self, line: usize) -> Option<usize> {
        self.rows.binary_search(&line).ok()
    }

    /// How many lines folding hides, if a block begins in this line.
    pub fn inside(&self, line: usize) -> Option<usize> {
        self.blocks.get(&line).map(|end| end - line - 1)
    }

    pub fn is_folded(&self, line: usize) -> bool {
        self.keys
            .get(&line)
            .is_some_and(|key| self.folded.contains(key))
    }

    /// Folds or unfolds the innermost block that a line belongs to.
    pub fn toggle(&mut self, line: usize) {
        let mut before = self.blocks.range(..=line).rev();
        let Some((start, _)) = before.find(|(_, end)| **end >= line) else {
            return;
        };
        let key = self.keys[start].clone();
        if !self.folded.remove(&key) {
            self.folded.insert(key);
        }
        self.arrange();
    }

    /// Folds everything but the function itself.
    pub fn fold_all(&mut self) {
        let mut outside = 0;
        for (&start, &end) in &self.blocks {
            if start < outside {
                self.folded.insert(self.keys[&start].clone());
            } else {
                outside = end;
            }
        }
        self.arrange();
    }

    pub fn unfold_all(&mut self) {
        self.folded.clear();
        self.arrange();
    }

    /// Unfolds whatever hides a line.
    pub fn show(&mut self, line: usize) {
        if self.row_of(line).is_some() {
            return;
        }
        for (start, _) in self.blocks.range(..line).filter(|(_, end)| **end > line) {
            self.folded.remove(&self.keys[start]);
        }
        self.arrange();
    }
}

fn width(line: &CodeLine) -> usize {
    line.indent + line.tokens.iter().map(|t| t.text.len()).sum::<usize>()
}

/// Finds the blocks that have something in them.
fn find_blocks(lines: &[CodeLine]) -> BTreeMap<usize, usize> {
    let mut open = Vec::new();
    let mut blocks = BTreeMap::new();
    for (index, line) in lines.iter().enumerate() {
        for token in &line.tokens {
            // A comment can have braces of its own.
            match token.text.trim() {
                _ if token.color == TokenColor::Comment => {}
                "{" => open.push(index),
                "}" => {
                    if let Some(start) = open.pop()
                        && index > start + 1
                    {
                        blocks.insert(start, index);
                    }
                }
                _ => {}
            }
        }
    }
    blocks
}

#[cfg(test)]
mod tests {
    use engine::CodeToken;

    use super::*;

    /// Makes lines from text. A word such as `@12` is the address of the word after it.
    fn code(text: &str) -> Vec<CodeLine> {
        let line = |line: &str| {
            let mut address = None;
            let mut tokens = Vec::new();
            let comment = line.trim().starts_with("//");
            for word in line.split_whitespace() {
                if let Some(place) = word.strip_prefix('@') {
                    address = Some(place.to_string());
                    continue;
                }
                tokens.push(CodeToken {
                    text: word.to_string(),
                    color: if comment {
                        TokenColor::Comment
                    } else {
                        TokenColor::Default
                    },
                    address: address.take(),
                    target: None,
                    variable: None,
                    variable_type: None,
                    number: false,
                    splits: false,
                });
            }
            CodeLine { indent: 0, tokens }
        };
        text.trim().lines().map(line).collect()
    }

    const FUNCTION: &str = "
        void f ( )
        {
        @1 a ;
        if ( @2 b ) {
        // { not a block
        while ( @3 c ) {
        @4 d ;
        }
        }
        else {
        @5 e ;
        }
        if ( @6 g ) { }
        }";

    fn folding() -> Folding {
        let mut folding = Folding::default();
        folding.update(&code(FUNCTION), false);
        folding
    }

    #[test]
    fn finds_blocks() {
        let folding = folding();
        let blocks = folding.blocks.iter().map(|(a, b)| (*a, *b));
        assert_eq!(
            blocks.collect::<Vec<_>>(),
            [(1, 13), (3, 8), (5, 7), (9, 11)]
        );
        assert_eq!(folding.rows().len(), 14);
        assert_eq!(folding.inside(3), Some(4));
        assert_eq!(folding.inside(12), None);
    }

    #[test]
    fn folds_the_innermost_block() {
        let mut folding = folding();
        folding.toggle(6);
        assert_eq!(folding.rows(), [0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13]);
        folding.toggle(4);
        assert_eq!(folding.rows(), [0, 1, 2, 3, 8, 9, 10, 11, 12, 13]);
        assert_eq!(folding.row_of(8), Some(4));
        assert_eq!(folding.row_of(6), None);
        folding.toggle(3);
        assert!(folding.is_folded(5));
        // Not in any block.
        folding.toggle(0);
        assert_eq!(folding.rows().len(), 13);
    }

    #[test]
    fn shows_a_hidden_line() {
        let mut folding = folding();
        folding.fold_all();
        assert_eq!(folding.rows(), [0, 1, 2, 3, 8, 9, 11, 12, 13]);
        folding.show(6);
        assert_eq!(folding.rows(), [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13]);
        folding.unfold_all();
        assert_eq!(folding.rows().len(), 14);
    }

    #[test]
    fn stays_folded_when_the_function_changes() {
        let mut folding = folding();
        folding.toggle(5);
        let longer = FUNCTION.replace("@1 a ;", "@1 a ;\n        @1 new ;");
        folding.update(&code(&longer), true);
        assert!(folding.is_folded(6));
        assert_eq!(folding.rows().len(), 14);
        folding.update(&code(&longer), false);
        assert_eq!(folding.rows().len(), 15);
        folding.update(&[], false);
        assert_eq!(folding.widest(), None);
    }
}
