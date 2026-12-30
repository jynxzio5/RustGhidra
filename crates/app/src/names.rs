//! Finding things by names that are made from an address. The same function is `FUN_00401000` in
//! one style and `sub_401000` in the other, and people can look for either.

/// The words before the address, by what they stand for.
const FUNCTIONS: [&str; 2] = ["fun", "sub"];
const LABELS: [&str; 2] = ["lab", "loc"];
const DATA: [&str; 13] = [
    "dat", "byte", "word", "dword", "qword", "tbyte", "xmmword", "ymmword", "flt", "dbl", "off",
    "unk", "stru",
];

/// One word of a search, in lower case.
pub struct Word {
    text: String,
    made: Option<Made>,
}

/// Part of a name such as `sub_401000`, from its beginning.
struct Made {
    kinds: &'static [&'static str],
    /// Without zeros at the start.
    digits: String,
}

impl Word {
    pub fn new(word: &str) -> Self {
        let text = word.to_lowercase();
        Self {
            made: Made::read(&text),
            text,
        }
    }

    /// Whether a text has this in it. The text has to be in lower case too.
    pub fn is_in(&self, text: &str) -> bool {
        text.contains(&self.text) || self.made.as_ref().is_some_and(|made| made.is_in(text))
    }
}

impl Made {
    fn read(word: &str) -> Option<Self> {
        let word = word.strip_prefix("thunk_").unwrap_or(word);
        let word = word.strip_prefix("j_").unwrap_or(word);
        let (kind, digits) = word.trim_start_matches('_').split_once('_')?;
        let kinds: &'static [_] = if FUNCTIONS.contains(&kind) {
            &FUNCTIONS
        } else if LABELS.contains(&kind) {
            &LABELS
        } else if DATA.contains(&kind) && !digits.is_empty() {
            &DATA
        } else {
            return None;
        };
        digits
            .chars()
            .all(|digit| digit.is_ascii_hexdigit())
            .then(|| Self {
                kinds,
                digits: digits.trim_start_matches('0').into(),
            })
    }

    fn is_in(&self, text: &str) -> bool {
        text.match_indices('_').any(|(at, _)| {
            let digits = text[at + 1..].trim_start_matches('0');
            digits.starts_with(&self.digits)
                && self.kinds.iter().any(|kind| {
                    text[..at].strip_suffix(kind).is_some_and(|before| {
                        !before.ends_with(|c: char| c.is_ascii_alphanumeric())
                    })
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finds(word: &str, text: &str) -> bool {
        Word::new(word).is_in(&text.to_lowercase())
    }

    #[test]
    fn both_names_of_a_function_find_it() {
        for name in ["FUN_140001720", "sub_140001720"] {
            for word in [
                "FUN_140001720",
                "sub_140001720",
                "SUB_1400",
                "fun_",
                "sub_",
                "sub_0000000140001720",
                "1720",
            ] {
                assert!(finds(word, name), "{word} in {name}");
            }
            assert!(!finds("sub_140001721", name) && !finds("loc_140001720", name));
        }
        assert!(finds("sub_401000", "FUN_00401000"));
        assert!(finds("FUN_00401000", "ns::sub_401000"));
        assert!(finds("j_sub_401000", "thunk_FUN_00401000"));
    }

    #[test]
    fn labels_and_data_have_two_names_too() {
        assert!(finds("loc_401000", "LAB_00401000") && finds("LAB_00401000", "loc_401000"));
        assert!(finds("dword_403000", "DAT_00403000") && finds("DAT_00403000", "qword_403000"));
        // Without an address, someone means this size only.
        assert!(finds("dword_", "dword_403000") && !finds("dword_", "qword_403000"));
    }

    #[test]
    fn other_words_are_only_what_they_are() {
        assert!(finds("read_file", "read_file_now") && !finds("read_file", "readfile"));
        assert!(!finds("sub_total", "fun_total") && finds("sub_total", "sub_total"));
    }
}
