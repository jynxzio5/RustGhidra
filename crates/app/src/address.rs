//! Addresses as text, the way the engine sends them.

use gpui::SharedString;

use crate::settings::Style;

/// An address split into its space prefix, offset and printed width, so that new ones can be
/// computed here.
#[derive(Clone, Debug, PartialEq)]
pub struct Address {
    pub space: String,
    pub offset: u64,
    digits: usize,
}

impl Address {
    pub fn parse(text: &str) -> Option<Self> {
        let split = text.rfind(':').map_or(0, |colon| colon + 1);
        let (space, digits) = text.split_at(split);
        Some(Self {
            space: space.into(),
            offset: u64::from_str_radix(digits, 16).ok()?,
            digits: digits.len(),
        })
    }

    pub fn plus(&self, bytes: u64) -> String {
        format!(
            "{}{:0width$x}",
            self.space,
            self.offset.wrapping_add(bytes),
            width = self.digits
        )
    }
}

/// How addresses are written in a program.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Look {
    pub style: Style,
    digits: usize,
}

impl Look {
    /// `language` is the one of the program, such as `x86:LE:64:default`.
    pub fn new(style: Style, language: &str) -> Self {
        let bits = language
            .split(':')
            .nth(2)
            .and_then(|bits| bits.parse().ok());
        Self {
            style,
            digits: bits.unwrap_or(32usize) / 4,
        }
    }

    pub fn address(self, text: &str) -> SharedString {
        match Address::parse(text) {
            Some(address) if self.style == Style::Ida && address.space.is_empty() => {
                format!("{:0width$X}", address.offset, width = self.digits).into()
            }
            _ => text.to_string().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_keep_their_space_and_width() {
        let plain = Address::parse("00401000").unwrap();
        assert_eq!(plain.plus(0x20), "00401020");
        let overlay = Address::parse("ov::0ff0").unwrap();
        assert_eq!(overlay.plus(0x10), "ov::1000");
        assert_eq!(Address::parse("not an address"), None);
    }

    #[test]
    fn the_style_says_how_addresses_are_written() {
        let ida = Look::new(Style::Ida, "x86:LE:64:default");
        assert_eq!(ida.address("14000af3c"), "000000014000AF3C");
        assert_eq!(ida.address("ov::0ff0"), "ov::0ff0");
        assert_eq!(
            Look::new(Style::Ida, "ARM:LE:32:v8").address("0001af3c"),
            "0001AF3C"
        );
        let standard = Look::new(Style::Standard, "x86:LE:64:default");
        assert_eq!(standard.address("14000af3c"), "14000af3c");
    }
}
