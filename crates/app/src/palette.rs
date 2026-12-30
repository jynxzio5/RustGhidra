//! Our own colors: warm rust accents on cool slate.

use std::sync::Arc;

use engine::{PartKind, TokenColor};
use gpui::{App, Hsla, rgb};
use gpui_component::{
    Theme, ThemeMode,
    highlighter::{HighlightTheme, SyntaxColors},
};
use serde_json::json;

pub struct Palette {
    pub address: Hsla,
    pub bytes: Hsla,
    pub patched: Hsla,
    pub mnemonic: Hsla,
    pub operand: Hsla,
    pub link: Hsla,
    pub label: Hsla,
    pub function: Hsla,
    pub comment: Hsla,
    pub cursor_line: Hsla,
    pub same_name: Hsla,
    pub arrow: Hsla,
    pub arrow_taken: Hsla,
    pub arrow_not_taken: Hsla,
}

fn color(hex: u32) -> Hsla {
    rgb(hex).into()
}

impl Palette {
    pub fn get() -> Self {
        Self {
            address: color(0x6f7f91),
            bytes: color(0x56647a),
            patched: color(0xe5705f),
            mnemonic: color(0xe2935d),
            operand: color(0xc9d3de),
            link: color(0x7fb8c9),
            label: color(0xd9b872),
            function: color(0xf0b27a),
            comment: color(0x7f9b7a),
            cursor_line: color(0x2a3444),
            same_name: color(0x4a3a2e),
            arrow: color(0x7c8da3),
            arrow_taken: color(0x74ab78),
            arrow_not_taken: color(0xcf6f5d),
        }
    }

    /// The color for a part of the program in the strip that shows all of it.
    pub fn part(kind: PartKind) -> Hsla {
        color(match kind {
            PartKind::Function => 0x5b9fb5,
            PartKind::Code => 0xb0603a,
            PartKind::Data => 0x9aa3ae,
            PartKind::Text => 0xc9a55c,
            PartKind::Unknown => 0x3d4756,
        })
    }

    pub fn token(kind: TokenColor) -> Hsla {
        color(Self::token_hex(kind))
    }

    fn token_hex(kind: TokenColor) -> u32 {
        match kind {
            TokenColor::Keyword => 0xe2935d,
            TokenColor::Comment => 0x7f9b7a,
            TokenColor::Type => 0x86b7a5,
            TokenColor::Function => 0xf0b27a,
            TokenColor::Variable => 0xc9d3de,
            TokenColor::Constant => 0xc3a5d6,
            TokenColor::Parameter => 0x9fc1e0,
            TokenColor::Global => 0x7fb8c9,
            TokenColor::Error => 0xe5705f,
            TokenColor::Special => 0xd9b872,
            TokenColor::Default => 0xa9b5c3,
        }
    }
}

/// Colors for C in the type editor, the same as in the decompiler.
fn editor_theme() -> HighlightTheme {
    let mut theme = (*HighlightTheme::default_dark()).clone();
    let style = &mut theme.style;
    style.editor_background = Some(color(0x141922));
    style.editor_gutter_background = Some(color(0x141922));
    style.editor_foreground = Some(color(0xc9d3de));
    style.editor_active_line = Some(color(0x1d2430));
    style.editor_line_number = Some(color(0x56647a));
    style.editor_active_line_number = Some(color(0x8593a5));
    let token = |kind| json!({ "color": format!("#{:06x}", Palette::token_hex(kind)) });
    let syntax = json!({
        "comment": token(TokenColor::Comment),
        "constant": token(TokenColor::Constant),
        "function": token(TokenColor::Function),
        "keyword": token(TokenColor::Keyword),
        "number": token(TokenColor::Constant),
        "operator": token(TokenColor::Default),
        "preproc": token(TokenColor::Special),
        "property": token(TokenColor::Variable),
        "punctuation": token(TokenColor::Default),
        "type": token(TokenColor::Type),
        "variable": token(TokenColor::Variable),
    });
    match serde_json::from_value::<SyntaxColors>(syntax) {
        Ok(syntax) => style.syntax = syntax,
        Err(error) => eprintln!("Editor colors: {error}"),
    }
    theme
}

pub fn apply(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);
    Theme::update(cx, |theme| {
        theme.highlight_theme = Arc::new(editor_theme());
        let c = &mut theme.colors;
        c.background = color(0x171c24);
        c.foreground = color(0xd5dde6);
        c.muted = color(0x202733);
        c.muted_foreground = color(0x8593a5);
        c.border = color(0x2b3442);
        c.title_bar = color(0x12161d);
        c.title_bar_border = color(0x2b3442);
        c.status_bar = color(0x12161d);
        c.status_bar_border = color(0x2b3442);
        c.tab_bar = color(0x12161d);
        c.tab = color(0x12161d);
        c.tab_active = color(0x171c24);
        c.popover = color(0x1d2430);
        c.primary = color(0xc8642f);
        c.primary_hover = color(0xd87540);
        c.primary_active = color(0xb35524);
        c.primary_foreground = color(0xffffff);
        c.button_primary = color(0xc8642f);
        c.button_primary_hover = color(0xd87540);
        c.button_primary_active = color(0xb35524);
        c.button_primary_foreground = color(0xffffff);
        c.progress_bar = color(0xc8642f);
        c.ring = color(0xc8642f);
        c.table = color(0x171c24);
        c.table_head = color(0x1b212b);
        c.table_active = color(0x2f3a4b);
        c.table_active_border = color(0xc8642f);
        c.table_hover = color(0x202836);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_editor_takes_our_colors() {
        let style = editor_theme().style;
        assert!(style.syntax.keyword.is_some() && style.syntax.type_.is_some());
        assert_ne!(style.syntax, HighlightTheme::default_dark().style.syntax);
    }
}
