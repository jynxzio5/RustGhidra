//! Our own colors: warm rust accents on cool slate.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use engine::{PartKind, TokenColor};
use gpui::{App, Hsla, rgb};
use gpui_component::{
    Theme, ThemeMode,
    highlighter::{HighlightTheme, SyntaxColors},
};
use serde_json::json;

/// Whether the light colors are on. Colors are looked up all over the place, so this is not passed
/// along everywhere.
static LIGHT: AtomicBool = AtomicBool::new(false);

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
    /// Behind a line where a program that is being debugged stops, and the mark next to it.
    pub breakpoint_line: Hsla,
    pub breakpoint: Hsla,
    /// Behind the line that such a program is at.
    pub instruction_line: Hsla,
    /// A register that has changed since the last stop.
    pub changed: Hsla,
}

fn color(hex: u32) -> Hsla {
    rgb(hex).into()
}

/// One of two colors, for a dark and a light background.
fn either(dark: u32, light: u32) -> Hsla {
    color(if LIGHT.load(Ordering::Relaxed) {
        light
    } else {
        dark
    })
}

impl Palette {
    pub fn get() -> Self {
        Self {
            address: either(0x6f7f91, 0x4d5968),
            bytes: either(0x56647a, 0x8a94a3),
            patched: either(0xe5705f, 0xc0392b),
            mnemonic: either(0xe2935d, 0x9c4412),
            operand: either(0xc9d3de, 0x1f2a44),
            link: either(0x7fb8c9, 0x0b5fa5),
            label: either(0xd9b872, 0x7a5a00),
            function: either(0xf0b27a, 0xa8480c),
            comment: either(0x7f9b7a, 0x4c7a45),
            cursor_line: either(0x2a3444, 0xe3ebf5),
            same_name: either(0x4a3a2e, 0xffe5a8),
            arrow: either(0x7c8da3, 0x3b62c4),
            arrow_taken: either(0x74ab78, 0x2c8a3a),
            arrow_not_taken: either(0xcf6f5d, 0xc8372d),
            breakpoint_line: either(0x5a2a2a, 0xffb9b0),
            breakpoint: either(0xe5534b, 0xd1242f),
            instruction_line: either(0x24506b, 0x9fd4f5),
            changed: either(0x6cc3ff, 0x0a58ca),
        }
    }

    /// The color for a part of the program in the strip that shows all of it.
    pub fn part(kind: PartKind) -> Hsla {
        match kind {
            PartKind::Library => either(0x9adbe0, 0x7fe3e8),
            PartKind::Function => either(0x3f8fc4, 0x1a9be6),
            PartKind::Code => either(0xb0603a, 0xb9734c),
            PartKind::Data | PartKind::Text => either(0x9aa3ae, 0xbcbcbc),
            PartKind::Unknown => either(0x8a8450, 0xb5b35c),
            PartKind::External => either(0xd58fd0, 0xff9ff5),
        }
    }

    pub fn token(kind: TokenColor) -> Hsla {
        color(Self::token_hex(kind))
    }

    fn token_hex(kind: TokenColor) -> u32 {
        let (dark, light) = match kind {
            TokenColor::Keyword => (0xe2935d, 0x9c4412),
            TokenColor::Comment => (0x7f9b7a, 0x4c7a45),
            TokenColor::Type => (0x86b7a5, 0x1d6f58),
            TokenColor::Function => (0xf0b27a, 0xa8480c),
            TokenColor::Variable => (0xc9d3de, 0x1f2a44),
            TokenColor::Constant => (0xc3a5d6, 0x7436a0),
            TokenColor::Parameter => (0x9fc1e0, 0x2460a7),
            TokenColor::Global => (0x7fb8c9, 0x0b6a82),
            TokenColor::Error => (0xe5705f, 0xc0392b),
            TokenColor::Special => (0xd9b872, 0x7a5a00),
            TokenColor::Default => (0xa9b5c3, 0x4d5968),
        };
        if LIGHT.load(Ordering::Relaxed) {
            light
        } else {
            dark
        }
    }
}

/// Colors for C in the type editor, the same as in the decompiler.
fn editor_theme() -> HighlightTheme {
    let mut theme = (*HighlightTheme::default_dark()).clone();
    let style = &mut theme.style;
    style.editor_background = Some(either(0x141922, 0xffffff));
    style.editor_gutter_background = Some(either(0x141922, 0xffffff));
    style.editor_foreground = Some(either(0xc9d3de, 0x1f2a44));
    style.editor_active_line = Some(either(0x1d2430, 0xf0f4f9));
    style.editor_line_number = Some(either(0x56647a, 0x8a94a3));
    style.editor_active_line_number = Some(either(0x8593a5, 0x4d5968));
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

pub fn apply(light: bool, cx: &mut App) {
    LIGHT.store(light, Ordering::Relaxed);
    let mode = if light {
        ThemeMode::Light
    } else {
        ThemeMode::Dark
    };
    Theme::change(mode, None, cx);
    Theme::update(cx, |theme| {
        theme.highlight_theme = Arc::new(editor_theme());
        let c = &mut theme.colors;
        c.background = either(0x171c24, 0xffffff);
        c.foreground = either(0xd5dde6, 0x1c2430);
        c.muted = either(0x202733, 0xeef1f5);
        c.muted_foreground = either(0x8593a5, 0x5b6675);
        c.border = either(0x2b3442, 0xccd3dc);
        c.title_bar = either(0x12161d, 0xf0f0f0);
        c.title_bar_border = either(0x2b3442, 0xd5d5d5);
        c.status_bar = either(0x12161d, 0xf0f0f0);
        c.status_bar_border = either(0x2b3442, 0xd5d5d5);
        c.tab_bar = either(0x12161d, 0xf0f0f0);
        c.tab = either(0x12161d, 0xf0f0f0);
        c.tab_active = either(0x171c24, 0xffffff);
        c.popover = either(0x1d2430, 0xffffff);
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
        c.table = either(0x171c24, 0xffffff);
        c.table_head = either(0x1b212b, 0xf0f0f0);
        c.table_active = either(0x2f3a4b, 0xcfe3f7);
        c.table_active_border = color(0xc8642f);
        c.table_hover = either(0x202836, 0xeef4fa);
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
