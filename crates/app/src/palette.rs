//! Our own colors: warm rust accents on cool slate.

use engine::TokenColor;
use gpui::{App, Hsla, rgb};
use gpui_component::{Theme, ThemeMode};

pub struct Palette {
    pub address: Hsla,
    pub bytes: Hsla,
    pub mnemonic: Hsla,
    pub operand: Hsla,
    pub link: Hsla,
    pub label: Hsla,
    pub function: Hsla,
    pub comment: Hsla,
    pub cursor_line: Hsla,
    pub same_name: Hsla,
}

fn color(hex: u32) -> Hsla {
    rgb(hex).into()
}

impl Palette {
    pub fn get() -> Self {
        Self {
            address: color(0x6f7f91),
            bytes: color(0x56647a),
            mnemonic: color(0xe2935d),
            operand: color(0xc9d3de),
            link: color(0x7fb8c9),
            label: color(0xd9b872),
            function: color(0xf0b27a),
            comment: color(0x7f9b7a),
            cursor_line: color(0x2a3444),
            same_name: color(0x4a3a2e),
        }
    }

    pub fn token(kind: TokenColor) -> Hsla {
        color(match kind {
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
        })
    }
}

pub fn apply(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);
    Theme::update(cx, |theme| {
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
