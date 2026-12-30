//! The views that the window has, and what each style calls them.

use crate::{panels::TableKind, settings::Style};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Listing,
    Graph,
    Decompiler,
    Bytes,
    Project,
    Output,
    Table(TableKind),
}

impl View {
    /// All of them, in the order that menus have them in.
    pub const ALL: [Self; 16] = [
        Self::Listing,
        Self::Graph,
        Self::Decompiler,
        Self::Bytes,
        Self::Table(TableKind::Functions),
        Self::Table(TableKind::Symbols),
        Self::Table(TableKind::Strings),
        Self::Table(TableKind::Segments),
        Self::Table(TableKind::Imports),
        Self::Table(TableKind::Exports),
        Self::Table(TableKind::Types),
        Self::Table(TableKind::References),
        Self::Table(TableKind::Patches),
        Self::Table(TableKind::Scripts),
        Self::Output,
        Self::Project,
    ];

    /// The ones that show the place of the cursor in code.
    pub const CODE: [Self; 3] = [Self::Listing, Self::Graph, Self::Decompiler];

    pub fn title(self, style: Style) -> &'static str {
        let (standard, ida) = match self {
            Self::Listing => ("Listing", "IDA View-A"),
            Self::Graph => ("Graph", "Graph view"),
            Self::Decompiler => ("Decompiler", "Pseudocode-A"),
            Self::Bytes => ("Bytes", "Hex View-1"),
            Self::Project => ("Project", "Project"),
            Self::Output => ("Output", "Output"),
            Self::Table(TableKind::Functions) => ("Functions", "Functions"),
            Self::Table(TableKind::Symbols) => ("Symbols", "Names"),
            Self::Table(TableKind::Types) => ("Types", "Local Types"),
            Self::Table(TableKind::Strings) => ("Strings", "Strings"),
            Self::Table(TableKind::Segments) => ("Segments", "Segments"),
            Self::Table(TableKind::Imports) => ("Imports", "Imports"),
            Self::Table(TableKind::Exports) => ("Exports", "Exports"),
            Self::Table(TableKind::References) => ("References", "xrefs"),
            Self::Table(TableKind::Patches) => ("Patches", "Patched bytes"),
            Self::Table(TableKind::Scripts) => ("Scripts", "Scripts"),
        };
        match style {
            Style::Standard => standard,
            Style::Ida => ida,
        }
    }
}
