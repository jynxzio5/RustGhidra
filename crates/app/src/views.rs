//! The views that the window has, and what each style calls them.

use crate::{panels::TableKind, settings::Style};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    /// Assembly, as text or as a graph. The standard style has these two side by side instead.
    Code,
    Listing,
    Graph,
    Decompiler,
    Bytes,
    Project,
    Output,
    Overview,
    Registers,
    Stack,
    Table(TableKind),
}

impl View {
    /// All of them, in the order that menus have them in.
    pub const ALL: [Self; 25] = [
        Self::Code,
        Self::Listing,
        Self::Graph,
        Self::Decompiler,
        Self::Bytes,
        Self::Table(TableKind::Exports),
        Self::Table(TableKind::Imports),
        Self::Table(TableKind::Symbols),
        Self::Table(TableKind::Functions),
        Self::Table(TableKind::Strings),
        Self::Table(TableKind::Segments),
        Self::Table(TableKind::Types),
        Self::Table(TableKind::References),
        Self::Table(TableKind::Found),
        Self::Table(TableKind::Patches),
        Self::Table(TableKind::Scripts),
        Self::Output,
        Self::Overview,
        Self::Project,
        Self::Registers,
        Self::Stack,
        Self::Table(TableKind::Calls),
        Self::Table(TableKind::Threads),
        Self::Table(TableKind::Modules),
        Self::Table(TableKind::Breakpoints),
    ];

    /// The ones that show the place of the cursor in code.
    pub const CODE: [Self; 4] = [Self::Code, Self::Listing, Self::Graph, Self::Decompiler];

    /// Whether the style has the view as a tab of its own.
    pub fn is_in(self, style: Style) -> bool {
        match self {
            Self::Code | Self::Overview => style == Style::Ida,
            Self::Listing | Self::Graph => style == Style::Standard,
            _ => true,
        }
    }

    /// Whether it says something about a program that is being debugged.
    pub fn is_for_debugging(self) -> bool {
        use TableKind::{Calls, Modules, Threads};
        matches!(
            self,
            Self::Registers | Self::Stack | Self::Table(Calls | Threads | Modules)
        )
    }

    /// Its picture, by the name that it has in Lucide.
    pub fn icon(self) -> &'static str {
        use TableKind::*;
        match self {
            Self::Code | Self::Listing => "scroll-text",
            Self::Graph | Self::Overview => "workflow",
            Self::Decompiler => "file-code",
            Self::Bytes => "binary",
            Self::Project => "folder-tree",
            Self::Output => "terminal",
            Self::Registers => "cpu",
            Self::Stack => "layers",
            Self::Table(kind) => match kind {
                Functions => "square-function",
                Symbols => "tag",
                Types => "type",
                Strings => "text-quote",
                Segments => "table",
                Imports => "arrow-down-to-line",
                Exports => "arrow-up-from-line",
                References => "waypoints",
                Found => "search",
                Patches => "bandage",
                Scripts => "scroll-text",
                Calls => "list-tree",
                Threads => "spline",
                Modules => "boxes",
                Breakpoints => "circle-dot",
                Processes => "app-window",
            },
        }
    }

    pub fn title(self, style: Style) -> &'static str {
        let (standard, ida) = match self {
            Self::Code => ("Code", "IDA View-A"),
            Self::Listing => ("Listing", "Text view"),
            Self::Graph => ("Graph", "Graph view"),
            Self::Decompiler => ("Decompiler", "Pseudocode-A"),
            Self::Bytes => ("Bytes", "Hex View-1"),
            Self::Project => ("Project", "Project"),
            Self::Output => ("Output", "Output"),
            Self::Overview => ("Graph overview", "Graph overview"),
            Self::Registers => ("Registers", "General registers"),
            Self::Stack => ("Stack", "Stack view"),
            Self::Table(TableKind::Functions) => ("Functions", "Functions"),
            Self::Table(TableKind::Symbols) => ("Symbols", "Names"),
            Self::Table(TableKind::Types) => ("Types", "Local Types"),
            Self::Table(TableKind::Strings) => ("Strings", "Strings"),
            Self::Table(TableKind::Segments) => ("Segments", "Segments"),
            Self::Table(TableKind::Imports) => ("Imports", "Imports"),
            Self::Table(TableKind::Exports) => ("Exports", "Exports"),
            Self::Table(TableKind::References) => ("References", "xrefs"),
            Self::Table(TableKind::Found) => ("Found", "Occurrences"),
            Self::Table(TableKind::Patches) => ("Patches", "Patched bytes"),
            Self::Table(TableKind::Scripts) => ("Scripts", "Scripts"),
            Self::Table(TableKind::Calls) => ("Call stack", "Stack trace"),
            Self::Table(TableKind::Threads) => ("Threads", "Threads"),
            Self::Table(TableKind::Modules) => ("Modules", "Modules"),
            Self::Table(TableKind::Breakpoints) => ("Breakpoints", "Breakpoints"),
            // Only in a dialog.
            Self::Table(TableKind::Processes) => ("Processes", "Processes"),
        };
        match style {
            Style::Standard => standard,
            Style::Ida => ida,
        }
    }
}
