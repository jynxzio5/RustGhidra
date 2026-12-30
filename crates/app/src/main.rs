#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod address;
mod debugging;
mod folding;
mod graph_layout;
mod names;
mod palette;
mod panels;
mod scroller;
mod session;
mod settings;
mod updates;
mod views;
mod workspace;

use std::path::PathBuf;

use gpui::{App, AppContext, Bounds, WindowBounds, WindowOptions, px, size};
use gpui_component::{Root, TitleBar};
use session::StartWith;
use settings::Settings;
use workspace::Workspace;

/// Usage: `rustghidra [project.gpr [/program/in/project]]` or `rustghidra program`
fn main() {
    let mut arguments = std::env::args_os().skip(1);
    let first = arguments.next().map(PathBuf::from);
    let is_project = first
        .as_ref()
        .and_then(|path| path.extension())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("gpr"));
    let (project, file) = if is_project {
        (first, None)
    } else {
        (None, first)
    };
    let start_with = StartWith {
        project,
        program: arguments
            .next()
            .map(|path| path.to_string_lossy().into_owned()),
        file,
    };
    gpui_platform::application()
        .with_assets(gpui_kit_assets::AllAssets)
        .run(move |cx: &mut App| {
            gpui_component::init(cx);
            let settings = Settings::load();
            palette::apply(settings.light, cx);
            actions::bind_keys(settings.style, cx);
            cx.set_global(settings);
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();

            let bounds = Bounds::centered(None, size(px(1500.), px(940.)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitleBar::title_bar_options()),
                window_min_size: Some(size(px(800.), px(500.))),
                // Linux finds the icon and the menu entry by this name.
                app_id: Some("rustghidra".into()),
                ..Default::default()
            };
            let opened = cx.open_window(options, move |window, cx| {
                let workspace = cx.new(|cx| Workspace::new(start_with, window, cx));
                cx.new(|cx| Root::new(workspace, window, cx))
            });
            cx.spawn(async move |cx| {
                if let Err(error) = opened.await {
                    eprintln!("Could not open a window: {error:#}");
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
            cx.activate(true);
        });
    updates::finish();
}
