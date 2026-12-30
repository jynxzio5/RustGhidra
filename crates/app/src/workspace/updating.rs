//! What the window shows of new versions.

use std::ffi::OsString;

use gpui::{
    AnyElement, Context, Entity, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, px,
};
use gpui_component::{
    ActiveTheme, Sizable, StyledExt, WindowExt,
    button::{Button, ButtonVariants},
    dialog::DialogFooter,
    h_flex,
    notification::Notification,
    progress::Progress,
};

use super::{Workspace, dialogs::small_print};
use crate::{
    actions::{ShowUpdate, SwitchUpdateCheck},
    session::Level,
    settings::Settings,
    updates::{self, Phase, UpdateEvent, Updates},
};

fn megabytes(bytes: u64) -> u64 {
    bytes / 1_000_000
}

impl Workspace {
    pub(super) fn on_update_event(
        &mut self,
        _: &Entity<Updates>,
        event: &UpdateEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let text = match event {
            UpdateEvent::Found(version) => format!("RustGhidra {version} is available"),
            UpdateEvent::Ready(version) => {
                format!("RustGhidra {version} is ready. Click here to start it")
            }
            UpdateEvent::Notice(Level::Info, text) => {
                window.push_notification(Notification::info(text.clone()), cx);
                return;
            }
            UpdateEvent::Notice(Level::Error, text) => {
                let note = Notification::error(text.clone()).autohide(false);
                window.push_notification(note, cx);
                return;
            }
        };
        let note = Notification::info(text).on_click(|_, window, cx| {
            window.dispatch_action(Box::new(ShowUpdate), cx);
        });
        window.push_notification(note, cx);
    }

    pub(super) fn switch_update_check(
        &mut self,
        _: &SwitchUpdateCheck,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut settings = cx.global::<Settings>().clone();
        settings.check_for_updates = !settings.check_for_updates;
        self.keep(settings, cx);
    }

    /// The button in the title bar, while there is something to do about a new version.
    pub(super) fn render_update_button(&self, cx: &Context<Self>) -> Option<AnyElement> {
        let label = match self.updates.read(cx).phase() {
            Phase::Available(release) => format!("Update to {}", release.version),
            Phase::Ready(version) => format!("Restart to get {version}"),
            Phase::Current | Phase::Preparing(..) => return None,
        };
        let button = Button::new("update")
            .primary()
            .xsmall()
            .label(label)
            .on_click(|_, window, cx| window.dispatch_action(Box::new(ShowUpdate), cx));
        Some(button.into_any_element())
    }

    /// How far the download is, for the status bar.
    pub(super) fn render_update_progress(&self, cx: &Context<Self>) -> Option<AnyElement> {
        let Phase::Preparing(release, progress) = self.updates.read(cx).phase() else {
            return None;
        };
        let bar = Progress::new("update").w(px(140.));
        let (text, bar) = match *progress {
            updater::Progress::Comparing => (
                format!("Looking for what is new in RustGhidra {}", release.version),
                bar.loading(true),
            ),
            updater::Progress::Downloaded { done, total } => (
                format!(
                    "Downloading RustGhidra {}: {} of {} MB",
                    release.version,
                    megabytes(done),
                    megabytes(total).max(1),
                ),
                bar.value(done as f32 / total.max(1) as f32 * 100.),
            ),
            updater::Progress::Unpacking => (
                format!("Unpacking RustGhidra {}", release.version),
                bar.loading(true),
            ),
        };
        let updates = self.updates.clone();
        let stop = Button::new("stop-update")
            .xsmall()
            .ghost()
            .label("Stop")
            .on_click(move |_, _, cx| updates.read(cx).stop());
        let line = h_flex().gap_2().child(text).child(bar).child(stop);
        Some(line.into_any_element())
    }

    /// Says what is new, or offers to start the version that is ready.
    pub(super) fn show_update(
        &mut self,
        _: &ShowUpdate,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let updates = self.updates.read(cx);
        let can_install = updates.can_install();
        let running = updates.running().map(|v| v.to_string()).unwrap_or_default();
        let this = cx.weak_entity();
        let later = || {
            Button::new("later")
                .label("Later")
                .on_click(|_, window, cx| window.close_dialog(cx))
        };
        match updates.phase().clone() {
            Phase::Available(release) => {
                window.open_dialog(cx, move |dialog, _, cx| {
                    let lines = release.notes.lines().map(|line| {
                        // The points of a list go in a little, also from their second line on.
                        let point = line.strip_prefix("- ");
                        h_flex()
                            .w_full()
                            .flex_none()
                            .items_start()
                            .min_h(px(8.))
                            .children(point.map(|_| div().w(px(16.)).flex_none().child("•")))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(point.unwrap_or(line).to_string()),
                            )
                    });
                    let about = if can_install {
                        format!(
                            "You have {running}. Only what has changed is downloaded, {} MB at most, \
                             and you can go on working meanwhile. Your projects and settings \
                             stay as they are.",
                            megabytes(release.size())
                        )
                    } else {
                        format!(
                            "You have {running}. Unpack the new one yourself, from the web page."
                        )
                    };
                    let this = this.clone();
                    let update = Button::new("accept")
                        .primary()
                        .label(if can_install {
                            "Update"
                        } else {
                            "Open the page"
                        })
                        .on_click(move |_, window, cx| {
                            window.close_dialog(cx);
                            if !can_install {
                                cx.open_url(updater::PAGE);
                                return;
                            }
                            this.update(cx, |this, cx| {
                                this.updates.update(cx, |updates, cx| updates.prepare(cx));
                            })
                            .ok();
                        });
                    dialog
                        .title(format!("RustGhidra {} is available", release.version))
                        .w(px(620.))
                        .child(
                            div()
                                .v_flex()
                                .gap_3()
                                .child(
                                    div()
                                        .id("notes")
                                        .v_flex()
                                        .gap_1()
                                        .p_3()
                                        .max_h(px(340.))
                                        .overflow_y_scroll()
                                        .rounded(cx.theme().radius)
                                        .bg(cx.theme().muted)
                                        .text_sm()
                                        .children(lines),
                                )
                                .child(small_print(about, cx)),
                        )
                        .footer(DialogFooter::new().child(later()).child(update))
                });
            }
            Phase::Ready(version) => {
                window.open_dialog(cx, move |dialog, _, _| {
                    let this = this.clone();
                    let restart = Button::new("accept")
                        .primary()
                        .label("Restart now")
                        .on_click(move |_, window, cx| {
                            window.close_dialog(cx);
                            this.update(cx, |this, cx| this.restart(window, cx)).ok();
                        });
                    dialog
                    .title(format!("RustGhidra {version} is ready"))
                    .child(
                        "It starts with what you have open now. If you go on working, you get it \
                         the next time you start RustGhidra.",
                    )
                    .footer(DialogFooter::new().child(later()).child(restart))
                });
            }
            Phase::Current | Phase::Preparing(..) => {}
        }
    }

    /// Closes the window and starts the app again, with the same program.
    fn restart(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let session = self.session.read(cx);
        let mut arguments = Vec::new();
        if let Some(project) = &session.project {
            let file = format!("{}.gpr", project.name);
            let file = std::path::Path::new(&project.directory).join(file);
            arguments.push(file.into());
            arguments.extend(session.program.as_ref().map(|p| OsString::from(&p.path)));
        }
        if self.try_close(Some(arguments), window, cx) {
            window.remove_window();
        }
    }

    /// Has the app start again once the window is gone, if there are arguments for that.
    pub(super) fn start_again(again: Option<Vec<OsString>>) {
        if let Some(arguments) = again {
            updates::start_again(arguments);
        }
    }
}
