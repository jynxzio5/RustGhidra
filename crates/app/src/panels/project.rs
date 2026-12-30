use engine::ProjectFile;
use gpui::{
    AnyElement, ClickEvent, Context, Entity, FocusHandle, InteractiveElement, IntoElement,
    ParentElement, Render, StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder,
    px,
};
use gpui_component::{
    ActiveTheme, Icon, IconName, Sizable, StyledExt,
    button::{Button, ButtonVariants},
    h_flex,
};

use super::dock_panel;
use crate::{
    actions::{ImportFile, NewProject, OpenProgram, OpenProject},
    session::{Session, SessionEvent},
    views::View,
};

pub struct ProjectPanel {
    session: Entity<Session>,
    focus: FocusHandle,
}

dock_panel!(ProjectPanel, "project", |this, cx| {
    let project = this.session.read(cx).project.as_ref();
    let title = project.map(|project| format!("Project: {}", project.name));
    (View::Project, title.unwrap_or("Project".into()))
});

impl ProjectPanel {
    pub fn new(session: Entity<Session>, cx: &mut Context<Self>) -> Self {
        cx.subscribe(&session, |_, _, event, cx| {
            if !matches!(event, SessionEvent::Navigated | SessionEvent::Notice(..)) {
                cx.notify();
            }
        })
        .detach();
        Self {
            session,
            focus: cx.focus_handle(),
        }
    }

    fn render_file(&self, index: usize, file: &ProjectFile, cx: &mut Context<Self>) -> AnyElement {
        let open = self
            .session
            .read(cx)
            .program
            .as_ref()
            .is_some_and(|p| p.path == file.path);
        let path = file.path.clone();
        let theme = cx.theme();
        h_flex()
            .id(("file", index))
            .px_2()
            .h(px(26.))
            .gap_2()
            .rounded(theme.radius)
            .when(open, |row| row.bg(theme.table_active).font_semibold())
            .when(!file.program, |row| row.text_color(theme.muted_foreground))
            .when(file.program, |row| {
                row.cursor_pointer()
                    .hover(|style| style.bg(theme.table_hover))
                    .on_click(move |event: &ClickEvent, window, cx| {
                        if event.click_count() == 2 {
                            window.dispatch_action(Box::new(OpenProgram(path.clone())), cx);
                        }
                    })
            })
            .child(
                Icon::new(if file.program {
                    IconName::Cpu
                } else {
                    IconName::File
                })
                .small(),
            )
            .child(
                div()
                    .truncate()
                    .child(file.path.trim_start_matches('/').to_string()),
            )
            .into_any_element()
    }
}

impl Render for ProjectPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let session = self.session.read(cx);
        let ready = session.is_ready();
        let files = session
            .project
            .as_ref()
            .map(|project| project.files.clone());
        let muted = cx.theme().muted_foreground;
        let content = match files {
            None => div()
                .v_flex()
                .p_3()
                .gap_2()
                .child(div().text_color(muted).child("No project is open"))
                .child(
                    Button::new("new-project")
                        .primary()
                        .small()
                        .label("New project")
                        .disabled_if(!ready)
                        .on_click(|_, window, cx| window.dispatch_action(Box::new(NewProject), cx)),
                )
                .child(
                    Button::new("open-project")
                        .small()
                        .label("Open project")
                        .disabled_if(!ready)
                        .on_click(|_, window, cx| {
                            window.dispatch_action(Box::new(OpenProject), cx);
                        }),
                ),
            Some(files) => {
                div()
                    .v_flex()
                    .p_1()
                    .children(
                        files
                            .iter()
                            .enumerate()
                            .map(|(index, file)| self.render_file(index, file, cx))
                            .collect::<Vec<_>>(),
                    )
                    .when(files.is_empty(), |list| {
                        list.child(div().p_2().text_color(muted).child("This project is empty"))
                    })
                    .child(div().p_1().child(
                        Button::new("import").small().label("Import file").on_click(
                            |_, window, cx| {
                                window.dispatch_action(Box::new(ImportFile), cx);
                            },
                        ),
                    ))
            }
        };
        div()
            .id("project")
            .track_focus(&self.focus)
            .size_full()
            .overflow_y_scroll()
            .text_sm()
            .child(content)
    }
}

/// Reads better than importing `Disableable` for one call.
trait DisabledIf {
    fn disabled_if(self, disabled: bool) -> Self;
}

impl DisabledIf for Button {
    fn disabled_if(self, disabled: bool) -> Self {
        gpui_component::Disableable::disabled(self, disabled)
    }
}
