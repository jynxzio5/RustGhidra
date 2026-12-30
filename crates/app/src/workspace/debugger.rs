//! What the window does with a program that is being debugged.

use debugger::{Debugger, FirstStop};
use gpui::{Context, Entity, SharedString, Window};
use gpui_component::dock::DockPlacement;

use super::{Workspace, dialogs};
use crate::{
    actions::*,
    debugging::{DebugEvent, Debugging, read_hex},
    panels::TableKind,
    session::Level,
    views::View,
};

impl Workspace {
    fn debugging(&self, cx: &Context<Self>) -> Entity<Debugging> {
        self.session.read(cx).debugging.clone()
    }

    pub(super) fn on_debug_event(
        &mut self,
        _: &Entity<Debugging>,
        event: &DebugEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            DebugEvent::Began => {
                self.in_middle = self.open_in_center(cx);
                self.in_middle
                    .retain(|view| Self::home(*view).0 == DockPlacement::Center);
                // The code is what is looked at while debugging, so it is always there.
                let code = Self::assembly(cx);
                if !self.in_middle.contains(&code) {
                    self.in_middle.insert(0, code);
                }
                self.arrange(window, cx);
            }
            DebugEvent::Stopped => self.show_code(window, cx),
            DebugEvent::Ended => {
                self.arrange(window, cx);
                self.show_code(window, cx);
            }
        }
    }

    /// Asks whether the program may run, and with what.
    fn start_debugging(
        &mut self,
        first_stop: FirstStop,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let debugging = self.debugging(cx);
        let state = debugging.read(cx);
        if let Some(problem) = state.problem() {
            self.tell(problem, cx);
            return;
        }
        let Some(start) = state.how_to_start() else {
            return;
        };
        dialogs::start_dialog(start, window, cx, move |start, _, cx| {
            debugging.update(cx, |debugging, cx| debugging.start(start, first_stop, cx))
        });
    }

    fn tell(&self, text: impl Into<SharedString>, cx: &mut Context<Self>) {
        let text = text.into();
        self.session
            .update(cx, |session, cx| session.notice(Level::Info, text, cx));
    }

    /// Does something with the program, or starts it if there is none.
    fn control(
        &mut self,
        first_stop: FirstStop,
        act: impl FnOnce(&Debugger),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let debugging = self.debugging(cx);
        if debugging.read(cx).is_on() {
            debugging.read(cx).with(act);
        } else {
            self.start_debugging(first_stop, window, cx);
        }
    }

    pub(super) fn start_or_continue(
        &mut self,
        _: &StartOrContinue,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.control(FirstStop::Nowhere, Debugger::resume, window, cx);
    }

    pub(super) fn step_into(&mut self, _: &StepInto, window: &mut Window, cx: &mut Context<Self>) {
        self.control(FirstStop::Entry, Debugger::step_into, window, cx);
    }

    pub(super) fn step_over(&mut self, _: &StepOver, window: &mut Window, cx: &mut Context<Self>) {
        self.control(FirstStop::Entry, Debugger::step_over, window, cx);
    }

    pub(super) fn step_out(&mut self, _: &StepOut, _: &mut Window, cx: &mut Context<Self>) {
        self.debugging(cx).read(cx).with(Debugger::step_out);
    }

    pub(super) fn pause(&mut self, _: &PauseProcess, _: &mut Window, cx: &mut Context<Self>) {
        self.debugging(cx).read(cx).with(Debugger::pause);
    }

    pub(super) fn terminate(
        &mut self,
        _: &TerminateProcess,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.debugging(cx).read(cx).with(Debugger::terminate);
    }

    pub(super) fn detach(&mut self, _: &DetachProcess, _: &mut Window, cx: &mut Context<Self>) {
        self.debugging(cx).read(cx).with(Debugger::detach);
    }

    pub(super) fn run_to_cursor(
        &mut self,
        _: &RunToCursor,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(address) = self.session.read(cx).cursor().cloned() else {
            return;
        };
        let debugging = self.debugging(cx);
        let debugging = debugging.read(cx);
        if debugging.is_on() {
            debugging.run_to(&address);
        } else {
            let there = debugging.first_stop_at(&address);
            self.start_debugging(there, window, cx);
        }
    }

    pub(super) fn attach(
        &mut self,
        _: &AttachProcess,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let debugging = self.debugging(cx);
        if let Some(problem) = debugging.read(cx).problem() {
            self.tell(problem, cx);
            return;
        }
        let session = self.session.clone();
        dialogs::choose(
            "Choose process to attach to".into(),
            TableKind::Processes,
            None,
            self.session.clone(),
            window,
            cx,
            move |id, _, cx| {
                let Ok(id) = id.parse() else { return };
                let done = debugging.update(cx, |debugging, cx| debugging.attach(id, cx));
                if let Err(problem) = done {
                    session.update(cx, |s, cx| s.notice(Level::Error, problem, cx));
                }
            },
        );
    }

    pub(super) fn toggle_breakpoint(
        &mut self,
        _: &ToggleBreakpoint,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(address) = self.session.read(cx).cursor().cloned() {
            self.debugging(cx)
                .update(cx, |debugging, cx| debugging.toggle_breakpoint(address, cx));
        }
    }

    pub(super) fn show_instruction(
        &mut self,
        _: &ShowInstruction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let debugging = self.debugging(cx);
        let place = debugging.read(cx).stop().map(|stop| stop.instruction);
        if let Some(place) = place {
            self.go_to_memory(&GoToMemory(place), window, cx);
        }
    }

    /// Shows a place in the memory of the program: in the listing if it is there.
    pub(super) fn go_to_memory(
        &mut self,
        place: &GoToMemory,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let debugging = self.debugging(cx);
        if let Some(address) = debugging.read(cx).listed_at(place.0) {
            self.session
                .update(cx, |session, cx| session.navigate(address, cx));
            self.show_code(window, cx);
        } else if debugging.read(cx).stop().is_some() {
            self.hex.update(cx, |hex, cx| hex.show_memory(place.0, cx));
            self.reveal(View::Bytes, window, cx);
        }
    }

    /// Reads an address in memory out of what someone has written to go to.
    pub(super) fn memory_place(&self, text: &str, cx: &Context<Self>) -> Option<u64> {
        let debugging = self.debugging(cx);
        let debugging = debugging.read(cx);
        debugging.stop()?;
        let place = read_hex(text)?;
        // The addresses of the listing are the ones that people see all the time.
        (place > 0xffff && !debugging.is_listed(text)).then_some(place)
    }

    pub(super) fn change_register(
        &mut self,
        register: &ChangeRegister,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let name = register.0;
        let (debugging, session) = (self.debugging(cx), self.session.clone());
        let now = debugging.read(cx).stop().and_then(|stop| {
            let register = stop.registers.iter().find(|r| r.name == name)?;
            Some(register.value)
        });
        let Some(now) = now else { return };
        dialogs::Question::new(format!("New value of {name}"), format!("{now:X}"))
            .hint("In hexadecimal")
            .then(window, cx, move |text, _, cx| {
                let done =
                    read_hex(&text).map(|value| debugging.read(cx).set_register(name, value));
                let session = session.clone();
                match done {
                    None => session.update(cx, |session, cx| {
                        let text = format!("{text} is not a hexadecimal number");
                        session.notice(Level::Error, text, cx);
                    }),
                    Some(None) => {}
                    Some(Some(done)) => cx
                        .spawn(async move |cx| {
                            if let Err(problem) = done.await {
                                session.update(cx, |session, cx| {
                                    session.notice(Level::Error, problem.to_string(), cx);
                                });
                            }
                        })
                        .detach(),
                }
            });
    }
}
