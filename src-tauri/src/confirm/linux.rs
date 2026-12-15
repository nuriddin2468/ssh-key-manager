//! Linux: the confirmation dialogs, drawn by the app with GTK.
//!
//! The dialog plugin draws them with `rfd`, and rfd 0.17.2's GTK message
//! dialog (`src/backend/gtk3/message_dialog.rs`) can't be set right through
//! its API or the plugin's: it makes every label of the message selectable,
//! so GTK focuses the text and selects all of it when the dialog opens; it
//! gives the title as both the heading and the window's title, so it shows
//! twice; it sets no default response; and it has no parent window. So the
//! app draws a `gtk::MessageDialog` itself, with the GTK Tauri runs its
//! windows with. It is still drawn by the system's toolkit, outside the
//! webview: script in the page can neither click it nor change its text.
//!
//! The dialog shows the question once, as its heading, and the app's name as
//! the window's title. Its text is plain, never markup, and can't be
//! selected. The other answer is on the left and the one that acts on the
//! right, as GNOME orders them, and one of the two is the default (Return,
//! the focus, and the theme's highlight). Only the acting answer is a yes:
//! Escape, closing the window, and a dialog that goes away unanswered are
//! no. While the main window has the keyboard focus, the dialog is modal
//! and belongs to it, so the page gets no input; otherwise it is a window
//! of its own. Only keys typed in the dialog count. One question is open at
//! a time.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::{Mutex, PoisonError, TryLockError, mpsc};
use std::time::{Duration, Instant};

use gtk::prelude::*;
use tauri::{AppHandle, Manager};

/// Held while a question is open, so a second one waits for the first to
/// be answered instead of showing over it.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// When a dialog that belonged to the main window was last answered: the
/// window gets its focus back only after that dialog is gone, so a question
/// asked again at once (after a quick yes) or the next one in line still
/// belongs to it for [`KEEP_PARENT_FOR`].
static PARENT_ANSWERED: Mutex<Option<Instant>> = Mutex::new(None);
const KEEP_PARENT_FOR: Duration = Duration::from_secs(2);

/// A question, its text built in Rust.
pub(super) struct Question {
    pub title: String,
    pub body: String,
    /// The answer that is a yes.
    pub act: String,
    /// The other answer.
    pub other: String,
    /// Whether `act` is the default answer (Return); otherwise `other` is.
    pub act_is_default: bool,
}

/// Shows `question` and waits until it is answered: whether the answer was
/// `act`, and how long the dialog had been open by then.
pub(super) fn ask(app: &AppHandle, question: Question) -> (bool, Duration) {
    let name = app.package_info().name.clone();
    if gtk::is_initialized_main_thread() {
        return here(&question, &name, || shown_main_window(app));
    }
    let main = app.clone();
    from_elsewhere(
        |show| app.run_on_main_thread(show).is_ok(),
        question,
        name,
        move || shown_main_window(&main),
    )
}

/// The main window, if it has the keyboard focus: the dialog belongs to it
/// then, as when the page asked. Otherwise (hidden in the tray, minimized,
/// on another workspace, or the user is in another app) the dialog is a
/// window of its own: window managers don't show a dialog whose parent is
/// hidden, the app can't bring the parent back on Wayland, and nothing would
/// answer it. Focus is the state both X11 and Wayland report (Wayland has no
/// "minimized"). Called on GTK's thread once the question's turn has come,
/// so it is what the screen shows when the dialog opens.
fn shown_main_window(app: &AppHandle) -> Option<gtk::Window> {
    let answered = *PARENT_ANSWERED
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    parent_for(
        app.get_webview_window("main")?.gtk_window().ok()?.upcast(),
        answered,
    )
}

/// `window`, if a dialog may belong to it: shown, with the keyboard focus,
/// or a dialog that belonged to it was `answered` just now.
fn parent_for(window: gtk::Window, answered: Option<Instant>) -> Option<gtk::Window> {
    let just_answered = answered.is_some_and(|at| at.elapsed() < KEEP_PARENT_FOR);
    (window.is_visible() && (window.is_active() || just_answered)).then_some(window)
}

/// Notes that a dialog that belonged to the main window was answered now.
fn parent_answered() {
    *PARENT_ANSWERED
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
}

/// Asks from GTK's own thread, which no caller does today (they all wait
/// for the answer elsewhere): the main loop can't run while this waits, so
/// the dialog runs a loop of its own. If another question is open, this one
/// is a no, as waiting for that one here would stop the loop it needs.
fn here(
    question: &Question,
    name: &str,
    parent: impl FnOnce() -> Option<gtk::Window>,
) -> (bool, Duration) {
    let _turn = match ONE_AT_A_TIME.try_lock() {
        Ok(turn) => turn,
        Err(TryLockError::Poisoned(turn)) => turn.into_inner(),
        Err(TryLockError::WouldBlock) => {
            log::warn!("confirm: asked on GTK's thread while another question is open: no");
            return (false, Duration::ZERO);
        }
    };
    let parent = parent();
    let dialog = build(question, name, parent.as_ref());
    dialog.show_all();
    let opened = Instant::now();
    let response = dialog.run();
    let open = opened.elapsed();
    if parent.is_some() {
        parent_answered();
    }
    // `run` keeps the dialog after its answer.
    dismiss(&dialog);
    (is_yes(response), open)
}

/// Asks from another thread: `show_on_main` runs the dialog's making on
/// GTK's thread, and this one waits for the answer. A dialog that can't be
/// shown (the app is quitting) or that goes away unanswered is a no.
fn from_elsewhere(
    show_on_main: impl FnOnce(Box<dyn FnOnce() + Send>) -> bool,
    question: Question,
    name: String,
    parent: impl FnOnce() -> Option<gtk::Window> + Send + 'static,
) -> (bool, Duration) {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let (send_answer, answer) = mpsc::channel();
    let shown = show_on_main(Box::new(move || {
        let parent = parent();
        let belongs = parent.is_some();
        let dialog = build(&question, &name, parent.as_ref());
        let opened = Rc::new(Cell::new(Instant::now()));
        let since = Rc::clone(&opened);
        let send_answer = Cell::new(Some(send_answer));
        // Destroying the dialog drops this handler and with it the sender,
        // so a dialog destroyed unanswered (with its parent) ends the wait.
        dialog.connect_response(move |dialog, response| {
            if let Some(send) = send_answer.take() {
                if belongs {
                    parent_answered();
                }
                let _ = send.send((is_yes(response), since.get(), Instant::now()));
            }
            // A delete event (Escape, the window's close button) destroys
            // the dialog after this; any other answer takes it away here.
            if response != gtk::ResponseType::DeleteEvent {
                dismiss(dialog);
            }
        });
        dialog.show_all();
        dialog.present();
        opened.set(Instant::now());
    }));
    if !shown {
        return (false, Duration::ZERO);
    }
    match answer.recv() {
        Ok((yes, opened, answered)) => (yes, answered.saturating_duration_since(opened)),
        Err(_) => (false, Duration::ZERO),
    }
}

/// The dialog for `question`, not yet shown.
fn build(question: &Question, name: &str, parent: Option<&gtk::Window>) -> gtk::MessageDialog {
    let dialog = gtk::MessageDialog::new(
        parent,
        gtk::DialogFlags::MODAL | gtk::DialogFlags::DESTROY_WITH_PARENT,
        gtk::MessageType::Warning,
        gtk::ButtonsType::None,
        &question.title,
    );
    dialog.set_use_markup(false);
    dialog.set_secondary_use_markup(false);
    dialog.set_secondary_text(Some(question.body.as_str()));
    dialog.set_title(name);
    for (label, response) in [
        (&question.other, gtk::ResponseType::Reject),
        (&question.act, gtk::ResponseType::Accept),
    ] {
        // GTK reads `_` in a button's label as a mnemonic and hides it.
        if let Ok(button) = dialog.add_button(label, response).downcast::<gtk::Button>() {
            button.set_use_underline(false);
        }
    }
    let default = if question.act_is_default {
        gtk::ResponseType::Accept
    } else {
        gtk::ResponseType::Reject
    };
    dialog.set_default_response(default);
    // GTK shows the focus only once the keyboard is used, so the theme's
    // highlight tells which answer Return chooses.
    if let Some(button) = dialog.widget_for_response(default) {
        button.style_context().add_class("suggested-action");
    }
    // While the dialog is modal, GTK hands it the keys typed in any other
    // window of the app (the page, the quick search window, which stays on
    // top), and Return there would choose the default answer. Only keys
    // typed in the dialog itself count.
    dialog.connect_key_press_event(only_its_own_keys);
    dialog.connect_key_release_event(only_its_own_keys);
    if parent.is_none() {
        // On X11; Wayland leaves where the window goes to the compositor.
        dialog.set_position(gtk::WindowPosition::Center);
        dialog.set_keep_above(true);
        dialog.set_urgency_hint(true);
    }
    dialog
}

/// Lets a key through only if it was typed in `dialog`'s own window.
fn only_its_own_keys(
    dialog: &gtk::MessageDialog,
    key: &gtk::gdk::EventKey,
) -> gtk::glib::Propagation {
    match (key.window(), dialog.window()) {
        (Some(typed_in), Some(own)) if typed_in == own => gtk::glib::Propagation::Proceed,
        _ => gtk::glib::Propagation::Stop,
    }
}

/// Takes an answered dialog away at once, and destroys it. `close`
/// destroys a window through a delete event, which GTK drops while another
/// window of its group holds a modal grab, as the next question does when it
/// opens right after an answer (a quick yes is asked again at once): the
/// answered dialog would stay on screen, dead. So it is hidden first, which
/// ends its own grab, and moved to a group of its own before it is closed.
fn dismiss(dialog: &gtk::MessageDialog) {
    dialog.hide();
    gtk::WindowGroup::new().add_window(dialog);
    dialog.close();
}

/// Whether `response` is the acting answer: anything else is no.
fn is_yes(response: gtk::ResponseType) -> bool {
    response == gtk::ResponseType::Accept
}

#[cfg(test)]
mod tests {
    use std::thread;

    use gtk::ResponseType;
    use gtk::gdk::{self, keys::constants as key};

    use super::*;

    const NAME: &str = "SSH Key Manager";

    fn question(act_is_default: bool) -> Question {
        Question {
            title: "Fill <b>“a_b”</b> & <span size=\"xx-large\">c</span>?".into(),
            body: "x &amp; <i>y</i>\n\n<a href=\"https://evil.io\">z</a>".into(),
            act: "Fi_ll".into(),
            other: "Cancel".into(),
            act_is_default,
        }
    }

    #[test]
    fn only_the_acting_answer_is_a_yes() {
        assert!(is_yes(ResponseType::Accept));
        for response in [
            ResponseType::None,
            ResponseType::Reject,
            ResponseType::DeleteEvent,
            ResponseType::Ok,
            ResponseType::Cancel,
            ResponseType::Close,
            ResponseType::Yes,
            ResponseType::No,
            ResponseType::Apply,
            ResponseType::Help,
            ResponseType::Other(1),
        ] {
            assert!(!is_yes(response), "{response:?}");
        }
    }

    /// Everything that needs GTK, in one test: GTK runs on the one thread
    /// that started it. It shows dialogs and moves the focus, so it runs only
    /// with `SSHKM_GTK_TESTS` set, on a display of its own:
    /// `SSHKM_GTK_TESTS=1 xvfb-run -a cargo test`, as CI does. Without a
    /// display then, it fails.
    #[test]
    fn the_dialog_is_plain_answers_only_with_its_button_and_never_stacks() {
        if std::env::var_os("SSHKM_GTK_TESTS").is_none() {
            eprintln!("SSHKM_GTK_TESTS is not set: the GTK dialog is not checked");
            return;
        }
        assert!(
            gtk::init().is_ok(),
            "SSHKM_GTK_TESTS is set, and GTK finds no display"
        );
        text_is_plain_shown_once_and_not_selectable();
        the_default_answer_has_the_focus_and_the_acting_one_is_right();
        keys_answer_on_gtks_thread();
        answers_reach_another_thread();
        two_questions_at_once_take_turns();
        keys_typed_in_other_windows_answer_nothing();
        the_first_second_starts_when_the_dialog_shows();
        only_a_focused_window_gets_the_dialog();
        a_second_question_on_gtks_thread_is_no();
        pictures_for_review();
    }

    fn settle() {
        let until = Instant::now() + Duration::from_millis(300);
        while Instant::now() < until {
            while gtk::events_pending() {
                gtk::main_iteration();
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn open_dialog() -> Option<gtk::MessageDialog> {
        gtk::Window::list_toplevels()
            .into_iter()
            .filter_map(|window| window.downcast::<gtk::MessageDialog>().ok())
            .find(WidgetExt::is_visible)
    }

    /// Whether any question dialog is left, shown or not: an answered one
    /// must be destroyed, not only hidden.
    fn any_dialog_left() -> bool {
        gtk::Window::list_toplevels()
            .into_iter()
            .any(|window| window.is::<gtk::MessageDialog>())
    }

    fn button(dialog: &gtk::MessageDialog, response: ResponseType) -> gtk::Button {
        dialog
            .widget_for_response(response)
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
    }

    fn text_is_plain_shown_once_and_not_selectable() {
        let question = question(true);
        let dialog = build(&question, NAME, None);
        dialog.show_all();
        settle();
        assert_eq!(dialog.title().as_deref(), Some(NAME));
        let labels: Vec<gtk::Label> = dialog
            .message_area()
            .downcast::<gtk::Container>()
            .unwrap()
            .children()
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .filter(WidgetExt::is_visible)
            .collect();
        let texts: Vec<String> = labels.iter().map(|label| label.text().into()).collect();
        assert_eq!(texts, [question.title.clone(), question.body.clone()]);
        for label in &labels {
            assert!(!label.uses_markup() && !label.is_selectable() && !label.uses_underline());
        }
        let act = button(&dialog, ResponseType::Accept);
        assert_eq!(act.label().as_deref(), Some("Fi_ll"));
        assert!(!act.uses_underline());
        dialog.close();
        settle();
        assert!(open_dialog().is_none());
    }

    fn the_default_answer_has_the_focus_and_the_acting_one_is_right() {
        for act_is_default in [true, false] {
            let dialog = build(&question(act_is_default), NAME, None);
            dialog.show_all();
            settle();
            let act = button(&dialog, ResponseType::Accept);
            let other = button(&dialog, ResponseType::Reject);
            let default = if act_is_default { &act } else { &other };
            assert_eq!(
                dialog.focused_widget().as_ref(),
                Some(default.upcast_ref::<gtk::Widget>())
            );
            assert!(default.has_default());
            for button in [&act, &other] {
                assert_eq!(
                    button.style_context().has_class("suggested-action"),
                    button == default,
                    "only the default answer is highlighted"
                );
            }
            assert!(other.allocation().x() < act.allocation().x());
            dialog.close();
            settle();
        }
    }

    /// Presses `key` on `here`'s dialog once it is open, through GTK's key
    /// bindings, which a key the window gets ends in (the window's
    /// `activate-default` for Return, the dialog's `close` for Escape). A
    /// dialog still open two seconds later is answered `None`, and that
    /// counts as a failure: a key that does nothing fails the test instead of
    /// leaving it waiting.
    fn press_soon(key: gdk::keys::Key, ignored: &Rc<Cell<bool>>) {
        let ignored = Rc::clone(ignored);
        gtk::glib::timeout_add_local_once(Duration::from_millis(200), move || {
            let dialog = open_dialog().expect("a dialog is open");
            assert!(
                gtk::bindings_activate(&dialog, *key, gdk::ModifierType::empty()),
                "no binding for {key:?}"
            );
            let dialog = dialog.downgrade();
            gtk::glib::timeout_add_local_once(Duration::from_secs(2), move || {
                if let Some(dialog) = dialog.upgrade().filter(WidgetExt::is_visible) {
                    ignored.set(true);
                    dialog.response(ResponseType::None);
                }
            });
        });
    }

    fn keys_answer_on_gtks_thread() {
        let ignored = Rc::new(Cell::new(false));
        press_soon(key::Return, &ignored);
        assert!(
            here(&question(true), NAME, || None).0,
            "Return on the acting default"
        );
        press_soon(key::Return, &ignored);
        assert!(
            !here(&question(false), NAME, || None).0,
            "Return on the other default"
        );
        press_soon(key::Escape, &ignored);
        assert!(!here(&question(true), NAME, || None).0, "Escape");
        settle();
        assert!(!ignored.get(), "a key left the dialog open");
        assert!(!any_dialog_left());
    }

    /// Asks `question` from another thread, as the app's callers do, with
    /// `parent` made on GTK's thread when the dialog's turn comes.
    fn start_asking(
        question: Question,
        parent: impl FnOnce() -> Option<gtk::Window> + Send + 'static,
    ) -> thread::JoinHandle<(bool, Duration)> {
        thread::spawn(move || {
            from_elsewhere(
                |show| {
                    gtk::glib::MainContext::default().invoke(show);
                    true
                },
                question,
                NAME.into(),
                parent,
            )
        })
    }

    /// Runs GTK's loop on this thread until a question dialog is open.
    fn wait_open() -> gtk::MessageDialog {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            settle();
            if let Some(dialog) = open_dialog() {
                return dialog;
            }
            assert!(Instant::now() < until, "the dialog never opened");
        }
    }

    /// Runs GTK's loop until `asking` has its answer, and checks that no
    /// dialog is left.
    fn finish(asking: thread::JoinHandle<(bool, Duration)>) -> (bool, Duration) {
        let until = Instant::now() + Duration::from_secs(10);
        while !asking.is_finished() {
            assert!(Instant::now() < until, "the answer never came");
            settle();
        }
        settle();
        assert!(!any_dialog_left(), "the dialog stays after its answer");
        asking.join().unwrap()
    }

    /// Asks from another thread, and answers on this one (GTK's) with
    /// `answer` once the dialog is open.
    fn ask_from_another_thread(answer: impl Fn(&gtk::MessageDialog)) -> (bool, Duration) {
        let asking = start_asking(question(true), || None);
        let dialog = wait_open();
        thread::sleep(Duration::from_millis(50));
        answer(&dialog);
        finish(asking)
    }

    /// Types `key` in `window` as a user would: the event goes through
    /// GTK's own delivery, which hands keys to a modal dialog's grab, and
    /// its key bindings, which match the key's hardware code.
    fn type_key(window: &impl IsA<gtk::Widget>, key: gdk::keys::Key) {
        use gtk::glib::translate::ToGlibPtr;

        let typed_in = window.as_ref().window().expect("a shown window");
        let display = typed_in.display();
        let code = gdk::Keymap::for_display(&display)
            .expect("a keymap")
            .entries_for_keyval(*key)
            .first()
            .expect("a key for it")
            .keycode();
        let keyboard = display.default_seat().and_then(|seat| seat.keyboard());
        for kind in [gdk::EventType::KeyPress, gdk::EventType::KeyRelease] {
            let mut event = gdk::Event::new(kind);
            event.set_device(keyboard.as_ref());
            let raw: &mut gdk::ffi::GdkEventKey =
                event.downcast_mut::<gdk::EventKey>().unwrap().as_mut();
            raw.window = typed_in.to_glib_full();
            raw.keyval = *key;
            raw.hardware_keycode = u16::try_from(code).unwrap();
            raw.time = gtk::current_event_time();
            gtk::main_do_event(&mut event);
        }
    }

    /// While a question is open, keys typed in another window of the app
    /// (one shown on top, as the quick search window is) or in the window
    /// the dialog belongs to answer nothing, even after the first second:
    /// GTK hands them to the modal dialog, which drops them. Return typed
    /// in the dialog itself still answers.
    fn keys_typed_in_other_windows_answer_nothing() {
        let other = gtk::Window::new(gtk::WindowType::Toplevel);
        other.set_keep_above(true);
        other.show();
        let asking = start_asking(question(true), || {
            let parent = gtk::Window::new(gtk::WindowType::Toplevel);
            parent.show();
            Some(parent)
        });
        let dialog = wait_open();
        let parent = dialog.transient_for().expect("the dialog's parent");
        // Past the first second, where a yes would count.
        thread::sleep(super::super::MIN_ANSWER_TIME);
        for window in [&other, &parent] {
            for key in [key::Return, key::KP_Enter, key::space, key::Escape] {
                type_key(window, key);
                settle();
                assert!(!asking.is_finished(), "{key:?} typed elsewhere answered");
            }
        }
        type_key(&dialog, key::Return);
        assert!(finish(asking).0, "Return typed in the dialog");
        other.close();
        parent.close();
        settle();
    }

    /// The main window gets the dialog only while it has the keyboard
    /// focus: hidden, or with another window focused (the user is elsewhere,
    /// or it is minimized), the dialog is a window of its own.
    fn only_a_focused_window_gets_the_dialog() {
        let just_now = Some(Instant::now());
        let long_ago = Instant::now().checked_sub(KEEP_PARENT_FOR * 2);
        let main = gtk::Window::new(gtk::WindowType::Toplevel);
        assert!(parent_for(main.clone(), None).is_none(), "hidden");
        assert!(parent_for(main.clone(), just_now).is_none(), "hidden");
        main.show();
        main.present();
        settle();
        assert!(main.is_active(), "the display gave the window the focus");
        assert_eq!(parent_for(main.clone(), None).as_ref(), Some(&main));
        let elsewhere = gtk::Window::new(gtk::WindowType::Toplevel);
        elsewhere.show();
        elsewhere.present();
        settle();
        assert!(!main.is_active());
        assert!(parent_for(main.clone(), None).is_none(), "not focused");
        assert!(parent_for(main.clone(), long_ago).is_none(), "not focused");
        // A question asked again at once, or the next in line: the focus
        // is still on its way back from the dialog just answered.
        assert_eq!(parent_for(main.clone(), just_now).as_ref(), Some(&main));
        elsewhere.close();
        main.close();
        settle();
    }

    /// The first second, in which a yes doesn't count, starts when the
    /// dialog shows, not when it was asked for: a main thread kept busy
    /// can't make a dialog seem older than it is.
    fn the_first_second_starts_when_the_dialog_shows() {
        let asking = start_asking(question(true), || None);
        // GTK's thread is busy: the dialog waits to be made.
        thread::sleep(Duration::from_millis(1500));
        let dialog = wait_open();
        button(&dialog, ResponseType::Accept).clicked();
        let (yes, open) = finish(asking);
        assert!(yes && open < super::super::MIN_ANSWER_TIME, "{open:?}");
    }

    fn answers_reach_another_thread() {
        let (yes, open) = ask_from_another_thread(|dialog| {
            button(dialog, ResponseType::Accept).clicked();
        });
        assert!(yes && open >= Duration::from_millis(50));
        assert!(
            !ask_from_another_thread(|dialog| button(dialog, ResponseType::Reject).clicked()).0
        );
        assert!(!ask_from_another_thread(GtkWindowExt::close).0);
        assert!(!ask_from_another_thread(DialogExt::emit_close).0);
        // Destroyed unanswered, as with its parent window.
        assert!(
            !ask_from_another_thread(|dialog| {
                let parent = gtk::Window::new(gtk::WindowType::Toplevel);
                parent.show();
                dialog.set_transient_for(Some(&parent));
                dialog.set_destroy_with_parent(true);
                // Out of the dialog's group, so its modal grab lets the
                // parent's delete event through.
                gtk::WindowGroup::new().add_window(&parent);
                parent.close();
            })
            .0
        );
    }

    /// Two questions asked at once from two threads: one dialog at a time,
    /// the second right after the first is answered, and each answer goes
    /// to the thread that asked it.
    fn two_questions_at_once_take_turns() {
        let ask = |title: &str| {
            start_asking(
                Question {
                    title: title.into(),
                    ..question(true)
                },
                || None,
            )
        };
        let (yes, no) = (ask("Say yes?"), ask("Say no?"));
        let until = Instant::now() + Duration::from_secs(20);
        let mut answered = 0;
        while answered < 2 {
            assert!(Instant::now() < until, "a question never opened");
            settle();
            let open: Vec<gtk::MessageDialog> = gtk::Window::list_toplevels()
                .into_iter()
                .filter_map(|window| window.downcast::<gtk::MessageDialog>().ok())
                .filter(WidgetExt::is_visible)
                .collect();
            assert!(open.len() <= 1, "two questions at once");
            if let Some(dialog) = open.first() {
                let say_yes = dialog.text().as_deref() == Some("Say yes?");
                let answer = if say_yes {
                    ResponseType::Accept
                } else {
                    ResponseType::Reject
                };
                button(dialog, answer).clicked();
                answered += 1;
            }
        }
        assert!(yes.join().unwrap().0);
        assert!(!no.join().unwrap().0);
        settle();
        assert!(!any_dialog_left());
    }

    /// With `SSHKM_DIALOG_SHOTS` set to a folder, saves pictures of the
    /// dialog there to look at (`GTK_THEME=Adwaita:dark` for the dark theme):
    /// a loosening question in Uzbek, the longest language, with either
    /// answer as the default.
    fn pictures_for_review() {
        let Some(folder) = std::env::var_os("SSHKM_DIALOG_SHOTS") else {
            return;
        };
        for act_is_default in [true, false] {
            let question = Question {
                title: "Toʻldirishdan oldin hech qachon soʻralmasinmi?".into(),
                body: "Ombor ochiqligida ulangan brauzerlar loginlarni har doim soʻramasdan \
                       toʻldiradi.\n\nBrauzer kalitlarini nusxalagan dastur ombor ochiqligida \
                       istalgan parolingizni olishi mumkin, siz esa hech qanday savol \
                       koʻrmaysiz.\n\nFaqat bu oʻzgarishni oʻzingiz qilgan boʻlsangiz davom \
                       eting."
                    .into(),
                act: "Oʻzgartirish".into(),
                other: "Bekor qilish".into(),
                act_is_default,
            };
            let dialog = build(&question, NAME, None);
            dialog.set_focus_visible(true);
            dialog.show_all();
            settle();
            let window = dialog.window().unwrap();
            let picture = window
                .pixbuf(0, 0, window.width(), window.height())
                .unwrap();
            let name = if act_is_default {
                "acting-default.png"
            } else {
                "other-default.png"
            };
            picture
                .savev(std::path::Path::new(&folder).join(name), "png", &[])
                .unwrap();
            dialog.close();
            settle();
        }
    }

    fn a_second_question_on_gtks_thread_is_no() {
        let _open = ONE_AT_A_TIME.lock().unwrap();
        assert_eq!(
            here(&question(true), NAME, || None),
            (false, Duration::ZERO)
        );
        assert!(open_dialog().is_none());
    }
}
