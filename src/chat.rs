//! The chat page: the messages of a network or of one person, read again every
//! second while somebody looks at them.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use linmin_ipc::{ChatWith, Fault, Message, Request};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::desktop::{AppWindow, ChatLine};
use crate::{backend, tr};

/// Whether the window is on screen. Asking for messages marks them as read, so
/// nobody asks while it is in the tray.
pub static WATCHED: AtomicBool = AtomicBool::new(true);

/// Counts up to end the page that is open.
static TURN: AtomicU64 = AtomicU64::new(0);
static OPEN: Mutex<Option<ChatWith>> = Mutex::new(None);

pub fn connect(ui: &AppWindow) {
    let weak = ui.as_weak();
    ui.on_open_chat(move |network, id, name| {
        let with = if network { id.parse().map(ChatWith::Network).ok() } else { id.parse().map(ChatWith::Node).ok() };
        if let (Some(ui), Some(with)) = (weak.upgrade(), with) {
            open(&ui, with, name);
        }
    });
    let weak = ui.as_weak();
    ui.on_close_chat(move || {
        TURN.fetch_add(1, Ordering::Relaxed);
        weak.unwrap().set_show_chat(false);
    });
    let weak = ui.as_weak();
    ui.on_send_chat(move |text| {
        let Some(with) = *OPEN.lock().unwrap() else { return };
        let ui = weak.unwrap();
        let text = text.trim().to_string();
        if text.is_empty() {
            return;
        }
        ui.set_chat_sending(true);
        let (weak, turn) = (ui.as_weak(), TURN.load(Ordering::Relaxed));
        std::thread::spawn(move || {
            let result = backend::send(&Request::SendChat { with, text }).and_then(|()| backend::chat(with));
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_chat_sending(false);
                if TURN.load(Ordering::Relaxed) == turn {
                    if result.is_ok() {
                        ui.set_chat_text(SharedString::new());
                    }
                    show(&ui, result);
                }
            });
        });
    });
}

fn open(ui: &AppWindow, with: ChatWith, name: SharedString) {
    let turn = TURN.fetch_add(1, Ordering::Relaxed) + 1;
    *OPEN.lock().unwrap() = Some(with);
    ui.set_chat_name(name);
    ui.set_chat_text(SharedString::new());
    ui.set_chat_note(SharedString::new());
    ui.set_chat_lines(ModelRc::default());
    ui.set_show_chat(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let mut last = None;
        while TURN.load(Ordering::Relaxed) == turn {
            if WATCHED.load(Ordering::Relaxed) {
                let now = backend::chat(with);
                if last.as_ref() != Some(&now) {
                    last = Some(now.clone());
                    let _ = weak.upgrade_in_event_loop(move |ui: AppWindow| {
                        if TURN.load(Ordering::Relaxed) == turn {
                            show(&ui, now);
                        }
                    });
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

fn show(ui: &AppWindow, result: Result<Vec<Message>, Fault>) {
    match result {
        Ok(messages) => {
            ui.set_chat_note(if messages.is_empty() { tr!(
                "No messages yet",
                "Nenhuma mensagem ainda",
                "Aún no hay mensajes",
                "Сообщений пока нет",
                "Aucun message pour l'instant",
                "Noch keine Nachrichten"
            ) } else { String::new() }.into());
            ui.set_chat_lines(ModelRc::new(VecModel::from(lines(&messages))));
        }
        // What was read stays on the page.
        Err(f) => ui.set_chat_note(backend::describe(&f).into()),
    }
}

fn lines(messages: &[Message]) -> Vec<ChatLine> {
    let mut previous: Option<&Message> = None;
    messages
        .iter()
        .map(|m| {
            // A name again after a while, for the time beside it.
            let follows = previous
                .is_some_and(|p| p.mine == m.mine && p.author == m.author && (m.time - p.time).abs() < 5 * 60);
            previous = Some(m);
            let author = match m {
                _ if follows => String::new(),
                m if m.mine => tr!("You", "Você", "Tú", "Вы", "Vous", "Du"),
                m if m.author.is_empty() => tr!("Someone", "Alguém", "Alguien", "Кто-то", "Quelqu'un", "Jemand"),
                m => m.author.clone(),
            };
            ChatLine { author: author.into(), time: when(m.time).into(), text: m.text.as_str().into(), mine: m.mine }
        })
        .collect()
}

/// The hour, and the day when it is not today, on this computer's clock.
fn when(time: i64) -> String {
    let local = |t: i64| -> Option<libc::tm> {
        let mut out = std::mem::MaybeUninit::<libc::tm>::uninit();
        let done = unsafe { libc::localtime_r(&t, out.as_mut_ptr()) };
        (!done.is_null()).then(|| unsafe { out.assume_init() })
    };
    let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs() as i64);
    let (Some(t), Some(today)) = (local(time).filter(|_| time > 0), local(now)) else { return String::new() };
    let (hour, minute, day, month) = (t.tm_hour, t.tm_min, t.tm_mday, t.tm_mon + 1);
    if (t.tm_year, t.tm_yday) == (today.tm_year, today.tm_yday) {
        format!("{hour:02}:{minute:02}")
    } else {
        tr!(
            "{month:02}-{day:02} {hour:02}:{minute:02}",
            "{day:02}/{month:02} {hour:02}:{minute:02}",
            "{day:02}/{month:02} {hour:02}:{minute:02}",
            "{day:02}.{month:02} {hour:02}:{minute:02}",
            "{day:02}/{month:02} {hour:02}:{minute:02}",
            "{day:02}.{month:02}. {hour:02}:{minute:02}"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_shows_once_for_messages_in_a_row() {
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64;
        let message = |author: &str, mine, time| Message { id: 0, author: author.into(), mine, time, text: "oi".into() };
        let all = lines(&[
            message("ANA", false, now - 900),
            message("ANA", false, now - 890),
            message("ANA", false, now - 60),
            message("", true, now),
            message("", false, 0),
        ]);
        let named: Vec<bool> = all.iter().map(|l| !l.author.is_empty()).collect();
        assert_eq!(named, [true, false, true, true, true]);
        assert_eq!(all[3].time.len(), 5);
        assert_eq!(all[4].time, "");
    }
}
