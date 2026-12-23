//! Interface language: English by default, Brazilian Portuguese when the system (or the
//! user, in Settings) asks for it. The .slint texts use Slint's bundled translations
//! (lang/pt_BR/LC_MESSAGES/linex-mods.po); messages built in Rust use `tr!`.

use std::sync::atomic::{AtomicBool, Ordering};

static PT: AtomicBool = AtomicBool::new(false);

pub fn is_pt() -> bool {
    PT.load(Ordering::Relaxed)
}

pub fn system_is_pt() -> bool {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|v| !v.is_empty())
        .is_some_and(|v| v.to_lowercase().starts_with("pt"))
}

/// `choice`: "auto", "en" or "pt". For [`tr!`] only, so it works without a window.
pub fn apply_text(choice: &str) {
    let pt = match choice {
        "pt" => true,
        "en" => false,
        _ => system_is_pt(),
    };
    PT.store(pt, Ordering::Relaxed);
}

/// The same for the whole interface. Must run after the first window exists (Slint).
pub fn apply(choice: &str) {
    apply_text(choice);
    let _ = slint::select_bundled_translation(if is_pt() { "pt_BR" } else { "en" });
}

/// `tr!("Installed: {name}", "Instalado: {name}")`: picks the text for the current
/// language and formats it like `format!`.
#[macro_export]
macro_rules! tr {
    ($en:literal, $pt:literal $(,)?) => {
        if $crate::i18n::is_pt() { format!($pt) } else { format!($en) }
    };
    ($en:literal, $pt:literal, $($arg:tt)*) => {
        if $crate::i18n::is_pt() { format!($pt, $($arg)*) } else { format!($en, $($arg)*) }
    };
}
