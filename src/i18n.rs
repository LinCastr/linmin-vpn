//! Interface language: the system's, or the one from the settings; English when there is
//! no translation. The .slint texts use Slint's bundled translations
//! (`lang/*/LC_MESSAGES/linmin-vpn.po`); messages built in Rust use `tr!`.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Lang {
    En,
    Pt,
    Es,
    Ru,
}

/// What the settings store, in the order of their buttons.
pub const CHOICES: [&str; 5] = ["auto", "en", "pt", "es", "ru"];

static NOW: AtomicU8 = AtomicU8::new(Lang::En as u8);

pub fn now() -> Lang {
    [Lang::En, Lang::Pt, Lang::Es, Lang::Ru][NOW.load(Ordering::Relaxed) as usize]
}

/// From a language code, or a locale such as `pt_BR.UTF-8`.
fn from_locale(locale: &str) -> Lang {
    match locale.get(..2).unwrap_or_default().to_lowercase().as_str() {
        "pt" => Lang::Pt,
        "es" => Lang::Es,
        "ru" => Lang::Ru,
        _ => Lang::En,
    }
}

fn system() -> Lang {
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"].iter().filter_map(|v| std::env::var(v).ok()).find(|v| !v.is_empty());
    from_locale(&locale.unwrap_or_default())
}

/// `choice` is one of [`CHOICES`]. For [`tr!`] only, so it works without a window.
pub fn apply_text(choice: &str) {
    let lang = if CHOICES[1..].contains(&choice) { from_locale(choice) } else { system() };
    NOW.store(lang as u8, Ordering::Relaxed);
}

/// The same for the whole interface. Must run after the first window exists (Slint).
pub fn apply(choice: &str) {
    apply_text(choice);
    let _ = slint::select_bundled_translation(match now() {
        Lang::En => "en",
        Lang::Pt => "pt_BR",
        Lang::Es => "es",
        Lang::Ru => "ru",
    });
}

/// `tr!("Installed: {name}", "Instalado: {name}", "Instalado: {name}", "Установлено: {name}")`:
/// the text in English, Portuguese, Spanish and Russian. Picks the one for the current
/// language and formats it like `format!`.
#[macro_export]
macro_rules! tr {
    ($en:literal, $pt:literal, $es:literal, $ru:literal $(, $($arg:tt)*)?) => {
        match $crate::i18n::now() {
            $crate::i18n::Lang::En => format!($en $(, $($arg)*)?),
            $crate::i18n::Lang::Pt => format!($pt $(, $($arg)*)?),
            $crate::i18n::Lang::Es => format!($es $(, $($arg)*)?),
            $crate::i18n::Lang::Ru => format!($ru $(, $($arg)*)?),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locales() {
        for (locale, lang) in
            [("pt_BR.UTF-8", Lang::Pt), ("es_MX", Lang::Es), ("ru_RU.UTF-8", Lang::Ru), ("C", Lang::En), ("", Lang::En), ("ptx", Lang::Pt)]
        {
            assert_eq!(from_locale(locale), lang, "{locale}");
        }
    }

    /// Slint shows the English text for a missing one, and nobody would notice.
    #[test]
    fn every_text_of_the_window_is_translated() {
        let quoted = |text: &str, before: &str| -> std::collections::BTreeSet<String> {
            text.split(before).skip(1).filter_map(|rest| rest.split('"').next()).filter(|t| !t.is_empty()).map(str::to_string).collect()
        };
        let texts = quoted(include_str!("../ui/app.slint"), "@tr(\"");
        assert!(texts.len() > 100);
        for (lang, po) in [
            ("pt_BR", include_str!("../lang/pt_BR/LC_MESSAGES/linmin-vpn.po")),
            ("es", include_str!("../lang/es/LC_MESSAGES/linmin-vpn.po")),
            ("ru", include_str!("../lang/ru/LC_MESSAGES/linmin-vpn.po")),
        ] {
            assert_eq!(quoted(po, "\nmsgid \""), texts, "{lang}");
            assert_eq!(po.matches("msgstr \"\"").count(), 1, "{lang}: an empty translation");
        }
    }
}
