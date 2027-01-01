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
    Fr,
    De,
}

/// What the settings store, in the order of the menu.
pub const CHOICES: [&str; 7] = ["auto", "en", "pt", "es", "ru", "fr", "de"];

static NOW: AtomicU8 = AtomicU8::new(Lang::En as u8);

pub fn now() -> Lang {
    [Lang::En, Lang::Pt, Lang::Es, Lang::Ru, Lang::Fr, Lang::De][NOW.load(Ordering::Relaxed) as usize]
}

/// From a language code, or a locale such as `pt_BR.UTF-8`.
fn from_locale(locale: &str) -> Lang {
    match locale.get(..2).unwrap_or_default().to_lowercase().as_str() {
        "pt" => Lang::Pt,
        "es" => Lang::Es,
        "ru" => Lang::Ru,
        "fr" => Lang::Fr,
        "de" => Lang::De,
        _ => Lang::En,
    }
}

fn system() -> Lang {
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"].iter().filter_map(|v| std::env::var(v).ok()).find(|v| !v.is_empty());
    let locale = locale.unwrap_or_else(|| {
        if !cfg!(target_os = "macos") {
            return String::new();
        }
        // Programs started from the Finder get no locale in their environment.
        let asked = std::process::Command::new("defaults").args(["read", "-g", "AppleLocale"]).output();
        asked.map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string()).unwrap_or_default()
    });
    from_locale(&locale)
}

/// `choice` is one of [`CHOICES`]. For [`tr!`] only, so it works without a window.
pub fn apply_text(choice: &str) {
    let lang = if CHOICES[1..].contains(&choice) { from_locale(choice) } else { system() };
    NOW.store(lang as u8, Ordering::Relaxed);
}

/// The same for the whole interface. Must run after the first window exists (Slint).
#[cfg(feature = "desktop")]
pub fn apply(choice: &str) {
    apply_text(choice);
    let _ = slint::select_bundled_translation(match now() {
        Lang::En => "en",
        Lang::Pt => "pt_BR",
        Lang::Es => "es",
        Lang::Ru => "ru",
        Lang::Fr => "fr",
        Lang::De => "de",
    });
}

/// `tr!("Installed: {name}", "Instalado: {name}", "Instalado: {name}", "Установлено: {name}",
/// "Installé : {name}", "Installiert: {name}")`: the text in English, Portuguese, Spanish,
/// Russian, French and German. Picks the one for the current language and formats it like
/// `format!`. French has a no-break space before `:`, `;`, `?`, `!` and `%`.
#[macro_export]
macro_rules! tr {
    ($en:literal, $pt:literal, $es:literal, $ru:literal, $fr:literal, $de:literal $(, $($arg:tt)*)?) => {
        match $crate::i18n::now() {
            $crate::i18n::Lang::En => format!($en $(, $($arg)*)?),
            $crate::i18n::Lang::Pt => format!($pt $(, $($arg)*)?),
            $crate::i18n::Lang::Es => format!($es $(, $($arg)*)?),
            $crate::i18n::Lang::Ru => format!($ru $(, $($arg)*)?),
            $crate::i18n::Lang::Fr => format!($fr $(, $($arg)*)?),
            $crate::i18n::Lang::De => format!($de $(, $($arg)*)?),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locales() {
        for (locale, lang) in [
            ("pt_BR.UTF-8", Lang::Pt),
            ("es_MX", Lang::Es),
            ("ru_RU.UTF-8", Lang::Ru),
            ("fr_CA.UTF-8", Lang::Fr),
            ("de_AT", Lang::De),
            ("C", Lang::En),
            ("", Lang::En),
            ("ptx", Lang::Pt),
        ] {
            assert_eq!(from_locale(locale), lang, "{locale}");
        }
    }

    /// The menu in the settings picks by position.
    #[test]
    fn choices() {
        let mut names = "@tr(\"System\")".to_string();
        for (choice, lang) in CHOICES[1..].iter().zip([Lang::En, Lang::Pt, Lang::Es, Lang::Ru, Lang::Fr, Lang::De]) {
            assert_eq!(from_locale(choice), lang, "{choice}");
            let name = match lang {
                Lang::En => "English",
                Lang::Pt => "Português",
                Lang::Es => "Español",
                Lang::Ru => "Русский",
                Lang::Fr => "Français",
                Lang::De => "Deutsch",
            };
            names += &format!(", \"{name}\"");
        }
        assert!(include_str!("../ui/app.slint").contains(&format!("language-names: [{names}];")));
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
            ("en", include_str!("../lang/en/LC_MESSAGES/linmin-vpn.po")),
            ("pt_BR", include_str!("../lang/pt_BR/LC_MESSAGES/linmin-vpn.po")),
            ("es", include_str!("../lang/es/LC_MESSAGES/linmin-vpn.po")),
            ("ru", include_str!("../lang/ru/LC_MESSAGES/linmin-vpn.po")),
            ("fr", include_str!("../lang/fr/LC_MESSAGES/linmin-vpn.po")),
            ("de", include_str!("../lang/de/LC_MESSAGES/linmin-vpn.po")),
        ] {
            assert_eq!(quoted(po, "\nmsgid \""), texts, "{lang}");
            assert_eq!(po.matches("msgstr \"\"").count(), 1, "{lang}: an empty translation");
        }
    }
}
