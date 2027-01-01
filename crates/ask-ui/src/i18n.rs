// SPDX-License-Identifier: AGPL-3.0-or-later
//! Textes de l'interface (français / anglais).
//!
//! La clé est le texte français ; `i18n_en.json` donne sa traduction anglaise (objet `{"français": "english"}`).
//! Un test (`tests/i18n.rs`) vérifie que chaque littéral passé à `t("…")` / `tp("…", …)` a sa traduction, avec
//! les mêmes paramètres `{…}`. Les sorties des commandes système, les IP, MAC et commandes ne sont jamais traduites.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::OnceLock;

static EN_JSON: &str = include_str!("i18n_en.json");

/// Clé de stockage local de la langue choisie.
pub const LANG_KEY: &str = "ask.lang";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Fr,
    En,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::Fr => "fr",
            Lang::En => "en",
        }
    }

    /// Langue mémorisée, sinon celle du navigateur (français si `fr…`, anglais sinon).
    pub fn detect(stored: Option<&str>, navigator: &str) -> Lang {
        match stored {
            Some("fr") => Lang::Fr,
            Some("en") => Lang::En,
            _ if navigator.to_ascii_lowercase().starts_with("fr") => Lang::Fr,
            _ if navigator.is_empty() => Lang::Fr,
            _ => Lang::En,
        }
    }
}

/// Dictionnaire français → anglais.
pub fn dictionary() -> &'static HashMap<String, String> {
    static D: OnceLock<HashMap<String, String>> = OnceLock::new();
    D.get_or_init(|| serde_json::from_str(EN_JSON).expect("i18n_en.json valide"))
}

thread_local! {
    static LANG: Cell<Lang> = const { Cell::new(Lang::Fr) };
}

/// Langue de l'interface (fixée au démarrage ; changer de langue recharge la page).
pub fn lang() -> Lang {
    LANG.with(Cell::get)
}

pub fn set_lang(l: Lang) {
    LANG.with(|c| c.set(l));
}

pub fn translate_in(l: Lang, fr: &str) -> String {
    match l {
        Lang::Fr => fr.to_string(),
        Lang::En => dictionary().get(fr).cloned().unwrap_or_else(|| fr.to_string()),
    }
}

/// Textes du moteur d'une réponse, dans la langue de l'interface.
pub fn localize(v: &mut serde_json::Value) {
    ask_msg::localize(v, if lang() == Lang::En { ask_msg::Lang::En } else { ask_msg::Lang::Fr });
}

/// Texte dans la langue de l'interface.
pub fn t(fr: &str) -> String {
    translate_in(lang(), fr)
}

/// Remplace les paramètres `{nom}`.
pub fn format(s: &str, params: &[(&str, String)]) -> String {
    let mut out = s.to_string();
    for (k, v) in params {
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}

/// Texte avec paramètres `{nom}`.
pub fn tp(fr: &str, params: &[(&str, String)]) -> String {
    format(&t(fr), params)
}

/// Nombre entier avec séparateur de milliers (espace fine insécable en français, virgule en anglais).
pub fn int_in(l: Lang, v: i64) -> String {
    let neg = v < 0;
    let digits = v.unsigned_abs().to_string();
    let sep = if l == Lang::Fr { "\u{202f}" } else { "," };
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push_str(sep);
        }
        out.push(c);
    }
    if neg {
        format!("-{out}")
    } else {
        out
    }
}

pub fn int(v: i64) -> String {
    int_in(lang(), v)
}

/// Décimal à `dec` chiffres (virgule en français).
pub fn dec_in(l: Lang, v: f64, dec: usize) -> String {
    let s = format!("{v:.dec$}");
    if l == Lang::Fr {
        s.replace('.', ",")
    } else {
        s
    }
}

pub fn dec(v: f64, d: usize) -> String {
    dec_in(lang(), v, d)
}

/// Latence : « 0,8 ms », « 14 ms » (≥ 10 ms sans décimale).
pub fn ms(v: f64) -> String {
    if v < 10.0 {
        format!("{} ms", dec(v, 1))
    } else {
        format!("{} ms", dec(v, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_and_numbers() {
        assert_eq!(Lang::detect(Some("en"), "fr-FR"), Lang::En);
        assert_eq!(Lang::detect(None, "fr-CA"), Lang::Fr);
        assert_eq!(Lang::detect(None, "de-DE"), Lang::En);
        assert_eq!(int_in(Lang::Fr, 1473), "1\u{202f}473");
        assert_eq!(int_in(Lang::En, 3104552), "3,104,552");
        assert_eq!(int_in(Lang::En, -12), "-12");
        assert_eq!(dec_in(Lang::Fr, 8.523, 2), "8,52");
        assert_eq!(format("{n} / {t}", &[("n", "1".into()), ("t", "7".into())]), "1 / 7");
        assert_eq!(translate_in(Lang::En, "texte inconnu de test"), "texte inconnu de test");
    }
}
