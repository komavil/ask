// SPDX-License-Identifier: AGPL-3.0-or-later
//! ASK 2 — interface web en Rust (Leptos, rendu côté client en WebAssembly), servie par le binaire `ask`.
//!
//! Même charte que la maquette validée (`docs/ui/maquette/`), thèmes clair et sombre. Tout passe par l'API JSON
//! et les flux Server-Sent Events du serveur (`docs/api.md`) ; aucune ressource externe, aucun script en ligne.
//! La logique pure (`model`, `maj`, `i18n`, `sample`) se teste en natif ; l'interface n'est compilée que pour wasm32.

pub mod i18n;
pub mod maj;
pub mod model;
pub mod sample;

#[cfg(target_arch = "wasm32")]
pub mod api;
#[cfg(target_arch = "wasm32")]
pub mod state;
#[cfg(target_arch = "wasm32")]
pub mod ui;

#[cfg(target_arch = "wasm32")]
mod boot {
    use crate::i18n::{set_lang, t, Lang, LANG_KEY};
    use crate::state::{self, app};
    use wasm_bindgen::prelude::*;

    /// Point d'entrée appelé par le module JavaScript généré (wasm-bindgen).
    #[wasm_bindgen(start)]
    pub fn start() {
        // Panique → message lisible dans la console (sinon « unreachable » seul).
        std::panic::set_hook(Box::new(|info| {
            web_sys::console::error_1(&format!("ASK : {info}").into());
        }));
        let win = web_sys::window().expect("window");
        let nav = win.navigator().language().unwrap_or_default();
        let l = Lang::detect(state::ls_get(LANG_KEY).as_deref(), &nav);
        set_lang(l);
        let doc = win.document().expect("document");
        if let Some(html) = doc.document_element() {
            let _ = html.set_attribute("lang", l.code());
        }
        doc.set_title(&format!("ASK — {}", t("Admin Survival Kit")));
        if let Some(b) = doc.get_element_by_id("boot") {
            b.remove();
        }
        // Montage d'abord : il prépare l'exécuteur des tâches asynchrones utilisé par les premières requêtes.
        leptos::mount::mount_to_body(crate::ui::App);
        state::init(app());
    }
}
