// SPDX-License-Identifier: AGPL-3.0-or-later
//! Émission d'événements au fil de l'eau (flux en direct).
//!
//! Un traitement long reçoit un `&mut dyn Sink` et y pousse des événements
//! nommés portant une valeur JSON. `emit` renvoie `false` quand le
//! destinataire est parti (bouton Stop, onglet fermé, client trop lent) : le
//! traitement DOIT alors s'arrêter.

use crate::Msg;
use serde_json::{json, Value};

pub trait Sink {
    fn emit(&mut self, event: &str, data: Value) -> bool;

    /// Ligne de texte brut (sortie d'outil, message d'état).
    fn line(&mut self, text: &Msg) -> bool {
        self.emit("line", json!({ "text": text }))
    }
}

impl<F: FnMut(&str, Value) -> bool> Sink for F {
    fn emit(&mut self, event: &str, data: Value) -> bool {
        self(event, data)
    }
}

/// Collecteur en mémoire (tests, rapports).
#[derive(Default, Debug)]
pub struct Collect(pub Vec<(String, Value)>);

impl Sink for Collect {
    fn emit(&mut self, event: &str, data: Value) -> bool {
        self.0.push((event.to_string(), data));
        true
    }
}
