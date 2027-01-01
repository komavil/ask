// SPDX-License-Identifier: AGPL-3.0-or-later
//! Erreur métier unique. Le `kind` permet au serveur de choisir le code HTTP
//! sans analyser le texte du message.

use crate::{msg, Msg};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Entrée refusée par la validation (HTTP 400).
    Invalid,
    /// Cible hors du périmètre `ASK_ALLOWED_NETS` (HTTP 403).
    Forbidden,
    /// Fonction indisponible sur cette plateforme (HTTP 501).
    Unsupported,
    /// Ressource absente (HTTP 404).
    NotFound,
    /// Délai dépassé (HTTP 504).
    Timeout,
    /// Échec d'exécution (HTTP 502).
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: Msg,
}

impl Error {
    pub fn new(kind: ErrorKind, message: impl Into<Msg>) -> Self {
        Error { kind, message: message.into() }
    }
    pub fn invalid(m: impl Into<Msg>) -> Self {
        Self::new(ErrorKind::Invalid, m)
    }
    pub fn forbidden(m: impl Into<Msg>) -> Self {
        Self::new(ErrorKind::Forbidden, m)
    }
    pub fn unsupported(m: impl Into<Msg>) -> Self {
        Self::new(ErrorKind::Unsupported, m)
    }
    pub fn not_found(m: impl Into<Msg>) -> Self {
        Self::new(ErrorKind::NotFound, m)
    }
    pub fn timeout(m: impl Into<Msg>) -> Self {
        Self::new(ErrorKind::Timeout, m)
    }
    pub fn failed(m: impl Into<Msg>) -> Self {
        Self::new(ErrorKind::Failed, m)
    }
    /// Code court, stable, pour les clients de l'API.
    pub fn code(&self) -> &'static str {
        match self.kind {
            ErrorKind::Invalid => "invalid_input",
            ErrorKind::Forbidden => "forbidden_target",
            ErrorKind::Unsupported => "unsupported",
            ErrorKind::NotFound => "not_found",
            ErrorKind::Timeout => "timeout",
            ErrorKind::Failed => "failed",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.message.fmt(f)
    }
}

impl std::error::Error for Error {}

/// Erreur citée dans un autre message : elle garde son code, donc sa langue.
impl ask_msg::Arg for Error {
    fn arg(self) -> serde_json::Value {
        self.message.arg()
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        let kind = match e.kind() {
            std::io::ErrorKind::TimedOut => ErrorKind::Timeout,
            std::io::ErrorKind::NotFound => ErrorKind::NotFound,
            _ => ErrorKind::Failed,
        };
        // erreur d'ASK transportée par `io::Error::other` : son message garde son code
        match e.get_ref().and_then(|x| x.downcast_ref::<Error>()) {
            Some(x) => Error::new(kind, x.message.clone()),
            None => Error::new(kind, e.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Message uniforme des fonctions réservées à Windows.
pub fn windows_only(what: impl Into<Msg>) -> Error {
    Error::unsupported(msg!("common.windows_only", what = what.into()))
}
