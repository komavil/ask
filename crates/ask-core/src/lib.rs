// SPDX-License-Identifier: AGPL-3.0-or-later
//! ASK core — toute la logique métier, sans HTTP.
//!
//! Chaque fonction prend des paramètres déjà typés (le serveur valide les
//! entrées avec [`validate`]) et renvoie des structures `Serialize`. Les
//! traitements longs émettent leurs résultats au fil de l'eau via un
//! [`stream::Sink`] : le serveur les convertit en Server-Sent Events, la CLI
//! les imprime.

pub mod ad;
pub mod config;
pub mod deploy;
pub mod dhcp;
pub mod discover;
pub mod download;
pub mod error;
pub mod geoip;
pub mod journal;
pub mod lldp;
pub mod loopcheck;
pub mod mail;
pub mod net;
pub mod netdiag;
pub mod netmap;
pub mod netpolicy;
pub mod oem;
pub mod oui;
pub mod ping;
pub mod portcheck;
pub mod privilege;
pub mod proc;
pub mod report;
pub mod revert;
pub mod scheduler;
pub mod service;
pub mod share;
pub mod snmp;
pub mod snmpscan;
pub mod stream;
pub mod trace;
pub mod update;
pub mod validate;
#[cfg(windows)]
pub mod win;

pub use ask_msg::{dec, msg, Lang, Msg};
pub use error::{Error, ErrorKind, Result};

/// Version du produit (workspace).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
