// SPDX-License-Identifier: AGPL-3.0-or-later
//! Constructeur d'une adresse MAC (OUI IEEE) depuis le fichier `manuf` de
//! Wireshark posé dans le dossier de données. Gère /24, /28 (MA-M), /36 (MA-S).
//! La MAC ne donne que le constructeur, jamais le modèle.

use crate::download;
use crate::Result;
use serde::Serialize;
use std::sync::{OnceLock, RwLock};

#[derive(Default)]
pub struct OuiDb {
    /// (préfixe 48 bits cadré à gauche, bits de masque, constructeur), masque décroissant.
    entries: Vec<(u64, u8, String)>,
}

static OUI: OnceLock<RwLock<OuiDb>> = OnceLock::new();

fn store() -> &'static RwLock<OuiDb> {
    OUI.get_or_init(|| RwLock::new(OuiDb::from_entries(load_file())))
}

impl OuiDb {
    pub fn from_entries(mut entries: Vec<(u64, u8, String)>) -> OuiDb {
        entries.sort_by_key(|e| std::cmp::Reverse(e.1));
        OuiDb { entries }
    }
    pub fn lookup(&self, addr: u64) -> Option<String> {
        self.entries.iter().find(|(prefix, mask, _)| {
            let shift = 48 - u32::from(*mask);
            (addr >> shift) == (prefix >> shift)
        }).map(|e| e.2.clone())
    }
}

pub fn count() -> usize {
    store().read().unwrap_or_else(|e| e.into_inner()).entries.len()
}

pub fn lookup_mac(mac: &str) -> Option<String> {
    let addr = parse_mac(mac)?;
    store().read().unwrap_or_else(|e| e.into_inner()).lookup(addr)
}

pub fn reload() {
    let db = OuiDb::from_entries(load_file());
    *store().write().unwrap_or_else(|e| e.into_inner()) = db;
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub count: usize,
    pub age: Option<u64>,
}

pub fn status() -> Status {
    Status { count: count(), age: db_age_days() }
}

/// MAC texte → entier 48 bits cadré à gauche (≥ 3 octets requis).
pub fn parse_mac(mac: &str) -> Option<u64> {
    let mut octets = [0u8; 6];
    let mut n = 0;
    for part in mac.split([':', '-', '.']).map(str::trim).filter(|p| !p.is_empty()) {
        for chunk in part.as_bytes().chunks(2) {
            if n >= 6 {
                break;
            }
            octets[n] = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
            n += 1;
        }
    }
    (n >= 3).then(|| octets.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
}

fn load_file() -> Vec<(u64, u8, String)> {
    for dir in download::data_dirs() {
        for name in ["manuf", "manuf.txt"] {
            if let Ok(content) = std::fs::read_to_string(dir.join(name)) {
                return parse_manuf(&content);
            }
        }
    }
    Vec::new()
}

/// Format `manuf` : `PREFIXE<TAB>court<TAB>long`, `#` = commentaire.
pub fn parse_manuf(content: &str) -> Vec<(u64, u8, String)> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|line| {
            let mut cols = line.split('\t').filter(|c| !c.is_empty());
            let prefix = cols.next()?;
            let short = cols.next().unwrap_or("").trim();
            let long = cols.next().unwrap_or("").trim();
            let vendor = if long.is_empty() { short } else { long };
            if vendor.is_empty() {
                return None;
            }
            let (mac, mask) = match prefix.split_once('/') {
                Some((m, bits)) => (m, bits.trim().parse::<u8>().unwrap_or(24)),
                None => (prefix, 24),
            };
            Some((parse_mac(mac)?, mask.min(48), vendor.to_string()))
        })
        .collect()
}

pub fn db_age_days() -> Option<u64> {
    download::data_dirs().iter().find_map(|d| download::age_days(&d.join("manuf")))
}

/// Télécharge le fichier `manuf` de Wireshark et recharge.
pub fn update() -> Result<String> {
    const URL: &str = "https://www.wireshark.org/download/automated/data/manuf";
    download::fetch_to(URL, &download::target_dir().join("manuf"), false)?;
    reload();
    Ok(format!("Base constructeurs mise à jour : {} entrées OUI.", count()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(s: &str) -> OuiDb {
        OuiDb::from_entries(parse_manuf(s))
    }

    #[test]
    fn oui24_and_masks() {
        let d = db("00:00:5E\tIANA\tICANN, IANA Department\n# commentaire\n8C:1F:64:90:00:00/28\tBloc\tBloc MA-M\n");
        assert_eq!(d.lookup(parse_mac("00:00:5e:00:53:01").unwrap()).as_deref(), Some("ICANN, IANA Department"));
        assert_eq!(d.lookup(parse_mac("00:00:5f:00:00:00").unwrap()), None);
        assert_eq!(d.lookup(parse_mac("8c:1f:64:91:23:45").unwrap()).as_deref(), Some("Bloc MA-M"));
        assert_eq!(d.lookup(parse_mac("8c:1f:64:a0:00:00").unwrap()), None);
        assert_eq!(d.lookup(parse_mac("0000.5e00.5301").unwrap()).as_deref(), Some("ICANN, IANA Department"));
        assert_eq!(parse_mac("zz:00:00"), None);
        assert_eq!(parse_mac("00:01"), None);
    }
}
