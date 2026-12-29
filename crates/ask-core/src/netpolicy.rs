// SPDX-License-Identifier: AGPL-3.0-or-later
//! Périmètre réseau autorisé (`ASK_ALLOWED_NETS`).
//!
//! ASK sonde, scanne et ouvre des sessions vers des cibles fournies par
//! l'appelant. Cette liste blanche borne ces cibles au niveau de
//! l'application. Préfixes CIDR séparés par des virgules
//! (`192.0.2.0/24,198.51.100.0/24`). Absente ou vide = aucune restriction
//! (poste d'administration, double-clic). Une entrée illisible est ignorée,
//! jamais interprétée comme « tout autoriser ».

use crate::{Error, Result};
use std::net::Ipv4Addr;
use std::sync::OnceLock;

/// Plages autorisées, (première, dernière) incluses. Vide = tout.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    nets: Vec<(u32, u32)>,
}

impl Policy {
    pub fn parse(raw: &str) -> Policy {
        Policy { nets: raw.split(',').filter_map(|c| parse_cidr(c.trim())).collect() }
    }
    /// Plages en notation CIDR (ou « première-dernière » si non alignée).
    pub fn describe(&self) -> Vec<String> {
        self.nets
            .iter()
            .map(|(lo, hi)| {
                let size = u64::from(*hi) - u64::from(*lo) + 1;
                if size.is_power_of_two() && u64::from(*lo) % size == 0 {
                    format!("{}/{}", Ipv4Addr::from(*lo), 32 - size.trailing_zeros())
                } else {
                    format!("{}-{}", Ipv4Addr::from(*lo), Ipv4Addr::from(*hi))
                }
            })
            .collect()
    }

    pub fn restricted(&self) -> bool {
        !self.nets.is_empty()
    }
    pub fn allows(&self, ip: Ipv4Addr) -> bool {
        if self.nets.is_empty() {
            return true;
        }
        let v = u32::from(ip);
        self.nets.iter().any(|(lo, hi)| v >= *lo && v <= *hi)
    }
}

/// `a.b.c.d/n` (ou IP seule = /32) → (première, dernière).
pub fn parse_cidr(s: &str) -> Option<(u32, u32)> {
    if s.is_empty() {
        return None;
    }
    let (net, bits) = match s.split_once('/') {
        Some((n, b)) => (n, b.trim().parse::<u32>().ok()?),
        None => (s, 32),
    };
    if bits > 32 {
        return None;
    }
    let base = u32::from(net.trim().parse::<Ipv4Addr>().ok()?);
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    Some((base & mask, (base & mask) | !mask))
}

static GLOBAL: OnceLock<Policy> = OnceLock::new();

/// Politique du processus, lue une fois dans l'environnement.
pub fn global() -> &'static Policy {
    GLOBAL.get_or_init(|| Policy::parse(&std::env::var("ASK_ALLOWED_NETS").unwrap_or_default()))
}

pub fn restricted() -> bool {
    global().restricted()
}

pub fn allowed(ip: Ipv4Addr) -> bool {
    global().allows(ip)
}

/// Erreur si `ip` est hors périmètre.
pub fn check(ip: Ipv4Addr) -> Result<()> {
    if allowed(ip) {
        Ok(())
    } else {
        Err(Error::forbidden(format!("cible {ip} hors du périmètre autorisé (ASK_ALLOWED_NETS)")))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn describe_cidrs() {
        let p = Policy::parse("198.18.0.0/16, 192.0.2.7, 0.0.0.0/0");
        assert_eq!(p.describe(), vec!["198.18.0.0/16", "192.0.2.7/32", "0.0.0.0/0"]);
    }

    use super::*;

    #[test]
    fn cidr_bounds() {
        assert_eq!(
            parse_cidr("192.0.2.0/24"),
            Some((u32::from(Ipv4Addr::new(192, 0, 2, 0)), u32::from(Ipv4Addr::new(192, 0, 2, 255))))
        );
        assert_eq!(parse_cidr("198.18.0.7"), Some((0xc612_0007, 0xc612_0007)));
        assert_eq!(parse_cidr("192.0.2.0/33"), None);
        assert_eq!(parse_cidr("pas-une-ip/24"), None);
        assert_eq!(parse_cidr(""), None);
        assert_eq!(parse_cidr("0.0.0.0/0"), Some((0, u32::MAX)));
    }

    #[test]
    fn policy_filters() {
        let p = Policy::parse("198.51.100.0/25, nimporte, 203.0.113.9");
        assert!(p.restricted());
        assert!(p.allows("198.51.100.127".parse().unwrap()));
        assert!(!p.allows("198.51.100.128".parse().unwrap()));
        assert!(p.allows("203.0.113.9".parse().unwrap()));
        assert!(!p.allows("203.0.113.10".parse().unwrap()));
        let open = Policy::parse("");
        assert!(!open.restricted() && open.allows("192.0.2.1".parse().unwrap()));
        // Entrée illisible seule : pas d'élargissement implicite, mais pas de
        // restriction non plus (liste vide).
        assert!(!Policy::parse("xyz").restricted());
    }
}
