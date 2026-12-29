// SPDX-License-Identifier: AGPL-3.0-or-later
//! Résolution de noms, IP locale, formatage — utilitaires réseau communs.

use crate::{netpolicy, Error, Result};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket};

/// Résout un nom ou une IP en IPv4 (la première trouvée). IPv4 uniquement.
pub fn resolve(host: &str) -> Result<Ipv4Addr> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let addrs = (host, 0u16)
        .to_socket_addrs()
        .map_err(|e| Error::not_found(format!("« {host} » : résolution impossible ({e})")))?;
    for a in addrs {
        if let IpAddr::V4(v4) = a.ip() {
            return Ok(v4);
        }
    }
    Err(Error::not_found(format!("« {host} » : aucune adresse IPv4 (IPv6 non géré)")))
}

/// Résout ET vérifie le périmètre autorisé. Point de passage unique de toutes
/// les sondes (ping, traceroute, port, SNMP, SSH, « où ça bloque »).
pub fn resolve_target(host: &str) -> Result<Ipv4Addr> {
    let ip = resolve(host)?;
    netpolicy::check(ip)?;
    Ok(ip)
}

/// Résolution inverse (PTR) via le résolveur système ; `None` si absente.
#[cfg(unix)]
pub fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    use libc::{getnameinfo, sockaddr, sockaddr_in, socklen_t, AF_INET, NI_NAMEREQD};
    // SAFETY: sockaddr_in initialisée à zéro puis remplie ; tampon de sortie
    // de taille connue ; getnameinfo écrit une chaîne terminée par NUL.
    unsafe {
        let mut sa: sockaddr_in = std::mem::zeroed();
        sa.sin_family = AF_INET as libc::sa_family_t;
        sa.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
        let mut host = [0 as libc::c_char; 256];
        let r = getnameinfo(
            &sa as *const sockaddr_in as *const sockaddr,
            std::mem::size_of::<sockaddr_in>() as socklen_t,
            host.as_mut_ptr(),
            host.len() as socklen_t,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD,
        );
        if r != 0 {
            return None;
        }
        std::ffi::CStr::from_ptr(host.as_ptr()).to_str().ok().map(str::to_string)
    }
}

#[cfg(windows)]
pub fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    crate::win::reverse_dns(ip)
}

/// IPv4 locale utilisée pour sortir (aucun paquet émis : `connect` UDP ne fait
/// que choisir la route). Repli sur la première interface non bouclée.
pub fn local_ipv4() -> Option<Ipv4Addr> {
    // Destination documentaire (RFC 5737) : seule la table de routage compte.
    let via_route = UdpSocket::bind("0.0.0.0:0").ok().and_then(|s| {
        s.connect("192.0.2.1:9").ok()?;
        match s.local_addr().ok()?.ip() {
            IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
            _ => None,
        }
    });
    via_route.or_else(first_iface_ipv4)
}

#[cfg(unix)]
fn first_iface_ipv4() -> Option<Ipv4Addr> {
    crate::discover::iface_ipv4s().into_iter().map(|(_, ip, _)| ip).find(|ip| !ip.is_loopback())
}
#[cfg(windows)]
fn first_iface_ipv4() -> Option<Ipv4Addr> {
    None
}

/// Une réponse de [`lookup`].
#[derive(Debug, Clone, serde::Serialize, PartialEq)]
pub struct DnsAnswer {
    /// `A` | `AAAA` | `PTR`
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub value: String,
    /// Nom renvoyé par la résolution inverse de `value` (A) ou IP du nom (PTR).
    pub back: Option<String>,
    /// Aller-retour cohérent ; `None` = non vérifiable.
    pub consistent: Option<bool>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DnsLookup {
    pub query: String,
    /// `name` | `ip`
    pub kind: &'static str,
    pub elapsed_ms: f64,
    pub answers: Vec<DnsAnswer>,
}

fn norm_name(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Cohérence aller-retour : le PTR désigne le nom demandé (nom complet, ou
/// nom court égal au premier label de l'autre).
pub fn names_match(a: &str, b: &str) -> bool {
    let (a, b) = (norm_name(a), norm_name(b));
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a == b || (!a.contains('.') && b.split('.').next() == Some(a.as_str())) || (!b.contains('.') && a.split('.').next() == Some(b.as_str()))
}

/// Résolution par le résolveur du système : un nom → A (+ PTR de retour) et
/// AAAA ; une IPv4 → PTR (+ A de retour). Pas de sonde : aucune vérification
/// de périmètre (`ASK_ALLOWED_NETS`) n'est nécessaire.
pub fn lookup(q: &str) -> Result<DnsLookup> {
    let q = q.trim().trim_start_matches('[').trim_end_matches(']').to_string();
    let t0 = std::time::Instant::now();
    let mut answers = Vec::new();
    let kind;
    if let Ok(ip) = q.parse::<Ipv4Addr>() {
        kind = "ip";
        if let Some(name) = reverse_dns(ip) {
            let fwd: Vec<IpAddr> = (name.as_str(), 0u16).to_socket_addrs().map(|a| a.map(|s| s.ip()).collect()).unwrap_or_default();
            let consistent = if fwd.is_empty() { None } else { Some(fwd.contains(&IpAddr::V4(ip))) };
            let back = fwd.iter().find_map(|a| if let IpAddr::V4(v) = a { Some(v.to_string()) } else { None });
            answers.push(DnsAnswer { kind: "PTR", value: name, back, consistent });
        }
    } else {
        kind = "name";
        let addrs = (q.as_str(), 0u16).to_socket_addrs().map_err(|e| Error::not_found(format!("« {q} » : résolution impossible ({e})")))?;
        let mut seen = std::collections::BTreeSet::new();
        let mut v6 = Vec::new();
        for a in addrs {
            match a.ip() {
                IpAddr::V4(v4) => {
                    if seen.insert(v4) {
                        let back = reverse_dns(v4);
                        let consistent = back.as_deref().map(|b| names_match(b, &q));
                        answers.push(DnsAnswer { kind: "A", value: v4.to_string(), back, consistent });
                    }
                }
                IpAddr::V6(v) => {
                    let s = v.to_string();
                    if !v6.contains(&s) {
                        v6.push(s);
                    }
                }
            }
        }
        for s in v6 {
            answers.push(DnsAnswer { kind: "AAAA", value: s, back: None, consistent: None });
        }
    }
    Ok(DnsLookup { query: q, kind, elapsed_ms: crate::ping::round3(t0.elapsed().as_secs_f64() * 1000.0), answers })
}

/// « <1 ms » ou « 12.3 ms ».
pub fn fmt_rtt(ms: f64) -> String {
    if ms < 1.0 {
        "<1 ms".into()
    } else {
        format!("{ms:.1} ms")
    }
}

/// Nom de la machine (rapports, sujet des emails).
pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "ce serveur".into())
}

/// Graine pseudo-aléatoire non cryptographique (identifiants de sonde).
pub fn seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_literal() {
        assert_eq!(resolve("192.0.2.4").unwrap(), Ipv4Addr::new(192, 0, 2, 4));
        assert_eq!(resolve(" [198.51.100.1] ").unwrap(), Ipv4Addr::new(198, 51, 100, 1));
    }

    #[test]
    fn dns_lookup_and_match() {
        assert!(names_match("srv.example.com.", "SRV.example.com"));
        assert!(names_match("srv", "srv.example.com"));
        assert!(!names_match("old.example.com", "srv.example.com"));
        assert!(!names_match("", "x"));
        let l = lookup("localhost").unwrap();
        assert_eq!(l.kind, "name");
        assert!(l.answers.iter().any(|a| a.kind == "A" && a.value == "127.0.0.1"), "{l:?}");
        assert_eq!(lookup("127.0.0.1").unwrap().kind, "ip");
    }

    #[test]
    fn rtt_format() {
        assert_eq!(fmt_rtt(0.4), "<1 ms");
        assert_eq!(fmt_rtt(12.34), "12.3 ms");
    }
}
