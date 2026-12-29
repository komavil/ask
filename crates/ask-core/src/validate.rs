// SPDX-License-Identifier: AGPL-3.0-or-later
//! Validation de TOUTES les entrées externes, avant qu'elles n'atteignent un
//! socket, une commande ou un fichier. Une valeur refusée renvoie
//! `ErrorKind::Invalid` avec un message lisible ; rien n'est « nettoyé »
//! silencieusement.

use crate::{net, netpolicy, Error, Result};
use std::net::Ipv4Addr;

/// Nombre maximal d'adresses d'une plage de scan.
pub const MAX_RANGE: usize = 4096;
/// Nombre maximal d'équipements par requête (switchs, netmap).
pub const MAX_DEVICES: usize = 64;

fn no_ctrl(s: &str) -> bool {
    !s.chars().any(|c| c.is_control())
}

/// Nom d'hôte ou IPv4 littérale : `[A-Za-z0-9._-]`, 1..=253, jamais `-` en tête
/// (un outil appelé ensuite le lirait comme une option).
pub fn host(s: &str) -> Result<String> {
    let s = s.trim().trim_start_matches('[').trim_end_matches(']');
    if s.is_empty() {
        return Err(Error::invalid("indiquer un hôte"));
    }
    if s.len() > 253
        || s.starts_with('-')
        || s.starts_with('.')
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(Error::invalid(format!("hôte invalide : « {} »", truncate(s, 64))));
    }
    Ok(s.to_string())
}

/// Hôte validé, résolu et dans le périmètre.
pub fn target(s: &str) -> Result<Ipv4Addr> {
    net::resolve_target(&host(s)?)
}

/// Port TCP/UDP 1..=65535.
pub fn port(p: u32) -> Result<u16> {
    match u16::try_from(p) {
        Ok(v) if v > 0 => Ok(v),
        _ => Err(Error::invalid("port invalide (1-65535)")),
    }
}

/// Nombre maximal de ports d'une liste (test de port multiple).
pub const MAX_PORTS: usize = 64;

/// Liste de ports « 80, 443, 8000-8010 » (séparateurs virgule, point-virgule,
/// espace) : 1..=65535, doublons retirés, ordre conservé, 64 au plus.
pub fn port_list(s: &str) -> Result<Vec<u16>> {
    let mut out: Vec<u16> = Vec::new();
    for item in s.split([',', ';', ' ', '\n']).map(str::trim).filter(|x| !x.is_empty()) {
        let (a, b) = match item.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (item, item),
        };
        let pa = a.parse::<u32>().map_err(|_| Error::invalid(format!("« {} » n'est pas un port valide (1 à 65535)", truncate(item, 32))))?;
        let pb = b.parse::<u32>().map_err(|_| Error::invalid(format!("« {} » n'est pas un port valide (1 à 65535)", truncate(item, 32))))?;
        let (pa, pb) = (port(pa).map_err(|_| Error::invalid(format!("« {pa} » n'est pas un port valide (1 à 65535)")))?, port(pb).map_err(|_| Error::invalid(format!("« {pb} » n'est pas un port valide (1 à 65535)")))?);
        if pb < pa {
            return Err(Error::invalid(format!("plage inversée : « {} »", truncate(item, 32))));
        }
        if usize::from(pb - pa) >= MAX_PORTS {
            return Err(Error::invalid(format!("{MAX_PORTS} ports au plus")));
        }
        for p in pa..=pb {
            if !out.contains(&p) {
                out.push(p);
            }
        }
        if out.len() > MAX_PORTS {
            return Err(Error::invalid(format!("{MAX_PORTS} ports au plus")));
        }
    }
    Ok(out)
}

/// Entier borné (durées, compteurs).
pub fn bounded(name: &str, v: u64, min: u64, max: u64) -> Result<u64> {
    if (min..=max).contains(&v) {
        Ok(v)
    } else {
        Err(Error::invalid(format!("{name} hors bornes ({min}-{max})")))
    }
}

/// Communauté SNMP v2c : ASCII imprimable, 1..=64. Vide → `public`.
pub fn community(s: &str) -> Result<String> {
    if s.is_empty() {
        return Ok("public".into());
    }
    if s.len() > 64 || !s.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        return Err(Error::invalid("communauté SNMP invalide (ASCII imprimable, 64 car. max)"));
    }
    Ok(s.to_string())
}

/// IPv4 littérale.
pub fn ipv4(name: &str, s: &str) -> Result<Ipv4Addr> {
    s.trim().parse().map_err(|_| Error::invalid(format!("{name} invalide : IPv4 attendue")))
}

/// IPv4 facultative (chaîne vide = absente).
pub fn opt_ipv4(name: &str, s: &str) -> Result<Option<Ipv4Addr>> {
    if s.trim().is_empty() {
        Ok(None)
    } else {
        ipv4(name, s).map(Some)
    }
}

/// Masque décimal contigu (255.255.255.0) → préfixe.
pub fn mask_to_prefix(mask: &str) -> Result<u8> {
    let m: Ipv4Addr = mask.trim().parse().map_err(|_| Error::invalid("masque de sous-réseau invalide"))?;
    let v = u32::from(m);
    let ones = v.leading_ones();
    if v.checked_shl(ones).unwrap_or(0) != 0 {
        return Err(Error::invalid("masque de sous-réseau non contigu"));
    }
    Ok(ones as u8)
}

/// Préfixe → masque décimal.
pub fn prefix_to_mask(prefix: u8) -> Result<Ipv4Addr> {
    if prefix > 32 {
        return Err(Error::invalid("préfixe invalide (0-32)"));
    }
    let m = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) };
    Ok(Ipv4Addr::from(m))
}

/// MTU IPv4 (RFC 791 : 68) .. 65535 ; chaîne vide = inchangé.
pub fn opt_mtu(s: &str) -> Result<Option<u32>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    match s.parse::<u32>() {
        Ok(v) if (68..=65535).contains(&v) => Ok(Some(v)),
        _ => Err(Error::invalid("MTU invalide (68-65535)")),
    }
}

/// VLAN 1..=4094 ; chaîne vide = aucun.
pub fn opt_vlan(s: &str) -> Result<Option<u16>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    match s.parse::<u16>() {
        Ok(v) if (1..=4094).contains(&v) => Ok(Some(v)),
        _ => Err(Error::invalid("VLAN invalide (1-4094)")),
    }
}

/// Nom d'interface Linux : `[A-Za-z0-9._-]{1,15}`, pas de `-` en tête.
pub fn linux_iface(s: &str) -> Result<String> {
    if s.is_empty()
        || s.len() > 15
        || s.starts_with('-')
        || s.contains("..")
        || s == "."
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::invalid("nom d'interface invalide"));
    }
    Ok(s.to_string())
}

/// Alias d'interface Windows (« Ethernet 2 », « Wi-Fi ») : accents et espaces
/// acceptés, métacaractères refusés, 1..=255.
pub fn windows_alias(s: &str) -> Result<String> {
    if s.trim().is_empty()
        || s.len() > 255
        || s.starts_with('-')
        || s.chars().any(|c| {
            c.is_control()
                || matches!(c, '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '(' | ')' | '{' | '}' | '<' | '>' | '\\')
        })
    {
        return Err(Error::invalid("nom d'interface invalide"));
    }
    Ok(s.to_string())
}

/// Nom d'interface selon la plateforme.
pub fn iface(s: &str) -> Result<String> {
    if cfg!(windows) {
        windows_alias(s)
    } else {
        linux_iface(s)
    }
}

/// MAC (`aa:bb:cc:dd:ee:ff`, `aa-bb-…`, `aabb.ccdd.eeff`) → forme normalisée.
pub fn mac(s: &str) -> Result<String> {
    let hex: String = s.chars().filter(|c| !matches!(c, ':' | '-' | '.' | ' ')).collect();
    if hex.len() != 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::invalid("adresse MAC invalide"));
    }
    let h = hex.to_ascii_lowercase();
    Ok((0..6).map(|i| &h[i * 2..i * 2 + 2]).collect::<Vec<_>>().join(":"))
}

/// Nom de profil réseau : lettres/chiffres (accents compris), espace, `_`, `-`.
/// Le point est interdit : il sert de séparateur dans le fichier de config.
pub fn profile_name(s: &str) -> Result<String> {
    let s = s.trim();
    if s.is_empty() || s.chars().count() > 64 || !s.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-')) {
        return Err(Error::invalid("nom de profil invalide (lettres, chiffres, espace, _ et -, 64 car. max)"));
    }
    Ok(s.to_string())
}

/// Nom de DC / serveur : charset d'hôte strict.
pub fn server_name(s: &str) -> Result<String> {
    host(s).map_err(|_| Error::invalid("nom de serveur invalide"))
}

/// Compte Windows `DOMAINE\compte`, `compte@domaine` ou `.\compte`.
pub fn windows_account(s: &str) -> Result<String> {
    if s.is_empty() || s.len() > 256 || !no_ctrl(s) || s.starts_with('-') || s.contains(['"', '\'', '`']) {
        return Err(Error::invalid("compte de service invalide"));
    }
    Ok(s.to_string())
}

/// Secret (mot de passe, communauté) : aucun caractère de contrôle, 1 Kio max.
pub fn secret(s: &str) -> Result<String> {
    if s.len() > 1024 || !no_ctrl(s) {
        return Err(Error::invalid("secret invalide (caractère de contrôle ou trop long)"));
    }
    Ok(s.to_string())
}

/// Texte libre court sans caractère de contrôle.
pub fn text(name: &str, s: &str, max: usize) -> Result<String> {
    if s.chars().count() > max || !no_ctrl(s) {
        return Err(Error::invalid(format!("{name} invalide ({max} car. max, sans caractère de contrôle)")));
    }
    Ok(s.to_string())
}

/// Liste d'équipements (hôtes) validés, résolus et dans le périmètre.
pub fn targets(list: &[String]) -> Result<Vec<Ipv4Addr>> {
    let list: Vec<&String> = list.iter().filter(|s| !s.trim().is_empty()).collect();
    if list.is_empty() {
        return Err(Error::invalid("indiquer au moins un équipement"));
    }
    if list.len() > MAX_DEVICES {
        return Err(Error::invalid(format!("trop d'équipements (max {MAX_DEVICES})")));
    }
    list.iter().map(|s| target(s)).collect()
}

/// Plage de scan : CIDR (`192.0.2.0/24`), intervalle (`192.0.2.1-254` ou
/// `192.0.2.1-192.0.2.50`) ou IP seule. Bornée à [`MAX_RANGE`] adresses ; la
/// plage ENTIÈRE est refusée si une adresse sort du périmètre.
pub fn range(s: &str) -> Result<Vec<Ipv4Addr>> {
    let s = s.trim();
    if s.is_empty() {
        return Err(Error::invalid("indiquer une plage (ex. 192.0.2.0/24)"));
    }
    let (start, end): (u32, u32) = if let Some((net, bits)) = s.split_once('/') {
        let base: Ipv4Addr = net.trim().parse().map_err(|_| Error::invalid("adresse CIDR invalide"))?;
        let bits: u32 = bits.trim().parse().map_err(|_| Error::invalid("préfixe CIDR invalide"))?;
        if bits > 32 {
            return Err(Error::invalid("préfixe CIDR invalide"));
        }
        let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
        let net = u32::from(base) & mask;
        let last = net | !mask;
        if bits <= 30 {
            (net + 1, last - 1) // exclut réseau et broadcast
        } else {
            (net, last)
        }
    } else if let Some((lo, hi)) = s.split_once('-') {
        let lo: Ipv4Addr = lo.trim().parse().map_err(|_| Error::invalid("adresse de début invalide"))?;
        let hi = hi.trim();
        let hi: Ipv4Addr = if hi.contains('.') {
            hi.parse().map_err(|_| Error::invalid("adresse de fin invalide"))?
        } else {
            let o = lo.octets();
            let l: u8 = hi.parse().map_err(|_| Error::invalid("fin de plage invalide"))?;
            Ipv4Addr::new(o[0], o[1], o[2], l)
        };
        (u32::from(lo), u32::from(hi))
    } else {
        let ip: Ipv4Addr = s.parse().map_err(|_| Error::invalid("adresse invalide"))?;
        (u32::from(ip), u32::from(ip))
    };
    if end < start {
        return Err(Error::invalid("plage inversée"));
    }
    let count = u64::from(end - start) + 1;
    if count > MAX_RANGE as u64 {
        return Err(Error::invalid(format!("plage trop large ({count} hôtes, max {MAX_RANGE})")));
    }
    let ips: Vec<Ipv4Addr> = (start..=end).map(Ipv4Addr::from).collect();
    for ip in &ips {
        netpolicy::check(*ip)?;
    }
    Ok(ips)
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn port_lists() {
        assert_eq!(port_list("80, 443;8000-8002 80").unwrap(), vec![80, 443, 8000, 8001, 8002]);
        assert!(port_list("70000").unwrap_err().message.contains("70000"));
        assert!(port_list("10-5").is_err());
        assert!(port_list("1-100").is_err());
        assert!(port_list("x").is_err());
        assert!(port_list("").unwrap().is_empty());
    }

    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(host(" srv-01.corp.example ").unwrap(), "srv-01.corp.example");
        assert_eq!(host("[192.0.2.1]").unwrap(), "192.0.2.1");
        for bad in ["", "-oProxyCommand=x", "a b", "a;b", "x\0y", "$(id)", &"a".repeat(254)] {
            assert!(host(bad).is_err(), "devrait refuser {bad:?}");
        }
    }

    #[test]
    fn ports_and_bounds() {
        assert_eq!(port(443).unwrap(), 443);
        assert!(port(0).is_err());
        assert!(port(65536).is_err());
        assert!(bounded("x", 5, 1, 10).is_ok());
        assert!(bounded("x", 11, 1, 10).is_err());
    }

    #[test]
    fn masks() {
        assert_eq!(mask_to_prefix("255.255.255.0").unwrap(), 24);
        assert_eq!(mask_to_prefix("255.255.255.255").unwrap(), 32);
        assert_eq!(mask_to_prefix("0.0.0.0").unwrap(), 0);
        assert!(mask_to_prefix("255.0.255.0").is_err());
        assert_eq!(prefix_to_mask(20).unwrap(), Ipv4Addr::new(255, 255, 240, 0));
        assert!(prefix_to_mask(33).is_err());
    }

    #[test]
    fn mtu_vlan() {
        assert_eq!(opt_mtu("9000").unwrap(), Some(9000));
        assert_eq!(opt_mtu("").unwrap(), None);
        assert!(opt_mtu("67").is_err());
        assert!(opt_mtu("-1").is_err());
        assert_eq!(opt_vlan("4094").unwrap(), Some(4094));
        assert!(opt_vlan("0").is_err());
        assert!(opt_vlan("4095").is_err());
    }

    #[test]
    fn ifaces() {
        assert!(linux_iface("eth0.20").is_ok());
        assert!(linux_iface("enp3s0f1").is_ok());
        assert!(linux_iface("-x").is_err());
        assert!(linux_iface("eth0\0").is_err());
        assert!(linux_iface("a/../b").is_err());
        assert!(linux_iface("abcdefghijklmnop").is_err());
        assert!(windows_alias("Ethernet 2").is_ok());
        assert!(windows_alias("Connexion réseau sans fil").is_ok());
        assert!(windows_alias("x'; Remove-Item C:\\").is_err());
        assert!(windows_alias("a$b").is_err());
    }

    #[test]
    fn macs() {
        assert_eq!(mac("00-1B-21-8A-4C-7E").unwrap(), "00:1b:21:8a:4c:7e");
        assert_eq!(mac("001b.218a.4c7e").unwrap(), "00:1b:21:8a:4c:7e");
        assert!(mac("00:1b:21").is_err());
        assert!(mac("zz:1b:21:8a:4c:7e").is_err());
    }

    #[test]
    fn communities_and_names() {
        assert_eq!(community("").unwrap(), "public");
        assert!(community("pub lic").is_err());
        assert!(community(&"x".repeat(65)).is_err());
        assert!(profile_name("Bureau RDC").is_ok());
        assert!(profile_name("a.b").is_err());
        assert!(profile_name("a=b").is_err());
        assert!(windows_account("CORP\\svc-ask").is_ok());
        assert!(windows_account("x\"y").is_err());
        assert!(secret("pa ss!").is_ok());
        assert!(secret("a\nb").is_err());
    }

    #[test]
    fn ranges() {
        assert_eq!(range("192.0.2.0/24").unwrap().len(), 254);
        assert_eq!(range("192.0.2.0/31").unwrap().len(), 2);
        assert_eq!(range("192.0.2.10-20").unwrap().len(), 11);
        assert_eq!(range("192.0.2.250-192.0.3.5").unwrap().len(), 12);
        assert_eq!(range("203.0.113.7").unwrap(), vec![Ipv4Addr::new(203, 0, 113, 7)]);
        assert!(range("192.0.2.20-10").is_err());
        assert!(range("10.0.0.0/8").is_err());
        assert_eq!(range("10.0.0.0/20").unwrap().len(), 4094);
        assert!(range("10.0.0.0/19").is_err());
        assert!(range("x/24").is_err());
        assert!(range("").is_err());
    }
}
