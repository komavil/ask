// SPDX-License-Identifier: AGPL-3.0-or-later
//! Client SNMP v2c minimal (GET-NEXT / walk) en Rust pur sur UDP/161 :
//! encode/décode juste assez de BER/ASN.1 pour parcourir une sous-arborescence.
//! Toutes les opérations ont un délai par paquet ET un budget global.

use crate::{netpolicy, Error, Result};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Str(Vec<u8>),
    Oid(Vec<u32>),
    Int(i64),
    Ip([u8; 4]),
    EndOfMib,
    Null,
    Other(u8),
}

impl Val {
    pub fn as_i64(&self) -> Option<i64> {
        if let Val::Int(i) = self {
            Some(*i)
        } else {
            None
        }
    }
    pub fn as_string(&self) -> String {
        match self {
            Val::Str(b) => String::from_utf8_lossy(b).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string(),
            Val::Oid(o) => o.iter().map(|n| n.to_string()).collect::<Vec<_>>().join("."),
            Val::Int(i) => i.to_string(),
            Val::Ip(a) => Ipv4Addr::from(*a).to_string(),
            _ => String::new(),
        }
    }
}

/// Budget global d'un walk, quel que soit le nombre d'OID.
pub const WALK_BUDGET: Duration = Duration::from_secs(20);
/// Délai par paquet.
pub const PACKET_TIMEOUT: Duration = Duration::from_secs(2);
/// Nombre maximal de lignes d'un walk.
pub const WALK_MAX_ROWS: usize = 20_000;

fn socket(ip: Ipv4Addr, timeout: Duration) -> Result<UdpSocket> {
    netpolicy::check(ip)?;
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(timeout))?;
    sock.connect(SocketAddr::from((ip, 161)))?;
    Ok(sock)
}

/// Parcourt la sous-arborescence `base` ; renvoie les (OID, valeur).
pub fn walk(ip: Ipv4Addr, community: &str, base: &[u32]) -> Result<Vec<(Vec<u32>, Val)>> {
    walk_budget(ip, community, base, WALK_BUDGET)
}

pub fn walk_budget(ip: Ipv4Addr, community: &str, base: &[u32], budget: Duration) -> Result<Vec<(Vec<u32>, Val)>> {
    let sock = socket(ip, PACKET_TIMEOUT)?;
    let deadline = Instant::now() + budget;
    let mut out = Vec::new();
    let mut cur = base.to_vec();
    let mut req_id: i32 = (crate::net::seed() & 0x3fff_ffff) as i32;
    while out.len() < WALK_MAX_ROWS {
        if Instant::now() >= deadline {
            if out.is_empty() {
                return Err(Error::timeout(format!("SNMP {ip} : délai global dépassé sans réponse")));
            }
            break; // résultat partiel
        }
        req_id = req_id.wrapping_add(1);
        let Some((oid, val)) = request(&sock, community, &cur, req_id) else {
            if out.is_empty() {
                return Err(Error::timeout(format!("SNMP {ip} : pas de réponse (communauté ou accès ?)")));
            }
            break;
        };
        if matches!(val, Val::EndOfMib) || !oid.starts_with(base) || oid <= cur {
            break;
        }
        cur.clone_from(&oid);
        out.push((oid, val));
    }
    Ok(out)
}

/// GET-NEXT avec une relance ; ignore les réponses d'un autre request-id.
fn request(sock: &UdpSocket, community: &str, oid: &[u32], req_id: i32) -> Option<(Vec<u32>, Val)> {
    let pkt = build_getnext(community, oid, req_id);
    for _ in 0..2 {
        sock.send(&pkt).ok()?;
        let mut buf = [0u8; 4096];
        let t0 = Instant::now();
        while t0.elapsed() < PACKET_TIMEOUT {
            match sock.recv(&mut buf) {
                Ok(n) => {
                    if let Some(r) = parse_response(&buf[..n]) {
                        if r.request_id == req_id {
                            return r.varbind;
                        }
                    }
                }
                Err(_) => break,
            }
        }
    }
    None
}

/// Résultat de sonde (scan) : nom, description, marque, modèle.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Probe {
    pub ip: String,
    pub name: String,
    pub vendor: String,
    pub model: String,
    pub descr: String,
}

/// Sonde rapide : sysDescr sert de test de vie, puis sysName, sysObjectID
/// (marque via le numéro d'entreprise IANA) et entPhysicalModelName.
pub fn probe(ip: Ipv4Addr, community: &str, timeout: Duration) -> Option<Probe> {
    let sock = socket(ip, timeout).ok()?;
    let next = |base: &[u32], id: i32| -> Option<Val> {
        let (oid, v) = request(&sock, community, base, id)?;
        oid.starts_with(base).then_some(v)
    };
    let descr = next(&[1, 3, 6, 1, 2, 1, 1, 1], 1)?.as_string();
    let name = next(&[1, 3, 6, 1, 2, 1, 1, 5], 2).map(|v| v.as_string()).unwrap_or_default();
    let vendor = next(&[1, 3, 6, 1, 2, 1, 1, 2], 3)
        .and_then(|v| if let Val::Oid(o) = v { vendor_from_oid(&o) } else { None })
        .unwrap_or_else(|| vendor_from_descr(&descr));
    let mut model = next(&[1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 13], 4).map(|v| v.as_string()).unwrap_or_default();
    if model.trim().is_empty() {
        model = model_from_descr(&descr);
    }
    Some(Probe { ip: ip.to_string(), name, vendor, model, descr })
}

/// Marque depuis le sysObjectID (1.3.6.1.4.1.<entreprise>.…).
pub fn vendor_from_oid(o: &[u32]) -> Option<String> {
    if o.len() > 6 && o[..6] == [1, 3, 6, 1, 4, 1] {
        let name = match o[6] {
            9 => "Cisco",
            11 => "HP / HPE",
            2636 => "Juniper",
            6486 => "Alcatel-Lucent",
            2011 => "Huawei",
            25506 => "H3C",
            14988 => "MikroTik",
            8072 => "Net-SNMP / Linux",
            674 => "Dell",
            6027 => "Dell / Force10",
            30065 => "Arista",
            1916 => "Extreme Networks",
            171 => "D-Link",
            207 => "Allied Telesis",
            4526 => "Netgear",
            12356 => "Fortinet",
            25461 => "Palo Alto",
            14823 => "Aruba",
            890 => "Zyxel",
            1991 => "Brocade / Foundry",
            1588 => "Brocade",
            3375 => "F5",
            311 => "Microsoft",
            789 => "NetApp",
            41112 => "Ubiquiti",
            _ => return Some(format!("entreprise {}", o[6])),
        };
        return Some(name.to_string());
    }
    None
}

/// Modèle extrait de la sysDescr quand l'ENTITY-MIB est absente.
pub fn model_from_descr(descr: &str) -> String {
    let d = descr.trim();
    for pre in ["RouterOS ", "routeros "] {
        if let Some(rest) = d.strip_prefix(pre) {
            let tok = rest.split_whitespace().next().unwrap_or("");
            if tok.chars().any(|c| c.is_ascii_digit()) {
                return tok.to_string();
            }
        }
    }
    for raw in d.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':')) {
        let t = raw.trim_matches(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '/')));
        if t.len() >= 4 && !t.contains('.') && t.chars().any(|c| c.is_ascii_alphabetic()) && t.chars().any(|c| c.is_ascii_digit()) {
            return t.to_string();
        }
    }
    String::new()
}

/// Premier mot de la sysDescr (souvent le constructeur).
pub fn vendor_from_descr(d: &str) -> String {
    d.split_whitespace().next().unwrap_or("").trim_matches(|c: char| !c.is_alphanumeric()).to_string()
}

// ─────────────────────────────── Encodage BER ───────────────────────────────

fn enc_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    enc_len(&mut v, content.len());
    v.extend_from_slice(content);
    v
}

pub fn enc_int(i: i64) -> Vec<u8> {
    let b = i.to_be_bytes();
    let mut start = 0;
    while start < 7 && ((b[start] == 0 && b[start + 1] & 0x80 == 0) || (b[start] == 0xff && b[start + 1] & 0x80 != 0)) {
        start += 1;
    }
    tlv(0x02, &b[start..])
}

pub fn enc_oid(oid: &[u32]) -> Vec<u8> {
    let mut c = Vec::new();
    if oid.len() >= 2 {
        push_base128(&mut c, oid[0].saturating_mul(40).saturating_add(oid[1]));
        for &s in &oid[2..] {
            push_base128(&mut c, s);
        }
    }
    tlv(0x06, &c)
}

fn push_base128(out: &mut Vec<u8>, mut v: u32) {
    let mut tmp = vec![(v & 0x7f) as u8];
    v >>= 7;
    while v > 0 {
        tmp.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    tmp.reverse();
    out.extend_from_slice(&tmp);
}

/// Message SNMP v2c GetNextRequest.
pub fn build_getnext(community: &str, oid: &[u32], req_id: i32) -> Vec<u8> {
    let varbind = tlv(0x30, &[enc_oid(oid), tlv(0x05, &[])].concat());
    let pdu = tlv(0xA1, &[enc_int(i64::from(req_id)), enc_int(0), enc_int(0), tlv(0x30, &varbind)].concat());
    tlv(0x30, &[enc_int(1), tlv(0x04, community.as_bytes()), pdu].concat())
}

// ─────────────────────────────── Décodage BER ───────────────────────────────

/// Lit un TLV : (tag, contenu, reste). `None` si tronqué ou malformé.
pub fn read_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let nb = usize::from(first & 0x7f);
        if nb == 0 || nb > 4 || rest.len() < nb {
            return None;
        }
        let l = rest[..nb].iter().fold(0usize, |acc, &x| (acc << 8) | usize::from(x));
        rest = &rest[nb..];
        l
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

pub fn dec_oid(c: &[u8]) -> Vec<u32> {
    let mut subs = Vec::new();
    let mut v = 0u32;
    for &byte in c {
        v = v.wrapping_shl(7) | u32::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            subs.push(v);
            v = 0;
        }
    }
    let Some((&first, rest)) = subs.split_first() else { return Vec::new() };
    let (a, b) = if first < 80 { (first / 40, first % 40) } else { (2, first - 80) };
    let mut out = vec![a, b];
    out.extend_from_slice(rest);
    out
}

pub fn dec_int(c: &[u8]) -> i64 {
    let mut v: i64 = if c.first().is_some_and(|b| b & 0x80 != 0) { -1 } else { 0 };
    for &b in c.iter().take(9) {
        v = (v << 8) | i64::from(b);
    }
    v
}

/// Réponse SNMP décodée (premier varbind uniquement).
#[derive(Debug, PartialEq)]
pub struct Response {
    pub request_id: i32,
    pub error_status: i64,
    pub varbind: Option<(Vec<u32>, Val)>,
}

pub fn parse_response(resp: &[u8]) -> Option<Response> {
    let (t, msg, _) = read_tlv(resp)?;
    if t != 0x30 {
        return None;
    }
    let (_, _ver, r1) = read_tlv(msg)?;
    let (_, _comm, r2) = read_tlv(r1)?;
    let (ptag, pdu, _) = read_tlv(r2)?;
    if ptag != 0xA2 {
        return None; // GetResponse uniquement
    }
    let (_, rid, p1) = read_tlv(pdu)?;
    let (_, es, p2) = read_tlv(p1)?;
    let (_, _ei, p3) = read_tlv(p2)?;
    let (_, vbl, _) = read_tlv(p3)?;
    let varbind = (|| {
        let (_, vb, _) = read_tlv(vbl)?;
        let (_, oid_c, after_oid) = read_tlv(vb)?;
        let (vtag, vc, _) = read_tlv(after_oid)?;
        let val = match vtag {
            0x04 => Val::Str(vc.to_vec()),
            0x06 => Val::Oid(dec_oid(vc)),
            0x02 | 0x41 | 0x42 | 0x43 | 0x46 => Val::Int(dec_int(vc)),
            0x40 if vc.len() == 4 => Val::Ip([vc[0], vc[1], vc[2], vc[3]]),
            0x05 => Val::Null,
            0x80..=0x82 => Val::EndOfMib,
            t => Val::Other(t),
        };
        Some((dec_oid(oid_c), val))
    })();
    Some(Response { request_id: dec_int(rid) as i32, error_status: dec_int(es), varbind })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_roundtrip() {
        for oid in [vec![1u32, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 6, 200000], vec![1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 9], vec![2, 999, 3]] {
            let enc = enc_oid(&oid);
            let (tag, content, rest) = read_tlv(&enc).unwrap();
            assert_eq!(tag, 0x06);
            assert!(rest.is_empty());
            assert_eq!(dec_oid(content), oid);
        }
    }

    #[test]
    fn int_roundtrip() {
        for v in [0i64, 1, 127, 128, 255, 256, -1, -128, -129, 65535, 2147483647, i64::MIN, i64::MAX] {
            let enc = enc_int(v);
            let (tag, content, _) = read_tlv(&enc).unwrap();
            assert_eq!(tag, 0x02);
            assert_eq!(dec_int(content), v, "{v}");
        }
        assert_eq!(enc_int(128), vec![0x02, 0x02, 0x00, 0x80]);
    }

    #[test]
    fn getnext_golden() {
        // GetNext sysDescr, communauté « public », request-id 1 (octets de référence).
        let p = build_getnext("public", &[1, 3, 6, 1, 2, 1, 1, 1], 1);
        let expected: Vec<u8> = vec![
            0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa1, 0x18, 0x02, 0x01, 0x01, 0x02,
            0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0d, 0x30, 0x0b, 0x06, 0x07, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        assert_eq!(p, expected);
    }

    fn response(rid: i32, oid: &[u32], val: Vec<u8>) -> Vec<u8> {
        let vb = tlv(0x30, &[enc_oid(oid), val].concat());
        let pdu = tlv(0xA2, &[enc_int(i64::from(rid)), enc_int(0), enc_int(0), tlv(0x30, &vb)].concat());
        tlv(0x30, &[enc_int(1), tlv(0x04, b"public"), pdu].concat())
    }

    #[test]
    fn parse_responses() {
        let r = parse_response(&response(42, &[1, 3, 6, 1, 2, 1, 1, 5, 0], tlv(0x04, b"sw-core-01"))).unwrap();
        assert_eq!(r.request_id, 42);
        let (oid, v) = r.varbind.unwrap();
        assert_eq!(oid, vec![1, 3, 6, 1, 2, 1, 1, 5, 0]);
        assert_eq!(v.as_string(), "sw-core-01");
        // Counter32 (0x41), IpAddress (0x40), endOfMibView (0x82)
        let (_, v) = parse_response(&response(1, &[1, 3], tlv(0x41, &[0x00, 0xff, 0xff, 0xff, 0xff]))).unwrap().varbind.unwrap();
        assert_eq!(v, Val::Int(0xffff_ffff));
        let (_, v) = parse_response(&response(1, &[1, 3], tlv(0x40, &[192, 0, 2, 9]))).unwrap().varbind.unwrap();
        assert_eq!(v.as_string(), "192.0.2.9");
        let (_, v) = parse_response(&response(1, &[1, 3], vec![0x82, 0x00])).unwrap().varbind.unwrap();
        assert_eq!(v, Val::EndOfMib);
    }

    #[test]
    fn malformed_never_panics() {
        let good = response(7, &[1, 3, 6, 1], tlv(0x04, b"x"));
        for cut in 0..good.len() {
            let _ = parse_response(&good[..cut]);
        }
        assert!(parse_response(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(parse_response(&[]).is_none());
        assert_eq!(read_tlv(&[0x04, 0x81, 0x80]), None);
        // Longueur longue sur 2 octets.
        let long = tlv(0x04, &[b'a'; 300]);
        assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2c]);
        assert_eq!(read_tlv(&long).unwrap().1.len(), 300);
    }

    #[test]
    fn vendors_models() {
        assert_eq!(vendor_from_oid(&[1, 3, 6, 1, 4, 1, 9, 1, 516]).unwrap(), "Cisco");
        assert_eq!(vendor_from_oid(&[1, 3, 6, 1, 4, 1, 99999]).unwrap(), "entreprise 99999");
        assert_eq!(vendor_from_oid(&[1, 3, 6, 1, 2]), None);
        assert_eq!(model_from_descr("RouterOS CRS326-24G-2S+"), "CRS326-24G-2S+");
        assert_eq!(model_from_descr("Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(2)E"), "C2960X");
        assert_eq!(vendor_from_descr("Juniper Networks, Inc. ex2300"), "Juniper");
    }
}
