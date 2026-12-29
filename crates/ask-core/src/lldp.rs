// SPDX-License-Identifier: AGPL-3.0-or-later
//! Décodage des trames LLDP (IEEE 802.1AB) et CDP (Cisco) reçues sur le fil.
//! Fonctions pures, robustes aux trames tronquées ou hostiles.

use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Vlan {
    pub vid: u16,
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct LldpInfo {
    pub switch: String,
    pub chassis: String,
    pub port: String,
    pub port_desc: String,
    pub sys_desc: String,
    pub mgmt: String,
    pub pvid: Option<u16>,
    pub mtu: Option<u32>,
    pub vlans: Vec<Vlan>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct CdpInfo {
    pub switch: String,
    pub port: String,
    pub platform: String,
    pub version: String,
    pub native_vlan: Option<u16>,
    pub mgmt: String,
}

/// Résultat de l'examen d'une trame Ethernet complète.
#[derive(Debug, PartialEq)]
pub enum Frame {
    Lldp(LldpInfo),
    Cdp(CdpInfo),
    Other,
}

const CDP_MAC: [u8; 6] = [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc];

/// Classe une trame Ethernet brute (en-tête 14 octets inclus).
pub fn classify(frame: &[u8]) -> Frame {
    if frame.len() <= 14 {
        return Frame::Other;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype == 0x88cc {
        return parse_lldp(&frame[14..]).map_or(Frame::Other, Frame::Lldp);
    }
    // CDP : 802.3 + LLC/SNAP (AA AA 03, OUI 00000C, PID 0x2000).
    if frame[0..6] == CDP_MAC && frame.len() > 22 && frame[14] == 0xAA && frame[15] == 0xAA && frame[20] == 0x20 && frame[21] == 0x00 {
        return parse_cdp(&frame[22..]).map_or(Frame::Other, Frame::Cdp);
    }
    Frame::Other
}

fn text(v: &[u8]) -> String {
    String::from_utf8_lossy(v).trim_matches(|c: char| c == '\0' || c.is_control()).trim().to_string()
}

fn hex_mac(v: &[u8]) -> String {
    v.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Chassis/Port ID : sous-type MAC (4 pour chassis, 3 pour port) → MAC ;
/// sinon texte, à défaut hexadécimal.
fn id_text(v: &[u8]) -> String {
    let Some((&sub, body)) = v.split_first() else { return String::new() };
    if (sub == 4 || sub == 3) && body.len() == 6 {
        return hex_mac(body);
    }
    let s = text(body);
    if s.is_empty() {
        hex_mac(body)
    } else {
        s
    }
}

/// LLDPDU (après l'en-tête Ethernet).
pub fn parse_lldp(p: &[u8]) -> Option<LldpInfo> {
    let mut info = LldpInfo::default();
    let mut i = 0usize;
    while i + 2 <= p.len() {
        let t = p[i] >> 1;
        let len = (usize::from(p[i] & 1) << 8) | usize::from(p[i + 1]);
        i += 2;
        if t == 0 || i + len > p.len() {
            break;
        }
        let v = &p[i..i + len];
        match t {
            1 => info.chassis = id_text(v),
            2 => info.port = id_text(v),
            4 => info.port_desc = text(v),
            5 => info.switch = text(v),
            6 => info.sys_desc = text(v),
            // Management Address : longueur chaîne, sous-type 1 = IPv4.
            8 if v.len() >= 6 && v[0] >= 5 && v[1] == 1 => info.mgmt = format!("{}.{}.{}.{}", v[2], v[3], v[4], v[5]),
            127 if v.len() >= 4 => {
                let (oui, sub, d) = ([v[0], v[1], v[2]], v[3], &v[4..]);
                match (oui, sub) {
                    ([0x00, 0x80, 0xc2], 1) if d.len() >= 2 => info.pvid = Some(u16::from_be_bytes([d[0], d[1]])),
                    ([0x00, 0x80, 0xc2], 3) if d.len() >= 3 => {
                        let vid = u16::from_be_bytes([d[0], d[1]]);
                        let nl = usize::from(d[2]);
                        let name = d.get(3..3 + nl).map(text).unwrap_or_default();
                        if info.vlans.len() < 4096 {
                            info.vlans.push(Vlan { vid, name });
                        }
                    }
                    ([0x00, 0x12, 0x0f], 4) if d.len() >= 2 => info.mtu = Some(u32::from(u16::from_be_bytes([d[0], d[1]]))),
                    _ => {}
                }
            }
            _ => {}
        }
        i += len;
    }
    if info.chassis.is_empty() && info.switch.is_empty() && info.port.is_empty() {
        return None;
    }
    Some(info)
}

/// Charge utile CDP (après LLC/SNAP) : version, TTL, checksum puis TLV.
pub fn parse_cdp(p: &[u8]) -> Option<CdpInfo> {
    if p.len() < 4 {
        return None;
    }
    let mut info = CdpInfo::default();
    let mut i = 4usize;
    while i + 4 <= p.len() {
        let t = u16::from_be_bytes([p[i], p[i + 1]]);
        let len = usize::from(u16::from_be_bytes([p[i + 2], p[i + 3]]));
        if len < 4 || i + len > p.len() {
            break;
        }
        let v = &p[i + 4..i + len];
        match t {
            0x0001 => info.switch = text(v),
            0x0003 => info.port = text(v),
            0x0005 => info.version = text(v).lines().next().unwrap_or("").trim().to_string(),
            0x0006 => info.platform = text(v),
            0x000a if v.len() >= 2 => info.native_vlan = Some(u16::from_be_bytes([v[0], v[1]])),
            // Addresses : nombre (4), type (1), longueur proto (1), proto, longueur adresse (2), adresse.
            0x0002 if v.len() >= 6 => {
                let plen = usize::from(v[5]);
                let aoff = 6 + plen + 2;
                if let Some(a) = v.get(aoff..aoff + 4) {
                    info.mgmt = format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
                }
            }
            _ => {}
        }
        i += len;
    }
    if info.switch.is_empty() && info.port.is_empty() {
        return None;
    }
    Some(info)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn tlv(t: u8, v: &[u8]) -> Vec<u8> {
        let len = v.len();
        let mut o = vec![(t << 1) | ((len >> 8) as u8 & 1), (len & 0xff) as u8];
        o.extend_from_slice(v);
        o
    }

    pub fn lldp_frame() -> Vec<u8> {
        let mut f = vec![0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e, 0x02, 0, 0, 0, 0, 1, 0x88, 0xcc];
        f.extend(tlv(1, &[4, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]));
        f.extend(tlv(2, b"\x05Gi1/0/24"));
        f.extend(tlv(3, &[0, 120]));
        f.extend(tlv(4, b"Bureau - prise 24"));
        f.extend(tlv(5, b"sw-core-a"));
        f.extend(tlv(6, b"Example switch OS 1.0"));
        f.extend(tlv(8, &[5, 1, 192, 0, 2, 2, 2, 0, 0, 0, 1, 0]));
        f.extend(tlv(127, &[0x00, 0x80, 0xc2, 1, 0, 20]));
        let mut vn = vec![0x00, 0x80, 0xc2, 3, 0, 10, 8];
        vn.extend_from_slice(b"SERVEURS");
        f.extend(tlv(127, &vn));
        f.extend(tlv(127, &[0x00, 0x12, 0x0f, 4, 0x23, 0x28]));
        f.extend(tlv(0, &[]));
        f
    }

    #[test]
    fn lldp_full() {
        let Frame::Lldp(i) = classify(&lldp_frame()) else { panic!("LLDP attendu") };
        assert_eq!(i.chassis, "00:00:5e:00:53:01");
        assert_eq!(i.port, "Gi1/0/24");
        assert_eq!(i.switch, "sw-core-a");
        assert_eq!(i.port_desc, "Bureau - prise 24");
        assert_eq!(i.mgmt, "192.0.2.2");
        assert_eq!(i.pvid, Some(20));
        assert_eq!(i.mtu, Some(9000));
        assert_eq!(i.vlans, vec![Vlan { vid: 10, name: "SERVEURS".into() }]);
    }

    pub fn cdp_frame() -> Vec<u8> {
        let mut f = vec![0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc, 0x02, 0, 0, 0, 0, 1, 0x00, 0x00];
        f.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00]);
        f.extend_from_slice(&[0x02, 180, 0x00, 0x00]);
        let tlv = |t: u16, v: &[u8]| -> Vec<u8> {
            let mut o = t.to_be_bytes().to_vec();
            o.extend_from_slice(&((v.len() + 4) as u16).to_be_bytes());
            o.extend_from_slice(v);
            o
        };
        f.extend(tlv(1, b"sw-dist-b.corp.example"));
        f.extend(tlv(2, &[0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 198, 51, 100, 7]));
        f.extend(tlv(3, b"GigabitEthernet1/0/24"));
        f.extend(tlv(5, b"Version 17.6\nsuite"));
        f.extend(tlv(6, b"Example C9300"));
        f.extend(tlv(0x0a, &[0, 20]));
        f
    }

    #[test]
    fn cdp_full() {
        let Frame::Cdp(c) = classify(&cdp_frame()) else { panic!("CDP attendu") };
        assert_eq!(c.switch, "sw-dist-b.corp.example");
        assert_eq!(c.port, "GigabitEthernet1/0/24");
        assert_eq!(c.version, "Version 17.6");
        assert_eq!(c.platform, "Example C9300");
        assert_eq!(c.native_vlan, Some(20));
        assert_eq!(c.mgmt, "198.51.100.7");
    }

    #[test]
    fn truncated_frames_never_panic() {
        for f in [lldp_frame(), cdp_frame()] {
            for cut in 0..f.len() {
                let _ = classify(&f[..cut]);
            }
        }
        assert_eq!(classify(&[0u8; 10]), Frame::Other);
        // TLV de longueur maximale annoncée mais absente.
        assert_eq!(parse_lldp(&[0x03, 0xff]), None);
    }
}
