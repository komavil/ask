// SPDX-License-Identifier: AGPL-3.0-or-later
//! Détection de serveur DHCP pirate, sans rien installer.
//!
//! Technique « relais » : un `DHCPDISCOVER` portant notre IP en `giaddr` ;
//! les serveurs renvoient leurs `DHCPOFFER` en unicast vers `giaddr:67`. On
//! recense les serveurs distincts (option 54). Plus d'un = anomalie.
//! Le port 67 est privilégié : droits administrateur / root (ou
//! CAP_NET_BIND_SERVICE) requis.

use crate::{Error, Result};
use serde::Serialize;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Debug, Serialize)]
pub struct Server {
    pub server: String,
    pub offered: String,
    pub host: String,
}

#[derive(Debug, Serialize)]
pub struct ScanResult {
    /// `none` | `ok` | `rogue`
    pub verdict: &'static str,
    pub count: usize,
    pub servers: Vec<Server>,
}

pub fn scan(seconds: u64) -> Result<ScanResult> {
    let sock = UdpSocket::bind(("0.0.0.0", 67u16)).map_err(|e| {
        Error::failed(format!("liaison du port 67 impossible ({e}) — lancer ASK en administrateur (port DHCP privilégié)"))
    })?;
    sock.set_broadcast(true)?;
    sock.set_read_timeout(Some(Duration::from_millis(300)))?;
    let myip = crate::net::local_ipv4().unwrap_or(Ipv4Addr::UNSPECIFIED);
    let seed = crate::net::seed();
    let xid = (seed & 0xffff_ffff) as u32;
    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&seed.to_be_bytes()[2..8]);
    chaddr[0] = (chaddr[0] & 0xfe) | 0x02; // MAC locale-administrée, unicast
    let discover = build_discover(xid, myip, &chaddr);
    let _ = sock.send_to(&discover, ("255.255.255.255", 67));

    let seconds = seconds.clamp(2, 30);
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let half = Instant::now() + Duration::from_secs(seconds / 2);
    let mut resent = false;
    let mut servers: Vec<(Ipv4Addr, Ipv4Addr)> = Vec::new();
    let mut buf = [0u8; 1500];
    while Instant::now() < deadline {
        if !resent && Instant::now() >= half {
            let _ = sock.send_to(&discover, ("255.255.255.255", 67));
            resent = true;
        }
        let Ok((n, _)) = sock.recv_from(&mut buf) else { continue };
        if let Some((srv, yi)) = parse_reply(&buf[..n], xid) {
            if !servers.iter().any(|(s, _)| *s == srv) {
                servers.push((srv, yi));
            }
        }
    }
    let verdict = match servers.len() {
        0 => "none",
        1 => "ok",
        _ => "rogue",
    };
    Ok(ScanResult {
        verdict,
        count: servers.len(),
        servers: servers
            .iter()
            .map(|(s, y)| Server { server: s.to_string(), offered: y.to_string(), host: crate::net::reverse_dns(*s).unwrap_or_default() })
            .collect(),
    })
}

/// BOOTP/DHCPDISCOVER en mode relais (giaddr = notre IP).
pub fn build_discover(xid: u32, giaddr: Ipv4Addr, chaddr: &[u8; 6]) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // Ethernet
    p[2] = 6;
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[24..28].copy_from_slice(&giaddr.octets());
    p[28..34].copy_from_slice(chaddr);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, 1]); // DHCPDISCOVER
    p.extend_from_slice(&[55, 3, 1, 3, 6]); // masque, routeur, DNS
    p.push(255);
    p
}

/// (Server-Id, IP offerte) si `buf` est un OFFER/ACK pour `xid`.
pub fn parse_reply(buf: &[u8], xid: u32) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if buf.len() < 240 || buf[0] != 2 || buf[4..8] != xid.to_be_bytes() || buf[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let yiaddr = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
    let (mut server, mut msg_type) = (None, 0u8);
    let mut i = 240;
    while i < buf.len() {
        match buf[i] {
            255 => break,
            0 => {
                i += 1;
                continue;
            }
            t => {
                let len = usize::from(*buf.get(i + 1)?);
                let val = buf.get(i + 2..i + 2 + len)?;
                match t {
                    53 if len >= 1 => msg_type = val[0],
                    54 if len == 4 => server = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3])),
                    _ => {}
                }
                i += 2 + len;
            }
        }
    }
    matches!(msg_type, 2 | 5).then(|| (server.unwrap_or(yiaddr), yiaddr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(xid: u32, server: [u8; 4], yi: [u8; 4], typ: u8) -> Vec<u8> {
        let mut p = vec![0u8; 240];
        p[0] = 2;
        p[4..8].copy_from_slice(&xid.to_be_bytes());
        p[16..20].copy_from_slice(&yi);
        p[236..240].copy_from_slice(&[99, 130, 83, 99]);
        p.extend_from_slice(&[0, 53, 1, typ, 54, 4]);
        p.extend_from_slice(&server);
        p.extend_from_slice(&[1, 4, 255, 255, 255, 0, 255]);
        p
    }

    #[test]
    fn discover_layout() {
        let p = build_discover(0xdeadbeef, Ipv4Addr::new(192, 0, 2, 10), &[2, 0, 0, 0, 0, 1]);
        assert_eq!(p[0], 1);
        assert_eq!(&p[4..8], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(&p[24..28], &[192, 0, 2, 10]);
        assert_eq!(&p[240..243], &[53, 1, 1]);
        assert_eq!(*p.last().unwrap(), 255);
    }

    #[test]
    fn parse_offer_ack() {
        let o = offer(7, [192, 0, 2, 1], [192, 0, 2, 50], 2);
        assert_eq!(parse_reply(&o, 7), Some((Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 50))));
        assert_eq!(parse_reply(&o, 8), None, "xid différent");
        assert_eq!(parse_reply(&offer(7, [192, 0, 2, 1], [192, 0, 2, 50], 5), 7).map(|x| x.0), Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(parse_reply(&offer(7, [192, 0, 2, 1], [192, 0, 2, 50], 6), 7), None, "NAK ignoré");
    }

    #[test]
    fn truncated_options_never_panic() {
        let o = offer(7, [192, 0, 2, 1], [192, 0, 2, 50], 2);
        for cut in 0..o.len() {
            let _ = parse_reply(&o[..cut], 7);
        }
        let mut bad = o[..240].to_vec();
        bad.extend_from_slice(&[53, 200]); // longueur au-delà du tampon
        assert_eq!(parse_reply(&bad, 7), None);
    }
}
