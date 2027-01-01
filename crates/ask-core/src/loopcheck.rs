// SPDX-License-Identifier: AGPL-3.0-or-later
//! Détection de boucle réseau (niveau 2), sans pilote :
//! - sonde broadcast UDP active : un jeton unique par datagramme ; une boucle
//!   de commutation le fait revenir de nombreuses fois ;
//! - ping en doublons : un même seq ICMP reçu plusieurs fois ;
//! - localisation SNMP : changements STP, broadcast/multicast par port, MAC flapping.

use crate::{msg, Msg};
use crate::netdiag::{ifnames, par_map, scalar_i64, sysname, walk_fdb, walk_map_i64, BASEPORT_IF};
use crate::snmp::{self, Val};
use crate::{Error, Result};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAGIC: &[u8; 8] = b"ASKLOOP1";

#[derive(Debug, Serialize)]
pub struct BroadcastResult {
    /// `ok` | `warn` | `loop`
    pub verdict: &'static str,
    pub sent: usize,
    pub received: usize,
    pub max_dup: usize,
    pub dup_tokens: usize,
    pub amplification: f64,
    pub others: usize,
    pub seconds: u64,
    pub port: u16,
}

/// Verdict de la sonde broadcast. Réseau sain : chaque jeton revient au plus
/// une fois (relivraison locale) ; une boucle multiplie les copies.
pub fn broadcast_verdict(max_dup: usize, amp: f64) -> &'static str {
    if max_dup >= 3 || amp >= 2.0 {
        "loop"
    } else if max_dup == 2 || amp > 1.25 {
        "warn"
    } else {
        "ok"
    }
}

/// Port UDP par défaut de la sonde broadcast.
pub const DEFAULT_PORT: u16 = 50137;

pub fn run(port: u16, seconds: u64) -> Result<BroadcastResult> {
    let seconds = seconds.clamp(2, 60);
    let sock = UdpSocket::bind(("0.0.0.0", port)).map_err(|e| Error::failed(msg!("loop.bind", port = port, e = e)))?;
    sock.set_broadcast(true)?;
    sock.set_read_timeout(Some(Duration::from_millis(200)))?;
    let rs = sock.try_clone()?;
    let received: Arc<Mutex<HashMap<u64, usize>>> = Arc::default();
    let mine: Arc<Mutex<HashSet<u64>>> = Arc::default();
    let others = Arc::new(Mutex::new(0usize));
    let stop = Arc::new(AtomicBool::new(false));
    let (r2, m2, o2, s2) = (received.clone(), mine.clone(), others.clone(), stop.clone());
    let listener = std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        while !s2.load(Ordering::Relaxed) {
            if let Ok((n, _)) = rs.recv_from(&mut buf) {
                if n >= 16 && &buf[..8] == MAGIC {
                    let mut t = [0u8; 8];
                    t.copy_from_slice(&buf[8..16]);
                    let tok = u64::from_be_bytes(t);
                    if m2.lock().unwrap_or_else(|e| e.into_inner()).contains(&tok) {
                        *r2.lock().unwrap_or_else(|e| e.into_inner()).entry(tok).or_insert(0) += 1;
                    } else {
                        *o2.lock().unwrap_or_else(|e| e.into_inner()) += 1;
                    }
                }
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut seed = crate::net::seed();
    let mut sent = 0usize;
    while Instant::now() < deadline {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        mine.lock().unwrap_or_else(|e| e.into_inner()).insert(seed);
        let mut pkt = MAGIC.to_vec();
        pkt.extend_from_slice(&seed.to_be_bytes());
        let _ = sock.send_to(&pkt, ("255.255.255.255", port));
        sent += 1;
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::sleep(Duration::from_millis(700));
    stop.store(true, Ordering::Relaxed);
    let _ = listener.join();
    let recv = received.lock().unwrap_or_else(|e| e.into_inner());
    let own: usize = recv.values().sum();
    let max_dup = recv.values().copied().max().unwrap_or(0);
    let amp = if sent > 0 { own as f64 / sent as f64 } else { 0.0 };
    let others_n = *others.lock().unwrap_or_else(|e| e.into_inner());
    Ok(BroadcastResult {
        verdict: broadcast_verdict(max_dup, amp),
        sent,
        received: own,
        max_dup,
        dup_tokens: recv.values().filter(|&&c| c >= 2).count(),
        amplification: (amp * 100.0).round() / 100.0,
        others: others_n,
        seconds,
        port,
    })
}

#[derive(Debug, Serialize)]
pub struct DupPing {
    /// `ok` | `loop` | `unreach`
    pub verdict: &'static str,
    pub target: String,
    pub probes: usize,
    pub replies: usize,
    pub dup_seqs: usize,
    pub max_dup: usize,
}

/// `count` echos vers `ip` ; un seq reçu plusieurs fois = boucle sur le chemin.
pub fn dup_ping(ip: Ipv4Addr, count: u16) -> Result<DupPing> {
    let mut p = crate::ping::Pinger::new(ip)?;
    let (mut probes, mut replies, mut dup_seqs, mut max_dup) = (0, 0, 0, 0);
    for seq in 0..count.clamp(1, 200) {
        let (c, _) = p.dup_probe(seq, Duration::from_millis(800))?;
        probes += 1;
        replies += c;
        if c >= 2 {
            dup_seqs += 1;
        }
        max_dup = max_dup.max(c);
        std::thread::sleep(Duration::from_millis(150));
    }
    let verdict = if dup_seqs > 0 || max_dup >= 2 {
        "loop"
    } else if replies == 0 {
        "unreach"
    } else {
        "ok"
    };
    Ok(DupPing { verdict, target: ip.to_string(), probes, replies, dup_seqs, max_dup })
}

// ──────────────── Localisation SNMP ────────────────

const IF_IN_BCAST: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 3];
const IF_IN_MCAST: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 2];
const STP_TOPCH: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 2, 4];
const STP_SINCE: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 2, 3];
const ARP_OLD: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 22, 1, 2];
const ARP_NEW: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 35, 1, 4];

#[derive(Debug, Serialize)]
pub struct TopPort {
    pub port: String,
    pub pps: f64,
}

#[derive(Debug, Serialize)]
pub struct Flap {
    pub mac: String,
    pub vendor: String,
    pub ip: String,
    pub host: String,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Serialize, Default)]
pub struct SwitchLoop {
    pub ip: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Msg>,
    pub name: String,
    pub stp_topo: Option<i64>,
    pub stp_since_s: Option<i64>,
    pub max_pps: f64,
    pub top_ports: Vec<TopPort>,
    pub flaps: Vec<Flap>,
    pub verdict: &'static str,
}

#[derive(Debug, Serialize)]
pub struct SnmpLoop {
    pub verdict: &'static str,
    pub switches: Vec<SwitchLoop>,
}

pub fn switch_verdict(flaps: usize, max_pps: f64, stp_since_s: Option<i64>) -> &'static str {
    if flaps > 0 || max_pps >= 1000.0 {
        "loop"
    } else if max_pps >= 200.0 || stp_since_s.is_some_and(|s| s < 10) {
        "warn"
    } else {
        "ok"
    }
}

pub fn snmp_analyze(ips: &[Ipv4Addr], c: &str) -> SnmpLoop {
    let switches = par_map(ips, |ip| analyze_one(ip, c));
    let verdict = if switches.iter().any(|s| s.verdict == "loop") { "loop" } else { "ok" };
    SnmpLoop { verdict, switches }
}

fn analyze_one(ip: Ipv4Addr, c: &str) -> SwitchLoop {
    let name = match sysname(ip, c) {
        Ok(n) => n,
        Err(e) => return SwitchLoop { ip: ip.to_string(), ok: false, error: Some(e.message), verdict: "error", ..Default::default() },
    };
    let names = ifnames(ip, c);
    let portname = |i: i64| names.get(&(i as u32)).cloned().unwrap_or_else(|| format!("if{i}"));
    let stp_topo = scalar_i64(ip, c, STP_TOPCH);
    let stp_since_s = scalar_i64(ip, c, STP_SINCE).map(|t| t / 100);

    let t0 = Instant::now();
    let (b0, m0) = (walk_map_i64(ip, c, IF_IN_BCAST), walk_map_i64(ip, c, IF_IN_MCAST));
    std::thread::sleep(Duration::from_millis(1200));
    let (b1, m1) = (walk_map_i64(ip, c, IF_IN_BCAST), walk_map_i64(ip, c, IF_IN_MCAST));
    let el = t0.elapsed().as_secs_f64().max(0.5);
    let mut ports: Vec<(i64, f64)> = b1
        .iter()
        .filter_map(|(idx, v1)| {
            let db = v1.saturating_sub(*b0.get(idx).unwrap_or(v1)).max(0);
            let dm = m1.get(idx).copied().unwrap_or(0).saturating_sub(m0.get(idx).copied().unwrap_or(0)).max(0);
            let pps = (db + dm) as f64 / el;
            (pps >= 1.0).then_some((i64::from(*idx), pps))
        })
        .collect();
    ports.sort_by(|a, b| b.1.total_cmp(&a.1));
    ports.truncate(4);
    let max_pps = ports.first().map(|p| p.1).unwrap_or(0.0);

    let baseport = walk_map_i64(ip, c, BASEPORT_IF);
    let arp = arp_map(ip, c);
    let f0 = walk_fdb(ip, c);
    std::thread::sleep(Duration::from_millis(900));
    let f1 = walk_fdb(ip, c);
    let mut flaps = Vec::new();
    for (mac, p1) in &f1 {
        let Some(p0) = f0.get(mac) else { continue };
        if p0 == p1 {
            continue;
        }
        let bp = |p: &i64| portname(*baseport.get(&(*p as u32)).unwrap_or(p));
        let ipaddr = arp.get(mac).cloned().unwrap_or_default();
        flaps.push(Flap {
            vendor: crate::oui::lookup_mac(mac).unwrap_or_default(),
            host: ipaddr.parse().ok().and_then(crate::net::reverse_dns).unwrap_or_default(),
            ip: ipaddr,
            from: bp(p0),
            to: bp(p1),
            mac: mac.clone(),
        });
        if flaps.len() >= 6 {
            break;
        }
    }
    SwitchLoop {
        ip: ip.to_string(),
        ok: true,
        error: None,
        name,
        verdict: switch_verdict(flaps.len(), max_pps, stp_since_s),
        stp_topo,
        stp_since_s,
        max_pps: max_pps.round(),
        top_ports: ports.into_iter().map(|(i, p)| TopPort { port: portname(i), pps: p.round() }).collect(),
        flaps,
    }
}

/// Table ARP du switch (MAC → IP) : ancien OID puis récent ; IPv4 = 4 derniers sous-OID.
fn arp_map(ip: Ipv4Addr, c: &str) -> HashMap<String, String> {
    for base in [ARP_OLD, ARP_NEW] {
        let m: HashMap<String, String> = snmp::walk(ip, c, base)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(oid, v)| match v {
                Val::Str(b) if b.len() == 6 && oid.len() >= 4 => {
                    let a = &oid[oid.len() - 4..];
                    Some((b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":"), format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])))
                }
                _ => None,
            })
            .collect();
        if !m.is_empty() {
            return m;
        }
    }
    HashMap::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        assert_eq!(broadcast_verdict(1, 1.0), "ok");
        assert_eq!(broadcast_verdict(2, 1.0), "warn");
        assert_eq!(broadcast_verdict(1, 1.3), "warn");
        assert_eq!(broadcast_verdict(5, 1.0), "loop");
        assert_eq!(broadcast_verdict(1, 2.5), "loop");
        assert_eq!(switch_verdict(1, 0.0, None), "loop");
        assert_eq!(switch_verdict(0, 1500.0, None), "loop");
        assert_eq!(switch_verdict(0, 300.0, None), "warn");
        assert_eq!(switch_verdict(0, 0.0, Some(3)), "warn");
        assert_eq!(switch_verdict(0, 0.0, Some(3600)), "ok");
    }
}
