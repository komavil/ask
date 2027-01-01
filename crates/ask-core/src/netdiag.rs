// SPDX-License-Identifier: AGPL-3.0-or-later
//! Diagnostics SNMP v2c des switchs : port d'une MAC, santé des ports
//! (erreurs/CRC/duplex/vitesse), état du spanning-tree. Les équipements sont
//! interrogés en parallèle (un thread par switch, liste bornée par la validation).

use crate::{msg, Msg};
use crate::snmp::{self, Val};
use serde::Serialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;

pub(crate) const SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5];
pub(crate) const IF_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1];
pub(crate) const IF_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2];
pub(crate) const BASEPORT_IF: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2];
pub(crate) const FDB_PORT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 2];
const IF_IN_ERR: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 14];
const IF_OUT_ERR: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 20];
const IF_SPEED: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 5];
const IF_OPER: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8];
const DOT3_DUPLEX: &[u32] = &[1, 3, 6, 1, 2, 1, 10, 7, 2, 1, 19];
const DOT3_FCS: &[u32] = &[1, 3, 6, 1, 2, 1, 10, 7, 2, 1, 3];
const BRIDGE_ADDR: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 1, 1];
const STP_DESIG_ROOT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 2, 5];
const STP_ROOT_PORT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 2, 7];
const STP_PORT_STATE: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 2, 15, 1, 3];

pub(crate) fn sysname(ip: Ipv4Addr, c: &str) -> crate::Result<String> {
    Ok(snmp::walk(ip, c, SYS_NAME)?.first().map(|(_, v)| v.as_string()).unwrap_or_default())
}

pub(crate) fn walk_map_i64(ip: Ipv4Addr, c: &str, base: &[u32]) -> HashMap<u32, i64> {
    snmp::walk(ip, c, base)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(oid, v)| Some((*oid.last()?, v.as_i64()?)))
        .collect()
}

pub(crate) fn walk_map_str(ip: Ipv4Addr, c: &str, base: &[u32]) -> HashMap<u32, String> {
    snmp::walk(ip, c, base).unwrap_or_default().into_iter().filter_map(|(oid, v)| Some((*oid.last()?, v.as_string()))).collect()
}

pub(crate) fn ifnames(ip: Ipv4Addr, c: &str) -> HashMap<u32, String> {
    let m = walk_map_str(ip, c, IF_NAME);
    if m.is_empty() {
        walk_map_str(ip, c, IF_DESCR)
    } else {
        m
    }
}

/// FDB : MAC « aa:bb:… » → numéro de bridge-port (index = 6 derniers sous-OID).
pub(crate) fn walk_fdb(ip: Ipv4Addr, c: &str) -> HashMap<String, i64> {
    snmp::walk(ip, c, FDB_PORT)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(oid, v)| {
            if oid.len() < 6 {
                return None;
            }
            let mac = oid[oid.len() - 6..].iter().map(|b| format!("{:02x}", b & 0xff)).collect::<Vec<_>>().join(":");
            Some((mac, v.as_i64()?))
        })
        .collect()
}

pub(crate) fn scalar_i64(ip: Ipv4Addr, c: &str, base: &[u32]) -> Option<i64> {
    snmp::walk(ip, c, base).ok()?.first().and_then(|(_, v)| v.as_i64())
}

fn scalar_bytes(ip: Ipv4Addr, c: &str, base: &[u32]) -> Option<Vec<u8>> {
    snmp::walk(ip, c, base).ok()?.into_iter().next().and_then(|(_, v)| if let Val::Str(b) = v { Some(b) } else { None })
}

fn mac_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

/// Exécute `f` sur chaque équipement en parallèle, ordre d'entrée conservé.
pub(crate) fn par_map<T: Send>(ips: &[Ipv4Addr], f: impl Fn(Ipv4Addr) -> T + Sync) -> Vec<T> {
    std::thread::scope(|s| {
        let hs: Vec<_> = ips.iter().map(|ip| s.spawn(|| f(*ip))).collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}

// ─────────────────────── Port d'une MAC ───────────────────────

#[derive(Debug, Serialize)]
pub struct PortHit {
    pub ip: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Msg>,
    pub name: String,
    pub port: String,
    pub macs_on_port: usize,
}

#[derive(Debug, Serialize)]
pub struct FindPort {
    pub mac: String,
    pub found: bool,
    pub results: Vec<PortHit>,
}

/// Cherche `mac` (déjà normalisée) dans le FDB de chaque switch. Le port qui
/// porte le moins de MAC est très probablement le port d'accès.
pub fn find_port(mac: &str, ips: &[Ipv4Addr], c: &str) -> FindPort {
    let mut hits: Vec<PortHit> = par_map(ips, |ip| {
        let name = match sysname(ip, c) {
            Ok(n) => n,
            Err(e) => return Some(PortHit { ip: ip.to_string(), ok: false, error: Some(e.message), name: String::new(), port: String::new(), macs_on_port: usize::MAX }),
        };
        let fdb = walk_fdb(ip, c);
        let bp = *fdb.get(mac)?;
        let macs = fdb.values().filter(|p| **p == bp).count();
        let baseport = walk_map_i64(ip, c, BASEPORT_IF);
        let names = ifnames(ip, c);
        let ifidx = baseport.get(&(bp as u32)).copied().unwrap_or(bp);
        let port = names.get(&(ifidx as u32)).cloned().unwrap_or_else(|| format!("if{ifidx}"));
        Some(PortHit { ip: ip.to_string(), ok: true, error: None, name, port, macs_on_port: macs })
    })
    .into_iter()
    .flatten()
    .collect();
    hits.sort_by_key(|h| h.macs_on_port);
    let found = hits.iter().any(|h| h.ok);
    for h in &mut hits {
        if !h.ok {
            h.macs_on_port = 0;
        }
    }
    FindPort { mac: mac.to_string(), found, results: hits }
}

// ─────────────────────── Santé des ports ───────────────────────

#[derive(Debug, Serialize)]
pub struct BadPort {
    pub port: String,
    pub errors: i64,
    pub half: bool,
    /// Débit négocié en Mbit/s (0 = inconnu).
    pub mbps: i64,
    pub detail: Msg,
}

#[derive(Debug, Serialize)]
pub struct SwitchHealth {
    pub ip: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Msg>,
    pub name: String,
    pub bad_ports: Vec<BadPort>,
}

#[derive(Debug, Serialize)]
pub struct Switches<T> {
    pub switches: Vec<T>,
}

pub fn port_health(ips: &[Ipv4Addr], c: &str) -> Switches<SwitchHealth> {
    Switches { switches: par_map(ips, |ip| health_one(ip, c)) }
}

/// Port en faute : erreurs, half-duplex ou débit ≤ 10 Mbit/s (`speed` en bit/s) ; `None` si tout va bien.
pub fn bad_port(port: &str, errors: i64, half: bool, speed: i64) -> Option<BadPort> {
    let mbps = speed / 1_000_000;
    let mut r = Vec::new();
    if errors > 0 {
        r.push(msg!("health.errors", n = errors));
    }
    if half {
        r.push(msg!("health.half"));
    }
    if speed > 0 && speed <= 10_000_000 {
        r.push(msg!("health.speed", n = mbps));
    }
    (!r.is_empty()).then(|| BadPort { port: port.into(), errors, half, mbps, detail: Msg::join(", ", r) })
}

fn health_one(ip: Ipv4Addr, c: &str) -> SwitchHealth {
    let name = match sysname(ip, c) {
        Ok(n) => n,
        Err(e) => return SwitchHealth { ip: ip.to_string(), ok: false, error: Some(e.message), name: String::new(), bad_ports: vec![] },
    };
    let names = ifnames(ip, c);
    let (in_err, out_err, fcs) = (walk_map_i64(ip, c, IF_IN_ERR), walk_map_i64(ip, c, IF_OUT_ERR), walk_map_i64(ip, c, DOT3_FCS));
    let (speed, oper, duplex) = (walk_map_i64(ip, c, IF_SPEED), walk_map_i64(ip, c, IF_OPER), walk_map_i64(ip, c, DOT3_DUPLEX));
    let mut bad: Vec<BadPort> = names
        .iter()
        .filter(|(idx, _)| oper.get(idx).copied().unwrap_or(1) == 1)
        .filter_map(|(idx, pname)| {
            let g = |m: &HashMap<u32, i64>| m.get(idx).copied().unwrap_or(0);
            let errs = g(&in_err).saturating_add(g(&out_err)).saturating_add(g(&fcs));
            let half = duplex.get(idx).copied() == Some(2);
            let spd = g(&speed);
            bad_port(pname, errs, half, spd)
        })
        .collect();
    bad.sort_by_key(|b| std::cmp::Reverse(b.errors));
    bad.truncate(12);
    SwitchHealth { ip: ip.to_string(), ok: true, error: None, name, bad_ports: bad }
}

// ─────────────────────── Spanning-tree ───────────────────────

#[derive(Debug, Serialize)]
pub struct StpInfo {
    pub ip: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Msg>,
    pub name: String,
    pub is_root: bool,
    pub root_mac: String,
    pub root_port: String,
    pub blocked: Vec<String>,
}

pub fn stp_info(ips: &[Ipv4Addr], c: &str) -> Switches<StpInfo> {
    Switches { switches: par_map(ips, |ip| stp_one(ip, c)) }
}

fn stp_one(ip: Ipv4Addr, c: &str) -> StpInfo {
    let name = match sysname(ip, c) {
        Ok(n) => n,
        Err(e) => {
            return StpInfo { ip: ip.to_string(), ok: false, error: Some(e.message), name: String::new(), is_root: false, root_mac: String::new(), root_port: String::new(), blocked: vec![] }
        }
    };
    let own = scalar_bytes(ip, c, BRIDGE_ADDR).unwrap_or_default();
    let desig = scalar_bytes(ip, c, STP_DESIG_ROOT).unwrap_or_default();
    // Bridge ID = 2 octets de priorité + 6 octets MAC.
    let root_mac = if desig.len() == 8 { &desig[2..8] } else { &desig[..] };
    let root_port_bp = scalar_i64(ip, c, STP_ROOT_PORT).unwrap_or(0);
    let baseport = walk_map_i64(ip, c, BASEPORT_IF);
    let names = ifnames(ip, c);
    let portname = |bp: i64| {
        let ifidx = baseport.get(&(bp as u32)).copied().unwrap_or(bp);
        names.get(&(ifidx as u32)).cloned().unwrap_or_else(|| format!("if{ifidx}"))
    };
    let mut blocked: Vec<String> = walk_map_i64(ip, c, STP_PORT_STATE).iter().filter(|(_, st)| **st == 2).map(|(bp, _)| portname(i64::from(*bp))).collect();
    blocked.sort();
    StpInfo {
        ip: ip.to_string(),
        ok: true,
        error: None,
        name,
        is_root: !own.is_empty() && own == root_mac,
        root_mac: if root_mac.len() == 6 { mac_of(root_mac) } else { String::new() },
        root_port: if root_port_bp > 0 { portname(root_port_bp) } else { String::new() },
        blocked,
    }
}
