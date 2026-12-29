// SPDX-License-Identifier: AGPL-3.0-or-later
//! Scan SNMP v2c d'une plage (déjà validée et bornée par `validate::range`) :
//! sondes en parallèle, nombre de threads plafonné.

use crate::snmp::{self, Probe};
use serde::Serialize;
use std::net::Ipv4Addr;
use crate::stream::Sink;
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// Threads de sonde simultanés par scan.
pub const WORKERS: usize = 32;

#[derive(Debug, Serialize)]
pub struct ScanResult {
    pub scanned: usize,
    pub hosts: Vec<Probe>,
}

pub fn scan(ips: &[Ipv4Addr], community: &str) -> ScanResult {
    let found = Mutex::new(Vec::<(u32, Probe)>::new());
    let idx = AtomicUsize::new(0);
    std::thread::scope(|sc| {
        for _ in 0..ips.len().clamp(1, WORKERS) {
            sc.spawn(|| loop {
                let i = idx.fetch_add(1, Ordering::Relaxed);
                let Some(ip) = ips.get(i) else { break };
                if let Some(p) = snmp::probe(*ip, community, Duration::from_millis(900)) {
                    found.lock().unwrap_or_else(|e| e.into_inner()).push((u32::from(*ip), p));
                }
            });
        }
    });
    let mut v = found.into_inner().unwrap_or_else(|e| e.into_inner());
    v.sort_by_key(|(ip, _)| *ip);
    ScanResult { scanned: ips.len(), hosts: v.into_iter().map(|(_, p)| p).collect() }
}

/// Variante en direct : `start {total}`, puis `host {Probe}` à chaque hôte
/// trouvé et `progress {done, total, found}` (au plus ~4 par seconde), enfin
/// `done {scanned, found, secs}`. S'arrête quand le destinataire part.
pub fn scan_stream(ips: &[Ipv4Addr], community: &str, sink: &mut dyn Sink) {
    let t0 = std::time::Instant::now();
    let total = ips.len();
    if !sink.emit("start", json!({ "total": total })) {
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel::<Option<Probe>>();
    let idx = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let mut found = 0usize;
    std::thread::scope(|sc| {
        for _ in 0..ips.len().clamp(1, WORKERS) {
            let tx = tx.clone();
            let (idx, stop) = (&idx, &stop);
            sc.spawn(move || loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let i = idx.fetch_add(1, Ordering::Relaxed);
                let Some(ip) = ips.get(i) else { break };
                let r = snmp::probe(*ip, community, Duration::from_millis(900));
                if tx.send(r).is_err() {
                    break;
                }
            });
        }
        drop(tx);
        let mut done = 0usize;
        let mut last = std::time::Instant::now();
        for r in rx {
            done += 1;
            let mut alive = true;
            if let Some(p) = r {
                found += 1;
                alive = sink.emit("host", serde_json::to_value(&p).unwrap_or_default());
            }
            if alive && (last.elapsed() >= Duration::from_millis(250) || done == total) {
                last = std::time::Instant::now();
                alive = sink.emit("progress", json!({ "done": done, "total": total, "found": found }));
            }
            if !alive {
                stop.store(true, Ordering::Relaxed);
                break;
            }
        }
    });
    if !stop.load(Ordering::Relaxed) {
        sink.emit("done", json!({ "scanned": total, "found": found, "secs": crate::ping::round3(t0.elapsed().as_secs_f64()) }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::Collect;

    #[test]
    fn stream_reports_progress_and_done() {
        // Adresses de documentation : aucune réponse SNMP attendue.
        let ips: Vec<Ipv4Addr> = (1..=3).map(|i| Ipv4Addr::new(127, 0, 0, i)).collect();
        let mut c = Collect::default();
        scan_stream(&ips, "public", &mut c);
        assert_eq!(c.0.first().unwrap().0, "start");
        assert_eq!(c.0.last().unwrap().0, "done");
        assert!(c.0.iter().any(|(e, v)| e == "progress" && v["done"] == 3));
    }

    #[test]
    fn stream_stops_when_client_leaves() {
        let ips: Vec<Ipv4Addr> = (1..=200).map(|i| Ipv4Addr::new(127, 0, 1, i as u8)).collect();
        let mut n = 0;
        let mut sink = |e: &str, _v: serde_json::Value| {
            n += 1;
            e == "start"
        };
        scan_stream(&ips, "public", &mut sink);
        assert!(n <= 3, "{n}");
    }
}
