// SPDX-License-Identifier: AGPL-3.0-or-later
//! Ping ICMP réel, sans privilèges.
//! Linux : « ping socket » du noyau (SOCK_DGRAM/IPPROTO_ICMP, sysctl
//! `net.ipv4.ping_group_range`). Windows : IcmpSendEcho.

use crate::stream::Sink;
use serde::Serialize;
use serde_json::json;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const PAYLOAD: &[u8; 32] = b"abcdefghijklmnopqrstuvwabcdefghi";

/// Somme de contrôle Internet (RFC 1071).
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [b] = chunks.remainder() {
        sum += u32::from(*b) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Paquet ICMP echo request (8 octets d'en-tête + 32 octets de données).
pub fn echo_packet(ident: u16, seq: u16) -> [u8; 40] {
    let mut pkt = [0u8; 40];
    pkt[0] = 8;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..40].copy_from_slice(PAYLOAD);
    let ck = checksum(&pkt);
    pkt[2..4].copy_from_slice(&ck.to_be_bytes());
    pkt
}

#[cfg(unix)]
pub use unix_imp::Pinger;
#[cfg(windows)]
pub use win_imp::Pinger;

#[cfg(unix)]
mod unix_imp {
    use libc::*;
    use std::io;
    use std::mem;
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    pub struct Pinger {
        fd: c_int,
        target: Ipv4Addr,
        ident: u16,
    }

    impl Drop for Pinger {
        fn drop(&mut self) {
            // SAFETY: descripteur ouvert par `new`, fermé une seule fois.
            unsafe { close(self.fd) };
        }
    }

    impl Pinger {
        pub fn new(target: Ipv4Addr) -> io::Result<Pinger> {
            // SAFETY: appel système, retour vérifié.
            let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMP) };
            if fd < 0 {
                let e = io::Error::last_os_error();
                if matches!(e.raw_os_error(), Some(EACCES) | Some(EPERM)) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "sockets ICMP non autorisés pour cet utilisateur. Activer le ping non privilégié : \
                         sysctl -w net.ipv4.ping_group_range='0 2147483647' (ou lancer en root)",
                    ));
                }
                return Err(e);
            }
            let on: c_int = 1;
            // SAFETY: option entière, taille exacte.
            unsafe {
                setsockopt(fd, IPPROTO_IP, IP_RECVTTL, &on as *const c_int as *const c_void, mem::size_of::<c_int>() as socklen_t);
            }
            Ok(Pinger { fd, target, ident: (std::process::id() & 0xffff) as u16 })
        }

        fn send(&self, seq: u16) -> io::Result<Instant> {
            let pkt = super::echo_packet(self.ident, seq);
            // SAFETY: sockaddr_in POD initialisée à zéro.
            let mut dst: sockaddr_in = unsafe { mem::zeroed() };
            dst.sin_family = AF_INET as sa_family_t;
            dst.sin_addr.s_addr = u32::from_ne_bytes(self.target.octets());
            let start = Instant::now();
            // SAFETY: tampon et adresse valides pendant l'appel.
            let sent = unsafe {
                sendto(self.fd, pkt.as_ptr() as *const c_void, pkt.len(), 0, &dst as *const sockaddr_in as *const sockaddr, mem::size_of::<sockaddr_in>() as socklen_t)
            };
            if sent < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(start)
        }

        /// Attend des données jusqu'à `deadline`. Ok(false) = délai écoulé.
        fn wait(&self, deadline: Instant) -> io::Result<bool> {
            loop {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else { return Ok(false) };
                let mut pfd = pollfd { fd: self.fd, events: POLLIN, revents: 0 };
                let ms = remaining.as_millis().min(i32::MAX as u128) as c_int;
                // SAFETY: un seul pollfd valide.
                let p = unsafe { poll(&mut pfd, 1, ms) };
                if p < 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(EINTR) {
                        continue;
                    }
                    return Err(e);
                }
                return Ok(p > 0);
            }
        }

        /// Un echo ; `Ok(Some((rtt_ms, ttl)))`, `Ok(None)` = pas de réponse.
        pub fn ping(&mut self, seq: u16, timeout: Duration) -> io::Result<Option<(f64, Option<u8>)>> {
            let start = self.send(seq)?;
            let deadline = start + timeout;
            loop {
                if !self.wait(deadline)? {
                    return Ok(None);
                }
                let mut buf = [0u8; 128];
                let mut iov = iovec { iov_base: buf.as_mut_ptr() as *mut c_void, iov_len: buf.len() };
                let mut ctrl = [0u64; 16];
                // SAFETY: msghdr POD initialisée à zéro puis remplie.
                let mut msg: msghdr = unsafe { mem::zeroed() };
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = ctrl.as_mut_ptr() as *mut c_void;
                msg.msg_controllen = std::mem::size_of_val(&ctrl) as _;
                // SAFETY: msg pointe sur des tampons valides.
                let n = unsafe { recvmsg(self.fd, &mut msg, 0) };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(EINTR) {
                        continue;
                    }
                    return Err(e);
                }
                if (n as usize) < 8 || buf[0] != 0 || u16::from_be_bytes([buf[6], buf[7]]) != seq {
                    continue;
                }
                return Ok(Some((start.elapsed().as_secs_f64() * 1000.0, extract_ttl(&msg))));
            }
        }

        /// Ping en doublons : UN echo, puis compte les réponses pour ce seq
        /// pendant `window`. > 1 = paquet dupliqué (symptôme de boucle).
        pub fn dup_probe(&mut self, seq: u16, window: Duration) -> io::Result<(usize, Option<f64>)> {
            let start = self.send(seq)?;
            let deadline = start + window;
            let (mut count, mut first) = (0usize, None);
            while self.wait(deadline)? {
                let mut buf = [0u8; 128];
                // SAFETY: tampon de taille connue.
                let n = unsafe { recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
                if n < 8 || buf[0] != 0 || u16::from_be_bytes([buf[6], buf[7]]) != seq {
                    continue;
                }
                if first.is_none() {
                    first = Some(start.elapsed().as_secs_f64() * 1000.0);
                }
                count += 1;
            }
            Ok((count, first))
        }
    }

    fn extract_ttl(msg: &msghdr) -> Option<u8> {
        // SAFETY: parcours des en-têtes de contrôle renseignés par recvmsg ;
        // lecture non alignée explicite.
        unsafe {
            let mut cmsg = CMSG_FIRSTHDR(msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == IPPROTO_IP && (*cmsg).cmsg_type == IP_TTL {
                    let ttl = std::ptr::read_unaligned(CMSG_DATA(cmsg) as *const c_int);
                    return Some(ttl as u8);
                }
                cmsg = CMSG_NXTHDR(msg, cmsg);
            }
        }
        None
    }
}

#[cfg(windows)]
mod win_imp {
    use crate::win::{Icmp, RawIcmp, IP_SUCCESS};
    use std::io;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    pub struct Pinger {
        icmp: Icmp,
        target: Ipv4Addr,
        ident: u16,
        raw: Option<RawIcmp>,
    }

    impl Pinger {
        pub fn new(target: Ipv4Addr) -> io::Result<Pinger> {
            Ok(Pinger { icmp: Icmp::new()?, target, ident: (std::process::id() & 0xffff) as u16, raw: None })
        }

        pub fn ping(&mut self, _seq: u16, timeout: Duration) -> io::Result<Option<(f64, Option<u8>)>> {
            match self.icmp.echo(self.target, 128, timeout.as_millis().min(u128::from(u32::MAX)) as u32)? {
                Some(r) if r.status == IP_SUCCESS => Ok(Some((f64::from(r.rtt), Some(r.ttl)))),
                _ => Ok(None),
            }
        }

        /// Ping en doublons via socket ICMP brut (administrateur requis).
        pub fn dup_probe(&mut self, seq: u16, window: Duration) -> io::Result<(usize, Option<f64>)> {
            if self.raw.is_none() {
                self.raw = Some(RawIcmp::open()?);
            }
            let raw = self.raw.as_ref().ok_or_else(|| io::Error::other("socket brut indisponible"))?;
            raw.send_echo(self.target, self.ident, seq)?;
            Ok(raw.recv_count(self.ident, seq, window))
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Summary {
    pub sent: u32,
    pub received: u32,
    pub loss_pct: u64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
}

pub fn summarize(sent: u32, times: &[f64]) -> Summary {
    let received = times.len() as u32;
    let lost = u64::from(sent.saturating_sub(received));
    let loss_pct = (100 * lost + u64::from(sent) / 2).checked_div(u64::from(sent)).unwrap_or(0);
    let (min, max, avg) = if times.is_empty() {
        (None, None, None)
    } else {
        (
            Some(times.iter().copied().fold(f64::INFINITY, f64::min)),
            Some(times.iter().copied().fold(0.0, f64::max)),
            Some(times.iter().sum::<f64>() / times.len() as f64),
        )
    };
    let r = |v: Option<f64>| v.map(round3);
    Summary { sent, received, loss_pct, min_ms: r(min), avg_ms: r(avg), max_ms: r(max) }
}

/// Arrondi à la microseconde (affichage).
pub fn round3(ms: f64) -> f64 {
    (ms * 1000.0).round() / 1000.0
}

pub struct Options {
    /// `None` = continu (borné par `max_duration`).
    pub count: Option<u32>,
    pub timeout: Duration,
    pub interval: Duration,
    pub max_duration: Duration,
}

/// Série de pings émise au fil de l'eau :
/// `start {ip}` → `reply {seq, ok, rtt_ms, ttl, error}`… → `summary {…}`.
/// Renvoie le résumé (même si le client est parti).
pub fn run(ip: Ipv4Addr, opts: &Options, sink: &mut dyn Sink) -> crate::Result<Summary> {
    let mut pinger = Pinger::new(ip)?;
    if !sink.emit("start", json!({ "ip": ip.to_string(), "bytes": 32, "continuous": opts.count.is_none() })) {
        return Ok(summarize(0, &[]));
    }
    let end = Instant::now() + opts.max_duration;
    let mut times = Vec::new();
    let (mut sent, mut seq) = (0u32, 0u16);
    let mut gone = false;
    while opts.count.is_none_or(|c| sent < c) {
        if Instant::now() >= end {
            sink.line("arrêt automatique : durée maximale atteinte");
            break;
        }
        seq = seq.wrapping_add(1);
        sent += 1;
        let t0 = Instant::now();
        let ev = match pinger.ping(seq, opts.timeout) {
            Ok(Some((rtt, ttl))) => {
                times.push(rtt);
                json!({ "seq": seq, "ok": true, "rtt_ms": round3(rtt), "ttl": ttl })
            }
            Ok(None) => json!({ "seq": seq, "ok": false, "error": "délai dépassé" }),
            Err(e) => json!({ "seq": seq, "ok": false, "error": e.to_string() }),
        };
        if !sink.emit("reply", ev) {
            gone = true;
            break;
        }
        if opts.count.is_none_or(|c| sent < c) {
            if let Some(rest) = opts.interval.checked_sub(t0.elapsed()) {
                std::thread::sleep(rest);
            }
        }
    }
    let s = summarize(sent, &times);
    if !gone {
        sink.emit("summary", serde_json::to_value(&s).unwrap_or_default());
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_rfc1071() {
        // Exemple RFC 1071 : 00 01 f2 03 f4 f5 f6 f7 → somme 0xddf2, complément 0x220d.
        assert_eq!(checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), 0x220d);
        // Un paquet portant sa propre somme se vérifie à 0.
        assert_eq!(checksum(&echo_packet(0x1234, 7)), 0);
        assert_eq!(checksum(&[0xff]), !0xff00);
    }

    #[test]
    fn summary_math() {
        let s = summarize(4, &[1.0, 3.0]);
        assert_eq!(s.loss_pct, 50);
        assert_eq!(s.min_ms, Some(1.0));
        assert_eq!(s.avg_ms, Some(2.0));
        assert_eq!(summarize(0, &[]).loss_pct, 0);
        // Pas de débordement sur de très longues séries.
        assert_eq!(summarize(u32::MAX, &[]).loss_pct, 100);
    }
}
