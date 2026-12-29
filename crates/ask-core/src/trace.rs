// SPDX-License-Identifier: AGPL-3.0-or-later
//! Traceroute réel, sans privilèges.
//! Linux : sondes UDP à TTL croissant + erreurs ICMP via IP_RECVERR (façon
//! tracepath) ; variante TCP SYN pour « où ça bloque ». Windows : IcmpSendEcho
//! à TTL croissant (façon tracert).

use crate::stream::Sink;
use serde::Serialize;
use serde_json::json;
use std::net::Ipv4Addr;
use std::time::Duration;

/// Résultat d'une sonde pour un TTL donné.
#[derive(Debug, Clone)]
pub struct Hop {
    pub addr: Option<Ipv4Addr>,
    pub rtt_ms: Option<f64>,
    pub reached: bool,
    pub note: &'static str,
}

impl Hop {
    pub fn none() -> Hop {
        Hop { addr: None, rtt_ms: None, reached: false, note: "" }
    }
}

#[cfg(unix)]
pub use unix_imp::{TcpTracer, Tracer};
#[cfg(windows)]
pub use win_imp::Tracer;

/// Note traceroute d'un code ICMP « destination unreachable ».
pub fn unreach_note(code: u8) -> &'static str {
    match code {
        0 => "!N",
        1 => "!H",
        2 => "!P",
        9 | 10 | 13 => "!X",
        _ => "!?",
    }
}

#[cfg(unix)]
mod unix_imp {
    use super::{unreach_note, Hop};
    use libc::*;
    use std::io;
    use std::mem;
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    const SO_EE_ORIGIN_ICMP: u8 = 2;
    const ICMP_DEST_UNREACH: u8 = 3;
    const BASE_PORT: u16 = 33434;

    struct Fd(c_int);
    impl Drop for Fd {
        fn drop(&mut self) {
            // SAFETY: descripteur possédé, fermé une seule fois.
            unsafe { close(self.0) };
        }
    }

    fn sock(ty: c_int, ttl: u8) -> io::Result<Fd> {
        // SAFETY: appels système sur un descripteur possédé ; options entières.
        unsafe {
            let fd = socket(AF_INET, ty | SOCK_CLOEXEC, 0);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = Fd(fd);
            let ttl_i = ttl as c_int;
            let on: c_int = 1;
            setsockopt(fd.0, IPPROTO_IP, IP_TTL, &ttl_i as *const c_int as *const c_void, mem::size_of::<c_int>() as socklen_t);
            if setsockopt(fd.0, IPPROTO_IP, IP_RECVERR, &on as *const c_int as *const c_void, mem::size_of::<c_int>() as socklen_t) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(fd)
        }
    }

    fn dst(target: Ipv4Addr, port: u16) -> sockaddr_in {
        // SAFETY: POD initialisée à zéro.
        let mut d: sockaddr_in = unsafe { mem::zeroed() };
        d.sin_family = AF_INET as sa_family_t;
        d.sin_port = port.to_be();
        d.sin_addr.s_addr = u32::from_ne_bytes(target.octets());
        d
    }

    fn poll_fd(fd: c_int, events: c_short, timeout: Duration) -> c_int {
        let ms = timeout.as_millis().min(i32::MAX as u128) as c_int;
        let mut pfd = pollfd { fd, events, revents: 0 };
        // SAFETY: un pollfd valide.
        unsafe { poll(&mut pfd, 1, ms) }
    }

    pub struct Tracer {
        target: Ipv4Addr,
        counter: u16,
    }

    impl Tracer {
        pub fn new(target: Ipv4Addr) -> io::Result<Tracer> {
            Ok(Tracer { target, counter: 0 })
        }

        pub fn probe(&mut self, ttl: u8, timeout: Duration) -> io::Result<Hop> {
            let fd = sock(SOCK_DGRAM, ttl)?;
            // Un socket par sonde : la file d'erreurs corrèle sonde et réponse.
            let port = BASE_PORT + (self.counter % 1000);
            self.counter = self.counter.wrapping_add(1);
            let d = dst(self.target, port);
            // SAFETY: adresse valide, taille exacte.
            if unsafe { connect(fd.0, &d as *const sockaddr_in as *const sockaddr, mem::size_of::<sockaddr_in>() as socklen_t) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let start = Instant::now();
            let payload = [0u8; 32];
            // SAFETY: tampon valide.
            unsafe { send(fd.0, payload.as_ptr() as *const c_void, payload.len(), 0) };
            if poll_fd(fd.0, POLLIN | POLLERR, timeout) <= 0 {
                return Ok(Hop::none());
            }
            let rtt = start.elapsed().as_secs_f64() * 1000.0;
            Ok(match read_err_queue(fd.0) {
                Some((t, code, ip)) if t == ICMP_DEST_UNREACH => {
                    let reached = ip == Some(self.target);
                    Hop { addr: ip, rtt_ms: Some(rtt), reached, note: if reached { "" } else { unreach_note(code) } }
                }
                Some((_, _, ip)) => Hop { addr: ip, rtt_ms: Some(rtt), reached: false, note: "" },
                None => Hop::none(),
            })
        }
    }

    /// Traceroute TCP SYN vers `target:port` : suit le chemin exact du port.
    pub struct TcpTracer {
        target: Ipv4Addr,
        port: u16,
    }

    impl TcpTracer {
        pub fn new(target: Ipv4Addr, port: u16) -> io::Result<TcpTracer> {
            Ok(TcpTracer { target, port })
        }

        pub fn probe(&mut self, ttl: u8, timeout: Duration) -> io::Result<Hop> {
            let fd = sock(SOCK_STREAM, ttl)?;
            // SAFETY: bascule non bloquante d'un descripteur possédé.
            unsafe {
                let fl = fcntl(fd.0, F_GETFL);
                fcntl(fd.0, F_SETFL, fl | O_NONBLOCK);
            }
            let d = dst(self.target, self.port);
            let start = Instant::now();
            // SAFETY: adresse valide.
            let cr = unsafe { connect(fd.0, &d as *const sockaddr_in as *const sockaddr, mem::size_of::<sockaddr_in>() as socklen_t) };
            let reached = |note| Hop { addr: Some(self.target), rtt_ms: Some(start.elapsed().as_secs_f64() * 1000.0), reached: true, note };
            if cr == 0 {
                return Ok(reached("ouvert"));
            }
            if poll_fd(fd.0, POLLIN | POLLOUT | POLLERR, timeout) <= 0 {
                return Ok(Hop::none());
            }
            let rtt = start.elapsed().as_secs_f64() * 1000.0;
            if let Some((t, code, ip)) = read_err_queue(fd.0) {
                if t == ICMP_DEST_UNREACH {
                    let r = ip == Some(self.target);
                    return Ok(Hop { addr: ip, rtt_ms: Some(rtt), reached: r, note: if r { "" } else { unreach_note(code) } });
                }
                return Ok(Hop { addr: ip, rtt_ms: Some(rtt), reached: false, note: "" });
            }
            let mut soerr: c_int = 0;
            let mut len = mem::size_of::<c_int>() as socklen_t;
            // SAFETY: lecture d'une option entière.
            unsafe { getsockopt(fd.0, SOL_SOCKET, SO_ERROR, &mut soerr as *mut c_int as *mut c_void, &mut len) };
            Ok(match soerr {
                0 => reached("ouvert"),
                e if e == ECONNREFUSED => reached("fermé"),
                _ => Hop::none(),
            })
        }
    }

    /// (type, code, émetteur) du premier message ICMP de la file d'erreurs.
    fn read_err_queue(fd: c_int) -> Option<(u8, u8, Option<Ipv4Addr>)> {
        let mut buf = [0u8; 512];
        let mut iov = iovec { iov_base: buf.as_mut_ptr() as *mut c_void, iov_len: buf.len() };
        let mut ctrl = [0u64; 64];
        // SAFETY: msghdr POD remplie avec des tampons valides.
        let mut msg: msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.as_mut_ptr() as *mut c_void;
        msg.msg_controllen = std::mem::size_of_val(&ctrl) as _;
        // SAFETY: idem.
        if unsafe { recvmsg(fd, &mut msg, MSG_ERRQUEUE) } < 0 {
            return None;
        }
        // SAFETY: parcours des cmsg renseignés par le noyau, longueurs vérifiées
        // avant chaque lecture, lectures non alignées explicites.
        unsafe {
            let mut cmsg = CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == IPPROTO_IP && (*cmsg).cmsg_type == IP_RECVERR {
                    let data = CMSG_DATA(cmsg);
                    let data_len = ((*cmsg).cmsg_len as usize).saturating_sub(CMSG_LEN(0) as usize);
                    if data_len < 8 {
                        return None;
                    }
                    let (origin, t, code) = (*data.add(4), *data.add(5), *data.add(6));
                    if origin != SO_EE_ORIGIN_ICMP {
                        return None;
                    }
                    let ip = if data_len >= 24 && std::ptr::read_unaligned(data.add(16) as *const u16) == AF_INET as u16 {
                        Some(Ipv4Addr::new(*data.add(20), *data.add(21), *data.add(22), *data.add(23)))
                    } else {
                        None
                    };
                    return Some((t, code, ip));
                }
                cmsg = CMSG_NXTHDR(&msg, cmsg);
            }
        }
        None
    }
}

#[cfg(windows)]
mod win_imp {
    use super::Hop;
    use crate::win::{status_note, Icmp, IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT};
    use std::io;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    pub struct Tracer {
        icmp: Icmp,
        target: Ipv4Addr,
    }

    impl Tracer {
        pub fn new(target: Ipv4Addr) -> io::Result<Tracer> {
            Ok(Tracer { icmp: Icmp::new()?, target })
        }

        pub fn probe(&mut self, ttl: u8, timeout: Duration) -> io::Result<Hop> {
            let ms = timeout.as_millis().min(u128::from(u32::MAX)) as u32;
            Ok(match self.icmp.echo(self.target, ttl, ms)? {
                None => Hop::none(),
                Some(r) if r.status == IP_SUCCESS => Hop { addr: Some(r.addr), rtt_ms: Some(f64::from(r.rtt)), reached: true, note: "" },
                Some(r) if r.status == IP_TTL_EXPIRED_TRANSIT => Hop { addr: Some(r.addr), rtt_ms: Some(f64::from(r.rtt)), reached: false, note: "" },
                Some(r) => Hop { addr: Some(r.addr), rtt_ms: Some(f64::from(r.rtt)), reached: true, note: status_note(r.status) },
            })
        }
    }
}

/// Saut enrichi (DNS inverse, géolocalisation, ASN) émis au fil de l'eau.
#[derive(Debug, Clone, Serialize, Default)]
pub struct HopInfo {
    pub ttl: u8,
    pub ip: String,
    pub host: String,
    pub rtt: Vec<f64>,
    pub reached: bool,
    pub note: String,
    pub country: String,
    pub city: String,
    pub lat: String,
    pub lon: String,
    pub asn: String,
}

pub struct Options {
    pub max_hops: u8,
    pub queries: u8,
    pub timeout: Duration,
    /// Résolution inverse des sauts.
    pub rdns: bool,
}

/// Traceroute émis au fil de l'eau : `start` → `hop`… → `done {reached, hops}`.
pub fn run(ip: Ipv4Addr, opts: &Options, sink: &mut dyn Sink) -> crate::Result<bool> {
    let mut tracer = Tracer::new(ip)?;
    let geo = crate::geoip::has_data();
    if !sink.emit("start", json!({ "ip": ip.to_string(), "max_hops": opts.max_hops, "queries": opts.queries, "geo": geo })) {
        return Ok(false);
    }
    let mut reached_any = false;
    let mut last_ttl = 0;
    for ttl in 1..=opts.max_hops {
        last_ttl = ttl;
        let mut info = HopInfo { ttl, ..Default::default() };
        let mut addr = None;
        let mut reached = false;
        for _ in 0..opts.queries {
            match tracer.probe(ttl, opts.timeout) {
                Ok(h) => {
                    reached |= h.reached;
                    if addr.is_none() {
                        addr = h.addr;
                    }
                    if let Some(r) = h.rtt_ms {
                        info.rtt.push((r * 10.0).round() / 10.0);
                    }
                    if info.note.is_empty() && !h.note.is_empty() {
                        info.note = h.note.to_string();
                    }
                }
                Err(e) => {
                    sink.emit("error", json!({ "error": e.to_string() }));
                    return Err(e.into());
                }
            }
        }
        info.reached = reached;
        if let Some(a) = addr {
            info.ip = a.to_string();
            if opts.rdns {
                info.host = crate::net::reverse_dns(a).unwrap_or_default();
            }
            if geo {
                let (loc, asn) = crate::geoip::lookup(a);
                if let Some(l) = loc {
                    let mut p = l.splitn(4, '\t');
                    info.country = p.next().unwrap_or("").into();
                    info.city = p.next().unwrap_or("").into();
                    info.lat = p.next().unwrap_or("").into();
                    info.lon = p.next().unwrap_or("").into();
                }
                info.asn = asn.unwrap_or_default();
            }
        }
        if !sink.emit("hop", serde_json::to_value(&info).unwrap_or_default()) {
            return Ok(reached_any);
        }
        if reached {
            reached_any = true;
            break;
        }
    }
    sink.emit("done", json!({ "reached": reached_any, "hops": last_ttl }));
    Ok(reached_any)
}

/// « Où ça bloque ? » : traceroute TCP SYN (Linux) / ICMP (Windows) vers
/// `ip:port` ; le dernier équipement joignable est le candidat du blocage.
pub fn blockcheck(ip: Ipv4Addr, port: u16, sink: &mut dyn Sink) -> crate::Result<()> {
    #[cfg(unix)]
    let (mut tracer, kind) = (TcpTracer::new(ip, port)?, format!("TCP SYN port {port}"));
    #[cfg(windows)]
    let (mut tracer, kind) = (Tracer::new(ip)?, String::from("ICMP (port non testable sans droits administrateur sous Windows)"));
    if !sink.emit("start", json!({ "ip": ip.to_string(), "port": port, "method": kind })) {
        return Ok(());
    }
    let mut last = None;
    let mut reached = false;
    for ttl in 1..=30u8 {
        let hop = tracer.probe(ttl, Duration::from_secs(1))?;
        if let Some(a) = hop.addr {
            last = Some(a);
        }
        let ev = json!({
            "ttl": ttl, "ip": hop.addr.map(|a| a.to_string()).unwrap_or_default(),
            "rtt_ms": hop.rtt_ms, "reached": hop.reached, "note": hop.note
        });
        if !sink.emit("hop", ev) {
            return Ok(());
        }
        if hop.reached {
            reached = true;
            break;
        }
    }
    let (verdict, text) = if reached {
        ("reachable", format!(
            "{ip} est joignable sur le port {port} : pas de blocage de ce port sur le chemin. \
             Si la réplication échoue quand même, suspecter le port RPC dynamique (49152-65535) ou un filtrage applicatif."
        ))
    } else if let Some(a) = last {
        ("blocked_after", format!(
            "dernier équipement joignable : {a}. Le blocage du port {port} est probablement entre {a} et {ip} : \
             vérifier le pare-feu de {a} (ou de l'équipement suivant). Un DROP silencieux ne révèle aucun coupable — \
             ceci est un candidat, pas une preuve."
        ))
    } else {
        ("unknown", "aucun équipement n'a répondu (ICMP probablement filtré tout le long) : impossible de localiser le blocage depuis ici.".to_string())
    };
    sink.emit("verdict", json!({ "verdict": verdict, "last_hop": last.map(|a| a.to_string()), "text": text }));
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn notes() {
        assert_eq!(super::unreach_note(0), "!N");
        assert_eq!(super::unreach_note(13), "!X");
        assert_eq!(super::unreach_note(42), "!?");
    }
}
