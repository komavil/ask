// SPDX-License-Identifier: AGPL-3.0-or-later
//! FFI Windows : IcmpSendEcho (iphlpapi) pour ping/traceroute ICMP réels sans
//! droits administrateur (comme ping.exe / tracert.exe), getnameinfo (ws2_32)
//! pour la résolution inverse, et socket ICMP brut pour le ping en doublons.

#![allow(clippy::upper_case_acronyms)]

use std::io;
use std::net::Ipv4Addr;
use std::os::raw::c_void;
use std::ptr;
use std::time::{Duration, Instant};

pub const IP_SUCCESS: u32 = 0;
pub const IP_REQ_TIMED_OUT: u32 = 11010;
pub const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;

#[repr(C)]
struct IpOptionInformation {
    ttl: u8,
    tos: u8,
    flags: u8,
    options_size: u8,
    options_data: *mut u8,
}

#[repr(C)]
struct IcmpEchoReply {
    address: u32,
    status: u32,
    rtt: u32,
    data_size: u16,
    reserved: u16,
    data: *mut c_void,
    options: IpOptionInformation,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn IcmpCreateFile() -> *mut c_void;
    fn IcmpCloseHandle(handle: *mut c_void) -> i32;
    #[allow(clippy::too_many_arguments)]
    fn IcmpSendEcho(
        handle: *mut c_void,
        destination: u32,
        request_data: *const c_void,
        request_size: u16,
        request_options: *const IpOptionInformation,
        reply_buffer: *mut c_void,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
}

const PAYLOAD: &[u8; 32] = b"abcdefghijklmnopqrstuvwabcdefghi";

pub struct EchoResult {
    pub addr: Ipv4Addr,
    pub status: u32,
    pub rtt: u32,
    pub ttl: u8,
}

/// Poignée ICMP, fermée automatiquement.
pub struct Icmp {
    handle: *mut c_void,
}

// La poignée ICMP n'est utilisée que par un thread à la fois (propriété exclusive).
unsafe impl Send for Icmp {}

impl Icmp {
    pub fn new() -> io::Result<Icmp> {
        // SAFETY: appel FFI sans argument ; le retour est vérifié.
        let handle = unsafe { IcmpCreateFile() };
        if handle.is_null() || handle as isize == -1 {
            return Err(io::Error::other("IcmpCreateFile a échoué"));
        }
        Ok(Icmp { handle })
    }

    /// Echo ICMP avec le TTL donné. `Ok(None)` = délai dépassé.
    pub fn echo(&self, dest: Ipv4Addr, ttl: u8, timeout_ms: u32) -> io::Result<Option<EchoResult>> {
        // Tampon surdimensionné (couvre la variante 32 bits de la structure).
        let mut reply = vec![0u64; (std::mem::size_of::<IcmpEchoReply>() + PAYLOAD.len() + 64) / 8 + 1];
        let opts = IpOptionInformation { ttl, tos: 0, flags: 0, options_size: 0, options_data: ptr::null_mut() };
        // SAFETY: pointeurs valides pendant l'appel, tailles exactes.
        let n = unsafe {
            IcmpSendEcho(
                self.handle,
                u32::from_ne_bytes(dest.octets()),
                PAYLOAD.as_ptr() as *const c_void,
                PAYLOAD.len() as u16,
                &opts,
                reply.as_mut_ptr() as *mut c_void,
                (reply.len() * 8) as u32,
                timeout_ms.max(1),
            )
        };
        if n == 0 {
            // SAFETY: lecture du code d'erreur du thread courant.
            let err = unsafe { GetLastError() };
            if err == IP_REQ_TIMED_OUT {
                return Ok(None);
            }
            return Err(io::Error::other(format!("IcmpSendEcho a échoué (erreur Windows {err})")));
        }
        // SAFETY: n > 0 → au moins une structure ICMP_ECHO_REPLY écrite au début
        // du tampon, aligné sur 8 octets (Vec<u64>).
        let r = unsafe { &*(reply.as_ptr() as *const IcmpEchoReply) };
        Ok(Some(EchoResult { addr: Ipv4Addr::from(r.address.to_ne_bytes()), status: r.status, rtt: r.rtt, ttl: r.options.ttl }))
    }
}

impl Drop for Icmp {
    fn drop(&mut self) {
        // SAFETY: poignée obtenue de IcmpCreateFile, fermée une seule fois.
        unsafe {
            IcmpCloseHandle(self.handle);
        }
    }
}

/// Annotation façon traceroute d'un statut IcmpSendEcho en échec.
pub fn status_note(status: u32) -> &'static str {
    match status {
        11002 => "!N",
        11003 => "!H",
        11004 => "!P",
        11005 => "!X",
        11018 => "!A",
        _ => "!?",
    }
}

// ───────────────────────────── ws2_32 ─────────────────────────────

#[repr(C)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: u32,
    zero: [u8; 8],
}

const AF_INET: i32 = 2;
const SOCK_RAW: i32 = 3;
const IPPROTO_ICMP: i32 = 1;
const SOL_SOCKET: i32 = 0xffff;
const SO_RCVTIMEO: i32 = 0x1006;
const INVALID_SOCKET: usize = usize::MAX;

#[link(name = "ws2_32")]
extern "system" {
    #[allow(clippy::too_many_arguments)]
    fn getnameinfo(sa: *const SockaddrIn, salen: i32, host: *mut u8, hostlen: u32, serv: *mut u8, servlen: u32, flags: i32) -> i32;
    fn WSAStartup(version: u16, data: *mut u8) -> i32;
    fn socket(af: i32, ty: i32, proto: i32) -> usize;
    fn setsockopt(s: usize, level: i32, name: i32, val: *const u8, len: i32) -> i32;
    fn sendto(s: usize, buf: *const u8, len: i32, flags: i32, to: *const SockaddrIn, tolen: i32) -> i32;
    fn recvfrom(s: usize, buf: *mut u8, len: i32, flags: i32, from: *mut SockaddrIn, fromlen: *mut i32) -> i32;
    fn closesocket(s: usize) -> i32;
    fn WSAGetLastError() -> i32;
}

fn wsa_init() {
    let mut wsa = [0u8; 512];
    // SAFETY: tampon WSADATA surdimensionné ; appel idempotent.
    unsafe {
        WSAStartup(0x0202, wsa.as_mut_ptr());
    }
}

/// Résolution DNS inverse (PTR) via getnameinfo.
pub fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    wsa_init();
    let sa = SockaddrIn { family: AF_INET as u16, port: 0, addr: u32::from_ne_bytes(ip.octets()), zero: [0; 8] };
    let mut host = [0u8; 256];
    // SAFETY: structures valides, tailles exactes ; NI_NAMEREQD (4).
    let r = unsafe {
        getnameinfo(&sa, std::mem::size_of::<SockaddrIn>() as i32, host.as_mut_ptr(), host.len() as u32, ptr::null_mut(), 0, 4)
    };
    if r != 0 {
        return None;
    }
    let end = host.iter().position(|&b| b == 0).unwrap_or(host.len());
    if end == 0 {
        return None;
    }
    std::str::from_utf8(&host[..end]).ok().map(str::to_string)
}

/// Socket ICMP brut (droits administrateur requis), fermé par Drop.
pub struct RawIcmp(usize);

impl RawIcmp {
    pub fn open() -> io::Result<RawIcmp> {
        wsa_init();
        // SAFETY: appel FFI, retour vérifié.
        let s = unsafe { socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) };
        if s == INVALID_SOCKET {
            // SAFETY: lecture du code d'erreur Winsock.
            let e = unsafe { WSAGetLastError() };
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("socket ICMP brut refusé (code {e}) — lancer ASK en administrateur pour le ping en doublons"),
            ));
        }
        let ms: i32 = 250;
        // SAFETY: option entière de 4 octets.
        unsafe {
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &ms as *const i32 as *const u8, 4);
        }
        Ok(RawIcmp(s))
    }

    pub fn send_echo(&self, target: Ipv4Addr, ident: u16, seq: u16) -> io::Result<()> {
        let pkt = crate::ping::echo_packet(ident, seq);
        let to = SockaddrIn { family: AF_INET as u16, port: 0, addr: u32::from_ne_bytes(target.octets()), zero: [0; 8] };
        // SAFETY: tampon et adresse valides pendant l'appel.
        let r = unsafe { sendto(self.0, pkt.as_ptr(), pkt.len() as i32, 0, &to, std::mem::size_of::<SockaddrIn>() as i32) };
        if r < 0 {
            // SAFETY: lecture du code d'erreur Winsock.
            return Err(io::Error::other(format!("sendto ICMP : code {}", unsafe { WSAGetLastError() })));
        }
        Ok(())
    }

    /// Compte les echo reply (ident, seq) reçus pendant `window` (en-tête IP inclus).
    pub fn recv_count(&self, ident: u16, seq: u16, window: Duration) -> (usize, Option<f64>) {
        let start = Instant::now();
        let deadline = start + window;
        let (mut count, mut first) = (0usize, None);
        let mut buf = [0u8; 256];
        while Instant::now() < deadline {
            // SAFETY: SockaddrIn est POD ; zéro est une valeur valide.
            let mut from: SockaddrIn = unsafe { std::mem::zeroed() };
            let mut fromlen = std::mem::size_of::<SockaddrIn>() as i32;
            // SAFETY: tampon de taille connue.
            let n = unsafe { recvfrom(self.0, buf.as_mut_ptr(), buf.len() as i32, 0, &mut from, &mut fromlen) };
            if n <= 0 {
                continue;
            }
            let n = n as usize;
            let ihl = ((buf[0] & 0x0f) as usize) * 4;
            if ihl < 20 || n < ihl + 8 {
                continue;
            }
            let icmp = &buf[ihl..n];
            if icmp[0] != 0 || u16::from_be_bytes([icmp[4], icmp[5]]) != ident || u16::from_be_bytes([icmp[6], icmp[7]]) != seq {
                continue;
            }
            if first.is_none() {
                first = Some(start.elapsed().as_secs_f64() * 1000.0);
            }
            count += 1;
        }
        (count, first)
    }
}

impl Drop for RawIcmp {
    fn drop(&mut self) {
        // SAFETY: socket ouvert par RawIcmp::open, fermé une seule fois.
        unsafe {
            closesocket(self.0);
        }
    }
}
