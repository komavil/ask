// SPDX-License-Identifier: AGPL-3.0-or-later
//! Test de port TCP (connexion complète, délai borné).

use serde::Serialize;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
pub struct PortResult {
    pub ip: String,
    pub port: u16,
    pub open: bool,
    /// `open` | `closed` | `filtered` | `error`
    pub state: &'static str,
    pub rtt_ms: Option<f64>,
    pub message: String,
}

pub fn check(ip: Ipv4Addr, port: u16, timeout: Duration) -> PortResult {
    let start = Instant::now();
    let (state, rtt, message) = match TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(ip), port), timeout) {
        Ok(_) => {
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            ("open", Some(crate::ping::round3(ms)), format!("Port {port}/tcp OUVERT sur {ip} ({})", crate::net::fmt_rtt(ms)))
        }
        Err(e) => match e.kind() {
            ErrorKind::TimedOut | ErrorKind::WouldBlock => (
                "filtered",
                None,
                format!("Port {port}/tcp sur {ip} : aucune réponse (délai {:.0} s — filtré ou injoignable)", timeout.as_secs_f64()),
            ),
            ErrorKind::ConnectionRefused => ("closed", None, format!("Port {port}/tcp sur {ip} : FERMÉ (connexion refusée)")),
            _ => ("error", None, format!("Port {port}/tcp sur {ip} : échec ({e})")),
        },
    };
    PortResult { ip: ip.to_string(), port, open: state == "open", state, rtt_ms: rtt, message }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_and_closed_on_loopback() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let r = check(Ipv4Addr::LOCALHOST, port, Duration::from_secs(2));
        assert!(r.open, "{}", r.message);
        drop(l);
        // Port libéré : refusé. (Plusieurs essais : un autre test peut réutiliser
        // le port éphémère entre-temps.)
        let closed = (0..5).any(|_| {
            let p = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            check(Ipv4Addr::LOCALHOST, p, Duration::from_secs(2)).state == "closed"
        });
        assert!(closed);
    }
}
