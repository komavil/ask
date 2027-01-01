// SPDX-License-Identifier: AGPL-3.0-or-later
//! Envoi d'email SMTP natif (lettre + rustls) : fonctionne sous Windows ET
//! Linux, sans PowerShell. `ssl=1` : STARTTLS obligatoire (ou TLS implicite
//! sur le port 465) ; `ssl=0` : SMTP en clair (relais interne).

use crate::msg;
use crate::config::{self, Config};
use crate::{Error, Result};
use lettre::message::header::ContentType;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};
use std::time::Duration;

/// Paramètres validés.
#[derive(Debug, PartialEq)]
pub struct Settings {
    pub server: String,
    pub port: u16,
    /// `None` = clair, `Some(true)` = TLS implicite, `Some(false)` = STARTTLS.
    pub tls: Option<bool>,
    pub from: Mailbox,
    pub to: Vec<Mailbox>,
    pub user: String,
    pub pass: String,
}

pub fn settings(cfg: &Config) -> Result<Settings> {
    let g = |k: &str, d: &str| config::get(cfg, k, d).trim().to_string();
    let server = g("smtp", "");
    let from = g("from", "");
    let to = g("to", "");
    if server.is_empty() || from.is_empty() || to.is_empty() {
        return Err(Error::invalid(msg!("mail.missing")));
    }
    let server = crate::validate::server_name(&server)?;
    let port: u16 = g("smtp_port", "25").parse().map_err(|_| Error::invalid(msg!("mail.port")))?;
    if port == 0 {
        return Err(Error::invalid(msg!("mail.port")));
    }
    let tls = (g("ssl", "0") == "1").then_some(port == 465);
    let from: Mailbox = from.parse().map_err(|e: lettre::address::AddressError| Error::invalid(msg!("mail.from_bad", e = e.to_string())))?;
    let to = to
        .split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<Mailbox>().map_err(|e: lettre::address::AddressError| Error::invalid(msg!("mail.to_bad", s = s, e = e.to_string()))))
        .collect::<Result<Vec<_>>>()?;
    if to.is_empty() || to.len() > 50 {
        return Err(Error::invalid(msg!("mail.to_count")));
    }
    Ok(Settings { server, port, tls, from, to, user: config::get(cfg, "user", ""), pass: config::get(cfg, "pass", "") })
}

pub fn send(cfg: &Config, subject: &str, html: &str) -> Result<()> {
    let s = settings(cfg)?;
    crate::download::tls_init();
    let mut b = Message::builder().from(s.from.clone()).subject(subject).header(ContentType::TEXT_HTML);
    for t in &s.to {
        b = b.to(t.clone());
    }
    let msg = b.body(html.to_string()).map_err(|e| Error::failed(msg!("mail.build", e = e.to_string())))?;
    let builder = match s.tls {
        Some(true) => SmtpTransport::relay(&s.server),
        Some(false) => SmtpTransport::starttls_relay(&s.server),
        None => Ok(SmtpTransport::builder_dangerous(&s.server)),
    }
    .map_err(|e| Error::failed(msg!("mail.smtp", e = e.to_string())))?;
    let mut builder = builder.port(s.port).timeout(Some(Duration::from_secs(30)));
    if !s.user.is_empty() {
        builder = builder.credentials(Credentials::new(s.user.clone(), s.pass.clone()));
    }
    builder.build().send(&msg).map_err(|e| Error::failed(msg!("mail.send", e = e.to_string())))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(pairs: &[(&str, &str)]) -> Config {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn settings_validation() {
        let base = [("smtp", "smtp.example.com"), ("from", "ask@example.com"), ("to", "a@example.com; b@example.com"), ("smtp_port", "587"), ("ssl", "1")];
        let s = settings(&cfg(&base)).unwrap();
        assert_eq!((s.port, s.tls, s.to.len()), (587, Some(false), 2));
        let mut c = cfg(&base);
        c.insert("smtp_port".into(), "465".into());
        assert_eq!(settings(&c).unwrap().tls, Some(true));
        c.insert("ssl".into(), "0".into());
        assert_eq!(settings(&c).unwrap().tls, None);
        c.insert("to".into(), "pas une adresse".into());
        assert!(settings(&c).is_err());
        assert!(settings(&cfg(&[("smtp", "x")])).is_err());
        let mut c = cfg(&base);
        c.insert("smtp".into(), "-oops".into());
        assert!(settings(&c).is_err());
    }
}
