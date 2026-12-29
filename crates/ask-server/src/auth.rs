// SPDX-License-Identifier: AGPL-3.0-or-later
//! Contrôle d'accès.
//!
//! MODÈLE DE CONFIANCE (repris de la v1). ASK exécute des commandes (Ansible,
//! SSH sortant, reconfiguration réseau). Deux postures :
//! - écoute sur la boucle locale (double-clic, `serve` sans `--lan`) : sans
//!   jeton configuré, l'accès vaut accès à la session de l'utilisateur ;
//! - écoute réseau (`--lan`, conteneur) : jeton OBLIGATOIRE, le serveur refuse
//!   de démarrer sans lui.
//!
//! Jeton : `ASK_TOKEN`, sinon clé `token` du fichier de configuration ; lu une
//! fois au démarrage (l'API de configuration ne peut pas le changer).
//! Amélioration v2 : le cookie ne contient plus le jeton mais un identifiant
//! de session aléatoire (256 bits) à durée de vie bornée, révocable
//! (`/api/logout`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const COOKIE: &str = "ask_session";
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const MAX_SESSIONS: usize = 1024;

pub struct Auth {
    token: String,
    sessions: Mutex<HashMap<String, Instant>>,
    allowed_hosts: Vec<String>,
}

impl Auth {
    pub fn new(token: String, allowed_hosts: Vec<String>) -> Auth {
        Auth { token, sessions: Mutex::new(HashMap::new()), allowed_hosts }
    }

    /// Depuis l'environnement (`ASK_TOKEN`, `ASK_ALLOWED_HOSTS`) et la configuration.
    pub fn from_env() -> Auth {
        let token = std::env::var("ASK_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| ask_core::config::get(&ask_core::config::load(), "token", "").trim().to_string());
        let hosts = std::env::var("ASK_ALLOWED_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        Auth::new(token, hosts)
    }

    pub fn enabled(&self) -> bool {
        !self.token.is_empty()
    }

    pub fn check_token(&self, given: &str) -> bool {
        self.enabled() && ct_eq(given, &self.token)
    }

    /// Requête authentifiée : auth désactivée, Bearer valide ou session valide.
    pub fn check(&self, authorization: &str, cookie: &str) -> bool {
        if !self.enabled() {
            return true;
        }
        if let Some(v) = authorization.trim().strip_prefix("Bearer ") {
            if ct_eq(v.trim(), &self.token) {
                return true;
            }
        }
        cookie_value(cookie, COOKIE).is_some_and(|sid| self.session_valid(&sid))
    }

    pub fn new_session(&self) -> String {
        let mut b = [0u8; 32];
        // getrandom n'échoue que sans source d'entropie système : refuser plutôt
        // que de produire un identifiant prévisible.
        getrandom::fill(&mut b).expect("source d'entropie système indisponible");
        let sid: String = b.iter().map(|x| format!("{x:02x}")).collect();
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        s.retain(|_, exp| *exp > now);
        if s.len() >= MAX_SESSIONS {
            if let Some(oldest) = s.iter().min_by_key(|(_, e)| **e).map(|(k, _)| k.clone()) {
                s.remove(&oldest);
            }
        }
        s.insert(sid.clone(), now + SESSION_TTL);
        sid
    }

    pub fn session_valid(&self, sid: &str) -> bool {
        if sid.len() != 64 {
            return false;
        }
        let s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        // Recherche à temps constant sur la valeur : comparer chaque clé.
        s.iter().any(|(k, exp)| ct_eq(k, sid) && *exp > Instant::now())
    }

    /// Secondes restantes de la session du cookie (None : pas de session valide).
    pub fn session_remaining(&self, cookie: &str) -> Option<u64> {
        let sid = cookie_value(cookie, COOKIE)?;
        let s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        s.iter().find(|(k, exp)| ct_eq(k, &sid) && **exp > now).map(|(_, exp)| exp.duration_since(now).as_secs())
    }

    /// Noms d'hôte acceptés en plus des IP et de `localhost`.
    pub fn allowed_hosts(&self) -> &[String] {
        &self.allowed_hosts
    }

    pub fn end_session(&self, cookie: &str) {
        if let Some(sid) = cookie_value(cookie, COOKIE) {
            self.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&sid);
        }
    }

    /// `Host` attendu (anti DNS rebinding) : IP littérale, `localhost`, ou nom
    /// listé dans `ASK_ALLOWED_HOSTS`. En-tête absent (HTTP/1.0) : accepté.
    pub fn host_allowed(&self, host: &str) -> bool {
        if host.is_empty() {
            return true;
        }
        let name = match host.strip_prefix('[') {
            Some(rest) => rest.split(']').next().unwrap_or(""),
            None => host.rsplit_once(':').map_or(host, |(n, p)| if p.bytes().all(|b| b.is_ascii_digit()) { n } else { host }),
        };
        if name.is_empty() {
            return false;
        }
        name.eq_ignore_ascii_case("localhost") || name.parse::<std::net::IpAddr>().is_ok() || self.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(name))
    }
}

/// L'origine d'une requête mutative doit être l'hôte servi.
pub fn origin_matches(origin: &str, host: &str) -> bool {
    match origin.split_once("://") {
        Some((_, authority)) => !host.is_empty() && authority.eq_ignore_ascii_case(host),
        None => false,
    }
}

/// Comparaison à temps constant (seule la longueur fuit).
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

pub fn cookie_value(header: &str, name: &str) -> Option<String> {
    header.split(';').find_map(|part| {
        let (k, v) = part.trim().split_once('=')?;
        (k.trim() == name).then(|| v.trim().to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq("secret", "secret"));
        assert!(!ct_eq("secret", "secrez"));
        assert!(!ct_eq("secret", "secre"));
        assert!(ct_eq("", ""));
        assert!(!ct_eq("x", &"x".repeat(257)));
    }

    #[test]
    fn cookies() {
        assert_eq!(cookie_value("a=1; ask_session=abc; b=2", COOKIE), Some("abc".into()));
        assert_eq!(cookie_value("a=1", COOKIE), None);
    }

    #[test]
    fn hosts_and_origin() {
        let a = Auth::new("t".into(), vec!["ask.example.com".into()]);
        for ok in ["", "127.0.0.1:8137", "localhost", "LOCALHOST:1", "[::1]:8137", "192.0.2.10", "ask.example.com", "ASK.example.com:443"] {
            assert!(a.host_allowed(ok), "{ok}");
        }
        for bad in ["evil.example", "evil.example:8137", "[]", "ask.example.com.evil.example"] {
            assert!(!a.host_allowed(bad), "{bad}");
        }
        assert!(origin_matches("http://127.0.0.1:8137", "127.0.0.1:8137"));
        assert!(!origin_matches("https://evil.example", "127.0.0.1:8137"));
        assert!(!origin_matches("null", "127.0.0.1:8137"));
    }

    #[test]
    fn sessions() {
        let a = Auth::new("tok".into(), vec![]);
        assert!(!a.check("", ""));
        assert!(a.check("Bearer tok", ""));
        assert!(!a.check("Bearer tox", ""));
        let sid = a.new_session();
        let cookie = format!("{COOKIE}={sid}");
        assert!(a.check("", &cookie));
        assert!(!a.check("", &format!("{COOKIE}=tok")), "le jeton brut n'est plus un cookie valide");
        a.end_session(&cookie);
        assert!(!a.check("", &cookie));
        assert!(Auth::new(String::new(), vec![]).check("", ""));
    }
}
