// SPDX-License-Identifier: AGPL-3.0-or-later
//! Retour automatique d'une configuration d'interface (écran « Interface
//! locale ») : avant d'appliquer, ASK photographie l'adresse, le masque, la
//! MTU et la passerelle de l'interface ; si l'utilisateur ne confirme pas
//! dans le délai (`POST /api/discover/confirm`), l'ancienne configuration est
//! réappliquée. Utile quand on modifie l'interface par laquelle on est
//! connecté à ASK : une mauvaise adresse ne coupe pas l'accès durablement.
//!
//! Limite : le retour réapplique l'adresse sur l'interface de base ; une
//! sous-interface VLAN créée entre-temps n'est pas supprimée.

use crate::discover::{Iface, NetParams};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Délais acceptés (secondes).
pub const MIN_SECS: u64 = 15;
pub const MAX_SECS: u64 = 300;

static NEXT: AtomicU64 = AtomicU64::new(1);
static PENDING: Mutex<Option<(u64, Arc<AtomicBool>)>> = Mutex::new(None);

/// Configuration à réappliquer, d'après l'état actuel de l'interface.
/// Pas d'adresse IPv4 → DHCP.
pub fn snapshot(iface: &Iface, gateway: Option<String>) -> NetParams {
    let has_ip = !iface.ip.trim().is_empty();
    NetParams {
        iface: iface.name.clone(),
        mode: if has_ip { "static" } else { "dhcp" }.into(),
        ip: iface.ip.clone(),
        mask: iface.mask.clone(),
        gw: if has_ip { gateway.unwrap_or_default() } else { String::new() },
        mtu: iface.mtu.clone(),
        vlan: String::new(),
    }
}

/// Arme le retour : `restore` s'exécute après `secs` secondes sauf
/// confirmation. Un retour déjà armé est remplacé (et annulé). Renvoie l'id.
pub fn arm(secs: u64, restore: impl FnOnce() + Send + 'static) -> u64 {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut g = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, old)) = g.take() {
            old.store(true, Ordering::Relaxed);
        }
        *g = Some((id, cancel.clone()));
    }
    let deadline = Instant::now() + Duration::from_secs(secs.clamp(MIN_SECS, MAX_SECS));
    let _ = std::thread::Builder::new().name("ask-revert".into()).spawn(move || {
        while Instant::now() < deadline {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let mine = {
            let mut g = PENDING.lock().unwrap_or_else(|e| e.into_inner());
            match g.as_ref() {
                Some((pid, _)) if *pid == id && !cancel.load(Ordering::Relaxed) => {
                    *g = None;
                    true
                }
                _ => false,
            }
        };
        if mine {
            restore();
        }
    });
    id
}

/// Confirme (annule le retour). Vrai si un retour était en attente.
pub fn confirm() -> bool {
    let mut g = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    match g.take() {
        Some((_, c)) => {
            c.store(true, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

/// Un retour est-il armé ?
pub fn pending() -> bool {
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_static_or_dhcp() {
        let i = Iface { name: "eth0".into(), ip: "192.0.2.5".into(), mask: "255.255.255.0".into(), mtu: "1500".into(), ..Default::default() };
        let s = snapshot(&i, Some("192.0.2.1".into()));
        assert_eq!((s.mode.as_str(), s.gw.as_str()), ("static", "192.0.2.1"));
        assert!(s.check().is_ok());
        let d = snapshot(&Iface { name: "eth1".into(), ..Default::default() }, Some("192.0.2.1".into()));
        assert_eq!((d.mode.as_str(), d.gw.as_str()), ("dhcp", ""));
    }

    #[test]
    fn arm_confirm_and_expire() {
        // Un seul test manipule l'état global (évite les courses entre tests).
        let fired = Arc::new(AtomicBool::new(false));
        let f = fired.clone();
        arm(0, move || f.store(true, Ordering::Relaxed));
        assert!(pending());
        assert!(confirm());
        assert!(!confirm());
        std::thread::sleep(Duration::from_millis(300));
        assert!(!fired.load(Ordering::Relaxed));
        // Délai minimal 15 s : on ne l'attend pas ici, on vérifie le remplacement.
        let f2 = fired.clone();
        let a = arm(MIN_SECS, move || f2.store(true, Ordering::Relaxed));
        let b = arm(MIN_SECS, || {});
        assert!(b > a && pending());
        assert!(confirm());
    }
}
