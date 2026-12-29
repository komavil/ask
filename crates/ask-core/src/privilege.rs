// SPDX-License-Identifier: AGPL-3.0-or-later
//! Droits du processus : l'interface signale les fonctions indisponibles
//! sans droits administrateur (DHCP pirate, configuration d'interface,
//! partage de connexion, service Windows, écoute LLDP/CDP).

/// Vrai si ASK tourne avec les droits d'administration (root / UID 0 sous
/// Unix ; jeton élevé du groupe Administrateurs sous Windows).
#[cfg(unix)]
pub fn is_admin() -> bool {
    // SAFETY: geteuid n'a pas d'effet de bord et ne peut pas échouer.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(windows)]
pub fn is_admin() -> bool {
    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    // SAFETY: fonction Win32 sans paramètre, renvoie un BOOL.
    unsafe { IsUserAnAdmin() != 0 }
}

#[cfg(not(any(unix, windows)))]
pub fn is_admin() -> bool {
    false
}

/// Fonctions qui exigent les droits d'administration sur ce système.
pub fn admin_features() -> Vec<&'static str> {
    let mut v = vec!["dhcp", "iface"];
    if cfg!(windows) {
        v.extend(["partage", "service"]);
    } else {
        v.push("lldp");
    }
    v
}

#[cfg(test)]
mod tests {
    #[test]
    fn features_listed() {
        let f = super::admin_features();
        assert!(f.contains(&"dhcp") && f.contains(&"iface"));
        let _ = super::is_admin();
    }
}
