// SPDX-License-Identifier: AGPL-3.0-or-later
//! Réparation de la réplication : exécute sur le DC visé une commande issue
//! d'une LISTE BLANCHE fixe (arguments séparés, aucun shell) et diffuse la
//! sortie ligne par ligne (CP1252 décodé).

use crate::stream::Sink;
use crate::{validate, Error, Result};
use serde_json::json;
#[cfg(windows)]
use std::time::Duration;

/// Actions disponibles : (id, description).
pub const ACTIONS: &[(&str, &str)] = &[
    ("sync", "Forcer la réplication de toutes les partitions (repadmin /syncall /A /d /e /P)"),
    ("kcc", "Recalculer la topologie (repadmin /kcc)"),
    ("queue", "File d'attente de réplication (repadmin /queue)"),
    ("showrepl", "État détaillé des liens (repadmin /showrepl)"),
    ("dcdiag", "Diagnostic de réplication (dcdiag /test:replications)"),
    ("regdns", "Réenregistrer les enregistrements DNS du DC (nltest /dsregdns)"),
];

/// Commande de la liste blanche pour `action` sur `dc` (déjà validé).
pub fn command(action: &str, dc: &str) -> Result<(&'static str, Vec<String>)> {
    let d = dc.to_string();
    Ok(match action {
        "sync" => ("repadmin", vec!["/syncall".into(), d, "/A".into(), "/d".into(), "/e".into(), "/P".into()]),
        "kcc" => ("repadmin", vec!["/kcc".into(), d]),
        "queue" => ("repadmin", vec!["/queue".into(), d]),
        "showrepl" => ("repadmin", vec!["/showrepl".into(), d]),
        "dcdiag" => ("dcdiag", vec![format!("/s:{d}"), "/test:replications".into()]),
        "regdns" => ("nltest", vec![format!("/server:{d}"), "/dsregdns".into()]),
        _ => return Err(Error::invalid("action de réparation inconnue")),
    })
}

/// Valide puis exécute ; événements : `start {cmd}`, `line {text}`, `done {code}`.
pub fn run(action: &str, dc: &str, sink: &mut dyn Sink) -> Result<()> {
    let dc = validate::server_name(dc)?;
    let (prog, args) = command(action, &dc)?;
    if !sink.emit("start", json!({ "cmd": format!("{prog} {}", args.join(" ")) })) {
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let _ = (prog, args);
        Err(Error::unsupported("réparation AD : commande disponible sur un contrôleur de domaine Windows ou avec les outils RSAT"))
    }
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new(prog);
        cmd.args(&args);
        let code = crate::proc::stream(&mut cmd, crate::proc::Encoding::Cp1252, Duration::from_secs(900), sink)?;
        sink.emit("done", json!({ "code": code, "ok": code == Some(0) }));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist() {
        for (id, _) in ACTIONS {
            assert!(command(id, "dc01.corp.example").is_ok());
        }
        assert!(command("format", "dc01").is_err());
        let (p, a) = command("dcdiag", "dc01").unwrap();
        assert_eq!((p, a), ("dcdiag", vec!["/s:dc01".to_string(), "/test:replications".to_string()]));
    }

    #[test]
    fn invalid_dc_rejected_before_anything() {
        let mut c = crate::stream::Collect::default();
        assert!(run("sync", "dc01 & calc", &mut c).is_err());
        assert!(run("sync", "-x", &mut c).is_err());
        assert!(c.0.is_empty());
    }
}
