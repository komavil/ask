// SPDX-License-Identifier: AGPL-3.0-or-later
//! Téléchargement HTTPS natif (rustls + racines webpki embarquées) : plus de
//! `curl`, `gunzip` ni PowerShell pour mettre à jour les bases hors ligne.

use crate::msg;
use crate::{Error, Result};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Taille maximale d'un téléchargement (les CSV DB-IP city dépassent 100 Mio).
pub const MAX_BYTES: u64 = 512 * 1024 * 1024;

/// Installe le fournisseur cryptographique `ring` (une fois par processus).
///
/// rustls ≥ 0.23.48 marque `ring::default_provider` « déprécié » car il n'offre
/// pas l'échange de clés post-quantique (fourni par aws-lc-rs). aws-lc-rs exige
/// cmake et une chaîne C au build (y compris en compilation croisée Windows) ;
/// on garde `ring` (X25519/ECDHE classiques) pour un build sans dépendance
/// système. Choix documenté, à revoir si `ring` gagne le post-quantique.
#[allow(deprecated)]
pub fn tls_init() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn agent() -> ureq::Agent {
    tls_init();
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(600)))
        .timeout_connect(Some(Duration::from_secs(20)))
        .user_agent(concat!("ask/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// Télécharge `url` vers `dest` (fichier temporaire puis renommage). Si
/// `gunzip`, décompresse au vol. Renvoie la taille écrite.
pub fn fetch_to(url: &str, dest: &Path, gunzip: bool) -> Result<u64> {
    if !url.starts_with("https://") {
        return Err(Error::invalid(msg!("dl.https")));
    }
    let resp = agent().get(url).call().map_err(|e| Error::failed(msg!("common.at_error", x = url, e = e.to_string())))?;
    let body = resp.into_body().into_reader().take(MAX_BYTES);
    let tmp: PathBuf = dest.with_extension("part");
    let mut out = std::fs::File::create(&tmp).map_err(|e| Error::failed(msg!("common.at_error", x = tmp.display(), e = e)))?;
    let n = if gunzip {
        std::io::copy(&mut flate2::read::GzDecoder::new(body).take(MAX_BYTES * 8), &mut out)
    } else {
        let mut body = body;
        std::io::copy(&mut body, &mut out)
    }
    .map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        Error::failed(msg!("dl.interrupted", e = e))
    })?;
    drop(out);
    if n == 0 {
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::failed(msg!("dl.empty")));
    }
    std::fs::rename(&tmp, dest).map_err(|e| Error::failed(msg!("common.at_error", x = dest.display(), e = e)))?;
    Ok(n)
}

/// Télécharge un petit document texte (JSON d'API) en mémoire, `max` octets au plus.
pub fn fetch_text(url: &str, max: u64) -> Result<String> {
    if !url.starts_with("https://") {
        return Err(Error::invalid(msg!("dl.https")));
    }
    tls_init();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .user_agent(concat!("ask/", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    let resp = agent.get(url).header("Accept", "application/vnd.github+json").call().map_err(|e| Error::failed(msg!("common.at_error", x = url, e = e.to_string())))?;
    let mut s = String::new();
    resp.into_body().into_reader().take(max).read_to_string(&mut s).map_err(|e| Error::failed(msg!("dl.read", e = e)))?;
    Ok(s)
}

/// Dossiers de données : `ASK_DATA`, puis dossier de l'exécutable, puis courant.
pub fn data_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(d) = std::env::var("ASK_DATA") {
        if !d.trim().is_empty() {
            dirs.push(PathBuf::from(d));
        }
    }
    #[cfg(windows)]
    if let Ok(pd) = std::env::var("ProgramData") {
        dirs.push(PathBuf::from(pd).join("ASK"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = exe.parent() {
            dirs.push(p.to_path_buf());
        }
    }
    dirs.push(PathBuf::from("."));
    dirs
}

/// Dossier où écrire les bases téléchargées (le premier inscriptible).
pub fn target_dir() -> PathBuf {
    for d in data_dirs() {
        if std::fs::create_dir_all(&d).is_ok() {
            let probe = d.join(".ask-write-test");
            if std::fs::write(&probe, b"").is_ok() {
                let _ = std::fs::remove_file(&probe);
                return d;
            }
        }
    }
    PathBuf::from(".")
}

/// Âge en jours d'un fichier.
pub fn age_days(p: &Path) -> Option<u64> {
    let modified = std::fs::metadata(p).ok()?.modified().ok()?;
    Some(std::time::SystemTime::now().duration_since(modified).ok()?.as_secs() / 86400)
}

/// (année, mois) d'il y a `back` mois (algorithme civil-from-days).
pub fn year_month(back: u32) -> (i64, u32) {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    year_month_at(secs, back)
}

pub fn year_month_at(unix_secs: i64, back: u32) -> (i64, u32) {
    let days = unix_secs.div_euclid(86_400) + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let total = y * 12 + (m - 1) - i64::from(back);
    (total.div_euclid(12), (total.rem_euclid(12) + 1) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn months() {
        // 2026-01-15T00:00:00Z
        let t = 1_768_435_200;
        assert_eq!(year_month_at(t, 0), (2026, 1));
        assert_eq!(year_month_at(t, 1), (2025, 12));
        assert_eq!(year_month_at(0, 0), (1970, 1));
    }

    #[test]
    fn refuses_plain_http() {
        assert!(fetch_to("http://example.com/x", Path::new("x"), false).is_err());
    }
}
