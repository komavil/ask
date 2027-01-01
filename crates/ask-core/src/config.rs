// SPDX-License-Identifier: AGPL-3.0-or-later
//! Configuration persistante : fichier `clé=valeur` (format v1 conservé, une
//! config v1 se relit telle quelle).
//!
//! Emplacement : `ASK_CONFIG` ; sinon `%ProgramData%\ASK\config.txt` sous
//! Windows ; sinon `$ASK_DATA/config.txt` ; sinon `ask-config.txt` dans le
//! dossier courant. Le fichier contient des secrets (mot de passe SMTP,
//! jeton) : sous Unix il est créé en 0600, et chaque écriture est atomique
//! (fichier temporaire + renommage) et sérialisée par un verrou.

use crate::msg;
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

pub type Config = BTreeMap<String, String>;

static LOCK: Mutex<()> = Mutex::new(());

/// Clés modifiables par l'API (liste blanche). `token` n'en fait PAS partie :
/// le jeton d'accès ne se change pas depuis l'interface.
pub const API_KEYS: &[&str] = &[
    "smtp", "smtp_port", "ssl", "from", "to", "user", "pass", "mail_subject",
    "mail_enabled", "mail_on_problem", "mail_every_hours",
    "s_ping", "s_ping_int", "s_trace", "s_trace_int", "s_port", "s_port_int", "s_port_port",
    "s_adrepl", "s_adrepl_int", "s_diag", "s_diag_int", "s_addiff", "s_addiff_int",
    "s_loop", "s_loop_int", "port_host", "ping_targets", "geoip_auto", "oui_auto", "mail_lang",
];

/// Clés jamais renvoyées par l'API.
pub const SECRET_KEYS: &[&str] = &["pass", "token"];

pub fn path() -> PathBuf {
    if let Ok(p) = std::env::var("ASK_CONFIG") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(pd) = std::env::var("ProgramData") {
            return PathBuf::from(pd).join("ASK").join("config.txt");
        }
    }
    if let Ok(d) = std::env::var("ASK_DATA") {
        if !d.trim().is_empty() {
            return PathBuf::from(d).join("config.txt");
        }
    }
    PathBuf::from("ask-config.txt")
}

pub fn parse(s: &str) -> Config {
    let mut m = Config::new();
    for line in s.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if !k.is_empty() && !k.starts_with('#') {
                m.insert(k.to_string(), v.to_string());
            }
        }
    }
    m
}

pub fn serialize(m: &Config) -> String {
    let mut s = String::new();
    for (k, v) in m {
        let k = k.replace(['\n', '\r', '='], "_");
        let v = v.replace(['\n', '\r'], " ");
        s.push_str(&k);
        s.push('=');
        s.push_str(&v);
        s.push('\n');
    }
    s
}

pub fn load() -> Config {
    std::fs::read_to_string(path()).map(|s| parse(&s)).unwrap_or_default()
}

pub fn get(m: &Config, k: &str, default: &str) -> String {
    m.get(k).cloned().unwrap_or_else(|| default.to_string())
}

/// Lecture-modification-écriture atomique et sérialisée.
pub fn update<F: FnOnce(&mut Config)>(f: F) -> Result<()> {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut m = load();
    f(&mut m);
    write(&m)
}

fn write(m: &Config) -> Result<()> {
    let p = path();
    if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| Error::failed(msg!("config.create", p = dir.display(), e = e)))?;
    }
    let tmp = p.with_extension("tmp");
    write_private(&tmp, serialize(m).as_bytes())?;
    std::fs::rename(&tmp, &p).map_err(|e| Error::failed(msg!("config.write", p = p.display(), e = e)))
}

#[cfg(unix)]
fn write_private(p: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(p)
        .map_err(|e| Error::failed(format!("{} : {e}", p.display())))?;
    // `mode` ne s'applique qu'à la création : on re-restreint un fichier préexistant.
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).ok();
    f.write_all(data).map_err(|e| Error::failed(e.to_string()))
}

/// Sous Windows, l'ACL héritée de `%ProgramData%\ASK` (Administrateurs +
/// SYSTEM en écriture) fait foi.
#[cfg(not(unix))]
fn write_private(p: &std::path::Path, data: &[u8]) -> Result<()> {
    std::fs::write(p, data).map_err(|e| Error::failed(format!("{} : {e}", p.display())))
}

/// Vue publique : tout sauf les secrets, plus `pass_set` / `token_set`.
pub fn public_view(m: &Config) -> BTreeMap<String, serde_json::Value> {
    let mut out: BTreeMap<String, serde_json::Value> = m
        .iter()
        .filter(|(k, _)| !SECRET_KEYS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
        .collect();
    out.insert("pass_set".into(), (!get(m, "pass", "").is_empty()).into());
    out
}

/// Applique des valeurs venant de l'API : clés en liste blanche uniquement,
/// valeurs sans caractère de contrôle, `pass` vide = inchangé.
pub fn apply_api(m: &mut Config, values: &BTreeMap<String, String>) -> Result<()> {
    for (k, v) in values {
        if !API_KEYS.contains(&k.as_str()) {
            return Err(Error::invalid(msg!("config.key_unknown", k = k)));
        }
        if v.len() > 4096 || v.chars().any(|c| c.is_control()) {
            return Err(Error::invalid(msg!("config.value_bad", k = k)));
        }
    }
    for (k, v) in values {
        if k == "pass" && v.is_empty() {
            continue;
        }
        m.insert(k.clone(), v.clone());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_v1_format() {
        let m = parse("smtp=mail.example.com\npass=a=b\n# c\nmail_enabled=1\n");
        assert_eq!(m.get("pass").unwrap(), "a=b");
        assert_eq!(m.get("smtp").unwrap(), "mail.example.com");
        assert_eq!(parse(&serialize(&m)), m);
    }

    #[test]
    fn api_whitelist() {
        let mut m = Config::new();
        m.insert("pass".into(), "old".into());
        let mut v = BTreeMap::new();
        v.insert("pass".into(), String::new());
        v.insert("smtp".into(), "mail.example.com".into());
        apply_api(&mut m, &v).unwrap();
        assert_eq!(m["pass"], "old");
        assert_eq!(m["smtp"], "mail.example.com");
        let mut bad = BTreeMap::new();
        bad.insert("token".into(), "x".into());
        assert!(apply_api(&mut m, &bad).is_err());
        let mut ctrl = BTreeMap::new();
        ctrl.insert("smtp".into(), "a\nb".into());
        assert!(apply_api(&mut m, &ctrl).is_err());
        let view = public_view(&m);
        assert!(!view.contains_key("pass"));
        assert_eq!(view["pass_set"], serde_json::Value::Bool(true));
    }
}
