// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tous les textes de l'interface ont une traduction anglaise, avec les mêmes paramètres `{…}` dans les
//! deux langues. Textes contrôlés : littéraux passés à `t("…")` / `tp("…", …)`, libellés de la navigation
//! (`it` / `ex` / `win` / `Nav::Group`), noms d'outils du journal (`journal("…"`), libellés et conseils des
//! contrôles du diagnostic AD (fournis en français par le cœur).

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

fn params(s: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut rest = s;
    while let Some(a) = rest.find('{') {
        let after = &rest[a + 1..];
        match after.find('}') {
            Some(b) => {
                out.insert(after[..b].to_string());
                rest = &after[b + 1..];
            }
            None => break,
        }
    }
    out
}

fn sources(dir: &Path, out: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(std::fs::read_to_string(&p).unwrap());
        }
    }
}

/// Lit le littéral qui commence juste après un guillemet ouvrant.
fn literal(src: &str) -> String {
    let mut s = String::new();
    let mut chars = src.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('n') => s.push('\n'),
                Some(n) => s.push(n),
                None => break,
            },
            '"' => break,
            c => s.push(c),
        }
    }
    s
}

/// Littéraux qui suivent `pat` (le motif se termine par le guillemet ouvrant), hors identifiants plus longs.
fn after(src: &str, pat: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut i = 0;
    while let Some(pos) = src[i..].find(pat) {
        let start = i + pos;
        i = start + pat.len();
        let prev = src[..start].chars().last();
        if prev.is_some_and(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        keys.push(literal(&src[i..]));
    }
    keys
}

/// 3ᵉ argument de `it("id", "icône", "Libellé")` (et `ex`, `win`).
fn nav_labels(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pat in ["it(\"", "ex(\"", "win(\""] {
        for line in src.lines().map(str::trim).filter(|l| l.starts_with(pat) && l.ends_with("\"),")) {
            let parts: Vec<&str> = line.split('"').collect();
            if parts.len() >= 7 {
                out.push(parts[5].to_string());
            }
        }
    }
    out
}

/// Libellés et conseils des contrôles du diagnostic AD (constante `CHECKS` du cœur).
fn core_checks() -> Vec<String> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ask-core/src/ad/diag.rs");
    let src = std::fs::read_to_string(p).unwrap();
    let start = src.find("const CHECKS").unwrap();
    let end = start + src[start..].find("];").unwrap();
    let block = &src[start..end];
    let mut out = Vec::new();
    let mut i = 0;
    let mut n = 0;
    while let Some(pos) = block[i..].find('"') {
        let s = literal(&block[i + pos + 1..]);
        i += pos + 1 + s.len() + 1 + s.matches('\\').count();
        // (id, libellé, conseil) : on garde libellé et conseil.
        if n % 3 != 0 {
            out.push(s);
        }
        n += 1;
    }
    out
}

/// Textes traduits mais non littéraux à l'appel de `t` : rôles des cibles ping, raccourcis de ports,
/// états du service Windows (fournis par le cœur).
const DYNAMIC: &[&str] = &[
    "PC", "Switch", "Routeur", "VPN", "MPLS", "Internet",
    "Web 80/443", "AD (DC)", "SSH 22", "RDP 3389", "SMB 445", "SNMP-TCP / WinRM",
    "Catalogue global", "Catalogue global (TLS)", "HTTP (autre)", "Kerberos (mdp)", "RPC (mappeur)", "SMTP (soumission)",
    "en cours d'exécution", "arrêté", "démarrage…", "arrêt…", "autre état", "non installé", "indéterminé", "Windows uniquement",
];

pub fn ui_keys() -> BTreeSet<String> {
    let mut srcs = Vec::new();
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut srcs);
    let mut keys = BTreeSet::new();
    for s in &srcs {
        for pat in ["t(\"", "tp(\"", "Nav::Group(\"", "journal(\"", "Err((\""] {
            keys.extend(after(s, pat));
        }
        keys.extend(nav_labels(s));
    }
    keys.extend(core_checks());
    keys.extend(DYNAMIC.iter().map(|s| s.to_string()));
    keys.retain(|k| !k.trim().is_empty());
    keys
}

#[test]
fn textes_de_l_interface_traduits() {
    let dict: &HashMap<String, String> = ask_ui::i18n::dictionary();
    for (k, v) in dict {
        assert!(!v.trim().is_empty(), "traduction vide : {k}");
        assert_eq!(params(k), params(v), "paramètres différents : {k}");
    }
    let missing: Vec<String> = ui_keys().into_iter().filter(|k| !dict.contains_key(k)).collect();
    if let Ok(out) = std::env::var("ASK_I18N_MISSING") {
        std::fs::write(out, serde_json::to_string_pretty(&missing).unwrap()).unwrap();
    }
    assert!(missing.is_empty(), "{} texte(s) sans traduction anglaise :\n{}", missing.len(), missing.join("\n"));
}

#[test]
fn controles_du_diagnostic_lus() {
    let c = core_checks();
    assert_eq!(c.len(), 20, "10 contrôles × (libellé, conseil) : {c:?}");
    assert!(c.contains(&"DNS des contrôleurs de domaine".to_string()));
}
