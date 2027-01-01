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
/// actions de réparation, tests de la synthèse par email.
const DYNAMIC: &[&str] = &[
    "PC", "Switch", "Routeur", "VPN", "MPLS", "Internet",
    "Web 80/443", "AD (DC)", "SSH 22", "RDP 3389", "SMB 445", "SNMP-TCP / WinRM",
    "Catalogue global", "Catalogue global (TLS)", "HTTP (autre)", "Kerberos (mdp)", "RPC (mappeur)", "SMTP (soumission)",
    "Forcer la réplication", "Recalculer la topologie", "File d'attente", "État détaillé", "Diagnostic de réplication", "Réenregistrer le DNS du DC", "Action",
    "État de réplication", "Objets / DNS / DHCP non synchronisés", "Sonde de boucle",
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

/// Réponse du serveur telle que l'interface l'affiche.
fn received(v: &impl serde::Serialize) -> String {
    let mut v = ask_msg::wire(serde_json::to_value(v).unwrap());
    ask_ui::i18n::localize(&mut v);
    v.to_string()
}

/// Résultats lus sur de vrais équipements (Santé des ports, diagnostic AD, équipements injoignables).
#[test]
fn resultats_reels_en_anglais() {
    use ask_core::{ad::diag, netdiag};
    ask_ui::i18n::set_lang(ask_ui::i18n::Lang::En);
    let port = received(&netdiag::bad_port("Gi1/0/4", 12, true, 10_000_000).unwrap());
    assert!(!ask_msg::french(&port) && port.contains("12 errors/CRC"), "{port}");
    // Chaque code que les contrôles PowerShell envoient, avec ses valeurs.
    let src = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../ask-core/src/ad/diag.rs")).unwrap();
    let codes: Vec<&String> = ask_msg::catalog().keys().filter(|k| k.starts_with("diag.") && src.contains(k.as_str())).collect();
    assert!(codes.len() > 30, "{}", codes.len());
    for c in codes {
        let r = diag::build(&diag::parse(&format!("dns\terror\tdc1\t{c}\tn=3\te=timeout\tip=192.0.2.1\n")));
        let items = received(&r.checks.iter().find(|c| c.id == "dns").unwrap().items);
        assert!(!items.contains(c.as_str()) && !ask_msg::french(&items), "{c} : {items}");
    }
    let ip = [std::net::Ipv4Addr::LOCALHOST];
    for v in [received(&netdiag::port_health(&ip, "public")), received(&netdiag::stp_info(&ip, "public"))] {
        assert!(!ask_msg::french(&v), "{v}");
    }
}

/// Boutons « Example » : aucun texte français dans l'interface anglaise, pour chaque outil.
#[test]
fn exemples_en_anglais() {
    use ask_core::ad::{addiff, adrepl, diag};
    use ask_core::{discover, netmap};
    use ask_ui::{i18n, sample};

    i18n::set_lang(i18n::Lang::En);
    // Exemples de l'interface, déjà traduits.
    let mut shown: Vec<String> = vec![
        format!("{:?}", sample::PING.map(|p| (p.0, p.1))),
        format!("{:?}", sample::trace_hops()),
        format!("{:?}", sample::dns()),
        format!("{:?}", sample::snmp_loop()),
        format!("{:?}", sample::dhcp()),
        format!("{:?}", sample::findport(true)),
        format!("{:?}", sample::health()),
        format!("{:?}", sample::stp()),
        format!("{:?}", sample::snmp_hosts()),
        format!("{:?}", sample::share_adapters()),
    ];
    shown.extend(sample::deploy_log());
    // Exemples du serveur, lus comme toute réponse.
    shown.extend(diag::demo().checks.iter().map(|c| received(&c.items)));
    shown.extend([received(&netmap::demo()), received(&addiff::demo("all").unwrap()), received(&adrepl::demo()), received(&discover::demo())]);

    let left: Vec<&String> = shown.iter().filter(|s| ask_msg::french(s)).collect();
    assert!(left.is_empty(), "exemples en français dans l'interface anglaise : {left:#?}");
}
