// SPDX-License-Identifier: AGPL-3.0-or-later
//! Écran « Mise à jour » : logique pure (testée en natif). État renvoyé par `GET /api/update`, textes des
//! codes d'erreur et des raisons, format des tailles et des dates, pourcentage, et choix de ce qu'on affiche
//! selon le mode d'installation, l'étape en cours et la raison pour laquelle rien ne s'installe.

use crate::i18n::{dec_in, lang, t, tp, Lang};
use serde::Deserialize;

/// Dernière version vue lors d'une recherche.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Latest {
    pub version: String,
    pub page: String,
    /// `AAAA-MM-JJ`.
    pub published: String,
    pub notes: String,
    /// Notes en texte brut (titres, puces).
    pub notes_text: String,
    /// Fichier qui serait installé (vide si aucun ne convient).
    pub file: String,
    pub size: u64,
}

/// Erreur de la dernière opération : code stable, détail technique brut.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct UpdErr {
    pub code: String,
    pub detail: String,
}

/// État de la mise à jour (`GET /api/update`, aucune requête réseau côté serveur).
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct UpdateStatus {
    pub current: String,
    pub os: String,
    pub arch: String,
    /// `binary` | `windows-service` | `systemd` | `deb` | `container` | `manual`.
    pub mode: String,
    /// Dépôt des versions publiées ; vide = aucune source configurée.
    pub repo: String,
    pub releases_url: String,
    /// `ask` (question jamais posée) | `auto` | `manual`.
    pub consent: String,
    pub last_check: Option<i64>,
    pub latest: Option<Latest>,
    pub available: bool,
    pub installable: bool,
    /// `up-to-date` | `no-asset` | `no-sums` | `container` | `manual`.
    pub reason: Option<String>,
    /// `idle` | `checking` | `downloading` | `installing` | `restarting` | `ready` | `done`.
    pub step: String,
    pub got: u64,
    pub total: u64,
    pub error: Option<UpdErr>,
    pub command: Option<String>,
    pub can_pkexec: bool,
    pub updated_from: Option<String>,
}

impl UpdateStatus {
    pub fn latest_version(&self) -> String {
        self.latest.as_ref().map(|l| l.version.clone()).unwrap_or_default()
    }

    /// Une action tourne côté serveur (recherche, téléchargement, installation, relance).
    pub fn busy(&self) -> bool {
        matches!(self.step.as_str(), "checking" | "downloading" | "installing" | "restarting")
    }

    /// L'état change seul : l'interface doit relire `GET /api/update`.
    pub fn needs_poll(&self) -> bool {
        matches!(self.step.as_str(), "checking" | "downloading" | "installing")
    }

    /// La question « recherche automatique ? » doit être posée (jamais répondue, une source existe).
    pub fn ask_consent(&self) -> bool {
        self.consent == "ask" && !self.repo.is_empty()
    }

    pub fn auto(&self) -> bool {
        self.consent == "auto"
    }

    /// Page de la version vue, sinon liste des versions publiées.
    pub fn page_url(&self) -> String {
        match &self.latest {
            Some(l) if !l.page.is_empty() => l.page.clone(),
            _ => self.releases_url.clone(),
        }
    }
}

// ───────────────────────────────────────────── Textes

/// Texte d'un code d'erreur de mise à jour.
pub fn error_text(code: &str) -> String {
    match code {
        "no-source" => t("Aucune source de mise à jour n'est configurée."),
        "no-release" => t("Aucune version n'est encore publiée pour ASK (ou le dépôt des versions est introuvable)."),
        "network" => t("Serveur des versions injoignable : vérifiez l'accès à Internet (HTTPS, port 443) ou le proxy."),
        "not-found" => t("Fichier introuvable sur le serveur des versions."),
        "bad-reply" => t("Réponse inattendue du serveur des versions."),
        "too-large" => t("Fichier plus gros que la taille admise : téléchargement interrompu."),
        "not-listed" => t("Le fichier n'apparaît pas dans SHA256SUMS : installation refusée."),
        "mismatch" => t("L'empreinte SHA-256 du fichier ne correspond pas à SHA256SUMS : fichier supprimé, rien n'a été installé."),
        "bad-file" => t("Le fichier téléchargé n'est pas du type attendu : rien n'a été installé."),
        "write" => t("Écriture impossible dans le dossier d'ASK (droits ou disque plein)."),
        "swap" => t("Remplacement de l'exécutable impossible : l'ancienne version reste en place."),
        "rollback" => t("Retour à l'ancienne version impossible : vérifiez le dossier d'ASK."),
        "handover" => t("La relance d'ASK sur le même port a échoué."),
        "start-failed" => t("La nouvelle version n'a pas démarré : l'ancienne a été remise en place."),
        "service" => t("Le redémarrage du service Windows ASK a échoué."),
        "pkexec" => t("Installation du paquet annulée ou refusée par le système."),
        "no-package" => t("Paquet téléchargé introuvable : relancez « Télécharger et installer »."),
        "busy" => t("Une autre opération de mise à jour est déjà en cours."),
        "not-installable" => t("Aucune version installable : lancez d'abord une recherche."),
        _ => tp("Erreur de mise à jour ({c}).", &[("c", code.to_string())]),
    }
}

/// Sévérité d'un code d'erreur : `warn` (situation attendue, rien n'a changé) ou `ko`.
pub fn error_sev(code: &str) -> &'static str {
    match code {
        "no-source" | "no-release" | "network" | "busy" | "not-installable" => "warn",
        _ => "ko",
    }
}

/// Mode d'installation en clair.
pub fn mode_label(mode: &str) -> String {
    match mode {
        "binary" => t("Exécutable lancé directement"),
        "windows-service" => t("Service Windows"),
        "systemd" => t("Service systemd (Linux)"),
        "deb" => t("Paquet Debian / Ubuntu"),
        "container" => t("Conteneur"),
        "manual" => t("Installation manuelle"),
        _ => t("Inconnu"),
    }
}

/// Ce qui va se passer quand on clique sur « Télécharger et installer » (une phrase par étape).
pub fn install_steps(mode: &str, file: &str, size: u64) -> Vec<String> {
    let dl = if size > 0 {
        tp("Téléchargement de {f} ({s}) depuis GitHub, en HTTPS.", &[("f", file.to_string()), ("s", fmt_size(size))])
    } else {
        tp("Téléchargement de {f} depuis GitHub, en HTTPS.", &[("f", file.to_string())])
    };
    let verify = t("Vérification de son empreinte SHA-256 dans le fichier SHA256SUMS de la version : au moindre écart, le fichier est supprimé et rien ne change.");
    match mode {
        "binary" => vec![
            dl,
            verify,
            t("Remplacement de l'exécutable, puis relance d'ASK sur le même port : cette page se recharge d'elle-même."),
            t("Si la nouvelle version ne démarre pas, l'ancienne est remise en place automatiquement."),
        ],
        "windows-service" => vec![
            dl,
            verify,
            t("Remplacement de l'exécutable du service, puis redémarrage du service Windows ASK : cette page se recharge d'elle-même."),
            t("Si la nouvelle version ne répond pas, l'ancienne est remise en place automatiquement."),
        ],
        "systemd" => vec![
            dl,
            verify,
            t("Remplacement de l'exécutable. ASK continue de tourner dans la version actuelle jusqu'au redémarrage du service, par une commande à copier (sudo)."),
        ],
        "deb" => vec![
            dl,
            verify,
            t("Installation du paquet par apt : commande à copier, ou bouton qui ouvre la fenêtre d'authentification du système."),
        ],
        _ => Vec::new(),
    }
}

/// Avertissement affiché avant l'installation (connexions coupées pendant la relance).
pub fn install_warning(mode: &str) -> String {
    match mode {
        "binary" | "windows-service" => t("Pendant la relance (quelques secondes), les tâches en cours s'arrêtent et toutes les connexions à ASK sont coupées. Avec un jeton d'accès, il faudra se reconnecter."),
        _ => String::new(),
    }
}

/// Texte de l'étape en cours.
pub fn step_text(step: &str) -> String {
    match step {
        "checking" => t("Recherche de la dernière version…"),
        "downloading" => t("Téléchargement…"),
        "installing" => t("Vérification SHA256SUMS et installation…"),
        "restarting" => t("Redémarrage d'ASK…"),
        "ready" => t("Fichier prêt : dernière étape à lancer."),
        "done" => t("Installation terminée."),
        _ => String::new(),
    }
}

// ───────────────────────────────────────────── Formats

/// Taille lisible : « 850 Ko », « 12,4 Mo » (« 850 kB », « 12.4 MB » en anglais). Base 1024.
pub fn fmt_size_in(l: Lang, bytes: u64) -> String {
    const K: f64 = 1024.0;
    let b = bytes as f64;
    let (fr, en) = if b < K {
        return if l == Lang::Fr { format!("{bytes} o") } else { format!("{bytes} B") };
    } else if b < K * K {
        (format!("{} Ko", dec_in(l, b / K, 0)), format!("{} kB", dec_in(l, b / K, 0)))
    } else if b < K * K * K {
        let d = if b < 100.0 * K * K { 1 } else { 0 };
        (format!("{} Mo", dec_in(l, b / K / K, d)), format!("{} MB", dec_in(l, b / K / K, d)))
    } else {
        (format!("{} Go", dec_in(l, b / K / K / K, 1)), format!("{} GB", dec_in(l, b / K / K / K, 1)))
    };
    if l == Lang::Fr {
        fr
    } else {
        en
    }
}

pub fn fmt_size(bytes: u64) -> String {
    fmt_size_in(lang(), bytes)
}

/// Pourcentage entier (0–100) ; `None` si la taille totale est inconnue.
pub fn pct(got: u64, total: u64) -> Option<u8> {
    if total == 0 {
        return None;
    }
    Some(((got.min(total) as f64) * 100.0 / total as f64).floor() as u8)
}

/// « 3,2 Mo sur 12,4 Mo (26 %) », ou « 3,2 Mo » si la taille totale est inconnue.
pub fn progress_text(got: u64, total: u64) -> String {
    match pct(got, total) {
        Some(p) => tp("{g} sur {t} ({p} %)", &[("g", fmt_size(got)), ("t", fmt_size(total)), ("p", p.to_string())]),
        None => fmt_size(got),
    }
}

/// Date de publication `AAAA-MM-JJ` → « 28/12/2026 » en français, inchangée en anglais.
pub fn fmt_published_in(l: Lang, iso: &str) -> String {
    let p: Vec<&str> = iso.split('-').collect();
    if p.len() == 3 && p[0].len() == 4 && p[1].len() == 2 && p[2].len() == 2 && iso.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        if l == Lang::Fr {
            format!("{}/{}/{}", p[2], p[1], p[0])
        } else {
            iso.to_string()
        }
    } else {
        iso.to_string()
    }
}

pub fn fmt_published(iso: &str) -> String {
    fmt_published_in(lang(), iso)
}

// ───────────────────────────────────────────── Ce qu'on affiche

/// Message principal de l'écran : sévérité (`ok|warn|ko|info|plain|run`), icône, titre, texte.
#[derive(Debug, Clone, PartialEq)]
pub struct Headline {
    pub sev: &'static str,
    pub icon: &'static str,
    pub title: String,
    pub text: String,
}

fn hl(sev: &'static str, icon: &'static str, title: String, text: String) -> Headline {
    Headline { sev, icon, title, text }
}

/// Message principal selon l'étape, l'erreur, la source, la dernière version vue et la raison.
pub fn headline(s: &UpdateStatus) -> Headline {
    let v = s.latest_version();
    match s.step.as_str() {
        "restarting" => {
            return hl("run", "refresh", tp("Redémarrage d'ASK {v}…", &[("v", v)]),
                t("La nouvelle version démarre sur le même port. Cette page se recharge dès qu'elle répond (60 s au plus)."))
        }
        "downloading" => return hl("run", "download", tp("Téléchargement d'ASK {v}", &[("v", v)]), t("Le fichier est téléchargé depuis GitHub, puis vérifié avant toute installation.")),
        "installing" => return hl("run", "shield", tp("Installation d'ASK {v}", &[("v", v)]), t("Empreinte SHA-256 contrôlée dans SHA256SUMS, puis remplacement du fichier.")),
        "checking" => return hl("run", "refresh", t("Recherche en cours"), t("Interrogation des versions publiées sur GitHub.")),
        "ready" => {
            let text = match s.mode.as_str() {
                "systemd" => t("L'exécutable est remplacé. Redémarrez le service avec la commande ci-dessous pour utiliser la nouvelle version."),
                "deb" => t("Le paquet est téléchargé et vérifié. Installez-le avec la commande ci-dessous, ou par le bouton « Installer le paquet »."),
                _ => t("Lancez la commande ci-dessous pour terminer."),
            };
            return hl("info", "info", tp("ASK {v} : dernière étape", &[("v", v)]), text);
        }
        "done" => {
            return hl("ok", "checkc", tp("ASK {v} est installé", &[("v", v)]),
                if s.mode == "deb" { t("Relancez ASK pour utiliser la nouvelle version.") } else { t("La nouvelle version va répondre dans quelques secondes.") })
        }
        _ => {}
    }
    if let Some(e) = &s.error {
        let sev = error_sev(&e.code);
        let title = if e.code == "no-release" { t("Aucune version publiée") } else if sev == "warn" { t("Recherche impossible") } else { t("La mise à jour a échoué") };
        return hl(sev, if sev == "warn" { "alert" } else { "xc" }, title, error_text(&e.code));
    }
    if s.repo.is_empty() {
        return hl("plain", "info", t("Aucune source de mise à jour"),
            t("Rien n'est contacté. La source se règle dans le fichier de configuration d'ASK (clé update_repo)."));
    }
    let Some(l) = &s.latest else {
        return hl("plain", "info", t("Pas encore vérifié"), t("« Rechercher maintenant » interroge les versions publiées, sans rien installer."));
    };
    if !s.available {
        return hl("ok", "checkc", t("ASK est à jour"), tp("La version {c} est la plus récente publiée.", &[("c", s.current.clone())]));
    }
    let date = if l.published.is_empty() { String::new() } else { tp("Publiée le {d}.", &[("d", fmt_published(&l.published))]) };
    let why = match s.reason.as_deref() {
        None if s.installable => {
            if l.file.is_empty() {
                String::new()
            } else {
                tp("Fichier : {f} ({s}).", &[("f", l.file.clone()), ("s", fmt_size(l.size))])
            }
        }
        Some("container") => t("ASK tourne dans un conteneur : mettez l'image à jour avec la commande ci-dessous."),
        Some("manual") => t("Installation automatique impossible ici (dossier d'ASK non inscriptible ou système non pris en charge) : téléchargez-la depuis la page de la version."),
        Some("no-asset") => tp("Aucun fichier de cette version ne correspond à ce système ({o} {a}) : voir la page de la version.", &[("o", s.os.clone()), ("a", s.arch.clone())]),
        Some("no-sums") => t("Version publiée sans fichier SHA256SUMS : installation refusée, faute de pouvoir vérifier le fichier."),
        _ => String::new(),
    };
    let text = [date, why].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
    let sev = if s.reason.as_deref() == Some("no-sums") { "warn" } else { "info" };
    hl(sev, "download", tp("ASK {v} est disponible", &[("v", l.version.clone())]), text)
}

/// Boutons et blocs à proposer.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Actions {
    /// « Rechercher maintenant » actif.
    pub check: bool,
    /// « Télécharger et installer » (bouton principal).
    pub install: bool,
    /// « Installer le paquet » (pkexec).
    pub pkexec: bool,
    /// Commande à copier.
    pub command: Option<String>,
    /// Lien « Page de la version ».
    pub page: Option<String>,
    /// Progression (téléchargement en cours).
    pub progress: bool,
}

pub fn actions(s: &UpdateStatus) -> Actions {
    let busy = s.busy();
    let show_cmd = matches!(s.step.as_str(), "ready") || (s.available && s.reason.as_deref() == Some("container"));
    let page = s.page_url();
    Actions {
        check: !busy && !s.repo.is_empty(),
        install: !busy && s.installable && s.step != "ready" && s.step != "done",
        pkexec: !busy && s.can_pkexec,
        command: if show_cmd { s.command.clone().filter(|c| !c.trim().is_empty()) } else { None },
        page: (s.latest.is_some() && !page.is_empty()).then_some(page),
        progress: s.step == "downloading" || s.step == "installing",
    }
}

/// Étapes de l'installation et leur état (`done|run|wait`) pour la liste de progression.
pub fn progress_steps(s: &UpdateStatus) -> Vec<(String, &'static str)> {
    let order = ["downloading", "installing", "restarting"];
    let cur = order.iter().position(|x| *x == s.step.as_str());
    let labels = [t("Téléchargement"), t("Vérification SHA256SUMS et installation"), t("Relance sur le même port")];
    let n = if matches!(s.mode.as_str(), "binary" | "windows-service") { 3 } else { 2 };
    labels
        .into_iter()
        .take(n)
        .enumerate()
        .map(|(i, l)| {
            let st = match cur {
                Some(c) if i < c => "done",
                Some(c) if i == c => "run",
                _ => "wait",
            };
            (l, st)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::set_lang;

    fn st(json: &str) -> UpdateStatus {
        serde_json::from_str(json).unwrap()
    }

    const REEL: &str = r#"{"current":"2.0.0","os":"linux","arch":"x86_64","mode":"binary","repo":"komavil/ask","releases_url":"https://github.com/komavil/ask/releases","consent":"ask","last_check":null,"latest":null,"available":false,"installable":false,"reason":null,"step":"idle","got":0,"total":0,"error":null,"command":null,"can_pkexec":false,"updated_from":null}"#;

    fn dispo(mode: &str, reason: Option<&str>) -> UpdateStatus {
        let mut s = st(REEL);
        s.mode = mode.into();
        s.consent = "manual".into();
        s.available = true;
        s.installable = reason.is_none();
        s.reason = reason.map(str::to_string);
        s.latest = Some(Latest { version: "2.1.0".into(), page: "https://github.com/komavil/ask/releases/tag/v2.1.0".into(), published: "2026-12-28".into(), file: "ask-2.1.0-linux-x64".into(), size: 13_002_342, ..Default::default() });
        s
    }

    #[test]
    fn etat_reel_lu() {
        set_lang(Lang::Fr);
        let s = st(REEL);
        assert!(s.ask_consent());
        assert!(!s.busy() && !s.needs_poll());
        assert_eq!(headline(&s).title, "Pas encore vérifié");
        let a = actions(&s);
        assert!(a.check && !a.install && a.command.is_none() && a.page.is_none());
        // sans source : ni question ni recherche
        let mut n = s.clone();
        n.repo.clear();
        assert!(!n.ask_consent());
        assert!(!actions(&n).check);
        assert_eq!(headline(&n).title, "Aucune source de mise à jour");
    }

    #[test]
    fn tailles_et_pourcentages() {
        assert_eq!(fmt_size_in(Lang::Fr, 512), "512 o");
        assert_eq!(fmt_size_in(Lang::En, 512), "512 B");
        assert_eq!(fmt_size_in(Lang::Fr, 870_400), "850 Ko");
        assert_eq!(fmt_size_in(Lang::Fr, 13_002_342), "12,4 Mo");
        assert_eq!(fmt_size_in(Lang::En, 13_002_342), "12.4 MB");
        assert_eq!(fmt_size_in(Lang::Fr, 150 * 1024 * 1024), "150 Mo");
        assert_eq!(fmt_size_in(Lang::En, 3 * 1024 * 1024 * 1024), "3.0 GB");
        assert_eq!(pct(0, 0), None);
        assert_eq!(pct(3_355_443, 13_002_342), Some(25));
        assert_eq!(pct(20, 10), Some(100));
        set_lang(Lang::Fr);
        assert_eq!(progress_text(3_355_443, 13_002_342), "3,2 Mo sur 12,4 Mo (25 %)");
        assert_eq!(progress_text(3_355_443, 0), "3,2 Mo");
        set_lang(Lang::En);
        assert_eq!(progress_text(3_355_443, 13_002_342), "3.2 MB of 12.4 MB (25%)");
        set_lang(Lang::Fr);
        assert_eq!(fmt_published_in(Lang::Fr, "2026-12-28"), "28/12/2026");
        assert_eq!(fmt_published_in(Lang::En, "2026-12-28"), "2026-12-28");
        assert_eq!(fmt_published_in(Lang::Fr, "demain"), "demain");
    }

    #[test]
    fn erreurs_traduites() {
        set_lang(Lang::Fr);
        for c in ["no-source", "no-release", "network", "not-found", "bad-reply", "too-large", "not-listed", "mismatch", "bad-file", "write", "swap", "rollback", "handover", "start-failed", "service", "pkexec", "no-package", "busy", "not-installable"] {
            let fr = error_text(c);
            assert!(!fr.contains("Erreur de mise à jour ("), "code sans texte : {c}");
            set_lang(Lang::En);
            let en = error_text(c);
            set_lang(Lang::Fr);
            assert_ne!(fr, en, "pas de traduction anglaise : {c}");
        }
        assert_eq!(error_text("inconnu"), "Erreur de mise à jour (inconnu).");
        assert_eq!(error_sev("network"), "warn");
        assert_eq!(error_sev("mismatch"), "ko");
        let mut s = st(REEL);
        s.error = Some(UpdErr { code: "no-release".into(), detail: "HTTP 404".into() });
        let h = headline(&s);
        assert_eq!((h.sev, h.title.as_str()), ("warn", "Aucune version publiée"));
        s.error = Some(UpdErr { code: "start-failed".into(), detail: String::new() });
        assert_eq!(headline(&s).sev, "ko");
    }

    #[test]
    fn selon_le_mode_et_la_raison() {
        set_lang(Lang::Fr);
        let b = dispo("binary", None);
        let h = headline(&b);
        assert_eq!(h.title, "ASK 2.1.0 est disponible");
        assert!(h.text.contains("28/12/2026") && h.text.contains("12,4 Mo"), "{}", h.text);
        let a = actions(&b);
        assert!(a.install && a.check && a.command.is_none());
        assert_eq!(a.page.as_deref(), Some("https://github.com/komavil/ask/releases/tag/v2.1.0"));
        assert_eq!(install_steps("binary", "f", 10).len(), 4);
        assert!(install_steps("binary", "f", 0)[1].contains("SHA256SUMS"));
        assert!(!install_warning("binary").is_empty() && install_warning("systemd").is_empty());
        assert!(install_steps("container", "f", 0).is_empty());

        let mut c = dispo("container", Some("container"));
        c.command = Some("docker compose pull && docker compose up -d".into());
        let a = actions(&c);
        assert!(!a.install);
        assert_eq!(a.command.as_deref(), Some("docker compose pull && docker compose up -d"));
        assert!(headline(&c).text.contains("conteneur"));

        let n = dispo("binary", Some("no-sums"));
        assert_eq!(headline(&n).sev, "warn");
        assert!(!actions(&n).install);
        assert!(headline(&dispo("binary", Some("no-asset"))).text.contains("linux x86_64"));
        assert!(headline(&dispo("manual", Some("manual"))).text.contains("page de la version"));

        let mut u = dispo("binary", Some("up-to-date"));
        u.available = false;
        assert_eq!(headline(&u).title, "ASK est à jour");
    }

    #[test]
    fn selon_l_etape() {
        set_lang(Lang::Fr);
        let mut d = dispo("binary", None);
        d.step = "downloading".into();
        d.got = 3_355_443;
        d.total = 13_002_342;
        assert!(d.busy() && d.needs_poll());
        let a = actions(&d);
        assert!(!a.install && !a.check && a.progress);
        assert_eq!(headline(&d).title, "Téléchargement d'ASK 2.1.0");
        assert_eq!(progress_text(d.got, d.total), "3,2 Mo sur 12,4 Mo (25 %)");
        assert_eq!(progress_steps(&d).iter().map(|x| x.1).collect::<Vec<_>>(), ["run", "wait", "wait"]);
        d.step = "restarting".into();
        assert!(d.busy() && !d.needs_poll());
        assert_eq!(progress_steps(&d).iter().map(|x| x.1).collect::<Vec<_>>(), ["done", "done", "run"]);

        let mut r = dispo("systemd", None);
        r.step = "ready".into();
        r.command = Some("sudo systemctl restart ask".into());
        let a = actions(&r);
        assert!(!a.install && a.check);
        assert_eq!(a.command.as_deref(), Some("sudo systemctl restart ask"));
        assert_eq!(progress_steps(&r).len(), 2);
        assert!(headline(&r).text.contains("Redémarrez le service"));

        let mut p = dispo("deb", None);
        p.step = "ready".into();
        p.can_pkexec = true;
        p.command = Some("sudo apt install './ask_2.1.0_amd64.deb'".into());
        assert!(actions(&p).pkexec);
        p.step = "done".into();
        p.can_pkexec = false;
        assert_eq!(headline(&p).sev, "ok");
    }
}
