// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mise à jour d'ASK depuis les releases GitHub.
//!
//! - **Source** : clé `update_repo` du fichier de configuration (`propriétaire/dépôt`), par défaut
//!   [`DEFAULT_REPO`] ; vide = aucune source, ASK ne contacte rien. Elle ne se change pas par l'API (comme le
//!   jeton) : seul l'administrateur du poste qui édite le fichier la change.
//! - **Consentement** : clé `update_auto` absente = question pas encore posée, **aucune requête** ; `1` = au
//!   démarrage puis toutes les 24 h ; `0` = seulement sur « Rechercher maintenant » (demande explicite).
//! - **Recherche** : `GET https://api.github.com/repos/<dépôt>/releases/latest` (version, notes, fichiers),
//!   en-tête `User-Agent: ask/<version>`, aucune donnée du poste.
//! - **Téléchargement** : le fichier qui correspond à la façon dont ASK tourne ([`Mode`]) et `SHA256SUMS` de la
//!   même release ; l'empreinte SHA-256 est comparée avant toute écriture, le type de fichier contrôlé (PE, ELF,
//!   paquet Debian). Adresses limitées à `https://github.com/<dépôt>/releases/download/<tag>/<nom>`, redirections
//!   suivies à la main vers les seuls hôtes de fichiers de GitHub ([`HOSTS`]).
//! - **Installation** : l'exécutable en service est renommé `<exe>.old`, le nouveau posé à sa place
//!   ([`swap`]) ; le serveur relance la nouvelle version et remet l'ancienne ([`rollback`]) si elle ne démarre
//!   pas. Paquet `.deb` : commande `sudo apt install` proposée, ou `pkexec`. Conteneur : `docker compose pull`.
//!
//! La logique sans réseau (versions SemVer, lecture de la release, choix du fichier, SHA256SUMS, consentement,
//! remplacement des fichiers et retour arrière) est testée ici.

use crate::{msg, Msg};
use crate::config::{self, Config};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// Dépôt des releases par défaut (clé `update_repo` absente du fichier de configuration).
pub const DEFAULT_REPO: &str = "komavil/ask";
/// Propriétaire du dépôt prévu à l'origine : un réglage `update_repo` qui le nomme encore passe à [`DEFAULT_REPO`].
const FORMER_OWNER: &str = "gregoryrochevirt";
/// Intervalle des recherches automatiques (consentement donné).
pub const INTERVAL_SECS: i64 = 24 * 3600;
/// Plus gros fichier accepté (exécutable : environ 4 Mo).
pub const MAX_FILE: u64 = 128 * 1024 * 1024;
const MAX_API: u64 = 4 * 1024 * 1024;
const MAX_SUMS: u64 = 1024 * 1024;
/// Hôtes autorisés, redirections comprises (API, page des fichiers, stockage des fichiers de GitHub).
pub const HOSTS: [&str; 4] = ["api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"];
pub const SUMS_ASSET: &str = "SHA256SUMS";

// ─────────────────────────────────────────────────────────────── versions (SemVer 2.0)

/// Version SemVer 2.0 : trois nombres + identifiants de pré-version (métadonnées de construction ignorées).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub core: [u64; 3],
    pub pre: Vec<String>,
}

/// `v1.2.3`, `1.2.3-beta.1`, `1.2.3+build` ; `1.2` est lu 1.2.0. `None` si illisible.
pub fn parse_semver(v: &str) -> Option<SemVer> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let v = v.split('+').next()?;
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let nums: Vec<u64> = core
        .split('.')
        .map(|x| if x.is_empty() || x.len() > 9 || !x.bytes().all(|b| b.is_ascii_digit()) { None } else { x.parse().ok() })
        .collect::<Option<_>>()?;
    if nums.is_empty() || nums.len() > 3 {
        return None;
    }
    let mut c = [0u64; 3];
    c[..nums.len()].copy_from_slice(&nums);
    let pre = match pre {
        Some(p) => {
            let ids: Vec<String> = p.split('.').map(String::from).collect();
            if ids.iter().any(|i| i.is_empty() || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
                return None;
            }
            ids
        }
        None => vec![],
    };
    Some(SemVer { core: c, pre })
}

fn cmp_pre(a: &[String], b: &[String]) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Equal,
        (true, false) => return Greater, // 1.0.0 > 1.0.0-beta
        (false, true) => return Less,
        _ => {}
    }
    for (x, y) in a.iter().zip(b) {
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(p), Ok(q)) => p.cmp(&q),
            (Ok(_), Err(_)) => Less, // numérique < alphanumérique
            (Err(_), Ok(_)) => Greater,
            _ => x.cmp(y),
        };
        if o != Equal {
            return o;
        }
    }
    a.len().cmp(&b.len())
}

/// `a` est-elle strictement plus récente que `b` ? Version illisible = jamais plus récente.
pub fn newer(a: &str, b: &str) -> bool {
    match (parse_semver(a), parse_semver(b)) {
        (Some(x), Some(y)) => x.core.cmp(&y.core).then_with(|| cmp_pre(&x.pre, &y.pre)) == std::cmp::Ordering::Greater,
        (Some(_), None) => true,
        _ => false,
    }
}

// ─────────────────────────────────────────────────────────────── source et consentement

/// `propriétaire/dépôt` GitHub plausible (lettres, chiffres, `-`, `_`, `.` ; jamais `..` ni `.` en tête).
pub fn repo_ok(r: &str) -> bool {
    let ok = |s: &str| !s.is_empty() && s.len() <= 100 && !s.starts_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    matches!(r.split_once('/'), Some((o, n)) if ok(o) && ok(n) && !n.contains('/'))
}

/// Dépôt des mises à jour : `update_repo` (vide = aucun), sinon [`DEFAULT_REPO`]. Valeur invalide = aucun.
pub fn repo(cfg: &Config) -> Option<String> {
    match cfg.get("update_repo").map(|s| s.trim()) {
        None => Some(DEFAULT_REPO.to_string()),
        Some("") => None,
        Some(r) if matches!(r.split_once('/'), Some((o, "ask")) if o.eq_ignore_ascii_case(FORMER_OWNER)) => Some(DEFAULT_REPO.to_string()),
        Some(r) if repo_ok(r) => Some(r.to_string()),
        Some(_) => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Consent {
    /// `update_auto` absent : question pas encore posée, rien n'est envoyé.
    Ask,
    /// `1` : au démarrage puis toutes les 24 h.
    Auto,
    /// `0` : seulement sur « Rechercher maintenant ».
    Manual,
}

pub fn consent(cfg: &Config) -> Consent {
    match cfg.get("update_auto").map(|s| s.trim()) {
        None | Some("") => Consent::Ask,
        Some("0") => Consent::Manual,
        Some(_) => Consent::Auto,
    }
}

/// Dernière recherche réussie (secondes Unix), clé `update_last_check`.
pub fn last_check(cfg: &Config) -> Option<i64> {
    cfg.get("update_last_check").and_then(|s| s.trim().parse().ok())
}

/// Recherche automatique due ? (consentement donné et dernière recherche de plus de 24 h, ou jamais).
pub fn auto_due(c: Consent, last: Option<i64>, now: i64) -> bool {
    c == Consent::Auto && last.is_none_or(|t| now - t >= INTERVAL_SECS || t > now)
}

/// Enregistre la réponse à la question du consentement.
pub fn set_consent(auto: bool) -> crate::Result<()> {
    config::update(|m| {
        m.insert("update_auto".into(), if auto { "1" } else { "0" }.into());
    })
}

// ─────────────────────────────────────────────────────────────── release

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

/// Dernière version publiée (réponse de `releases/latest`, contrôlée).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Release {
    /// Sans le « v » de tête.
    pub version: String,
    pub tag: String,
    /// Notes de version (Markdown de la release, tronqué à 20 000 caractères).
    pub notes: String,
    pub page: String,
    /// AAAA-MM-JJ (vide si inconnue).
    pub published: String,
    pub assets: Vec<Asset>,
}

impl Release {
    pub fn asset(&self, name: &str) -> Option<&Asset> {
        self.assets.iter().find(|a| a.name == name)
    }
}

pub fn safe_name(n: &str) -> bool {
    !n.is_empty() && n.len() < 200 && !n.starts_with('.') && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Lit la réponse de l'API GitHub. Refuse une version mal formée ou une page hors des releases de `repo` ;
/// ignore les fichiers dont l'adresse n'est pas l'adresse de téléchargement de cette release.
pub fn parse_release(json: &serde_json::Value, repo: &str) -> Option<Release> {
    if !repo_ok(repo) {
        return None;
    }
    let tag = json.get("tag_name")?.as_str()?.to_string();
    let version = tag.trim_start_matches(['v', 'V']).to_string();
    if !safe_name(&tag) || tag.len() > 40 || parse_semver(&version).is_none() || version.split('-').next()?.split('.').count() != 3 {
        return None;
    }
    let page = json.get("html_url")?.as_str()?.to_string();
    if !page.starts_with(&format!("https://github.com/{repo}/releases/")) || page.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let notes: String = json.get("body").and_then(|b| b.as_str()).unwrap_or("").chars().take(20_000).collect();
    let published: String = json.get("published_at").and_then(|b| b.as_str()).unwrap_or("").chars().take(10).collect();
    let published = if published.len() == 10 && published.bytes().all(|b| b.is_ascii_digit() || b == b'-') { published } else { String::new() };
    let prefix = format!("https://github.com/{repo}/releases/download/{tag}/");
    let assets = json
        .get("assets")
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    let name = x.get("name")?.as_str()?.to_string();
                    let url = x.get("browser_download_url")?.as_str()?.to_string();
                    let size = x.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
                    (safe_name(&name) && url == format!("{prefix}{name}")).then_some(Asset { name, url, size })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Release { version, tag, notes, page, published, assets })
}

/// Notes de version (Markdown simple des releases) en texte brut : titres sur leur ligne, puces « • », lignes
/// coupées à la main recollées, marques de gras et de code retirées.
pub fn notes_text(md: &str) -> String {
    enum B {
        Title(String),
        Bullet(String),
        Text(String),
    }
    let net = |t: &str| t.replace("**", "").replace('`', "").trim().to_string();
    let mut out: Vec<B> = vec![];
    for line in md.lines() {
        let l = line.trim_end();
        let t = l.trim_start();
        if t.is_empty() {
            out.push(B::Text(String::new()));
        } else if let Some(h) = t.strip_prefix("### ").or_else(|| t.strip_prefix("## ")).or_else(|| t.strip_prefix("# ")) {
            out.push(B::Title(net(h)));
        } else if let Some(b) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
            out.push(B::Bullet(net(b)));
        } else {
            match out.last_mut() {
                Some(B::Bullet(p)) if l.starts_with(' ') => {
                    p.push(' ');
                    p.push_str(&net(t));
                }
                Some(B::Text(p)) if !p.is_empty() => {
                    p.push(' ');
                    p.push_str(&net(t));
                }
                _ => out.push(B::Text(net(t))),
            }
        }
    }
    out.retain(|b| !matches!(b, B::Text(t) if t.is_empty()));
    let mut s = String::new();
    for (i, b) in out.iter().enumerate() {
        match b {
            B::Title(h) => {
                if i > 0 {
                    s.push('\n');
                }
                s.push_str(h);
            }
            B::Bullet(p) => {
                s.push_str("  \u{2022} ");
                s.push_str(p);
            }
            B::Text(p) => s.push_str(p),
        }
        s.push('\n');
    }
    s.trim_end().to_string()
}

// ─────────────────────────────────────────────────────────────── façon dont ASK tourne

/// Façon dont ASK tourne : décide du fichier téléchargé et de l'installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Exécutable lancé directement (double-clic, `ask serve`), dossier inscriptible : remplacé puis relancé.
    Binary,
    /// Service Windows « ASK » (`%ProgramData%\ASK\ask.exe service`) : remplacé, service redémarré.
    WindowsService,
    /// Linux, unité systemd : exécutable remplacé, `systemctl restart <unité>` à lancer.
    Systemd(String),
    /// Linux, paquet Debian (`/usr/bin/ask` appartient au paquet `ask`) ; architecture Debian.
    Deb(&'static str),
    /// Conteneur : nouvelle image (`docker compose pull`).
    Container,
    /// Dossier de l'exécutable non inscriptible, système non pris en charge : page de la version seulement.
    Manual,
}

impl Mode {
    pub fn id(&self) -> &'static str {
        match self {
            Mode::Binary => "binary",
            Mode::WindowsService => "windows-service",
            Mode::Systemd(_) => "systemd",
            Mode::Deb(_) => "deb",
            Mode::Container => "container",
            Mode::Manual => "manual",
        }
    }
}

/// Faits sur le processus, lus par [`facts`] (injectés dans les tests).
#[derive(Debug, Clone)]
pub struct Facts {
    pub os: &'static str,
    pub arch: &'static str,
    pub exe: PathBuf,
    /// Lancé par le gestionnaire de services Windows (`ask service`).
    pub service: bool,
    pub container: bool,
    /// Unité systemd qui a lancé ASK (variable `INVOCATION_ID` + `/proc/self/cgroup`).
    pub systemd_unit: Option<String>,
    /// `/usr/bin/ask` installé par le paquet `ask` (`/var/lib/dpkg/info/ask.list`).
    pub dpkg_owned: bool,
    /// Le dossier de l'exécutable accepte l'écriture (fichier d'essai).
    pub dir_writable: bool,
}

pub fn detect_mode(f: &Facts) -> Mode {
    if f.container {
        return Mode::Container;
    }
    match f.os {
        "windows" if f.service => Mode::WindowsService,
        "windows" if f.dir_writable => Mode::Binary,
        "linux" if f.dpkg_owned => deb_arch(f.arch).map(Mode::Deb).unwrap_or(Mode::Manual),
        "linux" if !f.dir_writable => Mode::Manual,
        "linux" => match &f.systemd_unit {
            Some(u) => Mode::Systemd(u.clone()),
            None => Mode::Binary,
        },
        _ => Mode::Manual,
    }
}

pub fn deb_arch(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

fn file_arch(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" => Some("x64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

/// Nom du fichier de la release pour ce mode (noms de `scripts/build.sh`).
pub fn asset_name(mode: &Mode, version: &str, os: &str, arch: &str) -> Option<String> {
    match mode {
        Mode::Binary | Mode::WindowsService | Mode::Systemd(_) => match os {
            "windows" => file_arch(arch).map(|a| format!("ask-{version}-windows-{a}.exe")),
            "linux" => file_arch(arch).map(|a| format!("ask-{version}-linux-{a}")),
            _ => None,
        },
        Mode::Deb(a) => Some(format!("ask_{version}_{a}.deb")),
        Mode::Container | Mode::Manual => None,
    }
}

/// Unité systemd dans le contenu de `/proc/self/cgroup` (`0::/system.slice/ask.service`).
pub fn systemd_unit_from_cgroup(cgroup: &str) -> Option<String> {
    let unit = cgroup.lines().filter_map(|l| l.rsplit('/').next()).find(|u| u.ends_with(".service"))?;
    let ok = unit.len() <= 128 && unit.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'\\'));
    ok.then(|| unit.to_string())
}

/// Faits réels du processus courant.
pub fn facts(service: bool) -> Facts {
    let exe = std::env::current_exe().ok().map(|p| std::fs::canonicalize(&p).unwrap_or(p)).unwrap_or_default();
    let linux = std::env::consts::OS == "linux";
    let systemd_unit = if linux && std::env::var_os("INVOCATION_ID").is_some() {
        std::fs::read_to_string("/proc/self/cgroup").ok().and_then(|c| systemd_unit_from_cgroup(&c))
    } else {
        None
    };
    let dir_writable = exe.parent().is_some_and(|d| {
        let probe = d.join(format!(".ask-update-probe-{}", std::process::id()));
        let ok = std::fs::write(&probe, b"").is_ok();
        let _ = std::fs::remove_file(&probe);
        ok
    });
    Facts {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        dpkg_owned: linux && exe == Path::new("/usr/bin/ask") && Path::new("/var/lib/dpkg/info/ask.list").exists(),
        container: linux && (Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()),
        exe,
        service,
        systemd_unit,
        dir_writable,
    }
}

/// Pourquoi « Télécharger et installer » n'est pas proposé.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NotReady {
    UpToDate,
    /// Aucun fichier de cette release ne convient à cette installation.
    NoAsset,
    /// Release sans `SHA256SUMS` : installation refusée.
    NoSums,
    /// Conteneur : nouvelle image à tirer.
    Container,
    /// Installation manuelle (dossier non inscriptible, système non pris en charge).
    Manual,
}

/// Fichier et `SHA256SUMS` d'une release plus récente, ou la raison pour laquelle rien ne s'installe.
pub fn installable<'a>(rel: &'a Release, current: &str, mode: &Mode, os: &str, arch: &str) -> Result<(&'a Asset, &'a Asset), NotReady> {
    if !newer(&rel.version, current) {
        return Err(NotReady::UpToDate);
    }
    match mode {
        Mode::Container => return Err(NotReady::Container),
        Mode::Manual => return Err(NotReady::Manual),
        _ => {}
    }
    let name = asset_name(mode, &rel.version, os, arch).ok_or(NotReady::NoAsset)?;
    let file = rel.asset(&name).ok_or(NotReady::NoAsset)?;
    let sums = rel.asset(SUMS_ASSET).ok_or(NotReady::NoSums)?;
    Ok((file, sums))
}

// ─────────────────────────────────────────────────────────────── SHA256SUMS

/// Empreinte SHA-256 (hex minuscule) de `name` dans un fichier `SHA256SUMS` (`<hex>  <nom>` ou `<hex> *<nom>`).
pub fn sum_for(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (h, n) = l.trim().split_once(char::is_whitespace)?;
        let n = n.trim_start().trim_start_matches('*').trim_end();
        (n == name && h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| h.to_ascii_lowercase())
    })
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Erreur de mise à jour : code stable (traduit par l'interface) + détail technique brut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdError {
    pub code: &'static str,
    pub detail: Msg,
}

impl UpdError {
    pub fn new(code: &'static str, detail: impl Into<Msg>) -> Self {
        UpdError { code, detail: detail.into() }
    }
}

impl std::fmt::Display for UpdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.detail.is_empty() {
            f.write_str(self.code)
        } else {
            write!(f, "{} : {}", self.code, self.detail)
        }
    }
}

/// Type attendu du fichier téléchargé (contrôle de l'en-tête après l'empreinte).
fn kind_ok(name: &str, data: &[u8]) -> bool {
    if name.ends_with(".exe") {
        data.starts_with(b"MZ")
    } else if name.ends_with(".deb") {
        data.starts_with(b"!<arch>\n")
    } else {
        data.starts_with(b"\x7fELF")
    }
}

/// Contrôle un fichier téléchargé contre `SHA256SUMS` de sa release. Ok = il peut être installé.
pub fn verify(name: &str, data: &[u8], sums: &str) -> Result<(), UpdError> {
    let want = sum_for(sums, name).ok_or_else(|| UpdError::new("not-listed", name))?;
    let got = sha256_hex(data);
    if got != want {
        return Err(UpdError::new("mismatch", format!("{got} ≠ {want}")));
    }
    if data.len() < 1024 || !kind_ok(name, data) {
        return Err(UpdError::new("bad-file", name));
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────── remplacement de l'exécutable

fn suffixed(p: &Path, s: &str) -> PathBuf {
    let mut o = p.as_os_str().to_os_string();
    o.push(s);
    PathBuf::from(o)
}

/// `<exe>.old` : ancienne version gardée jusqu'à ce que la nouvelle ait démarré.
pub fn old_path(exe: &Path) -> PathBuf {
    suffixed(exe, ".old")
}

/// `<exe>.new` : nouvelle version vérifiée, pas encore en place.
pub fn new_path(exe: &Path) -> PathBuf {
    suffixed(exe, ".new")
}

/// Écrit la nouvelle version à côté de l'exécutable (`<exe>.new`, droits d'exécution sous Unix).
pub fn stage(exe: &Path, data: &[u8]) -> Result<PathBuf, UpdError> {
    let nw = new_path(exe);
    let _ = std::fs::remove_file(&nw);
    std::fs::write(&nw, data).map_err(|e| UpdError::new("write", format!("{} : {e}", nw.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(exe).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o755) | 0o500;
        std::fs::set_permissions(&nw, std::fs::Permissions::from_mode(mode)).map_err(|e| UpdError::new("write", format!("{} : {e}", nw.display())))?;
    }
    Ok(nw)
}

/// `<exe>` → `<exe>.old`, `<exe>.new` → `<exe>` (Windows permet de renommer un exécutable lancé, Linux garde
/// l'ancien fichier ouvert). Tout est remis en place si la seconde étape échoue.
pub fn swap(exe: &Path) -> Result<(), UpdError> {
    let (old, nw) = (old_path(exe), new_path(exe));
    if !nw.exists() {
        return Err(UpdError::new("swap", msg!("upd.missing", p = nw.display())));
    }
    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old).map_err(|e| UpdError::new("swap", format!("{} → {} : {e}", exe.display(), old.display())))?;
    if let Err(e) = std::fs::rename(&nw, exe) {
        let _ = std::fs::rename(&old, exe);
        return Err(UpdError::new("swap", format!("{} → {} : {e}", nw.display(), exe.display())));
    }
    Ok(())
}

/// Retour arrière : la nouvelle version repart en `<exe>.new` (puis supprimée), `<exe>.old` reprend sa place.
pub fn rollback(exe: &Path) -> Result<(), UpdError> {
    let (old, nw) = (old_path(exe), new_path(exe));
    if !old.exists() {
        return Err(UpdError::new("rollback", msg!("upd.missing", p = old.display())));
    }
    let mut last = None;
    // quelques essais : un exécutable que l'on vient d'arrêter reste parfois verrouillé un instant (Windows)
    for i in 0..15 {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(200));
        }
        let moved = !exe.exists() || std::fs::rename(exe, &nw).is_ok();
        if moved {
            match std::fs::rename(&old, exe) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&nw);
                    return Ok(());
                }
                Err(e) => last = Some(Msg::raw(e.to_string())),
            }
        } else {
            last = Some(msg!("upd.locked", p = exe.display()));
        }
    }
    Err(UpdError::new("rollback", last.unwrap_or_default()))
}

/// Supprime `<exe>.old` et `<exe>.new` (nouvelle version démarrée, ou restes d'une mise à jour interrompue).
pub fn cleanup(exe: &Path) {
    let _ = std::fs::remove_file(old_path(exe));
    let _ = std::fs::remove_file(new_path(exe));
}

/// Commande de mise à jour d'un paquet Debian téléchargé (à copier).
pub fn apt_command(deb: &Path) -> String {
    format!("sudo apt install '{}'", deb.display().to_string().replace('\'', "'\\''"))
}

pub const CONTAINER_COMMAND: &str = "docker compose pull && docker compose up -d";

// ─────────────────────────────────────────────────────────────── réseau

/// Hôte d'une adresse `https://hôte/…` s'il est autorisé.
pub fn allowed_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    (HOSTS.contains(&host)).then_some(host)
}

fn agent() -> ureq::Agent {
    crate::download::tls_init();
    ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(600)))
        .timeout_connect(Some(Duration::from_secs(20)))
        .user_agent(concat!("ask/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// GET borné : redirections suivies à la main vers les seuls [`HOSTS`], `limit` octets au plus, progression.
fn get(url: &str, accept: &str, limit: u64, progress: Option<&AtomicU64>) -> Result<Vec<u8>, UpdError> {
    let agent = agent();
    let mut url = url.to_string();
    for _ in 0..6 {
        if allowed_host(&url).is_none() {
            return Err(UpdError::new("download", msg!("upd.refused", u = &url)));
        }
        let resp = agent.get(&url).header("Accept", accept).call().map_err(|e| UpdError::new("network", format!("{url} : {e}")))?;
        let st = resp.status().as_u16();
        if (300..400).contains(&st) {
            url = resp.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            continue;
        }
        if st == 404 {
            return Err(UpdError::new("not-found", url));
        }
        if st != 200 {
            return Err(UpdError::new("network", format!("{url} : HTTP {st}")));
        }
        let mut body = resp.into_body().into_reader().take(limit + 1);
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = body.read(&mut buf).map_err(|e| UpdError::new("network", format!("{url} : {e}")))?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            if out.len() as u64 > limit {
                return Err(UpdError::new("too-large", url));
            }
            if let Some(p) = progress {
                p.store(out.len() as u64, Ordering::Relaxed);
            }
        }
        return Ok(out);
    }
    Err(UpdError::new("network", msg!("upd.redirects")))
}

/// Dernière release de `repo`.
pub fn fetch_latest(repo: &str) -> Result<Release, UpdError> {
    if !repo_ok(repo) {
        return Err(UpdError::new("no-source", repo));
    }
    let body = get(&format!("https://api.github.com/repos/{repo}/releases/latest"), "application/vnd.github+json", MAX_API, None).map_err(|e| {
        if e.code == "not-found" {
            UpdError::new("no-release", repo)
        } else {
            e
        }
    })?;
    let v: serde_json::Value = serde_json::from_slice(&body).map_err(|e| UpdError::new("bad-reply", e.to_string()))?;
    parse_release(&v, repo).ok_or_else(|| UpdError::new("bad-reply", msg!("upd.bad_release")))
}

/// Télécharge `file` et `SHA256SUMS`, et contrôle le fichier (empreinte, type) avant de le rendre.
pub fn download_verified(file: &Asset, sums: &Asset, progress: &AtomicU64) -> Result<Vec<u8>, UpdError> {
    let sums = String::from_utf8_lossy(&get(&sums.url, "application/octet-stream", MAX_SUMS, None)?).to_string();
    if sum_for(&sums, &file.name).is_none() {
        return Err(UpdError::new("not-listed", file.name.clone()));
    }
    let data = get(&file.url, "application/octet-stream", MAX_FILE, Some(progress))?;
    verify(&file.name, &data, &sums)?;
    Ok(data)
}

// ─────────────────────────────────────────────────────────────── état partagé

/// Étape en cours (servie à l'interface par `GET /api/update`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Step {
    #[default]
    Idle,
    Checking,
    Downloading,
    Installing,
    /// Nouvelle version lancée, l'interface attend qu'elle réponde.
    Restarting,
    /// Fichier prêt : commande à lancer (`command`).
    Ready,
    /// Installé : relancer ASK (ou le service) pour l'utiliser.
    Done,
}

#[derive(Default)]
struct Inner {
    step: Step,
    release: Option<Release>,
    error: Option<UpdError>,
    command: Option<String>,
    deb: Option<PathBuf>,
    updated_from: Option<String>,
}

static STATE: Mutex<Inner> = Mutex::new(Inner { step: Step::Idle, release: None, error: None, command: None, deb: None, updated_from: None });
static BUSY: AtomicBool = AtomicBool::new(false);
static GOT: AtomicU64 = AtomicU64::new(0);
static TOTAL: AtomicU64 = AtomicU64::new(0);

fn with<R>(f: impl FnOnce(&mut Inner) -> R) -> R {
    f(&mut STATE.lock().unwrap_or_else(|p| p.into_inner()))
}

/// Dernière version vue (mise à jour proposée).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LatestView {
    pub version: String,
    pub page: String,
    pub published: String,
    pub notes: String,
    /// Notes en texte brut (titres, puces).
    pub notes_text: String,
    /// Nom et taille du fichier qui serait installé (vide si aucun).
    pub file: String,
    pub size: u64,
}

/// État complet de la mise à jour (`GET /api/update`, aucune requête réseau).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Status {
    pub current: String,
    pub os: &'static str,
    pub arch: &'static str,
    pub mode: &'static str,
    /// Dépôt des releases (vide = aucune source configurée : rien n'est contacté).
    pub repo: String,
    pub releases_url: String,
    pub consent: Consent,
    pub last_check: Option<i64>,
    pub latest: Option<LatestView>,
    pub available: bool,
    pub installable: bool,
    pub reason: Option<NotReady>,
    pub step: Step,
    pub got: u64,
    pub total: u64,
    pub error: Option<UpdError>,
    /// Commande à copier (paquet Debian, unité systemd, conteneur).
    pub command: Option<String>,
    /// Paquet téléchargé installable par `pkexec` (Linux, session graphique).
    pub can_pkexec: bool,
    /// Version d'avant si ce processus vient d'une mise à jour réussie (message « mis à jour »).
    pub updated_from: Option<String>,
}

/// État de la mise à jour pour ce processus.
pub fn status(f: &Facts) -> Status {
    let cfg = config::load();
    let mode = detect_mode(f);
    let repo = repo(&cfg).unwrap_or_default();
    let (step, release, error, mut command, deb, updated_from) = with(|s| (s.step, s.release.clone(), s.error.clone(), s.command.clone(), s.deb.clone(), s.updated_from.clone()));
    let inst = release.as_ref().map(|r| installable(r, crate::VERSION, &mode, f.os, f.arch));
    let latest = release.as_ref().map(|r| {
        let file = inst.as_ref().and_then(|i| i.as_ref().ok()).map(|(a, _)| (a.name.clone(), a.size)).unwrap_or_default();
        LatestView { version: r.version.clone(), page: r.page.clone(), published: r.published.clone(), notes: r.notes.clone(), notes_text: notes_text(&r.notes), file: file.0, size: file.1 }
    });
    let available = release.as_ref().is_some_and(|r| newer(&r.version, crate::VERSION));
    let reason = inst.as_ref().and_then(|i| i.as_ref().err().copied());
    if available && reason == Some(NotReady::Container) && command.is_none() {
        command = Some(CONTAINER_COMMAND.to_string());
    }
    Status {
        current: crate::VERSION.to_string(),
        os: f.os,
        arch: f.arch,
        mode: mode.id(),
        releases_url: if repo.is_empty() { String::new() } else { format!("https://github.com/{repo}/releases") },
        repo,
        consent: consent(&cfg),
        last_check: last_check(&cfg),
        latest,
        available,
        installable: matches!(inst, Some(Ok(_))),
        reason,
        step,
        got: GOT.load(Ordering::Relaxed),
        total: TOTAL.load(Ordering::Relaxed),
        error,
        command,
        can_pkexec: deb.is_some() && f.os == "linux" && step == Step::Ready,
        updated_from,
    }
}

/// Compte rendu d'une mise à jour, écrit par le processus qui l'a menée (ou l'assistant de redémarrage du
/// service Windows) et lu au démarrage suivant : la page Mise à jour dit si elle a réussi ou si l'ancienne
/// version a été remise en place.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Outcome {
    pub ok: bool,
    pub from: String,
    pub to: String,
    pub detail: Msg,
    pub at: i64,
}

fn outcome_path() -> PathBuf {
    crate::download::target_dir().join("update-result.json")
}

pub fn write_outcome(o: &Outcome) {
    if let Ok(v) = serde_json::to_value(o) {
        let _ = std::fs::write(outcome_path(), ask_msg::wire(v).to_string());
    }
}

/// Applique un compte rendu lu au démarrage : réussite (`updated_from`) ou échec (`start-failed`). Ignoré s'il a
/// plus de 15 minutes ou ne concerne pas cette version.
pub fn apply_outcome(o: &Outcome, now: i64) {
    if (now - o.at).abs() > 900 {
        return;
    }
    with(|s| {
        if o.ok && o.to == crate::VERSION {
            s.updated_from = Some(o.from.clone());
        } else if !o.ok && o.from == crate::VERSION {
            s.error = Some(UpdError::new("start-failed", o.detail.clone()));
        }
    });
}

/// Au démarrage : lit puis supprime le compte rendu de la dernière mise à jour.
pub fn load_outcome() {
    let p = outcome_path();
    if let Some(o) = std::fs::read_to_string(&p).ok().and_then(|s| ask_msg::read::<Outcome>(&s)) {
        apply_outcome(&o, crate::journal::now_unix());
    }
    let _ = std::fs::remove_file(p);
}

/// Prend la main pour une action (une seule à la fois). `false` = une action est déjà en cours.
pub fn begin(step: Step) -> bool {
    if BUSY.swap(true, Ordering::SeqCst) {
        return false;
    }
    with(|s| {
        s.step = step;
        s.error = None;
    });
    true
}

/// Fin d'action : étape finale et erreur éventuelle.
pub fn finish(step: Step, error: Option<UpdError>) {
    with(|s| {
        s.step = step;
        s.error = error;
    });
    BUSY.store(false, Ordering::SeqCst);
}

pub fn set_step(step: Step) {
    with(|s| s.step = step);
}

pub fn busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}

/// Recherche maintenant (demande explicite, ou recherche automatique autorisée). Bloquant.
pub fn check_now() -> Result<(), UpdError> {
    let Some(repo) = repo(&config::load()) else {
        return Err(UpdError::new("no-source", ""));
    };
    if !begin(Step::Checking) {
        return Err(UpdError::new("busy", ""));
    }
    match fetch_latest(&repo) {
        Ok(rel) => {
            with(|s| {
                s.release = Some(rel);
                s.command = None;
                s.deb = None;
            });
            let now = crate::journal::now_unix();
            let _ = config::update(|m| {
                m.insert("update_last_check".into(), now.to_string());
            });
            finish(Step::Idle, None);
            Ok(())
        }
        Err(e) => {
            finish(Step::Idle, Some(e.clone()));
            Err(e)
        }
    }
}

/// Recherche automatique : rien tant que le consentement n'est pas donné, puis au démarrage et toutes les 24 h.
pub fn spawn_auto() {
    let _ = std::thread::Builder::new().name("ask-update".into()).spawn(|| {
        std::thread::sleep(Duration::from_secs(20));
        loop {
            let cfg = config::load();
            if repo(&cfg).is_some() && auto_due(consent(&cfg), last_check(&cfg), crate::journal::now_unix()) && !busy() {
                let _ = check_now();
            }
            std::thread::sleep(Duration::from_secs(3600));
        }
    });
}

/// Résultat de [`download_and_stage`].
#[derive(Debug)]
pub enum Staged {
    /// `<exe>` remplacé (ancien en `<exe>.old`) : à relancer.
    Swapped(PathBuf),
    /// Paquet Debian téléchargé et vérifié.
    Deb(PathBuf),
}

/// Télécharge, vérifie, puis pose la nouvelle version (exécutable remplacé, ou paquet écrit dans le dossier de
/// données). À appeler après [`begin`]`(Step::Downloading)` ; l'étape reste à la charge de l'appelant.
pub fn download_and_stage(f: &Facts) -> Result<Staged, UpdError> {
    let mode = detect_mode(f);
    let rel = with(|s| s.release.clone()).ok_or_else(|| UpdError::new("no-release", ""))?;
    let (file, sums) = installable(&rel, crate::VERSION, &mode, f.os, f.arch).map_err(|r| UpdError::new("not-installable", format!("{r:?}")))?;
    GOT.store(0, Ordering::Relaxed);
    TOTAL.store(file.size, Ordering::Relaxed);
    let data = download_verified(file, sums, &GOT)?;
    set_step(Step::Installing);
    match mode {
        Mode::Deb(_) => {
            let dir = crate::download::target_dir().join("updates");
            std::fs::create_dir_all(&dir).map_err(|e| UpdError::new("write", format!("{} : {e}", dir.display())))?;
            let p = dir.join(&file.name);
            let tmp = suffixed(&p, ".part");
            std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, &p)).map_err(|e| UpdError::new("write", format!("{} : {e}", p.display())))?;
            with(|s| {
                s.command = Some(apt_command(&p));
                s.deb = Some(p.clone());
            });
            Ok(Staged::Deb(p))
        }
        _ => {
            stage(&f.exe, &data)?;
            swap(&f.exe)?;
            if let Mode::Systemd(unit) = &mode {
                with(|s| s.command = Some(format!("sudo systemctl restart {unit}")));
            }
            Ok(Staged::Swapped(f.exe.clone()))
        }
    }
}

/// Linux : `pkexec apt-get install -y <paquet>` (fenêtre d'authentification du système). Bloquant.
pub fn pkexec_install() -> Result<(), UpdError> {
    let deb = with(|s| s.deb.clone()).ok_or_else(|| UpdError::new("no-package", ""))?;
    if !begin(Step::Installing) {
        return Err(UpdError::new("busy", ""));
    }
    let d = deb.display().to_string();
    let r = crate::proc::run("pkexec", &["apt-get", "install", "-y", &d], &[], Duration::from_secs(900));
    match r {
        Ok(o) if o.success => {
            finish(Step::Done, None);
            Ok(())
        }
        Ok(o) => {
            let err = o.stderr_lossy();
            let last = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").to_string();
            let e = UpdError::new("pkexec", format!("code {} {last}", o.status.unwrap_or(-1)));
            finish(Step::Ready, Some(e.clone()));
            Err(e)
        }
        Err(e) => {
            let e = UpdError::new("pkexec", e.message);
            finish(Step::Ready, Some(e.clone()));
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn versions_semver() {
        assert!(newer("2.0.10", "2.0.9"));
        assert!(newer("v2.1.0", "2.0.0"));
        assert!(newer("0.0.1", "0.0.1-alpha"));
        assert!(newer("0.0.2-alpha", "0.0.1-alpha"));
        assert!(newer("0.0.2-alpha", "0.0.1"));
        assert!(!newer("0.0.1-alpha", "0.0.1-alpha"));
        assert!(!newer("2.0.0", "2.0.0"));
        assert!(!newer("1.9.9", "2.0.0"));
        assert!(newer("2.0.0", "2.0.0-beta.1"), "version finale > pré-version");
        assert!(!newer("2.0.0-beta.1", "2.0.0"));
        assert!(newer("2.0.0-beta.11", "2.0.0-beta.2"), "identifiants numériques comparés en nombres");
        assert!(newer("2.0.0-rc.1", "2.0.0-beta.9"));
        assert!(newer("2.0.0-alpha.1", "2.0.0-alpha"));
        assert!(newer("2.0.0-alpha.beta", "2.0.0-alpha.1"), "alphanumérique > numérique");
        assert!(!newer("2.0.0+build.5", "2.0.0"), "métadonnées de construction ignorées");
        assert!(newer("2.1", "2.0.9"));
        assert!(!newer("latest", "2.0.0"));
        assert_eq!(parse_semver("1.2.3-beta..1"), None);
        assert_eq!(parse_semver("1.2.3.4"), None);
    }

    #[test]
    fn source_et_consentement() {
        let mut cfg = Config::new();
        assert_eq!(repo(&cfg).as_deref(), Some(DEFAULT_REPO));
        cfg.insert("update_repo".into(), "moi/ask-fork".into());
        assert_eq!(repo(&cfg).as_deref(), Some("moi/ask-fork"));
        cfg.insert("update_repo".into(), String::new());
        assert_eq!(repo(&cfg), None, "vide = aucune source");
        for bad in ["a/b/c", "../x", "a", "a/.git", "a b/c", "https://github.com/a/b"] {
            cfg.insert("update_repo".into(), bad.into());
            assert_eq!(repo(&cfg), None, "{bad}");
        }
        let mut cfg = Config::new();
        assert_eq!(consent(&cfg), Consent::Ask);
        cfg.insert("update_auto".into(), "0".into());
        assert_eq!(consent(&cfg), Consent::Manual);
        cfg.insert("update_auto".into(), "1".into());
        assert_eq!(consent(&cfg), Consent::Auto);
        let now = 1_800_000_000;
        assert!(!auto_due(Consent::Ask, None, now), "aucune requête avant la réponse");
        assert!(!auto_due(Consent::Manual, None, now));
        assert!(auto_due(Consent::Auto, None, now));
        assert!(!auto_due(Consent::Auto, Some(now - 3600), now));
        assert!(auto_due(Consent::Auto, Some(now - INTERVAL_SECS), now));
        assert!(auto_due(Consent::Auto, Some(now + 999_999), now), "horloge revenue en arrière");
    }

    fn reponse() -> serde_json::Value {
        let dl = |n: &str| format!("https://github.com/komavil/ask/releases/download/v2.1.0/{n}");
        json!({
            "tag_name": "v2.1.0",
            "html_url": "https://github.com/komavil/ask/releases/tag/v2.1.0",
            "published_at": "2027-01-10T08:00:00Z",
            "body": "ASK 2.1.0\n\n## Ajouté\n- section **Mise à jour**,\n  ligne coupée\n- `SHA256SUMS`",
            "assets": [
                {"name": "ask-2.1.0-windows-x64.exe", "browser_download_url": dl("ask-2.1.0-windows-x64.exe"), "size": 12_000_000},
                {"name": "ask-2.1.0-linux-x64", "browser_download_url": dl("ask-2.1.0-linux-x64"), "size": 11_000_000},
                {"name": "SHA256SUMS", "browser_download_url": dl("SHA256SUMS"), "size": 200},
                {"name": "evil.exe", "browser_download_url": "https://example.org/evil.exe", "size": 1},
                {"name": "../x", "browser_download_url": dl("../x"), "size": 1},
                {"name": "ask-2.1.0-linux-x64", "browser_download_url": "https://github.com/komavil/ask/releases/download/v2.0.0/ask-2.1.0-linux-x64", "size": 1}
            ]
        })
    }

    #[test]
    fn lecture_de_la_release() {
        let r = parse_release(&reponse(), DEFAULT_REPO).unwrap();
        assert_eq!((r.version.as_str(), r.tag.as_str(), r.published.as_str()), ("2.1.0", "v2.1.0", "2027-01-10"));
        let noms: Vec<&str> = r.assets.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(noms, ["ask-2.1.0-windows-x64.exe", "ask-2.1.0-linux-x64", "SHA256SUMS"], "fichiers hors de cette release ignorés");
        assert!(parse_release(&reponse(), "autre/ask").is_none(), "page d'un autre dépôt refusée");
        assert!(parse_release(&reponse(), "pas un dépôt").is_none());
        for tag in ["v2.1.0; rm -rf /", "latest", "v2.1", "v2.1.0 "] {
            let mut bad = reponse();
            bad["tag_name"] = json!(tag);
            assert!(parse_release(&bad, DEFAULT_REPO).is_none(), "{tag} accepté");
        }
        let mut bad = reponse();
        bad["html_url"] = json!("https://example.org/");
        assert!(parse_release(&bad, DEFAULT_REPO).is_none());
        assert_eq!(notes_text(&r.notes), "ASK 2.1.0\n\nAjouté\n  \u{2022} section Mise à jour, ligne coupée\n  \u{2022} SHA256SUMS");
    }

    fn facts(os: &'static str, exe: &str) -> Facts {
        Facts { os, arch: "x86_64", exe: PathBuf::from(exe), service: false, container: false, systemd_unit: None, dpkg_owned: false, dir_writable: true }
    }

    #[test]
    fn mode_et_fichier() {
        let w = facts("windows", r"C:\outils\ask.exe");
        assert_eq!(detect_mode(&w), Mode::Binary);
        assert_eq!(detect_mode(&Facts { service: true, ..w.clone() }), Mode::WindowsService);
        assert_eq!(detect_mode(&Facts { dir_writable: false, ..w.clone() }), Mode::Manual);
        let l = facts("linux", "/opt/ask/ask");
        assert_eq!(detect_mode(&l), Mode::Binary);
        assert_eq!(detect_mode(&Facts { systemd_unit: Some("ask.service".into()), ..l.clone() }), Mode::Systemd("ask.service".into()));
        assert_eq!(detect_mode(&Facts { dpkg_owned: true, ..l.clone() }), Mode::Deb("amd64"));
        assert_eq!(detect_mode(&Facts { container: true, ..l.clone() }), Mode::Container);
        assert_eq!(detect_mode(&Facts { dir_writable: false, ..l.clone() }), Mode::Manual);
        assert_eq!(detect_mode(&facts("macos", "/x/ask")), Mode::Manual);
        assert_eq!(asset_name(&Mode::Binary, "2.1.0", "windows", "x86_64").unwrap(), "ask-2.1.0-windows-x64.exe");
        assert_eq!(asset_name(&Mode::WindowsService, "2.1.0", "windows", "x86_64").unwrap(), "ask-2.1.0-windows-x64.exe");
        assert_eq!(asset_name(&Mode::Binary, "2.1.0", "linux", "x86_64").unwrap(), "ask-2.1.0-linux-x64");
        assert_eq!(asset_name(&Mode::Binary, "2.1.0", "linux", "aarch64").unwrap(), "ask-2.1.0-linux-arm64");
        assert_eq!(asset_name(&Mode::Deb("arm64"), "2.1.0", "linux", "aarch64").unwrap(), "ask_2.1.0_arm64.deb");
        assert_eq!(asset_name(&Mode::Container, "2.1.0", "linux", "x86_64"), None);
        assert_eq!(systemd_unit_from_cgroup("0::/system.slice/ask.service\n").as_deref(), Some("ask.service"));
        assert_eq!(systemd_unit_from_cgroup("0::/user.slice/user-1000.slice/session-2.scope\n"), None);
        assert_eq!(systemd_unit_from_cgroup("0::/system.slice/a;b.service\n"), None);
    }

    #[test]
    fn installable_exige_fichier_et_sha256sums() {
        let r = parse_release(&reponse(), DEFAULT_REPO).unwrap();
        let ok = |m: &Mode, os| installable(&r, "2.0.0", m, os, "x86_64").map(|(a, _)| a.name.clone());
        assert_eq!(ok(&Mode::Binary, "linux").unwrap(), "ask-2.1.0-linux-x64");
        assert_eq!(ok(&Mode::WindowsService, "windows").unwrap(), "ask-2.1.0-windows-x64.exe");
        assert_eq!(ok(&Mode::Deb("amd64"), "linux").unwrap_err(), NotReady::NoAsset, "pas de .deb dans cette release");
        assert_eq!(ok(&Mode::Container, "linux").unwrap_err(), NotReady::Container);
        assert_eq!(ok(&Mode::Manual, "linux").unwrap_err(), NotReady::Manual);
        assert_eq!(installable(&r, "2.1.0", &Mode::Binary, "linux", "x86_64").unwrap_err(), NotReady::UpToDate);
        assert_eq!(installable(&r, "2.2.0", &Mode::Binary, "linux", "x86_64").unwrap_err(), NotReady::UpToDate);
        let mut sans = r.clone();
        sans.assets.retain(|a| a.name != SUMS_ASSET);
        assert_eq!(installable(&sans, "2.0.0", &Mode::Binary, "linux", "x86_64").unwrap_err(), NotReady::NoSums);
    }

    #[test]
    fn sha256sums_et_verification() {
        let mut elf = b"\x7fELF".to_vec();
        elf.resize(4096, 7);
        let h = sha256_hex(&elf);
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let sums = format!("{}  ask-2.1.0-windows-x64.exe\n{h}  ask-2.1.0-linux-x64\n", "a".repeat(64));
        assert_eq!(sum_for(&sums, "ask-2.1.0-linux-x64").unwrap(), h);
        assert_eq!(sum_for(&format!("{}  *ask-2.1.0-linux-x64\r\n", h.to_uppercase()), "ask-2.1.0-linux-x64").unwrap(), h);
        assert_eq!(sum_for(&sums, "ask-2.1.0-linux-x64.sig"), None);
        assert_eq!(sum_for("zz  ask\n", "ask"), None);
        assert_eq!(verify("ask-2.1.0-linux-x64", &elf, &sums), Ok(()));
        assert_eq!(verify("ask-2.1.0-linux-arm64", &elf, &sums).unwrap_err().code, "not-listed");
        let mut autre = elf.clone();
        autre[100] = 8;
        assert_eq!(verify("ask-2.1.0-linux-x64", &autre, &sums).unwrap_err().code, "mismatch");
        // empreinte juste mais pas un exécutable Windows
        let sums_exe = format!("{h}  ask-2.1.0-windows-x64.exe\n");
        assert_eq!(verify("ask-2.1.0-windows-x64.exe", &elf, &sums_exe).unwrap_err().code, "bad-file");
        let html = b"<html>".repeat(300);
        assert_eq!(verify("ask-2.1.0-linux-x64", &html, &format!("{}  ask-2.1.0-linux-x64\n", sha256_hex(&html))).unwrap_err().code, "bad-file");
    }

    #[test]
    fn remplacement_et_retour_arriere() {
        let d = std::env::temp_dir().join(format!("ask-upd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let exe = d.join("ask");
        std::fs::write(&exe, b"ANCIEN").unwrap();
        assert_eq!(swap(&exe).unwrap_err().code, "swap", "rien à poser");
        stage(&exe, b"NOUVEAU").unwrap();
        swap(&exe).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"NOUVEAU");
        assert_eq!(std::fs::read(old_path(&exe)).unwrap(), b"ANCIEN");
        assert!(!new_path(&exe).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(std::fs::metadata(&exe).unwrap().permissions().mode() & 0o100 != 0, "exécutable");
        }
        rollback(&exe).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"ANCIEN", "ancienne version remise en place");
        assert!(!old_path(&exe).exists() && !new_path(&exe).exists());
        assert_eq!(rollback(&exe).unwrap_err().code, "rollback", "rien à remettre");
        stage(&exe, b"NOUVEAU").unwrap();
        swap(&exe).unwrap();
        cleanup(&exe);
        assert_eq!(std::fs::read(&exe).unwrap(), b"NOUVEAU");
        assert!(!old_path(&exe).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn compte_rendu_au_demarrage() {
        let now = 1_800_000_000;
        apply_outcome(&Outcome { ok: true, from: "1.9.0".into(), to: crate::VERSION.into(), detail: Msg::default(), at: now - 2000 }, now);
        assert_eq!(with(|s| s.updated_from.clone()), None, "trop ancien");
        apply_outcome(&Outcome { ok: true, from: "1.9.0".into(), to: crate::VERSION.into(), detail: Msg::default(), at: now - 5 }, now);
        assert_eq!(with(|s| s.updated_from.clone()).as_deref(), Some("1.9.0"));
        apply_outcome(&Outcome { ok: false, from: crate::VERSION.into(), to: "9.9.9".into(), detail: "pas de réponse".into(), at: now }, now);
        assert_eq!(with(|s| s.error.clone()).unwrap().code, "start-failed");
        with(|s| {
            s.updated_from = None;
            s.error = None;
        });
    }

    #[test]
    fn hotes_et_commandes() {
        assert_eq!(allowed_host("https://api.github.com/repos/a/b/releases/latest"), Some("api.github.com"));
        assert_eq!(allowed_host("https://release-assets.githubusercontent.com/x?y"), Some("release-assets.githubusercontent.com"));
        assert_eq!(allowed_host("http://github.com/a"), None);
        assert_eq!(allowed_host("https://github.com.evil.example/a"), None);
        assert_eq!(allowed_host("https://user@github.com/a"), None);
        assert_eq!(allowed_host("https://github.com:444/a"), None);
        assert_eq!(apt_command(Path::new("/var/lib/ask/updates/ask_2.1.0_amd64.deb")), "sudo apt install '/var/lib/ask/updates/ask_2.1.0_amd64.deb'");
        assert_eq!(apt_command(Path::new("/tmp/l'x.deb")), "sudo apt install '/tmp/l'\\''x.deb'");
    }
}
