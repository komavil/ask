// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mise à jour en place : routes `/api/update*`, relance de la nouvelle version sur le même port avec retour
//! arrière, assistant de redémarrage du service Windows (`ask update-service`).
//!
//! Exécutable lancé directement (double-clic, `ask serve`) :
//! 1. `ask_core::update::download_and_stage` : fichier vérifié (SHA256SUMS), `<exe>` → `<exe>.old`, nouveau en place ;
//! 2. l'écoute est fermée et toutes les connexions coupées (le port est libre) ;
//! 3. la nouvelle version est lancée avec les mêmes arguments et `ASK_UPDATE_PORT` / `ASK_UPDATE_MARKER` : elle
//!    reprend le même port (sans ouvrir de navigateur) puis écrit le fichier témoin ;
//! 4. témoin écrit dans les 30 s : l'ancienne instance s'arrête, la nouvelle supprime `<exe>.old` ;
//!    sinon : nouvelle version arrêtée, `<exe>.old` remis en place, écoute rouverte, erreur `start-failed`.
//!
//! Service Windows : fichier remplacé de la même façon, puis `ask update-service -p <port> --from <version>`
//! (la nouvelle version, détachée) arrête le service, le redémarre, contrôle `/healthz` pendant 30 s et remet
//! l'ancienne version en place si elle ne répond pas. Le compte rendu (`update-result.json`) est relu au
//! démarrage suivant et affiché par la page Mise à jour.

use crate::server::{self, Ctrl};
use ask_core::update::{self, Facts, Mode, Outcome, Staged, Step, UpdError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const ENV_MARKER: &str = "ASK_UPDATE_MARKER";
const ENV_PORT: &str = "ASK_UPDATE_PORT";
/// Délai laissé à la nouvelle version pour reprendre le port.
const START_TIMEOUT: Duration = Duration::from_secs(30);

static SERVICE: AtomicBool = AtomicBool::new(false);
static FACTS: OnceLock<Facts> = OnceLock::new();

/// Ce processus est le service Windows (`ask service`).
pub fn set_service() {
    SERVICE.store(true, Ordering::SeqCst);
}

/// Faits sur ce processus (lus une fois).
pub fn facts() -> &'static Facts {
    FACTS.get_or_init(|| update::facts(SERVICE.load(Ordering::SeqCst)))
}

/// Relance après une mise à jour : port à reprendre et fichier témoin à écrire.
pub struct Handover {
    pub port: u16,
    marker: PathBuf,
}

/// Témoin accepté seulement dans le dossier temporaire, sous le nom choisi par [`handover`].
fn marker_ok(p: &Path) -> bool {
    p.parent() == Some(std::env::temp_dir().as_path()) && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("ask-update-") && n.ends_with(".ok") && update::safe_name(n))
}

/// Lit (puis retire de l'environnement) la demande de relance laissée par l'ancienne instance.
pub fn take_handover() -> Option<Handover> {
    let marker = std::env::var_os(ENV_MARKER).map(PathBuf::from);
    let port = std::env::var(ENV_PORT).ok().and_then(|p| p.trim().parse::<u16>().ok()).filter(|p| *p != 0);
    std::env::remove_var(ENV_MARKER);
    std::env::remove_var(ENV_PORT);
    match (marker, port) {
        (Some(marker), Some(port)) if marker_ok(&marker) => Some(Handover { port, marker }),
        _ => None,
    }
}

/// Écoute ouverte : compte rendu de la dernière mise à jour, témoin pour l'ancienne instance, nettoyage.
pub fn started(h: Option<&Handover>) {
    update::load_outcome();
    let exe = facts().exe.clone();
    match h {
        Some(h) => {
            let _ = std::fs::write(&h.marker, ask_core::VERSION);
            // l'ancienne instance s'arrête juste après : son exécutable (<exe>.old) se libère
            let _ = std::thread::Builder::new().name("ask-update-old".into()).spawn(move || {
                for _ in 0..60 {
                    std::thread::sleep(Duration::from_secs(1));
                    let old = update::old_path(&exe);
                    if std::fs::remove_file(&old).is_ok() || !old.exists() {
                        break;
                    }
                }
            });
        }
        // service : l'assistant de redémarrage garde <exe>.old jusqu'à son contrôle
        None if !SERVICE.load(Ordering::SeqCst) => update::cleanup(&exe),
        None => {}
    }
}

fn pause() -> Result<(), UpdError> {
    let (tx, rx) = std::sync::mpsc::channel();
    if !server::control(Ctrl::Pause(tx)) {
        return Err(UpdError::new("handover", "aucun serveur à relayer"));
    }
    rx.recv_timeout(Duration::from_secs(5)).map_err(|_| UpdError::new("handover", "l'écoute ne s'est pas fermée"))
}

fn resume() -> Result<(), String> {
    let (tx, rx) = std::sync::mpsc::channel();
    if !server::control(Ctrl::Resume(tx)) {
        return Err("aucun serveur".into());
    }
    rx.recv_timeout(Duration::from_secs(20)).map_err(|_| "pas de réponse du serveur".to_string())?
}

/// Lance la nouvelle version sur le même port et attend son témoin ; retour arrière complet sinon.
pub fn handover(exe: &Path, port: u16) -> Result<(), UpdError> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let marker = std::env::temp_dir().join(format!("ask-update-{}-{nanos}.ok", std::process::id()));
    let _ = std::fs::remove_file(&marker);
    let fail = |detail: String| -> UpdError {
        let restored = update::rollback(exe);
        let resumed = resume();
        let mut d = detail;
        if let Err(e) = restored {
            d.push_str(&format!(" ; retour arrière : {e}"));
        }
        if let Err(e) = resumed {
            d.push_str(&format!(" ; écoute : {e}"));
        }
        UpdError::new("start-failed", d)
    };
    if let Err(e) = pause() {
        let _ = update::rollback(exe);
        let _ = resume();
        return Err(e);
    }
    let mut child = match std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .env(ENV_MARKER, &marker)
        .env(ENV_PORT, port.to_string())
        .stdin(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return Err(fail(format!("lancement : {e}"))),
    };
    let t0 = Instant::now();
    let res = loop {
        if std::fs::read_to_string(&marker).is_ok_and(|s| !s.trim().is_empty()) {
            break Ok(());
        }
        if let Ok(Some(st)) = child.try_wait() {
            break Err(format!("la nouvelle version s'est arrêtée ({st})"));
        }
        if t0.elapsed() > START_TIMEOUT {
            break Err("la nouvelle version ne répond pas dans les 30 s".to_string());
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let _ = std::fs::remove_file(&marker);
    match res {
        Ok(()) => Ok(()),
        Err(d) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(fail(d))
        }
    }
}

/// « Télécharger et installer » : travail en arrière-plan, suivi par `GET /api/update`.
pub fn start_install(port: u16) -> Result<(), UpdError> {
    if !update::begin(Step::Downloading) {
        return Err(UpdError::new("busy", ""));
    }
    let spawned = std::thread::Builder::new().name("ask-update-install".into()).spawn(move || install(port));
    if spawned.is_err() {
        update::finish(Step::Idle, Some(UpdError::new("busy", "thread")));
    }
    Ok(())
}

fn install(port: u16) {
    let f = facts();
    let to = update::status(f).latest.map(|l| l.version).unwrap_or_default();
    let outcome = |ok: bool, detail: &str| Outcome { ok, from: ask_core::VERSION.into(), to: to.clone(), detail: detail.into(), at: ask_core::journal::now_unix() };
    match update::download_and_stage(f) {
        Err(e) => update::finish(Step::Idle, Some(e)),
        Ok(Staged::Deb(_)) => update::finish(Step::Ready, None),
        Ok(Staged::Swapped(exe)) => match update::detect_mode(f) {
            Mode::Systemd(_) => update::finish(Step::Ready, None),
            Mode::WindowsService => {
                update::set_step(Step::Restarting);
                match spawn_service_helper(&exe, port) {
                    Ok(()) => update::finish(Step::Restarting, None),
                    Err(e) => {
                        let _ = update::rollback(&exe);
                        update::finish(Step::Idle, Some(UpdError::new("service", e)));
                    }
                }
            }
            _ => {
                update::set_step(Step::Restarting);
                // compte rendu lu par la nouvelle version à son démarrage (effacé si elle ne démarre pas)
                update::write_outcome(&outcome(true, ""));
                match handover(&exe, port) {
                    Ok(()) => {
                        update::finish(Step::Done, None);
                        std::thread::sleep(Duration::from_millis(300));
                        server::control(Ctrl::Exit);
                    }
                    Err(e) => {
                        update::write_outcome(&outcome(false, &e.detail));
                        update::load_outcome();
                        update::finish(Step::Idle, Some(e));
                    }
                }
            }
        },
    }
}

/// Nouvelle version, détachée du service (elle survit à son arrêt) : `ask update-service`.
fn spawn_service_helper(exe: &Path, port: u16) -> Result<(), String> {
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["update-service", "-p", &port.to_string(), "--from", ask_core::VERSION]).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    cmd.spawn().map(|_| ()).map_err(|e| format!("{} : {e}", exe.display()))
}

/// `GET /healthz` sur la boucle locale : la nouvelle version répond.
pub fn healthz(port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else { return false };
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    if s.write_all(format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 16];
    s.read(&mut buf).is_ok_and(|n| buf[..n].starts_with(b"HTTP/1.1 200"))
}

/// `ask update-service -p <port> --from <version>` : redémarrage contrôlé du service après remplacement.
pub fn service_helper(port: u16, from: &str) -> i32 {
    let exe = facts().exe.clone();
    let from = if update::parse_semver(from).is_some() { from.to_string() } else { String::new() };
    let outcome = |ok: bool, detail: &str| Outcome { ok, from: from.clone(), to: ask_core::VERSION.into(), detail: detail.into(), at: ask_core::journal::now_unix() };
    // la réponse HTTP « installation lancée » part avant l'arrêt du service
    std::thread::sleep(Duration::from_secs(1));
    update::write_outcome(&outcome(true, ""));
    let restore = || {
        update::write_outcome(&outcome(false, "la nouvelle version ne répond pas"));
        update::rollback(&exe).is_ok()
    };
    match ask_core::service::restart_after_update(&|| healthz(port), &restore) {
        Ok(m) => {
            update::cleanup(&exe);
            log(&format!("{from} → {} : {m}", ask_core::VERSION));
            0
        }
        Err(e) => {
            update::write_outcome(&outcome(false, &e.message));
            log(&format!("{from} → {} : {}", ask_core::VERSION, e.message));
            1
        }
    }
}

fn log(line: &str) {
    let p = ask_core::download::target_dir().join("update.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
        let _ = writeln!(f, "{} {line}", ask_core::journal::now_unix());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temoin_dans_le_dossier_temporaire_seulement() {
        let t = std::env::temp_dir();
        assert!(marker_ok(&t.join("ask-update-12-34.ok")));
        assert!(!marker_ok(&t.join("autre.ok")));
        assert!(!marker_ok(&t.join("ask-update-1.txt")));
        assert!(!marker_ok(Path::new("/etc/ask-update-1.ok")));
        assert!(!marker_ok(&t.join("sous").join("ask-update-1.ok")));
    }

    /// Relance de bout en bout contre un vrai serveur (Unix : faux exécutables en script shell) : nouvelle
    /// version qui s'arrête → ancienne remise en place et écoute rouverte ; nouvelle version qui écrit son
    /// témoin → succès, l'écoute reste fermée pour elle.
    #[cfg(unix)]
    #[test]
    fn relance_retour_arriere_puis_succes() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("ask-handover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let exe = d.join("ask");
        let script = |body: &str| {
            std::fs::write(&exe, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
            let st = crate::api::AppState::new(crate::auth::Auth::new(String::new(), vec![]));
            let _ = rt.block_on(server::run(l, st, std::net::Ipv4Addr::LOCALHOST, port));
        });
        let t0 = Instant::now();
        while !healthz(port) {
            assert!(t0.elapsed() < Duration::from_secs(10), "serveur de test absent");
            std::thread::sleep(Duration::from_millis(50));
        }
        // 1) la nouvelle version s'arrête aussitôt
        std::fs::write(update::old_path(&exe), b"ANCIENNE").unwrap();
        script("exit 3");
        let e = handover(&exe, port).unwrap_err();
        assert_eq!(e.code, "start-failed", "{e}");
        assert_eq!(std::fs::read(&exe).unwrap(), b"ANCIENNE", "ancienne version remise en place");
        assert!(healthz(port), "écoute rouverte sur le même port");
        // 2) la nouvelle version écrit son témoin
        script("[ \"$ASK_UPDATE_PORT\" = \"$1\" ] || true\nprintf 9.9.9 > \"$ASK_UPDATE_MARKER\"\nsleep 2");
        std::fs::write(update::old_path(&exe), b"ANCIENNE").unwrap();
        handover(&exe, port).unwrap();
        assert!(!healthz(port), "port laissé à la nouvelle version");
        assert!(update::old_path(&exe).exists(), "<exe>.old gardé jusqu'au démarrage de la nouvelle version");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn healthz_sur_un_port_ferme() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        assert!(!healthz(port));
    }
}
