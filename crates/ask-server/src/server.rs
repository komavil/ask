// SPDX-License-Identifier: AGPL-3.0-or-later
//! Serveur HTTP/1.1 (hyper) : connexions bornées, délai de lecture des
//! en-têtes, taille d'en-têtes plafonnée, durée de vie maximale d'une
//! connexion, travaux bloquants bornés (voir `api::MAX_JOBS`).

use crate::api::{AppState, MAX_JOBS};
use crate::auth::Auth;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

/// Connexions simultanées.
pub const MAX_CONNS: usize = 128;
/// Durée de vie maximale d'une connexion (un ping continu est borné à 1 h).
pub const MAX_CONN_LIFETIME: Duration = Duration::from_secs(2 * 3600);
pub const DEFAULT_PORT: u16 = 8137;

/// Démarre l'interface web. `open` : double-clic (ports de repli + navigateur).
pub fn serve(port: u16, lan: bool, open: bool) -> Result<(), String> {
    let auth = Auth::from_env();
    if lan && !auth.enabled() {
        return Err("--lan exige un jeton d'accès : définir ASK_TOKEN (ou la clé « token » du fichier de configuration). \
                    Sans --lan, ASK n'écoute que sur 127.0.0.1."
            .into());
    }
    let ip = if lan { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST };
    // Relance après une mise à jour : même port que l'ancienne instance, qui le libère à l'instant.
    let handover = crate::upgrade::take_handover();
    let (port, open) = match &handover {
        Some(h) => (h.port, false),
        None => (port, open),
    };
    let listener = if handover.is_some() {
        bind_retry(ip, port)
    } else if open {
        bind_pref(ip, port)
    } else {
        TcpListener::bind((ip, port))
    }
    .map_err(|e| format!("impossible d'écouter sur {ip}:{port} ({e})"))?;
    crate::upgrade::started(handover.as_ref());
    let actual = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let url = format!("http://127.0.0.1:{actual}/");
    if actual != port {
        println!("Port {port} indisponible — bascule sur {actual}.");
    }
    println!("ASK {} — interface web : {url}", ask_core::VERSION);
    if lan {
        println!("(accessible aussi depuis le réseau : http://<ip-de-cette-machine>:{actual}/ — jeton requis)");
    }
    println!("Ctrl+C pour arrêter.");
    ask_core::scheduler::spawn();
    ask_core::update::spawn_auto();
    if open {
        open_browser(&url);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4)))
        .max_blocking_threads(MAX_JOBS + 8)
        .enable_all()
        .build()
        .map_err(|e| format!("runtime : {e}"))?;
    rt.block_on(run(listener, AppState::new(auth).with_listen(lan, actual), ip, actual))
}

/// Ordres de la mise à jour au serveur (voir `upgrade::handover`).
pub enum Ctrl {
    /// Fermer l'écoute (le port est libéré pour la nouvelle version), puis accuser réception.
    Pause(std::sync::mpsc::Sender<()>),
    /// Rouvrir l'écoute sur le même port (la nouvelle version n'a pas démarré) ; renvoie le résultat.
    Resume(std::sync::mpsc::Sender<Result<(), ask_core::Msg>>),
    /// Nouvelle version en service : fin du processus.
    Exit,
}

static CTRL: std::sync::OnceLock<tokio::sync::mpsc::UnboundedSender<Ctrl>> = std::sync::OnceLock::new();

/// Envoie un ordre au serveur en cours ; `false` si aucun serveur n'écoute dans ce processus.
pub fn control(c: Ctrl) -> bool {
    CTRL.get().is_some_and(|tx| tx.send(c).is_ok())
}

pub(crate) async fn run(listener: TcpListener, st: AppState, ip: Ipv4Addr, port: u16) -> Result<(), String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = CTRL.set(tx);
    let app = crate::routes::router(st);
    let conns = Arc::new(Semaphore::new(MAX_CONNS));
    // Coupure de toutes les connexions ouvertes (garde-connexion, flux) quand l'écoute passe à la nouvelle
    // version : rien ne retient plus le port.
    let (close_tx, close_rx) = tokio::sync::watch::channel(0u64);
    let mut listener = Some(listener);
    loop {
        let l = match listener.take() {
            Some(l) => l,
            None => return Ok(()),
        };
        l.set_nonblocking(true).map_err(|e| e.to_string())?;
        let l = tokio::net::TcpListener::from_std(l).map_err(|e| e.to_string())?;
        match accept_loop(&l, &app, &conns, &mut rx, &close_rx).await {
            Stop::CtrlC => return Ok(()),
            Stop::Pause(ack) => {
                drop(l);
                close_tx.send_modify(|v| *v += 1);
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = ack.send(());
                loop {
                    match rx.recv().await {
                        Some(Ctrl::Resume(ack)) => {
                            let r = tokio::task::block_in_place(|| bind_retry(ip, port)).map_err(|e| format!("{ip}:{port} : {e}"));
                            let ok = r.as_ref().map(|_| ()).map_err(|e| e.as_str().into());
                            let _ = ack.send(ok);
                            match r {
                                Ok(nl) => {
                                    listener = Some(nl);
                                    break;
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        Some(Ctrl::Pause(ack)) => {
                            let _ = ack.send(());
                        }
                        Some(Ctrl::Exit) | None => std::process::exit(0),
                    }
                }
            }
        }
    }
}

enum Stop {
    CtrlC,
    Pause(std::sync::mpsc::Sender<()>),
}

async fn accept_loop(listener: &tokio::net::TcpListener, app: &axum::Router, conns: &Arc<Semaphore>, rx: &mut tokio::sync::mpsc::UnboundedReceiver<Ctrl>, close: &tokio::sync::watch::Receiver<u64>) -> Stop {
    loop {
        let (mut stream, _peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = tokio::signal::ctrl_c() => return Stop::CtrlC,
            c = rx.recv() => match c {
                Some(Ctrl::Pause(ack)) => return Stop::Pause(ack),
                Some(Ctrl::Resume(ack)) => {
                    let _ = ack.send(Ok(()));
                    continue;
                }
                Some(Ctrl::Exit) => std::process::exit(0),
                None => continue,
            },
        };
        let Ok(permit) = conns.clone().try_acquire_owned() else {
            // Plafond atteint : refus immédiat, sans créer de tâche.
            tokio::spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nRetry-After: 2\r\nConnection: close\r\n\r\n"),
                )
                .await;
            });
            continue;
        };
        let _ = stream.set_nodelay(true);
        let svc = TowerToHyperService::new(app.clone());
        let mut close = close.clone();
        close.mark_unchanged();
        tokio::spawn(async move {
            let _permit = permit;
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(64 * 1024)
                .serve_connection(TokioIo::new(stream), svc);
            tokio::select! {
                _ = tokio::time::timeout(MAX_CONN_LIFETIME, conn) => {}
                _ = close.changed() => {}
            }
        });
    }
}

/// Même port, plusieurs essais (le port vient d'être libéré par l'autre instance) : 15 s au plus.
fn bind_retry(ip: Ipv4Addr, port: u16) -> std::io::Result<TcpListener> {
    let mut last = None;
    for _ in 0..75 {
        match TcpListener::bind((ip, port)) {
            Ok(l) => return Ok(l),
            Err(e) => last = Some(e),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("bind")))
}

/// Port demandé, puis ports de repli courants, puis port éphémère : évite
/// l'échec silencieux du double-clic quand Windows réserve une plage.
fn bind_pref(ip: Ipv4Addr, port: u16) -> std::io::Result<TcpListener> {
    let mut last = None;
    let mut tried = Vec::new();
    for p in [port, 8137, 8080, 8200, 8888, 8090, 9137] {
        if tried.contains(&p) {
            continue;
        }
        tried.push(p);
        match TcpListener::bind((ip, p)) {
            Ok(l) => return Ok(l),
            Err(e) => last = Some(e),
        }
    }
    TcpListener::bind((ip, 0)).map_err(|e| last.unwrap_or(e))
}

fn open_browser(url: &str) {
    // Programme + argument séparés, aucun interpréteur de commandes.
    #[cfg(windows)]
    let r = std::process::Command::new("explorer.exe").arg(url).spawn();
    #[cfg(not(windows))]
    let r = std::process::Command::new("xdg-open").arg(url).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
    if r.is_err() {
        println!("(ouvrir {url} manuellement)");
    }
}

/// Garde la console ouverte au double-clic pour que l'erreur reste lisible.
pub fn pause_console() {
    #[cfg(windows)]
    {
        eprintln!("\nAppuyer sur Entrée pour fermer cette fenêtre…");
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
    }
}
