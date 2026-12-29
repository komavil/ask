// SPDX-License-Identifier: AGPL-3.0-or-later
//! ASK — Admin Survival Kit : boîte à outils réseau & Active Directory
//! (Windows + Linux). Un seul exécutable : on le copie, on le lance.

mod api;
mod assets;
mod auth;
mod cli;
mod routes;
mod server;
mod sse;
mod upgrade;

use cli::{has_flag, opt_val, positional, secs};

const USAGE: &str = "\
ASK — Admin Survival Kit. Boîte à outils réseau & AD (Windows + Linux). IPv4.

  ask                                     ouvre l'interface web (double-clic)
  ask serve [-p PORT] [--lan]             interface web (--lan : écoute réseau, ASK_TOKEN obligatoire)
  ask install-service [-p PORT] [--lan] [--account DOMAINE\\compte] [--password-stdin]
                                          installe le service Windows (démarrage auto)
  ask uninstall-service                   supprime le service Windows
  ask ping  <hôte> [-c N | -t] [-w SEC] [-i SEC]
  ask port  <hôte> <port> [-w SEC]
  ask trace <hôte> [-m MAX] [-q N] [-w SEC] [-n]
  ask --version

  -c N   nombre de pings (défaut 4)      -t   ping continu
  -m MAX sauts max (défaut 30)           -q N sondes/saut (défaut 3)
  -w SEC délai par sonde                 -i SEC intervalle entre pings
  -n     pas de résolution DNS inverse   -p   port web (défaut 8137)

Environnement : ASK_TOKEN (jeton d'accès), ASK_ALLOWED_HOSTS (noms DNS acceptés),
ASK_ALLOWED_NETS (réseaux CIDR autorisés comme cibles), ASK_CONFIG, ASK_DATA,
ASK_DEPLOY_DIR, ASK_SERVICE_PASSWORD.";

fn port_arg(rest: &[String]) -> Result<u16, String> {
    match opt_val(rest, &["-p"]) {
        None => Ok(server::DEFAULT_PORT),
        Some(s) => s.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| format!("port invalide « {s} » (1-65535)")),
    }
}

fn serve_service(port: u16, lan: bool) {
    if let Err(e) = server::serve(port, lan, false) {
        eprintln!("ask : {e}");
    }
}

fn run(args: &[String]) -> i32 {
    let Some(cmd) = args.first() else {
        // Double-clic : ouvrir l'interface.
        return match server::serve(server::DEFAULT_PORT, false, true) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("Impossible de démarrer l'interface web : {e}");
                server::pause_console();
                1
            }
        };
    };
    let rest = &args[1..];
    let pos = positional(rest);
    match cmd.as_str() {
        "ping" => {
            let Some(host) = pos.first() else {
                eprintln!("usage : ask ping <hôte> [-c N | -t] [-w SEC] [-i SEC]");
                return 2;
            };
            let count = if has_flag(rest, &["-t"]) {
                None
            } else {
                match opt_val(rest, &["-c"]).map(|s| s.parse::<u32>()) {
                    None => Some(4),
                    Some(Ok(n)) if n >= 1 => Some(n),
                    Some(_) => {
                        eprintln!("ping : -c attend un nombre ≥ 1");
                        return 2;
                    }
                }
            };
            cli::cmd_ping(host, count, secs(opt_val(rest, &["-w"]), 2.0, 0.1, 60.0), secs(opt_val(rest, &["-i"]), 1.0, 0.2, 3600.0))
        }
        "port" => {
            if pos.len() < 2 {
                eprintln!("usage : ask port <hôte> <port> [-w SEC]");
                return 2;
            }
            match pos[1].parse::<u16>() {
                Ok(p) if p != 0 => cli::cmd_port(&pos[0], p, secs(opt_val(rest, &["-w"]), 3.0, 0.1, 60.0)),
                _ => {
                    eprintln!("port : numéro invalide « {} » (1-65535)", pos[1]);
                    2
                }
            }
        }
        "trace" | "traceroute" => {
            let Some(host) = pos.first() else {
                eprintln!("usage : ask trace <hôte> [-m MAX] [-q N] [-w SEC] [-n]");
                return 2;
            };
            let max = opt_val(rest, &["-m"]).and_then(|s| s.parse::<u8>().ok()).unwrap_or(30).clamp(1, 64);
            let q = opt_val(rest, &["-q"]).and_then(|s| s.parse::<u8>().ok()).unwrap_or(3).clamp(1, 10);
            cli::cmd_trace(host, max, q, secs(opt_val(rest, &["-w"]), 2.0, 0.1, 30.0), has_flag(rest, &["-n"]))
        }
        "serve" | "web" => match port_arg(rest).and_then(|p| server::serve(p, has_flag(rest, &["--lan"]), false)) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("serve : {e}");
                1
            }
        },
        // Point d'entrée appelé par le gestionnaire de services Windows.
        "service" => {
            upgrade::set_service();
            ask_core::service::dispatch(port_arg(rest).unwrap_or(server::DEFAULT_PORT), has_flag(rest, &["--lan"]), serve_service);
            0
        }
        "install-service" => {
            let port = match port_arg(rest) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("install-service : {e}");
                    return 2;
                }
            };
            let lan = has_flag(rest, &["--lan"]);
            let account = opt_val(rest, &["--account", "-u"]).unwrap_or_default();
            // Mot de passe : stdin ou variable d'environnement (jamais visible dans
            // la liste des processus) ; `--password` gardé pour compatibilité v1.
            let password = if has_flag(rest, &["--password-stdin"]) {
                let mut s = String::new();
                let _ = std::io::stdin().read_line(&mut s);
                s.trim_end_matches(['\r', '\n']).to_string()
            } else if let Some(p) = opt_val(rest, &["--password", "--pass"]) {
                eprintln!("avertissement : --password expose le mot de passe dans la liste des processus ; préférer --password-stdin ou ASK_SERVICE_PASSWORD");
                p
            } else {
                std::env::var("ASK_SERVICE_PASSWORD").unwrap_or_default()
            };
            match ask_core::service::install(port, lan, &account, &password) {
                Ok(m) => {
                    println!("{m}");
                    println!("Interface : http://127.0.0.1:{port}/");
                    println!("Désinstaller : ask uninstall-service");
                    0
                }
                Err(e) => {
                    eprintln!("install-service : {e}");
                    1
                }
            }
        }
        "uninstall-service" => match ask_core::service::uninstall() {
            Ok(m) => {
                println!("{m}");
                0
            }
            Err(e) => {
                eprintln!("uninstall-service : {e}");
                1
            }
        },
        // Lancé par la mise à jour du service Windows (nouvelle version, détachée) : voir upgrade.rs.
        "update-service" => upgrade::service_helper(port_arg(rest).unwrap_or(server::DEFAULT_PORT), &opt_val(rest, &["--from"]).unwrap_or_default()),
        "-V" | "--version" | "version" => {
            println!("ask {} ({} {}) — AGPL-3.0-or-later", ask_core::VERSION, std::env::consts::OS, std::env::consts::ARCH);
            0
        }
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            0
        }
        other => {
            eprintln!("commande inconnue « {other} »\n\n{USAGE}");
            2
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args));
}
