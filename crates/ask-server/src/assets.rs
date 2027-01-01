// SPDX-License-Identifier: AGPL-3.0-or-later
//! Interface web embarquée (dossier `ui/` du dépôt, inclus à la compilation)
//! et pages de secours : liste des routes quand l'interface est absente,
//! formulaire de connexion (sans JavaScript : compatible CSP stricte).

use ask_core::{msg, Lang, Msg};
use crate::routes::{RouteDoc, ROUTES};

include!(concat!(env!("OUT_DIR"), "/ui_assets.rs"));

pub fn get(path: &str) -> Option<&'static [u8]> {
    FILES.iter().find(|(p, _)| *p == path).map(|(_, b)| *b)
}

pub fn has_ui() -> bool {
    get("index.html").is_some()
}

pub fn mime(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "txt" => "text/plain; charset=utf-8",
        "webmanifest" => "application/manifest+json",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

fn esc(s: &str) -> String {
    ask_core::report::esc(s)
}

const STYLE: &str = "body{font-family:system-ui,Segoe UI,sans-serif;background:#0f141b;color:#dde3ea;margin:0;padding:2rem}\
a{color:#7cb7ff}h1{font-size:1.3rem;margin:0 0 .3rem}p{color:#9aa7b6}\
table{border-collapse:collapse;width:100%;font-size:.9rem}td,th{border-bottom:1px solid #253041;padding:.35rem .5rem;text-align:left}\
th{color:#9aa7b6;font-weight:600}code{color:#e6edf3}.k{display:inline-block;min-width:3.2rem;font-weight:600}\
.card{max-width:22rem;margin:12vh auto;background:#161d27;border:1px solid #253041;border-radius:8px;padding:1.6rem}\
input{width:100%;box-sizing:border-box;padding:.6rem;border-radius:6px;border:1px solid #2b3442;background:#111620;color:#dde3ea}\
button{width:100%;margin-top:.8rem;padding:.6rem;border:0;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}\
.err{color:#f87171;font-size:.85rem;margin-top:.7rem}";

/// Page de secours : l'interface n'est pas encore embarquée.
pub fn route_list_page() -> String {
    let rows: String = ROUTES
        .iter()
        .map(|RouteDoc { method, path, kind, summary }| {
            format!("<tr><td><span class='k'>{method}</span></td><td><code>{}</code></td><td>{kind}</td><td>{}</td></tr>", esc(path), esc(summary))
        })
        .collect();
    format!(
        "<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
         <title>ASK {v}</title><style>{STYLE}</style></head><body>\
         <h1>ASK — Admin Survival Kit {v}</h1>\
         <p>Interface web non embarquée dans cette version : API JSON disponible ci-dessous (voir docs/api.md). \
         Flux en direct = Server-Sent Events (<code>text/event-stream</code>).</p>\
         <table><tr><th>Méthode</th><th>Route</th><th>Type</th><th>Rôle</th></tr>{rows}</table></body></html>",
        v = ask_core::VERSION
    )
}

/// Formulaire de connexion (POST classique, aucun script), dans la langue du navigateur.
pub fn login_page(failed: bool, l: Lang) -> String {
    let t = |m: Msg| esc(&m.text(l));
    format!(
        "<!DOCTYPE html><html lang='{lang}'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
         <title>ASK — {title}</title><style>{STYLE}</style></head><body><form class='card' method='post' action='/api/login'>\
         <h1>ASK — Admin Survival Kit</h1><p>{intro}</p>\
         <input name='token' type='password' autocomplete='current-password' placeholder='{token}' autofocus required>\
         <button type='submit'>{go}</button>{err}</form></body></html>",
        lang = if l == Lang::En { "en" } else { "fr" },
        title = t(msg!("login.title")),
        intro = t(msg!("login.intro")),
        token = t(msg!("login.token")),
        go = t(msg!("login.go")),
        err = if failed { format!("<div class='err'>{}</div>", t(msg!("login.bad"))) } else { String::new() }
    )
}
