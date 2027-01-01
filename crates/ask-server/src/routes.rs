// SPDX-License-Identifier: AGPL-3.0-or-later
//! Routeur typé : une route = un gestionnaire, paramètres désérialisés dans
//! des structures, validation par `ask_core::validate`, réponses JSON
//! sérialisées par serde. Les traitements longs passent par `api::job`
//! (JSON) ou `sse::spawn` (flux en direct).

use ask_core::msg;
use crate::api::{exclusive, job, ApiError, ApiJson, ApiQuery, ApiResult, AppState, Json};
use crate::{assets, auth, sse, upgrade};
use ask_core::{ad, config, deploy, dhcp, discover, geoip, journal, loopcheck, netdiag, netmap, oui, ping, portcheck, privilege, revert, scheduler, service, share, snmpscan, trace, update, validate, Error};
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;

/// Documentation des routes (servie par `/api/routes` et la page de secours ;
/// un test vérifie que chacune existe dans le routeur).
pub struct RouteDoc {
    pub method: &'static str,
    pub path: &'static str,
    /// `json` | `sse` | `html` | `text`
    pub kind: &'static str,
    pub summary: &'static str,
}

macro_rules! r {
    ($m:literal, $p:literal, $k:literal, $s:literal) => {
        RouteDoc { method: $m, path: $p, kind: $k, summary: $s }
    };
}

pub const ROUTES: &[RouteDoc] = &[
    r!("GET", "/healthz", "text", "Sonde de vivacité (sans authentification)"),
    r!("GET", "/api/session", "json", "État de l'authentification (sans authentification)"),
    r!("POST", "/api/login", "json", "Connexion : jeton → cookie de session (formulaire ou JSON)"),
    r!("POST", "/api/logout", "json", "Déconnexion (révoque la session)"),
    r!("GET", "/api/version", "json", "Version, licence, système"),
    r!("GET", "/api/routes", "json", "Cette liste"),
    r!("GET", "/api/netinfo", "json", "IP locale, nom de la machine, droits administrateur"),
    r!("GET", "/api/access", "json", "Exposition, jeton, session, périmètre des sondes, dossiers (lecture seule)"),
    r!("GET", "/api/dns", "json", "Résolution DNS A/AAAA/PTR avec cohérence aller-retour ?q="),
    r!("GET", "/api/journal", "json", "Journal des exécutions (500 dernières, sans la sortie)"),
    r!("GET", "/api/journal/entry", "json", "Entrée du journal avec sa sortie ?id="),
    r!("POST", "/api/journal", "json", "Ajoute une entrée {tool, target, duration_ms, result, summary, output}"),
    r!("POST", "/api/journal/clear", "json", "Vide le journal"),
    r!("GET", "/api/update", "json", "État de la mise à jour (version installée, dernière vue, étape, consentement ; aucune requête réseau)"),
    r!("POST", "/api/update/check", "json", "Recherche maintenant la dernière release GitHub"),
    r!("POST", "/api/update/consent", "json", "Recherche automatique au démarrage puis toutes les 24 h {auto}"),
    r!("POST", "/api/update/install", "json", "Télécharge, vérifie (SHA256SUMS) et installe la nouvelle version"),
    r!("POST", "/api/update/pkexec", "json", "Linux : installe le paquet .deb téléchargé par pkexec"),
    r!("GET", "/api/scheduler/status", "json", "État du planificateur (sections, synthèse, alerte)"),
    r!("GET", "/api/ping", "sse", "Ping ICMP ?host=&count=|mode=t"),
    r!("GET", "/api/traceroute", "sse", "Traceroute ?host=&max_hops=&queries=&rdns="),
    r!("GET", "/api/trace", "sse", "Alias de /api/traceroute"),
    r!("GET", "/api/port", "json", "Test de port TCP ?host=&port=&timeout="),
    r!("GET", "/api/resolve", "json", "Résolution DNS ?host="),
    r!("GET", "/api/rdns", "json", "DNS inverse ?ip="),
    r!("GET", "/api/blockcheck", "sse", "Où ça bloque ? ?host=&port="),
    r!("GET", "/api/geoip/status", "json", "Base GeoIP/ASN hors ligne"),
    r!("POST", "/api/geoip/update", "json", "Télécharge la base DB-IP Lite"),
    r!("GET", "/api/oui/status", "json", "Base constructeurs MAC"),
    r!("POST", "/api/oui/update", "json", "Télécharge la base OUI (Wireshark manuf)"),
    r!("GET", "/api/oui/lookup", "json", "Constructeur d'une MAC ?mac="),
    r!("GET", "/api/loopcheck", "json", "Sonde de boucle broadcast ?seconds=&port="),
    r!("GET", "/api/loop/dupping", "json", "Ping en doublons ?host=&count="),
    r!("POST", "/api/loop/snmp", "json", "Localisation de boucle par SNMP {ips, community}"),
    r!("GET", "/api/dhcp/scan", "json", "Détection de serveurs DHCP ?seconds="),
    r!("POST", "/api/switch/findport", "json", "Port d'une MAC {mac, ips, community}"),
    r!("POST", "/api/switch/health", "json", "Santé des ports {ips, community}"),
    r!("POST", "/api/switch/stp", "json", "Spanning-tree {ips, community}"),
    r!("POST", "/api/snmpscan", "json", "Scan SNMP d'une plage {range, community}"),
    r!("POST", "/api/snmpscan/stream", "sse", "Scan SNMP en direct (progression, hôtes) {range, community}"),
    r!("GET", "/api/share/adapters", "json", "Cartes réseau (Windows)"),
    r!("GET", "/api/share/status", "json", "État du partage de connexion (Windows)"),
    r!("GET", "/api/share/state", "json", "État des cartes WAN/LAN ?wan=&lan= (Windows)"),
    r!("POST", "/api/share/ics_on", "json", "Active l'ICS {pub, priv, scope, prefix} (Windows)"),
    r!("POST", "/api/share/ics_off", "json", "Désactive l'ICS (Windows)"),
    r!("POST", "/api/share/manual", "json", "Partage manuel IP/MTU/VLAN + NAT {ad, ip, prefix, mtu, vlan, wan} (Windows)"),
    r!("POST", "/api/share/clear", "json", "Arrête le partage {ad, wan} (Windows)"),
    r!("GET", "/api/discover/ifaces", "json", "Interfaces locales"),
    r!("GET", "/api/discover/scan", "json", "LLDP/CDP, passerelle, voisins ?iface=&secs=&demo=1"),
    r!("POST", "/api/discover/apply", "json", "Configure l'interface {iface, mode, ip, mask, gw, mtu, vlan, revert_secs}"),
    r!("POST", "/api/discover/confirm", "json", "Confirme la configuration (annule le retour automatique)"),
    r!("GET", "/api/discover/profiles", "json", "Profils réseau enregistrés"),
    r!("POST", "/api/discover/profile/save", "json", "Enregistre un profil"),
    r!("POST", "/api/discover/profile/delete", "json", "Supprime un profil {name}"),
    r!("GET", "/api/adrepl", "json", "Réplication AD ?demo=1"),
    r!("GET", "/api/addiag", "json", "Diagnostic de réplication AD ?demo=1"),
    r!("GET", "/api/addiag/stream", "sse", "Diagnostic AD en direct (un événement par contrôle) ?demo=1"),
    r!("GET", "/api/addiff", "json", "Objets/DNS/DHCP non synchronisés ?type=&demo=1"),
    r!("GET", "/api/adfix/actions", "json", "Actions de réparation disponibles"),
    r!("POST", "/api/adfix", "sse", "Réparation de réplication {action, dc}"),
    r!("GET", "/api/service/status", "json", "Service Windows ASK"),
    r!("POST", "/api/service/install", "json", "Installe le service {port, lan, account, password}"),
    r!("POST", "/api/service/uninstall", "json", "Supprime le service"),
    r!("GET", "/api/config", "json", "Configuration (secrets masqués)"),
    r!("POST", "/api/config", "json", "Enregistre la configuration (clés autorisées)"),
    r!("POST", "/api/config/test", "json", "Envoie l'email de test"),
    r!("POST", "/api/netmap", "json", "Cartographie LLDP/CDP {devices:[{method, ip, user, pass}]}"),
    r!("GET", "/api/netmap/demo", "json", "Cartographie de démonstration"),
    r!("GET", "/api/netmap", "json", "Compatibilité v1 : démo si ?demo=1"),
    r!("GET", "/api/deploy/list", "json", "Hyperviseurs et OS déployables"),
    r!("POST", "/api/deploy", "sse", "Lance un déploiement Ansible"),
];

pub fn router(st: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/session", get(session))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/version", get(version))
        .route("/api/routes", get(routes_json))
        .route("/api/netinfo", get(netinfo))
        .route("/api/access", get(access))
        .route("/api/dns", get(dns))
        .route("/api/journal", get(|| async { Json(json!({ "entries": journal::list().into_iter().map(|mut e| { e.output = Default::default(); e }).collect::<Vec<_>>(), "max": journal::MAX_ENTRIES })) }).post(journal_add))
        .route("/api/journal/entry", get(journal_entry))
        .route("/api/journal/clear", post(|| async { journal::clear(); ok(msg!("journal.cleared")) }))
        .route("/api/update", get(update_status))
        .route("/api/update/check", post(update_check))
        .route("/api/update/consent", post(update_consent))
        .route("/api/update/install", post(update_install))
        .route("/api/update/pkexec", post(update_pkexec))
        .route("/api/scheduler/status", get(|| async { Json(scheduler::status()) }))
        .route("/api/ping", get(ping_sse))
        .route("/api/traceroute", get(trace_sse))
        .route("/api/trace", get(trace_sse))
        .route("/api/port", get(port))
        .route("/api/resolve", get(resolve))
        .route("/api/rdns", get(rdns))
        .route("/api/blockcheck", get(blockcheck_sse))
        .route("/api/geoip/status", get(|| async { Json(geoip::status()) }))
        .route("/api/geoip/update", post(geoip_update))
        .route("/api/oui/status", get(|| async { Json(oui::status()) }))
        .route("/api/oui/update", post(oui_update))
        .route("/api/oui/lookup", get(oui_lookup))
        .route("/api/loopcheck", get(loop_check))
        .route("/api/loop/dupping", get(loop_dupping))
        .route("/api/loop/snmp", post(loop_snmp))
        .route("/api/dhcp/scan", get(dhcp_scan))
        .route("/api/switch/findport", post(switch_findport))
        .route("/api/switch/health", post(switch_health))
        .route("/api/switch/stp", post(switch_stp))
        .route("/api/snmpscan", post(snmp_scan))
        .route("/api/snmpscan/stream", post(snmp_scan_sse))
        .route("/api/share/adapters", get(share_adapters))
        .route("/api/share/status", get(share_status))
        .route("/api/share/state", get(share_state))
        .route("/api/share/ics_on", post(share_ics_on))
        .route("/api/share/ics_off", post(share_ics_off))
        .route("/api/share/manual", post(share_manual))
        .route("/api/share/clear", post(share_clear))
        .route("/api/discover/ifaces", get(discover_ifaces))
        .route("/api/discover/scan", get(discover_scan))
        .route("/api/discover/apply", post(discover_apply))
        .route("/api/discover/confirm", post(|| async { Json(json!({ "ok": revert::confirm() })) }))
        .route("/api/discover/profiles", get(|| async { Json(json!({ "profiles": discover::profiles() })) }))
        .route("/api/discover/profile/save", post(profile_save))
        .route("/api/discover/profile/delete", post(profile_delete))
        .route("/api/adrepl", get(adrepl))
        .route("/api/addiag", get(addiag))
        .route("/api/addiag/stream", get(addiag_sse))
        .route("/api/addiff", get(addiff))
        .route("/api/adfix/actions", get(|| async { Json(ad::adfix::ACTIONS.iter().map(|(id, d)| json!({ "id": id, "label": d })).collect::<Vec<_>>()) }))
        .route("/api/adfix", post(adfix_sse))
        .route("/api/service/status", get(|| async { Json(service::status()) }))
        .route("/api/service/install", post(service_install))
        .route("/api/service/uninstall", post(service_uninstall))
        .route("/api/config", get(config_get).post(config_save))
        .route("/api/config/test", post(config_test))
        .route("/api/netmap", post(netmap_run).get(netmap_compat))
        .route("/api/netmap/demo", get(|| async { Json(netmap::demo()) }))
        .route("/api/deploy/list", get(deploy_list))
        .route("/api/deploy", post(deploy_sse))
        .fallback(static_files)
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .layer(middleware::from_fn_with_state(st.clone(), guard))
        .with_state(st)
}

// ───────────────────────────── Sécurité ─────────────────────────────

/// `'wasm-unsafe-eval'` : compilation du module WebAssembly de l'interface
/// (ni `eval` ni script en ligne autorisés).
pub const CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
font-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

fn security_headers(h: &mut HeaderMap) {
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(h, "content-security-policy", CSP);
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(h, "cross-origin-opener-policy", "same-origin");
    set(h, "cross-origin-resource-policy", "same-origin");
    set(h, "permissions-policy", "camera=(), microphone=(), geolocation=(), usb=(), serial=(), bluetooth=()");
    if !h.contains_key(header::CACHE_CONTROL) {
        set(h, "cache-control", "no-store");
    }
}

fn hdr(req: &Request, name: header::HeaderName) -> &str {
    req.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

/// Garde unique : Host attendu → authentification → origine des POST →
/// en-têtes de sécurité sur TOUTES les réponses.
async fn guard(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let host = hdr(&req, header::HOST).to_string();
    let mut resp = if !st.auth.host_allowed(&host) {
        (StatusCode::MISDIRECTED_REQUEST, msg!("srv.host").text(page_lang(req.headers()))).into_response()
    } else if path == "/healthz" {
        next.run(req).await
    } else {
        let public = matches!(path.as_str(), "/api/login" | "/api/session");
        let authed = st.auth.check(hdr(&req, header::AUTHORIZATION), hdr(&req, header::COOKIE));
        let origin = hdr(&req, header::ORIGIN).to_string();
        if req.method() == Method::POST && !origin.is_empty() && !auth::origin_matches(&origin, &host) {
            ApiError { status: StatusCode::FORBIDDEN, code: "forbidden_origin", message: msg!("srv.origin") }.into_response()
        } else if !authed && !public {
            if req.method() == Method::GET && !path.starts_with("/api/") && assets::has_ui() {
                // Interface embarquée : ses fichiers (sans secret) sont servis sans session ; elle affiche
                // son propre écran de connexion (POST /api/login en JSON).
                next.run(req).await
            } else if req.method() == Method::GET && !path.starts_with("/api/") {
                let failed = req.uri().query().is_some_and(|q| q.split('&').any(|p| p == "e=1"));
                html(StatusCode::OK, assets::login_page(failed, page_lang(req.headers())))
            } else {
                ApiError::unauthorized().into_response()
            }
        } else {
            next.run(req).await
        }
    };
    security_headers(resp.headers_mut());
    resp
}

/// Langue des pages sans JavaScript : première langue demandée par le navigateur.
fn page_lang(h: &HeaderMap) -> ask_core::Lang {
    let l = h.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_ascii_lowercase();
    if l.is_empty() || l.starts_with("fr") {
        ask_core::Lang::Fr
    } else {
        ask_core::Lang::En
    }
}

fn html(status: StatusCode, body: String) -> Response {
    (status, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response()
}

async fn static_files(req: Request) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return ApiError { status: StatusCode::METHOD_NOT_ALLOWED, code: "method_not_allowed", message: msg!("srv.method") }.into_response();
    }
    let path = req.uri().path();
    if path.starts_with("/api/") {
        return ApiError { status: StatusCode::NOT_FOUND, code: "not_found", message: msg!("srv.not_found") }.into_response();
    }
    let rel = path.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    if rel.split('/').any(|s| s == ".." || s.starts_with('.')) {
        return (StatusCode::NOT_FOUND, msg!("srv.not_found").text(ask_core::Lang::En)).into_response();
    }
    if let Some(bytes) = assets::get(rel) {
        // Fichiers à nom haché (assets/) : immuables ; le reste (index.html…) n'est pas mis en cache.
        let cache = if rel.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-store" };
        return ([(header::CONTENT_TYPE, assets::mime(rel)), (header::CACHE_CONTROL, cache)], Body::from(bytes)).into_response();
    }
    let last = rel.rsplit('/').next().unwrap_or("");
    if assets::has_ui() && !last.contains('.') {
        // Application monopage : routes côté client → index.html.
        if let Some(b) = assets::get("index.html") {
            return ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], Body::from(b)).into_response();
        }
    }
    if rel == "index.html" {
        return html(StatusCode::OK, assets::route_list_page());
    }
    (StatusCode::NOT_FOUND, msg!("srv.not_found").text(ask_core::Lang::En)).into_response()
}

// ───────────────────────────── Session ─────────────────────────────

async fn session(State(st): State<AppState>, headers: HeaderMap) -> Json<Value> {
    let g = |n: header::HeaderName| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    Json(json!({
        "auth_required": st.auth.enabled(),
        "authenticated": st.auth.check(&g(header::AUTHORIZATION), &g(header::COOKIE)),
        "version": ask_core::VERSION,
    }))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LoginBody {
    token: String,
}

async fn login(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let is_json = ct.starts_with("application/json");
    let parsed: Option<LoginBody> = if is_json { serde_json::from_slice(&body).ok() } else { serde_urlencoded::from_bytes(&body).ok() };
    let token = parsed.map(|b| b.token).unwrap_or_default();
    if !st.auth.enabled() {
        return if is_json { Json(json!({ "ok": true, "auth_required": false })).into_response() } else { Redirect::to("/").into_response() };
    }
    if !st.auth.check_token(token.trim()) {
        // Ralentit l'essai de jetons.
        tokio::time::sleep(Duration::from_millis(600)).await;
        return if is_json { ApiError { status: StatusCode::UNAUTHORIZED, code: "unauthorized", message: msg!("srv.token") }.into_response() } else { Redirect::to("/?e=1").into_response() };
    }
    let secure = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).is_some_and(|p| p.eq_ignore_ascii_case("https"));
    let cookie = format!(
        "{}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
        auth::COOKIE,
        st.auth.new_session(),
        auth::SESSION_TTL.as_secs(),
        if secure { "; Secure" } else { "" }
    );
    let mut resp = if is_json { Json(json!({ "ok": true })).into_response() } else { Redirect::to("/").into_response() };
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

async fn logout(State(st): State<AppState>, headers: HeaderMap) -> Response {
    st.auth.end_session(headers.get(header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or(""));
    let mut resp = Json(json!({ "ok": true })).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_static("ask_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"));
    resp
}

async fn version() -> Json<Value> {
    Json(json!({
        "name": "ASK — Admin Survival Kit",
        "version": ask_core::VERSION,
        "license": "AGPL-3.0-or-later",
        "authors": env!("CARGO_PKG_AUTHORS"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
    }))
}

async fn routes_json() -> Json<Vec<Value>> {
    Json(ROUTES.iter().map(|r| json!({ "method": r.method, "path": r.path, "kind": r.kind, "summary": r.summary })).collect())
}

async fn netinfo() -> Json<Value> {
    Json(json!({
        "ip": ask_core::net::local_ipv4().map(|i| i.to_string()).unwrap_or_default(),
        "hostname": ask_core::net::hostname(),
        "os": std::env::consts::OS,
        "admin": privilege::is_admin(),
        "admin_features": privilege::admin_features(),
    }))
}

async fn access(State(st): State<AppState>, headers: HeaderMap) -> Json<Value> {
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let env_token = std::env::var("ASK_TOKEN").is_ok_and(|t| !t.trim().is_empty());
    let data = ask_core::download::target_dir();
    let data = data.canonicalize().unwrap_or(data);
    Json(json!({
        "lan": st.listen.lan,
        "listen": format!("{}:{}", if st.listen.lan { "0.0.0.0" } else { "127.0.0.1" }, st.listen.port),
        "port": st.listen.port,
        "token_set": st.auth.enabled(),
        "token_source": if !st.auth.enabled() { "" } else if env_token { "ASK_TOKEN" } else { "config" },
        "session_ttl_s": auth::SESSION_TTL.as_secs(),
        "session_remaining_s": st.auth.session_remaining(cookie),
        "allowed_hosts": st.auth.allowed_hosts(),
        "allowed_nets": ask_core::netpolicy::global().describe(),
        "data_dir": data.display().to_string(),
        "config_path": config::path().display().to_string(),
        "admin": privilege::is_admin(),
    }))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DnsQ {
    q: String,
}

async fn dns(State(st): State<AppState>, ApiQuery(q): ApiQuery<DnsQ>) -> ApiResult<Json<ask_core::net::DnsLookup>> {
    let host = validate::host(&q.q)?;
    job(&st, T_SHORT, move || ask_core::net::lookup(&host)).await
}

async fn journal_add(ApiJson(e): ApiJson<journal::NewEntry>) -> ApiResult<Json<journal::Entry>> {
    Ok(Json(journal::record(&e, "ui")?))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct IdQ {
    id: u64,
}

async fn journal_entry(ApiQuery(q): ApiQuery<IdQ>) -> ApiResult<Json<journal::Entry>> {
    journal::get(q.id).map(Json).ok_or_else(|| Error::not_found(msg!("journal.missing")).into())
}

async fn update_status() -> Json<update::Status> {
    Json(update::status(upgrade::facts()))
}

fn update_busy() -> ApiError {
    ApiError::conflict(msg!("upd.running"))
}

async fn update_check(State(st): State<AppState>, ApiJson(_): ApiJson<Value>) -> ApiResult<Json<update::Status>> {
    if update::busy() {
        return Err(update_busy());
    }
    // l'erreur éventuelle (réseau, release absente) est dans l'état renvoyé, avec son code
    job(&st, Duration::from_secs(60), || {
        let _ = update::check_now();
        Ok(update::status(upgrade::facts()))
    })
    .await
}

#[derive(Deserialize)]
struct ConsentQ {
    auto: bool,
}

async fn update_consent(ApiJson(q): ApiJson<ConsentQ>) -> ApiResult<Json<update::Status>> {
    update::set_consent(q.auto)?;
    Ok(Json(update::status(upgrade::facts())))
}

async fn update_install(State(st): State<AppState>, ApiJson(_): ApiJson<Value>) -> ApiResult<Json<update::Status>> {
    let s = update::status(upgrade::facts());
    if !s.installable {
        return Err(Error::invalid(msg!("upd.nothing")).into());
    }
    upgrade::start_install(st.listen.port).map_err(|_| update_busy())?;
    Ok(Json(update::status(upgrade::facts())))
}

async fn update_pkexec(State(st): State<AppState>, ApiJson(_): ApiJson<Value>) -> ApiResult<Json<update::Status>> {
    if update::busy() {
        return Err(update_busy());
    }
    job(&st, T_LONG, || {
        let _ = update::pkexec_install();
        Ok(update::status(upgrade::facts()))
    })
    .await
}

// ───────────────────────────── Paramètres ─────────────────────────────

#[derive(Deserialize, Default)]
#[serde(default)]
struct HostQ {
    host: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PingQ {
    host: String,
    mode: String,
    count: Option<u32>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TraceQ {
    host: String,
    max_hops: Option<u8>,
    queries: Option<u8>,
    rdns: Option<u8>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PortQ {
    host: String,
    port: Option<u32>,
    timeout: Option<f64>,
}

/// Liste d'adresses : tableau JSON ou chaîne séparée par des virgules (v1).
#[derive(Deserialize)]
#[serde(untagged)]
enum List {
    One(String),
    Many(Vec<String>),
}

impl Default for List {
    fn default() -> Self {
        List::Many(Vec::new())
    }
}

impl List {
    fn items(&self) -> Vec<String> {
        match self {
            List::One(s) => s.split([',', ';', ' ', '\n']).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect(),
            List::Many(v) => v.iter().map(|s| s.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SnmpReq {
    ips: List,
    community: String,
    mac: String,
    range: String,
}

fn snmp_targets(r: &SnmpReq) -> ApiResult<(Vec<std::net::Ipv4Addr>, String)> {
    Ok((validate::targets(&r.ips.items())?, validate::community(&r.community)?))
}

fn is_demo(s: &Option<String>) -> bool {
    matches!(s.as_deref(), Some("1" | "true" | "yes"))
}

fn ok(m: ask_core::Msg) -> Json<Value> {
    Json(json!({ "ok": m }))
}

const T_SHORT: Duration = Duration::from_secs(30);
const T_SNMP: Duration = Duration::from_secs(180);
const T_LONG: Duration = Duration::from_secs(900);

// ───────────────────────────── Réseau ─────────────────────────────

async fn ping_sse(State(st): State<AppState>, ApiQuery(q): ApiQuery<PingQ>) -> ApiResult<sse::SseStream> {
    let ip = ask_core::net::resolve_target(&validate::host(&q.host)?)?;
    let count = if q.mode == "t" { None } else { Some(validate::bounded("count", u64::from(q.count.unwrap_or(4)), 1, 10_000)? as u32) };
    let opts = ping::Options { count, timeout: Duration::from_secs(2), interval: Duration::from_secs(1), max_duration: Duration::from_secs(3600) };
    Ok(sse::spawn(st.permit()?, move |s| ping::run(ip, &opts, s).map(|_| ())))
}

async fn trace_sse(State(st): State<AppState>, ApiQuery(q): ApiQuery<TraceQ>) -> ApiResult<sse::SseStream> {
    let ip = ask_core::net::resolve_target(&validate::host(&q.host)?)?;
    let opts = trace::Options {
        max_hops: validate::bounded("max_hops", u64::from(q.max_hops.unwrap_or(30)), 1, 64)? as u8,
        queries: validate::bounded("queries", u64::from(q.queries.unwrap_or(3)), 1, 10)? as u8,
        timeout: Duration::from_secs(2),
        rdns: q.rdns != Some(0),
    };
    Ok(sse::spawn(st.permit()?, move |s| trace::run(ip, &opts, s).map(|_| ())))
}

async fn blockcheck_sse(State(st): State<AppState>, ApiQuery(q): ApiQuery<PortQ>) -> ApiResult<sse::SseStream> {
    let ip = ask_core::net::resolve_target(&validate::host(&q.host)?)?;
    let port = validate::port(q.port.unwrap_or(135))?;
    Ok(sse::spawn(st.permit()?, move |s| trace::blockcheck(ip, port, s)))
}

async fn port(State(st): State<AppState>, ApiQuery(q): ApiQuery<PortQ>) -> ApiResult<Json<portcheck::PortResult>> {
    let host = validate::host(&q.host)?;
    let port = validate::port(q.port.unwrap_or(0))?;
    let t = q.timeout.unwrap_or(3.0);
    if !(0.1..=30.0).contains(&t) {
        return Err(Error::invalid(msg!("val.timeout")).into());
    }
    job(&st, T_SHORT + Duration::from_secs(10), move || {
        let ip = ask_core::net::resolve_target(&host)?;
        Ok(portcheck::check(ip, port, Duration::from_secs_f64(t)))
    })
    .await
}

async fn resolve(State(st): State<AppState>, ApiQuery(q): ApiQuery<HostQ>) -> ApiResult<Json<Value>> {
    let host = validate::host(&q.host)?;
    job(&st, T_SHORT, move || {
        let ip = ask_core::net::resolve_target(&host)?;
        Ok(json!({ "host": host, "ip": ip.to_string() }))
    })
    .await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct IpQ {
    ip: String,
}

async fn rdns(State(st): State<AppState>, ApiQuery(q): ApiQuery<IpQ>) -> ApiResult<Json<Value>> {
    let ip = validate::ipv4("ip", &q.ip)?;
    job(&st, T_SHORT, move || Ok(json!({ "ip": ip.to_string(), "name": ask_core::net::reverse_dns(ip).unwrap_or_default() }))).await
}

async fn geoip_update(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let g = exclusive(&st.locks.dbupdate, msg!("job.db"))?;
    job(&st, T_LONG, move || {
        let _g = g;
        geoip::update().map(|m| json!({ "ok": m }))
    })
    .await
}

async fn oui_update(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let g = exclusive(&st.locks.dbupdate, msg!("job.db"))?;
    job(&st, T_LONG, move || {
        let _g = g;
        oui::update().map(|m| json!({ "ok": m }))
    })
    .await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct MacQ {
    mac: String,
}

async fn oui_lookup(ApiQuery(q): ApiQuery<MacQ>) -> ApiResult<Json<Value>> {
    let mac = validate::mac(&q.mac)?;
    Ok(Json(json!({ "mac": mac, "vendor": oui::lookup_mac(&mac) })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LoopQ {
    seconds: Option<u64>,
    port: Option<u32>,
}

async fn loop_check(State(st): State<AppState>, ApiQuery(q): ApiQuery<LoopQ>) -> ApiResult<Json<loopcheck::BroadcastResult>> {
    let secs = validate::bounded("seconds", q.seconds.unwrap_or(5), 2, 60)?;
    let port = validate::port(q.port.unwrap_or(50137))?;
    let g = exclusive(&st.locks.loopcheck, msg!("job.loop"))?;
    job(&st, Duration::from_secs(secs + 30), move || {
        let _g = g;
        loopcheck::run(port, secs)
    })
    .await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DupQ {
    host: String,
    count: Option<u16>,
}

async fn loop_dupping(State(st): State<AppState>, ApiQuery(q): ApiQuery<DupQ>) -> ApiResult<Json<loopcheck::DupPing>> {
    let host = validate::host(&q.host)?;
    let count = validate::bounded("count", u64::from(q.count.unwrap_or(10)), 1, 200)? as u16;
    job(&st, Duration::from_secs(u64::from(count) + 30), move || loopcheck::dup_ping(ask_core::net::resolve_target(&host)?, count)).await
}

async fn loop_snmp(State(st): State<AppState>, ApiJson(r): ApiJson<SnmpReq>) -> ApiResult<Json<loopcheck::SnmpLoop>> {
    let (ips, c) = snmp_targets(&r)?;
    job(&st, T_SNMP, move || Ok(loopcheck::snmp_analyze(&ips, &c))).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SecsQ {
    seconds: Option<u64>,
}

async fn dhcp_scan(State(st): State<AppState>, ApiQuery(q): ApiQuery<SecsQ>) -> ApiResult<Json<dhcp::ScanResult>> {
    let secs = validate::bounded("seconds", q.seconds.unwrap_or(5), 2, 30)?;
    let g = exclusive(&st.locks.dhcp, msg!("job.dhcp"))?;
    job(&st, Duration::from_secs(secs + 30), move || {
        let _g = g;
        dhcp::scan(secs)
    })
    .await
}

async fn switch_findport(State(st): State<AppState>, ApiJson(r): ApiJson<SnmpReq>) -> ApiResult<Json<netdiag::FindPort>> {
    let (ips, c) = snmp_targets(&r)?;
    let mac = validate::mac(&r.mac)?;
    job(&st, T_SNMP, move || Ok(netdiag::find_port(&mac, &ips, &c))).await
}

async fn switch_health(State(st): State<AppState>, ApiJson(r): ApiJson<SnmpReq>) -> ApiResult<Json<netdiag::Switches<netdiag::SwitchHealth>>> {
    let (ips, c) = snmp_targets(&r)?;
    job(&st, T_SNMP, move || Ok(netdiag::port_health(&ips, &c))).await
}

async fn switch_stp(State(st): State<AppState>, ApiJson(r): ApiJson<SnmpReq>) -> ApiResult<Json<netdiag::Switches<netdiag::StpInfo>>> {
    let (ips, c) = snmp_targets(&r)?;
    job(&st, T_SNMP, move || Ok(netdiag::stp_info(&ips, &c))).await
}

async fn snmp_scan_sse(State(st): State<AppState>, ApiJson(r): ApiJson<SnmpReq>) -> ApiResult<sse::SseStream> {
    let ips = validate::range(&r.range)?;
    for ip in &ips {
        ask_core::netpolicy::check(*ip)?;
    }
    let community = validate::community(&r.community)?;
    let g = exclusive(&st.locks.snmpscan, msg!("job.snmp"))?;
    Ok(sse::spawn(st.permit()?, move |s| {
        let _g = g;
        snmpscan::scan_stream(&ips, &community, s);
        Ok(())
    }))
}

async fn snmp_scan(State(st): State<AppState>, ApiJson(r): ApiJson<SnmpReq>) -> ApiResult<Json<snmpscan::ScanResult>> {
    let ips = validate::range(&r.range)?;
    let c = validate::community(&r.community)?;
    let g = exclusive(&st.locks.snmpscan, msg!("job.snmp"))?;
    job(&st, T_LONG, move || {
        let _g = g;
        Ok(snmpscan::scan(&ips, &c))
    })
    .await
}

// ───────────────────────────── Partage (Windows) ─────────────────────────────

async fn share_adapters(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    job(&st, T_SNMP, || share::adapters().map(|a| json!({ "adapters": a }))).await
}

async fn share_status(State(st): State<AppState>) -> ApiResult<Json<share::Status>> {
    job(&st, T_SNMP, share::status).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct WanLanQ {
    wan: String,
    lan: String,
}

async fn share_state(State(st): State<AppState>, ApiQuery(q): ApiQuery<WanLanQ>) -> ApiResult<Json<share::State>> {
    job(&st, T_SNMP, move || share::state(&q.wan, &q.lan)).await
}

async fn share_ics_on(State(st): State<AppState>, ApiJson(r): ApiJson<share::IcsOn>) -> ApiResult<Json<share::Done>> {
    let g = exclusive(&st.locks.system, msg!("job.net"))?;
    job(&st, T_SNMP, move || {
        let _g = g;
        share::ics_on(&r)
    })
    .await
}

async fn share_ics_off(State(st): State<AppState>) -> ApiResult<Json<share::Done>> {
    let g = exclusive(&st.locks.system, msg!("job.net"))?;
    job(&st, T_SNMP, move || {
        let _g = g;
        share::ics_off()
    })
    .await
}

async fn share_manual(State(st): State<AppState>, ApiJson(r): ApiJson<share::Manual>) -> ApiResult<Json<share::Done>> {
    let g = exclusive(&st.locks.system, msg!("job.net"))?;
    job(&st, T_SNMP, move || {
        let _g = g;
        share::manual(&r)
    })
    .await
}

async fn share_clear(State(st): State<AppState>, ApiJson(r): ApiJson<share::Clear>) -> ApiResult<Json<share::Done>> {
    let g = exclusive(&st.locks.system, msg!("job.net"))?;
    job(&st, T_SNMP, move || {
        let _g = g;
        share::clear(&r)
    })
    .await
}

// ───────────────────────────── Découverte ─────────────────────────────

async fn discover_ifaces(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    job(&st, T_SHORT * 2, || discover::ifaces().map(|i| json!({ "ifaces": i }))).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ScanQ {
    iface: String,
    secs: Option<u64>,
    demo: Option<String>,
}

async fn discover_scan(State(st): State<AppState>, ApiQuery(q): ApiQuery<ScanQ>) -> ApiResult<Json<discover::ScanResult>> {
    if is_demo(&q.demo) {
        return Ok(Json(discover::demo()));
    }
    let secs = validate::bounded("secs", q.secs.unwrap_or(20), 2, 70)?;
    job(&st, Duration::from_secs(secs + 60), move || discover::scan(&q.iface, secs)).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApplyB {
    #[serde(flatten)]
    p: discover::NetParams,
    /// Retour automatique à l'ancienne configuration sans confirmation (0 = non).
    revert_secs: u64,
}

async fn discover_apply(State(st): State<AppState>, ApiJson(b): ApiJson<ApplyB>) -> ApiResult<Json<Value>> {
    let p = b.p;
    p.check()?;
    let revert_secs = if b.revert_secs == 0 { 0 } else { validate::bounded("revert_secs", b.revert_secs, revert::MIN_SECS, revert::MAX_SECS)? };
    let g = exclusive(&st.locks.system, msg!("job.net"))?;
    job(&st, T_SNMP, move || {
        let _g = g;
        // Photo AVANT modification (interface de base).
        let before = if revert_secs > 0 {
            discover::ifaces()?.into_iter().find(|i| i.name == p.iface.trim()).map(|i| {
                let gw = discover::gateway_of(&i.name);
                revert::snapshot(&i, gw)
            })
        } else {
            None
        };
        let r = discover::apply(&p)?;
        let armed = match before {
            Some(old) if r.ok => {
                revert::arm(revert_secs, move || {
                    let _ = discover::apply(&old);
                });
                true
            }
            _ => false,
        };
        Ok(json!({ "ok": r.ok, "target": r.target, "log": r.log, "revert_pending": armed, "revert_secs": if armed { revert_secs } else { 0 } }))
    })
    .await
}

async fn profile_save(ApiJson(p): ApiJson<discover::Profile>) -> ApiResult<Json<Value>> {
    Ok(ok(discover::profile_save(&p)?))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct NameB {
    name: String,
}

async fn profile_delete(ApiJson(b): ApiJson<NameB>) -> ApiResult<Json<Value>> {
    Ok(ok(discover::profile_delete(&b.name)?))
}

// ───────────────────────────── Active Directory ─────────────────────────────

#[derive(Deserialize, Default)]
#[serde(default)]
struct DemoQ {
    demo: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
}

async fn adrepl(State(st): State<AppState>, ApiQuery(q): ApiQuery<DemoQ>) -> ApiResult<Json<ad::adrepl::Topology>> {
    if is_demo(&q.demo) {
        return Ok(Json(ad::adrepl::demo()));
    }
    job(&st, Duration::from_secs(300), ad::adrepl::collect).await
}

async fn addiag(State(st): State<AppState>, ApiQuery(q): ApiQuery<DemoQ>) -> ApiResult<Json<ad::diag::Report>> {
    if is_demo(&q.demo) {
        return Ok(Json(ad::diag::demo()));
    }
    job(&st, Duration::from_secs(600), ad::diag::run).await
}

async fn addiag_sse(State(st): State<AppState>, ApiQuery(q): ApiQuery<DemoQ>) -> ApiResult<sse::SseStream> {
    let demo = is_demo(&q.demo);
    Ok(sse::spawn(st.permit()?, move |s| ad::diag::stream(demo, s)))
}

async fn addiff(State(st): State<AppState>, ApiQuery(q): ApiQuery<DemoQ>) -> ApiResult<Json<ad::addiff::Report>> {
    let kind = q.kind.clone().filter(|k| !k.is_empty()).unwrap_or_else(|| "all".into());
    if is_demo(&q.demo) {
        return Ok(Json(ad::addiff::demo(&kind)?));
    }
    ad::addiff::ldap_filter(&kind)?;
    job(&st, T_LONG, move || ad::addiff::collect(&kind)).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AdFixB {
    action: String,
    dc: String,
}

async fn adfix_sse(State(st): State<AppState>, ApiJson(b): ApiJson<AdFixB>) -> ApiResult<sse::SseStream> {
    let dc = validate::server_name(&b.dc)?;
    ad::adfix::command(&b.action, &dc)?;
    Ok(sse::spawn(st.permit()?, move |s| ad::adfix::run(&b.action, &dc, s)))
}

// ───────────────────────────── Service / configuration ─────────────────────────────

#[derive(Deserialize, Default)]
#[serde(default)]
struct ServiceB {
    port: Option<u32>,
    lan: bool,
    account: String,
    password: String,
}

async fn service_install(State(st): State<AppState>, ApiJson(b): ApiJson<ServiceB>) -> ApiResult<Json<Value>> {
    let port = validate::port(b.port.unwrap_or(8137))?;
    let g = exclusive(&st.locks.system, msg!("job.service"))?;
    job(&st, Duration::from_secs(120), move || {
        let _g = g;
        service::install(port, b.lan, &b.account, &b.password).map(|m| json!({ "ok": m }))
    })
    .await
}

async fn service_uninstall(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let g = exclusive(&st.locks.system, msg!("job.service"))?;
    job(&st, Duration::from_secs(120), move || {
        let _g = g;
        service::uninstall().map(|m| json!({ "ok": m }))
    })
    .await
}

async fn config_get() -> Json<Value> {
    Json(json!({ "values": config::public_view(&config::load()), "path": config::path().display().to_string() }))
}

/// Corps : objet plat `{clé: valeur}` (ou `{"values": {…}}`) ; valeurs
/// scalaires uniquement, clés en liste blanche (`config::API_KEYS`).
async fn config_save(ApiJson(body): ApiJson<BTreeMap<String, Value>>) -> ApiResult<Json<Value>> {
    let flat = match body.get("values") {
        Some(Value::Object(m)) if body.len() == 1 => m.clone().into_iter().collect::<BTreeMap<_, _>>(),
        _ => body,
    };
    let mut values = BTreeMap::new();
    for (k, v) in flat {
        let s = match v {
            Value::String(s) => s,
            Value::Bool(b) => if b { "1" } else { "0" }.to_string(),
            Value::Number(n) => n.to_string(),
            Value::Null => String::new(),
            _ => return Err(Error::invalid(msg!("config.scalar", k = &k)).into()),
        };
        values.insert(k, s);
    }
    let mut err = None;
    config::update(|m| {
        if let Err(e) = config::apply_api(m, &values) {
            err = Some(e);
        }
    })?;
    if let Some(e) = err {
        return Err(e.into());
    }
    Ok(ok(msg!("config.saved")))
}

async fn config_test(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    job(&st, T_LONG, || ask_core::scheduler::send_test().map(|m| json!({ "ok": m }))).await
}

// ───────────────────────────── Cartographie / déploiement ─────────────────────────────

#[derive(Deserialize, Default)]
#[serde(default)]
struct NetmapB {
    devices: Vec<netmap::Device>,
}

async fn netmap_run(State(st): State<AppState>, ApiJson(b): ApiJson<NetmapB>) -> ApiResult<Json<netmap::Map>> {
    if b.devices.len() > validate::MAX_DEVICES {
        return Err(Error::invalid(msg!("common.too_many", max = validate::MAX_DEVICES)).into());
    }
    job(&st, Duration::from_secs(300), move || netmap::discover(&b.devices)).await
}

async fn netmap_compat(ApiQuery(q): ApiQuery<DemoQ>) -> ApiResult<Json<netmap::Map>> {
    if is_demo(&q.demo) {
        Ok(Json(netmap::demo()))
    } else {
        Err(Error::invalid(msg!("map.use_post")).into())
    }
}

async fn deploy_list(State(st): State<AppState>) -> ApiResult<Json<deploy::List>> {
    job(&st, T_SHORT, || Ok(deploy::list())).await
}

async fn deploy_sse(State(st): State<AppState>, ApiJson(r): ApiJson<deploy::Request>) -> ApiResult<sse::SseStream> {
    // Validation d'abord (400), puis présence du dossier (404), puis verrou.
    let dir = deploy::deploy_dir();
    let known = dir.as_ref().map(|d| deploy::os_list(d)).unwrap_or_else(|| vec![r.os.trim().to_string()]);
    deploy::build_args(&r, &known)?;
    if dir.is_none() {
        return Err(Error::not_found(msg!("deploy.no_dir_hint")).into());
    }
    let g = exclusive(&st.locks.deploy, msg!("job.deploy"))?;
    Ok(sse::spawn(st.permit()?, move |s| {
        let _g = g;
        deploy::run(&r, s)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Auth;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn app(token: &str) -> Router {
        router(AppState::new(Auth::new(token.into(), vec![])))
    }

    async fn call(app: &Router, method: &str, uri: &str, headers: &[(&str, &str)], body: &str) -> (StatusCode, HeaderMap, String) {
        let mut b = axum::http::Request::builder().method(method).uri(uri).header("host", "127.0.0.1:8137");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let resp = app.clone().oneshot(b.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let (parts, body) = resp.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        (parts.status, parts.headers, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn every_documented_route_exists() {
        let a = app("");
        for r in ROUTES {
            // Méthode absente de la route → 405 si la route existe (404 sinon).
            let methods: Vec<&str> = ROUTES.iter().filter(|x| x.path == r.path).map(|x| x.method).collect();
            let wrong = ["DELETE", "GET", "POST"].into_iter().find(|m| !methods.contains(m)).unwrap();
            let (st, _, _) = call(&a, wrong, r.path, &[], "").await;
            assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED, "{} {}", r.method, r.path);
        }
    }

    /// Réponses réelles de chaque route, textes du moteur mis en anglais comme dans l'interface : aucun
    /// français. Routes sans appel : celles qui changeraient la machine, le réseau ou des fichiers, ou qui
    /// demandent Internet, et le journal (chaque entrée garde la langue de son lancement) ; leurs textes sont contrôlés dans `ask-msg` (catalogue et code source).
    #[tokio::test(flavor = "multi_thread")]
    async fn reponses_en_anglais() {
        const SKIP: &[&str] = &[
            "/api/journal", "/api/routes", "/api/login", "/api/logout", "/api/journal/clear", "/api/update/check", "/api/update/consent", "/api/update/install", "/api/update/pkexec",
            "/api/geoip/update", "/api/oui/update", "/api/discover/confirm", "/api/config/test", "/api/service/uninstall", "/api/share/ics_off",
        ];
        // (méthode, adresse, corps) : au moins un appel par route, réussi ou refusé.
        let snmp = r#"{"ips":"127.0.0.1","community":"public","mac":"00:11:22:33:44:55"}"#;
        let bad = r#"{"ips":"x","community":"","mac":"zz","range":"x"}"#;
        let mut calls: Vec<(&str, &str, &str)> = vec![
            ("GET", "/api/session", ""), ("GET", "/api/version", ""), ("GET", "/api/netinfo", ""), ("GET", "/api/access", ""), ("GET", "/api/nope", ""),
            ("GET", "/api/dns?q=127.0.0.1", ""), ("GET", "/api/dns?q=a_b!", ""), ("GET", "/api/dns?q=ask.invalid", ""),
            ("GET", "/api/journal/entry?id=0", ""), ("POST", "/api/journal", "{\"tool\":\"\"}"), ("GET", "/api/update", ""), ("GET", "/api/scheduler/status", ""),
            ("GET", "/api/ping?host=127.0.0.1&count=1", ""), ("GET", "/api/ping?host=a_b!", ""), ("GET", "/api/ping?host=ask.invalid&count=1", ""),
            ("GET", "/api/traceroute?host=127.0.0.1&max_hops=2&queries=1", ""), ("GET", "/api/trace?host=a_b!", ""),
            ("GET", "/api/port?host=127.0.0.1&port=1&timeout=1", ""), ("GET", "/api/port?host=127.0.0.1&port=99999", ""),
            ("GET", "/api/resolve?host=ask.invalid", ""), ("GET", "/api/rdns?ip=x", ""), ("GET", "/api/blockcheck?host=127.0.0.1&port=1", ""), ("GET", "/api/blockcheck?host=127.0.0.1&port=0", ""),
            ("GET", "/api/geoip/status", ""), ("GET", "/api/oui/status", ""), ("GET", "/api/oui/lookup?mac=zz", ""),
            ("GET", "/api/loopcheck?seconds=x", ""), ("GET", "/api/loopcheck?seconds=1&port=99999", ""), ("GET", "/api/loop/dupping?host=127.0.0.1&count=2", ""), ("GET", "/api/loop/dupping?host=a_b!", ""), ("GET", "/api/dhcp/scan?seconds=x", ""),
            ("GET", "/api/share/adapters", ""), ("GET", "/api/share/status", ""), ("GET", "/api/share/state?wan=a&lan=b", ""),
            ("POST", "/api/share/ics_on", r#"{"pub":"","priv":"","scope":"x","prefix":"99"}"#), ("POST", "/api/share/manual", r#"{"ad":"","ip":"x","prefix":"99","mtu":"1","vlan":"9999","wan":""}"#), ("POST", "/api/share/clear", r#"{"ad":"","wan":""}"#),
            ("GET", "/api/discover/ifaces", ""), ("GET", "/api/discover/scan?demo=1", ""), ("GET", "/api/discover/scan?iface=;x&secs=1", ""), ("GET", "/api/discover/profiles", ""),
            ("POST", "/api/discover/apply", r#"{"iface":"lo","mode":"static","ip":"x","mask":"y","gw":"","mtu":"1","vlan":"9999","revert_secs":60}"#), ("POST", "/api/discover/profile/save", r#"{"name":""}"#), ("POST", "/api/discover/profile/delete", r#"{"name":""}"#),
            ("GET", "/api/adrepl?demo=1", ""), ("GET", "/api/adrepl", ""), ("GET", "/api/addiag?demo=1", ""), ("GET", "/api/addiag", ""), ("GET", "/api/addiag/stream?demo=1", ""), ("GET", "/api/addiag/stream", ""),
            ("GET", "/api/addiff?type=all&demo=1", ""), ("GET", "/api/addiff?type=all", ""), ("GET", "/api/addiff?type=zz&demo=1", ""), ("GET", "/api/adfix/actions", ""),
            ("POST", "/api/adfix", r#"{"action":"zz","dc":"dc1"}"#), ("POST", "/api/adfix", r#"{"action":"queue","dc":";x"}"#),
            ("GET", "/api/service/status", ""), ("POST", "/api/service/install", r#"{"port":0}"#), ("GET", "/api/config", ""), ("POST", "/api/config", r#"{"zz":"1"}"#),
            ("POST", "/api/netmap", r#"{"devices":[]}"#), ("POST", "/api/netmap", r#"{"devices":[{"method":"snmp","ip":"127.0.0.1","user":"","pass":"public"}]}"#), ("GET", "/api/netmap/demo", ""), ("GET", "/api/netmap?demo=1", ""),
            ("GET", "/api/deploy/list", ""), ("POST", "/api/deploy", r#"{"kind":"zz"}"#), ("POST", "/api/deploy", "{"),
        ];
        for p in ["/api/loop/snmp", "/api/switch/findport", "/api/switch/health", "/api/switch/stp"] {
            calls.extend([("POST", p, snmp), ("POST", p, bad)]);
        }
        for p in ["/api/snmpscan", "/api/snmpscan/stream"] {
            calls.extend([("POST", p, r#"{"range":"127.0.0.1/32","community":"public"}"#), ("POST", p, bad)]);
        }
        for r in ROUTES.iter().filter(|r| r.path.starts_with("/api/") && !SKIP.contains(&r.path)) {
            assert!(calls.iter().any(|c| c.0 == r.method && c.1.split('?').next() == Some(r.path)), "route sans contrôle de langue : {} {}", r.method, r.path);
        }
        // Libellés traduits par l'interface (contrôlés dans ask-ui/tests/i18n.rs).
        fn texts(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::String(s) => out.push(s.clone()),
                Value::Array(a) => a.iter().for_each(|x| texts(x, out)),
                Value::Object(o) => o.iter().filter(|(k, _)| !["label", "hint"].contains(&k.as_str())).for_each(|(_, x)| texts(x, out)),
                _ => {}
            }
        }
        let a = app("");
        let mut left = Vec::new();
        for (m, uri, body) in calls {
            let (st, _, text) = call(&a, m, uri, &[("content-type", "application/json")], body).await;
            assert_ne!(st, StatusCode::METHOD_NOT_ALLOWED, "{m} {uri}");
            let docs: Vec<&str> = if text.starts_with("event:") || text.contains("\ndata:") || text.starts_with("data:") { text.lines().filter_map(|l| l.strip_prefix("data:")).collect() } else { vec![text.as_str()] };
            for d in docs {
                let mut v: Value = serde_json::from_str(d).unwrap_or_else(|e| panic!("{m} {uri} : {e} : {d}"));
                ask_msg::localize(&mut v, ask_core::Lang::En);
                let mut t = Vec::new();
                texts(&v, &mut t);
                left.extend(t.into_iter().filter(|s| ask_msg::french(s)).map(|s| format!("{m} {uri} {body} → {s}")));
            }
        }
        assert!(left.is_empty(), "français dans l'interface anglaise :\n{}", left.join("\n"));
    }

    #[tokio::test]
    async fn security_headers_everywhere() {
        let a = app("");
        for uri in ["/", "/healthz", "/api/version", "/api/nope", "/x.js"] {
            let (_, h, _) = call(&a, "GET", uri, &[], "").await;
            assert_eq!(h.get("content-security-policy").unwrap(), CSP, "{uri}");
            assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
        }
    }

    #[tokio::test]
    async fn auth_flow() {
        let a = app("s3cret");
        let (st, _, body) = call(&a, "GET", "/api/version", &[], "").await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert!(body.contains("\"code\":\"unauthorized\""));
        let (st, h, body) = call(&a, "GET", "/", &[], "").await;
        assert_eq!(st, StatusCode::OK);
        assert!(h.get("content-type").unwrap().to_str().unwrap().starts_with("text/html"));
        if assets::has_ui() {
            // Interface embarquée : servie sans session, elle porte son propre écran de connexion.
            assert!(body.contains("<script type=\"module\" src=\"/assets/boot-"), "{body}");
        } else {
            assert!(body.contains("name='token'"));
        }
        assert!(!body.contains("<script>"), "aucun script en ligne (CSP)");
        assert_eq!(assets::mime("assets/ask-0123456789_bg.wasm"), "application/wasm");
        let (st, _, _) = call(&a, "GET", "/healthz", &[], "").await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = call(&a, "GET", "/api/version", &[("authorization", "Bearer s3cret")], "").await;
        assert_eq!(st, StatusCode::OK);
        // Mauvais jeton (formulaire) → redirection vers /?e=1.
        let (st, h, _) = call(&a, "POST", "/api/login", &[("content-type", "application/x-www-form-urlencoded")], "token=bad").await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        assert_eq!(h.get("location").unwrap(), "/?e=1");
        // Bon jeton → cookie de session (pas le jeton) → accès.
        let (st, h, _) = call(&a, "POST", "/api/login", &[("content-type", "application/json")], r#"{"token":"s3cret"}"#).await;
        assert_eq!(st, StatusCode::OK);
        let set = h.get("set-cookie").unwrap().to_str().unwrap().to_string();
        assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict") && !set.contains("s3cret"));
        let cookie = set.split(';').next().unwrap().to_string();
        let (st, _, body) = call(&a, "GET", "/api/session", &[("cookie", &cookie)], "").await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains("\"authenticated\":true"));
        let (st, _, _) = call(&a, "POST", "/api/logout", &[("cookie", &cookie)], "").await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = call(&a, "GET", "/api/version", &[("cookie", &cookie)], "").await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn host_and_origin_checks() {
        let a = app("");
        let resp = a
            .clone()
            .oneshot(axum::http::Request::builder().uri("/api/version").header("host", "rebind.example").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
        let (st, _, body) = call(&a, "POST", "/api/discover/profile/delete", &[("origin", "https://evil.example"), ("content-type", "application/json")], r#"{"name":"x"}"#).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert!(body.contains("forbidden_origin"));
    }

    #[tokio::test]
    async fn validation_errors_are_json_400() {
        let a = app("");
        for (m, uri, body) in [
            ("GET", "/api/port?host=192.0.2.1&port=70000", ""),
            ("GET", "/api/port?host=-oProxyCommand&port=22", ""),
            ("GET", "/api/port?host=192.0.2.1&port=abc", ""),
            ("GET", "/api/ping?host=", ""),
            ("GET", "/api/oui/lookup?mac=zz", ""),
            ("GET", "/api/addiff?type=x&demo=1", ""),
            ("GET", "/api/loopcheck?seconds=999", ""),
            ("POST", "/api/snmpscan", r#"{"range":"10.0.0.0/8"}"#),
            ("POST", "/api/switch/health", r#"{"ips":"192.0.2.1","community":"a\nb"}"#),
            ("POST", "/api/discover/apply", r#"{"iface":"eth0","mode":"static","ip":"1.2.3"}"#),
            ("POST", "/api/discover/profile/save", r#"{"name":"../x","mode":"dhcp","iface":"eth0"}"#),
            ("POST", "/api/adfix", r#"{"action":"format","dc":"dc01"}"#),
            ("POST", "/api/adfix", r#"{"action":"sync","dc":"dc01 & calc"}"#),
            ("POST", "/api/deploy", r#"{"hv":"xen"}"#),
            ("POST", "/api/netmap", r#"{"devices":[{"method":"ssh","ip":"192.0.2.1","user":"-oX","pass":""}]}"#),
            ("POST", "/api/config", r#"{"token":"x"}"#),
            ("POST", "/api/config", r#"{"smtp":["x"]}"#),
            ("POST", "/api/share/manual", r#"{"ad":"Ethernet","ip":"x","wan":"Wi-Fi"}"#),
            ("POST", "/api/snmpscan", "pas du json"),
        ] {
            let (st, _, b) = call(&a, m, uri, &[("content-type", "application/json")], body).await;
            assert!(st == StatusCode::BAD_REQUEST || st == StatusCode::FORBIDDEN, "{m} {uri} {body} → {st} {b}");
            assert!(b.contains("\"error\""), "{uri} {b}");
        }
    }

    #[tokio::test]
    async fn demos_and_static() {
        let a = app("");
        for uri in ["/api/access", "/api/dns?q=localhost", "/api/journal", "/api/scheduler/status", "/api/netinfo", "/api/adrepl?demo=1", "/api/addiag?demo=1", "/api/addiff?type=user&demo=1", "/api/discover/scan?demo=1", "/api/netmap/demo", "/api/netmap?demo=1", "/api/routes", "/api/version"] {
            let (st, h, b) = call(&a, "GET", uri, &[], "").await;
            assert_eq!(st, StatusCode::OK, "{uri}");
            assert!(h.get("content-type").unwrap().to_str().unwrap().starts_with("application/json"));
            assert!(serde_json::from_str::<Value>(&b).is_ok());
        }
        let (st, _, b) = call(&a, "GET", "/", &[], "").await;
        assert_eq!(st, StatusCode::OK);
        assert!(b.contains("/api/") || b.contains("<html"));
        let (st, _, _) = call(&a, "GET", "/../etc/passwd", &[], "").await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _, b) = call(&a, "GET", "/api/inconnue", &[], "").await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert!(b.contains("not_found"));
    }

    #[tokio::test]
    async fn sse_stream_ends_with_end_event() {
        let a = app("");
        let (st, h, b) = call(&a, "GET", "/api/ping?host=127.0.0.1&count=1", &[], "").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(h.get("content-type").unwrap(), "text/event-stream");
        assert!(b.contains("event: start") || b.contains("event: error"), "{b}");
        assert!(b.trim_end().ends_with("data: {}"), "{b}");
        assert!(b.contains("event: end"));
    }

    #[tokio::test]
    async fn journal_roundtrip_and_validation() {
        let a = app("");
        let (st, _, b) = call(&a, "POST", "/api/journal", &[("content-type", "application/json")], r#"{"tool":"Test de port","target":"192.0.2.1","duration_ms":12,"result":"warn","summary":"3268 fermé","output":"53 ouvert\n3268 fermé"}"#).await;
        assert_eq!(st, StatusCode::OK, "{b}");
        let e: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(e["origin"], "ui");
        let id = e["id"].as_u64().unwrap();
        let (_, _, b) = call(&a, "GET", "/api/journal", &[], "").await;
        assert!(b.contains("3268 fermé") && !b.contains("53 ouvert"), "liste sans la sortie : {b}");
        let (st, _, b) = call(&a, "GET", &format!("/api/journal/entry?id={id}"), &[], "").await;
        assert_eq!(st, StatusCode::OK);
        assert!(b.contains("53 ouvert"));
        let (st, _, _) = call(&a, "POST", "/api/journal", &[("content-type", "application/json")], r#"{"tool":"x","result":"bof"}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, _) = call(&a, "GET", "/api/journal/entry?id=999999999", &[], "").await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn access_dns_and_streams() {
        let a = router(AppState::new(Auth::new("t0k".into(), vec!["ask.example.com".into()])).with_listen(true, 9137));
        let (_, _, b) = call(&a, "GET", "/api/access", &[("authorization", "Bearer t0k")], "").await;
        let v: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["lan"], true);
        assert_eq!(v["listen"], "0.0.0.0:9137");
        assert_eq!(v["token_set"], true);
        assert_eq!(v["allowed_hosts"][0], "ask.example.com");
        assert!(!b.contains("t0k"), "le jeton n'est jamais renvoyé");
        let a = app("");
        let (st, _, b) = call(&a, "GET", "/api/dns?q=localhost", &[], "").await;
        assert_eq!(st, StatusCode::OK, "{b}");
        assert!(b.contains("127.0.0.1"));
        let (st, _, _) = call(&a, "GET", "/api/dns?q=-x", &[], "").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, h, b) = call(&a, "GET", "/api/addiag/stream?demo=1", &[], "").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(h.get("content-type").unwrap(), "text/event-stream");
        assert_eq!(b.matches("event: check").count(), 10, "{b}");
        assert!(b.contains("event: done") && b.contains("event: end"));
        let (st, _, b) = call(&a, "POST", "/api/snmpscan/stream", &[("content-type", "application/json")], r#"{"range":"127.0.0.1-2","community":"public"}"#).await;
        assert_eq!(st, StatusCode::OK);
        assert!(b.contains("event: start") && b.contains("event: done"), "{b}");
        let (st, _, _) = call(&a, "POST", "/api/snmpscan/stream", &[("content-type", "application/json")], r#"{"range":"10.0.0.0/8"}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, b) = call(&a, "POST", "/api/discover/apply", &[("content-type", "application/json")], r#"{"iface":"eth0","mode":"dhcp","revert_secs":5}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{b}");
        let (_, _, b) = call(&a, "POST", "/api/discover/confirm", &[], "").await;
        assert!(b.contains("\"ok\""));
    }

    #[tokio::test]
    async fn adfix_reports_unsupported_off_windows() {
        let a = app("");
        let (st, _, b) = call(&a, "POST", "/api/adfix", &[("content-type", "application/json")], r#"{"action":"showrepl","dc":"dc01.corp.example"}"#).await;
        assert_eq!(st, StatusCode::OK);
        assert!(b.contains("event: start"));
        if !cfg!(windows) {
            assert!(b.contains("event: error") && b.contains("unsupported"), "{b}");
        }
    }
}
