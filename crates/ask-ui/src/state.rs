// SPDX-License-Identifier: AGPL-3.0-or-later
//! État global de l'interface : route, session, informations du poste, tâches en cours, toasts, dialogues de
//! confirmation, préférences du navigateur (localStorage : langue, thème…), état de la mise à jour d'ASK et
//! résumés affichés sur l'accueil et dans la barre latérale.

use crate::api;
use crate::i18n::t;
use crate::maj::UpdateStatus;
use crate::model::*;
use leptos::prelude::*;
use leptos::task::spawn_local;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::OnceLock;

// ───────────────────────────────────────────── Navigation

pub struct NavItem {
    pub id: &'static str,
    pub icon: &'static str,
    pub label: &'static str,
    /// Fonction expérimentale (masquée si les fonctions expérimentales sont désactivées).
    pub exp: bool,
    /// Étiquette (« WIN »).
    pub tag: &'static str,
}

pub enum Nav {
    Group(&'static str),
    Item(NavItem),
}

const fn it(id: &'static str, icon: &'static str, label: &'static str) -> Nav {
    Nav::Item(NavItem { id, icon, label, exp: false, tag: "" })
}
const fn ex(id: &'static str, icon: &'static str, label: &'static str) -> Nav {
    Nav::Item(NavItem { id, icon, label, exp: true, tag: "" })
}
const fn win(id: &'static str, icon: &'static str, label: &'static str) -> Nav {
    Nav::Item(NavItem { id, icon, label, exp: false, tag: "WIN" })
}

/// Barre latérale : accueil puis 7 groupes d'outils ; Système (réglages, mise à jour, À propos) en dernier.
pub const NAV: &[Nav] = &[
    it("accueil", "home", "Vue d'ensemble"),
    Nav::Group("Réseau"),
    it("ping", "pulse", "Surveillance ping"),
    it("trace", "route", "Traceroute"),
    it("port", "plug", "Test de port"),
    it("dns", "globe", "Résolution DNS"),
    Nav::Group("Commutation"),
    it("boucle", "loop", "Boucle réseau"),
    ex("dhcp", "server", "DHCP pirate"),
    ex("findport", "target", "Trouver un port"),
    ex("sante", "heart", "Santé des ports"),
    ex("stp", "tree", "Spanning-tree"),
    Nav::Group("Découverte"),
    it("snmp", "radar", "Scanner SNMP"),
    it("carte", "topo", "Carte LLDP / CDP"),
    it("iface", "eth", "Interface locale"),
    win("partage", "wifi", "Partage de connexion"),
    Nav::Group("Active Directory"),
    it("repl", "sync", "Réplication"),
    it("diag", "steth", "Diagnostic des causes"),
    it("objets", "cube", "Objets non répliqués"),
    it("reparer", "wrench", "Réparation"),
    Nav::Group("Déploiement"),
    ex("deploy", "rocket", "Déploiement Ansible"),
    Nav::Group("Rapports"),
    it("synthese", "mail", "Synthèse par email"),
    it("journal", "list", "Journal des exécutions"),
    Nav::Group("Système"),
    win("service", "service", "Service Windows"),
    it("acces", "shield", "Accès et sécurité"),
    it("bases", "db", "Bases de référence"),
    it("general", "sliders", "Préférences"),
    it("maj", "download", "Mise à jour"),
    it("apropos", "info", "À propos"),
];

pub fn nav_item(id: &str) -> Option<&'static NavItem> {
    NAV.iter().find_map(|n| match n {
        Nav::Item(i) if i.id == id => Some(i),
        _ => None,
    })
}

/// Groupe d'une vue (fil d'Ariane).
pub fn nav_group(id: &str) -> &'static str {
    let mut g = "";
    for n in NAV {
        match n {
            Nav::Group(x) => g = x,
            Nav::Item(i) if i.id == id => return g,
            _ => {}
        }
    }
    ""
}

/// `#/vue?param` → (vue, param).
pub fn parse_hash(h: &str) -> (String, String) {
    let p = h.trim_start_matches('#').trim_start_matches('/');
    let (v, q) = p.split_once('?').unwrap_or((p, ""));
    let v = if nav_item(v).is_some() { v } else { "accueil" };
    (v.to_string(), q.to_string())
}

// ───────────────────────────────────────────── Types d'état

#[derive(Clone, Debug, PartialEq)]
pub struct Toast {
    pub id: u32,
    pub kind: &'static str,
    pub text: String,
    pub sub: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Task {
    pub id: &'static str,
    pub title: String,
    pub sub: String,
    pub view: &'static str,
    /// Libellé du bouton d'arrêt (« Arrêter », « Pause »), vide = pas de bouton.
    pub stop_label: &'static str,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Confirm {
    pub id: u32,
    /// `warn` ou `danger`.
    pub kind: &'static str,
    pub icon: &'static str,
    pub title: String,
    pub body: Vec<String>,
    pub note: String,
    pub cmd: String,
    pub ok_label: String,
    /// Case à cocher facultative (libellé, valeur initiale).
    pub check: Option<(String, bool)>,
}

/// Résumé d'un outil (accueil, barre latérale) : sévérité `ok|warn|ko|plain|run` et texte.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Summary {
    pub sev: &'static str,
    pub text: String,
    /// Valeur pour la barre latérale (pastille), 0 = rien.
    pub badge: u32,
}

#[derive(Clone, Copy)]
pub struct App {
    pub route: RwSignal<String>,
    pub query: RwSignal<String>,
    pub visited: RwSignal<Vec<String>>,
    /// `None` tant que la session n'est pas lue.
    pub session: RwSignal<Option<Session>>,
    pub netinfo: RwSignal<NetInfo>,
    pub version: RwSignal<Version>,
    pub access: RwSignal<Option<Access>>,
    /// État de la mise à jour (`GET /api/update`), `None` tant qu'il n'est pas lu.
    pub update: RwSignal<Option<UpdateStatus>>,
    /// Attente de la nouvelle version après une relance : `""`, `wait` (en cours), `timeout` (60 s dépassées).
    pub restart: RwSignal<&'static str>,
    /// Question « recherche automatique ? » repoussée pour cette visite (« Plus tard »).
    pub consent_later: RwSignal<bool>,
    /// Thème choisi : `systeme`, `clair` ou `sombre`.
    pub theme: RwSignal<String>,
    /// Thème appliqué (`clair` ou `sombre`).
    pub theme_eff: RwSignal<&'static str>,
    pub tasks: RwSignal<Vec<Task>>,
    pub tasks_open: RwSignal<bool>,
    pub toasts: RwSignal<Vec<Toast>>,
    pub confirm: RwSignal<Option<Confirm>>,
    pub confirm_check: RwSignal<bool>,
    pub experimental: RwSignal<bool>,
    pub collapsed: RwSignal<bool>,
    pub admin_banner: RwSignal<bool>,
    pub update_banner: RwSignal<bool>,
    /// Bandeau « ASK mis à jour : x → y ».
    pub updated_banner: RwSignal<bool>,
    pub summaries: RwSignal<BTreeMap<&'static str, Summary>>,
    pub updated_at: RwSignal<String>,
    /// Cibles proposées depuis la recherche de l'accueil vers un outil (vue, valeur).
    pub handoff: RwSignal<Option<(&'static str, String)>>,
    /// Nombre de pastilles (cause détectée) par DC, issu du diagnostic, reporté sur le graphe de réplication.
    pub dc_causes: RwSignal<BTreeMap<String, Vec<(String, String)>>>,
}

static APP: OnceLock<App> = OnceLock::new();

pub fn app() -> App {
    *APP.get_or_init(|| App {
        route: RwSignal::new("accueil".into()),
        query: RwSignal::new(String::new()),
        visited: RwSignal::new(Vec::new()),
        session: RwSignal::new(None),
        netinfo: RwSignal::new(NetInfo::default()),
        version: RwSignal::new(Version::default()),
        access: RwSignal::new(None),
        update: RwSignal::new(None),
        restart: RwSignal::new(""),
        consent_later: RwSignal::new(false),
        theme: RwSignal::new(theme_stored()),
        theme_eff: RwSignal::new("sombre"),
        tasks: RwSignal::new(Vec::new()),
        tasks_open: RwSignal::new(false),
        toasts: RwSignal::new(Vec::new()),
        confirm: RwSignal::new(None),
        confirm_check: RwSignal::new(true),
        experimental: RwSignal::new(ls_get("ask.experimental").as_deref() != Some("0")),
        collapsed: RwSignal::new(ls_get("ask.collapsed").as_deref() == Some("1")),
        admin_banner: RwSignal::new(true),
        update_banner: RwSignal::new(true),
        updated_banner: RwSignal::new(true),
        summaries: RwSignal::new(BTreeMap::new()),
        updated_at: RwSignal::new(String::new()),
        handoff: RwSignal::new(None),
        dc_causes: RwSignal::new(BTreeMap::new()),
    })
}

// ───────────────────────────────────────────── Démarrage

pub fn init(a: App) {
    apply_theme();
    watch_system_theme();
    // Ancien cache navigateur de la recherche de mise à jour (remplacé par l'état tenu par le serveur).
    ls_del("ask.update");
    apply_hash(a);
    let cb = wasm_bindgen::closure::Closure::<dyn FnMut()>::new(move || apply_hash(app()));
    if let Some(w) = web_sys::window() {
        w.set_onhashchange(Some(wasm_bindgen::JsCast::unchecked_ref(cb.as_ref())));
    }
    cb.forget();
    spawn_local(async move {
        load_session().await;
    });
}

fn apply_hash(a: App) {
    let h = web_sys::window().and_then(|w| w.location().hash().ok()).unwrap_or_default();
    let (v, q) = parse_hash(&h);
    a.visited.update(|vs| {
        if !vs.contains(&v) {
            vs.push(v.clone());
        }
    });
    a.route.set(v);
    a.query.set(q);
    a.tasks_open.set(false);
    if let Some(w) = web_sys::window() {
        w.scroll_to_with_x_and_y(0.0, 0.0);
    }
}

pub fn go(view: &str) {
    if let Some(w) = web_sys::window() {
        let _ = w.location().set_hash(&format!("#/{view}"));
    }
}

/// Lit la session ; si l'accès est autorisé, charge les informations du poste.
pub async fn load_session() {
    let a = app();
    match api::get::<Session>("/api/session").await {
        Ok(s) => {
            let ok = !s.auth_required || s.authenticated;
            a.session.set(Some(s));
            if ok {
                load_host().await;
            }
        }
        Err(e) => {
            a.session.set(Some(Session { auth_required: false, authenticated: true, version: String::new() }));
            toast("err", &t("Serveur ASK injoignable"), &e.message);
        }
    }
}

pub async fn load_host() {
    let a = app();
    if let Ok(n) = api::get::<NetInfo>("/api/netinfo").await {
        a.netinfo.set(n);
    }
    if let Ok(v) = api::get::<Version>("/api/version").await {
        a.version.set(v);
    }
    if let Ok(acc) = api::get::<Access>("/api/access").await {
        a.access.set(Some(acc));
    }
    a.updated_at.set(now_hms());
    // État de la mise à jour : lecture seule, le serveur ne contacte rien. La recherche automatique n'a lieu
    // que si l'utilisateur l'a acceptée (le serveur s'en charge) ; sinon seulement sur « Rechercher maintenant ».
    refresh_update().await;
}

/// Réponse 401 : la session a expiré (ou le serveur a redémarré).
pub fn session_lost() {
    let a = app();
    a.session.update(|s| {
        if let Some(s) = s {
            if s.auth_required {
                s.authenticated = false;
            }
        }
    });
}

// ───────────────────────────────────────────── Mise à jour d'ASK

thread_local! {
    static UPD_POLL: RefCell<Option<i32>> = const { RefCell::new(None) };
    static UPD_INFLIGHT: RefCell<bool> = const { RefCell::new(false) };
    static RESTART_POLL: RefCell<Option<i32>> = const { RefCell::new(None) };
}

fn set_update(s: UpdateStatus) {
    let a = app();
    let restarting = s.step == "restarting";
    a.update.set(Some(s));
    if restarting {
        watch_restart();
    } else {
        ensure_update_poll();
    }
}

/// Relit l'état de la mise à jour (aucune requête réseau côté serveur).
pub async fn refresh_update() {
    if let Ok(s) = api::get::<UpdateStatus>("/api/update").await {
        set_update(s);
    }
}

/// Suivi de l'étape en cours (recherche, téléchargement, installation) : relecture toutes les 700 ms tant
/// que l'état change seul côté serveur.
fn ensure_update_poll() {
    let need = app().update.with_untracked(|u| u.as_ref().is_some_and(|u| u.needs_poll()));
    let active = UPD_POLL.with(|p| p.borrow().is_some());
    if need && !active {
        let id = set_interval(
            || {
                if UPD_INFLIGHT.with(|f| *f.borrow()) {
                    return;
                }
                UPD_INFLIGHT.with(|f| *f.borrow_mut() = true);
                spawn_local(async {
                    refresh_update().await;
                    UPD_INFLIGHT.with(|f| *f.borrow_mut() = false);
                });
            },
            700,
        );
        UPD_POLL.with(|p| *p.borrow_mut() = Some(id));
    } else if !need && active {
        if let Some(id) = UPD_POLL.with(|p| p.borrow_mut().take()) {
            clear_interval(id);
        }
    }
}

/// Après le lancement de la nouvelle version : le serveur actuel s'arrête, la nouvelle version répond sur le
/// même port. `/api/version` est interrogé chaque seconde (60 s au plus) : autre version → rechargement de la
/// page ; même version après une coupure → l'ancienne a été remise en place (état relu : erreur affichée).
fn watch_restart() {
    if RESTART_POLL.with(|p| p.borrow().is_some()) {
        return;
    }
    if let Some(id) = UPD_POLL.with(|p| p.borrow_mut().take()) {
        clear_interval(id);
    }
    let a = app();
    a.restart.set("wait");
    let old = a.update.with_untracked(|u| u.as_ref().map(|u| u.current.clone()).unwrap_or_default());
    let t0 = now_ms();
    let went_down = Rc::new(RefCell::new(false));
    let busy = Rc::new(RefCell::new(false));
    let stop = || {
        if let Some(id) = RESTART_POLL.with(|p| p.borrow_mut().take()) {
            clear_interval(id);
        }
    };
    let id = set_interval(
        move || {
            if *busy.borrow() {
                return;
            }
            if now_ms() - t0 > 60_000.0 {
                stop();
                app().restart.set("timeout");
                return;
            }
            *busy.borrow_mut() = true;
            let old = old.clone();
            let went_down = went_down.clone();
            let busy = busy.clone();
            spawn_local(async move {
                match api::get::<Version>("/api/version").await {
                    Ok(v) if !v.version.is_empty() && v.version != old => reload(),
                    // jeton d'accès : la session ne survit pas à la relance, l'écran de connexion suit
                    Err(e) if e.status == 401 => reload(),
                    Err(_) => *went_down.borrow_mut() = true,
                    Ok(_) => {
                        if let Ok(s) = api::get::<UpdateStatus>("/api/update").await {
                            if *went_down.borrow() || s.step != "restarting" {
                                stop();
                                app().restart.set("");
                                app().update.set(Some(s));
                            }
                        }
                    }
                }
                *busy.borrow_mut() = false;
            });
        },
        1000,
    );
    RESTART_POLL.with(|p| *p.borrow_mut() = Some(id));
}

pub fn reload() {
    if let Some(w) = web_sys::window() {
        let _ = w.location().reload();
    }
}

/// « Rechercher maintenant » (seule recherche possible tant que la question n'a pas reçu de « oui »).
pub async fn update_check() {
    if let Some(s) = app().update.get_untracked() {
        app().update.set(Some(UpdateStatus { step: "checking".into(), error: None, ..s }));
    }
    match api::post::<UpdateStatus>("/api/update/check", &serde_json::json!({})).await {
        Ok(s) => set_update(s),
        Err(e) => {
            toast("err", &t("Recherche impossible."), &e.message);
            refresh_update().await;
        }
    }
}

/// Réponse à la question de la recherche automatique (ou interrupteur de l'écran Mise à jour).
pub async fn update_consent(auto: bool) {
    match api::post::<UpdateStatus>("/api/update/consent", &serde_json::json!({ "auto": auto })).await {
        Ok(s) => {
            set_update(s);
            toast("ok", &if auto { t("Recherche automatique activée.") } else { t("Recherche automatique désactivée.") },
                &if auto { t("Au démarrage d'ASK puis toutes les 24 h. Rien n'est installé sans votre clic.") } else { t("ASK ne cherchera que sur « Rechercher maintenant ».") });
        }
        Err(e) => toast("err", &t("Réglage non enregistré."), &e.message),
    }
}

/// « Télécharger et installer » : démarre en arrière-plan, suivi par `GET /api/update`.
pub async fn update_install() {
    match api::post::<UpdateStatus>("/api/update/install", &serde_json::json!({})).await {
        Ok(s) => set_update(s),
        Err(e) => {
            toast("err", &t("Installation non lancée."), &e.message);
            refresh_update().await;
        }
    }
}

/// Paquet Debian : installation par pkexec (fenêtre d'authentification du système).
pub async fn update_pkexec() {
    match api::post::<UpdateStatus>("/api/update/pkexec", &serde_json::json!({})).await {
        Ok(s) => set_update(s),
        Err(e) => {
            toast("err", &t("Installation du paquet impossible."), &e.message);
            refresh_update().await;
        }
    }
}

// ───────────────────────────────────────────── Thème

/// Clé du thème choisi (lue aussi par `theme.js` avant le premier rendu).
pub const THEME_KEY: &str = "ask.theme";

fn theme_stored() -> String {
    match ls_get(THEME_KEY).as_deref() {
        Some("clair") => "clair".into(),
        Some("sombre") => "sombre".into(),
        _ => "systeme".into(),
    }
}

fn system_media() -> Option<web_sys::MediaQueryList> {
    web_sys::window()?.match_media("(prefers-color-scheme: light)").ok().flatten()
}

/// Pose `data-theme` sur `<html>` selon le choix (thème du système par défaut).
pub fn apply_theme() {
    let a = app();
    let eff = match a.theme.get_untracked().as_str() {
        "clair" => "clair",
        "sombre" => "sombre",
        _ if system_media().is_some_and(|m| m.matches()) => "clair",
        _ => "sombre",
    };
    if let Some(html) = web_sys::window().and_then(|w| w.document()).and_then(|d| d.document_element()) {
        let _ = html.set_attribute("data-theme", eff);
    }
    a.theme_eff.set(eff);
}

/// Choix du thème : `systeme`, `clair` ou `sombre` (mémorisé dans ce navigateur).
pub fn set_theme(choice: &str) {
    if choice == "systeme" {
        ls_del(THEME_KEY);
    } else {
        ls_set(THEME_KEY, choice);
    }
    app().theme.set(choice.to_string());
    apply_theme();
}

/// Thème « Système » : suit le changement clair / sombre du système sans recharger.
fn watch_system_theme() {
    let Some(m) = system_media() else { return };
    let cb = wasm_bindgen::closure::Closure::<dyn FnMut()>::new(|| {
        if app().theme.get_untracked() == "systeme" {
            apply_theme();
        }
    });
    let _ = m.add_event_listener_with_callback("change", wasm_bindgen::JsCast::unchecked_ref(cb.as_ref()));
    cb.forget();
}

// ───────────────────────────────────────────── Toasts

type ConfirmCallbacks = HashMap<u32, Box<dyn FnOnce(bool)>>;
type StopCallbacks = HashMap<&'static str, Rc<dyn Fn()>>;

thread_local! {
    static NEXT_ID: RefCell<u32> = const { RefCell::new(1) };
    static CONFIRM_CB: RefCell<ConfirmCallbacks> = RefCell::new(HashMap::new());
    static TASK_STOP: RefCell<StopCallbacks> = RefCell::new(HashMap::new());
}

fn next_id() -> u32 {
    NEXT_ID.with(|n| {
        let mut n = n.borrow_mut();
        *n += 1;
        *n
    })
}

/// Toast : `ok`, `err`, `warn`, `info`. Disparaît après 6 s (erreurs : 10 s).
pub fn toast(kind: &'static str, text: &str, sub: &str) {
    let id = next_id();
    let a = app();
    a.toasts.update(|v| {
        v.push(Toast { id, kind, text: text.to_string(), sub: sub.to_string() });
        if v.len() > 4 {
            v.remove(0);
        }
    });
    let ms = if kind == "err" { 10_000 } else { 6_000 };
    set_timeout(move || app().toasts.update(|v| v.retain(|x| x.id != id)), ms);
}

pub fn set_timeout(f: impl FnOnce() + 'static, ms: i32) {
    let cb = wasm_bindgen::closure::Closure::once_into_js(f);
    if let Some(w) = web_sys::window() {
        let _ = w.set_timeout_with_callback_and_timeout_and_arguments_0(wasm_bindgen::JsCast::unchecked_ref(&cb), ms);
    }
}

/// Minuterie répétée ; renvoie son identifiant (pour `clear_interval`).
pub fn set_interval(f: impl FnMut() + 'static, ms: i32) -> i32 {
    let cb = wasm_bindgen::closure::Closure::<dyn FnMut()>::new(f);
    let id = web_sys::window()
        .and_then(|w| w.set_interval_with_callback_and_timeout_and_arguments_0(wasm_bindgen::JsCast::unchecked_ref(cb.as_ref()), ms).ok())
        .unwrap_or(0);
    cb.forget();
    id
}

pub fn clear_interval(id: i32) {
    if let Some(w) = web_sys::window() {
        w.clear_interval_with_handle(id);
    }
}

// ───────────────────────────────────────────── Dialogues de confirmation

/// Ouvre un dialogue ; `then(case_cochée)` n'est appelé que si l'utilisateur valide.
pub fn confirm(c: Confirm, then: impl FnOnce(bool) + 'static) {
    let id = next_id();
    CONFIRM_CB.with(|m| m.borrow_mut().insert(id, Box::new(then)));
    let a = app();
    a.confirm_check.set(c.check.as_ref().map(|x| x.1).unwrap_or(false));
    a.confirm.set(Some(Confirm { id, ..c }));
}

pub fn confirm_close(accept: bool) {
    let a = app();
    let Some(c) = a.confirm.get_untracked() else { return };
    a.confirm.set(None);
    let cb = CONFIRM_CB.with(|m| m.borrow_mut().remove(&c.id));
    if accept {
        if let Some(cb) = cb {
            cb(a.confirm_check.get_untracked());
        }
    }
}

// ───────────────────────────────────────────── Tâches en cours

pub fn task_set(task: Task, stop: Option<Rc<dyn Fn()>>) {
    let id = task.id;
    if let Some(s) = stop {
        TASK_STOP.with(|m| m.borrow_mut().insert(id, s));
    }
    app().tasks.update(|v| match v.iter_mut().find(|x| x.id == id) {
        Some(x) => *x = task,
        None => v.push(task),
    });
}

pub fn task_end(id: &'static str) {
    TASK_STOP.with(|m| m.borrow_mut().remove(id));
    app().tasks.update(|v| v.retain(|x| x.id != id));
}

pub fn task_stop(id: &'static str) {
    let f = TASK_STOP.with(|m| m.borrow().get(id).cloned());
    if let Some(f) = f {
        f();
    }
}

// ───────────────────────────────────────────── Résumés (accueil, barre latérale)

pub fn summarize(tool: &'static str, sev: &'static str, text: impl Into<String>, badge: u32) {
    let s = Summary { sev, text: text.into(), badge };
    app().summaries.update(|m| {
        m.insert(tool, s);
    });
}

pub fn summary(tool: &'static str) -> Option<Summary> {
    app().summaries.with(|m| m.get(tool).cloned())
}

// ───────────────────────────────────────────── Navigateur

pub fn ls_get(k: &str) -> Option<String> {
    web_sys::window()?.local_storage().ok()??.get_item(k).ok()?
}

pub fn ls_set(k: &str, v: &str) {
    if let Some(s) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = s.set_item(k, v);
    }
}

pub fn ls_del(k: &str) {
    if let Some(s) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = s.remove_item(k);
    }
}

pub fn ls_json<T: serde::de::DeserializeOwned>(k: &str) -> Option<T> {
    serde_json::from_str(&ls_get(k)?).ok()
}

pub fn ls_set_json<T: serde::Serialize>(k: &str, v: &T) {
    if let Ok(s) = serde_json::to_string(v) {
        ls_set(k, &s);
    }
}

/// Heure locale « HH:MM:SS ».
pub fn now_hms() -> String {
    let d = js_sys::Date::new_0();
    format!("{:02}:{:02}:{:02}", d.get_hours(), d.get_minutes(), d.get_seconds())
}

/// Millisecondes depuis l'époque.
pub fn now_ms() -> f64 {
    js_sys::Date::now()
}

/// Horodatage Unix (s) → « 20/12 14:32:10 » (heure locale).
pub fn fmt_ts(ts: i64) -> String {
    if ts <= 0 {
        return "—".into();
    }
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ts as f64 * 1000.0));
    format!("{:02}/{:02} {:02}:{:02}:{:02}", d.get_date(), d.get_month() + 1, d.get_hours(), d.get_minutes(), d.get_seconds())
}

/// Horodatage Unix (s) → « 20/12/2026 09:14 ».
pub fn fmt_date(ts: i64) -> String {
    if ts <= 0 {
        return "—".into();
    }
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ts as f64 * 1000.0));
    format!("{:02}/{:02}/{} {:02}:{:02}", d.get_date(), d.get_month() + 1, d.get_full_year(), d.get_hours(), d.get_minutes())
}

pub fn now_unix() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

/// Copie dans le presse-papiers (toast de confirmation).
pub fn copy_text(s: &str) {
    if let Some(w) = web_sys::window() {
        let _ = w.navigator().clipboard().write_text(s);
        toast("ok", &t("Copié dans le presse-papiers."), "");
    }
}

/// Téléchargement d'un fichier généré (Blob + lien).
pub fn download(name: &str, mime: &str, content: &str) {
    use wasm_bindgen::JsCast;
    let Some(doc) = web_sys::window().and_then(|w| w.document()) else { return };
    let parts = js_sys::Array::new();
    parts.push(&wasm_bindgen::JsValue::from_str(content));
    let bag = web_sys::BlobPropertyBag::new();
    bag.set_type(mime);
    let Ok(blob) = web_sys::Blob::new_with_str_sequence_and_options(&parts, &bag) else { return };
    let Ok(url) = web_sys::Url::create_object_url_with_blob(&blob) else { return };
    if let Ok(a) = doc.create_element("a") {
        let a: web_sys::HtmlAnchorElement = a.unchecked_into();
        a.set_href(&url);
        a.set_download(name);
        a.click();
    }
    let u = url.clone();
    set_timeout(move || {
        let _ = web_sys::Url::revoke_object_url(&u);
    }, 2000);
}

/// Changer de langue : mémorisée puis rechargement de la page.
pub fn set_language(code: &str) {
    ls_set(crate::i18n::LANG_KEY, code);
    if let Some(w) = web_sys::window() {
        let _ = w.location().reload();
    }
}

/// Le serveur tourne-t-il sous Windows ?
pub fn is_windows() -> bool {
    app().version.with(|v| v.os == "windows") || app().netinfo.with(|n| n.os.to_ascii_lowercase().contains("windows"))
}

/// Mode réseau (`--lan`, jeton) ?
pub fn is_lan() -> bool {
    app().access.with(|a| a.as_ref().map(|a| a.lan).unwrap_or(false)) || app().session.with(|s| s.as_ref().map(|s| s.auth_required).unwrap_or(false))
}

/// Déconnexion (mode réseau).
pub fn logout() {
    spawn_local(async move {
        let _: Result<serde_json::Value, _> = api::post("/api/logout", &serde_json::json!({})).await;
        if let Some(w) = web_sys::window() {
            let _ = w.location().set_hash("#/accueil");
            let _ = w.location().reload();
        }
    });
}

/// Entrée du journal des exécutions (origine « interface ») ; échec silencieux (journal facultatif).
/// `result` : `ok`, `warn`, `ko`.
pub fn journal(tool: &str, target: &str, duration_ms: f64, result: &str, summary: &str, output: &str) {
    let body = serde_json::json!({
        "tool": tool,
        "target": target.chars().take(200).collect::<String>(),
        "duration_ms": duration_ms.max(0.0) as u64,
        "result": result,
        "summary": summary.chars().take(300).collect::<String>(),
        "output": output,
    });
    spawn_local(async move {
        let _: Result<serde_json::Value, _> = api::post("/api/journal", &body).await;
    });
}
