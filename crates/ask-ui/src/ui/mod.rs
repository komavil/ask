// SPDX-License-Identifier: AGPL-3.0-or-later
//! Interface Leptos : coquille (connexion, barre du haut, tâches, bandeaux, barre latérale, dialogues,
//! toasts) et vues des outils. Chaque vue est montée à sa première visite puis conservée : les tâches
//! continues (ping, actualisation de la réplication) survivent aux changements de page.

pub mod ad;
pub mod common;
pub mod deploy;
pub mod discovery;
pub mod home;
pub mod maj;
pub mod network;
pub mod reports;
pub mod switching;
pub mod system;
pub mod trace;

use crate::api;
use crate::i18n::{lang, t, tp, Lang};
use crate::state::{self, app, Nav};
use common::{icon, icon_cls};
use leptos::prelude::*;
use leptos::task::spawn_local;

/// Racine de l'application.
#[component]
pub fn App() -> impl IntoView {
    let a = app();
    let need_login = move || a.session.with(|s| s.as_ref().map(|s| s.auth_required && !s.authenticated).unwrap_or(false));
    let loaded = move || a.session.with(|s| s.is_some());
    view! {
        <Show when=loaded fallback=|| view! { <div class="boot" role="status">{t("Chargement…")}</div> }>
            <Show when=move || !need_login() fallback=login>
                {topbar()}
                {tasks_pop()}
                {banners()}
                <div class="shell" class:rail=move || a.collapsed.get()>
                    {sidebar()}
                    <main class="main" id="main">{views()}</main>
                </div>
            </Show>
        </Show>
        {confirm_dialog()}
        {toasts()}
    }
}

fn view_for(id: &str) -> AnyView {
    match id {
        "accueil" => home::view().into_any(),
        "ping" => network::ping().into_any(),
        "trace" => trace::view().into_any(),
        "port" => network::port().into_any(),
        "dns" => network::dns().into_any(),
        "boucle" => switching::boucle().into_any(),
        "dhcp" => switching::dhcp().into_any(),
        "findport" => switching::findport().into_any(),
        "sante" => switching::sante().into_any(),
        "stp" => switching::stp().into_any(),
        "snmp" => discovery::snmp().into_any(),
        "carte" => discovery::carte().into_any(),
        "iface" => discovery::iface().into_any(),
        "partage" => discovery::partage().into_any(),
        "repl" => ad::repl().into_any(),
        "diag" => ad::diag().into_any(),
        "objets" => ad::objets().into_any(),
        "reparer" => ad::reparer().into_any(),
        "deploy" => deploy::view().into_any(),
        "synthese" => reports::synthese().into_any(),
        "journal" => reports::journal().into_any(),
        "service" => system::service().into_any(),
        "acces" => system::acces().into_any(),
        "bases" => system::bases().into_any(),
        "general" => system::general().into_any(),
        "maj" => maj::view().into_any(),
        _ => system::apropos().into_any(),
    }
}

fn views() -> impl IntoView {
    let a = app();
    NAV_IDS
        .iter()
        .map(|&id| {
            let visited = move || a.visited.with(|v| v.iter().any(|x| x == id));
            view! {
                <Show when=visited>
                    <section class="view" id=format!("v-{id}") class:active=move || a.route.get() == id>{view_for(id)}</section>
                </Show>
            }
        })
        .collect_view()
}

const NAV_IDS: &[&str] = &[
    "accueil", "ping", "trace", "port", "dns", "boucle", "dhcp", "findport", "sante", "stp", "snmp", "carte", "iface", "partage", "repl", "diag",
    "objets", "reparer", "deploy", "synthese", "journal", "service", "acces", "bases", "general", "maj", "apropos",
];

// ───────────────────────────────────────────── Connexion (mode --lan)

fn login() -> AnyView {
    let token = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        let tok = token.get_untracked();
        if tok.trim().is_empty() {
            error.set(Some(t("Saisissez le jeton d'accès.")));
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let r: Result<serde_json::Value, api::ApiError> = api::post("/api/login", &serde_json::json!({ "token": tok })).await;
            busy.set(false);
            match r {
                Ok(_) => {
                    token.set(String::new());
                    error.set(None);
                    state::load_session().await;
                }
                Err(e) => error.set(Some(if e.status == 401 { t("Jeton invalide.") } else { e.message })),
            }
        });
    };
    let host = web_sys::window().and_then(|w| w.location().host().ok()).unwrap_or_default();
    let other = if lang() == Lang::Fr { ("en", "English") } else { ("fr", "Français") };
    view! {
        <div class="login-wrap">
            <form class="login" on:submit=move |e| { e.prevent_default(); submit(); }>
                <div class="panel"><div class="body">
                    <div class="brand-big"><span class="logo"><img class="logo-sombre" src="/ask-sombre.svg" alt=""/><img class="logo-clair" src="/ask-clair.svg" alt=""/></span><div><div class="n">"ASK"</div><div class="s">{t("Admin Survival Kit")}</div></div></div>
                    <div class="note warn"><b>{t("Cet outil exécute des commandes sur le réseau.")}</b>" "{t("L'accès depuis le réseau exige le jeton défini sur le serveur (variable ASK_TOKEN ou clé token du fichier de configuration).")}</div>
                    <div class="form-row">
                        <label for="tok">{t("Jeton d'accès")}</label>
                        <input id="tok" class="input mono" class:err=move || error.get().is_some() type="password" autocomplete="current-password" autofocus
                            aria-invalid=move || error.get().is_some().to_string()
                            prop:value=move || token.get() on:input=move |e| token.set(event_target_value(&e))/>
                        {move || error.get().map(|m| view! { <div class="form-erreur" role="alert">{icon_cls("alertc", "ico-sm")}<span>{m}</span></div> })}
                    </div>
                    <button type="submit" class="btn btn-primary btn-lg" disabled=move || busy.get()>
                        {move || if busy.get() { icon_cls("refresh", "spin").into_any() } else { icon("lock").into_any() }}
                        <span>{t("Se connecter")}</span>
                    </button>
                    <div class="muted foot-line"><span class="mono">{host}</span>
                        <span><button type="button" class="btn-link" style="font-size:12.5px" on:click=move |_| state::set_language(other.0)>{other.1}</button></span></div>
                </div></div>
            </form>
        </div>
    }
    .into_any()
}

// ───────────────────────────────────────────── Barre du haut

fn topbar() -> impl IntoView {
    let a = app();
    let host = move || {
        a.netinfo.with(|n| match (n.hostname.is_empty(), n.ip.is_empty()) {
            (false, false) => format!("{} · {}", n.hostname, n.ip),
            (false, true) => n.hostname.clone(),
            _ => n.ip.clone(),
        })
    };
    let count = move || a.tasks.with(|v| v.len());
    view! {
        <header class="topbar">
            <a class="brand" href="#/accueil" aria-label=t("ASK — accueil")>
                <span class="logo"><img class="logo-sombre" src="/ask-sombre.svg" alt=""/><img class="logo-clair" src="/ask-clair.svg" alt=""/></span>
                <span class="product">"ASK"</span>
                <span class="sep"></span>
                <span class="context">{t("Admin Survival Kit")}</span>
            </a>
            <div class="topbar-spacer"></div>
            <span class="tb-item hide-tab" title=t("Poste qui exécute ASK") style="cursor:default">{icon_cls("pc", "ico-sm")}<span class="tb-host">{host}</span></span>
            <span class="tb-item" title=t("Mode d'écoute") style="cursor:default">
                {move || if state::is_lan() {
                    view! { <span class="badge warn">{icon_cls("lock", "ico-sm")}{t("RÉSEAU · JETON")}</span> }.into_any()
                } else {
                    view! { <span class="badge ok">{t("LOCAL")}</span> }.into_any()
                }}
            </span>
            <span class="tb-sep"></span>
            <button type="button" class="tb-item" aria-label=t("Tâches en cours") title=t("Tâches en cours") aria-expanded=move || a.tasks_open.get().to_string()
                on:click=move |_| a.tasks_open.update(|o| *o = !*o)>
                {icon("tasks")}<span class="hide-tab">{t("Tâches")}</span>
                {move || (count() > 0).then(|| view! { <span class="tb-count">{count()}</span> })}
            </button>
            {theme_toggle()}
            <a class="tb-item" href="#/apropos" title=t("Langue de l'interface")>{icon("globe")}<span>{if lang() == Lang::Fr { "FR" } else { "EN" }}</span></a>
            <a class="tb-item" href="#/general" aria-label=t("Préférences") title=t("Préférences")>{icon("gear")}</a>
            {move || state::is_lan().then(|| view! {
                <button type="button" class="tb-item" aria-label=t("Se déconnecter") title=t("Se déconnecter") on:click=move |_| state::logout()>{icon("logout")}</button>
            })}
        </header>
    }
}

fn tasks_pop() -> impl IntoView {
    let a = app();
    view! {
        <Show when=move || a.tasks_open.get()>
            <div class="pop" role="dialog" aria-label=t("Tâches en cours")>
                <div class="head">{icon_cls("tasks", "ico-cyan")}<h2>{t("Tâches en cours")}</h2>
                    <button type="button" class="icon-btn bare sm" aria-label=t("Fermer") on:click=move |_| a.tasks_open.set(false)>{icon("x")}</button></div>
                {move || {
                    let v = a.tasks.get();
                    if v.is_empty() {
                        view! { <div class="empty">{t("Aucune tâche en cours.")}</div> }.into_any()
                    } else {
                        v.into_iter().map(|tk| {
                            let id = tk.id;
                            let href = format!("#/{}", tk.view);
                            let stop = tk.stop_label;
                            view! {
                                <div class="task"><span class="dot busy"></span><div class="t">{tk.title}<small>{tk.sub}</small></div>
                                    <a class="btn btn-ghost btn-sm" href=href on:click=move |_| a.tasks_open.set(false)>{t("Voir")}</a>
                                    {(!stop.is_empty()).then(|| {
                                        let danger = stop == "Arrêter";
                                        view! { <button type="button" class={if danger { "btn btn-danger btn-sm" } else { "btn btn-ghost btn-sm" }} on:click=move |_| state::task_stop(id)>
                                            {icon(if danger { "stop" } else { "pause" })}{t(stop)}</button> }
                                    })}
                                </div>
                            }
                        }).collect_view().into_any()
                    }
                }}
                <div class="foot"><span class="muted">{t("Les tâches continuent quand on change de page.")}</span><a href="#/journal" on:click=move |_| a.tasks_open.set(false)>{t("Journal")}</a></div>
            </div>
        </Show>
    }
}

fn banners() -> impl IntoView {
    let a = app();
    let not_admin = move || a.admin_banner.get() && a.access.with(|x| x.is_some()) && !a.netinfo.with(|n| n.admin);
    let on_maj = move || a.route.get() == "maj";
    let update = move || if a.update_banner.get() && !on_maj() { a.update.get().filter(|u| u.available && u.step != "restarting") } else { None };
    let updated = move || if a.updated_banner.get() { a.update.with(|u| u.as_ref().and_then(|u| u.updated_from.clone().map(|f| (f, u.current.clone())))) } else { None };
    let consent = move || !a.consent_later.get() && !on_maj() && a.update.with(|u| u.as_ref().is_some_and(|u| u.ask_consent()));
    view! {
        <Show when=not_admin>
            <div class="banner warn" role="status">{icon("alert")}
                <span class="txt"><b>{t("ASK tourne sans droits administrateur.")}</b>" "
                    {move || {
                        let f = a.netinfo.with(|n| n.admin_features.clone());
                        let list = if f.is_empty() { t("DHCP pirate, configuration d'interface, partage de connexion, service Windows, écoute LLDP/CDP") } else { f.iter().map(|x| if x == "lldp" { t("écoute LLDP/CDP") } else { state::nav_item(x).map(|i| t(i.label)).unwrap_or_else(|| x.clone()) }).collect::<Vec<_>>().join(", ") };
                        tp("Indisponibles : {list}. Relancer ASK « en tant qu'administrateur ».", &[("list", list)])
                    }}</span>
                <button type="button" class="icon-btn bare sm" aria-label=t("Masquer") on:click=move |_| a.admin_banner.set(false)>{icon("x")}</button>
            </div>
        </Show>
        {move || update().map(|u| view! {
            <div class="banner" role="status">{icon("download")}
                <span class="txt">{tp("ASK {new} est disponible (version actuelle {cur}).", &[("new", u.latest_version()), ("cur", u.current.clone())])}</span>
                <a class="btn btn-primary btn-sm" href="#/maj">{t("Voir la mise à jour")}</a>
                <button type="button" class="icon-btn bare sm" aria-label=t("Masquer") on:click=move |_| a.update_banner.set(false)>{icon("x")}</button>
            </div>
        })}
        {move || updated().map(|(from, cur)| view! {
            <div class="banner ok" role="status">{icon("checkc")}
                <span class="txt"><b>{tp("ASK mis à jour : {from} → {cur}", &[("from", from), ("cur", cur)])}</b></span>
                <a class="btn btn-ghost btn-sm" href="#/maj">{t("Détails")}</a>
                <button type="button" class="icon-btn bare sm" aria-label=t("Masquer") on:click=move |_| a.updated_banner.set(false)>{icon("x")}</button>
            </div>
        })}
        <Show when=consent>
            <section class="banner ask" role="region" aria-labelledby="consent-t">{icon("refresh")}
                <span class="txt"><b id="consent-t">{t("Rechercher automatiquement les nouvelles versions d'ASK ?")}</b>" "
                    {t("Au démarrage puis toutes les 24 h, seulement auprès de GitHub. Rien n'est installé sans votre clic.")}</span>
                <button type="button" class="btn btn-primary btn-sm" on:click=move |_| spawn_local(state::update_consent(true))>{t("Oui, automatiquement")}</button>
                <button type="button" class="btn btn-ghost btn-sm" on:click=move |_| spawn_local(state::update_consent(false))>{t("Non, je vérifierai moi-même")}</button>
                <a class="btn-link" href="#/maj">{t("En savoir plus")}</a>
                <button type="button" class="icon-btn bare sm" aria-label=t("Plus tard") title=t("Plus tard") on:click=move |_| a.consent_later.set(true)>{icon("x")}</button>
            </section>
        </Show>
    }
}

/// Bouton de la barre du haut : bascule clair / sombre (le choix « Système » est dans Préférences).
fn theme_toggle() -> impl IntoView {
    let a = app();
    let light = move || a.theme_eff.get() == "clair";
    view! {
        <button type="button" class="tb-item" on:click=move |_| state::set_theme(if light() { "sombre" } else { "clair" })
            aria-label=move || if light() { t("Passer au thème sombre") } else { t("Passer au thème clair") }
            title=move || if light() { t("Passer au thème sombre") } else { t("Passer au thème clair") }>
            {common::icon_dyn(move || if light() { "moon".into() } else { "sun".into() }, "")}
        </button>
    }
}

// ───────────────────────────────────────────── Barre latérale

fn sidebar() -> impl IntoView {
    let a = app();
    let toggle = move |_| {
        a.collapsed.update(|c| *c = !*c);
        state::ls_set("ask.collapsed", if a.collapsed.get_untracked() { "1" } else { "0" });
    };
    view! {
        <nav class="sidebar" id="sidebar" aria-label=t("Navigation principale")>
            <div class="collapse">
                <button type="button" class="icon-btn bare sm" aria-label={move || if a.collapsed.get() { t("Déplier le menu") } else { t("Réduire le menu") }}
                    title={move || if a.collapsed.get() { t("Déplier le menu") } else { t("Réduire le menu") }} on:click=toggle>
                    {common::icon_dyn(move || if a.collapsed.get() { "chevsr".into() } else { "chevsl".into() }, "")}
                </button>
            </div>
            {state::NAV.iter().map(|n| match n {
                Nav::Group(g) => view! { <div class="section">{t(g)}</div> }.into_any(),
                Nav::Item(i) => {
                    let id = i.id;
                    let exp = i.exp;
                    let tag = if exp { Some(("sb-tag exp", "EXP")) } else if !i.tag.is_empty() { Some(("sb-tag", i.tag)) } else { None };
                    let lbl = t(i.label);
                    let lbl2 = lbl.clone();
                    let icon_name = i.icon;
                    let active = move || a.route.get() == id;
                    view! {
                        <a href=format!("#/{id}") class:active=active aria-current=move || active().then_some("page") title=lbl2
                            style:display={move || if exp && !a.experimental.get() { "none" } else { "" }}>
                            {icon(icon_name)}<span class="lbl">{lbl}</span>
                            {tag.map(|(c, x)| view! { <span class=c>{x}</span> })}
                            {move || sidebar_badge(id)}
                        </a>
                    }.into_any()
                }
            }).collect_view()}
        </nav>
    }
}

fn sidebar_badge(id: &'static str) -> Option<AnyView> {
    let a = app();
    match id {
        "ping" => {
            let running = a.tasks.with(|v| v.iter().any(|t| t.id == "ping"));
            let s = state::summary("ping");
            if running {
                let n = s.map(|s| s.badge).unwrap_or(0);
                Some(view! { <span class="sb-badge live">{if n > 0 { n.to_string() } else { String::new() }}</span> }.into_any())
            } else {
                None
            }
        }
        "repl" | "diag" | "dhcp" | "boucle" => {
            let s = state::summary(id)?;
            (s.badge > 0).then(|| view! { <span class=format!("sb-badge {}", if s.sev == "warn" { "warn" } else { "ko" })>{s.badge}</span> }.into_any())
        }
        _ => None,
    }
}

// ───────────────────────────────────────────── Dialogues et toasts

fn confirm_dialog() -> impl IntoView {
    let a = app();
    view! {
        {move || a.confirm.get().map(|c| {
            let danger = c.kind == "danger";
            view! {
                <div class="voile" on:keydown=move |e: leptos::ev::KeyboardEvent| if e.key() == "Escape" { state::confirm_close(false) }>
                    <div class=format!("dialogue {}", c.kind) role="alertdialog" aria-modal="true" aria-labelledby="dlg-t">
                        <div class="head">{icon_cls(c.icon, if danger { "ico-red" } else { "ico-orange" })}<h2 id="dlg-t">{c.title.clone()}</h2></div>
                        <div class="body">
                            {c.body.iter().take(1).map(|p| view! { <p>{p.clone()}</p> }).collect_view()}
                            {(!c.cmd.is_empty()).then(|| view! { <span class="cmdline">{c.cmd.clone()}</span> })}
                            {c.body.iter().skip(1).map(|p| view! { <p>{p.clone()}</p> }).collect_view()}
                            {(!c.note.is_empty()).then(|| view! { <div class="note warn">{c.note.clone()}</div> })}
                            {c.check.clone().map(|(l, _)| view! {
                                <label class="check"><input type="checkbox" prop:checked=move || a.confirm_check.get() on:change=move |e| a.confirm_check.set(event_target_checked(&e))/>{l}</label>
                            })}
                        </div>
                        <div class="foot">
                            <button type="button" class="btn btn-ghost" autofocus on:click=move |_| state::confirm_close(false)>{t("Annuler")}</button>
                            <button type="button" class={if danger { "btn btn-danger-fill" } else { "btn btn-primary" }} on:click=move |_| state::confirm_close(true)>{c.ok_label.clone()}</button>
                        </div>
                    </div>
                </div>
            }
        })}
    }
}

fn toasts() -> impl IntoView {
    let a = app();
    view! {
        <div class="toasts" role="status" aria-live="polite">
            <For each=move || a.toasts.get() key=|x| x.id let:x>
                {
                    let ic = match x.kind { "ok" => "checkc", "err" => "xc", "warn" => "alert", _ => "info" };
                    let id = x.id;
                    view! {
                        <div class=format!("toast {}", x.kind) on:click=move |_| a.toasts.update(|v| v.retain(|y| y.id != id))>
                            {icon(ic)}<div>{x.text.clone()}{(!x.sub.is_empty()).then(|| view! { <small>{x.sub.clone()}</small> })}</div>
                        </div>
                    }
                }
            </For>
        </div>
    }
}
