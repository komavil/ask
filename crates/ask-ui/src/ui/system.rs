// SPDX-License-Identifier: AGPL-3.0-or-later
//! Système : service Windows, accès et sécurité, bases de référence, préférences (thème, langue), À propos.
//! L'écran Mise à jour est dans `maj.rs`.

use super::common::*;
use crate::api;
use crate::i18n::{self, int, t, tp};
use crate::maj;
use crate::model::{self, Access, GeoStatus, OuiStatus};
use crate::state::{self, app};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{json, Value};

fn row(k: String, v: impl IntoView + 'static) -> impl IntoView {
    view! { <li><span class="k">{k}</span><span class="v">{v}</span></li> }
}

fn row_mono(k: String, v: String) -> impl IntoView {
    view! { <li><span class="k">{k}</span><span class="v mono">{if v.is_empty() { "—".to_string() } else { v }}</span></li> }
}

// ═════════════════════════════════════════════ Service Windows

pub fn service() -> impl IntoView {
    let a = app();
    let st = RwSignal::new(None::<(String, bool)>);
    let busy = RwSignal::new(false);
    let port = RwSignal::new("8137".to_string());
    let lan = RwSignal::new(true);
    let account = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let load = move || {
        spawn_local(async move {
            if let Ok(v) = api::get::<Value>("/api/service/status").await {
                st.set(Some((v["status"].as_str().unwrap_or("").to_string(), v["supported"].as_bool().unwrap_or(false))));
            }
        });
    };
    load();
    let supported = move || st.with(|s| s.as_ref().map(|s| s.1).unwrap_or(false));
    let installed = move || st.with(|s| s.as_ref().map(|s| !s.0.contains("non installé") && s.1).unwrap_or(false));
    let run = move |url: &'static str, body: Value, label: String| {
        busy.set(true);
        spawn_local(async move {
            match api::post_ok(url, &body).await {
                Ok(m) => {
                    state::toast("ok", &label, &m);
                    state::journal("Service Windows", "ASK", 0.0, "ok", &m, "");
                }
                Err(e) => state::toast("err", &label, &e.message),
            }
            busy.set(false);
            load();
        });
    };
    let install = move || {
        let body = json!({ "port": port.get_untracked().trim().parse::<u32>().ok(), "lan": lan.get_untracked(), "account": account.get_untracked().trim(), "password": password.get_untracked() });
        run("/api/service/install", body, t("Installation du service"));
        password.set(String::new());
    };
    let uninstall = move || {
        state::confirm(
            state::Confirm { id: 0, kind: "danger", icon: "trash", title: t("Désinstaller le service ASK ?"),
                body: vec![t("Le service est arrêté puis supprimé. La surveillance et la synthèse par email s'arrêtent. Si vous utilisez cette page à travers le service (port 8137), elle ne répondra plus.")],
                note: String::new(), cmd: String::new(), ok_label: t("Désinstaller"), check: None },
            move |_| run("/api/service/uninstall", json!({}), t("Désinstallation du service")),
        );
    };
    view! {
        <div class="page">
            {page_head("service", t("Service Windows"), nothing(),
                t("Faire tourner ASK en arrière-plan : démarrage au boot, sans session ouverte. Recommandé sur un DC. ASK doit être lancé en administrateur pour installer ou désinstaller.").into_any(), nothing())}
            <Show when=move || st.get().is_some() && !supported()>
                <div class="note warn" style="margin-bottom:18px"><b>{t("Indisponible sur ce système.")}</b>" "{t("Le mode service est propre à Windows. Sous Linux, utilisez l'unité systemd fournie avec ASK (voir le README).")}</div>
            </Show>
            <Show when=move || supported() && !a.netinfo.with(|n| n.admin)>
                <div class="note warn" style="margin-bottom:18px">{t("ASK ne tourne pas en administrateur : l'installation et la désinstallation échoueront. Relancez ASK avec « Exécuter en tant qu'administrateur ».")}</div>
            </Show>
            <div class="cols-2">
                <div class="panel"><div class="head">{icon("service")}<h2>{t("État")}</h2>
                    <span class="right">{move || st.get().map(|(s, sup)| {
                        let cls = if !sup { "st plain" } else if s.to_lowercase().contains("cours") || s.to_lowercase().contains("running") { "st ok" } else if s.contains("non installé") { "st plain" } else { "st warn" };
                        view! { <span class=cls>{t(&s)}</span> }
                    })}</span></div>
                    <div class="body"><ul class="spec-list">
                        {row_mono(t("Nom du service"), "ASK".into())}
                        {row_mono(t("Exécutable"), r"%ProgramData%\ASK\ask.exe".into())}
                        {row(t("Démarrage"), t("Automatique (à l'installation)"))}
                        {move || row_mono(t("Version de cette page"), a.version.with(|v| v.version.clone()))}
                        {move || row_mono(t("Écoute de ce processus"), a.access.with(|x| x.as_ref().map(|x| format!("{}{}", x.listen, if x.lan { " (--lan)" } else { "" })).unwrap_or_default()))}
                    </ul></div>
                    <div class="foot">
                        <button type="button" class="btn btn-danger" disabled=move || !installed() || busy.get() on:click=move |_| uninstall()>{icon("trash")}{t("Désinstaller")}</button><span class="spacer"></span>
                        <button type="button" class="btn btn-ghost btn-sm" on:click=move |_| load()>{icon("refresh")}{t("Relire l'état")}</button></div></div>
                <div class="panel"><div class="head">{icon("download")}<h2>{t("Installer / mettre à jour")}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:14px">
                        <div class="form-line"><div class="form-row"><label for="sv-p">{t("Port")}</label><input id="sv-p" class="input mono w-sm" inputmode="numeric" prop:value=move || port.get() on:input=move |e| port.set(event_target_value(&e))/></div>
                            <label class="sw-row"><span class="switch"><input type="checkbox" prop:checked=move || lan.get() on:change=move |e| lan.set(event_target_checked(&e))/><span class="slider"></span></span>
                                <span class="t">{t("Accessible depuis le réseau (--lan)")}<small>{t("Jeton obligatoire : le service refuse de démarrer sans lui.")}</small></span></label></div>
                        <div class="form-grid" style="grid-template-columns:1fr 1fr">
                            <div class="form-row"><label for="sv-a">{t("Compte de service")}" "<span class="opt">{t("(vide = Système local)")}</span></label><input id="sv-a" class="input mono" autocomplete="off" prop:value=move || account.get() on:input=move |e| account.set(event_target_value(&e))/></div>
                            <div class="form-row"><label for="sv-pw">{t("Mot de passe")}</label><input id="sv-pw" class="input" type="password" autocomplete="new-password" prop:value=move || password.get() on:input=move |e| password.set(event_target_value(&e))/></div></div>
                        <div class="note warn"><b>{t("Important sur un DC.")}</b>" "{t("En Système local, le service ne peut interroger que le DC local : les autres remontent « accès refusé / injoignable ». Pour diagnostiquer tous les DC, indiquez un compte qui a déjà les droits d'administration sur les DC. ASK lui accorde le droit « Ouvrir une session en tant que service ». Rien à installer sur les autres DC.")}</div>
                        <p class="muted">{t("L'exécutable est copié dans")}" "<code>"%ProgramData%\\ASK"</code>" ; "{t("une mise à jour arrête le service, recopie puis redémarre. Le mot de passe est conservé par Windows (secrets LSA).")}</p></div>
                    <div class="foot">
                        <Show when=move || !busy.get() fallback=|| busy_btn(t("Opération en cours…"))><button type="button" class="btn btn-primary" disabled=move || !supported() on:click=move |_| install()>{t("Installer / mettre à jour le service")}</button></Show></div></div>
            </div>
        </div>
    }
}

// ═════════════════════════════════════════════ Accès et sécurité

pub fn acces() -> impl IntoView {
    let a = app();
    let tick = RwSignal::new(0u32);
    let id = state::set_interval(move || tick.update(|x| *x += 1), 30_000);
    on_cleanup(move || state::clear_interval(id));
    let refresh = move || {
        spawn_local(async move {
            if let Ok(acc) = api::get::<Access>("/api/access").await {
                app().access.set(Some(acc));
            }
        });
    };
    Effect::new(move |_| {
        tick.track();
        if a.route.get() == "acces" {
            refresh();
        }
    });
    view! {
        <div class="page">
            {page_head("acces", t("Accès et sécurité"), nothing(),
                t("Comment ASK est exposé et ce qu'il accepte de sonder. Ces réglages viennent des variables d'environnement ou du fichier de configuration et sont lus au démarrage : ici, lecture seule.").into_any(), nothing())}
            {move || match a.access.get() {
                None => view! { <div class="panel"><div class="body">{progress(t("Lecture…"), String::new(), 30.0)}</div></div> }.into_any(),
                Some(x) => {
                    let lan = x.lan;
                    let remaining = x.session_remaining_s.map(model::duration_short);
                    view! { <div class="cols-2">
                        <div class="panel"><div class="head">{icon("shield")}<h2>{t("Exposition")}</h2>
                            <span class="right">{if lan { view! { <span class="badge warn">{t("Réseau · jeton")}</span> }.into_any() } else { view! { <span class="badge ok">{t("Local")}</span> }.into_any() }}</span></div>
                            <div class="body"><ul class="spec-list">
                                {row_mono(t("Écoute"), x.listen.clone())}
                                {row(t("Jeton"), if x.token_set { view! { <span class="st ok">{tp("défini ({s})", &[("s", x.token_source.clone())])}</span> }.into_any() } else { view! { <span class={if lan { "st ko" } else { "st plain" }}>{t("aucun")}</span> }.into_any() })}
                                {row(t("Session navigateur"), match remaining { Some(r) => tp("cookie HttpOnly, SameSite=Strict · expire dans {d}", &[("d", r)]), None => if x.token_set { t("cookie HttpOnly, SameSite=Strict") } else { t("sans objet (pas de jeton)") } })}
                                {row(t("Mutations"), t("POST uniquement, en-tête Origin contrôlé"))}
                                {row_mono(t("Noms d'hôte acceptés (ASK_ALLOWED_HOSTS)"), if x.allowed_hosts.is_empty() { t("tous") } else { x.allowed_hosts.join(", ") })}
                            </ul>
                            <div class="note" style="margin-top:12px">{t("Mode")}" "<b>{t("local")}</b>" "{t("(double-clic) : écoute sur 127.0.0.1, sans jeton. Mode")}" "<b>{t("réseau")}</b>" (" <code>"ask serve --lan"</code>") : "{t("jeton obligatoire.")}</div></div>
                            <Show when=move || x.token_set><div class="foot"><button type="button" class="btn btn-outline" on:click=move |_| state::logout()>{icon("logout")}{t("Se déconnecter")}</button></div></Show></div>
                        <div class="panel"><div class="head">{icon("target")}<h2>{t("Périmètre des sondes")}</h2></div>
                            <div class="body"><ul class="spec-list">
                                {row_mono(t("Réseaux autorisés (ASK_ALLOWED_NETS)"), if x.allowed_nets.is_empty() { t("aucune restriction") } else { x.allowed_nets.join(", ") })}
                                {row(t("S'applique à"), t("ping, traceroute, test de port, SNMP, SSH"))}
                                {row_mono(t("Données (ASK_DATA)"), x.data_dir.clone())}
                                {row_mono(t("Configuration (ASK_CONFIG)"), x.config_path.clone())}
                            </ul>
                            <div class="note" style="margin-top:12px">{t("Vide = aucune restriction (poste d'administration). Une cible hors périmètre est refusée avec le message « hors du périmètre autorisé (ASK_ALLOWED_NETS) ».")}</div></div></div>
                    </div> }.into_any()
                }
            }}
        </div>
    }
}

// ═════════════════════════════════════════════ Bases de référence

fn age_text(age: Option<u64>) -> (String, bool) {
    match age {
        None => (t("jamais téléchargée"), true),
        Some(0) => (t("aujourd'hui"), false),
        Some(d) => {
            let date = state::fmt_date(state::now_unix() - d as i64 * 86_400);
            (tp("il y a {n} j ({d})", &[("n", d.to_string()), ("d", date.get(..10).unwrap_or("").to_string())]), d > 45)
        }
    }
}

pub fn bases() -> impl IntoView {
    let geo = RwSignal::new(None::<GeoStatus>);
    let oui = RwSignal::new(None::<OuiStatus>);
    let busy_geo = RwSignal::new(false);
    let busy_oui = RwSignal::new(false);
    let auto_geo = RwSignal::new(false);
    let auto_oui = RwSignal::new(false);
    let started = RwSignal::new(0.0f64);
    let tick = RwSignal::new(0u32);
    let load = move || {
        spawn_local(async move {
            if let Ok(g) = api::get::<GeoStatus>("/api/geoip/status").await {
                geo.set(Some(g));
            }
            if let Ok(o) = api::get::<OuiStatus>("/api/oui/status").await {
                oui.set(Some(o));
            }
            if let Ok(v) = api::get::<Value>("/api/config").await {
                auto_geo.set(v["values"]["geoip_auto"].as_str() == Some("1"));
                auto_oui.set(v["values"]["oui_auto"].as_str() == Some("1"));
            }
        });
    };
    load();
    let update = move |which: &'static str| {
        let busy = if which == "geoip" { busy_geo } else { busy_oui };
        busy.set(true);
        started.set(state::now_ms());
        let id = state::set_interval(move || tick.update(|x| *x += 1), 1000);
        let t0 = state::now_ms();
        let label = if which == "geoip" { t("Géolocalisation IP / AS") } else { t("Constructeurs MAC (OUI)") };
        spawn_local(async move {
            match api::post_ok(&format!("/api/{which}/update"), &json!({})).await {
                Ok(m) => {
                    state::toast("ok", &tp("{b} mise à jour.", &[("b", label.clone())]), &m);
                    state::journal("Bases de référence", which, state::now_ms() - t0, "ok", &m, "");
                }
                Err(e) => {
                    state::toast("err", &tp("{b} : échec de la mise à jour.", &[("b", label.clone())]), &e.message);
                    state::journal("Bases de référence", which, state::now_ms() - t0, "ko", &e.message, "");
                }
            }
            state::clear_interval(id);
            busy.set(false);
            load();
        });
    };
    let set_auto = move |key: &'static str, on: bool, sig: RwSignal<bool>| {
        sig.set(on);
        spawn_local(async move {
            if let Err(e) = api::post_ok("/api/config", &json!({ key: if on { "1" } else { "0" } })).await {
                sig.set(!on);
                state::toast("err", &t("Réglage non enregistré."), &e.message);
            }
        });
    };
    let elapsed = move || {
        tick.track();
        ((state::now_ms() - started.get()) / 1000.0) as u64
    };
    view! {
        <div class="page">
            {page_head("bases", t("Bases de référence"), nothing(),
                t("Bases hors ligne utilisées pour enrichir les résultats. Téléchargées à la demande (ou chaque mois), puis plus aucune requête vers Internet.").into_any(), nothing())}
            <div class="cols-2">
                <div class="panel"><div class="head">{icon("globe")}<h2>{t("Géolocalisation IP / AS")}</h2>
                    <span class="right">{move || geo.get().map(|g| { let (_, old) = age_text(g.age); if g.loc == 0 && g.asn == 0 { view! { <span class="st plain">{t("Absente")}</span> }.into_any() } else if old { view! { <span class="st warn">{t("Ancienne")}</span> }.into_any() } else { view! { <span class="st ok">{t("Présente")}</span> }.into_any() } })}</span></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:14px"><ul class="spec-list">
                        {row(t("Utilisée par"), t("Traceroute (pays, ville, AS, carte)"))}
                        {move || geo.get().map(|g| view! {
                            <li><span class="k">{t("Contenu")}</span><span class="v tnum">{tp("{a} AS · {l} plages", &[("a", int(g.asn as i64)), ("l", int(g.loc as i64))])}</span></li>
                            <li><span class="k">{t("Mise à jour")}</span><span class={if age_text(g.age).1 { "v warn-t" } else { "v" }}>{age_text(g.age).0}</span></li> })}
                        <li><span class="k">{t("Source")}</span><span class="v">"DB-IP Lite (CC-BY 4.0)"</span></li></ul>
                        <Show when=move || busy_geo.get()>{move || view! { <div>{progress(t("Téléchargement"), format!("{} s", elapsed()), ((elapsed() as f64) * 100.0 / 120.0).min(95.0))}</div> }}</Show>
                        <label class="sw-row"><span class="switch"><input type="checkbox" prop:checked=move || auto_geo.get() on:change=move |e| set_auto("geoip_auto", event_target_checked(&e), auto_geo)/><span class="slider"></span></span>{t("Mise à jour automatique mensuelle")}</label></div>
                    <div class="foot">{move || if busy_geo.get() { view! { <button type="button" class="btn btn-outline" disabled>{icon_cls("refresh", "ico spin")}{t("Téléchargement… (1 à 2 min)")}</button> }.into_any() }
                        else { view! { <button type="button" class="btn btn-outline" on:click=move |_| update("geoip")>{icon("download")}{t("Mettre à jour maintenant")}</button> }.into_any() }}</div></div>
                <div class="panel"><div class="head">{icon("db")}<h2>{t("Constructeurs MAC (OUI)")}</h2>
                    <span class="right">{move || oui.get().map(|o| { let (_, old) = age_text(o.age); if o.count == 0 { view! { <span class="st plain">{t("Absente")}</span> }.into_any() } else if old { view! { <span class="st warn">{t("Ancienne")}</span> }.into_any() } else { view! { <span class="st ok">{t("Présente")}</span> }.into_any() } })}</span></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:14px"><ul class="spec-list">
                        {row(t("Utilisée par"), t("Boucle réseau, DHCP pirate, voisins, Trouver un port"))}
                        {move || oui.get().map(|o| view! {
                            <li><span class="k">{t("Contenu")}</span><span class="v tnum">{tp("{n} préfixes", &[("n", int(o.count as i64))])}</span></li>
                            <li><span class="k">{t("Mise à jour")}</span><span class={if age_text(o.age).1 { "v warn-t" } else { "v" }}>{age_text(o.age).0}</span></li> })}
                        <li><span class="k">{t("Source")}</span><span class="v">{t("fichier manuf de Wireshark")}</span></li></ul>
                        <Show when=move || busy_oui.get()>{move || view! { <div>{progress(t("Téléchargement"), format!("{} s", elapsed()), ((elapsed() as f64) * 100.0 / 30.0).min(95.0))}</div> }}</Show>
                        <label class="sw-row"><span class="switch"><input type="checkbox" prop:checked=move || auto_oui.get() on:change=move |e| set_auto("oui_auto", event_target_checked(&e), auto_oui)/><span class="slider"></span></span>{t("Mise à jour automatique mensuelle")}</label></div>
                    <div class="foot">{move || if busy_oui.get() { view! { <button type="button" class="btn btn-outline" disabled>{icon_cls("refresh", "ico spin")}{t("Téléchargement…")}</button> }.into_any() }
                        else { view! { <button type="button" class="btn btn-outline" on:click=move |_| update("oui")>{icon("download")}{t("Mettre à jour maintenant")}</button> }.into_any() }}</div></div>
            </div>
        </div>
    }
}

// ═════════════════════════════════════════════ Préférences

fn lang_choice() -> impl IntoView {
    let cur = i18n::lang().code();
    view! {
        <div class="lang-choice" role="group" aria-label=t("Langue")>
            <button type="button" aria-pressed=(cur == "fr").to_string() lang="fr" on:click=move |_| if cur != "fr" { state::set_language("fr") }>"Français"<small>"Interface en français"</small></button>
            <button type="button" aria-pressed=(cur == "en").to_string() lang="en" on:click=move |_| if cur != "en" { state::set_language("en") }>"English"<small>"English interface"</small></button>
        </div>
    }
}

fn theme_choice() -> impl IntoView {
    let a = app();
    let opt = move |id: &'static str, title: String, sub: String| {
        view! {
            <button type="button" aria-pressed=move || (a.theme.get() == id).to_string() on:click=move |_| state::set_theme(id)>{title}<small>{sub}</small></button>
        }
    };
    view! {
        <div class="lang-choice theme-choice" role="group" aria-label=t("Thème")>
            {opt("systeme", t("Système"), t("Suit le réglage clair / sombre du poste"))}
            {opt("clair", t("Clair"), t("Fond clair"))}
            {opt("sombre", t("Sombre"), t("Fond sombre"))}
        </div>
    }
}

pub fn general() -> impl IntoView {
    let a = app();
    let counts = RwSignal::new((0usize, 0usize, 0usize, 0usize));
    let recount = move || {
        let ping = state::ls_json::<Vec<Value>>("ask.ping.targets").map(|v| v.len()).unwrap_or(0);
        let routes = state::ls_json::<serde_json::Map<String, Value>>("ask.trace.routes").map(|v| v.len()).unwrap_or(0);
        let sets = state::ls_json::<serde_json::Map<String, Value>>("ask.switch.sets").map(|v| v.len()).unwrap_or(0);
        let devs = state::ls_json::<Vec<Value>>("ask.netmap.devices").map(|v| v.len()).unwrap_or(0);
        counts.set((ping, routes, sets, devs));
    };
    recount();
    Effect::new(move |_| {
        if a.route.get() == "general" {
            recount();
        }
    });
    let clear = move || {
        state::confirm(
            state::Confirm { id: 0, kind: "danger", icon: "trash", title: t("Effacer les données de ce navigateur ?"),
                body: vec![t("Cibles ping et rôles, signatures de route, jeux de switchs, appareils de la carte et champs mémorisés sont supprimés de ce navigateur. Rien n'est supprimé sur le serveur (configuration, journal).")],
                note: String::new(), cmd: String::new(), ok_label: t("Effacer"), check: None },
            move |_| {
                if let Some(st) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
                    let n = st.length().unwrap_or(0);
                    let keys: Vec<String> = (0..n).filter_map(|i| st.key(i).ok().flatten()).filter(|k| k.starts_with("ask.") && k != i18n::LANG_KEY && k != state::THEME_KEY && k != "ask.experimental" && k != "ask.collapsed").collect();
                    for k in keys {
                        let _ = st.remove_item(&k);
                    }
                }
                state::toast("ok", &t("Données du navigateur effacées."), &t("La page va se recharger."));
                state::set_timeout(|| { if let Some(w) = web_sys::window() { let _ = w.location().reload(); } }, 900);
            },
        );
    };
    view! {
        <div class="page">
            {page_head("general", t("Préférences"), nothing(), t("Réglages de l'interface sur ce poste.").into_any(), nothing())}
            <div class="cols-2">
                <div class="panel"><div class="head">{icon_cls("flask", "ico-violet")}<h2>{t("Fonctions expérimentales")}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:10px">
                        <label class="sw-row"><span class="switch"><input type="checkbox" prop:checked=move || a.experimental.get() on:change=move |e| { let on = event_target_checked(&e); a.experimental.set(on); state::ls_set("ask.experimental", if on { "1" } else { "0" }); }/><span class="slider"></span></span>
                            <span class="t">{t("Afficher les fonctions expérimentales")}<small>{t("DHCP pirate, Trouver un port, Santé des ports, Spanning-tree, Déploiement Ansible.")}</small></span></label>
                        <div class="note warn">{t("Peu testées sur matériel réel : à valider avant de vous y fier.")}</div></div></div>
                <div class="panel"><div class="head">{icon("globe")}<h2>{t("Langue de l'interface")}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:10px">{lang_choice()}
                        <span class="muted">{t("Changer de langue recharge l'interface. Les sorties des commandes (repadmin, dcdiag…) restent dans la langue du système.")}</span></div></div>
                <div class="panel"><div class="head">{icon("sun")}<h2>{t("Thème")}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:10px">{theme_choice()}
                        <span class="muted">{t("Gardé dans ce navigateur. « Système » suit le réglage du poste, même en cours d'utilisation.")}</span></div></div>
                <div class="panel"><div class="head">{icon("db")}<h2>{t("Données de ce navigateur")}</h2></div>
                    <div class="body"><ul class="spec-list">
                        {move || { let (p, r, s, d) = counts.get(); view! {
                            {row(t("Cibles ping et rôles"), tp("{n} cibles", &[("n", p.to_string())]))}
                            {row(t("Signatures de route (détection de changement)"), tp("{n} destinations", &[("n", r.to_string())]))}
                            {row(t("Jeux de switchs SNMP"), s.to_string())}
                            {row(t("Appareils de la carte LLDP / CDP"), d.to_string())}
                        } }}
                    </ul></div>
                    <div class="foot"><button type="button" class="btn btn-danger" on:click=move |_| clear()>{t("Effacer")}</button></div></div>
            </div>
        </div>
    }
}

// ═════════════════════════════════════════════ À propos

pub const SOURCE_URL: &str = "https://github.com/komavil/ask";

pub fn apropos() -> impl IntoView {
    let a = app();
    view! {
        <div class="page">
            <div class="page-head"><div><h1>{t("À propos")}</h1></div></div>
            <div class="cols-2 about-cols">
                <div class="panel"><div class="body" style="display:flex;flex-direction:column;gap:16px">
                    <div class="ap-head"><span class="logo"><img class="logo-sombre" src="/ask-sombre.svg" alt=""/><img class="logo-clair" src="/ask-clair.svg" alt=""/></span><div>
                        <div class="ap-name">"ASK"<span class="ap-ver">{move || a.version.with(|v| v.version.clone())}</span></div>
                        <div class="muted" style="font-size:13px">{t("Admin Survival Kit — boîte à outils d'administration réseau et Active Directory, en un seul exécutable pour Windows et Linux, sans installation.")}</div></div></div>
                    <div>
                        <div class="ap-slogan" lang="fr"><em>"L'intelligence artificielle est formidable, ne lui faites pas confiance."</em><span>"ASK a été écrit avec l'aide d'une IA : malgré tous ses talents, elle se trompe parfois, exactement comme les humains. Vérifiez vos sauvegardes 😊"</span></div>
                        <div class="ap-slogan" lang="en"><em>"Artificial intelligence is amazing — don't trust it."</em><span>"ASK was written with the help of an AI: for all its talents, it sometimes gets things wrong, exactly like humans do. Check your backups 😊"</span></div></div>
                    <ul class="spec-list">
                        {move || row_mono(t("Version"), a.version.with(|v| if v.version.is_empty() { String::new() } else { format!("{} ({} · {})", v.version, v.arch, v.os) }))}
                        {row(t("Auteur"), "Gregory Roche")}
                        {row(t("Licence"), "AGPL-3.0-or-later")}
                        {row(t("Code source"), view! { <a class="ext" href=SOURCE_URL target="_blank" rel="noopener noreferrer">"GitHub "{icon_cls("ext", "ico-sm")}</a> })}
                        {row(t("Données"), t("Tout reste sur ce poste. Seules les mises à jour (bases, version) contactent Internet."))}
                    </ul></div></div>
                <div class="stack">
                    <div class="panel"><div class="head">{icon("download")}<h2>{t("Mises à jour")}</h2></div>
                        <div class="body" style="display:flex;flex-direction:column;gap:12px">
                            {move || match a.update.get() {
                                Some(u) => {
                                    let h = maj::headline(&u);
                                    let cls = match h.sev { "ok" => "st ok", "warn" => "st warn", "ko" => "st ko", "run" => "st run", "info" => "st info", _ => "st plain" };
                                    let auto = match u.consent.as_str() { "auto" => t("Recherche automatique : activée."), "manual" => t("Recherche automatique : désactivée."), _ => t("Recherche automatique : pas encore choisie.") };
                                    view! { <div><span class=cls>{h.title}</span></div><span class="muted">{auto}</span> }.into_any()
                                }
                                None => view! { <div><span class="st plain">{t("Lecture…")}</span></div> }.into_any(),
                            }}
                            <div class="form-actions"><a class="btn btn-outline" href="#/maj">{icon("download")}{t("Ouvrir la mise à jour")}</a></div></div></div>
                    <div class="panel"><div class="head">{icon("globe")}<h2>{t("Langue de l'interface")}</h2></div>
                        <div class="body" style="display:flex;flex-direction:column;gap:10px">{lang_choice()}<span class="muted">{t("Changer de langue recharge l'interface.")}</span></div></div>
                </div>
            </div>
        </div>
    }
}
