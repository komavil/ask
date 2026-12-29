// SPDX-License-Identifier: AGPL-3.0-or-later
//! Vue d'ensemble : recherche universelle (outil, IP, nom, MAC, DC), indicateurs des dernières vérifications
//! et raccourcis vers chaque outil, groupés par domaine.

use super::common::{icon, icon_cls};
use crate::api;
use crate::i18n::{t, tp};
use crate::model::{classify, fold, Query, SchedStatus};
use crate::state::{self, app, Nav};
use leptos::prelude::*;
use leptos::task::spawn_local;

#[derive(Clone, PartialEq)]
struct Sugg {
    icon: &'static str,
    label: String,
    hint: String,
    view: &'static str,
    value: String,
}

fn suggestions(q: &str) -> (String, Vec<Sugg>) {
    let s = |icon, label: &str, hint: String, view, value: &str| Sugg { icon, label: t(label), hint, view, value: value.to_string() };
    match classify(q) {
        Query::Empty => (String::new(), vec![]),
        Query::Ip(v) | Query::Host(v) => (
            v.clone(),
            vec![
                s("pulse", "Pinger", t("ajoute la cible à la surveillance"), "ping", &v),
                s("route", "Traceroute", String::new(), "trace", &v),
                s("plug", "Tester des ports", String::new(), "port", &v),
                s("globe", "Résolution DNS", String::new(), "dns", &v),
            ],
        ),
        Query::Mac(m) => (m.clone(), vec![s("target", "Trouver un port", t("localise la MAC sur les switchs"), "findport", &m)]),
        Query::Dc(v) => (
            v.clone(),
            vec![
                s("sync", "Réplication", t("état de réplication des DC"), "repl", &v),
                s("wrench", "Réparation", String::new(), "reparer", &v),
                s("pulse", "Pinger", String::new(), "ping", &v),
                s("plug", "Tester des ports", t("ports AD du DC"), "port", &v),
            ],
        ),
        Query::Text(q) => {
            let f = fold(&q);
            let list = state::NAV
                .iter()
                .filter_map(|n| match n {
                    Nav::Item(i) if fold(&t(i.label)).contains(&f) || fold(i.label).contains(&f) || fold(i.id).contains(&f) => {
                        Some(Sugg { icon: i.icon, label: t(i.label), hint: t(state::nav_group(i.id)), view: i.id, value: String::new() })
                    }
                    _ => None,
                })
                .take(8)
                .collect();
            (String::new(), list)
        }
    }
}

fn open(s: &Sugg) {
    let a = app();
    if !s.value.is_empty() {
        a.handoff.set(Some((s.view, s.value.clone())));
    }
    state::go(s.view);
}

pub fn view() -> impl IntoView {
    let a = app();
    let q = RwSignal::new(String::new());
    let sel = RwSignal::new(0usize);
    let sched = RwSignal::new(None::<SchedStatus>);
    let mail_to = RwSignal::new(String::new());
    let refresh = move || {
        spawn_local(async move {
            if let Ok(s) = api::get::<SchedStatus>("/api/scheduler/status").await {
                sched.set(Some(s));
            }
            if let Ok(c) = api::get::<serde_json::Value>("/api/config").await {
                mail_to.set(c["values"]["to"].as_str().unwrap_or("").to_string());
            }
            app().updated_at.set(state::now_hms());
        });
    };
    refresh();
    let list = Memo::new(move |_| suggestions(&q.get()));
    let on_key = move |e: leptos::ev::KeyboardEvent| {
        let n = list.with(|l| l.1.len());
        match e.key().as_str() {
            "ArrowDown" if n > 0 => {
                e.prevent_default();
                sel.update(|s| *s = (*s + 1) % n);
            }
            "ArrowUp" if n > 0 => {
                e.prevent_default();
                sel.update(|s| *s = (*s + n - 1) % n);
            }
            "Enter" => {
                if let Some(s) = list.with(|l| l.1.get(sel.get_untracked()).cloned()) {
                    q.set(String::new());
                    open(&s);
                }
            }
            "Escape" => q.set(String::new()),
            _ => {}
        }
    };
    let kpi = move |tool: &'static str| state::summary(tool);
    view! {
        <div class="page">
            <div class="home-search">
                <label class="box" for="home-q">{icon("search")}
                    <input id="home-q" aria-describedby="home-hint" autocomplete="off" spellcheck="false" aria-label=t("Rechercher")
                        role="combobox" aria-expanded=move || (!list.with(|l| l.1.is_empty())).to_string() aria-controls="home-sugg"
                        prop:value=move || q.get() on:input=move |e| { q.set(event_target_value(&e)); sel.set(0); } on:keydown=on_key/>
                    <Show when=move || q.get().is_empty()><span class="lbl-in">{t("Rechercher un outil, ou saisir une IP, un nom d'hôte, une MAC")}</span></Show>
                </label>
                <Show when=move || !list.with(|l| l.1.is_empty())>
                    <div class="suggest" id="home-sugg" role="listbox">
                        {move || {
                            let (head, items) = list.get();
                            view! {
                                {(!head.is_empty()).then(|| view! { <div class="label-upper" style="padding:8px 14px 4px">{head.clone()}</div> })}
                                {items.into_iter().enumerate().map(|(i, s)| {
                                    let s2 = s.clone();
                                    view! {
                                        <a href=format!("#/{}", s.view) role="option" aria-selected=move || (sel.get() == i).to_string()
                                            style={move || if sel.get() == i { "background:var(--sel);box-shadow:inset 3px 0 0 var(--cyan)" } else { "background:transparent;box-shadow:none" }}
                                            on:click=move |e| { e.prevent_default(); q.set(String::new()); open(&s2); }>
                                            {icon(s.icon)}{s.label.clone()}{(!s.hint.is_empty()).then(|| view! { <span class="muted">{s.hint.clone()}</span> })}
                                        </a>
                                    }
                                }).collect_view()}
                            }
                        }}
                    </div>
                </Show>
                <div class="hint" id="home-hint">{t("Une IP ou un nom propose Ping, Traceroute, Test de port et DNS ; une MAC propose « Trouver un port » ; un nom de DC ouvre la Réplication.")}</div>
            </div>
            <div class="page-head"><div><h1>{t("Vue d'ensemble")}</h1><div class="sub">{t("État des dernières vérifications sur ce poste et raccourcis vers chaque outil.")}</div></div>
                <div class="actions"><span class="muted">{move || tp("Mis à jour à {h}", &[("h", a.updated_at.get())])}</span>
                    <button type="button" class="btn btn-outline btn-sm" on:click=move |_| refresh()>{icon("refresh")}<span>{t("Actualiser")}</span></button></div></div>

            <div class="kpi-row" style="margin-bottom:18px">
                {move || {
                    let p = kpi("ping");
                    let (big, cls, sub) = match &p {
                        Some(s) => (s.badge.to_string(), if s.badge > 0 { "ko" } else { "ok" }, s.text.clone()),
                        None => ("—".to_string(), "", t("aucune surveillance en cours")),
                    };
                    view! { <a class="kpi" href="#/ping"><span class="k">{t("Surveillance ping")}</span><span class=format!("big {cls}")>{big}</span><span class="sub">{sub}</span></a> }
                }}
                {move || {
                    let p = kpi("repl");
                    let (big, cls, sub) = match &p {
                        Some(s) => (s.badge.to_string(), if s.badge > 0 { "ko" } else { "ok" }, s.text.clone()),
                        None => ("—".to_string(), "", t("pas encore analysée")),
                    };
                    view! { <a class="kpi" href="#/repl"><span class="k">{t("Réplication AD")}</span><span class=format!("big {cls}")>{big}</span><span class="sub">{sub}</span></a> }
                }}
                {move || {
                    let p = kpi("diag");
                    let (big, cls, sub) = match &p {
                        Some(s) => (s.badge.to_string(), if s.badge > 0 { "warn" } else { "ok" }, s.text.clone()),
                        None => ("—".to_string(), "", t("diagnostic pas encore lancé")),
                    };
                    view! { <a class="kpi" href="#/diag"><span class="k">{t("Causes détectées")}</span><span class=format!("big {cls}")>{big}</span><span class="sub">{sub}</span></a> }
                }}
                {move || {
                    let p = kpi("boucle");
                    let (big, cls, sub) = match &p {
                        Some(s) => (s.badge.to_string(), if s.badge > 0 { "ko" } else { "ok" }, s.text.clone()),
                        None => ("—".to_string(), "", t("sonde pas encore lancée")),
                    };
                    view! { <a class="kpi" href="#/boucle"><span class="k">{t("Boucle réseau")}</span><span class=format!("big {cls}")>{big}</span><span class="sub">{sub}</span></a> }
                }}
                {move || {
                    let next = sched.get().map(|s| s.next_digest).unwrap_or(0);
                    let to = mail_to.get();
                    let big = if next > 0 { state::fmt_ts(next).split(' ').nth(1).unwrap_or("").chars().take(5).collect::<String>() } else { "—".into() };
                    let sub = if to.is_empty() { t("aucun destinataire configuré") } else { tp("email à {to}", &[("to", to)]) };
                    view! { <a class="kpi" href="#/synthese"><span class="k">{t("Prochaine synthèse")}</span><span class="big">{big}</span><span class="sub">{sub}</span></a> }
                }}
            </div>

            <div class="home-grid">
                {domain("pulse", "ico-magenta", "Réseau", "", &["ping", "trace", "port", "dns"])}
                {domain("switch", "ico-green", "Commutation", "", &["boucle", "dhcp", "findport", "sante", "stp"])}
                {domain("radar", "ico-cyan", "Découverte", "", &["snmp", "carte", "iface", "partage"])}
                {domain("users", "ico-violet", "Active Directory", "ad", &["repl", "diag", "objets", "reparer"])}
            </div>
        </div>
    }
}

fn domain(ico: &'static str, cls: &'static str, title: &'static str, right: &'static str, ids: &'static [&'static str]) -> impl IntoView {
    let a = app();
    view! {
        <div class="panel domain"><div class="head">{icon_cls(ico, cls)}<h2>{t(title)}</h2>
            {(right == "ad").then(|| view! { <span class="right">{move || state::summary("ad-info").map(|s| s.text).unwrap_or_default()}</span> })}</div>
            <div class="body tight"><div class="links-2">
                {ids.iter().map(|&id| {
                    let it = state::nav_item(id).expect("vue connue");
                    let exp = it.exp;
                    view! {
                        <a class="tool-link" href=format!("#/{id}") style:display={move || if exp && !a.experimental.get() { "none" } else { "" }}>
                            {icon(it.icon)}<span>{t(it.label)}</span>
                            {move || match state::summary(id) {
                                Some(s) if !s.text.is_empty() => view! { <span class="r"><span class=format!("st {}", s.sev)>{short(id, &s)}</span></span> }.into_any(),
                                _ => view! { <span class="r muted">"—"</span> }.into_any(),
                            }}
                        </a>
                    }
                }).collect_view()}
            </div></div>
        </div>
    }
}

/// Texte court d'un outil sur l'accueil (la version longue va dans les indicateurs).
fn short(id: &str, s: &state::Summary) -> String {
    let key = match id {
        "ping" => "ping-short",
        "repl" => "repl-short",
        "diag" => "diag-short",
        _ => return s.text.clone(),
    };
    state::summary(key).map(|x| x.text).unwrap_or_else(|| s.text.clone())
}
