// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rapports : synthèse par email (SMTP, cadence, tests surveillés) et journal des exécutions.

use super::common::*;
use crate::api;
use crate::i18n::{int, lang, t, tp};
use crate::model::{self, JournalEntry, SchedStatus};
use crate::state;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

// ═════════════════════════════════════════════ Synthèse par email

/// (clé de section, libellé, cible, groupe, cadence par défaut en s, nouveau ?)
const TESTS: &[(&str, &str, &str, &str, u64, bool)] = &[
    ("ping", "Surveillance ping", "ping", "Réseau", 300, false),
    ("trace", "Traceroute", "trace", "Réseau", 600, false),
    ("port", "Test de port", "port", "Réseau", 300, false),
    ("adrepl", "État de réplication", "dc", "Active Directory", 3600, false),
    ("diag", "Diagnostic des causes", "dc", "Active Directory", 86400, false),
    ("addiff", "Objets / DNS / DHCP non synchronisés", "objets", "Active Directory", 86400, false),
    ("loop", "Sonde de boucle", "loop", "Commutation", 900, true),
];

const CADENCES: &[u64] = &[60, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400];

fn cadence_label(s: u64) -> String {
    if s < 3600 {
        format!("{} min", s / 60)
    } else {
        format!("{} h", s / 3600)
    }
}

fn rel_time(ts: i64) -> String {
    if ts <= 0 {
        return t("jamais");
    }
    let f = state::fmt_ts(ts);
    let (day, hm) = (f.get(..5).unwrap_or("").to_string(), f.get(6..11).unwrap_or("").to_string());
    let day_of = |x: i64| state::fmt_ts(x).get(..5).unwrap_or("").to_string();
    let now = state::now_unix();
    if day == day_of(now) {
        tp("aujourd'hui {h}", &[("h", hm)])
    } else if day == day_of(now - 86400) {
        tp("hier {h}", &[("h", hm)])
    } else if day == day_of(now + 86400) {
        tp("demain {h}", &[("h", hm)])
    } else {
        format!("{day} {hm}")
    }
}

pub fn synthese() -> impl IntoView {
    let vals = RwSignal::new(BTreeMap::<String, String>::new());
    let pass = RwSignal::new(String::new());
    let pass_set = RwSignal::new(false);
    let status = RwSignal::new(None::<SchedStatus>);
    let busy = RwSignal::new(false);
    let testing = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let dirty = RwSignal::new(false);
    let load = move || {
        spawn_local(async move {
            match api::get::<Value>("/api/config").await {
                Ok(v) => {
                    let mut m = BTreeMap::new();
                    if let Some(o) = v["values"].as_object() {
                        for (k, x) in o {
                            if let Some(s) = x.as_str() {
                                m.insert(k.clone(), s.to_string());
                            }
                        }
                        pass_set.set(o.get("pass_set").and_then(Value::as_bool).unwrap_or(false));
                    }
                    vals.set(m);
                    dirty.set(false);
                }
                Err(e) => err.set(Some(e.message)),
            }
            if let Ok(s) = api::get::<SchedStatus>("/api/scheduler/status").await {
                status.set(Some(s));
            }
        });
    };
    load();
    let get = move |k: &str, d: &str| vals.with(|m| m.get(k).cloned().unwrap_or_else(|| d.to_string()));
    let set = move |k: &str, v: String| {
        vals.update(|m| {
            m.insert(k.to_string(), v);
        });
        dirty.set(true);
    };
    let save = move |then_test: bool| {
        busy.set(true);
        let mut body = Map::new();
        for k in ["smtp", "smtp_port", "ssl", "from", "to", "user", "mail_subject", "mail_lang", "mail_enabled", "mail_on_problem", "mail_every_hours"] {
            body.insert(k.into(), json!(get(k, if k == "mail_lang" { lang().code() } else { "" })));
        }
        for (k, _, _, _, def, _) in TESTS {
            body.insert(format!("s_{k}"), json!(get(&format!("s_{k}"), "0")));
            body.insert(format!("s_{k}_int"), json!(get(&format!("s_{k}_int"), &def.to_string())));
        }
        if !pass.get_untracked().is_empty() {
            body.insert("pass".into(), json!(pass.get_untracked()));
        }
        // Cibles de la page Ping et hôte / ports de la page Test de port : reprises par le planificateur.
        #[derive(serde::Deserialize)]
        struct Saved {
            host: String,
        }
        let targets: Vec<Saved> = state::ls_json("ask.ping.targets").unwrap_or_default();
        body.insert("ping_targets".into(), json!(targets.iter().map(|s| s.host.clone()).collect::<Vec<_>>().join(", ")));
        if let Some(h) = state::ls_get("ask.port.host") {
            body.insert("port_host".into(), json!(h));
        }
        if let Some(p) = state::ls_get("ask.port.ports") {
            body.insert("s_port_port".into(), json!(p));
        }
        let body = Value::Object(body);
        spawn_local(async move {
            match api::post_ok("/api/config", &body).await {
                Ok(_) => {
                    pass.set(String::new());
                    dirty.set(false);
                    if !then_test {
                        state::toast("ok", &t("Réglages enregistrés."), "");
                    }
                    load();
                    if then_test {
                        testing.set(true);
                        match api::post_ok("/api/config/test", &json!({})).await {
                            Ok(_) => state::toast("ok", &t("Email de test envoyé."), &tp("Destinataire : {to}", &[("to", get("to", ""))])),
                            Err(e) => state::toast("err", &t("Échec de l'envoi."), &e.message),
                        }
                        testing.set(false);
                    }
                }
                Err(e) => state::toast("err", &t("Réglages non enregistrés."), &e.message),
            }
            busy.set(false);
        });
    };
    let text = move |id: &'static str, key: &'static str, label: String, mono: bool| {
        view! { <div class="form-row"><label for=id>{label}</label><input id=id class={if mono { "input mono" } else { "input" }} autocomplete="off" spellcheck="false" prop:value=move || get(key, "") on:input=move |e| set(key, event_target_value(&e))/></div> }
    };
    let sw = move |key: &'static str, d: &'static str| {
        view! { <input type="checkbox" prop:checked=move || get(key, d) == "1" on:change=move |e| set(key, if event_target_checked(&e) { "1".into() } else { "0".into() })/> }
    };
    let ping_n = move || state::ls_json::<Vec<Value>>("ask.ping.targets").map(|v| v.len()).unwrap_or(0);
    view! {
        <div class="page">
            {page_head("synthese", t("Synthèse par email"), nothing(),
                t("Surveillance en arrière-plan : chaque test tourne à sa cadence ; un résumé part périodiquement et une alerte dès qu'un problème apparaît. Fonctionne aussi en mode service.").into_any(),
                view! { <label class="sw-row" style="min-height:0"><span class="switch">{sw("mail_enabled", "0")}<span class="slider"></span></span>{t("Envoi automatique activé")}</label> }.into_any())}
            {move || err.get().map(|m| view! { <div style="margin-bottom:18px">{err_note(m)}</div> })}
            <div class="cols-2 synth-grid">
                <div class="stack">
                    <div class="panel"><div class="head">{icon("mail")}<h2>{t("Serveur SMTP")}</h2></div><div class="body">
                        <div class="form-grid" style="grid-template-columns:1fr 110px 110px">
                            {text("m-s", "smtp", t("Serveur"), true)}
                            {text("m-p", "smtp_port", t("Port"), true)}
                            <div class="form-row"><span class="lbl">{t("Chiffrement")}</span><label class="check" style="min-height:var(--tap)">{sw("ssl", "1")}"SSL/TLS"</label></div></div>
                        <div class="form-grid" style="grid-template-columns:1fr 1fr;margin-top:14px">
                            <div class="form-row"><label for="m-u">{t("Utilisateur")}" "<span class="opt">{t("(si authentification)")}</span></label><input id="m-u" class="input mono" autocomplete="off" prop:value=move || get("user", "") on:input=move |e| set("user", event_target_value(&e))/></div>
                            <div class="form-row"><label for="m-pw">{t("Mot de passe")}</label><input id="m-pw" class="input" type="password" autocomplete="new-password" prop:value=move || pass.get() on:input=move |e| { pass.set(event_target_value(&e)); dirty.set(true); }/>
                                <span class="aide">{move || if pass_set.get() { t("Défini. Laisser vide pour ne pas le changer ; jamais réaffiché.") } else { t("Aucun mot de passe enregistré.") }}</span></div>
                            {text("m-f", "from", t("De"), true)}
                            <div class="form-row"><label for="m-t">{t("À")}</label><input id="m-t" class="input mono" autocomplete="off" prop:value=move || get("to", "") on:input=move |e| set("to", event_target_value(&e))/><span class="aide">{t("Plusieurs adresses séparées par des virgules.")}</span></div>
                            <div class="form-row wide"><label for="m-o">{t("Objet de l'email")}" "<span class="opt">{t("(facultatif)")}</span></label><input id="m-o" class="input" autocomplete="off" prop:value=move || get("mail_subject", "") on:input=move |e| set("mail_subject", event_target_value(&e))/>
                                <span class="aide">{t("Vide = généré, ex. « [ASK] srv-app-01 — 2 problème(s) ».")}</span></div>
                            <div class="form-row"><label for="m-l">{t("Langue de l'email")}</label>
                                <select id="m-l" class="input w-sm" on:change=move |e| set("mail_lang", event_target_value(&e))>
                                    {[("fr", "Français"), ("en", "English")].into_iter().map(|(c, n)| view! { <option value=c selected=move || get("mail_lang", lang().code()) == c>{n}</option> }).collect_view()}
                                </select></div></div></div></div>
                    <div class="panel"><div class="head">{icon("clock")}<h2>{t("Envoi")}</h2></div><div class="body" style="display:flex;flex-direction:column;gap:12px">
                        <div class="form-line"><div class="form-row"><label for="m-e">{t("Résumé toutes les")}</label>
                            <select id="m-e" class="input w-sm" on:change=move |e| set("mail_every_hours", event_target_value(&e))>
                                {[1u32, 2, 4, 6, 12, 24, 48].into_iter().map(|h| view! { <option value=h.to_string() selected=move || get("mail_every_hours", "24") == h.to_string()>{format!("{h} h")}</option> }).collect_view()}
                            </select></div>
                            <label class="check">{sw("mail_on_problem", "1")}{t("Alerte immédiate dès qu'un problème est détecté")}</label></div>
                        <ul class="spec-list">
                            {move || status.get().map(|s| view! {
                                <li><span class="k">{t("Dernier envoi")}</span><span class="v">{if s.last_digest > 0 {
                                    view! { <span class={if s.last_digest_problems > 0 { "st ko" } else { "st ok" }}>{format!("{} · {}", rel_time(s.last_digest), if s.last_digest_problems > 0 { tp("{n} problème(s)", &[("n", s.last_digest_problems.to_string())]) } else { t("tout est OK") })}</span> }.into_any()
                                } else { view! { <span class="muted">{t("jamais")}</span> }.into_any() }}</span></li>
                                <li><span class="k">{t("Dernière alerte")}</span><span class="v">{if s.last_alert > 0 { view! { <span class="st ko">{format!("{} · {}", rel_time(s.last_alert), s.last_alert_subject)}</span> }.into_any() } else { view! { <span class="muted">{t("aucune")}</span> }.into_any() }}</span></li>
                                <li><span class="k">{t("Prochain résumé")}</span><span class="v">{if get("mail_enabled", "0") == "1" && s.next_digest > 0 { rel_time(s.next_digest) } else { t("envoi automatique désactivé") }}</span></li>
                            })}
                        </ul></div></div>
                </div>
                <div class="panel"><div class="head">{icon("list")}<h2>{t("Tests surveillés")}</h2><span class="right">{t("cadence = fréquence d'exécution du test")}</span></div>
                    <div class="body flush table-wrap"><table class="tbl">
                        <thead><tr><th style="width:40px"></th><th>{t("Test")}</th><th>{t("Cible")}</th><th>{t("Cadence")}</th><th>{t("Dernier résultat")}</th></tr></thead><tbody>
                        {let mut last_group = ""; TESTS.iter().map(move |(k, label, target, group, def, new)| {
                            let head = (*group != last_group).then(|| view! { <tr><td colspan="5" class="label-upper" style="background:var(--panel-2)">{t(group)}</td></tr> });
                            last_group = group;
                            let on_key = format!("s_{k}");
                            let on_key2 = on_key.clone();
                            let int_key = format!("s_{k}_int");
                            let int_key2 = int_key.clone();
                            let sk = k.to_string();
                            let target_view = match *target {
                                "ping" => view! { <span class="muted">{move || tp("{n} cibles de la page Ping", &[("n", ping_n().to_string())])}</span> }.into_any(),
                                "trace" => view! { <span class="muted">{t("cibles Internet de Ping")}</span> }.into_any(),
                                "port" => view! { <span class="mono">{state::ls_get("ask.port.host").unwrap_or_else(|| "—".into())}</span><span class="sub">{state::ls_get("ask.port.ports").unwrap_or_default()}</span> }.into_any(),
                                "dc" => view! { <span class="muted">{t("tous les DC")}</span> }.into_any(),
                                "objets" => view! { <span class="muted">{t("tous les objets")}</span> }.into_any(),
                                _ => view! { <span class="muted">{t("domaine de diffusion local")}</span> }.into_any(),
                            };
                            view! {
                                {head}
                                <tr><td><input type="checkbox" aria-label=t(label) style="width:18px;height:18px;accent-color:var(--btn)" prop:checked=move || get(&on_key, "0") == "1" on:change=move |e| set(&on_key2, if event_target_checked(&e) { "1".into() } else { "0".into() })/></td>
                                    <td>{t(label)}{new.then(|| view! { " "{badge_new()} })}</td><td>{target_view}</td>
                                    <td><select class="input w-sm" style="min-height:30px" aria-label=t("Cadence") on:change=move |e| set(&int_key2, event_target_value(&e))>
                                        {let ik = int_key.clone(); CADENCES.iter().map(move |c| { let ik = ik.clone(); view! { <option value=c.to_string() selected=move || get(&ik, &def.to_string()) == c.to_string()>{cadence_label(*c)}</option> } }).collect_view()}
                                    </select></td>
                                    <td>{move || {
                                        let on = get(&format!("s_{sk}"), "0") == "1";
                                        let st = status.with(|s| s.as_ref().and_then(|s| s.sections.get(&sk).cloned()));
                                        match (on, st) {
                                            (false, _) => view! { <span class="muted">{t("non surveillé")}</span> }.into_any(),
                                            (true, Some(s)) if s.last_run > 0 => view! { <span class={if s.problems > 0 { "st ko" } else { "st ok" }} title=rel_time(s.last_run)>{if s.summary.is_empty() { t("OK") } else { s.summary.clone() }}</span> }.into_any(),
                                            _ => view! { <span class="muted">{t("pas encore exécuté")}</span> }.into_any(),
                                        }
                                    }}</td></tr>
                            }
                        }).collect_view()}
                    </tbody></table></div>
                    <div class="foot">
                        <Show when=move || !busy.get() fallback=|| busy_btn(t("Enregistrement…"))><button type="button" class="btn btn-primary" on:click=move |_| save(false)>{t("Enregistrer")}</button></Show>
                        <button type="button" class="btn btn-outline" disabled=move || testing.get() || busy.get() on:click=move |_| save(true)>{icon("mail")}{move || if testing.get() { t("Envoi…") } else { t("Envoyer un test maintenant") }}</button>
                        <span class="spacer"></span>
                        <Show when=move || dirty.get()><span class="muted">{t("Modifications non enregistrées")}</span></Show></div></div>
            </div>
        </div>
    }
}

// ═════════════════════════════════════════════ Journal des exécutions

const PAGE: usize = 12;

fn dur(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else if ms < 60_000 {
        format!("{} s", crate::i18n::dec(ms as f64 / 1000.0, 1))
    } else {
        model::duration_short(ms / 1000)
    }
}

fn tool_label(tool: &str) -> String {
    t(tool)
}

pub fn journal() -> impl IntoView {
    let entries = RwSignal::new(Vec::<JournalEntry>::new());
    let loaded = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let q = RwSignal::new(String::new());
    let tool = RwSignal::new(String::new());
    let res = RwSignal::new("all".to_string());
    let origin = RwSignal::new("all".to_string());
    let page = RwSignal::new(0usize);
    let open = RwSignal::new(None::<u64>);
    let detail = RwSignal::new(None::<JournalEntry>);
    let load = move || {
        spawn_local(async move {
            match api::get::<Value>("/api/journal").await {
                Ok(v) => {
                    let mut l: Vec<JournalEntry> = serde_json::from_value(v["entries"].clone()).unwrap_or_default();
                    l.sort_by(|a, b| b.ts.cmp(&a.ts).then(b.id.cmp(&a.id)));
                    entries.set(l);
                    err.set(None);
                }
                Err(e) => err.set(Some(e.message)),
            }
            loaded.set(true);
        });
    };
    load();
    // Relecture à chaque arrivée sur la vue.
    Effect::new(move |_| {
        if state::app().route.get() == "journal" && loaded.get_untracked() {
            load();
        }
    });
    let tools = Memo::new(move |_| {
        let mut v: Vec<String> = entries.with(|l| l.iter().map(|e| e.tool.clone()).collect());
        v.sort();
        v.dedup();
        v
    });
    let filtered = Memo::new(move |_| {
        let needle = model::fold(&q.get());
        let tl = tool.get();
        let r = res.get();
        let o = origin.get();
        entries.with(|l| {
            l.iter()
                .filter(|e| needle.is_empty() || model::fold(&format!("{} {} {}", tool_label(&e.tool), e.target, e.summary)).contains(&needle))
                .filter(|e| tl.is_empty() || e.tool == tl)
                .filter(|e| match r.as_str() {
                    "pb" => e.result == "ko" || e.result == "warn",
                    "ok" => e.result == "ok",
                    _ => true,
                })
                .filter(|e| match o.as_str() {
                    "ui" => e.origin != "scheduler",
                    "sched" => e.origin == "scheduler",
                    _ => true,
                })
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    Effect::new(move |_| {
        q.track();
        tool.track();
        res.track();
        origin.track();
        page.set(0);
    });
    let export = move || {
        let header = [t("Date"), t("Outil"), t("Cible"), t("Durée (ms)"), t("Résultat"), t("Origine"), t("Résumé")];
        let header: Vec<&str> = header.iter().map(String::as_str).collect();
        let mut rows = Vec::new();
        for e in filtered.get_untracked() {
            rows.push(vec![state::fmt_ts(e.ts), tool_label(&e.tool), e.target, e.duration_ms.to_string(), e.result, e.origin, e.summary]);
        }
        state::download("ask-journal.csv", "text/csv;charset=utf-8", &model::csv(&header, &rows));
    };
    let clear = move || {
        state::confirm(
            state::Confirm { id: 0, kind: "danger", icon: "trash", title: t("Vider le journal ?"), body: vec![tp("Les {n} entrées et leurs sorties sont supprimées définitivement.", &[("n", int(entries.with_untracked(|l| l.len()) as i64))])], note: String::new(), cmd: String::new(), ok_label: t("Vider"), check: None },
            move |_| {
                spawn_local(async move {
                    match api::post_ok("/api/journal/clear", &json!({})).await {
                        Ok(_) => {
                            entries.set(Vec::new());
                            state::toast("ok", &t("Journal vidé."), "");
                        }
                        Err(e) => state::toast("err", &t("Impossible de vider le journal."), &e.message),
                    }
                });
            },
        );
    };
    let toggle = move |id: u64| {
        if open.get_untracked() == Some(id) {
            open.set(None);
            return;
        }
        open.set(Some(id));
        detail.set(None);
        spawn_local(async move {
            if let Ok(e) = api::get::<JournalEntry>(&format!("/api/journal/entry?id={id}")).await {
                detail.set(Some(e));
            }
        });
    };
    view! {
        <div class="page">
            {page_head("journal", t("Journal des exécutions"), badge_new(),
                t("Chaque outil lancé (depuis l'interface ou le planificateur) laisse une entrée avec sa sortie. 500 dernières entrées, stockées dans le dossier de données d'ASK.").into_any(),
                view! { <button type="button" class="btn btn-ghost" disabled=move || filtered.with(|f| f.is_empty()) on:click=move |_| export()>{icon("download")}{t("Exporter (CSV)")}</button>
                    <button type="button" class="btn btn-danger" disabled=move || entries.with(|f| f.is_empty()) on:click=move |_| clear()>{icon("trash")}{t("Vider")}</button> }.into_any())}
            {move || err.get().map(|m| view! { <div style="margin-bottom:18px">{err_note(m)}</div> })}
            <div class="panel" style="margin-bottom:18px"><div class="body tight"><div class="form-line">
                <div class="form-row grow" style="max-width:360px"><label for="j-q">{t("Rechercher (outil, cible, DC)")}</label><input id="j-q" class="input" type="search" autocomplete="off" prop:value=move || q.get() on:input=move |e| q.set(event_target_value(&e))/></div>
                <div class="form-row"><label for="j-o">{t("Outil")}</label><select id="j-o" class="input w-md" on:change=move |e| tool.set(event_target_value(&e))>
                    <option value="" selected=move || tool.get().is_empty()>{t("Tous")}</option>
                    {move || tools.get().into_iter().map(|x| { let x2 = x.clone(); view! { <option value=x.clone() selected=move || tool.get() == x2>{tool_label(&x)}</option> } }).collect_view()}</select></div>
                <div class="form-row"><span class="lbl">{t("Résultat")}</span>{btn_group(t("Résultat"), vec![("all".into(), t("Tous")), ("pb".into(), t("Problèmes")), ("ok".into(), "OK".into())], res)}</div>
                <div class="form-row"><span class="lbl">{t("Origine")}</span>{btn_group(t("Origine"), vec![("all".into(), t("Toutes")), ("ui".into(), t("Interface")), ("sched".into(), t("Planificateur"))], origin)}</div>
            </div></div></div>
            <div class="panel">
                {move || if !loaded.get() { view! { <div class="body">{progress(t("Lecture du journal…"), String::new(), 30.0)}</div> }.into_any() }
                    else if filtered.with(|f| f.is_empty()) { view! { <div>{empty("list", if entries.with(|l| l.is_empty()) { t("Journal vide") } else { t("Aucune entrée ne correspond") }, if entries.with(|l| l.is_empty()) { t("Lancez un outil : chaque exécution apparaîtra ici avec sa sortie.") } else { t("Modifiez la recherche ou les filtres.") }, nothing())}</div> }.into_any() }
                    else { view! {
                        <div class="body flush table-wrap"><table class="tbl"><thead><tr><th>{t("Date")}</th><th>{t("Outil")}</th><th>{t("Cible")}</th><th class="num">{t("Durée")}</th><th>{t("Résultat")}</th><th>{t("Origine")}</th><th></th></tr></thead><tbody>
                            {move || {
                                let f = filtered.get();
                                let p = page.get();
                                f.into_iter().skip(p * PAGE).take(PAGE).map(|e| {
                                    let id = e.id;
                                    let is_open = move || open.get() == Some(id);
                                    let sev = match e.result.as_str() { "ok" => "ok", "warn" => "warn", "ko" => "ko", _ => "run" };
                                    let sched = e.origin == "scheduler";
                                    view! {
                                        <tr class:sel=is_open><td class="tnum" style="white-space:nowrap">{state::fmt_ts(e.ts)}</td><td>{tool_label(&e.tool)}</td><td class="mono wrap">{e.target.clone()}</td>
                                            <td class="num tnum">{dur(e.duration_ms)}</td>
                                            <td><span class=format!("st {sev}")>{if e.summary.is_empty() { e.result.clone() } else { e.summary.clone() }}</span></td>
                                            <td>{if sched { view! { <span class="badge violet">{t("Planificateur")}</span> }.into_any() } else { view! { <span class="badge">{t("Interface")}</span> }.into_any() }}</td>
                                            <td class="act"><button type="button" class="btn btn-ghost btn-sm" aria-expanded=move || is_open().to_string() on:click=move |_| toggle(id)>{move || if is_open() { t("Masquer") } else { t("Sortie") }}</button></td></tr>
                                        <Show when=is_open>
                                            <tr class="detail"><td colspan="7" style="background:var(--panel-2);padding:10px 14px">
                                                {move || match detail.get() {
                                                    Some(d) if d.id == id => {
                                                        let txt = d.output.clone();
                                                        let txt2 = txt.clone();
                                                        view! { <div style="display:flex;gap:8px;align-items:flex-start">
                                                            <pre class="console" style="flex:1;min-height:0;max-height:320px;margin:0;white-space:pre-wrap">{if txt.is_empty() { t("(pas de sortie enregistrée)") } else { txt }}</pre>
                                                            <button type="button" class="icon-btn sm" aria-label=t("Copier") title=t("Copier") on:click=move |_| state::copy_text(&txt2)>{icon("copy")}</button></div> }.into_any()
                                                    }
                                                    _ => view! { <span class="muted">{t("Chargement…")}</span> }.into_any(),
                                                }}
                                            </td></tr>
                                        </Show>
                                    }
                                }).collect_view()
                            }}
                        </tbody></table></div>
                        <div class="foot"><span class="muted">{move || { let n = filtered.with(|f| f.len()); let p = page.get(); tp("{a}–{b} sur {n}", &[("a", (p * PAGE + 1).to_string()), ("b", ((p + 1) * PAGE).min(n).to_string()), ("n", int(n as i64))]) }}</span><span class="spacer"></span>
                            <button type="button" class="btn btn-ghost btn-sm" disabled=move || page.get() == 0 on:click=move |_| page.update(|p| *p = p.saturating_sub(1))>{t("Précédent")}</button>
                            <button type="button" class="btn btn-ghost btn-sm" disabled=move || { (page.get() + 1) * PAGE >= filtered.with(|f| f.len()) } on:click=move |_| page.update(|p| *p += 1)>{t("Suivant")}</button></div>
                    }.into_any() }}
            </div>
        </div>
    }
}
