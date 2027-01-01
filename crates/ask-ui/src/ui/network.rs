// SPDX-License-Identifier: AGPL-3.0-or-later
//! Réseau : surveillance ping (multi-cibles, rôles, diagnostic en cascade, coupures), test de port TCP,
//! résolution DNS.

use super::common::*;
use crate::api::{self, Stream};
use crate::i18n::{dec, ms, t, tp};
use crate::model::{self, *};
use crate::sample;
use crate::state::{self, app};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

// ═════════════════════════════════════════════ Surveillance ping

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Saved {
    host: String,
    role: String,
}

#[derive(Clone, Debug, PartialEq)]
struct Target {
    host: String,
    role: String,
    /// Nom (DNS inverse) ou IP (résolution) affiché sous la cible.
    other: String,
    ip: String,
    sel: bool,
    /// `None` = pas encore de réponse.
    up: Option<bool>,
    rtt: Option<f64>,
    sent: u32,
    lost: u32,
    samples: Vec<Option<f64>>,
    down_since: Option<f64>,
    lines: Vec<(bool, String)>,
    error: String,
    running: bool,
}

impl Target {
    fn new(host: &str, role: &str) -> Target {
        Target {
            host: host.into(),
            role: role.into(),
            other: String::new(),
            ip: if model::is_ipv4(host) { host.into() } else { String::new() },
            sel: true,
            up: None,
            rtt: None,
            sent: 0,
            lost: 0,
            samples: Vec::new(),
            down_since: None,
            lines: Vec::new(),
            error: String::new(),
            running: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Outage {
    host: String,
    role: String,
    other: String,
    start: f64,
    start_hms: String,
    end: Option<(f64, String)>,
}

#[derive(Clone, Copy)]
struct Ping {
    targets: RwSignal<Vec<Target>>,
    outages: RwSignal<Vec<Outage>>,
    continuous: RwSignal<String>,
    running: RwSignal<bool>,
    demo: RwSignal<bool>,
    term: RwSignal<bool>,
    started: RwSignal<(f64, String)>,
    tick: RwSignal<u32>,
}

thread_local! {
    static STREAMS: RefCell<HashMap<String, Stream>> = RefCell::new(HashMap::new());
    static DEMO_TIMER: RefCell<Option<i32>> = const { RefCell::new(None) };
    static TICK_TIMER: RefCell<Option<i32>> = const { RefCell::new(None) };
}

const LS_TARGETS: &str = "ask.ping.targets";

fn save(p: Ping) {
    if p.demo.get_untracked() {
        return;
    }
    let v: Vec<Saved> = p.targets.with_untracked(|v| v.iter().map(|t| Saved { host: t.host.clone(), role: t.role.clone() }).collect());
    state::ls_set_json(LS_TARGETS, &v);
}

fn role_label(r: &str) -> String {
    t(r)
}

fn net_label(t_: &Target) -> (String, &'static str) {
    let local = app().netinfo.with_untracked(|n| n.ip.clone());
    let ip = if t_.ip.is_empty() { &t_.host } else { &t_.ip };
    match model::net_kind(ip, &local) {
        "local" => (t("Réseau local"), "ok-t"),
        "prive" => (t("Autre réseau local"), "violet"),
        _ => (t("Internet"), "info-t"),
    }
}

fn add_targets(p: Ping, input: &str) -> Vec<String> {
    let (ok, bad) = model::parse_targets(input);
    let mut added = Vec::new();
    p.targets.update(|v| {
        for h in ok {
            if !v.iter().any(|x| x.host == h) {
                v.push(Target::new(&h, model::guess_role(&h)));
                added.push(h);
            }
        }
    });
    save(p);
    for h in added.clone() {
        resolve_other(p, h);
    }
    bad
}

/// Nom ↔ IP de la cible (affiché sous elle) ; une IP publique reçoit le rôle Internet.
fn resolve_other(p: Ping, host: String) {
    spawn_local(async move {
        if model::is_ipv4(&host) {
            if let Ok(v) = api::get::<Value>(&format!("/api/rdns?ip={}", api::enc(&host))).await {
                let name = v["name"].as_str().unwrap_or("").to_string();
                p.targets.update(|ts| {
                    if let Some(x) = ts.iter_mut().find(|x| x.host == host) {
                        x.other = name.clone();
                    }
                });
            }
        } else if let Ok(v) = api::get::<Value>(&format!("/api/resolve?host={}", api::enc(&host))).await {
            let ip = v["ip"].as_str().unwrap_or("").to_string();
            let public = model::is_public_ipv4(&ip);
            p.targets.update(|ts| {
                if let Some(x) = ts.iter_mut().find(|x| x.host == host) {
                    x.other = ip.clone();
                    x.ip = ip.clone();
                    if public && x.role == "PC" {
                        x.role = "Internet".into();
                    }
                }
            });
            save(p);
        }
    });
}

fn on_reply(p: Ping, host: &str, ok: bool, rtt: Option<f64>, ttl: Option<u64>, err: &str, seq: u64) {
    let now = state::now_ms();
    let hms = state::now_hms();
    let mut went_down = None;
    let mut came_up = false;
    p.targets.update(|ts| {
        if let Some(x) = ts.iter_mut().find(|x| x.host == host) {
            x.sent += 1;
            let shown = if x.ip.is_empty() { x.host.clone() } else { x.ip.clone() };
            if ok {
                if x.up == Some(false) {
                    came_up = true;
                }
                x.up = Some(true);
                x.rtt = rtt;
                x.down_since = None;
                x.samples.push(rtt);
                let line = tp("Réponse de {h} : seq={s} temps={t} TTL={ttl}", &[("h", shown), ("s", seq.to_string()), ("t", ms(rtt.unwrap_or(0.0))), ("ttl", ttl.unwrap_or(0).to_string())]);
                x.lines.push((true, line));
            } else {
                x.lost += 1;
                // Coupure : 2 pertes consécutives (une perte isolée n'est pas une coupure).
                let prev_lost = x.samples.last().map(|s| s.is_none()).unwrap_or(false);
                x.samples.push(None);
                if x.up != Some(false) && (prev_lost || x.up.is_none()) {
                    x.up = Some(false);
                    x.down_since = Some(now);
                    went_down = Some((x.role.clone(), x.other.clone()));
                }
                x.lines.push((false, format!("seq={seq}  {err}")));
            }
            if x.samples.len() > 60 {
                let n = x.samples.len() - 60;
                x.samples.drain(..n);
            }
            if x.lines.len() > 40 {
                let n = x.lines.len() - 40;
                x.lines.drain(..n);
            }
        }
    });
    if let Some((role, other)) = went_down {
        p.outages.update(|o| o.insert(0, Outage { host: host.into(), role: role.clone(), other, start: now, start_hms: hms.clone(), end: None }));
        state::toast("err", &tp("Cible coupée : {h} ({r})", &[("h", host.to_string()), ("r", role_label(&role))]), &format!("{} · {hms}", t("Surveillance ping")));
    }
    if came_up {
        p.outages.update(|o| {
            if let Some(x) = o.iter_mut().find(|x| x.host == host && x.end.is_none()) {
                x.end = Some((now, hms.clone()));
            }
        });
    }
    publish(p);
}

/// Résumés (accueil, barre latérale) et tâche en cours.
fn publish(p: Ping) {
    let ts = p.targets.get_untracked();
    let watched: Vec<&Target> = ts.iter().filter(|x| x.up.is_some()).collect();
    let down = watched.iter().filter(|x| x.up == Some(false)).count();
    let c = model::cascade(&watched.iter().map(|x| (x.role.clone(), x.up == Some(true))).collect::<Vec<_>>());
    let total = watched.len();
    let text = match c.cause {
        Some(r) => tp("{n} / {t} injoignable · cause : {r}", &[("n", down.to_string()), ("t", total.to_string()), ("r", role_label(r))]),
        None if total > 0 => tp("{t} cibles répondent", &[("t", total.to_string())]),
        None => String::new(),
    };
    state::summarize("ping", if down > 0 { "ko" } else { "ok" }, text, down as u32);
    let short = match c.cause {
        Some(r) => role_label(r),
        None => tp("{t} / {t} OK", &[("t", total.to_string())]),
    };
    state::summarize("ping-short", if down > 0 { "ko" } else { "ok" }, short, 0);
    if p.running.get_untracked() {
        let (_, since) = p.started.get_untracked();
        let mode = if p.continuous.get_untracked() == "t" { t("continu") } else { t("3 pings") };
        state::task_set(
            state::Task {
                id: "ping",
                title: tp("Surveillance ping — {n} cibles, {m}", &[("n", ts.iter().filter(|x| x.running).count().to_string()), ("m", mode)]),
                sub: if down > 0 { tp("depuis {h} · {d} cible(s) coupée(s)", &[("h", since), ("d", down.to_string())]) } else { tp("depuis {h}", &[("h", since)]) },
                view: "ping",
                stop_label: "Arrêter",
            },
            Some(Rc::new(move || stop(p))),
        );
    }
}

fn start(p: Ping) {
    if p.demo.get_untracked() {
        return start_demo(p);
    }
    let cont = p.continuous.get_untracked() == "t";
    let hosts: Vec<String> = p.targets.with_untracked(|v| v.iter().filter(|x| x.sel).map(|x| x.host.clone()).collect());
    if hosts.is_empty() {
        state::toast("warn", &t("Sélectionnez au moins une cible."), "");
        return;
    }
    p.running.set(true);
    p.started.set((state::now_ms(), state::now_hms()));
    p.targets.update(|v| {
        for x in v.iter_mut() {
            if x.sel {
                x.running = true;
                x.error.clear();
            }
        }
    });
    for h in hosts {
        let url = if cont { format!("/api/ping?host={}&mode=t", api::enc(&h)) } else { format!("/api/ping?host={}&count=3", api::enc(&h)) };
        let host = h.clone();
        let on: api::OnEvent = Rc::new(move |ev: &str, v: Value| match ev {
            "start" => {
                let ip = v["ip"].as_str().unwrap_or("").to_string();
                p.targets.update(|ts| {
                    if let Some(x) = ts.iter_mut().find(|x| x.host == host) {
                        if x.ip.is_empty() {
                            x.ip = ip.clone();
                        }
                    }
                });
            }
            "reply" => on_reply(p, &host, v["ok"].as_bool().unwrap_or(false), v["rtt_ms"].as_f64(), v["ttl"].as_u64(), v["error"].as_str().unwrap_or(""), v["seq"].as_u64().unwrap_or(0)),
            "error" => {
                let msg = api::stream_error(&v);
                p.targets.update(|ts| {
                    if let Some(x) = ts.iter_mut().find(|x| x.host == host) {
                        x.error = msg.clone();
                        x.lines.push((false, msg.clone()));
                    }
                });
            }
            "end" => {
                STREAMS.with(|m| m.borrow_mut().remove(&host));
                p.targets.update(|ts| {
                    if let Some(x) = ts.iter_mut().find(|x| x.host == host) {
                        x.running = false;
                    }
                });
                if STREAMS.with(|m| m.borrow().is_empty()) {
                    finished(p);
                }
            }
            _ => {}
        });
        let s = api::sse(&url, &["start", "reply", "summary"], on);
        STREAMS.with(|m| m.borrow_mut().insert(h, s));
    }
    tick_on(p);
    publish(p);
}

fn tick_on(p: Ping) {
    TICK_TIMER.with(|t| {
        if t.borrow().is_none() {
            *t.borrow_mut() = Some(state::set_interval(move || p.tick.update(|x| *x += 1), 1000));
        }
    });
}

fn finished(p: Ping) {
    if !p.running.get_untracked() {
        return;
    }
    p.running.set(false);
    TICK_TIMER.with(|t| {
        if let Some(id) = t.borrow_mut().take() {
            state::clear_interval(id);
        }
    });
    state::task_end("ping");
    let ts = p.targets.get_untracked();
    let (start, _) = p.started.get_untracked();
    let ran: Vec<&Target> = ts.iter().filter(|x| x.sent > 0 || !x.error.is_empty()).collect();
    let down = ran.iter().filter(|x| x.up != Some(true)).count();
    let out: String = ran
        .iter()
        .map(|x| format!("{}{}\n", tp("{h} ({r}) : {s} envoyés, {p} perdus", &[("h", x.host.clone()), ("r", role_label(&x.role)), ("s", x.sent.to_string()), ("p", x.lost.to_string())]), if x.error.is_empty() { String::new() } else { format!(" — {}", x.error) }))
        .collect();
    if !ran.is_empty() && !p.demo.get_untracked() {
        let target = ran.iter().map(|x| x.host.as_str()).collect::<Vec<_>>().join(", ");
        state::journal(
            "Surveillance ping",
            &target,
            state::now_ms() - start,
            if down > 0 { "ko" } else { "ok" },
            &if down > 0 { tp("{n} cible(s) injoignable(s)", &[("n", down.to_string())]) } else { tp("{n} cible(s) répondent", &[("n", ran.len().to_string())]) },
            &out,
        );
    }
}

fn stop(p: Ping) {
    DEMO_TIMER.with(|t| {
        if let Some(id) = t.borrow_mut().take() {
            state::clear_interval(id);
        }
    });
    let all: Vec<Stream> = STREAMS.with(|m| m.borrow().values().cloned().collect());
    for s in all {
        s.stop();
    }
    p.targets.update(|v| v.iter_mut().for_each(|x| x.running = false));
    finished(p);
}

/// Exemple : 7 cibles fictives (RFC 5737 / 2606), le VPN est coupé ; mises à jour chaque seconde.
fn start_demo(p: Ping) {
    stop(p);
    p.demo.set(true);
    p.continuous.set("t".into());
    let now = state::now_ms();
    let hms = state::now_hms();
    let mut seed: u32 = 7;
    let mut rnd = move || {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        f64::from((seed >> 16) & 0x7fff) / 32_768.0
    };
    let mut ts = Vec::new();
    for (host, other, role, up, rtt) in sample::PING {
        let mut x = Target::new(host, role);
        x.other = other.into();
        x.ip = if model::is_ipv4(host) { host.into() } else { other.into() };
        x.running = true;
        for i in 0..60 {
            let lost = !up && i > 44;
            x.samples.push(if lost { None } else { Some(rtt * (0.8 + rnd() * 0.5)) });
        }
        x.sent = 60;
        x.lost = if up { u32::from(role == "Internet" && host.starts_with("198")) } else { 25 };
        x.up = Some(up);
        x.rtt = up.then_some(rtt);
        x.down_since = (!up).then_some(now - 38_000.0);
        for s in 1..=5u32 {
            x.lines.push(if up {
                (true, tp("Réponse de {h} : seq={s} temps={t} TTL={ttl}", &[("h", x.ip.clone()), ("s", s.to_string()), ("t", ms(rtt + f64::from(s % 3) * 0.3)), ("ttl", if role == "Internet" { "54".into() } else { "63".into() })]))
            } else {
                (false, format!("seq={s}  {}", t("délai dépassé (2 s)")))
            });
        }
        ts.push(x);
    }
    p.targets.set(ts);
    p.outages.set(vec![
        Outage { host: "203.0.113.1".into(), role: "VPN".into(), other: "vpn-gw".into(), start: now - 38_000.0, start_hms: hms_minus(38), end: None },
        Outage { host: "198.51.100.53".into(), role: "Internet".into(), other: String::new(), start: now - 1_200_000.0, start_hms: hms_minus(1200), end: Some((now - 1_194_000.0, hms_minus(1194))) },
    ]);
    let _ = hms;
    p.running.set(true);
    p.started.set((now - 1_800_000.0, hms_minus(1800)));
    tick_on(p);
    let id = state::set_interval(
        move || {
            let mut r = 0.37f64;
            p.targets.update(|v| {
                for x in v.iter_mut() {
                    r = (r * 9301.0 + 49297.0) % 233_280.0 / 233_280.0;
                    let s = if x.up == Some(true) { Some(x.rtt.unwrap_or(1.0) * (0.85 + r * 0.4)) } else { None };
                    x.samples.push(s);
                    if x.samples.len() > 60 {
                        x.samples.remove(0);
                    }
                    x.sent += 1;
                }
            });
        },
        1000,
    );
    DEMO_TIMER.with(|t| *t.borrow_mut() = Some(id));
    publish(p);
}

fn hms_minus(secs: i64) -> String {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(state::now_ms() - secs as f64 * 1000.0));
    format!("{:02}:{:02}:{:02}", d.get_hours(), d.get_minutes(), d.get_seconds())
}

pub fn ping() -> impl IntoView {
    let p = Ping {
        targets: RwSignal::new(Vec::new()),
        outages: RwSignal::new(Vec::new()),
        continuous: RwSignal::new("t".into()),
        running: RwSignal::new(false),
        demo: RwSignal::new(false),
        term: RwSignal::new(false),
        started: RwSignal::new((0.0, String::new())),
        tick: RwSignal::new(0),
    };
    if let Some(saved) = state::ls_json::<Vec<Saved>>(LS_TARGETS) {
        p.targets.set(saved.iter().map(|s| Target::new(&s.host, &s.role)).collect());
        for s in saved {
            resolve_other(p, s.host);
        }
    }
    let a = app();
    let bad = RwSignal::new(Vec::<String>::new());
    let input = RwSignal::new(String::new());
    // Cible envoyée depuis la recherche de l'accueil.
    Effect::new(move |_| {
        if let Some(("ping", v)) = a.handoff.get() {
            a.handoff.set(None);
            if p.demo.get_untracked() {
                stop(p);
                p.demo.set(false);
                p.targets.set(Vec::new());
                p.outages.set(Vec::new());
            }
            add_targets(p, &v);
        }
    });
    let commit = move || {
        let v = input.get_untracked();
        if v.trim().is_empty() {
            return;
        }
        if p.demo.get_untracked() {
            stop(p);
            p.demo.set(false);
            p.targets.set(Vec::new());
            p.outages.set(Vec::new());
        }
        bad.set(add_targets(p, &v));
        input.set(String::new());
    };
    let has = move || p.targets.with(|v| !v.is_empty());
    let cascade = Memo::new(move |_| {
        p.targets.with(|v| {
            let w: Vec<(String, bool)> = v.iter().filter(|x| x.up.is_some()).map(|x| (x.role.clone(), x.up == Some(true))).collect();
            (model::cascade(&w), w.len())
        })
    });
    view! {
        <div class="page">
            {page_head("ping", t("Surveillance ping"),
                view! { <Show when=move || p.running.get()><span class="badge live">{move || if p.continuous.get() == "t" { t("En direct · continu") } else { t("En direct") }}</span></Show>
                        <Show when=move || p.demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Ping ICMP de plusieurs cibles en parallèle, sans droits administrateur. Donnez un rôle à chaque cible : ASK en déduit la couche en panne (du plus proche au plus lointain).").into_any(),
                nothing())}

            <div class="panel" style="margin-bottom:18px"><div class="body">
                <div class="form-line">
                    <div class="form-row grow"><label for="pg-add">{t("Ajouter des cibles")}</label>
                        <div class="chips-input">
                            {move || bad.get().into_iter().map(|b| { let b2 = b.clone(); view! {
                                <span class="chip bad" title=t("Saisie invalide")>{b}<button type="button" aria-label=t("Retirer") on:click=move |_| bad.update(|v| v.retain(|x| x != &b2))>{icon_cls("x", "ico-sm")}</button></span> } }).collect_view()}
                            <input id="pg-add" autocomplete="off" spellcheck="false" prop:value=move || input.get()
                                on:input=move |e| input.set(event_target_value(&e))
                                on:keydown=move |e: leptos::ev::KeyboardEvent| if e.key() == "Enter" { e.prevent_default(); commit(); }
                                on:blur=move |_| commit()/>
                        </div>
                        {move || if bad.with(|b| b.is_empty()) {
                            view! { <span class="aide">{t("ex. 192.0.2.1, www.example.com — le nom est résolu, l'IP publique reçoit le rôle Internet.")}</span> }.into_any()
                        } else {
                            view! { <span class="form-erreur">{icon_cls("alertc", "ico-sm")}{t("Saisie invalide : une IP, un nom d'hôte ou une plage courte (192.0.2.1-5).")}</span> }.into_any()
                        }}
                    </div>
                    <div class="form-row"><span class="lbl">{t("Mode")}</span>
                        {btn_group(t("Mode"), vec![("3".into(), t("3 pings")), ("t".into(), t("Continu"))], p.continuous)}<span class="aide">" "</span></div>
                    <div class="form-row"><span class="lbl">" "</span><div class="form-actions">
                        <Show when=move || !p.running.get() fallback=move || view! {
                            {busy_btn(t("En cours…"))}
                            <button type="button" class="btn btn-danger" on:click=move |_| stop(p)>{icon("stop")}{t("Arrêter")}</button> }>
                            <button type="button" class="btn btn-primary" disabled=move || !has() on:click=move |_| start(p)>{icon("play")}{t("Lancer la sélection")}</button>
                        </Show>
                    </div><span class="aide">" "</span></div>
                </div>
            </div></div>

            <Show when=has fallback=move || view! {
                <div class="panel">{empty("pulse", t("Aucune cible"), t("Ajoutez des IP ou des noms ci-dessus. Astuce : une cible par couche (passerelle = Routeur, switch, concentrateur VPN, une IP Internet) permet à ASK de désigner la couche en panne."),
                    view! { <div class="form-actions">
                        <button type="button" class="btn btn-outline" on:click=move |_| { add_targets(p, "1.1.1.1, 9.9.9.9"); }>{icon("plus")}{t("Ajouter deux cibles Internet de test")}</button>
                        {example_btn(move || start_demo(p))}
                    </div> }.into_any())}</div>
            }>
                <div class="stack">
                    <div class="panel"><div class="head">{icon("steth")}<h2>{t("Diagnostic en cascade")}</h2><span class="right">{t("1re couche en panne = cause probable")}</span></div>
                        <div class="body" style="display:grid;grid-template-columns:minmax(0,1fr);gap:16px">
                            {move || {
                                let (c, n) = cascade.get();
                                let ts = p.targets.get();
                                match c.cause {
                                    Some(r) => {
                                        let downs: Vec<String> = ts.iter().filter(|x| x.role == r && x.up == Some(false)).map(|x| if x.other.is_empty() { x.host.clone() } else { format!("{} ({})", x.host, x.other) }).collect();
                                        let ok_layers: Vec<String> = c.layers.iter().take_while(|l| l.0 != r).filter(|l| l.1 > 0).map(|l| role_label(l.0)).collect();
                                        let after: Vec<String> = c.layers.iter().skip_while(|l| l.0 != r).skip(1).filter(|l| l.1 > 0).map(|l| role_label(l.0)).collect();
                                        let mut txt = if ok_layers.is_empty() { String::new() } else { tp("Les couches {l} répondent", &[("l", ok_layers.join(", "))]) };
                                        if !after.is_empty() {
                                            if !txt.is_empty() { txt.push_str(" ; "); }
                                            txt.push_str(&tp("{l} ne sont pas en cause tant que la couche {r} est coupée.", &[("l", after.join(", ")), ("r", role_label(r))]));
                                        } else if !txt.is_empty() { txt.push('.'); }
                                        verdict("ko", true, "xc", tp("Problème de {r} — injoignable : {h}", &[("r", role_label(r)), ("h", downs.join(", "))]), txt, vec![]).into_any()
                                    }
                                    None if n > 0 => verdict("ok", true, "check", t("Toutes les cibles répondent"), tp("{n} cibles surveillées, aucune couche en panne.", &[("n", n.to_string())]), vec![]).into_any(),
                                    None => verdict("info", true, "info", t("Pas encore de mesure"), t("Lancez la sélection : chaque couche s'allume dès que ses cibles répondent."), vec![]).into_any(),
                                }
                            }}
                            <div class="chain">
                                {move || {
                                    let (c, _) = cascade.get();
                                    let cause = c.cause;
                                    let layers = c.layers.clone();
                                    layers.iter().enumerate().map(|(i, (r, n, down))| {
                                        let prev_down = i > 0 && layers[i - 1].2 > 0;
                                        let cls = if *n == 0 { "node none".to_string() } else if *down > 0 { format!("node ko{}", if cause == Some(*r) { " cause" } else { "" }) } else { "node".to_string() };
                                        let count = if *n == 0 { t("aucune cible") } else if n - down > 1 { tp("{u} / {n} répondent", &[("u", (n - down).to_string()), ("n", n.to_string())]) } else { tp("{u} / {n} répond", &[("u", (n - down).to_string()), ("n", n.to_string())]) };
                                        view! {
                                            {(i > 0).then(|| view! { <div class={if *down > 0 || prev_down { "link ko" } else { "link" }}></div> })}
                                            <div class=cls data-cause=t("cause probable")><div class="n-ico">{icon(model::role_icon(r))}</div><div class="t">{role_label(r)}</div><div class="c">{count}</div></div>
                                        }
                                    }).collect_view()
                                }}
                            </div>
                        </div></div>

                    <div class="cols-main-side">
                        <div class="panel"><div class="head">{icon("list")}<h2>{t("Cibles")}</h2>
                            <span class="right"><label class="check" style="min-height:0"><input type="checkbox" prop:checked=move || p.term.get() on:change=move |e| p.term.set(event_target_checked(&e))/>{t("Afficher les terminaux")}</label>
                                <button type="button" class="btn btn-ghost btn-sm" on:click=move |_| { stop(p); p.demo.set(false); p.targets.set(Vec::new()); p.outages.set(Vec::new()); save(p); state::summarize("ping", "ok", "", 0); }>{t("Vider la liste")}</button></span></div>
                            <div class="body flush table-wrap"><table class="tbl" id="ping-tbl">
                                <thead><tr><th style="width:36px"><input type="checkbox" aria-label=t("Tout sélectionner") style="accent-color:var(--btn);width:16px;height:16px"
                                    prop:checked=move || p.targets.with(|v| v.iter().all(|x| x.sel)) on:change=move |e| { let c = event_target_checked(&e); p.targets.update(|v| v.iter_mut().for_each(|x| x.sel = c)); }/></th>
                                    <th>{t("Cible")}</th><th>{t("Rôle")}</th><th>{t("État")}</th><th class="num">"RTT"</th><th class="num">{t("Perte")}</th><th>{t("60 dernières s")}</th><th></th></tr></thead>
                                <tbody>
                                    {move || { p.tick.track(); p.targets.get().into_iter().map(|x| row(p, x)).collect_view() }}
                                </tbody></table></div></div>
                        <div class="panel"><div class="head">{icon("clock")}<h2>{t("Coupures")}</h2><span class="right">{move || p.outages.with(|o| o.len())}</span></div>
                            <div class="body flush">
                                <Show when=move || p.outages.with(|o| !o.is_empty()) fallback=|| view! { <div class="body tight muted">{t("Aucune coupure depuis le lancement.")}</div> }>
                                    <table class="tbl compact"><thead><tr><th>{t("Cible")}</th><th>{t("Début")}</th><th class="num">{t("Durée")}</th></tr></thead>
                                    <tbody>{move || { p.tick.track(); p.outages.get().into_iter().map(|o| {
                                        let now = state::now_ms();
                                        let dur = model::duration_short(((o.end.as_ref().map(|e| e.0).unwrap_or(now) - o.start) / 1000.0).max(0.0) as u64);
                                        let sub = if o.other.is_empty() { role_label(&o.role) } else { format!("{} · {}", role_label(&o.role), o.other.split('.').next().unwrap_or("")) };
                                        match o.end {
                                            None => view! { <tr class="row-ko"><td><span class="mono">{o.host}</span><span class="sub">{sub}</span></td><td class="tnum">{o.start_hms}</td><td class="num"><span class="badge danger">{t("en cours")}</span><span class="sub">{dur}</span></td></tr> }.into_any(),
                                            Some((_, e)) => view! { <tr><td><span class="mono">{o.host}</span><span class="sub">{sub}</span></td><td class="tnum">{o.start_hms}</td><td class="num">{dur}<span class="sub">"→ "{e}</span></td></tr> }.into_any(),
                                        }
                                    }).collect_view() }}</tbody></table>
                                </Show>
                            </div>
                            <div class="foot"><button type="button" class="btn btn-ghost btn-sm" disabled=move || p.outages.with(|o| o.is_empty()) on:click=move |_| export_outages(p)>{icon("download")}{t("Exporter (HTML)")}</button><span class="muted">{t("tableau autonome, couleurs conservées")}</span></div></div>
                    </div>
                    <Show when=move || p.term.get()>
                        <div class="panel"><div class="head">{icon("pulse")}<h2>{t("Terminaux")}</h2><span class="right">{t("sortie brute, une fenêtre par cible")}</span></div>
                            <div class="body"><div class="mini-consoles">
                                {move || p.targets.get().into_iter().map(|x| view! {
                                    <div><div class={if x.up == Some(false) { "mc-h ko" } else { "mc-h" }}><span class="mono">{x.host.clone()}</span><span class="muted">{role_label(&x.role)}</span></div>
                                        <div class="console">{x.lines.iter().rev().take(8).rev().map(|(ok, l)| view! { <span class={if *ok { "l" } else { "l err" }}>{l.clone()}</span> }).collect_view()}</div></div>
                                }).collect_view()}
                            </div></div></div>
                    </Show>
                </div>
            </Show>
        </div>
    }
}

fn row(p: Ping, x: Target) -> impl IntoView {
    let host = x.host.clone();
    let h2 = host.clone();
    let h3 = host.clone();
    let (net, net_cls) = net_label(&x);
    let net_style = if net_cls == "violet" { "color:var(--violet-text)" } else { "" };
    let state_v = match x.up {
        Some(true) => view! { <span class="st ok">{t("répond")}</span> }.into_any(),
        Some(false) => {
            let secs = x.down_since.map(|d| ((state::now_ms() - d) / 1000.0).max(0.0) as u64).unwrap_or(0);
            view! { <span class="st ko">{tp("coupé depuis {d}", &[("d", model::duration_short(secs))])}</span> }.into_any()
        }
        None if !x.error.is_empty() => view! { <span class="st ko" title=x.error.clone()>{t("erreur")}</span> }.into_any(),
        None if x.running => view! { <span class="st run">{t("en attente")}</span> }.into_any(),
        None => view! { <span class="muted">"—"</span> }.into_any(),
    };
    let loss = if x.sent == 0 { "—".to_string() } else { format!("{} %", (f64::from(x.lost) * 100.0 / f64::from(x.sent)).round()) };
    let loss_cls = if x.lost > 0 { "num warn-t" } else { "num" };
    let rtt_color = model::rtt_color(if x.up == Some(false) { None } else { x.rtt });
    let rtt = match (x.up, x.rtt) {
        (Some(true), Some(v)) => ms(v),
        _ => "—".into(),
    };
    let spark = model::sparkline(&x.samples, x.up == Some(false));
    let sub = if x.other.is_empty() { None } else { Some(x.other.clone()) };
    view! {
        <tr class={if x.up == Some(false) { "row-ko" } else { "" }}>
            <td><input type="checkbox" aria-label=tp("Sélectionner {h}", &[("h", host.clone())]) style="accent-color:var(--btn);width:16px;height:16px" prop:checked=x.sel
                on:change=move |e| { let c = event_target_checked(&e); p.targets.update(|v| if let Some(t_) = v.iter_mut().find(|t_| t_.host == h2) { t_.sel = c; }); }/></td>
            <td><span class="mono">{host.clone()}</span><span class="sub">{sub.map(|s| format!("{s} · "))}<span class=net_cls style=net_style>{net}</span></span>
                {(!x.error.is_empty()).then(|| view! { <span class="sub ko-t">{x.error.clone()}</span> })}</td>
            <td><select class="input" style="min-height:30px;width:112px" aria-label=tp("Rôle de {h}", &[("h", host.clone())])
                on:change=move |e| { let r = event_target_value(&e); p.targets.update(|v| if let Some(t_) = v.iter_mut().find(|t_| t_.host == h3) { t_.role = r; }); save(p); publish(p); }>
                {model::ROLES.iter().map(|r| opt(r.to_string(), role_label(r), *r == x.role)).collect_view()}
            </select></td>
            <td>{state_v}</td>
            <td class="num" style=format!("color:{rtt_color}")>{rtt}</td>
            <td class=loss_cls>{loss}</td>
            <td inner_html=spark></td>
            <td class="act"><button type="button" class="icon-btn sm bare danger" aria-label=tp("Retirer {h}", &[("h", host.clone())]) title=t("Retirer")
                on:click=move |_| {
                    if let Some(s) = STREAMS.with(|m| m.borrow().get(&host).cloned()) { s.stop(); }
                    p.targets.update(|v| v.retain(|t_| t_.host != host));
                    save(p);
                    publish(p);
                }>{icon("x")}</button></td>
        </tr>
    }
}

fn export_outages(p: Ping) {
    let rows: Vec<(String, Vec<String>)> = p
        .outages
        .get_untracked()
        .into_iter()
        .map(|o| {
            let dur = model::duration_short(((o.end.as_ref().map(|e| e.0).unwrap_or_else(state::now_ms) - o.start) / 1000.0).max(0.0) as u64);
            let end = o.end.as_ref().map(|e| e.1.clone()).unwrap_or_else(|| t("en cours"));
            (if o.end.is_none() { "ko".into() } else { String::new() }, vec![o.host, role_label(&o.role), o.start_hms, end, dur])
        })
        .collect();
    let html = model::html_table_page(&t("ASK — coupures (surveillance ping)"), &[t("Cible"), t("Rôle"), t("Début"), t("Fin"), t("Durée")], &rows);
    state::download("ask-coupures.html", "text/html", &html);
}

// ═════════════════════════════════════════════ Test de port

#[derive(Clone, Debug, PartialEq)]
struct PortRow {
    port: u16,
    res: Option<PortResult>,
}

pub fn port() -> impl IntoView {
    let a = app();
    let host = RwSignal::new(state::ls_get("ask.port.host").unwrap_or_default());
    let ports = RwSignal::new(state::ls_get("ask.port.ports").unwrap_or_else(|| "80, 443".into()));
    let timeout = RwSignal::new("2".to_string());
    let err = RwSignal::new(None::<String>);
    let rows = RwSignal::new(Vec::<PortRow>::new());
    let running = RwSignal::new(false);
    let meta = RwSignal::new(String::new());
    let demo = RwSignal::new(false);
    let fail = RwSignal::new(None::<String>);
    Effect::new(move |_| {
        if let Some(("port", v)) = a.handoff.get() {
            a.handoff.set(None);
            host.set(v.clone());
            if model::classify(&v) == model::Query::Dc(v.clone()) {
                ports.set(model::PORT_SHORTCUTS[1].1.into());
            }
        }
    });
    let run = move || {
        let h = host.get_untracked().trim().to_string();
        if !model::is_host(&h) {
            err.set(Some(t("Indiquez un hôte ou une IP valide.")));
            return;
        }
        let list = match model::parse_ports(&ports.get_untracked()) {
            Ok(l) => l,
            Err((k, v)) => {
                err.set(Some(tp(k, &[("v", v)])));
                return;
            }
        };
        err.set(None);
        fail.set(None);
        demo.set(false);
        state::ls_set("ask.port.host", &h);
        state::ls_set("ask.port.ports", &ports.get_untracked());
        rows.set(list.iter().map(|&p| PortRow { port: p, res: None }).collect());
        running.set(true);
        let to = timeout.get_untracked();
        let t0 = state::now_ms();
        spawn_local(async move {
            let mut resolved = String::new();
            let mut out = String::new();
            for p in list {
                let r = api::get::<PortResult>(&format!("/api/port?host={}&port={p}&timeout={to}", api::enc(&h))).await;
                match r {
                    Ok(res) => {
                        if resolved.is_empty() {
                            resolved = res.ip.clone();
                        }
                        out.push_str(&format!("{p}\t{}\t{}\n", res.state, res.message));
                        rows.update(|v| if let Some(x) = v.iter_mut().find(|x| x.port == p) { x.res = Some(res.clone()); });
                    }
                    Err(e) => {
                        fail.set(Some(e.message.clone()));
                        out.push_str(&format!("{p}\terror\t{}\n", e.message));
                        rows.update(|v| if let Some(x) = v.iter_mut().find(|x| x.port == p) { x.res = Some(PortResult { port: p, state: "error".into(), message: e.message.clone(), ..Default::default() }); });
                        if e.status == 403 || e.status == 400 { break; }
                    }
                }
            }
            running.set(false);
            meta.set(format!("{h}{} · {}", if resolved.is_empty() || resolved == h { String::new() } else { format!(" → {resolved}") }, state::now_hms()));
            let (open, total) = rows.with_untracked(|v| (v.iter().filter(|x| x.res.as_ref().map(|r| r.open).unwrap_or(false)).count(), v.len()));
            let closed: Vec<String> = rows.with_untracked(|v| v.iter().filter(|x| x.res.as_ref().map(|r| !r.open).unwrap_or(false)).map(|x| x.port.to_string()).collect());
            let res = if open == total { "ok" } else if open == 0 { "ko" } else { "warn" };
            let summary = if closed.is_empty() { tp("{o}/{n} ouverts", &[("o", open.to_string()), ("n", total.to_string())]) } else { tp("{p} fermé(s)", &[("p", closed.join(", "))]) };
            state::summarize("port", if open == total { "ok" } else { "warn" }, if closed.is_empty() { tp("{n} ouverts", &[("n", open.to_string())]) } else { tp("{p} fermé", &[("p", closed.join(", "))]) }, 0);
            state::journal("Test de port", &format!("{h} · {total} ports"), state::now_ms() - t0, res, &summary, &out);
        });
    };
    let example = move || {
        host.set("dc-01.corp.example".into());
        ports.set("53, 88, 135, 389, 445, 3268, 3389".into());
        err.set(None);
        fail.set(None);
        demo.set(true);
        rows.set(sample::PORTS.iter().map(|&(p, open, ms_)| PortRow { port: p, res: Some(PortResult { ip: "192.0.2.11".into(), port: p, open, state: if open { "open".into() } else { "closed".into() }, rtt_ms: Some(ms_), message: if open { String::new() } else { t("connexion refusée") } }) }).collect());
        meta.set(format!("dc-01.corp.example → 192.0.2.11 · {}", state::now_hms()));
    };
    view! {
        <div class="page">
            {page_head("port", t("Test de port TCP"), view! { <Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Ouvre une connexion TCP vers un ou plusieurs ports et mesure le temps d'établissement. Les ports testés ici sont aussi ceux de la synthèse par email.").into_any(), nothing())}
            <div class="cols-side">
                <form class="panel" on:submit=move |e| { e.prevent_default(); run(); }><div class="head">{icon("plug")}<h2>{t("Cible")}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:14px">
                        <div class="form-row"><label for="pt-h">{t("Hôte ou IP")}</label><input id="pt-h" class="input mono" autocomplete="off" spellcheck="false" prop:value=move || host.get() on:input=move |e| host.set(event_target_value(&e))/></div>
                        <div class="form-row"><label for="pt-p">{t("Ports")}</label>
                            <input id="pt-p" class="input mono" class:err=move || err.get().is_some() autocomplete="off" prop:value=move || ports.get() on:input=move |e| ports.set(event_target_value(&e))/>
                            <span class="aide">{t("Liste ou plages : 80, 443, 8000-8010 (1 à 65535, 64 ports max).")}</span>
                            {move || err.get().map(|m| view! { <div class="form-erreur" role="alert">{icon_cls("alertc", "ico-sm")}{m}</div> })}</div>
                        <div><div class="fieldset-title">{t("Raccourcis")}</div><div style="display:flex;flex-wrap:wrap;gap:6px">
                            {model::PORT_SHORTCUTS.iter().map(|(l, v)| view! { <button type="button" class="btn btn-ghost btn-sm" on:click=move |_| ports.set(v.to_string())>{t(l)}</button> }).collect_view()}
                        </div></div>
                        <div class="form-row"><label for="pt-w">{t("Délai max par port")}</label>
                            <select id="pt-w" class="input w-sm" on:change=move |e| timeout.set(event_target_value(&e))>
                                {["1", "2", "3", "5", "10"].iter().map(|v| opt(v.to_string(), format!("{v} s"), *v == "2")).collect_view()}
                            </select></div>
                    </div>
                    <div class="foot">
                        <Show when=move || !running.get() fallback=|| busy_btn(t("Test…"))><button type="submit" class="btn btn-primary">{icon("play")}{t("Tester")}</button></Show>
                        {example_btn(example)}
                    </div>
                </form>
                <div class="panel"><div class="head">{icon("list")}<h2>{t("Résultats")}</h2><span class="right">{move || meta.get()}</span></div>
                    {move || fail.get().map(|m| view! { <div class="body tight">{err_note(m)}</div> })}
                    <Show when=move || rows.with(|r| !r.is_empty()) fallback=|| view! { <div>{empty("plug", t("Pas encore de test"), t("Indiquez un hôte et des ports, ou choisissez un raccourci."), nothing())}</div> }>
                        {move || {
                            let v = rows.get();
                            let done = v.iter().all(|x| x.res.is_some());
                            let open = v.iter().filter(|x| x.res.as_ref().map(|r| r.open).unwrap_or(false)).count();
                            let closed: Vec<u16> = v.iter().filter(|x| x.res.as_ref().map(|r| !r.open).unwrap_or(false)).map(|x| x.port).collect();
                            done.then(|| {
                                let (k, ic) = if closed.is_empty() { ("ok", "check") } else if open == 0 { ("ko", "xc") } else { ("warn", "alert") };
                                let title = if closed.is_empty() { tp("{n} ports ouverts sur {t}", &[("n", open.to_string()), ("t", v.len().to_string())]) }
                                    else { tp("{n} ports ouverts sur {t} — {c} fermé", &[("n", open.to_string()), ("t", v.len().to_string()), ("c", closed.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "))]) };
                                let hint = closed.iter().find(|p| **p == 3268).map(|_| t("Le catalogue global (3268) refuse la connexion : rôle GC absent ou pare-feu.")).unwrap_or_else(|| if closed.is_empty() { String::new() } else { t("Port fermé (connexion refusée) ou filtré (pas de réponse) : service arrêté ou pare-feu.") });
                                view! { <div class="body tight">{verdict(k, true, ic, title, hint, vec![])}</div> }
                            })
                        }}
                        <div class="body flush"><table class="tbl"><thead><tr><th class="num">{t("Port")}</th><th>{t("Service")}</th><th>{t("Résultat")}</th><th class="num">{t("Temps")}</th></tr></thead><tbody>
                            {move || rows.get().into_iter().map(|r| {
                                let svc = model::port_service(r.port);
                                let (cls, st) = match &r.res {
                                    None => ("", view! { <span class="st run">{t("test…")}</span> }.into_any()),
                                    Some(x) if x.open => ("", view! { <span class="st ok">{t("ouvert")}</span> }.into_any()),
                                    Some(x) => ("row-ko", view! { <span class="st ko">{match x.state.as_str() { "closed" => t("fermé — connexion refusée"), "filtered" => t("filtré — pas de réponse"), _ => format!("{} — {}", t("erreur"), x.message) }}</span> }.into_any()),
                                };
                                let time = r.res.as_ref().and_then(|x| x.rtt_ms).map(|v| format!("{} ms", dec(v, 0))).unwrap_or_else(|| "—".into());
                                view! { <tr class=cls><td class="num mono">{r.port}</td><td>{if svc.is_empty() { "—".into() } else { t(svc) }}</td><td>{st}</td><td class="num">{time}</td></tr> }
                            }).collect_view()}
                        </tbody></table></div>
                    </Show>
                </div>
            </div>
        </div>
    }
}

// ═════════════════════════════════════════════ Résolution DNS

pub fn dns() -> impl IntoView {
    let a = app();
    let q = RwSignal::new(String::new());
    let res = RwSignal::new(None::<DnsLookup>);
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let demo = RwSignal::new(false);
    let run = move || {
        let v = q.get_untracked().trim().to_string();
        if !model::is_host(&v) {
            err.set(Some(t("Indiquez un nom d'hôte ou une IPv4.")));
            return;
        }
        err.set(None);
        busy.set(true);
        demo.set(false);
        spawn_local(async move {
            let t0 = state::now_ms();
            match api::get::<DnsLookup>(&format!("/api/dns?q={}", api::enc(&v))).await {
                Ok(r) => {
                    let incons = r.answers.iter().filter(|x| x.consistent == Some(false)).count();
                    let out: String = r.answers.iter().map(|x| format!("{}\t{}\t{}\n", x.kind, x.value, x.back.clone().unwrap_or_default())).collect();
                    state::journal("Résolution DNS", &v, state::now_ms() - t0, if r.answers.is_empty() { "ko" } else if incons > 0 { "warn" } else { "ok" }, &tp("{n} réponse(s)", &[("n", r.answers.len().to_string())]), &out);
                    state::summarize("dns", if incons > 0 { "warn" } else { "ok" }, tp("{n} réponses", &[("n", r.answers.len().to_string())]), 0);
                    res.set(Some(r));
                }
                Err(e) => {
                    res.set(None);
                    err.set(Some(e.message));
                }
            }
            busy.set(false);
        });
    };
    Effect::new(move |_| {
        if let Some(("dns", v)) = a.handoff.get() {
            a.handoff.set(None);
            q.set(v);
            run();
        }
    });
    let send_to = move |view: &'static str| {
        let target = res.with_untracked(|r| r.as_ref().map(|r| r.query.clone())).unwrap_or_else(|| q.get_untracked());
        app().handoff.set(Some((view, target)));
        state::go(view);
    };
    view! {
        <div class="page">
            {page_head("dns", t("Résolution DNS"), view! { {badge_new()}<Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Résout un nom (A/AAAA) ou une IP (PTR) avec le résolveur du système, comme le font les autres outils d'ASK.").into_any(), nothing())}
            <form class="panel" style="margin-bottom:18px" on:submit=move |e| { e.prevent_default(); run(); }><div class="body"><div class="form-line">
                <div class="form-row grow" style="max-width:480px"><label for="dn-q">{t("Nom ou IP")}</label>
                    <input id="dn-q" class="input mono" class:err=move || err.get().is_some() autocomplete="off" spellcheck="false" prop:value=move || q.get() on:input=move |e| q.set(event_target_value(&e))/></div>
                <div class="form-actions">
                    <Show when=move || !busy.get() fallback=|| busy_btn(t("Résolution…"))><button type="submit" class="btn btn-primary">{icon("search")}{t("Résoudre")}</button></Show>
                    {example_btn(move || { q.set("srv-app-01.corp.example".into()); err.set(None); demo.set(true); res.set(Some(sample::dns())); })}
                </div></div>
                {move || err.get().map(|m| view! { <div class="form-erreur" role="alert" style="margin-top:8px">{icon_cls("alertc", "ico-sm")}{m}</div> })}
            </div></form>
            <div class="panel"><div class="head">{icon("globe")}<h2>{t("Réponses")}</h2><span class="right">{move || res.get().map(|r| tp("résolveur système · {ms} ms", &[("ms", dec(r.elapsed_ms, 0))]))}</span></div>
                {move || match res.get() {
                    None => view! { <div>{empty("globe", t("Pas encore de requête"), t("Saisissez un nom d'hôte (A, AAAA et le PTR de retour) ou une IP (PTR et l'A de retour)."), nothing())}</div> }.into_any(),
                    Some(r) => {
                        let has_aaaa = r.answers.iter().any(|x| x.kind == "AAAA");
                        let is_name = r.kind == "name";
                        let query = r.query.clone();
                        view! {
                            <div class="body flush"><table class="tbl"><thead><tr><th>{t("Requête")}</th><th>{t("Type")}</th><th>{t("Réponse")}</th><th>{if is_name { t("Retour (PTR)") } else { t("Retour (A)") }}</th><th>{t("Cohérence")}</th></tr></thead><tbody>
                                {r.answers.iter().map(|x| {
                                    let (cls, st) = match x.consistent {
                                        Some(true) => ("", view! { <span class="st ok">{t("aller-retour cohérent")}</span> }.into_any()),
                                        Some(false) => ("row-warn", view! { <span class="st warn">{if is_name { t("PTR différent (enregistrement résiduel ?)") } else { t("A différent (enregistrement résiduel ?)") }}</span> }.into_any()),
                                        None => ("", view! { <span class="muted">{if x.kind == "AAAA" { "".to_string() } else { t("pas de retour") }}</span> }.into_any()),
                                    };
                                    view! { <tr class=cls><td class="mono">{query.clone()}</td><td>{x.kind.clone()}</td><td class="mono">{x.value.clone()}</td><td class="mono">{x.back.clone().unwrap_or_default()}</td><td>{st}</td></tr> }
                                }).collect_view()}
                                {(r.answers.is_empty()).then(|| view! { <tr class="row-ko"><td class="mono">{query.clone()}</td><td>{if is_name { "A" } else { "PTR" }}</td><td colspan="3"><span class="st ko">{t("aucune réponse (nom inconnu du résolveur)")}</span></td></tr> })}
                                {(is_name && !has_aaaa && !r.answers.is_empty()).then(|| view! { <tr><td class="mono">{query.clone()}</td><td>"AAAA"</td><td class="muted">{t("aucune")}</td><td></td><td></td></tr> })}
                            </tbody></table></div>
                            <div class="foot"><span class="muted">{t("Actions :")}</span>
                                <button type="button" class="btn btn-ghost btn-sm" on:click=move |_| send_to("ping")>{t("Pinger")}</button>
                                <button type="button" class="btn btn-ghost btn-sm" on:click=move |_| send_to("trace")>{t("Traceroute")}</button>
                                <button type="button" class="btn btn-ghost btn-sm" on:click=move |_| send_to("port")>{t("Tester des ports")}</button></div>
                        }.into_any()
                    }
                }}
            </div>
        </div>
    }
}
