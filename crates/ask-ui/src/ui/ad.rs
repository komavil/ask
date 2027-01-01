// SPDX-License-Identifier: AGPL-3.0-or-later
//! Active Directory : réplication (graphe, liens, actualisation automatique, « Où ça bloque ? »),
//! diagnostic des causes (flux, cartes), objets non répliqués (AD, DNS, DHCP), réparation (sortie en direct).

use super::common::*;
use crate::api::{self, Stream};
use crate::i18n::{dec, t, tp};
use crate::model::{self, esc, *};
use crate::state::{self, app};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::OnceLock;

/// Dernière topologie lue (partagée avec la réparation).
fn topology() -> RwSignal<Option<Topology>> {
    static T: OnceLock<RwSignal<Option<Topology>>> = OnceLock::new();
    *T.get_or_init(|| RwSignal::new(None))
}

/// Clé de rapprochement d'un DC (nom court en minuscules).
fn dc_key(s: &str) -> String {
    s.split('.').next().unwrap_or(s).trim().to_ascii_lowercase()
}

/// « 2026-12-19 23:41:00 » → « 19/12 23:41 » (aujourd'hui : « 14:31:58 »).
fn short_time(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() || s == "0" {
        return "—".into();
    }
    let (d, h) = s.split_once([' ', 'T']).unwrap_or((s, ""));
    let parts: Vec<&str> = d.split(['-', '/']).collect();
    let today = {
        let n = js_sys::Date::new_0();
        format!("{:04}-{:02}-{:02}", n.get_full_year(), n.get_month() + 1, n.get_date())
    };
    if d == today {
        return h.to_string();
    }
    if parts.len() == 3 && parts[0].len() == 4 {
        format!("{}/{} {}", parts[2], parts[1], h.get(..5).unwrap_or(h))
    } else {
        s.to_string()
    }
}

fn status_text(code: &str) -> String {
    match code.trim() {
        "1722" => t("1722 · RPC indisponible"),
        "1256" => t("1256 · serveur distant indisponible"),
        "8524" => t("8524 · DSA introuvable (DNS)"),
        "8453" => t("8453 · accès refusé (réplication)"),
        "8606" => t("8606 · objets persistants (lingering)"),
        "1908" => t("1908 · contrôleur de domaine introuvable"),
        "5" => t("5 · accès refusé"),
        c => c.to_string(),
    }
}

// ═════════════════════════════════════════════ Réplication

const SITE_COLORS: [&str; 6] = ["#49afd9", "#8a63d2", "#62a420", "#f57600", "#c25fa6", "#a3c43a"];

fn ad_graph(topo: &Topology, causes: &BTreeMap<String, Vec<(String, String)>>) -> String {
    let (w, h) = (640.0, 420.0);
    let (cx, cy) = (w / 2.0, h / 2.0);
    let n = topo.dcs.len().max(1);
    let mut sites: Vec<String> = Vec::new();
    for d in &topo.dcs {
        if !sites.contains(&d.site) {
            sites.push(d.site.clone());
        }
    }
    let pos: Vec<(String, f64, f64)> = topo
        .dcs
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let a = -std::f64::consts::PI * 3.0 / 4.0 + i as f64 * 2.0 * std::f64::consts::PI / n as f64;
            let r = if n <= 2 { 160.0 } else { 150.0 };
            (d.name.clone(), cx + r * a.cos() * 1.45, cy + r * a.sin() * 0.92)
        })
        .collect();
    let p = |name: &str| pos.iter().find(|x| x.0.eq_ignore_ascii_case(name)).map(|x| (x.1, x.2));
    let mut e = String::new();
    for l in &topo.links {
        let (Some(a), Some(b)) = (p(&l.from), p(&l.to)) else { continue };
        let k = if l.failures > 0 || (l.status != "0" && !l.status.is_empty()) { "ko" } else if l.in_progress { "prog" } else { "ok" };
        let c = match k { "ko" => "#d06b5e", "prog" => "#f57600", _ => "#62a420" };
        let (mx, my) = ((a.0 + b.0) / 2.0, (a.1 + b.1) / 2.0);
        let (dx, dy) = (b.1 - a.1, a.0 - b.0);
        let len = (dx * dx + dy * dy).sqrt().max(1.0);
        let (qx, qy) = (mx + dx / len * 26.0, my + dy / len * 26.0);
        let wdt = if k == "ok" { 2 } else { 3 };
        let dash = match k { "ko" => String::new(), "prog" => "stroke-dasharray=\"7 6\"".into(), _ => "stroke-dasharray=\"5 7\"".into() };
        let tip = format!("{} → {}|{}:{}|{}:{}|{}:{}", l.from, l.to, t("Échecs"), l.failures, t("Dernier succès"), short_time(&l.last_success), t("Statut"), if k == "ko" { status_text(&l.status) } else if k == "prog" { t("en cours") } else { t("à jour") });
        e.push_str(&format!(
            "<path data-tip=\"{}\" d=\"M{:.1} {:.1} Q{qx:.1} {qy:.1} {:.1} {:.1}\" fill=\"none\" stroke=\"{c}\" stroke-width=\"{wdt}\" stroke-linecap=\"round\" {dash} opacity=\"{}\"/>",
            esc(&tip), a.0, a.1, b.0, b.1, if k == "ok" { ".85" } else { "1" }
        ));
        e.push_str(&format!("<path data-tip=\"{}\" d=\"M{:.1} {:.1} Q{qx:.1} {qy:.1} {:.1} {:.1}\" fill=\"none\" stroke=\"transparent\" stroke-width=\"12\"/>", esc(&tip), a.0, a.1, b.0, b.1));
        let (px, py) = (0.25 * a.0 + 0.5 * qx + 0.25 * b.0, 0.25 * a.1 + 0.5 * qy + 0.25 * b.1);
        let ang = (b.1 - a.1).atan2(b.0 - a.0).to_degrees();
        e.push_str(&format!("<path d=\"M-7,-6 L9,0 L-7,6 Z\" fill=\"{c}\" stroke=\"#0b1117\" stroke-width=\"1\" transform=\"translate({px:.1},{py:.1}) rotate({ang:.1})\"/>"));
    }
    let mut nodes = String::new();
    for d in &topo.dcs {
        let Some((x, y)) = p(&d.name) else { continue };
        let si = sites.iter().position(|s| s == &d.site).unwrap_or(0);
        let col = SITE_COLORS[si % SITE_COLORS.len()];
        let bad = topo.links.iter().any(|l| l.to.eq_ignore_ascii_case(&d.name) && (l.failures > 0 || (l.status != "0" && !l.status.is_empty())));
        let prog = topo.links.iter().any(|l| l.to.eq_ignore_ascii_case(&d.name) && l.in_progress);
        let ring = if bad { "#d06b5e" } else if prog { "#f57600" } else { col };
        let cs = causes.get(&dc_key(&d.name)).cloned().unwrap_or_default();
        let mut tip = format!("{}|{}:{}", d.name, t("Site"), d.site);
        if bad {
            tip.push_str(&format!("|!ko:✖ {}", t("réplication entrante en échec")));
        }
        for (sev, txt) in &cs {
            tip.push_str(&format!("|!{}:{} {}", if sev == "ko" { "ko" } else { "warn" }, if sev == "ko" { "✖" } else { "▲" }, txt));
        }
        if bad || prog {
            nodes.push_str(&format!("<circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"38\" fill=\"none\" stroke=\"{ring}\" stroke-width=\"2\" opacity=\".35\"/>"));
        }
        nodes.push_str(&format!("<g data-tip=\"{}\"><circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"31\" fill=\"#1b2730\" stroke=\"{ring}\" stroke-width=\"2.5\"/>", esc(&tip)));
        nodes.push_str(&format!("<g transform=\"translate({:.1},{:.1}) scale(.75)\" style=\"color:{col}\"><use href=\"#i-server\" width=\"24\" height=\"24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"/></g>", x - 9.0, y - 20.0));
        nodes.push_str(&format!("<text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" style=\"fill:#e9ecef;font:600 14px var(--font)\">{}</text></g>", y + 16.0, esc(&d.name)));
        nodes.push_str(&format!("<text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" style=\"fill:#95a1a9;font:12px var(--font)\">{}</text>", y + if y > cy { 54.0 } else { -44.0 }, esc(&d.site)));
        if !cs.is_empty() {
            let col = if cs.iter().any(|c| c.0 == "ko") { "#d06b5e" } else { "#f57600" };
            nodes.push_str(&format!("<g><circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"11\" fill=\"{col}\" stroke=\"#0b1117\" stroke-width=\"2\"/><text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\" style=\"fill:#0b0e14;font:700 12px var(--font)\">{}</text></g>", x + 24.0, y - 24.0, x + 24.0, y - 20.0, cs.len()));
        }
    }
    format!("{e}{nodes}")
}

thread_local! {
    static REPL_TIMER: RefCell<Option<i32>> = const { RefCell::new(None) };
    static BLOCK_STREAM: RefCell<Option<Stream>> = const { RefCell::new(None) };
}

#[derive(Clone, Copy)]
struct Repl {
    topo: RwSignal<Option<Topology>>,
    err: RwSignal<Option<String>>,
    busy: RwSignal<bool>,
    demo: RwSignal<bool>,
    auto: RwSignal<bool>,
    last: RwSignal<String>,
}

fn repl_fetch(r: Repl, is_demo: bool) {
    r.busy.set(true);
    let t0 = state::now_ms();
    spawn_local(async move {
        let url = if is_demo { "/api/adrepl?demo=1" } else { "/api/adrepl" };
        match api::get::<Topology>(url).await {
            Ok(tp_) => {
                r.err.set(None);
                r.demo.set(is_demo);
                r.last.set(state::now_hms());
                let fails = tp_.links.iter().filter(|l| l.failures > 0 || (l.status != "0" && !l.status.is_empty())).count();
                let prog = tp_.links.iter().filter(|l| l.in_progress).count();
                let mut sites: Vec<&str> = tp_.dcs.iter().map(|d| d.site.as_str()).collect();
                sites.sort_unstable();
                sites.dedup();
                let mut sub = tp("{n} / {t} lien(s) en échec", &[("n", fails.to_string()), ("t", tp_.links.len().to_string())]);
                if prog > 0 {
                    sub.push_str(&format!(" · {}", tp("{n} en cours", &[("n", prog.to_string())])));
                }
                state::summarize("repl", if fails > 0 { "ko" } else { "ok" }, sub, fails as u32);
                state::summarize("repl-short", if fails > 0 { "ko" } else { "ok" }, if fails > 0 { tp("{n} en échec", &[("n", fails.to_string())]) } else { t("à jour") }, 0);
                state::summarize("ad-info", "plain", tp("{d} DC · {s} sites", &[("d", tp_.dcs.len().to_string()), ("s", sites.len().to_string())]), 0);
                if !is_demo && !r.auto.get_untracked() {
                    state::journal("Réplication AD", &format!("{} DC", tp_.dcs.len()), state::now_ms() - t0, if fails > 0 { "ko" } else { "ok" }, &if fails > 0 { tp("{n} lien(s) en échec", &[("n", fails.to_string())]) } else { t("à jour") }, "");
                }
                r.topo.set(Some(tp_));
                repl_start_auto(r, is_demo);
            }
            Err(e) => {
                r.err.set(Some(e.message));
                repl_stop_auto(r);
            }
        }
        r.busy.set(false);
    });
}

/// Actualisation automatique toutes les 10 s tant que la vue a été analysée (tâche « Pause »).
fn repl_start_auto(r: Repl, is_demo: bool) {
    let fails = r.topo.with_untracked(|t| t.as_ref().map(|t| t.links.iter().filter(|l| l.failures > 0).count()).unwrap_or(0));
    let task = state::Task { id: "repl", title: t("Réplication AD — actualisation auto 10 s"), sub: tp("dernière : {h} · {n} lien(s) en échec", &[("h", state::now_hms()), ("n", fails.to_string())]), view: "repl", stop_label: "Pause" };
    if REPL_TIMER.with(|t| t.borrow().is_some()) {
        state::task_set(task, Some(Rc::new(move || repl_stop_auto(r))));
        return;
    }
    r.auto.set(true);
    let id = state::set_interval(move || if !r.busy.get_untracked() { repl_fetch(r, is_demo) }, 10_000);
    REPL_TIMER.with(|t| *t.borrow_mut() = Some(id));
    state::task_set(task, Some(Rc::new(move || repl_stop_auto(r))));
}

fn repl_stop_auto(r: Repl) {
    REPL_TIMER.with(|t| {
        if let Some(id) = t.borrow_mut().take() {
            state::clear_interval(id);
        }
    });
    r.auto.set(false);
    state::task_end("repl");
}

pub fn repl() -> impl IntoView {
    let a = app();
    let topo = topology();
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let demo = RwSignal::new(false);
    let auto = RwSignal::new(false);
    let last = RwSignal::new(String::new());
    let block = RwSignal::new(None::<(String, Vec<Line>, Option<&'static str>)>);
    let r = Repl { topo, err, busy, demo, auto, last };
    let stop_auto = move || repl_stop_auto(r);
    let f1 = move |d: bool| repl_fetch(r, d);
    let f2 = f1;
    let f3 = f1;
    let f4 = f1;
    let blockcheck = move |from: String, to: String| {
        if let Some(s) = BLOCK_STREAM.with(|x| x.borrow_mut().take()) {
            s.stop();
        }
        let title = tp("{a} → {b} (TCP 135)", &[("a", to.clone()), ("b", from.clone())]);
        if demo.get_untracked() {
            block.set(Some((title, vec![
                ("meta", tp("traceroute TCP vers {h} port 135, 30 sauts max", &[("h", format!("{from}.corp.example (198.51.100.14)"))])),
                ("", format!("  1   192.0.2.254        {} ms", dec(0.6, 1))),
                ("", format!("  2   203.0.113.202      {} ms   {}", dec(3.1, 1), t("(lien inter-sites)"))),
                ("", "  3   *".into()),
                ("", "  4   *".into()),
                ("err", format!("⛔ {}", t("blocage après le saut 2 (203.0.113.202) : TCP 135 n'atteint pas 198.51.100.14 — pare-feu inter-sites ?"))),
            ], Some("ko"))));
            return;
        }
        block.set(Some((title.clone(), vec![], None)));
        let on: api::OnEvent = Rc::new(move |ev: &str, v: Value| {
            let push = |c: &'static str, s: String| block.update(|b| if let Some(b) = b { b.1.push((c, s)); });
            match ev {
                "start" => push("meta", tp("traceroute {m} vers {ip} port {p}", &[("m", v["method"].as_str().unwrap_or("TCP").to_string()), ("ip", v["ip"].as_str().unwrap_or("").to_string()), ("p", v["port"].to_string())])),
                "hop" => {
                    let ip = v["ip"].as_str().unwrap_or("");
                    let line = if ip.is_empty() { format!("{:>3}   *", v["ttl"]) } else { format!("{:>3}   {:<16}  {}", v["ttl"], ip, v["rtt_ms"].as_f64().map(|x| format!("{} ms", dec(x, 1))).unwrap_or_default()) };
                    push(if v["reached"].as_bool().unwrap_or(false) { "ok" } else { "" }, line);
                }
                "verdict" => {
                    let ok = v["verdict"].as_str() == Some("reachable");
                    push(if ok { "ok" } else { "err" }, format!("{} {}", if ok { "✓" } else { "⛔" }, v["text"].as_str().unwrap_or("")));
                    block.update(|b| if let Some(b) = b { b.2 = Some(if ok { "ok" } else { "ko" }); });
                }
                "error" => push("err", api::stream_error(&v)),
                "end" => {
                    BLOCK_STREAM.with(|x| x.borrow_mut().take());
                    block.update(|b| if let Some(b) = b { if b.2.is_none() { b.2 = Some("stop"); } });
                }
                _ => {}
            }
        });
        let s = api::sse(&format!("/api/blockcheck?host={}&port=135", api::enc(&from)), &["start", "hop", "verdict"], on);
        BLOCK_STREAM.with(|x| *x.borrow_mut() = Some(s));
    };
    let causes = a.dc_causes;
    let graph = Memo::new(move |_| topo.with(|t| t.as_ref().map(|t| causes.with(|c| ad_graph(t, c))).unwrap_or_default()));
    Effect::new(move |_| {
        if let Some(("repl", _)) = a.handoff.get() {
            a.handoff.set(None);
        }
    });
    let follow = RwSignal::new(true);
    view! {
        <div class="page">
            {page_head("repl", t("Réplication"), view! { <Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                view! { {t("Topologie de réplication entre tous les contrôleurs de domaine (")}<code>"repadmin /showrepl * /csv"</code>" + "<code>"/queue"</code>{t("). La flèche pointe vers le DC qui")}" "<b style="color:var(--title);font-weight:500">{t("reçoit")}</b>{t(". À lancer depuis un DC.")} }.into_any(),
                view! {
                    <Show when=move || topo.with(|t| t.is_some()) && err.get().is_none()>
                        <span class="muted">{move || if auto.get() { view! { <span class="dot busy" style="display:inline-block;margin-right:6px"></span>{tp("Actualisation auto toutes les 10 s · {h}", &[("h", last.get())])} }.into_any() } else { tp("Actualisation en pause · {h}", &[("h", last.get())]).into_any() }}</span>
                        {
                            let f = f1;
                            move || if auto.get() { view! { <button type="button" class="btn btn-ghost" on:click=move |_| stop_auto()>{icon("pause")}{t("Pause")}</button> }.into_any() }
                            else { view! { <button type="button" class="btn btn-ghost" on:click=move |_| f(demo.get_untracked())>{icon("play")}{t("Reprendre")}</button> }.into_any() }
                        }
                    </Show>
                    {let f = f2; example_btn(move || { stop_auto(); f(true) })}
                    {let f = f3; move || if busy.get() { busy_btn(t("Analyse…")).into_any() } else { view! { <button type="button" class="btn btn-primary" on:click=move |_| { stop_auto(); f(false) }>{icon("sync")}{t("Analyser la réplication")}</button> }.into_any() }}
                }.into_any())}
            {move || err.get().map(|m| view! { <div class="note err" style="margin-bottom:18px"><b>{if m.contains("repadmin") { t("repadmin introuvable.") } else { t("Lecture impossible.") }}</b>" "
                {t("Ce poste n'est pas un contrôleur de domaine (ou les outils RSAT AD DS ne sont pas installés). Lancez ASK sur un DC, en service ou en double-clic.")}<br/><span class="mono" style="font-size:12px">{m}</span></div> })}
            {
                let f = f4;
                move || (topo.with(|t| t.is_none()) && err.get().is_none()).then(|| {
                    let fa = f;
                    let fb = f;
                    view! { <div class="panel">{empty("sync", t("Réplication pas encore analysée"), t("ASK lit l'état de réplication de tous les DC du domaine depuis ce DC. Rien n'est modifié. Le graphe se rafraîchit ensuite seul toutes les 10 s tant que la page est ouverte."),
                        view! { <div class="form-actions"><button type="button" class="btn btn-primary" on:click=move |_| fa(false)>{icon("sync")}{t("Analyser la réplication")}</button>
                            <button type="button" class="btn btn-ghost" on:click=move |_| fb(true)>{icon("flask")}{t("Voir un exemple")}</button></div> }.into_any())}</div> }
                })
            }
            {move || topo.get().map(|tp_| {
                let fails: Vec<ReplLink> = tp_.links.iter().filter(|l| l.failures > 0 || (l.status != "0" && !l.status.is_empty())).cloned().collect();
                let prog: Vec<ReplLink> = tp_.links.iter().filter(|l| l.in_progress).cloned().collect();
                let mut sites: Vec<String> = Vec::new();
                for d in &tp_.dcs { if !sites.contains(&d.site) { sites.push(d.site.clone()); } }
                let ncauses = causes.with(|c| tp_.dcs.iter().filter(|d| c.get(&dc_key(&d.name)).map(|v| !v.is_empty()).unwrap_or(false)).count());
                let mut links = tp_.links.clone();
                links.sort_by(|a, b| {
                    let ka = (a.failures > 0 || (a.status != "0" && !a.status.is_empty()), a.in_progress);
                    let kb = (b.failures > 0 || (b.status != "0" && !b.status.is_empty()), b.in_progress);
                    kb.cmp(&ka).then(b.last_success.cmp(&a.last_success))
                });
                let repair_dc = fails.first().map(|l| l.to.clone()).or_else(|| tp_.dcs.first().map(|d| d.name.clone())).unwrap_or_default();
                let rdc = repair_dc.clone();
                view! {
                    <div class="stack">
                        {(!prog.is_empty()).then(|| view! { <div class="banner warn" style="border:1px solid rgba(245,118,0,.45);padding:8px 14px">{icon("sync")}<span class="txt"><b>{t("Réplication en cours :")}</b>" "{prog.iter().map(|l| format!("{} → {}", l.from, l.to)).collect::<Vec<_>>().join(", ")}</span></div> })}
                        <div class="panel"><div class="body tight"><div class="kpi-strip">
                            <div><div class="k">{t("Contrôleurs")}</div><div class="v">{tp_.dcs.len()}</div></div>
                            <div><div class="k">{t("Sites")}</div><div class="v">{sites.len()}</div></div>
                            <div><div class="k">{t("Liens")}</div><div class="v">{tp_.links.len()}</div></div>
                            <div><div class="k">{t("En échec")}</div><div class={if fails.is_empty() { "v ok" } else { "v ko" }}>{fails.len()}</div></div>
                            <div><div class="k">{t("En cours")}</div><div class={if prog.is_empty() { "v" } else { "v warn" }}>{prog.len()}</div></div>
                            <div><div class="k">{t("Causes détectées")}</div><div class={if ncauses > 0 { "v warn" } else { "v" }}>{ncauses}" "<small>"DC"</small></div></div>
                        </div></div></div>
                        <div class="cols-2">
                            <div class="panel"><div class="head">{icon("topo")}<h2>{t("Topologie")}</h2></div><div class="body" style="padding:12px">
                                {tip_wrap(view! { <div class="graph-wrap"><svg viewBox="0 0 640 420" role="img" aria-label=tp("Topologie de réplication : {d} DC, {f} lien(s) en échec", &[("d", tp_.dcs.len().to_string()), ("f", fails.len().to_string())]) inner_html=move || graph.get()></svg></div> }.into_any())}
                                <div class="legend" style="margin-top:10px"><span><i style="border-color:#62a420;border-top-style:dashed"></i>{t("à jour")}</span><span><i style="border-color:#f57600;border-top-width:3px;border-top-style:dashed"></i>{t("en cours")}</span>
                                    <span><i style="border-color:#d06b5e;border-top-width:3px"></i>{t("en échec")}</span><span><i class="dotl" style="background:#d06b5e"></i>{t("cause détectée (diagnostic)")}</span>
                                    {sites.iter().enumerate().map(|(i, s)| view! { <span><i class="dotl" style=format!("background:{}", SITE_COLORS[i % SITE_COLORS.len()])></i>{s.clone()}</span> }).collect_view()}</div></div></div>
                            <div class="panel"><div class="head">{icon("list")}<h2>{t("Liens")}</h2><span class="right">{t("en échec d'abord")}</span></div>
                                <div class="body flush"><table class="tbl compact repl-links"><thead><tr><th>{t("Source → Destination")}</th><th class="num">{t("Échecs")}</th><th>{t("Dernier succès")}</th><th>{t("Statut")}</th></tr></thead><tbody>
                                    {links.into_iter().map(|l| {
                                        let ko = l.failures > 0 || (l.status != "0" && !l.status.is_empty());
                                        let (from, to) = (l.from.clone(), l.to.clone());
                                        view! { <tr class={if ko { "row-ko" } else if l.in_progress { "row-warn" } else { "" }}>
                                            <td>{format!("{} → {}", l.from, l.to)}</td>
                                            <td class={if ko { "num ko-t" } else { "num" }}>{l.failures}</td>
                                            <td class="tnum">{short_time(&l.last_success)}</td>
                                            <td>{if ko { view! { <div class="repl-cell"><span class="st ko">{status_text(&l.status)}</span>
                                                    <button type="button" class="btn btn-outline btn-sm" on:click=move |_| blockcheck(from.clone(), to.clone())>{icon("route")}{t("Où ça bloque ?")}</button></div> }.into_any() }
                                                else if l.in_progress { view! { <span class="st run">{t("en cours")}</span> }.into_any() }
                                                else { view! { <span class="st ok">{t("à jour")}</span> }.into_any() }}</td>
                                        </tr> }
                                    }).collect_view()}
                                </tbody></table></div>
                                <div class="foot"><button type="button" class="btn btn-outline btn-sm" on:click=move |_| { app().handoff.set(Some(("reparer", rdc.clone()))); state::go("reparer"); }>{icon("wrench")}{tp("Réparer {dc}", &[("dc", repair_dc.clone())])}</button>
                                    <a class="btn btn-ghost btn-sm" href="#/diag">{icon("steth")}{t("Diagnostiquer les causes")}</a></div></div>
                        </div>
                        {move || block.get().map(|(title, lines, st)| {
                            let sig = RwSignal::new(lines.clone());
                            let text = lines.iter().map(|l| l.1.clone()).collect::<Vec<_>>().join("\n");
                            view! { <div class="panel"><div class="head">{icon("route")}<h2>{tp("Où ça bloque ? {t}", &[("t", title)])}</h2>
                                <span class="right">{match st { None => view! { <span class="live">{t("En direct")}</span> }.into_any(), Some("ok") => view! { <span class="done-ok">{t("Terminé · joignable")}</span> }.into_any(), Some("ko") => view! { <span class="done-ko">{t("Terminé · bloqué")}</span> }.into_any(), _ => view! { <span class="muted">{t("Arrêté")}</span> }.into_any() }}
                                    <button type="button" class="icon-btn sm" aria-label=t("Copier") title=t("Copier") on:click=move |_| state::copy_text(&text)>{icon("copy")}</button></span></div>
                                <div class="body" style="padding:12px">{console(sig, follow, "max-height:180px", Signal::derive(|| false))}</div></div> }
                        })}
                    </div>
                }
            })}
        </div>
    }
}

// ═════════════════════════════════════════════ Diagnostic des causes

thread_local! {
    static DIAG_STREAM: RefCell<Option<Stream>> = const { RefCell::new(None) };
}

pub fn diag() -> impl IntoView {
    let a = app();
    let checks = RwSignal::new(Vec::<DiagCheck>::new());
    let total = RwSignal::new(0usize);
    let running = RwSignal::new(false);
    let commands = RwSignal::new(Vec::<String>::new());
    let secs = RwSignal::new(None::<f64>);
    let err = RwSignal::new(None::<String>);
    let demo = RwSignal::new(false);
    let start = move |is_demo: bool| {
        if let Some(s) = DIAG_STREAM.with(|x| x.borrow_mut().take()) {
            s.stop();
        }
        err.set(None);
        secs.set(None);
        demo.set(is_demo);
        running.set(true);
        checks.set(Vec::new());
        let t0 = state::now_ms();
        state::task_set(state::Task { id: "diag", title: t("Diagnostic des causes"), sub: tp("depuis {h}", &[("h", state::now_hms())]), view: "diag", stop_label: "Arrêter" },
            Some(Rc::new(|| { if let Some(s) = DIAG_STREAM.with(|x| x.borrow_mut().take()) { s.stop(); } })));
        let on: api::OnEvent = Rc::new(move |ev: &str, v: Value| match ev {
            "start" => {
                total.set(v["total"].as_u64().unwrap_or(10) as usize);
                let list: Vec<DiagCheck> = v["checks"].as_array().map(|a| a.iter().map(|c| DiagCheck { id: c["id"].as_str().unwrap_or("").into(), label: c["label"].as_str().unwrap_or("").into(), severity: "run".into(), ..Default::default() }).collect()).unwrap_or_default();
                checks.set(list);
            }
            "check" => {
                if let Ok(c) = serde_json::from_value::<DiagCheck>(v) {
                    checks.update(|l| match l.iter_mut().find(|x| x.id == c.id) { Some(x) => *x = c, None => l.push(c) });
                }
            }
            "done" => {
                secs.set(v["secs"].as_f64());
                commands.set(v["commands"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default());
            }
            "error" => err.set(Some(api::stream_error(&v))),
            "end" => {
                DIAG_STREAM.with(|x| x.borrow_mut().take());
                running.set(false);
                state::task_end("diag");
                checks.update(|l| l.iter_mut().filter(|c| c.severity == "run").for_each(|c| c.severity = "skip".into()));
                let list = checks.get_untracked();
                let ko = list.iter().filter(|c| c.severity == "error").count();
                let warn = list.iter().filter(|c| c.severity == "warn").count();
                // Pastilles par DC pour le graphe de réplication.
                let mut by_dc: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
                for c in &list {
                    for it in &c.items {
                        let sev = model::sev_of(&it.severity);
                        if sev == "ko" || sev == "warn" {
                            for part in it.dc.split(['→', ',']) {
                                let k = dc_key(part);
                                if !k.is_empty() && !k.contains(' ') {
                                    by_dc.entry(k).or_default().push((sev.to_string(), format!("{} : {}", t(&c.label), it.detail.clone())));
                                }
                            }
                        }
                    }
                }
                a.dc_causes.set(by_dc);
                if !list.is_empty() && err.get_untracked().is_none() {
                    state::summarize("diag", if ko > 0 { "ko" } else if warn > 0 { "warn" } else { "ok" }, tp("problèmes · {w} à surveiller", &[("w", warn.to_string())]), ko as u32);
                    state::summarize("diag-short", if ko > 0 { "ko" } else { "ok" }, tp("{n} problèmes", &[("n", ko.to_string())]), 0);
                    if !is_demo {
                        let out: String = list.iter().map(|c| format!("[{}] {}\n{}", c.severity, t(&c.label), c.items.iter().map(|i| format!("  {} : {}\n", i.dc, i.detail)).collect::<String>())).collect();
                        state::journal("Diagnostic des causes", &t("tous les DC"), state::now_ms() - t0, if ko > 0 { "ko" } else if warn > 0 { "warn" } else { "ok" }, &tp("{k} problème(s), {w} à surveiller", &[("k", ko.to_string()), ("w", warn.to_string())]), &out);
                    }
                }
            }
            _ => {}
        });
        let url = if is_demo { "/api/addiag/stream?demo=1" } else { "/api/addiag/stream" };
        let s = api::sse(url, &["start", "check", "done"], on);
        DIAG_STREAM.with(|x| *x.borrow_mut() = Some(s));
    };
    let count = move |sev: &str| checks.with(|l| l.iter().filter(|c| model::sev_of(&c.severity) == sev).count());
    view! {
        <div class="page">
            {page_head("diag", t("Diagnostic des causes"), view! { <Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("10 contrôles en parallèle (un processus PowerShell isolé par contrôle) sur tous les DC : les causes latentes qui casseront la réplication au prochain cycle. Résultats reportés en pastilles sur le graphe de réplication.").into_any(),
                view! { {example_btn(move || start(true))}
                    {move || if running.get() { busy_btn(tp("{d} / {t} contrôles…", &[("d", checks.with(|l| l.iter().filter(|c| c.severity != "run").count()).to_string()), ("t", total.get().to_string())])).into_any() }
                     else { view! { <button type="button" class="btn btn-primary" on:click=move |_| start(false)>{icon("steth")}{t("Lancer le diagnostic")}</button> }.into_any() }} }.into_any())}
            {move || err.get().map(|m| view! { <div style="margin-bottom:18px">{err_note(m)}</div> })}
            <Show when=move || checks.with(|l| !l.is_empty()) fallback=move || view! { <div class="panel">{empty("steth", t("Diagnostic pas encore lancé"), t("Dix contrôles : DNS des DC, horloge, ports AD, USN rollback, tombstone, partages et droits SYSVOL, DFSR, espace disque, canal sécurisé. Lecture seule."), nothing())}</div> }>
                <div class="panel" style="margin-bottom:18px"><div class="body tight"><div class="kpi-strip">
                    <div><div class="k">{t("Problèmes")}</div><div class={move || if count("ko") > 0 { "v ko" } else { "v" }}>{move || count("ko")}</div></div>
                    <div><div class="k">{t("À surveiller")}</div><div class={move || if count("warn") > 0 { "v warn" } else { "v" }}>{move || count("warn")}</div></div>
                    <div><div class="k">{t("OK")}</div><div class="v ok">{move || count("ok")}</div></div>
                    <div><div class="k">{t("Non vérifié")}</div><div class="v">{move || count("skip")}</div></div>
                    <div><div class="k">{t("DC interrogés")}</div><div class="v">{move || { let mut d: Vec<String> = checks.with(|l| l.iter().flat_map(|c| c.items.iter().map(|i| dc_key(&i.dc))).filter(|k| !k.contains(' ')).collect()); d.sort(); d.dedup(); d.len() }}</div></div>
                    <div><div class="k">{t("Durée")}</div><div class="v">{move || secs.get().map(|s| view! { {format!("{:.0}", s)}" "<small>"s"</small> }.into_any()).unwrap_or_else(|| "—".into_any())}</div></div>
                </div></div></div>
                <div class="diag-grid">
                    {move || checks.get().into_iter().map(|c| {
                        let sev = if c.severity == "run" { "run" } else { model::sev_of(&c.severity) };
                        let cls = if sev == "run" { "skip" } else { sev };
                        let ndc = c.items.len();
                        let body = if sev == "run" {
                            view! { <div class="body tight muted">{t("Interrogation des DC…")}</div> }.into_any()
                        } else if sev == "ok" || c.items.iter().all(|i| model::sev_of(&i.severity) == "ok") && !c.items.is_empty() && sev == "ok" {
                            let items = c.items.clone();
                            let open = RwSignal::new(false);
                            view! { <div class="body tight"><span class="st ok">{if ndc > 0 { tp("{n} DC conformes", &[("n", ndc.to_string())]) } else { t("Conforme") }}</span>" "
                                {(!items.is_empty()).then(|| view! { <button type="button" class="btn btn-link btn-sm" style="min-height:0" on:click=move |_| open.update(|o| *o = !*o)>{move || if open.get() { t("Masquer") } else { t("Détail") }}</button> })}
                                <Show when=move || open.get()><table class="tbl compact" style="margin-top:8px"><tbody>{items.iter().map(|i| view! { <tr><td style="width:32%">{i.dc.clone()}</td><td class="wrap">{i.detail.clone()}</td></tr> }).collect_view()}</tbody></table></Show></div> }.into_any()
                        } else if c.items.is_empty() {
                            view! { <div class="body tight muted">{t("Aucun résultat.")}</div> }.into_any()
                        } else {
                            view! { <div class="body flush" style="padding-top:8px"><table class="tbl compact"><tbody>
                                {c.items.iter().map(|i| view! { <tr><td style="width:32%">{i.dc.clone()}</td><td style="width:24%">{sev_view(model::sev_of(&i.severity))}</td><td class="wrap">{i.detail.clone()}</td></tr> }).collect_view()}
                            </tbody></table></div> }.into_any()
                        };
                        view! { <div class=format!("panel diag-card sev-{cls}")><div class="head"><h2>{t(&c.label)}</h2><span class="right">{sev_view(sev)}</span></div>
                            {(sev != "run" && !c.hint.is_empty()).then(|| view! { <div class="hint">{t(&c.hint)}</div> })}{body}</div> }
                    }).collect_view()}
                </div>
                <Show when=move || commands.with(|c| !c.is_empty())>
                    <div class="panel" style="margin-top:18px"><div class="head">{icon("copy")}<h2>{t("Commandes natives complémentaires")}</h2><span class="right muted">{t("clic = copier")}</span></div>
                        <div class="body" style="display:flex;flex-wrap:wrap;gap:8px">
                            {move || commands.get().into_iter().map(|c| { let c2 = c.clone(); view! { <button type="button" class="cmdline" style="cursor:copy" on:click=move |_| state::copy_text(&c2)>{c}</button> } }).collect_view()}
                        </div></div>
                </Show>
            </Show>
        </div>
    }
}

// ═════════════════════════════════════════════ Objets non répliqués

fn chips_of(list: &[String], cls: &'static str) -> impl IntoView {
    list.iter().map(|d| view! { <span class=format!("dc-chip {cls}")>{d.clone()}</span> }).collect_view()
}

fn kind_label(k: &str) -> String {
    match k {
        "user" => t("utilisateur"),
        "computer" => t("ordinateur"),
        "group" => t("groupe"),
        x => x.to_string(),
    }
}

pub fn objets() -> impl IntoView {
    let kind = RwSignal::new("user".to_string());
    let show_dns = RwSignal::new(true);
    let show_dhcp = RwSignal::new(true);
    let res = RwSignal::new(None::<AdDiff>);
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let demo = RwSignal::new(false);
    let run = move |is_demo: bool| {
        busy.set(true);
        err.set(None);
        let k = kind.get_untracked();
        let t0 = state::now_ms();
        spawn_local(async move {
            let url = format!("/api/addiff?type={k}{}", if is_demo { "&demo=1" } else { "" });
            match api::get::<AdDiff>(&url).await {
                Ok(r) => {
                    demo.set(is_demo);
                    let n = r.objects.len() + r.dns.diffs.len() + r.dhcp.diffs.len();
                    state::summarize("objets", if n > 0 { "warn" } else { "ok" }, tp("{n} écarts", &[("n", n.to_string())]), 0);
                    if !is_demo {
                        state::journal("Objets non répliqués", &format!("{} DC · {k}", r.dcs.len()), state::now_ms() - t0, if n > 0 { "warn" } else { "ok" }, &tp("{n} écart(s)", &[("n", n.to_string())]), "");
                    }
                    res.set(Some(r));
                }
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    let export = move || {
        let Some(r) = res.get_untracked() else { return };
        let mut rows: Vec<(String, Vec<String>)> = Vec::new();
        for o in &r.objects {
            rows.push(("warn".into(), vec![t("Objet AD"), o.name.clone(), kind_label(&o.kind), o.present.join(", "), o.deleted.join(", "), o.absent.join(", ")]));
        }
        for d in &r.dns.diffs {
            rows.push(("warn".into(), vec!["DNS".into(), format!("{} ({})", d.name, d.kind_dns), d.zone.clone(), d.present.join(", "), String::new(), d.missing.join(", ")]));
        }
        for d in &r.dhcp.diffs {
            rows.push(("warn".into(), vec!["DHCP".into(), d.name.clone(), d.kind.clone(), d.present.join(", "), String::new(), d.missing.join(", ")]));
        }
        let html = model::html_table_page(&t("ASK — objets non répliqués"), &[t("Domaine"), t("Élément"), t("Type"), t("Présent sur"), t("Supprimé sur"), t("Absent sur")], &rows);
        state::download("ask-objets-non-repliques.html", "text/html", &html);
    };
    let colgroup = || view! { <colgroup><col style="width:24%"/><col style="width:12%"/><col style="width:16%"/><col style="width:16%"/><col style="width:14%"/><col style="width:18%"/></colgroup> };
    view! {
        <div class="page">
            {page_head("objets", t("Objets non répliqués"), view! { <Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Objets AD (et tombstones), enregistrements DNS des zones intégrées et éléments DHCP présents sur certains DC mais pas sur d'autres.").into_any(),
                view! { <button type="button" class="btn btn-ghost" disabled=move || res.with(|r| r.is_none()) on:click=move |_| export()>{icon("download")}{t("Exporter (HTML)")}</button> }.into_any())}
            <div class="panel" style="margin-bottom:18px"><div class="body"><div class="form-line">
                <div class="form-row"><span class="lbl">{t("Objets AD")}</span>{btn_group(t("Type d'objet"), vec![("user".into(), t("Utilisateurs")), ("computer".into(), t("Ordinateurs")), ("group".into(), t("Groupes")), ("all".into(), t("Tous"))], kind)}</div>
                <label class="check"><input type="checkbox" prop:checked=move || show_dns.get() on:change=move |e| show_dns.set(event_target_checked(&e))/>"DNS"</label>
                <label class="check"><input type="checkbox" prop:checked=move || show_dhcp.get() on:change=move |e| show_dhcp.set(event_target_checked(&e))/>"DHCP"</label>
                <div class="form-actions">
                    <Show when=move || !busy.get() fallback=|| busy_btn(t("Recherche…"))><button type="button" class="btn btn-primary" on:click=move |_| run(false)>{icon("search")}{t("Rechercher")}</button></Show>
                    {example_btn(move || run(true))}</div>
                <div class="legend" style="margin-left:auto"><span><span class="dc-chip ok">"dc"</span>{t("présent")}</span><span><span class="dc-chip warn">"dc"</span>{t("supprimé (tombstone)")}</span><span><span class="dc-chip ko">"dc"</span>{t("jamais vu")}</span></div>
            </div></div></div>
            {move || err.get().map(|m| view! { <div style="margin-bottom:18px">{err_note(m)}</div> })}
            {move || match res.get() {
                None => view! { <div class="panel">{empty("cube", t("Pas encore de recherche"), t("ASK compare chaque DC (objets et tombstones), les zones DNS intégrées et les serveurs DHCP. Lecture seule."), nothing())}</div> }.into_any(),
                Some(r) => {
                    let ndc = r.dcs.len();
                    view! { <div class="stack">
                        <div class="panel"><div class="head">{icon_cls("users", "ico-violet")}<h2>{t("Objets Active Directory")}</h2><span class="right"><span class={if r.objects.is_empty() { "ok-t" } else { "ko-t" }}>{r.objects.len()}</span>" "{tp("divergents sur {n} DC", &[("n", ndc.to_string())])}</span></div>
                            <div class="body flush">{if r.objects.is_empty() { view! { <div class="body tight"><span class="st ok">{t("Aucun objet divergent.")}</span></div> }.into_any() } else { view! {
                                <table class="tbl fixed">{colgroup()}<thead><tr><th>{t("Objet")}</th><th>{t("Type")}</th><th>{t("Présent sur")}</th><th>{t("Supprimé sur")}</th><th>{t("Absent sur")}</th><th>{t("Nature")}</th></tr></thead><tbody>
                                    {r.objects.iter().map(|o| view! { <tr><td class="wrap"><b style="font-weight:500">{o.name.clone()}</b></td><td>{kind_label(&o.kind)}</td>
                                        <td>{chips_of(&o.present, "ok")}</td><td>{chips_of(&o.deleted, "warn")}</td><td>{chips_of(&o.absent, "ko")}</td>
                                        <td>{match o.nature.as_str() { "residual" => view! { <span class="badge warn">{t("Résiduel à purger")}</span> }.into_any(), "creation" => view! { <span class="badge cyan">{t("Création à conserver")}</span> }.into_any(), _ => view! { <span class="badge">{t("Retard de réplication")}</span> }.into_any() }}</td></tr> }).collect_view()}
                                </tbody></table> }.into_any() }}</div></div>
                        <Show when=move || show_dns.get()>
                            {let d = r.dns.clone(); view! {
                            <div class="panel"><div class="head">{icon("globe")}<h2>{t("Enregistrements DNS (zones intégrées AD, hors SOA)")}</h2><span class="right">{if d.available { view! { <span class={if d.diffs.is_empty() { "ok-t" } else { "warn-t" }}>{d.diffs.len()}</span>" "{t("divergence(s)")} }.into_any() } else { t("non disponible sur ce poste").into_any() }}</span></div>
                                <div class="body flush">{if d.diffs.is_empty() { view! { <div class="body tight"><span class={if d.available { "st ok" } else { "st plain" }}>{if d.available { t("Zones identiques sur tous les DC.") } else { t("Module DnsServer absent (RSAT DNS).") }}</span></div> }.into_any() } else { view! {
                                    <table class="tbl fixed">{colgroup()}<thead><tr><th>{t("Enregistrement")}</th><th>{t("Type")}</th><th>{t("Zone")}</th><th>{t("Présent sur")}</th><th>{t("Absent sur")}</th><th>{t("Nature")}</th></tr></thead><tbody>
                                        {d.diffs.iter().map(|x| view! { <tr><td class="mono wrap">{x.name.clone()}</td><td>{x.kind_dns.clone()}</td><td>{x.zone.clone()}</td><td>{chips_of(&x.present, "ok")}</td><td>{chips_of(&x.missing, "ko")}</td><td><span class="badge">{t("Retard de réplication")}</span></td></tr> }).collect_view()}
                                    </tbody></table> }.into_any() }}</div></div> }}
                        </Show>
                        <Show when=move || show_dhcp.get()>
                            {let d = r.dhcp.clone(); view! {
                            <div class="panel"><div class="head">{icon("server")}<h2>{t("Éléments DHCP")}</h2><span class="right">{d.servers.clone().map(|s| format!("{} : {} · ", t("serveurs"), s.join(", ")))}{if d.available { view! { <span class={if d.diffs.is_empty() { "ok-t" } else { "warn-t" }}>{d.diffs.len()}</span>" "{t("divergence(s)")} }.into_any() } else { t("non disponible sur ce poste").into_any() }}</span></div>
                                <div class="body flush">{if d.diffs.is_empty() { view! { <div class="body tight"><span class={if d.available { "st ok" } else { "st plain" }}>{if d.available { t("Étendues et réservations identiques.") } else { t("Module DhcpServer absent (RSAT DHCP).") }}</span></div> }.into_any() } else { view! {
                                    <table class="tbl fixed">{colgroup()}<thead><tr><th>{t("Élément")}</th><th>{t("Nature")}</th><th>{t("Étendue")}</th><th>{t("Présent sur")}</th><th>{t("Absent sur")}</th><th></th></tr></thead><tbody>
                                        {d.diffs.iter().map(|x| view! { <tr><td class="mono wrap">{x.name.clone()}</td><td>{x.kind.clone()}</td><td class="mono">{if x.scope.is_empty() { "—".to_string() } else { x.scope.clone() }}</td><td>{chips_of(&x.present, "ok")}</td><td>{chips_of(&x.missing, "ko")}</td><td></td></tr> }).collect_view()}
                                    </tbody></table> }.into_any() }}</div></div> }}
                        </Show>
                    </div> }.into_any()
                }
            }}
        </div>
    }
}

// ═════════════════════════════════════════════ Réparation

thread_local! {
    static FIX_STREAM: RefCell<Option<Stream>> = const { RefCell::new(None) };
}

fn fix_cmd(id: &str, dc: &str) -> String {
    let d = if dc.is_empty() { "<dc>" } else { dc };
    match id {
        "sync" => format!("repadmin /syncall {d} /A /d /e /P"),
        "kcc" => format!("repadmin /kcc {d}"),
        "queue" => format!("repadmin /queue {d}"),
        "showrepl" => format!("repadmin /showrepl {d}"),
        "dcdiag" => format!("dcdiag /s:{d} /test:replications"),
        "regdns" => format!("nltest /server:{d} /dsregdns"),
        _ => String::new(),
    }
}

fn fix_title(id: &str) -> &'static str {
    match id {
        "sync" => "Forcer la réplication",
        "kcc" => "Recalculer la topologie",
        "queue" => "File d'attente",
        "showrepl" => "État détaillé",
        "dcdiag" => "Diagnostic de réplication",
        "regdns" => "Réenregistrer le DNS du DC",
        _ => "Action",
    }
}

pub fn reparer() -> impl IntoView {
    let a = app();
    let topo = topology();
    let actions = RwSignal::new(Vec::<(String, String)>::new());
    let dc = RwSignal::new(String::new());
    let action = RwSignal::new("sync".to_string());
    let lines = RwSignal::new(Vec::<Line>::new());
    let running = RwSignal::new(false);
    let result = RwSignal::new(None::<(bool, String)>);
    let started = RwSignal::new((0.0, String::new()));
    let follow = RwSignal::new(true);
    let tick = RwSignal::new(0u32);
    let cmd_shown = RwSignal::new(String::new());
    spawn_local(async move {
        if let Ok(v) = api::get::<Vec<Value>>("/api/adfix/actions").await {
            actions.set(v.iter().map(|x| (x["id"].as_str().unwrap_or("").to_string(), x["label"].as_str().unwrap_or("").to_string())).collect());
        }
    });
    Effect::new(move |_| {
        if let Some(("reparer", v)) = a.handoff.get() {
            a.handoff.set(None);
            dc.set(v);
        }
    });
    Effect::new(move |_| {
        if dc.get_untracked().is_empty() {
            if let Some(t_) = topo.get() {
                let first = t_.links.iter().find(|l| l.failures > 0).map(|l| l.to.clone()).or_else(|| t_.dcs.first().map(|d| d.name.clone()));
                if let Some(f) = first {
                    dc.set(f);
                }
            }
        }
    });
    let execute = move || {
        let d = dc.get_untracked().trim().to_string();
        let act = action.get_untracked();
        if let Some(s) = FIX_STREAM.with(|x| x.borrow_mut().take()) {
            s.stop();
        }
        lines.set(vec![("meta", format!("▶ {}", fix_cmd(&act, &d)))]);
        cmd_shown.set(fix_cmd(&act, &d));
        result.set(None);
        running.set(true);
        started.set((state::now_ms(), state::now_hms()));
        let id = state::set_interval(move || tick.update(|x| *x += 1), 1000);
        let t0 = state::now_ms();
        let d2 = d.clone();
        state::task_set(state::Task { id: "reparer", title: tp("Réparation — {d} · {c}", &[("d", d.clone()), ("c", fix_cmd(&act, &d))]), sub: tp("depuis {h}", &[("h", state::now_hms())]), view: "reparer", stop_label: "Arrêter" },
            Some(Rc::new(|| { if let Some(s) = FIX_STREAM.with(|x| x.borrow_mut().take()) { s.stop(); } })));
        let on: api::OnEvent = Rc::new(move |ev: &str, v: Value| match ev {
            "start" => {
                let c = v["cmd"].as_str().unwrap_or("").to_string();
                cmd_shown.set(c.clone());
                lines.set(vec![("meta", format!("▶ {c}"))]);
            }
            "line" => {
                let s = v["text"].as_str().unwrap_or("").to_string();
                let cls = line_class(&s);
                let cls = if cls.is_empty() && s.starts_with("    ") { "dim" } else { cls };
                lines.update(|l| { l.push((cls, s)); if l.len() > 5000 { l.drain(..1000); } });
            }
            "done" => {
                let ok = v["ok"].as_bool().unwrap_or(false);
                let code = v["code"].as_i64().map(|c| c.to_string()).unwrap_or_else(|| "?".into());
                lines.update(|l| l.push((if ok { "ok" } else { "err" }, if ok { format!("✓ {}", t("terminé")) } else { tp("✖ terminé avec le code {c}", &[("c", code.clone())]) })));
                result.set(Some((ok, code)));
            }
            "error" => {
                let m = api::stream_error(&v);
                lines.update(|l| l.push(("err", m.clone())));
                result.set(Some((false, m)));
            }
            "stopped" => lines.update(|l| l.push(("meta", t("■ arrêté")))),
            "end" => {
                FIX_STREAM.with(|x| x.borrow_mut().take());
                running.set(false);
                state::clear_interval(id);
                state::task_end("reparer");
                let out = lines.with_untracked(|l| l.iter().map(|x| x.1.clone()).collect::<Vec<_>>().join("\n"));
                let ok = result.get_untracked().map(|r| r.0).unwrap_or(false);
                state::journal("Réparation", &format!("{d2} · {}", cmd_shown.get_untracked()), state::now_ms() - t0, if ok { "ok" } else { "ko" }, &if ok { t("terminé") } else { t("échec ou arrêt") }, &out);
            }
            _ => {}
        });
        let s = api::post_sse("/api/adfix", json!({ "action": act, "dc": d }), on);
        FIX_STREAM.with(|x| *x.borrow_mut() = Some(s));
    };
    let ask = move || {
        let d = dc.get_untracked().trim().to_string();
        if d.is_empty() {
            state::toast("warn", &t("Choisissez le DC cible."), "");
            return;
        }
        let act = action.get_untracked();
        if act == "sync" || act == "kcc" || act == "regdns" {
            let (title, text) = match act.as_str() {
                "sync" => (tp("Forcer la réplication de {d} ?", &[("d", d.clone())]), t("Toutes les partitions sont poussées vers les partenaires. Sans danger, mais génère du trafic inter-sites.")),
                "kcc" => (tp("Recalculer la topologie de {d} ?", &[("d", d.clone())]), t("Le KCC recrée les connexions de réplication manquantes. Sans danger.")),
                _ => (tp("Réenregistrer le DNS de {d} ?", &[("d", d.clone())]), t("Les enregistrements SRV et A du DC sont réécrits dans la zone. Sans danger.")),
            };
            state::confirm(state::Confirm { id: 0, kind: "warn", icon: "sync", title, body: vec![tp("Commande exécutée sur {d} :", &[("d", d.clone())]), text], note: String::new(), cmd: fix_cmd(&act, &d), ok_label: t("Exécuter"), check: None }, move |_| execute());
        } else {
            execute();
        }
    };
    let dc_options = Memo::new(move |_| {
        topo.with(|t_| {
            t_.as_ref()
                .map(|t_| {
                    let mut v: Vec<(String, i64)> = t_.dcs.iter().map(|d| (d.name.clone(), t_.links.iter().filter(|l| l.to.eq_ignore_ascii_case(&d.name)).map(|l| l.failures).sum())).collect();
                    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                    v
                })
                .unwrap_or_default()
        })
    });
    view! {
        <div class="page">
            {page_head("reparer", t("Réparation"), nothing(), t("Liste fermée d'actions sur le DC choisi ; la sortie s'affiche en direct. Droits d'administration du domaine requis.").into_any(), nothing())}
            <div class="cols-side">
                <div class="panel"><div class="head">{icon("wrench")}<h2>{t("Action")}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:14px">
                        <div class="form-row"><label for="rp-dc">{t("DC cible")}</label>
                            {move || if dc_options.with(|o| o.is_empty()) {
                                view! { <input id="rp-dc" class="input mono" autocomplete="off" spellcheck="false" prop:value=move || dc.get() on:input=move |e| dc.set(event_target_value(&e))/>
                                    <span class="aide">{t("Nom du DC (FQDN ou court). Analysez la réplication pour choisir dans la liste.")}</span> }.into_any()
                            } else {
                                view! { <select id="rp-dc" class="input" on:change=move |e| dc.set(event_target_value(&e))>
                                    {dc_options.get().into_iter().map(|(n, f)| { let n2 = n.clone(); view! { <option value=n.clone() selected=move || dc.get().eq_ignore_ascii_case(&n2)>{if f > 0 { tp("{d} — en échec ({n} échecs entrants)", &[("d", n.clone()), ("n", f.to_string())]) } else { n.clone() }}</option> } }).collect_view()}
                                </select><span class="aide">{t("Les DC en échec sont en tête.")}</span> }.into_any()
                            }}</div>
                        <div class="rcards" style="grid-template-columns:1fr" role="radiogroup" aria-label=t("Action")>
                            {move || {
                                let list = actions.get();
                                let ids: Vec<String> = if list.is_empty() { ["sync", "kcc", "dcdiag", "queue", "showrepl", "regdns"].iter().map(|s| s.to_string()).collect() } else { list.iter().map(|x| x.0.clone()).collect() };
                                ids.into_iter().map(|id| {
                                    let id2 = id.clone();
                                    let id3 = id.clone();
                                    let id4 = id.clone();
                                    let title = t(fix_title(&id));
                                    view! { <label class="rcard" class:on=move || action.get() == id2>
                                        <input type="radio" name="rp" prop:checked=move || action.get() == id3 on:change=move |_| action.set(id4.clone())/>
                                        <div><b>{title}</b><code>{move || fix_cmd(&id, &dc.get())}</code></div></label> }
                                }).collect_view()
                            }}
                        </div></div>
                    <div class="foot">
                        <Show when=move || !running.get() fallback=|| busy_btn(t("Exécution…"))><button type="button" class="btn btn-primary" on:click=move |_| ask()>{icon("play")}{move || tp("Exécuter sur {d}", &[("d", if dc.get().is_empty() { "…".into() } else { dc.get() })])}</button></Show></div></div>
                <div class="panel"><div class="head">{icon("list")}<h2>{t("Sortie")}</h2>
                    <span class="right">
                        {move || if running.get() { view! { <span class="live">{t("En direct")}</span><button type="button" class="btn btn-danger btn-sm" on:click=move |_| { if let Some(s) = FIX_STREAM.with(|x| x.borrow_mut().take()) { s.stop(); } }>{icon("stop")}{t("Arrêter")}</button> }.into_any() }
                            else { match result.get() { Some((true, c)) => view! { <span class="done-ok">{icon_cls("check", "ico-sm")}{tp("Terminé · code {c}", &[("c", c)])}</span> }.into_any(), Some((false, _)) => view! { <span class="done-ko">{t("Échec")}</span> }.into_any(), None => ().into_any() } }}
                        <button type="button" class="icon-btn sm" aria-label=t("Copier") title=t("Copier") on:click=move |_| state::copy_text(&lines.with_untracked(|l| l.iter().map(|x| x.1.clone()).collect::<Vec<_>>().join("\n")))>{icon("copy")}</button>
                        <button type="button" class="icon-btn sm" aria-label=t("Télécharger") title=t("Télécharger") on:click=move |_| state::download("ask-reparation.txt", "text/plain", &lines.with_untracked(|l| l.iter().map(|x| x.1.clone()).collect::<Vec<_>>().join("\n")))>{icon("download")}</button></span></div>
                    <div class="body" style="padding:12px">
                        <Show when=move || lines.with(|l| !l.is_empty()) fallback=|| view! { <div>{empty("wrench", t("Aucune action lancée"), t("Choisissez le DC et l'action : la sortie de la commande s'affiche ici ligne par ligne."), nothing())}</div> }>
                            <div class="console-bar"><span class="cmdline">{move || cmd_shown.get()}</span><span class="spacer"></span>
                                <span>{move || { tick.track(); let (t0, h) = started.get(); tp("démarré à {h} · {d}", &[("h", h), ("d", model::duration_short(((state::now_ms() - t0) / 1000.0) as u64))]) }}</span>
                                <label class="check" style="min-height:0"><input type="checkbox" prop:checked=move || follow.get() on:change=move |e| follow.set(event_target_checked(&e))/>{t("Défilement auto")}</label></div>
                            {console(lines, follow, "min-height:420px;max-height:640px", Signal::derive(move || running.get()))}
                        </Show>
                    </div></div>
            </div>
        </div>
    }
}
