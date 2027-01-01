// SPDX-License-Identifier: AGPL-3.0-or-later
//! Traceroute en direct (flux SSE) : sauts enrichis (nom, pays, ville, AS), carte du chemin (fond Natural
//! Earth hors ligne, zoom / déplacement), point de blocage, détection de changement de route.

use super::common::*;
use crate::api::{self, Stream};
use crate::i18n::{dec, int, ms, t, tp};
use crate::model::{self, esc, GeoStatus, Hop};
use crate::sample;
use crate::state::{self, app};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

const WORLD: &str = include_str!("../world_path.txt");
const LS_ROUTES: &str = "ask.trace.routes";

thread_local! {
    static STREAM: RefCell<Option<Stream>> = const { RefCell::new(None) };
}

#[derive(Clone, Debug, PartialEq, Default)]
struct Run {
    dest: String,
    ip: String,
    hops: Vec<Hop>,
    running: bool,
    done: Option<bool>,
    error: Option<String>,
    changed: Vec<usize>,
    prev_when: String,
    demo: bool,
}

/// Carte SVG : grille, continents, chemin, points (villes) avec numéros de sauts.
fn map_svg(r: &Run) -> (String, (f64, f64, f64, f64)) {
    let (w, h) = (720.0, 360.0);
    let mut pts: Vec<(String, f64, f64, Vec<u32>)> = Vec::new();
    for hop in &r.hops {
        if let Some((lat, lon)) = hop.coords() {
            let city = if hop.city.is_empty() { hop.country.clone() } else { hop.city.clone() };
            match pts.iter_mut().find(|p| p.0 == city) {
                Some(p) => p.3.push(hop.ttl),
                None => pts.push((city, lat, lon, vec![hop.ttl])),
            }
        }
    }
    let mut s = format!("<rect x=\"0\" y=\"0\" width=\"{w}\" height=\"{h}\" fill=\"#0b1117\"/>");
    let mut lon = -180.0;
    while lon <= 180.0 {
        let x = model::project(0.0, lon).0;
        s.push_str(&format!("<line x1=\"{x}\" y1=\"0\" x2=\"{x}\" y2=\"{h}\" stroke=\"#1c2a37\" stroke-width=\".03\"/>"));
        lon += 10.0;
    }
    let mut lat = -90.0;
    while lat <= 90.0 {
        let y = model::project(lat, 0.0).1;
        s.push_str(&format!("<line x1=\"0\" y1=\"{y}\" x2=\"{w}\" y2=\"{y}\" stroke=\"#1c2a37\" stroke-width=\".03\"/>"));
        lat += 10.0;
    }
    s.push_str(&format!("<path d=\"{WORLD}\" fill=\"#1a2a37\" stroke=\"#36506a\" stroke-width=\".06\"/>"));
    if pts.is_empty() {
        return (s, (0.0, 0.0, w, h));
    }
    let xy: Vec<(f64, f64)> = pts.iter().map(|p| model::project(p.1, p.2)).collect();
    let d: String = xy.iter().enumerate().map(|(i, (x, y))| format!("{}{x:.2} {y:.2}", if i == 0 { "M" } else { " L" })).collect();
    let dash = if r.running { ".4 .25" } else { "none" };
    s.push_str(&format!("<path d=\"{d}\" fill=\"none\" stroke=\"#49afd9\" stroke-width=\".14\" stroke-dasharray=\"{dash}\"/>"));
    let (minx, maxx) = xy.iter().fold((f64::MAX, f64::MIN), |a, p| (a.0.min(p.0), a.1.max(p.0)));
    let (miny, maxy) = xy.iter().fold((f64::MAX, f64::MIN), |a, p| (a.0.min(p.1), a.1.max(p.1)));
    // Cadre : au moins 30 × 18 (une région), proportions 5/3, marge pour les étiquettes.
    let bw = ((maxx - minx) + 12.0).max(30.0);
    let bh = ((maxy - miny) + 8.0).max(18.0).max(bw * 0.6);
    let bw = bw.max(bh / 0.6);
    let cx = (minx + maxx) / 2.0;
    let cy = (miny + maxy) / 2.0;
    let k = bw / 30.0;
    let blocked = r.done == Some(false);
    let n = pts.len();
    for (i, (p, (x, y))) in pts.iter().zip(xy.iter()).enumerate() {
        let end = i + 1 == n;
        let col = if end && blocked { "#d06b5e" } else if end && r.done == Some(true) { "#9be38c" } else { "#49afd9" };
        let left = i == 0 && n > 1 && x < &xy[n - 1].0;
        let (dx, anchor) = if left { (-0.5 * k, "end") } else { (0.5 * k, "start") };
        let hops = p.3.iter().map(|h| h.to_string()).collect::<Vec<_>>().join(", ");
        s.push_str(&format!(
            "<circle cx=\"{x:.2}\" cy=\"{y:.2}\" r=\"{:.2}\" fill=\"{col}\" stroke=\"#0b1117\" stroke-width=\"{:.2}\"/><text x=\"{:.2}\" y=\"{:.2}\" text-anchor=\"{anchor}\" style=\"fill:#e9ecef;font:600 {:.2}px var(--font)\">{}</text><text x=\"{:.2}\" y=\"{:.2}\" text-anchor=\"{anchor}\" style=\"fill:#adbbc4;font:{:.2}px var(--font)\">{}</text>",
            if end { 0.36 * k } else { 0.28 * k },
            0.08 * k,
            x + dx,
            y - 0.12 * k,
            0.74 * k,
            esc(&p.0),
            x + dx,
            y + 0.72 * k,
            0.66 * k,
            esc(&tp("sauts {h}", &[("h", hops)]))
        ));
    }
    (s, (cx - bw / 2.0, cy - bh / 2.0, bw, bh))
}

pub fn view() -> impl IntoView {
    let a = app();
    let host = RwSignal::new(state::ls_get("ask.trace.host").unwrap_or_default());
    let run = RwSignal::new(Run::default());
    let show_map = RwSignal::new(true);
    let geo = RwSignal::new(None::<GeoStatus>);
    let err = RwSignal::new(None::<String>);
    spawn_local(async move {
        if let Ok(g) = api::get::<GeoStatus>("/api/geoip/status").await {
            geo.set(Some(g));
        }
    });
    let stop = move || {
        if let Some(s) = STREAM.with(|x| x.borrow_mut().take()) {
            s.stop();
        }
    };
    let start = move || {
        let h = host.get_untracked().trim().to_string();
        if !model::is_host(&h) {
            err.set(Some(t("Indiquez un hôte ou une IP valide.")));
            return;
        }
        err.set(None);
        stop();
        state::ls_set("ask.trace.host", &h);
        run.set(Run { dest: h.clone(), running: true, ..Default::default() });
        let t0 = state::now_ms();
        let dest = h.clone();
        state::task_set(
            state::Task { id: "trace", title: tp("Traceroute — {h}", &[("h", h.clone())]), sub: tp("depuis {h}", &[("h", state::now_hms())]), view: "trace", stop_label: "Arrêter" },
            Some(Rc::new(move || {
                if let Some(s) = STREAM.with(|x| x.borrow_mut().take()) {
                    s.stop();
                }
            })),
        );
        let on: api::OnEvent = Rc::new(move |ev: &str, v: Value| match ev {
            "start" => run.update(|r| r.ip = v["ip"].as_str().unwrap_or("").to_string()),
            "hop" => {
                if let Ok(hop) = serde_json::from_value::<Hop>(v) {
                    run.update(|r| r.hops.push(hop));
                }
            }
            "done" => run.update(|r| r.done = Some(v["reached"].as_bool().unwrap_or(false))),
            "error" => run.update(|r| r.error = Some(api::stream_error(&v))),
            "end" | "stopped" => {
                if ev == "stopped" {
                    return;
                }
                STREAM.with(|x| x.borrow_mut().take());
                state::task_end("trace");
                let mut r = run.get_untracked();
                r.running = false;
                if r.error.is_none() && !r.hops.is_empty() {
                    let sig = model::route_signature(&r.hops);
                    let mut routes: BTreeMap<String, (Vec<String>, String)> = state::ls_json(LS_ROUTES).unwrap_or_default();
                    if let Some((old, when)) = routes.get(&dest) {
                        r.changed = model::route_changes(old, &sig);
                        r.prev_when = when.clone();
                    }
                    if r.done.is_some() {
                        routes.insert(dest.clone(), (sig, state::now_hms()));
                        state::ls_set_json(LS_ROUTES, &routes);
                    }
                    let reached = r.done == Some(true);
                    let out: String = r.hops.iter().map(|h| format!("{:>2}  {}  {}  {}\n", h.ttl, if h.ip.is_empty() { "*" } else { &h.ip }, h.host, h.best_rtt().map(ms).unwrap_or_default())).collect();
                    let summary = if reached { tp("atteint en {n} sauts", &[("n", r.hops.len().to_string())]) } else { t("destination non atteinte") };
                    state::journal("Traceroute", &dest, state::now_ms() - t0, if reached { "ok" } else { "ko" }, &summary, &out);
                    state::summarize("trace", if reached { "ok" } else { "ko" }, if reached { tp("{n} sauts", &[("n", r.hops.len().to_string())]) } else { t("bloqué") }, 0);
                }
                run.set(r);
            }
            _ => {}
        });
        let s = api::sse(&format!("/api/traceroute?host={}", api::enc(&h)), &["start", "hop", "done"], on);
        STREAM.with(|x| *x.borrow_mut() = Some(s));
    };
    Effect::new(move |_| {
        if let Some(("trace", v)) = a.handoff.get() {
            a.handoff.set(None);
            host.set(v);
            start();
        }
    });
    let example = move || {
        stop();
        host.set("www.example.com".into());
        run.set(Run { dest: "www.example.com".into(), ip: "203.0.113.80".into(), hops: sample::trace_hops(), done: Some(true), demo: true, ..Default::default() });
    };
    let mapdata = Memo::new(move |_| run.with(map_svg));
    let content = Signal::derive(move || mapdata.get().0);
    let base = Signal::derive(move || mapdata.get().1);
    let aria = Signal::derive(move || {
        let cities: Vec<String> = run.with(|r| {
            let mut c: Vec<String> = Vec::new();
            for h in &r.hops {
                if !h.city.is_empty() && !c.contains(&h.city) {
                    c.push(h.city.clone());
                }
            }
            c
        });
        tp("Carte du chemin : {c}", &[("c", cities.join(", "))])
    });
    let max_rtt = Memo::new(move |_| run.with(|r| r.hops.iter().filter_map(Hop::best_rtt).fold(20.0f64, f64::max)));
    view! {
        <div class="page">
            {page_head("trace", t("Traceroute"), view! { <Show when=move || run.with(|r| r.demo)><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Vrai ICMP/UDP sans droits administrateur. Chaque saut : nom, pays, ville, AS (base hors ligne) et latence ; le dernier saut qui répond est marqué comme point de blocage.").into_any(), nothing())}
            <form class="panel" style="margin-bottom:18px" on:submit=move |e| { e.prevent_default(); start(); }><div class="body">
                <div class="form-line">
                    <div class="form-row grow" style="max-width:420px"><label for="tr-h">{t("Hôte ou IP")}</label>
                        <input id="tr-h" class="input mono" class:err=move || err.get().is_some() autocomplete="off" spellcheck="false" prop:value=move || host.get() on:input=move |e| host.set(event_target_value(&e))/>
                        {move || err.get().map(|m| view! { <span class="form-erreur">{icon_cls("alertc", "ico-sm")}{m}</span> })}</div>
                    <div class="form-row"><span class="lbl">" "</span><div class="form-actions">
                        <Show when=move || run.with(|r| r.running) fallback=move || view! {
                            <button type="submit" class="btn btn-primary">{icon("play")}{t("Lancer")}</button>{example_btn(example)} }>
                            {move || busy_btn(tp("Saut {n}…", &[("n", (run.with(|r| r.hops.len()) + 1).to_string())]))}
                            <button type="button" class="btn btn-danger" on:click=move |_| stop()>{icon("stop")}{t("Arrêter")}</button>
                        </Show>
                    </div></div>
                    <div class="form-row"><span class="lbl">" "</span><label class="sw-row"><span class="switch"><input type="checkbox" prop:checked=move || show_map.get() on:change=move |e| show_map.set(event_target_checked(&e))/><span class="slider"></span></span>{t("Carte")}</label></div>
                    <div style="margin-left:auto;text-align:right" class="muted">
                        {move || match geo.get() {
                            Some(g) if g.loc > 0 || g.asn > 0 => tp("Base géoloc : {a} AS / {r} plages · mise à jour il y a {d} j", &[("a", int(g.asn as i64)), ("r", int(g.loc as i64)), ("d", g.age.map(|x| x.to_string()).unwrap_or_else(|| "?".into()))]),
                            _ => t("Base géoloc absente : pas de pays, de ville ni de carte."),
                        }}<br/><a href="#/bases">{t("Gérer les bases de référence")}</a></div>
                </div>
            </div></form>
            {move || run.with(|r| (!r.changed.is_empty() && !r.running).then(|| {
                let first = r.changed[0];
                let last = *r.changed.last().unwrap_or(&first);
                let span = if first == last { tp("le saut {a} diffère", &[("a", first.to_string())]) } else { tp("les sauts {a} à {b} diffèrent", &[("a", first.to_string()), ("b", last.to_string())]) };
                view! { <div class="note warn" style="margin-bottom:14px"><b>{t("La route a changé")}</b>" "{tp("depuis le dernier passage vers {d} ({w}) : {s}.", &[("d", r.dest.clone()), ("w", r.prev_when.clone()), ("s", span)])}</div> }
            }))}
            {move || run.with(|r| r.error.clone()).map(|m| view! { <div style="margin-bottom:18px">{err_note(m)}</div> })}
            {move || run.with(|r| {
                let last = model::last_answering(&r.hops).cloned();
                match r.done {
                    Some(true) => {
                        let fin = r.hops.last().and_then(Hop::best_rtt).map(ms).unwrap_or_default();
                        let silent = r.hops.iter().rposition(|h| h.ip.is_empty()).map(|i| r.hops[i].ttl);
                        let txt = match silent { Some(s) => tp("Latence finale {r} · aucun saut muet après le {s}.", &[("r", fin.clone()), ("s", s.to_string())]), None => tp("Latence finale {r} · tous les sauts ont répondu.", &[("r", fin.clone())]) };
                        Some(view! { <div style="margin-bottom:18px">{verdict("ok", true, "check", tp("Destination {ip} atteinte en {n} sauts", &[("ip", r.ip.clone()), ("n", r.hops.len().to_string())]), txt, vec![])}</div> }.into_any())
                    }
                    Some(false) => {
                        let (title, txt) = match last {
                            Some(h) => {
                                let (asn, op) = h.as_parts();
                                let who = [asn, op, h.city.clone()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
                                (tp("Destination non atteinte — point de blocage au saut {n} ({ip})", &[("n", h.ttl.to_string()), ("ip", h.ip.clone())]),
                                 if who.is_empty() { tp("Plus aucune réponse après {ip} : filtrage ou panne à partir de ce point.", &[("ip", h.ip.clone())]) } else { tp("Plus aucune réponse après {ip} ({w}) : filtrage ou panne chez cet opérateur.", &[("ip", h.ip.clone()), ("w", who)]) })
                            }
                            None => (t("Destination non atteinte — aucun saut n'a répondu"), t("Vérifiez la passerelle et le pare-feu local.")),
                        };
                        Some(view! { <div style="margin-bottom:18px">{verdict("ko", true, "xc", title, txt, vec![])}</div> }.into_any())
                    }
                    None => None,
                }
            })}
            <Show when=move || run.with(|r| !r.hops.is_empty() || r.running) fallback=|| view! {
                <div class="panel">{empty("route", t("Pas encore de traceroute"), t("Saisissez un hôte puis Lancer. Les sauts s'affichent au fil de l'eau, avec leur position quand la base géoloc est présente."), nothing())}</div> }>
                <div class="cols-2" style={move || if show_map.get() { "grid-template-columns:minmax(0,.8fr) minmax(0,1.2fr)" } else { "grid-template-columns:minmax(0,1fr)" }}>
                    <Show when=move || show_map.get()>
                        <div class="panel"><div class="head">{icon("map")}<h2>{t("Carte du chemin")}</h2><span class="right">{t("molette = zoom · glisser = déplacer")}</span></div>
                            <div class="body" style="padding:12px">{zoom_graph(content, base, aria, "")}
                                {move || run.with(|r| r.hops.iter().all(|h| h.coords().is_none()) && !r.hops.is_empty()).then(|| view! { <div class="note" style="margin-top:10px">{t("Aucun saut géolocalisé (adresses privées, ou base géoloc absente).")}</div> })}</div></div>
                    </Show>
                    <div class="panel"><div class="head">{icon("route")}<h2>{t("Sauts")}</h2>{move || run.with(|r| r.running).then(|| view! { <span class="right"><span class="live">{t("En direct")}</span></span> })}</div>
                        <div class="body flush table-wrap"><table class="tbl compact" id="hops"><thead><tr><th class="num">"#"</th><th>{t("Hôte")}</th><th>{t("Lieu")}</th><th>"AS"</th><th style="width:170px">{t("Latence")}</th></tr></thead><tbody>
                            {move || {
                                let r = run.get();
                                let block_ttl = if r.done == Some(false) { model::last_answering(&r.hops).map(|h| h.ttl) } else { None };
                                let max = max_rtt.get();
                                let mut rows: Vec<AnyView> = r.hops.iter().map(|h| {
                                    if h.ip.is_empty() {
                                        return view! { <tr class="hop-none"><td class="num">{h.ttl}</td><td colspan="4">{t("* pas de réponse")}{(!h.note.is_empty()).then(|| format!(" ({})", h.note))}</td></tr> }.into_any();
                                    }
                                    let block = block_ttl == Some(h.ttl);
                                    let (asn, op) = h.as_parts();
                                    let rtt = h.best_rtt();
                                    let place = match h.coords() {
                                        Some((la, lo)) => view! { <a class="ext" href=format!("https://www.openstreetmap.org/?mlat={la}&mlon={lo}#map=8/{la}/{lo}") target="_blank" rel="noopener noreferrer" title=t("Ouvrir dans OpenStreetMap")>{if h.city.is_empty() { h.country.clone() } else { h.city.clone() }}</a>" "<span class="muted">{h.country.clone()}</span> }.into_any(),
                                        None => view! { <span class="muted">{if model::is_public_ipv4(&h.ip) { "—".to_string() } else { t("réseau privé") }}</span> }.into_any(),
                                    };
                                    view! {
                                        <tr class={if block { "hop-block row-ko" } else { "" }}>
                                            <td class="num">{h.ttl}</td>
                                            <td><span class="hop-ip">{h.ip.clone()}</span>{(!h.host.is_empty()).then(|| view! { <span class="hop-host">{h.host.clone()}</span> })}
                                                {block.then(|| view! { <span class="badge danger" style="margin-top:3px">{t("point de blocage")}</span> })}</td>
                                            <td>{place}</td>
                                            <td>{if asn.is_empty() { "—".to_string() } else { asn }}{(!op.is_empty()).then(|| view! { <span class="hop-host">{op}</span> })}</td>
                                            <td><div class="rtt-bar"><div class="tr"><i style=format!("width:{:.0}%;background:{}", rtt.map(|v| (100.0 * v / max).max(4.0)).unwrap_or(0.0), model::rtt_color(rtt))></i></div>
                                                <span class="v">{rtt.map(|v| format!("{} ms", dec(v, 1))).unwrap_or_else(|| "—".into())}</span></div></td>
                                        </tr>
                                    }.into_any()
                                }).collect();
                                if r.running {
                                    rows.push(view! { <tr class="hop-none"><td class="num">{r.hops.len() + 1}</td><td colspan="4"><span class="live">{tp("sonde du saut {n}…", &[("n", (r.hops.len() + 1).to_string())])}</span></td></tr> }.into_any());
                                }
                                rows
                            }}
                        </tbody></table></div></div>
                </div>
            </Show>
        </div>
    }
}
