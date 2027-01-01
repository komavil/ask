// SPDX-License-Identifier: AGPL-3.0-or-later
//! Découverte : scanner SNMP (flux), carte LLDP / CDP (façades port à port), interface locale (ce que voit
//! le port, configuration avec retour automatique, profils), partage de connexion (Windows).

use super::common::*;
use crate::api::{self, Stream};
use crate::i18n::{dec, int, t, tp};
use crate::model::{self, esc, *};
use crate::sample;
use crate::state;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::OnceLock;

// ═════════════════════════════════════════════ Appareils de la carte (partagés avec le scanner SNMP)

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Dev {
    pub method: String,
    pub ip: String,
    pub user: String,
    /// Mot de passe SSH ou communauté SNMP : jamais enregistré dans le navigateur.
    #[serde(skip)]
    pub pass: String,
}

const LS_DEVICES: &str = "ask.netmap.devices";

fn devices() -> RwSignal<Vec<Dev>> {
    static D: OnceLock<RwSignal<Vec<Dev>>> = OnceLock::new();
    *D.get_or_init(|| {
        let v: Vec<Dev> = state::ls_json::<Vec<Dev>>(LS_DEVICES).unwrap_or_default();
        RwSignal::new(v.into_iter().map(|mut d| { if d.method == "snmp" { d.pass = "public".into(); } d }).collect())
    })
}

fn save_devices() {
    state::ls_set_json(LS_DEVICES, &devices().get_untracked());
}

fn add_device(ip: &str) {
    devices().update(|v| {
        if !v.iter().any(|d| d.ip == ip) {
            v.push(Dev { method: "snmp".into(), ip: ip.into(), user: String::new(), pass: "public".into() });
        }
    });
    save_devices();
}

// ═════════════════════════════════════════════ Scanner SNMP

thread_local! {
    static SNMP_STREAM: RefCell<Option<Stream>> = const { RefCell::new(None) };
}

pub fn snmp() -> impl IntoView {
    let range = RwSignal::new(state::ls_get("ask.snmp.range").unwrap_or_default());
    let community = RwSignal::new("public".to_string());
    let hosts = RwSignal::new(Vec::<Probe>::new());
    let prog = RwSignal::new(None::<(u64, u64, u64)>);
    let running = RwSignal::new(false);
    let done = RwSignal::new(None::<(u64, f64)>);
    let err = RwSignal::new(None::<String>);
    let fail = RwSignal::new(None::<String>);
    let demo = RwSignal::new(false);
    let added = Memo::new(move |_| devices().with(|v| v.iter().map(|d| d.ip.clone()).collect::<Vec<_>>()));
    let validate = move || match model::range_size(&range.get_untracked()) {
        Ok(_) => {
            err.set(None);
            true
        }
        Err((k, v)) => {
            err.set(Some(tp(k, &[("v", v)])));
            false
        }
    };
    let stop = move || {
        if let Some(s) = SNMP_STREAM.with(|x| x.borrow_mut().take()) {
            s.stop();
        }
    };
    let start = move || {
        if !validate() {
            return;
        }
        let r = range.get_untracked().trim().to_string();
        state::ls_set("ask.snmp.range", &r);
        hosts.set(Vec::new());
        done.set(None);
        fail.set(None);
        demo.set(false);
        running.set(true);
        prog.set(Some((0, model::range_size(&r).unwrap_or(0), 0)));
        let t0 = state::now_ms();
        let r2 = r.clone();
        state::task_set(
            state::Task { id: "snmp", title: tp("Scanner SNMP — {r}", &[("r", r.clone())]), sub: tp("depuis {h}", &[("h", state::now_hms())]), view: "snmp", stop_label: "Arrêter" },
            Some(Rc::new(move || {
                if let Some(s) = SNMP_STREAM.with(|x| x.borrow_mut().take()) {
                    s.stop();
                }
            })),
        );
        let on: api::OnEvent = Rc::new(move |ev: &str, v: Value| match ev {
            "start" => prog.set(Some((0, v["total"].as_u64().unwrap_or(0), 0))),
            "host" => {
                if let Ok(p) = serde_json::from_value::<Probe>(v) {
                    hosts.update(|h| h.push(p));
                }
            }
            "progress" => prog.set(Some((v["done"].as_u64().unwrap_or(0), v["total"].as_u64().unwrap_or(0), v["found"].as_u64().unwrap_or(0)))),
            "done" => done.set(Some((v["scanned"].as_u64().unwrap_or(0), v["secs"].as_f64().unwrap_or(0.0)))),
            "error" => fail.set(Some(api::stream_error(&v))),
            "end" => {
                SNMP_STREAM.with(|x| x.borrow_mut().take());
                running.set(false);
                prog.set(None);
                state::task_end("snmp");
                let n = hosts.with_untracked(|h| h.len());
                let out: String = hosts.with_untracked(|h| h.iter().map(|p| format!("{}\t{}\t{}\t{}\n", p.ip, p.name, p.vendor, p.descr)).collect());
                state::journal("Scanner SNMP", &r2, state::now_ms() - t0, if fail.get_untracked().is_some() { "ko" } else { "ok" }, &tp("{n} hôte(s)", &[("n", n.to_string())]), &out);
                state::summarize("snmp", "plain", tp("{n} hôtes", &[("n", n.to_string())]), 0);
            }
            _ => {}
        });
        let s = api::post_sse("/api/snmpscan/stream", json!({ "range": r, "community": community.get_untracked() }), on);
        SNMP_STREAM.with(|x| *x.borrow_mut() = Some(s));
    };
    view! {
        <div class="page">
            {page_head("snmp", t("Scanner SNMP"), view! { <Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Balaye une plage en SNMP v2c, en parallèle, et liste les équipements qui répondent. SNMP v3 non géré.").into_any(), nothing())}
            <form class="panel" style="margin-bottom:18px" on:submit=move |e| { e.prevent_default(); start(); }><div class="body"><div class="form-line">
                <div class="form-row grow" style="max-width:420px"><label for="sn-r">{t("Plage")}</label>
                    <input id="sn-r" class="input mono" class:err=move || err.get().is_some() aria-invalid=move || err.get().is_some().to_string() autocomplete="off" spellcheck="false"
                        prop:value=move || range.get() on:input=move |e| { range.set(event_target_value(&e)); if err.get_untracked().is_some() { validate(); } } on:blur=move |_| { if !range.get_untracked().is_empty() { validate(); } }/>
                    {move || match err.get() {
                        None => view! { <span class="aide">{t("CIDR (192.0.2.0/24) ou intervalle (192.0.2.1-254) · 4 096 adresses max.")}</span> }.into_any(),
                        Some(m) => view! { <span class="form-erreur">{icon_cls("alertc", "ico-sm")}{m}</span> }.into_any(),
                    }}</div>
                <div class="form-row"><label for="sn-c">{t("Communauté")}</label><input id="sn-c" class="input mono w-sm" type="password" autocomplete="off" prop:value=move || community.get() on:input=move |e| community.set(event_target_value(&e))/><span class="aide">" "</span></div>
                <div class="form-actions" style="padding-bottom:24px">
                    <Show when=move || running.get() fallback=move || view! {
                        <button type="submit" class="btn btn-primary">{icon("radar")}{t("Scanner")}</button>
                        {example_btn(move || { demo.set(true); fail.set(None); err.set(None); range.set("192.0.2.0/24".into()); hosts.set(sample::snmp_hosts()); done.set(Some((254, 6.2))); state::summarize("snmp", "plain", tp("{n} hôtes", &[("n", "5".into())]), 0); })} }>
                        {busy_btn(t("Scan…"))}
                        <button type="button" class="btn btn-danger" on:click=move |_| stop()>{icon("stop")}{t("Arrêter")}</button>
                    </Show>
                </div></div>
                {move || prog.get().map(|(d, total, f)| view! { <div style="margin-top:6px">{progress(tp("{d} / {t} adresses · {f} hôtes SNMP", &[("d", int(d as i64)), ("t", int(total as i64)), ("f", f.to_string())]), format!("{:.0} %", if total > 0 { d as f64 * 100.0 / total as f64 } else { 0.0 }), if total > 0 { d as f64 * 100.0 / total as f64 } else { 0.0 })}</div> })}
                {move || fail.get().map(|m| view! { <div style="margin-top:10px">{err_note(m)}</div> })}
            </div></form>
            <div class="panel"><div class="head">{icon("list")}<h2>{t("Hôtes SNMP")}</h2>
                <span class="right">{move || if running.get() { view! { <span class="live">{t("En direct")}</span> }.into_any() } else {
                    done.get().map(|(s, secs)| tp("{n} hôtes sur {s} adresses · {d} s", &[("n", hosts.with(|h| h.len()).to_string()), ("s", int(s as i64)), ("d", dec(secs, 1))])).unwrap_or_default().into_any() }}</span></div>
                <Show when=move || hosts.with(|h| !h.is_empty()) fallback=move || view! { <div>{empty("radar", if done.get().is_some() { t("Aucun équipement n'a répondu") } else { t("Pas encore de scan") },
                    if done.get().is_some() { t("Vérifiez la communauté SNMP et les ACL des équipements.") } else { t("Indiquez une plage et la communauté SNMP v2c, puis Scanner.") }, nothing())}</div> }>
                    <div class="body flush table-wrap"><table class="tbl"><thead><tr><th>"IP"</th><th>{t("Nom système")}</th><th>{t("Marque")}</th><th>{t("Modèle")}</th><th>{t("Description")}</th><th></th></tr></thead><tbody>
                        {move || hosts.get().into_iter().map(|p| {
                            let ip = p.ip.clone();
                            let is_added = added.with(|a| a.contains(&p.ip));
                            let dash = |s: &str| if s.is_empty() { "—".to_string() } else { s.to_string() };
                            view! { <tr><td class="mono">{p.ip.clone()}</td><td>{dash(&p.name)}</td><td class:muted=p.vendor.is_empty()>{dash(&p.vendor)}</td><td class:muted=p.model.is_empty()>{dash(&p.model)}</td><td class="wrap muted">{p.descr.clone()}</td>
                                <td class="act">{if is_added { view! { <span class="badge ok">{icon_cls("check", "ico-sm")}{t("Ajouté")}</span> }.into_any() }
                                    else { view! { <button type="button" class="btn btn-ghost btn-sm" title=t("Ajouter à la carte LLDP / CDP") on:click=move |_| add_device(&ip)>{icon("plus")}{t("Carte")}</button> }.into_any() }}</td></tr> }
                        }).collect_view()}
                    </tbody></table></div>
                </Show>
            </div>
        </div>
    }
}

// ═════════════════════════════════════════════ Carte LLDP / CDP

const PW: f64 = 15.0;
const PH: f64 = 13.0;
const G: f64 = 3.0;
const PAD: f64 = 14.0;
const HEAD: f64 = 48.0;

struct Placed {
    id: String,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

fn face_size(n: usize) -> (f64, f64) {
    if n == 0 {
        return (190.0, 64.0);
    }
    let cols = n.div_ceil(2) as f64;
    ((PAD * 2.0 + cols * PW + (cols - 1.0) * G).max(200.0), HEAD + 2.0 * PH + G + PAD + 16.0)
}

fn port_xy(p: &Placed, i: usize) -> (f64, f64) {
    let col = (i / 2) as f64;
    let row = (i % 2) as f64;
    (p.x + PAD + col * (PW + G) + PW / 2.0, p.y + HEAD + row * (PH + G) + PH / 2.0)
}

fn port_num(name: &str) -> String {
    name.rsplit(|c: char| !c.is_ascii_digit()).next().unwrap_or(name).to_string()
}

fn has_vlan(list: &str, v: &str) -> bool {
    list.split([',', ' ', ';']).map(str::trim).any(|x| {
        if let Some((a, b)) = x.split_once('-') {
            match (a.parse::<u32>(), b.parse::<u32>(), v.parse::<u32>()) {
                (Ok(a), Ok(b), Ok(v)) => (a..=b).contains(&v),
                _ => false,
            }
        } else {
            x == v
        }
    })
}

/// Place les nœuds par niveaux (parcours en largeur depuis le plus connecté) et dessine la carte.
fn netmap_svg(m: &NetMap, vlan: &str) -> (String, (f64, f64, f64, f64)) {
    if m.nodes.is_empty() {
        return (String::new(), (0.0, 0.0, 800.0, 300.0));
    }
    let deg = |id: &str| m.links.iter().filter(|l| l.a == id || l.b == id).count();
    let root = m.nodes.iter().filter(|n| n.queried).max_by_key(|n| (deg(&n.id), n.ports.len())).unwrap_or(&m.nodes[0]).id.clone();
    let mut level: Vec<(String, usize)> = vec![(root.clone(), 0)];
    let mut i = 0;
    while i < level.len() {
        let (id, d) = level[i].clone();
        for l in &m.links {
            let other = if l.a == id { &l.b } else if l.b == id { &l.a } else { continue };
            if !level.iter().any(|x| &x.0 == other) {
                level.push((other.clone(), d + 1));
            }
        }
        i += 1;
    }
    for n in &m.nodes {
        if !level.iter().any(|x| x.0 == n.id) {
            let d = level.iter().map(|x| x.1).max().unwrap_or(0) + 1;
            level.push((n.id.clone(), d));
        }
    }
    let depth = level.iter().map(|x| x.1).max().unwrap_or(0);
    let mut placed: Vec<Placed> = Vec::new();
    let mut y = 40.0;
    let mut total_w: f64 = 0.0;
    let mut rows: Vec<Vec<(String, f64, f64)>> = Vec::new();
    for d in 0..=depth {
        let row: Vec<(String, f64, f64)> = level
            .iter()
            .filter(|x| x.1 == d)
            .filter_map(|x| m.nodes.iter().find(|n| n.id == x.0))
            .map(|n| {
                let (w, h) = face_size(n.ports.len());
                (n.id.clone(), w, h)
            })
            .collect();
        let w: f64 = row.iter().map(|r| r.1).sum::<f64>() + 120.0 * (row.len().saturating_sub(1)) as f64;
        total_w = total_w.max(w);
        rows.push(row);
    }
    let width = (total_w + 80.0).max(800.0);
    for row in rows {
        let w: f64 = row.iter().map(|r| r.1).sum::<f64>() + 120.0 * (row.len().saturating_sub(1)) as f64;
        let mut x = (width - w) / 2.0;
        let h = row.iter().map(|r| r.2).fold(0.0, f64::max);
        for (id, nw, nh) in row {
            placed.push(Placed { id, x, y, w: nw, h: nh });
            x += nw + 120.0;
        }
        y += h + 150.0;
    }
    let height = y - 60.0;
    let find = |id: &str| placed.iter().find(|p| p.id == id);
    let node = |id: &str| m.nodes.iter().find(|n| n.id == id);
    let port_idx = |id: &str, name: &str| node(id).and_then(|n| n.ports.iter().position(|p| p.name == name || port_num(&p.name) == port_num(name) && p.name.ends_with(name)));
    let anchor = |id: &str, name: &str| -> Option<(f64, f64, bool)> {
        let p = find(id)?;
        match port_idx(id, name) {
            Some(i) => {
                let (x, y) = port_xy(p, i);
                Some((x, y, true))
            }
            None => Some((p.x + p.w / 2.0, p.y + p.h / 2.0, false)),
        }
    };
    let mut s = String::from("<defs><filter id=\"nsh\" x=\"-10%\" y=\"-10%\" width=\"120%\" height=\"140%\"><feDropShadow dx=\"0\" dy=\"2\" stdDeviation=\"3\" flood-color=\"#000\" flood-opacity=\".5\"/></filter></defs>");
    let mut used: Vec<(String, String)> = Vec::new();
    for l in &m.links {
        let (Some(a), Some(b)) = (anchor(&l.a, &l.a_port), anchor(&l.b, &l.b_port)) else { continue };
        used.push((l.a.clone(), l.a_port.clone()));
        used.push((l.b.clone(), l.b_port.clone()));
        let pa = find(&l.a).map(|p| p.y).unwrap_or(0.0);
        let pb = find(&l.b).map(|p| p.y).unwrap_or(0.0);
        let speed = node(&l.a).and_then(|n| n.ports.iter().find(|p| p.name == l.a_port)).map(|p| (p.speed.clone(), p.mtu.clone())).unwrap_or_default();
        let mut label = format!("{} → {}", l.a_port, l.b_port);
        if !speed.0.is_empty() {
            label.push_str(&format!(" · {}", speed.0));
        }
        if !speed.1.is_empty() {
            label.push_str(&format!(" · MTU {}", speed.1));
        }
        label.push_str(&format!(" · {}", l.proto));
        if (pa - pb).abs() < 1.0 {
            // Même niveau : passage par le dessous.
            let yy = a.1.max(b.1) + 70.0;
            s.push_str(&format!("<path d=\"M{:.1} {:.1} V{yy:.1} H{:.1} V{:.1}\" fill=\"none\" stroke=\"#49afd9\" stroke-width=\"2.4\" stroke-dasharray=\"6 5\"/>", a.0, a.1 + PH / 2.0, b.0, b.1 + PH / 2.0));
            s.push_str(&format!("<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\" style=\"fill:#adbbc4;font:12px var(--font)\">{}</text>", (a.0 + b.0) / 2.0, yy + 16.0, esc(&label)));
        } else {
            let (top, bot) = if a.1 < b.1 { (a, b) } else { (b, a) };
            let mid = (top.1 + bot.1) / 2.0 + 20.0;
            s.push_str(&format!("<path d=\"M{:.1} {:.1} V{mid:.1} H{:.1} V{:.1}\" fill=\"none\" stroke=\"#49afd9\" stroke-width=\"2.4\"/>", top.0, top.1 + PH / 2.0, bot.0, bot.1 - PH / 2.0));
            s.push_str(&format!("<text x=\"{:.1}\" y=\"{:.1}\" style=\"fill:#adbbc4;font:12px var(--font)\">{}</text>", bot.0 + 8.0, mid - 6.0, esc(&label)));
        }
    }
    for p in &placed {
        let Some(n) = node(&p.id) else { continue };
        s.push_str(&format!("<g filter=\"url(#nsh)\"><rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"4\" fill=\"#22313b\" stroke=\"#3a4b58\"/></g>", p.x, p.y, p.w, p.h));
        let col = if n.queried { "#62a420" } else { "#95a1a9" };
        s.push_str(&format!("<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"5\" fill=\"{col}\"/>", p.x + 12.0, p.y + 14.0));
        let name = if n.hostname.is_empty() { n.id.clone() } else { n.hostname.clone() };
        s.push_str(&format!("<text x=\"{:.1}\" y=\"{:.1}\" style=\"fill:#e9ecef;font:600 13.5px var(--font)\">{}</text>", p.x + 24.0, p.y + 19.0, esc(&name)));
        let sub = if n.queried { n.ip.clone() } else { format!("{} · {}", n.ip, t("non interrogé")) };
        s.push_str(&format!("<text x=\"{:.1}\" y=\"{:.1}\" style=\"fill:#95a1a9;font:12px var(--mono)\">{}</text>", p.x + 24.0, p.y + 36.0, esc(&sub)));
        let (mut acc, mut trunk) = (0, 0);
        for (i, port) in n.ports.iter().enumerate() {
            let (x, y) = port_xy(p, i);
            let is_acc = !vlan.is_empty() && port.untagged == vlan && port.tagged.trim().is_empty();
            let is_trunk = !vlan.is_empty() && has_vlan(&port.tagged, vlan);
            let is_used = used.iter().any(|(a, b)| a == &n.id && b == &port.name);
            let (fill, stroke) = if is_trunk {
                trunk += 1;
                ("#f57600", "#ff9a40")
            } else if is_acc {
                acc += 1;
                ("#62a420", "#7cc23a")
            } else if is_used {
                ("#2c3d4a", "#46617a")
            } else {
                ("#15202a", "#3a4b58")
            };
            let tip = format!(
                "{}|{}:{}|{}:{}|{}:{}|{}:{}|{}:{}",
                port.name,
                t("VLAN untag"),
                if port.untagged.is_empty() { "—" } else { &port.untagged },
                t("VLAN tag"),
                if port.tagged.is_empty() { "—" } else { &port.tagged },
                t("Vitesse"),
                if port.speed.is_empty() { "—" } else { &port.speed },
                t("MTU"),
                if port.mtu.is_empty() { "—" } else { &port.mtu },
                t("Lien"),
                m.links.iter().find(|l| (l.a == n.id && l.a_port == port.name) || (l.b == n.id && l.b_port == port.name)).map(|l| {
                    let (other, op) = if l.a == n.id { (&l.b, &l.b_port) } else { (&l.a, &l.a_port) };
                    let on = node(other).map(|x| if x.hostname.is_empty() { x.id.clone() } else { x.hostname.clone() }).unwrap_or_default();
                    format!("{on} {op}")
                }).unwrap_or_else(|| "—".into())
            );
            s.push_str(&format!(
                "<rect class=\"nm-port\" data-tip=\"{}\" x=\"{:.1}\" y=\"{:.1}\" width=\"{PW}\" height=\"{PH}\" rx=\"2\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"1\"/>",
                esc(&tip),
                x - PW / 2.0,
                y - PH / 2.0
            ));
            if is_trunk || is_acc {
                s.push_str(&format!("<text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" style=\"fill:#0b0e14;font:700 8.5px var(--font);pointer-events:none\">{}</text>", y + 3.5, esc(&port_num(&port.name))));
            }
        }
        if !n.ports.is_empty() {
            let txt = if vlan.is_empty() { tp("{n} ports", &[("n", n.ports.len().to_string())]) } else { tp("{n} ports · {a} en accès VLAN {v} · {t} trunks", &[("n", n.ports.len().to_string()), ("a", acc.to_string()), ("v", vlan.to_string()), ("t", trunk.to_string())]) };
            s.push_str(&format!("<text x=\"{:.1}\" y=\"{:.1}\" style=\"fill:#95a1a9;font:12px var(--font)\">{}</text>", p.x + PAD, p.y + p.h - 8.0, esc(&txt)));
        }
    }
    (s, (0.0, 0.0, width, height.max(300.0)))
}

pub fn carte() -> impl IntoView {
    let devs = devices();
    let edit = RwSignal::new(false);
    let map = RwSignal::new(None::<NetMap>);
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let vlan = RwSignal::new(String::new());
    let demo = RwSignal::new(false);
    let vlans = Memo::new(move |_| {
        let mut v: Vec<u32> = Vec::new();
        map.with(|m| {
            if let Some(m) = m {
                for n in &m.nodes {
                    for p in &n.ports {
                        for x in p.untagged.split([',', ' ']).chain(p.tagged.split([',', ' '])) {
                            if let Ok(id) = x.trim().parse::<u32>() {
                                if !v.contains(&id) {
                                    v.push(id);
                                }
                            }
                        }
                    }
                }
            }
        });
        v.sort_unstable();
        v
    });
    let set_map = move |m: NetMap| {
        // VLAN par défaut : le plus fréquent en accès, hors VLAN 1.
        let mut counts: Vec<(String, usize)> = Vec::new();
        for n in &m.nodes {
            for p in &n.ports {
                if !p.untagged.is_empty() && p.untagged != "1" {
                    match counts.iter_mut().find(|c| c.0 == p.untagged) {
                        Some(c) => c.1 += 1,
                        None => counts.push((p.untagged.clone(), 1)),
                    }
                }
            }
        }
        vlan.set(counts.into_iter().max_by_key(|c| c.1).map(|c| c.0).unwrap_or_default());
        state::summarize("carte", "plain", tp("{n} appareils", &[("n", m.nodes.len().to_string())]), 0);
        map.set(Some(m));
    };
    let run = move || {
        let list = devs.get_untracked();
        if list.is_empty() {
            err.set(Some(t("Ajoutez au moins un appareil à interroger.")));
            edit.set(true);
            return;
        }
        if let Some(d) = list.iter().find(|d| !model::is_ipv4(&d.ip)) {
            err.set(Some(tp("« {v} » n'est pas une IPv4.", &[("v", d.ip.clone())])));
            edit.set(true);
            return;
        }
        err.set(None);
        busy.set(true);
        demo.set(false);
        let body = json!({ "devices": list.iter().map(|d| json!({ "method": d.method, "ip": d.ip, "user": d.user, "pass": d.pass })).collect::<Vec<_>>() });
        let t0 = state::now_ms();
        spawn_local(async move {
            match api::post::<NetMap>("/api/netmap", &body).await {
                Ok(m) => {
                    state::journal("Carte LLDP / CDP", &tp("{n} appareil(s)", &[("n", list.len().to_string())]), state::now_ms() - t0, if m.warnings.is_empty() { "ok" } else { "warn" }, &tp("{n} nœud(s), {l} lien(s)", &[("n", m.nodes.len().to_string()), ("l", m.links.len().to_string())]), &m.warnings.join("\n"));
                    set_map(m);
                }
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    let example = move || {
        err.set(None);
        spawn_local(async move {
            match api::get::<NetMap>("/api/netmap/demo").await {
                Ok(m) => {
                    demo.set(true);
                    set_map(m);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let graph = Memo::new(move |_| map.with(|m| m.as_ref().map(|m| netmap_svg(m, &vlan.get())).unwrap_or_default()));
    let content = Signal::derive(move || graph.get().0);
    let base = Signal::derive(move || graph.get().1);
    let aria = Signal::derive(move || map.with(|m| m.as_ref().map(|m| tp("Carte LLDP/CDP : {n} appareils, {l} liens", &[("n", m.nodes.len().to_string()), ("l", m.links.len().to_string())])).unwrap_or_default()));
    view! {
        <div class="page">
            {page_head("carte", t("Carte LLDP / CDP"), view! { <Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("ASK interroge chaque appareil (SSH ou SNMP v2c), lit ses voisins LLDP puis CDP et dessine les switchs en façade, port à port.").into_any(),
                view! { {example_btn(example)}
                    <Show when=move || !busy.get() fallback=|| busy_btn(t("Interrogation…"))><button type="button" class="btn btn-primary" on:click=move |_| run()>{icon("topo")}{t("Créer la carte")}</button></Show> }.into_any())}
            {move || err.get().map(|m| view! { <div style="margin-bottom:18px">{err_note(m)}</div> })}
            <div class="panel" style="margin-bottom:18px"><div class="head">{icon("list")}<h2>{t("Appareils à interroger")}</h2>
                <Show when=move || !edit.get()><span class="muted">{move || {
                    let v = devs.get();
                    if v.is_empty() { t("aucun appareil — ajoutez-en, ou depuis le scanner SNMP") } else {
                        format!("{} : {}", tp("{n} appareils", &[("n", v.len().to_string())]), v.iter().map(|d| format!("{} ({})", d.ip, if d.method == "ssh" { "SSH" } else { "SNMP" })).collect::<Vec<_>>().join(", "))
                    }
                }}</span></Show>
                <span class="right">{move || if edit.get() { view! { <button type="button" class="btn btn-ghost btn-sm" on:click=move |_| { save_devices(); edit.set(false); }>{icon("check")}{t("Terminer")}</button> }.into_any() }
                    else { view! { <button type="button" class="btn btn-ghost btn-sm" on:click=move |_| edit.set(true)>{icon("chevd")}{t("Modifier la liste")}</button> }.into_any() }}</span></div>
                <Show when=move || edit.get()>
                    <div class="body flush table-wrap"><table class="tbl compact"><thead><tr><th style="width:150px">{t("Méthode")}</th><th>"IP"</th><th>{t("Utilisateur (SSH)")}</th><th>{t("Mot de passe (SSH)")}</th><th>{t("Communauté (SNMP)")}</th><th></th></tr></thead><tbody>
                        {move || devs.get().into_iter().enumerate().map(|(i, d)| {
                            let ssh = d.method == "ssh";
                            let upd = move |f: Box<dyn Fn(&mut Dev)>| devs.update(|v| if let Some(x) = v.get_mut(i) { f(x); });
                            view! { <tr>
                                <td><select class="input" aria-label=t("Méthode") on:change=move |e| { let m = event_target_value(&e); upd(Box::new(move |x| { x.method = m.clone(); x.pass = if m == "snmp" { "public".into() } else { String::new() }; })); }>
                                    {opt("snmp".into(), "SNMP v2c".into(), !ssh)}{opt("ssh".into(), "SSH".into(), ssh)}</select></td>
                                <td><input class="input mono" aria-label="IP" prop:value=d.ip.clone() on:change=move |e| { let v = event_target_value(&e); upd(Box::new(move |x| x.ip = v.trim().to_string())); }/></td>
                                <td><input class="input" aria-label=t("Utilisateur") disabled=!ssh prop:value=d.user.clone() on:change=move |e| { let v = event_target_value(&e); upd(Box::new(move |x| x.user = v.clone())); }/></td>
                                <td><input class="input" type="password" aria-label=t("Mot de passe") disabled=!ssh prop:value={if ssh { d.pass.clone() } else { String::new() }} on:change=move |e| { let v = event_target_value(&e); upd(Box::new(move |x| x.pass = v.clone())); }/></td>
                                <td><input class="input mono" type="password" aria-label=t("Communauté") disabled=ssh prop:value={if ssh { String::new() } else { d.pass.clone() }} on:change=move |e| { let v = event_target_value(&e); upd(Box::new(move |x| x.pass = v.clone())); }/></td>
                                <td class="act"><button type="button" class="icon-btn sm danger" aria-label=t("Retirer") on:click=move |_| { devs.update(|v| { if i < v.len() { v.remove(i); } }); save_devices(); }>{icon("trash")}</button></td>
                            </tr> }
                        }).collect_view()}
                    </tbody></table></div>
                    <div class="foot"><button type="button" class="btn btn-ghost btn-sm" on:click=move |_| devs.update(|v| v.push(Dev { method: "snmp".into(), pass: "public".into(), ..Default::default() }))>{icon("plus")}{t("Ajouter un appareil")}</button>
                        <a class="btn btn-link btn-sm" href="#/snmp">{t("Depuis le scanner SNMP")}</a><span class="spacer"></span><span class="muted">{t("Mots de passe et communautés ne sont jamais enregistrés dans le navigateur.")}</span></div>
                </Show>
            </div>
            <div class="panel"><div class="head">{icon("topo")}<h2>{t("Carte")}</h2>
                <span class="right"><label for="cv">"VLAN"</label>
                    <select id="cv" class="input" style="min-height:30px;width:190px" on:change=move |e| vlan.set(event_target_value(&e))>
                        <option value="" selected=move || vlan.get().is_empty()>{t("— aucun —")}</option>
                        {move || vlans.get().into_iter().map(|v| { let s = v.to_string(); let s2 = s.clone(); view! { <option value=s.clone() selected=move || vlan.get() == s2>{format!("VLAN {s}")}</option> } }).collect_view()}
                    </select>
                    <span class="legend"><span><i class="sq" style="background:#62a420"></i>{t("accès (untagged)")}</span><span><i class="sq" style="background:#f57600"></i>{t("trunk (tagged)")}</span><span><i class="sq" style="background:#3a4b58"></i>{t("hors VLAN")}</span></span></span></div>
                {move || match map.get() {
                    None => view! { <div>{empty("topo", t("Pas encore de carte"), t("Listez les appareils à interroger puis « Créer la carte », ou ouvrez l'exemple."), nothing())}</div> }.into_any(),
                    Some(m) => view! {
                        <div class="body" style="padding:12px">
                            {tip_wrap(zoom_graph(content, base, aria, "").into_any())}
                            {m.warnings.iter().map(|w| view! { <div class="note warn" style="margin-top:10px">{w.clone()}</div> }).collect_view()}
                        </div>
                    }.into_any(),
                }}
            </div>
        </div>
    }
}

// ═════════════════════════════════════════════ Interface locale

pub fn iface() -> impl IntoView {
    let ifaces = RwSignal::new(Vec::<Iface>::new());
    let sel = RwSignal::new(String::new());
    let secs = RwSignal::new("20".to_string());
    let scan = RwSignal::new(None::<DiscoverScan>);
    let scanning = RwSignal::new(None::<(f64, u32)>);
    let tick = RwSignal::new(0u32);
    let err = RwSignal::new(None::<String>);
    let demo = RwSignal::new(false);
    let mode = RwSignal::new("static".to_string());
    let ip = RwSignal::new(String::new());
    let mask = RwSignal::new("255.255.255.0".to_string());
    let gw = RwSignal::new(String::new());
    let vlan = RwSignal::new(String::new());
    let mtu = RwSignal::new("1500".to_string());
    let applying = RwSignal::new(false);
    let revert = RwSignal::new(None::<(f64, u64)>);
    let profiles = RwSignal::new(Vec::<Profile>::new());
    let pname = RwSignal::new(String::new());
    let load_ifaces = move || {
        spawn_local(async move {
            match api::get::<Value>("/api/discover/ifaces").await {
                Ok(v) => {
                    let list: Vec<Iface> = serde_json::from_value(v["ifaces"].clone()).unwrap_or_default();
                    if sel.get_untracked().is_empty() || !list.iter().any(|i| i.name == sel.get_untracked()) {
                        let best = list.iter().find(|i| i.link && !i.ip.is_empty()).or(list.first());
                        if let Some(b) = best {
                            sel.set(b.name.clone());
                            ip.set(b.ip.clone());
                            if !b.mask.is_empty() {
                                mask.set(b.mask.clone());
                            }
                            if !b.mtu.is_empty() {
                                mtu.set(b.mtu.clone());
                            }
                        }
                    }
                    ifaces.set(list);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let load_profiles = move || {
        spawn_local(async move {
            if let Ok(v) = api::get::<Value>("/api/discover/profiles").await {
                profiles.set(serde_json::from_value(v["profiles"].clone()).unwrap_or_default());
            }
        });
    };
    load_ifaces();
    load_profiles();
    let current = move || ifaces.with(|l| l.iter().find(|i| i.name == sel.get()).cloned());
    let analyse = move |is_demo: bool| {
        let s: u32 = secs.get_untracked().trim().parse().unwrap_or(20).clamp(2, 70);
        secs.set(s.to_string());
        err.set(None);
        let name = sel.get_untracked();
        if !is_demo {
            scanning.set(Some((state::now_ms(), s)));
        }
        let id = state::set_interval(move || tick.update(|x| *x += 1), 500);
        let t0 = state::now_ms();
        spawn_local(async move {
            let url = if is_demo { "/api/discover/scan?demo=1".to_string() } else { format!("/api/discover/scan?iface={}&secs={s}", api::enc(&name)) };
            let r = api::get::<DiscoverScan>(&url).await;
            state::clear_interval(id);
            scanning.set(None);
            match r {
                Ok(d) => {
                    demo.set(is_demo);
                    if !is_demo {
                        let sw = d.lldp.as_ref().map(|l| format!("{} {}", l.switch, l.port)).or_else(|| d.cdp.as_ref().map(|c| format!("{} {}", c.switch, c.port))).unwrap_or_else(|| t("aucun switch annoncé"));
                        state::journal("Interface locale", &name, state::now_ms() - t0, if d.lldp.is_some() || d.cdp.is_some() { "ok" } else { "warn" }, &sw, &d.note);
                    }
                    let vl = d.lldp.as_ref().and_then(|l| l.pvid).or_else(|| d.cdp.as_ref().and_then(|c| c.native_vlan));
                    if let Some(v) = vl {
                        state::summarize("iface", "plain", format!("VLAN {v}"), 0);
                    }
                    scan.set(Some(d));
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let take_from_port = move || {
        if let Some(d) = scan.get_untracked() {
            if let Some(g) = &d.gateway {
                gw.set(g.ip.clone());
            }
            if let Some(m) = d.lldp.as_ref().and_then(|l| l.mtu) {
                mtu.set(m.to_string());
            }
            vlan.set(String::new());
        }
    };
    let params = move || json!({ "iface": sel.get_untracked(), "mode": mode.get_untracked(), "ip": ip.get_untracked(), "mask": mask.get_untracked(), "gw": gw.get_untracked(), "mtu": mtu.get_untracked(), "vlan": vlan.get_untracked() });
    let do_apply = move |auto_revert: bool| {
        applying.set(true);
        let mut body = params();
        body["revert_secs"] = json!(if auto_revert { 60 } else { 0 });
        let name = sel.get_untracked();
        let t0 = state::now_ms();
        spawn_local(async move {
            match api::post::<Value>("/api/discover/apply", &body).await {
                Ok(v) => {
                    let ok = v["ok"].as_bool().unwrap_or(false);
                    let log: Vec<String> = v["log"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
                    state::journal("Interface locale", &name, state::now_ms() - t0, if ok { "ok" } else { "ko" }, &if ok { t("configuration appliquée") } else { t("échec de la configuration") }, &log.join("\n"));
                    if ok {
                        if v["revert_pending"].as_bool().unwrap_or(false) {
                            revert.set(Some((state::now_ms(), v["revert_secs"].as_u64().unwrap_or(60))));
                            let id = state::set_interval(move || tick.update(|x| *x += 1), 1000);
                            state::set_timeout(move || state::clear_interval(id), 65_000);
                        }
                        state::toast("ok", &tp("Configuration appliquée à {i}.", &[("i", name.clone())]), &log.last().cloned().unwrap_or_default());
                        load_ifaces();
                    } else {
                        state::toast("err", &t("La configuration n'a pas été appliquée."), &log.join(" · "));
                    }
                }
                Err(e) => state::toast("err", &t("La configuration n'a pas été appliquée."), &e.message),
            }
            applying.set(false);
        });
    };
    let apply = move || {
        let name = sel.get_untracked();
        if name.is_empty() {
            state::toast("warn", &t("Choisissez une interface."), "");
            return;
        }
        let desc = if mode.get_untracked() == "dhcp" { t("DHCP") } else {
            tp("statique {ip} / {m}, passerelle {gw}", &[("ip", ip.get_untracked()), ("m", mask.get_untracked()), ("gw", if gw.get_untracked().is_empty() { t("aucune") } else { gw.get_untracked() })])
        };
        let vl = if vlan.get_untracked().trim().is_empty() { t("aucun") } else { vlan.get_untracked() };
        state::confirm(
            state::Confirm {
                id: 0,
                kind: "warn",
                icon: "alert",
                title: tp("Appliquer la configuration à {i} ?", &[("i", name.clone())]),
                body: vec![tp("{i} passera en {d}, VLAN {v}, MTU {m}.", &[("i", name), ("d", desc), ("v", vl), ("m", mtu.get_untracked())])],
                note: t("Vous êtes peut-être connecté à ASK par cette interface. Si la nouvelle adresse est fausse, la page ne répondra plus : il faudra revenir sur le poste."),
                cmd: String::new(),
                ok_label: t("Appliquer"),
                check: Some((t("Revenir automatiquement à l'ancienne configuration si je ne confirme pas sous 60 s"), true)),
            },
            do_apply,
        );
    };
    let keep = move || {
        spawn_local(async move {
            match api::post::<Value>("/api/discover/confirm", &json!({})).await {
                Ok(v) if v["ok"].as_bool().unwrap_or(false) => {
                    revert.set(None);
                    state::toast("ok", &t("Configuration conservée."), "");
                }
                Ok(_) => {
                    revert.set(None);
                    state::toast("warn", &t("Plus de retour en attente : l'ancienne configuration a peut-être déjà été rétablie."), "");
                    load_ifaces();
                }
                Err(e) => state::toast("err", &t("Confirmation impossible."), &e.message),
            }
        });
    };
    let save_profile = move || {
        let n = pname.get_untracked().trim().to_string();
        if n.is_empty() {
            state::toast("warn", &t("Donnez un nom au profil."), "");
            return;
        }
        let mut body = params();
        body["name"] = json!(n);
        spawn_local(async move {
            match api::post_ok("/api/discover/profile/save", &body).await {
                Ok(m) => {
                    state::toast("ok", &if m.is_empty() { t("Profil enregistré.") } else { m }, "");
                    pname.set(String::new());
                    load_profiles();
                }
                Err(e) => state::toast("err", &t("Profil non enregistré."), &e.message),
            }
        });
    };
    view! {
        <div class="page">
            {page_head("iface", t("Interface locale"), view! { <Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Ce que le port réseau de ce poste « voit » (switch, port, VLAN, MTU, passerelle, voisins) — puis régler l'interface et enregistrer des profils.").into_any(), nothing())}
            {move || revert.get().map(|(t0, total)| {
                tick.track();
                let left = (total as f64 - (state::now_ms() - t0) / 1000.0).max(0.0);
                view! { <div class="note warn revert-bar" style="margin-bottom:18px"><span><b>{t("Nouvelle configuration appliquée.")}</b>" "
                    {if left > 0.0 { tp("Retour automatique à l'ancienne dans {s} s si vous ne confirmez pas.", &[("s", format!("{left:.0}"))]) } else { t("Délai écoulé : l'ancienne configuration a été rétablie.") }}</span>
                    {(left > 0.0).then(|| view! { <button type="button" class="btn btn-primary btn-sm" on:click=move |_| keep()>{t("Garder cette configuration")}</button> })}</div> }
            })}
            <div class="panel" style="margin-bottom:18px"><div class="body"><div class="form-line">
                <div class="form-row"><label for="if-i">{t("Interface")}</label>
                    <select id="if-i" class="input" style="width:340px" on:change=move |e| {
                        let v = event_target_value(&e);
                        if let Some(i) = ifaces.with_untracked(|l| l.iter().find(|i| i.name == v).cloned()) {
                            ip.set(i.ip.clone());
                            if !i.mask.is_empty() { mask.set(i.mask.clone()); }
                            if !i.mtu.is_empty() { mtu.set(i.mtu.clone()); }
                        }
                        sel.set(v);
                    }>
                        {move || ifaces.get().into_iter().map(|i| {
                            let kind = if i.kind == "wifi" { t("Wi-Fi") } else { t("filaire") };
                            let link = if i.link { t("lien actif") } else { t("pas de lien") };
                            let label = format!("{} — {kind} · {} · {link}", i.name, if i.ip.is_empty() { t("sans IP") } else { i.ip.clone() });
                            let n = i.name.clone();
                            view! { <option value=i.name.clone() selected=move || sel.get() == n>{label}</option> }
                        }).collect_view()}
                    </select></div>
                <div class="form-row"><label for="if-s">{t("Écoute (s)")}</label><input id="if-s" class="input w-xs tnum" inputmode="numeric" prop:value=move || secs.get() on:input=move |e| secs.set(event_target_value(&e))/></div>
                <div class="form-actions">
                    <Show when=move || scanning.get().is_none() fallback=|| busy_btn(t("Écoute…"))><button type="button" class="btn btn-primary" on:click=move |_| analyse(false)>{icon("play")}{t("Analyser")}</button></Show>
                    {example_btn(move || analyse(true))}
                    <button type="button" class="icon-btn" aria-label=t("Relire les interfaces") title=t("Relire les interfaces") on:click=move |_| load_ifaces()>{icon("refresh")}</button></div>
                <div class="muted" style="margin-left:auto">{move || current().map(|i| format!("MAC {} · {} · MTU {}", if i.mac.is_empty() { "—".into() } else { i.mac.clone() }, if i.speed.is_empty() { "—".into() } else { i.speed.clone() }, if i.mtu.is_empty() { "—".into() } else { i.mtu.clone() }))}</div>
            </div>
            {move || scanning.get().map(|(t0, s)| { tick.track(); let el = ((state::now_ms() - t0) / 1000.0).min(f64::from(s));
                view! { <div style="margin-top:12px">{progress(t("Écoute LLDP / CDP — une trame arrive en général toutes les 30 s (LLDP) ou 60 s (CDP)"), format!("{:.0} / {s} s", el.floor()), el * 100.0 / f64::from(s))}</div> } })}
            {move || err.get().map(|m| view! { <div style="margin-top:12px">{err_note(m)}</div> })}
            </div></div>
            <div class="cols-main-side">
                <div class="panel"><div class="head">{icon("eth")}<h2>{t("Ce que voit le port")}</h2>
                    <span class="right">{move || scan.get().map(|d| match (&d.lldp, &d.cdp) {
                        (Some(_), _) => view! { <span class="st ok">{t("Switch détecté (LLDP)")}</span> }.into_any(),
                        (None, Some(_)) => view! { <span class="st ok">{t("Switch détecté (CDP)")}</span> }.into_any(),
                        _ => view! { <span class="st warn">{t("Aucune annonce LLDP / CDP")}</span> }.into_any(),
                    })}</span></div>
                    {move || match scan.get() {
                        None => view! { <div>{empty("eth", t("Pas encore d'analyse"), t("Analyser écoute les annonces LLDP / CDP du switch, relève la passerelle et les voisins ARP de l'interface choisie."), nothing())}</div> }.into_any(),
                        Some(d) => {
                            let sw = d.lldp.as_ref().map(|l| l.switch.clone()).or_else(|| d.cdp.as_ref().map(|c| c.switch.clone())).unwrap_or_default();
                            let port = d.lldp.as_ref().map(|l| l.port.clone()).or_else(|| d.cdp.as_ref().map(|c| c.port.clone())).unwrap_or_default();
                            let pdesc = d.lldp.as_ref().map(|l| l.port_desc.clone()).unwrap_or_default();
                            let plat = d.cdp.as_ref().map(|c| c.platform.clone()).filter(|x| !x.is_empty()).or_else(|| d.lldp.as_ref().map(|l| l.sys_desc.clone())).unwrap_or_default();
                            let mgmt = d.lldp.as_ref().map(|l| l.mgmt.clone()).filter(|x| !x.is_empty()).or_else(|| d.cdp.as_ref().map(|c| c.mgmt.clone())).unwrap_or_default();
                            let pvid = d.lldp.as_ref().and_then(|l| l.pvid).or_else(|| d.cdp.as_ref().and_then(|c| c.native_vlan));
                            let mtu_a = d.lldp.as_ref().and_then(|l| l.mtu);
                            let ver = d.cdp.as_ref().map(|c| c.version.clone()).unwrap_or_default();
                            let vlans = d.lldp.as_ref().map(|l| l.vlans.clone()).unwrap_or_default();
                            let dash = |s: String| if s.is_empty() { "—".to_string() } else { s };
                            view! {
                                <div class="body" style="display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:8px 28px">
                                    <ul class="spec-list">
                                        <li><span class="k">{t("Switch")}</span><span class="v">{dash(sw)}</span></li>
                                        <li><span class="k">{t("Port")}</span><span class="v mono">{dash(port)}</span></li>
                                        <li><span class="k">{t("Description du port")}</span><span class="v">{dash(pdesc)}</span></li>
                                        <li><span class="k">{t("Plateforme")}</span><span class="v">{dash(plat)}</span></li>
                                        <li><span class="k">{t("IP de management")}</span><span class="v mono">{dash(mgmt)}</span></li></ul>
                                    <ul class="spec-list">
                                        <li><span class="k">{t("VLAN d'accès (PVID)")}</span><span class="v">{match pvid { Some(v) => view! { <span class="badge ok">{v}</span> }.into_any(), None => view! { <span>"—"</span> }.into_any() }}</span></li>
                                        <li><span class="k">{t("MTU annoncée")}</span><span class="v tnum">{mtu_a.map(|m| m.to_string()).unwrap_or_else(|| "—".into())}</span></li>
                                        <li><span class="k">{t("Passerelle par défaut")}</span><span class="v mono">{d.gateway.as_ref().map(|g| g.ip.clone()).unwrap_or_else(|| "—".into())}</span></li>
                                        <li><span class="k">{t("Version")}</span><span class="v">{dash(ver)}</span></li>
                                        <li><span class="k">{t("Voisins joignables")}</span><span class="v">{d.neighbors.len()}</span></li></ul>
                                    {(!d.note.is_empty()).then(|| view! { <div class="note warn" style="grid-column:1/-1">{d.note.clone()}</div> })}
                                    {(!vlans.is_empty()).then(|| view! { <div style="grid-column:1/-1"><div class="fieldset-title" style="margin-top:6px">{t("VLAN disponibles sur le switch")}</div>
                                        <div style="display:flex;flex-wrap:wrap;gap:6px">{vlans.iter().map(|v| view! { <span class={if Some(v.vid) == pvid { "dc-chip ok" } else { "dc-chip" }}>{format!("{} · {}", v.vid, v.name)}</span> }).collect_view()}</div></div> })}
                                    {(!d.neighbors.is_empty()).then(|| view! { <div style="grid-column:1/-1"><div class="fieldset-title" style="margin-top:6px">{t("Voisins (ARP)")}</div>
                                        <table class="tbl compact"><thead><tr><th>"IP"</th><th>"MAC"</th><th>{t("Constructeur")}</th></tr></thead><tbody>
                                            {d.neighbors.iter().map(|n| view! { <tr><td class="mono">{n.ip.clone()}</td><td class="mac">{n.mac.clone()}</td><td>{if n.vendor.is_empty() { "—".to_string() } else { n.vendor.clone() }}</td></tr> }).collect_view()}
                                        </tbody></table></div> })}
                                </div>
                            }.into_any()
                        }
                    }}
                </div>
                <div class="stack">
                    <div class="panel"><div class="head">{icon("sliders")}<h2>{t("Configurer l'interface")}</h2></div>
                        <div class="body" style="display:flex;flex-direction:column;gap:14px">
                            <div class="form-row"><span class="lbl">{t("Mode")}</span>{btn_group(t("Mode d'adressage"), vec![("static".into(), t("Statique")), ("dhcp".into(), "DHCP".into())], mode)}</div>
                            <div class="form-grid" style="grid-template-columns:1fr 1fr">
                                {[("if-ip", "IP", ip, false), ("if-mk", "Masque", mask, false), ("if-gw", "Passerelle", gw, false), ("if-mtu", "MTU", mtu, false), ("if-vl", "VLAN", vlan, true)].into_iter().map(|(id, l, sig, opt_)| view! {
                                    <div class="form-row"><label for=id>{t(l)}{opt_.then(|| view! { " "<span class="opt">{t("(vide = aucun)")}</span> })}</label>
                                        <input id=id class="input mono" autocomplete="off" disabled=move || mode.get() == "dhcp" && id != "if-mtu" && id != "if-vl" prop:value=move || sig.get() on:input=move |e| sig.set(event_target_value(&e))/></div>
                                }).collect_view()}
                            </div>
                            <div class="note">{t("Droits administrateur requis. Linux :")}" "<code>"ip"</code>" ; "{t("Windows :")}" "<code>"netsh"</code>" "{t("(VLAN selon le pilote).")}</div></div>
                        <div class="foot">
                            <Show when=move || !applying.get() fallback=|| busy_btn(t("Application…"))><button type="button" class="btn btn-primary" on:click=move |_| apply()>{move || tp("Appliquer à {i}", &[("i", sel.get())])}</button></Show>
                            <button type="button" class="btn btn-ghost" disabled=move || scan.with(|s| s.is_none()) on:click=move |_| take_from_port()>{t("Reprendre ce que voit le port")}</button></div></div>
                    <div class="panel"><div class="head">{icon("db")}<h2>{t("Profils")}</h2><span class="right">{move || profiles.with(|p| p.len())}</span></div>
                        <div class="body flush">
                            <Show when=move || profiles.with(|p| !p.is_empty()) fallback=|| view! { <div class="body tight muted">{t("Aucun profil enregistré.")}</div> }>
                                <table class="tbl compact"><tbody>
                                    {move || profiles.get().into_iter().map(|p| {
                                        let p2 = p.clone();
                                        let name = p.name.clone();
                                        let sub = if p.mode == "dhcp" { "DHCP".to_string() } else { [format!("{} / {}", p.ip, p.mask), if p.gw.is_empty() { String::new() } else { format!("gw {}", p.gw) }, if p.vlan.is_empty() { String::new() } else { format!("VLAN {}", p.vlan) }, if p.mtu.is_empty() { String::new() } else { format!("MTU {}", p.mtu) }].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · ") };
                                        view! { <tr><td><b style="font-weight:500">{p.name.clone()}</b><span class="sub mono">{sub}</span></td>
                                            <td class="act"><button type="button" class="btn btn-ghost btn-sm" on:click=move |_| { mode.set(if p2.mode == "dhcp" { "dhcp".into() } else { "static".into() }); ip.set(p2.ip.clone()); mask.set(p2.mask.clone()); gw.set(p2.gw.clone()); mtu.set(p2.mtu.clone()); vlan.set(p2.vlan.clone()); if !p2.ifname.is_empty() { sel.set(p2.ifname.clone()); } }>{t("Charger")}</button>
                                                <button type="button" class="icon-btn sm danger" aria-label=t("Supprimer") on:click=move |_| {
                                                    let n = name.clone();
                                                    spawn_local(async move {
                                                        match api::post_ok("/api/discover/profile/delete", &json!({ "name": n })).await {
                                                            Ok(_) => load_profiles(),
                                                            Err(e) => state::toast("err", &t("Suppression impossible."), &e.message),
                                                        }
                                                    });
                                                }>{icon("trash")}</button></td></tr> }
                                    }).collect_view()}
                                </tbody></table>
                            </Show>
                        </div>
                        <form class="foot" on:submit=move |e| { e.prevent_default(); save_profile(); }><label for="pf-n" class="muted">{t("Nom")}</label>
                            <input id="pf-n" class="input" style="flex:1;width:auto" autocomplete="off" prop:value=move || pname.get() on:input=move |e| pname.set(event_target_value(&e))/>
                            <button type="submit" class="btn btn-outline btn-sm" style="min-height:var(--tap)">{t("Enregistrer la config")}</button></form></div>
                </div>
            </div>
        </div>
    }
}

// ═════════════════════════════════════════════ Partage de connexion (Windows)

#[derive(Clone, Debug, PartialEq, Default, Deserialize)]
#[serde(default)]
struct Card {
    status: String,
    ip: String,
    vlan: String,
    mtu: String,
}

#[derive(Clone, Debug, PartialEq, Default, Deserialize)]
#[serde(default)]
struct ShareState {
    wan: Card,
    lan: Card,
    shared: bool,
}

fn share_svg(st: &ShareState, wan: &str, lan: &str) -> String {
    let up = |s: &str| s.eq_ignore_ascii_case("up") || s.to_ascii_lowercase().contains("connect");
    let bx = |x: f64, w: f64, icon: &str, title: &str, l2: &str, l3: &str, on: bool, color: &str| {
        format!(
            "<rect x=\"{x}\" y=\"40\" width=\"{w}\" height=\"120\" rx=\"4\" fill=\"#1b2730\" stroke=\"{color}\" stroke-width=\"1.5\"/><g transform=\"translate({},54)\" style=\"color:{color}\"><use href=\"#i-{icon}\" width=\"28\" height=\"28\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\"/></g><text x=\"{c}\" y=\"104\" text-anchor=\"middle\" style=\"fill:#e9ecef;font:600 14px var(--font)\">{}</text><text x=\"{c}\" y=\"124\" text-anchor=\"middle\" style=\"fill:#adbbc4;font:12.5px var(--mono)\">{}</text><text x=\"{c}\" y=\"144\" text-anchor=\"middle\" style=\"fill:{};font:12.5px var(--font)\">{}</text>",
            x + w / 2.0 - 14.0,
            esc(title),
            esc(l2),
            if on { "#9be38c" } else { "#95a1a9" },
            esc(l3),
            c = x + w / 2.0
        )
    };
    let wan_up = up(&st.wan.status);
    let lan_up = up(&st.lan.status);
    let pc_line = format!("{} {} · {} {}", wan, if st.wan.ip.is_empty() { "—" } else { &st.wan.ip }, lan, if st.lan.ip.is_empty() { "—" } else { &st.lan.ip });
    format!(
        "<svg viewBox=\"0 0 1060 200\" role=\"img\" aria-label=\"{}\">{}{}{}<path d=\"M385 100 H262\" stroke=\"#49afd9\" stroke-width=\"2.4\" stroke-dasharray=\"5 5\" fill=\"none\"/><path d=\"M262 94 L252 100 L262 106z\" fill=\"#49afd9\"/><text x=\"322\" y=\"88\" text-anchor=\"middle\" style=\"fill:#49afd9;font:12.5px var(--font)\">{}</text><path d=\"M805 100 H682\" stroke=\"#62a420\" stroke-width=\"3\" fill=\"none\"/><path d=\"M682 94 L672 100 L682 106z\" fill=\"#62a420\"/><text x=\"742\" y=\"88\" text-anchor=\"middle\" style=\"fill:#9be38c;font:12.5px var(--font)\">{}</text></svg>",
        esc(&t("Téléphone (Wi-Fi) vers ce PC vers matériel branché en RJ45")),
        bx(20.0, 230.0, "phone", &t("Téléphone"), &t("partage 4G / 5G"), &if wan_up { format!("● {}", t("connecté")) } else { format!("○ {}", t("déconnecté")) }, wan_up, "#49afd9"),
        bx(390.0, 280.0, "laptop", &t("Ce PC (ASK)"), &pc_line, &if st.shared { format!("● {}", t("partage actif (NAT)")) } else { format!("○ {}", t("partage inactif")) }, st.shared, "#0095d3"),
        bx(810.0, 230.0, "pc", &t("Matériel branché"), &if lan_up { t("câble branché") } else { t("aucun câble") }, &if st.shared && lan_up { format!("● {}", t("Internet")) } else { "—".to_string() }, st.shared && lan_up, "#62a420"),
        esc(&t("Wi-Fi")),
        esc(&t("câble RJ45"))
    )
}

pub fn partage() -> impl IntoView {
    let win = Memo::new(move |_| state::is_windows());
    let adapters = RwSignal::new(Vec::<ShareAdapter>::new());
    let wan = RwSignal::new(String::new());
    let lan = RwSignal::new(String::new());
    let st = RwSignal::new(ShareState::default());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let demo = RwSignal::new(false);
    let ics_ip = RwSignal::new("198.51.100.1".to_string());
    let ics_px = RwSignal::new("24".to_string());
    let m_ip = RwSignal::new("198.51.100.1".to_string());
    let m_px = RwSignal::new("24".to_string());
    let m_mtu = RwSignal::new("1500".to_string());
    let m_vlan = RwSignal::new("0".to_string());
    let refresh_state = move || {
        let (w, l) = (wan.get_untracked(), lan.get_untracked());
        if w.is_empty() || l.is_empty() || demo.get_untracked() {
            return;
        }
        spawn_local(async move {
            match api::get::<ShareState>(&format!("/api/share/state?wan={}&lan={}", api::enc(&w), api::enc(&l))).await {
                Ok(s) => {
                    state::summarize("partage", "plain", if s.shared { t("actif") } else { t("inactif") }, 0);
                    st.set(s);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let load = move || {
        if !state::is_windows() {
            return;
        }
        err.set(None);
        demo.set(false);
        spawn_local(async move {
            match api::get::<Value>("/api/share/adapters").await {
                Ok(v) => {
                    let list: Vec<ShareAdapter> = serde_json::from_value(v["adapters"].clone()).unwrap_or_default();
                    if wan.get_untracked().is_empty() {
                        if let Some(a) = list.iter().find(|a| a.name.to_ascii_lowercase().contains("wi")) {
                            wan.set(a.name.clone());
                        }
                    }
                    if lan.get_untracked().is_empty() {
                        if let Some(a) = list.iter().find(|a| a.name != wan.get_untracked()) {
                            lan.set(a.name.clone());
                        }
                    }
                    adapters.set(list);
                    refresh_state();
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    Effect::new(move |_| {
        if win.get() {
            load();
        }
    });
    let act = move |url: &'static str, body: Value, label: String| {
        busy.set(true);
        spawn_local(async move {
            match api::post_ok(url, &body).await {
                Ok(m) => {
                    state::toast("ok", &label, &m);
                    state::journal("Partage de connexion", &label, 0.0, "ok", &m, "");
                    refresh_state();
                }
                Err(e) => state::toast("err", &label, &e.message),
            }
            busy.set(false);
        });
    };
    let example = move || {
        demo.set(true);
        err.set(None);
        let a = sample::share_adapters();
        wan.set(a[0].name.clone());
        lan.set(a[1].name.clone());
        adapters.set(a);
        st.set(ShareState { wan: Card { status: "Up".into(), ip: "203.0.113.99".into(), ..Default::default() }, lan: Card { status: "Up".into(), ip: "198.51.100.1".into(), ..Default::default() }, shared: true });
    };
    let disabled = move || !win.get() && !demo.get() || busy.get();
    view! {
        <div class="page">
            {page_head("partage", t("Partage de connexion"), view! { <span class="badge">"Windows"</span><Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Ce poste sert de passerelle : il reçoit Internet par le Wi-Fi (téléphone en partage de connexion) et le redistribue au matériel branché sur son port RJ45.").into_any(),
                view! { {example_btn(example)}<button type="button" class="btn btn-ghost" disabled=move || !win.get() on:click=move |_| load()>{icon("refresh")}{t("Rafraîchir")}</button> }.into_any())}
            <Show when=move || !win.get()>
                <div class="note warn" style="margin-bottom:18px"><b>{t("Indisponible sur ce système.")}</b>" "{t("Le partage de connexion utilise le service Windows ICS (ou le NAT de Windows). Sous Linux, ASK ne propose pas cet écran en dehors de cette explication.")}</div>
            </Show>
            {move || err.get().map(|m| view! { <div style="margin-bottom:18px">{err_note(m)}</div> })}
            <div class="panel" style="margin-bottom:18px"><div class="head">{icon("wifi")}<h2>{t("Schéma")}</h2>
                <span class="right">{move || if st.with(|s| s.shared) { view! { <span class="st ok">{t("Partage actif (NAT)")}</span> }.into_any() } else { view! { <span class="st plain">{t("Partage inactif")}</span> }.into_any() }}</span></div>
                <div class="body share-diagram" style="padding:14px 18px" inner_html=move || share_svg(&st.get(), &wan.get(), &lan.get())></div>
                <div class="foot">
                    <div class="form-row" style="flex:1"><label for="sh-w">{t("Carte Internet (Wi-Fi)")}</label>
                        <select id="sh-w" class="input" disabled=disabled on:change=move |e| { wan.set(event_target_value(&e)); refresh_state(); }>
                            {move || adapters.get().into_iter().map(|a| { let n = a.name.clone(); view! { <option value=a.name.clone() selected=move || wan.get() == n>{format!("{} — {} · {}", a.name, a.status, a.descr)}</option> } }).collect_view()}</select></div>
                    <div class="form-row" style="flex:1"><label for="sh-l">{t("Carte partagée (RJ45)")}</label>
                        <select id="sh-l" class="input" disabled=disabled on:change=move |e| { lan.set(event_target_value(&e)); refresh_state(); }>
                            {move || adapters.get().into_iter().map(|a| { let n = a.name.clone(); view! { <option value=a.name.clone() selected=move || lan.get() == n>{format!("{} — {} · {}", a.name, a.status, a.descr)}</option> } }).collect_view()}</select></div>
                </div></div>
            <div class="cols-2">
                <div class="panel"><div class="head">{icon("wifi")}<h2>{t("Automatique (ICS)")}</h2><span class="badge cyan">{t("Recommandé")}</span></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:14px">
                        <p class="muted">{t("Le matériel branché reçoit une IP par DHCP et Internet, sans rien configurer de son côté.")}</p>
                        <div class="form-line"><div class="form-row"><label for="ic-ip">{t("Passerelle / plage DHCP")}</label><input id="ic-ip" class="input mono w-md" prop:value=move || ics_ip.get() on:input=move |e| ics_ip.set(event_target_value(&e))/></div>
                            <div class="form-row"><label for="ic-px">{t("Préfixe")}</label><input id="ic-px" class="input mono w-xs" prop:value=move || ics_px.get() on:input=move |e| ics_px.set(event_target_value(&e))/></div></div>
                        <span class="aide muted">{t("Vide = plage par défaut de Windows. Changer la plage redémarre le service de partage.")}</span></div>
                    <div class="foot">
                        <button type="button" class="btn btn-primary" disabled=disabled on:click=move |_| act("/api/share/ics_on", json!({ "pub": wan.get_untracked(), "priv": lan.get_untracked(), "scope": ics_ip.get_untracked(), "prefix": ics_px.get_untracked().parse::<u8>().ok() }), t("Activer le partage"))>{t("Activer le partage")}</button>
                        <button type="button" class="btn btn-danger" disabled=disabled on:click=move |_| act("/api/share/ics_off", json!({}), t("Désactiver le partage"))>{t("Désactiver")}</button></div></div>
                <div class="panel"><div class="head">{icon("sliders")}<h2>{t("Manuel (IP / VLAN / MTU)")}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:14px">
                        <p class="muted">{t("Fixe le réseau du port RJ45 (sans DHCP) puis active le NAT. Le matériel branché se règle en statique, passerelle = IP du port.")}</p>
                        <div class="form-grid g3">
                            <div class="form-row"><label for="sm-ip">{t("IP du port")}</label><input id="sm-ip" class="input mono" prop:value=move || m_ip.get() on:input=move |e| m_ip.set(event_target_value(&e))/></div>
                            <div class="form-row"><label for="sm-px">{t("Préfixe")}</label><input id="sm-px" class="input mono" prop:value=move || m_px.get() on:input=move |e| m_px.set(event_target_value(&e))/></div>
                            <div class="form-row"><label for="sm-m">"MTU"</label><input id="sm-m" class="input mono" prop:value=move || m_mtu.get() on:input=move |e| m_mtu.set(event_target_value(&e))/></div>
                            <div class="form-row"><label for="sm-v">"VLAN "<span class="opt">{t("(0 = aucun)")}</span></label><input id="sm-v" class="input mono" prop:value=move || m_vlan.get() on:input=move |e| m_vlan.set(event_target_value(&e))/></div></div></div>
                    <div class="foot">
                        <button type="button" class="btn btn-outline" disabled=disabled on:click=move |_| act("/api/share/manual", json!({ "ad": lan.get_untracked(), "ip": m_ip.get_untracked(), "prefix": m_px.get_untracked().parse::<u8>().ok(), "mtu": m_mtu.get_untracked().parse::<u32>().ok(), "vlan": m_vlan.get_untracked().parse::<u16>().ok(), "wan": wan.get_untracked() }), t("Partage manuel"))>{t("Appliquer")}</button>
                        <button type="button" class="btn btn-danger" disabled=disabled on:click=move |_| act("/api/share/clear", json!({ "ad": lan.get_untracked(), "wan": wan.get_untracked() }), t("Arrêter le partage"))>{t("Arrêter le partage")}</button></div></div>
            </div>
        </div>
    }
}
