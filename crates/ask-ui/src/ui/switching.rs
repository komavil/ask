// SPDX-License-Identifier: AGPL-3.0-or-later
//! Commutation : boucle réseau (détecter, confirmer, localiser), DHCP pirate, trouver un port (FDB),
//! santé des ports, spanning-tree. Les écrans SNMP partagent la liste de switchs et les jeux enregistrés.

use super::common::*;
use crate::api;
use crate::i18n::{dec, int, t, tp};
use crate::model::{self, *};
use crate::sample;
use crate::state::{self, app};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;
use std::collections::BTreeMap;

const LS_SWITCHES: &str = "ask.switches";
const LS_SETS: &str = "ask.switch.sets";

fn ip_ok(s: &str) -> bool {
    model::is_ipv4(s)
}

/// Liste de switchs partagée (mémorisée dans le navigateur).
fn switches_signal() -> RwSignal<Vec<String>> {
    let list = RwSignal::new(state::ls_json::<Vec<String>>(LS_SWITCHES).unwrap_or_default());
    Effect::new(move |_| {
        let v = list.get();
        state::ls_set_json(LS_SWITCHES, &v);
    });
    list
}

/// Sélecteur de jeux de switchs enregistrés (charger, enregistrer la liste courante).
fn sets_select(list: RwSignal<Vec<String>>, id: &'static str) -> impl IntoView {
    let sets = RwSignal::new(state::ls_json::<BTreeMap<String, Vec<String>>>(LS_SETS).unwrap_or_default());
    let on_change = move |e: leptos::ev::Event| {
        let v = event_target_value(&e);
        if v == "__save" {
            let name = web_sys::window().and_then(|w| w.prompt_with_message(&t("Nom du jeu de switchs :")).ok().flatten()).unwrap_or_default();
            let name = name.trim().to_string();
            if !name.is_empty() && !list.get_untracked().is_empty() {
                sets.update(|s| {
                    s.insert(name.clone(), list.get_untracked());
                });
                state::ls_set_json(LS_SETS, &sets.get_untracked());
                state::toast("ok", &tp("Jeu « {n} » enregistré.", &[("n", name)]), "");
            }
        } else if let Some(v) = sets.with_untracked(|s| s.get(&v).cloned()) {
            list.set(v);
        }
    };
    view! {
        <div class="form-row"><label for=id>{t("Jeu enregistré")}</label>
            <select id=id class="input w-md" on:change=on_change prop:value="">
                <option value="">{t("— choisir —")}</option>
                {move || sets.get().into_iter().map(|(k, v)| view! { <option value=k.clone()>{format!("{k} ({})", v.len())}</option> }).collect_view()}
                <option value="__save">{t("Enregistrer la liste actuelle…")}</option>
            </select></div>
    }
}

fn snmp_body(list: &[String], community: &str) -> serde_json::Value {
    json!({ "ips": list, "community": community })
}

fn check_list(list: &[String]) -> Result<(), String> {
    if list.is_empty() {
        return Err(t("Ajoutez au moins un switch (IP)."));
    }
    if let Some(b) = list.iter().find(|x| !ip_ok(x)) {
        return Err(tp("« {v} » n'est pas une IPv4.", &[("v", b.clone())]));
    }
    if list.len() > 64 {
        return Err(t("64 switchs au plus."));
    }
    Ok(())
}

fn sw_name(name: &str, ip: &str) -> impl IntoView {
    view! { {if name.is_empty() { ip.to_string() } else { name.to_string() }}" "<span class="sub mono">{ip.to_string()}</span> }
}

// ═════════════════════════════════════════════ Boucle réseau

pub fn boucle() -> impl IntoView {
    let secs = RwSignal::new("5".to_string());
    let bc = RwSignal::new(None::<BroadcastResult>);
    let bc_run = RwSignal::new(None::<(f64, u32)>);
    let bc_err = RwSignal::new(None::<String>);
    let tick = RwSignal::new(0u32);
    let dp_host = RwSignal::new(String::new());
    let dp = RwSignal::new(None::<DupPing>);
    let dp_busy = RwSignal::new(false);
    let dp_err = RwSignal::new(None::<String>);
    let list = switches_signal();
    let community = RwSignal::new("public".to_string());
    let sn = RwSignal::new(None::<SnmpLoop>);
    let sn_busy = RwSignal::new(false);
    let sn_err = RwSignal::new(None::<String>);
    let oui = RwSignal::new(None::<OuiStatus>);
    let demo = RwSignal::new(false);
    spawn_local(async move {
        if let Ok(o) = api::get::<OuiStatus>("/api/oui/status").await {
            oui.set(Some(o));
        }
    });
    let publish = move || {
        let a = bc.get_untracked().map(|b| b.verdict == "loop").unwrap_or(false);
        let b = dp.get_untracked().map(|d| d.verdict == "loop").unwrap_or(false);
        let c = sn.get_untracked().map(|s| s.verdict == "loop").unwrap_or(false);
        let n = u32::from(a || b || c);
        state::summarize("boucle", if n > 0 { "ko" } else { "ok" }, if n > 0 { t("boucle détectée") } else { tp("aucune · sonde de {h}", &[("h", state::now_hms().chars().take(5).collect())]) }, n);
    };
    let detect = move || {
        let s: u32 = secs.get_untracked().parse().unwrap_or(5);
        bc_err.set(None);
        demo.set(false);
        bc_run.set(Some((state::now_ms(), s)));
        let id = state::set_interval(move || tick.update(|x| *x += 1), 250);
        let t0 = state::now_ms();
        spawn_local(async move {
            let r = api::get::<BroadcastResult>(&format!("/api/loopcheck?seconds={s}")).await;
            state::clear_interval(id);
            bc_run.set(None);
            match r {
                Ok(b) => {
                    let res = match b.verdict.as_str() { "loop" => "ko", "warn" => "warn", _ => "ok" };
                    state::journal("Boucle réseau", &t("domaine de diffusion local"), state::now_ms() - t0, res,
                        &tp("{s} jetons, {r} copies, amplification x{a}", &[("s", b.sent.to_string()), ("r", b.received.to_string()), ("a", crate::i18n::dec(b.amplification, 2))]), "");
                    bc.set(Some(b));
                    publish();
                }
                Err(e) => bc_err.set(Some(e.message)),
            }
        });
    };
    let dupping = move || {
        let h = dp_host.get_untracked().trim().to_string();
        if !model::is_host(&h) {
            dp_err.set(Some(t("Indiquez une cible valide (IP ou nom).")));
            return;
        }
        dp_err.set(None);
        dp_busy.set(true);
        demo.set(false);
        spawn_local(async move {
            match api::get::<DupPing>(&format!("/api/loop/dupping?host={}&count=12", api::enc(&h))).await {
                Ok(d) => {
                    dp.set(Some(d));
                    publish();
                }
                Err(e) => dp_err.set(Some(e.message)),
            }
            dp_busy.set(false);
        });
    };
    let analyse = move || {
        let l = list.get_untracked();
        if let Err(m) = check_list(&l) {
            sn_err.set(Some(m));
            return;
        }
        sn_err.set(None);
        sn_busy.set(true);
        demo.set(false);
        let body = snmp_body(&l, &community.get_untracked());
        let t0 = state::now_ms();
        spawn_local(async move {
            match api::post::<SnmpLoop>("/api/loop/snmp", &body).await {
                Ok(s) => {
                    state::journal("Boucle réseau", &tp("{n} switch(s) SNMP", &[("n", s.switches.len().to_string())]), state::now_ms() - t0, if s.verdict == "loop" { "ko" } else { "ok" }, &if s.verdict == "loop" { t("boucle détectée") } else { t("aucune boucle") }, "");
                    sn.set(Some(s));
                    publish();
                }
                Err(e) => sn_err.set(Some(e.message)),
            }
            sn_busy.set(false);
        });
    };
    view! {
        <div class="page">
            {page_head("boucle", t("Boucle réseau"), view! { <Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Détecter, confirmer puis localiser une boucle de commutation (tempête de broadcast).").into_any(), nothing())}
            <div class="cols-2" style="margin-bottom:18px">
                <div class="panel"><div class="head"><span class="badge cyan">"1"</span><h2>{t("Détecter — sonde broadcast")}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:14px">
                        <p class="muted">{t("ASK émet des trames UDP à jeton unique sur le domaine de diffusion local et compte les copies qui reviennent. Rien à installer.")}</p>
                        <div class="form-line"><div class="form-row"><span class="lbl">{t("Durée")}</span>{btn_group(t("Durée"), ["5", "10", "20", "30"].iter().map(|v| (v.to_string(), format!("{v} s"))).collect(), secs)}</div>
                            <div class="form-actions">
                                {move || match bc_run.get() {
                                    Some((t0, s)) => { tick.track(); let el = ((state::now_ms() - t0) / 1000.0).min(f64::from(s)); busy_btn(tp("Sonde… {n} s", &[("n", format!("{:.0}", (f64::from(s) - el).max(0.0)))])).into_any() }
                                    None => view! { <button type="button" class="btn btn-primary" on:click=move |_| detect()>{icon("play")}{t("Lancer la détection")}</button> }.into_any(),
                                }}
                                {example_btn(move || { demo.set(true); bc.set(Some(sample::broadcast(false))); publish(); })}
                            </div></div>
                        {move || bc_run.get().map(|(t0, s)| { tick.track(); let el = ((state::now_ms() - t0) / 1000.0).min(f64::from(s)); progress(t("Sonde en cours"), format!("{:.0} / {s} s", el.floor()), el * 100.0 / f64::from(s)) })}
                        {move || bc_err.get().map(err_note)}
                        {move || bc.get().map(|b| {
                            let facts_full = vec![(t("Jetons émis"), int(b.sent as i64)), (t("Copies reçues"), int(b.received as i64)), (t("Max. copies d'un jeton"), int(b.max_dup as i64)), (t("Amplification"), format!("× {}", dec(b.amplification, 2))), (t("Autres postes ASK"), int(b.others as i64))];
                            match b.verdict.as_str() {
                                "loop" => verdict("ko", false, "loop", t("Boucle réseau détectée"), t("Les broadcasts sont multipliés : il existe très probablement une boucle de commutation."), facts_full).into_any(),
                                "warn" => verdict("warn", false, "alert", t("Doublons isolés"), t("Quelques trames reviennent en double : à surveiller, relancer la sonde."), facts_full).into_any(),
                                _ => verdict("ok", false, "check", t("Pas de boucle détectée"), t("Chaque trame revient au plus une fois : aucun signe de boucle sur ce domaine de diffusion."),
                                    vec![(t("Jetons émis"), int(b.sent as i64)), (t("Copies reçues"), int(b.received as i64)), (t("Amplification"), format!("× {}", dec(b.amplification, 2)))]).into_any(),
                            }
                        })}
                    </div></div>
                <div class="panel"><div class="head"><span class="badge cyan">"2"</span><h2>{t("Confirmer — ping en doublons")}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:14px">
                        <p class="muted">{t("Compte les réponses ICMP dupliquées vers une cible du même segment : symptôme direct d'une boucle.")}</p>
                        <form class="form-line" on:submit=move |e| { e.prevent_default(); dupping(); }>
                            <div class="form-row grow"><label for="dp-h">{t("Cible")}</label><input id="dp-h" class="input mono" autocomplete="off" prop:value=move || dp_host.get() on:input=move |e| dp_host.set(event_target_value(&e))/></div>
                            <div class="form-actions">
                                <Show when=move || !dp_busy.get() fallback=|| view! { <button type="button" class="btn btn-outline" disabled>{icon_cls("refresh", "spin")}{t("Test…")}</button> }>
                                    <button type="submit" class="btn btn-outline">{icon("play")}{t("Tester")}</button></Show>
                                {example_btn(move || { demo.set(true); dp_host.set("198.51.100.20".into()); dp.set(Some(sample::dup_ping())); publish(); })}
                            </div></form>
                        {move || dp_err.get().map(err_note)}
                        {move || dp.get().map(|d| match d.verdict.as_str() {
                            "loop" => verdict("ko", true, "copy", t("Doublons détectés → boucle probable"), String::new(), vec![(t("Sondes"), d.probes.to_string()), (t("Réponses"), d.replies.to_string()), (t("Séquences dupliquées"), d.dup_seqs.to_string()), (t("Max. copies"), d.max_dup.to_string())]).into_any(),
                            "unreach" => verdict("warn", true, "alert", t("Cible muette"), t("Aucune réponse : choisissez une cible allumée du même segment."), vec![(t("Sondes"), d.probes.to_string())]).into_any(),
                            _ => verdict("ok", true, "check", t("Aucun doublon"), String::new(), vec![(t("Sondes"), d.probes.to_string()), (t("Réponses"), d.replies.to_string())]).into_any(),
                        })}
                    </div></div>
            </div>
            <div class="panel"><div class="head"><span class="badge cyan">"3"</span><h2>{t("Localiser — analyse SNMP des switchs")}</h2>
                <span class="right">{move || oui.get().map(|o| if o.count > 0 { tp("Base constructeurs : {n} préfixes · il y a {d} j", &[("n", int(o.count as i64)), ("d", o.age.map(|x| x.to_string()).unwrap_or_else(|| "?".into()))]) } else { t("Base constructeurs absente") })}" · "<a href="#/bases">{t("gérer")}</a></span></div>
                <div class="body" style="border-bottom:1px solid var(--divider)"><div class="form-line">
                    <div class="form-row grow"><label for="bl-sw">{t("Switchs (SNMP v2c)")}</label>{chips(list, t("Ajouter un switch"), ip_ok, "bl-sw")}</div>
                    {sets_select(list, "bl-set")}
                    {community_input("bl-c", community)}
                    <div class="form-actions">
                        <Show when=move || !sn_busy.get() fallback=|| busy_btn(t("Analyse…"))><button type="button" class="btn btn-primary" on:click=move |_| analyse()>{icon("play")}{t("Analyser")}</button></Show>
                        {example_btn(move || { demo.set(true); list.set(vec!["192.0.2.2".into(), "192.0.2.3".into(), "192.0.2.4".into()]); sn.set(Some(sample::snmp_loop())); publish(); })}
                    </div></div>
                    {move || sn_err.get().map(|m| view! { <div style="margin-top:10px">{err_note(m)}</div> })}</div>
                {move || match sn.get() {
                    None => view! { <div>{empty("loop", t("Pas encore d'analyse"), t("Indiquez les switchs du segment : ASK relève les compteurs broadcast par port, les changements de topologie STP et les MAC qui sautent d'un port à l'autre."), nothing())}</div> }.into_any(),
                    Some(s) => view! { <div class="body" style="display:flex;flex-direction:column;gap:14px">{s.switches.into_iter().map(switch_loop).collect_view()}</div> }.into_any(),
                }}
            </div>
        </div>
    }
}

fn switch_loop(s: SwitchLoop) -> AnyView {
    let h2 = "text-transform:none;letter-spacing:0;font-size:14px";
    if !s.ok {
        return view! {
            <div class="panel sev-skip" style="box-shadow:none"><div class="head" style="min-height:42px"><h2 style=h2><span class="mono">{s.ip.clone()}</span></h2>
                <span class="sev" style="color:var(--label)">{icon("minusc")}{t("Injoignable")}</span><span class="right">{s.error.clone().unwrap_or_default()}</span></div></div>
        }
        .into_any();
    }
    let since = s.stp_since_s.map(|x| model::duration_short(x.max(0) as u64)).unwrap_or_else(|| "?".into());
    let topo = s.stp_topo.unwrap_or(0);
    let max = s.top_ports.iter().map(|p| p.pps).fold(1.0f64, f64::max);
    if s.verdict != "loop" {
        let peak = s.top_ports.first().map(|p| tp(" · pic {n} trames/s ({p})", &[("n", int(p.pps as i64)), ("p", p.port.clone())])).unwrap_or_default();
        return view! {
            <div class="panel sev-ok" style="box-shadow:none"><div class="head" style="min-height:42px"><h2 style=h2>{s.name.clone()}" "<span class="muted mono">{s.ip.clone()}</span></h2>
                <span class="sev ok-t">{icon("checkc")}{t("OK")}</span>
                <span class="right">{tp("STP : {n} changements · dernier il y a {d}", &[("n", int(topo)), ("d", since)])}{peak}</span></div></div>
        }
        .into_any();
    }
    let pair = s.flaps.first().map(|f| (f.from.clone(), f.to.clone()));
    view! {
        <div class="panel sev-ko" style="box-shadow:none">
            <div class="head" style="min-height:42px"><h2 style=h2>{s.name.clone()}" "<span class="muted mono">{s.ip.clone()}</span></h2>
                <span class="sev ko-t">{icon("xc")}{t("Boucle")}</span>
                <span class="right">"STP : "<b style="color:var(--danger-text)">{int(topo)}</b>" "{tp("changements de topologie · dernier il y a {d}", &[("d", since)])}</span></div>
            <div class="cols-2" style="gap:0">
                <div style="border-right:1px solid var(--border)"><div class="label-upper" style="padding:10px 18px 0">{t("Ports au plus fort broadcast / multicast")}</div>
                    <table class="tbl compact"><thead><tr><th>{t("Port")}</th><th class="num">{t("Trames/s")}</th><th style="width:45%"></th></tr></thead><tbody>
                        {s.top_ports.iter().map(|p| {
                            let hot = p.pps > 1000.0;
                            view! { <tr class={if hot { "row-ko" } else { "" }}><td class="mono">{p.port.clone()}</td><td class={if hot { "num ko-t" } else { "num" }}>{int(p.pps as i64)}</td>
                                <td><div class="track"><i style=format!("width:{:.0}%{}", (p.pps * 100.0 / max).max(2.0), if hot { ";background:var(--danger-line)" } else { "" })></i></div></td></tr> }
                        }).collect_view()}
                    </tbody></table></div>
                <div><div class="label-upper" style="padding:10px 18px 0;color:var(--danger-text)">{t("MAC qui sautent entre deux ports")}</div>
                    <table class="tbl compact"><thead><tr><th>"MAC"</th><th>{t("Appareil")}</th><th>{t("Ports")}</th></tr></thead><tbody>
                        {s.flaps.iter().map(|f| view! {
                            <tr><td class="mac">{f.mac.clone()}<span class="sub">{f.vendor.clone()}</span></td>
                                <td class="mono">{if f.ip.is_empty() { "—".to_string() } else { f.ip.clone() }}{(!f.host.is_empty()).then(|| view! { <span class="sub">{f.host.clone()}</span> })}</td>
                                <td class="mono">{format!("{} ⇄ {}", f.from, f.to)}</td></tr>
                        }).collect_view()}
                        {s.flaps.is_empty().then(|| view! { <tr><td colspan="3" class="muted">{t("aucune MAC instable relevée")}</td></tr> })}
                    </tbody></table></div>
            </div>
            {pair.map(|(a, b)| view! { <div class="note err" style="margin:0 18px 14px">{t("Boucle localisée entre")}" "<b>{a.clone()}</b>" "{t("et")}" "<b>{b.clone()}</b>" "{tp("de {s} : débrancher l'un des deux câbles puis relancer la sonde.", &[("s", s.name.clone())])}</div> })}
        </div>
    }
    .into_any()
}

// ═════════════════════════════════════════════ DHCP pirate

pub fn dhcp() -> impl IntoView {
    let secs = RwSignal::new("5".to_string());
    let res = RwSignal::new(None::<DhcpScan>);
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let demo = RwSignal::new(false);
    let scan = move || {
        let s = secs.get_untracked();
        err.set(None);
        busy.set(true);
        demo.set(false);
        let t0 = state::now_ms();
        spawn_local(async move {
            match api::get::<DhcpScan>(&format!("/api/dhcp/scan?seconds={s}")).await {
                Ok(r) => {
                    let res_k = match r.verdict.as_str() { "rogue" => "ko", "none" => "warn", _ => "ok" };
                    let out: String = r.servers.iter().map(|x| format!("{}\t{}\t{}\n", x.server, x.offered, x.host)).collect();
                    state::journal("DHCP pirate", &t("domaine de diffusion local"), state::now_ms() - t0, res_k, &tp("{n} serveur(s)", &[("n", r.count.to_string())]), &out);
                    state::summarize("dhcp", if r.verdict == "rogue" { "ko" } else { "ok" }, tp("{n} serveurs", &[("n", r.count.to_string())]), u32::from(r.verdict == "rogue"));
                    res.set(Some(r));
                }
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    view! {
        <div class="page">
            {page_head("dhcp", t("DHCP pirate"), view! { {badge_exp()}<Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Émet un DHCPDISCOVER et recense les serveurs DHCP qui répondent. Plus d'un serveur = serveur non autorisé probable. Port 67 : droits administrateur requis.").into_any(), nothing())}
            <div class="panel" style="max-width:1100px">
                <div class="body"><div class="form-line">
                    <div class="form-row"><span class="lbl">{t("Interface")}</span><span class="muted" style="min-height:var(--tap);display:flex;align-items:center">{t("toutes les interfaces actives (diffusion)")}</span></div>
                    <div class="form-row"><span class="lbl">{t("Écoute")}</span>{btn_group(t("Durée"), vec![("5".into(), "5 s".into()), ("10".into(), "10 s".into())], secs)}</div>
                    <div class="form-actions">
                        <Show when=move || !busy.get() fallback=|| busy_btn(t("Écoute…"))><button type="button" class="btn btn-primary" on:click=move |_| scan()>{icon("play")}{t("Scanner")}</button></Show>
                        {example_btn(move || { demo.set(true); err.set(None); let r = sample::dhcp(); state::summarize("dhcp", "ko", tp("{n} serveurs", &[("n", "2".into())]), 1); res.set(Some(r)); })}
                    </div></div>
                    {move || err.get().map(|m| view! { <div style="margin-top:12px">{err_note(m)}</div> })}</div>
                {move || match res.get() {
                    None => view! { <div class="body" style="border-top:1px solid var(--divider)">{empty("server", t("Pas encore de scan"), t("Lancez un scan depuis un poste branché sur le VLAN à contrôler."), nothing())}</div> }.into_any(),
                    Some(r) if r.servers.is_empty() => view! { <div class="body" style="border-top:1px solid var(--divider)">{verdict("warn", false, "server", t("Aucun serveur DHCP n'a répondu"), t("Pas de DHCP sur ce segment, ou la réponse est filtrée (DHCP snooping)."), vec![])}</div> }.into_any(),
                    Some(r) => {
                        let rogue = r.verdict == "rogue";
                        let has_mac = r.servers.iter().any(|s| !s.mac.is_empty());
                        let has_lease = r.servers.iter().any(|s| !s.lease.is_empty());
                        // Serveur attendu : passerelle classique (.1 / .254) quand plusieurs répondent.
                        let expected = if rogue { r.servers.iter().position(|s| s.server.ends_with(".1") || s.server.ends_with(".254")) } else { Some(0) };
                        view! {
                            <div class="body" style="border-top:1px solid var(--divider)">
                                {if rogue { verdict("ko", false, "server", tp("{n} serveurs DHCP — serveur pirate probable", &[("n", r.count.to_string())]), t("Le serveur attendu est en général celui du DC ou du routeur ; l'autre est à localiser (MAC → « Trouver un port »)."), vec![]).into_any() }
                                 else { verdict("ok", false, "server", t("Un seul serveur DHCP"), t("Aucun serveur non autorisé n'a répondu pendant l'écoute."), vec![]).into_any() }}
                            </div>
                            <div class="body flush"><table class="tbl"><thead><tr><th>{t("Serveur")}</th><th>{t("Nom")}</th>{has_mac.then(|| view! { <th>"MAC"</th> })}<th>{t("Adresse proposée")}</th>{has_lease.then(|| view! { <th>{t("Bail")}</th> })}<th></th></tr></thead><tbody>
                                {r.servers.iter().enumerate().map(|(i, s)| {
                                    let exp = expected == Some(i);
                                    let mac = s.mac.clone();
                                    view! {
                                        <tr class={if rogue && !exp { "row-ko" } else { "" }}>
                                            <td class="mono">{s.server.clone()}</td>
                                            <td class:muted=s.host.is_empty()>{if s.host.is_empty() { "—".to_string() } else { s.host.clone() }}</td>
                                            {has_mac.then(|| view! { <td class="mac">{s.mac.clone()}<span class="sub">{s.vendor.clone()}</span></td> })}
                                            <td class="mono">{s.offered.clone()}</td>
                                            {has_lease.then(|| view! { <td>{s.lease.clone()}</td> })}
                                            <td class="act">{if exp { view! { <span class="badge ok">{t("attendu")}</span> }.into_any() }
                                                else if !mac.is_empty() { view! { <button type="button" class="btn btn-outline btn-sm" on:click=move |_| { app().handoff.set(Some(("findport", mac.clone()))); state::go("findport"); }>{icon("target")}{t("Trouver son port")}</button> }.into_any() }
                                                else { ().into_any() }}</td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody></table></div>
                        }.into_any()
                    }
                }}
            </div>
        </div>
    }
}

// ═════════════════════════════════════════════ Trouver un port

pub fn findport() -> impl IntoView {
    let a = app();
    let mac = RwSignal::new(String::new());
    let list = switches_signal();
    let community = RwSignal::new("public".to_string());
    let res = RwSignal::new(None::<FindPort>);
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let demo = RwSignal::new(false);
    let search = move || {
        let Some(m) = model::normalize_mac(&mac.get_untracked()) else {
            err.set(Some(t("Adresse MAC invalide (12 chiffres hexadécimaux).")));
            return;
        };
        let l = list.get_untracked();
        if let Err(e) = check_list(&l) {
            err.set(Some(e));
            return;
        }
        err.set(None);
        busy.set(true);
        demo.set(false);
        let mut body = snmp_body(&l, &community.get_untracked());
        body["mac"] = json!(m);
        let t0 = state::now_ms();
        spawn_local(async move {
            match api::post::<FindPort>("/api/switch/findport", &body).await {
                Ok(r) => {
                    let best = r.results.iter().filter(|x| x.ok && !x.port.is_empty()).min_by_key(|x| x.macs_on_port).map(|x| format!("{} {}", x.name, x.port));
                    state::journal("Trouver un port", &m, state::now_ms() - t0, if r.found { "ok" } else { "warn" }, &best.unwrap_or_else(|| t("introuvable")), "");
                    res.set(Some(r));
                }
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    Effect::new(move |_| {
        if let Some(("findport", v)) = a.handoff.get() {
            a.handoff.set(None);
            mac.set(v);
        }
    });
    view! {
        <div class="page">
            {page_head("findport", t("Trouver un port"), view! { {badge_exp()}<Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Localise une adresse MAC dans la table d'adresses (FDB) des switchs, en SNMP. Le port qui porte le moins de MAC est le port d'accès direct.").into_any(), nothing())}
            <form class="panel" style="margin-bottom:18px" on:submit=move |e| { e.prevent_default(); search(); }><div class="body"><div class="form-line">
                <div class="form-row"><label for="fp-m">{t("Adresse MAC")}</label><input id="fp-m" class="input mono w-lg" autocomplete="off" spellcheck="false" prop:value=move || mac.get() on:input=move |e| mac.set(event_target_value(&e))/>
                    <span class="aide">{t("Tous formats : 001b.218a.4c7e, 00-1B-21-…")}</span></div>
                <div class="form-row grow"><label for="fp-sw">{t("Switchs")}</label>{chips(list, t("Ajouter un switch"), ip_ok, "fp-sw")}<span class="aide">{move || tp("{n} switch(s) — liste partagée avec les autres outils SNMP", &[("n", list.with(|l| l.len()).to_string())])}</span></div>
                {community_input("fp-c", community)}
                <div class="form-actions" style="padding-bottom:24px">
                    <Show when=move || !busy.get() fallback=|| busy_btn(t("Recherche…"))><button type="submit" class="btn btn-primary">{icon("search")}{t("Chercher")}</button></Show>
                    {example_btn(move || { demo.set(true); err.set(None); mac.set("00:1b:21:8a:4c:7e".into()); list.set(vec!["192.0.2.2".into(), "192.0.2.3".into()]); res.set(Some(sample::findport(true))); })}
                </div></div>
                {move || err.get().map(|m| view! { <div style="margin-top:4px">{err_note(m)}</div> })}
            </div></form>
            {move || res.get().map(|r| {
                let ok: Vec<&PortHit> = r.results.iter().filter(|x| x.ok && !x.port.is_empty()).collect();
                let best = ok.iter().min_by_key(|x| x.macs_on_port).map(|x| (x.ip.clone(), x.port.clone(), x.name.clone(), x.macs_on_port));
                let unreachable: Vec<&PortHit> = r.results.iter().filter(|x| !x.ok).collect();
                if !r.found || best.is_none() {
                    let n = r.results.len();
                    return view! { <div class="panel">{empty("search", tp("MAC {m} introuvable", &[("m", r.mac.clone())]),
                        tp("Aucun des {n} switchs interrogés ne l'a apprise : appareil éteint, autre VLAN, ou pas encore de trafic. Faites-le émettre (ping depuis l'appareil) puis relancez.", &[("n", n.to_string())]), nothing())}</div> }.into_any();
                }
                let (bip, bport, bname, bn) = best.unwrap_or_default();
                let uplinks: Vec<String> = ok.iter().filter(|x| x.ip != bip).map(|x| format!("{} ({})", if x.name.is_empty() { &x.ip } else { &x.name }, x.port)).collect();
                let txt = if uplinks.is_empty() { tp("{n} MAC apprise(s) sur ce port.", &[("n", bn.to_string())]) } else { tp("{n} MAC apprise(s) sur ce port. Ailleurs, la MAC passe par : {u}.", &[("n", bn.to_string()), ("u", uplinks.join(", "))]) };
                let mut rows: Vec<PortHit> = r.results.clone();
                rows.sort_by_key(|x| (!x.ok, x.macs_on_port));
                view! {
                    <div class="stack">
                        {verdict("ok", false, "target", tp("Port d'accès probable : {s} · {p}", &[("s", if bname.is_empty() { bip.clone() } else { bname.clone() }), ("p", bport.clone())]), txt, vec![])}
                        <div class="panel"><div class="body flush"><table class="tbl"><thead><tr><th>{t("Switch")}</th><th>{t("Port")}</th><th class="num">{t("MAC sur ce port")}</th><th>{t("Interprétation")}</th></tr></thead><tbody>
                            {rows.into_iter().map(|x| {
                                if !x.ok {
                                    return view! { <tr><td>{sw_name(&x.name, &x.ip)}</td><td colspan="3"><span class="st ko">{x.error.clone().unwrap_or_else(|| t("injoignable"))}</span></td></tr> }.into_any();
                                }
                                if x.port.is_empty() {
                                    return view! { <tr><td>{sw_name(&x.name, &x.ip)}</td><td class="muted">"—"</td><td class="num">"—"</td><td class="muted">{t("MAC absente de la table")}</td></tr> }.into_any();
                                }
                                let access = x.ip == bip && x.port == bport;
                                view! { <tr class={if access { "row-ok" } else { "" }}><td>{sw_name(&x.name, &x.ip)}</td><td class="mono">{x.port.clone()}</td><td class="num">{x.macs_on_port}</td>
                                    <td>{if access { view! { <span class="badge ok">{t("port d'accès probable")}</span> }.into_any() } else { view! { <span class="badge">{t("lien montant")}</span> }.into_any() }}</td></tr> }.into_any()
                            }).collect_view()}
                        </tbody></table></div></div>
                        {(!unreachable.is_empty()).then(|| view! { <div class="note warn">{tp("{n} switch(s) injoignable(s) : la MAC peut se trouver derrière eux.", &[("n", unreachable.len().to_string())])}</div> })}
                    </div>
                }.into_any()
            })}
        </div>
    }
}

// ═════════════════════════════════════════════ Santé des ports

fn slow(b: &BadPort) -> bool {
    b.mbps > 0 && b.mbps <= 10
}

fn piste(b: &BadPort) -> String {
    if b.errors > 0 {
        t("câble ou SFP à changer")
    } else if b.half || slow(b) {
        t("autonégociation des deux côtés")
    } else {
        t("à vérifier")
    }
}

pub fn sante() -> impl IntoView {
    let list = switches_signal();
    let community = RwSignal::new("public".to_string());
    let res = RwSignal::new(None::<Vec<SwitchHealth>>);
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let demo = RwSignal::new(false);
    let run = move || {
        let l = list.get_untracked();
        if let Err(e) = check_list(&l) {
            err.set(Some(e));
            return;
        }
        err.set(None);
        busy.set(true);
        demo.set(false);
        let body = snmp_body(&l, &community.get_untracked());
        let t0 = state::now_ms();
        spawn_local(async move {
            match api::post::<Switches<SwitchHealth>>("/api/switch/health", &body).await {
                Ok(r) => {
                    let bad: usize = r.switches.iter().map(|s| s.bad_ports.len()).sum();
                    state::journal("Santé des ports", &tp("{n} switch(s)", &[("n", r.switches.len().to_string())]), state::now_ms() - t0, if bad > 0 { "warn" } else { "ok" }, &tp("{n} port(s) en faute", &[("n", bad.to_string())]), "");
                    state::summarize("sante", if bad > 0 { "warn" } else { "ok" }, tp("{n} ports", &[("n", bad.to_string())]), 0);
                    res.set(Some(r.switches));
                }
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    view! {
        <div class="page">
            {page_head("sante", t("Santé des ports"), view! { {badge_exp()}<Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Ports actifs en faute : erreurs / CRC, half-duplex, 10 Mbit/s (câble ou SFP douteux, autonégociation ratée).").into_any(), nothing())}
            <div class="panel" style="margin-bottom:18px"><div class="body"><div class="form-line">
                <div class="form-row grow"><label for="sa-sw">{t("Switchs")}</label>{chips(list, t("Ajouter un switch"), ip_ok, "sa-sw")}</div>
                {community_input("sa-c", community)}
                <div class="form-actions">
                    <Show when=move || !busy.get() fallback=|| busy_btn(t("Analyse…"))><button type="button" class="btn btn-primary" on:click=move |_| run()>{icon("play")}{t("Analyser")}</button></Show>
                    {example_btn(move || { demo.set(true); err.set(None); list.set(vec!["192.0.2.2".into(), "192.0.2.3".into()]); state::summarize("sante", "warn", tp("{n} ports", &[("n", "2".into())]), 0); res.set(Some(sample::health())); })}
                </div></div>
                {move || err.get().map(|m| view! { <div style="margin-top:12px">{err_note(m)}</div> })}</div></div>
            {move || match res.get() {
                None => view! { <div class="panel">{empty("heart", t("Pas encore d'analyse"), t("Ajoutez les switchs à contrôler puis Analyser : seuls les ports actifs en faute sont listés."), nothing())}</div> }.into_any(),
                Some(v) => {
                    let ok_n = v.iter().filter(|s| s.ok).count();
                    let bad: usize = v.iter().map(|s| s.bad_ports.len()).sum();
                    let unreach = v.len() - ok_n;
                    let active: Option<u64> = v.iter().map(|s| s.active).sum();
                    view! {
                        <div class="kpi-row" style="margin-bottom:18px;grid-template-columns:repeat(4,minmax(0,1fr))">
                            <div class="kpi"><span class="k">{t("Switchs analysés")}</span><span class="big">{ok_n}</span></div>
                            <div class="kpi"><span class="k">{t("Ports actifs")}</span><span class="big">{active.map(|x| x.to_string()).unwrap_or_else(|| "—".into())}</span></div>
                            <div class="kpi"><span class="k">{t("Ports en faute")}</span><span class={if bad > 0 { "big warn" } else { "big ok" }}>{bad}</span></div>
                            <div class="kpi"><span class="k">{t("Injoignables")}</span><span class={if unreach > 0 { "big ko" } else { "big" }}>{unreach}</span></div>
                        </div>
                        <div class="panel"><div class="body flush table-wrap"><table class="tbl"><thead><tr><th>{t("Switch")}</th><th>{t("Port")}</th><th>{t("Problème")}</th><th class="num">{t("Erreurs / CRC")}</th><th>{t("Duplex")}</th><th class="num">{t("Vitesse")}</th><th>{t("Piste")}</th></tr></thead><tbody>
                            {v.into_iter().map(|s| {
                                if !s.ok {
                                    return view! { <tr><td>{sw_name(&s.name, &s.ip)}</td><td colspan="6"><span class="st ko">{s.error.clone().unwrap_or_else(|| t("injoignable"))}</span></td></tr> }.into_any();
                                }
                                if s.bad_ports.is_empty() {
                                    let txt = match s.active { Some(n) => tp("aucun port en faute ({n} ports actifs)", &[("n", n.to_string())]), None => t("aucun port en faute") };
                                    return view! { <tr class="row-ok"><td>{sw_name(&s.name, &s.ip)}</td><td colspan="6"><span class="st ok">{txt}</span></td></tr> }.into_any();
                                }
                                s.bad_ports.iter().map(|b| {
                                    let half = b.half;
                                    let slow = slow(b);
                                    let crc = b.errors > 0;
                                    view! {
                                        <tr class={if crc { "row-ko" } else { "row-warn" }}>
                                            <td>{sw_name(&s.name, &s.ip)}</td><td class="mono">{b.port.clone()}</td>
                                            <td><span class={if crc { "st ko" } else { "st warn" }}>{b.detail.clone()}</span></td>
                                            <td class={if crc { "num ko-t" } else { "num" }}>{int(b.errors)}</td>
                                            <td class:warn-t=half>{if half { "half" } else { "full" }}</td>
                                            <td class={if slow { "num warn-t" } else { "num" }}>{if b.mbps > 0 { format!("{} Mbit/s", b.mbps) } else { "—".into() }}</td>
                                            <td class="muted">{piste(b)}</td>
                                        </tr>
                                    }
                                }).collect_view().into_any()
                            }).collect_view()}
                        </tbody></table></div></div>
                    }.into_any()
                }
            }}
        </div>
    }
}

// ═════════════════════════════════════════════ Spanning-tree

pub fn stp() -> impl IntoView {
    let list = switches_signal();
    let community = RwSignal::new("public".to_string());
    let res = RwSignal::new(None::<Vec<StpInfo>>);
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let demo = RwSignal::new(false);
    let run = move || {
        let l = list.get_untracked();
        if let Err(e) = check_list(&l) {
            err.set(Some(e));
            return;
        }
        err.set(None);
        busy.set(true);
        demo.set(false);
        let body = snmp_body(&l, &community.get_untracked());
        let t0 = state::now_ms();
        spawn_local(async move {
            match api::post::<Switches<StpInfo>>("/api/switch/stp", &body).await {
                Ok(r) => {
                    let root = r.switches.iter().find(|s| s.is_root).map(|s| s.name.clone()).unwrap_or_default();
                    state::journal("Spanning-tree", &tp("{n} switch(s)", &[("n", r.switches.len().to_string())]), state::now_ms() - t0, "ok", &tp("racine {r}", &[("r", root.clone())]), "");
                    if !root.is_empty() {
                        state::summarize("stp", "plain", tp("racine {s}", &[("s", root)]), 0);
                    }
                    res.set(Some(r.switches));
                }
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    view! {
        <div class="page">
            {page_head("stp", t("Spanning-tree"), view! { {badge_exp()}<Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                t("Pont racine, port racine et ports bloqués de chaque switch : la topologie STP réellement en place.").into_any(), nothing())}
            <div class="panel" style="margin-bottom:18px"><div class="body"><div class="form-line">
                <div class="form-row grow"><label for="st-sw">{t("Switchs")}</label>{chips(list, t("Ajouter un switch"), ip_ok, "st-sw")}</div>
                {community_input("st-c", community)}
                <div class="form-actions">
                    <Show when=move || !busy.get() fallback=|| busy_btn(t("Analyse…"))><button type="button" class="btn btn-primary" on:click=move |_| run()>{icon("play")}{t("Analyser")}</button></Show>
                    {example_btn(move || { demo.set(true); err.set(None); list.set(vec!["192.0.2.2".into(), "192.0.2.3".into(), "192.0.2.4".into()]); state::summarize("stp", "plain", tp("racine {s}", &[("s", "sw-core-01".into())]), 0); res.set(Some(sample::stp())); })}
                </div></div>
                {move || err.get().map(|m| view! { <div style="margin-top:12px">{err_note(m)}</div> })}</div></div>
            {move || match res.get() {
                None => view! { <div class="panel">{empty("tree", t("Pas encore d'analyse"), t("Ajoutez les switchs du domaine STP puis Analyser."), nothing())}</div> }.into_any(),
                Some(v) => {
                    let root = v.iter().find(|s| s.is_root).cloned();
                    let root_mac = v.iter().find(|s| s.ok && !s.root_mac.is_empty()).map(|s| s.root_mac.clone()).unwrap_or_default();
                    let macs: Vec<String> = v.iter().filter(|s| s.ok && !s.root_mac.is_empty()).map(|s| s.root_mac.clone()).collect();
                    let split = macs.iter().any(|m| m != &root_mac);
                    let blocked: usize = v.iter().map(|s| s.blocked.len()).sum();
                    view! {
                        <div class="cols-main-side">
                            <div class="panel"><div class="head">{icon("tree")}<h2>{t("Topologie")}</h2><span class="right">{(!root_mac.is_empty()).then(|| tp("pont racine {m}", &[("m", root_mac.clone())]))}</span></div>
                                <div class="body flush"><table class="tbl"><thead><tr><th>{t("Switch")}</th><th>{t("Rôle")}</th><th>{t("Port racine")}</th><th>{t("Ports bloqués")}</th></tr></thead><tbody>
                                    {v.iter().map(|s| {
                                        if !s.ok {
                                            return view! { <tr><td>{sw_name(&s.name, &s.ip)}</td><td colspan="3"><span class="st ko">{s.error.clone().unwrap_or_else(|| t("injoignable"))}</span></td></tr> }.into_any();
                                        }
                                        view! { <tr class={if s.is_root { "row-ok" } else { "" }}>
                                            <td>{sw_name(&s.name, &s.ip)}</td>
                                            <td>{if s.is_root { view! { <span class="badge ok">{t("Racine")}</span> }.into_any() } else { view! { <span>{t("désigné")}</span> }.into_any() }}</td>
                                            <td class={if s.root_port.is_empty() { "muted" } else { "mono" }}>{if s.root_port.is_empty() { "—".to_string() } else { s.root_port.clone() }}</td>
                                            <td>{if s.blocked.is_empty() { view! { <span class="muted">{t("aucun")}</span> }.into_any() } else { s.blocked.iter().map(|b| view! { <span class="badge warn" style="margin-right:4px">{b.clone()}</span> }).collect_view().into_any() }}</td>
                                        </tr> }.into_any()
                                    }).collect_view()}
                                </tbody></table></div></div>
                            <div class="panel"><div class="head">{icon("info")}<h2>{t("Lecture")}</h2></div><div class="body" style="display:flex;flex-direction:column;gap:12px;font-size:13px">
                                {if split { verdict("ko", true, "xc", t("Plusieurs ponts racine"), t("Les switchs ne s'accordent pas sur la racine : domaines STP séparés ou trames BPDU filtrées."), vec![]).into_any() }
                                 else { match root { Some(r) => verdict("ok", true, "check", tp("Racine : {s}", &[("s", if r.name.is_empty() { r.ip.clone() } else { r.name.clone() })]), t("Vérifiez que c'est bien le switch de cœur."), vec![]).into_any(),
                                    None => verdict("warn", true, "alert", t("Racine hors de la liste"), tp("Aucun switch interrogé n'est racine ({m}) : ajoutez-la ou vérifiez les priorités STP.", &[("m", root_mac.clone())]), vec![]).into_any() } }}
                                <p>{t("Un port")}" "<b style="color:var(--warn-text)">{t("bloqué")}</b>" "{t("est normal sur un lien redondant : c'est lui qui évite la boucle. Une racine sur un switch d'accès signale une priorité STP mal réglée.")}</p>
                                {(blocked == 0 && v.len() > 2).then(|| view! { <div class="note">{t("Aucun port bloqué : pas de lien redondant entre ces switchs.")}</div> })}
                            </div></div>
                        </div>
                    }.into_any()
                }
            }}
        </div>
    }
}
