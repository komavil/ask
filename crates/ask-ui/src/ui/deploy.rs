// SPDX-License-Identifier: AGPL-3.0-or-later
//! Déploiement Ansible (expérimental) : formulaire selon le type, sortie en direct, arrêt.

use super::common::*;
use crate::api::{self, Stream};
use crate::i18n::{t, tp};
use crate::model::{self, DeployList};
use crate::sample;
use crate::state;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::rc::Rc;

thread_local! {
    static DEPLOY_STREAM: RefCell<Option<Stream>> = const { RefCell::new(None) };
}

fn hv_label(key: &str, fallback: &str) -> String {
    match key {
        "esxi" => t("OS sur ESXi (VM)"),
        "vcenter" => t("OS sur vCenter (VM)"),
        "proxmox" => t("OS sur Proxmox VE (VM)"),
        "hyperv" => t("OS sur Hyper-V (VM)"),
        "nested-esxi" => t("Hyperviseur imbriqué — ESXi"),
        "nested-pve" => t("Hyperviseur imbriqué — Proxmox"),
        "nested-hyperv" => t("Hyperviseur imbriqué — Hyper-V"),
        "cluster-pve" => t("Cluster — Proxmox"),
        "cluster-hyperv" => t("Cluster — Hyper-V"),
        _ => fallback.to_string(),
    }
}

#[derive(Clone, Copy)]
struct Form {
    hv: RwSignal<String>,
    os: RwSignal<String>,
    vm_name: RwSignal<String>,
    vm_cpu: RwSignal<String>,
    vm_ram: RwSignal<String>,
    disk: RwSignal<String>,
    ip_mode: RwSignal<String>,
    ip: RwSignal<String>,
    gw: RwSignal<String>,
    dns: RwSignal<String>,
    user: RwSignal<String>,
    pass: RwSignal<String>,
    ssh: RwSignal<bool>,
    rdp: RwSignal<bool>,
    check: RwSignal<bool>,
    n_name: RwSignal<String>,
    n_ip: RwSignal<String>,
    n_pass: RwSignal<String>,
    n_cpu: RwSignal<String>,
    n_ram: RwSignal<String>,
    n_disk: RwSignal<String>,
    c_name: RwSignal<String>,
    c_ip: RwSignal<String>,
    nodes: RwSignal<String>,
}

fn field(id: &'static str, label: String, sig: RwSignal<String>, mono: bool, password: bool, wide: bool) -> impl IntoView {
    view! {
        <div class={if wide { "form-row wide" } else { "form-row" }}><label for=id>{label}</label>
            <input id=id class={if mono { "input mono" } else { "input" }} type={if password { "password" } else { "text" }} autocomplete="off" spellcheck="false"
                prop:value=move || sig.get() on:input=move |e| sig.set(event_target_value(&e))/></div>
    }
}

pub fn view() -> impl IntoView {
    let list = RwSignal::new(None::<DeployList>);
    let load_err = RwSignal::new(None::<String>);
    let f = Form {
        hv: RwSignal::new("proxmox".into()),
        os: RwSignal::new(String::new()),
        vm_name: RwSignal::new("srv-test-01".into()),
        vm_cpu: RwSignal::new("2".into()),
        vm_ram: RwSignal::new("4096".into()),
        disk: RwSignal::new("40".into()),
        ip_mode: RwSignal::new("static".into()),
        ip: RwSignal::new("192.0.2.50/24".into()),
        gw: RwSignal::new("192.0.2.254".into()),
        dns: RwSignal::new(String::new()),
        user: RwSignal::new("deploy".into()),
        pass: RwSignal::new(String::new()),
        ssh: RwSignal::new(true),
        rdp: RwSignal::new(false),
        check: RwSignal::new(true),
        n_name: RwSignal::new(String::new()),
        n_ip: RwSignal::new(String::new()),
        n_pass: RwSignal::new(String::new()),
        n_cpu: RwSignal::new("8".into()),
        n_ram: RwSignal::new("32768".into()),
        n_disk: RwSignal::new("200".into()),
        c_name: RwSignal::new(String::new()),
        c_ip: RwSignal::new(String::new()),
        nodes: RwSignal::new(String::new()),
    };
    let lines = RwSignal::new(Vec::<Line>::new());
    let running = RwSignal::new(false);
    let result = RwSignal::new(None::<(bool, String)>);
    let follow = RwSignal::new(true);
    let demo = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    spawn_local(async move {
        match api::get::<DeployList>("/api/deploy/list").await {
            Ok(l) => {
                if let Some(o) = l.os.first() {
                    f.os.set(o.clone());
                }
                list.set(Some(l));
            }
            Err(e) => load_err.set(Some(e.message)),
        }
    });
    let kind = Memo::new(move |_| {
        let h = f.hv.get();
        if h.starts_with("nested-") {
            "nested"
        } else if h.starts_with("cluster-") {
            "cluster"
        } else {
            "os"
        }
    });
    let body = move || {
        let (ip, prefix) = f.ip.get_untracked().split_once('/').map(|(a, b)| (a.trim().to_string(), b.trim().to_string())).unwrap_or((f.ip.get_untracked().trim().to_string(), String::new()));
        let nodes = f.nodes.get_untracked().lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(";");
        json!({
            "hv": f.hv.get_untracked(), "os": f.os.get_untracked(), "vm_name": f.vm_name.get_untracked(), "vm_cpu": f.vm_cpu.get_untracked(),
            "vm_ram_mb": f.vm_ram.get_untracked(), "vm_ip_mode": f.ip_mode.get_untracked(), "vm_ip_address": if f.ip_mode.get_untracked() == "static" { ip } else { String::new() },
            "vm_ip_prefix": if f.ip_mode.get_untracked() == "static" { prefix } else { String::new() }, "vm_gateway": if f.ip_mode.get_untracked() == "static" { f.gw.get_untracked() } else { String::new() },
            "vm_dns": f.dns.get_untracked(), "vm_admin_user": f.user.get_untracked(), "vm_admin_password": f.pass.get_untracked(),
            "vm_enable_ssh": if f.ssh.get_untracked() { "true" } else { "false" }, "vm_enable_rdp": if f.rdp.get_untracked() { "true" } else { "false" },
            "disk_gb": f.disk.get_untracked(), "nested_name": f.n_name.get_untracked(), "nested_ip": f.n_ip.get_untracked(), "nested_root_password": f.n_pass.get_untracked(),
            "nested_cpu": f.n_cpu.get_untracked(), "nested_ram_mb": f.n_ram.get_untracked(), "nested_disk_gb": f.n_disk.get_untracked(),
            "cluster_name": f.c_name.get_untracked(), "cluster_ip": f.c_ip.get_untracked(), "nodes": nodes, "check": f.check.get_untracked(),
        })
    };
    let start = move || {
        err.set(None);
        if f.ip_mode.get_untracked() == "static" && kind.get_untracked() == "os" {
            let ip = f.ip.get_untracked();
            let a = ip.split('/').next().unwrap_or("").trim().to_string();
            if !model::is_ipv4(&a) {
                err.set(Some(t("IP / préfixe : IPv4 attendue, ex. 192.0.2.50/24.")));
                return;
            }
        }
        if let Some(s) = DEPLOY_STREAM.with(|x| x.borrow_mut().take()) {
            s.stop();
        }
        demo.set(false);
        lines.set(Vec::new());
        result.set(None);
        running.set(true);
        let target = match kind.get_untracked() {
            "nested" => f.n_name.get_untracked(),
            "cluster" => f.c_name.get_untracked(),
            _ => f.vm_name.get_untracked(),
        };
        let t0 = state::now_ms();
        let tgt = target.clone();
        state::task_set(state::Task { id: "deploy", title: tp("Déploiement — {t}", &[("t", target)]), sub: tp("depuis {h}", &[("h", state::now_hms())]), view: "deploy", stop_label: "Arrêter" },
            Some(Rc::new(|| { if let Some(s) = DEPLOY_STREAM.with(|x| x.borrow_mut().take()) { s.stop(); } })));
        let check = f.check.get_untracked();
        let on: api::OnEvent = Rc::new(move |ev: &str, v: Value| match ev {
            "start" => lines.set(vec![("meta", format!("▶ {}", v["cmd"].as_str().unwrap_or("")))]),
            "line" => {
                let s = v["text"].as_str().unwrap_or("").to_string();
                let cls = if s.starts_with("changed:") { "warn" } else { line_class(&s) };
                lines.update(|l| { l.push((cls, s)); if l.len() > 8000 { l.drain(..2000); } });
            }
            "done" => {
                let ok = v["ok"].as_bool().unwrap_or(false);
                let code = v["code"].as_i64().map(|c| c.to_string()).unwrap_or_else(|| "?".into());
                lines.update(|l| l.push(if ok { ("meta", if check { t("✓ terminé (simulation : rien n'a été modifié)") } else { t("✓ terminé") }) } else { ("err", tp("✖ terminé avec le code {c}", &[("c", code.clone())])) }));
                result.set(Some((ok, code)));
            }
            "error" => {
                let m = api::stream_error(&v);
                lines.update(|l| l.push(("err", m.clone())));
                result.set(Some((false, m)));
            }
            "stopped" => lines.update(|l| l.push(("meta", t("■ arrêté")))),
            "end" => {
                DEPLOY_STREAM.with(|x| x.borrow_mut().take());
                running.set(false);
                state::task_end("deploy");
                let ok = result.get_untracked().map(|r| r.0).unwrap_or(false);
                let out = lines.with_untracked(|l| l.iter().map(|x| x.1.clone()).collect::<Vec<_>>().join("\n"));
                state::journal("Déploiement Ansible", &tgt, state::now_ms() - t0, if ok { "ok" } else { "ko" }, &if ok { if check { t("simulation terminée") } else { t("terminé") } } else { t("échec ou arrêt") }, &out);
            }
            _ => {}
        });
        let s = api::post_sse("/api/deploy", body(), on);
        DEPLOY_STREAM.with(|x| *x.borrow_mut() = Some(s));
    };
    let example = move || {
        demo.set(true);
        err.set(None);
        let mut l: Vec<Line> = vec![("meta", "▶ ansible-playbook deploy/deploy_proxmox.yml --check -e vm_name=srv-test-01 …".into()), ("", " ".into())];
        l.extend(sample::deploy_log().into_iter().map(|s| (if s.starts_with("changed:") { "warn" } else { line_class(&s) }, s)));
        l.push(("meta", t("✓ terminé (simulation : rien n'a été modifié)")));
        lines.set(l);
        result.set(Some((true, "0".into())));
    };
    let hv_opts = Memo::new(move |_| list.with(|l| l.as_ref().map(|l| l.hypervisors.iter().map(|h| (h.key.clone(), hv_label(&h.key, &h.label))).collect::<Vec<_>>()).unwrap_or_default()));
    let os_list = Memo::new(move |_| list.with(|l| l.as_ref().map(|l| l.os.clone()).unwrap_or_default()));
    let unavailable = Memo::new(move |_| list.with(|l| l.as_ref().map(|l| !l.found || !l.ansible).unwrap_or(false)) || load_err.with(|e| e.is_some()));
    view! {
        <div class="page">
            {page_head("deploy", t("Déploiement Ansible"), view! { {badge_exp()}<Show when=move || demo.get()><span class="badge violet">{t("Exemple")}</span></Show> }.into_any(),
                view! { {t("Lance les playbooks du dossier")}" "<code>"deploy/"</code>" "{t("(OS, hyperviseurs imbriqués, clusters) depuis un formulaire. Linux avec Ansible installé.")} }.into_any(),
                view! { {example_btn(example)} }.into_any())}
            {move || {
                let le = load_err.get();
                let l = list.get();
                match (le, l) {
                    (Some(m), _) => Some(view! { <div class="note warn" style="margin-bottom:18px"><b>{t("Déploiement indisponible.")}</b>" "{m}</div> }.into_any()),
                    (None, Some(l)) if !l.found => Some(view! { <div class="note warn" style="margin-bottom:18px"><b>{t("Dossier deploy/ introuvable.")}</b>" "{l.error.clone().unwrap_or_else(|| t("Placez le dossier deploy/ (playbooks et vars/os/) à côté de l'exécutable, ou indiquez-le avec ASK_DEPLOY_DIR."))}</div> }.into_any()),
                    (None, Some(l)) if !l.ansible => Some(view! { <div class="note warn" style="margin-bottom:18px"><b>{t("ansible-playbook introuvable.")}</b>" "{tp("Dossier trouvé ({d}), mais Ansible n'est pas installé sur ce poste.", &[("d", l.dir.clone())])}</div> }.into_any()),
                    _ => None,
                }
            }}
            {move || err.get().map(|m| view! { <div style="margin-bottom:18px">{err_note(m)}</div> })}
            <div class="cols-side deploy-cols">
                <div class="panel"><div class="head">{icon("rocket")}<h2>{t("Paramètres")}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:14px">
                        <div class="form-row"><label for="dp-t">{t("Type de déploiement")}</label>
                            <select id="dp-t" class="input" on:change=move |e| f.hv.set(event_target_value(&e))>
                                {move || {
                                    let opts = hv_opts.get();
                                    let opts = if opts.is_empty() { ["esxi", "vcenter", "proxmox", "hyperv", "nested-esxi", "nested-pve", "nested-hyperv", "cluster-pve", "cluster-hyperv"].iter().map(|k| (k.to_string(), hv_label(k, k))).collect() } else { opts };
                                    opts.into_iter().map(|(k, l)| { let k2 = k.clone(); view! { <option value=k selected=move || f.hv.get() == k2>{l}</option> } }).collect_view()
                                }}
                            </select>
                            <span class="aide">{t("Les champs dépendent du type : OS, hyperviseur imbriqué (nom, IP, mot de passe root, vCPU/RAM/disque) ou cluster (nom, mot de passe root, IP du cluster Hyper-V, nœuds « nom,ip » par ligne).")}</span></div>
                        {move || match kind.get() {
                            "os" => view! {
                                <div class="form-grid" style="grid-template-columns:1fr 1fr">
                                    <div class="form-row"><label for="dp-os">"OS"</label>
                                        <select id="dp-os" class="input" on:change=move |e| f.os.set(event_target_value(&e))>
                                            {move || { let l = os_list.get(); if l.is_empty() { view! { <option value="">{t("— aucun (deploy/vars/os/) —")}</option> }.into_any() } else {
                                                l.into_iter().map(|o| { let o2 = o.clone(); let o3 = o.clone(); view! { <option value=o3 selected=move || f.os.get() == o2>{o}</option> } }).collect_view().into_any() } }}
                                        </select></div>
                                    {field("dp-n", t("Nom de la VM"), f.vm_name, true, false, false)}
                                    {field("dp-c", t("vCPU"), f.vm_cpu, true, false, false)}
                                    {field("dp-r", t("RAM (Mo)"), f.vm_ram, true, false, false)}
                                    {field("dp-d", t("Disque (Go)"), f.disk, true, false, false)}
                                    <div class="form-row"><span class="lbl">{t("Réseau")}</span>{btn_group(t("Réseau"), vec![("dhcp".into(), "DHCP".into()), ("static".into(), t("Statique"))], f.ip_mode)}</div>
                                    <Show when=move || f.ip_mode.get() == "static">
                                        {field("dp-ip", t("IP / préfixe"), f.ip, true, false, false)}
                                        {field("dp-gw", t("Passerelle"), f.gw, true, false, false)}
                                    </Show>
                                    {field("dp-dns", t("DNS"), f.dns, true, false, true)}
                                    {field("dp-u", t("Utilisateur admin"), f.user, true, false, false)}
                                    {field("dp-p", t("Mot de passe admin"), f.pass, false, true, false)}
                                </div>
                                <div style="display:flex;gap:18px;flex-wrap:wrap">
                                    <label class="check"><input type="checkbox" prop:checked=move || f.ssh.get() on:change=move |e| f.ssh.set(event_target_checked(&e))/>"SSH"</label>
                                    <label class="check"><input type="checkbox" prop:checked=move || f.rdp.get() on:change=move |e| f.rdp.set(event_target_checked(&e))/>{t("RDP (Windows)")}</label>
                                </div>
                            }.into_any(),
                            "nested" => view! {
                                <div class="form-grid" style="grid-template-columns:1fr 1fr">
                                    {field("dp-nn", t("Nom de l'hyperviseur"), f.n_name, true, false, false)}
                                    {field("dp-ni", t("IP de l'hyperviseur"), f.n_ip, true, false, false)}
                                    {field("dp-np", t("Mot de passe root"), f.n_pass, false, true, true)}
                                    {field("dp-nc", t("vCPU"), f.n_cpu, true, false, false)}
                                    {field("dp-nr", t("RAM (Mo)"), f.n_ram, true, false, false)}
                                    {field("dp-nd", t("Disque (Go)"), f.n_disk, true, false, false)}
                                </div>
                            }.into_any(),
                            _ => view! {
                                <div class="form-grid" style="grid-template-columns:1fr 1fr">
                                    {field("dp-cn", t("Nom du cluster"), f.c_name, true, false, false)}
                                    <Show when=move || f.hv.get() == "cluster-hyperv">{field("dp-ci", t("IP du cluster"), f.c_ip, true, false, false)}</Show>
                                    {field("dp-cp", t("Mot de passe root"), f.n_pass, false, true, true)}
                                    <div class="form-row wide"><label for="dp-no">{t("Nœuds")}" "<span class="opt">{t("(« nom,ip » par ligne, 2 à 32)")}</span></label>
                                        <textarea id="dp-no" class="input mono" rows="4" spellcheck="false" prop:value=move || f.nodes.get() on:input=move |e| f.nodes.set(event_target_value(&e))></textarea></div>
                                </div>
                            }.into_any(),
                        }}
                        <label class="check"><input type="checkbox" prop:checked=move || f.check.get() on:change=move |e| f.check.set(event_target_checked(&e))/>{t("Simulation (--check)")}</label>
                    </div>
                    <div class="foot">
                        {move || if running.get() { view! { {busy_btn(t("Déploiement…"))}<button type="button" class="btn btn-danger" on:click=move |_| { if let Some(s) = DEPLOY_STREAM.with(|x| x.borrow_mut().take()) { s.stop(); } }>{icon("stop")}{t("Arrêter")}</button> }.into_any() }
                            else { view! { <button type="button" class="btn btn-primary" disabled=move || unavailable.get() on:click=move |_| start()>{icon("play")}{move || if f.check.get() { t("Lancer (simulation)") } else { t("Lancer le déploiement") }}</button> }.into_any() }}
                    </div></div>
                <div class="panel"><div class="head">{icon("list")}<h2>{t("Sortie Ansible")}</h2>
                    <span class="right">
                        {move || if running.get() { view! { <span class="live">{t("En direct")}</span> }.into_any() } else { match result.get() {
                            Some((true, c)) => view! { <span class="done-ok">{icon_cls("check", "ico-sm")}{tp("Terminé · code {c}", &[("c", c)])}</span> }.into_any(),
                            Some((false, _)) => view! { <span class="done-ko">{t("Échec")}</span> }.into_any(),
                            None => ().into_any() } }}
                        <button type="button" class="icon-btn sm" aria-label=t("Copier") title=t("Copier") on:click=move |_| state::copy_text(&lines.with_untracked(|l| l.iter().map(|x| x.1.clone()).collect::<Vec<_>>().join("\n")))>{icon("copy")}</button></span></div>
                    <div class="body" style="padding:12px">
                        <Show when=move || lines.with(|l| !l.is_empty()) fallback=|| view! { <div>{empty("rocket", t("Aucun déploiement lancé"), t("Remplissez le formulaire puis Lancer : la sortie d'ansible-playbook s'affiche ici en direct. Cochez Simulation pour ne rien modifier."), nothing())}</div> }>
                            {console(lines, follow, "min-height:520px;max-height:none", Signal::derive(move || running.get()))}
                        </Show>
                    </div></div>
            </div>
        </div>
    }
}
