// SPDX-License-Identifier: AGPL-3.0-or-later
//! Onglet Déploiement : lance les playbooks Ansible d'un dossier `deploy/`
//! (à côté de l'exécutable, dans le dossier courant ou désigné par
//! `ASK_DEPLOY_DIR`) et diffuse la sortie.
//!
//! Toutes les variables passent dans UN SEUL `-e '<JSON>'` sérialisé par serde :
//! aucune réinterprétation `clé=valeur` d'Ansible (espaces, `=`, `@fichier`).
//! Chaque champ est validé (OS en liste blanche = fichiers `vars/os/*.yml`).

use crate::stream::Sink;
use crate::{validate, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Durée maximale d'un déploiement.
pub const MAX_DURATION: Duration = Duration::from_secs(4 * 3600);

pub const HYPERVISORS: &[(&str, &str)] = &[
    ("esxi", "OS sur ESXi"),
    ("vcenter", "OS sur vCenter"),
    ("proxmox", "OS sur Proxmox"),
    ("hyperv", "OS sur Hyper-V"),
    ("nested-esxi", "ESXi imbriqué"),
    ("nested-pve", "Proxmox imbriqué"),
    ("nested-hyperv", "Hyper-V imbriqué"),
    ("cluster-pve", "Cluster Proxmox imbriqué"),
    ("cluster-hyperv", "Cluster Hyper-V imbriqué"),
];

pub fn deploy_dir() -> Option<PathBuf> {
    let mut c = Vec::new();
    if let Ok(d) = std::env::var("ASK_DEPLOY_DIR") {
        if !d.trim().is_empty() {
            c.push(PathBuf::from(d));
        }
    }
    c.push(PathBuf::from("deploy"));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = exe.parent() {
            c.push(p.join("deploy"));
            if let Some(pp) = p.parent() {
                c.push(pp.join("deploy"));
            }
        }
    }
    c.into_iter().find(|d| d.join("deploy_esxi.yml").is_file())
}

#[derive(Debug, Serialize)]
pub struct Hv {
    pub key: &'static str,
    pub label: &'static str,
}

#[derive(Debug, Serialize)]
pub struct List {
    pub found: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub dir: String,
    pub ansible: bool,
    pub hypervisors: Vec<Hv>,
    pub os: Vec<String>,
}

pub fn os_list(dir: &Path) -> Vec<String> {
    let mut os: Vec<String> = std::fs::read_dir(dir.join("vars").join("os"))
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let p = e.path();
                    (p.extension().is_some_and(|x| x == "yml")).then(|| p.file_stem()?.to_str().map(String::from)).flatten()
                })
                .collect()
        })
        .unwrap_or_default();
    os.sort();
    os
}

pub fn list() -> List {
    let hypervisors = HYPERVISORS.iter().map(|(key, label)| Hv { key, label }).collect();
    match deploy_dir() {
        None => List { found: false, error: Some("dossier deploy/ introuvable (le placer à côté de ask ou définir ASK_DEPLOY_DIR)".into()), dir: String::new(), ansible: false, hypervisors, os: vec![] },
        Some(d) => List {
            found: true,
            error: None,
            os: os_list(&d),
            dir: d.display().to_string(),
            ansible: crate::proc::run("ansible-playbook", &["--version"], &[], Duration::from_secs(20)).is_ok_and(|o| o.success),
            hypervisors,
        },
    }
}

/// Formulaire du déploiement (tous champs optionnels, validés selon `hv`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Request {
    pub hv: String,
    pub os: String,
    pub vm_name: String,
    pub vm_cpu: String,
    pub vm_ram_mb: String,
    pub vm_ip_mode: String,
    pub vm_ip_address: String,
    pub vm_ip_prefix: String,
    pub vm_gateway: String,
    pub vm_dns: String,
    pub vm_admin_user: String,
    pub vm_admin_password: String,
    pub vm_enable_ssh: String,
    pub vm_enable_rdp: String,
    pub disk_gb: String,
    pub nested_name: String,
    pub nested_ip: String,
    pub nested_root_password: String,
    pub nested_cpu: String,
    pub nested_ram_mb: String,
    pub nested_disk_gb: String,
    pub cluster_name: String,
    pub cluster_ip: String,
    pub nodes: String,
    pub check: bool,
}

fn name(label: &str, s: &str) -> Result<String> {
    let s = s.trim();
    if s.is_empty() || s.len() > 63 || s.starts_with('-') || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err(Error::invalid(format!("{label} invalide (lettres, chiffres, - _ . ; 63 car. max)")));
    }
    Ok(s.to_string())
}

fn num(label: &str, s: &str, default: u64, min: u64, max: u64) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(default);
    }
    let v: u64 = s.parse().map_err(|_| Error::invalid(format!("{label} : nombre attendu")))?;
    validate::bounded(label, v, min, max)
}

fn opt_num(m: &mut Map<String, Value>, k: &str, s: &str, min: u64, max: u64) -> Result<()> {
    if !s.trim().is_empty() {
        m.insert(k.into(), num(k, s, 0, min, max)?.into());
    }
    Ok(())
}

fn opt_ip(m: &mut Map<String, Value>, k: &str, s: &str) -> Result<()> {
    if let Some(ip) = validate::opt_ipv4(k, s)? {
        m.insert(k.into(), ip.to_string().into());
    }
    Ok(())
}

fn opt_bool(m: &mut Map<String, Value>, k: &str, s: &str) -> Result<()> {
    match s.trim() {
        "" => {}
        "true" | "1" | "yes" | "on" => {
            m.insert(k.into(), true.into());
        }
        "false" | "0" | "no" | "off" => {
            m.insert(k.into(), false.into());
        }
        _ => return Err(Error::invalid(format!("{k} : booléen attendu"))),
    }
    Ok(())
}

fn opt_secret(m: &mut Map<String, Value>, k: &str, s: &str) -> Result<()> {
    if !s.is_empty() {
        m.insert(k.into(), validate::secret(s)?.into());
    }
    Ok(())
}

/// Arguments de `ansible-playbook` (hors programme). `known_os` = liste blanche.
pub fn build_args(r: &Request, known_os: &[String]) -> Result<Vec<String>> {
    let mut v = Map::new();
    let playbook = match r.hv.as_str() {
        "esxi" | "vcenter" | "proxmox" | "hyperv" => {
            let os = r.os.trim();
            if os.is_empty() {
                return Err(Error::invalid("OS requis"));
            }
            if !known_os.iter().any(|o| o == os) {
                return Err(Error::invalid("OS inconnu (absent de deploy/vars/os/)"));
            }
            v.insert("os".into(), os.into());
            v.insert("vm_name".into(), name("nom de la VM", &r.vm_name)?.into());
            v.insert("vm_cpu".into(), num("vm_cpu", &r.vm_cpu, 2, 1, 256)?.into());
            v.insert("vm_ram_mb".into(), num("vm_ram_mb", &r.vm_ram_mb, 4096, 256, 4 * 1024 * 1024)?.into());
            let mode = if r.vm_ip_mode.trim().is_empty() { "dhcp" } else { r.vm_ip_mode.trim() };
            if !matches!(mode, "dhcp" | "static") {
                return Err(Error::invalid("vm_ip_mode : dhcp ou static"));
            }
            v.insert("vm_ip_mode".into(), mode.into());
            opt_ip(&mut v, "vm_ip_address", &r.vm_ip_address)?;
            if mode == "static" && !v.contains_key("vm_ip_address") {
                return Err(Error::invalid("mode static : vm_ip_address requise"));
            }
            opt_num(&mut v, "vm_ip_prefix", &r.vm_ip_prefix, 1, 32)?;
            opt_ip(&mut v, "vm_gateway", &r.vm_gateway)?;
            if !r.vm_admin_user.trim().is_empty() {
                v.insert("vm_admin_user".into(), name("vm_admin_user", &r.vm_admin_user)?.into());
            }
            opt_secret(&mut v, "vm_admin_password", &r.vm_admin_password)?;
            opt_bool(&mut v, "vm_enable_ssh", &r.vm_enable_ssh)?;
            opt_bool(&mut v, "vm_enable_rdp", &r.vm_enable_rdp)?;
            let dns: Vec<String> = r.vm_dns.split([',', ';', ' ']).filter(|s| !s.trim().is_empty()).map(|s| validate::ipv4("vm_dns", s).map(|ip| ip.to_string())).collect::<Result<_>>()?;
            if !dns.is_empty() {
                v.insert("vm_dns".into(), json!(dns));
            }
            if !r.disk_gb.trim().is_empty() {
                let gb = num("disk_gb", &r.disk_gb, 0, 1, 65536)?;
                v.insert("vm_disks".into(), json!([{ "size_gb": gb, "provisioning": "thin" }]));
            }
            format!("deploy_{}.yml", r.hv)
        }
        "nested-esxi" | "nested-pve" | "nested-hyperv" => {
            v.insert("hypervisor".into(), r.hv["nested-".len()..].into());
            v.insert("nested_name".into(), name("nom de l'hyperviseur", &r.nested_name)?.into());
            v.insert("nested_ip".into(), validate::ipv4("IP de l'hyperviseur", &r.nested_ip)?.to_string().into());
            opt_secret(&mut v, "nested_root_password", &r.nested_root_password)?;
            opt_num(&mut v, "nested_cpu", &r.nested_cpu, 1, 256)?;
            opt_num(&mut v, "nested_ram_mb", &r.nested_ram_mb, 1024, 4 * 1024 * 1024)?;
            opt_num(&mut v, "nested_disk_gb", &r.nested_disk_gb, 8, 65536)?;
            "deploy_nested.yml".into()
        }
        "cluster-pve" | "cluster-hyperv" => {
            v.insert("hypervisor".into(), r.hv["cluster-".len()..].into());
            v.insert("cluster_name".into(), name("nom du cluster", &r.cluster_name)?.into());
            opt_secret(&mut v, "nested_root_password", &r.nested_root_password)?;
            opt_ip(&mut v, "cluster_ip", &r.cluster_ip)?;
            let nodes: Vec<Value> = r
                .nodes
                .split([';', '\n'])
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    let (n, i) = l.split_once(',').ok_or_else(|| Error::invalid("nœud : « nom,ip » attendu"))?;
                    Ok(json!({ "name": name("nom de nœud", n)?, "ip": validate::ipv4("IP de nœud", i)?.to_string() }))
                })
                .collect::<Result<_>>()?;
            if nodes.len() < 2 || nodes.len() > 32 {
                return Err(Error::invalid("2 à 32 nœuds requis (nom,ip par ligne)"));
            }
            v.insert("cluster_nodes".into(), Value::Array(nodes));
            "deploy_nested_cluster.yml".into()
        }
        _ => return Err(Error::invalid("hyperviseur inconnu")),
    };
    let mut args = vec![playbook, "-e".into(), Value::Object(v).to_string()];
    if r.check {
        args.push("--check".into());
    }
    Ok(args)
}

/// Lance le déploiement et diffuse : `start {cmd}`, `line {text}`, `done {code}`.
/// Le mot de passe n'apparaît pas dans la commande affichée.
pub fn run(r: &Request, sink: &mut dyn Sink) -> Result<()> {
    let dir = deploy_dir().ok_or_else(|| Error::not_found("dossier deploy/ introuvable"))?;
    let args = build_args(r, &os_list(&dir))?;
    let shown = format!("ansible-playbook {} -e '<{} variables>'{}", args[0], args[2].matches("\":").count(), if r.check { " --check" } else { "" });
    if !sink.emit("start", json!({ "cmd": shown, "dir": dir.display().to_string() })) {
        return Ok(());
    }
    let mut cmd = std::process::Command::new("ansible-playbook");
    cmd.args(&args).current_dir(&dir).env("ANSIBLE_NOCOLOR", "1").env("ANSIBLE_FORCE_COLOR", "0");
    let code = crate::proc::stream(&mut cmd, crate::proc::Encoding::Utf8, MAX_DURATION, sink)?;
    sink.emit("done", json!({ "code": code, "ok": code == Some(0) }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os() -> Vec<String> {
        vec!["debian12".into(), "win2022".into()]
    }

    fn vars(a: &[String]) -> Value {
        serde_json::from_str(&a[2]).unwrap()
    }

    #[test]
    fn os_deploy_single_json_extra_vars() {
        let r = Request { hv: "esxi".into(), os: "debian12".into(), vm_name: "test01".into(), vm_cpu: "4".into(), vm_admin_password: "Pa ss=!@x".into(), disk_gb: "60".into(), vm_dns: "192.0.2.53, 198.51.100.53".into(), check: true, ..Default::default() };
        let a = build_args(&r, &os()).unwrap();
        assert_eq!(a[0], "deploy_esxi.yml");
        assert_eq!(a[1], "-e");
        assert_eq!(a.last().unwrap(), "--check");
        let v = vars(&a);
        assert_eq!(v["vm_cpu"], 4);
        assert_eq!(v["vm_admin_password"], "Pa ss=!@x");
        assert_eq!(v["vm_disks"][0]["size_gb"], 60);
        assert_eq!(v["vm_dns"], json!(["192.0.2.53", "198.51.100.53"]));
        assert_eq!(v["vm_ram_mb"], 4096);
    }

    #[test]
    fn rejects_bad_input() {
        let ok = Request { hv: "esxi".into(), os: "debian12".into(), vm_name: "vm1".into(), ..Default::default() };
        assert!(build_args(&ok, &os()).is_ok());
        for bad in [
            Request { os: "../../etc/passwd".into(), ..ok.clone() },
            Request { vm_name: "vm 1".into(), ..ok.clone() },
            Request { vm_name: "-e@x".into(), ..ok.clone() },
            Request { vm_cpu: "0".into(), ..ok.clone() },
            Request { vm_gateway: "x".into(), ..ok.clone() },
            Request { vm_ip_mode: "static".into(), ..ok.clone() },
            Request { vm_admin_password: "a\nb".into(), ..ok.clone() },
            Request { vm_enable_ssh: "peut-être".into(), ..ok.clone() },
            Request { hv: "xen".into(), ..ok.clone() },
            Request { os: "".into(), ..ok },
        ] {
            assert!(build_args(&bad, &os()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn nested_and_cluster() {
        let r = Request { hv: "nested-pve".into(), nested_name: "pve02".into(), nested_ip: "192.0.2.70".into(), ..Default::default() };
        let a = build_args(&r, &[]).unwrap();
        assert_eq!(a[0], "deploy_nested.yml");
        assert_eq!(vars(&a)["hypervisor"], "pve");
        let mut c = Request { hv: "cluster-hyperv".into(), cluster_name: "hvclu1".into(), nodes: "hvc1,192.0.2.77;hvc2,192.0.2.78".into(), ..Default::default() };
        let a = build_args(&c, &[]).unwrap();
        assert_eq!(vars(&a)["cluster_nodes"][1], json!({"name":"hvc2","ip":"192.0.2.78"}));
        c.nodes = "hvc1,192.0.2.77".into();
        assert!(build_args(&c, &[]).is_err());
    }
}
