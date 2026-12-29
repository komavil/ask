// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cartographie réseau LLDP/CDP par SSH (`show lldp/cdp neighbors detail`,
//! `show interfaces status`) ou SNMP v2c (LLDP-MIB, CISCO-CDP-MIB, IF-MIB,
//! Q-BRIDGE-MIB) : nœuds, ports (faceplate) et liens port-à-port.
//!
//! SSH : client système (`ssh`, `sshpass -e`, `plink -pwfile`), arguments
//! séparés, mot de passe jamais en ligne de commande, clé d'hôte mémorisée au
//! premier contact puis exigée (`StrictHostKeyChecking=accept-new`).

use crate::snmp::{self, Val};
use crate::{proc, validate, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Device {
    /// `ssh` | `snmp`
    pub method: String,
    pub ip: String,
    pub user: String,
    /// Mot de passe SSH, ou communauté SNMP.
    pub pass: String,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Port {
    pub name: String,
    pub speed: String,
    pub mtu: String,
    pub untagged: String,
    pub tagged: String,
}

#[derive(Debug, Clone, Default)]
struct Node {
    hostname: String,
    ip: String,
    queried: bool,
    ports: Vec<Port>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeOut {
    pub id: String,
    pub hostname: String,
    pub ip: String,
    pub queried: bool,
    pub ports: Vec<Port>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Link {
    pub a: String,
    #[serde(rename = "aPort")]
    pub a_port: String,
    pub b: String,
    #[serde(rename = "bPort")]
    pub b_port: String,
    pub proto: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Map {
    pub nodes: Vec<NodeOut>,
    pub links: Vec<Link>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Neighbor {
    pub local_port: String,
    pub remote_name: String,
    pub remote_port: String,
    pub remote_ip: String,
    pub proto: &'static str,
}

/// Équipement validé.
struct Target {
    ssh: bool,
    ip: Ipv4Addr,
    user: String,
    pass: String,
}

fn check(d: &Device) -> Result<Target> {
    let ip = validate::target(&d.ip)?;
    let ssh = match d.method.as_str() {
        "ssh" | "" => true,
        "snmp" => false,
        _ => return Err(Error::invalid("méthode inconnue (ssh ou snmp)")),
    };
    let user = d.user.trim().to_string();
    if ssh && (user.is_empty() || user.len() > 64 || user.starts_with('-') || !user.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))) {
        return Err(Error::invalid("utilisateur SSH invalide"));
    }
    let pass = if ssh { validate::secret(&d.pass)? } else { validate::community(&d.pass)? };
    Ok(Target { ssh, ip, user, pass })
}

pub fn discover(devices: &[Device]) -> Result<Map> {
    if devices.is_empty() {
        return Err(Error::invalid("aucun équipement fourni"));
    }
    if devices.len() > validate::MAX_DEVICES {
        return Err(Error::invalid(format!("trop d'équipements (max {})", validate::MAX_DEVICES)));
    }
    // Toute entrée invalide refuse la requête entière (400), avant tout réseau.
    let targets: Vec<Target> = devices
        .iter()
        .map(|d| check(d).map_err(|e| Error::invalid(format!("{} : {}", d.ip.trim(), e.message))))
        .collect::<Result<_>>()?;
    let mut errors = Vec::new();
    // Interrogation parallèle (un thread par équipement, liste bornée).
    let results = std::thread::scope(|s| {
        let hs: Vec<_> = targets.iter().map(|t| s.spawn(move || query(t))).collect();
        hs.into_iter().map(|h| h.join().unwrap_or_else(|_| (Vec::new(), Vec::new(), String::new(), vec!["erreur interne".into()]))).collect::<Vec<_>>()
    });
    let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
    let mut links = Vec::new();
    let mut seen = BTreeSet::new();
    for (t, (neigh, ports, sysname, errs)) in targets.iter().zip(results) {
        errors.extend(errs);
        let id = t.ip.to_string();
        let node = nodes.entry(id.clone()).or_default();
        node.ip.clone_from(&id);
        node.queried = true;
        if !sysname.is_empty() {
            node.hostname = sysname;
        }
        if !ports.is_empty() {
            node.ports = ports;
        }
        for n in neigh {
            let nb = if n.remote_ip.is_empty() { n.remote_name.clone() } else { n.remote_ip.clone() };
            if nb.is_empty() {
                continue;
            }
            let e = nodes.entry(nb.clone()).or_default();
            if e.hostname.is_empty() {
                e.hostname.clone_from(&n.remote_name);
            }
            if e.ip.is_empty() {
                e.ip.clone_from(&n.remote_ip);
            }
            let mut key = [format!("{id}|{}", n.local_port), format!("{nb}|{}", n.remote_port)];
            key.sort();
            if seen.insert(key.join("##")) {
                links.push(Link { a: id.clone(), a_port: n.local_port, b: nb, b_port: n.remote_port, proto: n.proto });
            }
        }
    }
    let (nodes, links) = merge_same_device(nodes, links);
    if links.is_empty() && nodes.values().all(|n| n.queried) && nodes.values().all(|n| n.ports.is_empty()) {
        return Err(Error::failed(if errors.is_empty() { "aucun voisin LLDP/CDP trouvé".to_string() } else { errors.join(" ; ") }));
    }
    Ok(Map {
        nodes: nodes.into_iter().map(|(id, n)| NodeOut { id, hostname: n.hostname, ip: n.ip, queried: n.queried, ports: n.ports }).collect(),
        links,
        warnings: errors,
    })
}

fn query(t: &Target) -> (Vec<Neighbor>, Vec<Port>, String, Vec<String>) {
    let mut errs = Vec::new();
    if !t.ssh {
        return match snmp_neighbors(t.ip, &t.pass) {
            Ok((n, p, s)) => (n, p, s, errs),
            Err(e) => (Vec::new(), Vec::new(), String::new(), vec![format!("{} (SNMP) : {e}", t.ip)]),
        };
    }
    let mut neigh = Vec::new();
    match ssh_run(t, "show lldp neighbors detail") {
        Ok(o) => neigh.extend(parse_lldp(&o)),
        Err(e) => errs.push(format!("{} (LLDP) : {e}", t.ip)),
    }
    match ssh_run(t, "show cdp neighbors detail") {
        Ok(o) => neigh.extend(parse_cdp(&o)),
        Err(e) => errs.push(format!("{} (CDP) : {e}", t.ip)),
    }
    let ports = ssh_run(t, "show interfaces status").map(|o| parse_if_status(&o)).unwrap_or_default();
    (neigh, ports, String::new(), errs)
}

/// « Gi0/0 » ≡ « GigabitEthernet0/0 » : préfixe abrégé + suffixe numérique.
pub fn norm_port(p: &str) -> String {
    let p = p.trim();
    let idx = p.find(|c: char| c.is_ascii_digit()).unwrap_or(p.len());
    let pre = p[..idx].to_ascii_lowercase();
    let num: String = p[idx..].chars().filter(|c| !c.is_whitespace()).collect();
    let code = if pre.starts_with("twe") || pre.starts_with("twentyfive") {
        "twe"
    } else if pre.starts_with("hu") {
        "hu"
    } else if pre.starts_with("fo") {
        "fo"
    } else if pre.starts_with("te") {
        "te"
    } else if pre.starts_with("gi") || pre == "ge" {
        "gi"
    } else if pre.starts_with("fa") {
        "fa"
    } else if pre.starts_with("po") {
        "po"
    } else if pre == "e" || pre.starts_with("et") {
        "eth"
    } else {
        return format!("{pre}{num}");
    };
    format!("{code}{num}")
}

/// Fusionne les nœuds désignant le même appareil (même id/hostname/IP) par
/// union-find, réécrit les liens, supprime boucles et doublons, et garde un
/// seul câble par port physique (priorité aux équipements interrogés).
fn merge_same_device(nodes: BTreeMap<String, Node>, links: Vec<Link>) -> (BTreeMap<String, Node>, Vec<Link>) {
    let ids: Vec<String> = nodes.keys().cloned().collect();
    let mut parent: HashMap<String, String> = ids.iter().map(|i| (i.clone(), i.clone())).collect();
    fn find(p: &HashMap<String, String>, x: &str) -> String {
        let mut r = x.to_string();
        for _ in 0..p.len() + 1 {
            match p.get(&r) {
                Some(n) if *n != r => r = n.clone(),
                _ => break,
            }
        }
        r
    }
    let norm = |s: &str| s.trim().to_ascii_lowercase();
    let mut alias: HashMap<String, String> = HashMap::new();
    for (id, n) in &nodes {
        for a in [norm(id), norm(&n.hostname), norm(&n.ip)] {
            if a.is_empty() {
                continue;
            }
            match alias.get(&a) {
                Some(first) => {
                    let (ra, rb) = (find(&parent, id), find(&parent, first));
                    if ra != rb {
                        parent.insert(ra, rb);
                    }
                }
                None => {
                    alias.insert(a, id.clone());
                }
            }
        }
    }
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for id in &ids {
        groups.entry(find(&parent, id)).or_default().push(id.clone());
    }
    let mut remap = HashMap::new();
    let mut merged = BTreeMap::new();
    for members in groups.values() {
        let get = |id: &String| nodes.get(id);
        let canon = members
            .iter()
            .find(|id| get(id).is_some_and(|n| n.queried && !n.ip.is_empty()))
            .or_else(|| members.iter().find(|id| get(id).is_some_and(|n| n.queried)))
            .or_else(|| members.iter().find(|id| get(id).is_some_and(|n| !n.ip.is_empty())))
            .unwrap_or(&members[0])
            .clone();
        let mut node = Node::default();
        for id in members {
            let Some(n) = nodes.get(id) else { continue };
            if node.hostname.is_empty() {
                node.hostname.clone_from(&n.hostname);
            }
            if node.ip.is_empty() {
                node.ip.clone_from(&n.ip);
            }
            node.queried |= n.queried;
            if node.ports.is_empty() {
                node.ports.clone_from(&n.ports);
            }
            remap.insert(id.clone(), canon.clone());
        }
        merged.insert(canon, node);
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for l in links {
        let a = remap.get(&l.a).cloned().unwrap_or(l.a);
        let b = remap.get(&l.b).cloned().unwrap_or(l.b);
        if a == b {
            continue;
        }
        let mut k = [format!("{a}|{}", norm_port(&l.a_port)), format!("{b}|{}", norm_port(&l.b_port))];
        k.sort();
        if seen.insert(k.join("##")) {
            out.push(Link { a, a_port: l.a_port, b, b_port: l.b_port, proto: l.proto });
        }
    }
    let q = |id: &str| merged.get(id).is_some_and(|n: &Node| n.queried);
    out.sort_by_key(|l| std::cmp::Reverse(i32::from(q(&l.a)) + i32::from(q(&l.b))));
    let mut used = BTreeSet::new();
    out.retain(|l| {
        let (ka, kb) = (format!("{}|{}", l.a, norm_port(&l.a_port)), format!("{}|{}", l.b, norm_port(&l.b_port)));
        if used.contains(&ka) || used.contains(&kb) {
            return false;
        }
        used.insert(ka);
        used.insert(kb);
        true
    });
    (merged, out)
}

// ─────────────────────────────── Parsing CLI ───────────────────────────────

fn after<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.find(key).map(|i| line[i + key.len()..].trim())
}

fn first_token(s: &str) -> String {
    s.split_whitespace().next().unwrap_or("").to_string()
}

fn empty(proto: &'static str) -> Neighbor {
    Neighbor { local_port: String::new(), remote_name: String::new(), remote_port: String::new(), remote_ip: String::new(), proto }
}

/// `show lldp neighbors detail` (format Cisco IOS, tolérant).
pub fn parse_lldp(text: &str) -> Vec<Neighbor> {
    let mut out = Vec::new();
    let mut cur: Option<Neighbor> = None;
    let mut in_mgmt = false;
    for line in text.lines() {
        let t = line.trim();
        if let Some(v) = after(t, "Local Intf:").or_else(|| after(t, "Local Interface:")) {
            out.extend(cur.take().filter(|c| !c.local_port.is_empty() || !c.remote_name.is_empty()));
            cur = Some(Neighbor { local_port: v.to_string(), ..empty("LLDP") });
            in_mgmt = false;
        } else if let Some(c) = cur.as_mut() {
            if let Some(v) = after(t, "Port id:").or_else(|| after(t, "Port ID:")) {
                c.remote_port = v.to_string();
            } else if let Some(v) = after(t, "System Name:") {
                c.remote_name = v.to_string();
            } else if t.starts_with("Management Addresses") {
                in_mgmt = true;
            } else if in_mgmt && c.remote_ip.is_empty() {
                if let Some(v) = after(t, "IP:").or_else(|| after(t, "IP Address:")) {
                    c.remote_ip = first_token(v);
                }
            }
        }
    }
    out.extend(cur.filter(|c| !c.local_port.is_empty() || !c.remote_name.is_empty()));
    out
}

/// `show cdp neighbors detail` (format Cisco IOS, tolérant).
pub fn parse_cdp(text: &str) -> Vec<Neighbor> {
    let mut out = Vec::new();
    let mut cur: Option<Neighbor> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(v) = after(t, "Device ID:") {
            out.extend(cur.take());
            cur = Some(Neighbor { remote_name: v.to_string(), ..empty("CDP") });
            continue;
        }
        let Some(c) = cur.as_mut() else { continue };
        if c.remote_ip.is_empty() {
            if let Some(v) = after(t, "IP address:").or_else(|| after(t, "IPv4 Address:")) {
                c.remote_ip = first_token(v);
            }
        }
        if let Some(v) = after(t, "Interface:") {
            c.local_port = first_token(v).trim_end_matches(',').to_string();
            if let Some(p) = after(t, "Port ID (outgoing port):") {
                c.remote_port = p.to_string();
            }
        }
    }
    out.extend(cur);
    out
}

pub fn fmt_speed(mbps: i64) -> String {
    if mbps <= 0 {
        String::new()
    } else if mbps >= 1000 && mbps % 1000 == 0 {
        format!("{} Gb/s", mbps / 1000)
    } else {
        format!("{mbps} Mb/s")
    }
}

/// `show interfaces status` (Cisco) : nom, VLAN d'accès, vitesse.
pub fn parse_if_status(text: &str) -> Vec<Port> {
    text.lines()
        .filter_map(|line| {
            let t = line.trim_start();
            if t.is_empty() || t.starts_with("Port") || t.starts_with('-') {
                return None;
            }
            let toks: Vec<&str> = t.split_whitespace().collect();
            let name = *toks.first()?;
            let valid = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && name.chars().any(|c| c.is_ascii_digit())
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'));
            if !valid {
                return None;
            }
            let mut p = Port { name: name.to_string(), ..Default::default() };
            if let Some(v) = toks.iter().skip(1).find(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())) {
                p.untagged = v.to_string();
            } else if toks.contains(&"trunk") {
                p.tagged = "trunk".into();
            }
            if let Some(sp) = toks.iter().skip(1).find(|s| {
                let d = s.strip_prefix("a-").unwrap_or(s);
                !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()) && (s.starts_with("a-") || d.ends_with("000"))
            }) {
                p.speed = fmt_speed(sp.trim_start_matches("a-").parse().unwrap_or(0));
            }
            Some(p)
        })
        .collect()
}

/// Bitmap de ports (port 1 = bit de poids fort du 1er octet).
pub fn bitmap_ports(bytes: &[u8]) -> Vec<u32> {
    bytes
        .iter()
        .enumerate()
        .flat_map(|(bi, &b)| (0..8u32).filter(move |k| b & (0x80 >> k) != 0).map(move |k| bi as u32 * 8 + k + 1))
        .collect()
}

// ─────────────────────────────── SNMP ───────────────────────────────

fn walk_col(ip: Ipv4Addr, c: &str, base: &[u32]) -> Vec<(Vec<u32>, Val)> {
    snmp::walk(ip, c, base).unwrap_or_default().into_iter().map(|(oid, v)| (oid[base.len().min(oid.len())..].to_vec(), v)).collect()
}

fn ip_of(v: &Val) -> String {
    match v {
        Val::Ip(a) => Ipv4Addr::from(*a).to_string(),
        Val::Str(b) if b.len() == 4 => Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(),
        _ => String::new(),
    }
}

fn snmp_neighbors(ip: Ipv4Addr, c: &str) -> Result<(Vec<Neighbor>, Vec<Port>, String)> {
    let if_base = [1u32, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1];
    let ifrows = snmp::walk(ip, c, &if_base)?; // sonde : échec rapide si muet
    let sysname = crate::netdiag::sysname(ip, c).unwrap_or_default();
    let mut ifname: BTreeMap<u32, String> = BTreeMap::new();
    for (oid, v) in ifrows {
        if let Some(&i) = oid.get(if_base.len()) {
            ifname.entry(i).or_insert_with(|| v.as_string());
        }
    }
    if ifname.is_empty() {
        for (suf, v) in walk_col(ip, c, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2]) {
            if let Some(&i) = suf.first() {
                ifname.entry(i).or_insert_with(|| v.as_string());
            }
        }
    }
    let int_map = |base: &[u32]| -> BTreeMap<u32, i64> {
        walk_col(ip, c, base).into_iter().filter_map(|(s, v)| Some((*s.first()?, v.as_i64()?))).collect()
    };
    let speed = int_map(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15]);
    let mtu = int_map(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 4]);
    let if_to_bp: BTreeMap<u32, u32> = int_map(&[1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2]).into_iter().map(|(bp, ifx)| (ifx as u32, bp)).collect();
    let pvid = int_map(&[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 5, 1, 1]);
    let bitmap = |base: &[u32]| -> BTreeMap<u32, Vec<u32>> {
        let mut m: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (suf, v) in walk_col(ip, c, base) {
            if let (Some(&vlan), Val::Str(b)) = (suf.last(), &v) {
                for bp in bitmap_ports(b) {
                    m.entry(bp).or_default().push(vlan);
                }
            }
        }
        m
    };
    let egress = bitmap(&[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 2, 1, 4]);
    let untag = bitmap(&[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 2, 1, 5]);
    let mut ports = Vec::new();
    for (suf, v) in walk_col(ip, c, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 3]) {
        let (Some(&i), Val::Int(6)) = (suf.first(), &v) else { continue };
        let Some(name) = ifname.get(&i).filter(|n| !n.is_empty()) else { continue };
        let mut p = Port { name: name.clone(), speed: fmt_speed(speed.get(&i).copied().unwrap_or(0)), mtu: mtu.get(&i).map(|m| m.to_string()).unwrap_or_default(), ..Default::default() };
        if let Some(bp) = if_to_bp.get(&i) {
            let mut u = untag.get(bp).cloned().unwrap_or_default();
            if u.is_empty() {
                if let Some(&pv) = pvid.get(bp).filter(|v| **v != 0) {
                    u.push(pv as u32);
                }
            }
            let tag: Vec<u32> = egress.get(bp).cloned().unwrap_or_default().into_iter().filter(|v| !u.contains(v)).collect();
            p.untagged = u.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",");
            p.tagged = tag.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",");
        }
        ports.push(p);
    }
    let mut out = Vec::new();
    // CISCO-CDP-MIB cdpCacheTable : .6 deviceId, .7 devicePort, .4 address.
    let cdp = |col: u32| [&[1u32, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1][..], &[col]].concat();
    let mut cmap: BTreeMap<Vec<u32>, (String, String, String)> = BTreeMap::new();
    for (suf, v) in walk_col(ip, c, &cdp(6)) {
        cmap.entry(suf).or_default().0 = v.as_string();
    }
    for (suf, v) in walk_col(ip, c, &cdp(7)) {
        cmap.entry(suf).or_default().1 = v.as_string();
    }
    for (suf, v) in walk_col(ip, c, &cdp(4)) {
        cmap.entry(suf).or_default().2 = ip_of(&v);
    }
    for (suf, (name, port, rip)) in cmap {
        if name.is_empty() {
            continue;
        }
        let ifx = suf.first().copied().unwrap_or(0);
        out.push(Neighbor { local_port: ifname.get(&ifx).cloned().unwrap_or_else(|| ifx.to_string()), remote_name: name, remote_port: port, remote_ip: rip, proto: "CDP" });
    }
    // LLDP-MIB lldpRemTable : .9 sysName, .7 portId ; index timeMark.localPortNum.index.
    let mut locport: BTreeMap<u32, String> = BTreeMap::new();
    for (suf, v) in walk_col(ip, c, &[1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 3]) {
        if let Some(&i) = suf.first() {
            locport.entry(i).or_insert_with(|| v.as_string());
        }
    }
    let lldp = |col: u32| [&[1u32, 0, 8802, 1, 1, 2, 1, 4, 1, 1][..], &[col]].concat();
    let mut lmap: BTreeMap<Vec<u32>, (String, String)> = BTreeMap::new();
    for (suf, v) in walk_col(ip, c, &lldp(9)) {
        lmap.entry(suf).or_default().0 = v.as_string();
    }
    for (suf, v) in walk_col(ip, c, &lldp(7)) {
        lmap.entry(suf).or_default().1 = v.as_string();
    }
    for (suf, (name, port)) in lmap {
        if name.is_empty() {
            continue;
        }
        let lpn = suf.get(1).copied().unwrap_or(0);
        let local = locport.get(&lpn).or_else(|| ifname.get(&lpn)).cloned().unwrap_or_else(|| lpn.to_string());
        out.push(Neighbor { local_port: local, remote_name: name, remote_port: port, remote_ip: String::new(), proto: "LLDP" });
    }
    if out.is_empty() && ports.is_empty() {
        return Err(Error::failed("aucun voisin LLDP/CDP via SNMP (communauté, ACL ou MIB absente ?)"));
    }
    Ok((out, ports, sysname))
}

// ─────────────────────────────── SSH ───────────────────────────────

const SSH_TIMEOUT: Duration = Duration::from_secs(45);

/// `known_hosts` persistant, à côté de la configuration.
fn known_hosts() -> String {
    let p = crate::config::path();
    match p.parent().filter(|d| !d.as_os_str().is_empty()) {
        Some(d) => d.join("ask-known-hosts").to_string_lossy().into_owned(),
        None => "ask-known-hosts".into(),
    }
}

fn first_ok(attempts: Vec<Result<proc::Output>>) -> Result<String> {
    let mut last = Error::not_found("aucun client SSH disponible (installer openssh-client et sshpass, ou plink)");
    for a in attempts {
        match a {
            Ok(o) => {
                let so = o.stdout_lossy();
                if o.success || !so.trim().is_empty() {
                    return Ok(so);
                }
                let e = o.stderr_lossy();
                last = Error::failed(if e.trim().is_empty() { format!("code {}", o.status.unwrap_or(-1)) } else { e.trim().to_string() });
            }
            Err(e) if e.kind == crate::ErrorKind::NotFound => {}
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn ssh_args(t: &Target, cmd: &str, batch: bool) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "-o".into(),
        "StrictHostKeyChecking=accept-new".into(),
        "-o".into(),
        format!("UserKnownHostsFile={}", known_hosts()),
        "-o".into(),
        "ConnectTimeout=8".into(),
    ];
    if batch {
        a.extend(["-o".into(), "BatchMode=yes".into()]);
    }
    a.push(format!("{}@{}", t.user, t.ip));
    a.push(cmd.into());
    a
}

#[cfg(unix)]
fn ssh_run(t: &Target, cmd: &str) -> Result<String> {
    let mut attempts = Vec::new();
    if !t.pass.is_empty() {
        let mut a = vec!["-e".to_string(), "ssh".to_string()];
        a.extend(ssh_args(t, cmd, false));
        let r: Vec<&str> = a.iter().map(String::as_str).collect();
        attempts.push(proc::run("sshpass", &r, &[("SSHPASS", &t.pass)], SSH_TIMEOUT));
    }
    let a = ssh_args(t, cmd, true);
    let r: Vec<&str> = a.iter().map(String::as_str).collect();
    attempts.push(proc::run("ssh", &r, &[], SSH_TIMEOUT));
    first_ok(attempts)
}

#[cfg(windows)]
fn ssh_run(t: &Target, cmd: &str) -> Result<String> {
    let mut attempts = Vec::new();
    if !t.pass.is_empty() {
        // `-pwfile` (PuTTY ≥ 0.77) : le mot de passe ne figure pas dans la
        // ligne de commande. Fichier temporaire du profil, supprimé aussitôt.
        let pw = std::env::temp_dir().join(format!("ask-pw-{}-{:x}", std::process::id(), crate::net::seed()));
        if std::fs::write(&pw, t.pass.as_bytes()).is_ok() {
            let pws = pw.to_string_lossy().into_owned();
            let target = format!("{}@{}", t.user, t.ip);
            attempts.push(proc::run("plink", &["-batch", "-ssh", "-pwfile", &pws, &target, cmd], &[], SSH_TIMEOUT));
            let _ = std::fs::remove_file(&pw);
        }
    }
    let a = ssh_args(t, cmd, true);
    let r: Vec<&str> = a.iter().map(String::as_str).collect();
    attempts.push(proc::run("ssh", &r, &[], SSH_TIMEOUT));
    first_ok(attempts)
}

// ─────────────────────────────── Démo ───────────────────────────────

pub fn demo() -> Map {
    // Façades : `trunk` = liens montants (VLAN étiquetés), `access` = ports d'accès VLAN 20, le reste en VLAN 1.
    let face = |prefix: &str, n: u32, trunk: &[u32], access: &[u32], speed: &str| -> Vec<Port> {
        (1..=n)
            .map(|i| {
                let (t, a) = (trunk.contains(&i), access.contains(&i));
                Port {
                    name: format!("{prefix}{i}"),
                    speed: if t { "10 Gbit/s".into() } else { speed.into() },
                    mtu: if t { "9216" } else { "1500" }.into(),
                    untagged: if t { "1" } else if a { "20" } else { "1" }.into(),
                    tagged: if t { "10,20,30,40,99" } else { "" }.into(),
                }
            })
            .collect()
    };
    let range = |a: u32, b: u32| (a..=b).collect::<Vec<u32>>();
    let n = |id: &str, h: &str, ports: Vec<Port>| NodeOut { id: id.into(), hostname: h.into(), ip: id.into(), queried: true, ports };
    let l = |a: &str, ap: &str, b: &str, bp: &str, p| Link { a: a.into(), a_port: ap.into(), b: b.into(), b_port: bp.into(), proto: p };
    Map {
        nodes: vec![
            n("192.0.2.2", "sw-core-01", face("Gi1/0/", 48, &[23, 24, 47, 48], &range(5, 14), "1 Gbit/s")),
            n("192.0.2.3", "sw-acc-02", face("Gi0/", 24, &[1, 2], &range(3, 16), "1 Gbit/s")),
            n("192.0.2.4", "sw-acc-03", face("", 24, &[1, 2], &range(3, 12), "1 Gbit/s")),
        ],
        links: vec![
            l("192.0.2.2", "Gi1/0/24", "192.0.2.3", "Gi0/1", "LLDP"),
            l("192.0.2.2", "Gi1/0/23", "192.0.2.4", "1", "LLDP"),
            l("192.0.2.3", "Gi0/2", "192.0.2.4", "2", "LLDP"),
        ],
        warnings: vec!["192.0.2.4 : CDP non disponible (switch HPE) — carte construite avec LLDP seul.".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lldp_cisco() {
        let s = "Local Intf: Gi0/1\nPort id: Gi0/2\nSystem Name: SW2\nManagement Addresses:\n    IP: 192.0.2.2\n\
                 ------------------------------------------------\nLocal Intf: Gi0/3\nPort id: Gi1/0/1\nSystem Name: SW3\n";
        let n = parse_lldp(s);
        assert_eq!(n.len(), 2);
        assert_eq!((n[0].local_port.as_str(), n[0].remote_port.as_str(), n[0].remote_name.as_str(), n[0].remote_ip.as_str()), ("Gi0/1", "Gi0/2", "SW2", "192.0.2.2"));
        assert_eq!(n[1].remote_name, "SW3");
        assert!(parse_lldp("Port id: x\nSystem Name: orphelin\n").is_empty());
    }

    #[test]
    fn cdp_cisco() {
        let s = "Device ID: SW2.corp.example\nEntry address(es):\n  IP address: 192.0.2.2\n\
                 Interface: GigabitEthernet0/1,  Port ID (outgoing port): GigabitEthernet0/2\n";
        let n = parse_cdp(s);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].remote_name, "SW2.corp.example");
        assert_eq!(n[0].remote_ip, "192.0.2.2");
        assert_eq!(n[0].local_port, "GigabitEthernet0/1");
        assert_eq!(n[0].remote_port, "GigabitEthernet0/2");
    }

    #[test]
    fn if_status_and_ports() {
        let s = "Port      Name   Status       Vlan       Duplex  Speed Type\n\
                 Gi1/0/1  srv    connected    20         a-full a-1000 10/100/1000BaseTX\n\
                 Gi1/0/2         connected    trunk      a-full a-10000 SFP\n--\n";
        let p = parse_if_status(s);
        assert_eq!(p.len(), 2);
        assert_eq!((p[0].untagged.as_str(), p[0].speed.as_str()), ("20", "1 Gb/s"));
        assert_eq!((p[1].tagged.as_str(), p[1].speed.as_str()), ("trunk", "10 Gb/s"));
        assert_eq!(norm_port("GigabitEthernet0/1"), norm_port("Gi0/1"));
        assert_eq!(norm_port("TenGigabitEthernet1/1"), "te1/1");
        assert_ne!(norm_port("Gi0/1"), norm_port("Te0/1"));
        assert_eq!(bitmap_ports(&[0b1000_0001, 0b0100_0000]), vec![1, 8, 10]);
        assert_eq!(fmt_speed(100), "100 Mb/s");
    }

    #[test]
    fn merge_dedups_both_sides() {
        let mut nodes = BTreeMap::new();
        nodes.insert("192.0.2.1".into(), Node { hostname: "SW1".into(), ip: "192.0.2.1".into(), queried: true, ports: vec![] });
        nodes.insert("192.0.2.2".into(), Node { hostname: "".into(), ip: "192.0.2.2".into(), queried: true, ports: vec![] });
        nodes.insert("SW2".into(), Node { hostname: "SW2".into(), ip: "192.0.2.2".into(), queried: false, ports: vec![] });
        nodes.insert("SW1".into(), Node { hostname: "SW1".into(), ip: "".into(), queried: false, ports: vec![] });
        let links = vec![
            Link { a: "192.0.2.1".into(), a_port: "Gi0/1".into(), b: "SW2".into(), b_port: "GigabitEthernet0/2".into(), proto: "LLDP" },
            Link { a: "192.0.2.2".into(), a_port: "Gi0/2".into(), b: "SW1".into(), b_port: "GigabitEthernet0/1".into(), proto: "CDP" },
        ];
        let (n, l) = merge_same_device(nodes, links);
        assert_eq!(n.len(), 2, "{:?}", n.keys().collect::<Vec<_>>());
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn device_validation() {
        let ok = Device { method: "ssh".into(), ip: "192.0.2.5".into(), user: "admin".into(), pass: "x y".into() };
        assert!(check(&ok).is_ok());
        assert!(check(&Device { user: "-oProxyCommand=x".into(), ..ok.clone() }).is_err());
        assert!(check(&Device { pass: "a\nb".into(), ..ok.clone() }).is_err());
        assert!(check(&Device { ip: "-x".into(), ..ok.clone() }).is_err());
        assert!(check(&Device { method: "telnet".into(), ..ok.clone() }).is_err());
        assert!(check(&Device { method: "snmp".into(), user: "".into(), pass: "".into(), ..ok }).is_ok());
    }

    #[test]
    fn demo_is_consistent() {
        let d = demo();
        for l in &d.links {
            assert!(d.nodes.iter().any(|n| n.id == l.a) && d.nodes.iter().any(|n| n.id == l.b));
        }
    }
}
